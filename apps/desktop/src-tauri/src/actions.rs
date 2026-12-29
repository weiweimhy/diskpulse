use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use core_actions::{
    canonicalize_action_path, decode_wsl_output, detect_user_writable_same_drive_override,
    discover_old_driver_packages, execute_verified_local_docker_prune_with, graceful_close_process,
    graceful_close_processes_batch, is_permission_denied_action_error, is_reparse_point,
    is_wsl_no_running_or_installed_message, path_requires_elevation_for_mutation,
    path_should_route_privileged_junction, resolve_env_redirect_target, validate_wsl_distro_name,
    ActionError, ActionProgress, AuditActionType, AuditLogStore, BoundedRawWindowsRunner,
    CloudFilterRuntime, CommandExecutionReport, CommandExecutor, CommandTemplate, DirectDeletePlan,
    DirectDeleteReport, DockerEnvSnapshot, DriverStoreDiscoveryReport, EnvMigrationMode,
    EnvRedirectRequest, EnvRedirector, GracefulCloseOutcome, JunctionConfig, JunctionManager,
    JunctionMigrateOptions, JunctionMigrateReport, JunctionPlan, JunctionState, JunctionStore,
    JunctionSwapFsOutcome, KnownFolderDeps, KnownFolderRuntime, KnownFolderTargetPolicy,
    LockCheckMode, LockCheckOptions, LockInspector, LockingProcess, NewAuditLog, PathGuard,
    PrivilegedJunctionOp, PrivilegedJunctionResponse, PrivilegedQuarantineOp,
    PrivilegedQuarantineResponse, ProcessCloseContext, ProcessCloseDecision, ProcessCloseGuard,
    ProcessInvocation, ProtectedCategory, QuarantineConfig, QuarantineLocationMode,
    QuarantineManager, QuarantineModePolicy, QuarantineMoveOptions, QuarantineMoveReport,
    QuarantinePlan, QuarantineStore, QuarantineVolumeSnapshot, RawProcessRunner, RecoveryStrategy,
    TransferPhase, VhdxLockVerifier, VolumeProbe, WindowsCloudFilterRuntime,
    WindowsKnownFolderRuntime, WindowsProcessRunner, WindowsRestartManager,
    WindowsVhdxLockVerifier, WindowsVolumeProbe, DOCKER_LOCAL_PRUNE_TIMEOUT,
    MAX_GRACEFUL_CLOSE_BATCH_TARGETS, ONEDRIVE_PENDING_ASYNC_NOTICE,
};
use core_mft::{DirectoryTree, NodeId};
use core_protocol::{
    compute_path_hash, normalize_path_for_hash, normalize_volume, require_backend_capability,
    CancelToken, HelperConnectionState, HelperStatus, VolumeDriveInfo, CAP_JUNCTION_PRIVILEGED_V1,
    CAP_WOF_COMPACT_PRIVILEGED_V1,
};
use core_rules::{
    CompiledRuleEngine, InstalledSoftwareEntity, MatchOrigin, ProjectEcosystem, RiskLevel,
    RuleAction, RuleCategory, SHARED_HARDLINK_WARNING,
};
use diskpulse_helper::list_local_volumes;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::dormant::{
    DiscoverDormantProjectsRequest, DormantActivityStatus, DormantLockCheckStatus,
};
use crate::dto::{
    decode_path_hash, encode_path_hash, find_ignored_descendants, is_path_ignored,
    match_origin_kind, CommandError, ContainerHighlightItemDto, EstimateConfidence,
    EstimatedReclaimRange, OperationProgressEventDto, ProgressThrottler, RecipeKind, RiskStateDto,
    SoftwareAttributionDto, SubtreeGovernanceSummaryDto,
};
use crate::software::{aggregate_software_usage, SoftwareAggregationRequest, SoftwareEntryRole};
use crate::state::{CachedVolumeScan, DesktopState};

/// Controlled remediation action kind surfaced inside the unified right-side Inspector Drawer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemediationActionKind {
    Quarantine,
    Command,
    Migrate,
    NativeMove,
    EnvRedirect,
}

/// Locking process entry returned by Windows Restart Manager during Step 2 Dry-run / preflight.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockingProcessDto {
    pub pid: u32,
    /// Process creation timestamp (`FILETIME` 100ns ticks) encoded as a decimal string so it never
    /// loses precision past JS `Number.MAX_SAFE_INTEGER` (Spec 05 §6.1 #7).
    pub process_start_time_100ns: String,
    pub app_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_short_name: Option<String>,
    pub app_type: String,
    pub restartable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_path: Option<String>,
    /// Authoritatively evaluated by `core_actions::ProcessCloseGuard` on the backend.
    pub can_graceful_close: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_block_reason: Option<String>,
}

impl LockingProcessDto {
    /// Converts a Restart Manager [`LockingProcess`] into a DTO enriched with live
    /// [`ProcessCloseGuard`] eligibility evaluation.
    pub fn from_process(p: LockingProcess, ctx: &ProcessCloseContext) -> Self {
        let decision = ProcessCloseGuard::evaluate_live(&p, ctx);
        let (can_graceful_close, close_block_reason) = match decision {
            ProcessCloseDecision::Allowed => (true, None),
            ProcessCloseDecision::Blocked { reason } => (false, Some(reason)),
        };
        Self {
            pid: p.pid,
            process_start_time_100ns: p.process_start_time_100ns.to_string(),
            app_name: p.app_name,
            service_short_name: p.service_short_name,
            app_type: format!("{:?}", p.app_type).to_lowercase(),
            restartable: p.restartable,
            executable_path: p.executable_path,
            can_graceful_close,
            close_block_reason,
        }
    }
}

impl From<LockingProcess> for LockingProcessDto {
    fn from(p: LockingProcess) -> Self {
        Self {
            pid: p.pid,
            process_start_time_100ns: p.process_start_time_100ns.to_string(),
            app_name: p.app_name,
            service_short_name: p.service_short_name,
            app_type: format!("{:?}", p.app_type).to_lowercase(),
            restartable: p.restartable,
            executable_path: p.executable_path,
            can_graceful_close: false,
            close_block_reason: Some("未完成安全权限校验，请手动退出该进程".to_string()),
        }
    }
}

/// Result returned by `graceful_close_locking_process` (E2.5, Spec 05 §6.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GracefulCloseResultDto {
    /// `"exited"` | `"still_running"` | `"no_closable_window"` | `"blocked"`
    pub outcome: String,
    pub pid: u32,
    pub app_name: String,
    pub message: String,
    pub remaining_locking_processes: Vec<LockingProcessDto>,
}

/// Target descriptor submitted to `graceful_close_locking_processes_batch` (E3.1, Spec 06 §2.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GracefulCloseTargetInput {
    pub pid: u32,
    /// Decimal unsigned 64-bit FILETIME creation timestamp string (never transmitted as JS number).
    pub process_start_time_100ns: String,
}

/// Per-process outcome inside [`GracefulCloseBatchResultDto`] (E3.1, Spec 06 §2.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GracefulCloseBatchItemDto {
    pub pid: u32,
    pub app_name: String,
    /// `"exited"` | `"still_running"` | `"no_closable_window"` | `"blocked"`
    pub outcome: String,
    pub message: String,
}

/// Result returned by `graceful_close_locking_processes_batch` (E3.1, Spec 06 §2.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GracefulCloseBatchResultDto {
    pub exited_count: usize,
    pub still_running_count: usize,
    pub no_window_count: usize,
    pub blocked_count: usize,
    pub results: Vec<GracefulCloseBatchItemDto>,
    pub remaining_locking_processes: Vec<LockingProcessDto>,
    pub summary: String,
}

/// Candidate non-source drive offered in Step 2 target pickers (Junction / WSL move / Env redirect).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetDriveOptionDto {
    pub volume: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub free_bytes: u64,
    pub total_capacity: u64,
    pub is_ntfs: bool,
}

/// Single controlled action option presented in Step 2 of the Inspector Drawer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationActionOptionDto {
    pub action_id: String,
    pub kind: RemediationActionKind,
    pub label: String,
    pub requires_elevation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_id: Option<String>,
    #[serde(default)]
    pub template_params: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guide: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_target_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_var: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_subdir: Option<String>,
}

/// Companion "prevent recurrence" environment-variable redirect toggle surfaced in Step 3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompanionEnvRedirectDto {
    pub env_var: String,
    pub label: String,
    pub default_target_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_value: Option<String>,
    pub already_redirected: bool,
}

/// Suitability tier of NTFS Junction migration for an inspected target (read-only advisory).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JunctionSuitabilityDto {
    /// Generally safe fallback after closing the target app.
    Recommended,
    /// Requires caution (e.g., program install body / auto-updater / unknown data).
    Caution,
    /// Blocked by engine guardrails or unsafe due to sandbox / cloud sync / strong binding.
    Forbidden,
}

/// High-level relocation scenario used to render transparent Step 1 advice without deciding for the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationAdvisoryScenarioDto {
    RuleMigrate,
    InstallBody,
    AttributedSoftwareData,
    StoreAppProtected,
    CloudSyncProtected,
    WslProtected,
    UnknownData,
}

/// Transparent, read-only relocation advisory card surfaced in Inspector Drawer Step 1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationAdvisoryDto {
    pub scenario: MigrationAdvisoryScenarioDto,
    pub headline: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_setting_tip: Option<String>,
    pub junction_suitability: JunctionSuitabilityDto,
    pub junction_tip: String,
}

/// Full Step 1–3 context payload returned by `inspect_remediation_target`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationInspectionDto {
    pub volume: String,
    pub path_hash: String,
    pub name: String,
    pub full_path: String,
    pub is_dir: bool,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_bytes: Option<i64>,
    pub risk_state: RiskStateDto,
    pub identity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<RuleCategory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributed_software: Option<SoftwareAttributionDto>,
    #[serde(default)]
    pub is_container: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtree_summary: Option<SubtreeGovernanceSummaryDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub container_highlights: Vec<ContainerHighlightItemDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    pub explain_summary: String,
    pub explain_impact: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration_advisory: Option<MigrationAdvisoryDto>,
    pub is_protected_delete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delete_block_reason: Option<String>,
    pub is_protected_junction: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub junction_block_reason: Option<String>,
    pub is_reparse_point: bool,
    pub is_cloud_placeholder: bool,
    pub actions: Vec<RemediationActionOptionDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub companion_env_redirect: Option<CompanionEnvRedirectDto>,
    pub available_target_drives: Vec<TargetDriveOptionDto>,
    pub default_quarantine_policy: QuarantineModePolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_candidates: Option<DriverStoreDiscoveryReport>,
}

/// Optional companion environment redirect configuration sent alongside a Step 3 execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompanionEnvRedirectInput {
    pub env_var: String,
    pub target_path: String,
}

/// Secondary confirmation key required by backend before executing `DISM /ResetBase` (P1-4).
pub const CONFIRM_DISM_RESET_BASE: &str = "confirm_dism_reset_base";

/// Request payload for `preview_remediation_action` (Step 2 Dry-run) and `execute_remediation_action` (Step 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationActionRequest {
    pub volume: String,
    pub full_path: String,
    pub action_kind: RemediationActionKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_id: Option<String>,
    #[serde(default)]
    pub template_params: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guide: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_var: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_migration_mode: Option<EnvMigrationMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clean_mode: Option<BatchCleanMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_policy: Option<QuarantineModePolicy>,
    #[serde(default)]
    pub apply_companion_env_redirect: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub companion_env_redirect: Option<CompanionEnvRedirectInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_dism_reset_base: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepted_confirmation_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
}

/// Transparent Step 2 Dry-run preview plan returned by `preview_remediation_action`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionDryRunPlanDto {
    pub can_execute: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<String>,
    pub action_kind: RemediationActionKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clean_mode: Option<BatchCleanMode>,
    pub requires_elevation: bool,
    pub locking_processes: Vec<LockingProcessDto>,
    pub preview_commands: Vec<String>,
    pub reversibility: String,
    pub honest_space_label: String,
    pub immediate_reclaim_bytes: u64,
    pub staged_pending_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_location_mode: Option<QuarantineLocationMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_destination: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_days: Option<u64>,
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub companion_env_preview: Option<String>,
}

/// Single step trace line displayed in Step 3 execution log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionStepLogDto {
    pub label: String,
    pub status: String, // "ok" | "warn" | "failed"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Default TTL for an in-memory [`ActionPlan`] preview (15 minutes; Spec 08 §3.1).
pub const DEFAULT_ACTION_PLAN_TTL_MS: i64 = 15 * 60 * 1000;

/// Maximum number of cached [`ActionPlan`] entries retained in `DesktopState` memory.
const MAX_CACHED_ACTION_PLANS: usize = 128;

/// Canonical step ID for the mandatory post-execution settlement & audit step.
pub const PLAN_SETTLE_STEP_ID: &str = "settle-and-audit";

/// Confirmation key required when executing a `SoftwareSafeCache` plan in `direct_delete` mode.
pub const CONFIRM_DIRECT_DELETE_SAFE_CACHE: &str = "confirm_direct_delete_safe_cache";

/// Reversibility tier of a remediation [`ActionPlan`] (Spec 08 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanReversibility {
    Reversible,
    PartiallyReversible,
    Irreversible,
}

/// Lifecycle state stored inside `DesktopState.action_plans` (Spec 08 §3.1 & §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanLifecycleState {
    Previewed,
    Executing,
    Terminal,
}

/// Explicit user confirmation gate declared on an [`ActionPlan`] (Spec 08 §3.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanConfirmation {
    pub key: String,
    pub label: String,
    pub required_by_step_ids: Vec<String>,
}

/// Typed step kind supported by the minimal sequential [`ActionPlan`] contract
/// (Spec 08 §3.1, extended in Spec 09 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanStepKind {
    QuarantineTarget,
    DirectDeleteTarget,
    CommandTemplate,
    StopWsl,
    VerifyLockFree,
    WofCompress,
    WofDecompress,
    HealthCheck,
    SettleAndAudit,
    /// Official OneDrive cloud placeholder dehydration via Windows CFAPI (E5.2a).
    DehydrateCloudFiles,
    /// Windows Known Folder redirection via `IKnownFolderManager::Redirect` (E5.2b).
    RedirectKnownFolder,
    /// Structured tool configuration file / environment variable patching (E5.3a).
    PatchToolConfig,
    /// SHA-256 verified cross-volume data migration (E5.2b/E5.3a).
    MigrateDataVerified,
    /// WeChat / QQ cold media cross-drive archiving step (E5.4a).
    ArchiveColdMedia,
    /// Whitelisted elevated NTFS Junction migration via `ExecuteJunctionAction` (E5.1b).
    PrivilegedJunctionMigrate,
    /// MSIX / Store package volume move via `PackageManager.MovePackageToVolumeAsync` (E5.5b).
    MoveMsixPackage,
    /// Post-uninstall session verification and quarantine-only leftover reclamation (E6.1a/E6.2b).
    ReclaimUninstallResidue,
    /// Verified primary-retention check and non-primary duplicate quarantine (E6.1a/E6.3b).
    QuarantineDuplicatesVerified,
}

/// Single step in an [`ActionPlan`] preview (Spec 08 §3.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanStep {
    pub step_id: String,
    pub label: String,
    pub kind: PlanStepKind,
    pub required: bool,
    pub default_enabled: bool,
    pub critical: bool,
    pub depends_on: Vec<String>,
    pub reversible: bool,
    pub requires_elevation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_key: Option<String>,
    #[serde(default)]
    pub params_preview: BTreeMap<String, String>,
}

/// Immutable, backend-cached remediation plan returned by `preview_software_plan` (Spec 08 §3.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionPlan {
    pub plan_id: String,
    pub recipe_kind: RecipeKind,
    pub volume: String,
    pub scan_generation: u64,
    pub title: String,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    pub requires_elevation: bool,
    pub reversibility: PlanReversibility,
    pub interrupted_entities: Vec<String>,
    pub warnings: Vec<String>,
    pub confirmations: Vec<PlanConfirmation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_reclaim: Option<EstimatedReclaimRange>,
    pub steps: Vec<PlanStep>,
    pub plan_fingerprint: String,
}

/// Nullable, source-attributed space delta measurement (Spec 08 §3.3).
///
/// `bytes: None` means unmeasurable and must NEVER be misreported as `0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeasuredDelta {
    pub bytes: Option<i64>,
    pub source: String,
    pub confidence: EstimateConfidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Strongly attributed space delta separating target-level physical change, observational volume
/// free-space change, cross-volume movement, same-volume staging, async reclaim, and internal
/// tool-reported reclaim (Spec 08 §1.2 & §3.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributedSpaceDelta {
    pub target_physical_delta: MeasuredDelta,
    pub source_volume_free_delta: MeasuredDelta,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dest_volume_free_delta: Option<MeasuredDelta>,
    pub cross_volume_moved_bytes: u64,
    pub same_volume_staged_bytes: u64,
    pub pending_async_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_reclaimed_bytes: Option<u64>,
}

/// Execution status of a single step inside [`PlanReceipt`] (Spec 08 §3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    Succeeded,
    Failed,
    Skipped,
    Cancelled,
    Partial,
}

/// Per-step execution receipt inside [`PlanReceipt`] (Spec 08 §3.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepReceipt {
    pub step_id: String,
    pub status: StepStatus,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Aggregate execution status of a [`PlanReceipt`] (Spec 08 §3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanOverallStatus {
    Succeeded,
    Partial,
    Failed,
    Cancelled,
}

/// Strongly attributed execution receipt returned by `execute_software_plan` (Spec 08 §3.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanReceipt {
    pub plan_id: String,
    pub recipe_kind: RecipeKind,
    pub overall_status: PlanOverallStatus,
    pub steps: Vec<StepReceipt>,
    pub space_delta: AttributedSpaceDelta,
}

/// Request payload for `preview_software_plan` (Spec 08 §7.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviewSoftwarePlanRequest {
    pub recipe_kind: RecipeKind,
    pub volume: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clean_mode: Option<BatchCleanMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_policy: Option<QuarantineModePolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_path: Option<String>,
    #[serde(default)]
    pub options: BTreeMap<String, serde_json::Value>,
}

/// Request payload for `execute_software_plan` (Spec 08 §3.2 & §7.1).
///
/// The frontend never supplies executable step definitions or paths; the backend executes strictly
/// from the cached [`ActionPlan`] and recomputes the dependency/confirmation closure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecuteSoftwarePlanRequest {
    pub plan_id: String,
    #[serde(default)]
    pub selected_optional_step_ids: Vec<String>,
    #[serde(default)]
    pub accepted_confirmation_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
}

/// Backend-authoritative target payload bound to a single `SoftwareSafeCache` step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct SafeCacheStepPayload {
    pub full_path: String,
    pub identity: String,
    pub children_only: bool,
    pub clean_mode: BatchCleanMode,
    pub quarantine_policy: QuarantineModePolicy,
    pub expected_bytes: u64,
}

/// Backend-authoritative target payload bound to a single `DormantProjectArtifacts` step.
///
/// Intentionally omits `clean_mode`: V1.6 dormant project artifacts are strictly quarantine-only
/// (dual-mode honest quarantine) and can NEVER be dispatched to `DirectDelete` (Spec 08 §4.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct DormantArtifactStepPayload {
    pub full_path: String,
    pub project_root_path: String,
    pub identity: String,
    pub ecosystem: ProjectEcosystem,
    pub quarantine_policy: QuarantineModePolicy,
    pub expected_bytes: u64,
    pub has_shared_hardlinks: bool,
    pub primary_shared_allocated_bytes: u64,
}

/// Backend-authoritative step execution payload (never deserialized from frontend requests).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum PlannedStepPayload {
    SafeCache(SafeCacheStepPayload),
    DormantArtifact(DormantArtifactStepPayload),
    DockerBuilderPrune(crate::docker_wsl::DockerBuilderPruneStepPayload),
    DockerImagePruneDangling(crate::docker_wsl::DockerImagePruneStepPayload),
    StopWslAndVerifyLocks(crate::docker_wsl::StopWslStepPayload),
    CompactVhdx(crate::docker_wsl::CompactVhdxStepPayload),
    DockerWslHealthCheck(crate::docker_wsl::DockerWslHealthCheckPayload),
    WofCompress(crate::wof::WofCompressStepPayload),
    WofDecompress(crate::wof::WofUndoStepPayload),
    OneDriveDehydrate(crate::onedrive::OneDriveDehydrateStepPayload),
    KnownFolderStageCopy(crate::known_folders::KnownFolderStageCopyStepPayload),
    KnownFolderCommitRedirect(crate::known_folders::KnownFolderCommitRedirectStepPayload),
    ConfigRelocate(crate::config_relocate::ConfigRelocateStepPayload),
    ImColdMediaArchive(crate::im_archive::ImArchiveStepPayload),
    VersionFamilyQuarantine(crate::version_family::VersionFamilyStepPayload),
    MsixAddPackageVolume(crate::msix::MsixAddVolumeStepPayload),
    MsixNativeMove(crate::msix::MsixNativeMoveStepPayload),
    UninstallResidueReclaim(crate::uninstall::UninstallResidueStepPayload),
    DuplicateQuarantine(crate::duplicates::DuplicateQuarantineStepPayload),
    SettleAndAudit,
    #[cfg(test)]
    Noop,
    #[cfg(test)]
    SyntheticFail {
        code: String,
        message: String,
    },
}

/// Bundled injectable runtimes for executing Docker/WSL + V1.7 (`OneDriveDehydrate` /
/// `KnownFolderRedirect` / `ConfigAwareRelocate` / `ImColdMediaArchive`) `ActionPlan` steps
/// deterministically in tests.
pub(crate) struct V17PlanRuntimes<'a, R, C, K, KL, KV, CR, IM> {
    pub docker_wsl_runtime: &'a R,
    pub cf_runtime: &'a C,
    pub kf_deps: &'a KnownFolderDeps<'a, K, KL, KV>,
    pub config_relocate_runtime: &'a CR,
    pub im_archive_runtime: &'a IM,
}

/// In-memory plan cache entry stored in [`DesktopState::action_plans`] (Spec 08 §3.2).
#[derive(Debug, Clone)]
pub(crate) struct CachedActionPlan {
    pub plan: ActionPlan,
    pub state: PlanLifecycleState,
    pub target_identity: String,
    pub payloads: BTreeMap<String, PlannedStepPayload>,
    pub clean_mode: Option<BatchCleanMode>,
    pub quarantine_policy: Option<QuarantineModePolicy>,
}

/// Result returned by `execute_remediation_action`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionExecutionResultDto {
    pub success: bool,
    pub action_kind: RemediationActionKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clean_mode: Option<BatchCleanMode>,
    pub summary: String,
    pub steps: Vec<ExecutionStepLogDto>,
    pub immediate_reclaim_bytes: u64,
    pub staged_pending_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_volume_free_delta: Option<MeasuredDelta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_location_mode: Option<QuarantineLocationMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_item_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub junction_entry_id: Option<String>,
    pub companion_env_applied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub companion_env_summary: Option<String>,
    pub warnings: Vec<String>,
    pub helper_status: HelperStatus,
}

/// Single candidate target submitted to Batch 🟢 Safe Dry-run / Execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchCleanTargetInput {
    pub path_hash: String,
    pub full_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    pub risk_state: RiskStateDto,
    #[serde(default)]
    pub allocated_bytes: u64,
}

/// Tauri event name emitted during Batch 🟢 Safe Clean execution for live progress updates.
pub const BATCH_SAFE_CLEAN_PROGRESS_EVENT: &str = "batch-safe-clean-progress";

pub use crate::dto::BatchCleanMode;

/// Live progress event streamed during `execute_batch_safe_clean`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchCleanProgressEvent {
    pub volume: String,
    pub clean_mode: BatchCleanMode,
    pub current_index: usize,
    pub total_items: usize,
    pub current_identity: String,
    pub current_path: String,
    /// `"scanning"` | `"copying"` | `"deleting"` | `"done"` | `"skipped"` | `"failed"`
    pub phase: String,
    pub current_item_files_done: u64,
    pub current_item_bytes_done: u64,
    pub completed_bytes: u64,
    pub completed_items: usize,
}

/// Request payload for `preview_batch_safe_clean` and `execute_batch_safe_clean`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchSafeCleanRequest {
    pub volume: String,
    pub items: Vec<BatchCleanTargetInput>,
    #[serde(default)]
    pub clean_mode: BatchCleanMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_policy: Option<QuarantineModePolicy>,
}

/// Per-item Dry-run status inside [`BatchSafeCleanPlanDto`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchCleanPlanItemDto {
    pub path_hash: String,
    pub full_path: String,
    pub identity: String,
    pub status: String, // "ready" | "locked" | "blocked"
    pub size_bytes: u64,
    pub immediate_reclaim_bytes: u64,
    pub staged_pending_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location_mode: Option<QuarantineLocationMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_destination: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub locking_processes: Vec<LockingProcessDto>,
    #[serde(default)]
    pub requires_elevation: bool,
    /// `true` when the target will be cleaned in root-preserving `children_only` mode (e.g. `%TEMP%`).
    #[serde(default)]
    pub children_only: bool,
    /// `true` when an otherwise eligible item was blocked solely due to `ForceCrossDrive` space budget.
    #[serde(default)]
    pub blocked_by_cross_drive_budget: bool,
}

/// Aggregated Dry-run plan returned by `preview_batch_safe_clean`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchSafeCleanPlanDto {
    pub volume: String,
    #[serde(default)]
    pub clean_mode: BatchCleanMode,
    pub quarantine_policy: QuarantineModePolicy,
    pub effective_location_mode: String, // "direct_delete" | "cross_drive" | "same_drive" | "mixed" | "none"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_root: Option<String>,
    pub retention_days: u64,
    pub total_items: usize,
    pub ready_count: usize,
    pub blocked_count: usize,
    pub total_size_bytes: u64,
    pub total_immediate_reclaim_bytes: u64,
    pub total_staged_pending_bytes: u64,
    #[serde(default)]
    pub requires_elevation: bool,
    /// Ordered snapshot of candidate quarantine volumes + same-drive root so the UI can project
    /// `direct_delete` / `quarantine` (`auto` / `force_cross_drive` / `force_same_drive`) and
    /// item removal in 0ms purely in memory without re-invoking backend preflight.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_snapshot: Option<QuarantineVolumeSnapshot>,
    pub items: Vec<BatchCleanPlanItemDto>,
}

/// Per-item execution outcome inside [`BatchSafeCleanResultDto`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchCleanItemResultDto {
    pub path_hash: String,
    pub full_path: String,
    pub identity: String,
    pub status: String, // "ok" | "blocked" | "failed"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location_mode: Option<QuarantineLocationMode>,
    pub immediate_reclaim_bytes: u64,
    pub staged_pending_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_item_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    pub locking_processes: Vec<LockingProcessDto>,
}

/// Aggregated execution report returned by `execute_batch_safe_clean`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchSafeCleanResultDto {
    pub volume: String,
    #[serde(default)]
    pub clean_mode: BatchCleanMode,
    pub succeeded_count: usize,
    pub blocked_count: usize,
    pub failed_count: usize,
    pub total_immediate_reclaim_bytes: u64,
    pub total_staged_pending_bytes: u64,
    pub items: Vec<BatchCleanItemResultDto>,
}

impl DesktopState {
    /// Builds the unified Step 1–3 inspection payload for any selected node, Home Quick Win,
    /// Top Growth entry, or System Highlight.
    pub fn inspect_remediation_target(
        &self,
        volume: &str,
        path_hash_hex: Option<&str>,
        full_path: Option<&str>,
        quarantine_policy: Option<QuarantineModePolicy>,
    ) -> Result<RemediationInspectionDto, CommandError> {
        let volumes = list_local_volumes();
        self.inspect_remediation_target_with_volumes(
            volume,
            path_hash_hex,
            full_path,
            quarantine_policy,
            &volumes,
        )
    }

    /// Deterministic inspection entry point accepting an explicit volume list (for unit tests).
    pub fn inspect_remediation_target_with_volumes(
        &self,
        volume: &str,
        path_hash_hex: Option<&str>,
        full_path: Option<&str>,
        quarantine_policy: Option<QuarantineModePolicy>,
        volumes: &[VolumeDriveInfo],
    ) -> Result<RemediationInspectionDto, CommandError> {
        let canonical_vol = normalize_volume(volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;
        let parsed_hash = match path_hash_hex.map(str::trim).filter(|s| !s.is_empty()) {
            Some(hex) => Some(
                decode_path_hash(hex).map_err(|err| CommandError::new("invalid_request", err))?,
            ),
            None => None,
        };

        let cache = self
            .cached_scans()
            .read()
            .map_err(|_| CommandError::new("internal_error", "cached_scans lock poisoned"))?;
        let cached = cache.get(&canonical_vol);

        let engine = self
            .rule_engine()
            .read()
            .map_err(|_| CommandError::new("internal_error", "rule_engine lock poisoned"))?;

        // Resolve full_path & live tree metadata from cache when available.
        let mut resolved_path = full_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.replace('/', "\\"));
        let mut resolved_name = String::new();
        let mut is_dir = true;
        let mut allocated_bytes = 0u64;
        let mut logical_bytes = 0u64;
        let mut file_count = 0u64;
        let mut dir_count = 0u64;
        let mut is_reparse_point = false;
        let mut is_cloud_placeholder = false;
        let mut matched_classification = None;
        let mut resolved_node_id: Option<NodeId> = None;

        if let Some(scan) = cached {
            if let Some(hash) = parsed_hash {
                if let Some(&node_id) = scan.dir_hash_index.get(&hash) {
                    resolved_node_id = Some(node_id);
                    if let Some(node) = scan.tree.get(node_id) {
                        let p = scan.tree.full_path(node_id);
                        resolved_path = Some(p);
                        resolved_name = node.name.clone();
                        is_dir = node.is_dir;
                        allocated_bytes = node.allocated_bytes;
                        logical_bytes = node.logical_bytes;
                        file_count = node.file_count;
                        dir_count = node.dir_count;
                        is_reparse_point = node.is_reparse_point;
                        is_cloud_placeholder = node.is_cloud_placeholder;
                    }
                    if let Some(&idx) = scan.class_by_node.get(&node_id) {
                        if let Some(cls) =
                            scan.classification.as_ref().and_then(|c| c.items.get(idx))
                        {
                            matched_classification = Some(cls.clone());
                        }
                    }
                }
            }

            if let Some(ref path_str) = resolved_path {
                let norm = normalize_path_for_hash(path_str);
                if resolved_node_id.is_none() {
                    let h = compute_path_hash(path_str);
                    if let Some(&node_id) = scan.dir_hash_index.get(&h) {
                        resolved_node_id = Some(node_id);
                        if allocated_bytes == 0 {
                            if let Some(node) = scan.tree.get(node_id) {
                                resolved_name = node.name.clone();
                                is_dir = node.is_dir;
                                allocated_bytes = node.allocated_bytes;
                                logical_bytes = node.logical_bytes;
                                file_count = node.file_count;
                                dir_count = node.dir_count;
                                is_reparse_point = node.is_reparse_point;
                                is_cloud_placeholder = node.is_cloud_placeholder;
                            }
                        }
                    } else if let (Some(parent_path), Some(file_name)) = (
                        Path::new(path_str).parent().and_then(|p| p.to_str()),
                        Path::new(path_str).file_name().and_then(|n| n.to_str()),
                    ) {
                        // Leaf files are not indexed in `dir_hash_index`; resolve via parent dir in O(siblings)
                        // so inspecting a large file from Top N carries exact allocated/logical sizes and flags.
                        let parent_hash = compute_path_hash(parent_path);
                        let parent_id_opt =
                            scan.dir_hash_index.get(&parent_hash).copied().or_else(|| {
                                let root_id = scan.tree.root_id();
                                let root_path = scan.tree.full_path(root_id);
                                (compute_path_hash(&root_path) == parent_hash).then_some(root_id)
                            });
                        if let Some(parent_id) = parent_id_opt {
                            for cid in scan.tree.children(parent_id) {
                                if let Some(node) = scan.tree.get(cid) {
                                    if node.name.eq_ignore_ascii_case(file_name) {
                                        resolved_node_id = Some(cid);
                                        resolved_name = node.name.clone();
                                        is_dir = node.is_dir;
                                        allocated_bytes = node.allocated_bytes;
                                        logical_bytes = node.logical_bytes;
                                        file_count = node.file_count;
                                        dir_count = node.dir_count;
                                        is_reparse_point = node.is_reparse_point;
                                        is_cloud_placeholder = node.is_cloud_placeholder;
                                        if let Some(&idx) = scan.class_by_node.get(&cid) {
                                            if let Some(cls) = scan
                                                .classification
                                                .as_ref()
                                                .and_then(|c| c.items.get(idx))
                                            {
                                                matched_classification = Some(cls.clone());
                                            }
                                        }
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                if matched_classification.is_none() {
                    if let Some(&idx) = scan.class_by_norm_path.get(&norm) {
                        if let Some(cls) =
                            scan.classification.as_ref().and_then(|c| c.items.get(idx))
                        {
                            matched_classification = Some(cls.clone());
                            if resolved_node_id.is_none() {
                                resolved_node_id = Some(cls.node_id);
                            }
                            if allocated_bytes == 0 {
                                allocated_bytes = cls.allocated_bytes;
                                logical_bytes = cls.allocated_bytes;
                            }
                            if let Some(node) = scan.tree.get(cls.node_id) {
                                resolved_name = node.name.clone();
                                is_dir = node.is_dir;
                                allocated_bytes = node.allocated_bytes;
                                logical_bytes = node.logical_bytes;
                                file_count = node.file_count;
                                dir_count = node.dir_count;
                                is_reparse_point = node.is_reparse_point;
                                is_cloud_placeholder = node.is_cloud_placeholder;
                            }
                        }
                    }
                }
                // Check system highlights (e.g. hiberfil.sys / ext4.vhdx / DriverStore) for exact size
                if allocated_bytes == 0 {
                    if let Some(hl) = scan
                        .summary
                        .system_highlights
                        .iter()
                        .find(|h| normalize_path_for_hash(&h.path) == norm)
                    {
                        allocated_bytes = hl.allocated_bytes;
                        logical_bytes = hl.logical_bytes;
                        resolved_name = hl.name.clone();
                        is_dir = Path::new(&hl.path).is_dir();
                    }
                }
            }
        }

        let target_path = resolved_path.ok_or_else(|| {
            CommandError::new(
                "invalid_request",
                "需要提供有效的目标 path_hash 或 full_path 才能打开处置抽屉",
            )
        })?;

        if resolved_name.is_empty() {
            resolved_name = Path::new(&target_path)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| target_path.clone());
        }

        if let Ok(meta) = std::fs::symlink_metadata(&target_path) {
            is_dir = meta.is_dir();
            if let Ok(reparse) = core_actions::is_reparse_point(Path::new(&target_path)) {
                is_reparse_point = reparse;
            }
            if allocated_bytes == 0 && meta.is_file() {
                allocated_bytes = meta.len();
                logical_bytes = meta.len();
                file_count = 1;
            }
        }

        let target_is_recycle_bin = is_volume_recycle_bin_root(&target_path);
        if target_is_recycle_bin && allocated_bytes == 0 {
            if let Some(rb) = self.query_recycle_bin(&canonical_vol) {
                allocated_bytes = rb.size_bytes;
                logical_bytes = rb.size_bytes;
                file_count = rb.item_count;
            }
        }

        let computed_hash = parsed_hash.unwrap_or_else(|| compute_path_hash(&target_path));

        // Direct rule lookup fallback (covers files, ghost System Volume Information, or unscanned paths).
        let direct_rule = if matched_classification.is_none() {
            engine.match_path(&target_path)
        } else {
            None
        };

        let guard = PathGuard::from_user_context(self.user_context());
        let (is_protected_delete, delete_block_reason, delete_block_category) =
            match guard.check_delete_violation(&target_path) {
                Ok(Some(v)) => (true, Some(v.reason), Some(v.category)),
                Ok(None) => (false, None, None),
                Err(err) => (true, Some(err.to_string()), None),
            };
        let (is_protected_junction, junction_block_reason, junction_block_category) =
            match guard.check_junction_violation(&target_path) {
                Ok(Some(v)) => (true, Some(v.reason), Some(v.category)),
                Ok(None) => (false, None, None),
                Err(err) => (true, Some(err.to_string()), None),
            };

        let container_kind = if matched_classification.is_none() && direct_rule.is_none() {
            engine
                .blacklist()
                .classify_structural_container(&target_path)
        } else {
            None
        };

        let (
            risk_state,
            is_container,
            identity,
            category,
            origin_kind,
            rule_id,
            explain_summary,
            explain_impact,
            rule_actions,
        ) = if let Some(cls) = matched_classification {
            let r_id = match &cls.origin {
                MatchOrigin::YamlRule { rule_id, .. } => Some(rule_id.clone()),
                _ => None,
            };
            (
                RiskStateDto::from(cls.risk_level),
                false,
                cls.name,
                Some(cls.category),
                Some(match_origin_kind(&cls.origin).to_string()),
                r_id,
                cls.explain.summary,
                cls.explain.impact,
                cls.actions,
            )
        } else if let Some(rm) = direct_rule {
            (
                RiskStateDto::from(rm.risk_level),
                false,
                rm.name,
                Some(rm.category),
                Some("yaml_rule".to_string()),
                Some(rm.rule_id),
                rm.explain.summary,
                rm.explain.impact,
                rm.actions,
            )
        } else if let Some(ck) = container_kind {
            (
                RiskStateDto::Unknown,
                true,
                ck.identity().to_string(),
                None,
                Some("structural_container".to_string()),
                None,
                ck.explain_summary().to_string(),
                ck.explain_impact().to_string(),
                Vec::new(),
            )
        } else if target_is_recycle_bin {
            let mut params = BTreeMap::new();
            params.insert("volume".to_string(), canonical_vol.clone());
            (
                RiskStateDto::Forbidden,
                false,
                "Windows 回收站（$Recycle.Bin）".to_string(),
                Some(RuleCategory::System),
                Some("system_recycle_bin".to_string()),
                None,
                "系统级回收站容器目录，存放各用户 SID 已软删除但尚未永久释放的磁盘文件。"
                    .to_string(),
                "严禁破坏容器目录本身或建 Junction；仅可通过系统清空回收站 API 安全释放内部文件。"
                    .to_string(),
                vec![RuleAction::Command {
                    label: "安全清空系统回收站".to_string(),
                    template_id: "empty_recycle_bin".to_string(),
                    params,
                }],
            )
        } else if is_protected_delete {
            (
                RiskStateDto::Forbidden,
                false,
                resolved_name.clone(),
                Some(RuleCategory::System),
                Some("system_blacklist".to_string()),
                None,
                "该路径位于引擎层硬编码系统核心黑名单中，严禁直接删除、隔离或创建 Junction。"
                    .to_string(),
                "系统安全护栏已强制锁定此目录，仅允许只读查看。".to_string(),
                Vec::new(),
            )
        } else if !is_dir && target_path.to_ascii_lowercase().ends_with(".vhdx") {
            (
                RiskStateDto::Command,
                false,
                "虚拟磁盘镜像（支持原生压缩）".to_string(),
                Some(RuleCategory::Dev),
                Some("large_file_vhdx".to_string()),
                None,
                "检测到大型 .vhdx 稀疏虚拟磁盘文件；可通过 Windows 原生 virtdisk.dll 回收内部删除文件留下的空洞，无需删除镜像本身。"
                    .to_string(),
                "压缩前请先关闭使用该虚拟盘的虚拟机或 WSL 实例；如不熟悉镜像来源请勿直接删除。"
                    .to_string(),
                vec![RuleAction::Command {
                    label: "原生压缩虚拟盘（virtdisk.dll）".to_string(),
                    template_id: "compact_vhdx".to_string(),
                    params: BTreeMap::new(),
                }],
            )
        } else {
            (
                RiskStateDto::Unknown,
                false,
                resolved_name.clone(),
                None,
                None,
                None,
                "尚未匹配已知离线规则，请先结合本地成分特征或脱敏 AI 诊断确认用途。".to_string(),
                "默认禁止批量直清；确认用途后可保守移入隔离区观察或无损迁至其他盘。".to_string(),
                Vec::new(),
            )
        };

        let subtree_summary = cached.and_then(|scan| {
            resolved_node_id.and_then(|nid| {
                scan.subtree_summaries
                    .get(&nid)
                    .filter(|s| !s.is_empty())
                    .cloned()
            })
        });
        let container_highlights = if is_container {
            cached
                .zip(resolved_node_id)
                .map(|(scan, nid)| {
                    collect_container_highlights(scan, nid, &target_path, &engine, 6)
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let available_target_drives = collect_target_drives(&canonical_vol, volumes);
        let preferred_target_drive = available_target_drives
            .first()
            .map(|d| d.volume.as_str())
            .unwrap_or("D:");

        let env_redirector = EnvRedirector::new_windows(guard.clone());
        let mut actions: Vec<RemediationActionOptionDto> = Vec::new();
        let mut companion_env_redirect: Option<CompanionEnvRedirectDto> = None;
        let mut driver_candidates: Option<DriverStoreDiscoveryReport> = None;
        let quarantine_needs_elevation =
            path_requires_elevation_for_mutation(Path::new(&target_path), self.user_context());

        for (idx, rule_action) in rule_actions.iter().enumerate() {
            match rule_action {
                RuleAction::Command {
                    label,
                    template_id,
                    params,
                } => {
                    let mut filled_params = params.clone();
                    prefill_command_params(
                        template_id,
                        &canonical_vol,
                        &target_path,
                        preferred_target_drive,
                        &mut filled_params,
                    );
                    if template_id == "pnputil_delete_old_drivers" {
                        let report =
                            driver_candidates.get_or_insert_with(discover_old_driver_packages);
                        if !filled_params.contains_key("oem_inf_names")
                            && !report.recommended_oem_infs.is_empty()
                        {
                            filled_params.insert(
                                "oem_inf_names".to_string(),
                                report.recommended_oem_infs.join(","),
                            );
                        }
                    }
                    let requires_elevation = template_requires_elevation(template_id);
                    actions.push(RemediationActionOptionDto {
                        action_id: format!("action-{idx}-cmd-{template_id}"),
                        kind: RemediationActionKind::Command,
                        label: label.clone(),
                        requires_elevation,
                        template_id: Some(template_id.clone()),
                        template_params: filled_params,
                        guide: None,
                        default_target_path: None,
                        env_var: None,
                        default_subdir: None,
                    });
                }
                RuleAction::Quarantine { label, .. } => {
                    if !is_protected_delete && risk_state != RiskStateDto::Forbidden {
                        actions.push(RemediationActionOptionDto {
                            action_id: format!("action-{idx}-quarantine"),
                            kind: RemediationActionKind::Quarantine,
                            label: label.clone(),
                            requires_elevation: quarantine_needs_elevation,
                            template_id: None,
                            template_params: BTreeMap::new(),
                            guide: None,
                            default_target_path: None,
                            env_var: None,
                            default_subdir: None,
                        });
                    }
                }
                RuleAction::Migrate {
                    label,
                    default_subdir,
                } => {
                    if !is_protected_junction && risk_state != RiskStateDto::Forbidden {
                        let subdir = default_subdir
                            .clone()
                            .unwrap_or_else(|| format!("AppDataLink\\{resolved_name}"));
                        let default_target =
                            resolve_target_path_hint(preferred_target_drive, &subdir);
                        actions.push(RemediationActionOptionDto {
                            action_id: format!("action-{idx}-migrate"),
                            kind: RemediationActionKind::Migrate,
                            label: label.clone(),
                            requires_elevation: quarantine_needs_elevation,
                            template_id: None,
                            template_params: BTreeMap::new(),
                            guide: None,
                            default_target_path: Some(default_target),
                            env_var: None,
                            default_subdir: Some(subdir),
                        });
                    }
                }
                RuleAction::NativeMove {
                    label,
                    guide,
                    template_id,
                } => {
                    let mut filled_params = BTreeMap::new();
                    let mut default_target = None;
                    let requires_elevation = template_id
                        .as_deref()
                        .is_some_and(template_requires_elevation);
                    if let Some(tid) = template_id.as_deref() {
                        prefill_command_params(
                            tid,
                            &canonical_vol,
                            &target_path,
                            preferred_target_drive,
                            &mut filled_params,
                        );
                        default_target = filled_params.get("target_dir").cloned();
                    }
                    actions.push(RemediationActionOptionDto {
                        action_id: format!("action-{idx}-native"),
                        kind: RemediationActionKind::NativeMove,
                        label: label.clone(),
                        requires_elevation,
                        template_id: template_id.clone(),
                        template_params: filled_params,
                        guide: guide.clone(),
                        default_target_path: default_target,
                        env_var: None,
                        default_subdir: None,
                    });
                }
                RuleAction::EnvRedirect {
                    label,
                    env_var,
                    default_subdir,
                } => {
                    let default_target =
                        resolve_target_path_hint(preferred_target_drive, default_subdir);
                    let current_value = env_redirector
                        .read_current(env_var)
                        .ok()
                        .flatten()
                        .map(|v| v.value);
                    let already_redirected = current_value.as_deref().is_some_and(|val| {
                        let norm_cur = normalize_path_for_hash(val);
                        !norm_cur.starts_with(&canonical_vol.to_ascii_lowercase())
                    });

                    if companion_env_redirect.is_none() {
                        companion_env_redirect = Some(CompanionEnvRedirectDto {
                            env_var: env_var.clone(),
                            label: label.clone(),
                            default_target_path: default_target.clone(),
                            current_value,
                            already_redirected,
                        });
                    }

                    actions.push(RemediationActionOptionDto {
                        action_id: format!("action-{idx}-env-{env_var}"),
                        kind: RemediationActionKind::EnvRedirect,
                        label: label.clone(),
                        requires_elevation: false,
                        template_id: None,
                        template_params: BTreeMap::new(),
                        guide: None,
                        default_target_path: Some(default_target),
                        env_var: Some(env_var.clone()),
                        default_subdir: Some(default_subdir.clone()),
                    });
                }
            }
        }

        let attributed_software = cached.and_then(|scan| {
            let mut cur = resolved_node_id;
            let mut guard = 0usize;
            while let Some(nid) = cur {
                guard += 1;
                if guard > 256 {
                    break;
                }
                if let Some(attr) = scan.attributions_by_node.get(&nid) {
                    return Some(SoftwareAttributionDto::from(attr));
                }
                cur = scan.tree.get(nid).and_then(|n| n.parent);
            }
            None
        });

        let matched_install_entity = cached.and_then(|scan| {
            match_installed_entity_install_dir(scan.software_index.entities(), &target_path)
        });
        let under_program_files = is_dir
            && !is_container
            && !is_protected_delete
            && is_strictly_under_program_files(&target_path, engine.env());
        let is_install_body = is_dir
            && !is_container
            && !is_protected_delete
            && (matched_install_entity.is_some() || under_program_files);

        // For unknown non-protected paths, offer transparent scenario-aware fallback actions without
        // making destructive decisions on the user's behalf:
        // - Install body (`Program Files` / Uninstall `InstallLocation`): put native uninstall+reinstall
        //   guidance first, keep NTFS Junction available with explicit caution, and keep conservative
        //   quarantine last.
        // - Attributed software data: put transactional NTFS Junction first, conservative quarantine second.
        // - Unattributed unknown directory: preserve conservative quarantine first, Junction second.
        if actions.is_empty()
            && risk_state == RiskStateDto::Unknown
            && !is_container
            && !is_protected_delete
        {
            let can_offer_junction =
                is_dir && !is_protected_junction && !is_reparse_point && !is_cloud_placeholder;
            let make_quarantine_opt = || RemediationActionOptionDto {
                action_id: "action-conservative-quarantine".to_string(),
                kind: RemediationActionKind::Quarantine,
                label: "保守移入隔离区观察（7 天可原位恢复）".to_string(),
                requires_elevation: quarantine_needs_elevation,
                template_id: None,
                template_params: BTreeMap::new(),
                guide: None,
                default_target_path: None,
                env_var: None,
                default_subdir: None,
            };
            let make_migrate_opt = |label: &str| {
                let subdir = format!("AppDataLink\\{resolved_name}");
                let default_target = resolve_target_path_hint(preferred_target_drive, &subdir);
                RemediationActionOptionDto {
                    action_id: "action-conservative-migrate".to_string(),
                    kind: RemediationActionKind::Migrate,
                    label: label.to_string(),
                    requires_elevation: quarantine_needs_elevation,
                    template_id: None,
                    template_params: BTreeMap::new(),
                    guide: None,
                    default_target_path: Some(default_target),
                    env_var: None,
                    default_subdir: Some(subdir),
                }
            };

            if is_install_body {
                let sw_label = matched_install_entity
                    .map(|e| e.display_name.as_str())
                    .or_else(|| {
                        attributed_software
                            .as_ref()
                            .map(|a| a.display_name.as_str())
                    })
                    .unwrap_or(resolved_name.as_str());
                actions.push(RemediationActionOptionDto {
                    action_id: "action-install-reinstall-guide".to_string(),
                    kind: RemediationActionKind::NativeMove,
                    label: "卸载后重装至其他盘（推荐）".to_string(),
                    requires_elevation: false,
                    template_id: None,
                    template_params: BTreeMap::new(),
                    guide: Some(format!(
                        "打开 Windows「设置 → 应用 → 已安装的应用」，找到并卸载「{sw_label}」，然后重新运行官方安装包并将安装路径改选至非系统盘（如 {preferred_target_drive}\\Program Files）。"
                    )),
                    default_target_path: None,
                    env_var: None,
                    default_subdir: None,
                });
                if can_offer_junction {
                    actions.push(make_migrate_opt("无损搬家到其他盘（NTFS Junction · 谨慎）"));
                }
                actions.push(make_quarantine_opt());
            } else if attributed_software.is_some() {
                if can_offer_junction {
                    actions.push(make_migrate_opt("无损搬家到其他盘（事务性 Junction）"));
                }
                actions.push(make_quarantine_opt());
            } else {
                actions.push(make_quarantine_opt());
                if can_offer_junction {
                    actions.push(make_migrate_opt("无损搬家到其他盘（事务性 Junction）"));
                }
            }
        }

        let migration_advisory = build_migration_advisory(
            risk_state,
            is_container,
            is_dir,
            is_protected_junction,
            delete_block_category.or(junction_block_category),
            rule_id.as_deref(),
            &actions,
            is_install_body,
            matched_install_entity.map(|e| e.display_name.as_str()),
            attributed_software.as_ref(),
            &resolved_name,
        );

        Ok(RemediationInspectionDto {
            volume: canonical_vol,
            path_hash: encode_path_hash(computed_hash),
            name: resolved_name,
            full_path: target_path,
            is_dir,
            allocated_bytes,
            logical_bytes,
            file_count,
            dir_count,
            delta_bytes: None,
            risk_state,
            identity,
            category,
            origin_kind,
            attributed_software,
            is_container,
            subtree_summary,
            container_highlights,
            rule_id,
            explain_summary,
            explain_impact,
            migration_advisory,
            is_protected_delete,
            delete_block_reason,
            is_protected_junction,
            junction_block_reason,
            is_reparse_point,
            is_cloud_placeholder,
            actions,
            companion_env_redirect,
            available_target_drives,
            default_quarantine_policy: quarantine_policy
                .unwrap_or_else(|| self.user_preferences_config().default_quarantine_policy),
            driver_candidates,
        })
    }

    /// Builds a standard `QuarantineConfig` with the user-writable same-drive fallback override
    /// when `<SystemDrive>:\ProgramData\DiskPulse` denies normal-privilege subdirectory creation.
    pub(crate) fn build_quarantine_config(
        &self,
        mode_policy: QuarantineModePolicy,
    ) -> QuarantineConfig {
        let default_q_cfg = QuarantineConfig::default();
        let same_drive_override =
            detect_user_writable_same_drive_override(&default_q_cfg.system_drive);
        QuarantineConfig {
            mode_policy,
            same_drive_root_override: same_drive_override,
            ..default_q_cfg
        }
    }

    /// Runs a strictly non-mutating Step 2 Dry-run preview against `core-actions` guardrails,
    /// Restart Manager lock detection, dual-mode quarantine resolution, Junction planner,
    /// `CommandTemplate` validator, and `EnvRedirector` planner.
    pub fn preview_remediation_action(
        &self,
        req: &RemediationActionRequest,
    ) -> Result<ActionDryRunPlanDto, CommandError> {
        let guard = PathGuard::from_user_context(self.user_context());
        let rm = WindowsRestartManager;
        let vol_probe = WindowsVolumeProbe;
        let policy = req.quarantine_policy.unwrap_or(QuarantineModePolicy::Auto);
        let q_cfg = self.build_quarantine_config(policy);
        let q_mgr = QuarantineManager::new(&guard, &rm, &vol_probe, q_cfg);
        let j_mgr = JunctionManager::new(&guard, &rm, &vol_probe, JunctionConfig::default());
        let cmd_exec = CommandExecutor::new_windows(guard.clone());
        let env_redir = EnvRedirector::new_windows(guard.clone());

        self.preview_remediation_action_with(req, &q_mgr, &j_mgr, &cmd_exec, &env_redir)
    }

    pub(crate) fn preview_remediation_action_with<'a, L, V, P, VH, R, S, B>(
        &self,
        req: &RemediationActionRequest,
        q_mgr: &QuarantineManager<'a, L, V>,
        j_mgr: &JunctionManager<'a, L, V>,
        cmd_exec: &CommandExecutor<P, VH, R>,
        env_redir: &EnvRedirector<S, B, L, V>,
    ) -> Result<ActionDryRunPlanDto, CommandError>
    where
        L: LockInspector,
        V: VolumeProbe,
        P: core_actions::ProcessRunner,
        VH: core_actions::VhdxCompactor,
        R: core_actions::RecycleBinCleaner,
        S: core_actions::EnvRegistryStore,
        B: core_actions::EnvChangeBroadcaster,
    {
        let canonical_vol = normalize_volume(&req.volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;
        let companion_preview = build_companion_env_preview(req, env_redir);

        let mut plan = match req.action_kind {
            RemediationActionKind::Quarantine => {
                let source = Path::new(&req.full_path);
                let children_only = self.should_use_children_only_quarantine(&req.full_path);
                let clean_mode = req.clean_mode.unwrap_or(BatchCleanMode::Quarantine);
                let policy = req.quarantine_policy.unwrap_or(QuarantineModePolicy::Auto);
                let opts = QuarantineMoveOptions {
                    children_only,
                    ..QuarantineMoveOptions::default()
                };
                let needs_elevation =
                    path_requires_elevation_for_mutation(source, self.user_context());

                if clean_mode == BatchCleanMode::DirectDelete {
                    if let Some(reason) =
                        self.verify_single_direct_delete_eligibility(&canonical_vol, &req.full_path)
                    {
                        ActionDryRunPlanDto {
                            can_execute: false,
                            blocked_code: Some("direct_delete_not_allowed".to_string()),
                            blocked_reason: Some(reason),
                            action_kind: RemediationActionKind::Quarantine,
                            clean_mode: Some(BatchCleanMode::DirectDelete),
                            requires_elevation: false,
                            locking_processes: Vec::new(),
                            preview_commands: vec![format!("DirectDelete({})", req.full_path)],
                            reversibility:
                                "安全护栏已拦截直接删除：非 🟢 可安全清理项请改用「移入隔离区」观察。"
                                    .to_string(),
                            honest_space_label: "安全护栏拦截（不支持直接删除）".to_string(),
                            immediate_reclaim_bytes: 0,
                            staged_pending_bytes: 0,
                            quarantine_location_mode: None,
                            quarantine_destination: None,
                            retention_days: None,
                            warnings: Vec::new(),
                            companion_env_preview: None,
                        }
                    } else if needs_elevation {
                        self.preview_elevated_direct_delete(&canonical_vol, source, children_only)
                    } else {
                        match q_mgr.plan_direct_delete(source, &opts) {
                            Ok(d_plan) => build_direct_delete_plan_dto_with_ctx(
                                &canonical_vol,
                                d_plan,
                                false,
                                None,
                                Some(&self.process_close_context()),
                            ),
                            Err(ref err) if is_permission_denied_action_error(err) => self
                                .preview_elevated_direct_delete(
                                    &canonical_vol,
                                    source,
                                    children_only,
                                ),
                            Err(err) => {
                                let mut p = dry_run_error_plan_with_ctx(
                                    RemediationActionKind::Quarantine,
                                    false,
                                    &err,
                                    vec![format!("DirectDelete({})", req.full_path)],
                                    "直接彻底清理预检未通过（未改动磁盘）。",
                                    Some(&self.process_close_context()),
                                );
                                p.clean_mode = Some(BatchCleanMode::DirectDelete);
                                p
                            }
                        }
                    }
                } else if needs_elevation {
                    self.preview_elevated_quarantine(
                        &canonical_vol,
                        source,
                        children_only,
                        policy,
                        q_mgr,
                    )
                } else {
                    match q_mgr.plan_quarantine(source, &opts) {
                        Ok(q_plan) => build_quarantine_plan_dto_with_ctx(
                            &canonical_vol,
                            q_plan,
                            false,
                            None,
                            Some(&self.process_close_context()),
                        ),
                        Err(ref err) if is_permission_denied_action_error(err) => self
                            .preview_elevated_quarantine(
                                &canonical_vol,
                                source,
                                children_only,
                                policy,
                                q_mgr,
                            ),
                        Err(err) => {
                            let mut p = dry_run_error_plan_with_ctx(
                                RemediationActionKind::Quarantine,
                                false,
                                &err,
                                vec![format!("Quarantine({})", req.full_path)],
                                "可从隔离区一键原位恢复（当前预检未通过）。",
                                Some(&self.process_close_context()),
                            );
                            p.clean_mode = Some(BatchCleanMode::Quarantine);
                            p
                        }
                    }
                }
            }
            RemediationActionKind::Migrate => {
                let source_needs_elevation = path_should_route_privileged_junction(
                    Path::new(&req.full_path),
                    self.user_context(),
                );
                let target_raw = req
                    .target_path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let Some(target_str) = target_raw else {
                    return Ok(ActionDryRunPlanDto {
                        can_execute: false,
                        blocked_code: Some("invalid_request".to_string()),
                        blocked_reason: Some(
                            "请填写目标盘搬家目录路径（例如 D:\\AIModels\\Ollama）。".to_string(),
                        ),
                        action_kind: RemediationActionKind::Migrate,
                        clean_mode: None,
                        requires_elevation: source_needs_elevation,
                        locking_processes: Vec::new(),
                        preview_commands: vec![format!(
                            "JunctionMigrate({} -> <待指定目标路径>)",
                            req.full_path
                        )],
                        reversibility: "写入搬家台账，随时可一键迁回原盘。".to_string(),
                        honest_space_label: "等待指定目标路径".to_string(),
                        immediate_reclaim_bytes: 0,
                        staged_pending_bytes: 0,
                        quarantine_location_mode: None,
                        quarantine_destination: None,
                        retention_days: None,
                        warnings: Vec::new(),
                        companion_env_preview: None,
                    });
                };

                let migrate_needs_elevation = source_needs_elevation
                    || path_requires_elevation_for_mutation(
                        Path::new(target_str),
                        self.user_context(),
                    );
                let opts = JunctionMigrateOptions::default();
                if migrate_needs_elevation {
                    self.preview_elevated_junction(
                        &canonical_vol,
                        Path::new(&req.full_path),
                        Path::new(target_str),
                        j_mgr,
                        &opts,
                    )
                } else {
                    match j_mgr.plan_migrate(
                        Path::new(&req.full_path),
                        Path::new(target_str),
                        &opts,
                    ) {
                        Ok(j_plan) => self.build_junction_dry_run_plan_dto(
                            &canonical_vol,
                            &req.full_path,
                            j_plan,
                            false,
                            None,
                        ),
                        Err(ref err) if is_permission_denied_action_error(err) => self
                            .preview_elevated_junction(
                                &canonical_vol,
                                Path::new(&req.full_path),
                                Path::new(target_str),
                                j_mgr,
                                &opts,
                            ),
                        Err(err) => dry_run_error_plan_with_ctx(
                            RemediationActionKind::Migrate,
                            false,
                            &err,
                            vec![format!(
                                "JunctionMigrate({} -> {target_str})",
                                req.full_path
                            )],
                            "支持中断自动回滚与一键迁回（当前预检未通过）。",
                            Some(&self.process_close_context()),
                        ),
                    }
                }
            }
            RemediationActionKind::Command => build_command_dry_run(req, &canonical_vol, cmd_exec),
            RemediationActionKind::NativeMove => {
                if req
                    .template_id
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                {
                    let mut p = build_command_dry_run(req, &canonical_vol, cmd_exec);
                    p.action_kind = RemediationActionKind::NativeMove;
                    p
                } else {
                    let guide_text = req.guide.clone().unwrap_or_else(|| {
                        "请按该软件官方设置界面完成内置数据迁移，以保证应用完整性。".to_string()
                    });
                    ActionDryRunPlanDto {
                        can_execute: false,
                        blocked_code: Some("manual_guide_only".to_string()),
                        blocked_reason: None,
                        action_kind: RemediationActionKind::NativeMove,
                        clean_mode: None,
                        requires_elevation: false,
                        locking_processes: Vec::new(),
                        preview_commands: vec![guide_text],
                        reversibility: "由目标软件官方原生迁移机制保障，无第三方 Junction 副作用。"
                            .to_string(),
                        honest_space_label: "按应用官方指引操作".to_string(),
                        immediate_reclaim_bytes: 0,
                        staged_pending_bytes: 0,
                        quarantine_location_mode: None,
                        quarantine_destination: None,
                        retention_days: None,
                        warnings: Vec::new(),
                        companion_env_preview: None,
                    }
                }
            }
            RemediationActionKind::EnvRedirect => {
                let env_var = req.env_var.as_deref().unwrap_or("").trim();
                let target_dir = req.target_path.as_deref().unwrap_or("").trim();
                let mode = req
                    .env_migration_mode
                    .unwrap_or(EnvMigrationMode::RedirectOnly);

                if env_var.is_empty() || target_dir.is_empty() {
                    ActionDryRunPlanDto {
                        can_execute: false,
                        blocked_code: Some("invalid_request".to_string()),
                        blocked_reason: Some("请提供环境变量名与目标盘目录路径。".to_string()),
                        action_kind: RemediationActionKind::EnvRedirect,
                        clean_mode: None,
                        requires_elevation: false,
                        locking_processes: Vec::new(),
                        preview_commands: Vec::new(),
                        reversibility: "随时可从注册表 HKCU\\Environment 恢复或删除该变量。"
                            .to_string(),
                        honest_space_label: "等待参数补全".to_string(),
                        immediate_reclaim_bytes: 0,
                        staged_pending_bytes: 0,
                        quarantine_location_mode: None,
                        quarantine_destination: None,
                        retention_days: None,
                        warnings: Vec::new(),
                        companion_env_preview: None,
                    }
                } else {
                    let mut env_req = EnvRedirectRequest::redirect_only(env_var, target_dir);
                    if mode != EnvMigrationMode::RedirectOnly {
                        env_req = env_req.with_migration(&req.full_path, mode);
                    }
                    match env_redir.plan(&env_req) {
                        Ok(e_plan) => {
                            let target_display = e_plan.target_dir.display().to_string();
                            let lines = match e_plan.migration_mode {
                                EnvMigrationMode::RedirectOnly => vec![
                                    format!(
                                        "1. [HKCU\\Environment] 设置 {} = {}（普通权限直接写入，免 UAC）",
                                        e_plan.env_var, target_display
                                    ),
                                    "2. [Broadcast] 发送 WM_SETTINGCHANGE(\"Environment\") 广播通知新开终端与进程".to_string(),
                                ],
                                EnvMigrationMode::CopyAndKeepSource => vec![
                                    format!(
                                        "1. [Copy] SHA-256 校验复制旧目录内容至 {}（待复制 {}，保留原目录）",
                                        target_display,
                                        format_bytes_rust(e_plan.source_bytes)
                                    ),
                                    format!(
                                        "2. [HKCU\\Environment] 设置 {} = {}（普通权限直接写入，免 UAC）",
                                        e_plan.env_var, target_display
                                    ),
                                    "3. [Broadcast] 发送 WM_SETTINGCHANGE(\"Environment\") 广播通知新开终端与进程".to_string(),
                                ],
                                EnvMigrationMode::MoveToTarget => {
                                    let src_display = e_plan
                                        .source_dir
                                        .as_deref()
                                        .map(|p| p.display().to_string())
                                        .unwrap_or_else(|| req.full_path.clone());
                                    vec![
                                        format!(
                                            "1. [Migrate] 进程占用检查 + 将旧目录内容移动（SHA-256 校验）至 {}（待迁移 {}）",
                                            target_display,
                                            format_bytes_rust(e_plan.source_bytes)
                                        ),
                                        format!(
                                            "2. [HKCU\\Environment] 设置 {} = {}（普通权限直接写入，免 UAC）",
                                            e_plan.env_var, target_display
                                        ),
                                        "3. [Broadcast] 发送 WM_SETTINGCHANGE(\"Environment\") 广播通知新开终端与进程".to_string(),
                                        format!(
                                            "4. [Cleanup] 复核 SHA-256 一致后自动删除旧目录 {}",
                                            src_display
                                        ),
                                    ]
                                }
                            };
                            let honest_space_label = match e_plan.migration_mode {
                                EnvMigrationMode::MoveToTarget => {
                                    if e_plan.expected_reclaimed_bytes > 0 {
                                        format!(
                                            "移动后实释 {} {}（自动删除旧目录）",
                                            canonical_vol,
                                            format_bytes_rust(e_plan.expected_reclaimed_bytes)
                                        )
                                    } else if e_plan.source_bytes > 0 {
                                        format!(
                                            "同盘移动并删除旧目录（{} 净释放 0 B）",
                                            canonical_vol
                                        )
                                    } else {
                                        "迁移并自动删除空旧目录".to_string()
                                    }
                                }
                                EnvMigrationMode::CopyAndKeepSource => {
                                    "校验复制至新目录并保留旧目录（本次不删旧数据）".to_string()
                                }
                                EnvMigrationMode::RedirectOnly => {
                                    "从源头拦截后续回涨（本次不删旧数据）".to_string()
                                }
                            };
                            let reversibility = match e_plan.migration_mode {
                                EnvMigrationMode::MoveToTarget => {
                                    "安全迁移保障：先完成目标复制与 SHA-256 双端校验并写入环境变量，复核无新增写入后才删除旧目录；已打开的终端需重启以继承新变量。"
                                }
                                _ => {
                                    "完全可逆：随时可恢复原环境变量值；已打开的终端需重启以继承新变量。"
                                }
                            };
                            ActionDryRunPlanDto {
                                can_execute: true,
                                blocked_code: None,
                                blocked_reason: None,
                                action_kind: RemediationActionKind::EnvRedirect,
                                clean_mode: None,
                                requires_elevation: false,
                                locking_processes: Vec::new(),
                                preview_commands: lines,
                                reversibility: reversibility.to_string(),
                                honest_space_label,
                                immediate_reclaim_bytes: e_plan.expected_reclaimed_bytes,
                                staged_pending_bytes: 0,
                                quarantine_location_mode: None,
                                quarantine_destination: Some(target_display),
                                retention_days: None,
                                warnings: Vec::new(),
                                companion_env_preview: None,
                            }
                        }
                        Err(err) => dry_run_error_plan_with_ctx(
                            RemediationActionKind::EnvRedirect,
                            false,
                            &err,
                            vec![format!("HKCU\\Environment\\{env_var} = {target_dir}")],
                            "完全可逆（当前预检未通过）。",
                            Some(&self.process_close_context()),
                        ),
                    }
                }
            }
        };

        if let Some((preview_line, warn_opt)) = companion_preview {
            plan.companion_env_preview = Some(preview_line);
            if let Some(w) = warn_opt {
                plan.warnings.push(w);
            }
        }

        Ok(plan)
    }

    /// Executes a validated Step 3 remediation action through `core-actions` (routing elevated
    /// `CommandTemplate`s through `PrivilegedBackend` Helper, keeping `HKCU\Environment` and SQLite
    /// strictly inside the normal-privilege UI process).
    pub fn execute_remediation_action(
        &self,
        req: &RemediationActionRequest,
    ) -> Result<ActionExecutionResultDto, CommandError> {
        self.execute_remediation_action_with_progress(req, |_| {})
    }

    /// Executes a validated Step 3 remediation action while streaming throttled
    /// [`OperationProgressEventDto`] frames and supporting cooperative cancellation via
    /// `req.task_id` + [`DesktopState::cancel_operation`] (Spec 05 §5).
    pub fn execute_remediation_action_with_progress<F>(
        &self,
        req: &RemediationActionRequest,
        on_progress: F,
    ) -> Result<ActionExecutionResultDto, CommandError>
    where
        F: FnMut(OperationProgressEventDto) + Send,
    {
        let guard = PathGuard::from_user_context(self.user_context());
        let rm = WindowsRestartManager;
        let vol_probe = WindowsVolumeProbe;
        let policy = req.quarantine_policy.unwrap_or(QuarantineModePolicy::Auto);
        let q_cfg = self.build_quarantine_config(policy);
        let q_mgr = QuarantineManager::new(&guard, &rm, &vol_probe, q_cfg);
        let j_mgr = JunctionManager::new(&guard, &rm, &vol_probe, JunctionConfig::default());
        let cmd_exec = CommandExecutor::new_windows(guard.clone());
        let env_redir = EnvRedirector::new_windows(guard.clone());

        self.execute_remediation_action_with_progress_and_cancel(
            req,
            &q_mgr,
            &j_mgr,
            &cmd_exec,
            &env_redir,
            on_progress,
        )
    }

    #[cfg(test)]
    pub(crate) fn execute_remediation_action_with<'a, L, V, P, VH, R, S, B>(
        &self,
        req: &RemediationActionRequest,
        q_mgr: &QuarantineManager<'a, L, V>,
        j_mgr: &JunctionManager<'a, L, V>,
        cmd_exec: &CommandExecutor<P, VH, R>,
        env_redir: &EnvRedirector<S, B, L, V>,
    ) -> Result<ActionExecutionResultDto, CommandError>
    where
        L: LockInspector,
        V: VolumeProbe,
        P: core_actions::ProcessRunner,
        VH: core_actions::VhdxCompactor,
        R: core_actions::RecycleBinCleaner,
        S: core_actions::EnvRegistryStore,
        B: core_actions::EnvChangeBroadcaster,
    {
        self.execute_remediation_action_with_progress_and_cancel(
            req,
            q_mgr,
            j_mgr,
            cmd_exec,
            env_redir,
            |_| {},
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_remediation_action_with_docker<'a, L, V, P, VH, R, S, B, DRP, DRE>(
        &self,
        req: &RemediationActionRequest,
        q_mgr: &QuarantineManager<'a, L, V>,
        j_mgr: &JunctionManager<'a, L, V>,
        cmd_exec: &CommandExecutor<P, VH, R>,
        env_redir: &EnvRedirector<S, B, L, V>,
        docker_env: &DockerEnvSnapshot,
        docker_probe_runner: &DRP,
        docker_prune_runner: &DRE,
    ) -> Result<ActionExecutionResultDto, CommandError>
    where
        L: LockInspector,
        V: VolumeProbe,
        P: core_actions::ProcessRunner,
        VH: core_actions::VhdxCompactor,
        R: core_actions::RecycleBinCleaner,
        S: core_actions::EnvRegistryStore,
        B: core_actions::EnvChangeBroadcaster,
        DRP: RawProcessRunner,
        DRE: RawProcessRunner,
    {
        self.execute_remediation_action_inner(
            req,
            q_mgr,
            j_mgr,
            cmd_exec,
            env_redir,
            docker_env,
            docker_probe_runner,
            docker_prune_runner,
            |_| {},
        )
    }

    pub(crate) fn execute_remediation_action_with_progress_and_cancel<'a, L, V, P, VH, R, S, B, F>(
        &self,
        req: &RemediationActionRequest,
        q_mgr: &QuarantineManager<'a, L, V>,
        j_mgr: &JunctionManager<'a, L, V>,
        cmd_exec: &CommandExecutor<P, VH, R>,
        env_redir: &EnvRedirector<S, B, L, V>,
        on_progress: F,
    ) -> Result<ActionExecutionResultDto, CommandError>
    where
        L: LockInspector,
        V: VolumeProbe,
        P: core_actions::ProcessRunner,
        VH: core_actions::VhdxCompactor,
        R: core_actions::RecycleBinCleaner,
        S: core_actions::EnvRegistryStore,
        B: core_actions::EnvChangeBroadcaster,
        F: FnMut(OperationProgressEventDto) + Send,
    {
        let docker_env = DockerEnvSnapshot::from_process_env();
        let docker_probe_runner = BoundedRawWindowsRunner::default();
        let docker_prune_runner = BoundedRawWindowsRunner(DOCKER_LOCAL_PRUNE_TIMEOUT);
        self.execute_remediation_action_inner(
            req,
            q_mgr,
            j_mgr,
            cmd_exec,
            env_redir,
            &docker_env,
            &docker_probe_runner,
            &docker_prune_runner,
            on_progress,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_remediation_action_inner<'a, L, V, P, VH, R, S, B, DRP, DRE, F>(
        &self,
        req: &RemediationActionRequest,
        q_mgr: &QuarantineManager<'a, L, V>,
        j_mgr: &JunctionManager<'a, L, V>,
        cmd_exec: &CommandExecutor<P, VH, R>,
        env_redir: &EnvRedirector<S, B, L, V>,
        docker_env: &DockerEnvSnapshot,
        docker_probe_runner: &DRP,
        docker_prune_runner: &DRE,
        on_progress: F,
    ) -> Result<ActionExecutionResultDto, CommandError>
    where
        L: LockInspector,
        V: VolumeProbe,
        P: core_actions::ProcessRunner,
        VH: core_actions::VhdxCompactor,
        R: core_actions::RecycleBinCleaner,
        S: core_actions::EnvRegistryStore,
        B: core_actions::EnvChangeBroadcaster,
        DRP: RawProcessRunner,
        DRE: RawProcessRunner,
        F: FnMut(OperationProgressEventDto) + Send,
    {
        let canonical_vol = normalize_volume(&req.volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;
        let (resolved_task_id, cancel, _task_guard) =
            self.register_active_task(req.task_id.as_deref(), "action")?;

        let operation_kind: &'static str = match req.action_kind {
            RemediationActionKind::Migrate => "junction_migrate",
            RemediationActionKind::Quarantine => {
                if req.clean_mode.unwrap_or(BatchCleanMode::Quarantine)
                    == BatchCleanMode::DirectDelete
                {
                    "direct_delete"
                } else {
                    "quarantine_move"
                }
            }
            RemediationActionKind::Command | RemediationActionKind::NativeMove => {
                if req.template_id.as_deref() == Some("compact_vhdx") {
                    "compact_vhdx"
                } else {
                    "command_exec"
                }
            }
            RemediationActionKind::EnvRedirect => "command_exec",
        };
        let target_label = Path::new(&req.full_path)
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(&req.full_path)
            .to_string();

        let progress_sink = std::sync::Mutex::new((ProgressThrottler::new(), on_progress));
        let emit_progress = |ap: ActionProgress| {
            if let Ok(mut guard) = progress_sink.lock() {
                let (throttler, cb) = &mut *guard;
                let dto = OperationProgressEventDto {
                    task_id: resolved_task_id.clone(),
                    operation_kind: operation_kind.to_string(),
                    target_label: target_label.clone(),
                    phase: ap.phase,
                    phase_label: ap.phase_label,
                    files_done: ap.files_done,
                    files_total: ap.files_total,
                    bytes_done: ap.bytes_done,
                    bytes_total: ap.bytes_total,
                    percent: ap.percent,
                    cancellable: ap.cancellable,
                    current_item: ap.current_item,
                    elapsed_ms: throttler.elapsed_ms(),
                };
                throttler.emit_if_allowed(dto, cb);
            }
        };

        let _write_guard = self
            .action_write_lock()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "action_write_lock poisoned"))?;

        let outcome: Result<ActionExecutionResultDto, CommandError> = (|| {
            if cancel.is_cancelled() {
                return Err(CommandError::new(
                    "operation_cancelled",
                    "操作在开始执行前已安全取消",
                ));
            }

            let mut result = match req.action_kind {
                RemediationActionKind::Quarantine => {
                    let mut q_store = QuarantineStore::open_in_data_dir(self.data_dir())
                        .map_err(map_action_err)?;
                    let source = Path::new(&req.full_path);
                    let children_only = self.should_use_children_only_quarantine(&req.full_path);
                    let clean_mode = req.clean_mode.unwrap_or(BatchCleanMode::Quarantine);
                    let policy = req.quarantine_policy.unwrap_or(QuarantineModePolicy::Auto);
                    let needs_elevation =
                        path_requires_elevation_for_mutation(source, self.user_context());

                    if clean_mode == BatchCleanMode::DirectDelete {
                        if let Some(reason) = self
                            .verify_single_direct_delete_eligibility(&canonical_vol, &req.full_path)
                        {
                            return Err(CommandError::new("direct_delete_not_allowed", reason));
                        }
                        let (report, used_elevation) = if needs_elevation {
                            if cancel.is_cancelled() {
                                return Err(CommandError::new(
                                    "operation_cancelled",
                                    "清理操作已安全取消",
                                ));
                            }
                            emit_progress(ActionProgress {
                                phase: "deleting".to_string(),
                                phase_label: "正在通过特权助手执行直接清理".to_string(),
                                files_done: 0,
                                files_total: None,
                                bytes_done: 0,
                                bytes_total: None,
                                percent: None,
                                cancellable: false,
                                current_item: Some(req.full_path.clone()),
                            });
                            let rep = self.execute_direct_delete_via_helper(
                                &mut q_store,
                                source,
                                children_only,
                            )?;
                            (rep, true)
                        } else {
                            match q_mgr.direct_delete_with_action_progress_and_cancel(
                                &mut q_store,
                                source,
                                &QuarantineMoveOptions {
                                    children_only,
                                    ..QuarantineMoveOptions::default()
                                },
                                Some(&cancel),
                                emit_progress,
                            ) {
                                Ok(rep) => (rep, false),
                                Err(ref err) if is_permission_denied_action_error(err) => {
                                    if cancel.is_cancelled() {
                                        return Err(CommandError::new(
                                            "operation_cancelled",
                                            "清理操作已安全取消",
                                        ));
                                    }
                                    emit_progress(ActionProgress {
                                        phase: "deleting".to_string(),
                                        phase_label: "正在通过特权助手执行直接清理".to_string(),
                                        files_done: 0,
                                        files_total: None,
                                        bytes_done: 0,
                                        bytes_total: None,
                                        percent: None,
                                        cancellable: false,
                                        current_item: Some(req.full_path.clone()),
                                    });
                                    let rep = self.execute_direct_delete_via_helper(
                                        &mut q_store,
                                        source,
                                        children_only,
                                    )?;
                                    (rep, true)
                                }
                                Err(err) => return Err(map_action_err(err)),
                            }
                        };

                        let root_kept_note = if report.children_only {
                            "；源目录本体已保留"
                        } else {
                            ""
                        };
                        let elev_prefix = if used_elevation { "[UAC Helper] " } else { "" };
                        let summary = if report.partial_failure {
                            format!(
                                "部分缓存已清理，{} 已实释 {}，但仍有 {} 个文件（{}）被占用滞留（未完全清空）",
                                canonical_vol,
                                format_bytes_rust(report.reclaimed_bytes),
                                report.remaining_files,
                                format_bytes_rust(report.remaining_bytes)
                            )
                        } else {
                            format!(
                                "已直接彻底清理，{} 立即实释 {}（未进隔离区{root_kept_note}）",
                                canonical_vol,
                                format_bytes_rust(report.reclaimed_bytes)
                            )
                        };
                        let delete_step_label = if report.partial_failure {
                            format!(
                                "2/3 [Direct Delete] {elev_prefix}部分清理 {}，仍有 {} 个文件被进程占用未删除",
                                report.orig_path, report.remaining_files
                            )
                        } else {
                            format!(
                                "2/3 [Direct Delete] {elev_prefix}已彻底删除 {}（跳过隔离区立即实释）",
                                report.orig_path
                            )
                        };
                        let delete_step_detail = if report.partial_failure {
                            Some(format!(
                                "已清理 {} 文件；残余 {} 文件（{}）滞留在 {}",
                                report.file_count,
                                report.remaining_files,
                                format_bytes_rust(report.remaining_bytes),
                                report.leftover_path.as_deref().unwrap_or("(暂存目录)")
                            ))
                        } else {
                            Some(format!(
                                "{} 文件 / {} 目录",
                                report.file_count, report.dir_count
                            ))
                        };
                        ActionExecutionResultDto {
                            success: !report.partial_failure,
                            action_kind: RemediationActionKind::Quarantine,
                            clean_mode: Some(BatchCleanMode::DirectDelete),
                            summary,
                            steps: vec![
                                ExecutionStepLogDto {
                                    label: format!(
                                        "1/3 [Preflight] {elev_prefix}黑名单、🟢 可直清校验与 RestartManager 占用检查通过"
                                    ),
                                    status: "ok".to_string(),
                                    detail: None,
                                },
                                ExecutionStepLogDto {
                                    label: delete_step_label,
                                    status: if report.partial_failure { "warn" } else { "ok" }
                                        .to_string(),
                                    detail: delete_step_detail,
                                },
                                ExecutionStepLogDto {
                                    label: format!(
                                        "3/3 [Audit] 已写入不可变 audit_logs (#{})",
                                        report.audit_log_id
                                    ),
                                    status: "ok".to_string(),
                                    detail: None,
                                },
                            ],
                            immediate_reclaim_bytes: report.reclaimed_bytes,
                            staged_pending_bytes: 0,
                            observed_volume_free_delta: None,
                            quarantine_location_mode: None,
                            quarantine_item_id: None,
                            junction_entry_id: None,
                            companion_env_applied: false,
                            companion_env_summary: None,
                            warnings: report.warnings,
                            helper_status: self.get_helper_status(),
                        }
                    } else {
                        let q_suppress_prefixes =
                            collect_quarantine_suppression_prefixes(q_mgr, &canonical_vol);
                        let _self_suppress = self.begin_self_mutation_suppression(
                            crate::usn_advisor::SelfMutationKind::QuarantineWrite,
                            &q_suppress_prefixes,
                        );
                        let (report, used_elevation) = if needs_elevation {
                            if cancel.is_cancelled() {
                                return Err(CommandError::new(
                                    "operation_cancelled",
                                    "隔离操作已安全取消",
                                ));
                            }
                            emit_progress(ActionProgress {
                                phase: "copying".to_string(),
                                phase_label: "正在通过特权助手移入隔离区".to_string(),
                                files_done: 0,
                                files_total: None,
                                bytes_done: 0,
                                bytes_total: None,
                                percent: None,
                                cancellable: false,
                                current_item: Some(req.full_path.clone()),
                            });
                            let rep = self.execute_quarantine_via_helper(
                                &mut q_store,
                                source,
                                children_only,
                                policy,
                            )?;
                            (rep, true)
                        } else {
                            match q_mgr.quarantine_with_action_progress_and_cancel(
                                &mut q_store,
                                source,
                                &QuarantineMoveOptions {
                                    children_only,
                                    ..QuarantineMoveOptions::default()
                                },
                                Some(&cancel),
                                emit_progress,
                            ) {
                                Ok(rep) => (rep, false),
                                Err(ref err) if is_permission_denied_action_error(err) => {
                                    if cancel.is_cancelled() {
                                        return Err(CommandError::new(
                                            "operation_cancelled",
                                            "隔离操作已安全取消",
                                        ));
                                    }
                                    emit_progress(ActionProgress {
                                        phase: "copying".to_string(),
                                        phase_label: "正在通过特权助手移入隔离区".to_string(),
                                        files_done: 0,
                                        files_total: None,
                                        bytes_done: 0,
                                        bytes_total: None,
                                        percent: None,
                                        cancellable: false,
                                        current_item: Some(req.full_path.clone()),
                                    });
                                    let rep = self.execute_quarantine_via_helper(
                                        &mut q_store,
                                        source,
                                        children_only,
                                        policy,
                                    )?;
                                    (rep, true)
                                }
                                Err(err) => return Err(map_action_err(err)),
                            }
                        };

                        self.record_completed_self_mutation(
                            crate::usn_advisor::SelfMutationKind::QuarantineWrite,
                            &[report.item.staged_path.as_str()],
                        );

                        let is_cross =
                            report.destination.location_mode == QuarantineLocationMode::CrossDrive;
                        let root_kept_note = if report.children_only {
                            "；源目录本体已保留"
                        } else {
                            ""
                        };
                        let elev_prefix = if used_elevation { "[UAC Helper] " } else { "" };
                        let summary = if is_cross {
                            format!(
                                "已跨盘移入隔离区，{} 立即实释 {}（7 天可原位恢复{root_kept_note}）",
                                canonical_vol,
                                format_bytes_rust(report.immediate_reclaim_bytes)
                            )
                        } else {
                            format!(
                                "已原子暂存至同盘隔离区（{} 待清空释放，当前 {} 实释 0 B{root_kept_note}）",
                                format_bytes_rust(report.staged_pending_bytes),
                                canonical_vol
                            )
                        };
                        ActionExecutionResultDto {
                            success: true,
                            action_kind: RemediationActionKind::Quarantine,
                            clean_mode: Some(BatchCleanMode::Quarantine),
                            summary,
                            steps: vec![
                                ExecutionStepLogDto {
                                    label: format!(
                                        "1/3 [Preflight] {elev_prefix}黑名单与 RestartManager 占用检查通过"
                                    ),
                                    status: "ok".to_string(),
                                    detail: None,
                                },
                                ExecutionStepLogDto {
                                    label: if is_cross {
                                        format!(
                                            "2/3 [Cross-Drive] {elev_prefix}已复制校验至 {} 并移除原件",
                                            report.item.staged_path
                                        )
                                    } else {
                                        format!(
                                            "2/3 [Same-Drive] {elev_prefix}已原子移入同盘隔离区 {}",
                                            report.item.staged_path
                                        )
                                    },
                                    status: "ok".to_string(),
                                    detail: Some(format!(
                                        "{} 文件 / {} 目录",
                                        report.file_count, report.dir_count
                                    )),
                                },
                                ExecutionStepLogDto {
                                    label: format!(
                                        "3/3 [Ledger] 已原子写入 quarantine_items ({}) 与不可变 audit_logs (#{})",
                                        report.item.id, report.audit_log_id
                                    ),
                                    status: "ok".to_string(),
                                    detail: None,
                                },
                            ],
                            immediate_reclaim_bytes: report.immediate_reclaim_bytes,
                            staged_pending_bytes: report.staged_pending_bytes,
                            observed_volume_free_delta: None,
                            quarantine_location_mode: Some(report.destination.location_mode),
                            quarantine_item_id: Some(report.item.id),
                            junction_entry_id: None,
                            companion_env_applied: false,
                            companion_env_summary: None,
                            warnings: report.warnings,
                            helper_status: self.get_helper_status(),
                        }
                    }
                }
                RemediationActionKind::Migrate => {
                    let target_str = req
                        .target_path
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            CommandError::new(
                                "invalid_request",
                                "Junction 搬家缺少目标目录 target_path",
                            )
                        })?;
                    let mut j_store =
                        JunctionStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
                    let source_path = Path::new(&req.full_path);
                    let target_path = Path::new(target_str);
                    let _self_suppress = self.begin_self_mutation_suppression(
                        crate::usn_advisor::SelfMutationKind::JunctionMigrate,
                        &[target_str, req.full_path.as_str()],
                    );
                    let migrate_needs_elevation =
                        path_should_route_privileged_junction(source_path, self.user_context())
                            || path_requires_elevation_for_mutation(
                                target_path,
                                self.user_context(),
                            );
                    let (report, used_privileged_rpc) = if migrate_needs_elevation {
                        let r = self.execute_privileged_junction_migrate(
                            source_path,
                            target_path,
                            &mut j_store,
                            &cancel,
                            &emit_progress,
                        )?;
                        (r, true)
                    } else {
                        match j_mgr.migrate_with_progress_and_cancel(
                            &mut j_store,
                            source_path,
                            target_path,
                            &JunctionMigrateOptions::default(),
                            Some(&cancel),
                            &emit_progress,
                        ) {
                            Ok(r) => (r, false),
                            Err(ref err) if is_permission_denied_action_error(err) => {
                                let r = self.execute_privileged_junction_migrate(
                                    source_path,
                                    target_path,
                                    &mut j_store,
                                    &cancel,
                                    &emit_progress,
                                )?;
                                (r, true)
                            }
                            Err(err) => return Err(map_action_err(err)),
                        }
                    };
                    let elev_tag = if used_privileged_rpc {
                        "[白名单提权] "
                    } else {
                        ""
                    };
                    ActionExecutionResultDto {
                        success: true,
                        action_kind: RemediationActionKind::Migrate,
                        clean_mode: None,
                        summary: format!(
                            "{elev_tag}目录联接搬家完成，{} 实释 {}（可随时一键迁回）",
                            canonical_vol,
                            format_bytes_rust(report.reclaimed_source_volume_bytes)
                        ),
                        steps: vec![
                            ExecutionStepLogDto {
                                label: format!(
                                    "1/5 [Preflight] {elev_tag}黑名单、空间余量 (>1.1x) 与进程占用检查通过"
                                ),
                                status: "ok".to_string(),
                                detail: None,
                            },
                            ExecutionStepLogDto {
                                label: format!(
                                    "2/5 [Copy] {elev_tag}已流式复制 {} 文件至目标位置",
                                    report.file_count
                                ),
                                status: "ok".to_string(),
                                detail: Some(report.entry.target_path.clone()),
                            },
                            ExecutionStepLogDto {
                                label: "3/5 [SHA-256] 源与目标 SHA-256 校验树 100% 一致"
                                    .to_string(),
                                status: "ok".to_string(),
                                detail: Some(format!(
                                    "root: {}…",
                                    &report.sha256_root[..16.min(report.sha256_root.len())]
                                )),
                            },
                            ExecutionStepLogDto {
                                label: format!(
                                    "4/5 [Swapped] {elev_tag}已创建原生 NTFS Junction 并完成透读校验"
                                ),
                                status: "ok".to_string(),
                                detail: None,
                            },
                            ExecutionStepLogDto {
                                label: format!(
                                    "5/5 [Active] 已清理临时备份并落盘 junction_ledger ({}) 与 audit_logs (#{})",
                                    report.entry.id, report.audit_log_id
                                ),
                                status: "ok".to_string(),
                                detail: None,
                            },
                        ],
                        immediate_reclaim_bytes: report.reclaimed_source_volume_bytes,
                        staged_pending_bytes: 0,
                        observed_volume_free_delta: None,
                        quarantine_location_mode: None,
                        quarantine_item_id: None,
                        junction_entry_id: Some(report.entry.id),
                        companion_env_applied: false,
                        companion_env_summary: None,
                        warnings: Vec::new(),
                        helper_status: self.get_helper_status(),
                    }
                }
                RemediationActionKind::Command | RemediationActionKind::NativeMove => {
                    let (template, compact_wsl_distro) =
                        build_command_template_with_wsl_distro(req, &canonical_vol)?;
                    // P1-4: Enforce explicit secondary confirmation on Rust backend before
                    // dispatching irreversible `DISM /ResetBase` (never rely solely on UI gating).
                    if matches!(
                        template,
                        CommandTemplate::DismStartComponentCleanup { reset_base: true }
                    ) && !is_dism_reset_base_confirmed(req)
                    {
                        return Err(CommandError::new(
                            "confirmation_required",
                            "启用 DISM /ResetBase 为不可逆系统级操作（执行后将永久无法卸载已安装的 Windows 更新），必须显式二次确认（confirm_dism_reset_base = true）后方可执行。",
                        ));
                    }
                    let free_bytes_before = query_volume_free_bytes(&canonical_vol);
                    let recycle_bin_bytes_before = if template.template_id() == "empty_recycle_bin"
                    {
                        self.query_recycle_bin(&canonical_vol).map(|r| r.size_bytes)
                    } else {
                        None
                    };
                    let mut audit =
                        AuditLogStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
                    let report: CommandExecutionReport = if template.requires_elevation() {
                        let lock_verifier = WindowsVhdxLockVerifier::default();
                        self.execute_elevated_command_template_with(
                            &template,
                            compact_wsl_distro.as_deref(),
                            req.full_path.trim(),
                            &cancel,
                            &mut audit,
                            &|target| run_interactive_wsl_stop(self.user_context(), target),
                            &lock_verifier,
                            &emit_progress,
                        )?
                    } else if matches!(
                        template,
                        CommandTemplate::DockerBuilderPrune { .. }
                            | CommandTemplate::DockerImagePruneDangling
                    ) {
                        // P1-1: Single-action Docker prune MUST enforce local named-pipe
                        // whitelist, daemon_id re-verification, explicit `--context <name>`,
                        // and strip `DOCKER_HOST` / `DOCKER_CONTEXT` from child processes.
                        let mut progress_cb = |ap: ActionProgress| emit_progress(ap);
                        execute_verified_local_docker_prune_with(
                            &template,
                            docker_env,
                            docker_probe_runner,
                            docker_prune_runner,
                            Some(&mut audit),
                            Some(&cancel),
                            &mut progress_cb,
                        )
                        .map_err(map_action_err)?
                    } else {
                        let mut progress_cb = |ap: ActionProgress| emit_progress(ap);
                        cmd_exec
                            .execute_with_progress_and_cancel(
                                &template,
                                Some(&mut audit),
                                Some(&cancel),
                                &mut progress_cb,
                            )
                            .map_err(map_action_err)?
                    };

                    let steps = report
                        .steps
                        .iter()
                        .map(|s| {
                            let detail = if !s.success {
                                let reason = s.stderr.trim();
                                if !reason.is_empty() {
                                    let short: String = reason.chars().take(120).collect();
                                    match s.exit_code {
                                        Some(c) => Some(format!("{short} · 0x{:08X}", c as u32)),
                                        None => Some(short),
                                    }
                                } else {
                                    s.exit_code
                                        .map(|c| format!("exit={c} (0x{:08X})", c as u32))
                                }
                            } else {
                                s.exit_code.map(|c| format!("exit={c}"))
                            };
                            ExecutionStepLogDto {
                                label: format!("{}: {}", s.step_label, s.command_preview),
                                status: if s.success {
                                    "ok".to_string()
                                } else {
                                    "warn".to_string()
                                },
                                detail,
                            }
                        })
                        .collect();

                    let free_bytes_after = query_volume_free_bytes(&canonical_vol);
                    let recycle_bin_bytes_after = if report.template_id == "empty_recycle_bin" {
                        self.query_recycle_bin(&canonical_vol).map(|r| r.size_bytes)
                    } else {
                        None
                    };
                    // Honest space attribution (Spec 08 §3.3): when an external command does not
                    // report its own target-level physical delta, never pass raw `GetDiskFreeSpaceEx`
                    // volume free-space delta off as `immediate_reclaim_bytes`; surface it strictly
                    // via `observed_volume_free_delta` as a low-confidence observational reference.
                    let (
                        effective_reclaimed_bytes,
                        summary_delta_bytes,
                        observed_volume_free_delta,
                    ) = resolve_command_reclaim_accounting(
                        &report.template_id,
                        report.reclaimed_bytes,
                        free_bytes_before,
                        free_bytes_after,
                        recycle_bin_bytes_before,
                        recycle_bin_bytes_after,
                    );
                    let summary = format_command_execution_summary(
                        &report,
                        &canonical_vol,
                        summary_delta_bytes,
                    );

                    ActionExecutionResultDto {
                        success: true,
                        action_kind: req.action_kind,
                        clean_mode: None,
                        summary,
                        steps,
                        immediate_reclaim_bytes: effective_reclaimed_bytes,
                        staged_pending_bytes: 0,
                        observed_volume_free_delta: Some(observed_volume_free_delta),
                        quarantine_location_mode: None,
                        quarantine_item_id: None,
                        junction_entry_id: None,
                        companion_env_applied: false,
                        companion_env_summary: None,
                        warnings: report.warnings,
                        helper_status: self.get_helper_status(),
                    }
                }
                RemediationActionKind::EnvRedirect => {
                    let env_var = req
                        .env_var
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            CommandError::new("invalid_request", "缺少环境变量名 env_var")
                        })?;
                    let target_dir = req
                        .target_path
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            CommandError::new("invalid_request", "缺少环境变量目标目录 target_path")
                        })?;
                    let mode = req
                        .env_migration_mode
                        .unwrap_or(EnvMigrationMode::RedirectOnly);
                    let mut env_req = EnvRedirectRequest::redirect_only(env_var, target_dir);
                    if mode != EnvMigrationMode::RedirectOnly {
                        env_req = env_req.with_migration(&req.full_path, mode);
                    }
                    emit_progress(ActionProgress {
                        phase: "preflight".to_string(),
                        phase_label: format!("正在配置环境变量 {env_var} 与数据目录"),
                        files_done: 0,
                        files_total: None,
                        bytes_done: 0,
                        bytes_total: None,
                        percent: None,
                        cancellable: false,
                        current_item: Some(target_dir.to_string()),
                    });
                    let mut audit =
                        AuditLogStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
                    let report = env_redir
                        .apply(&env_req, Some(&mut audit))
                        .map_err(map_action_err)?;
                    let mut steps = Vec::new();
                    if report.migration_mode != EnvMigrationMode::RedirectOnly {
                        steps.push(ExecutionStepLogDto {
                            label: format!(
                                "数据迁移完成：{} 文件 ({}) -> {}",
                                report.migrated_files,
                                format_bytes_rust(report.migrated_bytes),
                                report.target_dir.display()
                            ),
                            status: "ok".to_string(),
                            detail: report
                                .sha256_root
                                .as_deref()
                                .map(|r| format!("SHA-256: {}…", &r[..16.min(r.len())])),
                        });
                    }
                    steps.push(ExecutionStepLogDto {
                        label: format!(
                            "已写入 HKCU\\Environment: {} = {}",
                            report.env_var,
                            report.target_dir.display()
                        ),
                        status: "ok".to_string(),
                        detail: None,
                    });
                    steps.push(ExecutionStepLogDto {
                        label: if report.broadcast.delivered {
                            "已广播 WM_SETTINGCHANGE(\"Environment\") 通知新进程".to_string()
                        } else {
                            "环境变量已落盘（广播超时，重启终端后生效）".to_string()
                        },
                        status: if report.broadcast.delivered {
                            "ok"
                        } else {
                            "warn"
                        }
                        .to_string(),
                        detail: report.broadcast.warning,
                    });
                    if report.migration_mode == EnvMigrationMode::MoveToTarget {
                        if report.source_removed {
                            steps.push(ExecutionStepLogDto {
                                label: format!("已自动删除旧目录 {}", req.full_path),
                                status: "ok".to_string(),
                                detail: if report.reclaimed_bytes > 0 {
                                    Some(format!(
                                        "实释 {} {}",
                                        canonical_vol,
                                        format_bytes_rust(report.reclaimed_bytes)
                                    ))
                                } else {
                                    None
                                },
                            });
                        } else {
                            steps.push(ExecutionStepLogDto {
                                label: format!(
                                    "旧目录 {} 未删除（已安全保留，请查看下方提示）",
                                    req.full_path
                                ),
                                status: "warn".to_string(),
                                detail: None,
                            });
                        }
                    }

                    let summary = if report.migration_mode == EnvMigrationMode::MoveToTarget {
                        if report.source_removed {
                            if report.reclaimed_bytes > 0 {
                                format!(
                                    "已完成搬家并删除旧目录：{} = {}，实释 {}（普通权限直接生效）",
                                    report.env_var,
                                    report.target_dir.display(),
                                    format_bytes_rust(report.reclaimed_bytes)
                                )
                            } else {
                                format!(
                                    "已完成搬家并删除旧目录：{} = {}（普通权限直接生效）",
                                    report.env_var,
                                    report.target_dir.display()
                                )
                            }
                        } else {
                            format!(
                                "已配置 {} = {}（旧目录已安全保留，请查看下方提示）",
                                report.env_var,
                                report.target_dir.display()
                            )
                        }
                    } else {
                        format!(
                            "已配置 {} = {}（普通权限直接生效）",
                            report.env_var,
                            report.target_dir.display()
                        )
                    };

                    ActionExecutionResultDto {
                        success: true,
                        action_kind: RemediationActionKind::EnvRedirect,
                        clean_mode: None,
                        summary,
                        steps,
                        immediate_reclaim_bytes: report.reclaimed_bytes,
                        staged_pending_bytes: 0,
                        observed_volume_free_delta: None,
                        quarantine_location_mode: None,
                        quarantine_item_id: None,
                        junction_entry_id: None,
                        companion_env_applied: false,
                        companion_env_summary: None,
                        warnings: report.warnings,
                        helper_status: self.get_helper_status(),
                    }
                }
            };

            // Step 3 companion "prevent recurrence" HKCU\Environment redirect toggle (strictly in normal-privilege UI).
            if req.apply_companion_env_redirect
                && req.action_kind != RemediationActionKind::EnvRedirect
            {
                if let Some(comp) = &req.companion_env_redirect {
                    let comp_var = comp.env_var.trim();
                    let comp_target = comp.target_path.trim();
                    if !comp_var.is_empty() && !comp_target.is_empty() {
                        let comp_req = EnvRedirectRequest::redirect_only(comp_var, comp_target);
                        let mut audit = AuditLogStore::open_in_data_dir(self.data_dir())
                            .map_err(map_action_err)?;
                        match env_redir.apply(&comp_req, Some(&mut audit)) {
                            Ok(comp_rep) => {
                                let msg = format!(
                                    "顺手防复发已生效：{} = {}",
                                    comp_rep.env_var,
                                    comp_rep.target_dir.display()
                                );
                                result.companion_env_applied = true;
                                result.companion_env_summary = Some(msg.clone());
                                result.steps.push(ExecutionStepLogDto {
                                    label: msg,
                                    status: "ok".to_string(),
                                    detail: None,
                                });
                            }
                            Err(err) => {
                                let warn = format!(
                                    "主操作已完成，但顺手配置环境变量 {comp_var} 失败：{err}"
                                );
                                result.warnings.push(warn.clone());
                                result.steps.push(ExecutionStepLogDto {
                                    label: warn,
                                    status: "warn".to_string(),
                                    detail: None,
                                });
                            }
                        }
                    }
                }
            }

            Ok(result)
        })();

        if let Ok(ref res) = outcome {
            let mutated_disk = res.success
                && !(req.action_kind == RemediationActionKind::EnvRedirect
                    && req
                        .env_migration_mode
                        .unwrap_or(EnvMigrationMode::RedirectOnly)
                        == EnvMigrationMode::RedirectOnly);
            if mutated_disk {
                self.reconcile_cached_scan_after_mutation(
                    &canonical_vol,
                    std::slice::from_ref(&req.full_path),
                    res.immediate_reclaim_bytes,
                );
            }
        }

        match &outcome {
            Ok(res) => {
                emit_progress(ActionProgress {
                    phase: "done".to_string(),
                    phase_label: res.summary.clone(),
                    files_done: 0,
                    files_total: None,
                    bytes_done: res.immediate_reclaim_bytes,
                    bytes_total: Some(res.immediate_reclaim_bytes),
                    percent: Some(100),
                    cancellable: false,
                    current_item: None,
                });
            }
            Err(err) if err.code == "operation_cancelled" => {
                emit_progress(ActionProgress {
                    phase: "cancelled".to_string(),
                    phase_label: err.message.clone(),
                    files_done: 0,
                    files_total: None,
                    bytes_done: 0,
                    bytes_total: None,
                    percent: None,
                    cancellable: false,
                    current_item: None,
                });
            }
            Err(err) => {
                emit_progress(ActionProgress {
                    phase: "failed".to_string(),
                    phase_label: err.message.clone(),
                    files_done: 0,
                    files_total: None,
                    bytes_done: 0,
                    bytes_total: None,
                    percent: None,
                    cancellable: false,
                    current_item: None,
                });
            }
        }

        outcome
    }

    /// Runs a strictly non-mutating, ultra-fast (< 50ms) Dry-run preflight across multiple
    /// selected 🟢 `safe` items, enforcing engine-level `Safe`-only gating, path deduplication,
    /// system blacklist + root reparse-point checks, ACL elevation detection, and honest
    /// cross-drive vs same-drive space accounting using latest `$MFT` sizes + live volume space
    /// (zero recursive tree walks and zero upfront Restart Manager storms; execution uses
    /// `FastTryAndLazyDiagnose` with atomic lock probing and per-item safe skipping).
    pub fn preview_batch_safe_clean(
        &self,
        req: &BatchSafeCleanRequest,
    ) -> Result<BatchSafeCleanPlanDto, CommandError> {
        let guard = PathGuard::from_user_context(self.user_context());
        let rm = WindowsRestartManager;
        let vol_probe = WindowsVolumeProbe;
        let policy = req.quarantine_policy.unwrap_or(QuarantineModePolicy::Auto);
        let q_cfg = self.build_quarantine_config(policy);
        let q_mgr = QuarantineManager::new(&guard, &rm, &vol_probe, q_cfg);
        self.preview_batch_safe_clean_with(req, &q_mgr)
    }

    pub(crate) fn preview_batch_safe_clean_with<'a, L: LockInspector, V: VolumeProbe>(
        &self,
        req: &BatchSafeCleanRequest,
        q_mgr: &QuarantineManager<'a, L, V>,
    ) -> Result<BatchSafeCleanPlanDto, CommandError> {
        let canonical_vol = normalize_volume(&req.volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;
        let policy = req.quarantine_policy.unwrap_or(QuarantineModePolicy::Auto);
        let guard = PathGuard::from_user_context(self.user_context());
        let helper_connected = self.is_elevated_helper_connected();
        let volume_snapshot = q_mgr.list_quarantine_volume_snapshot(&canonical_vol).ok();
        let margin_percent = volume_snapshot
            .as_ref()
            .map(|s| s.free_space_margin_percent)
            .unwrap_or(core_actions::DEFAULT_FREE_SPACE_MARGIN_PERCENT);
        let same_drive_root = volume_snapshot
            .as_ref()
            .map(|s| s.same_drive_root.clone())
            .unwrap_or_else(|| format!(r"{canonical_vol}\ProgramData\DiskPulse\Quarantine"));

        let deduped = deduplicate_batch_targets(&req.items);
        let mut plan_items = Vec::with_capacity(deduped.len());
        let mut ready_count = 0usize;
        let mut blocked_count = 0usize;
        let mut total_size_bytes = 0u64;
        let mut total_immediate_reclaim_bytes = 0u64;
        let mut total_staged_pending_bytes = 0u64;
        let mut saw_cross = false;
        let mut saw_same = false;
        let mut first_root: Option<String> = None;
        let mut plan_requires_elevation = false;
        let mut reserved_cross_bytes_by_vol: std::collections::HashMap<String, u64> =
            std::collections::HashMap::new();

        for target in deduped {
            let identity = target
                .identity
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| target.full_path.clone());

            if let Some(reason) = self.verify_batch_safe_eligibility(&canonical_vol, &target) {
                blocked_count += 1;
                plan_items.push(BatchCleanPlanItemDto {
                    path_hash: target.path_hash,
                    full_path: target.full_path,
                    identity,
                    status: "blocked".to_string(),
                    size_bytes: target.allocated_bytes,
                    immediate_reclaim_bytes: 0,
                    staged_pending_bytes: 0,
                    location_mode: None,
                    staged_destination: None,
                    reason: Some(reason),
                    locking_processes: Vec::new(),
                    requires_elevation: false,
                    children_only: false,
                    blocked_by_cross_drive_budget: false,
                });
                continue;
            }

            let children_only = self.should_use_children_only_quarantine(&target.full_path);
            let source_path = Path::new(&target.full_path);
            let proactive_elev =
                path_requires_elevation_for_mutation(source_path, self.user_context());
            let mut item_elev = proactive_elev;

            // 1. Hardcoded OS blacklist & root symlink/Junction alias check (microsecond-level).
            let canonical_source =
                match guard.ensure_delete_scope_allowed_on_disk(source_path, children_only) {
                    Ok(c) => c,
                    Err(ref err) if is_permission_denied_action_error(err) => {
                        item_elev = true;
                        match guard.ensure_delete_scope_allowed(&target.full_path, children_only) {
                            Ok(c) => c,
                            Err(lex_err) => {
                                blocked_count += 1;
                                plan_items.push(BatchCleanPlanItemDto {
                                    path_hash: target.path_hash,
                                    full_path: target.full_path,
                                    identity,
                                    status: "blocked".to_string(),
                                    size_bytes: target.allocated_bytes,
                                    immediate_reclaim_bytes: 0,
                                    staged_pending_bytes: 0,
                                    location_mode: None,
                                    staged_destination: None,
                                    reason: Some(lex_err.to_string()),
                                    locking_processes: Vec::new(),
                                    requires_elevation: item_elev,
                                    children_only,
                                    blocked_by_cross_drive_budget: false,
                                });
                                continue;
                            }
                        }
                    }
                    Err(err) => {
                        blocked_count += 1;
                        plan_items.push(BatchCleanPlanItemDto {
                            path_hash: target.path_hash,
                            full_path: target.full_path,
                            identity,
                            status: "blocked".to_string(),
                            size_bytes: target.allocated_bytes,
                            immediate_reclaim_bytes: 0,
                            staged_pending_bytes: 0,
                            location_mode: None,
                            staged_destination: None,
                            reason: Some(err.to_string()),
                            locking_processes: Vec::new(),
                            requires_elevation: item_elev,
                            children_only,
                            blocked_by_cross_drive_budget: false,
                        });
                        continue;
                    }
                };

            // 2. Root-only metadata probe (no directory walk, no Restart Manager).
            let est_size = match std::fs::symlink_metadata(source_path) {
                Ok(meta) => {
                    if is_reparse_point(source_path).unwrap_or(false) {
                        blocked_count += 1;
                        plan_items.push(BatchCleanPlanItemDto {
                            path_hash: target.path_hash,
                            full_path: target.full_path,
                            identity,
                            status: "blocked".to_string(),
                            size_bytes: target.allocated_bytes,
                            immediate_reclaim_bytes: 0,
                            staged_pending_bytes: 0,
                            location_mode: None,
                            staged_destination: None,
                            reason: Some(
                                "目标为符号链接/Junction/云占位重解析点，已安全拦截".to_string(),
                            ),
                            locking_processes: Vec::new(),
                            requires_elevation: item_elev,
                            children_only,
                            blocked_by_cross_drive_budget: false,
                        });
                        continue;
                    }
                    if children_only && !meta.is_dir() {
                        blocked_count += 1;
                        plan_items.push(BatchCleanPlanItemDto {
                            path_hash: target.path_hash,
                            full_path: target.full_path,
                            identity,
                            status: "blocked".to_string(),
                            size_bytes: target.allocated_bytes,
                            immediate_reclaim_bytes: 0,
                            staged_pending_bytes: 0,
                            location_mode: None,
                            staged_destination: None,
                            reason: Some("保壳模式仅支持已存在的目录".to_string()),
                            locking_processes: Vec::new(),
                            requires_elevation: item_elev,
                            children_only,
                            blocked_by_cross_drive_budget: false,
                        });
                        continue;
                    }
                    if !meta.is_dir() && !meta.is_file() {
                        blocked_count += 1;
                        plan_items.push(BatchCleanPlanItemDto {
                            path_hash: target.path_hash,
                            full_path: target.full_path,
                            identity,
                            status: "blocked".to_string(),
                            size_bytes: target.allocated_bytes,
                            immediate_reclaim_bytes: 0,
                            staged_pending_bytes: 0,
                            location_mode: None,
                            staged_destination: None,
                            reason: Some("目标不是常规文件或目录".to_string()),
                            locking_processes: Vec::new(),
                            requires_elevation: item_elev,
                            children_only,
                            blocked_by_cross_drive_budget: false,
                        });
                        continue;
                    }
                    if meta.is_file() && target.allocated_bytes == 0 {
                        meta.len()
                    } else {
                        target.allocated_bytes
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    blocked_count += 1;
                    plan_items.push(BatchCleanPlanItemDto {
                        path_hash: target.path_hash,
                        full_path: target.full_path,
                        identity,
                        status: "blocked".to_string(),
                        size_bytes: target.allocated_bytes,
                        immediate_reclaim_bytes: 0,
                        staged_pending_bytes: 0,
                        location_mode: None,
                        staged_destination: None,
                        reason: Some("目标路径已不存在或已被清理".to_string()),
                        locking_processes: Vec::new(),
                        requires_elevation: item_elev,
                        children_only,
                        blocked_by_cross_drive_budget: false,
                    });
                    continue;
                }
                Err(err)
                    if err.kind() == std::io::ErrorKind::PermissionDenied
                        || err.raw_os_error() == Some(5) =>
                {
                    item_elev = true;
                    target.allocated_bytes
                }
                Err(err) => {
                    blocked_count += 1;
                    plan_items.push(BatchCleanPlanItemDto {
                        path_hash: target.path_hash,
                        full_path: target.full_path,
                        identity,
                        status: "blocked".to_string(),
                        size_bytes: target.allocated_bytes,
                        immediate_reclaim_bytes: 0,
                        staged_pending_bytes: 0,
                        location_mode: None,
                        staged_destination: None,
                        reason: Some(err.to_string()),
                        locking_processes: Vec::new(),
                        requires_elevation: item_elev,
                        children_only,
                        blocked_by_cross_drive_budget: false,
                    });
                    continue;
                }
            };

            if item_elev {
                plan_requires_elevation = true;
            }

            if req.clean_mode == BatchCleanMode::DirectDelete {
                ready_count += 1;
                total_size_bytes = total_size_bytes.saturating_add(est_size);
                total_immediate_reclaim_bytes =
                    total_immediate_reclaim_bytes.saturating_add(est_size);
                let note = if item_elev {
                    if helper_connected {
                        Some("将经已连接的特权 Helper 安全清理（免重复 UAC）".to_string())
                    } else {
                        Some("受系统 ACL 保护，执行时将按需通过 UAC 提权清理".to_string())
                    }
                } else if children_only {
                    Some("保壳清理子项，执行时自动跳过正被占用的活跃子项".to_string())
                } else {
                    None
                };
                plan_items.push(BatchCleanPlanItemDto {
                    path_hash: target.path_hash,
                    full_path: target.full_path,
                    identity,
                    status: "ready".to_string(),
                    size_bytes: est_size,
                    immediate_reclaim_bytes: est_size,
                    staged_pending_bytes: 0,
                    location_mode: None,
                    staged_destination: None,
                    reason: note,
                    locking_processes: Vec::new(),
                    requires_elevation: item_elev,
                    children_only,
                    blocked_by_cross_drive_budget: false,
                });
                continue;
            }

            // 3. Quarantine mode honest cross-drive vs same-drive space budgeting in memory.
            let margin = if est_size == 0 {
                0
            } else {
                u64::try_from(
                    (est_size as u128)
                        .saturating_mul(margin_percent as u128)
                        .div_ceil(100),
                )
                .unwrap_or(u64::MAX)
            };
            let needed_with_margin = est_size.saturating_add(margin);

            let (eff_mode, eff_immediate, eff_staged, eff_dest, mut budget_note) = if policy
                == QuarantineModePolicy::ForceSameDrive
            {
                (
                    QuarantineLocationMode::SameDrive,
                    0,
                    est_size,
                    same_drive_root.clone(),
                    None,
                )
            } else {
                let candidates = volume_snapshot
                    .as_ref()
                    .map(|s| s.cross_drive_candidates.as_slice())
                    .unwrap_or(&[]);
                let mut chosen_cross: Option<(String, String)> = None;
                for cand in candidates {
                    let vol_key = cand.drive.to_ascii_uppercase();
                    let already_reserved = reserved_cross_bytes_by_vol
                        .get(&vol_key)
                        .copied()
                        .unwrap_or(0);
                    let remaining = cand.available_bytes.saturating_sub(already_reserved);
                    if remaining >= needed_with_margin {
                        reserved_cross_bytes_by_vol
                            .insert(vol_key, already_reserved.saturating_add(est_size));
                        chosen_cross = Some((cand.drive.clone(), cand.quarantine_root.clone()));
                        break;
                    }
                }

                if let Some((_drive, root)) = chosen_cross {
                    (QuarantineLocationMode::CrossDrive, est_size, 0, root, None)
                } else if policy == QuarantineModePolicy::ForceCrossDrive {
                    blocked_count += 1;
                    let reason = if let Some(first) = candidates.first() {
                        format!(
                            "批量累计体积超出目标隔离盘 {} 剩余安全余量（跨盘严格模式下已阻断）",
                            first.drive
                        )
                    } else {
                        "未检测到可用的非系统固定盘用于跨盘隔离（跨盘严格模式下已阻断）".to_string()
                    };
                    plan_items.push(BatchCleanPlanItemDto {
                        path_hash: target.path_hash,
                        full_path: target.full_path,
                        identity,
                        status: "blocked".to_string(),
                        size_bytes: est_size,
                        immediate_reclaim_bytes: 0,
                        staged_pending_bytes: 0,
                        location_mode: Some(QuarantineLocationMode::CrossDrive),
                        staged_destination: candidates.first().map(|c| c.quarantine_root.clone()),
                        reason: Some(reason),
                        locking_processes: Vec::new(),
                        requires_elevation: item_elev,
                        children_only,
                        blocked_by_cross_drive_budget: true,
                    });
                    continue;
                } else {
                    let fallback_note = candidates.first().map(|first| {
                            format!(
                                "批量累计体积超出 {} 剩余安全余量，预计回退同盘暂存（需手动清空后实释）",
                                first.drive
                            )
                        });
                    (
                        QuarantineLocationMode::SameDrive,
                        0,
                        est_size,
                        same_drive_root.clone(),
                        fallback_note,
                    )
                }
            };

            // Reject overlap between source and resolved quarantine root.
            if let Ok(canon_root) = canonicalize_action_path(&eff_dest) {
                let src_low = canonical_source.to_ascii_lowercase();
                let root_low = canon_root.to_ascii_lowercase();
                let overlaps = src_low == root_low
                    || src_low.starts_with(&format!(r"{root_low}\"))
                    || root_low.starts_with(&format!(r"{src_low}\"));
                if overlaps {
                    blocked_count += 1;
                    plan_items.push(BatchCleanPlanItemDto {
                        path_hash: target.path_hash,
                        full_path: target.full_path,
                        identity,
                        status: "blocked".to_string(),
                        size_bytes: est_size,
                        immediate_reclaim_bytes: 0,
                        staged_pending_bytes: 0,
                        location_mode: None,
                        staged_destination: None,
                        reason: Some(format!("目标路径与隔离区目录 '{}' 重叠，已拦截", eff_dest)),
                        locking_processes: Vec::new(),
                        requires_elevation: item_elev,
                        children_only,
                        blocked_by_cross_drive_budget: false,
                    });
                    continue;
                }
            }

            if budget_note.is_none() && item_elev {
                budget_note = Some(if helper_connected {
                    "将经已连接的特权 Helper 安全移入隔离区（免重复 UAC）".to_string()
                } else {
                    "受系统 ACL 保护，执行时将按需通过 UAC 提权移入隔离区".to_string()
                });
            } else if budget_note.is_none() && children_only {
                budget_note = Some("保壳清理子项，执行时自动跳过正被占用的活跃子项".to_string());
            }

            ready_count += 1;
            total_size_bytes = total_size_bytes.saturating_add(est_size);
            total_immediate_reclaim_bytes =
                total_immediate_reclaim_bytes.saturating_add(eff_immediate);
            total_staged_pending_bytes = total_staged_pending_bytes.saturating_add(eff_staged);
            match eff_mode {
                QuarantineLocationMode::CrossDrive => saw_cross = true,
                QuarantineLocationMode::SameDrive => saw_same = true,
            }
            if first_root.is_none() {
                first_root = Some(eff_dest.clone());
            }
            plan_items.push(BatchCleanPlanItemDto {
                path_hash: target.path_hash,
                full_path: target.full_path,
                identity,
                status: "ready".to_string(),
                size_bytes: est_size,
                immediate_reclaim_bytes: eff_immediate,
                staged_pending_bytes: eff_staged,
                location_mode: Some(eff_mode),
                staged_destination: Some(eff_dest),
                reason: budget_note,
                locking_processes: Vec::new(),
                requires_elevation: item_elev,
                children_only,
                blocked_by_cross_drive_budget: false,
            });
        }

        let effective_location_mode = if req.clean_mode == BatchCleanMode::DirectDelete {
            if ready_count > 0 {
                "direct_delete"
            } else {
                "none"
            }
        } else {
            match (saw_cross, saw_same) {
                (true, true) => "mixed",
                (true, false) => "cross_drive",
                (false, true) => "same_drive",
                (false, false) => "none",
            }
        }
        .to_string();

        Ok(BatchSafeCleanPlanDto {
            volume: canonical_vol,
            clean_mode: req.clean_mode,
            quarantine_policy: policy,
            effective_location_mode,
            quarantine_root: first_root,
            retention_days: q_mgr.config().retention_days,
            total_items: plan_items.len(),
            ready_count,
            blocked_count,
            total_size_bytes,
            total_immediate_reclaim_bytes,
            total_staged_pending_bytes,
            requires_elevation: plan_requires_elevation,
            volume_snapshot,
            items: plan_items,
        })
    }

    /// Executes Batch 🟢 Safe Clean according to `req.clean_mode` (`DirectDelete` by default for
    /// instant space reclamation on verified rebuildable caches, or `Quarantine` for 7-day
    /// reversible staging), with immutable `audit_logs` persistence.
    pub fn execute_batch_safe_clean(
        &self,
        req: &BatchSafeCleanRequest,
    ) -> Result<BatchSafeCleanResultDto, CommandError> {
        self.execute_batch_safe_clean_with_progress(req, |_| {})
    }

    /// Executes Batch 🟢 Safe Clean while streaming live per-item and per-file progress snapshots
    /// to `on_progress`.
    pub fn execute_batch_safe_clean_with_progress<F>(
        &self,
        req: &BatchSafeCleanRequest,
        on_progress: F,
    ) -> Result<BatchSafeCleanResultDto, CommandError>
    where
        F: Fn(BatchCleanProgressEvent) + Sync,
    {
        let guard = PathGuard::from_user_context(self.user_context());
        let rm = WindowsRestartManager;
        let vol_probe = WindowsVolumeProbe;
        let policy = req.quarantine_policy.unwrap_or(QuarantineModePolicy::Auto);
        let q_cfg = self.build_quarantine_config(policy);
        let q_mgr = QuarantineManager::new(&guard, &rm, &vol_probe, q_cfg);
        self.execute_batch_safe_clean_with_inner(req, &q_mgr, &on_progress)
    }

    #[cfg(test)]
    pub(crate) fn execute_batch_safe_clean_with<'a, L: LockInspector, V: VolumeProbe>(
        &self,
        req: &BatchSafeCleanRequest,
        q_mgr: &QuarantineManager<'a, L, V>,
    ) -> Result<BatchSafeCleanResultDto, CommandError> {
        self.execute_batch_safe_clean_with_inner(req, q_mgr, &|_| {})
    }

    pub(crate) fn execute_batch_safe_clean_with_inner<
        'a,
        L: LockInspector,
        V: VolumeProbe,
        F: Fn(BatchCleanProgressEvent) + Sync,
    >(
        &self,
        req: &BatchSafeCleanRequest,
        q_mgr: &QuarantineManager<'a, L, V>,
        on_progress: &F,
    ) -> Result<BatchSafeCleanResultDto, CommandError> {
        let canonical_vol = normalize_volume(&req.volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;
        let _write_guard = self
            .action_write_lock()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "action_write_lock poisoned"))?;
        let mut q_store =
            QuarantineStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;

        let deduped = deduplicate_batch_targets(&req.items);
        let total_items = deduped.len();
        let mut results = Vec::with_capacity(total_items);
        let mut succeeded_count = 0usize;
        let mut blocked_count = 0usize;
        let mut failed_count = 0usize;
        let mut total_immediate_reclaim_bytes = 0u64;
        let mut total_staged_pending_bytes = 0u64;
        let mut completed_bytes = 0u64;

        for (idx, target) in deduped.into_iter().enumerate() {
            let current_index = idx + 1;
            let identity = target
                .identity
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| target.full_path.clone());

            on_progress(BatchCleanProgressEvent {
                volume: canonical_vol.clone(),
                clean_mode: req.clean_mode,
                current_index,
                total_items,
                current_identity: identity.clone(),
                current_path: target.full_path.clone(),
                phase: "scanning".to_string(),
                current_item_files_done: 0,
                current_item_bytes_done: 0,
                completed_bytes,
                completed_items: idx,
            });

            if let Some(reason) = self.verify_batch_safe_eligibility(&canonical_vol, &target) {
                blocked_count += 1;
                results.push(BatchCleanItemResultDto {
                    path_hash: target.path_hash,
                    full_path: target.full_path.clone(),
                    identity: identity.clone(),
                    status: "blocked".to_string(),
                    location_mode: None,
                    immediate_reclaim_bytes: 0,
                    staged_pending_bytes: 0,
                    quarantine_item_id: None,
                    error_code: Some("batch_safe_only_violation".to_string()),
                    error_message: Some(reason),
                    locking_processes: Vec::new(),
                });
                on_progress(BatchCleanProgressEvent {
                    volume: canonical_vol.clone(),
                    clean_mode: req.clean_mode,
                    current_index,
                    total_items,
                    current_identity: identity,
                    current_path: target.full_path,
                    phase: "skipped".to_string(),
                    current_item_files_done: 0,
                    current_item_bytes_done: 0,
                    completed_bytes,
                    completed_items: current_index,
                });
                continue;
            }

            let children_only = self.should_use_children_only_quarantine(&target.full_path);
            let move_opts = QuarantineMoveOptions {
                children_only,
                lock_check_mode: LockCheckMode::FastTryAndLazyDiagnose,
                ..QuarantineMoveOptions::default()
            };

            let vol_ref = &canonical_vol;
            let id_ref = &identity;
            let path_ref = &target.full_path;
            let mode = req.clean_mode;
            let base_completed = completed_bytes;
            let emit_transfer = |p: core_actions::TransferProgress| {
                let phase = match p.phase {
                    TransferPhase::Copying => "copying",
                    TransferPhase::Deleting => "deleting",
                };
                on_progress(BatchCleanProgressEvent {
                    volume: vol_ref.clone(),
                    clean_mode: mode,
                    current_index,
                    total_items,
                    current_identity: id_ref.clone(),
                    current_path: path_ref.clone(),
                    phase: phase.to_string(),
                    current_item_files_done: p.files_done,
                    current_item_bytes_done: p.bytes_done,
                    completed_bytes: base_completed,
                    completed_items: idx,
                });
            };

            let source_path = Path::new(&target.full_path);
            let proactive_elev =
                path_requires_elevation_for_mutation(source_path, self.user_context());
            let policy = req.quarantine_policy.unwrap_or(QuarantineModePolicy::Auto);

            if req.clean_mode == BatchCleanMode::DirectDelete {
                let d_exec_res: Result<DirectDeleteReport, ActionError> = if proactive_elev {
                    self.execute_direct_delete_via_helper_action_err(
                        &mut q_store,
                        source_path,
                        children_only,
                    )
                } else {
                    match q_mgr.direct_delete_with_progress(
                        &mut q_store,
                        source_path,
                        &move_opts,
                        emit_transfer,
                    ) {
                        Ok(rep) => Ok(rep),
                        Err(ref err) if is_permission_denied_action_error(err) => self
                            .execute_direct_delete_via_helper_action_err(
                                &mut q_store,
                                source_path,
                                children_only,
                            ),
                        Err(err) => Err(err),
                    }
                };
                match d_exec_res {
                    Ok(rep) => {
                        total_immediate_reclaim_bytes =
                            total_immediate_reclaim_bytes.saturating_add(rep.reclaimed_bytes);
                        completed_bytes = completed_bytes.saturating_add(rep.reclaimed_bytes);
                        if rep.partial_failure {
                            failed_count += 1;
                            results.push(BatchCleanItemResultDto {
                                path_hash: target.path_hash,
                                full_path: target.full_path.clone(),
                                identity: identity.clone(),
                                status: "partial".to_string(),
                                location_mode: None,
                                immediate_reclaim_bytes: rep.reclaimed_bytes,
                                staged_pending_bytes: 0,
                                quarantine_item_id: None,
                                error_code: Some("partial_delete_leftover".to_string()),
                                error_message: Some(format!(
                                    "部分文件被进程占用未删除（残余 {} 文件 / {}，滞留目录：{}）",
                                    rep.remaining_files,
                                    format_bytes_rust(rep.remaining_bytes),
                                    rep.leftover_path.as_deref().unwrap_or("(暂存目录)")
                                )),
                                locking_processes: Vec::new(),
                            });
                        } else {
                            succeeded_count += 1;
                            results.push(BatchCleanItemResultDto {
                                path_hash: target.path_hash,
                                full_path: target.full_path.clone(),
                                identity: identity.clone(),
                                status: "ok".to_string(),
                                location_mode: None,
                                immediate_reclaim_bytes: rep.reclaimed_bytes,
                                staged_pending_bytes: 0,
                                quarantine_item_id: None,
                                error_code: None,
                                error_message: None,
                                locking_processes: Vec::new(),
                            });
                        }
                        on_progress(BatchCleanProgressEvent {
                            volume: canonical_vol.clone(),
                            clean_mode: req.clean_mode,
                            current_index,
                            total_items,
                            current_identity: identity,
                            current_path: target.full_path,
                            phase: if rep.partial_failure {
                                "partial"
                            } else {
                                "done"
                            }
                            .to_string(),
                            current_item_files_done: rep.file_count,
                            current_item_bytes_done: rep.reclaimed_bytes,
                            completed_bytes,
                            completed_items: current_index,
                        });
                    }
                    Err(ActionError::LockedByProcesses { processes, .. }) => {
                        blocked_count += 1;
                        results.push(BatchCleanItemResultDto {
                            path_hash: target.path_hash,
                            full_path: target.full_path.clone(),
                            identity: identity.clone(),
                            status: "blocked".to_string(),
                            location_mode: None,
                            immediate_reclaim_bytes: 0,
                            staged_pending_bytes: 0,
                            quarantine_item_id: None,
                            error_code: Some("locked_by_processes".to_string()),
                            error_message: Some("目标被运行中的进程占用，已安全跳过".to_string()),
                            locking_processes: self.to_locking_process_dtos(processes),
                        });
                        on_progress(BatchCleanProgressEvent {
                            volume: canonical_vol.clone(),
                            clean_mode: req.clean_mode,
                            current_index,
                            total_items,
                            current_identity: identity,
                            current_path: target.full_path,
                            phase: "skipped".to_string(),
                            current_item_files_done: 0,
                            current_item_bytes_done: 0,
                            completed_bytes,
                            completed_items: current_index,
                        });
                    }
                    Err(err) => {
                        failed_count += 1;
                        results.push(BatchCleanItemResultDto {
                            path_hash: target.path_hash,
                            full_path: target.full_path.clone(),
                            identity: identity.clone(),
                            status: "failed".to_string(),
                            location_mode: None,
                            immediate_reclaim_bytes: 0,
                            staged_pending_bytes: 0,
                            quarantine_item_id: None,
                            error_code: Some(err.code().to_string()),
                            error_message: Some(err.to_string()),
                            locking_processes: Vec::new(),
                        });
                        on_progress(BatchCleanProgressEvent {
                            volume: canonical_vol.clone(),
                            clean_mode: req.clean_mode,
                            current_index,
                            total_items,
                            current_identity: identity,
                            current_path: target.full_path,
                            phase: "failed".to_string(),
                            current_item_files_done: 0,
                            current_item_bytes_done: 0,
                            completed_bytes,
                            completed_items: current_index,
                        });
                    }
                }
                continue;
            }

            let q_suppress_prefixes =
                collect_quarantine_suppression_prefixes(q_mgr, &canonical_vol);
            let _self_suppress = self.begin_self_mutation_suppression(
                crate::usn_advisor::SelfMutationKind::QuarantineWrite,
                &q_suppress_prefixes,
            );
            let q_exec_res: Result<QuarantineMoveReport, ActionError> = if proactive_elev {
                self.execute_quarantine_via_helper_action_err(
                    &mut q_store,
                    source_path,
                    children_only,
                    policy,
                )
            } else {
                match q_mgr.quarantine_with_progress(
                    &mut q_store,
                    source_path,
                    &move_opts,
                    emit_transfer,
                ) {
                    Ok(rep) => Ok(rep),
                    Err(ref err) if is_permission_denied_action_error(err) => self
                        .execute_quarantine_via_helper_action_err(
                            &mut q_store,
                            source_path,
                            children_only,
                            policy,
                        ),
                    Err(err) => Err(err),
                }
            };

            match q_exec_res {
                Ok(rep) => {
                    self.record_completed_self_mutation(
                        crate::usn_advisor::SelfMutationKind::QuarantineWrite,
                        &[rep.item.staged_path.as_str()],
                    );
                    succeeded_count += 1;
                    total_immediate_reclaim_bytes =
                        total_immediate_reclaim_bytes.saturating_add(rep.immediate_reclaim_bytes);
                    total_staged_pending_bytes =
                        total_staged_pending_bytes.saturating_add(rep.staged_pending_bytes);
                    let item_done_bytes = rep.immediate_reclaim_bytes.max(rep.staged_pending_bytes);
                    completed_bytes = completed_bytes.saturating_add(item_done_bytes);
                    results.push(BatchCleanItemResultDto {
                        path_hash: target.path_hash,
                        full_path: target.full_path.clone(),
                        identity: identity.clone(),
                        status: "ok".to_string(),
                        location_mode: Some(rep.destination.location_mode),
                        immediate_reclaim_bytes: rep.immediate_reclaim_bytes,
                        staged_pending_bytes: rep.staged_pending_bytes,
                        quarantine_item_id: Some(rep.item.id),
                        error_code: None,
                        error_message: None,
                        locking_processes: Vec::new(),
                    });
                    on_progress(BatchCleanProgressEvent {
                        volume: canonical_vol.clone(),
                        clean_mode: req.clean_mode,
                        current_index,
                        total_items,
                        current_identity: identity,
                        current_path: target.full_path,
                        phase: "done".to_string(),
                        current_item_files_done: rep.file_count,
                        current_item_bytes_done: item_done_bytes,
                        completed_bytes,
                        completed_items: current_index,
                    });
                }
                Err(ActionError::LockedByProcesses { processes, .. }) => {
                    blocked_count += 1;
                    results.push(BatchCleanItemResultDto {
                        path_hash: target.path_hash,
                        full_path: target.full_path.clone(),
                        identity: identity.clone(),
                        status: "blocked".to_string(),
                        location_mode: None,
                        immediate_reclaim_bytes: 0,
                        staged_pending_bytes: 0,
                        quarantine_item_id: None,
                        error_code: Some("locked_by_processes".to_string()),
                        error_message: Some("目标被运行中的进程占用，已安全跳过".to_string()),
                        locking_processes: self.to_locking_process_dtos(processes),
                    });
                    on_progress(BatchCleanProgressEvent {
                        volume: canonical_vol.clone(),
                        clean_mode: req.clean_mode,
                        current_index,
                        total_items,
                        current_identity: identity,
                        current_path: target.full_path,
                        phase: "skipped".to_string(),
                        current_item_files_done: 0,
                        current_item_bytes_done: 0,
                        completed_bytes,
                        completed_items: current_index,
                    });
                }
                Err(err) => {
                    failed_count += 1;
                    results.push(BatchCleanItemResultDto {
                        path_hash: target.path_hash,
                        full_path: target.full_path.clone(),
                        identity: identity.clone(),
                        status: "failed".to_string(),
                        location_mode: None,
                        immediate_reclaim_bytes: 0,
                        staged_pending_bytes: 0,
                        quarantine_item_id: None,
                        error_code: Some(err.code().to_string()),
                        error_message: Some(err.to_string()),
                        locking_processes: Vec::new(),
                    });
                    on_progress(BatchCleanProgressEvent {
                        volume: canonical_vol.clone(),
                        clean_mode: req.clean_mode,
                        current_index,
                        total_items,
                        current_identity: identity,
                        current_path: target.full_path,
                        phase: "failed".to_string(),
                        current_item_files_done: 0,
                        current_item_bytes_done: 0,
                        completed_bytes,
                        completed_items: current_index,
                    });
                }
            }
        }

        if succeeded_count > 0 {
            let mutated_paths: Vec<String> = results
                .iter()
                .filter(|it| it.status == "ok")
                .map(|it| it.full_path.clone())
                .collect();
            self.reconcile_cached_scan_after_mutation(
                &canonical_vol,
                &mutated_paths,
                total_immediate_reclaim_bytes,
            );
        }

        Ok(BatchSafeCleanResultDto {
            volume: canonical_vol,
            clean_mode: req.clean_mode,
            succeeded_count,
            blocked_count,
            failed_count,
            total_immediate_reclaim_bytes,
            total_staged_pending_bytes,
            items: results,
        })
    }

    /// Returns `true` when `full_path` must be cleaned in `children_only` mode (preserving the
    /// root directory itself), either because the matched rule declares `children_only: true` or
    /// as defense-in-depth for `%TEMP%` / `%TMP%` / `%WINDIR%\Temp`.
    pub(crate) fn should_use_children_only_quarantine(&self, full_path: &str) -> bool {
        if let Ok(engine) = self.rule_engine().read() {
            if let Some(rm) = engine.match_path(full_path) {
                if rm.actions.iter().any(|a| {
                    matches!(
                        a,
                        RuleAction::Quarantine {
                            children_only: true,
                            ..
                        }
                    )
                }) {
                    return true;
                }
            }
        }
        let norm = normalize_path_for_hash(full_path);
        let uctx = self.user_context();
        let env = core_rules::EnvContext::from_user_context(
            &uctx.user_profile,
            Some(uctx.local_app_data.as_str()).filter(|s| !s.trim().is_empty()),
            &uctx.user_env_overrides,
        );
        for key in ["TEMP", "TMP"] {
            if let Some(val) = env.get(key) {
                if !val.trim().is_empty() && normalize_path_for_hash(val) == norm {
                    return true;
                }
            }
        }
        if let Some(win) = env.get("WINDIR").or_else(|| env.get("SYSTEMROOT")) {
            let win_temp = format!(r"{}\temp", normalize_path_for_hash(win));
            if norm == win_temp {
                return true;
            }
        }
        false
    }

    /// Verifies engine-side (fail-closed) that a batch target belongs to `canonical_vol` and is
    /// strictly confirmed 🟢 `Safe` by backend scan classification or compiled rule engine
    /// (never trusting frontend `risk_state` alone).
    fn verify_batch_safe_eligibility(
        &self,
        canonical_vol: &str,
        target: &BatchCleanTargetInput,
    ) -> Option<String> {
        if target.risk_state != RiskStateDto::Safe {
            return Some(
                "批量清理仅允许勾选 🟢 可直清（safe）风险项，已拦截非安全项。".to_string(),
            );
        }
        self.verify_path_safe_for_direct_clean(canonical_vol, &target.full_path, "批量清理")
    }

    fn verify_single_direct_delete_eligibility(
        &self,
        canonical_vol: &str,
        full_path: &str,
    ) -> Option<String> {
        self.verify_path_safe_for_direct_clean(canonical_vol, full_path, "直接彻底清理")
    }

    pub(crate) fn verify_path_safe_for_direct_clean(
        &self,
        canonical_vol: &str,
        full_path: &str,
        context_label: &str,
    ) -> Option<String> {
        let norm = normalize_path_for_hash(full_path);
        let norm_bytes = norm.as_bytes();
        if norm_bytes.len() < 2 || !norm_bytes[0].is_ascii_alphabetic() || norm_bytes[1] != b':' {
            return Some("目标路径格式非法，必须为本地盘符绝对路径。".to_string());
        }
        let target_vol = format!("{}:", (norm_bytes[0] as char).to_ascii_uppercase());
        if !target_vol.eq_ignore_ascii_case(canonical_vol) {
            return Some(format!(
                "目标路径位于 {target_vol}，不属于当前{context_label}卷 {canonical_vol}，已拦截跨卷操作。"
            ));
        }

        let mut backend_confirmed_safe = false;
        if let Ok(cache) = self.cached_scans().read() {
            if let Some(scan) = cache.get(canonical_vol) {
                if let Some(&idx) = scan.class_by_norm_path.get(&norm) {
                    if let Some(cls) = scan.classification.as_ref().and_then(|c| c.items.get(idx)) {
                        if cls.risk_level != RiskLevel::Safe {
                            return Some(format!(
                                "后端分类校验为 {:?}，非 🟢 可直清项，禁止{context_label}。",
                                cls.risk_level
                            ));
                        }
                        backend_confirmed_safe = true;
                    }
                }
            }
        }
        if let Ok(engine) = self.rule_engine().read() {
            if let Some(rm) = engine.match_path(full_path) {
                if rm.risk_level != RiskLevel::Safe {
                    return Some(format!(
                        "规则「{}」风险定级为 {:?}，禁止{context_label}（请改用移入隔离区观察或对应受控方案）。",
                        rm.name, rm.risk_level
                    ));
                }
                backend_confirmed_safe = true;
            }
        }

        if !backend_confirmed_safe {
            return Some(format!(
                "后端未将该路径确认为 🟢 可直清（未知路径或未命中安全规则/扫描分类），已按安全优先原则拦截{context_label}。"
            ));
        }
        None
    }

    pub(crate) fn is_elevated_helper_connected(&self) -> bool {
        let st = self.backend().status();
        st.state == HelperConnectionState::Connected && st.is_elevated
    }

    fn lookup_cached_allocated_bytes(&self, canonical_vol: &str, full_path: &str) -> u64 {
        let norm = normalize_path_for_hash(full_path);
        if let Ok(cache) = self.cached_scans().read() {
            if let Some(scan) = cache.get(canonical_vol) {
                if let Some(&idx) = scan.class_by_norm_path.get(&norm) {
                    if let Some(cls) = scan.classification.as_ref().and_then(|c| c.items.get(idx)) {
                        if cls.allocated_bytes > 0 {
                            return cls.allocated_bytes;
                        }
                    }
                }
                let hash = compute_path_hash(full_path);
                if let Some(&node_id) = scan.dir_hash_index.get(&hash) {
                    if let Some(node) = scan.tree.get(node_id) {
                        if node.allocated_bytes > 0 {
                            return node.allocated_bytes;
                        }
                    }
                }
            }
        }
        0
    }

    pub(crate) fn invoke_privileged_quarantine(
        &self,
        op: &PrivilegedQuarantineOp,
    ) -> Result<PrivilegedQuarantineResponse, CommandError> {
        let action_json = serde_json::to_string(op).map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "failed to serialize PrivilegedQuarantineOp",
                err.to_string(),
            )
        })?;
        let resp_json = self
            .backend()
            .execute_quarantine_action(self.user_context(), &action_json, !op.is_mutating())
            .map_err(CommandError::from_ipc)?;
        serde_json::from_str(&resp_json).map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "failed to decode PrivilegedQuarantineResponse from Helper",
                err.to_string(),
            )
        })
    }

    pub(crate) fn invoke_privileged_junction(
        &self,
        op: &PrivilegedJunctionOp,
    ) -> Result<PrivilegedJunctionResponse, CommandError> {
        require_backend_capability(
            self.backend().as_ref(),
            self.user_context(),
            CAP_JUNCTION_PRIVILEGED_V1,
        )
        .map_err(CommandError::from_ipc)?;
        let action_json = serde_json::to_string(op).map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "failed to serialize PrivilegedJunctionOp",
                err.to_string(),
            )
        })?;
        let resp_json = self
            .backend()
            .execute_junction_action(self.user_context(), &action_json, !op.is_mutating())
            .map_err(CommandError::from_ipc)?;
        serde_json::from_str(&resp_json).map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "failed to decode PrivilegedJunctionResponse from privileged backend",
                err.to_string(),
            )
        })
    }

    pub(crate) fn invoke_privileged_junction_with_progress<F>(
        &self,
        op: &PrivilegedJunctionOp,
        cancel: Option<&CancelToken>,
        on_progress: &F,
    ) -> Result<PrivilegedJunctionResponse, CommandError>
    where
        F: Fn(ActionProgress),
    {
        require_backend_capability(
            self.backend().as_ref(),
            self.user_context(),
            CAP_JUNCTION_PRIVILEGED_V1,
        )
        .map_err(CommandError::from_ipc)?;
        let action_json = serde_json::to_string(op).map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "failed to serialize PrivilegedJunctionOp",
                err.to_string(),
            )
        })?;
        let mut forward = |ev: core_protocol::IpcProgressEvent| {
            on_progress(ActionProgress {
                phase: ev.phase,
                phase_label: ev.phase_label,
                files_done: ev.files_done,
                files_total: ev.files_total,
                bytes_done: ev.bytes_done,
                bytes_total: ev.bytes_total,
                percent: ev.percent,
                cancellable: ev.cancellable,
                current_item: ev.current_item,
            });
        };
        let resp_json = self
            .backend()
            .execute_junction_action_with_progress(
                self.user_context(),
                &action_json,
                !op.is_mutating(),
                cancel,
                &mut forward,
            )
            .map_err(CommandError::from_ipc)?;
        serde_json::from_str(&resp_json).map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "failed to decode PrivilegedJunctionResponse from privileged backend",
                err.to_string(),
            )
        })
    }

    fn build_junction_dry_run_plan_dto(
        &self,
        canonical_vol: &str,
        full_path: &str,
        j_plan: JunctionPlan,
        requires_elevation: bool,
        extra_warning: Option<&str>,
    ) -> ActionDryRunPlanDto {
        let honest_space_label = if j_plan.is_cross_volume {
            format!(
                "实释 {} {}（搬家至 {}）",
                j_plan.source_volume,
                format_bytes_rust(j_plan.reclaim_on_source_volume_bytes),
                j_plan.target_volume
            )
        } else {
            format!("同盘迁移（{} 净释放 0 B）", j_plan.source_volume)
        };
        let elev_prefix = if requires_elevation {
            "[白名单提权] "
        } else {
            ""
        };
        let preview_commands = vec![
            format!(
                "1/5 [preflight] {elev_prefix}黑名单 + RestartManager 占用检查 + 目标盘剩余 {} > 需 {}",
                format_bytes_rust(j_plan.target_available_bytes),
                format_bytes_rust(j_plan.required_target_free_bytes)
            ),
            format!(
                "2/5 [copying] {elev_prefix}流式复制 {} ({} 文件) -> {}",
                j_plan.source_path, j_plan.file_count, j_plan.staging_path
            ),
            "3/5 [verified] 核对文件数、字节数与独立 SHA-256 校验树".to_string(),
            format!(
                "4/5 [swapped] {elev_prefix}原子放置 {}，源改名备份 {}，原位创建 NTFS Junction",
                j_plan.target_path, j_plan.backup_path
            ),
            "5/5 [active] 经 Junction 复读验证通过 -> 删除 .diskpulse_bak -> 写入搬家记录与审计日志"
                .to_string(),
        ];
        let local_volumes = list_local_volumes();
        let mut warnings = self.build_junction_soft_warnings(
            canonical_vol,
            full_path,
            &j_plan.target_volume,
            &local_volumes,
        );
        if let Some(note) = extra_warning {
            warnings.push(note.to_string());
        }
        ActionDryRunPlanDto {
            can_execute: true,
            blocked_code: None,
            blocked_reason: None,
            action_kind: RemediationActionKind::Migrate,
            clean_mode: None,
            requires_elevation,
            locking_processes: Vec::new(),
            preview_commands,
            reversibility: "原路径保留自动跳转，写入搬家记录并支持随时一键迁回，中断会自动回滚。"
                .to_string(),
            honest_space_label,
            immediate_reclaim_bytes: j_plan.reclaim_on_source_volume_bytes,
            staged_pending_bytes: 0,
            quarantine_location_mode: None,
            quarantine_destination: Some(j_plan.target_path),
            retention_days: None,
            warnings,
            companion_env_preview: None,
        }
    }

    fn preview_elevated_junction<'a, L: LockInspector, V: VolumeProbe>(
        &self,
        canonical_vol: &str,
        source: &Path,
        target: &Path,
        j_mgr: &JunctionManager<'a, L, V>,
        opts: &JunctionMigrateOptions,
    ) -> ActionDryRunPlanDto {
        let source_str = source.to_string_lossy();
        let target_str = target.to_string_lossy();

        // Fail closed locally on excluded OS subdirs / anti-cheat / non-whitelisted roots so we
        // never pop a UAC prompt only to be rejected by the server whitelist.
        let preview_guard = PathGuard::from_user_context(self.user_context())
            .with_verified_privileged_user_profile(&self.user_context().user_profile);
        if let Err(err) =
            preview_guard.ensure_privileged_junction_pair_allowed(&source_str, &target_str)
        {
            return dry_run_error_plan_with_ctx(
                RemediationActionKind::Migrate,
                true,
                &err,
                vec![format!("JunctionMigrate({source_str} -> {target_str})")],
                "受白名单提权搬家安全护栏拦截，未改动磁盘。",
                Some(&self.process_close_context()),
            );
        }

        let is_system_protected_source = matches!(
            preview_guard.classify_privileged_junction_source_domain(&source_str),
            Ok(core_actions::PrivilegedJunctionSourceDomain::SystemProtected)
        );
        if is_system_protected_source {
            if let Err(err) =
                core_actions::ensure_system_protected_target_ancestors_safe(target, None)
            {
                if !is_permission_denied_action_error(&err) {
                    return dry_run_error_plan_with_ctx(
                        RemediationActionKind::Migrate,
                        true,
                        &err,
                        vec![format!("JunctionMigrate({source_str} -> {target_str})")],
                        "受系统受保护程序目录父目录 ACL 防护拦截，未改动磁盘。",
                        Some(&self.process_close_context()),
                    );
                }
            }
        }
        let acl_preview_note = if is_system_protected_source {
            "源路径属于系统受保护程序目录（Program Files / ProgramData），迁移后将保持只读保护 ACL（仅 SYSTEM/Administrators 可写，Users 只读执行），目标不可置于用户目录或普通用户可写父目录。"
        } else {
            "源路径受提权策略保护，将在白名单提权通道中完成 6 步校验搬家并保留当前用户目录访问权限。"
        };

        // If the elevated Helper/Service is already connected, perform exact remote PlanMigrate
        // (zero surprise UAC on passive drawer open).
        if self.is_elevated_helper_connected() {
            let op = PrivilegedJunctionOp::PlanMigrate {
                source_path: source.to_path_buf(),
                target_path: target.to_path_buf(),
            };
            match self.invoke_privileged_junction(&op) {
                Ok(PrivilegedJunctionResponse::PlanMigrate(j_plan)) => {
                    return self.build_junction_dry_run_plan_dto(
                        canonical_vol,
                        &source_str,
                        j_plan,
                        true,
                        Some(acl_preview_note),
                    );
                }
                Ok(PrivilegedJunctionResponse::LockedByProcesses { processes, .. }) => {
                    let proc_dtos = self.to_locking_process_dtos(processes);
                    return ActionDryRunPlanDto {
                        can_execute: false,
                        blocked_code: Some("locked_by_processes".to_string()),
                        blocked_reason: Some(format!(
                            "Restart Manager 检测到 {} 个进程正在占用目标目录，请先关闭后重试。",
                            proc_dtos.len()
                        )),
                        action_kind: RemediationActionKind::Migrate,
                        clean_mode: None,
                        requires_elevation: true,
                        locking_processes: proc_dtos,
                        preview_commands: vec![format!(
                            "JunctionMigrate({source_str} -> {target_str})"
                        )],
                        reversibility: "支持中断自动回滚与一键迁回（当前被进程占用）。".to_string(),
                        honest_space_label: "预检未通过（文件正被占用）".to_string(),
                        immediate_reclaim_bytes: 0,
                        staged_pending_bytes: 0,
                        quarantine_location_mode: None,
                        quarantine_destination: None,
                        retention_days: None,
                        warnings: Vec::new(),
                        companion_env_preview: None,
                    };
                }
                Ok(PrivilegedJunctionResponse::ActionBlocked { code, message }) => {
                    return ActionDryRunPlanDto {
                        can_execute: false,
                        blocked_code: Some(code),
                        blocked_reason: Some(message),
                        action_kind: RemediationActionKind::Migrate,
                        clean_mode: None,
                        requires_elevation: true,
                        locking_processes: Vec::new(),
                        preview_commands: vec![format!(
                            "JunctionMigrate({source_str} -> {target_str})"
                        )],
                        reversibility: "支持中断自动回滚与一键迁回（当前预检未通过）。".to_string(),
                        honest_space_label: "预检未通过（未改动磁盘）".to_string(),
                        immediate_reclaim_bytes: 0,
                        staged_pending_bytes: 0,
                        quarantine_location_mode: None,
                        quarantine_destination: None,
                        retention_days: None,
                        warnings: Vec::new(),
                        companion_env_preview: None,
                    };
                }
                Err(cmd_err) => {
                    return ActionDryRunPlanDto {
                        can_execute: false,
                        blocked_code: Some(cmd_err.code),
                        blocked_reason: Some(cmd_err.message),
                        action_kind: RemediationActionKind::Migrate,
                        clean_mode: None,
                        requires_elevation: true,
                        locking_processes: Vec::new(),
                        preview_commands: vec![format!(
                            "JunctionMigrate({source_str} -> {target_str})"
                        )],
                        reversibility: "支持中断自动回滚与一键迁回（当前预检未通过）。".to_string(),
                        honest_space_label: "预检未通过（未改动磁盘）".to_string(),
                        immediate_reclaim_bytes: 0,
                        staged_pending_bytes: 0,
                        quarantine_location_mode: None,
                        quarantine_destination: None,
                        retention_days: None,
                        warnings: Vec::new(),
                        companion_env_preview: None,
                    };
                }
                _ => {}
            }
        }

        // Backend not yet connected: try local read-only `plan_migrate` (many Program Files dirs
        // are readable by normal users); if unreadable, provide an honest UAC-deferred preview.
        match j_mgr.plan_migrate(source, target, opts) {
            Ok(j_plan) => self.build_junction_dry_run_plan_dto(
                canonical_vol,
                &source_str,
                j_plan,
                true,
                Some(acl_preview_note),
            ),
            Err(ref err) if is_permission_denied_action_error(err) => {
                let estimated_bytes =
                    self.lookup_cached_allocated_bytes(canonical_vol, &source_str);
                let target_vol = target_str
                    .get(0..2)
                    .map(|v| v.to_ascii_uppercase())
                    .unwrap_or_else(|| canonical_vol.to_string());
                let is_cross = !target_vol.eq_ignore_ascii_case(canonical_vol);
                let reclaim = if is_cross { estimated_bytes } else { 0 };
                let honest_space_label = if is_cross {
                    format!(
                        "预计实释 {} {}（点击执行时按需 UAC 白名单提权搬家至 {}）",
                        canonical_vol,
                        format_bytes_rust(reclaim),
                        target_vol
                    )
                } else {
                    format!(
                        "同盘迁移（{} 净释放 0 B，点击执行时按需 UAC 提权）",
                        canonical_vol
                    )
                };
                ActionDryRunPlanDto {
                    can_execute: true,
                    blocked_code: None,
                    blocked_reason: None,
                    action_kind: RemediationActionKind::Migrate,
                    clean_mode: None,
                    requires_elevation: true,
                    locking_processes: Vec::new(),
                    preview_commands: vec![
                        format!("[白名单提权] 1/5 预检 {source_str} -> {target_str}（空间余量 >1.1x + RestartManager）"),
                        "[白名单提权] 2-3/5 流式复制至目标暂存并完成双端 SHA-256 完整性校验".to_string(),
                        "[白名单提权] 4-5/5 原子切换 NTFS Junction、透读校验并落盘本地台账".to_string(),
                    ],
                    reversibility: "原路径保留自动跳转，写入搬家记录并支持随时通过白名单提权通道一键迁回。".to_string(),
                    honest_space_label,
                    immediate_reclaim_bytes: reclaim,
                    staged_pending_bytes: 0,
                    quarantine_location_mode: None,
                    quarantine_destination: Some(target_str.to_string()),
                    retention_days: None,
                    warnings: vec![
                        "当前普通权限无法读取源目录元数据，点击执行时将通过白名单提权助手完成实时预检与 6 步校验搬家。".to_string(),
                    ],
                    companion_env_preview: None,
                }
            }
            Err(err) => dry_run_error_plan_with_ctx(
                RemediationActionKind::Migrate,
                true,
                &err,
                vec![format!("JunctionMigrate({source_str} -> {target_str})")],
                "支持中断自动回滚与一键迁回（当前预检未通过）。",
                Some(&self.process_close_context()),
            ),
        }
    }

    pub(crate) fn execute_privileged_junction_migrate<F>(
        &self,
        source: &Path,
        target: &Path,
        j_store: &mut JunctionStore,
        cancel: &CancelToken,
        emit_progress: &F,
    ) -> Result<JunctionMigrateReport, CommandError>
    where
        F: Fn(ActionProgress),
    {
        let now_ms = current_epoch_ms_desktop();

        // Step 1: Remote read-only preflight (also verifies `CAP_JUNCTION_PRIVILEGED_V1`).
        let plan_resp = self.invoke_privileged_junction(&PrivilegedJunctionOp::PlanMigrate {
            source_path: source.to_path_buf(),
            target_path: target.to_path_buf(),
        })?;
        let plan = match plan_resp {
            PrivilegedJunctionResponse::PlanMigrate(p) => p,
            PrivilegedJunctionResponse::LockedByProcesses { path, processes } => {
                let err = ActionError::LockedByProcesses {
                    path: PathBuf::from(&path),
                    processes,
                };
                j_store.append_privileged_failure_audit(
                    AuditActionType::LockCheckBlocked,
                    &path,
                    &err.to_string(),
                    now_ms,
                );
                return Err(map_action_err(err));
            }
            PrivilegedJunctionResponse::ActionBlocked { code, message } => {
                return Err(CommandError::new(code, message));
            }
            other => {
                return Err(CommandError::new(
                    "internal_error",
                    format!("unexpected response to privileged PlanMigrate: {other:?}"),
                ));
            }
        };

        // Persist `Preflight -> Copying` exclusively in normal-privilege UI `diskpulse.db`.
        let entry = j_store
            .begin_privileged_copying(&plan, now_ms)
            .map_err(map_action_err)?;

        // Step 2+3: Copy source -> staging and compute dual-side SHA-256 (cancellable, `0x04` progress).
        let copy_op = PrivilegedJunctionOp::CopyAndVerifyStaging {
            source_path: PathBuf::from(&entry.source_path),
            target_path: PathBuf::from(&entry.target_path),
        };
        let copy_res =
            self.invoke_privileged_junction_with_progress(&copy_op, Some(cancel), emit_progress);
        let staging_outcome = match copy_res {
            Ok(PrivilegedJunctionResponse::CopyAndVerifyStaging(outcome)) => outcome,
            Ok(PrivilegedJunctionResponse::LockedByProcesses { path, processes }) => {
                let err = ActionError::LockedByProcesses {
                    path: PathBuf::from(&path),
                    processes,
                };
                let _ = j_store.record_privileged_rollback(
                    &entry.id,
                    JunctionState::Copying,
                    true,
                    false,
                    false,
                    false,
                    &format!("locked during CopyAndVerifyStaging: {err}"),
                    current_epoch_ms_desktop(),
                );
                return Err(map_action_err(err));
            }
            Ok(PrivilegedJunctionResponse::ActionBlocked { code, message }) => {
                let _ = j_store.record_privileged_rollback(
                    &entry.id,
                    JunctionState::Copying,
                    true,
                    false,
                    false,
                    false,
                    &format!("CopyAndVerifyStaging blocked [{code}]: {message}"),
                    current_epoch_ms_desktop(),
                );
                return Err(CommandError::new(code, message));
            }
            Ok(other) => {
                return Err(CommandError::new(
                    "internal_error",
                    format!("unexpected response to CopyAndVerifyStaging: {other:?}"),
                ));
            }
            Err(cmd_err) => {
                if cmd_err.code == "operation_cancelled" {
                    let _ = j_store.record_privileged_rollback(
                        &entry.id,
                        JunctionState::Copying,
                        true,
                        false,
                        false,
                        false,
                        "user cancelled during privileged CopyAndVerifyStaging",
                        current_epoch_ms_desktop(),
                    );
                } else {
                    // Leave `Copying` in `junction_ledger` on pipe break so `RecoverInterrupted`
                    // can inspect and clean any leftover staging directory safely.
                    j_store.append_privileged_failure_audit(
                        AuditActionType::JunctionMigrate,
                        &entry.source_path,
                        &format!(
                            "privileged CopyAndVerifyStaging failed: {}",
                            cmd_err.message
                        ),
                        current_epoch_ms_desktop(),
                    );
                }
                return Err(cmd_err);
            }
        };

        // Commit `Verified` + `sha256_root` in UI SQLite BEFORE entering non-cancellable Step 4+5.
        let verified_ts = current_epoch_ms_desktop();
        j_store
            .mark_privileged_verified(&entry.id, &staging_outcome.sha256_root, verified_ts)
            .map_err(map_action_err)?;

        if cancel.is_cancelled() {
            let mut verified_entry = entry.clone();
            verified_entry.state = JunctionState::Verified;
            verified_entry.sha256_root = Some(staging_outcome.sha256_root.clone());
            let _ = self.invoke_privileged_junction(&PrivilegedJunctionOp::RecoverInterrupted {
                entry: verified_entry,
                strategy: RecoveryStrategy::Rollback,
            });
            let _ = j_store.record_privileged_rollback(
                &entry.id,
                JunctionState::Verified,
                true,
                false,
                false,
                false,
                "user cancelled before privileged SwapAndActivate",
                current_epoch_ms_desktop(),
            );
            return Err(CommandError::new(
                "operation_cancelled",
                "搬家在切换前已取消并清理暂存，原目录保持完整",
            ));
        }

        // Step 4+5: Non-cancellable atomic swap, Junction activation, read-verify & backup cleanup.
        let swap_op = PrivilegedJunctionOp::SwapAndActivate {
            source_path: PathBuf::from(&entry.source_path),
            target_path: PathBuf::from(&entry.target_path),
            expected_sha256_root: staging_outcome.sha256_root,
        };
        let swap_res = self.invoke_privileged_junction_with_progress(&swap_op, None, emit_progress);
        match swap_res {
            Ok(PrivilegedJunctionResponse::SwapAndActivate(JunctionSwapFsOutcome::Active {
                file_count,
                dir_count,
                logical_bytes,
                physical_bytes,
                sha256_root,
                is_cross_volume,
                reclaimed_source_volume_bytes,
                ..
            })) => j_store
                .record_privileged_active(
                    &entry.id,
                    physical_bytes,
                    &sha256_root,
                    file_count,
                    dir_count,
                    logical_bytes,
                    is_cross_volume,
                    reclaimed_source_volume_bytes,
                    current_epoch_ms_desktop(),
                )
                .map_err(map_action_err),
            Ok(PrivilegedJunctionResponse::SwapAndActivate(
                JunctionSwapFsOutcome::RolledBack {
                    rolled_back_from,
                    cleaned_staging,
                    cleaned_target,
                    restored_backup,
                    removed_junction,
                    error_code,
                    message,
                },
            )) => {
                let _ = j_store.record_privileged_rollback(
                    &entry.id,
                    rolled_back_from,
                    cleaned_staging,
                    cleaned_target,
                    restored_backup,
                    removed_junction,
                    &format!("SwapAndActivate auto-rollback [{error_code}]: {message}"),
                    current_epoch_ms_desktop(),
                );
                Err(CommandError::new(error_code, message))
            }
            Ok(PrivilegedJunctionResponse::SwapAndActivate(
                JunctionSwapFsOutcome::InterruptedAt {
                    state,
                    sha256_root,
                    error_code,
                    message,
                },
            )) => {
                let ts = current_epoch_ms_desktop();
                let _ = j_store.mark_privileged_state(&entry.id, state, sha256_root.as_deref(), ts);
                j_store.append_privileged_failure_audit(
                    AuditActionType::JunctionMigrate,
                    &entry.source_path,
                    &format!(
                        "privileged SwapAndActivate interrupted at '{}': [{error_code}] {message}",
                        state.as_str()
                    ),
                    ts,
                );
                Err(CommandError::new(error_code, message))
            }
            Ok(PrivilegedJunctionResponse::LockedByProcesses { path, processes }) => {
                // P1-5: A bare `LockedByProcesses` response (instead of `SwapAndActivate(RolledBack)`)
                // does NOT confirm that `<staging>` / `<target>` was rolled back on disk. Keep the
                // ledger row in `Verified` (interrupted) rather than falsely marking `Restored`, so
                // Governance recovery can safely inspect and clean any leftover files.
                let err = ActionError::LockedByProcesses {
                    path: PathBuf::from(&path),
                    processes,
                };
                j_store.append_privileged_failure_audit(
                    AuditActionType::LockCheckBlocked,
                    &entry.source_path,
                    &format!("SwapAndActivate blocked by locking processes without confirmed rollback: {err}"),
                    current_epoch_ms_desktop(),
                );
                Err(map_action_err(err))
            }
            Ok(PrivilegedJunctionResponse::ActionBlocked { code, message }) => {
                j_store.append_privileged_failure_audit(
                    AuditActionType::JunctionMigrate,
                    &entry.source_path,
                    &format!("privileged SwapAndActivate blocked [{code}]: {message}"),
                    current_epoch_ms_desktop(),
                );
                Err(CommandError::new(code, message))
            }
            Ok(other) => Err(CommandError::new(
                "internal_error",
                format!("unexpected response to SwapAndActivate: {other:?}"),
            )),
            Err(cmd_err) => {
                // Leave `Verified` in `junction_ledger` so `RecoverInterrupted` can inspect disk
                // state (`source`/`backup`/`target`/`staging`) and safely resume or roll back.
                j_store.append_privileged_failure_audit(
                    AuditActionType::JunctionMigrate,
                    &entry.source_path,
                    &format!("privileged SwapAndActivate IPC error: {}", cmd_err.message),
                    current_epoch_ms_desktop(),
                );
                Err(cmd_err)
            }
        }
    }

    fn preview_elevated_quarantine<'a, L: LockInspector, V: VolumeProbe>(
        &self,
        canonical_vol: &str,
        source: &Path,
        children_only: bool,
        policy: QuarantineModePolicy,
        q_mgr: &QuarantineManager<'a, L, V>,
    ) -> ActionDryRunPlanDto {
        let source_str = source.to_string_lossy();
        let guard = PathGuard::from_user_context(self.user_context());
        let canonical = match guard.ensure_delete_allowed(&source_str) {
            Ok(c) => c,
            Err(err) => {
                return dry_run_error_plan(
                    RemediationActionKind::Quarantine,
                    true,
                    &err,
                    vec![format!("Quarantine({})", source_str)],
                    "受系统保护黑名单拦截，禁止操作。",
                );
            }
        };

        // If the elevated Helper is already connected, run exact live preflight with zero extra UAC.
        if self.is_elevated_helper_connected() {
            let op = PrivilegedQuarantineOp::PlanQuarantine {
                source_path: source.to_path_buf(),
                children_only,
                mode_policy: policy,
            };
            if let Ok(resp) = self.invoke_privileged_quarantine(&op) {
                match resp {
                    PrivilegedQuarantineResponse::PlanQuarantine(q_plan) => {
                        return build_quarantine_plan_dto_with_ctx(
                            canonical_vol,
                            q_plan,
                            true,
                            Some("该目录受系统 ACL 保护，已通过特权 Helper 完成实时占用预检。"),
                            Some(&self.process_close_context()),
                        );
                    }
                    PrivilegedQuarantineResponse::LockedByProcesses { processes, .. } => {
                        let proc_dtos = self.to_locking_process_dtos(processes);
                        return ActionDryRunPlanDto {
                            can_execute: false,
                            blocked_code: Some("locked_by_processes".to_string()),
                            blocked_reason: Some(format!(
                                "Restart Manager 检测到 {} 个进程正在占用目标文件，请先关闭后重试。",
                                proc_dtos.len()
                            )),
                            action_kind: RemediationActionKind::Quarantine,
                            clean_mode: Some(BatchCleanMode::Quarantine),
                            requires_elevation: true,
                            locking_processes: proc_dtos,
                            preview_commands: vec![format!("Quarantine({})", source_str)],
                            reversibility: "可从隔离区一键原位恢复（当前被进程占用）。".to_string(),
                            honest_space_label: "预检未通过（文件正被占用）".to_string(),
                            immediate_reclaim_bytes: 0,
                            staged_pending_bytes: 0,
                            quarantine_location_mode: None,
                            quarantine_destination: None,
                            retention_days: None,
                            warnings: Vec::new(),
                            companion_env_preview: None,
                        };
                    }
                    PrivilegedQuarantineResponse::ActionBlocked { code, message } => {
                        return ActionDryRunPlanDto {
                            can_execute: false,
                            blocked_code: Some(code),
                            blocked_reason: Some(message),
                            action_kind: RemediationActionKind::Quarantine,
                            clean_mode: Some(BatchCleanMode::Quarantine),
                            requires_elevation: true,
                            locking_processes: Vec::new(),
                            preview_commands: vec![format!("Quarantine({})", source_str)],
                            reversibility: "可从隔离区一键原位恢复（当前预检未通过）。".to_string(),
                            honest_space_label: "预检未通过（未改动磁盘）".to_string(),
                            immediate_reclaim_bytes: 0,
                            staged_pending_bytes: 0,
                            quarantine_location_mode: None,
                            quarantine_destination: None,
                            retention_days: None,
                            warnings: Vec::new(),
                            companion_env_preview: None,
                        };
                    }
                    _ => {}
                }
            }
        }

        // Helper is not currently connected: do NOT pop up a surprise UAC dialog on passive drawer
        // open. Provide an honest, actionable UAC-deferred preview using scanned metadata + VolumeProbe.
        let estimated_bytes = self.lookup_cached_allocated_bytes(canonical_vol, &source_str);
        let destination = match q_mgr.resolve_destination(&canonical, estimated_bytes) {
            Ok(d) => d,
            Err(err) => {
                return dry_run_error_plan(
                    RemediationActionKind::Quarantine,
                    true,
                    &err,
                    vec![format!("Quarantine({})", source_str)],
                    "可从隔离区一键原位恢复（当前预检未通过）。",
                );
            }
        };

        let is_cross = destination.location_mode == QuarantineLocationMode::CrossDrive;
        let retention_days = q_mgr.config().retention_days;
        let scope_note = if children_only {
            "（仅清空内部未占用子项，绝不移走目录本体）"
        } else {
            ""
        };
        let (immediate_reclaim_bytes, staged_pending_bytes) = if is_cross {
            (estimated_bytes, 0)
        } else {
            (0, estimated_bytes)
        };
        let honest_space_label = if is_cross {
            if estimated_bytes > 0 {
                format!(
                    "预计实释 {} {}（点击执行时按需 UAC 提权）",
                    canonical_vol,
                    format_bytes_rust(estimated_bytes)
                )
            } else {
                format!("按需 UAC 提权跨盘隔离至 {}", destination.destination_volume)
            }
        } else if estimated_bytes > 0 {
            format!(
                "预计同盘暂存 {}（点击执行时按需 UAC 提权）",
                format_bytes_rust(estimated_bytes)
            )
        } else {
            "按需 UAC 提权同盘暂存隔离".to_string()
        };

        let preview_commands = if is_cross {
            vec![
                format!(
                    "1. [UAC Helper · Preflight] 提权核验黑名单 + RestartManager 占用: {}{scope_note}",
                    source_str
                ),
                format!(
                    "2. [UAC Helper · Cross-Drive] 校验复制到跨盘隔离区: {}",
                    destination.quarantine_root.display()
                ),
                format!(
                    "3. [Reclaim] 校验通过后移除原件，立即释放 {} 空间（保留 {} 天可原位恢复）",
                    canonical_vol, retention_days
                ),
            ]
        } else {
            vec![
                format!(
                    "1. [UAC Helper · Preflight] 提权核验黑名单 + RestartManager 占用: {}{scope_note}",
                    source_str
                ),
                format!(
                    "2. [UAC Helper · Same-Drive] 原子移入同盘暂存隔离区: {}",
                    destination.quarantine_root.display()
                ),
                format!(
                    "3. [Honest Staging] 标记为「同盘暂存待清空」（保留 {} 天，到期仅提醒不静默删除）",
                    retention_days
                ),
            ]
        };

        ActionDryRunPlanDto {
            can_execute: true,
            blocked_code: None,
            blocked_reason: None,
            action_kind: RemediationActionKind::Quarantine,
            clean_mode: Some(BatchCleanMode::Quarantine),
            requires_elevation: true,
            locking_processes: Vec::new(),
            preview_commands,
            reversibility: format!(
                "高可逆：保留 {} 天观察期，可从「治理与安全网 → 隔离区」一键原位还原；到期永不静默自动删除。",
                retention_days
            ),
            honest_space_label,
            immediate_reclaim_bytes,
            staged_pending_bytes,
            quarantine_location_mode: Some(destination.location_mode),
            quarantine_destination: Some(destination.quarantine_root.display().to_string()),
            retention_days: Some(retention_days),
            warnings: vec![
                "该目录位于受 Windows 系统 ACL 保护路径，点击执行时将按需通过 UAC 拉起特权 Helper 完成实时占用核验与安全移入隔离区。".to_string(),
            ],
            companion_env_preview: None,
        }
    }

    fn preview_elevated_direct_delete(
        &self,
        canonical_vol: &str,
        source: &Path,
        children_only: bool,
    ) -> ActionDryRunPlanDto {
        let source_str = source.to_string_lossy();
        let guard = PathGuard::from_user_context(self.user_context());
        if let Err(err) = guard.ensure_delete_allowed(&source_str) {
            let mut p = dry_run_error_plan(
                RemediationActionKind::Quarantine,
                true,
                &err,
                vec![format!("DirectDelete({})", source_str)],
                "受系统保护黑名单拦截，禁止操作。",
            );
            p.clean_mode = Some(BatchCleanMode::DirectDelete);
            return p;
        }

        if self.is_elevated_helper_connected() {
            let op = PrivilegedQuarantineOp::PlanDirectDelete {
                source_path: source.to_path_buf(),
                children_only,
            };
            if let Ok(resp) = self.invoke_privileged_quarantine(&op) {
                match resp {
                    PrivilegedQuarantineResponse::PlanDirectDelete(d_plan) => {
                        return build_direct_delete_plan_dto_with_ctx(
                            canonical_vol,
                            d_plan,
                            true,
                            Some("该目录受系统 ACL 保护，已通过特权 Helper 完成实时占用预检。"),
                            Some(&self.process_close_context()),
                        );
                    }
                    PrivilegedQuarantineResponse::LockedByProcesses { processes, .. } => {
                        let proc_dtos = self.to_locking_process_dtos(processes);
                        return ActionDryRunPlanDto {
                            can_execute: false,
                            blocked_code: Some("locked_by_processes".to_string()),
                            blocked_reason: Some(format!(
                                "Restart Manager 检测到 {} 个进程正在占用目标文件，请先关闭后重试。",
                                proc_dtos.len()
                            )),
                            action_kind: RemediationActionKind::Quarantine,
                            clean_mode: Some(BatchCleanMode::DirectDelete),
                            requires_elevation: true,
                            locking_processes: proc_dtos,
                            preview_commands: vec![format!("DirectDelete({})", source_str)],
                            reversibility: "直接彻底清理预检未通过（当前被进程占用，未改动磁盘）。".to_string(),
                            honest_space_label: "预检未通过（文件正被占用）".to_string(),
                            immediate_reclaim_bytes: 0,
                            staged_pending_bytes: 0,
                            quarantine_location_mode: None,
                            quarantine_destination: None,
                            retention_days: None,
                            warnings: Vec::new(),
                            companion_env_preview: None,
                        };
                    }
                    PrivilegedQuarantineResponse::ActionBlocked { code, message } => {
                        return ActionDryRunPlanDto {
                            can_execute: false,
                            blocked_code: Some(code),
                            blocked_reason: Some(message),
                            action_kind: RemediationActionKind::Quarantine,
                            clean_mode: Some(BatchCleanMode::DirectDelete),
                            requires_elevation: true,
                            locking_processes: Vec::new(),
                            preview_commands: vec![format!("DirectDelete({})", source_str)],
                            reversibility: "直接彻底清理预检未通过（未改动磁盘）。".to_string(),
                            honest_space_label: "预检未通过（未改动磁盘）".to_string(),
                            immediate_reclaim_bytes: 0,
                            staged_pending_bytes: 0,
                            quarantine_location_mode: None,
                            quarantine_destination: None,
                            retention_days: None,
                            warnings: Vec::new(),
                            companion_env_preview: None,
                        };
                    }
                    _ => {}
                }
            }
        }

        let estimated_bytes = self.lookup_cached_allocated_bytes(canonical_vol, &source_str);
        let scope_note = if children_only {
            "（仅清空内部未占用子项，绝不删走目录本体）"
        } else {
            ""
        };
        let honest_space_label = if estimated_bytes > 0 {
            format!(
                "预计直接实释 {} {}（点击执行时按需 UAC 提权）",
                canonical_vol,
                format_bytes_rust(estimated_bytes)
            )
        } else {
            format!("按需 UAC 提权直接彻底清理（立即实释 {canonical_vol}）")
        };
        let preview_commands = vec![
            format!(
                "1. [UAC Helper · Preflight] 提权核验黑名单 + RestartManager 占用: {source_str}{scope_note}"
            ),
            "2. [UAC Helper · Direct Delete] 跳过隔离区复制，并行彻底删除未占用缓存文件".to_string(),
            format!(
                "3. [Reclaim & Audit] 立即释放 {canonical_vol} 空间，并写入不可变 audit_logs 审计台账"
            ),
        ];

        ActionDryRunPlanDto {
            can_execute: true,
            blocked_code: None,
            blocked_reason: None,
            action_kind: RemediationActionKind::Quarantine,
            clean_mode: Some(BatchCleanMode::DirectDelete),
            requires_elevation: true,
            locking_processes: Vec::new(),
            preview_commands,
            reversibility: "不可恢复：直接永久删除且不进隔离区；如需 7 天恢复缓冲请切回「移入隔离区」。".to_string(),
            honest_space_label,
            immediate_reclaim_bytes: estimated_bytes,
            staged_pending_bytes: 0,
            quarantine_location_mode: None,
            quarantine_destination: None,
            retention_days: None,
            warnings: vec![
                "该目录位于受 Windows 系统 ACL 保护路径，点击执行时将按需通过 UAC 拉起特权 Helper 完成实时占用核验与直接彻底清理。".to_string(),
            ],
            companion_env_preview: None,
        }
    }

    fn execute_quarantine_via_helper(
        &self,
        q_store: &mut QuarantineStore,
        source: &Path,
        children_only: bool,
        policy: QuarantineModePolicy,
    ) -> Result<QuarantineMoveReport, CommandError> {
        let moved_at_ms = current_epoch_ms_desktop();
        let op = PrivilegedQuarantineOp::ExecuteQuarantine {
            source_path: source.to_path_buf(),
            children_only,
            mode_policy: policy,
            moved_at_ms,
            lock_check_mode: LockCheckMode::StrictPreflight,
        };
        let resp = match self.invoke_privileged_quarantine(&op) {
            Ok(r) => r,
            Err(cmd_err) => {
                if let Ok(mut audit) = AuditLogStore::open_in_data_dir(self.data_dir()) {
                    let _ = audit.append(&NewAuditLog::failure(
                        AuditActionType::QuarantineMove,
                        source.display().to_string(),
                        format!(
                            "elevated helper quarantine failed [{}]: {}",
                            cmd_err.code, cmd_err.message
                        ),
                    ));
                }
                return Err(cmd_err);
            }
        };
        match resp {
            PrivilegedQuarantineResponse::ExecuteQuarantine(outcome) => q_store
                .record_quarantine_fs_outcome(&outcome)
                .map_err(map_action_err),
            PrivilegedQuarantineResponse::LockedByProcesses { path, processes } => {
                let err = ActionError::LockedByProcesses {
                    path: PathBuf::from(path),
                    processes,
                };
                Err(map_action_err(err))
            }
            PrivilegedQuarantineResponse::ActionBlocked { code, message } => {
                Err(CommandError::new(code, message))
            }
            other => Err(CommandError::new(
                "internal_error",
                format!("unexpected Helper quarantine response: {other:?}"),
            )),
        }
    }

    fn execute_quarantine_via_helper_action_err(
        &self,
        q_store: &mut QuarantineStore,
        source: &Path,
        children_only: bool,
        policy: QuarantineModePolicy,
    ) -> Result<QuarantineMoveReport, ActionError> {
        let moved_at_ms = current_epoch_ms_desktop();
        let op = PrivilegedQuarantineOp::ExecuteQuarantine {
            source_path: source.to_path_buf(),
            children_only,
            mode_policy: policy,
            moved_at_ms,
            lock_check_mode: LockCheckMode::FastTryAndLazyDiagnose,
        };
        let resp = self.invoke_privileged_quarantine(&op).map_err(|cmd_err| {
            ActionError::UnsupportedQuarantineTarget {
                path: source.to_path_buf(),
                reason: format!("[{}] {}", cmd_err.code, cmd_err.message),
            }
        })?;
        match resp {
            PrivilegedQuarantineResponse::ExecuteQuarantine(outcome) => {
                q_store.record_quarantine_fs_outcome(&outcome)
            }
            PrivilegedQuarantineResponse::LockedByProcesses { path, processes } => {
                Err(ActionError::LockedByProcesses {
                    path: PathBuf::from(path),
                    processes,
                })
            }
            PrivilegedQuarantineResponse::ActionBlocked { message, .. } => {
                Err(ActionError::UnsupportedQuarantineTarget {
                    path: source.to_path_buf(),
                    reason: message,
                })
            }
            other => Err(ActionError::UnsupportedQuarantineTarget {
                path: source.to_path_buf(),
                reason: format!("unexpected Helper quarantine response: {other:?}"),
            }),
        }
    }

    fn execute_direct_delete_via_helper(
        &self,
        q_store: &mut QuarantineStore,
        source: &Path,
        children_only: bool,
    ) -> Result<DirectDeleteReport, CommandError> {
        let deleted_at_ms = current_epoch_ms_desktop();
        let op = PrivilegedQuarantineOp::ExecuteDirectDelete {
            source_path: source.to_path_buf(),
            children_only,
            deleted_at_ms,
            lock_check_mode: LockCheckMode::StrictPreflight,
        };
        let resp = match self.invoke_privileged_quarantine(&op) {
            Ok(r) => r,
            Err(cmd_err) => {
                if let Ok(mut audit) = AuditLogStore::open_in_data_dir(self.data_dir()) {
                    let _ = audit.append(&NewAuditLog::failure(
                        AuditActionType::DirectDelete,
                        source.display().to_string(),
                        format!(
                            "elevated helper direct delete failed [{}]: {}",
                            cmd_err.code, cmd_err.message
                        ),
                    ));
                }
                return Err(cmd_err);
            }
        };
        match resp {
            PrivilegedQuarantineResponse::ExecuteDirectDelete(outcome) => q_store
                .record_direct_delete_fs_outcome(&outcome, deleted_at_ms)
                .map_err(map_action_err),
            PrivilegedQuarantineResponse::LockedByProcesses { path, processes } => {
                let err = ActionError::LockedByProcesses {
                    path: PathBuf::from(path),
                    processes,
                };
                Err(map_action_err(err))
            }
            PrivilegedQuarantineResponse::ActionBlocked { code, message } => {
                Err(CommandError::new(code, message))
            }
            other => Err(CommandError::new(
                "internal_error",
                format!("unexpected Helper direct delete response: {other:?}"),
            )),
        }
    }

    fn execute_direct_delete_via_helper_action_err(
        &self,
        q_store: &mut QuarantineStore,
        source: &Path,
        children_only: bool,
    ) -> Result<DirectDeleteReport, ActionError> {
        let deleted_at_ms = current_epoch_ms_desktop();
        let op = PrivilegedQuarantineOp::ExecuteDirectDelete {
            source_path: source.to_path_buf(),
            children_only,
            deleted_at_ms,
            lock_check_mode: LockCheckMode::FastTryAndLazyDiagnose,
        };
        let resp = self.invoke_privileged_quarantine(&op).map_err(|cmd_err| {
            ActionError::UnsupportedQuarantineTarget {
                path: source.to_path_buf(),
                reason: format!("[{}] {}", cmd_err.code, cmd_err.message),
            }
        })?;
        match resp {
            PrivilegedQuarantineResponse::ExecuteDirectDelete(outcome) => {
                q_store.record_direct_delete_fs_outcome(&outcome, deleted_at_ms)
            }
            PrivilegedQuarantineResponse::LockedByProcesses { path, processes } => {
                Err(ActionError::LockedByProcesses {
                    path: PathBuf::from(path),
                    processes,
                })
            }
            PrivilegedQuarantineResponse::ActionBlocked { message, .. } => {
                Err(ActionError::UnsupportedQuarantineTarget {
                    path: source.to_path_buf(),
                    reason: message,
                })
            }
            other => Err(ActionError::UnsupportedQuarantineTarget {
                path: source.to_path_buf(),
                reason: format!("unexpected Helper direct delete response: {other:?}"),
            }),
        }
    }

    /// Captures the live normal-privilege UI [`ProcessCloseContext`] (UI PID, session, user SID,
    /// active Helper PID if connected, `%WINDIR%`) for [`ProcessCloseGuard`] evaluation.
    pub fn process_close_context(&self) -> ProcessCloseContext {
        let helper_pid = self.get_helper_status().helper_pid;
        ProcessCloseContext::for_current_process(&self.user_context().user_sid, helper_pid)
    }

    /// Maps Restart Manager locking processes to frontend DTOs with authoritative
    /// `can_graceful_close` and decimal string `process_start_time_100ns` (Spec 05 §6.1 #7).
    pub fn to_locking_process_dtos(
        &self,
        processes: Vec<LockingProcess>,
    ) -> Vec<LockingProcessDto> {
        let ctx = self.process_close_context();
        processes
            .into_iter()
            .map(|p| LockingProcessDto::from_process(p, &ctx))
            .collect()
    }

    /// Sends a strictly guarded normal-privilege `WM_CLOSE` to a non-system user-mode process
    /// locking `target_path`, waits up to `wait_timeout_ms` (`500..=8000`, default `3000`),
    /// re-runs Windows Restart Manager lock detection, and appends an immutable `audit_logs` entry
    /// (E2.5, Spec 05 §6.1 & §6.2).
    pub fn graceful_close_locking_process(
        &self,
        pid: u32,
        process_start_time_100ns: &str,
        target_path: &str,
        wait_timeout_ms: Option<u64>,
    ) -> Result<GracefulCloseResultDto, CommandError> {
        let rm = WindowsRestartManager;
        let ctx = self.process_close_context();
        self.graceful_close_locking_process_with(
            pid,
            process_start_time_100ns,
            target_path,
            wait_timeout_ms,
            &rm,
            &ctx,
        )
    }

    pub(crate) fn graceful_close_locking_process_with<L: LockInspector>(
        &self,
        pid: u32,
        process_start_time_100ns: &str,
        target_path: &str,
        wait_timeout_ms: Option<u64>,
        lock_inspector: &L,
        ctx: &ProcessCloseContext,
    ) -> Result<GracefulCloseResultDto, CommandError> {
        let trimmed_target = target_path.trim();
        if trimmed_target.is_empty() {
            return Err(CommandError::new("invalid_request", "target_path 不能为空"));
        }
        let expected_start_time = process_start_time_100ns
            .trim()
            .parse::<u64>()
            .map_err(|_| {
                CommandError::new(
                    "invalid_request",
                    "process_start_time_100ns 必须为无符号 64 位十进制字符串",
                )
            })?;
        if expected_start_time == 0 {
            return Err(CommandError::new(
                "invalid_request",
                "process_start_time_100ns 不可为 0（防 PID 复用强校验要求有效启动时间戳）",
            ));
        }

        let target = Path::new(trimmed_target);
        let lock_opts = LockCheckOptions::default();

        // Always re-query Restart Manager authoritatively on the backend so we NEVER trust
        // frontend-provided app_type, service_short_name, or can_graceful_close flags.
        let initial_report = lock_inspector
            .inspect_path(target, &lock_opts)
            .map_err(|err| {
                CommandError::with_detail(err.code(), err.to_string(), trimmed_target)
            })?;

        let matched = initial_report
            .processes
            .iter()
            .find(|p| p.pid == pid && p.process_start_time_100ns == expected_start_time)
            .cloned();

        let (outcome, app_name, message, remaining_raw) = match matched {
            None => {
                // Target process is no longer holding any lock on `target_path`.
                let fallback_name = initial_report
                    .processes
                    .iter()
                    .find(|p| p.pid == pid)
                    .map(|p| p.app_name.clone())
                    .unwrap_or_else(|| format!("PID {pid}"));
                let msg = format!(
                    "未检测到 PID {pid}（匹配原启动时间戳）仍在占用目标路径，已同步刷新占用状态。"
                );
                (
                    GracefulCloseOutcome::Exited,
                    fallback_name,
                    msg,
                    initial_report.processes,
                )
            }
            Some(proc_info) => {
                let exec =
                    graceful_close_process(&proc_info, expected_start_time, ctx, wait_timeout_ms);
                let recheck = lock_inspector
                    .inspect_path(target, &lock_opts)
                    .map(|rep| rep.processes)
                    .unwrap_or_else(|_| initial_report.processes.clone());
                (exec.outcome, exec.app_name, exec.message, recheck)
            }
        };

        let remaining_locking_processes: Vec<LockingProcessDto> = remaining_raw
            .into_iter()
            .map(|p| LockingProcessDto::from_process(p, ctx))
            .collect();

        // Append immutable audit record for every graceful close attempt.
        let audit_detail = format!(
            "pid={} app={} start_time={} outcome={} remaining_locks={} detail={}",
            pid,
            app_name,
            expected_start_time,
            outcome.as_str(),
            remaining_locking_processes.len(),
            message
        );
        if let Ok(mut audit_store) = AuditLogStore::open_in_data_dir(self.data_dir()) {
            let entry = if matches!(outcome, GracefulCloseOutcome::Exited) {
                NewAuditLog::success(
                    AuditActionType::GracefulProcessClose,
                    trimmed_target,
                    audit_detail,
                    0,
                )
            } else {
                NewAuditLog::failure(
                    AuditActionType::GracefulProcessClose,
                    trimmed_target,
                    audit_detail,
                )
            };
            let _ = audit_store.append(&entry);
        }

        Ok(GracefulCloseResultDto {
            outcome: outcome.as_str().to_string(),
            pid,
            app_name,
            message,
            remaining_locking_processes,
        })
    }

    /// Sends strictly guarded normal-privilege `WM_CLOSE` to a batch of up to 16 unique
    /// non-system user-mode processes locking `target_path`, shares ONE `wait_timeout_ms`
    /// deadline window across all notified processes, performs ONE Restart Manager re-check
    /// at the end, and appends an independent immutable `audit_logs` record per target
    /// (E3.1, Spec 06 §2.5).
    pub fn graceful_close_locking_processes_batch(
        &self,
        targets: Vec<GracefulCloseTargetInput>,
        target_path: &str,
        wait_timeout_ms: Option<u64>,
    ) -> Result<GracefulCloseBatchResultDto, CommandError> {
        let rm = WindowsRestartManager;
        let ctx = self.process_close_context();
        self.graceful_close_locking_processes_batch_with(
            targets,
            target_path,
            wait_timeout_ms,
            &rm,
            &ctx,
        )
    }

    pub(crate) fn graceful_close_locking_processes_batch_with<L: LockInspector>(
        &self,
        targets: Vec<GracefulCloseTargetInput>,
        target_path: &str,
        wait_timeout_ms: Option<u64>,
        lock_inspector: &L,
        ctx: &ProcessCloseContext,
    ) -> Result<GracefulCloseBatchResultDto, CommandError> {
        let trimmed_target = target_path.trim();
        if trimmed_target.is_empty() {
            return Err(CommandError::new("invalid_request", "target_path 不能为空"));
        }
        if targets.is_empty() {
            return Err(CommandError::new(
                "invalid_request",
                "targets 不能为空（至少需要指定 1 个占用进程）",
            ));
        }

        // Parse & deduplicate by (pid, expected_start_time_100ns) preserving order.
        let mut dedup_targets: Vec<(u32, u64)> = Vec::with_capacity(targets.len());
        let mut seen: HashSet<(u32, u64)> = HashSet::with_capacity(targets.len());
        for t in targets {
            let expected_start_time =
                t.process_start_time_100ns
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| {
                        CommandError::new(
                            "invalid_request",
                            "process_start_time_100ns 必须为无符号 64 位十进制字符串",
                        )
                    })?;
            if expected_start_time == 0 {
                return Err(CommandError::new(
                    "invalid_request",
                    "process_start_time_100ns 不可为 0（防 PID 复用强校验要求有效启动时间戳）",
                ));
            }
            if seen.insert((t.pid, expected_start_time)) {
                dedup_targets.push((t.pid, expected_start_time));
            }
        }

        if dedup_targets.len() > MAX_GRACEFUL_CLOSE_BATCH_TARGETS {
            return Err(CommandError::new(
                "invalid_request",
                format!(
                    "单批温和关闭目标数量不能超过 {MAX_GRACEFUL_CLOSE_BATCH_TARGETS} 个（当前去重后 {} 个）",
                    dedup_targets.len()
                ),
            ));
        }

        let target = Path::new(trimmed_target);
        let lock_opts = LockCheckOptions::default();

        // Always re-query Restart Manager authoritatively on the backend first.
        let initial_report = lock_inspector
            .inspect_path(target, &lock_opts)
            .map_err(|err| {
                CommandError::with_detail(err.code(), err.to_string(), trimmed_target)
            })?;

        struct BatchSlotOutcome {
            outcome: GracefulCloseOutcome,
            pid: u32,
            expected_start_time: u64,
            app_name: String,
            message: String,
        }

        let mut slot_results: Vec<Option<BatchSlotOutcome>> =
            (0..dedup_targets.len()).map(|_| None).collect();
        let mut matched_slots: Vec<usize> = Vec::new();
        let mut matched_batch: Vec<(LockingProcess, u64)> = Vec::new();

        for (slot_idx, &(pid, expected_start_time)) in dedup_targets.iter().enumerate() {
            let matched = initial_report
                .processes
                .iter()
                .find(|p| p.pid == pid && p.process_start_time_100ns == expected_start_time)
                .cloned();
            match matched {
                None => {
                    let fallback_name = initial_report
                        .processes
                        .iter()
                        .find(|p| p.pid == pid)
                        .map(|p| p.app_name.clone())
                        .unwrap_or_else(|| format!("PID {pid}"));
                    let msg = format!(
                        "未检测到 PID {pid}（匹配原启动时间戳）仍在占用目标路径，已同步刷新占用状态。"
                    );
                    slot_results[slot_idx] = Some(BatchSlotOutcome {
                        outcome: GracefulCloseOutcome::Exited,
                        pid,
                        expected_start_time,
                        app_name: fallback_name,
                        message: msg,
                    });
                }
                Some(proc_info) => {
                    matched_slots.push(slot_idx);
                    matched_batch.push((proc_info, expected_start_time));
                }
            }
        }

        let remaining_raw = if !matched_batch.is_empty() {
            let execs = graceful_close_processes_batch(&matched_batch, ctx, wait_timeout_ms);
            for (idx, exec) in matched_slots.into_iter().zip(execs) {
                let (_, expected_start_time) = dedup_targets[idx];
                slot_results[idx] = Some(BatchSlotOutcome {
                    outcome: exec.outcome,
                    pid: exec.pid,
                    expected_start_time,
                    app_name: exec.app_name,
                    message: exec.message,
                });
            }
            // Perform ONLY ONE Restart Manager re-check after the shared wait deadline finishes.
            lock_inspector
                .inspect_path(target, &lock_opts)
                .map(|rep| rep.processes)
                .unwrap_or_else(|_| initial_report.processes.clone())
        } else {
            initial_report.processes
        };

        let remaining_locking_processes: Vec<LockingProcessDto> = remaining_raw
            .into_iter()
            .map(|p| LockingProcessDto::from_process(p, ctx))
            .collect();

        let mut exited_count = 0usize;
        let mut still_running_count = 0usize;
        let mut no_window_count = 0usize;
        let mut blocked_count = 0usize;
        let mut results: Vec<GracefulCloseBatchItemDto> = Vec::with_capacity(dedup_targets.len());

        let mut audit_store_opt = AuditLogStore::open_in_data_dir(self.data_dir()).ok();

        for item in slot_results.into_iter().flatten() {
            let BatchSlotOutcome {
                outcome,
                pid,
                expected_start_time,
                app_name,
                message,
            } = item;
            match outcome {
                GracefulCloseOutcome::Exited => exited_count += 1,
                GracefulCloseOutcome::StillRunning => still_running_count += 1,
                GracefulCloseOutcome::NoClosableWindow => no_window_count += 1,
                GracefulCloseOutcome::Blocked => blocked_count += 1,
            }

            if let Some(ref mut audit_store) = audit_store_opt {
                let audit_detail = format!(
                    "batch=true pid={} app={} start_time={} outcome={} remaining_locks={} detail={}",
                    pid,
                    app_name,
                    expected_start_time,
                    outcome.as_str(),
                    remaining_locking_processes.len(),
                    message
                );
                let entry = if matches!(outcome, GracefulCloseOutcome::Exited) {
                    NewAuditLog::success(
                        AuditActionType::GracefulProcessClose,
                        trimmed_target,
                        audit_detail,
                        0,
                    )
                } else {
                    NewAuditLog::failure(
                        AuditActionType::GracefulProcessClose,
                        trimmed_target,
                        audit_detail,
                    )
                };
                let _ = audit_store.append(&entry);
            }

            results.push(GracefulCloseBatchItemDto {
                pid,
                app_name,
                outcome: outcome.as_str().to_string(),
                message,
            });
        }

        let mut parts: Vec<String> = Vec::new();
        if exited_count > 0 {
            parts.push(format!("已安全退出 {exited_count} 个"));
        }
        if still_running_count > 0 {
            parts.push(format!("仍在运行 {still_running_count} 个"));
        }
        if no_window_count > 0 {
            parts.push(format!("无可见窗口 {no_window_count} 个"));
        }
        if blocked_count > 0 {
            parts.push(format!("安全策略拦截 {blocked_count} 个"));
        }
        let outcome_summary = if parts.is_empty() {
            "未处理任何进程".to_string()
        } else {
            parts.join("，")
        };
        let remaining_summary = if remaining_locking_processes.is_empty() {
            "目标路径已解除全部进程占用".to_string()
        } else {
            format!(
                "当前仍有 {} 个进程占用目标路径",
                remaining_locking_processes.len()
            )
        };
        let summary = format!("批量温和关闭完成：{outcome_summary}；{remaining_summary}。");

        Ok(GracefulCloseBatchResultDto {
            exited_count,
            still_running_count,
            no_window_count,
            blocked_count,
            results,
            remaining_locking_processes,
            summary,
        })
    }
}

pub(crate) fn current_epoch_ms_desktop() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
fn build_quarantine_plan_dto(
    canonical_vol: &str,
    q_plan: QuarantinePlan,
    requires_elevation: bool,
    extra_warning: Option<&str>,
) -> ActionDryRunPlanDto {
    build_quarantine_plan_dto_with_ctx(
        canonical_vol,
        q_plan,
        requires_elevation,
        extra_warning,
        None,
    )
}

fn build_quarantine_plan_dto_with_ctx(
    canonical_vol: &str,
    q_plan: QuarantinePlan,
    requires_elevation: bool,
    extra_warning: Option<&str>,
    close_ctx: Option<&ProcessCloseContext>,
) -> ActionDryRunPlanDto {
    let is_cross = q_plan.destination.location_mode == QuarantineLocationMode::CrossDrive;
    let empty_children = q_plan.children_only && q_plan.file_count == 0 && q_plan.dir_count == 0;
    let locking_processes: Vec<LockingProcessDto> = if empty_children {
        q_plan
            .locking_processes
            .into_iter()
            .map(|p| match close_ctx {
                Some(ctx) => LockingProcessDto::from_process(p, ctx),
                None => LockingProcessDto::from(p),
            })
            .collect()
    } else {
        Vec::new()
    };
    let honest_space_label = if empty_children {
        "当前无可清理子项".to_string()
    } else if is_cross {
        format!(
            "实释 {} {}（跨盘隔离立即生效）",
            canonical_vol,
            format_bytes_rust(q_plan.immediate_reclaim_bytes)
        )
    } else {
        format!(
            "同盘暂存 {}（清空隔离区后实释 {}）",
            format_bytes_rust(q_plan.staged_pending_bytes),
            canonical_vol
        )
    };
    let scope_note = if q_plan.children_only {
        "（仅清空内部未占用子项，绝不移走目录本体）"
    } else {
        ""
    };
    let elev_prefix = if requires_elevation {
        "[UAC Helper] "
    } else {
        ""
    };
    let preview_commands = if empty_children {
        Vec::new()
    } else if is_cross {
        vec![
            format!(
                "1. [Preflight] {elev_prefix}核验黑名单 + RestartManager 进程占用: {}{scope_note}",
                q_plan.orig_path
            ),
            format!(
                "2. [Cross-Drive] {elev_prefix}校验复制到跨盘隔离区: {} ({} 文件)",
                q_plan.destination.quarantine_root.display(),
                q_plan.file_count
            ),
            format!(
                "3. [Reclaim] 校验通过后移除原件，立即释放 {} {}（保留 {} 天观察期，到期仅提醒不静默删除）",
                canonical_vol,
                format_bytes_rust(q_plan.immediate_reclaim_bytes),
                q_plan.retention_days
            ),
        ]
    } else {
        vec![
            format!(
                "1. [Preflight] {elev_prefix}核验黑名单 + RestartManager 进程占用: {}{scope_note}",
                q_plan.orig_path
            ),
            format!(
                "2. [Same-Drive] {elev_prefix}毫秒级原子移入同盘暂存隔离区: {}",
                q_plan.destination.quarantine_root.display()
            ),
            format!(
                "3. [Honest Staging] 当前 {} 立即释放 0 B，{} 标记为「同盘暂存待清空」（保留 {} 天，到期仅提醒）",
                canonical_vol,
                format_bytes_rust(q_plan.staged_pending_bytes),
                q_plan.retention_days
            ),
        ]
    };
    let mut warnings = q_plan.warnings;
    if let Some(w) = extra_warning {
        warnings.push(w.to_string());
    }
    let blocked_reason = if empty_children {
        if !locking_processes.is_empty() {
            Some(
                "目录内全部子项均正被进程占用，已自动跳过并保持源目录本体完整；请关闭占用进程或切换至官方服务清理方案后重试。"
                    .to_string(),
            )
        } else {
            Some(
                "目录内暂无可清理的未占用子项（活跃占用或受保护项已自动跳过，源目录本体保持完整）。"
                    .to_string(),
            )
        }
    } else {
        None
    };
    ActionDryRunPlanDto {
        can_execute: !empty_children,
        blocked_code: if empty_children {
            Some("nothing_to_clean".to_string())
        } else {
            None
        },
        blocked_reason,
        action_kind: RemediationActionKind::Quarantine,
        clean_mode: Some(BatchCleanMode::Quarantine),
        requires_elevation,
        locking_processes,
        preview_commands,
        reversibility: format!(
            "高可逆：保留 {} 天观察期，可从「治理与安全网 → 隔离区」一键还原。",
            q_plan.retention_days
        ),
        honest_space_label,
        immediate_reclaim_bytes: q_plan.immediate_reclaim_bytes,
        staged_pending_bytes: q_plan.staged_pending_bytes,
        quarantine_location_mode: Some(q_plan.destination.location_mode),
        quarantine_destination: Some(q_plan.destination.quarantine_root.display().to_string()),
        retention_days: Some(q_plan.retention_days),
        warnings,
        companion_env_preview: None,
    }
}

fn build_direct_delete_plan_dto_with_ctx(
    canonical_vol: &str,
    d_plan: DirectDeletePlan,
    requires_elevation: bool,
    extra_warning: Option<&str>,
    close_ctx: Option<&ProcessCloseContext>,
) -> ActionDryRunPlanDto {
    let empty_children = d_plan.children_only && d_plan.file_count == 0 && d_plan.dir_count == 0;
    let locking_processes: Vec<LockingProcessDto> = if empty_children {
        d_plan
            .locking_processes
            .into_iter()
            .map(|p| match close_ctx {
                Some(ctx) => LockingProcessDto::from_process(p, ctx),
                None => LockingProcessDto::from(p),
            })
            .collect()
    } else {
        Vec::new()
    };
    let honest_space_label = if empty_children {
        "当前无可清理子项".to_string()
    } else {
        format!(
            "直接实释 {} {}（不经隔离区）",
            canonical_vol,
            format_bytes_rust(d_plan.size_bytes)
        )
    };
    let scope_note = if d_plan.children_only {
        "（仅清空内部未占用子项，绝不删走目录本体）"
    } else {
        ""
    };
    let elev_prefix = if requires_elevation {
        "[UAC Helper] "
    } else {
        ""
    };
    let preview_commands = if empty_children {
        Vec::new()
    } else {
        vec![
            format!(
                "1. [Preflight] {elev_prefix}核验黑名单 + RestartManager 进程占用: {}{scope_note}",
                d_plan.orig_path
            ),
            format!(
                "2. [Direct Delete] {elev_prefix}跳过隔离区复制，并行彻底删除 {} 文件 / {} 目录",
                d_plan.file_count, d_plan.dir_count
            ),
            format!(
                "3. [Reclaim & Audit] 立即释放 {} {}，并写入不可变 audit_logs 审计台账",
                canonical_vol,
                format_bytes_rust(d_plan.size_bytes)
            ),
        ]
    };
    let mut warnings = d_plan.warnings;
    if let Some(w) = extra_warning {
        warnings.push(w.to_string());
    }
    let blocked_reason = if empty_children {
        if !locking_processes.is_empty() {
            Some(
                "目录内全部子项均正被进程占用，已自动跳过并保持源目录本体完整；请关闭占用进程或切换至官方服务清理方案后重试。"
                    .to_string(),
            )
        } else {
            Some(
                "目录内暂无可清理的未占用子项（活跃占用或受保护项已自动跳过，源目录本体保持完整）。"
                    .to_string(),
            )
        }
    } else {
        None
    };
    ActionDryRunPlanDto {
        can_execute: !empty_children,
        blocked_code: if empty_children {
            Some("nothing_to_clean".to_string())
        } else {
            None
        },
        blocked_reason,
        action_kind: RemediationActionKind::Quarantine,
        clean_mode: Some(BatchCleanMode::DirectDelete),
        requires_elevation,
        locking_processes,
        preview_commands,
        reversibility:
            "不可恢复：直接永久删除且不进隔离区；如需 7 天恢复缓冲请切回「移入隔离区」。"
                .to_string(),
        honest_space_label,
        immediate_reclaim_bytes: if empty_children { 0 } else { d_plan.size_bytes },
        staged_pending_bytes: 0,
        quarantine_location_mode: None,
        quarantine_destination: None,
        retention_days: None,
        warnings,
        companion_env_preview: None,
    }
}

fn build_command_template_from_req(
    req: &RemediationActionRequest,
    canonical_vol: &str,
) -> Result<CommandTemplate, CommandError> {
    build_command_template_with_wsl_distro(req, canonical_vol).map(|(tpl, _)| tpl)
}

fn build_command_template_with_wsl_distro(
    req: &RemediationActionRequest,
    canonical_vol: &str,
) -> Result<(CommandTemplate, Option<String>), CommandError> {
    let tid = req
        .template_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CommandError::new("invalid_request", "缺少白名单命令 template_id"))?;
    let mut params = req.template_params.clone();
    let mut compact_wsl_distro: Option<String> = None;
    if tid == "compact_vhdx" {
        if !params.contains_key("vhdx_path") {
            params.insert("vhdx_path".to_string(), req.full_path.clone());
        }
        // Optional single-distro termination selector (executed in normal-privilege UI before
        // sending `shutdown_wsl_first: false` to the privileged backend; Spec 08 §5.4).
        if let Some(raw_distro) = params
            .remove("wsl_distro")
            .or_else(|| params.remove("distro"))
        {
            let trimmed = raw_distro.trim();
            if !trimmed.is_empty() {
                compact_wsl_distro =
                    Some(validate_wsl_distro_name(trimmed).map_err(map_action_err)?);
            }
        }
    }
    if tid == "wsl_manage_move" {
        if let Some(tp) = req
            .target_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            params.insert("target_dir".to_string(), tp.to_string());
        }
    }
    if tid == "vssadmin_resize_shadowstorage" {
        params
            .entry("for_volume".to_string())
            .or_insert_with(|| canonical_vol.to_string());
        params
            .entry("on_volume".to_string())
            .or_insert_with(|| canonical_vol.to_string());
        if !params.contains_key("max_size_percent") && !params.contains_key("max_size_mb") {
            params.insert("max_size_percent".to_string(), "5".to_string());
        }
    }
    if tid == "empty_recycle_bin" && params.get("volume").is_none_or(|v| v.trim().is_empty()) {
        params.insert("volume".to_string(), canonical_vol.to_string());
    }
    let tpl = CommandTemplate::from_template_id(tid, &params).map_err(map_action_err)?;
    Ok((tpl, compact_wsl_distro))
}

fn is_dism_reset_base_confirmed(req: &RemediationActionRequest) -> bool {
    match req.confirm_dism_reset_base {
        Some(true) => true,
        Some(false) => false,
        None => req
            .accepted_confirmation_keys
            .iter()
            .any(|k| k.trim() == CONFIRM_DISM_RESET_BASE),
    }
}

fn build_command_dry_run<P, VH, R>(
    req: &RemediationActionRequest,
    canonical_vol: &str,
    cmd_exec: &CommandExecutor<P, VH, R>,
) -> ActionDryRunPlanDto
where
    P: core_actions::ProcessRunner,
    VH: core_actions::VhdxCompactor,
    R: core_actions::RecycleBinCleaner,
{
    let tid_hint = req.template_id.as_deref().unwrap_or("");
    let template = match build_command_template_from_req(req, canonical_vol) {
        Ok(t) => t,
        Err(err) => {
            let friendly_reason = if tid_hint == "pnputil_delete_old_drivers"
                && req
                    .template_params
                    .get("oem_inf_names")
                    .map(|s| s.trim().is_empty())
                    .unwrap_or(true)
            {
                "请在上方勾选要清理的历史旧驱动包（oemN.inf）；若列表为空则说明当前无未绑定的历史旧驱动，无需清理。"
                    .to_string()
            } else {
                err.message
            };
            let preview_line = if tid_hint == "pnputil_delete_old_drivers" {
                "pnputil.exe /delete-driver <请勾选上方第三方旧驱动 oemN.inf>".to_string()
            } else {
                format!("Template({tid_hint}) — 请补全必需结构化参数")
            };
            return ActionDryRunPlanDto {
                can_execute: false,
                blocked_code: Some(err.code),
                blocked_reason: Some(friendly_reason),
                action_kind: RemediationActionKind::Command,
                clean_mode: None,
                requires_elevation: template_requires_elevation(tid_hint),
                locking_processes: Vec::new(),
                preview_commands: vec![preview_line],
                reversibility: command_reversibility(tid_hint).to_string(),
                honest_space_label: "等待选择目标参数".to_string(),
                immediate_reclaim_bytes: 0,
                staged_pending_bytes: 0,
                quarantine_location_mode: None,
                quarantine_destination: None,
                retention_days: None,
                warnings: Vec::new(),
                companion_env_preview: None,
            };
        }
    };

    let requires_elevation = template.requires_elevation();
    match cmd_exec.plan(&template) {
        Ok(plan) => {
            let mut warnings = Vec::new();
            if let Some(expectation) = command_space_expectation_warning(&plan.template_id) {
                warnings.push(expectation.to_string());
            }
            if requires_elevation {
                warnings
                    .push("该操作需要管理员权限，执行时将按需弹出 Windows UAC 确认。".to_string());
            }
            ActionDryRunPlanDto {
                can_execute: true,
                blocked_code: None,
                blocked_reason: None,
                action_kind: RemediationActionKind::Command,
                clean_mode: None,
                requires_elevation: plan.requires_elevation,
                locking_processes: Vec::new(),
                preview_commands: plan.preview_commands,
                reversibility: command_reversibility(&plan.template_id).to_string(),
                honest_space_label: command_honest_space_label(&plan.template_id).to_string(),
                immediate_reclaim_bytes: 0,
                staged_pending_bytes: 0,
                quarantine_location_mode: None,
                quarantine_destination: None,
                retention_days: None,
                warnings,
                companion_env_preview: None,
            }
        }
        Err(err) => dry_run_error_plan(
            RemediationActionKind::Command,
            requires_elevation,
            &err,
            vec![format!("CommandTemplate({})", template.template_id())],
            command_reversibility(template.template_id()),
        ),
    }
}

/// Hard execution timeout for normal-privilege `wsl.exe` stop (`--terminate` / `--shutdown`)
/// before elevated VHDX compaction so a hung WSL2/Docker VM can never permanently stall
/// `DesktopState::action_write_lock`.
pub(crate) const INTERACTIVE_WSL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(15);

/// Resolves `wsl.exe` strictly from trusted absolute Windows locations, refusing any relative
/// lookup (which Win32 `CreateProcessW` would resolve against `diskpulse.exe`'s directory or CWD).
pub(crate) fn resolve_trusted_wsl_executable(
    system_root: Option<&Path>,
    local_app_data: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(sys_root) = system_root.filter(|p| p.is_absolute()) {
        let sys32_wsl = sys_root.join("System32").join("wsl.exe");
        if sys32_wsl.is_file() {
            return Some(sys32_wsl);
        }
    }
    if let Some(local_app) = local_app_data.filter(|p| p.is_absolute()) {
        let winapps_wsl = local_app
            .join("Microsoft")
            .join("WindowsApps")
            .join("wsl.exe");
        if winapps_wsl.is_file() {
            return Some(winapps_wsl);
        }
    }
    None
}

pub(crate) fn resolve_user_wsl_executable(
    user_ctx: &core_protocol::UserContext,
) -> Option<PathBuf> {
    let system_root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let local_app_data = if !user_ctx.local_app_data.trim().is_empty() {
        Some(PathBuf::from(user_ctx.local_app_data.trim()))
    } else {
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
    };
    resolve_trusted_wsl_executable(Some(&system_root), local_app_data.as_deref())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WslStopTarget {
    TerminateDistro(String),
    ShutdownAll,
}

fn run_interactive_wsl_stop(
    user_ctx: &core_protocol::UserContext,
    target: &WslStopTarget,
) -> core_actions::CommandStepResult {
    let wsl_path = resolve_user_wsl_executable(user_ctx);
    match target {
        WslStopTarget::TerminateDistro(distro) => run_interactive_wsl_shutdown_with_timeout(
            wsl_path.as_deref(),
            &["--terminate", distro.as_str()],
            INTERACTIVE_WSL_SHUTDOWN_TIMEOUT,
            Duration::ZERO,
        ),
        WslStopTarget::ShutdownAll => run_interactive_wsl_shutdown_with_timeout(
            wsl_path.as_deref(),
            &["--shutdown"],
            INTERACTIVE_WSL_SHUTDOWN_TIMEOUT,
            Duration::ZERO,
        ),
    }
}

fn run_interactive_wsl_shutdown_with_timeout(
    wsl_path: Option<&Path>,
    args: &[&str],
    timeout: Duration,
    settle_delay: Duration,
) -> core_actions::CommandStepResult {
    let args_joined = args.join(" ");
    let Some(exe_path) = wsl_path else {
        return core_actions::CommandStepResult {
            step_label: format!("在当前用户会话执行 wsl.exe {args_joined}"),
            command_preview: format!(r"%SystemRoot%\System32\wsl.exe {args_joined}"),
            exit_code: None,
            stdout: String::new(),
            stderr: "未在受信任系统路径（%SystemRoot%\\System32\\wsl.exe 或 %LOCALAPPDATA%\\Microsoft\\WindowsApps\\wsl.exe）找到 wsl.exe（拒绝从当前目录或程序目录加载）".to_string(),
            success: false,
        };
    };

    let program_str = exe_path.to_string_lossy().into_owned();
    let preview = format!("{program_str} {args_joined}");
    let invocation = ProcessInvocation {
        step_label: format!("在当前用户会话执行 wsl.exe {args_joined} 释放虚拟盘句柄"),
        program: program_str,
        args: args.iter().map(|s| (*s).to_string()).collect(),
        allow_nonzero_exit: true,
    };
    let runner = WindowsProcessRunner;

    match runner.run_raw_with_timeout_and_env("compact_vhdx", &invocation, timeout, &[]) {
        Ok(raw) => {
            let stdout = decode_wsl_output(&raw.stdout);
            let stderr = decode_wsl_output(&raw.stderr);
            let ok = raw.exit_code == 0 || is_wsl_no_running_or_installed_message(&stdout, &stderr);
            if ok && !settle_delay.is_zero() {
                std::thread::sleep(settle_delay);
            }
            core_actions::CommandStepResult {
                step_label: invocation.step_label,
                command_preview: preview,
                exit_code: Some(raw.exit_code),
                stdout,
                stderr,
                success: ok,
            }
        }
        Err(err) => core_actions::CommandStepResult {
            step_label: format!("在当前用户会话执行 wsl.exe {args_joined}（带超时保护）"),
            command_preview: preview,
            exit_code: None,
            stdout: String::new(),
            stderr: err.to_string(),
            success: false,
        },
    }
}

pub(crate) fn is_wsl_timeout_message(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("timed out") || lower.contains("timeout") || text.contains("超时")
}

impl DesktopState {
    /// Executes an elevated `CommandTemplate` via `self.backend()` while enforcing the Spec 08 §5.4
    /// WSL stop hard gate on `CompactVhdx { shutdown_wsl_first: true }`:
    /// - Runs `wsl --terminate <distro>` (when specified) or `wsl --shutdown` in the normal-privilege
    ///   interactive user session.
    /// - Immediately aborts on failure, timeout, or cancellation — NEVER submitting
    ///   `shutdown_wsl_first: false` to the privileged backend.
    /// - Runs independent `.vhdx` lock verification (Restart Manager + exclusive open polling)
    ///   before dispatching compaction to the privileged backend.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_elevated_command_template_with<W, L, E>(
        &self,
        template: &CommandTemplate,
        compact_wsl_distro: Option<&str>,
        audit_target_path: &str,
        cancel: &CancelToken,
        audit: &mut AuditLogStore,
        run_wsl_stop: &W,
        lock_verifier: &L,
        emit_progress: &E,
    ) -> Result<CommandExecutionReport, CommandError>
    where
        W: Fn(&WslStopTarget) -> core_actions::CommandStepResult,
        L: VhdxLockVerifier,
        E: Fn(ActionProgress),
    {
        let (helper_template, pre_shutdown_step) = match template {
            CommandTemplate::CompactVhdx {
                vhdx_path,
                shutdown_wsl_first: true,
                allow_diskpart_fallback,
            } => {
                if cancel.is_cancelled() {
                    return Err(CommandError::new(
                        "operation_cancelled",
                        "虚拟盘压缩已安全取消",
                    ));
                }
                // Verify the elevated backend is reachable (triggering UAC confirmation) BEFORE
                // stopping WSL in the normal-privilege session so cancelling UAC never kills WSL.
                if let Err(ipc_err) = self.backend().ping(self.user_context()) {
                    let cmd_err = CommandError::from_ipc(ipc_err);
                    let _ = audit.append(&NewAuditLog::failure(
                        AuditActionType::CommandExec,
                        format!("{} ({audit_target_path})", template.template_id()),
                        format!(
                            "elevated helper unavailable before WSL shutdown [{}]: {}",
                            cmd_err.code, cmd_err.message
                        ),
                    ));
                    return Err(cmd_err);
                }
                if cancel.is_cancelled() {
                    return Err(CommandError::new(
                        "operation_cancelled",
                        "虚拟盘压缩在关闭 WSL 前已安全取消",
                    ));
                }
                let stop_target = match compact_wsl_distro.map(str::trim).filter(|s| !s.is_empty())
                {
                    Some(distro) => WslStopTarget::TerminateDistro(distro.to_string()),
                    None => WslStopTarget::ShutdownAll,
                };
                let phase_label = match &stop_target {
                    WslStopTarget::TerminateDistro(d) => {
                        format!("正在安全停止 WSL 发行版 {d} 以释放虚拟盘锁")
                    }
                    WslStopTarget::ShutdownAll => "正在安全关闭 WSL 以释放虚拟盘锁".to_string(),
                };
                emit_progress(ActionProgress {
                    phase: "shutting_down_wsl".to_string(),
                    phase_label,
                    files_done: 0,
                    files_total: None,
                    bytes_done: 0,
                    bytes_total: None,
                    percent: Some(5),
                    cancellable: true,
                    current_item: Some(vhdx_path.display().to_string()),
                });
                let step = run_wsl_stop(&stop_target);
                if cancel.is_cancelled() {
                    let _ = audit.append(&NewAuditLog::failure(
                        AuditActionType::CommandExec,
                        format!("{} ({audit_target_path})", template.template_id()),
                        "cancelled during/after interactive WSL stop; backend compaction aborted"
                            .to_string(),
                    ));
                    return Err(CommandError::new(
                        "operation_cancelled",
                        "虚拟盘压缩在停止 WSL 后已安全取消",
                    ));
                }
                if !step.success {
                    let detail = if !step.stderr.trim().is_empty() {
                        step.stderr.clone()
                    } else if let Some(code) = step.exit_code {
                        format!("wsl.exe exited with code {code}")
                    } else {
                        "WSL 停机命令未成功完成".to_string()
                    };
                    let err_code = if is_wsl_timeout_message(&detail) {
                        "wsl_shutdown_timeout"
                    } else if matches!(stop_target, WslStopTarget::TerminateDistro(_)) {
                        "wsl_terminate_failed"
                    } else {
                        "wsl_shutdown_failed"
                    };
                    let friendly = match &stop_target {
                        WslStopTarget::TerminateDistro(d) => format!(
                            "停止 WSL 发行版 {d} 失败，为防止虚拟盘损坏已中止压缩（未调用特权后端）"
                        ),
                        WslStopTarget::ShutdownAll => {
                            "停止 WSL 失败，为防止虚拟盘损坏已中止压缩（未调用特权后端）"
                                .to_string()
                        }
                    };
                    let _ = audit.append(&NewAuditLog::failure(
                        AuditActionType::CommandExec,
                        format!("{} ({audit_target_path})", template.template_id()),
                        format!(
                            "interactive WSL stop failed [{err_code}]; backend compaction aborted: {detail}"
                        ),
                    ));
                    return Err(CommandError::with_detail(err_code, friendly, detail));
                }

                // Independent `.vhdx` lock verification before calling the privileged backend.
                emit_progress(ActionProgress {
                    phase: "verifying_lock".to_string(),
                    phase_label: "正在复验虚拟盘无进程占用（最多 10 秒）".to_string(),
                    files_done: 0,
                    files_total: None,
                    bytes_done: 0,
                    bytes_total: None,
                    percent: Some(12),
                    cancellable: true,
                    current_item: Some(vhdx_path.display().to_string()),
                });
                if let Err(lock_err) = lock_verifier.verify_unlocked(vhdx_path, Some(cancel)) {
                    let cmd_err = map_action_err(lock_err);
                    let _ = audit.append(&NewAuditLog::failure(
                        AuditActionType::CommandExec,
                        format!("{} ({audit_target_path})", template.template_id()),
                        format!(
                            "vhdx lock verification failed before backend compaction [{}]: {}",
                            cmd_err.code, cmd_err.message
                        ),
                    ));
                    return Err(cmd_err);
                }

                (
                    CommandTemplate::CompactVhdx {
                        vhdx_path: vhdx_path.clone(),
                        shutdown_wsl_first: false,
                        allow_diskpart_fallback: *allow_diskpart_fallback,
                    },
                    Some(step),
                )
            }
            other => (other.clone(), None),
        };

        if cancel.is_cancelled() {
            return Err(CommandError::new("operation_cancelled", "操作已安全取消"));
        }

        // E4.4c: Probe privileged backend capability before dispatching `WofCompactPrivileged`
        // so legacy Helper/Service binaries are safely rejected rather than silently downgraded.
        if matches!(helper_template, CommandTemplate::WofCompactPrivileged(_)) {
            if let Err(ipc_err) = require_backend_capability(
                self.backend().as_ref(),
                self.user_context(),
                CAP_WOF_COMPACT_PRIVILEGED_V1,
            ) {
                let cmd_err = CommandError::from_ipc(ipc_err);
                let _ = audit.append(&NewAuditLog::failure(
                    AuditActionType::CommandExec,
                    format!("{} ({audit_target_path})", template.template_id()),
                    format!(
                        "privileged backend missing capability '{}': [{}] {}",
                        CAP_WOF_COMPACT_PRIVILEGED_V1, cmd_err.code, cmd_err.message
                    ),
                ));
                return Err(cmd_err);
            }
        }

        let template_json = serde_json::to_string(&helper_template).map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "failed to serialize CommandTemplate",
                err.to_string(),
            )
        })?;
        let report_json = match self.backend().execute_command_template_with_progress(
            self.user_context(),
            &template_json,
            false,
            Some(cancel),
            &mut |ipc_ev| {
                emit_progress(ActionProgress {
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
        ) {
            Ok(json) => json,
            Err(ipc_err) => {
                let cmd_err = format_elevated_command_error(helper_template.template_id(), ipc_err);
                let _ = audit.append(&NewAuditLog::failure(
                    AuditActionType::CommandExec,
                    format!("{} ({audit_target_path})", helper_template.template_id()),
                    format!(
                        "elevated helper command failed [{}]: {}",
                        cmd_err.code, cmd_err.message
                    ),
                ));
                return Err(cmd_err);
            }
        };
        let mut parsed: CommandExecutionReport =
            serde_json::from_str(&report_json).map_err(|err| {
                let _ = audit.append(&NewAuditLog::failure(
                    AuditActionType::CommandExec,
                    format!("{} ({audit_target_path})", helper_template.template_id()),
                    format!("failed to decode elevated CommandExecutionReport: {err}"),
                ));
                CommandError::with_detail(
                    "internal_error",
                    "failed to decode CommandExecutionReport from Helper",
                    err.to_string(),
                )
            })?;
        if let Some(step) = pre_shutdown_step {
            parsed.steps.insert(0, step);
        }
        let _ = audit.append(&NewAuditLog::success(
            AuditActionType::CommandExec,
            format!("{} ({})", parsed.template_id, parsed.target_summary),
            format!("elevated helper executed {} step(s)", parsed.steps.len()),
            parsed.reclaimed_bytes,
        ));
        Ok(parsed)
    }
}

fn build_companion_env_preview<S, B, L, V>(
    req: &RemediationActionRequest,
    env_redir: &EnvRedirector<S, B, L, V>,
) -> Option<(String, Option<String>)>
where
    S: core_actions::EnvRegistryStore,
    B: core_actions::EnvChangeBroadcaster,
    L: LockInspector,
    V: VolumeProbe,
{
    if !req.apply_companion_env_redirect || req.action_kind == RemediationActionKind::EnvRedirect {
        return None;
    }
    let comp = req.companion_env_redirect.as_ref()?;
    let env_var = comp.env_var.trim();
    let target_path = comp.target_path.trim();
    if env_var.is_empty() || target_path.is_empty() {
        return None;
    }
    let env_req = EnvRedirectRequest::redirect_only(env_var, target_path);
    match env_redir.plan(&env_req) {
        Ok(p) => Some((
            format!(
                "顺手防复发：HKCU\\Environment\\{} = {} + WM_SETTINGCHANGE 广播",
                p.env_var,
                p.target_dir.display()
            ),
            None,
        )),
        Err(err) => Some((
            format!("顺手防复发预览未通过 ({env_var})：{err}"),
            Some(format!("顺手配置 {env_var} 预检提示：{err}")),
        )),
    }
}

fn collect_quarantine_suppression_prefixes<'a, L: LockInspector, V: VolumeProbe>(
    q_mgr: &QuarantineManager<'a, L, V>,
    source_volume: &str,
) -> Vec<String> {
    let mut prefixes = Vec::new();
    let push_unique = |list: &mut Vec<String>, candidate: String| {
        if !candidate.is_empty()
            && !list
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&candidate))
        {
            list.push(candidate);
        }
    };
    if let Ok(snap) = q_mgr.list_quarantine_volume_snapshot(source_volume) {
        for cand in snap.cross_drive_candidates {
            if let Some(dv) = extract_drive_upper(&cand.drive) {
                push_unique(
                    &mut prefixes,
                    format!(r"{dv}\{}", core_actions::CROSS_DRIVE_QUARANTINE_DIR_NAME),
                );
            }
        }
        push_unique(&mut prefixes, snap.same_drive_root);
    }
    if let Some(sv) = extract_drive_upper(source_volume) {
        push_unique(
            &mut prefixes,
            format!(
                r"{sv}\{}",
                core_actions::SAME_DRIVE_SYSTEM_QUARANTINE_SUBDIR
            ),
        );
    }
    prefixes
}

pub(crate) fn format_action_error_for_ui(err: &ActionError) -> String {
    match err {
        ActionError::Cancelled { message, .. } => {
            if message.trim().is_empty() {
                "操作已安全取消，源数据未受损。".to_string()
            } else {
                message.clone()
            }
        }
        ActionError::JunctionTargetOccupied { path } => format!(
            "目标路径「{}」已存在且非空（或为文件/链接），为避免覆盖已有数据已拦截；请输入新路径或空文件夹。",
            path.display()
        ),
        ActionError::EnvRedirectTargetOccupied { path } => format!(
            "目标路径「{}」已存在且非空（或非普通目录），为避免覆盖已有数据已拦截；请输入新路径或空文件夹。",
            path.display()
        ),
        ActionError::InvalidJunctionPair { reason, .. }
            if reason.contains("already a reparse point") =>
        {
            "源目录已是 NTFS Junction 或符号链接（可能已完成搬家），无需重复搬家；如需迁回原盘请前往「治理中心 → 无损搬家台账」。"
                .to_string()
        }
        ActionError::JunctionTransactionInProgress {
            existing_id,
            current_state,
            ..
        } => format!(
            "该目录已有搬家台账记录（{existing_id}，当前状态：{current_state}），请前往「治理中心 → 无损搬家台账」查看、恢复或一键迁回。"
        ),
        ActionError::InsufficientSpace {
            path,
            required_bytes,
            available_bytes,
        } => format!(
            "目标位置「{}」可用空间不足：当前剩余 {}，至少需要 {}（含 1.1× 安全余量）。",
            path.display(),
            format_bytes_rust(*available_bytes),
            format_bytes_rust(*required_bytes)
        ),
        ActionError::PathNotFound { path } => format!(
            "源路径不存在或已被移走（{}），可点击重新扫描同步最新目录状态。",
            path.display()
        ),
        ActionError::UnsupportedFilesystem {
            filesystem, reason, ..
        } => {
            if reason.contains("IM cold media") {
                format!(
                    "目标卷文件系统（{filesystem}）不支持微信/QQ 冷媒体归档（仅支持本地固定 NTFS 或 exFAT 卷）：{reason}"
                )
            } else {
                format!(
                    "当前卷文件系统（{filesystem}）不支持 WOF 原地透明压缩（需要支持 WOF 的 NTFS 卷）：{reason}"
                )
            }
        }
        ActionError::WofBatchNotFound { batch_id } => {
            format!("未找到对应的 WOF 压缩批次台账（{batch_id}）。")
        }
        ActionError::InvalidWofBatchState {
            batch_id,
            current_status,
            ..
        } => format!(
            "WOF 压缩批次（{batch_id}）当前处于「{current_status}」状态，暂不允许执行此操作。"
        ),
        ActionError::RelocationRecordNotFound { record_id } => {
            format!("未找到对应的原生迁移台账记录（{record_id}）。")
        }
        ActionError::InvalidRelocationState {
            record_id,
            current_status,
            ..
        } => format!(
            "原生迁移记录（{record_id}）当前处于「{current_status}」状态，暂不允许执行此操作。"
        ),
        ActionError::ImArchiveBatchNotFound { batch_id } => {
            format!("未找到对应的微信/QQ 冷媒体归档批次（{batch_id}）。")
        }
        ActionError::InvalidImArchiveBatchState {
            batch_id,
            current_status,
            ..
        } => format!(
            "微信/QQ 冷媒体归档批次（{batch_id}）当前处于「{current_status}」状态，暂不允许执行此操作。"
        ),
        ActionError::ImArchiveConfirmationRequired {
            confirmation_key,
            reason,
        } => format!(
            "执行微信/QQ 冷媒体跨盘归档需显式二次确认（{confirmation_key}）：{reason}"
        ),
        ActionError::ImArchiveTargetInvalid { path, reason } => format!(
            "微信/QQ 冷媒体归档目标路径无效（{path}）：{reason}"
        ),
        ActionError::ConfigFileTooLarge {
            path,
            size_bytes,
            max_bytes,
        } => format!(
            "工具配置文件「{}」体积为 {}，超过 {} 安全读取上限，已拒绝自动编辑。",
            path.display(),
            format_bytes_rust(*size_bytes),
            format_bytes_rust(*max_bytes)
        ),
        ActionError::ConfigFileSymlinkBlocked { path, reason } => format!(
            "工具配置文件「{}」为符号链接或重解析点，出于安全护栏禁止自动改写：{reason}",
            path.display()
        ),
        ActionError::ConfigRelocateDowngradedToGuide {
            adapter_id,
            config_path,
            reason,
            manual_guide,
        } => match config_path {
            Some(p) => format!(
                "适配器 {adapter_id} 已自动降级为人工指引（配置文件 {}：{reason}）。建议操作：{manual_guide}",
                p.display()
            ),
            None => format!(
                "适配器 {adapter_id} 已自动降级为人工指引（{reason}）。建议操作：{manual_guide}"
            ),
        },
        ActionError::ConfigRelocateConfirmationRequired {
            adapter_id,
            confirmation_key,
            reason,
        } => format!(
            "执行 {adapter_id} 配置感知迁移需显式二次确认（{confirmation_key}）：{reason}"
        ),
        ActionError::ConfigRelocateModifiedSinceApply {
            record_id,
            path,
            reason,
        } => match path {
            Some(p) => format!(
                "检测到配置「{}」在迁移（{record_id}）生效后被人工修改（{reason}）；为避免覆盖您的手工配置已阻断回滚，如需强制恢复原备份请勾选强制覆盖后重试。",
                p.display()
            ),
            None => format!(
                "检测到环境变量在迁移（{record_id}）生效后被外部修改（{reason}）；为避免覆盖手工变更已阻断回滚，如需强制恢复原值请确认强制覆盖后重试。"
            ),
        },
        ActionError::ConfigRelocateBackupCorrupted {
            record_id,
            backup_path,
            reason,
        } => format!(
            "迁移记录（{record_id}）的配置备份文件「{}」缺失或 SHA-256 校验失败（{reason}），已中止回滚以防配置损坏。",
            backup_path.display()
        ),
        ActionError::AutopilotLockBusy { lock_path } => format!(
            "检测到另一进程（桌面定时调度或无头 CLI）正持有自治并发锁「{}」，为避免冲突已跳过本次执行。",
            lock_path.display()
        ),
        ActionError::UninstallSessionNotFound { session_id } => {
            format!("未找到对应的官方卸载追踪会话（{session_id}）。")
        }
        ActionError::InvalidUninstallSessionState {
            session_id,
            current_status,
            ..
        } => format!(
            "卸载追踪会话（{session_id}）当前处于「{current_status}」状态，暂不允许执行此操作。"
        ),
        ActionError::InvalidAutopilotSchedule { reason } => {
            format!("自治定时治理策略校验未通过：{reason}")
        }
        ActionError::AutopilotScheduleNotFound { schedule_id } => {
            format!("未找到对应的自治定时治理策略（{schedule_id}）。")
        }
        ActionError::AutopilotRunNotFound { run_id } => {
            format!("未找到对应的自治执行台账记录（{run_id}）。")
        }
        ActionError::InvalidAutopilotRunState {
            run_id,
            current_status,
            ..
        } => format!(
            "自治执行记录（{run_id}）当前处于「{current_status}」状态，暂不允许执行此操作。"
        ),
        _ => err.to_string(),
    }
}

fn dry_run_error_plan(
    kind: RemediationActionKind,
    requires_elevation: bool,
    err: &ActionError,
    preview_commands: Vec<String>,
    reversibility: &str,
) -> ActionDryRunPlanDto {
    dry_run_error_plan_with_ctx(
        kind,
        requires_elevation,
        err,
        preview_commands,
        reversibility,
        None,
    )
}

fn dry_run_error_plan_with_ctx(
    kind: RemediationActionKind,
    requires_elevation: bool,
    err: &ActionError,
    preview_commands: Vec<String>,
    reversibility: &str,
    close_ctx: Option<&ProcessCloseContext>,
) -> ActionDryRunPlanDto {
    let locking_processes = match err {
        ActionError::LockedByProcesses { processes, .. } => processes
            .iter()
            .cloned()
            .map(|p| match close_ctx {
                Some(ctx) => LockingProcessDto::from_process(p, ctx),
                None => LockingProcessDto::from(p),
            })
            .collect(),
        _ => Vec::new(),
    };
    ActionDryRunPlanDto {
        can_execute: false,
        blocked_code: Some(err.code().to_string()),
        blocked_reason: Some(format_action_error_for_ui(err)),
        action_kind: kind,
        clean_mode: None,
        requires_elevation,
        locking_processes,
        preview_commands,
        reversibility: reversibility.to_string(),
        honest_space_label: "预检未通过（未改动磁盘）".to_string(),
        immediate_reclaim_bytes: 0,
        staged_pending_bytes: 0,
        quarantine_location_mode: None,
        quarantine_destination: None,
        retention_days: None,
        warnings: Vec::new(),
        companion_env_preview: None,
    }
}

pub(crate) fn deduplicate_batch_targets(
    items: &[BatchCleanTargetInput],
) -> Vec<BatchCleanTargetInput> {
    let mut seen_canon = HashSet::new();
    let mut normalized_items: Vec<(String, BatchCleanTargetInput)> = Vec::new();
    for item in items {
        let key = canonicalize_action_path(&item.full_path)
            .unwrap_or_else(|_| normalize_path_for_hash(&item.full_path));
        if seen_canon.insert(key.clone()) {
            normalized_items.push((key, item.clone()));
        }
    }
    // Sort shorter paths first so ancestor paths suppress redundant descendant duplicates.
    normalized_items.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));

    let mut accepted_keys: Vec<String> = Vec::new();
    let mut out = Vec::new();
    for (key, item) in normalized_items {
        let covered_by_ancestor = accepted_keys.iter().any(|anc| {
            key == *anc
                || (key.len() > anc.len()
                    && key.starts_with(anc.as_str())
                    && key.as_bytes().get(anc.len()) == Some(&b'\\'))
        });
        if !covered_by_ancestor {
            accepted_keys.push(key);
            out.push(item);
        }
    }
    out
}

pub(crate) fn collect_target_drives(
    source_vol: &str,
    volumes: &[VolumeDriveInfo],
) -> Vec<TargetDriveOptionDto> {
    let mut list: Vec<TargetDriveOptionDto> = volumes
        .iter()
        .filter(|v| {
            v.drive_type.eq_ignore_ascii_case("fixed") && !v.volume.eq_ignore_ascii_case(source_vol)
        })
        .map(|v| TargetDriveOptionDto {
            volume: v.volume.clone(),
            label: v.label.clone(),
            free_bytes: v.free_bytes,
            total_capacity: v.total_capacity,
            is_ntfs: v.is_ntfs,
        })
        .collect();
    list.sort_by(|a, b| {
        let a_is_d = a.volume.eq_ignore_ascii_case("D:");
        let b_is_d = b.volume.eq_ignore_ascii_case("D:");
        b_is_d
            .cmp(&a_is_d)
            .then_with(|| b.free_bytes.cmp(&a.free_bytes))
    });
    list
}

fn resolve_target_path_hint(drive: &str, default_subdir: &str) -> String {
    resolve_env_redirect_target(drive, default_subdir)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| format!(r"{drive}\{default_subdir}"))
}

fn match_installed_entity_install_dir<'a>(
    entities: &'a [InstalledSoftwareEntity],
    target_path: &str,
) -> Option<&'a InstalledSoftwareEntity> {
    let norm_target = normalize_path_for_hash(target_path);
    if norm_target.is_empty() {
        return None;
    }
    let mut best: Option<(usize, &'a InstalledSoftwareEntity)> = None;
    for entity in entities {
        for dir in &entity.install_dirs {
            let norm_dir = normalize_path_for_hash(dir);
            if norm_dir.is_empty() {
                continue;
            }
            let exact_or_descendant = norm_target == norm_dir
                || (norm_target.len() > norm_dir.len()
                    && norm_target.starts_with(norm_dir.as_str())
                    && norm_target.as_bytes().get(norm_dir.len()) == Some(&b'\\'));
            if exact_or_descendant && best.is_none_or(|(len, _)| norm_dir.len() > len) {
                best = Some((norm_dir.len(), entity));
            }
        }
    }
    best.map(|(_, entity)| entity)
}

fn is_strictly_under_program_files(target_path: &str, env: &core_rules::EnvContext) -> bool {
    let norm_target = normalize_path_for_hash(target_path);
    if norm_target.is_empty() {
        return false;
    }
    let mut roots: Vec<String> = Vec::new();
    for key in ["PROGRAMFILES", "PROGRAMFILES(X86)"] {
        if let Some(val) = env.get(key) {
            let norm = normalize_path_for_hash(val);
            if !norm.is_empty() && !roots.contains(&norm) {
                roots.push(norm);
            }
        }
    }
    if roots.is_empty() {
        roots.push(r"c:\program files".to_string());
        roots.push(r"c:\program files (x86)".to_string());
    }
    roots.iter().any(|root| {
        norm_target.len() > root.len()
            && norm_target.starts_with(root.as_str())
            && norm_target.as_bytes().get(root.len()) == Some(&b'\\')
    })
}

#[allow(clippy::too_many_arguments)]
fn build_migration_advisory(
    risk_state: RiskStateDto,
    is_container: bool,
    is_dir: bool,
    is_protected_junction: bool,
    protected_category: Option<ProtectedCategory>,
    rule_id: Option<&str>,
    actions: &[RemediationActionOptionDto],
    is_install_body: bool,
    matched_install_name: Option<&str>,
    attributed_software: Option<&SoftwareAttributionDto>,
    resolved_name: &str,
) -> Option<MigrationAdvisoryDto> {
    if is_container {
        return None;
    }

    if matches!(
        protected_category,
        Some(ProtectedCategory::WindowsApps | ProtectedCategory::LocalAppDataPackages)
    ) {
        return Some(MigrationAdvisoryDto {
            scenario: MigrationAdvisoryScenarioDto::StoreAppProtected,
            headline: "商店应用受沙箱保护（不可删、不可建软链接），可尝试系统原生「移动」"
                .to_string(),
            native_setting_tip: Some(
                "打开 Windows「设置 → 应用 → 已安装的应用」，找到对应微软商店应用点击右侧「… → 移动」，即可由系统无损迁移至其他盘（部分系统内置组件不支持移动）。"
                    .to_string(),
            ),
            junction_suitability: JunctionSuitabilityDto::Forbidden,
            junction_tip:
                "UWP / MSIX 商店应用强依赖严格 ACL 与应用容器沙箱，引擎层严禁直接删除或创建 NTFS Junction。"
                    .to_string(),
        });
    }

    if protected_category == Some(ProtectedCategory::OneDriveRoot)
        || rule_id == Some("office-cloud-sync-roots")
    {
        return Some(MigrationAdvisoryDto {
            scenario: MigrationAdvisoryScenarioDto::CloudSyncProtected,
            headline: "双向云同步目录禁止删改与建软链接，请通过云盘官方设置迁移或释放空间"
                .to_string(),
            native_setting_tip: Some(
                "优先在对应云盘官方客户端中使用「释放空间 / 按需文件」或「更改同步文件夹位置」原生迁移，切勿手动剪切或删除。"
                    .to_string(),
            ),
            junction_suitability: JunctionSuitabilityDto::Forbidden,
            junction_tip:
                "双向云同步依赖 CFAPI 占位符与实时变更监听，创建 NTFS Junction 极易引发同步异常、无限重下甚至云端误删。"
                    .to_string(),
        });
    }

    if protected_category == Some(ProtectedCategory::WslDirectory) {
        return Some(MigrationAdvisoryDto {
            scenario: MigrationAdvisoryScenarioDto::WslProtected,
            headline: "WSL 虚拟磁盘目录禁止建软链接，请使用官方 wsl --manage --move 迁移"
                .to_string(),
            native_setting_tip: Some(
                "推荐使用官方命令 wsl --manage <发行版> --move <目标目录> 或在 Docker Desktop「Settings → Resources → Disk image location」原生迁移，也可先用 virtdisk.dll 压缩空洞。"
                    .to_string(),
            ),
            junction_suitability: JunctionSuitabilityDto::Forbidden,
            junction_tip:
                "WSL 根目录强绑定虚拟化挂载与发行版注册表项，引擎层严禁创建 NTFS Junction。"
                    .to_string(),
        });
    }

    match risk_state {
        RiskStateDto::Safe | RiskStateDto::Command | RiskStateDto::Forbidden => None,
        RiskStateDto::Migrate => {
            let native_tip = actions.iter().find_map(|a| match a.kind {
                RemediationActionKind::NativeMove => {
                    a.guide.clone().or_else(|| Some(a.label.clone()))
                }
                RemediationActionKind::EnvRedirect => Some(format!(
                    "优先使用「{}」（环境变量 {}）从源头引流至其他盘，无副作用。",
                    a.label,
                    a.env_var.as_deref().unwrap_or("自定义路径")
                )),
                _ => None,
            });
            let has_junction = actions
                .iter()
                .any(|a| a.kind == RemediationActionKind::Migrate);

            if native_tip.is_some() && has_junction {
                Some(MigrationAdvisoryDto {
                    scenario: MigrationAdvisoryScenarioDto::RuleMigrate,
                    headline: "优先使用应用设置或环境变量迁移；不便设置时再用目录联接（Junction）兜底"
                        .to_string(),
                    native_setting_tip: native_tip,
                    junction_suitability: JunctionSuitabilityDto::Recommended,
                    junction_tip:
                        "关闭相关软件后可执行目录联接（NTFS Junction），原路径继续有效并支持随时迁回。"
                            .to_string(),
                })
            } else if native_tip.is_some() {
                Some(MigrationAdvisoryDto {
                    scenario: MigrationAdvisoryScenarioDto::RuleMigrate,
                    headline: "不建议直接删除，且该目录不适合建软链接：请按下方官方原生方式迁移"
                        .to_string(),
                    native_setting_tip: native_tip,
                    junction_suitability: JunctionSuitabilityDto::Forbidden,
                    junction_tip:
                        "该目录存在运行期强锁定、MAPI/虚拟化绑定或同步冲突风险，未提供 NTFS Junction 搬家，请仅按官方指引操作。"
                            .to_string(),
                })
            } else if has_junction {
                Some(MigrationAdvisoryDto {
                    scenario: MigrationAdvisoryScenarioDto::RuleMigrate,
                    headline: "不建议直接删除：可通过目录联接（NTFS Junction）搬家至其他盘"
                        .to_string(),
                    native_setting_tip: Some(
                        "如该软件新版本已内置更改存储位置选项，仍优先推荐软件原生设置迁移。"
                            .to_string(),
                    ),
                    junction_suitability: JunctionSuitabilityDto::Recommended,
                    junction_tip:
                        "支持事务性目录联接（NTFS Junction）搬家并校验完整性，完成后可随时在台账一键迁回。"
                            .to_string(),
                })
            } else {
                None
            }
        }
        RiskStateDto::Unknown => {
            if !is_dir {
                return None;
            }
            if is_install_body {
                let sw_label = matched_install_name
                    .or_else(|| attributed_software.map(|a| a.display_name.as_str()))
                    .unwrap_or(resolved_name);
                Some(MigrationAdvisoryDto {
                    scenario: MigrationAdvisoryScenarioDto::InstallBody,
                    headline: format!(
                        "疑似「{sw_label}」程序安装本体：不建议删除，也不推荐直接建软链接"
                    ),
                    native_setting_tip: Some(format!(
                        "若想释放 C 盘空间，首选通过 Windows「设置 → 应用 → 已安装的应用」卸载「{sw_label}」，再重新安装并将目录选到 D/E 等数据盘。"
                    )),
                    junction_suitability: if is_protected_junction {
                        JunctionSuitabilityDto::Forbidden
                    } else {
                        JunctionSuitabilityDto::Caution
                    },
                    junction_tip: if is_protected_junction {
                        "该路径命中系统 Junction 保护边界，引擎层禁止创建软链接。".to_string()
                    } else {
                        "对程序安装本体建 NTFS Junction 可能导致自动更新失败、覆盖还原或签名/反作弊校验异常；仅在你确认无自动更新且自行评估风险后，再考虑切换下方「无损搬家」。"
                            .to_string()
                    },
                })
            } else if let Some(attr) = attributed_software {
                Some(MigrationAdvisoryDto {
                    scenario: MigrationAdvisoryScenarioDto::AttributedSoftwareData,
                    headline: format!(
                        "属于已安装软件「{}」的数据目录：切勿盲删，可优先查设置改盘或目录联接搬家",
                        attr.display_name
                    ),
                    native_setting_tip: Some(format!(
                        "建议先打开「{}」的设置，查看是否支持修改存储/下载/缓存路径。",
                        attr.display_name
                    )),
                    junction_suitability: if is_protected_junction {
                        JunctionSuitabilityDto::Forbidden
                    } else {
                        JunctionSuitabilityDto::Recommended
                    },
                    junction_tip: if is_protected_junction {
                        "该路径命中系统 Junction 保护边界，引擎层禁止创建软链接。".to_string()
                    } else {
                        "若软件不支持改路径，彻底退出后可通过目录联接（NTFS Junction）搬至其他盘并支持迁回。"
                            .to_string()
                    },
                })
            } else {
                Some(MigrationAdvisoryDto {
                    scenario: MigrationAdvisoryScenarioDto::UnknownData,
                    headline: "未知目录：请先确认用途，再决定隔离观察、改应用路径或目录联接搬家"
                        .to_string(),
                    native_setting_tip: Some(
                        "若属于常用软件数据，优先在软件设置中修改存储位置。".to_string(),
                    ),
                    junction_suitability: if is_protected_junction {
                        JunctionSuitabilityDto::Forbidden
                    } else {
                        JunctionSuitabilityDto::Caution
                    },
                    junction_tip: if is_protected_junction {
                        "该路径命中系统 Junction 保护边界，引擎层禁止创建软链接。".to_string()
                    } else {
                        "确认非系统核心、双向云同步或自动更新程序本体后，再考虑目录联接搬家或保守隔离。"
                            .to_string()
                    },
                })
            }
        }
    }
}

fn drive_type_label_cn(drive_type: &str) -> &'static str {
    match drive_type.to_ascii_lowercase().as_str() {
        "removable" => "可移动磁盘 / U 盘",
        "remote" => "网络映射驱动器",
        "cdrom" => "光驱",
        "ramdisk" => "内存虚拟盘",
        "fixed" => "本地内置硬盘",
        _ => "非固定磁盘",
    }
}

fn is_executable_heavy_subtree(tree: &DirectoryTree, root_id: NodeId) -> bool {
    const MAX_VISITED: usize = 2000;
    let mut stack = vec![root_id];
    let mut visited = 0usize;
    let mut total_bytes = 0u64;
    let mut exec_bytes = 0u64;
    let mut exec_files = 0u32;
    let mut total_files = 0u32;

    while let Some(nid) = stack.pop() {
        if visited >= MAX_VISITED {
            break;
        }
        visited += 1;
        let Some(node) = tree.get(nid) else {
            continue;
        };
        if node.is_dir {
            let mut child = node.first_child;
            while let Some(child_id) = child {
                stack.push(child_id);
                child = tree.get(child_id).and_then(|c| c.next_sibling);
            }
        } else {
            total_files = total_files.saturating_add(1);
            total_bytes = total_bytes.saturating_add(node.allocated_bytes);
            if let Some(ext) = node.name.rsplit('.').next() {
                if node.name.contains('.')
                    && matches!(
                        ext.to_ascii_lowercase().as_str(),
                        "exe" | "dll" | "sys" | "ocx"
                    )
                {
                    exec_files = exec_files.saturating_add(1);
                    exec_bytes = exec_bytes.saturating_add(node.allocated_bytes);
                }
            }
        }
    }

    if exec_files >= 5 {
        return true;
    }
    total_files >= 3 && total_bytes > 0 && exec_bytes.saturating_mul(100) / total_bytes >= 35
}

impl DesktopState {
    pub(crate) fn build_junction_soft_warnings(
        &self,
        canonical_vol: &str,
        source_path: &str,
        target_volume: &str,
        volumes: &[VolumeDriveInfo],
    ) -> Vec<String> {
        let mut warnings = Vec::new();
        let engine = self.rule_engine().read().unwrap();
        let cached_guard = self.cached_scans().read().unwrap();
        let cached = cached_guard.get(canonical_vol);

        let is_install_dir_match = cached
            .and_then(|scan| {
                match_installed_entity_install_dir(scan.software_index.entities(), source_path)
            })
            .is_some();
        let under_pf = is_strictly_under_program_files(source_path, engine.env());
        let exec_heavy = cached.is_some_and(|scan| {
            let hash = compute_path_hash(source_path);
            scan.dir_hash_index
                .get(&hash)
                .is_some_and(|&nid| is_executable_heavy_subtree(&scan.tree, nid))
        });
        drop(cached_guard);
        drop(engine);

        if is_install_dir_match || under_pf || exec_heavy {
            warnings.push(
                "疑似程序安装本体目录（包含可执行程序/动态库）：创建 NTFS Junction 可能导致软件自动更新失败、覆盖还原或驱动/反作弊校验异常；优先建议通过 Windows「设置 → 应用 → 已安装的应用」卸载后重装至目标盘。"
                    .to_string(),
            );
        }

        if let Some(target_vol_info) = volumes
            .iter()
            .find(|v| v.volume.eq_ignore_ascii_case(target_volume))
        {
            if !target_vol_info.drive_type.eq_ignore_ascii_case("fixed") {
                warnings.push(format!(
                    "目标盘 {} 当前为非内置固定磁盘（{}）：若后续拔出设备、断开连接或盘符变化，原软件将无法访问数据甚至重置配置，强烈建议改选本地内置硬盘。",
                    target_vol_info.volume,
                    drive_type_label_cn(&target_vol_info.drive_type)
                ));
            } else if !target_vol_info.is_ntfs {
                warnings.push(format!(
                    "目标盘 {} 文件系统不是 NTFS（{}）：可能存在单文件 4 GB 上限或权限语义差异，建议优先选择 NTFS 本地数据盘。",
                    target_vol_info.volume,
                    target_vol_info.filesystem.as_deref().unwrap_or("非 NTFS")
                ));
            }
        }

        warnings.push(
            "迁移前请确保相关软件（含托盘常驻进程）已完全退出，完成后可随时一键迁回。".to_string(),
        );
        warnings
    }
}

fn prefill_command_params(
    template_id: &str,
    canonical_vol: &str,
    full_path: &str,
    preferred_target_drive: &str,
    params: &mut BTreeMap<String, String>,
) {
    match template_id {
        "compact_vhdx" => {
            params
                .entry("vhdx_path".to_string())
                .or_insert_with(|| full_path.to_string());
        }
        "wsl_manage_move" => {
            let inferred_distro =
                infer_wsl_distro_from_path(full_path).unwrap_or_else(|| "Ubuntu".to_string());
            params
                .entry("distro".to_string())
                .or_insert_with(|| inferred_distro.clone());
            params
                .entry("target_dir".to_string())
                .or_insert_with(|| format!(r"{preferred_target_drive}\WSL\{inferred_distro}"));
        }
        "vssadmin_resize_shadowstorage" => {
            params
                .entry("for_volume".to_string())
                .or_insert_with(|| canonical_vol.to_string());
            params
                .entry("on_volume".to_string())
                .or_insert_with(|| canonical_vol.to_string());
            if !params.contains_key("max_size_percent") && !params.contains_key("max_size_mb") {
                params.insert("max_size_percent".to_string(), "5".to_string());
            }
        }
        "empty_recycle_bin" => {
            params
                .entry("volume".to_string())
                .or_insert_with(|| canonical_vol.to_string());
        }
        _ => {}
    }
}

fn infer_wsl_distro_from_path(path: &str) -> Option<String> {
    let lower = path.to_ascii_lowercase();
    if lower.contains("docker") {
        return Some("docker-desktop-data".to_string());
    }
    if lower.contains("ubuntu") {
        return Some("Ubuntu".to_string());
    }
    if lower.contains("debian") {
        return Some("Debian".to_string());
    }
    None
}

fn template_requires_elevation(template_id: &str) -> bool {
    matches!(
        template_id,
        "compact_vhdx"
            | "dism_start_component_cleanup"
            | "powercfg_hibernate_off"
            | "vssadmin_resize_shadowstorage"
            | "pnputil_delete_old_drivers"
            | "windows_update_cache_clean"
            | "windows_delivery_optimization_clean"
            | "windows_search_rebuild"
            | "wof_compact_privileged"
    )
}

fn command_reversibility(template_id: &str) -> &'static str {
    match template_id {
        "compact_vhdx" => "无损操作：仅回收虚拟磁盘已删除数据残留空洞，不删任何容器与镜像；全版本 Windows（含家庭版）通用。",
        "wsl_manage_move" => "官方原生迁移：随时可再次执行 wsl --manage --move 迁回原盘，无需 Junction。",
        "powercfg_hibernate_off" => "完全可逆：随时可用 powercfg /hibernate on 重新启用休眠与快速启动。",
        "dism_start_component_cleanup" => "微软官方组件维护接口，仅清理已过期的旧版本系统更新备份。",
        "vssadmin_resize_shadowstorage" => "保留最新还原点并将最大配额收敛至设定值，系统后续自动维护新还原点。",
        "pnputil_delete_old_drivers" => "官方驱动存储清理接口，仅移除未绑定当前设备的第三方 oemN.inf 历史驱动。",
        "windows_update_cache_clean"
        | "windows_delivery_optimization_clean"
        | "windows_search_rebuild" => "官方服务停启与重建流程：即使中途出错也保证恢复系统服务，索引/缓存按需自动重建。",
        "empty_recycle_bin" => "清空系统回收站不可撤销，请确认回收站内无需要找回的误删文件。",
        "wof_compact_user" | "wof_compact_privileged" => "透明无损压缩：保留原路径与可读性，仅对身份一致的本次压缩文件支持按批次一键解压还原。",
        _ => "官方包管理器/缓存清理命令：纯缓存按需自动重建，不影响已有项目与虚拟环境。",
    }
}

fn command_friendly_title(template_id: &str) -> &str {
    match template_id {
        "pnputil_delete_old_drivers" => "过期旧驱动清理 (pnputil)",
        "dism_start_component_cleanup" => "WinSxS 组件存储清理 (DISM)",
        "windows_update_cache_clean" => "Windows Update 下载缓存清理",
        "windows_delivery_optimization_clean" => "Windows 传递优化下载缓存清理",
        "windows_search_rebuild" => "Windows Search 索引重建",
        "vssadmin_resize_shadowstorage" => "卷影副本 (VSS) 配额收敛",
        "powercfg_hibernate_off" => "关闭休眠并释放 hiberfil.sys",
        "compact_vhdx" => "虚拟盘无损压缩 (VHDX)",
        "wsl_manage_move" => "WSL 官方原生迁移",
        "wof_compact_user" | "wof_compact_privileged" => "WOF 应用原地透明压缩",
        "empty_recycle_bin" => "清空系统回收站",
        "uv_cache_prune" => "uv 包缓存清理",
        "pip_cache_purge" => "pip 包缓存清理",
        "npm_cache_clean" => "npm 缓存清理",
        "pnpm_store_prune" => "pnpm 存储清理",
        "yarn_cache_clean" => "Yarn 缓存清理",
        "go_clean_modcache" => "Go 模块与构建缓存清理",
        "docker_system_prune" => "Docker 悬空镜像与构建缓存清理",
        "conda_clean_all" => "Conda 包缓存清理",
        other => other,
    }
}

fn is_volume_recycle_bin_root(path: &str) -> bool {
    let norm = normalize_path_for_hash(path);
    let trimmed = norm.trim_end_matches('\\');
    let bytes = trimmed.as_bytes();
    bytes.len() >= 15
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && &trimmed[2..] == "\\$recycle.bin"
}

pub(crate) fn query_volume_free_bytes(canonical_vol: &str) -> Option<u64> {
    list_local_volumes()
        .into_iter()
        .find(|v| v.volume.eq_ignore_ascii_case(canonical_vol))
        .map(|v| v.free_bytes)
}

/// Filters sub-MiB background Windows write/delete jitter when inferring reclaimed space
/// for official external commands (e.g. `pnputil`, `dism`, `vssadmin`) whose CLI output
/// does not report an exact byte count.
fn estimate_volume_reclaimed_bytes(before: Option<u64>, after: Option<u64>) -> u64 {
    const MIN_REPORTABLE_DELTA_BYTES: u64 = 1024 * 1024; // 1 MiB
    match (before, after) {
        (Some(b), Some(a)) if a > b => {
            let delta = a - b;
            if delta >= MIN_REPORTABLE_DELTA_BYTES {
                delta
            } else {
                0
            }
        }
        _ => 0,
    }
}

fn format_command_execution_summary(
    report: &CommandExecutionReport,
    canonical_vol: &str,
    volume_delta_reclaimed: u64,
) -> String {
    if let Some(vhdx) = &report.vhdx_stats {
        return format!(
            "虚拟盘无损压缩完成（{}）：实释 {}",
            vhdx.engine.as_str(),
            format_bytes_rust(vhdx.reclaimed_bytes)
        );
    }
    let title = command_friendly_title(&report.template_id);
    if report.template_id == "pnputil_delete_old_drivers" && !report.steps.is_empty() {
        let ok_count = report.steps.iter().filter(|s| s.success).count();
        let skipped_count = report.steps.len().saturating_sub(ok_count);
        if ok_count == 0 {
            return format!(
                "未移除驱动包：所选 {skipped_count} 个驱动正被系统、打印机或服务引用，Windows 已安全跳过"
            );
        }
        if skipped_count > 0 {
            return if volume_delta_reclaimed > 0 {
                format!(
                    "{title}完成：成功移除 {ok_count} 个，{skipped_count} 个正被系统或设备占用已安全跳过，{canonical_vol} 可用空间净增约 {}",
                    format_bytes_rust(volume_delta_reclaimed)
                )
            } else {
                format!(
                    "{title}完成：成功移除 {ok_count} 个，{skipped_count} 个正被系统或设备占用已安全跳过"
                )
            };
        }
    }
    if report.template_id == "windows_search_rebuild" {
        return if report.reclaimed_bytes > 0 {
            format!(
                "{title}已触发：已移除旧索引（{}）并重启 WSearch 服务；Windows 将在后台自动重建索引并重新占用部分空间，最终净省空间请待重建完成后重扫核对",
                format_bytes_rust(report.reclaimed_bytes)
            )
        } else {
            format!("{title}已完成：已重置并重启 WSearch 服务（当前未发现可移除的旧索引文件）")
        };
    }
    if report.reclaimed_bytes > 0 {
        format!(
            "{title}完成，实释 {}",
            format_bytes_rust(report.reclaimed_bytes)
        )
    } else if volume_delta_reclaimed > 0 {
        format!(
            "{title}完成（共 {} 步），{canonical_vol} 可用空间净增约 {}（仅作对照，未直接归因）",
            report.steps.len(),
            format_bytes_rust(volume_delta_reclaimed)
        )
    } else {
        format!("{title}完成（共 {} 步）", report.steps.len())
    }
}

fn command_honest_space_label(template_id: &str) -> &'static str {
    match template_id {
        "windows_search_rebuild" => {
            "仅清除历史碎片，重建后会重新占用部分空间（当前体积 ≠ 可省空间）"
        }
        "compact_vhdx" => "仅回收虚拟盘稀疏空洞，总占用 ≠ 可省空间（按压缩前后实测结算）",
        "dism_start_component_cleanup" => {
            "仅清理过期旧组件，WinSxS 总占用 ≠ 可省空间（完成后按实际回收结算）"
        }
        "pnputil_delete_old_drivers" => "仅移除所选过期旧驱动，DriverStore 总占用 ≠ 可省空间",
        "vssadmin_resize_shadowstorage" => "仅收缩卷影配额上限并清理超限旧还原点（非清空全部）",
        "pnpm_store_prune" | "docker_builder_prune" => {
            "仅清理未被引用的悬空缓存，总占用 ≠ 全部可省空间"
        }
        "docker_image_prune_dangling" => {
            "仅清理未被引用的悬空镜像（dangling），不会删除有标签镜像或数据卷"
        }
        "wsl_manage_move" => "原生迁移整个 WSL 虚拟盘至目标盘",
        "powercfg_hibernate_off" => "关闭休眠并立即释放 hiberfil.sys 空间",
        _ => "按官方受控接口清理缓存（完成后按实际回收结算）",
    }
}

fn command_space_expectation_warning(template_id: &str) -> Option<&'static str> {
    match template_id {
        "windows_search_rebuild" => Some(
            "预期说明：上方显示的体积是索引库当前总占用，并非全部可省。删除旧库后 Windows 会立即在后台重新建立索引并占回部分空间（仅清除历史碎片）；若原索引本身较紧凑，重建后体积可能接近原大小。",
        ),
        "compact_vhdx" => Some(
            "预期说明：上方体积为虚拟盘当前总大小，virtdisk.dll 仅无损回收内部已删除文件留下的稀疏空洞，实际可省空间取决于空洞比例。",
        ),
        "dism_start_component_cleanup" => Some(
            "预期说明：上方体积为 WinSxS 目录总占用，DISM 仅清理已过期的历史更新组件，实际可回收体积通常远小于目录总大小。",
        ),
        "vssadmin_resize_shadowstorage" => Some(
            "预期说明：调整配额仅清理超出新上限的历史还原点，不会清空全部系统还原数据。",
        ),
        "pnpm_store_prune" | "docker_builder_prune" => Some(
            "预期说明：仅清理不再被引用的悬空缓存，当前仍在使用的包或镜像层会安全保留，实际可省空间小于目录总占用。",
        ),
        "docker_image_prune_dangling" => Some(
            "预期说明：仅清理不再被任何标签或容器引用的悬空镜像，不会清理数据卷（Volumes）或正在使用的镜像。",
        ),
        _ => None,
    }
}

pub(crate) fn format_elevated_command_error(
    template_id: &str,
    ipc_err: core_protocol::IpcError,
) -> CommandError {
    use core_protocol::IpcErrorCode;

    if !matches!(
        ipc_err.code,
        IpcErrorCode::InternalError | IpcErrorCode::InvalidRequest
    ) {
        return CommandError::from_ipc(ipc_err);
    }

    let title = command_friendly_title(template_id);
    let detail_raw = ipc_err.detail.clone().unwrap_or_default();
    let combined_lower = format!("{} {}", ipc_err.message, detail_raw).to_ascii_lowercase();

    if combined_lower.contains("locked_by_processes") {
        let friendly = format!(
            "{title}未完成：目标文件在占用复验后仍被进程锁定或无法确认无占用，已中止操作以防数据损坏。请关闭相关 WSL/Docker 或占用程序后重试。"
        );
        let tech_detail = if detail_raw.trim().is_empty() {
            ipc_err.message
        } else {
            detail_raw
        };
        return CommandError::with_detail("locked_by_processes", friendly, tech_detail);
    }

    // Detect Windows sharing/lock violations (os error 32 / 33) and present an actionable Chinese
    // explanation instead of exposing raw `internal_error: command template '...' execution failed`.
    let is_file_locked = combined_lower.contains("os error 32")
        || combined_lower.contains("os error 33")
        || combined_lower.contains("另一个程序正在使用此文件")
        || combined_lower.contains("sharing violation")
        || detail_raw.contains("仍被系统进程");

    if is_file_locked {
        let friendly = if template_id == "windows_search_rebuild" {
            "索引文件在停服等待后仍被系统进程（通常为 SearchIndexer.exe 或安全软件实时扫描）占用，已自动恢复 WSearch 服务且未损坏索引。建议稍后关闭搜索界面重试，或在 Windows「索引选项 → 高级 → 重建」中执行重建。".to_string()
        } else {
            format!("{title}未完成：目标文件正被其他系统或后台进程占用，原始状态已保留。请关闭占用该目录的程序后重试。")
        };
        let tech_detail = if detail_raw.trim().is_empty() {
            ipc_err.message
        } else {
            detail_raw
        };
        return CommandError::with_detail("file_locked", friendly, tech_detail);
    }

    // If core-actions already produced a localized Chinese explanation inside ActionError, surface
    // a clean Chinese summary rather than the English wrapper.
    let friendly = format!("{title}执行未完成，请查看下方技术详情或稍后重试。");
    let tech_detail = if detail_raw.trim().is_empty() {
        ipc_err.message
    } else {
        detail_raw
    };
    CommandError::with_detail("command_execution_failed", friendly, tech_detail)
}

fn is_strict_descendant_of(tree: &DirectoryTree, node_id: NodeId, ancestor_id: NodeId) -> bool {
    let mut cur = tree.get(node_id).and_then(|n| n.parent);
    let mut guard = 0usize;
    while let Some(id) = cur {
        guard += 1;
        if guard > 256 {
            break;
        }
        if id == ancestor_id {
            return true;
        }
        cur = tree.get(id).and_then(|n| n.parent);
    }
    false
}

fn has_classified_ancestor_under(
    tree: &DirectoryTree,
    node_id: NodeId,
    stop_ancestor: NodeId,
    class_by_node: &std::collections::HashMap<NodeId, usize>,
) -> bool {
    let mut cur = tree.get(node_id).and_then(|n| n.parent);
    let mut guard = 0usize;
    while let Some(id) = cur {
        guard += 1;
        if guard > 256 || id == stop_ancestor {
            break;
        }
        if class_by_node.contains_key(&id) {
            return true;
        }
        cur = tree.get(id).and_then(|n| n.parent);
    }
    false
}

fn make_relative_display_path(container_path: &str, child_path: &str) -> String {
    let base = container_path.trim_end_matches('\\');
    if child_path.len() > base.len()
        && child_path
            .as_bytes()
            .get(..base.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(base.as_bytes()))
        && child_path.as_bytes().get(base.len()) == Some(&b'\\')
    {
        return child_path[base.len() + 1..].to_string();
    }
    child_path.to_string()
}

fn collect_container_highlights(
    scan: &CachedVolumeScan,
    container_nid: NodeId,
    container_path: &str,
    engine: &CompiledRuleEngine,
    limit: usize,
) -> Vec<ContainerHighlightItemDto> {
    let mut out: Vec<ContainerHighlightItemDto> = Vec::with_capacity(limit);
    let mut seen_hashes: HashSet<u64> = HashSet::new();

    if let Some(cls) = scan.classification.as_ref() {
        let mut classified: Vec<_> = cls
            .items
            .iter()
            .filter(|item| {
                !matches!(item.risk_level, RiskLevel::Forbidden)
                    && item.allocated_bytes > 0
                    && is_strict_descendant_of(&scan.tree, item.node_id, container_nid)
                    && !has_classified_ancestor_under(
                        &scan.tree,
                        item.node_id,
                        container_nid,
                        &scan.class_by_node,
                    )
            })
            .collect();
        classified.sort_by(|a, b| {
            b.allocated_bytes
                .cmp(&a.allocated_bytes)
                .then_with(|| a.path.to_lowercase().cmp(&b.path.to_lowercase()))
        });

        for item in classified.into_iter().take(limit) {
            let full_path = scan.tree.full_path(item.node_id);
            let hash = compute_path_hash(&full_path);
            if !seen_hashes.insert(hash) {
                continue;
            }
            let node = scan.tree.get(item.node_id);
            let name = node
                .map(|n| n.name.clone())
                .unwrap_or_else(|| item.name.clone());
            out.push(ContainerHighlightItemDto {
                path_hash: encode_path_hash(hash),
                name,
                relative_path: make_relative_display_path(container_path, &full_path),
                full_path,
                allocated_bytes: item.allocated_bytes,
                risk_state: RiskStateDto::from(item.risk_level),
                identity: Some(item.name.clone()),
                is_dir: node.is_none_or(|n| n.is_dir),
                is_container: false,
            });
        }
    }

    // Fill remaining slots with the largest direct non-meta child directories so even containers
    // without rule hits (e.g. fresh Downloads / custom software folders) provide instant drill-down.
    if out.len() < limit {
        let mut direct_dirs: Vec<(NodeId, u64, String, String)> = Vec::new();
        for child_id in scan.tree.children(container_nid) {
            let Some(child) = scan.tree.get(child_id) else {
                continue;
            };
            if !child.is_dir || child.is_meta || child.allocated_bytes == 0 {
                continue;
            }
            let full_path = scan.tree.full_path(child_id);
            let hash = compute_path_hash(&full_path);
            if seen_hashes.contains(&hash) {
                continue;
            }
            direct_dirs.push((
                child_id,
                child.allocated_bytes,
                child.name.clone(),
                full_path,
            ));
        }
        direct_dirs.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| a.2.to_lowercase().cmp(&b.2.to_lowercase()))
        });

        for (child_id, allocated_bytes, name, full_path) in direct_dirs {
            if out.len() >= limit {
                break;
            }
            let hash = compute_path_hash(&full_path);
            if !seen_hashes.insert(hash) {
                continue;
            }
            let (risk_state, is_container, identity) = if let Some(&idx) =
                scan.class_by_node.get(&child_id)
            {
                if let Some(hit) = scan.classification.as_ref().and_then(|c| c.items.get(idx)) {
                    (
                        RiskStateDto::from(hit.risk_level),
                        false,
                        Some(hit.name.clone()),
                    )
                } else {
                    (RiskStateDto::Unknown, false, None)
                }
            } else if let Some(ck) = engine.blacklist().classify_structural_container(&full_path) {
                (RiskStateDto::Unknown, true, Some(ck.identity().to_string()))
            } else if engine
                .blacklist()
                .check_delete_forbidden(&full_path)
                .is_some()
            {
                (
                    RiskStateDto::Forbidden,
                    false,
                    Some("受保护系统目录".to_string()),
                )
            } else {
                (RiskStateDto::Unknown, false, None)
            };

            out.push(ContainerHighlightItemDto {
                path_hash: encode_path_hash(hash),
                name,
                relative_path: make_relative_display_path(container_path, &full_path),
                full_path,
                allocated_bytes,
                risk_state,
                identity,
                is_dir: true,
                is_container,
            });
        }
    }

    out
}

pub(crate) fn map_action_err(err: ActionError) -> CommandError {
    CommandError::new(err.code(), format_action_error_for_ui(&err))
}

pub(crate) fn format_bytes_rust(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExplorerLaunchTarget {
    Directory(String),
    SelectFile(String),
}

pub(crate) fn resolve_explorer_launch_target(
    raw_path: &str,
) -> Result<ExplorerLaunchTarget, CommandError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(CommandError::new(
            "invalid_request",
            "请提供需要打开的本地路径",
        ));
    }
    if trimmed.chars().any(|c| c.is_control() || c == '"') {
        return Err(CommandError::new(
            "invalid_request",
            "路径包含非法控制字符或引号，已拒绝打开",
        ));
    }

    let mut normalized = trimmed.replace('/', "\\");
    if normalized.starts_with(r"\\") {
        return Err(CommandError::new(
            "invalid_request",
            "暂不支持直接打开 UNC 网络路径",
        ));
    }

    let bytes = normalized.as_bytes();
    let has_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    if !has_drive {
        return Err(CommandError::new(
            "invalid_request",
            "仅支持打开本地磁盘绝对路径（例如 C:\\Folder\\...）",
        ));
    }
    if bytes.len() == 2 {
        normalized.push('\\');
    } else if bytes[2] != b'\\' {
        return Err(CommandError::new(
            "invalid_request",
            "路径缺少盘符后的反斜杠分隔符（例如 C:\\Folder\\...）",
        ));
    }

    while normalized.len() > 3 && normalized.ends_with('\\') {
        normalized.pop();
    }

    let path = Path::new(&normalized);
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(CommandError::new(
                "path_not_found",
                format!("目标路径不存在或已被移走：{normalized}"),
            ));
        }
        Err(err) => {
            return Err(CommandError::with_detail(
                "io_error",
                format!("无法读取目标路径元数据：{normalized}"),
                err.to_string(),
            ));
        }
    };

    if meta.is_dir() || path.is_dir() {
        Ok(ExplorerLaunchTarget::Directory(normalized))
    } else {
        Ok(ExplorerLaunchTarget::SelectFile(normalized))
    }
}

/// Resolves the trusted `%SystemRoot%\explorer.exe` binary path so `open_in_explorer` never
/// relies on bare `"explorer.exe"` CWD/application-directory search (R2-004).
#[cfg(windows)]
fn resolve_trusted_explorer_executable() -> Result<PathBuf, CommandError> {
    let sys_root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let candidate = sys_root.join("explorer.exe");
    if candidate.is_file() {
        Ok(candidate)
    } else {
        Err(CommandError::with_detail(
            "open_explorer_failed",
            "未找到受信任的系统文件资源管理器 (%SystemRoot%\\explorer.exe)",
            candidate.display().to_string(),
        ))
    }
}

/// Opens a local directory in Windows File Explorer, or opens the containing folder with the
/// target file selected (`%SystemRoot%\explorer.exe /select,"<path>"`). Strictly normal privilege, zero UAC.
pub fn open_in_explorer(raw_path: &str) -> Result<(), CommandError> {
    let target = resolve_explorer_launch_target(raw_path)?;
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;

        let explorer_exe = resolve_trusted_explorer_executable()?;
        let mut cmd = Command::new(explorer_exe);
        match target {
            ExplorerLaunchTarget::Directory(dir) => {
                cmd.arg(dir);
            }
            ExplorerLaunchTarget::SelectFile(file) => {
                cmd.raw_arg(format!("/select,\"{file}\""));
            }
        }
        cmd.spawn().map_err(|err| {
            CommandError::with_detail(
                "open_explorer_failed",
                "启动 Windows 文件资源管理器失败",
                err.to_string(),
            )
        })?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = target;
        Err(CommandError::new(
            "unsupported_platform",
            "仅在 Windows 环境下支持打开文件资源管理器",
        ))
    }
}

fn recipe_kind_str(kind: RecipeKind) -> &'static str {
    match kind {
        RecipeKind::SoftwareSafeCache => "software_safe_cache",
        RecipeKind::DormantProjectArtifacts => "dormant_project_artifacts",
        RecipeKind::DockerWslSlim => "docker_wsl_slim",
        RecipeKind::WofInPlaceCompress => "wof_in_place_compress",
        RecipeKind::WofBatchUndo => "wof_batch_undo",
        RecipeKind::OneDriveDehydrate => "onedrive_dehydrate",
        RecipeKind::KnownFolderRedirect => "known_folder_redirect",
        RecipeKind::ConfigAwareRelocate => "config_aware_relocate",
        RecipeKind::ImColdMediaArchive => "im_cold_media_archive",
        RecipeKind::VersionFamilyQuarantine => "version_family_quarantine",
        RecipeKind::MsixNativeMove => "msix_native_move",
        RecipeKind::UninstallResidueReclaim => "uninstall_residue_reclaim",
        RecipeKind::DuplicateQuarantine => "duplicate_quarantine",
        RecipeKind::CustomPlaybook => "custom_playbook",
        RecipeKind::AutopilotScheduledRun => "autopilot_scheduled_run",
    }
}

pub(crate) fn extract_drive_upper(path: &str) -> Option<String> {
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

/// Builds an observational `volume_free_space` [`MeasuredDelta`] from before/after probes.
/// Returns `bytes: None` when either probe is missing (never misreports unmeasured as `0`).
fn build_volume_free_delta(
    before: Option<u64>,
    after: Option<u64>,
    note: impl Into<String>,
) -> MeasuredDelta {
    let bytes = match (before, after) {
        (Some(b), Some(a)) => i64::try_from(i128::from(a) - i128::from(b)).ok(),
        _ => None,
    };
    MeasuredDelta {
        bytes,
        source: "volume_free_space".to_string(),
        confidence: EstimateConfidence::Low,
        note: Some(note.into()),
    }
}

/// Resolves honest reclaim accounting for `execute_remediation_action` external commands
/// (Spec 08 §3.3):
/// - Never promotes raw `GetDiskFreeSpaceEx` net free-space delta into `immediate_reclaim_bytes`.
/// - Preserves target-attributed `report.reclaimed_bytes` (excluding `windows_search_rebuild`)
///   and target-specific `SHQueryRecycleBinW` delta for `empty_recycle_bin`.
/// - Returns `(effective_immediate_reclaim_bytes, summary_reference_delta_bytes, observed_volume_free_delta)`.
fn resolve_command_reclaim_accounting(
    template_id: &str,
    report_reclaimed_bytes: u64,
    free_bytes_before: Option<u64>,
    free_bytes_after: Option<u64>,
    recycle_bin_bytes_before: Option<u64>,
    recycle_bin_bytes_after: Option<u64>,
) -> (u64, u64, MeasuredDelta) {
    let is_rebuild_only = template_id == "windows_search_rebuild";
    let observed_volume_free_delta = build_volume_free_delta(
        free_bytes_before,
        free_bytes_after,
        "源卷可用空间净变化仅作对照，未直接归因为本命令释放",
    );
    let volume_delta_reference = if !is_rebuild_only && report_reclaimed_bytes == 0 {
        estimate_volume_reclaimed_bytes(free_bytes_before, free_bytes_after)
    } else {
        0
    };
    let recycle_bin_delta = if template_id == "empty_recycle_bin" && report_reclaimed_bytes == 0 {
        match (recycle_bin_bytes_before, recycle_bin_bytes_after) {
            (Some(before), Some(after)) if before > after => before.saturating_sub(after),
            _ => 0,
        }
    } else {
        0
    };
    let effective_reclaimed_bytes = if is_rebuild_only {
        0
    } else if report_reclaimed_bytes > 0 {
        report_reclaimed_bytes
    } else {
        recycle_bin_delta
    };
    let summary_reference_delta = if template_id == "empty_recycle_bin" && recycle_bin_delta > 0 {
        recycle_bin_delta
    } else {
        volume_delta_reference
    };
    (
        effective_reclaimed_bytes,
        summary_reference_delta,
        observed_volume_free_delta,
    )
}

fn encode_hex_lower_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Generates a RFC 4122 UUID v4 string without adding third-party crate dependencies.
pub(crate) fn generate_plan_uuid_v4() -> String {
    let mut bytes = [0u8; 16];
    let mut filled = false;
    #[cfg(windows)]
    {
        use windows::Win32::Security::Cryptography::{
            BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        };
        let status = unsafe { BCryptGenRandom(None, &mut bytes, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
        if status.is_ok() {
            filled = true;
        }
    }
    if !filled {
        static PLAN_UUID_SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = PLAN_UUID_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut hasher = Sha256::new();
        hasher.update(current_epoch_ms_desktop().to_le_bytes());
        hasher.update(std::process::id().to_le_bytes());
        hasher.update(seq.to_le_bytes());
        let digest = hasher.finalize();
        bytes.copy_from_slice(&digest[..16]);
    }
    // Set version 4 and RFC 4122 variant bits.
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{}-{}-{}-{}-{}",
        encode_hex_lower_bytes(&bytes[0..4]),
        encode_hex_lower_bytes(&bytes[4..6]),
        encode_hex_lower_bytes(&bytes[6..8]),
        encode_hex_lower_bytes(&bytes[8..10]),
        encode_hex_lower_bytes(&bytes[10..16]),
    )
}

#[derive(Serialize)]
struct PlanFingerprintInput<'a> {
    recipe_kind: RecipeKind,
    volume: &'a str,
    scan_generation: u64,
    created_at_ms: i64,
    expires_at_ms: i64,
    target_identity: &'a str,
    clean_mode: Option<BatchCleanMode>,
    quarantine_policy: Option<QuarantineModePolicy>,
    confirmations: &'a [PlanConfirmation],
    steps: &'a [PlanStep],
    payloads: &'a BTreeMap<String, PlannedStepPayload>,
}

/// Computes the deterministic SHA-256 fingerprint binding an [`ActionPlan`] to its target
/// identity, parameters, `scan_generation`, step closure, confirmations, TTL, and backend payloads
/// (Spec 08 §3.1).
pub(crate) fn compute_action_plan_fingerprint(
    plan: &ActionPlan,
    target_identity: &str,
    clean_mode: Option<BatchCleanMode>,
    quarantine_policy: Option<QuarantineModePolicy>,
    payloads: &BTreeMap<String, PlannedStepPayload>,
) -> String {
    let input = PlanFingerprintInput {
        recipe_kind: plan.recipe_kind,
        volume: &plan.volume,
        scan_generation: plan.scan_generation,
        created_at_ms: plan.created_at_ms,
        expires_at_ms: plan.expires_at_ms,
        target_identity,
        clean_mode,
        quarantine_policy,
        confirmations: &plan.confirmations,
        steps: &plan.steps,
        payloads,
    };
    let canonical = serde_json::to_vec(&input).unwrap_or_default();
    let digest = Sha256::digest(&canonical);
    encode_hex_lower_bytes(&digest)
}

/// Validates and resolves the exact backend execution closure for an [`ActionPlan`] (Spec 08 §3.2):
/// - Rejects duplicate step IDs, unknown selected optional step IDs, dangling `depends_on`, and cycles.
/// - Always includes every `required == true` step.
/// - Expands backward across `depends_on` so prerequisites can never be bypassed.
/// - Verifies every required `confirmation_key` within the expanded closure is accepted.
/// - Returns indices into `plan.steps` in deterministic topological order with `SettleAndAudit`
///   steps always placed last.
pub fn resolve_plan_execution_closure(
    plan: &ActionPlan,
    selected_optional_step_ids: &[String],
    accepted_confirmation_keys: &[String],
) -> Result<Vec<usize>, CommandError> {
    let mut id_to_idx: HashMap<&str, usize> = HashMap::with_capacity(plan.steps.len());
    for (idx, step) in plan.steps.iter().enumerate() {
        let sid = step.step_id.trim();
        if sid.is_empty() || id_to_idx.insert(sid, idx).is_some() {
            return Err(CommandError::new(
                "invalid_plan_graph",
                format!("计划步骤 ID 非法或重复：'{}'", step.step_id),
            ));
        }
    }

    let mut selected: Vec<bool> = vec![false; plan.steps.len()];
    let mut queue: Vec<usize> = Vec::new();
    for (idx, step) in plan.steps.iter().enumerate() {
        if step.required || step.kind == PlanStepKind::SettleAndAudit {
            selected[idx] = true;
            queue.push(idx);
        }
    }

    for raw_id in selected_optional_step_ids {
        let sid = raw_id.trim();
        let Some(&idx) = id_to_idx.get(sid) else {
            return Err(CommandError::new(
                "invalid_request",
                format!("所选步骤 ID '{sid}' 不存在于当前执行计划中"),
            ));
        };
        if !selected[idx] {
            selected[idx] = true;
            queue.push(idx);
        }
    }

    // Backward dependency closure expansion.
    while let Some(idx) = queue.pop() {
        for dep_id in &plan.steps[idx].depends_on {
            let Some(&dep_idx) = id_to_idx.get(dep_id.as_str()) else {
                return Err(CommandError::new(
                    "invalid_plan_graph",
                    format!(
                        "步骤 '{}' 依赖的前置步骤 '{}' 不存在",
                        plan.steps[idx].step_id, dep_id
                    ),
                ));
            };
            if !selected[dep_idx] {
                selected[dep_idx] = true;
                queue.push(dep_idx);
            }
        }
    }

    // Deterministic topological sort (Kahn's algorithm with original index tie-break).
    let mut in_degree: HashMap<usize, usize> = HashMap::new();
    let mut dependents: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut selected_count = 0usize;
    for (idx, &is_sel) in selected.iter().enumerate() {
        if !is_sel {
            continue;
        }
        selected_count += 1;
        let mut deg = 0usize;
        let mut seen_deps: HashSet<usize> = HashSet::new();
        for dep_id in &plan.steps[idx].depends_on {
            let dep_idx = id_to_idx[dep_id.as_str()];
            if seen_deps.insert(dep_idx) {
                deg += 1;
                dependents.entry(dep_idx).or_default().push(idx);
            }
        }
        in_degree.insert(idx, deg);
    }

    let mut ready: BTreeSet<usize> = in_degree
        .iter()
        .filter_map(|(&idx, &deg)| (deg == 0).then_some(idx))
        .collect();
    let mut ordered: Vec<usize> = Vec::with_capacity(selected_count);
    while let Some(idx) = ready.pop_first() {
        ordered.push(idx);
        if let Some(children) = dependents.get(&idx) {
            for &child in children {
                if let Some(deg) = in_degree.get_mut(&child) {
                    *deg -= 1;
                    if *deg == 0 {
                        ready.insert(child);
                    }
                }
            }
        }
    }

    if ordered.len() != selected_count {
        return Err(CommandError::new(
            "invalid_plan_graph",
            "计划步骤依赖图存在循环依赖，已拒绝执行",
        ));
    }

    // Ensure SettleAndAudit steps always trail non-settlement steps while keeping relative order.
    let mut normal: Vec<usize> = Vec::with_capacity(ordered.len());
    let mut settle: Vec<usize> = Vec::new();
    for idx in ordered {
        if plan.steps[idx].kind == PlanStepKind::SettleAndAudit {
            settle.push(idx);
        } else {
            normal.push(idx);
        }
    }
    normal.extend(settle);

    // Verify all required confirmations across the expanded closure.
    let selected_ids: HashSet<&str> = normal
        .iter()
        .map(|&idx| plan.steps[idx].step_id.as_str())
        .collect();
    let mut required_confirmations: BTreeSet<&str> = BTreeSet::new();
    for &idx in &normal {
        if let Some(key) = plan.steps[idx]
            .confirmation_key
            .as_deref()
            .map(str::trim)
            .filter(|k| !k.is_empty())
        {
            required_confirmations.insert(key);
        }
    }
    for conf in &plan.confirmations {
        let key = conf.key.trim();
        if key.is_empty() {
            continue;
        }
        let applies = conf.required_by_step_ids.is_empty()
            || conf
                .required_by_step_ids
                .iter()
                .any(|sid| selected_ids.contains(sid.as_str()));
        if applies {
            required_confirmations.insert(key);
        }
    }

    let accepted: HashSet<&str> = accepted_confirmation_keys
        .iter()
        .map(|k| k.trim())
        .filter(|k| !k.is_empty())
        .collect();
    let missing: Vec<&str> = required_confirmations
        .into_iter()
        .filter(|k| !accepted.contains(k))
        .collect();
    if !missing.is_empty() {
        return Err(CommandError::with_detail(
            "confirmation_required",
            "执行前缺少必要确认项，请勾选确认后重试",
            missing.join(", "),
        ));
    }

    Ok(normal)
}

fn sweep_action_plan_cache(plans: &mut HashMap<String, CachedActionPlan>, now_ms: i64) {
    // Retain recently executed `Terminal` entries until `expires_at_ms` so immediate replay
    // receives `plan_already_executed` rather than `plan_not_found`, while reaping expired entries.
    plans.retain(|_, entry| {
        entry.state == PlanLifecycleState::Executing || entry.plan.expires_at_ms >= now_ms
    });

    while plans.len() >= MAX_CACHED_ACTION_PLANS {
        let victim = plans
            .iter()
            .filter(|(_, e)| e.state == PlanLifecycleState::Terminal)
            .min_by_key(|(_, e)| e.plan.created_at_ms)
            .or_else(|| {
                plans
                    .iter()
                    .filter(|(_, e)| e.state == PlanLifecycleState::Previewed)
                    .min_by_key(|(_, e)| e.plan.created_at_ms)
            })
            .map(|(k, _)| k.clone());
        match victim {
            Some(key) => {
                plans.remove(&key);
            }
            None => break,
        }
    }
}

/// RAII guard guaranteeing that a claimed `Executing` [`ActionPlan`] transitions to `Terminal`
/// upon normal completion, error return, or panic (Spec 08 §3.2).
struct PlanExecutionGuard<'a> {
    state: &'a DesktopState,
    plan_id: String,
}

impl Drop for PlanExecutionGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut plans) = self.state.action_plans().lock() {
            if let Some(entry) = plans.get_mut(&self.plan_id) {
                if entry.state == PlanLifecycleState::Executing {
                    entry.state = PlanLifecycleState::Terminal;
                }
            }
        }
    }
}

pub(crate) struct SafeCacheStepOutcome {
    pub(crate) receipt: StepReceipt,
    pub(crate) mutated_path: Option<String>,
    pub(crate) immediate_reclaim_bytes: u64,
    pub(crate) cross_volume_moved_bytes: u64,
    pub(crate) same_volume_staged_bytes: u64,
    pub(crate) dest_volume: Option<String>,
    pub(crate) delta_unmeasured: bool,
    pub(crate) was_cancelled: bool,
}

impl DesktopState {
    pub(crate) fn cache_action_plan(
        &self,
        entry: CachedActionPlan,
        now_ms: i64,
    ) -> Result<(), CommandError> {
        let mut plans = self
            .action_plans()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "action_plans lock poisoned"))?;
        sweep_action_plan_cache(&mut plans, now_ms);
        plans.insert(entry.plan.plan_id.clone(), entry);
        Ok(())
    }

    /// Generates an immutable, backend-cached [`ActionPlan`] preview (Spec 08 §3 & §7.1).
    pub fn preview_software_plan(
        &self,
        req: &PreviewSoftwarePlanRequest,
    ) -> Result<ActionPlan, CommandError> {
        let guard = PathGuard::from_user_context(self.user_context());
        let rm = WindowsRestartManager;
        let vol_probe = WindowsVolumeProbe;
        let policy = req.quarantine_policy.unwrap_or(QuarantineModePolicy::Auto);
        let q_mgr = QuarantineManager::new(
            &guard,
            &rm,
            &vol_probe,
            self.build_quarantine_config(policy),
        );
        self.preview_software_plan_with(req, &q_mgr)
    }

    pub(crate) fn preview_software_plan_with<'a, L: LockInspector, V: VolumeProbe>(
        &self,
        req: &PreviewSoftwarePlanRequest,
        q_mgr: &QuarantineManager<'a, L, V>,
    ) -> Result<ActionPlan, CommandError> {
        match req.recipe_kind {
            RecipeKind::SoftwareSafeCache => self.preview_software_safe_cache_plan_with(req, q_mgr),
            RecipeKind::DormantProjectArtifacts => {
                let rm = WindowsRestartManager;
                self.preview_dormant_projects_plan_with(req, q_mgr, &rm, None)
            }
            RecipeKind::DockerWslSlim => self.preview_docker_wsl_slim_plan(req),
            RecipeKind::WofInPlaceCompress => self.preview_wof_compress_plan(req),
            RecipeKind::WofBatchUndo => self.preview_wof_undo_plan(req),
            RecipeKind::OneDriveDehydrate => self.preview_onedrive_dehydrate_plan(req),
            RecipeKind::KnownFolderRedirect => self.preview_known_folder_redirect_plan(req),
            RecipeKind::ConfigAwareRelocate => self.preview_config_aware_relocate_plan(req),
            RecipeKind::ImColdMediaArchive => self.preview_im_cold_media_archive_plan(req),
            RecipeKind::VersionFamilyQuarantine => {
                let rm = WindowsRestartManager;
                self.preview_version_family_quarantine_plan_with(req, q_mgr, &rm, None, None)
            }
            RecipeKind::MsixNativeMove => self.preview_msix_native_move_plan(req),
            RecipeKind::UninstallResidueReclaim => {
                let rm = WindowsRestartManager;
                self.preview_uninstall_residue_reclaim_plan_with(req, q_mgr, &rm)
            }
            RecipeKind::DuplicateQuarantine => {
                let rm = WindowsRestartManager;
                self.preview_duplicate_quarantine_plan_with(req, q_mgr, &rm)
            }
            RecipeKind::CustomPlaybook => {
                self.preview_user_playbook_from_plan_request_with(req, q_mgr)
            }
            RecipeKind::AutopilotScheduledRun => Err(CommandError::new(
                "unsupported_recipe",
                "定时治理计划请通过 run_autopilot_schedule_now 执行预检或受控运行",
            )),
        }
    }

    fn preview_software_safe_cache_plan_with<'a, L: LockInspector, V: VolumeProbe>(
        &self,
        req: &PreviewSoftwarePlanRequest,
        q_mgr: &QuarantineManager<'a, L, V>,
    ) -> Result<ActionPlan, CommandError> {
        let canonical_vol = normalize_volume(&req.volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;
        let software_id = req
            .software_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CommandError::new("invalid_request", "缺少软件标识 software_id"))?
            .to_string();
        let clean_mode = req.clean_mode.unwrap_or(BatchCleanMode::Quarantine);
        let quarantine_policy = req.quarantine_policy.unwrap_or(QuarantineModePolicy::Auto);
        let ignored_paths = self.ignored_paths_snapshot();

        let (scan_generation, display_name, raw_candidates) = {
            let cache = self
                .cached_scans()
                .read()
                .map_err(|_| CommandError::new("internal_error", "cached_scans lock poisoned"))?;
            let Some(cached) = cache.get(&canonical_vol) else {
                return Err(CommandError::new(
                    "not_scanned",
                    format!("卷 {canonical_vol} 尚未在当前会话扫描，请先执行扫描后再生成计划"),
                ));
            };
            let engine = self
                .rule_engine()
                .read()
                .map_err(|_| CommandError::new("internal_error", "rule_engine lock poisoned"))?;
            let agg_req = SoftwareAggregationRequest {
                volume: canonical_vol.clone(),
                include_system: Some(true),
                min_total_bytes: Some(0),
                ..Default::default()
            };
            let agg = aggregate_software_usage(
                &canonical_vol,
                cached,
                engine.env(),
                engine.blacklist(),
                &agg_req,
                &ignored_paths,
            );
            let Some(group) = agg.items.into_iter().find(|g| g.software_id == software_id) else {
                return Err(CommandError::new(
                    "software_not_found",
                    format!("在卷 {canonical_vol} 中未找到软件 '{software_id}'"),
                ));
            };
            let candidates: Vec<(String, String, String, u64)> = group
                .entries
                .into_iter()
                .filter(|e| {
                    e.role == SoftwareEntryRole::CacheSafe
                        && !e.is_ignored
                        && !e.is_nested_under_sibling
                        && e.effective_bytes > 0
                })
                .map(|e| (e.path_hash, e.full_path, e.identity, e.effective_bytes))
                .collect();
            (cached.scan_generation, group.display_name, candidates)
        };

        let guard = PathGuard::from_user_context(self.user_context());
        let volume_snapshot = q_mgr.list_quarantine_volume_snapshot(&canonical_vol).ok();
        let has_cross_drive = volume_snapshot
            .as_ref()
            .is_some_and(|s| !s.cross_drive_candidates.is_empty());

        let batch_inputs: Vec<BatchCleanTargetInput> = raw_candidates
            .into_iter()
            .map(
                |(path_hash, full_path, identity, allocated_bytes)| BatchCleanTargetInput {
                    path_hash,
                    full_path,
                    identity: Some(identity),
                    risk_state: RiskStateDto::Safe,
                    allocated_bytes,
                },
            )
            .collect();
        let mut deduped = deduplicate_batch_targets(&batch_inputs);
        deduped.sort_by(|a, b| {
            b.allocated_bytes
                .cmp(&a.allocated_bytes)
                .then_with(|| a.full_path.cmp(&b.full_path))
        });

        let mut warnings: Vec<String> = Vec::new();
        let mut steps: Vec<PlanStep> = Vec::new();
        let mut payloads: BTreeMap<String, PlannedStepPayload> = BTreeMap::new();
        let mut target_step_ids: Vec<String> = Vec::new();
        let mut total_effective_bytes = 0u64;

        for target in deduped {
            let identity = target
                .identity
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| target.full_path.clone());

            if is_path_ignored(&target.full_path, &ignored_paths) {
                warnings.push(format!("已跳过「{identity}」：目标路径位于忽略列表中。"));
                continue;
            }
            let ignored_descendants = find_ignored_descendants(&target.full_path, &ignored_paths);
            if !ignored_descendants.is_empty() {
                warnings.push(format!(
                    "已跳过「{identity}」：其子路径「{}」{}位于忽略列表中，为防误删暂不纳入自动清理。",
                    ignored_descendants[0],
                    if ignored_descendants.len() > 1 {
                        format!("等 {} 项", ignored_descendants.len())
                    } else {
                        String::new()
                    }
                ));
                continue;
            }
            if let Some(reason) = self.verify_path_safe_for_direct_clean(
                &canonical_vol,
                &target.full_path,
                "软件安全缓存清理",
            ) {
                warnings.push(format!("已跳过「{identity}」：{reason}"));
                continue;
            }

            let children_only = self.should_use_children_only_quarantine(&target.full_path);
            let source_path = Path::new(&target.full_path);
            let mut requires_elevation =
                path_requires_elevation_for_mutation(source_path, self.user_context());
            match guard.ensure_delete_scope_allowed_on_disk(source_path, children_only) {
                Ok(_) => {}
                Err(ref err) if is_permission_denied_action_error(err) => {
                    requires_elevation = true;
                    if let Err(lex_err) =
                        guard.ensure_delete_scope_allowed(&target.full_path, children_only)
                    {
                        warnings.push(format!("已跳过「{identity}」：{lex_err}"));
                        continue;
                    }
                }
                Err(err) => {
                    warnings.push(format!("已跳过「{identity}」：{err}"));
                    continue;
                }
            }

            let step_idx = target_step_ids.len() + 1;
            let step_id = format!("safe-cache-{step_idx:03}");
            let mut params_preview = BTreeMap::new();
            params_preview.insert("path".to_string(), target.full_path.clone());
            params_preview.insert("identity".to_string(), identity.clone());
            params_preview.insert("bytes".to_string(), target.allocated_bytes.to_string());
            params_preview.insert(
                "clean_mode".to_string(),
                match clean_mode {
                    BatchCleanMode::DirectDelete => "direct_delete",
                    BatchCleanMode::Quarantine => "quarantine",
                }
                .to_string(),
            );
            params_preview.insert("children_only".to_string(), children_only.to_string());

            steps.push(PlanStep {
                step_id: step_id.clone(),
                label: match clean_mode {
                    BatchCleanMode::DirectDelete => format!("直接彻底清理 {identity}"),
                    BatchCleanMode::Quarantine => format!("移入隔离区 {identity}"),
                },
                kind: match clean_mode {
                    BatchCleanMode::DirectDelete => PlanStepKind::DirectDeleteTarget,
                    BatchCleanMode::Quarantine => PlanStepKind::QuarantineTarget,
                },
                required: false,
                default_enabled: true,
                critical: false,
                depends_on: Vec::new(),
                reversible: clean_mode == BatchCleanMode::Quarantine,
                requires_elevation,
                confirmation_key: (clean_mode == BatchCleanMode::DirectDelete)
                    .then(|| CONFIRM_DIRECT_DELETE_SAFE_CACHE.to_string()),
                params_preview,
            });
            payloads.insert(
                step_id.clone(),
                PlannedStepPayload::SafeCache(SafeCacheStepPayload {
                    full_path: target.full_path,
                    identity,
                    children_only,
                    clean_mode,
                    quarantine_policy,
                    expected_bytes: target.allocated_bytes,
                }),
            );
            target_step_ids.push(step_id);
            total_effective_bytes = total_effective_bytes.saturating_add(target.allocated_bytes);
        }

        if target_step_ids.is_empty() {
            warnings.push(format!(
                "「{display_name}」在 {canonical_vol} 当前无可纳入计划的安全缓存。"
            ));
        }

        let is_same_drive_only = clean_mode == BatchCleanMode::Quarantine
            && (quarantine_policy == QuarantineModePolicy::ForceSameDrive
                || (quarantine_policy == QuarantineModePolicy::Auto && !has_cross_drive));
        if is_same_drive_only && !target_step_ids.is_empty() {
            warnings.push(format!(
                "当前隔离策略将采用同盘暂存，{canonical_vol} 不会立即释放可用空间，需在隔离区手动清空后才彻底释放。"
            ));
        }

        steps.push(PlanStep {
            step_id: PLAN_SETTLE_STEP_ID.to_string(),
            label: "结算空间变化并写入审计日志".to_string(),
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

        let confirmations =
            if clean_mode == BatchCleanMode::DirectDelete && !target_step_ids.is_empty() {
                vec![PlanConfirmation {
                    key: CONFIRM_DIRECT_DELETE_SAFE_CACHE.to_string(),
                    label: "确认直接彻底删除所选安全缓存（跳过隔离区，不可恢复）".to_string(),
                    required_by_step_ids: target_step_ids.clone(),
                }]
            } else {
                Vec::new()
            };

        let estimated_reclaim = if target_step_ids.is_empty() {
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
                min_bytes: total_effective_bytes,
                max_bytes: total_effective_bytes,
                confidence: EstimateConfidence::Medium,
                basis: "safe_cache_sum".to_string(),
            })
        };

        let created_at_ms = current_epoch_ms_desktop();
        let expires_at_ms = created_at_ms.saturating_add(DEFAULT_ACTION_PLAN_TTL_MS);
        let requires_elevation = steps.iter().any(|s| s.requires_elevation);
        let reversibility = match clean_mode {
            BatchCleanMode::DirectDelete => PlanReversibility::Irreversible,
            BatchCleanMode::Quarantine => PlanReversibility::Reversible,
        };
        let target_identity = format!("software:{software_id}");

        let mut plan = ActionPlan {
            plan_id: generate_plan_uuid_v4(),
            recipe_kind: RecipeKind::SoftwareSafeCache,
            volume: canonical_vol,
            scan_generation,
            title: format!("{display_name} · 安全缓存清理计划"),
            created_at_ms,
            expires_at_ms,
            requires_elevation,
            reversibility,
            interrupted_entities: Vec::new(),
            warnings,
            confirmations,
            estimated_reclaim,
            steps,
            plan_fingerprint: String::new(),
        };
        plan.plan_fingerprint = compute_action_plan_fingerprint(
            &plan,
            &target_identity,
            Some(clean_mode),
            Some(quarantine_policy),
            &payloads,
        );

        let cached = CachedActionPlan {
            plan: plan.clone(),
            state: PlanLifecycleState::Previewed,
            target_identity,
            payloads,
            clean_mode: Some(clean_mode),
            quarantine_policy: Some(quarantine_policy),
        };
        self.cache_action_plan(cached, created_at_ms)?;
        Ok(plan)
    }

    /// Generates an immutable, backend-cached, **strictly quarantine-only** [`ActionPlan`] for
    /// dormant project build artifacts on a single scanned volume (`E4.2b`, Spec 08 §4.2–§4.3).
    ///
    /// Hard safety invariants:
    /// - Rejects `BatchCleanMode::DirectDelete` (via `req.clean_mode` or `req.options.clean_mode`)
    ///   with `direct_delete_not_allowed`.
    /// - Rejects cross-volume `artifact_paths` with `cross_volume_not_allowed`.
    /// - Never trusts caller-supplied paths directly: every target must match an authoritative
    ///   in-memory [`DesktopState::discover_dormant_projects_with`] candidate and pass `PathGuard`
    ///   plus live ignore-list verification.
    /// - Never maps `ArtifactRoot` to `RiskLevel::Safe` and never bypasses
    ///   `verify_path_safe_for_direct_clean`.
    pub(crate) fn preview_dormant_projects_plan_with<
        'a,
        L: LockInspector,
        V: VolumeProbe,
        R: LockInspector,
    >(
        &self,
        req: &PreviewSoftwarePlanRequest,
        q_mgr: &QuarantineManager<'a, L, V>,
        lock_inspector: &R,
        now_unix_ms: Option<i64>,
    ) -> Result<ActionPlan, CommandError> {
        let canonical_vol = normalize_volume(&req.volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;

        // Enforce strictly quarantine-only contract in V1.6.
        let option_requests_direct_delete = req
            .options
            .get("clean_mode")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("direct_delete"));
        if req.clean_mode == Some(BatchCleanMode::DirectDelete) || option_requests_direct_delete {
            return Err(CommandError::new(
                "direct_delete_not_allowed",
                "休眠项目构建产物在 V1.6 仅支持移入双模式诚实隔离区，禁止直接彻底清理（如需永久释放请在隔离区手动确认清空）。",
            ));
        }

        let quarantine_policy = req.quarantine_policy.unwrap_or(QuarantineModePolicy::Auto);
        let parsed = parse_dormant_plan_options(&req.options)?;

        let discover_req = DiscoverDormantProjectsRequest {
            volume: canonical_vol.clone(),
            min_dormant_days: parsed.min_dormant_days,
            min_bytes: parsed.min_bytes,
            ecosystems: parsed.ecosystems,
            include_unknown_activity: parsed.include_unknown_activity,
        };
        let report =
            self.discover_dormant_projects_with(&discover_req, lock_inspector, now_unix_ms)?;

        // Match optional explicit `artifact_paths` against authoritative backend candidates.
        let explicit_paths_provided = parsed.artifact_paths.is_some();
        let selected_items = if let Some(ref raw_paths) = parsed.artifact_paths {
            let mut by_norm: HashMap<String, usize> = HashMap::with_capacity(report.items.len());
            for (idx, item) in report.items.iter().enumerate() {
                by_norm.insert(normalize_path_for_hash(&item.artifact_path), idx);
            }
            let mut seen_norm: HashSet<String> = HashSet::new();
            let mut chosen_indices: Vec<usize> = Vec::new();
            for raw in raw_paths {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Some(target_vol) = extract_drive_upper(trimmed) else {
                    return Err(CommandError::new(
                        "invalid_request",
                        format!("目标路径格式非法，必须为本地盘符绝对路径：{trimmed}"),
                    ));
                };
                if !target_vol.eq_ignore_ascii_case(&canonical_vol) {
                    return Err(CommandError::new(
                        "cross_volume_not_allowed",
                        format!(
                            "目标路径位于 {target_vol}，不属于当前计划卷 {canonical_vol}，休眠项目隔离计划必须按卷独立生成。"
                        ),
                    ));
                }
                let norm = normalize_path_for_hash(trimmed);
                if !seen_norm.insert(norm.clone()) {
                    continue;
                }
                let Some(&idx) = by_norm.get(&norm) else {
                    return Err(CommandError::new(
                        "dormant_artifact_not_eligible",
                        format!(
                            "路径「{trimmed}」未命中当前卷 {canonical_vol} 的有效休眠产物候选（可能已被忽略、不满足休眠阈值或非受支持产物目录）。"
                        ),
                    ));
                };
                chosen_indices.push(idx);
            }
            chosen_indices.sort_unstable();
            let chosen_set: HashSet<usize> = chosen_indices.into_iter().collect();
            report
                .items
                .into_iter()
                .enumerate()
                .filter_map(|(i, item)| chosen_set.contains(&i).then_some(item))
                .collect::<Vec<_>>()
        } else {
            report.items
        };

        let ignored_paths = self.ignored_paths_snapshot();
        let guard = PathGuard::from_user_context(self.user_context());
        let volume_snapshot = q_mgr.list_quarantine_volume_snapshot(&canonical_vol).ok();
        let has_cross_drive = volume_snapshot
            .as_ref()
            .is_some_and(|s| !s.cross_drive_candidates.is_empty());

        let mut warnings: Vec<String> = report.warnings;
        let mut steps: Vec<PlanStep> = Vec::new();
        let mut payloads: BTreeMap<String, PlannedStepPayload> = BTreeMap::new();
        let mut interrupted_entities_set: BTreeSet<String> = BTreeSet::new();
        let mut target_step_count = 0usize;
        let mut default_enabled_count = 0usize;
        let mut default_min_reclaim_bytes = 0u64;
        let mut default_max_reclaim_bytes = 0u64;
        let mut any_shared_hardlinks = false;
        let mut any_incomplete_lock = false;
        let mut any_running_or_recent = false;

        for item in selected_items {
            let identity = format!("{}/{}", item.project_name, item.artifact_name);

            if is_path_ignored(&item.artifact_path, &ignored_paths) {
                warnings.push(format!("已跳过「{identity}」：目标路径位于忽略列表中。"));
                continue;
            }
            let ignored_desc = find_ignored_descendants(&item.artifact_path, &ignored_paths);
            if !ignored_desc.is_empty() {
                warnings.push(format!(
                    "已跳过「{identity}」：其子路径「{}」{}位于忽略列表中，为防误隔离暂不纳入计划。",
                    ignored_desc[0],
                    if ignored_desc.len() > 1 {
                        format!("等 {} 项", ignored_desc.len())
                    } else {
                        String::new()
                    }
                ));
                continue;
            }

            let source_path = Path::new(&item.artifact_path);
            let mut requires_elevation = item.requires_elevation
                || path_requires_elevation_for_mutation(source_path, self.user_context());
            match guard.ensure_delete_scope_allowed_on_disk(source_path, false) {
                Ok(_) => {}
                Err(ref err) if is_permission_denied_action_error(err) => {
                    requires_elevation = true;
                    if let Err(lex_err) =
                        guard.ensure_delete_scope_allowed(&item.artifact_path, false)
                    {
                        warnings.push(format!("已跳过「{identity}」：{lex_err}"));
                        continue;
                    }
                }
                Err(err) => {
                    warnings.push(format!("已跳过「{identity}」：{err}"));
                    continue;
                }
            }

            for proc_dto in &item.lock_check.processes {
                if !proc_dto.app_name.trim().is_empty() {
                    interrupted_entities_set.insert(proc_dto.app_name.clone());
                }
            }
            if matches!(
                item.lock_check.status,
                DormantLockCheckStatus::IncompleteTruncated
                    | DormantLockCheckStatus::PermissionDenied
                    | DormantLockCheckStatus::Failed
            ) {
                any_incomplete_lock = true;
            }
            if matches!(
                item.activity_status,
                DormantActivityStatus::Running | DormantActivityStatus::RecentlyActiveUsn
            ) {
                any_running_or_recent = true;
            }
            if item.hardlinks.has_shared_hardlinks {
                any_shared_hardlinks = true;
            }

            let default_enabled = if explicit_paths_provided {
                !matches!(
                    item.activity_status,
                    DormantActivityStatus::Running | DormantActivityStatus::RecentlyActiveUsn
                )
            } else {
                item.default_selected
            };

            target_step_count += 1;
            let step_id = format!("dormant-{target_step_count:03}");
            let mut params_preview = BTreeMap::new();
            params_preview.insert("path".to_string(), item.artifact_path.clone());
            params_preview.insert("project_root".to_string(), item.project_root_path.clone());
            params_preview.insert("project_name".to_string(), item.project_name.clone());
            params_preview.insert("artifact_name".to_string(), item.artifact_name.clone());
            params_preview.insert("identity".to_string(), identity.clone());
            params_preview.insert(
                "ecosystem".to_string(),
                format!("{:?}", item.ecosystem).to_lowercase(),
            );
            params_preview.insert("bytes".to_string(), item.allocated_bytes.to_string());
            params_preview.insert("clean_mode".to_string(), "quarantine".to_string());
            params_preview.insert("quarantine_only".to_string(), "true".to_string());
            params_preview.insert(
                "activity_status".to_string(),
                dormant_activity_status_str(item.activity_status).to_string(),
            );
            params_preview.insert(
                "lock_check_status".to_string(),
                dormant_lock_check_status_str(item.lock_check.status).to_string(),
            );
            params_preview.insert(
                "lock_check_truncated".to_string(),
                item.lock_check.truncated.to_string(),
            );
            params_preview.insert(
                "is_confirmed_unlocked".to_string(),
                item.lock_check.is_confirmed_unlocked.to_string(),
            );
            params_preview.insert(
                "has_shared_hardlinks".to_string(),
                item.hardlinks.has_shared_hardlinks.to_string(),
            );
            if item.hardlinks.primary_shared_allocated_bytes > 0 {
                params_preview.insert(
                    "primary_shared_allocated_bytes".to_string(),
                    item.hardlinks.primary_shared_allocated_bytes.to_string(),
                );
            }

            if default_enabled {
                default_enabled_count += 1;
                let item_min = item
                    .allocated_bytes
                    .saturating_sub(item.hardlinks.primary_shared_allocated_bytes);
                default_min_reclaim_bytes = default_min_reclaim_bytes.saturating_add(item_min);
                default_max_reclaim_bytes =
                    default_max_reclaim_bytes.saturating_add(item.allocated_bytes);
            }

            steps.push(PlanStep {
                step_id: step_id.clone(),
                label: format!("移入隔离区 {identity}"),
                kind: PlanStepKind::QuarantineTarget,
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
                PlannedStepPayload::DormantArtifact(DormantArtifactStepPayload {
                    full_path: item.artifact_path,
                    project_root_path: item.project_root_path,
                    identity,
                    ecosystem: item.ecosystem,
                    quarantine_policy,
                    expected_bytes: item.allocated_bytes,
                    has_shared_hardlinks: item.hardlinks.has_shared_hardlinks,
                    primary_shared_allocated_bytes: item.hardlinks.primary_shared_allocated_bytes,
                }),
            );
        }

        if target_step_count == 0 {
            warnings.push(format!(
                "卷 {canonical_vol} 当前无可纳入计划的休眠项目构建产物。"
            ));
        }

        let is_same_drive_only = quarantine_policy == QuarantineModePolicy::ForceSameDrive
            || (quarantine_policy == QuarantineModePolicy::Auto && !has_cross_drive);
        if is_same_drive_only && target_step_count > 0 {
            warnings.push(format!(
                "当前隔离策略将采用同盘暂存，{canonical_vol} 不会立即释放可用空间，需在隔离区手动清空后才彻底释放。"
            ));
        }
        if any_shared_hardlinks {
            warnings.push(SHARED_HARDLINK_WARNING.to_string());
        }
        if any_incomplete_lock {
            warnings.push(
                "部分候选目录的 Restart Manager 占用检查未完整完成，请执行前手动确认已关闭相关 IDE/构建进程。"
                    .to_string(),
            );
        }
        if any_running_or_recent {
            warnings.push(
                "计划中包含「运行中」或「刚刚活跃（USN）」的项目，已保持默认未勾选，请谨慎确认。"
                    .to_string(),
            );
        }

        steps.push(PlanStep {
            step_id: PLAN_SETTLE_STEP_ID.to_string(),
            label: "结算空间变化并写入审计日志".to_string(),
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
                min_bytes: default_min_reclaim_bytes,
                max_bytes: default_max_reclaim_bytes,
                confidence: EstimateConfidence::Medium,
                basis: if any_shared_hardlinks
                    && default_min_reclaim_bytes < default_max_reclaim_bytes
                {
                    "dormant_quarantine_cross_drive_hardlink_adjusted".to_string()
                } else {
                    "dormant_quarantine_cross_drive".to_string()
                },
            })
        };

        let created_at_ms = current_epoch_ms_desktop();
        let expires_at_ms = created_at_ms.saturating_add(DEFAULT_ACTION_PLAN_TTL_MS);
        let requires_elevation = steps.iter().any(|s| s.requires_elevation);
        let target_identity = format!("dormant:{canonical_vol}");

        let mut plan = ActionPlan {
            plan_id: generate_plan_uuid_v4(),
            recipe_kind: RecipeKind::DormantProjectArtifacts,
            volume: canonical_vol.clone(),
            scan_generation: report.scan_generation,
            title: format!("{canonical_vol} · 休眠项目产物隔离计划"),
            created_at_ms,
            expires_at_ms,
            requires_elevation,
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

        let cached = CachedActionPlan {
            plan: plan.clone(),
            state: PlanLifecycleState::Previewed,
            target_identity,
            payloads,
            clean_mode: Some(BatchCleanMode::Quarantine),
            quarantine_policy: Some(quarantine_policy),
        };
        self.cache_action_plan(cached, created_at_ms)?;
        Ok(plan)
    }

    /// Atomically claims and executes a cached [`ActionPlan`] (Spec 08 §3.2 & §7.1).
    /// Cancellation reuses the existing [`DesktopState::cancel_operation`] via `req.task_id`.
    pub fn execute_software_plan(
        &self,
        req: &ExecuteSoftwarePlanRequest,
    ) -> Result<PlanReceipt, CommandError> {
        self.execute_software_plan_with_progress(req, |_| {})
    }

    pub fn execute_software_plan_with_progress<F>(
        &self,
        req: &ExecuteSoftwarePlanRequest,
        on_progress: F,
    ) -> Result<PlanReceipt, CommandError>
    where
        F: FnMut(OperationProgressEventDto),
    {
        let policy = self
            .action_plans()
            .lock()
            .ok()
            .and_then(|plans| {
                plans
                    .get(req.plan_id.trim())
                    .and_then(|e| e.quarantine_policy)
            })
            .unwrap_or(QuarantineModePolicy::Auto);
        let guard = PathGuard::from_user_context(self.user_context());
        let rm = WindowsRestartManager;
        let vol_probe = WindowsVolumeProbe;
        let q_mgr = QuarantineManager::new(
            &guard,
            &rm,
            &vol_probe,
            self.build_quarantine_config(policy),
        );
        self.execute_software_plan_with(req, &q_mgr, on_progress, &query_volume_free_bytes, &|_| {})
    }

    pub(crate) fn execute_software_plan_with<'a, L, V, F, Q, H>(
        &self,
        req: &ExecuteSoftwarePlanRequest,
        q_mgr: &QuarantineManager<'a, L, V>,
        on_progress: F,
        query_free_bytes: &Q,
        on_before_step: &H,
    ) -> Result<PlanReceipt, CommandError>
    where
        L: LockInspector,
        V: VolumeProbe,
        F: FnMut(OperationProgressEventDto),
        Q: Fn(&str) -> Option<u64>,
        H: Fn(&str),
    {
        let runtime = crate::docker_wsl::WindowsDockerWslStepRuntime;
        self.execute_software_plan_with_runtime(
            req,
            q_mgr,
            on_progress,
            query_free_bytes,
            on_before_step,
            &runtime,
        )
    }

    pub(crate) fn execute_software_plan_with_runtime<'a, L, V, F, Q, H, R>(
        &self,
        req: &ExecuteSoftwarePlanRequest,
        q_mgr: &QuarantineManager<'a, L, V>,
        on_progress: F,
        query_free_bytes: &Q,
        on_before_step: &H,
        docker_wsl_runtime: &R,
    ) -> Result<PlanReceipt, CommandError>
    where
        L: LockInspector,
        V: VolumeProbe,
        F: FnMut(OperationProgressEventDto),
        Q: Fn(&str) -> Option<u64>,
        H: Fn(&str),
        R: crate::docker_wsl::DockerWslStepRuntime,
    {
        let cf_runtime = WindowsCloudFilterRuntime;
        let kf_guard = PathGuard::from_user_context(self.user_context());
        let kf_runtime = WindowsKnownFolderRuntime;
        let kf_rm = WindowsRestartManager;
        let kf_vol = WindowsVolumeProbe;
        let kf_policy = KnownFolderTargetPolicy::default();
        let kf_deps = KnownFolderDeps {
            guard: &kf_guard,
            runtime: &kf_runtime,
            lock_inspector: &kf_rm,
            vol_probe: &kf_vol,
            policy: &kf_policy,
        };
        let cfg_rt = crate::config_relocate::WindowsConfigRelocateStepRuntime {
            user_ctx: self.user_context(),
            data_dir_root: self.data_dir().root.as_path(),
        };
        let im_rt = crate::im_archive::WindowsImArchiveStepRuntime {
            user_ctx: self.user_context(),
        };
        let v17_rt = V17PlanRuntimes {
            docker_wsl_runtime,
            cf_runtime: &cf_runtime,
            kf_deps: &kf_deps,
            config_relocate_runtime: &cfg_rt,
            im_archive_runtime: &im_rt,
        };
        self.execute_software_plan_with_v17_runtimes(
            req,
            q_mgr,
            on_progress,
            query_free_bytes,
            on_before_step,
            &v17_rt,
        )
    }

    pub(crate) fn execute_software_plan_with_v17_runtimes<
        'a,
        L,
        V,
        F,
        Q,
        H,
        R,
        C,
        K,
        KL,
        KV,
        CR,
        IM,
    >(
        &self,
        req: &ExecuteSoftwarePlanRequest,
        q_mgr: &QuarantineManager<'a, L, V>,
        on_progress: F,
        query_free_bytes: &Q,
        on_before_step: &H,
        v17_runtimes: &V17PlanRuntimes<'_, R, C, K, KL, KV, CR, IM>,
    ) -> Result<PlanReceipt, CommandError>
    where
        L: LockInspector,
        V: VolumeProbe,
        F: FnMut(OperationProgressEventDto),
        Q: Fn(&str) -> Option<u64>,
        H: Fn(&str),
        R: crate::docker_wsl::DockerWslStepRuntime,
        C: CloudFilterRuntime,
        K: KnownFolderRuntime,
        KL: LockInspector,
        KV: VolumeProbe,
        CR: crate::config_relocate::ConfigRelocateStepRuntime,
        IM: crate::im_archive::ImArchiveStepRuntime,
    {
        let docker_wsl_runtime = v17_runtimes.docker_wsl_runtime;
        let plan_id = req.plan_id.trim();
        if plan_id.is_empty() {
            return Err(CommandError::new("invalid_request", "缺少计划标识 plan_id"));
        }
        let now_ms = current_epoch_ms_desktop();

        // Atomic validation and `Previewed -> Executing` claim under `action_plans` mutex.
        let (plan, payloads, target_identity, execution_order) = {
            let mut plans = self
                .action_plans()
                .lock()
                .map_err(|_| CommandError::new("internal_error", "action_plans lock poisoned"))?;
            let Some(entry) = plans.get_mut(plan_id) else {
                return Err(CommandError::new(
                    "plan_not_found",
                    "未找到对应的执行计划，请重新预检后再试",
                ));
            };
            match entry.state {
                PlanLifecycleState::Executing => {
                    return Err(CommandError::new(
                        "plan_already_executing",
                        "该执行计划正在运行中，禁止并发重复执行",
                    ));
                }
                PlanLifecycleState::Terminal => {
                    return Err(CommandError::new(
                        "plan_already_executed",
                        "该执行计划已结束且不可重放，请重新预检生成新计划",
                    ));
                }
                PlanLifecycleState::Previewed => {}
            }
            if now_ms > entry.plan.expires_at_ms {
                entry.state = PlanLifecycleState::Terminal;
                return Err(CommandError::new(
                    "plan_expired",
                    "执行计划已超过有效期，请重新预检后再执行",
                ));
            }
            let expected_fp = compute_action_plan_fingerprint(
                &entry.plan,
                &entry.target_identity,
                entry.clean_mode,
                entry.quarantine_policy,
                &entry.payloads,
            );
            if expected_fp != entry.plan.plan_fingerprint {
                entry.state = PlanLifecycleState::Terminal;
                return Err(CommandError::new(
                    "plan_fingerprint_mismatch",
                    "执行计划指纹校验失败，已拒绝执行，请重新预检",
                ));
            }
            let current_gen = self.current_scan_generation(&entry.plan.volume);
            let scan_matches = match entry.plan.recipe_kind {
                RecipeKind::DockerWslSlim
                | RecipeKind::WofInPlaceCompress
                | RecipeKind::WofBatchUndo
                | RecipeKind::KnownFolderRedirect
                | RecipeKind::ConfigAwareRelocate
                | RecipeKind::ImColdMediaArchive
                | RecipeKind::MsixNativeMove
                | RecipeKind::UninstallResidueReclaim
                | RecipeKind::CustomPlaybook
                | RecipeKind::AutopilotScheduledRun => {
                    current_gen.unwrap_or(0) == entry.plan.scan_generation
                }
                RecipeKind::SoftwareSafeCache
                | RecipeKind::DormantProjectArtifacts
                | RecipeKind::OneDriveDehydrate
                | RecipeKind::VersionFamilyQuarantine
                | RecipeKind::DuplicateQuarantine => {
                    current_gen == Some(entry.plan.scan_generation)
                }
            };
            if !scan_matches {
                entry.state = PlanLifecycleState::Terminal;
                return Err(CommandError::new(
                    "plan_stale_scan",
                    format!(
                        "卷 {} 的扫描状态已变更，旧计划已失效，请重新预检",
                        entry.plan.volume
                    ),
                ));
            }
            let order = resolve_plan_execution_closure(
                &entry.plan,
                &req.selected_optional_step_ids,
                &req.accepted_confirmation_keys,
            )?;
            if let Err(err) = crate::duplicates::validate_duplicate_plan_execution_invariants(
                &entry.plan,
                &entry.payloads,
                &order,
            ) {
                entry.state = PlanLifecycleState::Terminal;
                return Err(err);
            }
            entry.state = PlanLifecycleState::Executing;
            (
                entry.plan.clone(),
                entry.payloads.clone(),
                entry.target_identity.clone(),
                order,
            )
        };

        let _plan_guard = PlanExecutionGuard {
            state: self,
            plan_id: plan.plan_id.clone(),
        };
        let (resolved_task_id, cancel, _task_guard) =
            self.register_active_task(req.task_id.as_deref(), "plan")?;

        let progress_sink = std::sync::Mutex::new((ProgressThrottler::new(), on_progress));
        let emit_progress = |phase: &str, label: &str, cancellable: bool, item: Option<String>| {
            if let Ok(mut guard) = progress_sink.lock() {
                let (throttler, cb) = &mut *guard;
                let dto = OperationProgressEventDto {
                    task_id: resolved_task_id.clone(),
                    operation_kind: recipe_kind_str(plan.recipe_kind).to_string(),
                    target_label: plan.title.clone(),
                    phase: phase.to_string(),
                    phase_label: label.to_string(),
                    files_done: 0,
                    files_total: None,
                    bytes_done: 0,
                    bytes_total: None,
                    percent: None,
                    cancellable,
                    current_item: item,
                    elapsed_ms: throttler.elapsed_ms(),
                };
                throttler.emit_if_allowed(dto, cb);
            }
        };

        let _write_guard = self
            .action_write_lock()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "action_write_lock poisoned"))?;

        let source_free_before = query_free_bytes(&plan.volume);
        let mut dest_free_before: HashMap<String, Option<u64>> = HashMap::new();
        if let Ok(snap) = q_mgr.list_quarantine_volume_snapshot(&plan.volume) {
            for cand in snap.cross_drive_candidates {
                if let Some(dv) = extract_drive_upper(&cand.drive) {
                    dest_free_before
                        .entry(dv.clone())
                        .or_insert_with(|| query_free_bytes(&dv));
                }
            }
        }
        // Pre-capture destination volume free bytes for cross-volume relocation steps before mutation.
        for payload in payloads.values() {
            let target_vol = match payload {
                PlannedStepPayload::KnownFolderStageCopy(p) if p.is_cross_volume => {
                    Some(p.target_volume.as_str())
                }
                PlannedStepPayload::KnownFolderCommitRedirect(p) if p.is_cross_volume => {
                    Some(p.target_volume.as_str())
                }
                PlannedStepPayload::ConfigRelocate(p)
                    if p.is_cross_volume && p.migration_mode != EnvMigrationMode::RedirectOnly =>
                {
                    Some(p.target_volume.as_str())
                }
                PlannedStepPayload::ImColdMediaArchive(p) => Some(p.target_volume.as_str()),
                PlannedStepPayload::MsixNativeMove(p) => Some(p.target_volume.as_str()),
                _ => None,
            };
            if let Some(tv) = target_vol {
                if let Some(dv) = extract_drive_upper(tv) {
                    dest_free_before
                        .entry(dv.clone())
                        .or_insert_with(|| query_free_bytes(&dv));
                }
            }
        }
        let mut used_dest_volumes: HashSet<String> = HashSet::new();
        let mut q_store =
            QuarantineStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;

        let mut step_receipts: Vec<StepReceipt> = Vec::with_capacity(execution_order.len());
        let mut mutated_paths: Vec<String> = Vec::new();
        let mut mutated_paths_by_volume: BTreeMap<String, (Vec<String>, u64)> = BTreeMap::new();
        let mut total_immediate_reclaim_bytes = 0u64;
        let mut total_physical_expansion_bytes = 0u64;
        let mut cross_volume_moved_bytes = 0u64;
        let mut same_volume_staged_bytes = 0u64;
        let mut pending_async_bytes = 0u64;
        let mut internal_reclaimed_bytes: Option<u64> = None;
        let mut staged_kf_copy: Option<core_actions::KnownFolderStagedCopy> = None;
        let mut any_delta_unmeasured = false;
        let mut halted_by_critical_failure = false;
        let mut halted_by_cancel = false;
        let mut non_settle_succeeded = 0usize;
        let mut non_settle_failed = 0usize;
        let mut non_settle_partial = 0usize;
        let mut non_settle_skipped = 0usize;
        let mut non_settle_cancelled = 0usize;
        let mut primary_changed_duplicate_groups: HashSet<String> = HashSet::new();
        let dup_reader = core_rules::OsDuplicateFileReader;
        let mut settle_indices: Vec<usize> = Vec::new();

        for idx in execution_order {
            let step = &plan.steps[idx];
            if step.kind == PlanStepKind::SettleAndAudit {
                settle_indices.push(idx);
                continue;
            }

            if !halted_by_cancel && !halted_by_critical_failure {
                on_before_step(&step.step_id);
            }

            if halted_by_cancel || cancel.is_cancelled() {
                halted_by_cancel = true;
                non_settle_cancelled += 1;
                step_receipts.push(StepReceipt {
                    step_id: step.step_id.clone(),
                    status: StepStatus::Skipped,
                    summary: "任务已取消，已跳过此步骤".to_string(),
                    error_code: Some("skipped_cancelled".to_string()),
                    detail: None,
                });
                continue;
            }
            if halted_by_critical_failure {
                step_receipts.push(StepReceipt {
                    step_id: step.step_id.clone(),
                    status: StepStatus::Skipped,
                    summary: "前置关键步骤失败，已跳过此步骤".to_string(),
                    error_code: Some("skipped_due_to_prior_failure".to_string()),
                    detail: None,
                });
                continue;
            }

            emit_progress("executing", &step.label, true, Some(step.step_id.clone()));

            let payload = payloads.get(&step.step_id);
            match payload {
                Some(PlannedStepPayload::SafeCache(sc)) => {
                    let outcome = self.execute_safe_cache_plan_step(
                        &plan.volume,
                        &step.step_id,
                        sc,
                        q_mgr,
                        &mut q_store,
                        &cancel,
                    );
                    if let Some(ref dv) = outcome.dest_volume {
                        used_dest_volumes.insert(dv.clone());
                        dest_free_before
                            .entry(dv.clone())
                            .or_insert_with(|| query_free_bytes(dv));
                    }
                    if let Some(path) = outcome.mutated_path {
                        mutated_paths.push(path);
                    }
                    total_immediate_reclaim_bytes = total_immediate_reclaim_bytes
                        .saturating_add(outcome.immediate_reclaim_bytes);
                    cross_volume_moved_bytes =
                        cross_volume_moved_bytes.saturating_add(outcome.cross_volume_moved_bytes);
                    same_volume_staged_bytes =
                        same_volume_staged_bytes.saturating_add(outcome.same_volume_staged_bytes);
                    if outcome.delta_unmeasured {
                        any_delta_unmeasured = true;
                    }
                    match outcome.receipt.status {
                        StepStatus::Succeeded => non_settle_succeeded += 1,
                        StepStatus::Partial => non_settle_partial += 1,
                        StepStatus::Cancelled => {
                            non_settle_cancelled += 1;
                            halted_by_cancel = true;
                        }
                        StepStatus::Failed => {
                            non_settle_failed += 1;
                            if step.critical {
                                halted_by_critical_failure = true;
                            }
                        }
                        StepStatus::Skipped => {}
                    }
                    if outcome.was_cancelled {
                        halted_by_cancel = true;
                    }
                    step_receipts.push(outcome.receipt);
                }
                Some(PlannedStepPayload::DormantArtifact(da)) => {
                    let outcome = self.execute_dormant_artifact_plan_step(
                        &plan.volume,
                        &step.step_id,
                        da,
                        q_mgr,
                        &mut q_store,
                        &cancel,
                    );
                    if let Some(ref dv) = outcome.dest_volume {
                        used_dest_volumes.insert(dv.clone());
                        dest_free_before
                            .entry(dv.clone())
                            .or_insert_with(|| query_free_bytes(dv));
                    }
                    if let Some(path) = outcome.mutated_path {
                        mutated_paths.push(path);
                    }
                    total_immediate_reclaim_bytes = total_immediate_reclaim_bytes
                        .saturating_add(outcome.immediate_reclaim_bytes);
                    cross_volume_moved_bytes =
                        cross_volume_moved_bytes.saturating_add(outcome.cross_volume_moved_bytes);
                    same_volume_staged_bytes =
                        same_volume_staged_bytes.saturating_add(outcome.same_volume_staged_bytes);
                    if outcome.delta_unmeasured {
                        any_delta_unmeasured = true;
                    }
                    match outcome.receipt.status {
                        StepStatus::Succeeded => non_settle_succeeded += 1,
                        StepStatus::Partial => non_settle_partial += 1,
                        StepStatus::Cancelled => {
                            non_settle_cancelled += 1;
                            halted_by_cancel = true;
                        }
                        StepStatus::Failed => {
                            non_settle_failed += 1;
                            if step.critical {
                                halted_by_critical_failure = true;
                            }
                        }
                        StepStatus::Skipped => {}
                    }
                    if outcome.was_cancelled {
                        halted_by_cancel = true;
                    }
                    step_receipts.push(outcome.receipt);
                }
                Some(
                    p @ (PlannedStepPayload::DockerBuilderPrune(_)
                    | PlannedStepPayload::DockerImagePruneDangling(_)
                    | PlannedStepPayload::StopWslAndVerifyLocks(_)
                    | PlannedStepPayload::CompactVhdx(_)
                    | PlannedStepPayload::DockerWslHealthCheck(_)),
                ) => {
                    let outcome = crate::docker_wsl::execute_docker_wsl_step(
                        self,
                        &step.step_id,
                        p,
                        &cancel,
                        docker_wsl_runtime,
                        &|phase, label, cancellable, item| {
                            emit_progress(phase, label, cancellable, item);
                        },
                    );
                    if let Some(path) = outcome.mutated_path {
                        mutated_paths.push(path);
                    }
                    total_immediate_reclaim_bytes = total_immediate_reclaim_bytes
                        .saturating_add(outcome.immediate_reclaim_bytes);
                    if let Some(internal) = outcome.internal_reclaimed_bytes {
                        internal_reclaimed_bytes = Some(
                            internal_reclaimed_bytes
                                .unwrap_or(0)
                                .saturating_add(internal),
                        );
                    }
                    if outcome.delta_unmeasured {
                        any_delta_unmeasured = true;
                    }
                    match outcome.receipt.status {
                        StepStatus::Succeeded => non_settle_succeeded += 1,
                        StepStatus::Partial => non_settle_partial += 1,
                        StepStatus::Cancelled => {
                            non_settle_cancelled += 1;
                            halted_by_cancel = true;
                        }
                        StepStatus::Failed => {
                            non_settle_failed += 1;
                            if step.critical {
                                halted_by_critical_failure = true;
                            }
                        }
                        StepStatus::Skipped => {}
                    }
                    if outcome.was_cancelled {
                        halted_by_cancel = true;
                    }
                    step_receipts.push(outcome.receipt);
                }
                Some(PlannedStepPayload::WofCompress(wc)) => {
                    let outcome = crate::wof::execute_wof_compress_plan_step(
                        self,
                        &step.step_id,
                        wc,
                        &cancel,
                        &|phase, label, cancellable, item| {
                            emit_progress(phase, label, cancellable, item);
                        },
                    );
                    if let Some(path) = outcome.mutated_path {
                        mutated_paths.push(path);
                    }
                    total_immediate_reclaim_bytes = total_immediate_reclaim_bytes
                        .saturating_add(outcome.immediate_reclaim_bytes);
                    total_physical_expansion_bytes = total_physical_expansion_bytes
                        .saturating_add(outcome.physical_expansion_bytes);
                    if outcome.delta_unmeasured {
                        any_delta_unmeasured = true;
                    }
                    match outcome.receipt.status {
                        StepStatus::Succeeded => non_settle_succeeded += 1,
                        StepStatus::Partial => non_settle_partial += 1,
                        StepStatus::Cancelled => {
                            non_settle_cancelled += 1;
                            halted_by_cancel = true;
                        }
                        StepStatus::Failed => {
                            non_settle_failed += 1;
                            if step.critical {
                                halted_by_critical_failure = true;
                            }
                        }
                        StepStatus::Skipped => {}
                    }
                    if outcome.was_cancelled {
                        halted_by_cancel = true;
                    }
                    step_receipts.push(outcome.receipt);
                }
                Some(PlannedStepPayload::WofDecompress(wu)) => {
                    let outcome = crate::wof::execute_wof_undo_plan_step(
                        self,
                        &step.step_id,
                        wu,
                        &cancel,
                        query_free_bytes,
                        &|phase, label, cancellable, item| {
                            emit_progress(phase, label, cancellable, item);
                        },
                    );
                    if let Some(path) = outcome.mutated_path {
                        mutated_paths.push(path);
                    }
                    total_immediate_reclaim_bytes = total_immediate_reclaim_bytes
                        .saturating_add(outcome.immediate_reclaim_bytes);
                    total_physical_expansion_bytes = total_physical_expansion_bytes
                        .saturating_add(outcome.physical_expansion_bytes);
                    if outcome.delta_unmeasured {
                        any_delta_unmeasured = true;
                    }
                    match outcome.receipt.status {
                        StepStatus::Succeeded => non_settle_succeeded += 1,
                        StepStatus::Partial => non_settle_partial += 1,
                        StepStatus::Cancelled => {
                            non_settle_cancelled += 1;
                            halted_by_cancel = true;
                        }
                        StepStatus::Failed => {
                            non_settle_failed += 1;
                            if step.critical {
                                halted_by_critical_failure = true;
                            }
                        }
                        StepStatus::Skipped => {}
                    }
                    if outcome.was_cancelled {
                        halted_by_cancel = true;
                    }
                    step_receipts.push(outcome.receipt);
                }
                Some(PlannedStepPayload::OneDriveDehydrate(od)) => {
                    let outcome = crate::onedrive::execute_onedrive_dehydrate_plan_step_with(
                        self,
                        &step.step_id,
                        od,
                        &req.accepted_confirmation_keys,
                        v17_runtimes.cf_runtime,
                        &cancel,
                        &|phase, label, cancellable, item| {
                            emit_progress(phase, label, cancellable, item);
                        },
                    );
                    mutated_paths.extend(outcome.mutated_paths);
                    total_immediate_reclaim_bytes = total_immediate_reclaim_bytes
                        .saturating_add(outcome.immediate_reclaim_bytes);
                    pending_async_bytes =
                        pending_async_bytes.saturating_add(outcome.pending_async_bytes);
                    if outcome.delta_unmeasured {
                        any_delta_unmeasured = true;
                    }
                    match outcome.receipt.status {
                        StepStatus::Succeeded => non_settle_succeeded += 1,
                        StepStatus::Partial => non_settle_partial += 1,
                        StepStatus::Cancelled => {
                            non_settle_cancelled += 1;
                            halted_by_cancel = true;
                        }
                        StepStatus::Failed => {
                            non_settle_failed += 1;
                            if step.critical {
                                halted_by_critical_failure = true;
                            }
                        }
                        StepStatus::Skipped => {}
                    }
                    if outcome.was_cancelled {
                        halted_by_cancel = true;
                    }
                    step_receipts.push(outcome.receipt);
                }
                Some(PlannedStepPayload::KnownFolderStageCopy(kf_stage)) => {
                    let _self_suppress = self.begin_self_mutation_suppression(
                        crate::usn_advisor::SelfMutationKind::KnownFolderRelocate,
                        &[kf_stage.target_path.as_str()],
                    );
                    let outcome = crate::known_folders::execute_known_folder_stage_copy_step_with(
                        self,
                        &step.step_id,
                        kf_stage,
                        v17_runtimes.kf_deps,
                        &cancel,
                        &|phase, label, cancellable, item| {
                            emit_progress(phase, label, cancellable, item);
                        },
                    );
                    if let Some(staged) = outcome.staged_copy {
                        staged_kf_copy = Some(staged);
                    }
                    if let Some(ref dv) = outcome.dest_volume {
                        used_dest_volumes.insert(dv.clone());
                    }
                    if outcome.delta_unmeasured {
                        any_delta_unmeasured = true;
                    }
                    match outcome.receipt.status {
                        StepStatus::Succeeded => non_settle_succeeded += 1,
                        StepStatus::Partial => non_settle_partial += 1,
                        StepStatus::Cancelled => {
                            non_settle_cancelled += 1;
                            halted_by_cancel = true;
                        }
                        StepStatus::Failed => {
                            non_settle_failed += 1;
                            if step.critical {
                                halted_by_critical_failure = true;
                            }
                        }
                        StepStatus::Skipped => {}
                    }
                    if outcome.was_cancelled {
                        halted_by_cancel = true;
                    }
                    step_receipts.push(outcome.receipt);
                }
                Some(PlannedStepPayload::KnownFolderCommitRedirect(kf_commit)) => {
                    let _self_suppress = self.begin_self_mutation_suppression(
                        crate::usn_advisor::SelfMutationKind::KnownFolderRelocate,
                        &[kf_commit.target_path.as_str()],
                    );
                    let staged = staged_kf_copy.take();
                    let outcome =
                        crate::known_folders::execute_known_folder_commit_redirect_step_with(
                            self,
                            &step.step_id,
                            kf_commit,
                            &req.accepted_confirmation_keys,
                            v17_runtimes.kf_deps,
                            staged.as_ref(),
                        );
                    if let Some(ref dv) = outcome.dest_volume {
                        used_dest_volumes.insert(dv.clone());
                        dest_free_before
                            .entry(dv.clone())
                            .or_insert_with(|| query_free_bytes(dv));
                    }
                    if let Some(path) = outcome.mutated_path {
                        mutated_paths.push(path);
                    }
                    total_immediate_reclaim_bytes = total_immediate_reclaim_bytes
                        .saturating_add(outcome.immediate_reclaim_bytes);
                    cross_volume_moved_bytes =
                        cross_volume_moved_bytes.saturating_add(outcome.cross_volume_moved_bytes);
                    if outcome.delta_unmeasured {
                        any_delta_unmeasured = true;
                    }
                    match outcome.receipt.status {
                        StepStatus::Succeeded => non_settle_succeeded += 1,
                        StepStatus::Partial => non_settle_partial += 1,
                        StepStatus::Cancelled => {
                            non_settle_cancelled += 1;
                            halted_by_cancel = true;
                        }
                        StepStatus::Failed => {
                            non_settle_failed += 1;
                            if step.critical {
                                halted_by_critical_failure = true;
                            }
                        }
                        StepStatus::Skipped => {}
                    }
                    if outcome.was_cancelled {
                        halted_by_cancel = true;
                    }
                    step_receipts.push(outcome.receipt);
                }
                Some(PlannedStepPayload::ConfigRelocate(cfg_payload)) => {
                    let _self_suppress = self.begin_self_mutation_suppression(
                        crate::usn_advisor::SelfMutationKind::ConfigRelocate,
                        &[cfg_payload.target_dir.as_str()],
                    );
                    let outcome = crate::config_relocate::execute_config_relocate_plan_step_with(
                        self,
                        &step.step_id,
                        cfg_payload,
                        &req.accepted_confirmation_keys,
                        v17_runtimes.config_relocate_runtime,
                        &cancel,
                        &|phase, label, cancellable, item| {
                            emit_progress(phase, label, cancellable, item);
                        },
                    );
                    if let Some(ref dv) = outcome.dest_volume {
                        used_dest_volumes.insert(dv.clone());
                        dest_free_before
                            .entry(dv.clone())
                            .or_insert_with(|| query_free_bytes(dv));
                    }
                    if let Some(path) = outcome.mutated_path {
                        mutated_paths.push(path);
                    }
                    total_immediate_reclaim_bytes = total_immediate_reclaim_bytes
                        .saturating_add(outcome.immediate_reclaim_bytes);
                    cross_volume_moved_bytes =
                        cross_volume_moved_bytes.saturating_add(outcome.cross_volume_moved_bytes);
                    if outcome.delta_unmeasured {
                        any_delta_unmeasured = true;
                    }
                    match outcome.receipt.status {
                        StepStatus::Succeeded => non_settle_succeeded += 1,
                        StepStatus::Partial => non_settle_partial += 1,
                        StepStatus::Cancelled => {
                            non_settle_cancelled += 1;
                            halted_by_cancel = true;
                        }
                        StepStatus::Failed => {
                            non_settle_failed += 1;
                            if step.critical {
                                halted_by_critical_failure = true;
                            }
                        }
                        StepStatus::Skipped => {}
                    }
                    if outcome.was_cancelled {
                        halted_by_cancel = true;
                    }
                    step_receipts.push(outcome.receipt);
                }
                Some(PlannedStepPayload::ImColdMediaArchive(im_payload)) => {
                    let _self_suppress = self.begin_self_mutation_suppression(
                        crate::usn_advisor::SelfMutationKind::ImColdArchive,
                        &[
                            im_payload.planned_archive_parent.as_str(),
                            im_payload.target_base_dir.as_str(),
                        ],
                    );
                    let outcome = crate::im_archive::execute_im_archive_plan_step_with(
                        self,
                        &step.step_id,
                        im_payload,
                        &req.accepted_confirmation_keys,
                        v17_runtimes.im_archive_runtime,
                        &cancel,
                        &|phase, label, cancellable, item| {
                            emit_progress(phase, label, cancellable, item);
                        },
                    );
                    if let Some(ref dv) = outcome.dest_volume {
                        used_dest_volumes.insert(dv.clone());
                        dest_free_before
                            .entry(dv.clone())
                            .or_insert_with(|| query_free_bytes(dv));
                    }
                    if let Some(path) = outcome.mutated_path {
                        mutated_paths.push(path);
                    }
                    total_immediate_reclaim_bytes = total_immediate_reclaim_bytes
                        .saturating_add(outcome.immediate_reclaim_bytes);
                    cross_volume_moved_bytes =
                        cross_volume_moved_bytes.saturating_add(outcome.cross_volume_moved_bytes);
                    if outcome.delta_unmeasured {
                        any_delta_unmeasured = true;
                    }
                    match outcome.receipt.status {
                        StepStatus::Succeeded => non_settle_succeeded += 1,
                        StepStatus::Partial => non_settle_partial += 1,
                        StepStatus::Cancelled => {
                            non_settle_cancelled += 1;
                            halted_by_cancel = true;
                        }
                        StepStatus::Failed => {
                            non_settle_failed += 1;
                            if step.critical {
                                halted_by_critical_failure = true;
                            }
                        }
                        StepStatus::Skipped => {}
                    }
                    if outcome.was_cancelled {
                        halted_by_cancel = true;
                    }
                    step_receipts.push(outcome.receipt);
                }
                Some(PlannedStepPayload::VersionFamilyQuarantine(vf)) => {
                    let outcome = self.execute_version_family_quarantine_plan_step(
                        &plan.volume,
                        &step.step_id,
                        vf,
                        q_mgr,
                        &mut q_store,
                        &cancel,
                    );
                    if let Some(ref dv) = outcome.dest_volume {
                        used_dest_volumes.insert(dv.clone());
                        dest_free_before
                            .entry(dv.clone())
                            .or_insert_with(|| query_free_bytes(dv));
                    }
                    if let Some(path) = outcome.mutated_path {
                        mutated_paths.push(path);
                    }
                    total_immediate_reclaim_bytes = total_immediate_reclaim_bytes
                        .saturating_add(outcome.immediate_reclaim_bytes);
                    cross_volume_moved_bytes =
                        cross_volume_moved_bytes.saturating_add(outcome.cross_volume_moved_bytes);
                    same_volume_staged_bytes =
                        same_volume_staged_bytes.saturating_add(outcome.same_volume_staged_bytes);
                    if outcome.delta_unmeasured {
                        any_delta_unmeasured = true;
                    }
                    match outcome.receipt.status {
                        StepStatus::Succeeded => non_settle_succeeded += 1,
                        StepStatus::Partial => non_settle_partial += 1,
                        StepStatus::Cancelled => {
                            non_settle_cancelled += 1;
                            halted_by_cancel = true;
                        }
                        StepStatus::Failed => {
                            non_settle_failed += 1;
                            if step.critical {
                                halted_by_critical_failure = true;
                            }
                        }
                        StepStatus::Skipped => {}
                    }
                    if outcome.was_cancelled {
                        halted_by_cancel = true;
                    }
                    step_receipts.push(outcome.receipt);
                }
                Some(PlannedStepPayload::MsixAddPackageVolume(mv)) => {
                    let outcome = self.execute_msix_add_volume_plan_step(&step.step_id, mv);
                    if let Some(ref dv) = outcome.dest_volume {
                        used_dest_volumes.insert(dv.clone());
                        dest_free_before
                            .entry(dv.clone())
                            .or_insert_with(|| query_free_bytes(dv));
                    }
                    non_settle_succeeded += 1;
                    step_receipts.push(outcome.receipt);
                }
                Some(PlannedStepPayload::MsixNativeMove(mm)) => {
                    let outcome = self.execute_msix_native_move_plan_step(
                        &step.step_id,
                        mm,
                        &cancel,
                        &mut |ap| {
                            emit_progress(
                                &ap.phase,
                                &ap.phase_label,
                                ap.cancellable,
                                ap.current_item,
                            );
                        },
                    );
                    if let Some(ref dv) = outcome.dest_volume {
                        used_dest_volumes.insert(dv.clone());
                        dest_free_before
                            .entry(dv.clone())
                            .or_insert_with(|| query_free_bytes(dv));
                    }
                    if let Some(path) = outcome.mutated_path {
                        mutated_paths.push(path);
                    }
                    total_immediate_reclaim_bytes = total_immediate_reclaim_bytes
                        .saturating_add(outcome.immediate_reclaim_bytes);
                    cross_volume_moved_bytes =
                        cross_volume_moved_bytes.saturating_add(outcome.cross_volume_moved_bytes);
                    same_volume_staged_bytes =
                        same_volume_staged_bytes.saturating_add(outcome.same_volume_staged_bytes);
                    if outcome.delta_unmeasured {
                        any_delta_unmeasured = true;
                    }
                    match outcome.receipt.status {
                        StepStatus::Succeeded => non_settle_succeeded += 1,
                        StepStatus::Partial => non_settle_partial += 1,
                        StepStatus::Cancelled => {
                            non_settle_cancelled += 1;
                            halted_by_cancel = true;
                        }
                        StepStatus::Failed => {
                            non_settle_failed += 1;
                            if step.critical {
                                halted_by_critical_failure = true;
                            }
                        }
                        StepStatus::Skipped => {}
                    }
                    if outcome.was_cancelled {
                        halted_by_cancel = true;
                    }
                    step_receipts.push(outcome.receipt);
                }
                Some(PlannedStepPayload::UninstallResidueReclaim(ur)) => {
                    let outcome = self.execute_uninstall_residue_reclaim_step(
                        &step.step_id,
                        ur,
                        q_mgr,
                        &mut q_store,
                        &cancel,
                    );
                    if let Some(ref dv) = outcome.dest_volume {
                        used_dest_volumes.insert(dv.clone());
                        dest_free_before
                            .entry(dv.clone())
                            .or_insert_with(|| query_free_bytes(dv));
                    }
                    if let Some(path) = outcome.mutated_path {
                        let entry = mutated_paths_by_volume
                            .entry(ur.step_volume.clone())
                            .or_insert_with(|| (Vec::new(), 0));
                        entry.0.push(path.clone());
                        entry.1 = entry.1.saturating_add(outcome.immediate_reclaim_bytes);
                        mutated_paths.push(path);
                    }
                    total_immediate_reclaim_bytes = total_immediate_reclaim_bytes
                        .saturating_add(outcome.immediate_reclaim_bytes);
                    cross_volume_moved_bytes =
                        cross_volume_moved_bytes.saturating_add(outcome.cross_volume_moved_bytes);
                    same_volume_staged_bytes =
                        same_volume_staged_bytes.saturating_add(outcome.same_volume_staged_bytes);
                    if outcome.delta_unmeasured {
                        any_delta_unmeasured = true;
                    }
                    match outcome.receipt.status {
                        StepStatus::Succeeded => non_settle_succeeded += 1,
                        StepStatus::Partial => non_settle_partial += 1,
                        StepStatus::Cancelled => {
                            non_settle_cancelled += 1;
                            halted_by_cancel = true;
                        }
                        StepStatus::Failed => {
                            non_settle_failed += 1;
                            if step.critical {
                                halted_by_critical_failure = true;
                            }
                        }
                        StepStatus::Skipped => {}
                    }
                    if outcome.was_cancelled {
                        halted_by_cancel = true;
                    }
                    step_receipts.push(outcome.receipt);
                }
                Some(PlannedStepPayload::DuplicateQuarantine(dq)) => {
                    let outcome = self.execute_duplicate_quarantine_step_with_reader(
                        &plan.volume,
                        &step.step_id,
                        dq,
                        &mut primary_changed_duplicate_groups,
                        &dup_reader,
                        q_mgr,
                        &mut q_store,
                        &cancel,
                    );
                    if let Some(ref dv) = outcome.dest_volume {
                        used_dest_volumes.insert(dv.clone());
                        dest_free_before
                            .entry(dv.clone())
                            .or_insert_with(|| query_free_bytes(dv));
                    }
                    if let Some(path) = outcome.mutated_path {
                        mutated_paths.push(path);
                    }
                    total_immediate_reclaim_bytes = total_immediate_reclaim_bytes
                        .saturating_add(outcome.immediate_reclaim_bytes);
                    cross_volume_moved_bytes =
                        cross_volume_moved_bytes.saturating_add(outcome.cross_volume_moved_bytes);
                    same_volume_staged_bytes =
                        same_volume_staged_bytes.saturating_add(outcome.same_volume_staged_bytes);
                    if outcome.delta_unmeasured {
                        any_delta_unmeasured = true;
                    }
                    match outcome.receipt.status {
                        StepStatus::Succeeded => non_settle_succeeded += 1,
                        StepStatus::Partial => non_settle_partial += 1,
                        StepStatus::Skipped => non_settle_skipped += 1,
                        StepStatus::Cancelled => {
                            non_settle_cancelled += 1;
                            halted_by_cancel = true;
                        }
                        StepStatus::Failed => {
                            non_settle_failed += 1;
                            if step.critical {
                                halted_by_critical_failure = true;
                            }
                        }
                    }
                    if outcome.was_cancelled {
                        halted_by_cancel = true;
                    }
                    step_receipts.push(outcome.receipt);
                }
                #[cfg(test)]
                Some(PlannedStepPayload::Noop) => {
                    non_settle_succeeded += 1;
                    step_receipts.push(StepReceipt {
                        step_id: step.step_id.clone(),
                        status: StepStatus::Succeeded,
                        summary: format!("{}（测试空步骤完成）", step.label),
                        error_code: None,
                        detail: None,
                    });
                }
                #[cfg(test)]
                Some(PlannedStepPayload::SyntheticFail { code, message }) => {
                    non_settle_failed += 1;
                    if step.critical {
                        halted_by_critical_failure = true;
                    }
                    step_receipts.push(StepReceipt {
                        step_id: step.step_id.clone(),
                        status: StepStatus::Failed,
                        summary: message.clone(),
                        error_code: Some(code.clone()),
                        detail: None,
                    });
                }
                _ => {
                    non_settle_failed += 1;
                    if step.critical {
                        halted_by_critical_failure = true;
                    }
                    step_receipts.push(StepReceipt {
                        step_id: step.step_id.clone(),
                        status: StepStatus::Failed,
                        summary: "步骤缺少后端授权执行载荷".to_string(),
                        error_code: Some("missing_step_payload".to_string()),
                        detail: None,
                    });
                }
            }
        }

        // Ensure any staged Known Folder copy whose atomic Redirect step was cancelled/skipped
        // is cleanly aborted so neither target files nor a `running` ledger row lingers.
        if let Some(uncommitted) = staged_kf_copy.take() {
            crate::known_folders::cleanup_uncommitted_known_folder_stage(
                self,
                &uncommitted,
                "cancelled or halted before atomic IKnownFolderManager::Redirect; target cleaned up, source untouched",
            );
        }

        // Mandatory settlement & audit (runs even after critical failure or cancellation).
        if !mutated_paths_by_volume.is_empty() {
            for (vol, (paths, vol_reclaim)) in &mutated_paths_by_volume {
                self.reconcile_cached_scan_after_mutation(vol, paths, *vol_reclaim);
            }
        } else if !mutated_paths.is_empty() {
            self.reconcile_cached_scan_after_mutation(
                &plan.volume,
                &mutated_paths,
                total_immediate_reclaim_bytes,
            );
        }

        let source_free_after = query_free_bytes(&plan.volume);
        let source_volume_free_delta = build_volume_free_delta(
            source_free_before,
            source_free_after,
            "源卷可用空间净变化仅作对照（可能受系统后台写入影响）",
        );

        let dest_volume_free_delta = if cross_volume_moved_bytes > 0 && used_dest_volumes.len() == 1
        {
            used_dest_volumes.into_iter().next().map(|dv| {
                let before = dest_free_before.get(&dv).copied().flatten();
                let after = query_free_bytes(&dv);
                build_volume_free_delta(
                    before,
                    after,
                    format!("目的卷 {dv} 可用空间净变化仅作对照"),
                )
            })
        } else {
            None
        };

        let target_physical_delta = if any_delta_unmeasured {
            MeasuredDelta {
                bytes: None,
                source: "target_physical_probe".to_string(),
                confidence: EstimateConfidence::Low,
                note: Some("部分步骤被中断或未完整回执，目标物理变化无法精确测量".to_string()),
            }
        } else {
            let delta_i64 = if total_physical_expansion_bytes >= total_immediate_reclaim_bytes {
                i64::try_from(total_physical_expansion_bytes - total_immediate_reclaim_bytes).ok()
            } else {
                i64::try_from(total_immediate_reclaim_bytes - total_physical_expansion_bytes)
                    .ok()
                    .and_then(i64::checked_neg)
            };
            MeasuredDelta {
                bytes: delta_i64,
                source: "target_physical_probe".to_string(),
                confidence: EstimateConfidence::High,
                note: if pending_async_bytes > 0 {
                    Some(ONEDRIVE_PENDING_ASYNC_NOTICE.to_string())
                } else if same_volume_staged_bytes > 0 && total_immediate_reclaim_bytes == 0 {
                    Some(
                        "同盘暂存不产生源卷物理释放，已单独计入 same_volume_staged_bytes"
                            .to_string(),
                    )
                } else if cross_volume_moved_bytes > 0 {
                    if plan.recipe_kind == RecipeKind::KnownFolderRedirect {
                        Some(
                            "跨盘已知文件夹原生重定向转移量（非全机净释放，请结合目的卷变化核对）"
                                .to_string(),
                        )
                    } else if plan.recipe_kind == RecipeKind::ConfigAwareRelocate {
                        if total_immediate_reclaim_bytes > 0 {
                            Some(
                                "跨盘配置感知迁移转移量（非全机净释放，请结合目的卷变化核对）"
                                    .to_string(),
                            )
                        } else {
                            Some(
                                "跨盘复制保留源目录（未释放源卷空间，目的卷新增对应占用）"
                                    .to_string(),
                            )
                        }
                    } else if plan.recipe_kind == RecipeKind::ImColdMediaArchive {
                        Some("跨盘微信/QQ 冷媒体归档转移量（已移至目标盘 DiskPulseArchive，非全机净释放，请结合目的卷变化核对）".to_string())
                    } else {
                        Some("含跨盘隔离转移量（非全机净释放，请结合目的卷变化核对）".to_string())
                    }
                } else if total_physical_expansion_bytes > 0 && total_immediate_reclaim_bytes == 0 {
                    Some("已将 WOF 压缩文件还原为未压缩状态（目标物理占用恢复增长）".to_string())
                } else if mutated_paths.is_empty() && internal_reclaimed_bytes.is_some() {
                    Some("Docker 内部已申报回收（见 internal_reclaimed_bytes），宿主机 .vhdx 未压缩，宿主机物理占用可能尚未收缩".to_string())
                } else if mutated_paths.is_empty() {
                    Some("未修改任何磁盘目标".to_string())
                } else {
                    None
                },
            }
        };

        let overall_status = if halted_by_cancel && non_settle_cancelled > 0 {
            PlanOverallStatus::Cancelled
        } else if non_settle_failed == 0 && non_settle_partial == 0 && non_settle_skipped == 0 {
            PlanOverallStatus::Succeeded
        } else if non_settle_succeeded > 0 || non_settle_partial > 0 || non_settle_skipped > 0 {
            PlanOverallStatus::Partial
        } else {
            PlanOverallStatus::Failed
        };

        let audit_detail = serde_json::json!({
            "plan_id": plan.plan_id,
            "recipe_kind": recipe_kind_str(plan.recipe_kind),
            "target_identity": target_identity,
            "overall_status": overall_status,
            "cancelled": halted_by_cancel,
            "succeeded_steps": non_settle_succeeded,
            "partial_steps": non_settle_partial,
            "skipped_steps": non_settle_skipped,
            "failed_steps": non_settle_failed,
            "cancelled_or_skipped_steps": non_settle_cancelled,
            "immediate_reclaim_bytes": total_immediate_reclaim_bytes,
            "cross_volume_moved_bytes": cross_volume_moved_bytes,
            "same_volume_staged_bytes": same_volume_staged_bytes,
            "pending_async_bytes": pending_async_bytes,
            "internal_reclaimed_bytes": internal_reclaimed_bytes,
            "target_physical_delta_bytes": target_physical_delta.bytes,
        })
        .to_string();

        let settlement_action_type = match plan.recipe_kind {
            RecipeKind::VersionFamilyQuarantine => AuditActionType::VersionFamilyQuarantine,
            RecipeKind::UninstallResidueReclaim => AuditActionType::UninstallResidueReclaim,
            RecipeKind::DuplicateQuarantine => AuditActionType::DuplicateQuarantine,
            RecipeKind::CustomPlaybook => AuditActionType::PlaybookExecute,
            _ => AuditActionType::Custom("action_plan_execute".to_string()),
        };
        let audit_reclaimed = if any_delta_unmeasured {
            0
        } else {
            total_immediate_reclaim_bytes
        };
        let audit_res = if plan.recipe_kind == RecipeKind::UninstallResidueReclaim
            && overall_status == PlanOverallStatus::Succeeded
            && non_settle_succeeded > 0
        {
            if let Some(session_id) =
                crate::uninstall::extract_uninstall_session_id_from_target_identity(
                    &target_identity,
                )
            {
                core_actions::UninstallSessionStore::open_in_data_dir(self.data_dir()).and_then(
                    |mut uninst_store| {
                        uninst_store
                            .mark_reclaimed(
                                session_id,
                                audit_reclaimed,
                                audit_reclaimed,
                                Some(&audit_detail),
                                None,
                            )
                            .map(|(_, audit)| audit)
                    },
                )
            } else {
                AuditLogStore::open_in_data_dir(self.data_dir()).and_then(|mut store| {
                    let entry = NewAuditLog {
                        created_at: None,
                        action_type: settlement_action_type,
                        target: format!("{}:{}", plan.volume, target_identity),
                        detail: audit_detail,
                        reclaimed: audit_reclaimed,
                        success: overall_status == PlanOverallStatus::Succeeded,
                    };
                    store.append(&entry)
                })
            }
        } else {
            AuditLogStore::open_in_data_dir(self.data_dir()).and_then(|mut store| {
                let entry = NewAuditLog {
                    created_at: None,
                    action_type: settlement_action_type,
                    target: format!("{}:{}", plan.volume, target_identity),
                    detail: audit_detail,
                    reclaimed: audit_reclaimed,
                    success: overall_status == PlanOverallStatus::Succeeded,
                };
                store.append(&entry)
            })
        };

        let settle_receipt_template = match audit_res {
            Ok(row) => StepReceipt {
                step_id: PLAN_SETTLE_STEP_ID.to_string(),
                status: StepStatus::Succeeded,
                summary: format!("已完成结算并写入不可变审计日志 (#{})", row.id),
                error_code: None,
                detail: None,
            },
            Err(err) => StepReceipt {
                step_id: PLAN_SETTLE_STEP_ID.to_string(),
                status: StepStatus::Failed,
                summary: "结算审计日志写入失败".to_string(),
                error_code: Some(err.code().to_string()),
                detail: Some(err.to_string()),
            },
        };

        if settle_indices.is_empty() {
            step_receipts.push(settle_receipt_template);
        } else {
            for idx in settle_indices {
                let mut r = settle_receipt_template.clone();
                r.step_id = plan.steps[idx].step_id.clone();
                step_receipts.push(r);
            }
        }

        emit_progress(
            match overall_status {
                PlanOverallStatus::Cancelled => "cancelled",
                PlanOverallStatus::Failed => "failed",
                PlanOverallStatus::Succeeded | PlanOverallStatus::Partial => "done",
            },
            match overall_status {
                PlanOverallStatus::Succeeded => "计划执行完成",
                PlanOverallStatus::Partial => "计划部分完成",
                PlanOverallStatus::Failed => "计划执行失败",
                PlanOverallStatus::Cancelled => "计划已取消并完成结算",
            },
            false,
            None,
        );

        Ok(PlanReceipt {
            plan_id: plan.plan_id,
            recipe_kind: plan.recipe_kind,
            overall_status,
            steps: step_receipts,
            space_delta: AttributedSpaceDelta {
                target_physical_delta,
                source_volume_free_delta,
                dest_volume_free_delta,
                cross_volume_moved_bytes,
                same_volume_staged_bytes,
                pending_async_bytes,
                internal_reclaimed_bytes,
            },
        })
    }

    fn execute_safe_cache_plan_step<'a, L: LockInspector, V: VolumeProbe>(
        &self,
        canonical_vol: &str,
        step_id: &str,
        payload: &SafeCacheStepPayload,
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

        // Re-check live ignore list so newly ignored paths/subtrees are never deleted.
        let ignored_paths = self.ignored_paths_snapshot();
        if is_path_ignored(&payload.full_path, &ignored_paths) {
            return fail(
                "target_ignored",
                format!("已拦截「{}」：目标已被加入忽略列表", payload.identity),
            );
        }
        let ignored_desc = find_ignored_descendants(&payload.full_path, &ignored_paths);
        if !ignored_desc.is_empty() {
            return fail(
                "target_ignored_subtree",
                format!(
                    "已拦截「{}」：其子路径「{}」已被加入忽略列表",
                    payload.identity, ignored_desc[0]
                ),
            );
        }
        if let Some(reason) = self.verify_path_safe_for_direct_clean(
            canonical_vol,
            &payload.full_path,
            "软件安全缓存清理计划",
        ) {
            return fail("safe_only_violation", reason);
        }

        let source_path = Path::new(&payload.full_path);
        let proactive_elev = path_requires_elevation_for_mutation(source_path, self.user_context());
        let move_opts = QuarantineMoveOptions {
            children_only: payload.children_only,
            lock_check_mode: LockCheckMode::FastTryAndLazyDiagnose,
            ..QuarantineMoveOptions::default()
        };

        if payload.clean_mode == BatchCleanMode::DirectDelete {
            let res: Result<DirectDeleteReport, ActionError> = if proactive_elev {
                self.execute_direct_delete_via_helper_action_err(
                    q_store,
                    source_path,
                    payload.children_only,
                )
            } else {
                match q_mgr.direct_delete_with_action_progress_and_cancel(
                    q_store,
                    source_path,
                    &move_opts,
                    Some(cancel),
                    |_| {},
                ) {
                    Ok(rep) => Ok(rep),
                    Err(ref err) if is_permission_denied_action_error(err) => self
                        .execute_direct_delete_via_helper_action_err(
                            q_store,
                            source_path,
                            payload.children_only,
                        ),
                    Err(err) => Err(err),
                }
            };
            match res {
                Ok(rep) => {
                    let status = if rep.partial_failure {
                        StepStatus::Partial
                    } else {
                        StepStatus::Succeeded
                    };
                    SafeCacheStepOutcome {
                        receipt: StepReceipt {
                            step_id: step_id.to_string(),
                            status,
                            summary: if rep.partial_failure {
                                format!(
                                    "部分清理「{}」：已删 {}，仍有 {} 文件被占用",
                                    payload.identity,
                                    format_bytes_rust(rep.reclaimed_bytes),
                                    rep.remaining_files
                                )
                            } else {
                                format!(
                                    "已彻底清理「{}」：实释 {}",
                                    payload.identity,
                                    format_bytes_rust(rep.reclaimed_bytes)
                                )
                            },
                            error_code: rep
                                .partial_failure
                                .then(|| "partial_delete_leftover".to_string()),
                            detail: Some(format!("audit=#{}", rep.audit_log_id)),
                        },
                        mutated_path: Some(payload.full_path.clone()),
                        immediate_reclaim_bytes: rep.reclaimed_bytes,
                        cross_volume_moved_bytes: 0,
                        same_volume_staged_bytes: 0,
                        dest_volume: None,
                        delta_unmeasured: rep.partial_failure && rep.reclaimed_bytes == 0,
                        was_cancelled: false,
                    }
                }
                Err(ActionError::Cancelled { .. }) => SafeCacheStepOutcome {
                    receipt: StepReceipt {
                        step_id: step_id.to_string(),
                        status: StepStatus::Cancelled,
                        summary: format!("清理「{}」已取消", payload.identity),
                        error_code: Some("operation_cancelled".to_string()),
                        detail: None,
                    },
                    mutated_path: Some(payload.full_path.clone()),
                    immediate_reclaim_bytes: 0,
                    cross_volume_moved_bytes: 0,
                    same_volume_staged_bytes: 0,
                    dest_volume: None,
                    delta_unmeasured: true,
                    was_cancelled: true,
                },
                Err(err) => fail(err.code(), err.to_string()),
            }
        } else {
            self.execute_quarantine_step_inner(
                QuarantineStepArgs {
                    canonical_vol,
                    step_id,
                    full_path: &payload.full_path,
                    identity: &payload.identity,
                    children_only: payload.children_only,
                    quarantine_policy: payload.quarantine_policy,
                    summary_suffix: None,
                },
                q_mgr,
                q_store,
                cancel,
            )
        }
    }

    /// Executes a single `DormantProjectArtifacts` step strictly via dual-mode honest quarantine.
    ///
    /// Never routes to `DirectDelete`, never maps the target to `RiskLevel::Safe`, and re-checks
    /// volume ownership, live ignore list (exact/ancestor/strict descendant), and `PathGuard`
    /// blacklist before touching disk (Spec 08 §4.3).
    fn execute_dormant_artifact_plan_step<'a, L: LockInspector, V: VolumeProbe>(
        &self,
        canonical_vol: &str,
        step_id: &str,
        payload: &DormantArtifactStepPayload,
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

        let Some(target_vol) = extract_drive_upper(&payload.full_path) else {
            return fail(
                "invalid_request",
                format!("已拦截「{}」：目标路径格式非法", payload.identity),
            );
        };
        if !target_vol.eq_ignore_ascii_case(canonical_vol) {
            return fail(
                "cross_volume_not_allowed",
                format!(
                    "已拦截「{}」：目标位于 {target_vol}，不属于当前计划卷 {canonical_vol}",
                    payload.identity
                ),
            );
        }

        // Re-check live ignore list so newly ignored paths/subtrees are never quarantined.
        let ignored_paths = self.ignored_paths_snapshot();
        if is_path_ignored(&payload.full_path, &ignored_paths) {
            return fail(
                "target_ignored",
                format!("已拦截「{}」：目标已被加入忽略列表", payload.identity),
            );
        }
        let ignored_desc = find_ignored_descendants(&payload.full_path, &ignored_paths);
        if !ignored_desc.is_empty() {
            return fail(
                "target_ignored_subtree",
                format!(
                    "已拦截「{}」：其子路径「{}」已被加入忽略列表",
                    payload.identity, ignored_desc[0]
                ),
            );
        }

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

        let hardlink_suffix = payload
            .has_shared_hardlinks
            .then_some("；含硬链接共享文件，仅在全部引用移除后才彻底释放物理块");

        self.execute_quarantine_step_inner(
            QuarantineStepArgs {
                canonical_vol,
                step_id,
                full_path: &payload.full_path,
                identity: &payload.identity,
                children_only: false,
                quarantine_policy: payload.quarantine_policy,
                summary_suffix: hardlink_suffix,
            },
            q_mgr,
            q_store,
            cancel,
        )
    }

    pub(crate) fn execute_quarantine_step_inner<'a, L: LockInspector, V: VolumeProbe>(
        &self,
        args: QuarantineStepArgs<'_>,
        q_mgr: &QuarantineManager<'a, L, V>,
        q_store: &mut QuarantineStore,
        cancel: &CancelToken,
    ) -> SafeCacheStepOutcome {
        let QuarantineStepArgs {
            canonical_vol,
            step_id,
            full_path,
            identity,
            children_only,
            quarantine_policy,
            summary_suffix,
        } = args;
        let source_path = Path::new(full_path);
        let proactive_elev = path_requires_elevation_for_mutation(source_path, self.user_context());
        let move_opts = QuarantineMoveOptions {
            children_only,
            lock_check_mode: LockCheckMode::FastTryAndLazyDiagnose,
            ..QuarantineMoveOptions::default()
        };

        let q_suppress_prefixes = collect_quarantine_suppression_prefixes(q_mgr, canonical_vol);
        let _self_suppress = self.begin_self_mutation_suppression(
            crate::usn_advisor::SelfMutationKind::QuarantineWrite,
            &q_suppress_prefixes,
        );

        let res: Result<QuarantineMoveReport, ActionError> = if proactive_elev {
            self.execute_quarantine_via_helper_action_err(
                q_store,
                source_path,
                children_only,
                quarantine_policy,
            )
        } else {
            match q_mgr.quarantine_with_action_progress_and_cancel(
                q_store,
                source_path,
                &move_opts,
                Some(cancel),
                |_| {},
            ) {
                Ok(rep) => Ok(rep),
                Err(ref err) if is_permission_denied_action_error(err) => self
                    .execute_quarantine_via_helper_action_err(
                        q_store,
                        source_path,
                        children_only,
                        quarantine_policy,
                    ),
                Err(err) => Err(err),
            }
        };

        match res {
            Ok(rep) => {
                self.record_completed_self_mutation(
                    crate::usn_advisor::SelfMutationKind::QuarantineWrite,
                    &[rep.item.staged_path.as_str()],
                );
                let is_cross = rep.destination.location_mode == QuarantineLocationMode::CrossDrive;
                let dest_vol = is_cross
                    .then(|| extract_drive_upper(&rep.item.staged_path))
                    .flatten();
                let suffix = summary_suffix.unwrap_or("");
                SafeCacheStepOutcome {
                    receipt: StepReceipt {
                        step_id: step_id.to_string(),
                        status: StepStatus::Succeeded,
                        summary: if is_cross {
                            format!(
                                "已跨盘移入隔离区「{identity}」：{canonical_vol} 转移 {}（7 天可恢复）{suffix}",
                                format_bytes_rust(rep.immediate_reclaim_bytes)
                            )
                        } else {
                            format!(
                                "已暂存至同盘隔离区「{identity}」：{} 待清空释放（当前实释 0 B）{suffix}",
                                format_bytes_rust(rep.staged_pending_bytes)
                            )
                        },
                        error_code: None,
                        detail: Some(format!("quarantine_id={}", rep.item.id)),
                    },
                    mutated_path: Some(full_path.to_string()),
                    immediate_reclaim_bytes: rep.immediate_reclaim_bytes,
                    cross_volume_moved_bytes: if is_cross {
                        rep.immediate_reclaim_bytes
                    } else {
                        0
                    },
                    same_volume_staged_bytes: rep.staged_pending_bytes,
                    dest_volume: dest_vol,
                    delta_unmeasured: false,
                    was_cancelled: false,
                }
            }
            Err(ActionError::Cancelled { .. }) => SafeCacheStepOutcome {
                receipt: StepReceipt {
                    step_id: step_id.to_string(),
                    status: StepStatus::Cancelled,
                    summary: format!("隔离「{identity}」已取消"),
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
            },
            Err(err) => SafeCacheStepOutcome {
                receipt: StepReceipt {
                    step_id: step_id.to_string(),
                    status: StepStatus::Failed,
                    summary: err.to_string(),
                    error_code: Some(err.code().to_string()),
                    detail: None,
                },
                mutated_path: None,
                immediate_reclaim_bytes: 0,
                cross_volume_moved_bytes: 0,
                same_volume_staged_bytes: 0,
                dest_volume: None,
                delta_unmeasured: false,
                was_cancelled: false,
            },
        }
    }
}

pub(crate) struct QuarantineStepArgs<'a> {
    pub(crate) canonical_vol: &'a str,
    pub(crate) step_id: &'a str,
    pub(crate) full_path: &'a str,
    pub(crate) identity: &'a str,
    pub(crate) children_only: bool,
    pub(crate) quarantine_policy: QuarantineModePolicy,
    pub(crate) summary_suffix: Option<&'a str>,
}

#[derive(Debug, Default)]
struct ParsedDormantPlanOptions {
    min_dormant_days: Option<u32>,
    min_bytes: Option<u64>,
    ecosystems: Option<Vec<ProjectEcosystem>>,
    include_unknown_activity: Option<bool>,
    artifact_paths: Option<Vec<String>>,
}

fn parse_dormant_plan_options(
    options: &BTreeMap<String, serde_json::Value>,
) -> Result<ParsedDormantPlanOptions, CommandError> {
    let mut out = ParsedDormantPlanOptions::default();

    if let Some(v) = options.get("min_dormant_days") {
        let raw = v.as_u64().ok_or_else(|| {
            CommandError::new("invalid_request", "options.min_dormant_days 必须为非负整数")
        })?;
        out.min_dormant_days = Some(u32::try_from(raw).map_err(|_| {
            CommandError::new("invalid_request", "options.min_dormant_days 超出允许范围")
        })?);
    }
    if let Some(v) = options.get("min_bytes") {
        let raw = v.as_u64().ok_or_else(|| {
            CommandError::new("invalid_request", "options.min_bytes 必须为非负整数")
        })?;
        out.min_bytes = Some(raw);
    }
    if let Some(v) = options.get("include_unknown_activity") {
        let raw = v.as_bool().ok_or_else(|| {
            CommandError::new(
                "invalid_request",
                "options.include_unknown_activity 必须为布尔值",
            )
        })?;
        out.include_unknown_activity = Some(raw);
    }
    if let Some(v) = options.get("ecosystems") {
        if !v.is_null() {
            let parsed: Vec<ProjectEcosystem> = serde_json::from_value(v.clone()).map_err(|e| {
                CommandError::new(
                    "invalid_request",
                    format!("options.ecosystems 格式非法：{e}"),
                )
            })?;
            out.ecosystems = Some(parsed);
        }
    }
    if let Some(v) = options.get("artifact_paths") {
        if !v.is_null() {
            let parsed: Vec<String> = serde_json::from_value(v.clone()).map_err(|e| {
                CommandError::new(
                    "invalid_request",
                    format!("options.artifact_paths 必须为字符串数组：{e}"),
                )
            })?;
            out.artifact_paths = Some(parsed);
        }
    }
    Ok(out)
}

fn dormant_activity_status_str(status: DormantActivityStatus) -> &'static str {
    match status {
        DormantActivityStatus::Running => "running",
        DormantActivityStatus::RecentlyActiveUsn => "recently_active_usn",
        DormantActivityStatus::Unknown => "unknown",
        DormantActivityStatus::Dormant => "dormant",
    }
}

fn dormant_lock_check_status_str(status: DormantLockCheckStatus) -> &'static str {
    match status {
        DormantLockCheckStatus::Clear => "clear",
        DormantLockCheckStatus::Locked => "locked",
        DormantLockCheckStatus::IncompleteTruncated => "incomplete_truncated",
        DormantLockCheckStatus::PermissionDenied => "permission_denied",
        DormantLockCheckStatus::Failed => "failed",
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use core_actions::{
        AuditLogFilter, LockingAppType, MockEnvBroadcaster, MockEnvRegistryStore,
        MockLockInspector, MockProcessRunner, MockRecycleBinCleaner, MockVhdxCompactor,
        MockVolumeProbe, ProcessOutput, VolumeCandidate,
    };
    use core_protocol::{
        BackendKind, DataDirMode, DataDirResolution, HelperStatus,
        InstalledSoftwareInventoryPayload, IpcError, IpcErrorCode, PongInfo, PrivilegedBackend,
        ScanVolumeIpcOutput, ScanVolumeIpcRequest, UserContext,
    };
    use core_rules::EnvContext;

    use super::*;

    struct TestBackend;

    impl PrivilegedBackend for TestBackend {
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

    fn temp_sandbox_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("diskpulse_p35_{tag}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn build_test_state(root: &Path) -> DesktopState {
        let data_root = root.join("data");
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
        let user_ctx = UserContext {
            user_sid: "S-1-5-21-1000-2000-3000-1001".to_string(),
            user_profile: r"C:\Users\TestDev".to_string(),
            local_app_data: r"C:\Users\TestDev\AppData\Local".to_string(),
            username: Some("TestDev".to_string()),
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
            Arc::new(TestBackend),
        )
        .unwrap()
    }

    #[test]
    fn inspect_target_resolves_uv_cache_actions_and_companion_env_redirect() {
        let sandbox = temp_sandbox_dir("inspect_uv");
        let state = build_test_state(&sandbox);
        let volumes = vec![
            VolumeDriveInfo {
                volume: "C:".to_string(),
                label: Some("Windows".to_string()),
                filesystem: Some("NTFS".to_string()),
                drive_type: "fixed".to_string(),
                total_capacity: 512 * 1024 * 1024 * 1024,
                free_bytes: 120 * 1024 * 1024 * 1024,
                total_used: 392 * 1024 * 1024 * 1024,
                is_ntfs: true,
                is_system_drive: true,
            },
            VolumeDriveInfo {
                volume: "D:".to_string(),
                label: Some("Data".to_string()),
                filesystem: Some("NTFS".to_string()),
                drive_type: "fixed".to_string(),
                total_capacity: 1024 * 1024 * 1024 * 1024,
                free_bytes: 600 * 1024 * 1024 * 1024,
                total_used: 424 * 1024 * 1024 * 1024,
                is_ntfs: true,
                is_system_drive: false,
            },
        ];

        let uv_insp = state
            .inspect_remediation_target_with_volumes(
                "C:",
                None,
                Some(r"C:\Users\TestDev\AppData\Local\uv\cache"),
                None,
                &volumes,
            )
            .unwrap();
        assert_eq!(uv_insp.risk_state, RiskStateDto::Safe);
        assert!(!uv_insp.is_protected_delete);
        assert!(uv_insp
            .actions
            .iter()
            .any(|a| a.template_id.as_deref() == Some("uv_cache_prune")));
        assert!(uv_insp
            .actions
            .iter()
            .any(|a| a.kind == RemediationActionKind::Quarantine));
        let comp = uv_insp
            .companion_env_redirect
            .expect("UV_CACHE_DIR companion");
        assert_eq!(comp.env_var, "UV_CACHE_DIR");
        assert_eq!(comp.default_target_path, r"D:\DevCache\uv");

        // System32 must be locked as forbidden with zero actions
        let sys_insp = state
            .inspect_remediation_target_with_volumes(
                "C:",
                None,
                Some(r"C:\Windows\System32"),
                None,
                &volumes,
            )
            .unwrap();
        assert_eq!(sys_insp.risk_state, RiskStateDto::Forbidden);
        assert!(sys_insp.is_protected_delete);
        assert!(sys_insp.actions.is_empty());

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn dry_run_and_execute_quarantine_with_companion_env_and_lock_reporting() {
        let sandbox = temp_sandbox_dir("quarantine_flow");
        let state = build_test_state(&sandbox);
        let cache_dir = sandbox.join("uv_cache");
        let q_root = sandbox.join("q_same");
        fs::create_dir_all(&cache_dir).unwrap();
        fs::write(cache_dir.join("wheel.whl"), vec![0xABu8; 4096]).unwrap();

        let drive = cache_dir
            .to_string_lossy()
            .chars()
            .take(2)
            .collect::<String>()
            .to_ascii_uppercase();

        let guard = PathGuard::from_user_context(state.user_context());

        // 1. Locked path surfaces Restart Manager locking processes cleanly in Step 2 preview
        let locked_inspector = MockLockInspector::locked_with(vec![LockingProcess {
            pid: 7777,
            process_start_time_100ns: 133_500_000_000_000_000,
            app_name: "Cursor.exe".to_string(),
            service_short_name: None,
            app_type: LockingAppType::MainWindow,
            session_id: 1,
            restartable: true,
            executable_path: Some(
                r"C:\Users\TestDev\AppData\Local\Programs\cursor\Cursor.exe".to_string(),
            ),
        }]);
        let probe = MockVolumeProbe::new(vec![VolumeCandidate::fixed(&drive, 100 * 1024 * 1024)]);
        let q_cfg = QuarantineConfig {
            same_drive_root_override: Some(q_root.clone()),
            mode_policy: QuarantineModePolicy::ForceSameDrive,
            ..QuarantineConfig::default()
        };
        let q_mgr_locked = QuarantineManager::new(&guard, &locked_inspector, &probe, q_cfg.clone());
        let j_mgr_locked =
            JunctionManager::new(&guard, &locked_inspector, &probe, JunctionConfig::default());
        let cmd_exec = CommandExecutor::new(
            guard.clone(),
            MockProcessRunner::new(),
            MockVhdxCompactor::succeeding(1000, 600),
            MockRecycleBinCleaner::new(),
        );
        let env_store = MockEnvRegistryStore::new();
        let env_broadcaster = MockEnvBroadcaster::new();
        let env_redir_locked = EnvRedirector::new(
            guard.clone(),
            env_store,
            env_broadcaster,
            locked_inspector.clone(),
            probe.clone(),
        );

        let req = RemediationActionRequest {
            volume: drive.clone(),
            full_path: cache_dir.display().to_string(),
            action_kind: RemediationActionKind::Quarantine,
            template_id: None,
            template_params: BTreeMap::new(),
            guide: None,
            target_path: None,
            env_var: None,
            env_migration_mode: None,
            clean_mode: None,
            quarantine_policy: Some(QuarantineModePolicy::ForceSameDrive),
            apply_companion_env_redirect: true,
            companion_env_redirect: Some(CompanionEnvRedirectInput {
                env_var: "UV_CACHE_DIR".to_string(),
                target_path: sandbox.join("redirected_uv").display().to_string(),
            }),
            confirm_dism_reset_base: None,
            accepted_confirmation_keys: Vec::new(),
            task_id: None,
        };

        let locked_plan = state
            .preview_remediation_action_with(
                &req,
                &q_mgr_locked,
                &j_mgr_locked,
                &cmd_exec,
                &env_redir_locked,
            )
            .unwrap();
        assert!(!locked_plan.can_execute);
        assert_eq!(
            locked_plan.blocked_code.as_deref(),
            Some("locked_by_processes")
        );
        assert_eq!(locked_plan.locking_processes.len(), 1);
        assert_eq!(locked_plan.locking_processes[0].app_name, "Cursor.exe");
        assert!(locked_plan.companion_env_preview.is_some());

        // 2. Unlocked execution stages honestly on same-drive (0 immediate reclaim) + applies companion env redirect
        let unlocked = MockLockInspector::unlocked();
        let q_mgr = QuarantineManager::new(&guard, &unlocked, &probe, q_cfg);
        let j_mgr = JunctionManager::new(&guard, &unlocked, &probe, JunctionConfig::default());
        let env_store_exec = MockEnvRegistryStore::new();
        let env_broadcaster_exec = MockEnvBroadcaster::new();
        let env_redir = EnvRedirector::new(
            guard.clone(),
            env_store_exec,
            env_broadcaster_exec,
            unlocked.clone(),
            probe.clone(),
        );

        let ready_plan = state
            .preview_remediation_action_with(&req, &q_mgr, &j_mgr, &cmd_exec, &env_redir)
            .unwrap();
        assert!(ready_plan.can_execute);
        assert_eq!(ready_plan.immediate_reclaim_bytes, 0);
        assert!(ready_plan.staged_pending_bytes >= 4096);
        assert_eq!(
            ready_plan.quarantine_location_mode,
            Some(QuarantineLocationMode::SameDrive)
        );

        let exec_res = state
            .execute_remediation_action_with(&req, &q_mgr, &j_mgr, &cmd_exec, &env_redir)
            .unwrap();
        assert!(exec_res.success);
        assert_eq!(exec_res.immediate_reclaim_bytes, 0);
        assert!(exec_res.staged_pending_bytes >= 4096);
        assert!(exec_res.quarantine_item_id.is_some());
        assert!(exec_res.companion_env_applied);
        assert!(!cache_dir.exists());

        // Verify immutable audit log persisted both QuarantineMove and EnvRedirect
        let audit = AuditLogStore::open_in_data_dir(state.data_dir()).unwrap();
        let logs = audit.list(&AuditLogFilter::default()).unwrap();
        assert!(logs.len() >= 2);

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn batch_safe_clean_enforces_safe_only_deduplicates_nested_paths_and_executes_honestly() {
        let sandbox = temp_sandbox_dir("batch_safe");
        let state = build_test_state(&sandbox);
        let dir_a = sandbox.join("cache_a");
        let dir_a_nested = dir_a.join("sub");
        let dir_b = sandbox.join("cache_b");
        let dir_unknown = sandbox.join("unknown_forged_safe");
        let q_root = sandbox.join("q_batch");
        fs::create_dir_all(&dir_a_nested).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        fs::create_dir_all(&dir_unknown).unwrap();
        fs::write(dir_a_nested.join("a.bin"), vec![1u8; 2048]).unwrap();
        fs::write(dir_b.join("b.bin"), vec![2u8; 3072]).unwrap();
        fs::write(dir_unknown.join("u.bin"), vec![3u8; 1024]).unwrap();

        // Register a legitimate backend Safe rule for `dir_a` so only backend-verified Safe items pass.
        let user_rules_dir = state.data_dir().user_rules_dir();
        fs::create_dir_all(&user_rules_dir).unwrap();
        let rule_yaml = format!(
            "rules:\n  - id: test-batch-safe-dir-a\n    name: 测试安全缓存 A\n    category: system\n    risk_level: safe\n    match:\n      paths:\n        - {:?}\n    explain:\n      summary: 测试安全缓存\n      impact: 仅用于批量清理测试\n    actions:\n      - type: quarantine\n        label: 移入隔离区\n",
            dir_a.display().to_string()
        );
        fs::write(user_rules_dir.join("test-batch-safe.yaml"), rule_yaml).unwrap();
        state.reload_rules_and_reclassify().unwrap();

        let drive = dir_a
            .to_string_lossy()
            .chars()
            .take(2)
            .collect::<String>()
            .to_ascii_uppercase();
        let guard = PathGuard::from_user_context(state.user_context());
        let probe = MockVolumeProbe::new(vec![VolumeCandidate::fixed(&drive, 100 * 1024 * 1024)]);
        let q_cfg = QuarantineConfig {
            same_drive_root_override: Some(q_root),
            mode_policy: QuarantineModePolicy::ForceSameDrive,
            ..QuarantineConfig::default()
        };
        let unlocked = MockLockInspector::unlocked();
        let q_mgr = QuarantineManager::new(&guard, &unlocked, &probe, q_cfg);

        let batch_req = BatchSafeCleanRequest {
            volume: drive.clone(),
            clean_mode: BatchCleanMode::Quarantine,
            quarantine_policy: Some(QuarantineModePolicy::ForceSameDrive),
            items: vec![
                BatchCleanTargetInput {
                    path_hash: "0000000000000001".to_string(),
                    full_path: dir_a.display().to_string(),
                    identity: Some("缓存 A".to_string()),
                    risk_state: RiskStateDto::Safe,
                    allocated_bytes: 2048,
                },
                // Redundant child of dir_a -> must be deduplicated
                BatchCleanTargetInput {
                    path_hash: "0000000000000002".to_string(),
                    full_path: dir_a_nested.display().to_string(),
                    identity: Some("缓存 A 子目录".to_string()),
                    risk_state: RiskStateDto::Safe,
                    allocated_bytes: 2048,
                },
                // Non-safe item smuggled into batch -> must be blocked by engine
                BatchCleanTargetInput {
                    path_hash: "0000000000000003".to_string(),
                    full_path: dir_b.display().to_string(),
                    identity: Some("模型权重".to_string()),
                    risk_state: RiskStateDto::Migrate,
                    allocated_bytes: 3072,
                },
                // Unclassified unknown item forged with risk_state=Safe -> MUST fail closed!
                BatchCleanTargetInput {
                    path_hash: "0000000000000004".to_string(),
                    full_path: dir_unknown.display().to_string(),
                    identity: Some("未分类目录伪造 Safe".to_string()),
                    risk_state: RiskStateDto::Safe,
                    allocated_bytes: 1024,
                },
            ],
        };

        let plan = state
            .preview_batch_safe_clean_with(&batch_req, &q_mgr)
            .unwrap();
        assert_eq!(plan.total_items, 3); // nested child deduplicated!
        assert_eq!(plan.ready_count, 1);
        assert_eq!(plan.blocked_count, 2);
        assert_eq!(plan.total_immediate_reclaim_bytes, 0);
        assert!(plan.total_staged_pending_bytes >= 2048);

        let res = state
            .execute_batch_safe_clean_with(&batch_req, &q_mgr)
            .unwrap();
        assert_eq!(res.succeeded_count, 1);
        assert_eq!(res.blocked_count, 2);
        assert_eq!(res.failed_count, 0);
        assert!(!dir_a.exists());
        assert!(dir_b.exists()); // non-safe target remained untouched!
        assert!(dir_unknown.exists()); // unknown forged-safe target remained untouched!

        // Also test default DirectDelete mode + live progress emission on a freshly recreated safe cache dir
        fs::create_dir_all(&dir_a_nested).unwrap();
        fs::write(dir_a_nested.join("fast.bin"), vec![11u8; 4096]).unwrap();
        let direct_req = BatchSafeCleanRequest {
            volume: drive,
            clean_mode: BatchCleanMode::DirectDelete,
            quarantine_policy: None,
            items: vec![
                BatchCleanTargetInput {
                    path_hash: "0000000000000001".to_string(),
                    full_path: dir_a.display().to_string(),
                    identity: Some("缓存 A".to_string()),
                    risk_state: RiskStateDto::Safe,
                    allocated_bytes: 4096,
                },
                BatchCleanTargetInput {
                    path_hash: "0000000000000004".to_string(),
                    full_path: dir_unknown.display().to_string(),
                    identity: Some("未分类目录伪造 Safe".to_string()),
                    risk_state: RiskStateDto::Safe,
                    allocated_bytes: 1024,
                },
            ],
        };
        let direct_plan = state
            .preview_batch_safe_clean_with(&direct_req, &q_mgr)
            .unwrap();
        assert_eq!(direct_plan.clean_mode, BatchCleanMode::DirectDelete);
        assert_eq!(direct_plan.effective_location_mode, "direct_delete");
        assert!(direct_plan.quarantine_root.is_none());
        assert_eq!(direct_plan.ready_count, 1);
        assert_eq!(direct_plan.blocked_count, 1);
        assert!(direct_plan.total_immediate_reclaim_bytes >= 4096);
        assert_eq!(direct_plan.total_staged_pending_bytes, 0);

        let progress_events = std::sync::Mutex::new(Vec::<BatchCleanProgressEvent>::new());
        let direct_res = state
            .execute_batch_safe_clean_with_inner(&direct_req, &q_mgr, &|evt| {
                progress_events.lock().unwrap().push(evt);
            })
            .unwrap();
        assert_eq!(direct_res.clean_mode, BatchCleanMode::DirectDelete);
        assert_eq!(direct_res.succeeded_count, 1);
        assert_eq!(direct_res.blocked_count, 1);
        assert!(direct_res.total_immediate_reclaim_bytes >= 4096);
        assert_eq!(direct_res.total_staged_pending_bytes, 0);
        assert!(direct_res.items[0].quarantine_item_id.is_none());
        assert!(!dir_a.exists());
        assert!(dir_unknown.exists());
        let emitted = progress_events.into_inner().unwrap();
        assert!(emitted.iter().any(|e| e.phase == "scanning"));
        assert!(emitted.iter().any(|e| e.phase == "done"));
        assert!(emitted.iter().any(|e| e.phase == "skipped"));

        // Also verify non-elevated CommandTemplate dry-run + execution works cleanly
        let runner = MockProcessRunner::new();
        runner.enqueue_response("uv", Ok(ProcessOutput::success("Pruned 128 MB")));
        let cmd_exec = CommandExecutor::new(
            guard.clone(),
            runner,
            MockVhdxCompactor::succeeding(1000, 600),
            MockRecycleBinCleaner::new(),
        );
        let j_mgr = JunctionManager::new(&guard, &unlocked, &probe, JunctionConfig::default());
        let env_redir = EnvRedirector::new(
            guard.clone(),
            MockEnvRegistryStore::new(),
            MockEnvBroadcaster::new(),
            unlocked.clone(),
            probe.clone(),
        );
        let cmd_req = RemediationActionRequest {
            volume: "C:".to_string(),
            full_path: r"C:\Users\TestDev\AppData\Local\uv\cache".to_string(),
            action_kind: RemediationActionKind::Command,
            template_id: Some("uv_cache_prune".to_string()),
            template_params: BTreeMap::new(),
            guide: None,
            target_path: None,
            env_var: None,
            env_migration_mode: None,
            clean_mode: None,
            quarantine_policy: None,
            apply_companion_env_redirect: false,
            companion_env_redirect: None,
            confirm_dism_reset_base: None,
            accepted_confirmation_keys: Vec::new(),
            task_id: None,
        };
        let cmd_plan = state
            .preview_remediation_action_with(&cmd_req, &q_mgr, &j_mgr, &cmd_exec, &env_redir)
            .unwrap();
        assert!(cmd_plan.can_execute);
        assert!(!cmd_plan.requires_elevation);
        assert!(cmd_plan
            .preview_commands
            .iter()
            .any(|l| l.contains("uv cache prune")));

        let cmd_res = state
            .execute_remediation_action_with(&cmd_req, &q_mgr, &j_mgr, &cmd_exec, &env_redir)
            .unwrap();
        assert!(cmd_res.success);

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn batch_preview_is_lightweight_skips_rm_and_exposes_volume_snapshot() {
        struct PanicOnLockCheck;
        impl LockInspector for PanicOnLockCheck {
            fn inspect_path(
                &self,
                _path: &Path,
                _options: &LockCheckOptions,
            ) -> Result<core_actions::LockCheckReport, ActionError> {
                panic!("batch preview must NEVER invoke Restart Manager inspect_path");
            }
            fn inspect_files(
                &self,
                _target_path: &Path,
                _files: &[PathBuf],
                _options: &LockCheckOptions,
            ) -> Result<core_actions::LockCheckReport, ActionError> {
                panic!("batch preview must NEVER invoke Restart Manager inspect_files");
            }
        }

        let sandbox = temp_sandbox_dir("batch_preview_lightweight");
        let state = build_test_state(&sandbox);
        let dir_1 = sandbox.join("cache_one");
        let dir_2 = sandbox.join("cache_two");
        fs::create_dir_all(&dir_1).unwrap();
        fs::create_dir_all(&dir_2).unwrap();

        let user_rules_dir = state.data_dir().user_rules_dir();
        fs::create_dir_all(&user_rules_dir).unwrap();
        let rule_yaml = format!(
            "rules:\n  - id: test-light-batch\n    name: 轻量预检缓存\n    category: system\n    risk_level: safe\n    match:\n      paths:\n        - {:?}\n        - {:?}\n    explain:\n      summary: 测试轻量预检\n      impact: 无\n    actions:\n      - type: quarantine\n        label: 移入隔离区\n",
            dir_1.display().to_string(),
            dir_2.display().to_string(),
        );
        fs::write(user_rules_dir.join("test-light-batch.yaml"), rule_yaml).unwrap();
        state.reload_rules_and_reclassify().unwrap();

        let drive = dir_1
            .to_string_lossy()
            .chars()
            .take(2)
            .collect::<String>()
            .to_ascii_uppercase();
        let sec_drive = if drive == "D:" { "E:" } else { "D:" };
        let gib = 1024 * 1024 * 1024u64;
        let guard = PathGuard::from_user_context(state.user_context());
        let probe = MockVolumeProbe::new(vec![
            VolumeCandidate::fixed(&drive, 50 * gib),
            VolumeCandidate::fixed(sec_drive, 14 * gib),
        ]);
        let q_cfg = QuarantineConfig {
            system_drive: drive.clone(),
            preferred_cross_drive: Some(sec_drive.to_string()),
            mode_policy: QuarantineModePolicy::ForceCrossDrive,
            ..QuarantineConfig::default()
        };
        let panic_rm = PanicOnLockCheck;
        let q_mgr = QuarantineManager::new(&guard, &panic_rm, &probe, q_cfg);

        let req = BatchSafeCleanRequest {
            volume: drive.clone(),
            clean_mode: BatchCleanMode::Quarantine,
            quarantine_policy: Some(QuarantineModePolicy::ForceCrossDrive),
            items: vec![
                BatchCleanTargetInput {
                    path_hash: "1111111111111111".to_string(),
                    full_path: dir_1.display().to_string(),
                    identity: Some("缓存 1".to_string()),
                    risk_state: RiskStateDto::Safe,
                    allocated_bytes: 11 * gib,
                },
                BatchCleanTargetInput {
                    path_hash: "2222222222222222".to_string(),
                    full_path: dir_2.display().to_string(),
                    identity: Some("缓存 2".to_string()),
                    risk_state: RiskStateDto::Safe,
                    allocated_bytes: 6 * gib,
                },
            ],
        };

        let plan = state.preview_batch_safe_clean_with(&req, &q_mgr).unwrap();
        assert_eq!(plan.ready_count, 1);
        assert_eq!(plan.blocked_count, 1);
        assert_eq!(plan.total_immediate_reclaim_bytes, 11 * gib);
        assert!(!plan.items[0].blocked_by_cross_drive_budget);
        assert!(plan.items[1].blocked_by_cross_drive_budget);
        let snap = plan
            .volume_snapshot
            .as_ref()
            .expect("volume_snapshot present");
        assert_eq!(snap.source_volume, drive);
        assert_eq!(snap.cross_drive_candidates.len(), 1);
        assert_eq!(snap.cross_drive_candidates[0].drive, sec_drive);
        assert_eq!(snap.cross_drive_candidates[0].available_bytes, 14 * gib);

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn rev_r1_042_wsl_shutdown_resolves_trusted_paths_and_enforces_timeout_without_stalling_write_lock(
    ) {
        let sandbox = temp_sandbox_dir("rev_r1_042_wsl");
        let fake_sysroot = sandbox.join("Windows");
        let fake_localapp = sandbox.join("LocalAppData");
        let fake_cwd_poison = sandbox.join("wsl.exe");
        fs::create_dir_all(fake_sysroot.join("System32")).unwrap();
        fs::create_dir_all(fake_localapp.join("Microsoft").join("WindowsApps")).unwrap();
        // Plant an untrusted wsl.exe outside System32 / WindowsApps -> must NEVER be resolved.
        fs::write(&fake_cwd_poison, b"fake").unwrap();

        assert_eq!(
            resolve_trusted_wsl_executable(Some(&fake_sysroot), Some(&fake_localapp)),
            None,
            "must refuse relative/untrusted wsl.exe when neither System32 nor WindowsApps has it"
        );
        assert_eq!(
            resolve_trusted_wsl_executable(Some(Path::new("relative_windows")), None),
            None,
            "relative SystemRoot must be rejected"
        );

        let winapps_wsl = fake_localapp
            .join("Microsoft")
            .join("WindowsApps")
            .join("wsl.exe");
        fs::write(&winapps_wsl, b"winapps").unwrap();
        assert_eq!(
            resolve_trusted_wsl_executable(Some(&fake_sysroot), Some(&fake_localapp)),
            Some(winapps_wsl.clone()),
            "should fall back to %LOCALAPPDATA%\\Microsoft\\WindowsApps\\wsl.exe when System32 lacks it"
        );

        let sys32_wsl = fake_sysroot.join("System32").join("wsl.exe");
        fs::write(&sys32_wsl, b"sys32").unwrap();
        assert_eq!(
            resolve_trusted_wsl_executable(Some(&fake_sysroot), Some(&fake_localapp)),
            Some(sys32_wsl),
            "%SystemRoot%\\System32\\wsl.exe must take precedence over WindowsApps"
        );

        // Missing executable fails gracefully with explicit diagnostic instead of spawning bare `wsl.exe`.
        let missing_step = run_interactive_wsl_shutdown_with_timeout(
            None,
            &["--shutdown"],
            Duration::from_secs(1),
            Duration::ZERO,
        );
        assert!(!missing_step.success);
        assert!(missing_step.stderr.contains("受信任系统路径"));

        // Timeout test: run a real stalled Windows system binary while holding action_write_lock,
        // verify it is terminated promptly by WindowsProcessRunner (Job Object) and releases the lock.
        #[cfg(windows)]
        {
            let state = Arc::new(build_test_state(&sandbox));
            let sys_ping = PathBuf::from(
                std::env::var_os("SystemRoot")
                    .or_else(|| std::env::var_os("WINDIR"))
                    .unwrap_or_else(|| std::ffi::OsString::from(r"C:\Windows")),
            )
            .join("System32")
            .join("ping.exe");
            assert!(sys_ping.is_file(), "expected System32\\ping.exe on Windows");

            let state_bg = Arc::clone(&state);
            let started = std::time::Instant::now();
            let worker = std::thread::spawn(move || {
                let _guard = state_bg.action_write_lock().lock().unwrap();
                run_interactive_wsl_shutdown_with_timeout(
                    Some(&sys_ping),
                    &["-n", "20", "127.0.0.1"],
                    Duration::from_millis(300),
                    Duration::ZERO,
                )
            });

            let step = worker.join().unwrap();
            let elapsed = started.elapsed();
            assert!(!step.success, "stalled command must fail on timeout");
            assert!(
                elapsed < Duration::from_secs(5),
                "timeout guard must terminate hung process promptly, took {elapsed:?}"
            );
            // Global action_write_lock must now be immediately acquirable (never deadlocked).
            let lock_res = state.action_write_lock().try_lock();
            assert!(
                lock_res.is_ok(),
                "action_write_lock must be released after bounded timeout"
            );
        }

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn delivery_optimization_dry_run_and_driverstore_empty_guidance() {
        let sandbox = temp_sandbox_dir("elevated_do_and_driverstore");
        let state = build_test_state(&sandbox);
        let guard = PathGuard::from_user_context(state.user_context());
        let unlocked = MockLockInspector::unlocked();
        let probe = MockVolumeProbe::dual_drive(50 * 1024 * 1024 * 1024, 500 * 1024 * 1024 * 1024);
        let q_mgr = QuarantineManager::new(&guard, &unlocked, &probe, QuarantineConfig::default());
        let j_mgr = JunctionManager::new(&guard, &unlocked, &probe, JunctionConfig::default());
        let cmd_exec = CommandExecutor::new(
            guard.clone(),
            MockProcessRunner::new(),
            MockVhdxCompactor::succeeding(1000, 600),
            MockRecycleBinCleaner::new(),
        );
        let env_redir = EnvRedirector::new(
            guard.clone(),
            MockEnvRegistryStore::new(),
            MockEnvBroadcaster::new(),
            unlocked.clone(),
            probe.clone(),
        );

        // 1. DeliveryOptimization\Cache under C:\Windows\ServiceProfiles\NetworkService must NOT
        // fail Step 2 Dry-run with `os error 5` when Helper is stopped; instead it returns an
        // actionable UAC-deferred preview with `can_execute = true` and `requires_elevation = true`.
        let do_req = RemediationActionRequest {
            volume: "C:".to_string(),
            full_path: r"C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache".to_string(),
            action_kind: RemediationActionKind::Quarantine,
            template_id: None,
            template_params: BTreeMap::new(),
            guide: None,
            target_path: None,
            env_var: None,
            env_migration_mode: None,
            clean_mode: None,
            quarantine_policy: Some(QuarantineModePolicy::Auto),
            apply_companion_env_redirect: false,
            companion_env_redirect: None,
            confirm_dism_reset_base: None,
            accepted_confirmation_keys: Vec::new(),
            task_id: None,
        };
        let do_plan = state
            .preview_remediation_action_with(&do_req, &q_mgr, &j_mgr, &cmd_exec, &env_redir)
            .unwrap();
        assert!(
            do_plan.can_execute,
            "DeliveryOptimization Cache preview must be executable via UAC Helper, blocked: {:?}",
            do_plan.blocked_reason
        );
        assert!(do_plan.requires_elevation);
        assert_eq!(
            do_plan.quarantine_location_mode,
            Some(QuarantineLocationMode::CrossDrive)
        );
        assert!(do_plan
            .preview_commands
            .iter()
            .any(|l| l.contains("UAC Helper")));

        // 2. Empty `pnputil_delete_old_drivers` returns clear Chinese guidance instead of raw English error.
        let pnp_req = RemediationActionRequest {
            volume: "C:".to_string(),
            full_path: r"C:\Windows\System32\DriverStore\FileRepository".to_string(),
            action_kind: RemediationActionKind::Command,
            template_id: Some("pnputil_delete_old_drivers".to_string()),
            template_params: BTreeMap::new(),
            guide: None,
            target_path: None,
            env_var: None,
            env_migration_mode: None,
            clean_mode: None,
            quarantine_policy: None,
            apply_companion_env_redirect: false,
            companion_env_redirect: None,
            confirm_dism_reset_base: None,
            accepted_confirmation_keys: Vec::new(),
            task_id: None,
        };
        let pnp_plan = state
            .preview_remediation_action_with(&pnp_req, &q_mgr, &j_mgr, &cmd_exec, &env_redir)
            .unwrap();
        assert!(!pnp_plan.can_execute);
        assert!(pnp_plan.requires_elevation);
        let reason = pnp_plan.blocked_reason.as_deref().unwrap_or("");
        assert!(
            reason.contains("勾选"),
            "expected Chinese guidance, got: {reason}"
        );
        assert!(!reason.contains("invalid parameter"));

        // 3. `windows_delivery_optimization_clean` command template produces an elevated
        //    executable preview stopping and restarting DoSvc.
        let do_cmd_req = RemediationActionRequest {
            volume: "C:".to_string(),
            full_path: r"C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache".to_string(),
            action_kind: RemediationActionKind::Command,
            template_id: Some("windows_delivery_optimization_clean".to_string()),
            template_params: BTreeMap::new(),
            guide: None,
            target_path: None,
            env_var: None,
            env_migration_mode: None,
            clean_mode: None,
            quarantine_policy: None,
            apply_companion_env_redirect: false,
            companion_env_redirect: None,
            confirm_dism_reset_base: None,
            accepted_confirmation_keys: Vec::new(),
            task_id: None,
        };
        let do_cmd_plan = state
            .preview_remediation_action_with(&do_cmd_req, &q_mgr, &j_mgr, &cmd_exec, &env_redir)
            .unwrap();
        assert!(do_cmd_plan.can_execute);
        assert!(do_cmd_plan.requires_elevation);
        assert!(do_cmd_plan
            .preview_commands
            .iter()
            .any(|l| l.contains("stop DoSvc")));
        assert!(do_cmd_plan
            .preview_commands
            .iter()
            .any(|l| l.contains("start DoSvc")));

        // 4. `build_quarantine_plan_dto` for an all-locked `children_only` directory propagates
        //    locking_processes, omits misleading 0-file preview commands, and uses a concise label.
        let locked_plan = QuarantinePlan {
            orig_path: r"C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache".to_string(),
            canonical_orig_path: r"c:\windows\serviceprofiles\networkservice\appdata\local\microsoft\windows\deliveryoptimization\cache".to_string(),
            destination: core_actions::ResolvedQuarantineDestination {
                location_mode: QuarantineLocationMode::CrossDrive,
                source_volume: "C:".to_string(),
                destination_volume: "D:".to_string(),
                quarantine_root: PathBuf::from(r"D:\.DiskPulseQuarantine"),
                destination_available_bytes: 100 * 1024 * 1024 * 1024,
                selection_reason: "test cross-drive".to_string(),
            },
            size_bytes: 0,
            logical_bytes: 0,
            file_count: 0,
            dir_count: 0,
            immediate_reclaim_bytes: 0,
            staged_pending_bytes: 0,
            retention_days: 7,
            children_only: true,
            skipped_children_count: 13,
            warnings: vec![
                "已自动跳过 13 个正被进程占用的活跃临时子项，源目录本体将保持完整。".to_string(),
            ],
            locking_processes: vec![core_actions::LockingProcess {
                pid: 27280,
                process_start_time_100ns: 1,
                app_name: "Delivery Optimization".to_string(),
                service_short_name: Some("DoSvc".to_string()),
                app_type: core_actions::LockingAppType::Service,
                session_id: 0,
                restartable: true,
                executable_path: Some(r"C:\Windows\System32\svchost.exe".to_string()),
            }],
        };
        let empty_dto = build_quarantine_plan_dto("C:", locked_plan, true, None);
        assert!(!empty_dto.can_execute);
        assert_eq!(empty_dto.blocked_code.as_deref(), Some("nothing_to_clean"));
        assert_eq!(empty_dto.honest_space_label, "当前无可清理子项");
        assert!(empty_dto.preview_commands.is_empty());
        assert_eq!(empty_dto.locking_processes.len(), 1);
        assert_eq!(
            empty_dto.locking_processes[0].service_short_name.as_deref(),
            Some("DoSvc")
        );

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn command_summary_uses_friendly_title_and_volume_reclaim_estimate() {
        assert_eq!(estimate_volume_reclaimed_bytes(None, Some(10_000_000)), 0);
        assert_eq!(
            estimate_volume_reclaimed_bytes(Some(10_000_000), Some(9_000_000)),
            0
        );
        // Sub-1MiB background OS jitter is ignored.
        assert_eq!(
            estimate_volume_reclaimed_bytes(Some(100_000_000), Some(100_500_000)),
            0
        );
        // >= 1MiB free space increase is reported accurately.
        let expected_delta = 1_800_000_000u64;
        assert_eq!(
            estimate_volume_reclaimed_bytes(
                Some(62_000_000_000),
                Some(62_000_000_000 + expected_delta)
            ),
            expected_delta
        );

        let report = CommandExecutionReport {
            template_id: "pnputil_delete_old_drivers".to_string(),
            target_summary: "12 drivers".to_string(),
            requires_elevation: true,
            reclaimed_bytes: 0,
            steps: vec![
                core_actions::CommandStepResult {
                    step_label: "Delete driver package oem12.inf".to_string(),
                    command_preview: "pnputil.exe /delete-driver oem12.inf".to_string(),
                    exit_code: Some(0),
                    stdout: String::new(),
                    stderr: String::new(),
                    success: true,
                },
                core_actions::CommandStepResult {
                    step_label: "Delete driver package oem0.inf".to_string(),
                    command_preview: "pnputil.exe /delete-driver oem0.inf".to_string(),
                    exit_code: Some(0),
                    stdout: String::new(),
                    stderr: String::new(),
                    success: true,
                },
            ],
            vhdx_stats: None,
            wof_report: None,
            msix_outcome: None,
            warnings: Vec::new(),
        };

        let with_delta = format_command_execution_summary(&report, "C:", expected_delta);
        assert!(with_delta.contains("过期旧驱动清理 (pnputil)"));
        assert!(with_delta.contains("共 2 步"));
        assert!(with_delta.contains("C: 可用空间净增约"));
        assert!(!with_delta.contains("pnputil_delete_old_drivers"));

        let no_delta = format_command_execution_summary(&report, "C:", 0);
        assert_eq!(no_delta, "过期旧驱动清理 (pnputil)完成（共 2 步）");
    }

    #[test]
    fn windows_search_rebuild_uses_honest_space_copy_and_friendly_lock_error() {
        assert_eq!(
            command_friendly_title("windows_search_rebuild"),
            "Windows Search 索引重建"
        );
        let label = command_honest_space_label("windows_search_rebuild");
        assert!(label.contains("历史碎片") && label.contains("≠ 可省空间"));

        let warn = command_space_expectation_warning("windows_search_rebuild")
            .expect("windows_search_rebuild must carry an expectation warning");
        assert!(warn.contains("并非全部可省") && warn.contains("重新建立索引"));

        let report = CommandExecutionReport {
            template_id: "windows_search_rebuild".to_string(),
            target_summary: r"C:\ProgramData\Microsoft\Search\Data\Applications\Windows"
                .to_string(),
            requires_elevation: true,
            reclaimed_bytes: 2_400_000_000,
            steps: Vec::new(),
            vhdx_stats: None,
            wof_report: None,
            msix_outcome: None,
            warnings: Vec::new(),
        };
        let summary = format_command_execution_summary(&report, "C:", 0);
        assert!(summary.contains("已移除旧索引") && summary.contains("重新占用部分空间"));
        assert!(!summary.contains("实释"));

        let ipc_err = IpcError::with_detail(
            IpcErrorCode::InternalError,
            "command template 'windows_search_rebuild' execution failed",
            "io error: 另一个程序正在使用此文件，进程无法访问。 (os error 32)",
        );
        let formatted = format_elevated_command_error("windows_search_rebuild", ipc_err);
        assert_eq!(formatted.code, "file_locked");
        assert!(formatted.message.contains("SearchIndexer.exe"));
        assert!(formatted.message.contains("索引选项"));
        assert!(formatted
            .detail
            .as_deref()
            .unwrap_or("")
            .contains("os error 32"));
    }

    #[test]
    fn resolve_explorer_launch_target_validates_paths_and_distinguishes_dir_vs_file() {
        let sandbox = temp_sandbox_dir("open_explorer_test");
        let dir = sandbox.join("models");
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("weights.gguf");
        fs::write(&file, b"demo").unwrap();

        let dir_with_slash = format!("{}\\", dir.display());
        assert_eq!(
            resolve_explorer_launch_target(&dir_with_slash).unwrap(),
            ExplorerLaunchTarget::Directory(dir.display().to_string())
        );
        assert_eq!(
            resolve_explorer_launch_target(&file.display().to_string()).unwrap(),
            ExplorerLaunchTarget::SelectFile(file.display().to_string())
        );

        assert_eq!(
            resolve_explorer_launch_target("").unwrap_err().code,
            "invalid_request"
        );
        assert_eq!(
            resolve_explorer_launch_target("relative\\dir")
                .unwrap_err()
                .code,
            "invalid_request"
        );
        assert_eq!(
            resolve_explorer_launch_target(r"\\server\share\dir")
                .unwrap_err()
                .code,
            "invalid_request"
        );
        assert_eq!(
            resolve_explorer_launch_target("C:\\bad\"quote")
                .unwrap_err()
                .code,
            "invalid_request"
        );
        assert_eq!(
            resolve_explorer_launch_target(&sandbox.join("missing").display().to_string())
                .unwrap_err()
                .code,
            "path_not_found"
        );

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn env_redirect_move_to_target_moves_contents_and_deletes_old_folder() {
        let sandbox = temp_sandbox_dir("env_move_to_target_test");
        let state = build_test_state(&sandbox);
        let src = sandbox.join("old_ollama_models");
        let dst = sandbox.join("new_ollama_models");
        fs::create_dir_all(src.join("blobs")).unwrap();
        fs::write(src.join("blobs").join("model.gguf"), b"weights-payload").unwrap();

        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();
        let vol_probe = MockVolumeProbe::dual_drive(500 * 1024 * 1024, 500 * 1024 * 1024);
        let q_mgr = QuarantineManager::new(&guard, &rm, &vol_probe, QuarantineConfig::default());
        let j_mgr = JunctionManager::new(&guard, &rm, &vol_probe, JunctionConfig::default());
        let cmd_exec = CommandExecutor::new(
            guard.clone(),
            MockProcessRunner::new(),
            MockVhdxCompactor::succeeding(0, 0),
            MockRecycleBinCleaner::new(),
        );
        let env_redir = EnvRedirector::new(
            guard.clone(),
            MockEnvRegistryStore::new(),
            MockEnvBroadcaster::new(),
            MockLockInspector::unlocked(),
            MockVolumeProbe::dual_drive(500 * 1024 * 1024, 500 * 1024 * 1024),
        );

        let src_drive = src
            .to_string_lossy()
            .chars()
            .take(2)
            .collect::<String>()
            .to_ascii_uppercase();
        let req = RemediationActionRequest {
            volume: src_drive,
            full_path: src.display().to_string(),
            action_kind: RemediationActionKind::EnvRedirect,
            template_id: None,
            template_params: BTreeMap::new(),
            guide: None,
            target_path: Some(dst.display().to_string()),
            env_var: Some("OLLAMA_MODELS".to_string()),
            env_migration_mode: Some(EnvMigrationMode::MoveToTarget),
            clean_mode: None,
            quarantine_policy: None,
            apply_companion_env_redirect: false,
            companion_env_redirect: None,
            confirm_dism_reset_base: None,
            accepted_confirmation_keys: Vec::new(),
            task_id: None,
        };

        let plan = state
            .preview_remediation_action_with(&req, &q_mgr, &j_mgr, &cmd_exec, &env_redir)
            .unwrap();
        assert!(plan.can_execute);
        assert!(plan
            .preview_commands
            .iter()
            .any(|l| l.contains("自动删除旧目录")));

        let res = state
            .execute_remediation_action_with(&req, &q_mgr, &j_mgr, &cmd_exec, &env_redir)
            .unwrap();
        assert!(res.success);
        assert!(res.summary.contains("已完成搬家并删除旧目录"));
        assert!(res
            .steps
            .iter()
            .any(|s| s.label.contains("已自动删除旧目录")));
        assert!(!src.exists(), "old folder must be deleted after move");
        assert_eq!(
            fs::read(dst.join("blobs").join("model.gguf")).unwrap(),
            b"weights-payload"
        );

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn single_safe_item_supports_direct_delete_and_blocks_non_safe_paths() {
        let sandbox = temp_sandbox_dir("single_direct_delete");
        let state = build_test_state(&sandbox);
        let safe_dir = sandbox.join("safe_single_cache");
        let unknown_dir = sandbox.join("unknown_single_dir");
        fs::create_dir_all(safe_dir.join("sub")).unwrap();
        fs::create_dir_all(&unknown_dir).unwrap();
        fs::write(safe_dir.join("sub").join("cache.bin"), vec![9u8; 4096]).unwrap();
        fs::write(unknown_dir.join("mystery.bin"), vec![5u8; 2048]).unwrap();

        // Register a verified backend Safe rule for `safe_dir` only.
        let user_rules_dir = state.data_dir().user_rules_dir();
        fs::create_dir_all(&user_rules_dir).unwrap();
        let rule_yaml = format!(
            "rules:\n  - id: test-single-direct-safe\n    name: 单条直清测试缓存\n    category: dev\n    risk_level: safe\n    match:\n      paths:\n        - {:?}\n    explain:\n      summary: 可自动重建的测试缓存\n      impact: 删除后按需重建\n    actions:\n      - type: quarantine\n        label: 移入隔离区清理\n",
            safe_dir.display().to_string()
        );
        fs::write(
            user_rules_dir.join("test-single-direct-safe.yaml"),
            rule_yaml,
        )
        .unwrap();
        state.reload_rules_and_reclassify().unwrap();

        let drive = safe_dir
            .to_string_lossy()
            .chars()
            .take(2)
            .collect::<String>()
            .to_ascii_uppercase();
        let guard = PathGuard::from_user_context(state.user_context());
        let unlocked = MockLockInspector::unlocked();
        let probe = MockVolumeProbe::new(vec![VolumeCandidate::fixed(&drive, 100 * 1024 * 1024)]);
        let q_mgr = QuarantineManager::new(&guard, &unlocked, &probe, QuarantineConfig::default());
        let j_mgr = JunctionManager::new(&guard, &unlocked, &probe, JunctionConfig::default());
        let cmd_exec = CommandExecutor::new(
            guard.clone(),
            MockProcessRunner::new(),
            MockVhdxCompactor::succeeding(0, 0),
            MockRecycleBinCleaner::new(),
        );
        let env_redir = EnvRedirector::new(
            guard.clone(),
            MockEnvRegistryStore::new(),
            MockEnvBroadcaster::new(),
            unlocked.clone(),
            probe.clone(),
        );

        // 1. Verified 🟢 Safe target supports DirectDelete dry-run & execution (immediate reclaim, no quarantine item).
        let safe_req = RemediationActionRequest {
            volume: drive.clone(),
            full_path: safe_dir.display().to_string(),
            action_kind: RemediationActionKind::Quarantine,
            template_id: None,
            template_params: BTreeMap::new(),
            guide: None,
            target_path: None,
            env_var: None,
            env_migration_mode: None,
            clean_mode: Some(BatchCleanMode::DirectDelete),
            quarantine_policy: None,
            apply_companion_env_redirect: true,
            companion_env_redirect: Some(CompanionEnvRedirectInput {
                env_var: "TEST_DIRECT_CACHE_DIR".to_string(),
                target_path: sandbox.join("redirected_cache").display().to_string(),
            }),
            confirm_dism_reset_base: None,
            accepted_confirmation_keys: Vec::new(),
            task_id: None,
        };
        let plan = state
            .preview_remediation_action_with(&safe_req, &q_mgr, &j_mgr, &cmd_exec, &env_redir)
            .unwrap();
        assert!(
            plan.can_execute,
            "safe direct delete preview should succeed: {:?}",
            plan.blocked_reason
        );
        assert_eq!(plan.clean_mode, Some(BatchCleanMode::DirectDelete));
        assert!(plan.immediate_reclaim_bytes >= 4096);
        assert_eq!(plan.staged_pending_bytes, 0);
        assert!(plan.quarantine_location_mode.is_none());
        assert!(plan.quarantine_destination.is_none());
        assert!(plan.honest_space_label.contains("直接实释"));
        assert!(plan
            .preview_commands
            .iter()
            .any(|l| l.contains("Direct Delete")));

        let res = state
            .execute_remediation_action_with(&safe_req, &q_mgr, &j_mgr, &cmd_exec, &env_redir)
            .unwrap();
        assert!(res.success);
        assert_eq!(res.clean_mode, Some(BatchCleanMode::DirectDelete));
        assert!(res.immediate_reclaim_bytes >= 4096);
        assert_eq!(res.staged_pending_bytes, 0);
        assert!(res.quarantine_location_mode.is_none());
        assert!(res.quarantine_item_id.is_none());
        assert!(res.companion_env_applied);
        assert!(
            !safe_dir.exists(),
            "safe target must be permanently removed"
        );

        // Quarantine ledger must remain empty (nothing staged to quarantine), while audit_logs records DirectDelete.
        let q_store = QuarantineStore::open_in_data_dir(state.data_dir()).unwrap();
        assert_eq!(q_store.summary(None).unwrap().active_count, 0);
        let audit = AuditLogStore::open_in_data_dir(state.data_dir()).unwrap();
        let logs = audit.list(&AuditLogFilter::default()).unwrap();
        assert!(logs
            .iter()
            .any(|l| l.action_type == AuditActionType::DirectDelete));

        // 2. Non-safe (Unknown) path MUST be rejected by DirectDelete guardrail in both preview and execute.
        let unknown_req = RemediationActionRequest {
            volume: drive,
            full_path: unknown_dir.display().to_string(),
            action_kind: RemediationActionKind::Quarantine,
            template_id: None,
            template_params: BTreeMap::new(),
            guide: None,
            target_path: None,
            env_var: None,
            env_migration_mode: None,
            clean_mode: Some(BatchCleanMode::DirectDelete),
            quarantine_policy: None,
            apply_companion_env_redirect: false,
            companion_env_redirect: None,
            confirm_dism_reset_base: None,
            accepted_confirmation_keys: Vec::new(),
            task_id: None,
        };
        let blocked_plan = state
            .preview_remediation_action_with(&unknown_req, &q_mgr, &j_mgr, &cmd_exec, &env_redir)
            .unwrap();
        assert!(!blocked_plan.can_execute);
        assert_eq!(
            blocked_plan.blocked_code.as_deref(),
            Some("direct_delete_not_allowed")
        );

        let err = state
            .execute_remediation_action_with(&unknown_req, &q_mgr, &j_mgr, &cmd_exec, &env_redir)
            .unwrap_err();
        assert_eq!(err.code, "direct_delete_not_allowed");
        assert!(
            unknown_dir.exists(),
            "blocked unknown directory must remain untouched"
        );

        // 3. Elevated Safe path (DeliveryOptimization\Cache) returns an executable UAC-deferred DirectDelete preview.
        let do_direct_req = RemediationActionRequest {
            volume: "C:".to_string(),
            full_path: r"C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache".to_string(),
            action_kind: RemediationActionKind::Quarantine,
            template_id: None,
            template_params: BTreeMap::new(),
            guide: None,
            target_path: None,
            env_var: None,
            env_migration_mode: None,
            clean_mode: Some(BatchCleanMode::DirectDelete),
            quarantine_policy: None,
            apply_companion_env_redirect: false,
            companion_env_redirect: None,
            confirm_dism_reset_base: None,
            accepted_confirmation_keys: Vec::new(),
            task_id: None,
        };
        let do_plan = state
            .preview_remediation_action_with(&do_direct_req, &q_mgr, &j_mgr, &cmd_exec, &env_redir)
            .unwrap();
        assert!(do_plan.can_execute);
        assert!(do_plan.requires_elevation);
        assert_eq!(do_plan.clean_mode, Some(BatchCleanMode::DirectDelete));
        assert!(do_plan
            .preview_commands
            .iter()
            .any(|l| l.contains("UAC Helper · Direct Delete")));

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn migrate_preview_and_execute_allow_preexisting_empty_folder_and_localize_nonempty_block() {
        let sandbox = temp_sandbox_dir("migrate_empty_folder");
        let state = build_test_state(&sandbox);
        let src_dir = sandbox.join("src_models");
        let empty_dst = sandbox.join("user_created_empty_dst");
        let nonempty_dst = sandbox.join("user_nonempty_dst");

        fs::create_dir_all(&src_dir).unwrap();
        fs::write(src_dir.join("weights.bin"), vec![7u8; 4096]).unwrap();
        fs::create_dir_all(&empty_dst).unwrap();
        fs::create_dir_all(&nonempty_dst).unwrap();
        fs::write(nonempty_dst.join("keep.txt"), b"important").unwrap();

        let drive = sandbox
            .to_string_lossy()
            .chars()
            .take(2)
            .collect::<String>()
            .to_ascii_uppercase();

        let guard = PathGuard::from_user_context(state.user_context());
        let unlocked = MockLockInspector::unlocked();
        let probe = MockVolumeProbe::new(vec![VolumeCandidate::fixed(&drive, 100 * 1024 * 1024)]);
        let q_mgr = QuarantineManager::new(&guard, &unlocked, &probe, QuarantineConfig::default());
        let j_mgr = JunctionManager::new(&guard, &unlocked, &probe, JunctionConfig::default());
        let cmd_exec = CommandExecutor::new(
            guard.clone(),
            MockProcessRunner::new(),
            MockVhdxCompactor::succeeding(0, 0),
            MockRecycleBinCleaner::new(),
        );
        let env_redir = EnvRedirector::new(
            guard.clone(),
            MockEnvRegistryStore::new(),
            MockEnvBroadcaster::new(),
            unlocked.clone(),
            probe.clone(),
        );

        // 1. Pre-existing non-empty target -> blocked with clear Chinese message.
        let blocked_req = RemediationActionRequest {
            volume: drive.clone(),
            full_path: src_dir.display().to_string(),
            action_kind: RemediationActionKind::Migrate,
            template_id: None,
            template_params: BTreeMap::new(),
            guide: None,
            target_path: Some(nonempty_dst.display().to_string()),
            env_var: None,
            env_migration_mode: None,
            clean_mode: None,
            quarantine_policy: None,
            apply_companion_env_redirect: false,
            companion_env_redirect: None,
            confirm_dism_reset_base: None,
            accepted_confirmation_keys: Vec::new(),
            task_id: None,
        };
        let blocked_plan = state
            .preview_remediation_action_with(&blocked_req, &q_mgr, &j_mgr, &cmd_exec, &env_redir)
            .unwrap();
        assert!(!blocked_plan.can_execute);
        assert_eq!(
            blocked_plan.blocked_code.as_deref(),
            Some("junction_target_occupied")
        );
        assert!(
            blocked_plan
                .blocked_reason
                .as_deref()
                .unwrap_or("")
                .contains("已存在且非空"),
            "unexpected blocked_reason: {:?}",
            blocked_plan.blocked_reason
        );

        // 2. Pre-existing EMPTY target -> dry-run passes and execution succeeds.
        let ok_req = RemediationActionRequest {
            target_path: Some(empty_dst.display().to_string()),
            ..blocked_req
        };
        let ok_plan = state
            .preview_remediation_action_with(&ok_req, &q_mgr, &j_mgr, &cmd_exec, &env_redir)
            .unwrap();
        assert!(
            ok_plan.can_execute,
            "empty target folder should pass migrate preview: {:?}",
            ok_plan.blocked_reason
        );

        let exec_res = state
            .execute_remediation_action_with(&ok_req, &q_mgr, &j_mgr, &cmd_exec, &env_redir)
            .unwrap();
        assert!(exec_res.success);
        assert!(exec_res.junction_entry_id.is_some());
        assert!(empty_dst.join("weights.bin").exists());
        assert!(core_actions::is_junction(&src_dir).unwrap());

        // Cleanup Junction safely before removing temp sandbox.
        core_actions::remove_junction(&src_dir).unwrap();
        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e2_2_junction_migrate_streams_progress_and_cancel_rolls_back_source_intact() {
        let sandbox = temp_sandbox_dir("e22_junction_cancel");
        let state = Arc::new(build_test_state(&sandbox));
        let src_dir = sandbox.join("src_models");
        fs::create_dir_all(&src_dir).unwrap();
        for i in 0..8 {
            fs::write(
                src_dir.join(format!("shard_{i}.bin")),
                vec![0xABu8; 8 * 1024],
            )
            .unwrap();
        }
        let dst_dir = sandbox.join("dst_models");

        let drive = sandbox
            .to_string_lossy()
            .chars()
            .take(2)
            .collect::<String>()
            .to_ascii_uppercase();

        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();
        let vol_probe =
            MockVolumeProbe::new(vec![VolumeCandidate::fixed(&drive, 100 * 1024 * 1024)]);
        let q_mgr = QuarantineManager::new(&guard, &rm, &vol_probe, QuarantineConfig::default());
        let j_mgr = JunctionManager::new(&guard, &rm, &vol_probe, JunctionConfig::default());
        let cmd_exec = CommandExecutor::new(
            guard.clone(),
            MockProcessRunner::new(),
            MockVhdxCompactor::succeeding(0, 0),
            MockRecycleBinCleaner::new(),
        );
        let env_redir = EnvRedirector::new(
            guard.clone(),
            MockEnvRegistryStore::new(),
            MockEnvBroadcaster::new(),
            rm.clone(),
            vol_probe.clone(),
        );

        let task_id = "migrate-cancel-task-1".to_string();
        let req = RemediationActionRequest {
            volume: drive,
            full_path: src_dir.display().to_string(),
            action_kind: RemediationActionKind::Migrate,
            template_id: None,
            template_params: BTreeMap::new(),
            guide: None,
            target_path: Some(dst_dir.display().to_string()),
            env_var: None,
            env_migration_mode: None,
            clean_mode: None,
            quarantine_policy: None,
            apply_companion_env_redirect: false,
            companion_env_redirect: None,
            confirm_dism_reset_base: None,
            accepted_confirmation_keys: Vec::new(),
            task_id: Some(task_id.clone()),
        };

        let events = Arc::new(std::sync::Mutex::new(
            Vec::<OperationProgressEventDto>::new(),
        ));
        let events_cb = Arc::clone(&events);
        let state_cb = Arc::clone(&state);
        let task_id_cb = task_id.clone();

        let err = state
            .execute_remediation_action_with_progress_and_cancel(
                &req,
                &q_mgr,
                &j_mgr,
                &cmd_exec,
                &env_redir,
                move |evt| {
                    if evt.phase == "copying" {
                        let _ = state_cb.cancel_operation(&task_id_cb);
                    }
                    events_cb.lock().unwrap().push(evt);
                },
            )
            .unwrap_err();

        assert_eq!(err.code, "operation_cancelled");
        let captured = events.lock().unwrap();
        assert!(captured
            .iter()
            .all(|e| e.operation_kind == "junction_migrate"));
        assert!(captured
            .iter()
            .any(|e| e.phase == "copying" && e.cancellable));
        assert_eq!(captured.last().map(|e| e.phase.as_str()), Some("cancelled"));
        assert!(src_dir.join("shard_0.bin").exists());
        assert!(src_dir.join("shard_7.bin").exists());
        assert!(!core_actions::is_junction(&src_dir).unwrap());
        assert!(!core_actions::junction_staging_path(&dst_dir)
            .unwrap()
            .exists());
        assert!(!state.cancel_operation(&task_id).unwrap());

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e25_graceful_close_blocks_system_and_self_processes_and_writes_audit_log() {
        let sandbox = temp_sandbox_dir("e25_graceful_close");
        let state = build_test_state(&sandbox);
        let locked_dir = sandbox.join("locked_cache");
        fs::create_dir_all(&locked_dir).unwrap();
        fs::write(locked_dir.join("active.dat"), b"locked").unwrap();

        let self_pid = std::process::id();
        let ctx = ProcessCloseContext {
            current_pid: self_pid,
            current_session_id: 1,
            current_user_sid: "S-1-5-21-1000-2000-3000-1001".to_string(),
            helper_pid: Some(self_pid.saturating_add(100)),
            windir: r"C:\Windows".to_string(),
        };

        let start_ft: u64 = 134_012_345_678_901_234;
        let system_proc = LockingProcess {
            pid: 777,
            process_start_time_100ns: start_ft,
            app_name: "svchost.exe".to_string(),
            service_short_name: Some("wuauserv".to_string()),
            app_type: core_actions::LockingAppType::Service,
            session_id: 0,
            restartable: false,
            executable_path: Some(r"C:\Windows\System32\svchost.exe".to_string()),
        };

        // 1. DTO encodes 64-bit FILETIME as decimal string and marks system service non-closable.
        let dto = LockingProcessDto::from_process(system_proc.clone(), &ctx);
        assert_eq!(dto.process_start_time_100ns, "134012345678901234");
        assert!(!dto.can_graceful_close);
        assert!(dto.close_block_reason.is_some());

        // 2. Invalid or zero start_time is rejected immediately.
        let bad_ts = state
            .graceful_close_locking_process_with(
                777,
                "not-a-number",
                &locked_dir.display().to_string(),
                Some(1000),
                &MockLockInspector::locked_with(vec![system_proc.clone()]),
                &ctx,
            )
            .expect_err("non-numeric start time must fail");
        assert_eq!(bad_ts.code, "invalid_request");

        // 3. System service process is blocked by ProcessCloseGuard and recorded in immutable audit_logs.
        let mock_rm = MockLockInspector::locked_with(vec![system_proc]);
        let res = state
            .graceful_close_locking_process_with(
                777,
                &start_ft.to_string(),
                &locked_dir.display().to_string(),
                Some(1000),
                &mock_rm,
                &ctx,
            )
            .unwrap();
        assert_eq!(res.outcome, "blocked");
        assert_eq!(res.remaining_locking_processes.len(), 1);
        assert!(!res.remaining_locking_processes[0].can_graceful_close);

        let audit = AuditLogStore::open_in_data_dir(state.data_dir()).unwrap();
        let logs = audit
            .list(&core_actions::AuditLogFilter {
                action_type: Some(AuditActionType::GracefulProcessClose),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(logs.len(), 1);
        assert!(!logs[0].success);
        assert!(logs[0].detail.contains("outcome=blocked"));

        // 4. When Restart Manager no longer reports the matching (pid, start_time), returns exited cleanly.
        let gone_res = state
            .graceful_close_locking_process_with(
                777,
                &(start_ft + 99).to_string(),
                &locked_dir.display().to_string(),
                Some(1000),
                &MockLockInspector::unlocked(),
                &ctx,
            )
            .unwrap();
        assert_eq!(gone_res.outcome, "exited");
        assert!(gone_res.remaining_locking_processes.is_empty());

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e31_graceful_close_batch_enforces_limit_dedup_guardrails_and_per_item_audit_logs() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingLockInspector {
            processes: Vec<LockingProcess>,
            calls: AtomicUsize,
        }

        impl LockInspector for CountingLockInspector {
            fn inspect_path(
                &self,
                target_path: &Path,
                _options: &LockCheckOptions,
            ) -> Result<core_actions::LockCheckReport, ActionError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(core_actions::LockCheckReport {
                    target_path: target_path.to_path_buf(),
                    scanned_file_count: 1,
                    truncated: false,
                    processes: self.processes.clone(),
                    reboot_reasons: 0,
                })
            }

            fn inspect_files(
                &self,
                target_path: &Path,
                files: &[PathBuf],
                _options: &LockCheckOptions,
            ) -> Result<core_actions::LockCheckReport, ActionError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(core_actions::LockCheckReport {
                    target_path: target_path.to_path_buf(),
                    scanned_file_count: files.len(),
                    truncated: false,
                    processes: self.processes.clone(),
                    reboot_reasons: 0,
                })
            }
        }

        let sandbox = temp_sandbox_dir("e31_graceful_close_batch");
        let state = build_test_state(&sandbox);
        let locked_dir = sandbox.join("locked_batch");
        fs::create_dir_all(&locked_dir).unwrap();
        fs::write(locked_dir.join("active.dat"), b"locked").unwrap();
        let locked_dir_str = locked_dir.display().to_string();

        let self_pid = std::process::id();
        let ctx = ProcessCloseContext {
            current_pid: self_pid,
            current_session_id: 1,
            current_user_sid: "S-1-5-21-1000-2000-3000-1001".to_string(),
            helper_pid: Some(self_pid.saturating_add(100)),
            windir: r"C:\Windows".to_string(),
        };

        // 1. Empty target list rejected.
        let empty_err = state
            .graceful_close_locking_processes_batch_with(
                vec![],
                &locked_dir_str,
                None,
                &MockLockInspector::unlocked(),
                &ctx,
            )
            .expect_err("empty targets must fail");
        assert_eq!(empty_err.code, "invalid_request");

        // 2. Exceeding MAX_GRACEFUL_CLOSE_BATCH_TARGETS (16 unique) rejected.
        let too_many: Vec<GracefulCloseTargetInput> = (1..=17)
            .map(|i| GracefulCloseTargetInput {
                pid: 10_000 + i,
                process_start_time_100ns: (134_000_000_000_000_000u64 + u64::from(i)).to_string(),
            })
            .collect();
        let cap_err = state
            .graceful_close_locking_processes_batch_with(
                too_many,
                &locked_dir_str,
                None,
                &MockLockInspector::unlocked(),
                &ctx,
            )
            .expect_err(">16 unique targets must fail");
        assert_eq!(cap_err.code, "invalid_request");

        // 3. Mixed batch: duplicate entry is deduped, system service + self PID blocked,
        //    unmatched PID reported exited; Restart Manager queried exactly twice (1 initial + 1 final).
        let svc_ft: u64 = 134_012_345_678_901_234;
        let self_ft: u64 = 134_012_345_678_901_555;
        let gone_ft: u64 = 134_012_345_678_901_999;

        let system_proc = LockingProcess {
            pid: 777,
            process_start_time_100ns: svc_ft,
            app_name: "svchost.exe".to_string(),
            service_short_name: Some("wuauserv".to_string()),
            app_type: core_actions::LockingAppType::Service,
            session_id: 0,
            restartable: false,
            executable_path: Some(r"C:\Windows\System32\svchost.exe".to_string()),
        };
        let self_proc = LockingProcess {
            pid: self_pid,
            process_start_time_100ns: self_ft,
            app_name: "diskpulse.exe".to_string(),
            service_short_name: None,
            app_type: core_actions::LockingAppType::MainWindow,
            session_id: 1,
            restartable: false,
            executable_path: Some(r"D:\Tools\diskpulse.exe".to_string()),
        };

        let counting_rm = CountingLockInspector {
            processes: vec![system_proc, self_proc],
            calls: AtomicUsize::new(0),
        };

        let batch_res = state
            .graceful_close_locking_processes_batch_with(
                vec![
                    GracefulCloseTargetInput {
                        pid: 777,
                        process_start_time_100ns: svc_ft.to_string(),
                    },
                    // Exact duplicate must be deduplicated
                    GracefulCloseTargetInput {
                        pid: 777,
                        process_start_time_100ns: svc_ft.to_string(),
                    },
                    GracefulCloseTargetInput {
                        pid: self_pid,
                        process_start_time_100ns: self_ft.to_string(),
                    },
                    GracefulCloseTargetInput {
                        pid: 42424,
                        process_start_time_100ns: gone_ft.to_string(),
                    },
                ],
                &locked_dir_str,
                Some(500),
                &counting_rm,
                &ctx,
            )
            .unwrap();

        assert_eq!(counting_rm.calls.load(Ordering::SeqCst), 2);
        assert_eq!(batch_res.results.len(), 3);
        assert_eq!(batch_res.blocked_count, 2);
        assert_eq!(batch_res.exited_count, 1);
        assert_eq!(batch_res.still_running_count, 0);
        assert_eq!(batch_res.no_window_count, 0);
        assert_eq!(batch_res.remaining_locking_processes.len(), 2);
        assert_eq!(batch_res.results[0].outcome, "blocked");
        assert_eq!(batch_res.results[1].outcome, "blocked");
        assert_eq!(batch_res.results[2].outcome, "exited");
        assert!(batch_res.summary.contains("已安全退出 1 个"));
        assert!(batch_res.summary.contains("安全策略拦截 2 个"));

        let audit = AuditLogStore::open_in_data_dir(state.data_dir()).unwrap();
        let logs = audit
            .list(&core_actions::AuditLogFilter {
                action_type: Some(AuditActionType::GracefulProcessClose),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(logs.len(), 3);
        assert_eq!(logs.iter().filter(|l| l.success).count(), 1);
        assert_eq!(logs.iter().filter(|l| !l.success).count(), 2);

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn batch_clean_immediately_reconciles_cached_scan_and_home_overview() {
        let sandbox = temp_sandbox_dir("batch_reconcile_cache");
        let state = build_test_state(&sandbox);

        let dir_clean = sandbox.join("reconcile_cache_clean");
        let dir_keep = sandbox.join("reconcile_cache_keep");
        fs::create_dir_all(&dir_clean).unwrap();
        fs::create_dir_all(&dir_keep).unwrap();
        fs::write(dir_clean.join("big.tmp"), vec![7u8; 64 * 1024]).unwrap();
        fs::write(dir_keep.join("keep.dat"), vec![9u8; 16 * 1024]).unwrap();

        let drive = dir_clean
            .to_string_lossy()
            .chars()
            .take(2)
            .collect::<String>()
            .to_ascii_uppercase();

        let user_rules_dir = state.data_dir().user_rules_dir();
        fs::create_dir_all(&user_rules_dir).unwrap();
        let rule_yaml = format!(
            "rules:\n  - id: test-reconcile-clean\n    name: 测试待清理缓存\n    category: system\n    risk_level: safe\n    match:\n      paths:\n        - {:?}\n    explain:\n      summary: 测试缓存\n      impact: 可安全删除\n    actions:\n      - type: quarantine\n        label: 隔离清理\n",
            dir_clean.display().to_string()
        );
        fs::write(user_rules_dir.join("test-reconcile-clean.yaml"), rule_yaml).unwrap();
        state.reload_rules_and_reclassify().unwrap();

        // Walk the real sandbox directory so `tree.find_by_path(&dir_clean)` resolves directly to disk.
        let tree = core_mft::walk_directory_tree(
            &sandbox,
            &sandbox.to_string_lossy(),
            &core_mft::WalkOptions::default(),
        )
        .unwrap();
        let initial_alloc = tree.stats().file_allocated;
        let clean_node_id = tree.find_by_path(&dir_clean.to_string_lossy()).unwrap();
        let clean_alloc = tree.get(clean_node_id).unwrap().allocated_bytes;
        assert!(clean_alloc > 0);
        assert!(initial_alloc > clean_alloc);

        let dir_hash_index = crate::state::build_dir_hash_index(&tree);
        let engine = state.rule_engine().read().unwrap();
        let cls = engine.classify_tree_with_inventory(
            &tree,
            &core_rules::InstalledSoftwareInventory::default(),
            &core_rules::OrphanConfig::default(),
        );
        let indices = crate::explorer::build_classification_indices(&tree, &cls, &engine);
        drop(engine);

        let total_used_before = initial_alloc + 100_000;
        let summary = core_protocol::VolumeSummary {
            volume: drive.clone(),
            label: Some("Test".to_string()),
            filesystem: Some("NTFS".to_string()),
            scan_mode: core_protocol::ScanMode::WalkFallback,
            total_capacity: 1_000_000_000,
            free_bytes: 1_000_000_000 - total_used_before,
            total_used: total_used_before,
            file_allocated: initial_alloc,
            ghost_bytes: total_used_before - initial_alloc,
            meta_file_bytes: 0,
            total_files: tree.stats().total_files,
            total_dirs: tree.stats().total_dirs,
            scanned_at: 1_700_000_000_000,
            scan_duration_ms: 10,
            ghost_breakdown: core_protocol::GhostBreakdown::from_ghost_and_vss(
                total_used_before - initial_alloc,
                None,
            ),
            system_highlights: Vec::new(),
        };

        state.cached_scans().write().unwrap().insert(
            drive.clone(),
            crate::state::CachedVolumeScan {
                summary,
                tree,
                dir_hash_index,
                classification: Some(cls),
                class_by_node: indices.class_by_node,
                class_by_norm_path: indices.class_by_norm_path,
                risk_ancestor_mask: indices.risk_ancestor_mask,
                subtree_summaries: indices.subtree_summaries,
                software_index: Arc::new(core_rules::SoftwareAttributionIndex::build(
                    &core_rules::InstalledSoftwareInventory::default(),
                )),
                attributions_by_node: std::collections::HashMap::new(),
                fallback_reason: None,
                auto_snapshot_id: None,
                scan_generation: 1,
            },
        );

        let before_overview = state
            .build_home_overview_with_volumes(&drive, None, &[])
            .unwrap();
        assert_eq!(
            before_overview.summary.as_ref().unwrap().file_allocated,
            initial_alloc
        );
        assert!(before_overview.quick_wins.iter().any(|qw| qw
            .full_path
            .eq_ignore_ascii_case(&dir_clean.to_string_lossy())));

        let guard = PathGuard::from_user_context(state.user_context());
        let probe = MockVolumeProbe::new(vec![VolumeCandidate::fixed(&drive, 100 * 1024 * 1024)]);
        let unlocked = MockLockInspector::unlocked();
        let q_mgr = QuarantineManager::new(&guard, &unlocked, &probe, QuarantineConfig::default());

        let clean_req = BatchSafeCleanRequest {
            volume: drive.clone(),
            clean_mode: BatchCleanMode::DirectDelete,
            quarantine_policy: None,
            items: vec![BatchCleanTargetInput {
                path_hash: "0000000000000001".to_string(),
                full_path: dir_clean.display().to_string(),
                identity: Some("测试待清理缓存".to_string()),
                risk_state: RiskStateDto::Safe,
                allocated_bytes: clean_alloc,
            }],
        };

        let res = state
            .execute_batch_safe_clean_with(&clean_req, &q_mgr)
            .unwrap();
        assert_eq!(res.succeeded_count, 1);
        assert!(!dir_clean.exists());

        // Immediately after batch clean (with NO rescan), cached_scans & HomeOverview must reflect
        // the removed cache folder and reduced byte totals with consistent accounting!
        let after_overview = state
            .build_home_overview_with_volumes(&drive, None, &[])
            .unwrap();
        let after_summary = after_overview.summary.as_ref().unwrap();
        assert_eq!(after_summary.file_allocated, initial_alloc - clean_alloc);
        assert!(after_summary.is_accounting_consistent());
        assert!(!after_overview.quick_wins.iter().any(|qw| qw
            .full_path
            .eq_ignore_ascii_case(&dir_clean.to_string_lossy())));
        assert_eq!(after_overview.reclaimable_estimate_bytes, 0);

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn migration_advisory_covers_install_body_attributed_data_store_app_and_junction_warnings() {
        use core_rules::{InstalledSoftwareInventory, UninstallEntry, UninstallSource};

        let sandbox = temp_sandbox_dir("migration_advisory");
        let state = build_test_state(&sandbox);
        let root = sandbox.join("fake_c");

        let write_file = |rel: &str, size: usize| {
            let path = root.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, vec![1u8; size]).unwrap();
        };

        // 1. Installed program body under Program Files\CustomNote Studio
        write_file(r"Program Files\CustomNote Studio\app.exe", 64 * 1024);
        write_file(r"Program Files\CustomNote Studio\core.dll", 32 * 1024);
        write_file(r"Program Files\CustomNote Studio\README.txt", 1024);

        // 2. Attributed software data under C:\Users\TestDev\AppData\Roaming\CustomNote Studio
        write_file(
            r"Users\TestDev\AppData\Roaming\CustomNote Studio\vault.db",
            128 * 1024,
        );

        // 3. Store app package under C:\Users\TestDev\AppData\Local\Packages\Demo.StoreApp_8wekyb3d8bbwe
        write_file(
            r"Users\TestDev\AppData\Local\Packages\Demo.StoreApp_8wekyb3d8bbwe\LocalState\data.bin",
            32 * 1024,
        );

        let tree =
            core_mft::walk_directory_tree(&root, "C:", &core_mft::WalkOptions::default()).unwrap();
        let file_allocated = tree.stats().file_allocated;
        let summary = core_protocol::VolumeSummary {
            volume: "C:".to_string(),
            label: Some("OS".to_string()),
            filesystem: Some("NTFS".to_string()),
            scan_mode: core_protocol::ScanMode::WalkFallback,
            total_capacity: 500 * 1024 * 1024 * 1024,
            free_bytes: 200 * 1024 * 1024 * 1024,
            total_used: file_allocated,
            file_allocated,
            ghost_bytes: 0,
            meta_file_bytes: 0,
            total_files: tree.stats().total_files,
            total_dirs: tree.stats().total_dirs,
            scanned_at: 1_765_000_000_000,
            scan_duration_ms: 10,
            ghost_breakdown: core_protocol::GhostBreakdown::from_ghost_and_vss(0, Some(0)),
            system_highlights: Vec::new(),
        };

        let inventory = InstalledSoftwareInventory::from_entries(
            vec![UninstallEntry {
                registry_key: "CustomNoteStudio".to_string(),
                display_name: Some("CustomNote Studio".to_string()),
                publisher: Some("CustomNote Inc.".to_string()),
                install_location: Some(r"C:\Program Files\CustomNote Studio".to_string()),
                display_icon: None,
                uninstall_string: None,
                is_system_component: false,
                source: UninstallSource::Hklm64,
            }],
            Vec::new(),
        );
        state
            .ingest_scan_result(
                "C:".to_string(),
                summary,
                tree,
                None,
                false,
                None,
                &inventory,
            )
            .unwrap();

        let volumes = vec![
            VolumeDriveInfo {
                volume: "C:".to_string(),
                label: Some("OS".to_string()),
                filesystem: Some("NTFS".to_string()),
                drive_type: "fixed".to_string(),
                total_capacity: 500 * 1024 * 1024 * 1024,
                free_bytes: 200 * 1024 * 1024 * 1024,
                total_used: 300 * 1024 * 1024 * 1024,
                is_ntfs: true,
                is_system_drive: true,
            },
            VolumeDriveInfo {
                volume: "D:".to_string(),
                label: Some("Data".to_string()),
                filesystem: Some("NTFS".to_string()),
                drive_type: "fixed".to_string(),
                total_capacity: 1000 * 1024 * 1024 * 1024,
                free_bytes: 600 * 1024 * 1024 * 1024,
                total_used: 400 * 1024 * 1024 * 1024,
                is_ntfs: true,
                is_system_drive: false,
            },
            VolumeDriveInfo {
                volume: "E:".to_string(),
                label: Some("USB".to_string()),
                filesystem: Some("exFAT".to_string()),
                drive_type: "removable".to_string(),
                total_capacity: 128 * 1024 * 1024 * 1024,
                free_bytes: 100 * 1024 * 1024 * 1024,
                total_used: 28 * 1024 * 1024 * 1024,
                is_ntfs: false,
                is_system_drive: false,
            },
        ];

        // 1. Install body: native reinstall guide first, Junction second (Caution), Quarantine last.
        let install_insp = state
            .inspect_remediation_target_with_volumes(
                "C:",
                None,
                Some(r"C:\Program Files\CustomNote Studio"),
                None,
                &volumes,
            )
            .unwrap();
        let install_adv = install_insp
            .migration_advisory
            .as_ref()
            .expect("install body should have migration_advisory");
        assert_eq!(
            install_adv.scenario,
            MigrationAdvisoryScenarioDto::InstallBody
        );
        assert_eq!(
            install_adv.junction_suitability,
            JunctionSuitabilityDto::Caution
        );
        assert_eq!(install_insp.actions.len(), 3);
        assert_eq!(
            install_insp.actions[0].kind,
            RemediationActionKind::NativeMove
        );
        assert_eq!(install_insp.actions[1].kind, RemediationActionKind::Migrate);
        assert!(install_insp.actions[1].requires_elevation);
        assert_eq!(
            install_insp.actions[2].kind,
            RemediationActionKind::Quarantine
        );

        // 2. Attributed software data: Junction first (Recommended), Quarantine second.
        let data_insp = state
            .inspect_remediation_target_with_volumes(
                "C:",
                None,
                Some(r"C:\Users\TestDev\AppData\Roaming\CustomNote Studio"),
                None,
                &volumes,
            )
            .unwrap();
        let data_adv = data_insp
            .migration_advisory
            .as_ref()
            .expect("attributed data should have migration_advisory");
        assert_eq!(
            data_adv.scenario,
            MigrationAdvisoryScenarioDto::AttributedSoftwareData
        );
        assert_eq!(
            data_adv.junction_suitability,
            JunctionSuitabilityDto::Recommended
        );
        assert_eq!(data_insp.actions[0].kind, RemediationActionKind::Migrate);
        assert_eq!(data_insp.actions[1].kind, RemediationActionKind::Quarantine);

        // 3. Store app under AppData\Local\Packages: Forbidden, zero actions, StoreAppProtected advisory.
        let store_insp = state
            .inspect_remediation_target_with_volumes(
                "C:",
                None,
                Some(r"C:\Users\TestDev\AppData\Local\Packages\Demo.StoreApp_8wekyb3d8bbwe"),
                None,
                &volumes,
            )
            .unwrap();
        assert_eq!(store_insp.risk_state, RiskStateDto::Forbidden);
        assert!(store_insp.actions.is_empty());
        let store_adv = store_insp.migration_advisory.as_ref().expect(
            "Store app protected path should still surface read-only Windows Move advisory",
        );
        assert_eq!(
            store_adv.scenario,
            MigrationAdvisoryScenarioDto::StoreAppProtected
        );
        assert_eq!(
            store_adv.junction_suitability,
            JunctionSuitabilityDto::Forbidden
        );
        assert!(store_adv
            .native_setting_tip
            .as_deref()
            .unwrap_or("")
            .contains("已安装的应用"));

        // 4. Junction soft warnings: install body + removable drive trigger both soft warnings.
        let warnings = state.build_junction_soft_warnings(
            "C:",
            r"C:\Program Files\CustomNote Studio",
            "E:",
            &volumes,
        );
        assert!(warnings.iter().any(|w| w.contains("疑似程序安装本体")));
        assert!(warnings.iter().any(|w| w.contains("非内置固定磁盘")));
        assert!(warnings.iter().any(|w| w.contains("一键迁回")));

        // 5. Ordinary attributed data to fixed NTFS D: only emits operational exit/rollback reminder.
        let clean_warnings = state.build_junction_soft_warnings(
            "C:",
            r"C:\Users\TestDev\AppData\Roaming\CustomNote Studio",
            "D:",
            &volumes,
        );
        assert!(!clean_warnings
            .iter()
            .any(|w| w.contains("疑似程序安装本体")));
        assert!(!clean_warnings.iter().any(|w| w.contains("非内置固定磁盘")));
        assert_eq!(clean_warnings.len(), 1);

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e35_non_system_volume_recycle_bin_stays_forbidden_with_only_empty_recycle_bin_command() {
        use crate::dto::RecycleBinSummaryDto;
        use crate::state::RecycleBinQuerier;

        struct FixedDRecycleBin;
        impl RecycleBinQuerier for FixedDRecycleBin {
            fn query(&self, canonical_volume: &str) -> Option<RecycleBinSummaryDto> {
                if canonical_volume.eq_ignore_ascii_case("D:") {
                    Some(RecycleBinSummaryDto {
                        volume: "D:".to_string(),
                        size_bytes: 1_500_000_000,
                        item_count: 23,
                    })
                } else {
                    None
                }
            }
        }

        let sandbox = std::env::temp_dir().join(format!(
            "diskpulse-e35-d-recycle-bin-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&sandbox).unwrap();
        let state = build_test_state(&sandbox);
        state.set_recycle_bin_querier_for_test(Arc::new(FixedDRecycleBin));
        let volumes = vec![
            VolumeDriveInfo {
                volume: "C:".to_string(),
                label: Some("OS".to_string()),
                filesystem: Some("NTFS".to_string()),
                drive_type: "fixed".to_string(),
                total_capacity: 500 * 1024 * 1024 * 1024,
                free_bytes: 120 * 1024 * 1024 * 1024,
                total_used: 380 * 1024 * 1024 * 1024,
                is_system_drive: true,
                is_ntfs: true,
            },
            VolumeDriveInfo {
                volume: "D:".to_string(),
                label: Some("Data".to_string()),
                filesystem: Some("NTFS".to_string()),
                drive_type: "fixed".to_string(),
                total_capacity: 1000 * 1024 * 1024 * 1024,
                free_bytes: 400 * 1024 * 1024 * 1024,
                total_used: 600 * 1024 * 1024 * 1024,
                is_system_drive: false,
                is_ntfs: true,
            },
        ];

        let insp = state
            .inspect_remediation_target_with_volumes(
                "D:",
                None,
                Some(r"D:\$Recycle.Bin"),
                None,
                &volumes,
            )
            .unwrap();
        assert_eq!(insp.risk_state, RiskStateDto::Forbidden);
        assert!(insp.is_protected_delete);
        assert!(insp.is_protected_junction);
        assert_eq!(insp.allocated_bytes, 1_500_000_000);
        assert_eq!(insp.file_count, 23);
        assert_eq!(insp.actions.len(), 1);
        assert_eq!(insp.actions[0].kind, RemediationActionKind::Command);
        assert_eq!(
            insp.actions[0].template_id.as_deref(),
            Some("empty_recycle_bin")
        );
        assert_eq!(
            insp.actions[0]
                .template_params
                .get("volume")
                .map(String::as_str),
            Some("D:")
        );
        assert!(!insp.actions.iter().any(|a| matches!(
            a.kind,
            RemediationActionKind::Quarantine | RemediationActionKind::Migrate
        )));

        let _ = fs::remove_dir_all(&sandbox);
    }

    fn seed_dummy_scan(state: &DesktopState, volume: &str, scan_generation: u64) {
        let empty_dir = state.data_dir().root.join("_e41b_empty_scan");
        fs::create_dir_all(&empty_dir).unwrap();
        let tree =
            core_mft::walk_directory_tree(&empty_dir, volume, &core_mft::WalkOptions::default())
                .unwrap();
        let summary = core_protocol::VolumeSummary {
            volume: volume.to_string(),
            label: Some("Test".to_string()),
            filesystem: Some("NTFS".to_string()),
            scan_mode: core_protocol::ScanMode::WalkFallback,
            total_capacity: 100 * 1024 * 1024,
            total_used: 10 * 1024 * 1024,
            free_bytes: 90 * 1024 * 1024,
            file_allocated: 0,
            ghost_bytes: 10 * 1024 * 1024,
            meta_file_bytes: 0,
            total_files: 0,
            total_dirs: 1,
            scanned_at: 1_700_000_000_000,
            scan_duration_ms: 1,
            ghost_breakdown: core_protocol::GhostBreakdown::from_ghost_and_vss(
                10 * 1024 * 1024,
                None,
            ),
            system_highlights: Vec::new(),
        };
        state.cached_scans().write().unwrap().insert(
            volume.to_string(),
            crate::state::CachedVolumeScan {
                summary,
                tree,
                dir_hash_index: HashMap::new(),
                classification: None,
                class_by_node: HashMap::new(),
                class_by_norm_path: HashMap::new(),
                risk_ancestor_mask: HashMap::new(),
                subtree_summaries: HashMap::new(),
                software_index: Arc::new(core_rules::SoftwareAttributionIndex::build(
                    &core_rules::InstalledSoftwareInventory::default(),
                )),
                attributions_by_node: HashMap::new(),
                fallback_reason: None,
                auto_snapshot_id: None,
                scan_generation,
            },
        );
    }

    fn insert_synthetic_plan(
        state: &DesktopState,
        volume: &str,
        scan_generation: u64,
        ttl_offset_ms: i64,
        steps: Vec<PlanStep>,
        confirmations: Vec<PlanConfirmation>,
        payloads: BTreeMap<String, PlannedStepPayload>,
    ) -> ActionPlan {
        let now = current_epoch_ms_desktop();
        let target_identity = "software:synthetic-demo".to_string();
        let mut plan = ActionPlan {
            plan_id: generate_plan_uuid_v4(),
            recipe_kind: RecipeKind::SoftwareSafeCache,
            volume: volume.to_string(),
            scan_generation,
            title: "Synthetic Demo Plan".to_string(),
            created_at_ms: now,
            expires_at_ms: now.saturating_add(ttl_offset_ms),
            requires_elevation: false,
            reversibility: PlanReversibility::Reversible,
            interrupted_entities: Vec::new(),
            warnings: Vec::new(),
            confirmations,
            estimated_reclaim: None,
            steps,
            plan_fingerprint: String::new(),
        };
        plan.plan_fingerprint =
            compute_action_plan_fingerprint(&plan, &target_identity, None, None, &payloads);
        let entry = CachedActionPlan {
            plan: plan.clone(),
            state: PlanLifecycleState::Previewed,
            target_identity,
            payloads,
            clean_mode: None,
            quarantine_policy: None,
        };
        state
            .action_plans()
            .lock()
            .unwrap()
            .insert(plan.plan_id.clone(), entry);
        plan
    }

    fn make_noop_step(
        id: &str,
        required: bool,
        critical: bool,
        depends_on: Vec<&str>,
        confirmation_key: Option<&str>,
    ) -> PlanStep {
        PlanStep {
            step_id: id.to_string(),
            label: format!("Step {id}"),
            kind: PlanStepKind::HealthCheck,
            required,
            default_enabled: true,
            critical,
            depends_on: depends_on.into_iter().map(String::from).collect(),
            reversible: true,
            requires_elevation: false,
            confirmation_key: confirmation_key.map(String::from),
            params_preview: BTreeMap::new(),
        }
    }

    fn make_settle_step() -> PlanStep {
        PlanStep {
            step_id: PLAN_SETTLE_STEP_ID.to_string(),
            label: "Settle & Audit".to_string(),
            kind: PlanStepKind::SettleAndAudit,
            required: true,
            default_enabled: true,
            critical: false,
            depends_on: Vec::new(),
            reversible: true,
            requires_elevation: false,
            confirmation_key: None,
            params_preview: BTreeMap::new(),
        }
    }

    #[test]
    fn e41b_action_plan_atomic_claim_anti_replay_and_concurrency() {
        let sandbox = temp_sandbox_dir("e41b_atomic");
        let state = build_test_state(&sandbox);
        seed_dummy_scan(&state, "C:", 7);

        let mut payloads = BTreeMap::new();
        payloads.insert("s1".to_string(), PlannedStepPayload::Noop);
        payloads.insert(
            PLAN_SETTLE_STEP_ID.to_string(),
            PlannedStepPayload::SettleAndAudit,
        );
        let plan = insert_synthetic_plan(
            &state,
            "C:",
            7,
            DEFAULT_ACTION_PLAN_TTL_MS,
            vec![
                make_noop_step("s1", true, false, vec![], None),
                make_settle_step(),
            ],
            vec![],
            payloads,
        );
        assert_eq!(plan.plan_id.len(), 36);

        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();
        let probe = MockVolumeProbe::new(vec![VolumeCandidate::fixed("C:", 100 * 1024 * 1024)]);
        let q_mgr = QuarantineManager::new(&guard, &rm, &probe, QuarantineConfig::default());

        // Unknown plan ID fails cleanly.
        let missing_err = state
            .execute_software_plan(&ExecuteSoftwarePlanRequest {
                plan_id: "00000000-0000-4000-8000-000000000000".to_string(),
                selected_optional_step_ids: vec![],
                accepted_confirmation_keys: vec![],
                task_id: None,
            })
            .unwrap_err();
        assert_eq!(missing_err.code, "plan_not_found");

        // Concurrent/re-entrant execution while `Executing` must be rejected.
        let plan_id_ref = plan.plan_id.clone();
        let reentrant_code = std::sync::Mutex::new(None::<String>);
        let receipt = state
            .execute_software_plan_with(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan.plan_id.clone(),
                    selected_optional_step_ids: vec![],
                    accepted_confirmation_keys: vec![],
                    task_id: Some("plan-atomic-1".to_string()),
                },
                &q_mgr,
                |_| {},
                &|_| Some(50_000_000),
                &|sid| {
                    if sid == "s1" {
                        let err = state
                            .execute_software_plan(&ExecuteSoftwarePlanRequest {
                                plan_id: plan_id_ref.clone(),
                                selected_optional_step_ids: vec![],
                                accepted_confirmation_keys: vec![],
                                task_id: None,
                            })
                            .unwrap_err();
                        *reentrant_code.lock().unwrap() = Some(err.code);
                    }
                },
            )
            .unwrap();
        assert_eq!(receipt.overall_status, PlanOverallStatus::Succeeded);
        assert_eq!(
            reentrant_code.lock().unwrap().as_deref(),
            Some("plan_already_executing")
        );

        // Replay after `Terminal` must be rejected.
        let replay_err = state
            .execute_software_plan(&ExecuteSoftwarePlanRequest {
                plan_id: plan.plan_id,
                selected_optional_step_ids: vec![],
                accepted_confirmation_keys: vec![],
                task_id: None,
            })
            .unwrap_err();
        assert_eq!(replay_err.code, "plan_already_executed");

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e41b_action_plan_ttl_fingerprint_and_scan_generation_revalidation() {
        let sandbox = temp_sandbox_dir("e41b_reval");
        let state = build_test_state(&sandbox);
        seed_dummy_scan(&state, "C:", 3);

        let make_payloads = || {
            let mut m = BTreeMap::new();
            m.insert(
                PLAN_SETTLE_STEP_ID.to_string(),
                PlannedStepPayload::SettleAndAudit,
            );
            m
        };

        // 1. Expired TTL
        let expired = insert_synthetic_plan(
            &state,
            "C:",
            3,
            -1_000,
            vec![make_settle_step()],
            vec![],
            make_payloads(),
        );
        let err = state
            .execute_software_plan(&ExecuteSoftwarePlanRequest {
                plan_id: expired.plan_id,
                selected_optional_step_ids: vec![],
                accepted_confirmation_keys: vec![],
                task_id: None,
            })
            .unwrap_err();
        assert_eq!(err.code, "plan_expired");

        // 2. Tampered fingerprint
        let tampered = insert_synthetic_plan(
            &state,
            "C:",
            3,
            DEFAULT_ACTION_PLAN_TTL_MS,
            vec![make_settle_step()],
            vec![],
            make_payloads(),
        );
        state
            .action_plans()
            .lock()
            .unwrap()
            .get_mut(&tampered.plan_id)
            .unwrap()
            .plan
            .title = "Tampered".to_string();
        state
            .action_plans()
            .lock()
            .unwrap()
            .get_mut(&tampered.plan_id)
            .unwrap()
            .plan
            .expires_at_ms += 5_000;
        let err = state
            .execute_software_plan(&ExecuteSoftwarePlanRequest {
                plan_id: tampered.plan_id,
                selected_optional_step_ids: vec![],
                accepted_confirmation_keys: vec![],
                task_id: None,
            })
            .unwrap_err();
        assert_eq!(err.code, "plan_fingerprint_mismatch");

        // 3. Stale scan_generation
        let stale = insert_synthetic_plan(
            &state,
            "C:",
            3,
            DEFAULT_ACTION_PLAN_TTL_MS,
            vec![make_settle_step()],
            vec![],
            make_payloads(),
        );
        state
            .cached_scans()
            .write()
            .unwrap()
            .get_mut("C:")
            .unwrap()
            .scan_generation = 4;
        let err = state
            .execute_software_plan(&ExecuteSoftwarePlanRequest {
                plan_id: stale.plan_id,
                selected_optional_step_ids: vec![],
                accepted_confirmation_keys: vec![],
                task_id: None,
            })
            .unwrap_err();
        assert_eq!(err.code, "plan_stale_scan");

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e41b_action_plan_closure_required_depends_on_critical_and_confirmations() {
        let sandbox = temp_sandbox_dir("e41b_closure");
        let state = build_test_state(&sandbox);
        seed_dummy_scan(&state, "C:", 1);

        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();
        let probe = MockVolumeProbe::new(vec![VolumeCandidate::fixed("C:", 100 * 1024 * 1024)]);
        let q_mgr = QuarantineManager::new(&guard, &rm, &probe, QuarantineConfig::default());

        // B (declared before A) depends on optional A (which requires confirmation `confirm_a`).
        // R is required and must always be included even when omitted.
        let mut payloads = BTreeMap::new();
        payloads.insert("b".to_string(), PlannedStepPayload::Noop);
        payloads.insert("a".to_string(), PlannedStepPayload::Noop);
        payloads.insert("r".to_string(), PlannedStepPayload::Noop);
        payloads.insert(
            PLAN_SETTLE_STEP_ID.to_string(),
            PlannedStepPayload::SettleAndAudit,
        );
        let plan = insert_synthetic_plan(
            &state,
            "C:",
            1,
            DEFAULT_ACTION_PLAN_TTL_MS,
            vec![
                make_noop_step("b", false, false, vec!["a"], None),
                make_noop_step("a", false, false, vec![], Some("confirm_a")),
                make_noop_step("r", true, false, vec![], None),
                make_settle_step(),
            ],
            vec![],
            payloads,
        );

        // Unknown step ID rejected.
        let err = resolve_plan_execution_closure(&plan, &["ghost".to_string()], &[]).unwrap_err();
        assert_eq!(err.code, "invalid_request");

        // Selecting B without `confirm_a` fails with `confirmation_required` AND preserves `Previewed`.
        let err = state
            .execute_software_plan(&ExecuteSoftwarePlanRequest {
                plan_id: plan.plan_id.clone(),
                selected_optional_step_ids: vec!["b".to_string()],
                accepted_confirmation_keys: vec![],
                task_id: None,
            })
            .unwrap_err();
        assert_eq!(err.code, "confirmation_required");
        assert!(err.detail.as_deref().unwrap_or("").contains("confirm_a"));

        // Selecting B WITH `confirm_a` auto-includes A and runs A before B, plus required R and settle.
        let receipt = state
            .execute_software_plan_with(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan.plan_id,
                    selected_optional_step_ids: vec!["b".to_string()],
                    accepted_confirmation_keys: vec!["confirm_a".to_string()],
                    task_id: None,
                },
                &q_mgr,
                |_| {},
                &|_| None,
                &|_| {},
            )
            .unwrap();
        let ids: Vec<&str> = receipt.steps.iter().map(|s| s.step_id.as_str()).collect();
        assert_eq!(ids, vec!["a", "b", "r", PLAN_SETTLE_STEP_ID]);
        assert_eq!(receipt.overall_status, PlanOverallStatus::Succeeded);
        // Unmeasurable volume free space stays `None`, never `Some(0)`.
        assert_eq!(receipt.space_delta.source_volume_free_delta.bytes, None);

        // Cycle detection.
        let cyclic = insert_synthetic_plan(
            &state,
            "C:",
            1,
            DEFAULT_ACTION_PLAN_TTL_MS,
            vec![
                make_noop_step("x", true, false, vec!["y"], None),
                make_noop_step("y", true, false, vec!["x"], None),
            ],
            vec![],
            BTreeMap::new(),
        );
        let cyc_err = resolve_plan_execution_closure(&cyclic, &[], &[]).unwrap_err();
        assert_eq!(cyc_err.code, "invalid_plan_graph");

        // Critical failure skips remaining non-settlement steps but still runs settlement & audit.
        let mut fail_payloads = BTreeMap::new();
        fail_payloads.insert(
            "c1".to_string(),
            PlannedStepPayload::SyntheticFail {
                code: "boom".to_string(),
                message: "critical step failed".to_string(),
            },
        );
        fail_payloads.insert("c2".to_string(), PlannedStepPayload::Noop);
        fail_payloads.insert(
            PLAN_SETTLE_STEP_ID.to_string(),
            PlannedStepPayload::SettleAndAudit,
        );
        let crit_plan = insert_synthetic_plan(
            &state,
            "C:",
            1,
            DEFAULT_ACTION_PLAN_TTL_MS,
            vec![
                make_noop_step("c1", true, true, vec![], None),
                make_noop_step("c2", true, false, vec![], None),
                make_settle_step(),
            ],
            vec![],
            fail_payloads,
        );
        let crit_receipt = state
            .execute_software_plan_with(
                &ExecuteSoftwarePlanRequest {
                    plan_id: crit_plan.plan_id,
                    selected_optional_step_ids: vec![],
                    accepted_confirmation_keys: vec![],
                    task_id: None,
                },
                &q_mgr,
                |_| {},
                &|_| None,
                &|_| {},
            )
            .unwrap();
        assert_eq!(crit_receipt.overall_status, PlanOverallStatus::Failed);
        assert_eq!(crit_receipt.steps[0].status, StepStatus::Failed);
        assert_eq!(crit_receipt.steps[1].status, StepStatus::Skipped);
        assert_eq!(
            crit_receipt.steps[1].error_code.as_deref(),
            Some("skipped_due_to_prior_failure")
        );
        assert_eq!(crit_receipt.steps[2].step_id, PLAN_SETTLE_STEP_ID);
        assert_eq!(crit_receipt.steps[2].status, StepStatus::Succeeded);

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e41b_action_plan_cancel_operation_and_mandatory_settlement_audit() {
        let sandbox = temp_sandbox_dir("e41b_cancel");
        let state = build_test_state(&sandbox);
        seed_dummy_scan(&state, "C:", 9);

        let mut payloads = BTreeMap::new();
        payloads.insert("s1".to_string(), PlannedStepPayload::Noop);
        payloads.insert("s2".to_string(), PlannedStepPayload::Noop);
        payloads.insert(
            PLAN_SETTLE_STEP_ID.to_string(),
            PlannedStepPayload::SettleAndAudit,
        );
        let plan = insert_synthetic_plan(
            &state,
            "C:",
            9,
            DEFAULT_ACTION_PLAN_TTL_MS,
            vec![
                make_noop_step("s1", true, false, vec![], None),
                make_noop_step("s2", true, false, vec![], None),
                make_settle_step(),
            ],
            vec![],
            payloads,
        );

        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();
        let probe = MockVolumeProbe::new(vec![VolumeCandidate::fixed("C:", 100 * 1024 * 1024)]);
        let q_mgr = QuarantineManager::new(&guard, &rm, &probe, QuarantineConfig::default());

        let task_id = "e41b-cancel-task".to_string();
        let receipt = state
            .execute_software_plan_with(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan.plan_id.clone(),
                    selected_optional_step_ids: vec![],
                    accepted_confirmation_keys: vec![],
                    task_id: Some(task_id.clone()),
                },
                &q_mgr,
                |_| {},
                &|_| None,
                &|sid| {
                    if sid == "s2" {
                        assert!(state.cancel_operation(&task_id).unwrap());
                    }
                },
            )
            .unwrap();

        assert_eq!(receipt.overall_status, PlanOverallStatus::Cancelled);
        assert_eq!(receipt.steps[0].status, StepStatus::Succeeded);
        assert_eq!(receipt.steps[1].status, StepStatus::Skipped);
        assert_eq!(
            receipt.steps[1].error_code.as_deref(),
            Some("skipped_cancelled")
        );
        assert_eq!(receipt.steps[2].step_id, PLAN_SETTLE_STEP_ID);
        assert_eq!(receipt.steps[2].status, StepStatus::Succeeded);
        assert!(!state.cancel_operation(&task_id).unwrap());

        let audit = AuditLogStore::open_in_data_dir(state.data_dir()).unwrap();
        let logs = audit
            .list(&AuditLogFilter {
                action_type: Some(AuditActionType::Custom("action_plan_execute".to_string())),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(logs.len(), 1);
        assert!(!logs[0].success);
        assert!(logs[0].detail.contains(&plan.plan_id));
        assert!(logs[0].detail.contains("\"cancelled\":true"));

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e41b_command_reclaim_accounting_never_promotes_raw_volume_delta() {
        let (eff, summary_ref, obs) = resolve_command_reclaim_accounting(
            "pnputil_delete_old_drivers",
            0,
            Some(60_000_000_000),
            Some(61_800_000_000),
            None,
            None,
        );
        assert_eq!(eff, 0);
        assert_eq!(summary_ref, 1_800_000_000);
        assert_eq!(obs.bytes, Some(1_800_000_000));
        assert_eq!(obs.source, "volume_free_space");
        assert_eq!(obs.confidence, EstimateConfidence::Low);

        let (eff_missing, _, obs_missing) = resolve_command_reclaim_accounting(
            "dism_start_component_cleanup",
            0,
            None,
            Some(100_000_000),
            None,
            None,
        );
        assert_eq!(eff_missing, 0);
        assert_eq!(obs_missing.bytes, None);

        let (eff_rebuild, summary_rebuild, _) = resolve_command_reclaim_accounting(
            "windows_search_rebuild",
            2_000_000_000,
            Some(10_000_000_000),
            Some(12_000_000_000),
            None,
            None,
        );
        assert_eq!(eff_rebuild, 0);
        assert_eq!(summary_rebuild, 0);

        let (eff_vhdx, _, _) = resolve_command_reclaim_accounting(
            "compact_vhdx",
            500_000_000,
            Some(10_000_000_000),
            Some(10_400_000_000),
            None,
            None,
        );
        assert_eq!(eff_vhdx, 500_000_000);

        let (eff_rb, _, _) = resolve_command_reclaim_accounting(
            "empty_recycle_bin",
            0,
            Some(10_000_000_000),
            Some(10_500_000_000),
            Some(120_000_000),
            Some(0),
        );
        assert_eq!(eff_rb, 120_000_000);
    }

    #[test]
    fn e41b_software_safe_cache_plan_excludes_ignored_subtrees_and_executes_honestly() {
        let sandbox = temp_sandbox_dir("e41b_safe_cache");
        let state = build_test_state(&sandbox);

        let cache_a = sandbox.join("DemoApp").join("CacheA");
        let cache_a_sibling = sandbox.join("DemoApp").join("CacheA-old");
        let cache_b = sandbox.join("DemoApp").join("CacheB");
        let cache_b_keep = cache_b.join("keep");
        fs::create_dir_all(&cache_a).unwrap();
        fs::create_dir_all(&cache_a_sibling).unwrap();
        fs::create_dir_all(&cache_b_keep).unwrap();
        fs::write(cache_a.join("a.bin"), vec![1u8; 32 * 1024]).unwrap();
        fs::write(cache_a_sibling.join("s.bin"), vec![2u8; 8 * 1024]).unwrap();
        fs::write(cache_b.join("b.bin"), vec![3u8; 16 * 1024]).unwrap();
        fs::write(cache_b_keep.join("keep.dat"), vec![4u8; 8 * 1024]).unwrap();

        let drive = cache_a
            .to_string_lossy()
            .chars()
            .take(2)
            .collect::<String>()
            .to_ascii_uppercase();

        let user_rules_dir = state.data_dir().user_rules_dir();
        fs::create_dir_all(&user_rules_dir).unwrap();
        let rule_yaml = format!(
            "rules:\n  - id: test-e41b-demo-cache\n    name: DemoApp 缓存\n    category: dev\n    risk_level: safe\n    match:\n      paths:\n        - {:?}\n        - {:?}\n    explain:\n      summary: 测试缓存\n      impact: 可安全删除\n    actions:\n      - type: quarantine\n        label: 隔离清理\n",
            cache_a.display().to_string(),
            cache_b.display().to_string()
        );
        fs::write(user_rules_dir.join("test-e41b-demo-cache.yaml"), rule_yaml).unwrap();
        state.reload_rules_and_reclassify().unwrap();

        let tree = core_mft::walk_directory_tree(
            &sandbox,
            &sandbox.to_string_lossy(),
            &core_mft::WalkOptions::default(),
        )
        .unwrap();
        let dir_hash_index = crate::state::build_dir_hash_index(&tree);
        let engine = state.rule_engine().read().unwrap();
        let cls = engine.classify_tree_with_inventory(
            &tree,
            &core_rules::InstalledSoftwareInventory::default(),
            &core_rules::OrphanConfig::default(),
        );
        let indices = crate::explorer::build_classification_indices(&tree, &cls, &engine);
        drop(engine);

        let initial_alloc = tree.stats().file_allocated;
        state.cached_scans().write().unwrap().insert(
            drive.clone(),
            crate::state::CachedVolumeScan {
                summary: core_protocol::VolumeSummary {
                    volume: drive.clone(),
                    label: Some("Test".to_string()),
                    filesystem: Some("NTFS".to_string()),
                    scan_mode: core_protocol::ScanMode::WalkFallback,
                    total_capacity: 500 * 1024 * 1024,
                    total_used: initial_alloc + 100_000,
                    free_bytes: 500 * 1024 * 1024 - (initial_alloc + 100_000),
                    file_allocated: initial_alloc,
                    ghost_bytes: 100_000,
                    meta_file_bytes: 0,
                    total_files: tree.stats().total_files,
                    total_dirs: tree.stats().total_dirs,
                    scanned_at: 1_700_000_000_000,
                    scan_duration_ms: 5,
                    ghost_breakdown: core_protocol::GhostBreakdown::from_ghost_and_vss(
                        100_000, None,
                    ),
                    system_highlights: Vec::new(),
                },
                tree,
                dir_hash_index,
                classification: Some(cls),
                class_by_node: indices.class_by_node,
                class_by_norm_path: indices.class_by_norm_path,
                risk_ancestor_mask: indices.risk_ancestor_mask,
                subtree_summaries: indices.subtree_summaries,
                software_index: Arc::new(core_rules::SoftwareAttributionIndex::build(
                    &core_rules::InstalledSoftwareInventory::default(),
                )),
                attributions_by_node: HashMap::new(),
                fallback_reason: None,
                auto_snapshot_id: None,
                scan_generation: 10,
            },
        );

        let agg = state
            .get_software_aggregation(&SoftwareAggregationRequest {
                volume: drive.clone(),
                min_total_bytes: Some(0),
                include_system: Some(true),
                ..Default::default()
            })
            .unwrap();
        let sw_id = agg
            .items
            .iter()
            .find(|g| {
                g.entries
                    .iter()
                    .any(|e| e.full_path.eq_ignore_ascii_case(&cache_a.to_string_lossy()))
            })
            .expect("software group for CacheA")
            .software_id
            .clone();

        // Ignore `CacheB\keep` (strict descendant) and `CacheA-old` (prefix sibling, must NOT affect CacheA).
        state
            .add_ignored_path(&cache_b_keep.to_string_lossy(), Some("keep me"))
            .unwrap();
        state
            .add_ignored_path(&cache_a_sibling.to_string_lossy(), Some("sibling"))
            .unwrap();

        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();
        let same_drive_probe =
            MockVolumeProbe::new(vec![VolumeCandidate::fixed(&drive, 100 * 1024 * 1024)]);
        let q_mgr =
            QuarantineManager::new(&guard, &rm, &same_drive_probe, QuarantineConfig::default());

        // WOF compress recipe without required `target_path` fails closed.
        let bad_wof = state
            .preview_software_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::WofInPlaceCompress,
                    volume: drive.clone(),
                    software_id: Some(sw_id.clone()),
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: None,
                    options: BTreeMap::new(),
                },
                &q_mgr,
            )
            .unwrap_err();
        assert_eq!(bad_wof.code, "invalid_request");

        // Preview in SameDrive quarantine mode: `estimated_reclaim` must be 0..0 (staged, not reclaimed),
        // `CacheB` excluded due to ignored descendant, `CacheA` included despite `CacheA-old` sibling.
        let q_plan = state
            .preview_software_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::SoftwareSafeCache,
                    volume: drive.clone(),
                    software_id: Some(sw_id.clone()),
                    clean_mode: Some(BatchCleanMode::Quarantine),
                    quarantine_policy: Some(QuarantineModePolicy::ForceSameDrive),
                    target_path: None,
                    options: BTreeMap::new(),
                },
                &q_mgr,
            )
            .unwrap();
        assert_eq!(q_plan.reversibility, PlanReversibility::Reversible);
        assert_eq!(q_plan.scan_generation, 10);
        assert_eq!(q_plan.estimated_reclaim.as_ref().unwrap().max_bytes, 0);
        assert_eq!(q_plan.steps.len(), 2); // CacheA + settle
        assert!(q_plan.steps[0]
            .params_preview
            .get("path")
            .unwrap()
            .eq_ignore_ascii_case(&cache_a.to_string_lossy()));
        assert!(q_plan
            .warnings
            .iter()
            .any(|w| w.contains("CacheB") || w.contains("keep")));

        // Live ignore-list re-check: add `CacheA\a.bin` AFTER preview, before execute -> blocked!
        let cache_a_file = cache_a.join("a.bin");
        state
            .add_ignored_path(&cache_a_file.to_string_lossy(), Some("late ignore"))
            .unwrap();
        let blocked_receipt = state
            .execute_software_plan_with(
                &ExecuteSoftwarePlanRequest {
                    plan_id: q_plan.plan_id,
                    selected_optional_step_ids: vec![q_plan.steps[0].step_id.clone()],
                    accepted_confirmation_keys: vec![],
                    task_id: None,
                },
                &q_mgr,
                |_| {},
                &|_| Some(50_000_000),
                &|_| {},
            )
            .unwrap();
        assert_eq!(blocked_receipt.overall_status, PlanOverallStatus::Failed);
        assert_eq!(
            blocked_receipt.steps[0].error_code.as_deref(),
            Some("target_ignored_subtree")
        );
        assert!(cache_a_file.exists());
        state
            .remove_ignored_path(&cache_a_file.to_string_lossy())
            .unwrap();

        // DirectDelete preview requires explicit confirmation and actually deletes CacheA.
        let dd_plan = state
            .preview_software_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::SoftwareSafeCache,
                    volume: drive.clone(),
                    software_id: Some(sw_id),
                    clean_mode: Some(BatchCleanMode::DirectDelete),
                    quarantine_policy: None,
                    target_path: None,
                    options: BTreeMap::new(),
                },
                &q_mgr,
            )
            .unwrap();
        assert_eq!(dd_plan.reversibility, PlanReversibility::Irreversible);
        assert!(dd_plan
            .confirmations
            .iter()
            .any(|c| c.key == CONFIRM_DIRECT_DELETE_SAFE_CACHE));

        let no_conf = state
            .execute_software_plan(&ExecuteSoftwarePlanRequest {
                plan_id: dd_plan.plan_id.clone(),
                selected_optional_step_ids: vec![dd_plan.steps[0].step_id.clone()],
                accepted_confirmation_keys: vec![],
                task_id: None,
            })
            .unwrap_err();
        assert_eq!(no_conf.code, "confirmation_required");

        let free_calls = AtomicU64::new(0);
        let dd_receipt = state
            .execute_software_plan_with(
                &ExecuteSoftwarePlanRequest {
                    plan_id: dd_plan.plan_id,
                    selected_optional_step_ids: vec![dd_plan.steps[0].step_id.clone()],
                    accepted_confirmation_keys: vec![CONFIRM_DIRECT_DELETE_SAFE_CACHE.to_string()],
                    task_id: None,
                },
                &q_mgr,
                |_| {},
                &|_| {
                    let n = free_calls.fetch_add(1, Ordering::Relaxed);
                    Some(if n == 0 { 100_000_000 } else { 100_032_768 })
                },
                &|_| {},
            )
            .unwrap();
        assert_eq!(dd_receipt.overall_status, PlanOverallStatus::Succeeded);
        assert!(!cache_a.exists());
        assert!(cache_b_keep.join("keep.dat").exists());
        assert_eq!(dd_receipt.space_delta.same_volume_staged_bytes, 0);
        assert!(dd_receipt.space_delta.target_physical_delta.bytes.unwrap() < 0);
        assert_eq!(
            dd_receipt.space_delta.source_volume_free_delta.bytes,
            Some(32_768)
        );

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e41b_generic_junction_requires_elevation_honest_annotation() {
        let sandbox = temp_sandbox_dir("e41b_junction_elev");
        let state = build_test_state(&sandbox);

        let pf_dir = sandbox.join("pf");
        fs::create_dir_all(&pf_dir).unwrap();
        let volumes = vec![
            VolumeDriveInfo {
                volume: "C:".to_string(),
                label: Some("OS".to_string()),
                filesystem: Some("NTFS".to_string()),
                drive_type: "fixed".to_string(),
                total_capacity: 500 * 1024 * 1024 * 1024,
                free_bytes: 100 * 1024 * 1024 * 1024,
                total_used: 400 * 1024 * 1024 * 1024,
                is_ntfs: true,
                is_system_drive: true,
            },
            VolumeDriveInfo {
                volume: "D:".to_string(),
                label: Some("Data".to_string()),
                filesystem: Some("NTFS".to_string()),
                drive_type: "fixed".to_string(),
                total_capacity: 500 * 1024 * 1024 * 1024,
                free_bytes: 400 * 1024 * 1024 * 1024,
                total_used: 100 * 1024 * 1024 * 1024,
                is_ntfs: true,
                is_system_drive: false,
            },
        ];

        seed_dummy_scan(&state, "C:", 1);

        // Preview Migrate for Program Files (no target yet) -> requires_elevation = true.
        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();
        let probe = MockVolumeProbe::new(vec![
            VolumeCandidate::fixed("C:", 100 * 1024 * 1024),
            VolumeCandidate::fixed("D:", 400 * 1024 * 1024),
        ]);
        let q_mgr = QuarantineManager::new(&guard, &rm, &probe, QuarantineConfig::default());
        let j_mgr = JunctionManager::new(&guard, &rm, &probe, JunctionConfig::default());
        let runner = MockProcessRunner::default();
        let vhdx = MockVhdxCompactor::succeeding(0, 0);
        let rb = MockRecycleBinCleaner::default();
        let cmd_exec = CommandExecutor::new(guard.clone(), runner, vhdx, rb);
        let reg = MockEnvRegistryStore::default();
        let bc = MockEnvBroadcaster::default();
        let env_redir = EnvRedirector::new(guard.clone(), reg, bc, rm.clone(), probe.clone());

        let pf_plan = state
            .preview_remediation_action_with(
                &RemediationActionRequest {
                    volume: "C:".to_string(),
                    full_path: r"C:\Program Files\ExampleApp".to_string(),
                    action_kind: RemediationActionKind::Migrate,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: None,
                    template_id: None,
                    template_params: BTreeMap::new(),
                    guide: None,
                    env_var: None,
                    env_migration_mode: None,
                    apply_companion_env_redirect: false,
                    companion_env_redirect: None,
                    confirm_dism_reset_base: None,
                    accepted_confirmation_keys: Vec::new(),
                    task_id: None,
                },
                &q_mgr,
                &j_mgr,
                &cmd_exec,
                &env_redir,
            )
            .unwrap();
        assert!(pf_plan.requires_elevation);

        let user_plan = state
            .preview_remediation_action_with(
                &RemediationActionRequest {
                    volume: "C:".to_string(),
                    full_path: r"C:\Users\TestDev\AppData\Local\ExampleApp".to_string(),
                    action_kind: RemediationActionKind::Migrate,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: None,
                    template_id: None,
                    template_params: BTreeMap::new(),
                    guide: None,
                    env_var: None,
                    env_migration_mode: None,
                    apply_companion_env_redirect: false,
                    companion_env_redirect: None,
                    confirm_dism_reset_base: None,
                    accepted_confirmation_keys: Vec::new(),
                    task_id: None,
                },
                &q_mgr,
                &j_mgr,
                &cmd_exec,
                &env_redir,
            )
            .unwrap();
        assert!(!user_plan.requires_elevation);

        let _ = volumes;
        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn p1_1_execute_remediation_action_blocks_remote_docker_and_pins_local_context() {
        use core_actions::RawProcessOutput;
        use std::sync::Mutex;

        type RecordedDockerCall = (Vec<String>, Vec<String>);
        type DockerRawHandler = Box<
            dyn Fn(&ProcessInvocation, &[&str]) -> Result<RawProcessOutput, ActionError>
                + Send
                + Sync,
        >;
        struct ScriptedRawRunner {
            calls: Mutex<Vec<RecordedDockerCall>>,
            handler: DockerRawHandler,
        }
        impl RawProcessRunner for ScriptedRawRunner {
            fn run_raw(
                &self,
                _template_id: &'static str,
                invocation: &ProcessInvocation,
                env_remove: &[&str],
            ) -> Result<RawProcessOutput, ActionError> {
                self.calls.lock().unwrap().push((
                    invocation.args.clone(),
                    env_remove.iter().map(|s| (*s).to_string()).collect(),
                ));
                (self.handler)(invocation, env_remove)
            }
        }

        let sandbox = temp_sandbox_dir("p1_1_docker_single");
        let state = build_test_state(&sandbox);
        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();
        let probe = MockVolumeProbe::new(vec![VolumeCandidate::fixed("C:", 100 * 1024 * 1024)]);
        let q_mgr = QuarantineManager::new(&guard, &rm, &probe, QuarantineConfig::default());
        let j_mgr = JunctionManager::new(&guard, &rm, &probe, JunctionConfig::default());
        let bare_runner = MockProcessRunner::default();
        let vhdx = MockVhdxCompactor::succeeding(0, 0);
        let rb = MockRecycleBinCleaner::default();
        let cmd_exec = CommandExecutor::new(guard.clone(), bare_runner, vhdx, rb);
        let reg = MockEnvRegistryStore::default();
        let bc = MockEnvBroadcaster::default();
        let env_redir = EnvRedirector::new(guard.clone(), reg, bc, rm.clone(), probe.clone());

        let mut builder_params = BTreeMap::new();
        builder_params.insert("until_hours".to_string(), "48".to_string());
        builder_params.insert("keep_storage_mb".to_string(), "2048".to_string());
        builder_params.insert("all".to_string(), "true".to_string());
        let builder_req = RemediationActionRequest {
            volume: "C:".to_string(),
            full_path: r"C:\Users\TestDev\AppData\Local\Docker\wsl".to_string(),
            action_kind: RemediationActionKind::Command,
            template_id: Some("docker_builder_prune".to_string()),
            template_params: builder_params,
            guide: None,
            target_path: None,
            env_var: None,
            env_migration_mode: None,
            clean_mode: None,
            quarantine_policy: None,
            apply_companion_env_redirect: false,
            companion_env_redirect: None,
            confirm_dism_reset_base: None,
            accepted_confirmation_keys: Vec::new(),
            task_id: None,
        };

        // 1. Remote DOCKER_HOST MUST be blocked with ZERO docker CLI invocations (neither raw nor bare).
        let panic_probe = ScriptedRawRunner {
            calls: Mutex::new(Vec::new()),
            handler: Box::new(|_, _| panic!("probe must not run for remote DOCKER_HOST")),
        };
        let panic_prune = ScriptedRawRunner {
            calls: Mutex::new(Vec::new()),
            handler: Box::new(|_, _| panic!("prune must not run for remote DOCKER_HOST")),
        };
        let remote_env = DockerEnvSnapshot {
            docker_host: Some("ssh://ops@prod-host".to_string()),
            docker_context: None,
        };
        let err = state
            .execute_remediation_action_with_docker(
                &builder_req,
                &q_mgr,
                &j_mgr,
                &cmd_exec,
                &env_redir,
                &remote_env,
                &panic_probe,
                &panic_prune,
            )
            .unwrap_err();
        assert!(
            err.message.contains("docker_host_not_local_whitelist")
                || err
                    .detail
                    .as_deref()
                    .unwrap_or("")
                    .contains("docker_host_not_local_whitelist"),
            "unexpected error for remote DOCKER_HOST: {err:?}"
        );
        assert!(cmd_exec.runner().recorded_invocations().is_empty());

        // 2. Valid local context executes `--context desktop-linux` with DOCKER_HOST & DOCKER_CONTEXT stripped.
        let ok_probe = ScriptedRawRunner {
            calls: Mutex::new(Vec::new()),
            handler: Box::new(|inv, _| {
                if inv.args.iter().any(|a| a == "context") {
                    Ok(RawProcessOutput {
                        exit_code: 0,
                        stdout: b"desktop-linux\tnpipe:////./pipe/dockerDesktopLinuxEngine\n"
                            .to_vec(),
                        stderr: Vec::new(),
                    })
                } else {
                    Ok(RawProcessOutput {
                        exit_code: 0,
                        stdout: b"LOCAL-DAEMON-123\tdocker-desktop\tDocker Desktop\n".to_vec(),
                        stderr: Vec::new(),
                    })
                }
            }),
        };
        let ok_prune = ScriptedRawRunner {
            calls: Mutex::new(Vec::new()),
            handler: Box::new(|_, _| {
                Ok(RawProcessOutput {
                    exit_code: 0,
                    stdout: b"Total: 512MB\n".to_vec(),
                    stderr: Vec::new(),
                })
            }),
        };
        let res = state
            .execute_remediation_action_with_docker(
                &builder_req,
                &q_mgr,
                &j_mgr,
                &cmd_exec,
                &env_redir,
                &DockerEnvSnapshot::default(),
                &ok_probe,
                &ok_prune,
            )
            .expect("verified local docker_builder_prune must succeed");
        assert!(res.success);
        assert!(cmd_exec.runner().recorded_invocations().is_empty());
        let calls = ok_prune.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].0,
            vec![
                "--context",
                "desktop-linux",
                "builder",
                "prune",
                "--force",
                "--all",
                "--filter",
                "until=48h",
                "--keep-storage",
                "2048MB",
            ]
        );
        assert!(calls[0].1.contains(&"DOCKER_HOST".to_string()));
        assert!(calls[0].1.contains(&"DOCKER_CONTEXT".to_string()));

        // 3. `docker_image_prune_dangling` is also gated and pinned identically.
        let img_req = RemediationActionRequest {
            template_id: Some("docker_image_prune_dangling".to_string()),
            template_params: BTreeMap::new(),
            ..builder_req
        };
        let img_res = state
            .execute_remediation_action_with_docker(
                &img_req,
                &q_mgr,
                &j_mgr,
                &cmd_exec,
                &env_redir,
                &DockerEnvSnapshot::default(),
                &ok_probe,
                &ok_prune,
            )
            .expect("verified local docker_image_prune_dangling must succeed");
        assert!(img_res.success);
        let calls_after = ok_prune.calls.lock().unwrap().clone();
        assert_eq!(calls_after.len(), 2);
        assert_eq!(
            calls_after[1].0,
            vec!["--context", "desktop-linux", "image", "prune", "--force"]
        );

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn p1_4_execute_remediation_action_enforces_backend_confirm_dism_reset_base() {
        use std::sync::atomic::AtomicUsize;

        struct CountingDismBackend {
            exec_calls: AtomicUsize,
        }
        impl PrivilegedBackend for CountingDismBackend {
            fn backend_kind(&self) -> BackendKind {
                BackendKind::OnDemandHelper
            }
            fn status(&self) -> HelperStatus {
                HelperStatus::stopped(BackendKind::OnDemandHelper, 300_000)
            }
            fn ping(&self, _: &UserContext) -> Result<PongInfo, IpcError> {
                Ok(PongInfo {
                    helper_pid: 4242,
                    helper_version: "1.6.0".to_string(),
                    is_elevated: true,
                    uptime_ms: 100,
                    idle_timeout_ms: 300_000,
                    remaining_idle_ms: 299_900,
                    capabilities: Vec::new(),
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
            fn execute_command_template(
                &self,
                _: &UserContext,
                template_json: &str,
                _dry_run: bool,
            ) -> Result<String, IpcError> {
                self.exec_calls.fetch_add(1, Ordering::SeqCst);
                let report = CommandExecutionReport {
                    template_id: "dism_start_component_cleanup".to_string(),
                    requires_elevation: true,
                    target_summary: "WinSxS".to_string(),
                    steps: vec![core_actions::CommandStepResult {
                        step_label: "DISM".to_string(),
                        command_preview: template_json.to_string(),
                        exit_code: Some(0),
                        stdout: "ok".to_string(),
                        stderr: String::new(),
                        success: true,
                    }],
                    reclaimed_bytes: 0,
                    vhdx_stats: None,
                    wof_report: None,
                    msix_outcome: None,
                    warnings: Vec::new(),
                };
                Ok(serde_json::to_string(&report).unwrap())
            }
            fn shutdown(&self) -> Result<(), IpcError> {
                Ok(())
            }
        }

        let sandbox = temp_sandbox_dir("p1_4_dism_confirm");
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
        let user_ctx = UserContext {
            user_sid: "S-1-5-21-1000-2000-3000-1001".to_string(),
            user_profile: r"C:\Users\TestDev".to_string(),
            local_app_data: r"C:\Users\TestDev\AppData\Local".to_string(),
            username: Some("TestDev".to_string()),
            user_env_overrides: BTreeMap::new(),
        };
        let env = EnvContext::from_user_context(
            &user_ctx.user_profile,
            Some(&user_ctx.local_app_data),
            &user_ctx.user_env_overrides,
        );
        let backend = Arc::new(CountingDismBackend {
            exec_calls: AtomicUsize::new(0),
        });
        let state = DesktopState::initialize_with(
            "1.6.0-test".to_string(),
            data_dir,
            &repo_rules,
            env,
            user_ctx,
            false,
            backend.clone(),
        )
        .unwrap();

        let make_dism_req = |reset_base: &str, confirm_flag: Option<bool>, keys: Vec<String>| {
            RemediationActionRequest {
                volume: "C:".to_string(),
                full_path: r"C:\Windows\WinSxS".to_string(),
                action_kind: RemediationActionKind::Command,
                template_id: Some("dism_start_component_cleanup".to_string()),
                template_params: BTreeMap::from([(
                    "reset_base".to_string(),
                    reset_base.to_string(),
                )]),
                guide: None,
                target_path: None,
                env_var: None,
                env_migration_mode: None,
                clean_mode: None,
                quarantine_policy: None,
                apply_companion_env_redirect: false,
                companion_env_redirect: None,
                confirm_dism_reset_base: confirm_flag,
                accepted_confirmation_keys: keys,
                task_id: None,
            }
        };

        // 1. Missing confirmation -> rejected BEFORE touching privileged backend.
        let err_missing = state
            .execute_remediation_action(&make_dism_req("true", None, Vec::new()))
            .unwrap_err();
        assert_eq!(err_missing.code, "confirmation_required");
        assert_eq!(backend.exec_calls.load(Ordering::SeqCst), 0);

        // 2. Explicit `confirm_dism_reset_base: Some(false)` -> rejected even if keys contain token.
        let err_false = state
            .execute_remediation_action(&make_dism_req(
                "true",
                Some(false),
                vec![CONFIRM_DISM_RESET_BASE.to_string()],
            ))
            .unwrap_err();
        assert_eq!(err_false.code, "confirmation_required");
        assert_eq!(backend.exec_calls.load(Ordering::SeqCst), 0);

        // 3. `confirm_dism_reset_base: Some(true)` -> allowed and reaches privileged backend.
        let ok_flag = state
            .execute_remediation_action(&make_dism_req("true", Some(true), Vec::new()))
            .expect("explicit confirm_dism_reset_base=true must pass");
        assert!(ok_flag.success);
        assert_eq!(backend.exec_calls.load(Ordering::SeqCst), 1);

        // 4. `accepted_confirmation_keys: ["confirm_dism_reset_base"]` with None flag -> allowed.
        let ok_key = state
            .execute_remediation_action(&make_dism_req(
                "true",
                None,
                vec![CONFIRM_DISM_RESET_BASE.to_string()],
            ))
            .expect("accepted_confirmation_keys confirm_dism_reset_base must pass");
        assert!(ok_key.success);
        assert_eq!(backend.exec_calls.load(Ordering::SeqCst), 2);

        // 5. `reset_base = false` does NOT require secondary confirmation.
        let ok_default = state
            .execute_remediation_action(&make_dism_req("false", None, Vec::new()))
            .expect("default DISM without /ResetBase must pass without secondary confirm");
        assert!(ok_default.success);
        assert_eq!(backend.exec_calls.load(Ordering::SeqCst), 3);

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e51a_v17_enums_roundtrip_and_unwired_recipes_fail_closed() {
        use crate::software::SoftwarePlanHintKind;

        let recipe_cases = [
            (RecipeKind::OneDriveDehydrate, "onedrive_dehydrate"),
            (RecipeKind::KnownFolderRedirect, "known_folder_redirect"),
            (RecipeKind::ConfigAwareRelocate, "config_aware_relocate"),
            (RecipeKind::ImColdMediaArchive, "im_cold_media_archive"),
            (
                RecipeKind::VersionFamilyQuarantine,
                "version_family_quarantine",
            ),
            (RecipeKind::MsixNativeMove, "msix_native_move"),
        ];
        for (kind, wire) in recipe_cases {
            assert_eq!(recipe_kind_str(kind), wire);
            let encoded = serde_json::to_string(&kind).unwrap();
            assert_eq!(encoded, format!("\"{wire}\""));
            let decoded: RecipeKind = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, kind);
        }
        // Alias tolerance for OneDriveDehydrate
        let aliased: RecipeKind = serde_json::from_str("\"one_drive_dehydrate\"").unwrap();
        assert_eq!(aliased, RecipeKind::OneDriveDehydrate);

        let step_cases = [
            (PlanStepKind::DehydrateCloudFiles, "dehydrate_cloud_files"),
            (PlanStepKind::RedirectKnownFolder, "redirect_known_folder"),
            (PlanStepKind::PatchToolConfig, "patch_tool_config"),
            (PlanStepKind::MigrateDataVerified, "migrate_data_verified"),
            (PlanStepKind::ArchiveColdMedia, "archive_cold_media"),
            (
                PlanStepKind::PrivilegedJunctionMigrate,
                "privileged_junction_migrate",
            ),
            (PlanStepKind::MoveMsixPackage, "move_msix_package"),
        ];
        for (step_kind, wire) in step_cases {
            let encoded = serde_json::to_string(&step_kind).unwrap();
            assert_eq!(encoded, format!("\"{wire}\""));
            let decoded: PlanStepKind = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, step_kind);
        }

        let hint_cases = [
            (SoftwarePlanHintKind::NativeRelocate, "native_relocate"),
            (SoftwarePlanHintKind::CloudDehydrate, "cloud_dehydrate"),
            (SoftwarePlanHintKind::ColdMediaArchive, "cold_media_archive"),
            (
                SoftwarePlanHintKind::OldVersionCleanup,
                "old_version_cleanup",
            ),
        ];
        for (hint_kind, wire) in hint_cases {
            let encoded = serde_json::to_string(&hint_kind).unwrap();
            assert_eq!(encoded, format!("\"{wire}\""));
            let decoded: SoftwarePlanHintKind = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, hint_kind);
        }

        let sandbox = temp_sandbox_dir("e51a-recipes-fail-closed");
        let state = build_test_state(&sandbox);
        for (kind, _) in recipe_cases {
            let err = state
                .preview_software_plan(&PreviewSoftwarePlanRequest {
                    recipe_kind: kind,
                    volume: "C:".to_string(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: None,
                    options: BTreeMap::new(),
                })
                .unwrap_err();
            match kind {
                RecipeKind::OneDriveDehydrate | RecipeKind::VersionFamilyQuarantine => {
                    assert_eq!(err.code, "not_scanned")
                }
                RecipeKind::KnownFolderRedirect
                | RecipeKind::ConfigAwareRelocate
                | RecipeKind::ImColdMediaArchive
                | RecipeKind::MsixNativeMove => assert_eq!(err.code, "invalid_request"),
                _ => assert_eq!(err.code, "unsupported_recipe"),
            }
        }
        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e51a_desktop_startup_recovers_stale_running_relocation_and_im_archive_ledgers() {
        use core_actions::{
            ImArchiveAppKind, ImArchiveBatchStatus, ImArchiveEntryRecord, ImArchiveEntryStatus,
            ImArchiveLedgerStore, ImArchiveMediaCategory, NewImArchiveBatch, NewRelocationRecord,
            RelocationKind, RelocationLedgerStore, RelocationStatus,
        };
        use core_protocol::{DataDirMode, DataDirResolution};
        use core_rules::EnvContext;

        let sandbox = temp_sandbox_dir("e51a-startup-recovery");
        let data_root = sandbox.join("data");
        fs::create_dir_all(&data_root).unwrap();
        let data_dir = DataDirResolution {
            root: data_root.clone(),
            mode: DataDirMode::Portable,
            portable_candidate: data_root,
            fallback_reason: None,
        };

        // Pre-seed stale `running` relocation record & IM archive batch as if prior session crashed.
        {
            let mut reloc_store = RelocationLedgerStore::open_in_data_dir(&data_dir).unwrap();
            reloc_store
                .begin_record(&NewRelocationRecord {
                    record_id: "reloc-crashed-1".to_string(),
                    relocation_kind: RelocationKind::KnownFolder,
                    adapter_id: "kf:downloads".to_string(),
                    display_name: "Downloads".to_string(),
                    source_path: r"C:\Users\Dev\Downloads".to_string(),
                    target_path: r"D:\UserData\Downloads".to_string(),
                    reversible: true,
                    before_state_json: r#"{"previous_path":"C:\\Users\\Dev\\Downloads"}"#
                        .to_string(),
                    config_backup_path: None,
                    note: None,
                    created_at_ms: Some(1_700_002_000_000),
                })
                .unwrap();

            let mut im_store = ImArchiveLedgerStore::open_in_data_dir(&data_dir).unwrap();
            im_store
                .begin_batch(&NewImArchiveBatch {
                    batch_id: "imarc-crashed-1".to_string(),
                    app_kind: ImArchiveAppKind::WechatV4,
                    account_label: "wxid_demo****".to_string(),
                    source_root: r"C:\Users\Dev\Documents\xwechat_files\wxid_demo".to_string(),
                    archive_root: r"D:\DiskPulseArchive\wechat_v4\abcd1234\imarc-crashed-1"
                        .to_string(),
                    min_age_days: 90,
                    total_files: 2,
                    manifest_path:
                        r"D:\DiskPulseArchive\wechat_v4\abcd1234\imarc-crashed-1\manifest.json"
                            .to_string(),
                    created_at_ms: Some(1_700_002_001_000),
                })
                .unwrap();
            im_store
                .commit_archive_sub_batch(
                    "imarc-crashed-1",
                    &[ImArchiveEntryRecord {
                        batch_id: "imarc-crashed-1".to_string(),
                        rel_path: r"msg\video\2025-01\a.mp4".to_string(),
                        media_category: ImArchiveMediaCategory::Video,
                        orig_full_path:
                            r"C:\Users\Dev\Documents\xwechat_files\wxid_demo\msg\video\2025-01\a.mp4"
                                .to_string(),
                        archive_full_path:
                            r"D:\DiskPulseArchive\wechat_v4\abcd1234\imarc-crashed-1\msg\video\2025-01\a.mp4"
                                .to_string(),
                        file_size: 4_096,
                        physical_bytes: 4_096,
                        mtime_ms: 1_736_000_000_000,
                        sha256: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
                            .to_string(),
                        status: ImArchiveEntryStatus::Archived,
                        error_note: None,
                    }],
                    Some(1_700_002_002_000),
                )
                .unwrap();
        }

        // Starting DesktopState must recover both stale `running` entries to `interrupted`.
        let repo_rules = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("rules");
        let user_ctx = UserContext {
            user_sid: "S-1-5-21-1000-2000-3000-1001".to_string(),
            user_profile: r"C:\Users\TestDev".to_string(),
            local_app_data: r"C:\Users\TestDev\AppData\Local".to_string(),
            username: Some("TestDev".to_string()),
            user_env_overrides: BTreeMap::new(),
        };
        let env = EnvContext::from_user_context(
            &user_ctx.user_profile,
            Some(&user_ctx.local_app_data),
            &user_ctx.user_env_overrides,
        );
        let state = DesktopState::initialize_with(
            "1.6.0-test".to_string(),
            data_dir.clone(),
            &repo_rules,
            env,
            user_ctx,
            false,
            Arc::new(TestBackend),
        )
        .unwrap();

        let reloc_store = RelocationLedgerStore::open_in_data_dir(&data_dir).unwrap();
        let recovered_reloc = reloc_store
            .get_record("reloc-crashed-1")
            .unwrap()
            .expect("pre-seeded relocation record must remain");
        assert_eq!(recovered_reloc.status, RelocationStatus::Interrupted);
        assert!(recovered_reloc.can_rollback());

        let im_store = ImArchiveLedgerStore::open_in_data_dir(&data_dir).unwrap();
        let (recovered_im, counts) = im_store
            .get_batch("imarc-crashed-1")
            .unwrap()
            .expect("pre-seeded IM archive batch must remain");
        assert_eq!(recovered_im.status, ImArchiveBatchStatus::Interrupted);
        assert_eq!(counts.restorable_files, 1);

        // Verify RAII active guards insert and remove cleanly on drop.
        {
            let _g1 = state.register_active_relocation_record("reloc-live".to_string());
            let _g2 = state.register_active_im_archive_batch("imarc-live".to_string());
            assert!(state
                .active_relocation_record_ids_snapshot()
                .contains("reloc-live"));
            assert!(state
                .active_im_archive_batch_ids_snapshot()
                .contains("imarc-live"));
        }
        assert!(state.active_relocation_record_ids_snapshot().is_empty());
        assert!(state.active_im_archive_batch_ids_snapshot().is_empty());

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e61a_v18_enums_roundtrip_and_unwired_recipes_fail_closed() {
        use crate::software::SoftwarePlanHintKind;

        let recipe_cases = [
            (
                RecipeKind::UninstallResidueReclaim,
                "uninstall_residue_reclaim",
            ),
            (RecipeKind::DuplicateQuarantine, "duplicate_quarantine"),
            (RecipeKind::CustomPlaybook, "custom_playbook"),
            (RecipeKind::AutopilotScheduledRun, "autopilot_scheduled_run"),
        ];
        for (kind, wire) in recipe_cases {
            assert_eq!(recipe_kind_str(kind), wire);
            let encoded = serde_json::to_string(&kind).unwrap();
            assert_eq!(encoded, format!("\"{wire}\""));
            let decoded: RecipeKind = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, kind);
        }

        let step_cases = [
            (
                PlanStepKind::ReclaimUninstallResidue,
                "reclaim_uninstall_residue",
            ),
            (
                PlanStepKind::QuarantineDuplicatesVerified,
                "quarantine_duplicates_verified",
            ),
        ];
        for (step_kind, wire) in step_cases {
            let encoded = serde_json::to_string(&step_kind).unwrap();
            assert_eq!(encoded, format!("\"{wire}\""));
            let decoded: PlanStepKind = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, step_kind);
        }

        let hint_encoded =
            serde_json::to_string(&SoftwarePlanHintKind::UninstallResidueReview).unwrap();
        assert_eq!(hint_encoded, "\"uninstall_residue_review\"");
        let hint_decoded: SoftwarePlanHintKind = serde_json::from_str(&hint_encoded).unwrap();
        assert_eq!(hint_decoded, SoftwarePlanHintKind::UninstallResidueReview);

        let sandbox = temp_sandbox_dir("e61a-recipes-fail-closed");
        let state = build_test_state(&sandbox);
        let unwired_v18_recipes = [RecipeKind::AutopilotScheduledRun];
        for kind in unwired_v18_recipes {
            let err = state
                .preview_software_plan(&PreviewSoftwarePlanRequest {
                    recipe_kind: kind,
                    volume: "C:".to_string(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: None,
                    options: BTreeMap::new(),
                })
                .unwrap_err();
            assert_eq!(err.code, "unsupported_recipe");
        }
        // `CustomPlaybook` is wired in E6.6b and requires `options.playbook_id`.
        let pb_err = state
            .preview_software_plan(&PreviewSoftwarePlanRequest {
                recipe_kind: RecipeKind::CustomPlaybook,
                volume: "C:".to_string(),
                software_id: None,
                clean_mode: None,
                quarantine_policy: None,
                target_path: None,
                options: BTreeMap::new(),
            })
            .unwrap_err();
        assert_eq!(pb_err.code, "invalid_request");
        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e61a_desktop_startup_initializes_v18_tables_and_recovers_autopilot_runs_respecting_lock() {
        use core_actions::{
            AuditActionType, AuditLogFilter, AuditLogStore, AutopilotFileLock,
            AutopilotLedgerStore, AutopilotRunMode, AutopilotRunStatus, AutopilotRunTriggerSource,
            NewAutopilotRun, UninstallSessionStore, UsnAdvisoryCooldownStore,
        };
        use core_protocol::{DataDirMode, DataDirResolution};
        use core_rules::EnvContext;

        let sandbox = temp_sandbox_dir("e61a-startup-recovery");
        let data_root = sandbox.join("data");
        fs::create_dir_all(&data_root).unwrap();
        let data_dir = DataDirResolution {
            root: data_root.clone(),
            mode: DataDirMode::Portable,
            portable_candidate: data_root,
            fallback_reason: None,
        };

        // Pre-seed a stale `running` autopilot run as if a prior CLI or desktop scheduler crashed.
        {
            let mut ap_store = AutopilotLedgerStore::open_in_data_dir(&data_dir).unwrap();
            ap_store
                .begin_run(&NewAutopilotRun {
                    run_id: "aprun-crashed-1".to_string(),
                    schedule_id: Some("sched-daily".to_string()),
                    trigger_source: AutopilotRunTriggerSource::CliHeadless,
                    mode: AutopilotRunMode::DryRun,
                    summary: "Prior crashed CLI dry run".to_string(),
                    started_at_ms: Some(1_700_000_000_000),
                })
                .unwrap();
        }

        let repo_rules = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("rules");
        let user_ctx = UserContext {
            user_sid: "S-1-5-21-1000-2000-3000-1001".to_string(),
            user_profile: sandbox.join("profile").display().to_string(),
            local_app_data: sandbox
                .join("profile")
                .join("AppData")
                .join("Local")
                .display()
                .to_string(),
            username: Some("TestUser".to_string()),
            user_env_overrides: BTreeMap::new(),
        };
        let env = EnvContext::from_user_context(
            &user_ctx.user_profile,
            Some(&user_ctx.local_app_data),
            &user_ctx.user_env_overrides,
        );

        // 1. While another process holds `<data_dir>/autopilot.lock`, DesktopState startup must
        //    succeed and initialize all 4 V1.8 tables WITHOUT marking the live run interrupted.
        {
            let _held_lock = AutopilotFileLock::try_acquire_in_data_dir(&data_dir).unwrap();
            let _state_locked = DesktopState::initialize_with(
                "1.8.0-test".to_string(),
                data_dir.clone(),
                &repo_rules,
                env.clone(),
                user_ctx.clone(),
                false,
                Arc::new(TestBackend),
            )
            .unwrap();

            let ap_store = AutopilotLedgerStore::open_in_data_dir(&data_dir).unwrap();
            assert_eq!(
                ap_store.get_run("aprun-crashed-1").unwrap().unwrap().status,
                AutopilotRunStatus::Running
            );
        }

        // 2. Once the lock is released, startup recovery marks residual `running -> interrupted`
        //    atomically with `audit_logs`.
        let state = DesktopState::initialize_with(
            "1.8.0-test".to_string(),
            data_dir.clone(),
            &repo_rules,
            env,
            user_ctx,
            false,
            Arc::new(TestBackend),
        )
        .unwrap();

        let ap_store = AutopilotLedgerStore::open_in_data_dir(&data_dir).unwrap();
        let recovered = ap_store
            .get_run("aprun-crashed-1")
            .unwrap()
            .expect("pre-seeded autopilot run must remain");
        assert_eq!(recovered.status, AutopilotRunStatus::Interrupted);
        assert!(recovered.finished_at_ms.is_some());

        // Verify all 4 V1.8 tables are initialized & queryable on the shared diskpulse.db.
        let uninst_store = UninstallSessionStore::open_in_data_dir(&data_dir).unwrap();
        assert!(uninst_store
            .list_sessions(&Default::default())
            .unwrap()
            .is_empty());
        let cooldown_store = UsnAdvisoryCooldownStore::open_in_data_dir(&data_dir).unwrap();
        assert!(cooldown_store.list_by_volume(None).unwrap().is_empty());
        assert!(ap_store.list_schedules(None, false).unwrap().is_empty());

        let audit_store = AuditLogStore::open_in_data_dir(&data_dir).unwrap();
        let ap_audits = audit_store
            .list(&AuditLogFilter {
                action_type: Some(AuditActionType::AutopilotRun),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(ap_audits.len(), 2); // 1 begin_run + 1 startup_crash_recovery

        // Verify RAII active guard inserts and removes cleanly on drop.
        {
            let _g = state.register_active_autopilot_run("aprun-live".to_string());
            assert!(state
                .active_autopilot_run_ids_snapshot()
                .contains("aprun-live"));
        }
        assert!(state.active_autopilot_run_ids_snapshot().is_empty());

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e51b_desktop_privileged_junction_migrate_recover_restore_and_legacy_capability_gate() {
        use core_actions::{
            JunctionRecoverFsOutcome, JunctionRestoreFsOutcome, JunctionStagingFsOutcome,
            JunctionSwapFsOutcome,
        };
        use core_protocol::{
            BackendKind, IpcError, IpcErrorCode, IpcProgressEvent, PongInfo, PrivilegedBackend,
            ScanVolumeIpcOutput, ScanVolumeIpcRequest, UserContext,
        };
        use core_rules::EnvContext;
        use std::sync::{Arc, Mutex};

        struct MockJunctionBackend {
            capabilities: Vec<String>,
            ops: Mutex<Vec<(String, bool)>>,
            swap_interrupted: bool,
        }

        impl PrivilegedBackend for MockJunctionBackend {
            fn backend_kind(&self) -> BackendKind {
                BackendKind::OnDemandHelper
            }

            fn status(&self) -> HelperStatus {
                HelperStatus {
                    backend_kind: BackendKind::OnDemandHelper,
                    state: HelperConnectionState::Connected,
                    helper_pid: Some(4242),
                    is_elevated: true,
                    pipe_name: None,
                    uptime_ms: Some(100),
                    idle_timeout_ms: 300_000,
                    remaining_idle_ms: Some(299_900),
                    last_error: None,
                }
            }

            fn ping(&self, _user_ctx: &UserContext) -> Result<PongInfo, IpcError> {
                Ok(PongInfo {
                    helper_pid: 4242,
                    helper_version: "1.7.0-test".to_string(),
                    is_elevated: true,
                    uptime_ms: 100,
                    idle_timeout_ms: 300_000,
                    remaining_idle_ms: 299_900,
                    capabilities: self.capabilities.clone(),
                })
            }

            fn scan_volume(
                &self,
                _user_ctx: &UserContext,
                _req: &ScanVolumeIpcRequest,
            ) -> Result<ScanVolumeIpcOutput, IpcError> {
                Err(IpcError::new(IpcErrorCode::UnsupportedCommand, "unused"))
            }

            fn collect_software_inventory(
                &self,
                _user_ctx: &UserContext,
            ) -> Result<core_protocol::InstalledSoftwareInventoryPayload, IpcError> {
                Err(IpcError::new(IpcErrorCode::UnsupportedCommand, "unused"))
            }

            fn execute_junction_action(
                &self,
                user_ctx: &UserContext,
                action_json: &str,
                dry_run: bool,
            ) -> Result<String, IpcError> {
                self.execute_junction_action_with_progress(
                    user_ctx,
                    action_json,
                    dry_run,
                    None,
                    &mut |_| {},
                )
            }

            fn execute_junction_action_with_progress(
                &self,
                _user_ctx: &UserContext,
                action_json: &str,
                dry_run: bool,
                _cancel: Option<&CancelToken>,
                on_progress: &mut dyn FnMut(IpcProgressEvent),
            ) -> Result<String, IpcError> {
                let op: PrivilegedJunctionOp = serde_json::from_str(action_json).unwrap();
                assert_eq!(
                    dry_run,
                    !op.is_mutating(),
                    "dry_run must match op.is_mutating()"
                );
                let sha = "a".repeat(64);
                let resp = match op {
                    PrivilegedJunctionOp::PlanMigrate {
                        source_path,
                        target_path,
                    } => {
                        self.ops
                            .lock()
                            .unwrap()
                            .push(("plan_migrate".to_string(), dry_run));
                        PrivilegedJunctionResponse::PlanMigrate(JunctionPlan {
                            source_path: source_path.to_string_lossy().to_string(),
                            canonical_source_path: source_path
                                .to_string_lossy()
                                .to_ascii_lowercase(),
                            target_path: target_path.to_string_lossy().to_string(),
                            canonical_target_path: target_path
                                .to_string_lossy()
                                .to_ascii_lowercase(),
                            staging_path: format!("{}.diskpulse_staging", target_path.display()),
                            backup_path: format!("{}.diskpulse_bak", source_path.display()),
                            source_volume: "C:".to_string(),
                            target_volume: "D:".to_string(),
                            is_cross_volume: true,
                            size_bytes: 4096,
                            logical_bytes: 4096,
                            file_count: 2,
                            dir_count: 1,
                            required_target_free_bytes: 4506,
                            target_available_bytes: 100 * 1024 * 1024,
                            reclaim_on_source_volume_bytes: 4096,
                        })
                    }
                    PrivilegedJunctionOp::CopyAndVerifyStaging {
                        source_path,
                        target_path,
                    } => {
                        self.ops
                            .lock()
                            .unwrap()
                            .push(("copy_and_verify_staging".to_string(), dry_run));
                        on_progress(IpcProgressEvent {
                            phase: "copying".to_string(),
                            phase_label: "2/6 copying".to_string(),
                            files_done: 2,
                            files_total: Some(2),
                            bytes_done: 4096,
                            bytes_total: Some(4096),
                            percent: Some(100),
                            cancellable: true,
                            current_item: None,
                        });
                        PrivilegedJunctionResponse::CopyAndVerifyStaging(JunctionStagingFsOutcome {
                            source_path: source_path.to_string_lossy().to_string(),
                            target_path: target_path.to_string_lossy().to_string(),
                            staging_path: format!("{}.diskpulse_staging", target_path.display()),
                            file_count: 2,
                            dir_count: 1,
                            logical_bytes: 4096,
                            physical_bytes: 4096,
                            sha256_root: sha,
                        })
                    }
                    PrivilegedJunctionOp::SwapAndActivate {
                        source_path,
                        target_path,
                        expected_sha256_root,
                    } => {
                        self.ops
                            .lock()
                            .unwrap()
                            .push(("swap_and_activate".to_string(), dry_run));
                        if self.swap_interrupted {
                            PrivilegedJunctionResponse::SwapAndActivate(
                                JunctionSwapFsOutcome::InterruptedAt {
                                    state: JunctionState::Swapped,
                                    sha256_root: Some(expected_sha256_root),
                                    error_code: "io_error".to_string(),
                                    message: "simulated backup delete failure".to_string(),
                                },
                            )
                        } else {
                            PrivilegedJunctionResponse::SwapAndActivate(
                                JunctionSwapFsOutcome::Active {
                                    source_path: source_path.to_string_lossy().to_string(),
                                    target_path: target_path.to_string_lossy().to_string(),
                                    file_count: 2,
                                    dir_count: 1,
                                    logical_bytes: 4096,
                                    physical_bytes: 4096,
                                    sha256_root: expected_sha256_root,
                                    is_cross_volume: true,
                                    reclaimed_source_volume_bytes: 4096,
                                },
                            )
                        }
                    }
                    PrivilegedJunctionOp::RecoverInterrupted { entry, .. } => {
                        self.ops
                            .lock()
                            .unwrap()
                            .push(("recover_interrupted".to_string(), dry_run));
                        PrivilegedJunctionResponse::RecoverInterrupted(
                            JunctionRecoverFsOutcome::Resumed {
                                file_count: 2,
                                dir_count: 1,
                                logical_bytes: 4096,
                                physical_bytes: entry.size_bytes,
                                sha256_root: entry.sha256_root.unwrap_or(sha),
                                is_cross_volume: true,
                                reclaimed_source_volume_bytes: entry.size_bytes,
                            },
                        )
                    }
                    PrivilegedJunctionOp::RestoreActive { entry } => {
                        self.ops
                            .lock()
                            .unwrap()
                            .push(("restore_active".to_string(), dry_run));
                        PrivilegedJunctionResponse::RestoreActive(JunctionRestoreFsOutcome {
                            file_count: 2,
                            dir_count: 1,
                            logical_bytes: 4096,
                            physical_bytes: entry.size_bytes,
                            sha256_root: entry.sha256_root.unwrap_or(sha),
                            was_cross_volume: true,
                            warnings: Vec::new(),
                        })
                    }
                };
                Ok(serde_json::to_string(&resp).unwrap())
            }

            fn shutdown(&self) -> Result<(), IpcError> {
                Ok(())
            }
        }

        let make_state = |sandbox: &Path, backend: Arc<dyn PrivilegedBackend>| {
            let data_root = sandbox.join("data");
            fs::create_dir_all(&data_root).unwrap();
            let data_dir = core_protocol::DataDirResolution {
                root: data_root.clone(),
                mode: core_protocol::DataDirMode::Portable,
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
                user_profile: r"C:\Users\TestDev".to_string(),
                local_app_data: r"C:\Users\TestDev\AppData\Local".to_string(),
                username: Some("TestDev".to_string()),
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
                &repo_rules,
                env,
                user_ctx,
                false,
                backend,
            )
            .unwrap()
        };

        // 1. Legacy backend without `CAP_JUNCTION_PRIVILEGED_V1` is rejected with `unsupported_command`.
        let sandbox1 = temp_sandbox_dir("e51b_legacy_gate");
        let legacy_backend = Arc::new(MockJunctionBackend {
            capabilities: vec![CAP_WOF_COMPACT_PRIVILEGED_V1.to_string()],
            ops: Mutex::new(Vec::new()),
            swap_interrupted: false,
        });
        let legacy_state = make_state(&sandbox1, legacy_backend.clone());
        let mut j_store1 = JunctionStore::open_in_data_dir(legacy_state.data_dir()).unwrap();
        let err = legacy_state
            .execute_privileged_junction_migrate(
                Path::new(r"C:\Program Files\DemoApp"),
                Path::new(r"D:\Moved\DemoApp"),
                &mut j_store1,
                &CancelToken::new(),
                &|_| {},
            )
            .unwrap_err();
        assert_eq!(err.code, "unsupported_command");
        assert!(legacy_backend.ops.lock().unwrap().is_empty());
        let _ = fs::remove_dir_all(&sandbox1);

        // 2. Full privileged migrate (`PlanMigrate -> CopyAndVerifyStaging -> SwapAndActivate`) +
        //    `RestoreActive` through DesktopState + `junction_ledger` persistence.
        let sandbox2 = temp_sandbox_dir("e51b_full_route");
        let modern_backend = Arc::new(MockJunctionBackend {
            capabilities: vec![
                CAP_WOF_COMPACT_PRIVILEGED_V1.to_string(),
                CAP_JUNCTION_PRIVILEGED_V1.to_string(),
            ],
            ops: Mutex::new(Vec::new()),
            swap_interrupted: false,
        });
        let state = make_state(&sandbox2, modern_backend.clone());
        let mut j_store = JunctionStore::open_in_data_dir(state.data_dir()).unwrap();
        let seen_copy_progress = std::sync::atomic::AtomicBool::new(false);
        let report = state
            .execute_privileged_junction_migrate(
                Path::new(r"C:\Program Files\DemoApp"),
                Path::new(r"D:\Moved\DemoApp"),
                &mut j_store,
                &CancelToken::new(),
                &|ap| {
                    if ap.phase == "copying" {
                        seen_copy_progress.store(true, Ordering::SeqCst);
                    }
                },
            )
            .unwrap();
        assert!(seen_copy_progress.load(Ordering::SeqCst));
        assert_eq!(report.entry.state, JunctionState::Active);
        assert_eq!(report.reclaimed_source_volume_bytes, 4096);
        assert_eq!(
            *modern_backend.ops.lock().unwrap(),
            vec![
                ("plan_migrate".to_string(), true),
                ("copy_and_verify_staging".to_string(), false),
                ("swap_and_activate".to_string(), false),
            ]
        );
        drop(j_store);

        // One-click migrate-back (`restore_junction_entry`) routes through `RestoreActive`.
        let restored = state.restore_junction_entry(&report.entry.id).unwrap();
        assert_eq!(restored.entry.state, JunctionState::Restored);
        assert_eq!(
            modern_backend.ops.lock().unwrap().last().cloned(),
            Some(("restore_active".to_string(), false))
        );
        let _ = fs::remove_dir_all(&sandbox2);

        // 3. Interrupted `SwapAndActivate` (`InterruptedAt(Swapped)`) persists `Swapped` in UI DB,
        //    and `recover_interrupted_junction` routes through `RecoverInterrupted` to `Active`.
        let sandbox3 = temp_sandbox_dir("e51b_interrupted_recover");
        let interrupted_backend = Arc::new(MockJunctionBackend {
            capabilities: vec![CAP_JUNCTION_PRIVILEGED_V1.to_string()],
            ops: Mutex::new(Vec::new()),
            swap_interrupted: true,
        });
        let state3 = make_state(&sandbox3, interrupted_backend.clone());
        let mut j_store3 = JunctionStore::open_in_data_dir(state3.data_dir()).unwrap();
        let err = state3
            .execute_privileged_junction_migrate(
                Path::new(r"C:\Program Files\DemoApp"),
                Path::new(r"D:\Moved\DemoApp"),
                &mut j_store3,
                &CancelToken::new(),
                &|_| {},
            )
            .unwrap_err();
        assert_eq!(err.code, "io_error");
        let interrupted_rows = j_store3.list_interrupted().unwrap();
        assert_eq!(interrupted_rows.len(), 1);
        assert_eq!(interrupted_rows[0].state, JunctionState::Swapped);
        let interrupted_id = interrupted_rows[0].id.clone();
        drop(j_store3);

        let recovered = state3
            .recover_interrupted_junction(&interrupted_id, RecoveryStrategy::Resume)
            .unwrap();
        assert_eq!(recovered.outcome, "resumed");
        assert_eq!(recovered.entry.state, JunctionState::Active);
        assert_eq!(
            interrupted_backend.ops.lock().unwrap().last().cloned(),
            Some(("recover_interrupted".to_string(), false))
        );
        let _ = fs::remove_dir_all(&sandbox3);
    }

    #[test]
    fn p1_5_desktop_keeps_verified_interrupted_on_unconfirmed_locked_response_and_restores_only_on_rolled_back(
    ) {
        use core_actions::{
            JunctionStagingFsOutcome, JunctionSwapFsOutcome, LockingAppType, LockingProcess,
        };
        use core_protocol::{
            BackendKind, IpcError, IpcErrorCode, IpcProgressEvent, PongInfo, PrivilegedBackend,
            ScanVolumeIpcOutput, ScanVolumeIpcRequest, UserContext,
        };
        use core_rules::EnvContext;
        use std::sync::Arc;

        #[derive(Clone, Copy)]
        enum SwapBehavior {
            BareLocked,
            ConfirmedRolledBack,
        }

        struct MockSwapLockBackend {
            behavior: SwapBehavior,
        }

        impl PrivilegedBackend for MockSwapLockBackend {
            fn backend_kind(&self) -> BackendKind {
                BackendKind::OnDemandHelper
            }
            fn status(&self) -> HelperStatus {
                HelperStatus {
                    backend_kind: BackendKind::OnDemandHelper,
                    state: HelperConnectionState::Connected,
                    helper_pid: Some(4242),
                    is_elevated: true,
                    pipe_name: None,
                    uptime_ms: Some(100),
                    idle_timeout_ms: 300_000,
                    remaining_idle_ms: Some(299_900),
                    last_error: None,
                }
            }
            fn ping(&self, _user_ctx: &UserContext) -> Result<PongInfo, IpcError> {
                Ok(PongInfo {
                    helper_pid: 4242,
                    helper_version: "1.7.0-test".to_string(),
                    is_elevated: true,
                    uptime_ms: 100,
                    idle_timeout_ms: 300_000,
                    remaining_idle_ms: 299_900,
                    capabilities: vec![CAP_JUNCTION_PRIVILEGED_V1.to_string()],
                })
            }
            fn scan_volume(
                &self,
                _user_ctx: &UserContext,
                _req: &ScanVolumeIpcRequest,
            ) -> Result<ScanVolumeIpcOutput, IpcError> {
                Err(IpcError::new(IpcErrorCode::UnsupportedCommand, "unused"))
            }
            fn collect_software_inventory(
                &self,
                _user_ctx: &UserContext,
            ) -> Result<core_protocol::InstalledSoftwareInventoryPayload, IpcError> {
                Err(IpcError::new(IpcErrorCode::UnsupportedCommand, "unused"))
            }
            fn execute_junction_action(
                &self,
                user_ctx: &UserContext,
                action_json: &str,
                dry_run: bool,
            ) -> Result<String, IpcError> {
                self.execute_junction_action_with_progress(
                    user_ctx,
                    action_json,
                    dry_run,
                    None,
                    &mut |_| {},
                )
            }
            fn execute_junction_action_with_progress(
                &self,
                _user_ctx: &UserContext,
                action_json: &str,
                _dry_run: bool,
                _cancel: Option<&CancelToken>,
                _on_progress: &mut dyn FnMut(IpcProgressEvent),
            ) -> Result<String, IpcError> {
                let op: PrivilegedJunctionOp = serde_json::from_str(action_json).unwrap();
                let sha = "b".repeat(64);
                let resp = match op {
                    PrivilegedJunctionOp::PlanMigrate {
                        source_path,
                        target_path,
                    } => PrivilegedJunctionResponse::PlanMigrate(JunctionPlan {
                        source_path: source_path.display().to_string(),
                        canonical_source_path: source_path.to_string_lossy().to_ascii_lowercase(),
                        target_path: target_path.display().to_string(),
                        canonical_target_path: target_path.to_string_lossy().to_ascii_lowercase(),
                        staging_path: format!("{}.diskpulse_staging", target_path.display()),
                        backup_path: format!("{}.diskpulse_bak", source_path.display()),
                        source_volume: "C:".to_string(),
                        target_volume: "D:".to_string(),
                        is_cross_volume: true,
                        file_count: 1,
                        dir_count: 1,
                        logical_bytes: 1024,
                        size_bytes: 4096,
                        reclaim_on_source_volume_bytes: 4096,
                        target_available_bytes: 100 * 1024 * 1024,
                        required_target_free_bytes: 8192,
                    }),
                    PrivilegedJunctionOp::CopyAndVerifyStaging {
                        source_path,
                        target_path,
                    } => {
                        PrivilegedJunctionResponse::CopyAndVerifyStaging(JunctionStagingFsOutcome {
                            source_path: source_path.display().to_string(),
                            target_path: target_path.display().to_string(),
                            staging_path: format!("{}.diskpulse_staging", target_path.display()),
                            file_count: 1,
                            dir_count: 1,
                            logical_bytes: 1024,
                            physical_bytes: 4096,
                            sha256_root: sha,
                        })
                    }
                    PrivilegedJunctionOp::SwapAndActivate { source_path, .. } => {
                        match self.behavior {
                            SwapBehavior::BareLocked => {
                                PrivilegedJunctionResponse::LockedByProcesses {
                                    path: source_path.display().to_string(),
                                    processes: vec![LockingProcess {
                                        pid: 5555,
                                        process_start_time_100ns: 133_500_000_000_000_000,
                                        app_name: "Locker.exe".to_string(),
                                        service_short_name: None,
                                        app_type: LockingAppType::MainWindow,
                                        session_id: 1,
                                        executable_path: None,
                                        restartable: true,
                                    }],
                                }
                            }
                            SwapBehavior::ConfirmedRolledBack => {
                                PrivilegedJunctionResponse::SwapAndActivate(
                                    JunctionSwapFsOutcome::RolledBack {
                                        rolled_back_from: JunctionState::Verified,
                                        cleaned_staging: false,
                                        cleaned_target: true,
                                        restored_backup: false,
                                        removed_junction: false,
                                        error_code: "locked_by_processes".to_string(),
                                        message: "locked at step 4b and rolled back cleanly"
                                            .to_string(),
                                    },
                                )
                            }
                        }
                    }
                    other => panic!("unexpected op: {other:?}"),
                };
                Ok(serde_json::to_string(&resp).unwrap())
            }

            fn shutdown(&self) -> Result<(), IpcError> {
                Ok(())
            }
        }

        let make_state = |sandbox: &Path, behavior: SwapBehavior| {
            let data_root = sandbox.join("data");
            fs::create_dir_all(&data_root).unwrap();
            let data_dir = core_protocol::DataDirResolution {
                root: data_root.clone(),
                mode: core_protocol::DataDirMode::Portable,
                portable_candidate: data_root,
                fallback_reason: None,
            };
            let repo_rules = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("..")
                .join("..")
                .join("rules");
            let user_ctx = UserContext {
                user_sid: "S-1-5-21-1-2-3-1001".to_string(),
                user_profile: r"C:\Users\Alice".to_string(),
                local_app_data: r"C:\Users\Alice\AppData\Local".to_string(),
                username: Some("Alice".to_string()),
                user_env_overrides: std::collections::BTreeMap::new(),
            };
            let env = EnvContext::from_user_context(
                &user_ctx.user_profile,
                Some(&user_ctx.local_app_data),
                &user_ctx.user_env_overrides,
            );
            DesktopState::initialize_with(
                "1.7.0-test".to_string(),
                data_dir,
                &repo_rules,
                env,
                user_ctx,
                false,
                Arc::new(MockSwapLockBackend { behavior }),
            )
            .unwrap()
        };

        // Case 1: Bare `LockedByProcesses` (no confirmed rollback) MUST keep ledger in `Verified`
        // (interrupted) and NOT falsely commit `Restored`.
        let sb1 = temp_sandbox_dir("p1_5_bare_locked");
        let st1 = make_state(&sb1, SwapBehavior::BareLocked);
        let mut js1 = JunctionStore::open_in_data_dir(st1.data_dir()).unwrap();
        let err1 = st1
            .execute_privileged_junction_migrate(
                Path::new(r"C:\Program Files\DemoApp"),
                Path::new(r"D:\Moved\DemoApp"),
                &mut js1,
                &CancelToken::new(),
                &|_| {},
            )
            .unwrap_err();
        assert_eq!(err1.code, "locked_by_processes");
        let interrupted = js1.list_interrupted().unwrap();
        assert_eq!(interrupted.len(), 1);
        assert_eq!(
            interrupted[0].state,
            JunctionState::Verified,
            "unconfirmed LockedByProcesses must leave entry interrupted in Verified, not Restored"
        );
        drop(js1);
        let _ = fs::remove_dir_all(&sb1);

        // Case 2: Confirmed `SwapAndActivate(RolledBack { cleaned_target: true })` DOES settle to `Restored`.
        let sb2 = temp_sandbox_dir("p1_5_confirmed_rb");
        let st2 = make_state(&sb2, SwapBehavior::ConfirmedRolledBack);
        let mut js2 = JunctionStore::open_in_data_dir(st2.data_dir()).unwrap();
        let err2 = st2
            .execute_privileged_junction_migrate(
                Path::new(r"C:\Program Files\DemoApp"),
                Path::new(r"D:\Moved\DemoApp"),
                &mut js2,
                &CancelToken::new(),
                &|_| {},
            )
            .unwrap_err();
        assert_eq!(err2.code, "locked_by_processes");
        assert!(
            js2.list_interrupted().unwrap().is_empty(),
            "confirmed RolledBack should settle the entry to Restored"
        );
        drop(js2);
        let _ = fs::remove_dir_all(&sb2);
    }
}
