use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(test)]
use core_actions::QuarantineConfig;
use core_actions::{
    is_permission_denied_action_error, path_requires_elevation_for_mutation,
    path_should_route_privileged_junction, probe_config_adapter_with, resolve_env_redirect_target,
    verify_junction_points_to, ActionError, AuditActionType, AuditLogEntry, AuditLogFilter,
    AuditLogStore, AuditLogSummary, BatchPurgeReport, ConfigConflict, ConfigRelocateAvailability,
    ConfigRelocateDeps, ConfigRelocateEnv, EnvChangeBroadcaster, EnvMigrationMode,
    EnvRedirectRequest, EnvRedirector, EnvRegistryStore, EnvRegistryValue,
    ExpiredQuarantineReminder, InterruptedJunctionTask, JunctionConfig, JunctionLedgerEntry,
    JunctionLedgerFilter, JunctionLedgerSummary, JunctionManager, JunctionMigrateOptions,
    JunctionRecoverFsOutcome, JunctionRecoveryOutcome, JunctionRestoreOptions, JunctionState,
    JunctionStore, LockInspector, ManualPurgeConfirmation, MockEnvBroadcaster, MockLockInspector,
    MockProcessNameProbe, MockVolumeProbe, PathGuard, PrivilegedJunctionOp,
    PrivilegedJunctionResponse, PrivilegedQuarantineOp, PrivilegedQuarantineResponse, PurgeFailure,
    PurgeItemReport, QuarantineFilter, QuarantineItem, QuarantineItemStatus,
    QuarantineLocationMode, QuarantineManager, QuarantinePurgeOptions, QuarantineRestoreOptions,
    QuarantineRestoreReport, QuarantineStore, QuarantineSummary, RecoveryStrategy, VolumeProbe,
    WindowsRestartManager, WindowsVolumeProbe, CROSS_DRIVE_QUARANTINE_DIR_NAME, MILLIS_PER_DAY,
    SAME_DRIVE_SYSTEM_QUARANTINE_SUBDIR,
};
use core_protocol::{normalize_volume, VolumeDriveInfo};
use core_rules::{InstalledSoftwareInventory, RuleCategory};
use diskpulse_helper::list_local_volumes;
use serde::{Deserialize, Serialize};

use crate::actions::{collect_target_drives, map_action_err, TargetDriveOptionDto};
use crate::config_relocate::{config_adapter_for_env_var, config_adapter_for_rule_id};
use crate::dto::CommandError;
use crate::state::DesktopState;

/// Read-only `EnvRegistryStore` view over an existing [`EnvRedirector`] so config conflict probing
/// inside `list_env_redirects_with_probe` shares the exact same (real or mock) registry store.
struct EnvRedirectorReadOnlyStore<'a, S, B, L, V>(&'a EnvRedirector<S, B, L, V>)
where
    S: EnvRegistryStore,
    B: EnvChangeBroadcaster,
    L: LockInspector,
    V: VolumeProbe;

impl<S, B, L, V> EnvRegistryStore for EnvRedirectorReadOnlyStore<'_, S, B, L, V>
where
    S: EnvRegistryStore,
    B: EnvChangeBroadcaster,
    L: LockInspector,
    V: VolumeProbe,
{
    fn get_value(&self, var_name: &str) -> Result<Option<EnvRegistryValue>, ActionError> {
        self.0.read_current(var_name)
    }

    fn set_value(&self, var_name: &str, _value: &EnvRegistryValue) -> Result<(), ActionError> {
        Err(ActionError::EnvRegistryFailed {
            operation: "set_value",
            var_name: var_name.to_string(),
            win32_code: None,
            message: "read-only probe store cannot mutate HKCU\\Environment".to_string(),
        })
    }

    fn delete_value(&self, var_name: &str) -> Result<bool, ActionError> {
        Err(ActionError::EnvRegistryFailed {
            operation: "delete_value",
            var_name: var_name.to_string(),
            win32_code: None,
            message: "read-only probe store cannot delete from HKCU\\Environment".to_string(),
        })
    }
}

/// Aggregate governance summary used for the Governance header and SideRail live badge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceOverviewDto {
    pub quarantine_summary: QuarantineSummary,
    pub junction_summary: JunctionLedgerSummary,
    pub interrupted_junction_count: usize,
    pub env_redirected_count: usize,
    pub env_total_count: usize,
    pub audit_summary: AuditLogSummary,
    pub available_target_drives: Vec<TargetDriveOptionDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_cross_drive_root: Option<String>,
    pub same_drive_staging_root: String,
    pub checked_at_ms: i64,
}

/// UI-enriched quarantine item row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineItemDto {
    pub id: String,
    pub name: String,
    pub orig_path: String,
    pub orig_volume: String,
    pub staged_path: String,
    pub location_mode: QuarantineLocationMode,
    pub size_bytes: u64,
    pub immediate_reclaim_bytes: u64,
    pub staged_pending_bytes: u64,
    pub moved_at: i64,
    pub expire_at: i64,
    pub status: QuarantineItemStatus,
    pub is_expired: bool,
    /// Remaining observation days (>= 0 while within observation window, 0 once expired).
    pub remaining_days: i64,
}

impl QuarantineItemDto {
    fn from_item(item: QuarantineItem, now_ms: i64) -> Self {
        let name = extract_leaf_name(&item.orig_path);
        let orig_volume = extract_volume_prefix(&item.orig_path);
        let is_expired = item.is_expired_at(now_ms);
        let immediate_reclaim_bytes = item.immediate_reclaim_bytes();
        let staged_pending_bytes = item.staged_pending_bytes();
        let remaining_ms = item.expire_at.saturating_sub(now_ms);
        let remaining_days = if remaining_ms <= 0 {
            0
        } else {
            (remaining_ms + MILLIS_PER_DAY - 1) / MILLIS_PER_DAY
        };
        Self {
            id: item.id,
            name,
            orig_path: item.orig_path,
            orig_volume,
            staged_path: item.staged_path,
            location_mode: item.location_mode,
            size_bytes: item.size_bytes,
            immediate_reclaim_bytes,
            staged_pending_bytes,
            moved_at: item.moved_at,
            expire_at: item.expire_at,
            status: item.status,
            is_expired,
            remaining_days,
        }
    }
}

/// Query response for `list_quarantine_items`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineListDto {
    pub summary: QuarantineSummary,
    pub expired_reminder: ExpiredQuarantineReminder,
    pub items: Vec<QuarantineItemDto>,
    pub checked_at_ms: i64,
}

/// Execution report returned by `restore_quarantine_item`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineRestoreReportDto {
    pub item: QuarantineItemDto,
    pub restored_at_ms: i64,
    pub audit_log_id: i64,
}

/// Execution report returned by `purge_quarantine_item`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeItemReportDto {
    pub item: QuarantineItemDto,
    pub purged_at_ms: i64,
    pub source_volume_reclaimed_bytes: u64,
    pub quarantine_volume_freed_bytes: u64,
    pub already_missing_on_disk: bool,
    pub audit_log_id: i64,
}

impl PurgeItemReportDto {
    fn from_report(r: PurgeItemReport) -> Self {
        let now = r.purged_at_ms;
        Self {
            item: QuarantineItemDto::from_item(r.item, now),
            purged_at_ms: r.purged_at_ms,
            source_volume_reclaimed_bytes: r.source_volume_reclaimed_bytes,
            quarantine_volume_freed_bytes: r.quarantine_volume_freed_bytes,
            already_missing_on_disk: r.already_missing_on_disk,
            audit_log_id: r.audit_log_id,
        }
    }
}

/// Maximum number of quarantine IDs accepted in a single batch restore/purge request (Spec 06 §4.4).
pub const MAX_QUARANTINE_BATCH_IDS: usize = 200;

/// Maximum number of environment variables accepted in a single batch redirect request (Spec 06 §4.3).
pub const MAX_ENV_REDIRECT_BATCH_ITEMS: usize = 64;

/// Batch purge mode for `purge_quarantine_batch` / `purge_quarantine_selected`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineBatchPurgeMode {
    Expired,
    AllActive,
    Selected,
}

/// Execution report returned by `restore_quarantine_batch` (Spec 06 §4.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchQuarantineRestoreReportDto {
    pub restored: Vec<QuarantineRestoreReportDto>,
    pub failed: Vec<PurgeFailure>,
}

/// Execution report returned by `purge_quarantine_batch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchPurgeReportDto {
    pub mode: QuarantineBatchPurgeMode,
    pub checked_at_ms: i64,
    pub purged: Vec<PurgeItemReportDto>,
    pub failed: Vec<PurgeFailure>,
    pub total_source_volume_reclaimed_bytes: u64,
    pub total_quarantine_volume_freed_bytes: u64,
}

impl BatchPurgeReportDto {
    fn from_report(mode: QuarantineBatchPurgeMode, r: BatchPurgeReport) -> Self {
        Self {
            mode,
            checked_at_ms: r.checked_at_ms,
            purged: r
                .purged
                .into_iter()
                .map(PurgeItemReportDto::from_report)
                .collect(),
            failed: r.failed,
            total_source_volume_reclaimed_bytes: r.total_source_volume_reclaimed_bytes,
            total_quarantine_volume_freed_bytes: r.total_quarantine_volume_freed_bytes,
        }
    }
}

/// UI-enriched Junction ledger row including lightweight on-disk health probing for `active` links.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JunctionEntryDto {
    pub id: String,
    pub name: String,
    pub source_path: String,
    pub target_path: String,
    pub size_bytes: u64,
    pub state: JunctionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_root: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    /// `"healthy"` | `"broken"` | `"interrupted"` | `"restored"`
    pub health_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_detail: Option<String>,
}

impl JunctionEntryDto {
    fn from_entry(entry: JunctionLedgerEntry, probe_disk_health: bool) -> Self {
        let name = extract_leaf_name(&entry.source_path);
        let (health_status, health_detail) = match entry.state {
            JunctionState::Active => {
                if !probe_disk_health {
                    ("healthy".to_string(), None)
                } else {
                    let src = Path::new(&entry.source_path);
                    let dst = Path::new(&entry.target_path);
                    match verify_junction_points_to(src, dst) {
                        Ok(()) => {
                            if dst.is_dir() {
                                ("healthy".to_string(), None)
                            } else {
                                (
                                    "broken".to_string(),
                                    Some(
                                        "目标目录缺失或不可访问，请检查目标盘是否已挂载"
                                            .to_string(),
                                    ),
                                )
                            }
                        }
                        Err(err) => ("broken".to_string(), Some(err.to_string())),
                    }
                }
            }
            JunctionState::Restored => ("restored".to_string(), None),
            other if other.is_interrupted() => (
                "interrupted".to_string(),
                Some(format!(
                    "事务在 {} 阶段中断，等待续跑或安全回滚",
                    other.as_str()
                )),
            ),
            _ => ("interrupted".to_string(), None),
        };
        Self {
            id: entry.id,
            name,
            source_path: entry.source_path,
            target_path: entry.target_path,
            size_bytes: entry.size_bytes,
            state: entry.state,
            sha256_root: entry.sha256_root,
            created_at: entry.created_at,
            updated_at: entry.updated_at,
            health_status,
            health_detail,
        }
    }
}

/// Query response for `list_junction_entries`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JunctionListDto {
    pub summary: JunctionLedgerSummary,
    pub interrupted_tasks: Vec<InterruptedJunctionTask>,
    pub items: Vec<JunctionEntryDto>,
}

/// Execution report returned by `recover_interrupted_junction`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JunctionRecoveryResultDto {
    /// `"resumed"` | `"rolled_back"`
    pub outcome: String,
    pub entry: JunctionEntryDto,
    pub summary: String,
    pub audit_log_id: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_root: Option<String>,
    pub reclaimed_source_volume_bytes: u64,
}

/// Execution report returned by `restore_junction_entry` (one-click migrate-back).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JunctionRestoreReportDto {
    pub entry: JunctionEntryDto,
    pub file_count: u64,
    pub dir_count: u64,
    pub logical_bytes: u64,
    pub sha256_root: String,
    pub was_cross_volume: bool,
    pub restored_at_ms: i64,
    pub audit_log_id: i64,
}

/// Status of a rule-defined `HKCU\Environment` redirect entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvRedirectStatusDto {
    /// Set in `HKCU\Environment` and pointing to a non-system drive (e.g. `D:\...`).
    Redirected,
    /// Set in `HKCU\Environment`, but currently still pointing at the system drive (`C:\...`).
    CustomSystemDrive,
    /// Not overridden in `HKCU\Environment`; tool uses its default system-drive path.
    DefaultSystemDrive,
}

/// Single row in the "源头引流（环境变量体检）" table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvRedirectItemDto {
    pub rule_id: String,
    pub tool_name: String,
    pub category: RuleCategory,
    pub env_var: String,
    pub label: String,
    pub default_subdir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_source_path: Option<String>,
    pub default_source_exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_value: Option<String>,
    pub effective_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_target_path: Option<String>,
    pub status: EnvRedirectStatusDto,
    pub explain_summary: String,
    #[serde(default)]
    pub is_tool_installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_signal: Option<String>,
    /// Matched V1.7 config-aware adapter ID (e.g. `"cfg:npm"`, `"cfg:ollama"`, E5.3b).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_adapter_id: Option<String>,
    /// Automated config patching availability (`"ready"` or `"downgraded_to_guide"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_availability: Option<ConfigRelocateAvailability>,
    /// Companion config file inspected for precedence conflicts (e.g. `~/.npmrc`, `pip.ini`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_file_path: Option<String>,
    /// Precedence or safety conflicts detected by the V1.7 config-aware probe (Spec 09 §6.1).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub config_conflicts: Vec<ConfigConflict>,
    /// Operational advisories surfaced by the config-aware adapter.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub config_advisories: Vec<String>,
}

/// Query response for `list_env_redirects`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvRedirectListDto {
    pub items: Vec<EnvRedirectItemDto>,
    pub redirected_count: usize,
    pub total_count: usize,
    #[serde(default)]
    pub conflict_count: usize,
    pub available_target_drives: Vec<TargetDriveOptionDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_target_drive: Option<String>,
}

/// Execution report returned by `apply_env_redirect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvRedirectApplyResultDto {
    pub env_var: String,
    pub target_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_value: Option<String>,
    pub migration_mode: EnvMigrationMode,
    pub migrated_files: u64,
    pub migrated_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_root: Option<String>,
    pub reclaimed_bytes: u64,
    pub source_removed: bool,
    pub broadcast_delivered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broadcast_warning: Option<String>,
    pub warnings: Vec<String>,
}

/// Execution report returned by `revert_env_redirect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvRedirectRevertResultDto {
    pub env_var: String,
    pub deleted_value: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restored_value: Option<String>,
    pub broadcast_delivered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broadcast_warning: Option<String>,
}

/// Single item input for `apply_env_redirects_batch` (Spec 06 §4.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchEnvRedirectItemInput {
    pub env_var: String,
    pub target_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_dir: Option<String>,
}

/// Per-item execution outcome for `apply_env_redirects_batch` (Spec 06 §4.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchEnvRedirectItemResultDto {
    pub env_var: String,
    pub target_dir: String,
    pub success: bool,
    pub effective_migration_mode: EnvMigrationMode,
    pub migrated_files: u64,
    pub migrated_bytes: u64,
    pub reclaimed_bytes: u64,
    pub source_removed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Aggregate execution report returned by `apply_env_redirects_batch` (Spec 06 §4.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchEnvRedirectResultDto {
    pub succeeded_count: usize,
    pub failed_count: usize,
    pub total_migrated_bytes: u64,
    pub total_reclaimed_bytes: u64,
    pub broadcast_delivered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broadcast_warning: Option<String>,
    pub results: Vec<BatchEnvRedirectItemResultDto>,
}

/// Immutable audit log entry serialized cleanly for the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogEntryDto {
    pub id: i64,
    pub created_at: i64,
    pub action_type: String,
    pub target: String,
    pub detail: String,
    pub reclaimed: u64,
    pub success: bool,
}

impl From<AuditLogEntry> for AuditLogEntryDto {
    fn from(e: AuditLogEntry) -> Self {
        Self {
            id: e.id,
            created_at: e.created_at,
            action_type: e.action_type.as_str().to_string(),
            target: e.target,
            detail: e.detail,
            reclaimed: e.reclaimed,
            success: e.success,
        }
    }
}

/// Query response for `list_audit_logs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogListDto {
    pub summary: AuditLogSummary,
    pub total_count: u64,
    /// Exact total number of rows matching the active filter (ignoring limit/offset, Spec 06 §4.2).
    #[serde(default)]
    pub filtered_count: u64,
    /// Whether additional rows exist after `offset + items.len()` under the active filter.
    #[serde(default)]
    pub has_more: bool,
    pub items: Vec<AuditLogEntryDto>,
}

impl DesktopState {
    /// Returns a lightweight overview across Quarantine, Junction Ledger, Env Redirects, and Audit Logs.
    pub fn get_governance_overview(
        &self,
        source_volume: Option<&str>,
    ) -> Result<GovernanceOverviewDto, CommandError> {
        let volumes = list_local_volumes();
        let guard = PathGuard::from_user_context(self.user_context());
        let env_redir = EnvRedirector::new_windows(guard);
        let system_drive = volumes
            .iter()
            .find(|v| v.is_system_drive)
            .map(|v| v.volume.as_str())
            .unwrap_or("C:");
        let same_drive_override =
            core_actions::detect_user_writable_same_drive_override(system_drive);
        self.get_governance_overview_with(
            source_volume,
            &volumes,
            &env_redir,
            None,
            same_drive_override.as_deref(),
        )
    }

    pub(crate) fn get_governance_overview_with<S, B, L, V>(
        &self,
        source_volume: Option<&str>,
        volumes: &[VolumeDriveInfo],
        env_redir: &EnvRedirector<S, B, L, V>,
        now_ms: Option<i64>,
        same_drive_root_override: Option<&Path>,
    ) -> Result<GovernanceOverviewDto, CommandError>
    where
        S: EnvRegistryStore,
        B: EnvChangeBroadcaster,
        L: LockInspector,
        V: VolumeProbe,
    {
        let checked_at_ms = now_ms.unwrap_or_else(current_epoch_ms);
        let canonical_vol = source_volume
            .and_then(|v| normalize_volume(v).ok())
            .unwrap_or_else(|| "C:".to_string());

        let q_store = QuarantineStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
        let quarantine_summary = q_store
            .summary(Some(checked_at_ms))
            .map_err(map_action_err)?;

        let j_store = JunctionStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
        let junction_summary = j_store.summary().map_err(map_action_err)?;
        let interrupted_junction_count = j_store.list_interrupted().map_err(map_action_err)?.len();

        let audit_store =
            AuditLogStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
        let audit_summary = audit_store.summary().map_err(map_action_err)?;

        let available_target_drives = collect_target_drives(&canonical_vol, volumes);
        let recommended_cross_drive_root = available_target_drives
            .first()
            .map(|d| format!(r"{}\{}", d.volume, CROSS_DRIVE_QUARANTINE_DIR_NAME));
        let system_drive = volumes
            .iter()
            .find(|v| v.is_system_drive)
            .map(|v| v.volume.as_str())
            .unwrap_or("C:");
        let same_drive_staging_root = if canonical_vol.eq_ignore_ascii_case(system_drive) {
            if let Some(override_root) = same_drive_root_override {
                override_root.to_string_lossy().to_string()
            } else {
                format!(r"{}\{}", canonical_vol, SAME_DRIVE_SYSTEM_QUARANTINE_SUBDIR)
            }
        } else {
            format!(r"{}\{}", canonical_vol, CROSS_DRIVE_QUARANTINE_DIR_NAME)
        };

        let env_list = self.list_env_redirects_with(None, volumes, env_redir)?;

        Ok(GovernanceOverviewDto {
            quarantine_summary,
            junction_summary,
            interrupted_junction_count,
            env_redirected_count: env_list.redirected_count,
            env_total_count: env_list.total_count,
            audit_summary,
            available_target_drives,
            recommended_cross_drive_root,
            same_drive_staging_root,
            checked_at_ms,
        })
    }

    /// Lists quarantine ledger rows alongside honest aggregate metrics and read-only 7-day expiry
    /// reminders (never mutates files or DB).
    pub fn list_quarantine_items(
        &self,
        status: Option<QuarantineItemStatus>,
        location_mode: Option<QuarantineLocationMode>,
        orig_volume: Option<&str>,
        expired_only: bool,
        limit: Option<usize>,
    ) -> Result<QuarantineListDto, CommandError> {
        self.list_quarantine_items_at(
            status,
            location_mode,
            orig_volume,
            expired_only,
            limit,
            None,
        )
    }

    pub(crate) fn list_quarantine_items_at(
        &self,
        status: Option<QuarantineItemStatus>,
        location_mode: Option<QuarantineLocationMode>,
        orig_volume: Option<&str>,
        expired_only: bool,
        limit: Option<usize>,
        now_ms: Option<i64>,
    ) -> Result<QuarantineListDto, CommandError> {
        let checked_at_ms = now_ms.unwrap_or_else(current_epoch_ms);
        let store = QuarantineStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
        let summary = store.summary(Some(checked_at_ms)).map_err(map_action_err)?;
        let expired_reminder = store
            .list_expired_reminders(Some(checked_at_ms))
            .map_err(map_action_err)?;

        let filter = QuarantineFilter {
            status,
            location_mode,
            orig_volume: orig_volume
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            expired_only_at_ms: if expired_only {
                Some(checked_at_ms)
            } else {
                None
            },
            limit: Some(limit.unwrap_or(200).clamp(1, 1000)),
            offset: None,
        };
        let raw_items = store.list(&filter).map_err(map_action_err)?;
        let items = raw_items
            .into_iter()
            .map(|it| QuarantineItemDto::from_item(it, checked_at_ms))
            .collect();

        Ok(QuarantineListDto {
            summary,
            expired_reminder,
            items,
            checked_at_ms,
        })
    }

    /// Restores a single `Active` quarantine item back to its original path (refusing to overwrite
    /// an already occupied destination).
    pub fn restore_quarantine_item(
        &self,
        id: &str,
    ) -> Result<QuarantineRestoreReportDto, CommandError> {
        let guard = PathGuard::from_user_context(self.user_context());
        let rm = WindowsRestartManager;
        let vol_probe = WindowsVolumeProbe;
        let mgr = QuarantineManager::new(
            &guard,
            &rm,
            &vol_probe,
            self.build_quarantine_config(core_actions::QuarantineModePolicy::Auto),
        );
        self.restore_quarantine_item_with(id, &mgr, &QuarantineRestoreOptions::default())
    }

    pub(crate) fn restore_quarantine_item_with<'a, L: LockInspector, V: VolumeProbe>(
        &self,
        id: &str,
        mgr: &QuarantineManager<'a, L, V>,
        options: &QuarantineRestoreOptions,
    ) -> Result<QuarantineRestoreReportDto, CommandError> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(CommandError::new("invalid_request", "隔离项 ID 不能为空"));
        }
        let _write_guard = self
            .action_write_lock()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "action_write_lock poisoned"))?;
        let mut store =
            QuarantineStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
        let item_opt = store.get(trimmed).map_err(map_action_err)?;
        let suppress_targets: Vec<String> =
            item_opt.iter().map(|it| it.orig_path.clone()).collect();
        let _self_suppress = self.begin_self_mutation_suppression(
            crate::usn_advisor::SelfMutationKind::QuarantineRestore,
            &suppress_targets,
        );
        let proactive_elev = item_opt.as_ref().is_some_and(|it| {
            path_requires_elevation_for_mutation(Path::new(&it.orig_path), self.user_context())
        });
        let report = if proactive_elev {
            let item = item_opt.ok_or_else(|| {
                map_action_err(ActionError::QuarantineItemNotFound {
                    id: trimmed.to_string(),
                })
            })?;
            self.restore_quarantine_via_helper(&mut store, &item, options)?
        } else {
            match mgr.restore(&mut store, trimmed, options) {
                Ok(r) => r,
                Err(ref err) if is_permission_denied_action_error(err) => {
                    let item = item_opt.ok_or_else(|| {
                        map_action_err(ActionError::QuarantineItemNotFound {
                            id: trimmed.to_string(),
                        })
                    })?;
                    self.restore_quarantine_via_helper(&mut store, &item, options)?
                }
                Err(err) => return Err(map_action_err(err)),
            }
        };
        let now = report.restored_at_ms;
        Ok(QuarantineRestoreReportDto {
            item: QuarantineItemDto::from_item(report.item, now),
            restored_at_ms: report.restored_at_ms,
            audit_log_id: report.audit_log_id,
        })
    }

    /// Restores a deduplicated batch of `Active` quarantine items back to their original paths
    /// (max 200 per call, Spec 06 §4.4). Per-item collisions or locks never abort remaining items.
    pub fn restore_quarantine_batch(
        &self,
        ids: &[String],
    ) -> Result<BatchQuarantineRestoreReportDto, CommandError> {
        let guard = PathGuard::from_user_context(self.user_context());
        let rm = WindowsRestartManager;
        let vol_probe = WindowsVolumeProbe;
        let mgr = QuarantineManager::new(
            &guard,
            &rm,
            &vol_probe,
            self.build_quarantine_config(core_actions::QuarantineModePolicy::Auto),
        );
        self.restore_quarantine_batch_with(ids, &mgr, &QuarantineRestoreOptions::default())
    }

    pub(crate) fn restore_quarantine_batch_with<'a, L: LockInspector, V: VolumeProbe>(
        &self,
        ids: &[String],
        mgr: &QuarantineManager<'a, L, V>,
        options: &QuarantineRestoreOptions,
    ) -> Result<BatchQuarantineRestoreReportDto, CommandError> {
        let deduped = normalize_quarantine_batch_ids(ids)?;
        let _write_guard = self
            .action_write_lock()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "action_write_lock poisoned"))?;
        let mut store =
            QuarantineStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;

        let mut restored = Vec::new();
        let mut failed = Vec::new();

        for id in deduped {
            let item_opt = match store.get(&id) {
                Ok(it) => it,
                Err(err) => {
                    let mapped = map_action_err(err);
                    failed.push(PurgeFailure {
                        id,
                        orig_path: String::new(),
                        error_code: mapped.code,
                        message: mapped.message,
                    });
                    continue;
                }
            };
            let fallback_orig = item_opt
                .as_ref()
                .map(|it| it.orig_path.clone())
                .unwrap_or_default();
            let suppress_targets: Vec<String> =
                item_opt.iter().map(|it| it.orig_path.clone()).collect();
            let _self_suppress = self.begin_self_mutation_suppression(
                crate::usn_advisor::SelfMutationKind::QuarantineRestore,
                &suppress_targets,
            );
            let proactive_elev = item_opt.as_ref().is_some_and(|it| {
                path_requires_elevation_for_mutation(Path::new(&it.orig_path), self.user_context())
            });

            let res = if proactive_elev {
                match item_opt {
                    Some(ref item) => self.restore_quarantine_via_helper(&mut store, item, options),
                    None => Err(map_action_err(ActionError::QuarantineItemNotFound {
                        id: id.clone(),
                    })),
                }
            } else {
                match mgr.restore(&mut store, &id, options) {
                    Ok(r) => Ok(r),
                    Err(ref err) if is_permission_denied_action_error(err) => match item_opt {
                        Some(ref item) => {
                            self.restore_quarantine_via_helper(&mut store, item, options)
                        }
                        None => Err(map_action_err(ActionError::QuarantineItemNotFound {
                            id: id.clone(),
                        })),
                    },
                    Err(err) => Err(map_action_err(err)),
                }
            };

            match res {
                Ok(report) => {
                    let now = report.restored_at_ms;
                    restored.push(QuarantineRestoreReportDto {
                        item: QuarantineItemDto::from_item(report.item, now),
                        restored_at_ms: report.restored_at_ms,
                        audit_log_id: report.audit_log_id,
                    });
                }
                Err(err) => {
                    failed.push(PurgeFailure {
                        id,
                        orig_path: fallback_orig,
                        error_code: err.code,
                        message: err.message,
                    });
                }
            }
        }

        Ok(BatchQuarantineRestoreReportDto { restored, failed })
    }

    fn restore_quarantine_via_helper(
        &self,
        store: &mut QuarantineStore,
        item: &QuarantineItem,
        options: &QuarantineRestoreOptions,
    ) -> Result<QuarantineRestoreReport, CommandError> {
        let op = PrivilegedQuarantineOp::ExecuteRestore { item: item.clone() };
        match self.invoke_privileged_quarantine(&op)? {
            PrivilegedQuarantineResponse::ExecuteRestore(_) => {
                let restored_at = options.now_ms.unwrap_or_else(current_epoch_ms);
                store
                    .record_restore_fs_outcome(item, restored_at)
                    .map_err(map_action_err)
            }
            PrivilegedQuarantineResponse::LockedByProcesses { path, processes } => {
                Err(map_action_err(ActionError::LockedByProcesses {
                    path: PathBuf::from(path),
                    processes,
                }))
            }
            PrivilegedQuarantineResponse::ActionBlocked { code, message } => {
                Err(CommandError::new(code, message))
            }
            other => Err(CommandError::new(
                "internal_error",
                format!("unexpected Helper restore response: {other:?}"),
            )),
        }
    }

    fn purge_quarantine_via_helper(
        &self,
        store: &mut QuarantineStore,
        item: &QuarantineItem,
        confirmation: &ManualPurgeConfirmation,
        options: &QuarantinePurgeOptions,
    ) -> Result<PurgeItemReport, CommandError> {
        let op = PrivilegedQuarantineOp::ExecutePurge {
            item: item.clone(),
            confirmed: confirmation.user_confirmed,
            confirmed_by: confirmation.confirmed_by.clone(),
        };
        match self.invoke_privileged_quarantine(&op)? {
            PrivilegedQuarantineResponse::ExecutePurge(outcome) => {
                let purged_at = options.now_ms.unwrap_or_else(current_epoch_ms);
                store
                    .record_purge_fs_outcome(item, &outcome, confirmation, purged_at)
                    .map_err(map_action_err)
            }
            PrivilegedQuarantineResponse::LockedByProcesses { path, processes } => {
                Err(map_action_err(ActionError::LockedByProcesses {
                    path: PathBuf::from(path),
                    processes,
                }))
            }
            PrivilegedQuarantineResponse::ActionBlocked { code, message } => {
                Err(CommandError::new(code, message))
            }
            other => Err(CommandError::new(
                "internal_error",
                format!("unexpected Helper purge response: {other:?}"),
            )),
        }
    }

    /// Permanently deletes a single `Active` quarantine item ONLY when explicitly confirmed.
    pub fn purge_quarantine_item(
        &self,
        id: &str,
        confirmed: bool,
        confirmed_by: Option<&str>,
    ) -> Result<PurgeItemReportDto, CommandError> {
        let guard = PathGuard::from_user_context(self.user_context());
        let rm = WindowsRestartManager;
        let vol_probe = WindowsVolumeProbe;
        let mgr = QuarantineManager::new(
            &guard,
            &rm,
            &vol_probe,
            self.build_quarantine_config(core_actions::QuarantineModePolicy::Auto),
        );
        self.purge_quarantine_item_with(
            id,
            confirmed,
            confirmed_by,
            &mgr,
            &QuarantinePurgeOptions::default(),
        )
    }

    pub(crate) fn purge_quarantine_item_with<'a, L: LockInspector, V: VolumeProbe>(
        &self,
        id: &str,
        confirmed: bool,
        confirmed_by: Option<&str>,
        mgr: &QuarantineManager<'a, L, V>,
        options: &QuarantinePurgeOptions,
    ) -> Result<PurgeItemReportDto, CommandError> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(CommandError::new("invalid_request", "隔离项 ID 不能为空"));
        }
        let confirmation = build_purge_confirmation(confirmed, confirmed_by);
        let _write_guard = self
            .action_write_lock()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "action_write_lock poisoned"))?;
        let mut store =
            QuarantineStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
        let report = match mgr.purge_item(&mut store, trimmed, &confirmation, options) {
            Ok(r) => r,
            Err(ref err) if is_permission_denied_action_error(err) => {
                let item = store.get(trimmed).map_err(map_action_err)?.ok_or_else(|| {
                    map_action_err(ActionError::QuarantineItemNotFound {
                        id: trimmed.to_string(),
                    })
                })?;
                self.purge_quarantine_via_helper(&mut store, &item, &confirmation, options)?
            }
            Err(err) => return Err(map_action_err(err)),
        };
        let dto = PurgeItemReportDto::from_report(report);
        self.reconcile_purged_quarantine_items(std::slice::from_ref(&dto));
        Ok(dto)
    }

    /// Manually purges either all expired (`mode = Expired`) or all active (`mode = AllActive`)
    /// quarantine items after explicit user confirmation.
    pub fn purge_quarantine_batch(
        &self,
        mode: QuarantineBatchPurgeMode,
        confirmed: bool,
        confirmed_by: Option<&str>,
    ) -> Result<BatchPurgeReportDto, CommandError> {
        let guard = PathGuard::from_user_context(self.user_context());
        let rm = WindowsRestartManager;
        let vol_probe = WindowsVolumeProbe;
        let mgr = QuarantineManager::new(
            &guard,
            &rm,
            &vol_probe,
            self.build_quarantine_config(core_actions::QuarantineModePolicy::Auto),
        );
        self.purge_quarantine_batch_with(
            mode,
            confirmed,
            confirmed_by,
            &mgr,
            &QuarantinePurgeOptions::default(),
        )
    }

    pub(crate) fn purge_quarantine_batch_with<'a, L: LockInspector, V: VolumeProbe>(
        &self,
        mode: QuarantineBatchPurgeMode,
        confirmed: bool,
        confirmed_by: Option<&str>,
        mgr: &QuarantineManager<'a, L, V>,
        options: &QuarantinePurgeOptions,
    ) -> Result<BatchPurgeReportDto, CommandError> {
        let confirmation = build_purge_confirmation(confirmed, confirmed_by);
        let _write_guard = self
            .action_write_lock()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "action_write_lock poisoned"))?;
        let mut store =
            QuarantineStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;

        match mode {
            QuarantineBatchPurgeMode::Expired => {
                let report = mgr
                    .purge_expired_confirmed(&mut store, &confirmation, options)
                    .map_err(map_action_err)?;
                let dto = BatchPurgeReportDto::from_report(mode, report);
                self.reconcile_purged_quarantine_items(&dto.purged);
                Ok(dto)
            }
            QuarantineBatchPurgeMode::AllActive => {
                if !confirmed {
                    return Err(CommandError::new(
                        "purge_confirmation_required",
                        "彻底清空隔离区必须经过用户显式确认，系统绝不自动删除",
                    ));
                }
                let checked_at_ms = options.now_ms.unwrap_or_else(current_epoch_ms);
                let active_items = store
                    .list(&QuarantineFilter {
                        status: Some(QuarantineItemStatus::Active),
                        ..QuarantineFilter::default()
                    })
                    .map_err(map_action_err)?;

                let mut purged = Vec::new();
                let mut failed = Vec::new();
                let mut total_source_volume_reclaimed_bytes = 0u64;
                let mut total_quarantine_volume_freed_bytes = 0u64;

                let item_opts = QuarantinePurgeOptions {
                    now_ms: Some(checked_at_ms),
                    lock_options: options.lock_options.clone(),
                };

                for item in active_items {
                    let res = match mgr.purge_item(&mut store, &item.id, &confirmation, &item_opts)
                    {
                        Ok(r) => Ok(r),
                        Err(ref err) if is_permission_denied_action_error(err) => self
                            .purge_quarantine_via_helper(
                                &mut store,
                                &item,
                                &confirmation,
                                &item_opts,
                            ),
                        Err(err) => Err(map_action_err(err)),
                    };
                    match res {
                        Ok(r) => {
                            total_source_volume_reclaimed_bytes =
                                total_source_volume_reclaimed_bytes
                                    .saturating_add(r.source_volume_reclaimed_bytes);
                            total_quarantine_volume_freed_bytes =
                                total_quarantine_volume_freed_bytes
                                    .saturating_add(r.quarantine_volume_freed_bytes);
                            purged.push(PurgeItemReportDto::from_report(r));
                        }
                        Err(err) => {
                            failed.push(PurgeFailure {
                                id: item.id,
                                orig_path: item.orig_path,
                                error_code: err.code,
                                message: err.message,
                            });
                        }
                    }
                }

                self.reconcile_purged_quarantine_items(&purged);
                Ok(BatchPurgeReportDto {
                    mode,
                    checked_at_ms,
                    purged,
                    failed,
                    total_source_volume_reclaimed_bytes,
                    total_quarantine_volume_freed_bytes,
                })
            }
            QuarantineBatchPurgeMode::Selected => Err(CommandError::new(
                "invalid_request",
                "按勾选清空隔离项请调用 purge_quarantine_selected 并传入隔离项 ID 列表",
            )),
        }
    }

    /// Manually purges a user-selected list of `Active` quarantine items ONLY when explicitly
    /// confirmed (`confirmed == true`, max 200 IDs, Spec 06 §4.4).
    pub fn purge_quarantine_selected(
        &self,
        ids: &[String],
        confirmed: bool,
        confirmed_by: Option<&str>,
    ) -> Result<BatchPurgeReportDto, CommandError> {
        let guard = PathGuard::from_user_context(self.user_context());
        let rm = WindowsRestartManager;
        let vol_probe = WindowsVolumeProbe;
        let mgr = QuarantineManager::new(
            &guard,
            &rm,
            &vol_probe,
            self.build_quarantine_config(core_actions::QuarantineModePolicy::Auto),
        );
        self.purge_quarantine_selected_with(
            ids,
            confirmed,
            confirmed_by,
            &mgr,
            &QuarantinePurgeOptions::default(),
        )
    }

    pub(crate) fn purge_quarantine_selected_with<'a, L: LockInspector, V: VolumeProbe>(
        &self,
        ids: &[String],
        confirmed: bool,
        confirmed_by: Option<&str>,
        mgr: &QuarantineManager<'a, L, V>,
        options: &QuarantinePurgeOptions,
    ) -> Result<BatchPurgeReportDto, CommandError> {
        if !confirmed {
            return Err(CommandError::new(
                "purge_confirmation_required",
                "彻底清空隔离区必须经过用户显式确认，系统绝不自动删除",
            ));
        }
        let deduped = normalize_quarantine_batch_ids(ids)?;
        let confirmation = build_purge_confirmation(confirmed, confirmed_by);
        let _write_guard = self
            .action_write_lock()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "action_write_lock poisoned"))?;
        let mut store =
            QuarantineStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;

        let checked_at_ms = options.now_ms.unwrap_or_else(current_epoch_ms);
        let item_opts = QuarantinePurgeOptions {
            now_ms: Some(checked_at_ms),
            lock_options: options.lock_options.clone(),
        };

        let mut purged = Vec::new();
        let mut failed = Vec::new();
        let mut total_source_volume_reclaimed_bytes = 0u64;
        let mut total_quarantine_volume_freed_bytes = 0u64;

        for id in deduped {
            let item_opt = match store.get(&id) {
                Ok(it) => it,
                Err(err) => {
                    let mapped = map_action_err(err);
                    failed.push(PurgeFailure {
                        id,
                        orig_path: String::new(),
                        error_code: mapped.code,
                        message: mapped.message,
                    });
                    continue;
                }
            };
            let fallback_orig = item_opt
                .as_ref()
                .map(|it| it.orig_path.clone())
                .unwrap_or_default();

            let res = match mgr.purge_item(&mut store, &id, &confirmation, &item_opts) {
                Ok(r) => Ok(r),
                Err(ref err) if is_permission_denied_action_error(err) => match item_opt {
                    Some(ref item) => self.purge_quarantine_via_helper(
                        &mut store,
                        item,
                        &confirmation,
                        &item_opts,
                    ),
                    None => Err(map_action_err(ActionError::QuarantineItemNotFound {
                        id: id.clone(),
                    })),
                },
                Err(err) => Err(map_action_err(err)),
            };

            match res {
                Ok(r) => {
                    total_source_volume_reclaimed_bytes = total_source_volume_reclaimed_bytes
                        .saturating_add(r.source_volume_reclaimed_bytes);
                    total_quarantine_volume_freed_bytes = total_quarantine_volume_freed_bytes
                        .saturating_add(r.quarantine_volume_freed_bytes);
                    purged.push(PurgeItemReportDto::from_report(r));
                }
                Err(err) => {
                    failed.push(PurgeFailure {
                        id,
                        orig_path: fallback_orig,
                        error_code: err.code,
                        message: err.message,
                    });
                }
            }
        }

        self.reconcile_purged_quarantine_items(&purged);
        Ok(BatchPurgeReportDto {
            mode: QuarantineBatchPurgeMode::Selected,
            checked_at_ms,
            purged,
            failed,
            total_source_volume_reclaimed_bytes,
            total_quarantine_volume_freed_bytes,
        })
    }

    fn reconcile_purged_quarantine_items(&self, purged: &[PurgeItemReportDto]) {
        if purged.is_empty() {
            return;
        }
        let mut by_vol: std::collections::HashMap<String, (Vec<String>, u64)> =
            std::collections::HashMap::new();
        for report in purged {
            let trimmed = report.item.staged_path.trim();
            let bytes = trimmed.as_bytes();
            if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
                let vol = format!("{}:", (bytes[0] as char).to_ascii_uppercase());
                let entry = by_vol.entry(vol).or_default();
                entry.0.push(trimmed.to_string());
                entry.1 = entry.1.saturating_add(report.quarantine_volume_freed_bytes);
            }
        }
        for (vol, (paths, freed_bytes)) in by_vol {
            self.reconcile_cached_scan_after_mutation(&vol, &paths, freed_bytes);
        }
    }

    /// Lists Junction ledger rows, aggregate counts, and diagnosed interrupted transactions.
    pub fn list_junction_entries(
        &self,
        state: Option<JunctionState>,
        interrupted_only: bool,
        source_volume: Option<&str>,
        limit: Option<usize>,
    ) -> Result<JunctionListDto, CommandError> {
        let guard = PathGuard::from_user_context(self.user_context());
        let rm = WindowsRestartManager;
        let vol_probe = WindowsVolumeProbe;
        let mgr = JunctionManager::new(&guard, &rm, &vol_probe, JunctionConfig::default());
        self.list_junction_entries_with(state, interrupted_only, source_volume, limit, &mgr, true)
    }

    pub(crate) fn list_junction_entries_with<'a, L: LockInspector, V: VolumeProbe>(
        &self,
        state: Option<JunctionState>,
        interrupted_only: bool,
        source_volume: Option<&str>,
        limit: Option<usize>,
        mgr: &JunctionManager<'a, L, V>,
        probe_disk_health: bool,
    ) -> Result<JunctionListDto, CommandError> {
        let store = JunctionStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
        let summary = store.summary().map_err(map_action_err)?;
        let interrupted_tasks = mgr.inspect_interrupted(&store).map_err(map_action_err)?;

        let filter = JunctionLedgerFilter {
            state,
            interrupted_only,
            source_volume: source_volume
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            limit: Some(limit.unwrap_or(200).clamp(1, 1000)),
            offset: None,
        };
        let entries = store.list(&filter).map_err(map_action_err)?;
        let items = entries
            .into_iter()
            .map(|e| JunctionEntryDto::from_entry(e, probe_disk_health))
            .collect();

        Ok(JunctionListDto {
            summary,
            interrupted_tasks,
            items,
        })
    }

    /// Recovers a single interrupted Junction transaction using `Auto` / `Resume` / `Rollback`.
    pub fn recover_interrupted_junction(
        &self,
        id: &str,
        strategy: RecoveryStrategy,
    ) -> Result<JunctionRecoveryResultDto, CommandError> {
        let guard = PathGuard::from_user_context(self.user_context());
        let rm = WindowsRestartManager;
        let vol_probe = WindowsVolumeProbe;
        let mgr = JunctionManager::new(&guard, &rm, &vol_probe, JunctionConfig::default());
        self.recover_interrupted_junction_with(
            id,
            strategy,
            &mgr,
            &JunctionMigrateOptions::default(),
        )
    }

    pub(crate) fn recover_interrupted_junction_with<'a, L: LockInspector, V: VolumeProbe>(
        &self,
        id: &str,
        strategy: RecoveryStrategy,
        mgr: &JunctionManager<'a, L, V>,
        options: &JunctionMigrateOptions,
    ) -> Result<JunctionRecoveryResultDto, CommandError> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(CommandError::new("invalid_request", "搬家台账 ID 不能为空"));
        }
        let _write_guard = self
            .action_write_lock()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "action_write_lock poisoned"))?;
        let mut store = JunctionStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
        let entry = store.get(trimmed).map_err(map_action_err)?.ok_or_else(|| {
            map_action_err(ActionError::JunctionLedgerNotFound {
                id: trimmed.to_string(),
            })
        })?;
        let _self_suppress = self.begin_self_mutation_suppression(
            crate::usn_advisor::SelfMutationKind::JunctionRestore,
            &[entry.source_path.as_str()],
        );
        let route_privileged = path_should_route_privileged_junction(
            Path::new(&entry.source_path),
            self.user_context(),
        ) || path_requires_elevation_for_mutation(
            Path::new(&entry.target_path),
            self.user_context(),
        );
        let outcome = if route_privileged {
            self.recover_interrupted_junction_privileged(&mut store, &entry, strategy)?
        } else {
            match mgr.recover_interrupted(&mut store, trimmed, strategy, options) {
                Ok(out) => out,
                Err(ref err) if is_permission_denied_action_error(err) => {
                    self.recover_interrupted_junction_privileged(&mut store, &entry, strategy)?
                }
                Err(err) => return Err(map_action_err(err)),
            }
        };

        Ok(match outcome {
            JunctionRecoveryOutcome::Resumed(report) => JunctionRecoveryResultDto {
                outcome: "resumed".to_string(),
                summary: format!(
                    "已续跑完成无损搬家（{} 个文件 SHA-256 校验通过）",
                    report.file_count
                ),
                entry: JunctionEntryDto::from_entry(report.entry, true),
                audit_log_id: report.audit_log_id,
                sha256_root: Some(report.sha256_root),
                reclaimed_source_volume_bytes: report.reclaimed_source_volume_bytes,
            },
            JunctionRecoveryOutcome::RolledBack(report) => JunctionRecoveryResultDto {
                outcome: "rolled_back".to_string(),
                summary: format!(
                    "已从 {} 状态安全回滚至原目录并清理临时残留",
                    report.rolled_back_from.as_str()
                ),
                entry: JunctionEntryDto::from_entry(report.entry, false),
                audit_log_id: report.audit_log_id,
                sha256_root: None,
                reclaimed_source_volume_bytes: 0,
            },
        })
    }

    /// One-click migrate-back ("一键迁回原盘"): verifies SHA-256 integrity, checks Restart Manager
    /// locks on both source & target, removes the Junction, and restores a real directory at `source_path`.
    pub fn restore_junction_entry(
        &self,
        id: &str,
    ) -> Result<JunctionRestoreReportDto, CommandError> {
        let guard = PathGuard::from_user_context(self.user_context());
        let rm = WindowsRestartManager;
        let vol_probe = WindowsVolumeProbe;
        let mgr = JunctionManager::new(&guard, &rm, &vol_probe, JunctionConfig::default());
        self.restore_junction_entry_with(id, &mgr, &JunctionRestoreOptions::default())
    }

    pub(crate) fn restore_junction_entry_with<'a, L: LockInspector, V: VolumeProbe>(
        &self,
        id: &str,
        mgr: &JunctionManager<'a, L, V>,
        options: &JunctionRestoreOptions,
    ) -> Result<JunctionRestoreReportDto, CommandError> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(CommandError::new("invalid_request", "搬家台账 ID 不能为空"));
        }
        let _write_guard = self
            .action_write_lock()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "action_write_lock poisoned"))?;
        let mut store = JunctionStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
        let entry = store.get(trimmed).map_err(map_action_err)?.ok_or_else(|| {
            map_action_err(ActionError::JunctionLedgerNotFound {
                id: trimmed.to_string(),
            })
        })?;
        let _self_suppress = self.begin_self_mutation_suppression(
            crate::usn_advisor::SelfMutationKind::JunctionRestore,
            &[entry.source_path.as_str()],
        );
        let route_privileged = path_should_route_privileged_junction(
            Path::new(&entry.source_path),
            self.user_context(),
        ) || path_requires_elevation_for_mutation(
            Path::new(&entry.target_path),
            self.user_context(),
        );
        let report = if route_privileged {
            self.restore_junction_entry_privileged(&mut store, &entry)?
        } else {
            match mgr.restore(&mut store, trimmed, options) {
                Ok(r) => r,
                Err(ref err) if is_permission_denied_action_error(err) => {
                    self.restore_junction_entry_privileged(&mut store, &entry)?
                }
                Err(err) => return Err(map_action_err(err)),
            }
        };
        Ok(JunctionRestoreReportDto {
            entry: JunctionEntryDto::from_entry(report.entry, false),
            file_count: report.file_count,
            dir_count: report.dir_count,
            logical_bytes: report.logical_bytes,
            sha256_root: report.sha256_root,
            was_cross_volume: report.was_cross_volume,
            restored_at_ms: report.restored_at_ms,
            audit_log_id: report.audit_log_id,
        })
    }

    fn recover_interrupted_junction_privileged(
        &self,
        store: &mut JunctionStore,
        entry: &JunctionLedgerEntry,
        strategy: RecoveryStrategy,
    ) -> Result<JunctionRecoveryOutcome, CommandError> {
        let now_ms = current_epoch_ms();
        let resp = self.invoke_privileged_junction(&PrivilegedJunctionOp::RecoverInterrupted {
            entry: entry.clone(),
            strategy,
        })?;
        match resp {
            PrivilegedJunctionResponse::RecoverInterrupted(JunctionRecoverFsOutcome::Resumed {
                file_count,
                dir_count,
                logical_bytes,
                physical_bytes,
                sha256_root,
                is_cross_volume,
                reclaimed_source_volume_bytes,
            }) => {
                let report = store
                    .record_privileged_active(
                        &entry.id,
                        physical_bytes,
                        &sha256_root,
                        file_count,
                        dir_count,
                        logical_bytes,
                        is_cross_volume,
                        reclaimed_source_volume_bytes,
                        now_ms,
                    )
                    .map_err(map_action_err)?;
                Ok(JunctionRecoveryOutcome::Resumed(report))
            }
            PrivilegedJunctionResponse::RecoverInterrupted(
                JunctionRecoverFsOutcome::RolledBack {
                    rolled_back_from,
                    cleaned_staging,
                    cleaned_target,
                    restored_backup,
                    removed_junction,
                },
            ) => {
                let report = store
                    .record_privileged_rollback(
                        &entry.id,
                        rolled_back_from,
                        cleaned_staging,
                        cleaned_target,
                        restored_backup,
                        removed_junction,
                        "interrupted privileged transaction rolled back during recovery",
                        now_ms,
                    )
                    .map_err(map_action_err)?;
                Ok(JunctionRecoveryOutcome::RolledBack(report))
            }
            PrivilegedJunctionResponse::LockedByProcesses { path, processes } => {
                let err = ActionError::LockedByProcesses {
                    path: PathBuf::from(&path),
                    processes,
                };
                store.append_privileged_failure_audit(
                    AuditActionType::LockCheckBlocked,
                    &path,
                    &err.to_string(),
                    now_ms,
                );
                Err(map_action_err(err))
            }
            PrivilegedJunctionResponse::ActionBlocked { code, message } => {
                Err(CommandError::new(code, message))
            }
            other => Err(CommandError::new(
                "internal_error",
                format!("unexpected response to privileged RecoverInterrupted: {other:?}"),
            )),
        }
    }

    fn restore_junction_entry_privileged(
        &self,
        store: &mut JunctionStore,
        entry: &JunctionLedgerEntry,
    ) -> Result<core_actions::JunctionRestoreReport, CommandError> {
        let now_ms = current_epoch_ms();
        let resp = self.invoke_privileged_junction(&PrivilegedJunctionOp::RestoreActive {
            entry: entry.clone(),
        })?;
        match resp {
            PrivilegedJunctionResponse::RestoreActive(fs_outcome) => store
                .record_privileged_restore(&entry.id, &fs_outcome, now_ms)
                .map_err(map_action_err),
            PrivilegedJunctionResponse::LockedByProcesses { path, processes } => {
                let err = ActionError::LockedByProcesses {
                    path: PathBuf::from(&path),
                    processes,
                };
                store.append_privileged_failure_audit(
                    AuditActionType::LockCheckBlocked,
                    &path,
                    &err.to_string(),
                    now_ms,
                );
                Err(map_action_err(err))
            }
            PrivilegedJunctionResponse::ActionBlocked { code, message } => {
                Err(CommandError::new(code, message))
            }
            other => Err(CommandError::new(
                "internal_error",
                format!("unexpected response to privileged RestoreActive: {other:?}"),
            )),
        }
    }

    /// Audits all YAML-defined `env_redirect` tools against the real normal-privilege
    /// `HKCU\Environment` registry key, annotating locally installed tools via zero-subprocess
    /// detection and sorting installed + unredirected items to the top (Spec 04 §5.4).
    pub fn list_env_redirects(
        &self,
        preferred_target_drive: Option<&str>,
    ) -> Result<EnvRedirectListDto, CommandError> {
        let volumes = list_local_volumes();
        let guard = PathGuard::from_user_context(self.user_context());
        let env_redir = EnvRedirector::new_windows(guard);
        let path_dirs = parse_process_path_dirs();
        let inventory = self.get_or_collect_local_inventory();
        self.list_env_redirects_with_probe(
            preferred_target_drive,
            &volumes,
            &env_redir,
            &path_dirs,
            &inventory,
        )
    }

    pub(crate) fn list_env_redirects_with<S, B, L, V>(
        &self,
        preferred_target_drive: Option<&str>,
        volumes: &[VolumeDriveInfo],
        env_redir: &EnvRedirector<S, B, L, V>,
    ) -> Result<EnvRedirectListDto, CommandError>
    where
        S: EnvRegistryStore,
        B: EnvChangeBroadcaster,
        L: LockInspector,
        V: VolumeProbe,
    {
        let path_dirs = parse_process_path_dirs();
        let inventory = self.last_inventory().unwrap_or_default();
        self.list_env_redirects_with_probe(
            preferred_target_drive,
            volumes,
            env_redir,
            &path_dirs,
            &inventory,
        )
    }

    pub(crate) fn list_env_redirects_with_probe<S, B, L, V>(
        &self,
        preferred_target_drive: Option<&str>,
        volumes: &[VolumeDriveInfo],
        env_redir: &EnvRedirector<S, B, L, V>,
        path_dirs: &[PathBuf],
        inventory: &InstalledSoftwareInventory,
    ) -> Result<EnvRedirectListDto, CommandError>
    where
        S: EnvRegistryStore,
        B: EnvChangeBroadcaster,
        L: LockInspector,
        V: VolumeProbe,
    {
        let system_drive = volumes
            .iter()
            .find(|v| v.is_system_drive)
            .map(|v| v.volume.as_str())
            .unwrap_or("C:");
        let available_target_drives = collect_target_drives(system_drive, volumes);

        let selected_target_drive = preferred_target_drive
            .and_then(|d| normalize_volume(d).ok())
            .filter(|d| {
                available_target_drives
                    .iter()
                    .any(|cand| cand.volume.eq_ignore_ascii_case(d))
            })
            .or_else(|| available_target_drives.first().map(|d| d.volume.clone()));

        let catalog = self.env_redirect_catalog();
        let mut indexed_items: Vec<(usize, EnvRedirectItemDto)> = Vec::with_capacity(catalog.len());
        let mut redirected_count = 0usize;
        let mut conflict_count = 0usize;

        let cfg_guard = PathGuard::from_user_context(self.user_context());
        let cfg_env = ConfigRelocateEnv::from_user_context(self.user_context());
        let ro_reg = EnvRedirectorReadOnlyStore(env_redir);
        let noop_broadcaster = MockEnvBroadcaster::default();
        let noop_locks = MockLockInspector::unlocked();
        let noop_vols = MockVolumeProbe::new(Vec::new());
        let noop_procs = MockProcessNameProbe::none();
        let cfg_deps = ConfigRelocateDeps::new(
            &cfg_guard,
            &cfg_env,
            self.data_dir().root.as_path(),
            &ro_reg,
            &noop_broadcaster,
            &noop_locks,
            &noop_vols,
            &noop_procs,
        );

        for (orig_idx, entry) in catalog.iter().enumerate() {
            let current_value = env_redir
                .read_current(&entry.env_var)
                .ok()
                .flatten()
                .map(|v| v.value.trim().to_string())
                .filter(|v| !v.is_empty());

            let status = match current_value.as_deref() {
                Some(val) => {
                    let cur_vol = extract_volume_prefix(val);
                    if !cur_vol.is_empty() && !cur_vol.eq_ignore_ascii_case(system_drive) {
                        redirected_count += 1;
                        EnvRedirectStatusDto::Redirected
                    } else {
                        EnvRedirectStatusDto::CustomSystemDrive
                    }
                }
                None => EnvRedirectStatusDto::DefaultSystemDrive,
            };

            let effective_path = current_value
                .clone()
                .or_else(|| entry.default_source_path.clone())
                .unwrap_or_else(|| format!("默认路径（{}）", system_drive));

            let default_source_exists = entry
                .default_source_path
                .as_deref()
                .is_some_and(|p| Path::new(p).exists());

            let suggested_target_path = selected_target_drive.as_deref().map(|drive| {
                resolve_env_redirect_target(drive, &entry.default_subdir)
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|_| format!(r"{drive}\{}", entry.default_subdir))
            });

            let (is_tool_installed, installed_signal) = detect_env_tool_installed(
                &entry.env_var,
                current_value.as_deref(),
                default_source_exists,
                path_dirs,
                inventory,
            );

            let matched_adapter = config_adapter_for_rule_id(&entry.rule_id)
                .or_else(|| config_adapter_for_env_var(&entry.env_var));
            let (
                config_adapter_id,
                config_availability,
                config_file_path,
                config_conflicts,
                config_advisories,
            ) = if let Some(adapter) = matched_adapter {
                match probe_config_adapter_with(adapter, &cfg_deps) {
                    Ok(probe) => {
                        conflict_count = conflict_count.saturating_add(probe.conflicts.len());
                        (
                            Some(probe.adapter_id),
                            Some(probe.availability),
                            probe.config_file_path.map(|p| p.display().to_string()),
                            probe.conflicts,
                            probe.advisories,
                        )
                    }
                    Err(_) => (
                        Some(adapter.adapter_id().to_string()),
                        None,
                        None,
                        Vec::new(),
                        Vec::new(),
                    ),
                }
            } else {
                (None, None, None, Vec::new(), Vec::new())
            };

            indexed_items.push((
                orig_idx,
                EnvRedirectItemDto {
                    rule_id: entry.rule_id.clone(),
                    tool_name: entry.tool_name.clone(),
                    category: entry.category,
                    env_var: entry.env_var.clone(),
                    label: entry.label.clone(),
                    default_subdir: entry.default_subdir.clone(),
                    default_source_path: entry.default_source_path.clone(),
                    default_source_exists,
                    current_value,
                    effective_path,
                    suggested_target_path,
                    status,
                    explain_summary: entry.explain_summary.clone(),
                    is_tool_installed,
                    installed_signal,
                    config_adapter_id,
                    config_availability,
                    config_file_path,
                    config_conflicts,
                    config_advisories,
                },
            ));
        }

        // Spec 04 §5.4 sorting priority:
        // 1. `is_tool_installed DESC`
        // 2. Unredirected (`DefaultSystemDrive` / `CustomSystemDrive`) before `Redirected`
        // 3. Original catalog order ASC
        indexed_items.sort_by(|(idx_a, a), (idx_b, b)| {
            b.is_tool_installed
                .cmp(&a.is_tool_installed)
                .then_with(|| {
                    matches!(a.status, EnvRedirectStatusDto::Redirected)
                        .cmp(&matches!(b.status, EnvRedirectStatusDto::Redirected))
                })
                .then_with(|| idx_a.cmp(idx_b))
        });

        let items: Vec<EnvRedirectItemDto> = indexed_items.into_iter().map(|(_, it)| it).collect();
        let total_count = items.len();
        Ok(EnvRedirectListDto {
            items,
            redirected_count,
            total_count,
            conflict_count,
            available_target_drives,
            selected_target_drive,
        })
    }

    /// Writes a single user environment variable into `HKCU\Environment`, broadcasts
    /// `WM_SETTINGCHANGE("Environment")`, and logs to `audit_logs`.
    pub fn apply_env_redirect(
        &self,
        env_var: &str,
        target_dir: &str,
        source_dir: Option<&str>,
        migration_mode: Option<EnvMigrationMode>,
    ) -> Result<EnvRedirectApplyResultDto, CommandError> {
        let guard = PathGuard::from_user_context(self.user_context());
        let env_redir = EnvRedirector::new_windows(guard);
        self.apply_env_redirect_with(env_var, target_dir, source_dir, migration_mode, &env_redir)
    }

    pub(crate) fn apply_env_redirect_with<S, B, L, V>(
        &self,
        env_var: &str,
        target_dir: &str,
        source_dir: Option<&str>,
        migration_mode: Option<EnvMigrationMode>,
        env_redir: &EnvRedirector<S, B, L, V>,
    ) -> Result<EnvRedirectApplyResultDto, CommandError>
    where
        S: EnvRegistryStore,
        B: EnvChangeBroadcaster,
        L: LockInspector,
        V: VolumeProbe,
    {
        let clean_var = env_var.trim();
        let clean_target = target_dir.trim();
        if clean_var.is_empty() || clean_target.is_empty() {
            return Err(CommandError::new(
                "invalid_request",
                "环境变量名与目标目录路径均不能为空",
            ));
        }
        let mode = migration_mode.unwrap_or(EnvMigrationMode::RedirectOnly);
        let (req, fallback_warning) =
            build_env_redirect_request(clean_var, clean_target, source_dir, mode)?;

        let _write_guard = self
            .action_write_lock()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "action_write_lock poisoned"))?;
        let _self_suppress = (mode != EnvMigrationMode::RedirectOnly).then(|| {
            self.begin_self_mutation_suppression(
                crate::usn_advisor::SelfMutationKind::ConfigRelocate,
                &[clean_target],
            )
        });
        let mut audit = AuditLogStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
        let mut report = env_redir
            .apply(&req, Some(&mut audit))
            .map_err(map_action_err)?;
        if let Some(w) = fallback_warning {
            report.warnings.push(w);
        }
        if report.source_removed && report.reclaimed_bytes > 0 {
            if let Some(src) = req.source_dir.as_deref() {
                let src_str = src.display().to_string();
                let src_vol = extract_volume_prefix(&src_str);
                if !src_vol.is_empty() {
                    self.reconcile_cached_scan_after_mutation(
                        &src_vol,
                        std::slice::from_ref(&src_str),
                        report.reclaimed_bytes,
                    );
                }
            }
        }

        Ok(EnvRedirectApplyResultDto {
            env_var: report.env_var,
            target_dir: report.target_dir.display().to_string(),
            previous_value: report.previous_value.map(|v| v.value),
            migration_mode: report.migration_mode,
            migrated_files: report.migrated_files,
            migrated_bytes: report.migrated_bytes,
            sha256_root: report.sha256_root,
            reclaimed_bytes: report.reclaimed_bytes,
            source_removed: report.source_removed,
            broadcast_delivered: report.broadcast.delivered,
            broadcast_warning: report.broadcast.warning,
            warnings: report.warnings,
        })
    }

    /// Serially applies a batch of `HKCU\Environment` redirects under `action_write_lock`,
    /// running per-item `PathGuard`/space/lock checks and writing an independent `audit_logs`
    /// record for each item before sending a single unified `WM_SETTINGCHANGE` broadcast
    /// (Spec 06 §4.3).
    pub fn apply_env_redirects_batch(
        &self,
        items: &[BatchEnvRedirectItemInput],
        migration_mode: EnvMigrationMode,
    ) -> Result<BatchEnvRedirectResultDto, CommandError> {
        let guard = PathGuard::from_user_context(self.user_context());
        let env_redir = EnvRedirector::new_windows(guard);
        self.apply_env_redirects_batch_with(items, migration_mode, &env_redir)
    }

    pub(crate) fn apply_env_redirects_batch_with<S, B, L, V>(
        &self,
        items: &[BatchEnvRedirectItemInput],
        migration_mode: EnvMigrationMode,
        env_redir: &EnvRedirector<S, B, L, V>,
    ) -> Result<BatchEnvRedirectResultDto, CommandError>
    where
        S: EnvRegistryStore,
        B: EnvChangeBroadcaster,
        L: LockInspector,
        V: VolumeProbe,
    {
        if items.is_empty() {
            return Err(CommandError::new(
                "invalid_request",
                "待批量引流的环境变量列表不能为空",
            ));
        }

        let mut deduped: Vec<BatchEnvRedirectItemInput> = Vec::with_capacity(items.len());
        let mut seen = std::collections::HashSet::new();
        for item in items {
            let key = item.env_var.trim().to_ascii_uppercase();
            if key.is_empty() {
                deduped.push(item.clone());
                continue;
            }
            if seen.insert(key) {
                deduped.push(item.clone());
            }
        }
        if deduped.len() > MAX_ENV_REDIRECT_BATCH_ITEMS {
            return Err(CommandError::new(
                "invalid_request",
                format!("单批最多同时引流 {MAX_ENV_REDIRECT_BATCH_ITEMS} 个环境变量"),
            ));
        }

        let _write_guard = self
            .action_write_lock()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "action_write_lock poisoned"))?;
        let batch_suppress_targets: Vec<String> =
            if migration_mode != EnvMigrationMode::RedirectOnly {
                deduped
                    .iter()
                    .map(|it| it.target_dir.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            } else {
                Vec::new()
            };
        let _self_suppress = (!batch_suppress_targets.is_empty()).then(|| {
            self.begin_self_mutation_suppression(
                crate::usn_advisor::SelfMutationKind::ConfigRelocate,
                &batch_suppress_targets,
            )
        });
        let mut audit = AuditLogStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;

        let mut succeeded_count = 0usize;
        let mut failed_count = 0usize;
        let mut total_migrated_bytes = 0u64;
        let mut total_reclaimed_bytes = 0u64;
        let mut results = Vec::with_capacity(deduped.len());
        let mut reconciled_by_vol: std::collections::HashMap<String, (Vec<String>, u64)> =
            std::collections::HashMap::new();

        for item in deduped {
            let clean_var = item.env_var.trim();
            let clean_target = item.target_dir.trim();
            if clean_var.is_empty() || clean_target.is_empty() {
                failed_count += 1;
                let _ = audit.append(&core_actions::NewAuditLog::failure(
                    AuditActionType::EnvRedirect,
                    format!("{clean_var}={clean_target}"),
                    "batch env redirect skipped: env_var or target_dir is empty",
                ));
                results.push(BatchEnvRedirectItemResultDto {
                    env_var: clean_var.to_string(),
                    target_dir: clean_target.to_string(),
                    success: false,
                    effective_migration_mode: migration_mode,
                    migrated_files: 0,
                    migrated_bytes: 0,
                    reclaimed_bytes: 0,
                    source_removed: false,
                    error_code: Some("invalid_request".to_string()),
                    error_message: Some("环境变量名与目标目录路径均不能为空".to_string()),
                    warnings: Vec::new(),
                });
                continue;
            }

            let built = build_env_redirect_request(
                clean_var,
                clean_target,
                item.source_dir.as_deref(),
                migration_mode,
            );
            let (req, fallback_warning) = match built {
                Ok(pair) => pair,
                Err(err) => {
                    failed_count += 1;
                    let _ = audit.append(&core_actions::NewAuditLog::failure(
                        AuditActionType::EnvRedirect,
                        format!("{clean_var}={clean_target}"),
                        format!("batch env redirect validation failed: {}", err.message),
                    ));
                    results.push(BatchEnvRedirectItemResultDto {
                        env_var: clean_var.to_string(),
                        target_dir: clean_target.to_string(),
                        success: false,
                        effective_migration_mode: migration_mode,
                        migrated_files: 0,
                        migrated_bytes: 0,
                        reclaimed_bytes: 0,
                        source_removed: false,
                        error_code: Some(err.code),
                        error_message: Some(err.message),
                        warnings: Vec::new(),
                    });
                    continue;
                }
            };

            match env_redir.apply_with_broadcast(&req, Some(&mut audit), false) {
                Ok(mut report) => {
                    if let Some(w) = fallback_warning {
                        report.warnings.push(w);
                    }
                    succeeded_count += 1;
                    total_migrated_bytes =
                        total_migrated_bytes.saturating_add(report.migrated_bytes);
                    total_reclaimed_bytes =
                        total_reclaimed_bytes.saturating_add(report.reclaimed_bytes);

                    if report.source_removed && report.reclaimed_bytes > 0 {
                        if let Some(src) = req.source_dir.as_deref() {
                            let src_str = src.display().to_string();
                            let src_vol = extract_volume_prefix(&src_str);
                            if !src_vol.is_empty() {
                                let entry = reconciled_by_vol.entry(src_vol).or_default();
                                entry.0.push(src_str);
                                entry.1 = entry.1.saturating_add(report.reclaimed_bytes);
                            }
                        }
                    }

                    results.push(BatchEnvRedirectItemResultDto {
                        env_var: report.env_var,
                        target_dir: report.target_dir.display().to_string(),
                        success: true,
                        effective_migration_mode: report.migration_mode,
                        migrated_files: report.migrated_files,
                        migrated_bytes: report.migrated_bytes,
                        reclaimed_bytes: report.reclaimed_bytes,
                        source_removed: report.source_removed,
                        error_code: None,
                        error_message: None,
                        warnings: report.warnings,
                    });
                }
                Err(err) => {
                    let mapped = map_action_err(err);
                    failed_count += 1;
                    results.push(BatchEnvRedirectItemResultDto {
                        env_var: clean_var.to_string(),
                        target_dir: clean_target.to_string(),
                        success: false,
                        effective_migration_mode: req.migration_mode,
                        migrated_files: 0,
                        migrated_bytes: 0,
                        reclaimed_bytes: 0,
                        source_removed: false,
                        error_code: Some(mapped.code),
                        error_message: Some(mapped.message),
                        warnings: fallback_warning.into_iter().collect(),
                    });
                }
            }
        }

        for (vol, (paths, reclaimed)) in reconciled_by_vol {
            self.reconcile_cached_scan_after_mutation(&vol, &paths, reclaimed);
        }

        let (broadcast_delivered, broadcast_warning) = if succeeded_count > 0 {
            match env_redir.broadcast_environment_change() {
                Ok(b) => (b.delivered, b.warning),
                Err(err) => (false, Some(err.to_string())),
            }
        } else {
            (false, None)
        };

        Ok(BatchEnvRedirectResultDto {
            succeeded_count,
            failed_count,
            total_migrated_bytes,
            total_reclaimed_bytes,
            broadcast_delivered,
            broadcast_warning,
            results,
        })
    }

    /// Removes a custom `HKCU\Environment` override so the tool falls back to its default path,
    /// broadcasts `WM_SETTINGCHANGE("Environment")`, and logs to `audit_logs`.
    pub fn revert_env_redirect(
        &self,
        env_var: &str,
    ) -> Result<EnvRedirectRevertResultDto, CommandError> {
        let guard = PathGuard::from_user_context(self.user_context());
        let env_redir = EnvRedirector::new_windows(guard);
        self.revert_env_redirect_with(env_var, &env_redir)
    }

    pub(crate) fn revert_env_redirect_with<S, B, L, V>(
        &self,
        env_var: &str,
        env_redir: &EnvRedirector<S, B, L, V>,
    ) -> Result<EnvRedirectRevertResultDto, CommandError>
    where
        S: EnvRegistryStore,
        B: EnvChangeBroadcaster,
        L: LockInspector,
        V: VolumeProbe,
    {
        let clean_var = env_var.trim();
        if clean_var.is_empty() {
            return Err(CommandError::new("invalid_request", "环境变量名不能为空"));
        }
        let _write_guard = self
            .action_write_lock()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "action_write_lock poisoned"))?;
        let mut audit = AuditLogStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
        let report = env_redir
            .revert(clean_var, None, Some(&mut audit))
            .map_err(map_action_err)?;
        Ok(EnvRedirectRevertResultDto {
            env_var: report.env_var,
            deleted_value: report.deleted_value,
            restored_value: report.restored_value.map(|v| v.value),
            broadcast_delivered: report.broadcast.delivered,
            broadcast_warning: report.broadcast.warning,
        })
    }

    /// Lists immutable `audit_logs` rows with optional action_type / success / target filters.
    pub fn list_audit_logs(
        &self,
        action_type: Option<&str>,
        success: Option<bool>,
        target_contains: Option<&str>,
        limit: Option<usize>,
        offset: Option<usize>,
    ) -> Result<AuditLogListDto, CommandError> {
        let store = AuditLogStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
        let summary = store.summary().map_err(map_action_err)?;
        let total_count = store.count().map_err(map_action_err)?;

        let parsed_action = match action_type.map(str::trim).filter(|s| !s.is_empty()) {
            Some("all") | None => None,
            Some(raw) => Some(AuditActionType::from_str(raw).map_err(map_action_err)?),
        };

        let filter = AuditLogFilter {
            action_type: parsed_action,
            success,
            target_contains: target_contains
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            since_ms: None,
            until_ms: None,
            limit: Some(limit.unwrap_or(100).clamp(1, 500)),
            offset,
        };
        let filtered_count = store.count_filtered(&filter).map_err(map_action_err)?;
        let rows = store.list(&filter).map_err(map_action_err)?;
        let eff_offset = u64::try_from(filter.offset.unwrap_or(0)).unwrap_or(u64::MAX);
        let has_more = eff_offset.saturating_add(rows.len() as u64) < filtered_count;
        Ok(AuditLogListDto {
            summary,
            total_count,
            filtered_count,
            has_more,
            items: rows.into_iter().map(AuditLogEntryDto::from).collect(),
        })
    }
}

fn normalize_quarantine_batch_ids(ids: &[String]) -> Result<Vec<String>, CommandError> {
    let mut deduped = Vec::with_capacity(ids.len());
    let mut seen = std::collections::HashSet::new();
    for raw in ids {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(trimmed.to_string()) {
            deduped.push(trimmed.to_string());
        }
    }
    if deduped.is_empty() {
        return Err(CommandError::new(
            "invalid_request",
            "隔离项 ID 列表不能为空",
        ));
    }
    if deduped.len() > MAX_QUARANTINE_BATCH_IDS {
        return Err(CommandError::new(
            "invalid_request",
            format!("单批最多处理 {MAX_QUARANTINE_BATCH_IDS} 个隔离项"),
        ));
    }
    Ok(deduped)
}

fn build_env_redirect_request(
    clean_var: &str,
    clean_target: &str,
    source_dir: Option<&str>,
    mode: EnvMigrationMode,
) -> Result<(EnvRedirectRequest, Option<String>), CommandError> {
    let mut req = EnvRedirectRequest::redirect_only(clean_var, PathBuf::from(clean_target));
    match mode {
        EnvMigrationMode::RedirectOnly => Ok((req, None)),
        EnvMigrationMode::MoveToTarget => {
            let trimmed_src = source_dir.map(str::trim).filter(|s| !s.is_empty());
            match trimmed_src {
                Some(src) if std::fs::symlink_metadata(src).is_ok() => {
                    req = req.with_migration(PathBuf::from(src), EnvMigrationMode::MoveToTarget);
                    Ok((req, None))
                }
                _ => Ok((
                    req,
                    Some("未检测到已存在的旧目录，已平滑退化为仅写入环境变量。".to_string()),
                )),
            }
        }
        EnvMigrationMode::CopyAndKeepSource => {
            let src = source_dir
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CommandError::new("invalid_request", "启用数据平移模式时必须提供源目录路径")
                })?;
            req = req.with_migration(PathBuf::from(src), mode);
            Ok((req, None))
        }
    }
}

fn build_purge_confirmation(
    confirmed: bool,
    confirmed_by: Option<&str>,
) -> ManualPurgeConfirmation {
    if confirmed {
        let actor = confirmed_by
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("desktop_governance_ui");
        ManualPurgeConfirmation::confirmed(actor)
    } else {
        ManualPurgeConfirmation::unconfirmed()
    }
}

fn extract_leaf_name(path: &str) -> String {
    let trimmed = path.trim_end_matches(['\\', '/']);
    Path::new(trimmed)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| trimmed.to_string())
}

fn extract_volume_prefix(path: &str) -> String {
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        format!("{}:", (bytes[0] as char).to_ascii_uppercase())
    } else {
        String::new()
    }
}

fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

/// Splits the current process `PATH` into deduplicated directories for pure zero-subprocess
/// `Path::is_file()` CLI executable probing (Spec 04 §5.4).
pub(crate) fn parse_process_path_dirs() -> Vec<PathBuf> {
    let Some(raw) = std::env::var_os("PATH") else {
        return Vec::new();
    };
    let mut seen = std::collections::HashSet::new();
    let mut dirs = Vec::new();
    for dir in std::env::split_paths(&raw) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let key = dir.to_string_lossy().to_ascii_lowercase();
        if seen.insert(key) {
            dirs.push(dir);
        }
    }
    dirs
}

/// Maps an `env_redirect` variable name (uppercase) to `(cli_executables, installed_app_keywords)`
/// for normal-privilege, zero-subprocess local tool detection (Spec 04 §5.4).
fn env_var_tool_probes(env_var_upper: &str) -> (&'static [&'static str], &'static [&'static str]) {
    match env_var_upper {
        "UV_CACHE_DIR" | "UV_PYTHON_INSTALL_DIR" => (&["uv.exe"], &["astral uv", "uv"]),
        "OLLAMA_MODELS" => (&["ollama.exe"], &["ollama"]),
        "HF_HOME" => (
            &["huggingface-cli.exe", "hf.exe"],
            &["hugging face", "huggingface", "lm studio", "comfyui"],
        ),
        "MODELSCOPE_CACHE" => (&["modelscope.exe"], &["modelscope"]),
        "TORCH_HOME" => (&["torchrun.exe"], &["pytorch", "anaconda", "miniconda"]),
        "TRITON_CACHE_DIR" => (&["triton.exe"], &["triton", "pytorch"]),
        "PIP_CACHE_DIR" => (
            &["pip.exe", "pip3.exe", "python.exe"],
            &["python", "anaconda", "miniconda"],
        ),
        "CONDA_PKGS_DIRS" | "CONDA_ENVS_DIRS" => (
            &["conda.exe", "conda.bat", "mamba.exe"],
            &["anaconda", "miniconda", "miniforge", "mambaforge"],
        ),
        "NPM_CONFIG_CACHE" => (&["npm.cmd", "npm.exe", "node.exe"], &["node.js", "nodejs"]),
        "NUGET_PACKAGES" => (
            &["dotnet.exe", "nuget.exe"],
            &["visual studio", "microsoft .net", ".net sdk", "rider"],
        ),
        "PLAYWRIGHT_BROWSERS_PATH" => (&["playwright.cmd", "playwright.exe"], &["playwright"]),
        "PUPPETEER_CACHE_DIR" => (&["puppeteer.cmd"], &["puppeteer"]),
        "ANDROID_AVD_HOME" | "ANDROID_HOME" => (
            &["adb.exe", "sdkmanager.bat", "emulator.exe"],
            &["android studio", "android sdk"],
        ),
        "VCPKG_DEFAULT_BINARY_CACHE" => (&["vcpkg.exe"], &["vcpkg"]),
        "PUB_CACHE" => (
            &["flutter.bat", "flutter.exe", "dart.exe"],
            &["flutter", "dart sdk"],
        ),
        "CARGO_HOME" => (&["cargo.exe"], &["rustup", "rust"]),
        "RUSTUP_HOME" => (&["rustup.exe"], &["rustup"]),
        "GOPATH" | "GOMODCACHE" => (&["go.exe"], &["go programming language", "golang"]),
        "GRADLE_USER_HOME" => (&["gradle.bat", "gradle.exe"], &["gradle", "android studio"]),
        "PNPM_HOME" => (&["pnpm.cmd", "pnpm.exe"], &["pnpm"]),
        "YARN_CACHE_FOLDER" => (&["yarn.cmd", "yarn.exe"], &["yarn"]),
        "BUN_INSTALL" | "BUN_INSTALL_CACHE_DIR" => (&["bun.exe"], &["bun"]),
        "PIXI_CACHE_DIR" | "RATTLER_CACHE_DIR" => (&["pixi.exe"], &["pixi"]),
        "SCCACHE_DIR" => (&["sccache.exe"], &["sccache"]),
        "CCACHE_DIR" => (&["ccache.exe"], &["ccache"]),
        "DENO_DIR" => (&["deno.exe"], &["deno"]),
        "ZIG_GLOBAL_CACHE_DIR" => (&["zig.exe"], &["zig"]),
        "HF_DATASETS_CACHE" | "HF_XET_CACHE" => (
            &["huggingface-cli.exe", "hf.exe"],
            &["hugging face", "huggingface"],
        ),
        "LLAMA_CACHE" => (&["llama-cli.exe", "llama-server.exe"], &["llama.cpp"]),
        "VLLM_CACHE_ROOT" | "FLASHINFER_WORKSPACE_BASE" => (&["vllm.exe"], &["vllm", "pytorch"]),
        "WANDB_CACHE_DIR" => (&["wandb.exe"], &["weights & biases", "wandb"]),
        "GOLANGCI_LINT_CACHE" => (&["golangci-lint.exe"], &["golangci-lint"]),
        "COURSIER_CACHE" => (&["cs.exe", "sbt.bat", "scala.bat"], &["scala", "sbt"]),
        "PRE_COMMIT_HOME" => (&["pre-commit.exe"], &["pre-commit", "python"]),
        "RUFF_CACHE_DIR" => (&["ruff.exe"], &["ruff"]),
        "COREPACK_HOME" => (&["corepack.cmd", "node.exe"], &["node.js", "nodejs"]),
        "TURBO_CACHE_DIR" => (&["turbo.exe", "turbo.cmd"], &["turborepo", "node.js"]),
        "SE_CACHE_PATH" => (&["selenium-manager.exe"], &["selenium"]),
        "TF_PLUGIN_CACHE_DIR" => (&["terraform.exe", "tofu.exe"], &["terraform", "opentofu"]),
        "HELM_CACHE_HOME" => (&["helm.exe"], &["helm"]),
        "COMPOSER_CACHE_DIR" => (
            &["composer.bat", "composer.phar", "php.exe"],
            &["composer", "php"],
        ),
        _ => (&[], &[]),
    }
}

/// Normal-privilege zero-subprocess detection order (Spec 04 §5.4):
/// 1. `current_value.is_some()` -> `"已配置用户环境变量"`
/// 2. `default_source_exists == true` -> `"检测到本地默认数据目录"`
/// 3. Pure `Path::is_file()` probe in `path_dirs` (NEVER spawns a child process) -> `"检测到命令 <exe>"`
/// 4. Cached/local `InstalledSoftwareInventory` keyword match -> `"已安装应用：<DisplayName>"`
fn detect_env_tool_installed(
    env_var: &str,
    current_value: Option<&str>,
    default_source_exists: bool,
    path_dirs: &[PathBuf],
    inventory: &InstalledSoftwareInventory,
) -> (bool, Option<String>) {
    if current_value.is_some() {
        return (true, Some("已配置用户环境变量".to_string()));
    }
    if default_source_exists {
        return (true, Some("检测到本地默认数据目录".to_string()));
    }

    let key = env_var.trim().to_ascii_uppercase();
    let (cli_exes, app_keywords) = env_var_tool_probes(&key);

    if let Some(exe) = find_executable_in_path_dirs(cli_exes, path_dirs) {
        return (true, Some(format!("检测到命令 {exe}")));
    }

    if let Some(app_name) = find_matching_installed_app(app_keywords, inventory) {
        return (true, Some(format!("已安装应用：{app_name}")));
    }

    (false, None)
}

pub(crate) fn find_executable_in_path_dirs<'a>(
    exe_names: &[&'a str],
    path_dirs: &[PathBuf],
) -> Option<&'a str> {
    for &exe in exe_names {
        for dir in path_dirs {
            if dir.join(exe).is_file() {
                return Some(exe);
            }
        }
    }
    None
}

pub(crate) fn find_matching_installed_app(
    keywords: &[&str],
    inventory: &InstalledSoftwareInventory,
) -> Option<String> {
    if keywords.is_empty() || inventory.is_empty() {
        return None;
    }

    // Prefer non-system Win32 Uninstall entries first, then system Win32, then Appx packages.
    for non_system_only in [true, false] {
        for entry in &inventory.uninstall_entries {
            if non_system_only && entry.is_system_component {
                continue;
            }
            if !non_system_only && !entry.is_system_component {
                continue;
            }
            let Some(display) = entry
                .display_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            if keywords
                .iter()
                .any(|kw| display_matches_keyword(display, kw))
            {
                return Some(display.to_string());
            }
        }
    }

    for pkg in &inventory.appx_packages {
        let candidate = pkg
            .display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with("@{") && !s.starts_with("ms-resource:"))
            .unwrap_or(&pkg.package_name);
        if keywords
            .iter()
            .any(|kw| display_matches_keyword(candidate, kw))
        {
            return Some(candidate.to_string());
        }
    }

    None
}

/// Word/token-boundary aware case-insensitive match so short tool names like `"uv"` or `"go"`
/// never falsely match unrelated applications such as `"Movie Maker"` or `"Subversion"`.
fn display_matches_keyword(display_name: &str, keyword: &str) -> bool {
    let hay = display_name.to_ascii_lowercase();
    let needle = keyword.to_ascii_lowercase();
    if needle.is_empty() {
        return false;
    }
    let hay_bytes = hay.as_bytes();
    let needle_len = needle.len();
    let mut start = 0usize;
    while let Some(rel_pos) = hay[start..].find(&needle) {
        let pos = start + rel_pos;
        let end = pos + needle_len;
        let left_ok = pos == 0 || !hay_bytes[pos - 1].is_ascii_alphanumeric();
        let right_ok = end == hay_bytes.len() || !hay_bytes[end].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use core_actions::{
        JunctionHookAction, JunctionHookPoint, MockEnvBroadcaster, MockEnvRegistryStore,
        MockLockInspector, MockVolumeProbe, QuarantineModePolicy, QuarantineMoveOptions,
        VolumeCandidate, DEFAULT_QUARANTINE_RETENTION_MS,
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
        fn ping(&self, _user_ctx: &UserContext) -> Result<PongInfo, IpcError> {
            Err(IpcError::new(IpcErrorCode::UnsupportedCommand, "unused"))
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
        ) -> Result<InstalledSoftwareInventoryPayload, IpcError> {
            Err(IpcError::new(IpcErrorCode::UnsupportedCommand, "unused"))
        }
        fn shutdown(&self) -> Result<(), IpcError> {
            Ok(())
        }
    }

    fn make_temp_sandbox(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "diskpulse-p36-gov-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_state(sandbox: &Path) -> DesktopState {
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
        let user_profile = sandbox.join("Users").join("Alice");
        let local_app_data = user_profile.join("AppData").join("Local");
        fs::create_dir_all(&local_app_data).unwrap();
        let user_ctx = UserContext {
            user_sid: "S-1-5-21-3600-3600-3600-1001".to_string(),
            user_profile: user_profile.to_string_lossy().into_owned(),
            local_app_data: local_app_data.to_string_lossy().into_owned(),
            username: Some("Alice".to_string()),
            user_env_overrides: Default::default(),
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

    fn sample_volumes() -> Vec<VolumeDriveInfo> {
        const GIB: u64 = 1024 * 1024 * 1024;
        vec![
            VolumeDriveInfo {
                volume: "C:".to_string(),
                label: Some("Windows".to_string()),
                filesystem: Some("NTFS".to_string()),
                drive_type: "fixed".to_string(),
                total_capacity: 512 * GIB,
                free_bytes: 120 * GIB,
                total_used: 392 * GIB,
                is_ntfs: true,
                is_system_drive: true,
            },
            VolumeDriveInfo {
                volume: "D:".to_string(),
                label: Some("Workspace".to_string()),
                filesystem: Some("NTFS".to_string()),
                drive_type: "fixed".to_string(),
                total_capacity: 1024 * GIB,
                free_bytes: 600 * GIB,
                total_used: 424 * GIB,
                is_ntfs: true,
                is_system_drive: false,
            },
        ]
    }

    #[test]
    fn quarantine_honest_lifecycle_restore_expiry_reminder_and_confirmed_purge() {
        let sandbox = make_temp_sandbox("quarantine");
        let state = test_state(&sandbox);
        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();

        let src_drive = extract_volume_prefix(&sandbox.display().to_string());
        let same_q_root = sandbox.join("q-same");
        let cross_q_root = sandbox.join("q-cross");
        fs::create_dir_all(&same_q_root).unwrap();
        fs::create_dir_all(&cross_q_root).unwrap();

        let probe = MockVolumeProbe::new(vec![VolumeCandidate::fixed(
            &src_drive,
            100 * 1024 * 1024 * 1024,
        )
        .with_root_override(&same_q_root)]);

        // Seed two sandbox directories: one quarantined same-drive via QuarantineManager,
        // and one cross-drive staged payload seeded into quarantine_items to test both honest modes
        // deterministically without writing to real secondary drives.
        let dir_same = sandbox.join("cache_same");
        let dir_cross = sandbox.join("cache_cross");
        fs::create_dir_all(&dir_same).unwrap();
        fs::write(dir_same.join("a.bin"), vec![1u8; 4096]).unwrap();

        let staged_cross = cross_q_root.join("q-cross-1").join("cache_cross");
        fs::create_dir_all(&staged_cross).unwrap();
        fs::write(staged_cross.join("b.bin"), vec![2u8; 8192]).unwrap();

        let t0 = 1_760_000_000_000i64;
        let same_mgr = QuarantineManager::new(
            &guard,
            &rm,
            &probe,
            QuarantineConfig {
                mode_policy: QuarantineModePolicy::ForceSameDrive,
                same_drive_root_override: Some(same_q_root.clone()),
                ..QuarantineConfig::default()
            },
        );

        let mut q_store = QuarantineStore::open_in_data_dir(state.data_dir()).unwrap();
        let move_same = same_mgr
            .quarantine(
                &mut q_store,
                &dir_same,
                &QuarantineMoveOptions {
                    now_ms: Some(t0),
                    ..Default::default()
                },
            )
            .unwrap();
        let cross_item = QuarantineItem {
            id: "q-cross-1".to_string(),
            orig_path: dir_cross.display().to_string(),
            staged_path: staged_cross.display().to_string(),
            location_mode: QuarantineLocationMode::CrossDrive,
            size_bytes: 8192,
            moved_at: t0 + 1000,
            expire_at: t0 + 1000 + DEFAULT_QUARANTINE_RETENTION_MS,
            status: QuarantineItemStatus::Active,
        };
        core_actions::insert_quarantine_item_on_conn(q_store.connection(), &cross_item).unwrap();
        drop(q_store);

        assert_eq!(move_same.immediate_reclaim_bytes, 0);
        assert!(move_same.staged_pending_bytes > 0);

        // 1. After 8 days: read-only listing surfaces expired reminders without deleting anything
        let t_after_8d = t0 + DEFAULT_QUARANTINE_RETENTION_MS + MILLIS_PER_DAY;
        let listed = state
            .list_quarantine_items_at(
                Some(QuarantineItemStatus::Active),
                None,
                None,
                false,
                None,
                Some(t_after_8d),
            )
            .unwrap();
        assert_eq!(listed.summary.active_count, 2);
        assert_eq!(listed.summary.same_drive_active_count, 1);
        assert_eq!(listed.summary.cross_drive_active_count, 1);
        assert_eq!(listed.summary.cross_drive_reclaimed_bytes, 8192);
        assert_eq!(listed.summary.expired_reminder_count, 2);
        assert_eq!(listed.expired_reminder.total_expired_count, 2);
        assert!(Path::new(&move_same.item.staged_path).exists());
        assert!(staged_cross.exists());

        // 2. Unconfirmed purge MUST be rejected
        let unconfirmed_err = state
            .purge_quarantine_item_with(
                &move_same.item.id,
                false,
                None,
                &same_mgr,
                &QuarantinePurgeOptions::default(),
            )
            .unwrap_err();
        assert_eq!(unconfirmed_err.code, "purge_confirmation_required");

        // 3. In-place restore of cross-drive item puts files back safely
        let restored = state
            .restore_quarantine_item_with(
                &cross_item.id,
                &same_mgr,
                &QuarantineRestoreOptions {
                    now_ms: Some(t_after_8d + 500),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(restored.item.status, QuarantineItemStatus::Restored);
        assert!(dir_cross.join("b.bin").exists());

        // 4. Confirmed expired batch purge permanently removes the remaining same-drive item and
        //    credits source_volume_reclaimed_bytes NOW (honest accounting!)
        let purged = state
            .purge_quarantine_batch_with(
                QuarantineBatchPurgeMode::Expired,
                true,
                Some("user_test"),
                &same_mgr,
                &QuarantinePurgeOptions {
                    now_ms: Some(t_after_8d + 1000),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(purged.purged.len(), 1);
        assert!(purged.failed.is_empty());
        assert_eq!(
            purged.total_source_volume_reclaimed_bytes,
            move_same.staged_pending_bytes
        );

        // 5. Audit logs captured all lifecycle steps cleanly
        let logs = state
            .list_audit_logs(None, Some(true), None, Some(50), None)
            .unwrap();
        assert!(logs
            .items
            .iter()
            .any(|l| l.action_type == "quarantine_move"));
        assert!(logs
            .items
            .iter()
            .any(|l| l.action_type == "quarantine_restore"));
        assert!(logs
            .items
            .iter()
            .any(|l| l.action_type == "quarantine_purge"));

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn junction_interrupted_recovery_and_one_click_restore_end_to_end() {
        let sandbox = make_temp_sandbox("junction");
        let state = test_state(&sandbox);
        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();
        let drive = extract_volume_prefix(&sandbox.display().to_string());
        let probe = MockVolumeProbe::new(vec![VolumeCandidate::fixed(
            &drive,
            200 * 1024 * 1024 * 1024,
        )]);
        let j_mgr = JunctionManager::new(&guard, &rm, &probe, JunctionConfig::default());

        let source = sandbox.join("models_src");
        let target = sandbox.join("models_dst");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("weights.bin"), b"sha256-verified-payload").unwrap();

        // 1. Simulate crash right after Verified state -> must appear in interrupted_tasks
        let mut j_store = JunctionStore::open_in_data_dir(state.data_dir()).unwrap();
        let crash_err = j_mgr
            .migrate_with_hook(
                &mut j_store,
                &source,
                &target,
                &JunctionMigrateOptions::default(),
                |pt| {
                    if pt == JunctionHookPoint::AfterVerified {
                        JunctionHookAction::SimulateCrash("simulated power loss".to_string())
                    } else {
                        JunctionHookAction::Continue
                    }
                },
            )
            .unwrap_err();
        assert_eq!(crash_err.code(), "io_error");
        drop(j_store);

        let listed_interrupted = state
            .list_junction_entries_with(None, false, None, None, &j_mgr, true)
            .unwrap();
        assert_eq!(listed_interrupted.summary.interrupted_count, 1);
        assert_eq!(listed_interrupted.interrupted_tasks.len(), 1);
        let task = &listed_interrupted.interrupted_tasks[0];
        assert!(task.can_resume);
        assert!(task.can_rollback);

        // 2. Resume interrupted transaction -> reaches Active & healthy on disk
        let recovered = state
            .recover_interrupted_junction_with(
                &task.entry.id,
                RecoveryStrategy::Resume,
                &j_mgr,
                &JunctionMigrateOptions::default(),
            )
            .unwrap();
        assert_eq!(recovered.outcome, "resumed");
        assert_eq!(recovered.entry.state, JunctionState::Active);
        assert_eq!(recovered.entry.health_status, "healthy");

        // 3. One-click migrate-back ("一键迁回") -> restores real directory & verifies SHA-256
        let restored = state
            .restore_junction_entry_with(
                &recovered.entry.id,
                &j_mgr,
                &JunctionRestoreOptions::default(),
            )
            .unwrap();
        assert_eq!(restored.entry.state, JunctionState::Restored);
        assert_eq!(restored.file_count, 1);
        assert!(!core_actions::is_junction(&source).unwrap());
        assert_eq!(
            fs::read(source.join("weights.bin")).unwrap(),
            b"sha256-verified-payload"
        );
        assert!(!target.exists());

        // 4. Audit log contains junction_migrate + junction_restore
        let j_logs = state
            .list_audit_logs(Some("junction_restore"), None, None, Some(20), None)
            .unwrap();
        assert_eq!(j_logs.items.len(), 1);
        assert!(j_logs.items[0].success);

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn env_redirect_catalog_apply_and_revert_without_touching_host_registry() {
        let sandbox = make_temp_sandbox("env");
        let state = test_state(&sandbox);
        let guard = PathGuard::from_user_context(state.user_context());
        let reg_store = MockEnvRegistryStore::new();
        let broadcaster = MockEnvBroadcaster::new();
        let rm = MockLockInspector::unlocked();
        let probe = MockVolumeProbe::dual_drive(100 * 1024 * 1024 * 1024, 500 * 1024 * 1024 * 1024);
        let env_redir = EnvRedirector::new(guard, reg_store, broadcaster, rm, probe);
        let volumes = sample_volumes();

        // Built-in rules should populate >= 10 env_redirect entries (including UV_CACHE_DIR & OLLAMA_MODELS)
        let before = state
            .list_env_redirects_with(None, &volumes, &env_redir)
            .unwrap();
        assert!(before.total_count >= 10);
        assert_eq!(before.redirected_count, 0);
        assert!(before.items.iter().any(|i| i.env_var == "UV_CACHE_DIR"));
        assert!(before.items.iter().any(|i| i.env_var == "OLLAMA_MODELS"));

        // Apply UV_CACHE_DIR redirect to sandbox target path
        let target_dir = sandbox.join("DevCache").join("uv");
        let applied = state
            .apply_env_redirect_with(
                "UV_CACHE_DIR",
                &target_dir.display().to_string(),
                None,
                Some(EnvMigrationMode::RedirectOnly),
                &env_redir,
            )
            .unwrap();
        assert_eq!(applied.env_var, "UV_CACHE_DIR");
        assert!(applied.broadcast_delivered);
        assert!(target_dir.exists());

        // Protected env var must be rejected
        let err = state
            .apply_env_redirect_with(
                "PATH",
                &target_dir.display().to_string(),
                None,
                None,
                &env_redir,
            )
            .unwrap_err();
        assert_eq!(err.code, "protected_env_var");

        // Revert removes custom override and broadcasts WM_SETTINGCHANGE
        let reverted = state
            .revert_env_redirect_with("UV_CACHE_DIR", &env_redir)
            .unwrap();
        assert!(reverted.deleted_value);
        assert!(reverted.broadcast_delivered);

        // Governance overview aggregates all ledgers cleanly
        let overview = state
            .get_governance_overview_with(Some("C:"), &volumes, &env_redir, None, None)
            .unwrap();
        assert_eq!(overview.env_total_count, before.total_count);
        assert!(overview.audit_summary.total_entries >= 2);
        assert_eq!(
            overview.recommended_cross_drive_root.as_deref(),
            Some(r"D:\.DiskPulseQuarantine")
        );
        assert_eq!(
            overview.same_drive_staging_root,
            r"C:\ProgramData\DiskPulse\Quarantine"
        );

        // User-local same-drive fallback override propagates cleanly into Governance overview
        let fallback_override =
            Path::new(r"C:\Users\Alice\AppData\Local\DiskPulse\.DiskPulseQuarantine");
        let overview_fallback = state
            .get_governance_overview_with(
                Some("C:"),
                &volumes,
                &env_redir,
                None,
                Some(fallback_override),
            )
            .unwrap();
        assert_eq!(
            overview_fallback.same_drive_staging_root,
            r"C:\Users\Alice\AppData\Local\DiskPulse\.DiskPulseQuarantine"
        );

        // Non-system volume D: must report `D:\.DiskPulseQuarantine` (matching QuarantineManager),
        // never `D:\ProgramData\DiskPulse\Quarantine`.
        let overview_d = state
            .get_governance_overview_with(
                Some("D:"),
                &volumes,
                &env_redir,
                None,
                Some(fallback_override),
            )
            .unwrap();
        assert_eq!(
            overview_d.same_drive_staging_root,
            r"D:\.DiskPulseQuarantine"
        );

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn env_redirect_installed_detection_all_four_signals_and_sorting_priority() {
        use core_actions::EnvRegistryValue;
        use core_rules::{UninstallEntry, UninstallSource};

        let sandbox = make_temp_sandbox("env_installed");
        let state = test_state(&sandbox);
        let guard = PathGuard::from_user_context(state.user_context());
        let reg_store = MockEnvRegistryStore::new();
        // Signal 1a: `OLLAMA_MODELS` redirected to non-system D: -> installed + Redirected
        reg_store.seed("OLLAMA_MODELS", EnvRegistryValue::sz(r"D:\AIModels\Ollama"));
        // Signal 1b: `PIP_CACHE_DIR` set to system drive C: -> installed + CustomSystemDrive
        reg_store.seed("PIP_CACHE_DIR", EnvRegistryValue::sz(r"C:\CustomPipCache"));

        let broadcaster = MockEnvBroadcaster::new();
        let rm = MockLockInspector::unlocked();
        let probe = MockVolumeProbe::dual_drive(100 * 1024 * 1024 * 1024, 500 * 1024 * 1024 * 1024);
        let env_redir = EnvRedirector::new(guard, reg_store, broadcaster, rm, probe);
        let volumes = sample_volumes();

        // Signal 2: `HF_HOME` local default cache directory exists -> installed + DefaultSystemDrive
        let hf_default = PathBuf::from(&state.user_context().user_profile)
            .join(".cache")
            .join("huggingface");
        fs::create_dir_all(&hf_default).unwrap();

        // Signal 3: `UV_CACHE_DIR` CLI executable `uv.exe` found in PATH dir -> installed + DefaultSystemDrive
        let fake_bin = sandbox.join("fake_path_bin");
        fs::create_dir_all(&fake_bin).unwrap();
        fs::write(fake_bin.join("uv.exe"), b"").unwrap();

        // Signal 4: Inventory includes Android Studio (triggers ANDROID_HOME & ANDROID_AVD_HOME)
        // plus "Movie Maker" and "Apache Subversion" (must NOT falsely trigger `uv` via substring!).
        let inventory = InstalledSoftwareInventory::from_entries(
            vec![
                UninstallEntry {
                    registry_key: "AndroidStudio".to_string(),
                    source: UninstallSource::Hklm64,
                    display_name: Some("Android Studio".to_string()),
                    publisher: Some("Google LLC".to_string()),
                    install_location: Some(r"C:\Program Files\Android\Android Studio".to_string()),
                    uninstall_string: None,
                    display_icon: None,
                    is_system_component: false,
                },
                UninstallEntry {
                    registry_key: "MovieMaker".to_string(),
                    source: UninstallSource::Hklm64,
                    display_name: Some("Movie Maker".to_string()),
                    publisher: Some("Example".to_string()),
                    install_location: None,
                    uninstall_string: None,
                    display_icon: None,
                    is_system_component: false,
                },
                UninstallEntry {
                    registry_key: "Subversion".to_string(),
                    source: UninstallSource::Hklm64,
                    display_name: Some("Apache Subversion".to_string()),
                    publisher: Some("Apache".to_string()),
                    install_location: None,
                    uninstall_string: None,
                    display_icon: None,
                    is_system_component: false,
                },
            ],
            vec![],
        );

        let listed = state
            .list_env_redirects_with_probe(
                Some("D:"),
                &volumes,
                &env_redir,
                std::slice::from_ref(&fake_bin),
                &inventory,
            )
            .unwrap();

        let find = |var: &str| {
            listed
                .items
                .iter()
                .position(|it| it.env_var == var)
                .map(|idx| (idx, &listed.items[idx]))
                .unwrap_or_else(|| panic!("missing env_var {var}"))
        };

        // Verify all 4 detection signals
        let (ollama_idx, ollama) = find("OLLAMA_MODELS");
        assert!(ollama.is_tool_installed);
        assert_eq!(ollama.status, EnvRedirectStatusDto::Redirected);
        assert_eq!(
            ollama.installed_signal.as_deref(),
            Some("已配置用户环境变量")
        );

        let (pip_idx, pip) = find("PIP_CACHE_DIR");
        assert!(pip.is_tool_installed);
        assert_eq!(pip.status, EnvRedirectStatusDto::CustomSystemDrive);
        assert_eq!(pip.installed_signal.as_deref(), Some("已配置用户环境变量"));

        let (hf_idx, hf) = find("HF_HOME");
        assert!(hf.is_tool_installed);
        assert!(hf.default_source_exists);
        assert_eq!(hf.status, EnvRedirectStatusDto::DefaultSystemDrive);
        assert_eq!(
            hf.installed_signal.as_deref(),
            Some("检测到本地默认数据目录")
        );

        let (uv_idx, uv) = find("UV_CACHE_DIR");
        assert!(uv.is_tool_installed);
        assert_eq!(uv.installed_signal.as_deref(), Some("检测到命令 uv.exe"));

        let (android_idx, android) = find("ANDROID_HOME");
        assert!(android.is_tool_installed);
        assert_eq!(
            android.installed_signal.as_deref(),
            Some("已安装应用：Android Studio")
        );

        // Uninstalled tool (`PUB_CACHE`) must be false and placed AFTER all installed items
        let (pub_idx, pub_cache) = find("PUB_CACHE");
        assert!(!pub_cache.is_tool_installed);
        assert!(pub_cache.installed_signal.is_none());

        // Sorting invariant (Spec 04 §5.4):
        // installed + unredirected (UV, HF, PIP CustomSystemDrive, ANDROID) < installed + Redirected (OLLAMA) < not installed (PUB_CACHE)
        assert!(uv_idx < ollama_idx);
        assert!(hf_idx < ollama_idx);
        assert!(pip_idx < ollama_idx);
        assert!(android_idx < ollama_idx);
        assert!(ollama_idx < pub_idx);

        // False-positive boundary check: without `uv.exe` on PATH, Movie Maker / Subversion must NOT trigger UV_CACHE_DIR
        let listed_no_path = state
            .list_env_redirects_with_probe(Some("D:"), &volumes, &env_redir, &[], &inventory)
            .unwrap();
        let uv_without_exe = listed_no_path
            .items
            .iter()
            .find(|it| it.env_var == "UV_CACHE_DIR")
            .unwrap();
        assert!(!uv_without_exe.is_tool_installed);
        assert!(uv_without_exe.installed_signal.is_none());

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e33_audit_logs_list_returns_exact_filtered_count_and_has_more_pagination() {
        let sandbox = make_temp_sandbox("e33_audit_page");
        let state = test_state(&sandbox);
        let mut store = AuditLogStore::open_in_data_dir(state.data_dir()).unwrap();
        for i in 0..5 {
            store
                .append(
                    &core_actions::NewAuditLog::success(
                        AuditActionType::EnvRedirect,
                        format!("UV_VAR_{i}=D:\\DevCache\\v{i}"),
                        "redirected",
                        0,
                    )
                    .with_created_at(10_000 + i),
                )
                .unwrap();
        }
        store
            .append(
                &core_actions::NewAuditLog::failure(
                    AuditActionType::GuardBlocked,
                    r"C:\Windows\System32",
                    "blocked",
                )
                .with_created_at(20_000),
            )
            .unwrap();
        drop(store);

        // Page 1 of filtered env_redirect (limit 2, offset 0)
        let page1 = state
            .list_audit_logs(
                Some("env_redirect"),
                Some(true),
                Some("UV_VAR_"),
                Some(2),
                Some(0),
            )
            .unwrap();
        assert_eq!(page1.total_count, 6);
        assert_eq!(page1.filtered_count, 5);
        assert_eq!(page1.items.len(), 2);
        assert!(page1.has_more);

        // Page 2 (limit 2, offset 2)
        let page2 = state
            .list_audit_logs(
                Some("env_redirect"),
                Some(true),
                Some("UV_VAR_"),
                Some(2),
                Some(2),
            )
            .unwrap();
        assert_eq!(page2.filtered_count, 5);
        assert_eq!(page2.items.len(), 2);
        assert!(page2.has_more);

        // Page 3 (limit 2, offset 4) -> final 1 item, has_more == false
        let page3 = state
            .list_audit_logs(
                Some("env_redirect"),
                Some(true),
                Some("UV_VAR_"),
                Some(2),
                Some(4),
            )
            .unwrap();
        assert_eq!(page3.filtered_count, 5);
        assert_eq!(page3.items.len(), 1);
        assert!(!page3.has_more);

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e33_apply_env_redirects_batch_isolates_failures_degrades_missing_source_and_broadcasts_once()
    {
        let sandbox = make_temp_sandbox("e33_env_batch");
        let state = test_state(&sandbox);
        let guard = PathGuard::from_user_context(state.user_context());
        let reg_store = MockEnvRegistryStore::new();
        let broadcaster = MockEnvBroadcaster::new();
        let rm = MockLockInspector::unlocked();
        let drive = extract_volume_prefix(&sandbox.display().to_string());
        let probe = MockVolumeProbe::new(vec![VolumeCandidate::fixed(
            &drive,
            200 * 1024 * 1024 * 1024,
        )]);
        let env_redir = EnvRedirector::new(guard, reg_store, broadcaster, rm, probe);

        // Existing source dir for UV_CACHE_DIR
        let uv_src = sandbox.join("uv_src");
        fs::create_dir_all(&uv_src).unwrap();
        fs::write(uv_src.join("pkg.whl"), vec![7u8; 4096]).unwrap();

        let uv_dst = sandbox.join("dst").join("uv");
        let hf_dst = sandbox.join("dst").join("hf");
        let missing_src = sandbox.join("does_not_exist_hf");

        let report = state
            .apply_env_redirects_batch_with(
                &[
                    BatchEnvRedirectItemInput {
                        env_var: "UV_CACHE_DIR".to_string(),
                        target_dir: uv_dst.display().to_string(),
                        source_dir: Some(uv_src.display().to_string()),
                    },
                    // Protected env var must fail without aborting remaining items
                    BatchEnvRedirectItemInput {
                        env_var: "PATH".to_string(),
                        target_dir: sandbox.join("dst").join("path").display().to_string(),
                        source_dir: None,
                    },
                    // Missing source under MoveToTarget must gracefully degrade to RedirectOnly
                    BatchEnvRedirectItemInput {
                        env_var: "HF_HOME".to_string(),
                        target_dir: hf_dst.display().to_string(),
                        source_dir: Some(missing_src.display().to_string()),
                    },
                ],
                EnvMigrationMode::MoveToTarget,
                &env_redir,
            )
            .unwrap();

        assert_eq!(report.succeeded_count, 2);
        assert_eq!(report.failed_count, 1);
        assert!(report.broadcast_delivered);
        assert_eq!(
            env_redir.broadcaster().broadcast_count(),
            1,
            "batch env redirect must send WM_SETTINGCHANGE exactly once"
        );

        let uv_res = report
            .results
            .iter()
            .find(|r| r.env_var == "UV_CACHE_DIR")
            .unwrap();
        assert!(uv_res.success);
        assert_eq!(
            uv_res.effective_migration_mode,
            EnvMigrationMode::MoveToTarget
        );
        assert_eq!(uv_res.migrated_files, 1);
        assert!(uv_res.source_removed);
        assert!(uv_dst.join("pkg.whl").exists());

        let path_res = report.results.iter().find(|r| r.env_var == "PATH").unwrap();
        assert!(!path_res.success);
        assert_eq!(path_res.error_code.as_deref(), Some("protected_env_var"));

        let hf_res = report
            .results
            .iter()
            .find(|r| r.env_var == "HF_HOME")
            .unwrap();
        assert!(hf_res.success);
        assert_eq!(
            hf_res.effective_migration_mode,
            EnvMigrationMode::RedirectOnly
        );
        assert!(hf_dst.exists());

        // Each item (2 succeeded + 1 failed) wrote its own audit log entry
        let logs = state
            .list_audit_logs(Some("env_redirect"), None, None, Some(20), Some(0))
            .unwrap();
        assert_eq!(logs.filtered_count, 3);

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e33_quarantine_batch_restore_and_purge_selected_enforce_confirmation_and_isolate_failures() {
        let sandbox = make_temp_sandbox("e33_q_batch");
        let state = test_state(&sandbox);
        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();
        let src_drive = extract_volume_prefix(&sandbox.display().to_string());
        let same_q_root = sandbox.join("q-same");
        fs::create_dir_all(&same_q_root).unwrap();
        let probe = MockVolumeProbe::new(vec![VolumeCandidate::fixed(
            &src_drive,
            100 * 1024 * 1024 * 1024,
        )
        .with_root_override(&same_q_root)]);

        let mgr = QuarantineManager::new(
            &guard,
            &rm,
            &probe,
            QuarantineConfig {
                mode_policy: QuarantineModePolicy::ForceSameDrive,
                same_drive_root_override: Some(same_q_root.clone()),
                ..QuarantineConfig::default()
            },
        );

        let d1 = sandbox.join("cache_1");
        let d2 = sandbox.join("cache_2");
        let d3 = sandbox.join("cache_3");
        for (d, sz) in [(&d1, 2048usize), (&d2, 4096usize), (&d3, 8192usize)] {
            fs::create_dir_all(d).unwrap();
            fs::write(d.join("data.bin"), vec![3u8; sz]).unwrap();
        }

        let mut q_store = QuarantineStore::open_in_data_dir(state.data_dir()).unwrap();
        let m1 = mgr
            .quarantine(&mut q_store, &d1, &QuarantineMoveOptions::default())
            .unwrap();
        let m2 = mgr
            .quarantine(&mut q_store, &d2, &QuarantineMoveOptions::default())
            .unwrap();
        let m3 = mgr
            .quarantine(&mut q_store, &d3, &QuarantineMoveOptions::default())
            .unwrap();
        drop(q_store);

        // Create collision at d2 so batch restore fails d2 while succeeding d1
        fs::create_dir_all(&d2).unwrap();
        let restore_rep = state
            .restore_quarantine_batch_with(
                &[m1.item.id.clone(), m2.item.id.clone(), m1.item.id.clone()],
                &mgr,
                &QuarantineRestoreOptions::default(),
            )
            .unwrap();
        assert_eq!(restore_rep.restored.len(), 1);
        assert_eq!(restore_rep.restored[0].item.id, m1.item.id);
        assert!(d1.join("data.bin").exists());
        assert_eq!(restore_rep.failed.len(), 1);
        assert_eq!(restore_rep.failed[0].id, m2.item.id);

        // Unconfirmed selected purge MUST fail with purge_confirmation_required
        let unconfirmed = state
            .purge_quarantine_selected_with(
                std::slice::from_ref(&m3.item.id),
                false,
                None,
                &mgr,
                &QuarantinePurgeOptions::default(),
            )
            .unwrap_err();
        assert_eq!(unconfirmed.code, "purge_confirmation_required");
        assert!(Path::new(&m3.item.staged_path).exists());

        // Confirmed selected purge removes m3 and reports m1 (already restored) in failed without aborting
        let purge_rep = state
            .purge_quarantine_selected_with(
                &[m3.item.id.clone(), m1.item.id.clone()],
                true,
                Some("user_test"),
                &mgr,
                &QuarantinePurgeOptions::default(),
            )
            .unwrap();
        assert_eq!(purge_rep.mode, QuarantineBatchPurgeMode::Selected);
        assert_eq!(purge_rep.purged.len(), 1);
        assert_eq!(purge_rep.purged[0].item.id, m3.item.id);
        assert_eq!(
            purge_rep.total_source_volume_reclaimed_bytes,
            m3.staged_pending_bytes
        );
        assert_eq!(purge_rep.failed.len(), 1);
        assert_eq!(purge_rep.failed[0].id, m1.item.id);
        assert!(!Path::new(&m3.item.staged_path).exists());

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn list_env_redirects_surfaces_config_conflicts_and_adapter_metadata_e53b() {
        use core_actions::{ConfigConflictKind, ConfigRelocateAvailability};

        let sandbox = make_temp_sandbox("gov-cfg-conflict");
        let state = test_state(&sandbox);
        let profile = PathBuf::from(&state.user_context().user_profile);
        fs::create_dir_all(&profile).unwrap();

        // Seed `.npmrc` conflicting with `NPM_CONFIG_CACHE` in HKCU\Environment.
        fs::write(
            profile.join(".npmrc"),
            "cache=C:\\LegacyNpmCache\nregistry=https://registry.npmjs.org/\n",
        )
        .unwrap();

        let reg = MockEnvRegistryStore::default();
        reg.set_value(
            "NPM_CONFIG_CACHE",
            &EnvRegistryValue::expand_sz(r"D:\DevCache\npm-cache"),
        )
        .unwrap();
        let guard = PathGuard::from_user_context(state.user_context());
        let env_redir = EnvRedirector::new(
            guard,
            reg,
            MockEnvBroadcaster::default(),
            MockLockInspector::unlocked(),
            MockVolumeProbe::new(Vec::new()),
        );

        let list = state
            .list_env_redirects_with_probe(
                Some("D:"),
                &sample_volumes(),
                &env_redir,
                &[],
                &InstalledSoftwareInventory::default(),
            )
            .expect("list_env_redirects_with_probe");

        let npm_row = list
            .items
            .iter()
            .find(|it| it.env_var.eq_ignore_ascii_case("NPM_CONFIG_CACHE"))
            .expect("NPM_CONFIG_CACHE row");
        assert_eq!(npm_row.config_adapter_id.as_deref(), Some("cfg:npm"));
        assert_eq!(
            npm_row.config_availability,
            Some(ConfigRelocateAvailability::Ready)
        );
        assert!(npm_row
            .config_conflicts
            .iter()
            .any(|c| c.kind == ConfigConflictKind::ConfigOverridesEnv));
        assert!(list.conflict_count >= 1);

        let _ = fs::remove_dir_all(&sandbox);
    }
}
