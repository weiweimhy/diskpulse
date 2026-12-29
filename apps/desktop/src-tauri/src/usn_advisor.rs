//! Normal-privilege UI-side USN growth event governance advisor, cooldown/mute state machine,
//! escalation override, and self-mutation anti-feedback-loop engine (`E6.4a`, Spec 10 §6).
//!
//! Architecture & safety invariants:
//! - **UI-only semantic mapping**: `DiskPulseSvc.exe` remains a minimal read-only USN tracker
//!   (`< 30 MB` RAM, zero `core-rules` dependency). All contributor-to-recipe classification,
//!   cooldown persistence (`usn_advisory_cooldowns`), escalation checks, and self-suppression
//!   execute exclusively inside the normal-privilege desktop process (`diskpulse.exe`).
//! - **Read-only advisory output (NEVER auto-delete)**: USN surge directories are frequently
//!   active user downloads, model pulls, compilations, or video exports. Every advisory produced
//!   here has `read_only_advisory == true` and only guides the user into manual preflight/review
//!   (`ActionPlan` preview in Inspector Drawer, Explorer inspection, redacted AI audit, or
//!   read-only system guidance).
//! - **Deterministic priority routing (Spec 10 §6.1)**:
//!   1. Docker / WSL `.vhdx` or BuildKit cache -> `RecipeKind::DockerWslSlim`
//!   2. Active OneDrive sync root local hydration (incl. OneDrive KFM) -> `RecipeKind::OneDriveDehydrate`
//!   3. 🟢 `RiskLevel::Safe` built-in/user rule (or Safe structural fingerprint) -> `RecipeKind::SoftwareSafeCache`
//!   4. WeChat / QQ whitelisted cold media subtree -> `RecipeKind::ImColdMediaArchive` (while IM
//!      chat databases `Msg/`/`db_storage/`/`nt_db/` are hard-isolated to `ReadOnlyGuidance`)
//!   5. AI model / toolchain / package manager config-aware adapter -> `RecipeKind::ConfigAwareRelocate`
//!   6. Windows Known Folder (non-OneDrive-KFM, on system drive) -> `RecipeKind::KnownFolderRedirect`
//!   7. 🔴 System blacklist / forbidden rule / non-OneDrive cloud root / anti-cheat -> `ReadOnlyGuidance`
//!   8. 🟣 Unrecognized / unknown directory -> `InspectAndAiAudit` (`InspectInExplorer` + `RunRedactedAiAudit`)
//! - **Cooldown, Escalation & Self-Suppression (Spec 10 §6.2)**:
//!   - Default `24h` cooldown on `Applied` / `Dismissed`; `6h` / `24h` / `7d` snooze presets;
//!     permanent path/recipe mute (`Muted`, `cooldown_until_ms = i64::MAX`).
//!   - Escalation override breaks non-muted cooldown (`Snoozed`/`Applied`/`Dismissed`) once when
//!     contributor growth surges `>= +5 GiB` over `baseline_delta_bytes` OR volume free space drops
//!     `< 5 GiB` on a newer alert — **never** breaking `Muted`.
//!   - Active DiskPulse mutations (quarantine writes, Junction migrations, Known Folder copies,
//!     config relocations, IM cold archives, and restores/rollbacks) suppress matching target
//!     prefixes while active and for a `60s` post-completion grace window.

use std::collections::{HashMap, HashSet};

use core_actions::{
    compute_usn_advisory_cooldown_key, discover_onedrive_sync_roots, is_forbidden_im_dir_segment,
    is_forbidden_im_file_name, is_non_account_dir_name, matching_anti_cheat_segment,
    probe_known_folders, ConfigAdapterId, ImArchiveAppKind, KnownFolderId, PathGuard,
    UpsertUsnAdvisoryCooldown, UsnAdvisoryActionTaken, UsnAdvisoryCooldownRecord,
    UsnAdvisoryCooldownStore,
};
use core_protocol::{
    normalize_path_for_hash, normalize_volume, BackendKind, SurgeContributor, SurgeWindowKind,
    UsnSurgeAlert,
};
use core_rules::{
    CompiledRuleEngine, EnvContext, ProtectedBlacklist, ProtectedPathKind, RiskLevel, RuleAction,
    RuleCategory, RuleMatch, SoftwareAttribution, SoftwareAttributionIndex,
};
use serde::{Deserialize, Serialize};

use crate::actions::current_epoch_ms_desktop;
use crate::dto::{CommandError, RecipeKind};
use crate::state::{CachedVolumeScan, DesktopState};

/// Default cooldown window (`24h`) applied when a user applies or dismisses an advisory (Spec 10 §6.2).
pub const DEFAULT_USN_ADVISORY_COOLDOWN_MS: i64 = 24 * 60 * 60 * 1000;

/// Snooze preset duration: `6 hours`.
pub const USN_ADVISORY_SNOOZE_6H_MS: i64 = 6 * 60 * 60 * 1000;

/// Snooze preset duration: `24 hours`.
pub const USN_ADVISORY_SNOOZE_24H_MS: i64 = 24 * 60 * 60 * 1000;

/// Snooze preset duration: `7 days`.
pub const USN_ADVISORY_SNOOZE_7D_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// Additional net surge (`+5 GiB`) above `baseline_delta_bytes` that breaks a non-muted cooldown.
pub const USN_ADVISORY_ESCALATION_DELTA_BYTES: u64 = 5 * 1024 * 1024 * 1024;

/// Low volume free-space threshold (`< 5 GiB`) that breaks a non-muted cooldown on a newer alert.
pub const USN_ADVISORY_LOW_FREE_ESCALATION_BYTES: u64 = 5 * 1024 * 1024 * 1024;

/// Post-mutation self-suppression grace window (`60 seconds`, Spec 10 §6.2 item 3).
pub const USN_SELF_SUPPRESSION_GRACE_MS: i64 = 60_000;

/// Wildcard recipe key stored in `usn_advisory_cooldowns.suggested_recipe_kind` for path-wide
/// permanent mutes (suppresses all advisory types on that path and its descendants).
pub const USN_MUTE_ALL_RECIPES_KEY: &str = "*";

/// Cooldown recipe key used for `UsnAdvisoryActionKind::InspectDirectory`.
pub const COOLDOWN_KEY_INSPECT_DIRECTORY: &str = "inspect_directory";

/// Cooldown recipe key used for `UsnAdvisoryActionKind::ReadOnlyGuidance`.
pub const COOLDOWN_KEY_READ_ONLY_GUIDANCE: &str = "read_only_guidance";

/// Supported snooze presets exposed for USN governance advisories (Spec 10 §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsnAdvisorySnoozePreset {
    #[serde(rename = "6h", alias = "six_hours", alias = "hours_6")]
    Hours6,
    #[serde(rename = "24h", alias = "twenty_four_hours", alias = "hours_24")]
    Hours24,
    #[serde(rename = "7d", alias = "seven_days", alias = "days_7")]
    Days7,
}

impl UsnAdvisorySnoozePreset {
    pub const fn duration_ms(self) -> i64 {
        match self {
            Self::Hours6 => USN_ADVISORY_SNOOZE_6H_MS,
            Self::Hours24 => USN_ADVISORY_SNOOZE_24H_MS,
            Self::Days7 => USN_ADVISORY_SNOOZE_7D_MS,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hours6 => "6h",
            Self::Hours24 => "24h",
            Self::Days7 => "7d",
        }
    }
}

/// Top-level advisory disposition category (strictly read-only; never executes directly).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsnAdvisoryActionKind {
    /// Mapped to a deterministic V1.6–V1.7 `RecipeKind` for manual preflight in Inspector Drawer.
    Recipe,
    /// Unrecognized / unknown directory: inspect in Explorer or diagnose via `diskpulse-cli inspect`.
    #[serde(alias = "inspect_and_ai_audit")]
    InspectDirectory,
    /// Protected / system blacklist path: read-only operational guidance only.
    ReadOnlyGuidance,
}

/// Explicit UI follow-up action buttons allowed on a [`UsnGovernanceAdvisoryDto`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsnAdvisoryFollowUpAction {
    PreviewRecipe,
    InspectInExplorer,
    ReadOnlyGuidance,
}

/// Visual priority tier of a USN governance advisory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsnAdvisoryPriority {
    Normal,
    High,
}

/// Reason a non-muted cooldown was bypassed via high-risk escalation override (Spec 10 §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsnAdvisoryEscalationReason {
    DeltaSurgeExceeded,
    LowVolumeFreeSpace,
    DeltaAndLowFreeSpace,
}

/// Deterministic classifier source that matched a [`SurgeContributor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsnAdvisoryMatchSource {
    SafeRule,
    DockerWsl,
    OneDriveSyncRoot,
    KnownFolder,
    ConfigRelocateAdapter,
    ImColdMedia,
    SystemBlacklist,
    UnknownDirectory,
}

/// Deterministic read-only governance advisory derived from a USN surge contributor (Spec 10 §6.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsnGovernanceAdvisoryDto {
    pub advisory_id: String,
    pub cooldown_key: String,
    pub alert_id: String,
    pub volume: String,
    pub window_kind: SurgeWindowKind,
    pub detected_at_ms: i64,
    pub volume_free_bytes: u64,
    pub contributor_path: String,
    pub matched_prefix: String,
    pub delta_bytes: u64,
    pub action_kind: UsnAdvisoryActionKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_recipe_kind: Option<RecipeKind>,
    pub cooldown_recipe_key: String,
    pub follow_up_actions: Vec<UsnAdvisoryFollowUpAction>,
    pub match_source: UsnAdvisoryMatchSource,
    pub priority: UsnAdvisoryPriority,
    pub is_escalated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalation_reason: Option<UsnAdvisoryEscalationReason>,
    pub title: String,
    pub summary: String,
    pub safety_note: String,
    /// Hard-enforced architectural invariant: ALWAYS `true` (USN surges never auto-delete).
    pub read_only_advisory: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_category: Option<RuleCategory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_adapter_id: Option<ConfigAdapterId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_folder_id: Option<KnownFolderId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub im_app_kind: Option<ImArchiveAppKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub onedrive_sync_root: Option<String>,
}

/// Transparent diagnostic counters for suppressed and escalated contributors.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsnAdvisorySuppressionCountsDto {
    pub suppressed_by_self_mutation: usize,
    pub suppressed_by_cooldown: usize,
    pub suppressed_by_mute: usize,
    pub escalated_over_cooldown: usize,
    pub skipped_non_positive_delta: usize,
}

/// Aggregated evaluation report returned by the USN governance advisor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsnAdvisoryEvaluationReportDto {
    pub evaluated_at_ms: i64,
    pub advisories: Vec<UsnGovernanceAdvisoryDto>,
    pub suppression_counts: UsnAdvisorySuppressionCountsDto,
    pub active_cooldown_count: usize,
    pub muted_path_count: usize,
    /// Alert IDs whose positive contributors were 100% suppressed by self-mutation, active
    /// cooldown, or permanent mute (used internally by `inspect_sentinel_surge_and_notify` to
    /// prevent noisy toasts for suppressed alerts without leaking extra wire fields).
    #[serde(skip)]
    pub suppressed_alert_ids: HashSet<String>,
}

/// Jump target descriptor telling the desktop UI where to navigate when the user acts on a
/// USN surge notification summary (strictly read-only navigation/preflight; never auto-deletes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsnAdvisoryJumpTargetKind {
    /// Open Inspector Drawer preflight for a deterministic `RecipeKind`.
    InspectorRecipePreflight,
    /// Open Explorer focused on the surge directory (with optional redacted AI audit).
    ExplorerDirectoryInspect,
    /// Open Home/Explorer read-only operational guidance (system blacklist / protected path).
    ReadOnlyGuidance,
}

/// Concise human-readable recommended action label used in upgraded USN surge notifications.
pub fn advisory_action_label(
    action_kind: UsnAdvisoryActionKind,
    suggested_recipe_kind: Option<RecipeKind>,
) -> &'static str {
    match action_kind {
        UsnAdvisoryActionKind::Recipe => match suggested_recipe_kind {
            Some(RecipeKind::SoftwareSafeCache) => "预检安全缓存清理",
            Some(RecipeKind::DockerWslSlim) => "预检 Docker/WSL 瘦身",
            Some(RecipeKind::OneDriveDehydrate) => "预检 OneDrive 官方脱水",
            Some(RecipeKind::KnownFolderRedirect) => "预检已知文件夹迁移",
            Some(RecipeKind::ConfigAwareRelocate) => "预检配置感知源头改道",
            Some(RecipeKind::ImColdMediaArchive) => "预检微信/QQ 冷媒体归档",
            _ => "在抽屉中预检治理计划",
        },
        UsnAdvisoryActionKind::InspectDirectory => "在空间探索查看或用 CLI 诊断",
        UsnAdvisoryActionKind::ReadOnlyGuidance => "查看系统只读治理指引",
    }
}

/// Maps an advisory's disposition kind to its read-only UI jump target.
pub const fn advisory_jump_target(action_kind: UsnAdvisoryActionKind) -> UsnAdvisoryJumpTargetKind {
    match action_kind {
        UsnAdvisoryActionKind::Recipe => UsnAdvisoryJumpTargetKind::InspectorRecipePreflight,
        UsnAdvisoryActionKind::InspectDirectory => {
            UsnAdvisoryJumpTargetKind::ExplorerDirectoryInspect
        }
        UsnAdvisoryActionKind::ReadOnlyGuidance => UsnAdvisoryJumpTargetKind::ReadOnlyGuidance,
    }
}

/// Compact jumpable governance advisory summary attached to
/// [`crate::state::SentinelSurgeCheckOutcome::AlertsPresent`] and rendered into upgraded USN surge
/// desktop notifications (`E6.4b`, Spec 10 §6.1–§6.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurgeAdvisoryNotificationSummaryDto {
    pub advisory_id: String,
    pub cooldown_key: String,
    pub alert_id: String,
    pub volume: String,
    pub contributor_path: String,
    pub matched_prefix: String,
    pub delta_bytes: u64,
    pub action_kind: UsnAdvisoryActionKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_recipe_kind: Option<RecipeKind>,
    pub cooldown_recipe_key: String,
    pub follow_up_actions: Vec<UsnAdvisoryFollowUpAction>,
    pub jump_target: UsnAdvisoryJumpTargetKind,
    pub priority: UsnAdvisoryPriority,
    pub is_escalated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalation_reason: Option<UsnAdvisoryEscalationReason>,
    pub action_label: String,
    pub title: String,
    pub summary: String,
    /// Hard-enforced architectural invariant: ALWAYS `true` (USN surges never auto-delete).
    pub read_only_advisory: bool,
}

impl From<&UsnGovernanceAdvisoryDto> for SurgeAdvisoryNotificationSummaryDto {
    fn from(adv: &UsnGovernanceAdvisoryDto) -> Self {
        Self {
            advisory_id: adv.advisory_id.clone(),
            cooldown_key: adv.cooldown_key.clone(),
            alert_id: adv.alert_id.clone(),
            volume: adv.volume.clone(),
            contributor_path: adv.contributor_path.clone(),
            matched_prefix: adv.matched_prefix.clone(),
            delta_bytes: adv.delta_bytes,
            action_kind: adv.action_kind,
            suggested_recipe_kind: adv.suggested_recipe_kind,
            cooldown_recipe_key: adv.cooldown_recipe_key.clone(),
            follow_up_actions: adv.follow_up_actions.clone(),
            jump_target: advisory_jump_target(adv.action_kind),
            priority: adv.priority,
            is_escalated: adv.is_escalated,
            escalation_reason: adv.escalation_reason,
            action_label: advisory_action_label(adv.action_kind, adv.suggested_recipe_kind)
                .to_string(),
            title: adv.title.clone(),
            summary: adv.summary.clone(),
            read_only_advisory: true,
        }
    }
}

fn default_include_cooldowns() -> bool {
    true
}

/// Request payload for `list_usn_governance_advisories` (`E6.4b`, Spec 10 §9.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListUsnGovernanceAdvisoriesRequest {
    /// Optional volume filter (e.g. `"C:"`). When omitted, evaluates all monitored volumes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    /// When `true` (default), returns persisted `muted_paths` and `active_cooldowns` alongside
    /// evaluated advisories so HomePage and SettingsPage share one consistent read path.
    #[serde(default = "default_include_cooldowns")]
    pub include_cooldowns: bool,
}

impl Default for ListUsnGovernanceAdvisoriesRequest {
    fn default() -> Self {
        Self {
            volume: None,
            include_cooldowns: true,
        }
    }
}

/// Response payload for `list_usn_governance_advisories` (`E6.4b`, Spec 10 §6 & §9.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsnGovernanceAdvisoryListDto {
    pub evaluated_at_ms: i64,
    pub sentinel_connected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry_error: Option<String>,
    pub active_alert_count: usize,
    pub advisories: Vec<UsnGovernanceAdvisoryDto>,
    pub suppression_counts: UsnAdvisorySuppressionCountsDto,
    pub active_cooldown_count: usize,
    pub muted_path_count: usize,
    #[serde(default)]
    pub muted_paths: Vec<UsnAdvisoryCooldownItemDto>,
    #[serde(default)]
    pub active_cooldowns: Vec<UsnAdvisoryCooldownItemDto>,
    /// Hard-enforced architectural invariant: ALWAYS `true` (USN surges never auto-delete).
    pub read_only_advisory_only: bool,
}

/// Request payload for `snooze_usn_advisory` (`E6.4b`, Spec 10 §6.2 & §9.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnoozeUsnAdvisoryRequest {
    pub volume: String,
    pub path_prefix: String,
    pub suggested_recipe_kind: String,
    /// Snooze duration preset (`"6h"`, `"24h"` default, or `"7d"`). Ignored when `action_taken` is
    /// `"applied"` or `"dismissed"` (both enforce the Spec 10 §6.2 `24h` cooldown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<UsnAdvisorySnoozePreset>,
    /// Optional cooldown disposition (`"snoozed"` default, `"applied"`, or `"dismissed"`).
    /// Passing `"muted"` here is rejected so permanent mutes always go through
    /// `mute_usn_advisory_path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_taken: Option<UsnAdvisoryActionTaken>,
    #[serde(default)]
    pub baseline_delta_bytes: u64,
}

/// Request payload for `mute_usn_advisory_path` (`E6.4b`, Spec 10 §6.2 & §9.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MuteUsnAdvisoryPathRequest {
    pub volume: String,
    pub path_prefix: String,
    /// Optional recipe key. When omitted or blank, permanently mutes all advisory types (`"*"`)
    /// for `path_prefix` and its descendants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_recipe_kind: Option<String>,
    #[serde(default)]
    pub baseline_delta_bytes: u64,
}

/// Request payload for `unmute_usn_advisory_path` (`E6.4b`, Spec 10 §6.2 & §9.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnmuteUsnAdvisoryPathRequest {
    /// Exact `cooldown_key` to remove (preferred when unmuting from SettingsPage list).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cooldown_key: Option<String>,
    /// Alternative lookup by `(volume, path_prefix, suggested_recipe_kind)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_recipe_kind: Option<String>,
}

/// Response payload for `unmute_usn_advisory_path` (`E6.4b`, Spec 10 §9.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnmuteUsnAdvisoryPathResponseDto {
    pub removed: bool,
    pub cooldown_key: String,
}

/// Serializable representation of a persisted `usn_advisory_cooldowns` entry for UI management.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsnAdvisoryCooldownItemDto {
    pub cooldown_key: String,
    pub volume: String,
    pub path_prefix: String,
    pub suggested_recipe_kind: String,
    pub action_taken: UsnAdvisoryActionTaken,
    pub cooldown_until_ms: i64,
    pub baseline_delta_bytes: u64,
    pub updated_at_ms: i64,
    pub is_muted: bool,
}

impl From<UsnAdvisoryCooldownRecord> for UsnAdvisoryCooldownItemDto {
    fn from(rec: UsnAdvisoryCooldownRecord) -> Self {
        let is_muted = rec.action_taken == UsnAdvisoryActionTaken::Muted;
        Self {
            cooldown_key: rec.cooldown_key,
            volume: rec.volume,
            path_prefix: rec.path_prefix,
            suggested_recipe_kind: rec.suggested_recipe_kind,
            action_taken: rec.action_taken,
            cooldown_until_ms: rec.cooldown_until_ms,
            baseline_delta_bytes: rec.baseline_delta_bytes,
            updated_at_ms: rec.updated_at_ms,
            is_muted,
        }
    }
}

/// Known Folder snapshot entry consumed by the USN advisor without repeating COM calls per alert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownFolderAdvisorEntry {
    pub folder_id: KnownFolderId,
    pub path: String,
    pub managed_by_onedrive: bool,
    pub can_redirect: bool,
    pub is_on_system_drive: bool,
}

/// Injectable environment snapshot used by [`evaluate_usn_alerts`] so production probes and
/// deterministic unit tests share the exact same mapping logic with zero host OS leakage.
#[derive(Debug, Clone, Default)]
pub struct UsnAdvisorEnvironment {
    pub user_profile: Option<String>,
    pub local_app_data: Option<String>,
    pub app_data: Option<String>,
    pub program_data: Option<String>,
    pub system_drive: String,
    pub onedrive_sync_roots: Vec<String>,
    pub known_folders: Vec<KnownFolderAdvisorEntry>,
    pub config_adapter_paths: Vec<(ConfigAdapterId, String)>,
    pub im_custom_roots: Vec<(ImArchiveAppKind, String)>,
}

impl UsnAdvisorEnvironment {
    /// Builds a deterministic [`UsnAdvisorEnvironment`] purely from an [`EnvContext`] (zero host
    /// registry/COM/CloudFilter I/O; ideal for unit tests and fallback when probes fail).
    pub fn from_env_context(env: &EnvContext) -> Self {
        let system_drive = env
            .get("SYSTEMDRIVE")
            .and_then(|v| normalize_volume(v).ok())
            .unwrap_or_else(|| "C:".to_string());
        let user_profile = env.get("USERPROFILE").map(clean_display_path);
        let local_app_data = env.get("LOCALAPPDATA").map(clean_display_path).or_else(|| {
            user_profile
                .as_deref()
                .map(|p| format!(r"{p}\AppData\Local"))
        });
        let app_data = env.get("APPDATA").map(clean_display_path).or_else(|| {
            user_profile
                .as_deref()
                .map(|p| format!(r"{p}\AppData\Roaming"))
        });
        let program_data = env
            .get("PROGRAMDATA")
            .map(clean_display_path)
            .or_else(|| Some(format!(r"{system_drive}\ProgramData")));

        let mut onedrive_sync_roots = Vec::new();
        for key in ["ONEDRIVE", "ONEDRIVECONSUMER", "ONEDRIVECOMMERCIAL"] {
            if let Some(val) = env.get(key) {
                push_unique_path(&mut onedrive_sync_roots, val);
            }
        }
        if let Some(ref profile) = user_profile {
            push_unique_path(&mut onedrive_sync_roots, &format!(r"{profile}\OneDrive"));
        }

        let mut known_folders = Vec::new();
        if let Some(ref profile) = user_profile {
            for (folder_id, sub) in [
                (KnownFolderId::Downloads, "Downloads"),
                (KnownFolderId::Documents, "Documents"),
                (KnownFolderId::Desktop, "Desktop"),
                (KnownFolderId::Pictures, "Pictures"),
                (KnownFolderId::Videos, "Videos"),
                (KnownFolderId::Music, "Music"),
            ] {
                let path = format!(r"{profile}\{sub}");
                let managed_by_onedrive = is_path_under_any(&path, &onedrive_sync_roots);
                let is_on_system_drive = path_is_on_volume(&path, &system_drive);
                known_folders.push(KnownFolderAdvisorEntry {
                    folder_id,
                    path,
                    managed_by_onedrive,
                    can_redirect: !managed_by_onedrive && is_on_system_drive,
                    is_on_system_drive,
                });
            }
        }

        let config_adapter_paths = collect_config_adapter_paths_from_env(
            env,
            user_profile.as_deref(),
            local_app_data.as_deref(),
            app_data.as_deref(),
        );

        Self {
            user_profile,
            local_app_data,
            app_data,
            program_data,
            system_drive,
            onedrive_sync_roots,
            known_folders,
            config_adapter_paths,
            im_custom_roots: Vec::new(),
        }
    }
}

/// Kind of DiskPulse-initiated disk mutation tracked by [`SelfMutationSuppressionTracker`]
/// (Spec 10 §6.2 item 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelfMutationKind {
    QuarantineWrite,
    QuarantineRestore,
    JunctionMigrate,
    JunctionRestore,
    KnownFolderRelocate,
    ConfigRelocate,
    ImColdArchive,
    ImArchiveRestore,
    RelocationRollback,
}

#[derive(Debug, Clone)]
struct ActiveMutationScope {
    #[allow(dead_code)]
    kind: SelfMutationKind,
    target_prefixes: Vec<String>,
    #[allow(dead_code)]
    started_at_ms: i64,
}

#[derive(Debug, Clone)]
struct RecentMutationGrace {
    #[allow(dead_code)]
    kind: SelfMutationKind,
    target_prefixes: Vec<String>,
    grace_until_ms: i64,
}

/// Tracks active DiskPulse disk mutations and their `60s` post-completion grace windows to prevent
/// USN feedback loops when DiskPulse itself writes to quarantine/target/restore destinations
/// (Spec 10 §6.2 item 3).
#[derive(Debug)]
pub struct SelfMutationSuppressionTracker {
    next_token: u64,
    grace_ms: i64,
    active: HashMap<u64, ActiveMutationScope>,
    recent_grace: Vec<RecentMutationGrace>,
}

impl Default for SelfMutationSuppressionTracker {
    fn default() -> Self {
        Self::new(USN_SELF_SUPPRESSION_GRACE_MS)
    }
}

impl SelfMutationSuppressionTracker {
    pub fn new(grace_ms: i64) -> Self {
        Self {
            next_token: 1,
            grace_ms: grace_ms.max(0),
            active: HashMap::new(),
            recent_grace: Vec::new(),
        }
    }

    /// Registers an active mutation touching `target_paths` at `started_at_ms`.
    pub fn begin_mutation<S: AsRef<str>>(
        &mut self,
        kind: SelfMutationKind,
        target_paths: &[S],
        started_at_ms: i64,
    ) -> u64 {
        let token = self.next_token;
        self.next_token = self.next_token.saturating_add(1).max(1);
        let prefixes = normalize_suppression_prefixes(target_paths);
        if !prefixes.is_empty() {
            self.active.insert(
                token,
                ActiveMutationScope {
                    kind,
                    target_prefixes: prefixes,
                    started_at_ms,
                },
            );
        }
        token
    }

    /// Marks an active mutation completed at `finished_at_ms`, moving its target prefixes into the
    /// post-completion grace window (`finished_at_ms + grace_ms`).
    pub fn finish_mutation(&mut self, token: u64, finished_at_ms: i64) {
        self.prune_expired(finished_at_ms);
        if let Some(scope) = self.active.remove(&token) {
            if self.grace_ms > 0 && !scope.target_prefixes.is_empty() {
                self.recent_grace.push(RecentMutationGrace {
                    kind: scope.kind,
                    target_prefixes: scope.target_prefixes,
                    grace_until_ms: finished_at_ms.saturating_add(self.grace_ms),
                });
            }
        }
    }

    /// Records an already-completed mutation target prefix directly into the grace window (used
    /// e.g. when the final staged destination path is only known after a move succeeds, or in tests).
    pub fn record_completed_mutation<S: AsRef<str>>(
        &mut self,
        kind: SelfMutationKind,
        target_paths: &[S],
        finished_at_ms: i64,
    ) {
        self.prune_expired(finished_at_ms);
        let prefixes = normalize_suppression_prefixes(target_paths);
        if self.grace_ms > 0 && !prefixes.is_empty() {
            self.recent_grace.push(RecentMutationGrace {
                kind,
                target_prefixes: prefixes,
                grace_until_ms: finished_at_ms.saturating_add(self.grace_ms),
            });
        }
    }

    /// Removes expired grace entries (`grace_until_ms <= now_ms`).
    pub fn prune_expired(&mut self, now_ms: i64) {
        self.recent_grace
            .retain(|entry| now_ms < entry.grace_until_ms);
    }

    /// Returns `true` if `contributor_path` matches any currently active DiskPulse mutation target
    /// or any target still within its `60s` post-completion grace window (`now_ms < grace_until_ms`).
    pub fn is_path_suppressed(&self, contributor_path: &str, now_ms: i64) -> bool {
        let Some(norm) = normalize_path_key(contributor_path) else {
            return false;
        };
        if self.active.values().any(|scope| {
            scope
                .target_prefixes
                .iter()
                .any(|p| is_same_or_descendant_norm(&norm, p))
        }) {
            return true;
        }
        self.recent_grace.iter().any(|entry| {
            now_ms < entry.grace_until_ms
                && entry
                    .target_prefixes
                    .iter()
                    .any(|p| is_same_or_descendant_norm(&norm, p))
        })
    }

    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    pub fn active_grace_count(&self, now_ms: i64) -> usize {
        self.recent_grace
            .iter()
            .filter(|entry| now_ms < entry.grace_until_ms)
            .count()
    }
}

/// RAII guard that keeps DiskPulse's target mutation prefixes suppressed while the operation runs
/// and automatically transitions them into the `60s` post-completion grace window on drop.
pub struct ActiveMutationSuppressionGuard<'a> {
    state: &'a DesktopState,
    token: u64,
    finished: bool,
}

impl<'a> ActiveMutationSuppressionGuard<'a> {
    /// Explicitly finishes the suppression scope at a deterministic timestamp (useful in unit tests).
    pub fn finish_at(mut self, finished_at_ms: i64) {
        if !self.finished {
            self.finished = true;
            if let Ok(mut tracker) = self.state.self_mutation_suppression().lock() {
                tracker.finish_mutation(self.token, finished_at_ms);
            }
        }
    }
}

impl Drop for ActiveMutationSuppressionGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.finished = true;
            let now_ms = current_epoch_ms_desktop();
            if let Ok(mut tracker) = self.state.self_mutation_suppression().lock() {
                tracker.finish_mutation(self.token, now_ms);
            }
        }
    }
}

/// Canonical cooldown recipe key string stored in `usn_advisory_cooldowns.suggested_recipe_kind`.
pub fn cooldown_recipe_key_for_recipe(recipe: RecipeKind) -> &'static str {
    match recipe {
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

/// Persists a `6h` / `24h` / `7d` snooze cooldown in `usn_advisory_cooldowns` at `now_ms`.
pub fn snooze_usn_advisory_at(
    store: &mut UsnAdvisoryCooldownStore,
    volume: &str,
    path_prefix: &str,
    suggested_recipe_kind: &str,
    preset: UsnAdvisorySnoozePreset,
    baseline_delta_bytes: u64,
    now_ms: i64,
) -> Result<UsnAdvisoryCooldownRecord, CommandError> {
    upsert_cooldown_at(
        store,
        volume,
        path_prefix,
        suggested_recipe_kind,
        UsnAdvisoryActionTaken::Snoozed,
        now_ms.saturating_add(preset.duration_ms()),
        baseline_delta_bytes,
        now_ms,
    )
}

/// Persists the default `24h` cooldown after a user applies or dismisses an advisory at `now_ms`.
pub fn record_usn_advisory_action_at(
    store: &mut UsnAdvisoryCooldownStore,
    volume: &str,
    path_prefix: &str,
    suggested_recipe_kind: &str,
    applied: bool,
    baseline_delta_bytes: u64,
    now_ms: i64,
) -> Result<UsnAdvisoryCooldownRecord, CommandError> {
    let action_taken = if applied {
        UsnAdvisoryActionTaken::Applied
    } else {
        UsnAdvisoryActionTaken::Dismissed
    };
    upsert_cooldown_at(
        store,
        volume,
        path_prefix,
        suggested_recipe_kind,
        action_taken,
        now_ms.saturating_add(DEFAULT_USN_ADVISORY_COOLDOWN_MS),
        baseline_delta_bytes,
        now_ms,
    )
}

/// Permanently mutes advisories on `(volume, path_prefix)` (either for a specific recipe key or
/// path-wide via `"*"` when `suggested_recipe_kind` is `None`). Muted rows store
/// `cooldown_until_ms = i64::MAX` and are NEVER overridden by `+5 GiB` or `< 5 GiB` escalation.
pub fn mute_usn_advisory_path_at(
    store: &mut UsnAdvisoryCooldownStore,
    volume: &str,
    path_prefix: &str,
    suggested_recipe_kind: Option<&str>,
    baseline_delta_bytes: u64,
    now_ms: i64,
) -> Result<UsnAdvisoryCooldownRecord, CommandError> {
    let recipe_key = suggested_recipe_kind
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(USN_MUTE_ALL_RECIPES_KEY);
    upsert_cooldown_at(
        store,
        volume,
        path_prefix,
        recipe_key,
        UsnAdvisoryActionTaken::Muted,
        i64::MAX,
        baseline_delta_bytes,
        now_ms,
    )
}

/// Removes a cooldown or permanent mute row by its exact `cooldown_key`.
pub fn unmute_usn_advisory_key(
    store: &mut UsnAdvisoryCooldownStore,
    cooldown_key: &str,
) -> Result<bool, CommandError> {
    let key = cooldown_key.trim();
    if key.is_empty() {
        return Err(CommandError::new(
            "invalid_request",
            "cooldown_key 不能为空",
        ));
    }
    store.remove(key).map_err(|err| {
        CommandError::with_detail(
            "storage_error",
            "移除 USN 建议冷却/静音记录失败",
            err.to_string(),
        )
    })
}

/// Removes a muted path by `(volume, path_prefix, suggested_recipe_kind)`.
pub fn unmute_usn_advisory_path(
    store: &mut UsnAdvisoryCooldownStore,
    volume: &str,
    path_prefix: &str,
    suggested_recipe_kind: Option<&str>,
) -> Result<bool, CommandError> {
    let recipe_key = suggested_recipe_kind
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(USN_MUTE_ALL_RECIPES_KEY);
    let canonical_vol = normalize_volume(volume)
        .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;
    let key = compute_usn_advisory_cooldown_key(&canonical_vol, path_prefix, recipe_key);
    unmute_usn_advisory_key(store, &key)
}

#[allow(clippy::too_many_arguments)]
fn upsert_cooldown_at(
    store: &mut UsnAdvisoryCooldownStore,
    volume: &str,
    path_prefix: &str,
    suggested_recipe_kind: &str,
    action_taken: UsnAdvisoryActionTaken,
    cooldown_until_ms: i64,
    baseline_delta_bytes: u64,
    now_ms: i64,
) -> Result<UsnAdvisoryCooldownRecord, CommandError> {
    let canonical_vol = normalize_volume(volume)
        .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;
    let clean_prefix = clean_display_path(path_prefix);
    if clean_prefix.is_empty() {
        return Err(CommandError::new("invalid_request", "path_prefix 不能为空"));
    }
    let bytes = clean_prefix.as_bytes();
    if bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && !path_is_on_volume(&clean_prefix, &canonical_vol)
    {
        return Err(CommandError::new(
            "invalid_request",
            format!(
                "path_prefix '{}' 与目标卷 '{}' 不一致",
                clean_prefix, canonical_vol
            ),
        ));
    }
    let clean_recipe = suggested_recipe_kind.trim();
    if clean_recipe.is_empty() {
        return Err(CommandError::new(
            "invalid_request",
            "suggested_recipe_kind 不能为空",
        ));
    }
    store
        .upsert_cooldown(&UpsertUsnAdvisoryCooldown {
            cooldown_key: None,
            volume: canonical_vol,
            path_prefix: clean_prefix,
            suggested_recipe_kind: clean_recipe.to_string(),
            action_taken,
            cooldown_until_ms,
            baseline_delta_bytes,
            updated_at_ms: Some(now_ms),
        })
        .map_err(|err| {
            CommandError::with_detail(
                "storage_error",
                "写入 USN 建议冷却/静音记录失败",
                err.to_string(),
            )
        })
}

/// Deterministically evaluates active [`UsnSurgeAlert`] entries into read-only governance
/// advisories with cooldown filtering, escalation overrides, and self-mutation suppression.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_usn_alerts(
    alerts: &[UsnSurgeAlert],
    rule_engine: &CompiledRuleEngine,
    software_index: Option<&SoftwareAttributionIndex>,
    cached_scans: Option<&HashMap<String, CachedVolumeScan>>,
    advisor_env: &UsnAdvisorEnvironment,
    cooldown_store: &UsnAdvisoryCooldownStore,
    suppression: &SelfMutationSuppressionTracker,
    now_ms: i64,
) -> Result<UsnAdvisoryEvaluationReportDto, CommandError> {
    let all_rows = cooldown_store.list_by_volume(None).map_err(|err| {
        CommandError::with_detail("storage_error", "读取 USN 建议冷却表失败", err.to_string())
    })?;

    let mut cooldown_by_key: HashMap<String, UsnAdvisoryCooldownRecord> =
        HashMap::with_capacity(all_rows.len());
    let mut muted_by_volume: HashMap<String, Vec<MutedPrefixRule>> = HashMap::new();
    let mut active_cooldown_count = 0usize;
    let mut muted_path_count = 0usize;

    for row in all_rows {
        if row.action_taken == UsnAdvisoryActionTaken::Muted {
            muted_path_count += 1;
            if let Some(norm_prefix) = normalize_path_key(&row.path_prefix) {
                muted_by_volume
                    .entry(row.volume.clone())
                    .or_default()
                    .push(MutedPrefixRule {
                        norm_prefix,
                        recipe_key: row.suggested_recipe_kind.trim().to_ascii_lowercase(),
                    });
            }
        } else if now_ms < row.cooldown_until_ms {
            active_cooldown_count += 1;
        }
        cooldown_by_key.insert(row.cooldown_key.clone(), row);
    }

    let mut suppression_counts = UsnAdvisorySuppressionCountsDto::default();
    let mut best_by_key: HashMap<String, UsnGovernanceAdvisoryDto> = HashMap::new();
    let mut suppressed_alert_ids: HashSet<String> = HashSet::new();

    for alert in alerts {
        if alert.acknowledged {
            continue;
        }
        let Ok(canonical_vol) = normalize_volume(&alert.volume) else {
            continue;
        };
        let cached_scan = cached_scans.and_then(|map| map.get(&canonical_vol));
        let mut had_positive_contributor = false;
        let mut had_unsuppressed_contributor = false;

        for contributor in &alert.top_contributors {
            if contributor.delta_bytes <= 0 {
                suppression_counts.skipped_non_positive_delta += 1;
                continue;
            }
            had_positive_contributor = true;
            let delta_bytes = contributor.delta_bytes as u64;

            // Self-suppression anti-feedback-loop check (Spec 10 §6.2 item 3)
            if suppression.is_path_suppressed(&contributor.path, now_ms) {
                suppression_counts.suppressed_by_self_mutation += 1;
                continue;
            }

            let classified = classify_surge_contributor(
                contributor,
                &canonical_vol,
                rule_engine,
                software_index,
                cached_scan,
                advisor_env,
            );

            // Also check if the resolved matched_prefix itself is suppressed by an active mutation
            if suppression.is_path_suppressed(&classified.matched_prefix, now_ms) {
                suppression_counts.suppressed_by_self_mutation += 1;
                continue;
            }

            let cooldown_key = compute_usn_advisory_cooldown_key(
                &canonical_vol,
                &classified.matched_prefix,
                &classified.cooldown_recipe_key,
            );

            // 1. Permanent mute check (exact key OR ancestor/path-wide mute) — NEVER overridden!
            let exact_record = cooldown_by_key.get(&cooldown_key);
            if exact_record.is_some_and(|r| r.action_taken == UsnAdvisoryActionTaken::Muted)
                || is_muted_by_prefix(
                    muted_by_volume.get(&canonical_vol).map(Vec::as_slice),
                    &contributor.path,
                    &classified.matched_prefix,
                    &classified.cooldown_recipe_key,
                )
            {
                suppression_counts.suppressed_by_mute += 1;
                continue;
            }

            // 2. Non-muted cooldown check + high-risk escalation override (Spec 10 §6.2 item 2)
            let mut is_escalated = false;
            let mut escalation_reason = None;
            if let Some(record) = exact_record {
                if now_ms < record.cooldown_until_ms {
                    match check_escalation_override(record, alert, delta_bytes, now_ms) {
                        Some(reason) => {
                            is_escalated = true;
                            escalation_reason = Some(reason);
                            suppression_counts.escalated_over_cooldown += 1;
                        }
                        None => {
                            suppression_counts.suppressed_by_cooldown += 1;
                            continue;
                        }
                    }
                }
            }

            let priority = if is_escalated {
                UsnAdvisoryPriority::High
            } else {
                UsnAdvisoryPriority::Normal
            };
            let advisory_id = format!(
                "{}:{}",
                alert.alert_id,
                &cooldown_key[..12.min(cooldown_key.len())]
            );

            let candidate = UsnGovernanceAdvisoryDto {
                advisory_id,
                cooldown_key: cooldown_key.clone(),
                alert_id: alert.alert_id.clone(),
                volume: canonical_vol.clone(),
                window_kind: alert.window_kind,
                detected_at_ms: alert.detected_at_ms,
                volume_free_bytes: alert.volume_free_bytes,
                contributor_path: clean_display_path(&contributor.path),
                matched_prefix: classified.matched_prefix,
                delta_bytes,
                action_kind: classified.action_kind,
                suggested_recipe_kind: classified.suggested_recipe_kind,
                cooldown_recipe_key: classified.cooldown_recipe_key,
                follow_up_actions: classified.follow_up_actions,
                match_source: classified.match_source,
                priority,
                is_escalated,
                escalation_reason,
                title: classified.title,
                summary: classified.summary,
                safety_note: classified.safety_note,
                read_only_advisory: true,
                rule_id: classified.rule_id,
                rule_name: classified.rule_name,
                rule_category: classified.rule_category,
                software_id: classified.software_id,
                software_name: classified.software_name,
                config_adapter_id: classified.config_adapter_id,
                known_folder_id: classified.known_folder_id,
                im_app_kind: classified.im_app_kind,
                onedrive_sync_root: classified.onedrive_sync_root,
            };

            had_unsuppressed_contributor = true;
            match best_by_key.get(&cooldown_key) {
                Some(existing) if !should_replace_advisory(existing, &candidate) => {}
                _ => {
                    best_by_key.insert(cooldown_key, candidate);
                }
            }
        }

        if had_positive_contributor && !had_unsuppressed_contributor {
            suppressed_alert_ids.insert(alert.alert_id.clone());
        }
    }

    let mut advisories: Vec<UsnGovernanceAdvisoryDto> = best_by_key.into_values().collect();
    advisories.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| b.delta_bytes.cmp(&a.delta_bytes))
            .then_with(|| b.detected_at_ms.cmp(&a.detected_at_ms))
            .then_with(|| a.cooldown_key.cmp(&b.cooldown_key))
    });

    Ok(UsnAdvisoryEvaluationReportDto {
        evaluated_at_ms: now_ms,
        advisories,
        suppression_counts,
        active_cooldown_count,
        muted_path_count,
        suppressed_alert_ids,
    })
}

fn should_replace_advisory(
    existing: &UsnGovernanceAdvisoryDto,
    candidate: &UsnGovernanceAdvisoryDto,
) -> bool {
    (
        candidate.priority,
        candidate.is_escalated,
        candidate.delta_bytes,
        candidate.detected_at_ms,
    ) > (
        existing.priority,
        existing.is_escalated,
        existing.delta_bytes,
        existing.detected_at_ms,
    )
}

fn check_escalation_override(
    record: &UsnAdvisoryCooldownRecord,
    alert: &UsnSurgeAlert,
    delta_bytes: u64,
    now_ms: i64,
) -> Option<UsnAdvisoryEscalationReason> {
    // Hard invariant: permanent mutes are NEVER overridden.
    if record.action_taken == UsnAdvisoryActionTaken::Muted {
        return None;
    }
    let delta_exceeded = delta_bytes.saturating_sub(record.baseline_delta_bytes)
        >= USN_ADVISORY_ESCALATION_DELTA_BYTES;
    let effective_event_ms = if alert.detected_at_ms > 0 {
        alert.detected_at_ms
    } else {
        now_ms
    };
    // Low free-space escalation applies to alerts newer than the user's last cooldown action so
    // snoozing/dismissing an already-escalated low-free alert does not immediately re-trigger on
    // the exact same alert ("允许突破一次冷却").
    let low_free_exceeded = alert.volume_free_bytes < USN_ADVISORY_LOW_FREE_ESCALATION_BYTES
        && effective_event_ms > record.updated_at_ms;

    match (delta_exceeded, low_free_exceeded) {
        (true, true) => Some(UsnAdvisoryEscalationReason::DeltaAndLowFreeSpace),
        (true, false) => Some(UsnAdvisoryEscalationReason::DeltaSurgeExceeded),
        (false, true) => Some(UsnAdvisoryEscalationReason::LowVolumeFreeSpace),
        (false, false) => None,
    }
}

#[derive(Debug, Clone)]
struct MutedPrefixRule {
    norm_prefix: String,
    recipe_key: String,
}

fn is_muted_by_prefix(
    rules: Option<&[MutedPrefixRule]>,
    contributor_path: &str,
    matched_prefix: &str,
    recipe_key: &str,
) -> bool {
    let Some(rules) = rules else {
        return false;
    };
    let contrib_norm = normalize_path_key(contributor_path);
    let prefix_norm = normalize_path_key(matched_prefix);
    let recipe_lower = recipe_key.trim().to_ascii_lowercase();

    rules.iter().any(|rule| {
        let recipe_matches =
            rule.recipe_key == USN_MUTE_ALL_RECIPES_KEY || rule.recipe_key == recipe_lower;
        if !recipe_matches {
            return false;
        }
        contrib_norm
            .as_deref()
            .is_some_and(|c| is_same_or_descendant_norm(c, &rule.norm_prefix))
            || prefix_norm
                .as_deref()
                .is_some_and(|p| is_same_or_descendant_norm(p, &rule.norm_prefix))
    })
}

struct ClassifiedContributor {
    matched_prefix: String,
    action_kind: UsnAdvisoryActionKind,
    suggested_recipe_kind: Option<RecipeKind>,
    cooldown_recipe_key: String,
    follow_up_actions: Vec<UsnAdvisoryFollowUpAction>,
    match_source: UsnAdvisoryMatchSource,
    title: String,
    summary: String,
    safety_note: String,
    rule_id: Option<String>,
    rule_name: Option<String>,
    rule_category: Option<RuleCategory>,
    software_id: Option<String>,
    software_name: Option<String>,
    config_adapter_id: Option<ConfigAdapterId>,
    known_folder_id: Option<KnownFolderId>,
    im_app_kind: Option<ImArchiveAppKind>,
    onedrive_sync_root: Option<String>,
}

/// Deterministic single-contributor classifier implementing the exact priority table in Spec 10 §6.1.
fn classify_surge_contributor(
    contributor: &SurgeContributor,
    canonical_vol: &str,
    rule_engine: &CompiledRuleEngine,
    software_index: Option<&SoftwareAttributionIndex>,
    cached_scan: Option<&CachedVolumeScan>,
    advisor_env: &UsnAdvisorEnvironment,
) -> ClassifiedContributor {
    let clean_path = clean_display_path(&contributor.path);
    let blacklist = rule_engine.blacklist();
    let attribution =
        resolve_software_attribution(&clean_path, rule_engine.env(), software_index, cached_scan);
    let (software_id, software_name) = match attribution {
        Some(attr) => (Some(attr.software_id), Some(attr.display_name)),
        None => (None, None),
    };

    let matched_rule = match_rule_or_ancestor(&clean_path, rule_engine);

    // 1. Docker / WSL `.vhdx` or BuildKit cache paths -> DockerWslSlim
    if let Some(docker_wsl_prefix) =
        detect_docker_wsl_prefix(&clean_path, matched_rule.as_ref(), advisor_env)
    {
        let (rule_id, rule_name, rule_category) = extract_rule_meta(matched_rule.as_ref());
        return ClassifiedContributor {
            matched_prefix: docker_wsl_prefix,
            action_kind: UsnAdvisoryActionKind::Recipe,
            suggested_recipe_kind: Some(RecipeKind::DockerWslSlim),
            cooldown_recipe_key: cooldown_recipe_key_for_recipe(RecipeKind::DockerWslSlim)
                .to_string(),
            follow_up_actions: vec![
                UsnAdvisoryFollowUpAction::PreviewRecipe,
                UsnAdvisoryFollowUpAction::InspectInExplorer,
            ],
            match_source: UsnAdvisoryMatchSource::DockerWsl,
            title: "Docker / WSL 虚拟盘或构建缓存显著增长".to_string(),
            summary: format!(
                "检测到 {clean_path} 出现大额写入，建议进入 Docker/WSL 深度瘦身预检（构建缓存清理与 .vhdx 压缩）。"
            ),
            safety_note: "仅打开预检抽屉；压缩 .vhdx 前将执行真实用户态探测与 WSL 停机确认门禁，绝不静默删改。".to_string(),
            rule_id,
            rule_name,
            rule_category,
            software_id,
            software_name,
            config_adapter_id: None,
            known_folder_id: None,
            im_app_kind: None,
            onedrive_sync_root: None,
        };
    }

    // 2. Active OneDrive sync root local hydration (MUST run before KnownFolderRedirect to enforce
    //    OneDrive KFM mutual-exclusion gate, and before SystemBlacklist ReadOnlyGuidance).
    if let Some(sync_root) =
        find_matching_onedrive_root(&clean_path, &advisor_env.onedrive_sync_roots)
    {
        return ClassifiedContributor {
            matched_prefix: sync_root.clone(),
            action_kind: UsnAdvisoryActionKind::Recipe,
            suggested_recipe_kind: Some(RecipeKind::OneDriveDehydrate),
            cooldown_recipe_key: cooldown_recipe_key_for_recipe(RecipeKind::OneDriveDehydrate)
                .to_string(),
            follow_up_actions: vec![
                UsnAdvisoryFollowUpAction::PreviewRecipe,
                UsnAdvisoryFollowUpAction::InspectInExplorer,
            ],
            match_source: UsnAdvisoryMatchSource::OneDriveSyncRoot,
            title: "OneDrive 同步目录本地水合体积暴涨".to_string(),
            summary: format!(
                "检测到 OneDrive 同步根 {sync_root} 内出现大量本地占用，建议使用 OneDrive 官方脱水释放本地空间。"
            ),
            safety_note: "严格执行 IN_SYNC 与 Cloud Filter 校验门禁，仅脱水已云端同步文件，严禁对 OneDrive 目录执行删除或建 Junction。".to_string(),
            rule_id: matched_rule.as_ref().map(|(r, _)| r.rule_id.clone()),
            rule_name: matched_rule.as_ref().map(|(r, _)| r.name.clone()),
            rule_category: matched_rule.as_ref().map(|(r, _)| r.category),
            software_id,
            software_name,
            config_adapter_id: None,
            known_folder_id: None,
            im_app_kind: None,
            onedrive_sync_root: Some(sync_root),
        };
    }

    // 3. 🟢 `RiskLevel::Safe` built-in/user rule (or cached tree Safe fingerprint) -> SoftwareSafeCache
    if let Some((ref rm, ref rule_prefix)) = matched_rule {
        if rm.risk_level == RiskLevel::Safe
            && blacklist.check_delete_forbidden(rule_prefix).is_none()
        {
            return ClassifiedContributor {
                matched_prefix: rule_prefix.clone(),
                action_kind: UsnAdvisoryActionKind::Recipe,
                suggested_recipe_kind: Some(RecipeKind::SoftwareSafeCache),
                cooldown_recipe_key: cooldown_recipe_key_for_recipe(RecipeKind::SoftwareSafeCache)
                    .to_string(),
                follow_up_actions: vec![
                    UsnAdvisoryFollowUpAction::PreviewRecipe,
                    UsnAdvisoryFollowUpAction::InspectInExplorer,
                ],
                match_source: UsnAdvisoryMatchSource::SafeRule,
                title: format!("可重建安全缓存增长 · {}", rm.name),
                summary: format!(
                    "命中安全规则「{}」（{}），建议打开处置抽屉预检隔离或清理。",
                    rm.name, rm.explain.summary
                ),
                safety_note:
                    "仅生成预检建议，仍严格执行 Dry-run 预检、硬黑名单与 Restart Manager 占用检测。"
                        .to_string(),
                rule_id: Some(rm.rule_id.clone()),
                rule_name: Some(rm.name.clone()),
                rule_category: Some(rm.category),
                software_id,
                software_name,
                config_adapter_id: None,
                known_folder_id: None,
                im_app_kind: None,
                onedrive_sync_root: None,
            };
        }
    }
    if let Some(safe_fp) = find_cached_safe_classification(&clean_path, cached_scan, blacklist) {
        return ClassifiedContributor {
            matched_prefix: safe_fp.path.clone(),
            action_kind: UsnAdvisoryActionKind::Recipe,
            suggested_recipe_kind: Some(RecipeKind::SoftwareSafeCache),
            cooldown_recipe_key: cooldown_recipe_key_for_recipe(RecipeKind::SoftwareSafeCache)
                .to_string(),
            follow_up_actions: vec![
                UsnAdvisoryFollowUpAction::PreviewRecipe,
                UsnAdvisoryFollowUpAction::InspectInExplorer,
            ],
            match_source: UsnAdvisoryMatchSource::SafeRule,
            title: format!("安全缓存目录增长 · {}", safe_fp.name),
            summary: format!(
                "检测到已识别安全缓存目录「{}」（{}），可在处置抽屉中预检可逆隔离。",
                safe_fp.name, safe_fp.explain.summary
            ),
            safety_note: "仅生成预检建议，仍严格执行 Dry-run 预检与 Restart Manager 占用检测。"
                .to_string(),
            rule_id: None,
            rule_name: Some(safe_fp.name),
            rule_category: Some(safe_fp.category),
            software_id,
            software_name,
            config_adapter_id: None,
            known_folder_id: None,
            im_app_kind: None,
            onedrive_sync_root: None,
        };
    }

    // 4. WeChat / QQ cold media whitelist (MUST run before KnownFolderRedirect because WeChat/QQ
    //    default roots live under `Documents\WeChat Files` / `Documents\Tencent Files`).
    if let Some(im_match) = detect_im_media_or_db_match(&clean_path, &advisor_env.im_custom_roots) {
        match im_match {
            ImPathClassification::WhitelistedMedia {
                app_kind,
                matched_prefix,
            } => {
                let app_label = im_app_display_name(app_kind);
                return ClassifiedContributor {
                    matched_prefix,
                    action_kind: UsnAdvisoryActionKind::Recipe,
                    suggested_recipe_kind: Some(RecipeKind::ImColdMediaArchive),
                    cooldown_recipe_key: cooldown_recipe_key_for_recipe(
                        RecipeKind::ImColdMediaArchive,
                    )
                    .to_string(),
                    follow_up_actions: vec![
                        UsnAdvisoryFollowUpAction::PreviewRecipe,
                        UsnAdvisoryFollowUpAction::InspectInExplorer,
                    ],
                    match_source: UsnAdvisoryMatchSource::ImColdMedia,
                    title: format!("{app_label} 媒体附件目录暴涨"),
                    summary: format!(
                        "检测到 {app_label} 媒体白名单目录 {clean_path} 持续增长，建议对历史冷视频/文件执行跨盘归档。"
                    ),
                    safety_note: "仅针对白名单媒体子树归档并生成 manifest.json 支持一键原位恢复，严禁触碰任何聊天数据库（.db）。".to_string(),
                    rule_id: matched_rule.as_ref().map(|(r, _)| r.rule_id.clone()),
                    rule_name: matched_rule.as_ref().map(|(r, _)| r.name.clone()),
                    rule_category: matched_rule
                        .as_ref()
                        .map(|(r, _)| r.category)
                        .or(Some(RuleCategory::Social)),
                    software_id,
                    software_name,
                    config_adapter_id: None,
                    known_folder_id: None,
                    im_app_kind: Some(app_kind),
                    onedrive_sync_root: None,
                };
            }
            ImPathClassification::ForbiddenDatabase {
                app_kind,
                matched_prefix,
            } => {
                let app_label = im_app_display_name(app_kind);
                return ClassifiedContributor {
                    matched_prefix,
                    action_kind: UsnAdvisoryActionKind::ReadOnlyGuidance,
                    suggested_recipe_kind: None,
                    cooldown_recipe_key: COOLDOWN_KEY_READ_ONLY_GUIDANCE.to_string(),
                    follow_up_actions: vec![
                        UsnAdvisoryFollowUpAction::ReadOnlyGuidance,
                        UsnAdvisoryFollowUpAction::InspectInExplorer,
                    ],
                    match_source: UsnAdvisoryMatchSource::SystemBlacklist,
                    title: format!("{app_label} 聊天数据库/配置目录增长（只读保护）"),
                    summary: format!(
                        "检测到 {app_label} 核心数据库或配置目录 {clean_path} 写入增长；如需释放空间，请在客户端内清理或在 DiskPulse 中仅归档旧媒体附件。"
                    ),
                    safety_note: "引擎硬禁止对聊天数据库（Msg/*.db、db_storage、nt_db）执行自动清理、归档或建 Junction。".to_string(),
                    rule_id: matched_rule.as_ref().map(|(r, _)| r.rule_id.clone()),
                    rule_name: matched_rule.as_ref().map(|(r, _)| r.name.clone()),
                    rule_category: Some(RuleCategory::Social),
                    software_id,
                    software_name,
                    config_adapter_id: None,
                    known_folder_id: None,
                    im_app_kind: Some(app_kind),
                    onedrive_sync_root: None,
                };
            }
        }
    }

    // 5. AI model / toolchain / package manager config-aware adapters -> ConfigAwareRelocate
    if let Some((adapter, matched_prefix)) = detect_config_adapter_match(
        &clean_path,
        matched_rule.as_ref(),
        &advisor_env.config_adapter_paths,
    ) {
        let (rule_id, rule_name, rule_category) = extract_rule_meta(matched_rule.as_ref());
        return ClassifiedContributor {
            matched_prefix,
            action_kind: UsnAdvisoryActionKind::Recipe,
            suggested_recipe_kind: Some(RecipeKind::ConfigAwareRelocate),
            cooldown_recipe_key: cooldown_recipe_key_for_recipe(RecipeKind::ConfigAwareRelocate)
                .to_string(),
            follow_up_actions: vec![
                UsnAdvisoryFollowUpAction::PreviewRecipe,
                UsnAdvisoryFollowUpAction::InspectInExplorer,
            ],
            match_source: UsnAdvisoryMatchSource::ConfigRelocateAdapter,
            title: format!("配置感知源头改道建议 · {}", adapter.display_name()),
            summary: format!(
                "检测到 {} 数据目录（{clean_path}）空间快速增长，建议通过配置感知迁移将其源头改道至非系统盘。",
                adapter.display_name()
            ),
            safety_note: "预检阶段将自动检测配置文件与环境变量优先级冲突，并在修改前备份 SHA-256 副本支持一键回滚。".to_string(),
            rule_id: rule_id.or_else(|| Some(adapter.rule_id().to_string())),
            rule_name: rule_name.or_else(|| Some(adapter.display_name().to_string())),
            rule_category,
            software_id,
            software_name,
            config_adapter_id: Some(adapter),
            known_folder_id: None,
            im_app_kind: None,
            onedrive_sync_root: None,
        };
    }

    // 6. Windows Known Folders (`Downloads`, `Documents`, etc., non-OneDrive-KFM) -> KnownFolderRedirect
    if let Some(kf) = find_matching_known_folder(&clean_path, &advisor_env.known_folders) {
        if kf.managed_by_onedrive || is_path_under_any(&kf.path, &advisor_env.onedrive_sync_roots) {
            return ClassifiedContributor {
                matched_prefix: kf.path.clone(),
                action_kind: UsnAdvisoryActionKind::Recipe,
                suggested_recipe_kind: Some(RecipeKind::OneDriveDehydrate),
                cooldown_recipe_key: cooldown_recipe_key_for_recipe(RecipeKind::OneDriveDehydrate)
                    .to_string(),
                follow_up_actions: vec![
                    UsnAdvisoryFollowUpAction::PreviewRecipe,
                    UsnAdvisoryFollowUpAction::InspectInExplorer,
                ],
                match_source: UsnAdvisoryMatchSource::OneDriveSyncRoot,
                title: format!("{} 由 OneDrive 备份托管 · 建议官方脱水", kf.folder_id.display_name()),
                summary: format!(
                    "检测到 OneDrive KFM 托管的 {} 体积增长；已阻断已知文件夹直接重定向，请使用 OneDrive 官方脱水释放本地空间。",
                    kf.folder_id.display_name()
                ),
                safety_note: "遵守 OneDrive KFM 互斥门禁，仅对 IN_SYNC 云端已同步文件执行官方脱水。".to_string(),
                rule_id: None,
                rule_name: None,
                rule_category: None,
                software_id,
                software_name,
                config_adapter_id: None,
                known_folder_id: Some(kf.folder_id),
                im_app_kind: None,
                onedrive_sync_root: find_matching_onedrive_root(
                    &kf.path,
                    &advisor_env.onedrive_sync_roots,
                )
                .or_else(|| Some(kf.path.clone())),
            };
        }
        if kf.can_redirect && kf.is_on_system_drive {
            return ClassifiedContributor {
                matched_prefix: kf.path.clone(),
                action_kind: UsnAdvisoryActionKind::Recipe,
                suggested_recipe_kind: Some(RecipeKind::KnownFolderRedirect),
                cooldown_recipe_key: cooldown_recipe_key_for_recipe(
                    RecipeKind::KnownFolderRedirect,
                )
                .to_string(),
                follow_up_actions: vec![
                    UsnAdvisoryFollowUpAction::PreviewRecipe,
                    UsnAdvisoryFollowUpAction::InspectInExplorer,
                ],
                match_source: UsnAdvisoryMatchSource::KnownFolder,
                title: format!("已知文件夹 {} 增长 · 建议原生迁移至数据盘", kf.folder_id.display_name()),
                summary: format!(
                    "检测到系统盘 {} 目录（{clean_path}）持续写入，可通过 Windows 原生 Known Folder 重定向迁移至其他固定盘。",
                    kf.folder_id.display_name()
                ),
                safety_note: "严格遵守 KFM 互斥门禁、先 SHA-256 流式复制校验再原子切换，支持在治理页一键回滚。".to_string(),
                rule_id: None,
                rule_name: None,
                rule_category: None,
                software_id,
                software_name,
                config_adapter_id: None,
                known_folder_id: Some(kf.folder_id),
                im_app_kind: None,
                onedrive_sync_root: None,
            };
        }
    }

    // 7. 🔴 System Blacklist / Forbidden Rules / Non-OneDrive Cloud Sync / Anti-Cheat -> ReadOnlyGuidance
    if let Some((prefix, title, summary, safety_note)) =
        detect_system_blacklist_guidance(&clean_path, matched_rule.as_ref(), blacklist)
    {
        let (rule_id, rule_name, rule_category) = extract_rule_meta(matched_rule.as_ref());
        return ClassifiedContributor {
            matched_prefix: prefix,
            action_kind: UsnAdvisoryActionKind::ReadOnlyGuidance,
            suggested_recipe_kind: None,
            cooldown_recipe_key: COOLDOWN_KEY_READ_ONLY_GUIDANCE.to_string(),
            follow_up_actions: vec![
                UsnAdvisoryFollowUpAction::ReadOnlyGuidance,
                UsnAdvisoryFollowUpAction::InspectInExplorer,
            ],
            match_source: UsnAdvisoryMatchSource::SystemBlacklist,
            title,
            summary,
            safety_note,
            rule_id,
            rule_name,
            rule_category,
            software_id,
            software_name,
            config_adapter_id: None,
            known_folder_id: None,
            im_app_kind: None,
            onedrive_sync_root: None,
        };
    }

    // 8. 🟣 Unrecognized / unknown (or other non-Safe non-Forbidden) directory -> InspectInExplorer
    let (rule_id, rule_name, rule_category) = extract_rule_meta(matched_rule.as_ref());
    let title = if let Some(ref name) = rule_name {
        format!("检测到目录空间增长 · {name}")
    } else if let Some(ref app) = software_name {
        format!("检测到未知目录增长（归属 {app}）")
    } else {
        format!("检测到未识别目录空间暴涨 · {canonical_vol}")
    };
    let summary = if let Some((ref rm, _)) = matched_rule {
        format!(
            "目录 {clean_path} 命中规则「{}」（{}），建议先在空间探索中定位具体大文件，或使用 `diskpulse-cli inspect` 配合外部 AI Agent 评估处置方案。",
            rm.name, rm.explain.summary
        )
    } else {
        format!(
            "目录 {clean_path} 出现异常大额写入且未命中安全缓存规则（可能是失控日志、转储文件或正在进行的下载/编译），建议先在空间探索查看或通过 `diskpulse-cli inspect` 进一步诊断。"
        )
    };

    ClassifiedContributor {
        matched_prefix: clean_path,
        action_kind: UsnAdvisoryActionKind::InspectDirectory,
        suggested_recipe_kind: None,
        cooldown_recipe_key: COOLDOWN_KEY_INSPECT_DIRECTORY.to_string(),
        follow_up_actions: vec![UsnAdvisoryFollowUpAction::InspectInExplorer],
        match_source: UsnAdvisoryMatchSource::UnknownDirectory,
        title,
        summary,
        safety_note: "严禁因暴涨事件直接自动清理未知目录；请先在空间探索核验目录结构或通过只读 CLI 诊断后再决策。".to_string(),
        rule_id,
        rule_name,
        rule_category,
        software_id,
        software_name,
        config_adapter_id: None,
        known_folder_id: None,
        im_app_kind: None,
        onedrive_sync_root: None,
    }
}

fn extract_rule_meta(
    matched: Option<&(RuleMatch, String)>,
) -> (Option<String>, Option<String>, Option<RuleCategory>) {
    match matched {
        Some((rm, _)) => (
            Some(rm.rule_id.clone()),
            Some(rm.name.clone()),
            Some(rm.category),
        ),
        None => (None, None, None),
    }
}

/// Walks `path` and its ancestors up to (but not including) the drive root to locate the most
/// specific compiled YAML rule matching the directory or its owning rule root.
fn match_rule_or_ancestor(
    path: &str,
    rule_engine: &CompiledRuleEngine,
) -> Option<(RuleMatch, String)> {
    let mut cur = clean_display_path(path);
    while !cur.is_empty() && !is_drive_root_str(&cur) {
        if let Some(rm) = rule_engine.match_path(&cur) {
            return Some((rm, cur));
        }
        match parent_dir_str(&cur) {
            Some(parent) if !is_drive_root_str(&parent) => cur = parent,
            _ => break,
        }
    }
    None
}

fn find_cached_safe_classification(
    path: &str,
    cached_scan: Option<&CachedVolumeScan>,
    blacklist: &ProtectedBlacklist,
) -> Option<core_rules::NodeClassification> {
    let scan = cached_scan?;
    let classification = scan.classification.as_ref()?;
    let mut cur = clean_display_path(path);
    while !cur.is_empty() && !is_drive_root_str(&cur) {
        let norm = normalize_path_for_hash(&cur);
        if let Some(&idx) = scan.class_by_norm_path.get(&norm) {
            if let Some(item) = classification.items.get(idx) {
                if item.risk_level == RiskLevel::Safe
                    && blacklist.check_delete_forbidden(&item.path).is_none()
                {
                    return Some(item.clone());
                }
                return None;
            }
        }
        match parent_dir_str(&cur) {
            Some(parent) if !is_drive_root_str(&parent) => cur = parent,
            _ => break,
        }
    }
    None
}

fn resolve_software_attribution(
    path: &str,
    env: &EnvContext,
    software_index: Option<&SoftwareAttributionIndex>,
    cached_scan: Option<&CachedVolumeScan>,
) -> Option<SoftwareAttribution> {
    let mut cur = clean_display_path(path);
    while !cur.is_empty() && !is_drive_root_str(&cur) {
        if let Some(scan) = cached_scan {
            if let Some(attr) = scan.software_index.match_directory_path(&cur, env) {
                return Some(attr);
            }
        }
        if let Some(attr) = software_index.and_then(|idx| idx.match_directory_path(&cur, env)) {
            return Some(attr);
        }
        match parent_dir_str(&cur) {
            Some(parent) if !is_drive_root_str(&parent) => cur = parent,
            _ => break,
        }
    }
    None
}

fn detect_docker_wsl_prefix(
    clean_path: &str,
    matched_rule: Option<&(RuleMatch, String)>,
    env: &UsnAdvisorEnvironment,
) -> Option<String> {
    if let Some((rm, rule_prefix)) = matched_rule {
        let is_docker_wsl_rule = matches!(
            rm.rule_id.as_str(),
            "dev-docker-vhdx" | "dev-wsl-vhdx" | "dev-podman-machine"
        ) || rm.actions.iter().any(|act| {
            matches!(
                act,
                RuleAction::Command { template_id, .. }
                    if matches!(
                        template_id.as_str(),
                        "compact_vhdx" | "docker_builder_prune" | "wsl_manage_move"
                    )
            )
        });
        if is_docker_wsl_rule {
            return Some(rule_prefix.clone());
        }
    }

    let norm = normalize_path_key(clean_path)?;
    let mut docker_wsl_roots: Vec<String> = Vec::new();
    if let Some(ref local) = env.local_app_data {
        docker_wsl_roots.push(format!(r"{local}\Docker\wsl"));
        docker_wsl_roots.push(format!(r"{local}\Docker"));
        docker_wsl_roots.push(format!(r"{local}\Lxss"));
        docker_wsl_roots.push(format!(r"{local}\wsl"));
    }
    if let Some(ref profile) = env.user_profile {
        docker_wsl_roots.push(format!(r"{profile}\.docker\buildx"));
        docker_wsl_roots.push(format!(r"{profile}\.docker\desktop"));
    }
    if let Some(ref progdata) = env.program_data {
        docker_wsl_roots.push(format!(r"{progdata}\DockerDesktop"));
        docker_wsl_roots.push(format!(r"{progdata}\Docker\windowsfilter"));
    }

    // Prefer the longest matching Docker/WSL root.
    let mut best: Option<String> = None;
    for root in docker_wsl_roots {
        if let Some(root_norm) = normalize_path_key(&root) {
            if is_same_or_descendant_norm(&norm, &root_norm)
                && best.as_ref().is_none_or(|b| root.len() > b.len())
            {
                best = Some(root);
            }
        }
    }
    if best.is_some() {
        return best;
    }

    // Detect WSL2 distro LocalState inside `%LOCALAPPDATA%\Packages\*` without false-matching
    // arbitrary Microsoft Store packages.
    if let Some(ref local) = env.local_app_data {
        if let Some(pkgs_norm) = normalize_path_key(&format!(r"{local}\Packages")) {
            if let Some(rest) = strip_prefix_segment_norm(&norm, &pkgs_norm) {
                let mut parts = rest.split('\\');
                if let (Some(pkg_name), Some(sub)) = (parts.next(), parts.next()) {
                    let is_wsl_pkg = pkg_name.contains("canonicalgrouplimited")
                        || pkg_name.contains("ubuntu")
                        || pkg_name.contains("debian")
                        || pkg_name.contains("kalilinux")
                        || pkg_name.contains("opensuse")
                        || pkg_name.contains("fedoraremix")
                        || pkg_name.contains("archlinux")
                        || pkg_name.contains("pengwin")
                        || pkg_name.contains("almalinux")
                        || pkg_name.contains("wsl");
                    if is_wsl_pkg && sub == "localstate" {
                        return Some(format!(r"{local}\Packages\{pkg_name}\LocalState"));
                    }
                }
            }
        }
    }

    // Direct `.vhdx` file contributor outside `C:\Windows`.
    let windows_prefix = format!(r"{}\windows", env.system_drive.to_ascii_lowercase());
    if norm.ends_with(".vhdx") && !is_same_or_descendant_norm(&norm, &windows_prefix) {
        return Some(clean_path.to_string());
    }

    None
}

fn find_matching_onedrive_root(clean_path: &str, roots: &[String]) -> Option<String> {
    let norm = normalize_path_key(clean_path)?;
    let mut best: Option<&String> = None;
    for root in roots {
        if let Some(root_norm) = normalize_path_key(root) {
            if is_same_or_descendant_norm(&norm, &root_norm)
                && best.is_none_or(|b| root.len() > b.len())
            {
                best = Some(root);
            }
        }
    }
    best.cloned()
}

enum ImPathClassification {
    WhitelistedMedia {
        app_kind: ImArchiveAppKind,
        matched_prefix: String,
    },
    ForbiddenDatabase {
        app_kind: ImArchiveAppKind,
        matched_prefix: String,
    },
}

fn detect_im_media_or_db_match(
    clean_path: &str,
    custom_roots: &[(ImArchiveAppKind, String)],
) -> Option<ImPathClassification> {
    // 1. Check explicitly configured / dynamically probed IM account roots first.
    let norm = normalize_path_key(clean_path)?;
    for (app_kind, account_root) in custom_roots {
        if let Some(root_norm) = normalize_path_key(account_root) {
            if is_same_or_descendant_norm(&norm, &root_norm) {
                let rel = strip_prefix_segment_norm(&norm, &root_norm).unwrap_or("");
                return classify_im_account_rel_path(*app_kind, account_root, rel);
            }
        }
    }

    // 2. Match canonical WeChat 3.x / WeChat 4.0 / QQ container layouts anywhere on local drives
    //    (covers both default `Documents\WeChat Files\...` and user-relocated `D:\WeChat Files\...`).
    let segments: Vec<&str> = clean_path.split('\\').collect();
    for (idx, seg) in segments.iter().enumerate() {
        let lower = seg.to_ascii_lowercase();
        let container_kind = match lower.as_str() {
            "wechat files" => Some(ImContainerKind::WechatV3),
            "xwechat_files" => Some(ImContainerKind::WechatV4),
            "tencent files" => Some(ImContainerKind::TencentQq),
            _ => None,
        };
        let Some(container_kind) = container_kind else {
            continue;
        };
        let Some(account_seg) = segments.get(idx + 1) else {
            continue;
        };
        let probe_kind = match container_kind {
            ImContainerKind::WechatV3 => ImArchiveAppKind::WechatV3,
            ImContainerKind::WechatV4 => ImArchiveAppKind::WechatV4,
            ImContainerKind::TencentQq => ImArchiveAppKind::Ntqq,
        };
        if is_non_account_dir_name(probe_kind, account_seg) {
            continue;
        }
        let account_root = segments[..=idx + 1].join("\\");
        let rel_segments = &segments[idx + 2..];
        let rel_lower = rel_segments
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join("\\");
        let resolved_kind = match container_kind {
            ImContainerKind::WechatV3 => ImArchiveAppKind::WechatV3,
            ImContainerKind::WechatV4 => ImArchiveAppKind::WechatV4,
            ImContainerKind::TencentQq => {
                if rel_segments
                    .first()
                    .is_some_and(|s| s.eq_ignore_ascii_case("nt_qq"))
                {
                    ImArchiveAppKind::Ntqq
                } else {
                    ImArchiveAppKind::QqLegacy
                }
            }
        };
        return classify_im_account_rel_path(resolved_kind, &account_root, &rel_lower);
    }

    None
}

#[derive(Debug, Clone, Copy)]
enum ImContainerKind {
    WechatV3,
    WechatV4,
    TencentQq,
}

fn classify_im_account_rel_path(
    app_kind: ImArchiveAppKind,
    account_root: &str,
    rel_lower: &str,
) -> Option<ImPathClassification> {
    if rel_lower.is_empty() {
        return None;
    }
    let rel_segs: Vec<&str> = rel_lower.split('\\').filter(|s| !s.is_empty()).collect();
    if rel_segs.is_empty() {
        return None;
    }

    // Hard DB / config exclusion: ANY forbidden segment or DB filename immediately isolates to ReadOnlyGuidance.
    for (depth, seg) in rel_segs.iter().enumerate() {
        if is_forbidden_im_dir_segment(app_kind, seg, depth) || is_forbidden_im_file_name(seg) {
            let prefix = format!(r"{account_root}\{}", rel_segs[..=depth].join("\\"));
            return Some(ImPathClassification::ForbiddenDatabase {
                app_kind,
                matched_prefix: prefix,
            });
        }
    }

    match app_kind {
        ImArchiveAppKind::WechatV3 => {
            if rel_segs.len() >= 2 && rel_segs[0] == "filestorage" {
                match rel_segs[1] {
                    "video" | "file" | "image" | "msgattach" => {
                        let prefix = format!(
                            r"{account_root}\FileStorage\{}",
                            canonical_im_sub(rel_segs[1])
                        );
                        return Some(ImPathClassification::WhitelistedMedia {
                            app_kind,
                            matched_prefix: prefix,
                        });
                    }
                    _ => {}
                }
            }
        }
        ImArchiveAppKind::WechatV4 => {
            if rel_segs.len() >= 2 && rel_segs[0] == "msg" {
                match rel_segs[1] {
                    "video" | "file" | "attach" => {
                        let prefix = format!(r"{account_root}\msg\{}", rel_segs[1]);
                        return Some(ImPathClassification::WhitelistedMedia {
                            app_kind,
                            matched_prefix: prefix,
                        });
                    }
                    _ => {}
                }
            }
        }
        ImArchiveAppKind::Ntqq => {
            if rel_segs.len() >= 3 && rel_segs[0] == "nt_qq" && rel_segs[1] == "nt_data" {
                match rel_segs[2] {
                    "video" | "file" | "pic" => {
                        let prefix = format!(
                            r"{account_root}\nt_qq\nt_data\{}",
                            canonical_im_sub(rel_segs[2])
                        );
                        return Some(ImPathClassification::WhitelistedMedia {
                            app_kind,
                            matched_prefix: prefix,
                        });
                    }
                    _ => {}
                }
            }
        }
        ImArchiveAppKind::QqLegacy => match rel_segs[0] {
            "filerecv" | "video" => {
                let prefix = format!(r"{account_root}\{}", canonical_im_sub(rel_segs[0]));
                return Some(ImPathClassification::WhitelistedMedia {
                    app_kind,
                    matched_prefix: prefix,
                });
            }
            _ => {}
        },
    }

    None
}

fn canonical_im_sub(lower: &str) -> &'static str {
    match lower {
        "video" => "Video",
        "file" => "File",
        "image" => "Image",
        "msgattach" => "MsgAttach",
        "pic" => "Pic",
        "filerecv" => "FileRecv",
        _ => "Media",
    }
}

fn im_app_display_name(app_kind: ImArchiveAppKind) -> &'static str {
    match app_kind {
        ImArchiveAppKind::WechatV3 => "微信 (3.x)",
        ImArchiveAppKind::WechatV4 => "微信 (4.0)",
        ImArchiveAppKind::Ntqq => "QQ (NTQQ)",
        ImArchiveAppKind::QqLegacy => "QQ (旧版)",
    }
}

fn detect_config_adapter_match(
    clean_path: &str,
    matched_rule: Option<&(RuleMatch, String)>,
    adapter_paths: &[(ConfigAdapterId, String)],
) -> Option<(ConfigAdapterId, String)> {
    // 1. Direct rule_id mapping (for non-Safe rules like `ai-ollama-models`, `dev-pnpm-store`, etc.).
    if let Some((rm, rule_prefix)) = matched_rule {
        if let Some(&adapter) = ConfigAdapterId::ALL
            .iter()
            .find(|a| a.rule_id() == rm.rule_id)
        {
            return Some((adapter, rule_prefix.clone()));
        }
    }

    // 2. Longest-prefix match against configured / default adapter paths (supports custom env vars
    //    such as `OLLAMA_MODELS=D:\Models` or `HF_HOME=...`).
    let norm = normalize_path_key(clean_path)?;
    let mut best: Option<(ConfigAdapterId, String)> = None;
    for (adapter, candidate_root) in adapter_paths {
        if let Some(root_norm) = normalize_path_key(candidate_root) {
            if is_same_or_descendant_norm(&norm, &root_norm)
                && best
                    .as_ref()
                    .is_none_or(|(_, existing)| candidate_root.len() > existing.len())
            {
                best = Some((*adapter, candidate_root.clone()));
            }
        }
    }
    best
}

fn find_matching_known_folder<'a>(
    clean_path: &str,
    folders: &'a [KnownFolderAdvisorEntry],
) -> Option<&'a KnownFolderAdvisorEntry> {
    let norm = normalize_path_key(clean_path)?;
    let mut best: Option<&KnownFolderAdvisorEntry> = None;
    for entry in folders {
        if let Some(entry_norm) = normalize_path_key(&entry.path) {
            if is_same_or_descendant_norm(&norm, &entry_norm)
                && best.is_none_or(|b| entry.path.len() > b.path.len())
            {
                best = Some(entry);
            }
        }
    }
    best
}

fn detect_system_blacklist_guidance(
    clean_path: &str,
    matched_rule: Option<&(RuleMatch, String)>,
    blacklist: &ProtectedBlacklist,
) -> Option<(String, String, String, String)> {
    let norm = normalize_path_key(clean_path)?;

    if let Some(ac_seg) = matching_anti_cheat_segment(clean_path) {
        return Some((
            clean_path.to_string(),
            format!("反作弊驱动受保护目录增长 · {ac_seg}"),
            format!(
                "目录 {clean_path} 属于反作弊内核保护路径，严禁删除、压缩或建 Junction；请在对应游戏启动器内维护。"
            ),
            "引擎硬禁止删除、WOF 压缩或创建 Junction。".to_string(),
        ));
    }

    // Check explicit Forbidden YAML rules first so tailored explanations are preserved.
    if let Some((rm, rule_prefix)) = matched_rule {
        if rm.risk_level == RiskLevel::Forbidden {
            let title = format!("系统受保护目录增长 · {}", rm.name);
            let summary = if rm.explain.impact.trim().is_empty() {
                format!(
                    "检测到受保护目录「{}」（{clean_path}）增长：{}",
                    rm.name, rm.explain.summary
                )
            } else {
                format!(
                    "检测到受保护目录「{}」（{clean_path}）增长：{}（{}）",
                    rm.name, rm.explain.summary, rm.explain.impact
                )
            };
            let safety_note = format!("严禁删除或创建 Junction；{}", rm.explain.impact);
            return Some((rule_prefix.clone(), title, summary, safety_note));
        }
    }

    // Non-Safe paths inside `C:\Windows` (e.g., `SoftwareDistribution\Download`, `DriverStore`,
    // `WinSxS`, `System32`) or `Windows.old` / `System Volume Information` / `$Recycle.Bin` /
    // `WindowsApps` / `LocalAppData\Packages` / non-OneDrive cloud sync roots.
    let delete_kind = blacklist
        .check_delete_forbidden(clean_path)
        .filter(|k| *k != ProtectedPathKind::StructuralRoot);
    let junction_windows_kind = blacklist.check_junction_forbidden(clean_path).filter(|k| {
        matches!(
            k,
            ProtectedPathKind::WinSxS
                | ProtectedPathKind::System32
                | ProtectedPathKind::WindowsRoot
        )
    });
    let protected_kind = delete_kind.or(junction_windows_kind)?;

    if norm.contains(r"\softwaredistribution") {
        let prefix = matched_rule
            .map(|(_, p)| p.clone())
            .unwrap_or_else(|| clean_path.to_string());
        return Some((
            prefix,
            "Windows Update 更新缓存目录增长（只读指引）".to_string(),
            format!(
                "检测到 Windows 更新下载目录 {clean_path} 增长，建议待系统更新安装完毕后通过官方「Windows Update 缓存清理」或存储感知安全释放。"
            ),
            "属于 C:\\Windows 系统子树，严禁建 Junction 或在更新服务运行中强删。".to_string(),
        ));
    }

    let (prefix, title, summary, safety_note) = match protected_kind {
        ProtectedPathKind::WinSxS => (
            matched_rule
                .map(|(_, p)| p.clone())
                .unwrap_or_else(|| clean_path.to_string()),
            "WinSxS 系统组件存储增长（只读指引）".to_string(),
            format!(
                "检测到 WinSxS 组件存储（{clean_path}）增长，建议在处置抽屉或管理员终端运行官方 `DISM /Online /Cleanup-Image /StartComponentCleanup` 清理过期组件。"
            ),
            "严禁直接删除 WinSxS 目录或创建 Junction，否则会导致系统无法启动或更新损坏。".to_string(),
        ),
        ProtectedPathKind::SystemVolumeInformation => (
            matched_rule
                .map(|(_, p)| p.clone())
                .unwrap_or_else(|| clean_path.to_string()),
            "VSS 卷影副本 / System Volume Information 增长（只读指引）".to_string(),
            format!(
                "检测到卷影副本存储区（{clean_path}）增长，建议检查系统还原点并通过官方 `vssadmin resize shadowstorage` 调整配额上限。"
            ),
            "严禁手动删除 System Volume Information 目录或建 Junction。".to_string(),
        ),
        ProtectedPathKind::RecycleBin => (
            clean_path.to_string(),
            "系统回收站体积增长（只读指引）".to_string(),
            format!("检测到回收站容器（{clean_path}）快速增长，建议核对后通过系统清空回收站功能释放空间。"),
            "严禁破坏 $Recycle.Bin 容器目录本身或建 Junction。".to_string(),
        ),
        ProtectedPathKind::WindowsApps | ProtectedPathKind::LocalAppDataPackages => (
            clean_path.to_string(),
            "Microsoft Store / UWP 受保护目录增长（只读指引）".to_string(),
            format!(
                "检测到商店应用受保护目录（{clean_path}）增长，请在 Windows「设置 → 应用 → 已安装的应用」中管理、移动或卸载对应应用。"
            ),
            "受严格 ACL 与包身份保护，严禁直接删除或建 Junction。".to_string(),
        ),
        ProtectedPathKind::OneDriveRoot => (
            clean_path.to_string(),
            "双向云盘同步目录增长（只读指引）".to_string(),
            format!(
                "检测到云同步根目录（{clean_path}）本地缓存增长，请在对应云盘客户端设置中释放本地空间或迁移同步位置。"
            ),
            "严禁对双向云同步目录直接删除或创建 Junction，以免触发云端误删或同步死循环。".to_string(),
        ),
        ProtectedPathKind::System32 | ProtectedPathKind::SystemCoreFile => (
            matched_rule
                .map(|(_, p)| p.clone())
                .unwrap_or_else(|| clean_path.to_string()),
            "Windows 核心系统路径增长（只读指引）".to_string(),
            matched_rule
                .map(|(rm, _)| format!("检测到系统核心路径「{}」（{clean_path}）增长：{}", rm.name, rm.explain.summary))
                .unwrap_or_else(|| {
                    format!("检测到核心系统目录/文件（{clean_path}）增长，请通过 Windows 官方工具（如驱动清理、休眠/分页设置）安全处理。")
                }),
            "系统核心路径受硬黑名单保护，严禁直接删除或创建 Junction。".to_string(),
        ),
        ProtectedPathKind::WindowsRoot | ProtectedPathKind::WslDirectory => (
            matched_rule
                .map(|(_, p)| p.clone())
                .unwrap_or_else(|| clean_path.to_string()),
            if norm.contains(r"\windows.old") {
                "Windows.old 旧版本备份增长（只读指引）".to_string()
            } else {
                "Windows 系统目录增长（只读指引）".to_string()
            },
            if norm.contains(r"\windows.old") {
                format!("检测到旧版 Windows 备份目录（{clean_path}），若确认无需回退系统版本，请通过 Windows「存储感知 / 磁盘清理」安全移除。")
            } else {
                format!("检测到系统受保护目录（{clean_path}）写入增长，建议通过官方 DISM / Windows 存储感知检查并清理。")
            },
            "严禁对 C:\\Windows 或 Windows.old 执行直接删除或创建 Junction。".to_string(),
        ),
        ProtectedPathKind::StructuralRoot => return None,
    };

    Some((prefix, title, summary, safety_note))
}

fn collect_config_adapter_paths_from_env(
    env: &EnvContext,
    user_profile: Option<&str>,
    local_app_data: Option<&str>,
    app_data: Option<&str>,
) -> Vec<(ConfigAdapterId, String)> {
    let mut out: Vec<(ConfigAdapterId, String)> = Vec::new();
    let mut push = |adapter: ConfigAdapterId, raw: String| {
        let cleaned = clean_display_path(&raw);
        if cleaned.is_empty() {
            return;
        }
        let norm = normalize_path_for_hash(&cleaned);
        if !out
            .iter()
            .any(|(a, p)| *a == adapter && normalize_path_for_hash(p) == norm)
        {
            out.push((adapter, cleaned));
        }
    };

    // Include custom environment overrides when present in EnvContext.
    for adapter in ConfigAdapterId::ALL {
        if let Some(var) = adapter.primary_env_var() {
            if let Some(val) = env.get(var) {
                for segment in val.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                    push(adapter, segment.to_string());
                }
            }
        }
    }

    if let Some(p) = user_profile {
        push(ConfigAdapterId::Ollama, format!(r"{p}\.ollama\models"));
        push(
            ConfigAdapterId::HuggingFace,
            format!(r"{p}\.cache\huggingface"),
        );
        push(
            ConfigAdapterId::ModelScope,
            format!(r"{p}\.cache\modelscope"),
        );
        push(ConfigAdapterId::Torch, format!(r"{p}\.cache\torch"));
        push(ConfigAdapterId::Triton, format!(r"{p}\.triton\cache"));
        push(ConfigAdapterId::Uv, format!(r"{p}\.cache\uv"));
        push(ConfigAdapterId::CondaPkgs, format!(r"{p}\.conda\pkgs"));
        push(ConfigAdapterId::CondaPkgs, format!(r"{p}\miniconda3\pkgs"));
        push(ConfigAdapterId::CondaPkgs, format!(r"{p}\anaconda3\pkgs"));
        push(ConfigAdapterId::CondaEnvs, format!(r"{p}\.conda\envs"));
        push(ConfigAdapterId::CondaEnvs, format!(r"{p}\miniconda3\envs"));
        push(ConfigAdapterId::CondaEnvs, format!(r"{p}\anaconda3\envs"));
        push(ConfigAdapterId::Maven, format!(r"{p}\.m2\repository"));
        push(ConfigAdapterId::Go, format!(r"{p}\go\pkg\mod"));
        push(ConfigAdapterId::Gradle, format!(r"{p}\.gradle"));
        push(ConfigAdapterId::Cargo, format!(r"{p}\.cargo"));
        push(ConfigAdapterId::LmStudio, format!(r"{p}\.lmstudio\models"));
        push(
            ConfigAdapterId::LmStudio,
            format!(r"{p}\.cache\lm-studio\models"),
        );
        push(ConfigAdapterId::Jan, format!(r"{p}\jan\models"));
    }
    if let Some(l) = local_app_data {
        push(ConfigAdapterId::Uv, format!(r"{l}\uv\cache"));
        push(ConfigAdapterId::Pnpm, format!(r"{l}\pnpm\store"));
        push(ConfigAdapterId::Pnpm, format!(r"{l}\pnpm-store"));
        push(ConfigAdapterId::Npm, format!(r"{l}\npm-cache"));
        push(ConfigAdapterId::Pip, format!(r"{l}\pip\Cache"));
    }
    if let Some(a) = app_data {
        push(ConfigAdapterId::UvPython, format!(r"{a}\uv\python"));
        push(ConfigAdapterId::Npm, format!(r"{a}\npm-cache"));
        push(ConfigAdapterId::Jan, format!(r"{a}\Jan\data\models"));
    }

    out
}

fn clean_display_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix(r"\\.\"))
        .or_else(|| trimmed.strip_prefix(r"\??\"))
        .unwrap_or(trimmed);
    let mut normalized = stripped.replace('/', "\\");
    while normalized.len() > 3 && normalized.ends_with('\\') {
        normalized.pop();
    }
    normalized
}

fn normalize_path_key(raw: &str) -> Option<String> {
    let cleaned = clean_display_path(raw);
    if cleaned.is_empty() {
        return None;
    }
    let norm = normalize_path_for_hash(&cleaned);
    if norm.is_empty() {
        None
    } else {
        Some(norm)
    }
}

fn normalize_suppression_prefixes<S: AsRef<str>>(paths: &[S]) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for raw in paths {
        if let Some(norm) = normalize_path_key(raw.as_ref()) {
            // Never allow suppressing an entire drive root (e.g. `c:` or `c:\`) as a target prefix.
            if !is_drive_root_str(&norm) && seen.insert(norm.clone()) {
                out.push(norm);
            }
        }
    }
    out
}

fn is_same_or_descendant_norm(candidate_norm: &str, prefix_norm: &str) -> bool {
    if candidate_norm == prefix_norm {
        return true;
    }
    if let Some(rest) = candidate_norm.strip_prefix(prefix_norm) {
        prefix_norm.ends_with('\\') || rest.starts_with('\\')
    } else {
        false
    }
}

fn strip_prefix_segment_norm<'a>(candidate_norm: &'a str, prefix_norm: &str) -> Option<&'a str> {
    if candidate_norm == prefix_norm {
        return Some("");
    }
    let rest = candidate_norm.strip_prefix(prefix_norm)?;
    if prefix_norm.ends_with('\\') {
        Some(rest)
    } else {
        rest.strip_prefix('\\')
    }
}

fn is_path_under_any(path: &str, roots: &[String]) -> bool {
    let Some(norm) = normalize_path_key(path) else {
        return false;
    };
    roots
        .iter()
        .filter_map(|r| normalize_path_key(r))
        .any(|root_norm| is_same_or_descendant_norm(&norm, &root_norm))
}

fn path_is_on_volume(path: &str, canonical_vol: &str) -> bool {
    let cleaned = clean_display_path(path);
    if cleaned.len() < 2 {
        return false;
    }
    cleaned[..2].eq_ignore_ascii_case(canonical_vol)
}

fn is_drive_root_str(path: &str) -> bool {
    let b = path.as_bytes();
    (b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
        || (b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\')
}

fn parent_dir_str(path: &str) -> Option<String> {
    let (parent, _) = path.rsplit_once('\\')?;
    if parent.is_empty() {
        None
    } else {
        Some(parent.to_string())
    }
}

fn push_unique_path(list: &mut Vec<String>, raw: &str) {
    let cleaned = clean_display_path(raw);
    if cleaned.is_empty() {
        return;
    }
    let norm = normalize_path_for_hash(&cleaned);
    if !list.iter().any(|p| normalize_path_for_hash(p) == norm) {
        list.push(cleaned);
    }
}

// ================================================================================================
// DesktopState Integration Helpers (ready for E6.4b Tauri commands & active mutation hooks)
// ================================================================================================

impl DesktopState {
    /// Registers an active DiskPulse mutation whose destination paths must be self-suppressed
    /// while running and for `60s` after completion (Spec 10 §6.2 item 3).
    pub(crate) fn begin_self_mutation_suppression<S: AsRef<str>>(
        &self,
        kind: SelfMutationKind,
        target_paths: &[S],
    ) -> ActiveMutationSuppressionGuard<'_> {
        self.begin_self_mutation_suppression_at(kind, target_paths, current_epoch_ms_desktop())
    }

    /// Deterministic-clock variant of [`Self::begin_self_mutation_suppression`].
    pub(crate) fn begin_self_mutation_suppression_at<S: AsRef<str>>(
        &self,
        kind: SelfMutationKind,
        target_paths: &[S],
        now_ms: i64,
    ) -> ActiveMutationSuppressionGuard<'_> {
        let token = self
            .self_mutation_suppression()
            .lock()
            .map(|mut tracker| tracker.begin_mutation(kind, target_paths, now_ms))
            .unwrap_or(0);
        ActiveMutationSuppressionGuard {
            state: self,
            token,
            finished: false,
        }
    }

    /// Records a completed mutation target path directly into the `60s` self-suppression grace
    /// window (e.g. actual quarantine `staged_path` after a move finishes).
    pub(crate) fn record_completed_self_mutation<S: AsRef<str>>(
        &self,
        kind: SelfMutationKind,
        target_paths: &[S],
    ) {
        self.record_completed_self_mutation_at(kind, target_paths, current_epoch_ms_desktop());
    }

    pub(crate) fn record_completed_self_mutation_at<S: AsRef<str>>(
        &self,
        kind: SelfMutationKind,
        target_paths: &[S],
        finished_at_ms: i64,
    ) {
        if let Ok(mut tracker) = self.self_mutation_suppression().lock() {
            tracker.record_completed_mutation(kind, target_paths, finished_at_ms);
        }
    }

    /// Returns `true` if `path` is currently suppressed by an active or recently finished (`< 60s`)
    /// DiskPulse mutation at `now_ms`.
    pub fn is_usn_path_self_suppressed_at(&self, path: &str, now_ms: i64) -> bool {
        self.self_mutation_suppression()
            .lock()
            .map(|tracker| tracker.is_path_suppressed(path, now_ms))
            .unwrap_or(false)
    }

    /// Builds a live [`UsnAdvisorEnvironment`] from the compiled rule engine's `EnvContext` plus
    /// read-only normal-privilege Windows probes (disabled in deterministic `initialize_with` tests
    /// where `enable_local_path_probes == false`).
    pub fn build_usn_advisor_environment(&self) -> UsnAdvisorEnvironment {
        let env_ctx = self
            .rule_engine()
            .read()
            .map(|engine| engine.env().clone())
            .unwrap_or_else(|_| EnvContext::from_current_process());
        let mut advisor_env = UsnAdvisorEnvironment::from_env_context(&env_ctx);

        if self.local_path_probes_enabled() {
            // Merge active Cloud Filter sync roots from real interactive user session.
            for root in discover_onedrive_sync_roots() {
                if root.is_active_cloud_sync_root {
                    push_unique_path(&mut advisor_env.onedrive_sync_roots, &root.path);
                }
            }

            // Refresh Known Folder actual paths & OneDrive KFM status via COM STA probe.
            let guard = PathGuard::from_user_context(self.user_context());
            let kf_report = probe_known_folders(&guard);
            let mut probed = Vec::with_capacity(kf_report.folders.len());
            for item in kf_report.folders {
                if let Some(current) = item.current_path {
                    let cleaned = clean_display_path(&current);
                    let managed = item.managed_by_onedrive
                        || is_path_under_any(&cleaned, &advisor_env.onedrive_sync_roots);
                    probed.push(KnownFolderAdvisorEntry {
                        folder_id: item.folder_id,
                        path: cleaned,
                        managed_by_onedrive: managed,
                        can_redirect: item.can_redirect && !managed,
                        is_on_system_drive: item.is_on_system_drive,
                    });
                }
            }
            if !probed.is_empty() {
                advisor_env.known_folders = probed;
            }
        }

        advisor_env
    }

    /// Evaluates the provided [`UsnSurgeAlert`] slice using this `DesktopState`'s compiled rule
    /// engine, cached volume scans, installed software attribution index, SQLite
    /// `usn_advisory_cooldowns` store, and live self-suppression tracker at deterministic `now_ms`.
    pub fn evaluate_usn_surge_advisories_at(
        &self,
        alerts: &[UsnSurgeAlert],
        advisor_env_override: Option<&UsnAdvisorEnvironment>,
        now_ms: i64,
    ) -> Result<UsnAdvisoryEvaluationReportDto, CommandError> {
        let computed_env;
        let advisor_env = match advisor_env_override {
            Some(env) => env,
            None => {
                computed_env = self.build_usn_advisor_environment();
                &computed_env
            }
        };

        let cooldown_store =
            UsnAdvisoryCooldownStore::open_in_data_dir(self.data_dir()).map_err(|err| {
                CommandError::with_detail(
                    "storage_error",
                    "打开 SQLite usn_advisory_cooldowns 失败",
                    err.to_string(),
                )
            })?;

        let rule_engine = self
            .rule_engine()
            .read()
            .map_err(|_| CommandError::new("internal_error", "rule_engine lock poisoned"))?;
        let cached_scans = self
            .cached_scans()
            .read()
            .map_err(|_| CommandError::new("internal_error", "cached_scans lock poisoned"))?;
        let suppression = self.self_mutation_suppression().lock().map_err(|_| {
            CommandError::new("internal_error", "self_mutation_suppression lock poisoned")
        })?;

        let fallback_sw_index = self
            .last_inventory()
            .map(|inv| SoftwareAttributionIndex::build(&inv));

        evaluate_usn_alerts(
            alerts,
            &rule_engine,
            fallback_sw_index.as_ref(),
            Some(&cached_scans),
            advisor_env,
            &cooldown_store,
            &suppression,
            now_ms,
        )
    }

    /// Evaluates active USN surge alerts from the resident Sentinel service into strictly
    /// read-only governance advisories (`E6.4b`, Spec 10 §6 & §9.1). When the Sentinel service is
    /// offline or transiently unreachable, still returns persisted `muted_paths` and
    /// `active_cooldowns` so SettingsPage mute management never breaks.
    pub fn list_usn_governance_advisories(
        &self,
        request: &ListUsnGovernanceAdvisoriesRequest,
    ) -> Result<UsnGovernanceAdvisoryListDto, CommandError> {
        self.list_usn_governance_advisories_at(request, current_epoch_ms_desktop())
    }

    /// Deterministic-clock variant of [`Self::list_usn_governance_advisories`].
    pub fn list_usn_governance_advisories_at(
        &self,
        request: &ListUsnGovernanceAdvisoriesRequest,
        now_ms: i64,
    ) -> Result<UsnGovernanceAdvisoryListDto, CommandError> {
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

        let cooldown_store =
            UsnAdvisoryCooldownStore::open_in_data_dir(self.data_dir()).map_err(|err| {
                CommandError::with_detail(
                    "storage_error",
                    "打开 SQLite usn_advisory_cooldowns 失败",
                    err.to_string(),
                )
            })?;
        let scoped_rows = cooldown_store
            .list_by_volume(normalized_vol.as_deref())
            .map_err(|err| {
                CommandError::with_detail(
                    "storage_error",
                    "读取 USN 建议冷却与静音列表失败",
                    err.to_string(),
                )
            })?;

        let mut muted_paths = Vec::new();
        let mut active_cooldowns = Vec::new();
        for row in scoped_rows {
            if row.action_taken == UsnAdvisoryActionTaken::Muted {
                muted_paths.push(UsnAdvisoryCooldownItemDto::from(row));
            } else if now_ms < row.cooldown_until_ms {
                active_cooldowns.push(UsnAdvisoryCooldownItemDto::from(row));
            }
        }
        let muted_path_count = muted_paths.len();
        let active_cooldown_count = active_cooldowns.len();
        if !request.include_cooldowns {
            muted_paths.clear();
            active_cooldowns.clear();
        }

        if self.backend().backend_kind() != BackendKind::WindowsService {
            return Ok(UsnGovernanceAdvisoryListDto {
                evaluated_at_ms: now_ms,
                sentinel_connected: false,
                telemetry_error: None,
                active_alert_count: 0,
                advisories: Vec::new(),
                suppression_counts: UsnAdvisorySuppressionCountsDto::default(),
                active_cooldown_count,
                muted_path_count,
                muted_paths,
                active_cooldowns,
                read_only_advisory_only: true,
            });
        }

        let telemetry = match self
            .backend()
            .query_usn_telemetry(self.user_context(), normalized_vol.as_deref())
        {
            Ok(snap) => snap,
            Err(err) => {
                return Ok(UsnGovernanceAdvisoryListDto {
                    evaluated_at_ms: now_ms,
                    sentinel_connected: false,
                    telemetry_error: Some(err.message),
                    active_alert_count: 0,
                    advisories: Vec::new(),
                    suppression_counts: UsnAdvisorySuppressionCountsDto::default(),
                    active_cooldown_count,
                    muted_path_count,
                    muted_paths,
                    active_cooldowns,
                    read_only_advisory_only: true,
                });
            }
        };

        let active_alerts: Vec<UsnSurgeAlert> = telemetry
            .alerts
            .into_iter()
            .filter(|a| {
                if a.acknowledged {
                    return false;
                }
                match normalized_vol.as_deref() {
                    Some(vol) => normalize_volume(&a.volume)
                        .map(|av| av.eq_ignore_ascii_case(vol))
                        .unwrap_or(false),
                    None => true,
                }
            })
            .collect();
        let active_alert_count = active_alerts.len();

        let eval = self.evaluate_usn_surge_advisories_at(&active_alerts, None, now_ms)?;
        debug_assert!(eval.advisories.iter().all(|a| a.read_only_advisory));

        Ok(UsnGovernanceAdvisoryListDto {
            evaluated_at_ms: eval.evaluated_at_ms,
            sentinel_connected: true,
            telemetry_error: None,
            active_alert_count,
            advisories: eval.advisories,
            suppression_counts: eval.suppression_counts,
            active_cooldown_count,
            muted_path_count,
            muted_paths,
            active_cooldowns,
            read_only_advisory_only: true,
        })
    }

    /// Snoozes (`6h` / `24h` / `7d`) or records a `24h` `applied` / `dismissed` cooldown for a
    /// USN governance advisory (`E6.4b`, Spec 10 §6.2 & §9.1).
    pub fn snooze_usn_advisory(
        &self,
        request: &SnoozeUsnAdvisoryRequest,
    ) -> Result<UsnAdvisoryCooldownItemDto, CommandError> {
        self.snooze_usn_advisory_at(request, current_epoch_ms_desktop())
    }

    /// Deterministic-clock variant of [`Self::snooze_usn_advisory`].
    pub fn snooze_usn_advisory_at(
        &self,
        request: &SnoozeUsnAdvisoryRequest,
        now_ms: i64,
    ) -> Result<UsnAdvisoryCooldownItemDto, CommandError> {
        let mut store =
            UsnAdvisoryCooldownStore::open_in_data_dir(self.data_dir()).map_err(|err| {
                CommandError::with_detail(
                    "storage_error",
                    "打开 SQLite usn_advisory_cooldowns 失败",
                    err.to_string(),
                )
            })?;
        let record = match request
            .action_taken
            .unwrap_or(UsnAdvisoryActionTaken::Snoozed)
        {
            UsnAdvisoryActionTaken::Snoozed => snooze_usn_advisory_at(
                &mut store,
                &request.volume,
                &request.path_prefix,
                &request.suggested_recipe_kind,
                request.preset.unwrap_or(UsnAdvisorySnoozePreset::Hours24),
                request.baseline_delta_bytes,
                now_ms,
            )?,
            UsnAdvisoryActionTaken::Applied => record_usn_advisory_action_at(
                &mut store,
                &request.volume,
                &request.path_prefix,
                &request.suggested_recipe_kind,
                true,
                request.baseline_delta_bytes,
                now_ms,
            )?,
            UsnAdvisoryActionTaken::Dismissed => record_usn_advisory_action_at(
                &mut store,
                &request.volume,
                &request.path_prefix,
                &request.suggested_recipe_kind,
                false,
                request.baseline_delta_bytes,
                now_ms,
            )?,
            UsnAdvisoryActionTaken::Muted => {
                return Err(CommandError::new(
                    "invalid_request",
                    "永久静音路径请调用 mute_usn_advisory_path",
                ));
            }
        };
        Ok(UsnAdvisoryCooldownItemDto::from(record))
    }

    /// Permanently mutes USN governance advisories on `(volume, path_prefix)` (either recipe-scoped
    /// or path-wide `"*"` when `suggested_recipe_kind` is omitted; `E6.4b`, Spec 10 §6.2 & §9.1).
    pub fn mute_usn_advisory_path(
        &self,
        request: &MuteUsnAdvisoryPathRequest,
    ) -> Result<UsnAdvisoryCooldownItemDto, CommandError> {
        self.mute_usn_advisory_path_at(request, current_epoch_ms_desktop())
    }

    /// Deterministic-clock variant of [`Self::mute_usn_advisory_path`].
    pub fn mute_usn_advisory_path_at(
        &self,
        request: &MuteUsnAdvisoryPathRequest,
        now_ms: i64,
    ) -> Result<UsnAdvisoryCooldownItemDto, CommandError> {
        let mut store =
            UsnAdvisoryCooldownStore::open_in_data_dir(self.data_dir()).map_err(|err| {
                CommandError::with_detail(
                    "storage_error",
                    "打开 SQLite usn_advisory_cooldowns 失败",
                    err.to_string(),
                )
            })?;
        let record = mute_usn_advisory_path_at(
            &mut store,
            &request.volume,
            &request.path_prefix,
            request.suggested_recipe_kind.as_deref(),
            request.baseline_delta_bytes,
            now_ms,
        )?;
        Ok(UsnAdvisoryCooldownItemDto::from(record))
    }

    /// Restores a previously muted or cooled-down USN advisory path by exact `cooldown_key` OR by
    /// `(volume, path_prefix, suggested_recipe_kind)` (`E6.4b`, Spec 10 §6.2 & §9.1).
    pub fn unmute_usn_advisory_path(
        &self,
        request: &UnmuteUsnAdvisoryPathRequest,
    ) -> Result<UnmuteUsnAdvisoryPathResponseDto, CommandError> {
        let mut store =
            UsnAdvisoryCooldownStore::open_in_data_dir(self.data_dir()).map_err(|err| {
                CommandError::with_detail(
                    "storage_error",
                    "打开 SQLite usn_advisory_cooldowns 失败",
                    err.to_string(),
                )
            })?;

        let resolved_key = if let Some(key) = request
            .cooldown_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            key.to_string()
        } else {
            let volume = request
                .volume
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CommandError::new(
                        "invalid_request",
                        "请提供 cooldown_key，或同时提供 volume 与 path_prefix",
                    )
                })?;
            let path_prefix = request
                .path_prefix
                .as_deref()
                .map(clean_display_path)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CommandError::new(
                        "invalid_request",
                        "请提供 cooldown_key，或同时提供 volume 与 path_prefix",
                    )
                })?;
            let canonical_vol = normalize_volume(volume)
                .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;
            let recipe_key = request
                .suggested_recipe_kind
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(USN_MUTE_ALL_RECIPES_KEY);
            compute_usn_advisory_cooldown_key(&canonical_vol, &path_prefix, recipe_key)
        };

        let removed = unmute_usn_advisory_key(&mut store, &resolved_key)?;
        Ok(UnmuteUsnAdvisoryPathResponseDto {
            removed,
            cooldown_key: resolved_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::Arc;

    use core_protocol::{
        BackendKind, DataDirMode, DataDirResolution, HelperStatus,
        InstalledSoftwareInventoryPayload, IpcError, IpcErrorCode, PongInfo, PrivilegedBackend,
        ScanVolumeIpcOutput, ScanVolumeIpcRequest, UserContext, UsnTelemetrySnapshot,
    };
    use core_rules::{
        load_rules_from_dir, InstalledSoftwareInventory, RuleSource, UninstallEntry,
        UninstallSource,
    };

    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;
    const T0: i64 = 1_760_000_000_000;

    fn repo_rules_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("rules")
    }

    fn test_env_context() -> EnvContext {
        let mut env = EnvContext::from_user_profile(r"C:\Users\Alice");
        env.set("SYSTEMDRIVE", "C:");
        env.set("SYSTEMROOT", r"C:\Windows");
        env.set("WINDIR", r"C:\Windows");
        env.set("LOCALAPPDATA", r"C:\Users\Alice\AppData\Local");
        env.set("APPDATA", r"C:\Users\Alice\AppData\Roaming");
        env.set("PROGRAMFILES", r"C:\Program Files");
        env.set("PROGRAMFILES(X86)", r"C:\Program Files (x86)");
        env.set("PROGRAMDATA", r"C:\ProgramData");
        env.set("TEMP", r"C:\Users\Alice\AppData\Local\Temp");
        env.set("ONEDRIVE", r"C:\Users\Alice\OneDrive");
        env
    }

    fn compiled_builtin_engine() -> CompiledRuleEngine {
        let rule_set = load_rules_from_dir(&repo_rules_dir(), RuleSource::Builtin)
            .expect("load builtin rules");
        CompiledRuleEngine::compile(rule_set, test_env_context()).expect("compile builtin rules")
    }

    fn make_alert(
        alert_id: &str,
        volume: &str,
        detected_at_ms: i64,
        volume_free_bytes: u64,
        contributors: Vec<(&str, i64)>,
    ) -> UsnSurgeAlert {
        let net_delta: i64 = contributors.iter().map(|(_, d)| *d).sum();
        UsnSurgeAlert {
            alert_id: alert_id.to_string(),
            volume: volume.to_string(),
            window_kind: SurgeWindowKind::TenMinutes,
            detected_at_ms,
            net_delta_bytes: net_delta,
            threshold_bytes: 2 * GIB,
            volume_free_bytes,
            top_contributors: contributors
                .into_iter()
                .enumerate()
                .map(|(i, (path, delta_bytes))| SurgeContributor {
                    frn: (i + 1) as u64,
                    path: path.to_string(),
                    delta_bytes,
                })
                .collect(),
            acknowledged: false,
        }
    }

    struct DummyBackend;

    impl PrivilegedBackend for DummyBackend {
        fn backend_kind(&self) -> BackendKind {
            BackendKind::OnDemandHelper
        }

        fn ping(&self, _user_ctx: &UserContext) -> Result<PongInfo, IpcError> {
            Ok(PongInfo {
                helper_pid: std::process::id(),
                helper_version: "1.8.0-test".to_string(),
                is_elevated: false,
                uptime_ms: 0,
                idle_timeout_ms: 300_000,
                remaining_idle_ms: 300_000,
                capabilities: Vec::new(),
            })
        }

        fn scan_volume(
            &self,
            _user_ctx: &UserContext,
            _request: &ScanVolumeIpcRequest,
        ) -> Result<ScanVolumeIpcOutput, IpcError> {
            Err(IpcError::new(
                IpcErrorCode::UnsupportedCommand,
                "unused in usn_advisor test",
            ))
        }

        fn collect_software_inventory(
            &self,
            _user_ctx: &UserContext,
        ) -> Result<InstalledSoftwareInventoryPayload, IpcError> {
            Ok(InstalledSoftwareInventoryPayload {
                json: "{}".to_string(),
            })
        }

        fn status(&self) -> HelperStatus {
            HelperStatus::stopped(BackendKind::OnDemandHelper, 300_000)
        }

        fn shutdown(&self) -> Result<(), IpcError> {
            Ok(())
        }

        fn query_usn_telemetry(
            &self,
            _user_ctx: &UserContext,
            _volume: Option<&str>,
        ) -> Result<UsnTelemetrySnapshot, IpcError> {
            Ok(UsnTelemetrySnapshot::default())
        }
    }

    fn make_test_desktop_state() -> (DesktopState, PathBuf) {
        let unique = format!(
            "diskpulse-usn-advisor-test-{}-{}",
            std::process::id(),
            current_epoch_ms_desktop()
        );
        let root = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&root).unwrap();
        let data_dir = DataDirResolution {
            root: root.clone(),
            mode: DataDirMode::Portable,
            portable_candidate: root.clone(),
            fallback_reason: None,
        };
        let user_ctx = UserContext {
            username: Some("Alice".to_string()),
            user_sid: "S-1-5-21-1001".to_string(),
            user_profile: r"C:\Users\Alice".to_string(),
            local_app_data: r"C:\Users\Alice\AppData\Local".to_string(),
            user_env_overrides: BTreeMap::new(),
        };
        let state = DesktopState::initialize_with(
            "1.8.0-test".to_string(),
            data_dir,
            &repo_rules_dir(),
            test_env_context(),
            user_ctx,
            false,
            Arc::new(DummyBackend),
        )
        .expect("init DesktopState");
        (state, root)
    }

    #[test]
    fn maps_all_eight_spec_categories_deterministically_and_read_only() {
        let engine = compiled_builtin_engine();
        let advisor_env = UsnAdvisorEnvironment::from_env_context(&test_env_context());
        let store = UsnAdvisoryCooldownStore::open_in_memory().unwrap();
        let tracker = SelfMutationSuppressionTracker::default();

        let mut inv = InstalledSoftwareInventory::default();
        inv.uninstall_entries.push(UninstallEntry {
            display_name: Some("Acme Studio".to_string()),
            publisher: Some("Acme Corp".to_string()),
            install_location: Some(r"C:\Program Files\Acme Studio".to_string()),
            uninstall_string: None,
            display_icon: None,
            registry_key: "AcmeStudio".to_string(),
            source: UninstallSource::Hklm64,
            is_system_component: false,
        });
        let sw_index = SoftwareAttributionIndex::build(&inv);

        let alert = make_alert(
            "alert-map-all",
            "C:",
            T0,
            40 * GIB,
            vec![
                // 1. Safe rule subdir -> SoftwareSafeCache
                (
                    r"C:\Users\Alice\AppData\Local\npm-cache\_cacache\content-v2",
                    3 * GIB as i64,
                ),
                // 2. Docker/WSL -> DockerWslSlim
                (
                    r"C:\Users\Alice\AppData\Local\Docker\wsl\disk",
                    6 * GIB as i64,
                ),
                // 3. Known Folder (Downloads, non-KFM) -> KnownFolderRedirect
                (r"C:\Users\Alice\Downloads\BigISOs", 4 * GIB as i64),
                // 4. Config-aware adapter (Ollama models) -> ConfigAwareRelocate
                (r"C:\Users\Alice\.ollama\models\blobs", 8 * GIB as i64),
                // 5. OneDrive sync root -> OneDriveDehydrate
                (r"C:\Users\Alice\OneDrive\LargeVideos", 5 * GIB as i64),
                // 6. WeChat 3.x cold media whitelist under Documents -> ImColdMediaArchive (NOT KnownFolderRedirect!)
                (
                    r"C:\Users\Alice\Documents\WeChat Files\wxid_abc123\FileStorage\Video\2026-12",
                    4 * GIB as i64,
                ),
                // 7. System blacklist WinSxS & SoftwareDistribution & VSS -> ReadOnlyGuidance
                (r"C:\Windows\WinSxS\amd64_temp", 3 * GIB as i64),
                (
                    r"C:\Windows\SoftwareDistribution\Download\patch1",
                    2 * GIB as i64,
                ),
                (r"C:\System Volume Information", 7 * GIB as i64),
                // 8. Unknown directory -> InspectAndAiAudit (with software attribution if applicable)
                (
                    r"C:\Users\Alice\AppData\Local\Acme Studio\MysteryDumps",
                    2 * GIB as i64,
                ),
            ],
        );

        let report = evaluate_usn_alerts(
            &[alert],
            &engine,
            Some(&sw_index),
            None,
            &advisor_env,
            &store,
            &tracker,
            T0,
        )
        .unwrap();

        assert_eq!(report.advisories.len(), 10);
        // Hard invariant: EVERY advisory is read-only.
        assert!(report.advisories.iter().all(|a| a.read_only_advisory));

        let find = |substr: &str| {
            report
                .advisories
                .iter()
                .find(|a| a.contributor_path.contains(substr))
                .unwrap_or_else(|| panic!("missing advisory for {substr}"))
        };

        let npm = find("npm-cache");
        assert_eq!(npm.action_kind, UsnAdvisoryActionKind::Recipe);
        assert_eq!(
            npm.suggested_recipe_kind,
            Some(RecipeKind::SoftwareSafeCache)
        );
        assert_eq!(npm.match_source, UsnAdvisoryMatchSource::SafeRule);
        assert_eq!(
            npm.matched_prefix,
            r"C:\Users\Alice\AppData\Local\npm-cache"
        );
        assert_eq!(npm.rule_id.as_deref(), Some("dev-npm-cache"));

        let docker = find(r"Docker\wsl");
        assert_eq!(
            docker.suggested_recipe_kind,
            Some(RecipeKind::DockerWslSlim)
        );
        assert_eq!(docker.match_source, UsnAdvisoryMatchSource::DockerWsl);

        let dl = find(r"Downloads\BigISOs");
        assert_eq!(
            dl.suggested_recipe_kind,
            Some(RecipeKind::KnownFolderRedirect)
        );
        assert_eq!(dl.known_folder_id, Some(KnownFolderId::Downloads));
        assert_eq!(dl.matched_prefix, r"C:\Users\Alice\Downloads");

        let ollama = find(r".ollama\models");
        assert_eq!(
            ollama.suggested_recipe_kind,
            Some(RecipeKind::ConfigAwareRelocate)
        );
        assert_eq!(ollama.config_adapter_id, Some(ConfigAdapterId::Ollama));

        let od = find(r"OneDrive\LargeVideos");
        assert_eq!(
            od.suggested_recipe_kind,
            Some(RecipeKind::OneDriveDehydrate)
        );
        assert_eq!(
            od.onedrive_sync_root.as_deref(),
            Some(r"C:\Users\Alice\OneDrive")
        );

        let wechat = find("WeChat Files");
        assert_eq!(
            wechat.suggested_recipe_kind,
            Some(RecipeKind::ImColdMediaArchive)
        );
        assert_eq!(wechat.im_app_kind, Some(ImArchiveAppKind::WechatV3));
        assert_eq!(
            wechat.matched_prefix,
            r"C:\Users\Alice\Documents\WeChat Files\wxid_abc123\FileStorage\Video"
        );

        let winsxs = find("WinSxS");
        assert_eq!(winsxs.action_kind, UsnAdvisoryActionKind::ReadOnlyGuidance);
        assert_eq!(winsxs.suggested_recipe_kind, None);
        assert!(winsxs.summary.contains("DISM"));

        let wu = find("SoftwareDistribution");
        assert_eq!(wu.action_kind, UsnAdvisoryActionKind::ReadOnlyGuidance);
        assert_eq!(wu.suggested_recipe_kind, None);

        let vss = find("System Volume Information");
        assert_eq!(vss.action_kind, UsnAdvisoryActionKind::ReadOnlyGuidance);
        assert!(vss.summary.contains("vssadmin"));

        let unknown = find("MysteryDumps");
        assert_eq!(unknown.action_kind, UsnAdvisoryActionKind::InspectDirectory);
        assert_eq!(unknown.suggested_recipe_kind, None);
        assert_eq!(
            unknown.follow_up_actions,
            vec![UsnAdvisoryFollowUpAction::InspectInExplorer]
        );
        assert_eq!(unknown.software_name.as_deref(), Some("Acme Studio"));
    }

    #[test]
    fn enforces_onedrive_kfm_mutual_exclusion_and_im_database_protection() {
        let engine = compiled_builtin_engine();
        let mut advisor_env = UsnAdvisorEnvironment::from_env_context(&test_env_context());
        // Simulate OneDrive KFM redirecting Documents inside OneDrive sync root.
        advisor_env.known_folders.push(KnownFolderAdvisorEntry {
            folder_id: KnownFolderId::Documents,
            path: r"C:\Users\Alice\OneDrive\Documents".to_string(),
            managed_by_onedrive: true,
            can_redirect: false,
            is_on_system_drive: true,
        });
        let store = UsnAdvisoryCooldownStore::open_in_memory().unwrap();
        let tracker = SelfMutationSuppressionTracker::default();

        let alert = make_alert(
            "alert-guards",
            "C:",
            T0,
            30 * GIB,
            vec![
                // OneDrive KFM Documents -> MUST map to OneDriveDehydrate, NEVER KnownFolderRedirect
                (
                    r"C:\Users\Alice\OneDrive\Documents\HeavyDeck",
                    3 * GIB as i64,
                ),
                // WeChat 3.x chat DB under Documents -> MUST be ReadOnlyGuidance, NEVER ImColdMediaArchive or KnownFolderRedirect
                (
                    r"C:\Users\Alice\Documents\WeChat Files\wxid_abc\Msg\Multi",
                    3 * GIB as i64,
                ),
                // WeChat 4.0 db_storage -> ReadOnlyGuidance
                (
                    r"C:\Users\Alice\Documents\xwechat_files\wxid_abc\db_storage",
                    2 * GIB as i64,
                ),
                // NTQQ nt_db -> ReadOnlyGuidance
                (
                    r"C:\Users\Alice\Documents\Tencent Files\123456\nt_db",
                    2 * GIB as i64,
                ),
                // NTQQ whitelisted Video -> ImColdMediaArchive
                (
                    r"C:\Users\Alice\Documents\Tencent Files\123456\nt_qq\nt_data\Video\2026-12",
                    4 * GIB as i64,
                ),
            ],
        );

        let report = evaluate_usn_alerts(
            &[alert],
            &engine,
            None,
            None,
            &advisor_env,
            &store,
            &tracker,
            T0,
        )
        .unwrap();

        let find = |substr: &str| {
            report
                .advisories
                .iter()
                .find(|a| a.contributor_path.contains(substr))
                .unwrap()
        };

        assert_eq!(
            find("HeavyDeck").suggested_recipe_kind,
            Some(RecipeKind::OneDriveDehydrate)
        );
        assert_eq!(
            find(r"Msg\Multi").action_kind,
            UsnAdvisoryActionKind::ReadOnlyGuidance
        );
        assert_eq!(find(r"Msg\Multi").suggested_recipe_kind, None);
        assert_eq!(
            find("db_storage").action_kind,
            UsnAdvisoryActionKind::ReadOnlyGuidance
        );
        assert_eq!(
            find("nt_db").action_kind,
            UsnAdvisoryActionKind::ReadOnlyGuidance
        );
        assert_eq!(
            find(r"nt_data\Video").suggested_recipe_kind,
            Some(RecipeKind::ImColdMediaArchive)
        );
        assert_eq!(
            find(r"nt_data\Video").im_app_kind,
            Some(ImArchiveAppKind::Ntqq)
        );
    }

    #[test]
    fn enforces_24h_default_cooldown_and_6h_24h_7d_snooze_with_deterministic_clock() {
        let engine = compiled_builtin_engine();
        let advisor_env = UsnAdvisorEnvironment::from_env_context(&test_env_context());
        let mut store = UsnAdvisoryCooldownStore::open_in_memory().unwrap();
        let tracker = SelfMutationSuppressionTracker::default();

        let npm_path = r"C:\Users\Alice\AppData\Local\npm-cache";
        let alert = make_alert(
            "alert-1",
            "C:",
            T0,
            50 * GIB,
            vec![(npm_path, 2 * GIB as i64)],
        );

        // Initial evaluation shows advisory normally.
        let r0 = evaluate_usn_alerts(
            std::slice::from_ref(&alert),
            &engine,
            None,
            None,
            &advisor_env,
            &store,
            &tracker,
            T0,
        )
        .unwrap();
        assert_eq!(r0.advisories.len(), 1);
        let recipe_key = r0.advisories[0].cooldown_recipe_key.clone();

        // 1. Default 24h cooldown on Applied / Dismissed.
        record_usn_advisory_action_at(&mut store, "C:", npm_path, &recipe_key, true, 2 * GIB, T0)
            .unwrap();
        let r_before = evaluate_usn_alerts(
            std::slice::from_ref(&alert),
            &engine,
            None,
            None,
            &advisor_env,
            &store,
            &tracker,
            T0 + DEFAULT_USN_ADVISORY_COOLDOWN_MS - 1,
        )
        .unwrap();
        assert_eq!(r_before.advisories.len(), 0);
        assert_eq!(r_before.suppression_counts.suppressed_by_cooldown, 1);

        let r_after = evaluate_usn_alerts(
            std::slice::from_ref(&alert),
            &engine,
            None,
            None,
            &advisor_env,
            &store,
            &tracker,
            T0 + DEFAULT_USN_ADVISORY_COOLDOWN_MS,
        )
        .unwrap();
        assert_eq!(r_after.advisories.len(), 1);

        // 2. Verify all three snooze presets: 6h, 24h, 7d.
        for (preset, expected_ms) in [
            (UsnAdvisorySnoozePreset::Hours6, USN_ADVISORY_SNOOZE_6H_MS),
            (UsnAdvisorySnoozePreset::Hours24, USN_ADVISORY_SNOOZE_24H_MS),
            (UsnAdvisorySnoozePreset::Days7, USN_ADVISORY_SNOOZE_7D_MS),
        ] {
            snooze_usn_advisory_at(&mut store, "C:", npm_path, &recipe_key, preset, 2 * GIB, T0)
                .unwrap();

            let still_suppressed = evaluate_usn_alerts(
                std::slice::from_ref(&alert),
                &engine,
                None,
                None,
                &advisor_env,
                &store,
                &tracker,
                T0 + expected_ms - 1,
            )
            .unwrap();
            assert_eq!(
                still_suppressed.advisories.len(),
                0,
                "preset {preset:?} should still suppress at -1ms"
            );

            let expired = evaluate_usn_alerts(
                std::slice::from_ref(&alert),
                &engine,
                None,
                None,
                &advisor_env,
                &store,
                &tracker,
                T0 + expected_ms,
            )
            .unwrap();
            assert_eq!(
                expired.advisories.len(),
                1,
                "preset {preset:?} should expire at exact duration"
            );
        }
    }

    #[test]
    fn escalates_over_cooldown_on_5gib_surge_or_low_free_space_but_never_breaks_mute() {
        let engine = compiled_builtin_engine();
        let advisor_env = UsnAdvisorEnvironment::from_env_context(&test_env_context());
        let mut store = UsnAdvisoryCooldownStore::open_in_memory().unwrap();
        let tracker = SelfMutationSuppressionTracker::default();

        let ollama_path = r"C:\Users\Alice\.ollama\models";
        let recipe_key = cooldown_recipe_key_for_recipe(RecipeKind::ConfigAwareRelocate);

        // Snooze for 7d with baseline_delta = 2 GiB at T0.
        snooze_usn_advisory_at(
            &mut store,
            "C:",
            ollama_path,
            recipe_key,
            UsnAdvisorySnoozePreset::Days7,
            2 * GIB,
            T0,
        )
        .unwrap();

        // A. +4.99 GiB surge (6.99 GiB total) & 20 GiB free -> still suppressed.
        let below_delta = make_alert(
            "a-below",
            "C:",
            T0 + 10_000,
            20 * GIB,
            vec![(ollama_path, (7 * GIB - 1) as i64)],
        );
        let r1 = evaluate_usn_alerts(
            &[below_delta],
            &engine,
            None,
            None,
            &advisor_env,
            &store,
            &tracker,
            T0 + 10_000,
        )
        .unwrap();
        assert_eq!(r1.advisories.len(), 0);
        assert_eq!(r1.suppression_counts.suppressed_by_cooldown, 1);

        // B. Exact +5.00 GiB surge (7 GiB total) -> escalates with High priority!
        let exact_delta = make_alert(
            "a-delta-5g",
            "C:",
            T0 + 20_000,
            20 * GIB,
            vec![(ollama_path, (7 * GIB) as i64)],
        );
        let r2 = evaluate_usn_alerts(
            &[exact_delta],
            &engine,
            None,
            None,
            &advisor_env,
            &store,
            &tracker,
            T0 + 20_000,
        )
        .unwrap();
        assert_eq!(r2.advisories.len(), 1);
        assert!(r2.advisories[0].is_escalated);
        assert_eq!(r2.advisories[0].priority, UsnAdvisoryPriority::High);
        assert_eq!(
            r2.advisories[0].escalation_reason,
            Some(UsnAdvisoryEscalationReason::DeltaSurgeExceeded)
        );
        assert_eq!(r2.suppression_counts.escalated_over_cooldown, 1);

        // C. Free space exactly 5 GiB -> still suppressed; < 5 GiB on newer alert -> escalates!
        let free_5g = make_alert(
            "a-free-5g",
            "C:",
            T0 + 30_000,
            5 * GIB,
            vec![(ollama_path, (2 * GIB) as i64)],
        );
        let r3 = evaluate_usn_alerts(
            &[free_5g],
            &engine,
            None,
            None,
            &advisor_env,
            &store,
            &tracker,
            T0 + 30_000,
        )
        .unwrap();
        assert_eq!(r3.advisories.len(), 0);

        let low_free = make_alert(
            "a-low-free",
            "C:",
            T0 + 40_000,
            5 * GIB - 1,
            vec![(ollama_path, (2 * GIB) as i64)],
        );
        let r4 = evaluate_usn_alerts(
            std::slice::from_ref(&low_free),
            &engine,
            None,
            None,
            &advisor_env,
            &store,
            &tracker,
            T0 + 40_000,
        )
        .unwrap();
        assert_eq!(r4.advisories.len(), 1);
        assert!(r4.advisories[0].is_escalated);
        assert_eq!(
            r4.advisories[0].escalation_reason,
            Some(UsnAdvisoryEscalationReason::LowVolumeFreeSpace)
        );

        // Re-snoozing that low-free alert at T0 + 45_000 prevents immediate re-trigger on the same alert.
        snooze_usn_advisory_at(
            &mut store,
            "C:",
            ollama_path,
            recipe_key,
            UsnAdvisorySnoozePreset::Hours24,
            2 * GIB,
            T0 + 45_000,
        )
        .unwrap();
        let r4_after_snooze = evaluate_usn_alerts(
            &[low_free],
            &engine,
            None,
            None,
            &advisor_env,
            &store,
            &tracker,
            T0 + 46_000,
        )
        .unwrap();
        assert_eq!(r4_after_snooze.advisories.len(), 0);

        // D. Both +5 GiB AND < 5 GiB simultaneously -> DeltaAndLowFreeSpace.
        let both_alert = make_alert(
            "a-both",
            "C:",
            T0 + 50_000,
            2 * GIB,
            vec![(ollama_path, (8 * GIB) as i64)],
        );
        let r5 = evaluate_usn_alerts(
            std::slice::from_ref(&both_alert),
            &engine,
            None,
            None,
            &advisor_env,
            &store,
            &tracker,
            T0 + 50_000,
        )
        .unwrap();
        assert_eq!(r5.advisories.len(), 1);
        assert_eq!(
            r5.advisories[0].escalation_reason,
            Some(UsnAdvisoryEscalationReason::DeltaAndLowFreeSpace)
        );

        // E. Permanent MUTE is NEVER broken even by +20 GiB surge and 512 MiB free space!
        let muted_rec = mute_usn_advisory_path_at(
            &mut store,
            "C:",
            ollama_path,
            Some(recipe_key),
            2 * GIB,
            T0 + 60_000,
        )
        .unwrap();
        assert_eq!(muted_rec.cooldown_until_ms, i64::MAX);

        let extreme_alert = make_alert(
            "a-extreme",
            "C:",
            T0 + 100_000,
            512 * 1024 * 1024,
            vec![(ollama_path, (25 * GIB) as i64)],
        );
        let r_muted = evaluate_usn_alerts(
            std::slice::from_ref(&extreme_alert),
            &engine,
            None,
            None,
            &advisor_env,
            &store,
            &tracker,
            T0 + 100_000,
        )
        .unwrap();
        assert_eq!(r_muted.advisories.len(), 0);
        assert_eq!(r_muted.suppression_counts.suppressed_by_mute, 1);
        assert_eq!(r_muted.muted_path_count, 1);

        // Unmuting restores advisory visibility immediately.
        assert!(unmute_usn_advisory_key(&mut store, &muted_rec.cooldown_key).unwrap());
        let r_unmuted = evaluate_usn_alerts(
            &[extreme_alert],
            &engine,
            None,
            None,
            &advisor_env,
            &store,
            &tracker,
            T0 + 110_000,
        )
        .unwrap();
        assert_eq!(r_unmuted.advisories.len(), 1);
        assert!(!r_unmuted.advisories[0].is_escalated);
    }

    #[test]
    fn path_wide_ancestor_mute_suppresses_descendants_without_affecting_siblings() {
        let engine = compiled_builtin_engine();
        let advisor_env = UsnAdvisorEnvironment::from_env_context(&test_env_context());
        let mut store = UsnAdvisoryCooldownStore::open_in_memory().unwrap();
        let tracker = SelfMutationSuppressionTracker::default();

        mute_usn_advisory_path_at(&mut store, "C:", r"C:\Users\Alice\Work", None, 0, T0).unwrap();

        let alert = make_alert(
            "a-mute-anc",
            "C:",
            T0 + 1_000,
            2 * GIB,
            vec![
                (r"C:\Users\Alice\Work\Builds\TempOut", 10 * GIB as i64),
                (r"C:\Users\Alice\Work2\Builds\TempOut", 3 * GIB as i64),
            ],
        );

        let report = evaluate_usn_alerts(
            &[alert],
            &engine,
            None,
            None,
            &advisor_env,
            &store,
            &tracker,
            T0 + 1_000,
        )
        .unwrap();

        assert_eq!(report.suppression_counts.suppressed_by_mute, 1);
        assert_eq!(report.advisories.len(), 1);
        assert!(report.advisories[0].contributor_path.contains("Work2"));
    }

    #[test]
    fn self_suppression_blocks_active_and_60s_grace_without_bleeding_to_siblings() {
        let engine = compiled_builtin_engine();
        let advisor_env = UsnAdvisorEnvironment::from_env_context(&test_env_context());
        let store = UsnAdvisoryCooldownStore::open_in_memory().unwrap();
        let mut tracker = SelfMutationSuppressionTracker::default();

        let token = tracker.begin_mutation(
            SelfMutationKind::QuarantineWrite,
            &[r"D:\.DiskPulseQuarantine"],
            T0,
        );
        assert_eq!(tracker.active_count(), 1);

        let alert = make_alert(
            "a-self",
            "D:",
            T0 + 5_000,
            100 * GIB,
            vec![
                (r"D:\.DiskPulseQuarantine\q-123\payload", 4 * GIB as i64),
                // Sibling path with shared string prefix must NOT be falsely suppressed!
                (r"D:\.DiskPulseQuarantineOther\dump", 4 * GIB as i64),
            ],
        );

        // 1. Active mutation suppresses exact & descendant paths, keeps sibling.
        let r_active = evaluate_usn_alerts(
            std::slice::from_ref(&alert),
            &engine,
            None,
            None,
            &advisor_env,
            &store,
            &tracker,
            T0 + 5_000,
        )
        .unwrap();
        assert_eq!(r_active.suppression_counts.suppressed_by_self_mutation, 1);
        assert_eq!(r_active.advisories.len(), 1);
        assert!(r_active.advisories[0]
            .contributor_path
            .contains(".DiskPulseQuarantineOther"));

        // 2. Finish mutation at T1 = T0 + 10_000; still suppressed at T1 + 59_999 ms.
        let t1 = T0 + 10_000;
        tracker.finish_mutation(token, t1);
        assert_eq!(tracker.active_count(), 0);
        assert_eq!(tracker.active_grace_count(t1 + 59_999), 1);

        let r_grace = evaluate_usn_alerts(
            std::slice::from_ref(&alert),
            &engine,
            None,
            None,
            &advisor_env,
            &store,
            &tracker,
            t1 + USN_SELF_SUPPRESSION_GRACE_MS - 1,
        )
        .unwrap();
        assert_eq!(r_grace.suppression_counts.suppressed_by_self_mutation, 1);
        assert_eq!(r_grace.advisories.len(), 1);

        // 3. At T1 + 60_000 ms grace period expires -> both contributors now surface.
        let r_expired = evaluate_usn_alerts(
            &[alert],
            &engine,
            None,
            None,
            &advisor_env,
            &store,
            &tracker,
            t1 + USN_SELF_SUPPRESSION_GRACE_MS,
        )
        .unwrap();
        assert_eq!(r_expired.suppression_counts.suppressed_by_self_mutation, 0);
        assert_eq!(r_expired.advisories.len(), 2);
    }

    #[test]
    fn desktop_state_raii_self_suppression_guard_and_dedup_sorting_work_end_to_end() {
        let (state, temp_root) = make_test_desktop_state();
        let advisor_env = UsnAdvisorEnvironment::from_env_context(&test_env_context());

        let guard = state.begin_self_mutation_suppression_at(
            SelfMutationKind::ImColdArchive,
            &[r"D:\DiskPulseArchive"],
            T0,
        );
        assert!(state.is_usn_path_self_suppressed_at(
            r"D:\DiskPulseArchive\wechat_v3\ab12cd34\batch-1\FileStorage\Video",
            T0 + 1_000
        ));

        let alert_10m = make_alert(
            "a-10m",
            "C:",
            T0 + 2_000,
            30 * GIB,
            vec![
                (
                    r"C:\Users\Alice\AppData\Local\npm-cache\_cacache\a",
                    2 * GIB as i64,
                ),
                (
                    r"C:\Users\Alice\AppData\Local\Temp\shrinking",
                    -(500 * 1024 * 1024),
                ),
            ],
        );
        let alert_1h = UsnSurgeAlert {
            window_kind: SurgeWindowKind::OneHour,
            ..make_alert(
                "a-1h",
                "C:",
                T0 + 3_000,
                30 * GIB,
                vec![(
                    r"C:\Users\Alice\AppData\Local\npm-cache\_cacache\b",
                    4 * GIB as i64,
                )],
            )
        };
        let alert_d = make_alert(
            "a-d",
            "D:",
            T0 + 3_000,
            100 * GIB,
            vec![(r"D:\DiskPulseArchive\wechat_v3\batch-1", 5 * GIB as i64)],
        );
        let mut acked = make_alert(
            "a-acked",
            "C:",
            T0 + 3_000,
            30 * GIB,
            vec![(r"C:\Users\Alice\Downloads\IgnoredAck", 9 * GIB as i64)],
        );
        acked.acknowledged = true;

        let report = state
            .evaluate_usn_surge_advisories_at(
                &[alert_10m, alert_1h, alert_d, acked],
                Some(&advisor_env),
                T0 + 4_000,
            )
            .unwrap();

        // `a-d` suppressed by active guard, `a-acked` skipped, negative delta skipped, and
        // `a-10m` + `a-1h` deduplicated on the same `npm-cache` cooldown key keeping 4 GiB.
        assert_eq!(report.suppression_counts.suppressed_by_self_mutation, 1);
        assert_eq!(report.suppression_counts.skipped_non_positive_delta, 1);
        assert_eq!(report.advisories.len(), 1);
        assert_eq!(report.advisories[0].delta_bytes, 4 * GIB);
        assert_eq!(report.advisories[0].alert_id, "a-1h");

        // Finish guard at T0 + 10_000 -> suppressed during 60s grace, unsuppressed at +60_000ms.
        guard.finish_at(T0 + 10_000);
        assert!(state
            .is_usn_path_self_suppressed_at(r"D:\DiskPulseArchive\wechat_v3\batch-1", T0 + 69_999));
        assert!(!state
            .is_usn_path_self_suppressed_at(r"D:\DiskPulseArchive\wechat_v3\batch-1", T0 + 70_000));

        let _ = std::fs::remove_dir_all(&temp_root);
    }

    #[test]
    fn distinguishes_wsl_packages_custom_env_adapters_and_non_onedrive_cloud_roots() {
        let mut env = test_env_context();
        env.set("OLLAMA_MODELS", r"D:\CustomAI\OllamaModels");
        let rule_set = load_rules_from_dir(&repo_rules_dir(), RuleSource::Builtin)
            .expect("load builtin rules");
        let engine = CompiledRuleEngine::compile(rule_set, env.clone()).expect("compile rules");
        let advisor_env = UsnAdvisorEnvironment::from_env_context(&env);
        let mut store = UsnAdvisoryCooldownStore::open_in_memory().unwrap();
        let tracker = SelfMutationSuppressionTracker::default();

        let alert = make_alert(
            "a-boundaries",
            "C:",
            T0,
            30 * GIB,
            vec![
                // WSL2 Ubuntu package LocalState -> DockerWslSlim
                (
                    r"C:\Users\Alice\AppData\Local\Packages\CanonicalGroupLimited.Ubuntu22.04LTS_79rhkp1fndgsc\LocalState",
                    5 * GIB as i64,
                ),
                // Non-WSL Store app under LocalAppData\Packages -> ReadOnlyGuidance (NOT DockerWslSlim)
                (
                    r"C:\Users\Alice\AppData\Local\Packages\Microsoft.WindowsCalculator_8wekyb3d8bbwe\LocalState",
                    2 * GIB as i64,
                ),
                // Non-OneDrive cloud sync root (Dropbox) -> ReadOnlyGuidance (NOT OneDriveDehydrate)
                (r"C:\Users\Alice\Dropbox\SharedMedia", 3 * GIB as i64),
                // Anti-cheat dir -> ReadOnlyGuidance
                (r"C:\Program Files\Riot Vanguard\Logs", 2 * GIB as i64),
            ],
        );
        let alert_d = make_alert(
            "a-custom-env",
            "D:",
            T0,
            100 * GIB,
            vec![(r"D:\CustomAI\OllamaModels\blobs", 9 * GIB as i64)],
        );

        let report = evaluate_usn_alerts(
            &[alert, alert_d],
            &engine,
            None,
            None,
            &advisor_env,
            &store,
            &tracker,
            T0,
        )
        .unwrap();

        let find = |substr: &str| {
            report
                .advisories
                .iter()
                .find(|a| a.contributor_path.contains(substr))
                .unwrap_or_else(|| panic!("missing advisory for {substr}"))
        };

        assert_eq!(
            find("Ubuntu22.04LTS").suggested_recipe_kind,
            Some(RecipeKind::DockerWslSlim)
        );
        assert_eq!(
            find("WindowsCalculator").action_kind,
            UsnAdvisoryActionKind::ReadOnlyGuidance
        );
        assert_eq!(find("WindowsCalculator").suggested_recipe_kind, None);
        assert_eq!(
            find("Dropbox").action_kind,
            UsnAdvisoryActionKind::ReadOnlyGuidance
        );
        assert_eq!(find("Dropbox").suggested_recipe_kind, None);
        assert_eq!(
            find("Riot Vanguard").action_kind,
            UsnAdvisoryActionKind::ReadOnlyGuidance
        );
        assert_eq!(
            find("CustomAI").suggested_recipe_kind,
            Some(RecipeKind::ConfigAwareRelocate)
        );
        assert_eq!(
            find("CustomAI").config_adapter_id,
            Some(ConfigAdapterId::Ollama)
        );

        // Verify unmute_usn_advisory_path helper roundtrip
        mute_usn_advisory_path_at(
            &mut store,
            "D:",
            r"D:\CustomAI\OllamaModels",
            None,
            9 * GIB,
            T0,
        )
        .unwrap();
        assert!(
            unmute_usn_advisory_path(&mut store, "D:", r"D:\CustomAI\OllamaModels", None).unwrap()
        );
        assert!(
            !unmute_usn_advisory_path(&mut store, "D:", r"D:\CustomAI\OllamaModels", None).unwrap()
        );
    }

    struct MockServiceAlertBackend {
        kind: std::sync::Mutex<BackendKind>,
        alerts: std::sync::Mutex<Vec<UsnSurgeAlert>>,
        telemetry_error: std::sync::Mutex<Option<String>>,
    }

    impl MockServiceAlertBackend {
        fn new(kind: BackendKind, alerts: Vec<UsnSurgeAlert>) -> Self {
            Self {
                kind: std::sync::Mutex::new(kind),
                alerts: std::sync::Mutex::new(alerts),
                telemetry_error: std::sync::Mutex::new(None),
            }
        }
    }

    impl PrivilegedBackend for MockServiceAlertBackend {
        fn backend_kind(&self) -> BackendKind {
            *self.kind.lock().unwrap()
        }

        fn ping(&self, _user_ctx: &UserContext) -> Result<PongInfo, IpcError> {
            Ok(PongInfo {
                helper_pid: std::process::id(),
                helper_version: "1.8.0-test".to_string(),
                is_elevated: false,
                uptime_ms: 1_000,
                idle_timeout_ms: 0,
                remaining_idle_ms: 0,
                capabilities: Vec::new(),
            })
        }

        fn scan_volume(
            &self,
            _user_ctx: &UserContext,
            _request: &ScanVolumeIpcRequest,
        ) -> Result<ScanVolumeIpcOutput, IpcError> {
            Err(IpcError::new(
                IpcErrorCode::UnsupportedCommand,
                "unused in usn_advisor test",
            ))
        }

        fn collect_software_inventory(
            &self,
            _user_ctx: &UserContext,
        ) -> Result<InstalledSoftwareInventoryPayload, IpcError> {
            Ok(InstalledSoftwareInventoryPayload {
                json: "{}".to_string(),
            })
        }

        fn status(&self) -> HelperStatus {
            HelperStatus::stopped(self.backend_kind(), 0)
        }

        fn shutdown(&self) -> Result<(), IpcError> {
            Ok(())
        }

        fn query_usn_telemetry(
            &self,
            _user_ctx: &UserContext,
            volume: Option<&str>,
        ) -> Result<UsnTelemetrySnapshot, IpcError> {
            if let Some(err_msg) = self.telemetry_error.lock().unwrap().clone() {
                return Err(IpcError::new(IpcErrorCode::InternalError, err_msg));
            }
            let alerts: Vec<UsnSurgeAlert> = self
                .alerts
                .lock()
                .unwrap()
                .iter()
                .filter(|a| match volume {
                    Some(v) => a.volume.eq_ignore_ascii_case(v),
                    None => true,
                })
                .cloned()
                .collect();
            Ok(UsnTelemetrySnapshot {
                volumes: Vec::new(),
                alerts,
                service_memory_working_set_bytes: 16 * 1024 * 1024,
                service_uptime_ms: 60_000,
                collected_at_ms: T0,
            })
        }
    }

    fn init_desktop_state_for_e64b(
        tag: &str,
        backend: Arc<dyn PrivilegedBackend>,
        env: EnvContext,
    ) -> (PathBuf, DesktopState) {
        let temp_root = std::env::temp_dir().join(format!(
            "diskpulse_{tag}_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp_root).unwrap();
        let data_dir = DataDirResolution {
            root: temp_root.clone(),
            mode: DataDirMode::Portable,
            portable_candidate: temp_root.clone(),
            fallback_reason: None,
        };
        let user_ctx = UserContext {
            username: Some("Alice".to_string()),
            user_profile: env
                .get("USERPROFILE")
                .unwrap_or(r"C:\Users\Alice")
                .to_string(),
            user_sid: "S-1-5-21-1000".to_string(),
            local_app_data: env
                .get("LOCALAPPDATA")
                .unwrap_or(r"C:\Users\Alice\AppData\Local")
                .to_string(),
            user_env_overrides: BTreeMap::new(),
        };
        let state = DesktopState::initialize_with(
            "1.8.0-test".to_string(),
            data_dir,
            &repo_rules_dir(),
            env,
            user_ctx,
            false,
            backend,
        )
        .expect("init desktop state");
        (temp_root, state)
    }

    #[test]
    fn e64b_list_snooze_mute_unmute_commands_and_offline_resilience() {
        let env = test_env_context();
        let backend = Arc::new(MockServiceAlertBackend::new(
            BackendKind::WindowsService,
            vec![
                make_alert(
                    "c-surge-1",
                    "C:",
                    T0,
                    30 * GIB,
                    vec![(r"C:\Users\Alice\AppData\Local\npm-cache", 3 * GIB as i64)],
                ),
                make_alert(
                    "d-surge-1",
                    "D:",
                    T0,
                    80 * GIB,
                    vec![(r"D:\Scratch\UnknownDump", 4 * GIB as i64)],
                ),
            ],
        ));
        let (temp_root, state) = init_desktop_state_for_e64b(
            "e64b_commands",
            Arc::clone(&backend) as Arc<dyn PrivilegedBackend>,
            env,
        );

        // 1. Online list returns both volumes' strictly read-only advisories.
        let full = state
            .list_usn_governance_advisories_at(&ListUsnGovernanceAdvisoriesRequest::default(), T0)
            .unwrap();
        assert!(full.sentinel_connected);
        assert_eq!(full.telemetry_error, None);
        assert_eq!(full.active_alert_count, 2);
        assert_eq!(full.advisories.len(), 2);
        assert!(full.read_only_advisory_only);
        assert!(full.advisories.iter().all(|a| a.read_only_advisory));

        // 2. Volume-filtered list only returns C:.
        let only_c = state
            .list_usn_governance_advisories_at(
                &ListUsnGovernanceAdvisoriesRequest {
                    volume: Some("c:".to_string()),
                    include_cooldowns: true,
                },
                T0,
            )
            .unwrap();
        assert_eq!(only_c.active_alert_count, 1);
        assert_eq!(only_c.advisories.len(), 1);
        assert_eq!(only_c.advisories[0].volume, "C:");
        let c_adv = only_c.advisories[0].clone();

        // 3. Snooze (6h preset) suppresses advisory during window and expires at +6h.
        let snoozed = state
            .snooze_usn_advisory_at(
                &SnoozeUsnAdvisoryRequest {
                    volume: c_adv.volume.clone(),
                    path_prefix: c_adv.matched_prefix.clone(),
                    suggested_recipe_kind: c_adv.cooldown_recipe_key.clone(),
                    preset: Some(UsnAdvisorySnoozePreset::Hours6),
                    action_taken: None,
                    baseline_delta_bytes: c_adv.delta_bytes,
                },
                T0,
            )
            .unwrap();
        assert_eq!(snoozed.action_taken, UsnAdvisoryActionTaken::Snoozed);
        assert_eq!(snoozed.cooldown_until_ms, T0 + USN_ADVISORY_SNOOZE_6H_MS);
        assert!(!snoozed.is_muted);

        let during_snooze = state
            .list_usn_governance_advisories_at(
                &ListUsnGovernanceAdvisoriesRequest {
                    volume: Some("C:".to_string()),
                    include_cooldowns: true,
                },
                T0 + USN_ADVISORY_SNOOZE_6H_MS - 1,
            )
            .unwrap();
        assert!(during_snooze.advisories.is_empty());
        assert_eq!(during_snooze.suppression_counts.suppressed_by_cooldown, 1);
        assert_eq!(during_snooze.active_cooldown_count, 1);
        assert_eq!(during_snooze.active_cooldowns.len(), 1);

        let after_snooze = state
            .list_usn_governance_advisories_at(
                &ListUsnGovernanceAdvisoriesRequest {
                    volume: Some("C:".to_string()),
                    include_cooldowns: false,
                },
                T0 + USN_ADVISORY_SNOOZE_6H_MS,
            )
            .unwrap();
        assert_eq!(after_snooze.advisories.len(), 1);
        assert!(after_snooze.active_cooldowns.is_empty());

        // 4. snooze_usn_advisory supports Applied / Dismissed (24h) and rejects Muted / mismatched drive.
        let applied = state
            .snooze_usn_advisory_at(
                &SnoozeUsnAdvisoryRequest {
                    volume: c_adv.volume.clone(),
                    path_prefix: c_adv.matched_prefix.clone(),
                    suggested_recipe_kind: c_adv.cooldown_recipe_key.clone(),
                    preset: Some(UsnAdvisorySnoozePreset::Days7),
                    action_taken: Some(UsnAdvisoryActionTaken::Applied),
                    baseline_delta_bytes: c_adv.delta_bytes,
                },
                T0,
            )
            .unwrap();
        assert_eq!(applied.action_taken, UsnAdvisoryActionTaken::Applied);
        assert_eq!(
            applied.cooldown_until_ms,
            T0 + DEFAULT_USN_ADVISORY_COOLDOWN_MS
        );

        let err_muted = state
            .snooze_usn_advisory_at(
                &SnoozeUsnAdvisoryRequest {
                    volume: "C:".to_string(),
                    path_prefix: c_adv.matched_prefix.clone(),
                    suggested_recipe_kind: c_adv.cooldown_recipe_key.clone(),
                    preset: None,
                    action_taken: Some(UsnAdvisoryActionTaken::Muted),
                    baseline_delta_bytes: 0,
                },
                T0,
            )
            .unwrap_err();
        assert_eq!(err_muted.code, "invalid_request");

        let err_mismatch = state
            .mute_usn_advisory_path_at(
                &MuteUsnAdvisoryPathRequest {
                    volume: "C:".to_string(),
                    path_prefix: r"D:\Scratch\UnknownDump".to_string(),
                    suggested_recipe_kind: None,
                    baseline_delta_bytes: 0,
                },
                T0,
            )
            .unwrap_err();
        assert_eq!(err_mismatch.code, "invalid_request");

        // 5. Path-wide mute suppresses even under +10 GiB surge & < 1 GiB free space, and survives
        //    both Sentinel disconnect and telemetry IPC error so Settings can always unmute.
        let muted = state
            .mute_usn_advisory_path_at(
                &MuteUsnAdvisoryPathRequest {
                    volume: "D:".to_string(),
                    path_prefix: r"D:\Scratch".to_string(),
                    suggested_recipe_kind: None,
                    baseline_delta_bytes: 4 * GIB,
                },
                T0,
            )
            .unwrap();
        assert!(muted.is_muted);
        assert_eq!(muted.suggested_recipe_kind, USN_MUTE_ALL_RECIPES_KEY);
        assert_eq!(muted.cooldown_until_ms, i64::MAX);

        backend.alerts.lock().unwrap().push(make_alert(
            "d-surge-extreme",
            "D:",
            T0 + 60_000,
            500 * 1024 * 1024,
            vec![(r"D:\Scratch\UnknownDump\Nested", 14 * GIB as i64)],
        ));
        let d_muted = state
            .list_usn_governance_advisories_at(
                &ListUsnGovernanceAdvisoriesRequest {
                    volume: Some("D:".to_string()),
                    include_cooldowns: true,
                },
                T0 + 60_000,
            )
            .unwrap();
        assert!(d_muted.advisories.is_empty());
        assert_eq!(d_muted.muted_path_count, 1);
        assert_eq!(d_muted.muted_paths.len(), 1);
        assert_eq!(d_muted.muted_paths[0].cooldown_key, muted.cooldown_key);

        // Simulate transient telemetry IPC error -> still returns muted_paths.
        *backend.telemetry_error.lock().unwrap() = Some("pipe busy".to_string());
        let err_resilient = state
            .list_usn_governance_advisories_at(&ListUsnGovernanceAdvisoriesRequest::default(), T0)
            .unwrap();
        assert!(!err_resilient.sentinel_connected);
        assert_eq!(err_resilient.telemetry_error.as_deref(), Some("pipe busy"));
        assert_eq!(err_resilient.muted_paths.len(), 1);
        *backend.telemetry_error.lock().unwrap() = None;

        // Simulate Sentinel switched off (OnDemandHelper) -> still returns muted_paths.
        *backend.kind.lock().unwrap() = BackendKind::OnDemandHelper;
        let offline = state
            .list_usn_governance_advisories_at(&ListUsnGovernanceAdvisoriesRequest::default(), T0)
            .unwrap();
        assert!(!offline.sentinel_connected);
        assert_eq!(offline.telemetry_error, None);
        assert_eq!(offline.muted_paths.len(), 1);
        *backend.kind.lock().unwrap() = BackendKind::WindowsService;

        // 6. Unmute by cooldown_key AND by (volume, path_prefix) both restore advisories.
        let unmuted_by_key = state
            .unmute_usn_advisory_path(&UnmuteUsnAdvisoryPathRequest {
                cooldown_key: Some(muted.cooldown_key.clone()),
                ..Default::default()
            })
            .unwrap();
        assert!(unmuted_by_key.removed);
        assert_eq!(unmuted_by_key.cooldown_key, muted.cooldown_key);

        let restored = state
            .list_usn_governance_advisories_at(
                &ListUsnGovernanceAdvisoriesRequest {
                    volume: Some("D:".to_string()),
                    include_cooldowns: true,
                },
                T0 + 60_000,
            )
            .unwrap();
        assert_eq!(restored.advisories.len(), 2);
        assert_eq!(restored.advisories[0].delta_bytes, 14 * GIB);
        assert_eq!(restored.advisories[1].delta_bytes, 4 * GIB);
        assert_eq!(restored.muted_path_count, 0);

        // Re-mute and unmute via (volume, path_prefix).
        state
            .mute_usn_advisory_path_at(
                &MuteUsnAdvisoryPathRequest {
                    volume: "D:".to_string(),
                    path_prefix: r"D:\Scratch".to_string(),
                    suggested_recipe_kind: None,
                    baseline_delta_bytes: 0,
                },
                T0 + 60_000,
            )
            .unwrap();
        let unmuted_by_path = state
            .unmute_usn_advisory_path(&UnmuteUsnAdvisoryPathRequest {
                volume: Some("d:".to_string()),
                path_prefix: Some(r"D:\Scratch\".to_string()),
                ..Default::default()
            })
            .unwrap();
        assert!(unmuted_by_path.removed);
        let unmuted_again = state
            .unmute_usn_advisory_path(&UnmuteUsnAdvisoryPathRequest {
                volume: Some("D:".to_string()),
                path_prefix: Some(r"D:\Scratch".to_string()),
                ..Default::default()
            })
            .unwrap();
        assert!(!unmuted_again.removed);

        let err_empty = state
            .unmute_usn_advisory_path(&UnmuteUsnAdvisoryPathRequest::default())
            .unwrap_err();
        assert_eq!(err_empty.code, "invalid_request");

        let _ = std::fs::remove_dir_all(&temp_root);
    }

    #[test]
    fn e64b_inspect_sentinel_surge_and_notify_jumpable_summary_suppression_escalation_and_zero_auto_delete(
    ) {
        use crate::notifier::{DesktopNotificationSeverity, DesktopNotifier, NotificationBackend};
        use crate::state::SentinelSurgeCheckOutcome;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct RecordingNotifyBackend {
            calls: AtomicUsize,
            sent: std::sync::Mutex<Vec<(String, String, DesktopNotificationSeverity)>>,
        }
        impl NotificationBackend for RecordingNotifyBackend {
            fn show(
                &self,
                _hwnd: isize,
                _is_modify: bool,
                title: &str,
                body: &str,
                severity: DesktopNotificationSeverity,
            ) -> Result<(), String> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.sent
                    .lock()
                    .unwrap()
                    .push((title.to_string(), body.to_string(), severity));
                Ok(())
            }
            fn remove(&self, _hwnd: isize) {}
        }

        // Create real files inside a real sandbox folder pointed to by %TEMP% so we can prove
        // empirically that USN surge inspection & notifications NEVER auto-delete or touch files.
        let sandbox_profile = std::env::temp_dir().join(format!(
            "diskpulse_e64b_profile_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let real_temp_dir = sandbox_profile.join("AppData").join("Local").join("Temp");
        std::fs::create_dir_all(&real_temp_dir).unwrap();
        let file_a = real_temp_dir.join("active-model-download.part");
        let file_b = real_temp_dir.join("compile-trace.log");
        std::fs::write(&file_a, b"do-not-auto-delete-active-download").unwrap();
        std::fs::write(&file_b, b"do-not-auto-delete-build-log").unwrap();

        let profile_str = sandbox_profile.to_string_lossy().to_string();
        let local_app_str = sandbox_profile
            .join("AppData")
            .join("Local")
            .to_string_lossy()
            .to_string();
        let roaming_str = sandbox_profile
            .join("AppData")
            .join("Roaming")
            .to_string_lossy()
            .to_string();
        let temp_str = real_temp_dir.to_string_lossy().to_string();
        let vol = normalize_volume(&temp_str[..2]).unwrap();

        let mut env = EnvContext::from_user_profile(&profile_str);
        env.set("SYSTEMDRIVE", &vol);
        env.set("SYSTEMROOT", format!(r"{vol}\Windows"));
        env.set("WINDIR", format!(r"{vol}\Windows"));
        env.set("LOCALAPPDATA", &local_app_str);
        env.set("APPDATA", &roaming_str);
        env.set("PROGRAMFILES", format!(r"{vol}\Program Files"));
        env.set("PROGRAMFILES(X86)", format!(r"{vol}\Program Files (x86)"));
        env.set("PROGRAMDATA", format!(r"{vol}\ProgramData"));
        env.set("TEMP", &temp_str);
        env.set("TMP", &temp_str);

        let backend = Arc::new(MockServiceAlertBackend::new(
            BackendKind::WindowsService,
            vec![make_alert(
                "surge-1",
                &vol,
                T0,
                25 * GIB,
                vec![(&temp_str, 3 * GIB as i64)],
            )],
        ));
        let (temp_root, state) = init_desktop_state_for_e64b(
            "e64b_notify",
            Arc::clone(&backend) as Arc<dyn PrivilegedBackend>,
            env,
        );
        let notify = Arc::new(RecordingNotifyBackend {
            calls: AtomicUsize::new(0),
            sent: std::sync::Mutex::new(Vec::new()),
        });
        state.set_notifier_for_test(Arc::new(DesktopNotifier::with_backend(
            Arc::clone(&notify) as Arc<dyn NotificationBackend>,
            std::time::Duration::from_millis(20),
        )));

        // A. Fresh surge dispatches upgraded toast containing jumpable advisory summary.
        let out1 = state
            .inspect_sentinel_surge_and_notify_at(Some(0x30), false, false, T0)
            .unwrap();
        let first_summary = match out1 {
            SentinelSurgeCheckOutcome::AlertsPresent {
                active_alert_count,
                dispatched_toasts,
                toast_disabled,
                suppressed_by_advisor_count,
                advisory_summaries,
            } => {
                assert_eq!(active_alert_count, 1);
                assert_eq!(dispatched_toasts, 1);
                assert!(!toast_disabled);
                assert_eq!(suppressed_by_advisor_count, 0);
                assert_eq!(advisory_summaries.len(), 1);
                assert!(advisory_summaries[0].read_only_advisory);
                assert_eq!(
                    advisory_summaries[0].suggested_recipe_kind,
                    Some(RecipeKind::SoftwareSafeCache)
                );
                assert_eq!(
                    advisory_summaries[0].jump_target,
                    UsnAdvisoryJumpTargetKind::InspectorRecipePreflight
                );
                assert_eq!(advisory_summaries[0].action_label, "预检安全缓存清理");
                advisory_summaries[0].clone()
            }
            other => panic!("expected AlertsPresent, got {other:?}"),
        };
        {
            let sent = notify.sent.lock().unwrap();
            assert_eq!(sent.len(), 1);
            assert!(sent[0].0.contains(&vol));
            assert!(sent[0].1.contains("建议：预检安全缓存清理"));
            assert!(sent[0].1.contains("仅建议不自动删"));
        }

        // B. Snooze suppresses a subsequent moderate alert, but +5 GiB escalation breaks cooldown
        //    with a high-priority advisory summary and upgraded title.
        state
            .snooze_usn_advisory_at(
                &SnoozeUsnAdvisoryRequest {
                    volume: first_summary.volume.clone(),
                    path_prefix: first_summary.matched_prefix.clone(),
                    suggested_recipe_kind: first_summary.cooldown_recipe_key.clone(),
                    preset: Some(UsnAdvisorySnoozePreset::Hours24),
                    action_taken: None,
                    baseline_delta_bytes: 3 * GIB,
                },
                T0 + 1_000,
            )
            .unwrap();

        *backend.alerts.lock().unwrap() = vec![make_alert(
            "surge-snoozed-2",
            &vol,
            T0 + 60_000,
            24 * GIB,
            vec![(&temp_str, 4 * GIB as i64)], // +1 GiB < +5 GiB threshold
        )];
        let out2 = state
            .inspect_sentinel_surge_and_notify_at(Some(0x30), false, false, T0 + 60_000)
            .unwrap();
        match out2 {
            SentinelSurgeCheckOutcome::AlertsPresent {
                active_alert_count,
                dispatched_toasts,
                suppressed_by_advisor_count,
                advisory_summaries,
                ..
            } => {
                assert_eq!(active_alert_count, 1);
                assert_eq!(dispatched_toasts, 0);
                assert_eq!(suppressed_by_advisor_count, 1);
                assert!(advisory_summaries.is_empty());
            }
            other => panic!("expected suppressed AlertsPresent, got {other:?}"),
        }

        *backend.alerts.lock().unwrap() = vec![make_alert(
            "surge-escalated-3",
            &vol,
            T0 + 120_000,
            20 * GIB,
            vec![(&temp_str, 9 * GIB as i64)], // +6 GiB >= +5 GiB escalation override!
        )];
        let out3 = state
            .inspect_sentinel_surge_and_notify_at(Some(0x30), false, false, T0 + 120_000)
            .unwrap();
        match out3 {
            SentinelSurgeCheckOutcome::AlertsPresent {
                dispatched_toasts,
                advisory_summaries,
                ..
            } => {
                assert_eq!(dispatched_toasts, 1);
                assert_eq!(advisory_summaries.len(), 1);
                assert!(advisory_summaries[0].is_escalated);
                assert_eq!(advisory_summaries[0].priority, UsnAdvisoryPriority::High);
                assert_eq!(
                    advisory_summaries[0].escalation_reason,
                    Some(UsnAdvisoryEscalationReason::DeltaSurgeExceeded)
                );
                assert!(advisory_summaries[0].read_only_advisory);
            }
            other => panic!("expected escalated AlertsPresent, got {other:?}"),
        }
        {
            let sent = notify.sent.lock().unwrap();
            assert_eq!(sent.len(), 2);
            assert!(sent[1].0.contains("高优预警"));
            assert!(sent[1].1.contains("仅建议不自动删"));
        }

        // C. Permanent mute suppresses toast permanently even under +12 GiB & < 1 GiB free space.
        let muted = state
            .mute_usn_advisory_path_at(
                &MuteUsnAdvisoryPathRequest {
                    volume: vol.clone(),
                    path_prefix: temp_str.clone(),
                    suggested_recipe_kind: None,
                    baseline_delta_bytes: 9 * GIB,
                },
                T0 + 180_000,
            )
            .unwrap();
        *backend.alerts.lock().unwrap() = vec![make_alert(
            "surge-muted-4",
            &vol,
            T0 + 240_000,
            512 * 1024 * 1024,
            vec![(&temp_str, 21 * GIB as i64)],
        )];
        let out4 = state
            .inspect_sentinel_surge_and_notify_at(Some(0x30), false, false, T0 + 240_000)
            .unwrap();
        match out4 {
            SentinelSurgeCheckOutcome::AlertsPresent {
                dispatched_toasts,
                suppressed_by_advisor_count,
                advisory_summaries,
                ..
            } => {
                assert_eq!(dispatched_toasts, 0);
                assert_eq!(suppressed_by_advisor_count, 1);
                assert!(advisory_summaries.is_empty());
            }
            other => panic!("expected muted AlertsPresent, got {other:?}"),
        }

        // D. Unmute + active DiskPulse self-mutation suppresses toast during operation and 60s
        //    grace window, resuming cleanly once grace expires.
        state
            .unmute_usn_advisory_path(&UnmuteUsnAdvisoryPathRequest {
                cooldown_key: Some(muted.cooldown_key),
                ..Default::default()
            })
            .unwrap();
        // Also remove the earlier snooze cooldown key so only self-suppression applies.
        state
            .unmute_usn_advisory_path(&UnmuteUsnAdvisoryPathRequest {
                cooldown_key: Some(first_summary.cooldown_key),
                ..Default::default()
            })
            .unwrap();

        let guard = state.begin_self_mutation_suppression_at(
            SelfMutationKind::QuarantineWrite,
            &[&temp_str],
            T0 + 300_000,
        );
        *backend.alerts.lock().unwrap() = vec![make_alert(
            "surge-self-5",
            &vol,
            T0 + 305_000,
            25 * GIB,
            vec![(&temp_str, 4 * GIB as i64)],
        )];
        let out5 = state
            .inspect_sentinel_surge_and_notify_at(Some(0x30), false, false, T0 + 305_000)
            .unwrap();
        match out5 {
            SentinelSurgeCheckOutcome::AlertsPresent {
                dispatched_toasts,
                suppressed_by_advisor_count,
                advisory_summaries,
                ..
            } => {
                assert_eq!(dispatched_toasts, 0);
                assert_eq!(suppressed_by_advisor_count, 1);
                assert!(advisory_summaries.is_empty());
            }
            other => panic!("expected self-suppressed AlertsPresent, got {other:?}"),
        }

        guard.finish_at(T0 + 310_000);
        // Still inside 60s grace window at T0 + 369_999.
        let out5_grace = state
            .inspect_sentinel_surge_and_notify_at(Some(0x30), false, false, T0 + 369_999)
            .unwrap();
        match out5_grace {
            SentinelSurgeCheckOutcome::AlertsPresent {
                dispatched_toasts,
                suppressed_by_advisor_count,
                ..
            } => {
                assert_eq!(dispatched_toasts, 0);
                assert_eq!(suppressed_by_advisor_count, 1);
            }
            other => panic!("expected grace-suppressed AlertsPresent, got {other:?}"),
        }
        // Grace expired at T0 + 370_000 -> dispatches toast with jumpable summary.
        let out6 = state
            .inspect_sentinel_surge_and_notify_at(Some(0x30), false, false, T0 + 370_000)
            .unwrap();
        match out6 {
            SentinelSurgeCheckOutcome::AlertsPresent {
                dispatched_toasts,
                suppressed_by_advisor_count,
                advisory_summaries,
                ..
            } => {
                assert_eq!(dispatched_toasts, 1);
                assert_eq!(suppressed_by_advisor_count, 0);
                assert_eq!(advisory_summaries.len(), 1);
                assert!(advisory_summaries[0].read_only_advisory);
            }
            other => panic!("expected post-grace AlertsPresent, got {other:?}"),
        }

        // Hard red-line proof: ZERO files in the surging directory were deleted, modified, or
        // quarantined across all inspections, escalations, and notifications!
        assert_eq!(
            std::fs::read(&file_a).unwrap(),
            b"do-not-auto-delete-active-download"
        );
        assert_eq!(
            std::fs::read(&file_b).unwrap(),
            b"do-not-auto-delete-build-log"
        );
        let q_store = core_actions::QuarantineStore::open_in_data_dir(state.data_dir()).unwrap();
        assert!(q_store
            .list(&core_actions::QuarantineFilter::default())
            .unwrap()
            .is_empty());

        let _ = std::fs::remove_dir_all(&sandbox_profile);
        let _ = std::fs::remove_dir_all(&temp_root);
    }
}
