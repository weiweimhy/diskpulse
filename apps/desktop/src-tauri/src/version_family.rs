//! Desktop-side `VersionFamilyAdapter` old-version governance & `AttributedData` executable
//! drill-down (`E5.5a`, Spec 09 §8 & §10.1).
//!
//! Capabilities:
//! 1. `discover_version_families`: zero-secondary-walk in-memory discovery of 4 multi-version
//!    families (JetBrains / Electron-Squirrel / IM·Browser / SDK·Runtime) with multi-signal
//!    active-version hard protection, `< 2` version family rejection, ignore-list filtering, and
//!    elevation advisory for machine-wide `Program Files` directories.
//! 2. `RecipeKind::VersionFamilyQuarantine`: strictly quarantine-only `ActionPlan` (rejects
//!    `DirectDelete` with `direct_delete_not_allowed`, forcibly strips/blocks any `ProtectedActive`
//!    bypass attempt, enforces `default_enabled = false` on `ImBrowser` and `SdkRuntime`, routes
//!    machine-wide paths through `ExecuteQuarantineAction`, and persists
//!    `AuditActionType::VersionFamilyQuarantine`).
//! 3. `inspect_software_attributed_data`: read-only drill-down of Top 20 largest subdirectories
//!    under a software group's `SoftwareEntryRole::AttributedData` roots with local structural
//!    profile (Top 3 extensions, latest mtime, reparse tag label), V1.7 adapter cross-matching
//!    (`VersionFamily` / `ImColdMediaArchive` / `ConfigAwareRelocate` / `OneDriveDehydrate` /
//!    `WofInPlaceCompress`), and `SoftwareAdapterMetadataDto` capability card — keeping unmatched
//!    subdirectories strictly 🟣 `Unknown` and NEVER auto-promoting them to 🟢 `Safe`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

use core_actions::{
    discover_onedrive_sync_roots, is_permission_denied_action_error,
    path_requires_elevation_for_mutation, probe_config_adapter_with, ConfigAdapterId,
    ConfigAdapterProbeItem, ConfigRelocateAvailability, ConfigRelocateDeps, ConfigRelocateEnv,
    ImArchiveAppKind, LockCheckOptions, LockInspector, MockEnvBroadcaster, MockLockInspector,
    MockProcessNameProbe, MockVolumeProbe, OneDriveSyncRootInfo, PathGuard, QuarantineManager,
    QuarantineModePolicy, QuarantineStore, VolumeProbe, WindowsEnvRegistryStore,
};
use core_mft::{
    is_cloud_reparse_tag, is_name_surrogate_reparse_tag, DirectoryTree, NodeId,
    IO_REPARSE_TAG_APPEXECLINK, IO_REPARSE_TAG_LX_SYMLINK, IO_REPARSE_TAG_MOUNT_POINT,
    IO_REPARSE_TAG_SYMLINK, IO_REPARSE_TAG_WOF,
};
use core_protocol::{compute_path_hash, normalize_path_for_hash, normalize_volume, CancelToken};
use core_rules::{
    collect_local_version_signals, discover_version_families, profile_directory_with_verifier,
    NoopSignatureVerifier, ProfileConfig, RuleCategory, VersionConfidence, VersionEntryDisposition,
    VersionFamilyActiveSignals, VersionFamilyDiscoveryConfig, VersionFamilyKind,
    VersionProtectionSignal, DEFAULT_JETBRAINS_RECENT_PROTECT_DAYS,
    DEFAULT_SDK_RECENT_PROTECT_DAYS, DEFAULT_VERSION_FAMILY_MIN_BYTES,
};
use serde::{Deserialize, Serialize};

use crate::actions::{
    compute_action_plan_fingerprint, current_epoch_ms_desktop, extract_drive_upper,
    format_bytes_rust, generate_plan_uuid_v4, ActionPlan, BatchCleanMode, CachedActionPlan,
    PlanLifecycleState, PlanReversibility, PlanStep, PlanStepKind, PlannedStepPayload,
    PreviewSoftwarePlanRequest, QuarantineStepArgs, SafeCacheStepOutcome, StepReceipt, StepStatus,
    DEFAULT_ACTION_PLAN_TTL_MS, PLAN_SETTLE_STEP_ID,
};
use crate::config_relocate::resolve_config_adapter_for_software_group;
use crate::dto::{
    encode_path_hash, find_ignored_descendants, is_path_ignored, CommandError, EstimateConfidence,
    EstimatedReclaimRange, RecipeKind, RiskStateDto,
};
use crate::software::{
    aggregate_software_usage, SoftwareAggregationRequest, SoftwareEntryRole, SoftwareUsageGroupDto,
};
use crate::state::DesktopState;

/// Default Top N subdirectories returned by `inspect_software_attributed_data` (Spec 09 §8.2).
pub const DEFAULT_ATTRIBUTED_DRILLDOWN_MAX_SUBDIRS: usize = 20;
const MAX_ATTRIBUTED_DRILLDOWN_SUBDIRS: usize = 50;
/// Minimum physical size (50 MiB) before a compressible binary/asset unknown subdir is offered as
/// a conservative `WofInPlaceCompress` candidate during `AttributedData` drill-down.
const ATTRIBUTED_WOF_MIN_BYTES: u64 = 50 * 1024 * 1024;

// ============================================================================
// Part A: `discover_version_families` & `VersionFamilyQuarantine` DTOs
// ============================================================================

/// Request payload for `discover_version_families` (Spec 09 §8.1 & §10.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoverVersionFamiliesRequest {
    pub volume: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family_kinds: Option<Vec<VersionFamilyKind>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jetbrains_recent_protect_days: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdk_recent_protect_days: Option<u32>,
}

/// Single version directory member returned by `discover_version_families`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionMemberDto {
    pub path_hash: String,
    pub path: String,
    pub dir_name: String,
    pub version_label: String,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub latest_modified_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days_since_modified: Option<u32>,
    pub disposition: VersionEntryDisposition,
    pub protection_signals: Vec<VersionProtectionSignal>,
    pub protection_reasons: Vec<String>,
    pub default_selected: bool,
    /// Strictly `true` (never mapped to `RiskLevel::Safe` or direct-delete).
    pub quarantine_only: bool,
    pub requires_elevation: bool,
    pub is_ignored: bool,
}

/// Aggregated multi-version family returned by `discover_version_families`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionFamilyDto {
    pub family_id: String,
    pub family_kind: VersionFamilyKind,
    pub family_kind_label: String,
    pub display_name: String,
    pub product_key: String,
    pub container_paths: Vec<String>,
    pub confidence: VersionConfidence,
    pub total_version_count: usize,
    pub protected_version_count: usize,
    pub reclaimable_version_count: usize,
    pub total_allocated_bytes: u64,
    pub reclaimable_allocated_bytes: u64,
    pub default_selected_allocated_bytes: u64,
    pub requires_elevation: bool,
    pub members: Vec<VersionMemberDto>,
    pub warnings: Vec<String>,
}

/// Aggregated response payload for `discover_version_families`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionFamilyDiscoveryReportDto {
    pub volume: String,
    pub scan_generation: u64,
    pub now_unix_ms: i64,
    pub families: Vec<VersionFamilyDto>,
    pub total_reclaimable_bytes: u64,
    pub default_selected_bytes: u64,
    pub skipped_single_version_families: u32,
    pub skipped_below_min_bytes_count: u32,
    pub skipped_protected_families: u32,
    pub skipped_ignored_count: u32,
    pub warnings: Vec<String>,
}

/// Backend-authoritative step payload for `RecipeKind::VersionFamilyQuarantine`.
///
/// Intentionally omits `clean_mode`: old software versions are strictly quarantine-only
/// (dual-mode honest quarantine) and can NEVER be dispatched to `DirectDelete` (Spec 09 §8.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct VersionFamilyStepPayload {
    pub family_id: String,
    pub family_kind: VersionFamilyKind,
    pub display_name: String,
    pub version_label: String,
    pub full_path: String,
    pub identity: String,
    pub quarantine_policy: QuarantineModePolicy,
    pub expected_bytes: u64,
}

// ============================================================================
// Part B: `inspect_software_attributed_data` & Adapter Metadata DTOs
// ============================================================================

/// Request payload for `inspect_software_attributed_data` (Spec 09 §8.2 & §10.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectSoftwareAttributedDataRequest {
    pub volume: String,
    pub software_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_subdirs: Option<usize>,
}

/// V1.6 / V1.7 controlled adapter taxonomy matched during `AttributedData` drill-down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SoftwareAdapterKind {
    VersionFamily,
    ImColdMediaArchive,
    ConfigAwareRelocate,
    OneDriveDehydrate,
    WofInPlaceCompress,
}

/// Runtime availability state of an attached software adapter capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterCapabilityStatus {
    Available,
    Degraded,
    Blocked,
}

/// Extension byte-share item embedded in each drilled-down subdirectory profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributedExtensionShareDto {
    pub extension: String,
    pub bytes: u64,
    pub file_count: u64,
    pub share_bps: u16,
    pub label: String,
}

/// V1.7 adapter match attached to a single drilled-down `AttributedData` subdirectory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributedSubdirAdapterMatchDto {
    pub adapter_kind: SoftwareAdapterKind,
    pub adapter_id: String,
    pub recipe_kind: RecipeKind,
    pub label: String,
    pub detail: String,
    pub can_launch_plan: bool,
    #[serde(default)]
    pub plan_options: BTreeMap<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<String>,
}

/// Single Top-20 unknown subdirectory returned by `inspect_software_attributed_data`.
///
/// **Safety invariant**: Unmatched subdirectories ALWAYS retain `risk_state == RiskStateDto::Unknown`
/// and are NEVER promoted to `RiskStateDto::Safe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributedSubdirCandidateDto {
    pub path_hash: String,
    pub full_path: String,
    pub parent_attributed_root: String,
    pub relative_path: String,
    pub name: String,
    pub depth_from_root: u32,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub extensions_top: Vec<AttributedExtensionShareDto>,
    pub latest_modified_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_modified_days_ago: Option<u32>,
    pub is_reparse_point: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reparse_tag: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reparse_tag_label: Option<String>,
    pub risk_state: RiskStateDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_adapter: Option<AttributedSubdirAdapterMatchDto>,
}

/// Single declared adapter capability on [`SoftwareAdapterMetadataDto`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwareAdapterCapabilityDto {
    pub adapter_kind: SoftwareAdapterKind,
    pub adapter_id: String,
    pub title: String,
    pub recipe_kind: RecipeKind,
    pub status: AdapterCapabilityStatus,
    pub is_executable: bool,
    pub candidate_bytes: u64,
    pub candidate_count: usize,
    pub reason: String,
    #[serde(default)]
    pub matched_paths: Vec<String>,
}

/// Software-level adapter metadata card returned by `inspect_software_attributed_data`
/// (Spec 09 §8.2 — replaces standalone static software encyclopedia investment).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwareAdapterMetadataDto {
    pub software_id: String,
    pub display_name: String,
    pub capabilities: Vec<SoftwareAdapterCapabilityDto>,
    pub executable_adapter_count: usize,
    pub summary: String,
}

/// Complete response returned by `inspect_software_attributed_data`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwareAttributedDataInspectionDto {
    pub volume: String,
    pub scan_generation: u64,
    pub software_id: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    pub category: RuleCategory,
    pub total_attributed_bytes: u64,
    pub attributed_root_count: usize,
    pub attributed_roots: Vec<String>,
    pub subdirs: Vec<AttributedSubdirCandidateDto>,
    pub adapter_metadata: SoftwareAdapterMetadataDto,
    pub warnings: Vec<String>,
}

// ============================================================================
// DesktopState Implementation
// ============================================================================

impl DesktopState {
    /// Discovers multi-version software families on an already-scanned volume in the
    /// normal-privilege UI process (zero secondary disk traversal, zero UAC; Spec 09 §8.1 & §10.1).
    pub fn discover_version_families(
        &self,
        req: &DiscoverVersionFamiliesRequest,
    ) -> Result<VersionFamilyDiscoveryReportDto, CommandError> {
        self.discover_version_families_with(req, None, None, false)
    }

    /// Testable entry point accepting optional deterministic [`VersionFamilyActiveSignals`] and
    /// `now_unix_ms`.
    pub(crate) fn discover_version_families_with(
        &self,
        req: &DiscoverVersionFamiliesRequest,
        signals_override: Option<&VersionFamilyActiveSignals>,
        now_unix_ms: Option<i64>,
        include_fully_protected_families: bool,
    ) -> Result<VersionFamilyDiscoveryReportDto, CommandError> {
        let canonical_vol = normalize_volume(&req.volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;
        let ignored_paths = self.ignored_paths_snapshot();
        let inventory = self.last_inventory().unwrap_or_default();

        // Enumerate running executable image paths BEFORE taking read locks on `cached_scans`.
        let running_paths = if signals_override.is_none() {
            enumerate_running_process_image_paths()
        } else {
            Vec::new()
        };

        let config = VersionFamilyDiscoveryConfig {
            min_bytes: req.min_bytes.unwrap_or(DEFAULT_VERSION_FAMILY_MIN_BYTES),
            jetbrains_recent_protect_days: req
                .jetbrains_recent_protect_days
                .unwrap_or(DEFAULT_JETBRAINS_RECENT_PROTECT_DAYS),
            sdk_recent_protect_days: req
                .sdk_recent_protect_days
                .unwrap_or(DEFAULT_SDK_RECENT_PROTECT_DAYS),
            family_kinds: req.family_kinds.clone().filter(|list| !list.is_empty()),
            include_fully_protected_families,
            now_unix_ms,
        };

        let (scan_generation, raw_report) = {
            let cache = self
                .cached_scans()
                .read()
                .map_err(|_| CommandError::new("internal_error", "cached_scans lock poisoned"))?;
            let Some(cached) = cache.get(&canonical_vol) else {
                return Err(CommandError::new(
                    "not_scanned",
                    format!(
                        "卷 {canonical_vol} 尚未在当前会话扫描，请先执行扫描后再检索旧版本家族"
                    ),
                ));
            };
            let engine = self
                .rule_engine()
                .read()
                .map_err(|_| CommandError::new("internal_error", "rule_engine lock poisoned"))?;

            let collected_signals;
            let active_signals = if let Some(ov) = signals_override {
                ov
            } else {
                collected_signals = collect_local_version_signals(
                    &cached.tree,
                    engine.env(),
                    Some(self.user_context().user_sid.as_str()).filter(|s| !s.trim().is_empty()),
                    running_paths,
                );
                &collected_signals
            };

            let report = discover_version_families(
                &cached.tree,
                engine.env(),
                engine.blacklist(),
                &inventory,
                active_signals,
                &config,
            );
            (cached.scan_generation, report)
        };

        let mut skipped_ignored_count = 0u32;
        let mut families = Vec::with_capacity(raw_report.families.len());

        for fam in raw_report.families {
            let mut members_dto = Vec::with_capacity(fam.members.len());
            let mut reclaimable_version_labels: HashSet<String> = HashSet::new();
            let mut reclaimable_allocated_bytes = 0u64;
            let mut default_selected_allocated_bytes = 0u64;
            let mut total_allocated_bytes = 0u64;
            let mut family_requires_elevation = false;

            for m in fam.members {
                let ignored = is_path_ignored(&m.path, &ignored_paths)
                    || !find_ignored_descendants(&m.path, &ignored_paths).is_empty();
                if ignored && m.disposition == VersionEntryDisposition::OldCandidate {
                    skipped_ignored_count = skipped_ignored_count.saturating_add(1);
                    continue;
                }
                let req_elev =
                    path_requires_elevation_for_mutation(Path::new(&m.path), self.user_context());
                if m.disposition == VersionEntryDisposition::OldCandidate {
                    if req_elev {
                        family_requires_elevation = true;
                    }
                    reclaimable_version_labels.insert(m.version_label.clone());
                    reclaimable_allocated_bytes =
                        reclaimable_allocated_bytes.saturating_add(m.allocated_bytes);
                }
                let default_selected = m.default_selected && !ignored;
                if default_selected {
                    default_selected_allocated_bytes =
                        default_selected_allocated_bytes.saturating_add(m.allocated_bytes);
                }
                total_allocated_bytes = total_allocated_bytes.saturating_add(m.allocated_bytes);

                members_dto.push(VersionMemberDto {
                    path_hash: encode_path_hash(compute_path_hash(&m.path)),
                    path: m.path,
                    dir_name: m.dir_name,
                    version_label: m.version_label,
                    allocated_bytes: m.allocated_bytes,
                    logical_bytes: m.logical_bytes,
                    file_count: m.file_count,
                    dir_count: m.dir_count,
                    latest_modified_ms: m.latest_modified_ms,
                    days_since_modified: m.days_since_modified,
                    disposition: m.disposition,
                    protection_signals: m.protection_signals,
                    protection_reasons: m.protection_reasons,
                    default_selected,
                    quarantine_only: true,
                    requires_elevation: req_elev,
                    is_ignored: ignored,
                });
            }

            if reclaimable_version_labels.is_empty() && !include_fully_protected_families {
                continue;
            }

            families.push(VersionFamilyDto {
                family_id: fam.family_id,
                family_kind: fam.family_kind,
                family_kind_label: fam.family_kind.display_name().to_string(),
                display_name: fam.display_name,
                product_key: fam.product_key,
                container_paths: fam.container_paths,
                confidence: fam.confidence,
                total_version_count: fam.total_version_count,
                protected_version_count: fam.protected_version_count,
                reclaimable_version_count: reclaimable_version_labels.len(),
                total_allocated_bytes,
                reclaimable_allocated_bytes,
                default_selected_allocated_bytes,
                requires_elevation: family_requires_elevation,
                members: members_dto,
                warnings: fam.warnings,
            });
        }

        let total_reclaimable_bytes = families.iter().fold(0u64, |acc, f| {
            acc.saturating_add(f.reclaimable_allocated_bytes)
        });
        let default_selected_bytes = families.iter().fold(0u64, |acc, f| {
            acc.saturating_add(f.default_selected_allocated_bytes)
        });

        let mut warnings = Vec::new();
        if raw_report.skipped_single_version_families > 0 {
            warnings.push(format!(
                "已自动保护 {} 个仅包含单个版本的目录家族（版本数 < 2 严禁生成旧版本清理候选）。",
                raw_report.skipped_single_version_families
            ));
        }

        Ok(VersionFamilyDiscoveryReportDto {
            volume: canonical_vol,
            scan_generation,
            now_unix_ms: raw_report.now_unix_ms,
            families,
            total_reclaimable_bytes,
            default_selected_bytes,
            skipped_single_version_families: raw_report.skipped_single_version_families,
            skipped_below_min_bytes_count: raw_report.skipped_below_min_bytes_count,
            skipped_protected_families: raw_report.skipped_protected_families,
            skipped_ignored_count,
            warnings,
        })
    }

    /// Generates an immutable, backend-cached quarantine-only [`ActionPlan`] for
    /// `RecipeKind::VersionFamilyQuarantine` (Spec 09 §8.1).
    pub(crate) fn preview_version_family_quarantine_plan_with<
        'a,
        L: LockInspector,
        V: VolumeProbe,
        L2: LockInspector,
    >(
        &self,
        req: &PreviewSoftwarePlanRequest,
        q_mgr: &QuarantineManager<'a, L, V>,
        lock_inspector: &L2,
        signals_override: Option<&VersionFamilyActiveSignals>,
        now_unix_ms: Option<i64>,
    ) -> Result<ActionPlan, CommandError> {
        let canonical_vol = normalize_volume(&req.volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;

        // Hard invariant: old versions are strictly quarantine-only, NEVER direct-delete.
        let option_requests_direct_delete = req
            .options
            .get("clean_mode")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("direct_delete"));
        if req.clean_mode == Some(BatchCleanMode::DirectDelete) || option_requests_direct_delete {
            return Err(CommandError::new(
                "direct_delete_not_allowed",
                "多版本软件旧版本在 V1.7 仅支持移入双模式诚实隔离区，禁止直接彻底清理（如需永久释放请在隔离区手动确认清空）。",
            ));
        }

        let quarantine_policy = req.quarantine_policy.unwrap_or(QuarantineModePolicy::Auto);
        let parsed = parse_version_family_plan_options(&req.options)?;

        // Always include fully protected families here so we can detect & reject explicit
        // `ProtectedActive` bypass attempts accurately.
        let discover_req = DiscoverVersionFamiliesRequest {
            volume: canonical_vol.clone(),
            family_kinds: parsed.family_kinds.clone(),
            min_bytes: parsed.min_bytes,
            jetbrains_recent_protect_days: parsed
                .jetbrains_recent_protect_days
                .or(parsed.keep_recent_days),
            sdk_recent_protect_days: parsed.sdk_recent_protect_days.or(parsed.keep_recent_days),
        };
        let report = self.discover_version_families_with(
            &discover_req,
            signals_override,
            now_unix_ms,
            true,
        )?;

        // Build authoritative lookup maps for all discovered families & members.
        let mut protected_by_norm: HashMap<String, (&VersionFamilyDto, &VersionMemberDto)> =
            HashMap::new();
        let mut eligible_by_norm: HashMap<String, (&VersionFamilyDto, &VersionMemberDto)> =
            HashMap::new();
        let mut ordered_eligible: Vec<(&VersionFamilyDto, &VersionMemberDto)> = Vec::new();

        for fam in &report.families {
            if let Some(ref allow_fams) = parsed.family_ids {
                if !allow_fams
                    .iter()
                    .any(|id| id.eq_ignore_ascii_case(&fam.family_id))
                {
                    continue;
                }
            }
            // Enforce optional `keep_count` (protect the newest N distinct versions per family)
            // and `keep_recent_days` (protect any member modified within the last D days across
            // all version family kinds, not only JetBrains/SDK).
            let mut newest_versions_seen: Vec<String> = Vec::new();
            for member in &fam.members {
                let ver_key = member.version_label.trim().to_ascii_lowercase();
                if !newest_versions_seen.contains(&ver_key) {
                    newest_versions_seen.push(ver_key.clone());
                }
                let protected_by_keep_count = parsed.keep_count.is_some_and(|keep_n| {
                    newest_versions_seen
                        .iter()
                        .position(|v| v == &ver_key)
                        .is_some_and(|pos| pos < keep_n)
                });
                let protected_by_recent_days = parsed.keep_recent_days.is_some_and(|days| {
                    days > 0
                        && member
                            .days_since_modified
                            .is_some_and(|actual_days| actual_days < days)
                });

                let norm = normalize_path_for_hash(&member.path);
                match member.disposition {
                    VersionEntryDisposition::ProtectedActive => {
                        protected_by_norm.insert(norm, (fam, member));
                    }
                    VersionEntryDisposition::OldCandidate => {
                        if protected_by_keep_count || protected_by_recent_days {
                            protected_by_norm.insert(norm, (fam, member));
                        } else if !member.is_ignored {
                            eligible_by_norm.insert(norm, (fam, member));
                            ordered_eligible.push((fam, member));
                        }
                    }
                }
            }
        }

        let mut warnings = report.warnings;
        let mut stripped_protected_count = 0usize;

        let chosen_pairs: Vec<(&VersionFamilyDto, &VersionMemberDto)> = if let Some(ref raw_paths) =
            parsed.selected_paths
        {
            let mut seen = HashSet::new();
            let mut selected = Vec::new();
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
                                "目标路径位于 {target_vol}，不属于当前计划卷 {canonical_vol}，旧版本隔离计划必须按卷独立生成。"
                            ),
                        ));
                }
                let norm = normalize_path_for_hash(trimmed);
                if !seen.insert(norm.clone()) {
                    continue;
                }
                // Hard guard: forcibly strip/reject any `ProtectedActive` version!
                if let Some((fam, prot)) = protected_by_norm.get(&norm) {
                    stripped_protected_count += 1;
                    warnings.push(format!(
                        "已强制剔除受保护活跃版本「{} {}」（原因：{}），严禁绕过保护勾选。",
                        fam.display_name,
                        prot.version_label,
                        prot.protection_reasons.join(" + ")
                    ));
                    continue;
                }
                if let Some(&pair) = eligible_by_norm.get(&norm) {
                    selected.push(pair);
                } else {
                    warnings.push(format!(
                            "已忽略非有效旧版本候选路径「{trimmed}」（可能属于单版本家族、已被忽略或不满足阈值）。"
                        ));
                }
            }
            if selected.is_empty() && stripped_protected_count > 0 {
                return Err(CommandError::new(
                    "protected_version_blocked",
                    "所选目标全部为当前活跃/最高版本，已被后端硬保护拦截，严禁清理。",
                ));
            }
            selected
        } else {
            ordered_eligible
        };

        let ignored_paths = self.ignored_paths_snapshot();
        let guard = PathGuard::from_user_context(self.user_context());
        let volume_snapshot = q_mgr.list_quarantine_volume_snapshot(&canonical_vol).ok();
        let has_cross_drive = volume_snapshot
            .as_ref()
            .is_some_and(|s| !s.cross_drive_candidates.is_empty());

        let mut steps = Vec::new();
        let mut payloads: BTreeMap<String, PlannedStepPayload> = BTreeMap::new();
        let mut interrupted_entities_set: BTreeSet<String> = BTreeSet::new();
        let mut target_step_count = 0usize;
        let mut default_enabled_count = 0usize;
        let mut default_reclaim_bytes = 0u64;
        let mut any_requires_elevation = false;
        let lock_opts = LockCheckOptions::default();

        for (fam, member) in chosen_pairs {
            let identity = format!("{} {}", fam.display_name, member.version_label);

            if is_path_ignored(&member.path, &ignored_paths)
                || !find_ignored_descendants(&member.path, &ignored_paths).is_empty()
            {
                warnings.push(format!(
                    "已跳过「{identity}」：目标路径或子路径位于忽略列表中。"
                ));
                continue;
            }

            let source_path = Path::new(&member.path);
            let mut requires_elevation = member.requires_elevation
                || path_requires_elevation_for_mutation(source_path, self.user_context());
            match guard.ensure_delete_scope_allowed_on_disk(source_path, false) {
                Ok(_) => {}
                Err(ref err) if is_permission_denied_action_error(err) => {
                    requires_elevation = true;
                    if let Err(lex_err) = guard.ensure_delete_scope_allowed(&member.path, false) {
                        warnings.push(format!("已跳过「{identity}」：{lex_err}"));
                        continue;
                    }
                }
                Err(err) => {
                    warnings.push(format!("已跳过「{identity}」：{err}"));
                    continue;
                }
            }

            // Best-effort Restart Manager occupancy check (non-fatal; surfaces running processes).
            let mut is_locked = false;
            if source_path.exists() {
                if let Ok(lock_report) = lock_inspector.inspect_path(source_path, &lock_opts) {
                    if !lock_report.processes.is_empty() {
                        is_locked = true;
                        for proc_info in &lock_report.processes {
                            if !proc_info.app_name.trim().is_empty() {
                                interrupted_entities_set.insert(proc_info.app_name.clone());
                            }
                        }
                        warnings.push(format!(
                            "旧版本「{identity}」当前被运行中进程占用，已取消默认勾选，请先关闭相关程序后再执行。"
                        ));
                    }
                }
            }

            // Spec 09 §8.1: SdkRuntime & ImBrowser ALWAYS force `default_enabled = false`.
            let default_enabled = match fam.family_kind {
                VersionFamilyKind::ImBrowser | VersionFamilyKind::SdkRuntime => false,
                VersionFamilyKind::Jetbrains | VersionFamilyKind::ElectronSquirrel => {
                    member.default_selected && !is_locked
                }
            };

            if requires_elevation {
                any_requires_elevation = true;
            }

            target_step_count += 1;
            let step_id = format!("ver-family-{target_step_count:03}");
            let mut params_preview = BTreeMap::new();
            params_preview.insert("family_id".to_string(), fam.family_id.clone());
            params_preview.insert(
                "family_kind".to_string(),
                version_family_kind_str(fam.family_kind).to_string(),
            );
            params_preview.insert("display_name".to_string(), fam.display_name.clone());
            params_preview.insert("version_label".to_string(), member.version_label.clone());
            params_preview.insert("path".to_string(), member.path.clone());
            params_preview.insert("identity".to_string(), identity.clone());
            params_preview.insert("bytes".to_string(), member.allocated_bytes.to_string());
            params_preview.insert("clean_mode".to_string(), "quarantine".to_string());
            params_preview.insert("quarantine_only".to_string(), "true".to_string());
            params_preview.insert(
                "requires_elevation".to_string(),
                requires_elevation.to_string(),
            );

            if default_enabled {
                default_enabled_count += 1;
                default_reclaim_bytes =
                    default_reclaim_bytes.saturating_add(member.allocated_bytes);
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
                PlannedStepPayload::VersionFamilyQuarantine(VersionFamilyStepPayload {
                    family_id: fam.family_id.clone(),
                    family_kind: fam.family_kind,
                    display_name: fam.display_name.clone(),
                    version_label: member.version_label.clone(),
                    full_path: member.path.clone(),
                    identity,
                    quarantine_policy,
                    expected_bytes: member.allocated_bytes,
                }),
            );
        }

        if target_step_count == 0 {
            warnings.push(format!(
                "卷 {canonical_vol} 当前无可纳入隔离计划的历史旧版本目录。"
            ));
        }

        let is_same_drive_only = quarantine_policy == QuarantineModePolicy::ForceSameDrive
            || (quarantine_policy == QuarantineModePolicy::Auto && !has_cross_drive);
        if is_same_drive_only && target_step_count > 0 {
            warnings.push(format!(
                "当前隔离策略将采用同盘暂存，{canonical_vol} 不会立即释放可用空间，需在隔离区手动清空后才彻底释放。"
            ));
        }
        if any_requires_elevation {
            warnings.push(
                "部分旧版本目录位于 Program Files 机器级目录，执行时将通过受白名单约束的提权助手安全移入隔离区。"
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
                min_bytes: default_reclaim_bytes,
                max_bytes: default_reclaim_bytes,
                confidence: EstimateConfidence::High,
                basis: "cross_drive_version_family_quarantine".to_string(),
            })
        };

        let plan_now_ms = current_epoch_ms_desktop();
        let plan_id = generate_plan_uuid_v4();
        let target_identity = format!("version_families:{canonical_vol}");
        let mut plan = ActionPlan {
            plan_id,
            recipe_kind: RecipeKind::VersionFamilyQuarantine,
            volume: canonical_vol.clone(),
            scan_generation: report.scan_generation,
            title: format!("旧版本家族隔离清理 · {canonical_vol}（{target_step_count} 项）"),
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

    /// Executes a single `VersionFamilyQuarantine` step strictly via dual-mode honest quarantine
    /// (automatically routing `Program Files` machine-wide directories through
    /// `ExecuteQuarantineAction` when elevation is required).
    pub(crate) fn execute_version_family_quarantine_plan_step<
        'a,
        L: LockInspector,
        V: VolumeProbe,
    >(
        &self,
        canonical_vol: &str,
        step_id: &str,
        payload: &VersionFamilyStepPayload,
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

        let ignored_paths = self.ignored_paths_snapshot();
        if is_path_ignored(&payload.full_path, &ignored_paths)
            || !find_ignored_descendants(&payload.full_path, &ignored_paths).is_empty()
        {
            return fail(
                "target_ignored",
                format!(
                    "已拦截「{}」：目标或其子路径已被加入忽略列表",
                    payload.identity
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

        self.execute_quarantine_step_inner(
            QuarantineStepArgs {
                canonical_vol,
                step_id,
                full_path: &payload.full_path,
                identity: &payload.identity,
                children_only: false,
                quarantine_policy: payload.quarantine_policy,
                summary_suffix: Some("（旧版本已安全移入隔离区，可随时原位恢复）"),
            },
            q_mgr,
            q_store,
            cancel,
        )
    }

    /// Read-only drill-down for a software group's `SoftwareEntryRole::AttributedData` directories:
    /// returns Top N (default 20) largest subdirectories with local structural profiles (Top 3
    /// extensions, latest mtime, reparse tag label), V1.7 adapter candidate matches, and a
    /// `SoftwareAdapterMetadataDto` capability card (Spec 09 §8.2 & §10.1).
    pub fn inspect_software_attributed_data(
        &self,
        req: &InspectSoftwareAttributedDataRequest,
    ) -> Result<SoftwareAttributedDataInspectionDto, CommandError> {
        let sync_roots = discover_onedrive_sync_roots();
        self.inspect_software_attributed_data_with(req, &sync_roots, None, None)
    }

    /// Testable entry point allowing deterministic [`OneDriveSyncRootInfo`], version signals, and clock.
    pub(crate) fn inspect_software_attributed_data_with(
        &self,
        req: &InspectSoftwareAttributedDataRequest,
        od_sync_roots: &[OneDriveSyncRootInfo],
        signals_override: Option<&VersionFamilyActiveSignals>,
        now_unix_ms: Option<i64>,
    ) -> Result<SoftwareAttributedDataInspectionDto, CommandError> {
        let canonical_vol = normalize_volume(&req.volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;
        let software_id = req.software_id.trim();
        if software_id.is_empty() {
            return Err(CommandError::new(
                "invalid_request",
                "缺少软件标识 software_id",
            ));
        }
        let max_subdirs = req
            .max_subdirs
            .unwrap_or(DEFAULT_ATTRIBUTED_DRILLDOWN_MAX_SUBDIRS)
            .clamp(1, MAX_ATTRIBUTED_DRILLDOWN_SUBDIRS);

        // 1. Discover version families (including fully protected families so we can explain
        //    protected active versions accurately on matched subdirs).
        let vf_report = self.discover_version_families_with(
            &DiscoverVersionFamiliesRequest {
                volume: canonical_vol.clone(),
                min_bytes: Some(0),
                ..Default::default()
            },
            signals_override,
            now_unix_ms,
            true,
        )?;

        // 2. Probe config-aware relocation adapter if applicable (read-only, zero UAC).
        let ignored_paths = self.ignored_paths_snapshot();
        let guard = PathGuard::from_user_context(self.user_context());
        let cfg_env = ConfigRelocateEnv::from_user_context(self.user_context());
        let reg = WindowsEnvRegistryStore::current_user();
        let noop_broadcaster = MockEnvBroadcaster::default();
        let noop_locks = MockLockInspector::unlocked();
        let noop_vols = MockVolumeProbe::new(Vec::new());
        let noop_procs = MockProcessNameProbe::none();
        let cfg_deps = ConfigRelocateDeps::new(
            &guard,
            &cfg_env,
            self.data_dir().root.as_path(),
            &reg,
            &noop_broadcaster,
            &noop_locks,
            &noop_vols,
            &noop_procs,
        );

        let (scan_generation, group, config_adapter_match, raw_subdirs) = {
            let cache = self
                .cached_scans()
                .read()
                .map_err(|_| CommandError::new("internal_error", "cached_scans lock poisoned"))?;
            let Some(cached) = cache.get(&canonical_vol) else {
                return Err(CommandError::new(
                    "not_scanned",
                    format!("卷 {canonical_vol} 尚未在当前会话扫描，请先执行扫描后再下钻未知目录"),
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

            let cfg_adapter = resolve_config_adapter_for_software_group(&group);
            let cfg_probed =
                cfg_adapter.and_then(|adp| probe_config_adapter_with(adp, &cfg_deps).ok());

            // Collect AttributedData root entries (non-ignored, non-nested).
            let attr_roots: Vec<String> = group
                .entries
                .iter()
                .filter(|e| {
                    e.role == SoftwareEntryRole::AttributedData
                        && !e.is_ignored
                        && !e.is_nested_under_sibling
                })
                .map(|e| e.full_path.clone())
                .collect();

            // Gather candidate subdirectories up to depth 2 under each AttributedData root, plus
            // any deeper VersionFamily member residing inside an AttributedData root.
            let vf_member_norms: HashSet<String> = vf_report
                .families
                .iter()
                .flat_map(|f| f.members.iter())
                .map(|m| normalize_path_for_hash(&m.path))
                .collect();

            let mut collected: Vec<RawAttributedSubdir> = Vec::new();
            let mut seen_paths: HashSet<String> = HashSet::new();
            let profile_cfg = ProfileConfig {
                top_extensions_limit: 3,
                max_depth2_subdirs: 8,
                probe_authenticode: false,
                now_unix_ms,
                ..ProfileConfig::default()
            };
            let noop_sig = NoopSignatureVerifier;

            for root_path in &attr_roots {
                let Some(root_node_id) = cached.tree.find_by_path(root_path) else {
                    continue;
                };
                collect_attributed_subdirs_for_root(
                    &cached.tree,
                    root_node_id,
                    root_path,
                    &vf_member_norms,
                    &ignored_paths,
                    &profile_cfg,
                    &noop_sig,
                    &mut seen_paths,
                    &mut collected,
                );
            }

            // Rank by allocated_bytes DESC, file_count DESC, path ASC; keep Top `max_subdirs`.
            collected.sort_by(|a, b| {
                b.allocated_bytes
                    .cmp(&a.allocated_bytes)
                    .then_with(|| b.file_count.cmp(&a.file_count))
                    .then_with(|| a.full_path.to_lowercase().cmp(&b.full_path.to_lowercase()))
            });
            collected.truncate(max_subdirs);

            (cached.scan_generation, group, cfg_probed, collected)
        };

        // 4. Cross-match V1.7 adapters against drilled-down subdirs & build adapter metadata card.
        let attributed_roots: Vec<String> = group
            .entries
            .iter()
            .filter(|e| {
                e.role == SoftwareEntryRole::AttributedData
                    && !e.is_ignored
                    && !e.is_nested_under_sibling
            })
            .map(|e| e.full_path.clone())
            .collect();

        // Index version family members by normalized path for O(1) lookup.
        let mut vf_by_norm: HashMap<String, (&VersionFamilyDto, &VersionMemberDto)> =
            HashMap::new();
        for fam in &vf_report.families {
            for m in &fam.members {
                vf_by_norm.insert(normalize_path_for_hash(&m.path), (fam, m));
            }
        }

        // Probe matching config adapters (both software-level and path-level matches).
        let mut all_cfg_probes: Vec<ConfigAdapterProbeItem> = Vec::new();
        if let Some(ref p) = config_adapter_match {
            all_cfg_probes.push(p.clone());
        } else {
            for adp in ConfigAdapterId::ALL {
                if let Ok(item) = probe_config_adapter_with(adp, &cfg_deps) {
                    if let Some(ref eff) = item.effective_current_path {
                        let eff_str = eff.to_string_lossy();
                        let eff_norm = normalize_path_for_hash(&eff_str);
                        if attributed_roots.iter().any(|r| {
                            let r_norm = normalize_path_for_hash(r);
                            is_same_or_descendant(&eff_norm, &r_norm)
                                || is_same_or_descendant(&r_norm, &eff_norm)
                        }) {
                            all_cfg_probes.push(item);
                        }
                    }
                }
            }
        }

        let mut subdirs_dto = Vec::with_capacity(raw_subdirs.len());
        let mut wof_matched_paths: Vec<String> = Vec::new();
        let mut wof_matched_bytes = 0u64;
        let mut im_matched_paths: Vec<String> = Vec::new();
        let mut im_matched_bytes = 0u64;
        let mut im_matched_app: Option<ImArchiveAppKind> = None;
        let mut od_matched_paths: Vec<String> = Vec::new();
        let mut od_matched_bytes = 0u64;
        let mut od_active_verified = false;

        for raw in raw_subdirs {
            let norm = normalize_path_for_hash(&raw.full_path);

            let matched_adapter = match_subdir_to_v17_adapter(
                &raw,
                &norm,
                &vf_by_norm,
                &all_cfg_probes,
                od_sync_roots,
                &guard,
            );

            if let Some(ref m) = matched_adapter {
                match m.adapter_kind {
                    SoftwareAdapterKind::WofInPlaceCompress if m.can_launch_plan => {
                        wof_matched_bytes = wof_matched_bytes.saturating_add(raw.allocated_bytes);
                        if wof_matched_paths.len() < 5 {
                            wof_matched_paths.push(raw.full_path.clone());
                        }
                    }
                    SoftwareAdapterKind::ImColdMediaArchive if m.can_launch_plan => {
                        im_matched_bytes = im_matched_bytes.saturating_add(raw.allocated_bytes);
                        if im_matched_paths.len() < 5 {
                            im_matched_paths.push(raw.full_path.clone());
                        }
                        if im_matched_app.is_none() {
                            im_matched_app =
                                detect_im_root_for_path(&raw.full_path).map(|(k, _)| k);
                        }
                    }
                    SoftwareAdapterKind::OneDriveDehydrate => {
                        if m.can_launch_plan {
                            od_active_verified = true;
                            od_matched_bytes = od_matched_bytes.saturating_add(raw.allocated_bytes);
                        }
                        if od_matched_paths.len() < 5 {
                            od_matched_paths.push(raw.full_path.clone());
                        }
                    }
                    _ => {}
                }
            }

            subdirs_dto.push(AttributedSubdirCandidateDto {
                path_hash: encode_path_hash(compute_path_hash(&raw.full_path)),
                full_path: raw.full_path,
                parent_attributed_root: raw.parent_attributed_root,
                relative_path: raw.relative_path,
                name: raw.name,
                depth_from_root: raw.depth_from_root,
                allocated_bytes: raw.allocated_bytes,
                logical_bytes: raw.logical_bytes,
                file_count: raw.file_count,
                dir_count: raw.dir_count,
                extensions_top: raw.extensions_top,
                latest_modified_ms: raw.latest_modified_ms,
                last_modified_days_ago: raw.last_modified_days_ago,
                is_reparse_point: raw.is_reparse_point,
                reparse_tag: raw.reparse_tag,
                reparse_tag_label: raw.reparse_tag_label,
                // Hard invariant (Spec 09 §8.2): NEVER auto-promote AttributedData subdirs to Safe.
                risk_state: RiskStateDto::Unknown,
                matched_adapter,
            });
        }

        // 5. Assemble SoftwareAdapterMetadataDto capability card.
        let adapter_metadata = build_software_adapter_metadata(
            &group,
            &attributed_roots,
            &vf_report.families,
            &all_cfg_probes,
            od_sync_roots,
            im_matched_app,
            &im_matched_paths,
            im_matched_bytes,
            od_active_verified,
            &od_matched_paths,
            od_matched_bytes,
            &wof_matched_paths,
            wof_matched_bytes,
            &guard,
        );

        let mut warnings = Vec::new();
        if attributed_roots.is_empty() {
            warnings.push(
                "该软件当前不存在未识别的正向归属数据目录（unknown_bytes = 0）。".to_string(),
            );
        } else if subdirs_dto.is_empty() {
            warnings
                .push("正向归属数据目录下未发现可展开的子目录（可能仅包含顶层文件）。".to_string());
        }
        let unmatched_count = subdirs_dto
            .iter()
            .filter(|s| s.matched_adapter.is_none())
            .count();
        if unmatched_count > 0 {
            warnings.push(format!(
                "其中 {unmatched_count} 个未知子目录未命中受控适配器，已严格保持 🟣 未知态（严禁自动标绿或直删；如需识别请复制脱敏诊断摘要或调用 diskpulse-cli inspect 交由外部 AI Agent 分析）。"
            ));
        }

        Ok(SoftwareAttributedDataInspectionDto {
            volume: canonical_vol,
            scan_generation,
            software_id: group.software_id,
            display_name: group.display_name,
            publisher: group.publisher,
            category: group.category,
            total_attributed_bytes: group.unknown_bytes,
            attributed_root_count: attributed_roots.len(),
            attributed_roots,
            subdirs: subdirs_dto,
            adapter_metadata,
            warnings,
        })
    }
}

// ============================================================================
// AttributedData Subdir Traversal & Adapter Cross-Matching Helpers
// ============================================================================

struct RawAttributedSubdir {
    full_path: String,
    parent_attributed_root: String,
    relative_path: String,
    name: String,
    depth_from_root: u32,
    allocated_bytes: u64,
    logical_bytes: u64,
    file_count: u64,
    dir_count: u64,
    extensions_top: Vec<AttributedExtensionShareDto>,
    latest_modified_ms: i64,
    last_modified_days_ago: Option<u32>,
    is_reparse_point: bool,
    reparse_tag: Option<u32>,
    reparse_tag_label: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn collect_attributed_subdirs_for_root(
    tree: &DirectoryTree,
    root_node_id: NodeId,
    root_path: &str,
    vf_member_norms: &HashSet<String>,
    ignored_paths: &[crate::dto::IgnoredPathEntry],
    profile_cfg: &ProfileConfig,
    noop_sig: &NoopSignatureVerifier,
    seen_paths: &mut HashSet<String>,
    out: &mut Vec<RawAttributedSubdir>,
) {
    let root_norm = normalize_path_for_hash(root_path);
    let mut stack: Vec<(NodeId, u32)> = vec![(root_node_id, 0)];

    while let Some((cur_id, depth)) = stack.pop() {
        let Some(node) = tree.get(cur_id) else {
            continue;
        };
        if !node.is_dir {
            continue;
        }
        if cur_id != root_node_id && node.is_name_surrogate_reparse() {
            // Still record surrogate reparse point at depth 1..=2 so its reparse tag is visible,
            // but NEVER descend into it.
        } else if depth < 4 {
            for child_id in tree.children(cur_id) {
                if let Some(child) = tree.get(child_id) {
                    if child.is_dir {
                        stack.push((child_id, depth + 1));
                    }
                }
            }
        }

        if cur_id == root_node_id {
            continue;
        }
        let full_path = tree.full_path(cur_id);
        let norm = normalize_path_for_hash(&full_path);

        // Include depth 1..=2 directories (and deeper directories explicitly recognized by
        // VersionFamilyAdapter or IM media subtrees).
        let is_special_deeper = depth > 2
            && (vf_member_norms.contains(&norm)
                || detect_im_subdir_classification(&full_path).is_some());
        if depth > 2 && !is_special_deeper {
            continue;
        }
        if is_path_ignored(&full_path, ignored_paths) {
            continue;
        }
        if !seen_paths.insert(norm.clone()) {
            continue;
        }

        let relative_path = norm
            .strip_prefix(&format!(r"{root_norm}\"))
            .map(|_| {
                let prefix_len = root_path.trim_end_matches('\\').len() + 1;
                full_path
                    .get(prefix_len..)
                    .unwrap_or(&node.name)
                    .to_string()
            })
            .unwrap_or_else(|| node.name.clone());

        let profile = profile_directory_with_verifier(tree, cur_id, None, profile_cfg, noop_sig);
        let (extensions_top, latest_modified_ms, last_modified_days_ago) = match profile {
            Some(p) => {
                let exts = p
                    .extensions_top
                    .iter()
                    .map(|e| AttributedExtensionShareDto {
                        extension: e.extension.clone(),
                        bytes: e.bytes,
                        file_count: e.file_count,
                        share_bps: e.share_bps,
                        label: e.format_label(),
                    })
                    .collect();
                (exts, p.latest_modified_ms, p.last_modified_days_ago)
            }
            None => (Vec::new(), node.modified_time_ms, None),
        };

        let reparse_tag_label = format_reparse_tag_label(node.is_reparse_point, node.reparse_tag);

        out.push(RawAttributedSubdir {
            full_path,
            parent_attributed_root: root_path.to_string(),
            relative_path,
            name: node.name.clone(),
            depth_from_root: depth,
            allocated_bytes: node.allocated_bytes,
            logical_bytes: node.logical_bytes,
            file_count: node.file_count,
            dir_count: node.dir_count,
            extensions_top,
            latest_modified_ms,
            last_modified_days_ago,
            is_reparse_point: node.is_reparse_point,
            reparse_tag: node.reparse_tag,
            reparse_tag_label,
        });
    }
}

fn format_reparse_tag_label(is_reparse: bool, tag: Option<u32>) -> Option<String> {
    if !is_reparse && tag.is_none() {
        return None;
    }
    match tag {
        Some(IO_REPARSE_TAG_MOUNT_POINT) => Some("NTFS Junction / 挂载点".to_string()),
        Some(IO_REPARSE_TAG_SYMLINK) => Some("NTFS 符号链接".to_string()),
        Some(IO_REPARSE_TAG_WOF) => Some("WOF 原地压缩".to_string()),
        Some(IO_REPARSE_TAG_APPEXECLINK) => Some("AppExecLink 执行别名".to_string()),
        Some(IO_REPARSE_TAG_LX_SYMLINK) => Some("WSL 符号链接".to_string()),
        Some(t) if is_cloud_reparse_tag(t) => Some("云端占位符 (Cloud Filter)".to_string()),
        Some(t) if is_name_surrogate_reparse_tag(t) => {
            Some(format!("名称代理重解析点 (0x{t:08X})"))
        }
        Some(t) => Some(format!("重解析点 (0x{t:08X})")),
        None => Some("重解析点".to_string()),
    }
}

fn match_subdir_to_v17_adapter(
    raw: &RawAttributedSubdir,
    norm: &str,
    vf_by_norm: &HashMap<String, (&VersionFamilyDto, &VersionMemberDto)>,
    cfg_probes: &[ConfigAdapterProbeItem],
    od_sync_roots: &[core_actions::OneDriveSyncRootInfo],
    guard: &PathGuard,
) -> Option<AttributedSubdirAdapterMatchDto> {
    // 1. VersionFamilyAdapter (highest precision for versioned directories)
    if let Some((fam, member)) = vf_by_norm.get(norm) {
        let mut plan_options = BTreeMap::new();
        plan_options.insert("family_id".to_string(), serde_json::json!(fam.family_id));
        plan_options.insert(
            "selected_paths".to_string(),
            serde_json::json!([member.path]),
        );
        return match member.disposition {
            VersionEntryDisposition::OldCandidate => Some(AttributedSubdirAdapterMatchDto {
                adapter_kind: SoftwareAdapterKind::VersionFamily,
                adapter_id: fam.family_id.clone(),
                recipe_kind: RecipeKind::VersionFamilyQuarantine,
                label: format!("旧版本家族 · {}（仅隔离区）", member.version_label),
                detail: format!(
                    "属于「{}」多版本家族（共 {} 个版本，已保护 {} 个活跃版本），可安全移入隔离区。",
                    fam.display_name, fam.total_version_count, fam.protected_version_count
                ),
                can_launch_plan: true,
                plan_options,
                blocked_reason: None,
            }),
            VersionEntryDisposition::ProtectedActive => Some(AttributedSubdirAdapterMatchDto {
                adapter_kind: SoftwareAdapterKind::VersionFamily,
                adapter_id: fam.family_id.clone(),
                recipe_kind: RecipeKind::VersionFamilyQuarantine,
                label: format!("活跃版本受保护 · {}", member.version_label),
                detail: format!(
                    "受多信号活跃保护（{}），后端强制禁止清理。",
                    member.protection_reasons.join(" + ")
                ),
                can_launch_plan: false,
                plan_options: BTreeMap::new(),
                blocked_reason: Some(format!(
                    "活跃/最高版本已硬保护：{}",
                    member.protection_reasons.join("、")
                )),
            }),
        };
    }

    // 2. ImColdMediaArchive (WeChat 3.x / WeChat 4.0 / QQ / NTQQ)
    if let Some(im_cls) = detect_im_subdir_classification(&raw.full_path) {
        return match im_cls {
            ImSubdirClassification::AllowedMedia {
                app_kind,
                account_root,
                category_hint,
            } => {
                let mut plan_options = BTreeMap::new();
                plan_options.insert("app_kind".to_string(), serde_json::json!(app_kind.as_str()));
                plan_options.insert("source_root".to_string(), serde_json::json!(account_root));
                if let Some(cat) = category_hint {
                    plan_options.insert("categories".to_string(), serde_json::json!([cat]));
                }
                Some(AttributedSubdirAdapterMatchDto {
                    adapter_kind: SoftwareAdapterKind::ImColdMediaArchive,
                    adapter_id: format!("im:{}", app_kind.as_str()),
                    recipe_kind: RecipeKind::ImColdMediaArchive,
                    label: "微信 / QQ 冷媒体跨盘归档".to_string(),
                    detail: "位于受控媒体白名单子树内，支持按冷度归档至非系统盘并保留逐文件 SHA-256 一键原位恢复索引。".to_string(),
                    can_launch_plan: true,
                    plan_options,
                    blocked_reason: None,
                })
            }
            ImSubdirClassification::ForbiddenDbOrConfig { app_kind } => {
                Some(AttributedSubdirAdapterMatchDto {
                    adapter_kind: SoftwareAdapterKind::ImColdMediaArchive,
                    adapter_id: format!("im:{}", app_kind.as_str()),
                    recipe_kind: RecipeKind::ImColdMediaArchive,
                    label: "聊天数据库 / 核心配置（硬禁区）".to_string(),
                    detail:
                        "该目录包含聊天数据库或账号配置，属于引擎层硬禁区，绝不参与冷媒体归档。"
                            .to_string(),
                    can_launch_plan: false,
                    plan_options: BTreeMap::new(),
                    blocked_reason: Some(
                        "聊天数据库与核心配置属引擎硬禁区，严禁归档或修改".to_string(),
                    ),
                })
            }
        };
    }

    // 3. ConfigAwareRelocate
    for cfg in cfg_probes {
        let Some(ref eff) = cfg.effective_current_path else {
            continue;
        };
        let eff_str = eff.to_string_lossy();
        let eff_norm = normalize_path_for_hash(&eff_str);
        if norm == eff_norm || is_same_or_descendant(&eff_norm, norm) {
            let executable = cfg.availability == ConfigRelocateAvailability::Ready;
            let mut plan_options = BTreeMap::new();
            plan_options.insert(
                "adapter_id".to_string(),
                serde_json::json!(cfg.adapter.as_str()),
            );
            return Some(AttributedSubdirAdapterMatchDto {
                adapter_kind: SoftwareAdapterKind::ConfigAwareRelocate,
                adapter_id: cfg.adapter.as_str().to_string(),
                recipe_kind: RecipeKind::ConfigAwareRelocate,
                label: format!("配置感知迁移 · {}", cfg.display_name),
                detail: if executable {
                    "可通过受控配置改道将缓存/数据迁至非系统盘并备份原配置文件。".to_string()
                } else {
                    cfg.downgrade_reason
                        .clone()
                        .unwrap_or_else(|| "当前适配器处于只读指引降级态".to_string())
                },
                can_launch_plan: executable,
                plan_options: if executable {
                    plan_options
                } else {
                    BTreeMap::new()
                },
                blocked_reason: (!executable).then(|| {
                    cfg.downgrade_reason
                        .clone()
                        .unwrap_or_else(|| "配置 Schema 门禁已自动降级为只读指引".to_string())
                }),
            });
        }
    }

    // 4. OneDriveDehydrate
    for root in od_sync_roots {
        let root_norm = normalize_path_for_hash(&root.path);
        if is_same_or_descendant(norm, &root_norm) {
            let mut plan_options = BTreeMap::new();
            plan_options.insert("target_path".to_string(), serde_json::json!(raw.full_path));
            return Some(AttributedSubdirAdapterMatchDto {
                adapter_kind: SoftwareAdapterKind::OneDriveDehydrate,
                adapter_id: "onedrive:dehydrate".to_string(),
                recipe_kind: RecipeKind::OneDriveDehydrate,
                label: "OneDrive 官方脱水（仅联机保留）".to_string(),
                detail: if root.is_active_cloud_sync_root {
                    "位于已验证的活跃 OneDrive 同步根内，可通过 Windows CFAPI 仅对 IN_SYNC 文件执行官方脱水。".to_string()
                } else {
                    "同步根当前未通过 Cloud Filter 活跃校验，脱水已安全阻断。".to_string()
                },
                can_launch_plan: root.is_active_cloud_sync_root,
                plan_options: if root.is_active_cloud_sync_root {
                    plan_options
                } else {
                    BTreeMap::new()
                },
                blocked_reason: (!root.is_active_cloud_sync_root)
                    .then(|| "未通过 CfGetSyncRootInfoByPath 活跃同步根校验".to_string()),
            });
        }
    }

    // 5. Conservative WofInPlaceCompress match: ONLY for large (>= 50 MiB) compressible
    //    binary/asset subdirs that pass `ensure_compress_allowed` guardrails and are NOT surrogate
    //    reparse points. Unclear/media/small unknown subdirs stay strictly unmatched (🟣 Unknown).
    if raw.allocated_bytes >= ATTRIBUTED_WOF_MIN_BYTES
        && !raw.reparse_tag.is_some_and(is_name_surrogate_reparse_tag)
        && guard.ensure_compress_allowed(&raw.full_path).is_ok()
        && has_compressible_binary_or_text_profile(&raw.extensions_top)
    {
        let mut plan_options = BTreeMap::new();
        plan_options.insert("target_path".to_string(), serde_json::json!(raw.full_path));
        return Some(AttributedSubdirAdapterMatchDto {
            adapter_kind: SoftwareAdapterKind::WofInPlaceCompress,
            adapter_id: "wof:compress".to_string(),
            recipe_kind: RecipeKind::WofInPlaceCompress,
            label: "WOF 原地透明压缩".to_string(),
            detail: format!(
                "包含高比例可压缩二进制/资源文件（{}），支持先分层抽样估算再原地 WOF 压缩且一键幂等撤销。",
                format_bytes_rust(raw.allocated_bytes)
            ),
            can_launch_plan: true,
            plan_options,
            blocked_reason: None,
        });
    }

    None
}

fn has_compressible_binary_or_text_profile(exts: &[AttributedExtensionShareDto]) -> bool {
    let mut compressible_bps: u32 = 0;
    let mut incompressible_bps: u32 = 0;
    for e in exts {
        match e.extension.as_str() {
            ".exe" | ".dll" | ".pdb" | ".pak" | ".bin" | ".dat" | ".js" | ".json" | ".map"
            | ".ts" | ".xml" | ".html" | ".css" | ".txt" | ".log" | ".svg" | ".wasm" | ".node"
            | ".so" | ".a" | ".lib" | ".obj" | ".rlib" | ".class" => {
                compressible_bps = compressible_bps.saturating_add(u32::from(e.share_bps));
            }
            ".mp4" | ".mkv" | ".avi" | ".mov" | ".mp3" | ".flac" | ".jpg" | ".jpeg" | ".png"
            | ".webp" | ".zip" | ".7z" | ".rar" | ".gz" | ".zst" | ".xz" | ".gguf" | ".vhdx"
            | ".db" | ".sqlite" | ".sqlite3" => {
                incompressible_bps = incompressible_bps.saturating_add(u32::from(e.share_bps));
            }
            _ => {}
        }
    }
    compressible_bps >= 4_000 && incompressible_bps < 5_000
}

#[derive(Debug, Clone)]
enum ImSubdirClassification {
    AllowedMedia {
        app_kind: ImArchiveAppKind,
        account_root: String,
        category_hint: Option<&'static str>,
    },
    ForbiddenDbOrConfig {
        app_kind: ImArchiveAppKind,
    },
}

fn detect_im_root_for_path(full_path: &str) -> Option<(ImArchiveAppKind, String)> {
    let segs: Vec<&str> = full_path.split('\\').collect();
    for (idx, seg) in segs.iter().enumerate() {
        let lower = seg.to_ascii_lowercase();
        let kind = if lower == "wechat files" {
            Some(ImArchiveAppKind::WechatV3)
        } else if lower == "xwechat_files" {
            Some(ImArchiveAppKind::WechatV4)
        } else if lower == "tencent files" {
            Some(ImArchiveAppKind::Ntqq)
        } else {
            None
        };
        if let Some(app_kind) = kind {
            // Account root is the child right under `WeChat Files\<wxid>` / `xwechat_files\<wxid>` / `Tencent Files\<qq>`.
            if idx + 1 < segs.len() {
                let acct = segs[idx + 1];
                if !acct.eq_ignore_ascii_case("all users") && !acct.eq_ignore_ascii_case("applet") {
                    let root = segs[..=idx + 1].join("\\");
                    return Some((app_kind, root));
                }
            }
        }
    }
    None
}

fn detect_im_subdir_classification(full_path: &str) -> Option<ImSubdirClassification> {
    let (app_kind, account_root) = detect_im_root_for_path(full_path)?;
    let full_norm = normalize_path_for_hash(full_path);
    let root_norm = normalize_path_for_hash(&account_root);
    let rel = full_norm.strip_prefix(&format!(r"{root_norm}\"))?;

    match app_kind {
        ImArchiveAppKind::WechatV3 => {
            if rel == "msg"
                || rel.starts_with(r"msg\")
                || rel == "config"
                || rel.starts_with(r"config\")
                || rel == "fav"
                || rel.starts_with(r"fav\")
                || rel == "customemotion"
                || rel.starts_with(r"customemotion\")
            {
                return Some(ImSubdirClassification::ForbiddenDbOrConfig { app_kind });
            }
            if rel == "filestorage"
                || rel == r"filestorage\video"
                || rel.starts_with(r"filestorage\video\")
                || rel == r"filestorage\file"
                || rel.starts_with(r"filestorage\file\")
                || rel == r"filestorage\image"
                || rel.starts_with(r"filestorage\image\")
                || rel == r"filestorage\msgattach"
                || rel.starts_with(r"filestorage\msgattach\")
            {
                let cat = if rel.contains(r"\video") {
                    Some("video")
                } else if rel.contains(r"\file") {
                    Some("file")
                } else if rel.contains(r"\image") {
                    Some("image")
                } else {
                    None
                };
                return Some(ImSubdirClassification::AllowedMedia {
                    app_kind,
                    account_root,
                    category_hint: cat,
                });
            }
        }
        ImArchiveAppKind::WechatV4 => {
            if rel == "db_storage"
                || rel.starts_with(r"db_storage\")
                || rel == "config"
                || rel.starts_with(r"config\")
                || rel == "all_users"
                || rel.starts_with(r"all_users\")
            {
                return Some(ImSubdirClassification::ForbiddenDbOrConfig { app_kind });
            }
            if rel == r"msg\video"
                || rel.starts_with(r"msg\video\")
                || rel == r"msg\file"
                || rel.starts_with(r"msg\file\")
                || rel == r"msg\attach"
                || rel.starts_with(r"msg\attach\")
            {
                let cat = if rel.starts_with(r"msg\video") {
                    Some("video")
                } else if rel.starts_with(r"msg\file") {
                    Some("file")
                } else {
                    None
                };
                return Some(ImSubdirClassification::AllowedMedia {
                    app_kind,
                    account_root,
                    category_hint: cat,
                });
            }
        }
        ImArchiveAppKind::Ntqq | ImArchiveAppKind::QqLegacy => {
            if rel == "nt_db"
                || rel.starts_with(r"nt_db\")
                || rel.starts_with(r"nt_qq\nt_db")
                || rel == "audio"
                || rel.starts_with(r"audio\")
                || rel.starts_with("config")
            {
                return Some(ImSubdirClassification::ForbiddenDbOrConfig { app_kind });
            }
            if rel == r"nt_qq\nt_data\video"
                || rel.starts_with(r"nt_qq\nt_data\video\")
                || rel == r"nt_qq\nt_data\file"
                || rel.starts_with(r"nt_qq\nt_data\file\")
                || rel == r"nt_qq\nt_data\pic"
                || rel.starts_with(r"nt_qq\nt_data\pic\")
                || rel == "filerecv"
                || rel.starts_with(r"filerecv\")
                || rel == "video"
                || rel.starts_with(r"video\")
            {
                let eff_kind = if rel.starts_with("filerecv") || rel.starts_with("video") {
                    ImArchiveAppKind::QqLegacy
                } else {
                    ImArchiveAppKind::Ntqq
                };
                let cat = if rel.contains("video") {
                    Some("video")
                } else if rel.contains("file") {
                    Some("file")
                } else if rel.contains("pic") {
                    Some("image")
                } else {
                    None
                };
                return Some(ImSubdirClassification::AllowedMedia {
                    app_kind: eff_kind,
                    account_root,
                    category_hint: cat,
                });
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn build_software_adapter_metadata(
    group: &SoftwareUsageGroupDto,
    attributed_roots: &[String],
    vf_families: &[VersionFamilyDto],
    cfg_probes: &[ConfigAdapterProbeItem],
    od_sync_roots: &[core_actions::OneDriveSyncRootInfo],
    im_matched_app: Option<ImArchiveAppKind>,
    im_matched_paths: &[String],
    im_matched_bytes: u64,
    od_active_verified: bool,
    od_matched_paths: &[String],
    od_matched_bytes: u64,
    wof_matched_paths: &[String],
    wof_matched_bytes: u64,
    guard: &PathGuard,
) -> SoftwareAdapterMetadataDto {
    let mut capabilities: Vec<SoftwareAdapterCapabilityDto> = Vec::new();
    let group_entry_norms: Vec<String> = group
        .entries
        .iter()
        .map(|e| normalize_path_for_hash(&e.full_path))
        .collect();
    let group_name_compact: String = group
        .display_name
        .chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect();

    // 1. VersionFamilyAdapter capability
    let matched_vfs: Vec<&VersionFamilyDto> = vf_families
        .iter()
        .filter(|fam| {
            fam.members.iter().any(|m| {
                let mn = normalize_path_for_hash(&m.path);
                group_entry_norms
                    .iter()
                    .any(|gn| is_same_or_descendant(&mn, gn) || is_same_or_descendant(gn, &mn))
            }) || (!group_name_compact.is_empty() && group_name_compact.contains(&fam.product_key))
        })
        .collect();
    for fam in matched_vfs {
        let has_old = fam.reclaimable_version_count > 0;
        let paths: Vec<String> = fam
            .members
            .iter()
            .filter(|m| m.disposition == VersionEntryDisposition::OldCandidate)
            .take(5)
            .map(|m| m.path.clone())
            .collect();
        capabilities.push(SoftwareAdapterCapabilityDto {
            adapter_kind: SoftwareAdapterKind::VersionFamily,
            adapter_id: fam.family_id.clone(),
            title: format!("旧版本家族隔离 · {}", fam.display_name),
            recipe_kind: RecipeKind::VersionFamilyQuarantine,
            status: if has_old {
                AdapterCapabilityStatus::Available
            } else {
                AdapterCapabilityStatus::Degraded
            },
            is_executable: has_old,
            candidate_bytes: fam.reclaimable_allocated_bytes,
            candidate_count: fam.reclaimable_version_count,
            reason: if has_old {
                format!(
                    "识别到 {} 个可隔离旧版本（已硬保护 {} 个活跃/最高版本），仅走双模式诚实隔离区。",
                    fam.reclaimable_version_count, fam.protected_version_count
                )
            } else {
                format!(
                    "检测到 {} 个版本，但全部命中活跃保护信号，当前无需清理。",
                    fam.total_version_count
                )
            },
            matched_paths: paths,
        });
    }

    // 2. ConfigAwareRelocate capability
    for cfg in cfg_probes {
        let executable = cfg.availability == ConfigRelocateAvailability::Ready;
        let status = if executable {
            AdapterCapabilityStatus::Available
        } else {
            AdapterCapabilityStatus::Degraded
        };
        let reason = if executable {
            if !cfg.conflicts.is_empty() {
                format!(
                    "支持配置感知源头迁移（检测到 {} 项配置/环境变量优先级冲突，可在计划中一并修补并备份原配置）。",
                    cfg.conflicts.len()
                )
            } else {
                "支持受控配置文件 / HKCU 环境变量改道与 SHA-256 备份一键回滚。".to_string()
            }
        } else {
            cfg.downgrade_reason
                .clone()
                .unwrap_or_else(|| "配置 Schema 门禁已降级为只读迁移指引".to_string())
        };
        capabilities.push(SoftwareAdapterCapabilityDto {
            adapter_kind: SoftwareAdapterKind::ConfigAwareRelocate,
            adapter_id: cfg.adapter.as_str().to_string(),
            title: format!("配置感知迁移 · {}", cfg.display_name),
            recipe_kind: RecipeKind::ConfigAwareRelocate,
            status,
            is_executable: executable,
            candidate_bytes: group.migrate_bytes.max(group.unknown_bytes),
            candidate_count: 1,
            reason,
            matched_paths: cfg
                .effective_current_path
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect(),
        });
    }

    // 3. ImColdMediaArchive capability
    if let Some(app_kind) = im_matched_app {
        capabilities.push(SoftwareAdapterCapabilityDto {
            adapter_kind: SoftwareAdapterKind::ImColdMediaArchive,
            adapter_id: format!("im:{}", app_kind.as_str()),
            title: "微信 / QQ 冷媒体跨盘归档".to_string(),
            recipe_kind: RecipeKind::ImColdMediaArchive,
            status: AdapterCapabilityStatus::Available,
            is_executable: true,
            candidate_bytes: im_matched_bytes,
            candidate_count: im_matched_paths.len(),
            reason: "已定位受控媒体白名单子树（严格避开聊天数据库），支持跨盘归档与逐文件 SHA-256 精确原位恢复。".to_string(),
            matched_paths: im_matched_paths.to_vec(),
        });
    }

    // 4. OneDriveDehydrate capability
    let group_touches_onedrive = !od_matched_paths.is_empty()
        || group.display_name.to_ascii_lowercase().contains("onedrive")
        || attributed_roots.iter().any(|r| {
            let rn = normalize_path_for_hash(r);
            od_sync_roots
                .iter()
                .any(|sr| is_same_or_descendant(&rn, &normalize_path_for_hash(&sr.path)))
        });
    if group_touches_onedrive {
        let active_root = od_sync_roots.iter().any(|r| r.is_active_cloud_sync_root);
        let ready = active_root && (od_active_verified || !od_sync_roots.is_empty());
        capabilities.push(SoftwareAdapterCapabilityDto {
            adapter_kind: SoftwareAdapterKind::OneDriveDehydrate,
            adapter_id: "onedrive:dehydrate".to_string(),
            title: "OneDrive 官方云端脱水".to_string(),
            recipe_kind: RecipeKind::OneDriveDehydrate,
            status: if ready {
                AdapterCapabilityStatus::Available
            } else {
                AdapterCapabilityStatus::Blocked
            },
            is_executable: ready,
            candidate_bytes: od_matched_bytes,
            candidate_count: od_matched_paths.len(),
            reason: if ready {
                "通过 Windows Cloud Filter 官方 API 仅对 IN_SYNC 文件释放本地副本，绝不删除云端文件或创建 Junction。".to_string()
            } else {
                "未检测到通过 CfGetSyncRootInfoByPath 验证的活跃 OneDrive 同步根，脱水已安全阻断。".to_string()
            },
            matched_paths: od_matched_paths.to_vec(),
        });
    }

    // 5. WofInPlaceCompress capability
    let install_wof_ok = group.entries.iter().any(|e| {
        e.role == SoftwareEntryRole::InstallBody
            && !e.is_ignored
            && e.effective_bytes >= ATTRIBUTED_WOF_MIN_BYTES
            && guard.ensure_compress_allowed(&e.full_path).is_ok()
    });
    if !wof_matched_paths.is_empty() || install_wof_ok {
        let mut paths = wof_matched_paths.to_vec();
        if paths.is_empty() {
            for e in &group.entries {
                if e.role == SoftwareEntryRole::InstallBody
                    && !e.is_ignored
                    && e.effective_bytes >= ATTRIBUTED_WOF_MIN_BYTES
                    && guard.ensure_compress_allowed(&e.full_path).is_ok()
                {
                    paths.push(e.full_path.clone());
                    if paths.len() >= 3 {
                        break;
                    }
                }
            }
        }
        capabilities.push(SoftwareAdapterCapabilityDto {
            adapter_kind: SoftwareAdapterKind::WofInPlaceCompress,
            adapter_id: "wof:compress".to_string(),
            title: "WOF 应用原地透明压缩".to_string(),
            recipe_kind: RecipeKind::WofInPlaceCompress,
            status: AdapterCapabilityStatus::Available,
            is_executable: true,
            candidate_bytes: if wof_matched_bytes > 0 {
                wof_matched_bytes
            } else {
                group.install_bytes
            },
            candidate_count: paths.len(),
            reason: "通过 NTFS WOF 原地透明压缩减少物理占用，支持分层抽样估算与按 FRN 身份校验一键幂等撤销。".to_string(),
            matched_paths: paths,
        });
    }

    let executable_adapter_count = capabilities.iter().filter(|c| c.is_executable).count();
    let summary = if executable_adapter_count > 0 {
        format!(
            "已挂载 {} 项可执行受控适配器（共 {} 项能力元数据），点击命中子目录可直接生成对应 ActionPlan。",
            executable_adapter_count,
            capabilities.len()
        )
    } else if !capabilities.is_empty() {
        format!(
            "当前命中 {} 项适配器但均处于受保护/降级状态，未匹配子目录保持 🟣 未知态。",
            capabilities.len()
        )
    } else {
        "当前无已挂载的专用 V1.7 适配器；可结合 Top 20 未知子目录画像或通过 diskpulse-cli inspect 进一步确认用途。"
            .to_string()
    };

    SoftwareAdapterMetadataDto {
        software_id: group.software_id.clone(),
        display_name: group.display_name.clone(),
        capabilities,
        executable_adapter_count,
        summary,
    }
}

fn is_same_or_descendant(candidate_norm: &str, ancestor_norm: &str) -> bool {
    if candidate_norm == ancestor_norm {
        return true;
    }
    let prefix = ancestor_norm.trim_end_matches('\\');
    candidate_norm
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('\\'))
}

// ============================================================================
// Plan Option Parsing & Process Image Enumeration
// ============================================================================

#[derive(Debug, Default)]
struct ParsedVersionFamilyPlanOptions {
    family_ids: Option<Vec<String>>,
    family_kinds: Option<Vec<VersionFamilyKind>>,
    selected_paths: Option<Vec<String>>,
    min_bytes: Option<u64>,
    jetbrains_recent_protect_days: Option<u32>,
    sdk_recent_protect_days: Option<u32>,
    keep_recent_days: Option<u32>,
    keep_count: Option<usize>,
}

fn parse_version_family_plan_options(
    options: &BTreeMap<String, serde_json::Value>,
) -> Result<ParsedVersionFamilyPlanOptions, CommandError> {
    let mut out = ParsedVersionFamilyPlanOptions::default();

    let mut fam_ids: Vec<String> = Vec::new();
    if let Some(single) = options.get("family_id").and_then(|v| v.as_str()) {
        if !single.trim().is_empty() {
            fam_ids.push(single.trim().to_string());
        }
    }
    if let Some(arr) = options.get("family_ids").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                fam_ids.push(s.to_string());
            }
        }
    }
    if !fam_ids.is_empty() {
        out.family_ids = Some(fam_ids);
    }

    if let Some(arr) = options.get("family_kinds").and_then(|v| v.as_array()) {
        let mut kinds = Vec::new();
        for item in arr {
            let Some(s) = item.as_str() else {
                return Err(CommandError::new(
                    "invalid_request",
                    "options.family_kinds 必须为字符串数组",
                ));
            };
            let kind: VersionFamilyKind =
                serde_json::from_value(serde_json::Value::String(s.to_string())).map_err(|_| {
                    CommandError::new("invalid_request", format!("无效的旧版本家族类型 '{s}'"))
                })?;
            kinds.push(kind);
        }
        if !kinds.is_empty() {
            out.family_kinds = Some(kinds);
        }
    }

    let raw_paths_val = options
        .get("selected_paths")
        .or_else(|| options.get("paths"));
    if let Some(val) = raw_paths_val {
        let Some(arr) = val.as_array() else {
            return Err(CommandError::new(
                "invalid_request",
                "options.selected_paths 必须为路径字符串数组",
            ));
        };
        let mut paths = Vec::new();
        for item in arr {
            let Some(s) = item.as_str() else {
                return Err(CommandError::new(
                    "invalid_request",
                    "options.selected_paths 数组元素必须为字符串",
                ));
            };
            if !s.trim().is_empty() {
                paths.push(s.trim().to_string());
            }
        }
        out.selected_paths = Some(paths);
    }

    if let Some(v) = options.get("min_bytes").and_then(|v| v.as_u64()) {
        out.min_bytes = Some(v);
    }
    if let Some(v) = options
        .get("jetbrains_recent_protect_days")
        .and_then(|v| v.as_u64())
    {
        out.jetbrains_recent_protect_days = Some(u32::try_from(v).unwrap_or(u32::MAX));
    }
    if let Some(v) = options
        .get("sdk_recent_protect_days")
        .and_then(|v| v.as_u64())
    {
        out.sdk_recent_protect_days = Some(u32::try_from(v).unwrap_or(u32::MAX));
    }
    if let Some(v) = options.get("keep_recent_days").and_then(|v| v.as_u64()) {
        out.keep_recent_days = Some(u32::try_from(v).unwrap_or(u32::MAX));
    }
    if let Some(v) = options.get("keep_count").and_then(|v| v.as_u64()) {
        if !(1..=20).contains(&v) {
            return Err(CommandError::new(
                "invalid_request",
                format!("options.keep_count 必须在 1..=20 范围内，当前为 {v}"),
            ));
        }
        out.keep_count = Some(v as usize);
    }

    Ok(out)
}

pub(crate) const fn version_family_kind_str(kind: VersionFamilyKind) -> &'static str {
    match kind {
        VersionFamilyKind::Jetbrains => "jetbrains",
        VersionFamilyKind::ElectronSquirrel => "electron_squirrel",
        VersionFamilyKind::ImBrowser => "im_browser",
        VersionFamilyKind::SdkRuntime => "sdk_runtime",
    }
}

/// Best-effort enumeration of currently running process full Win32 executable paths in the
/// normal-privilege user session (used strictly as read-only active-version protection signals).
fn enumerate_running_process_image_paths() -> Vec<String> {
    #[cfg(windows)]
    {
        win_running_paths::enumerate()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

#[cfg(windows)]
mod win_running_paths {
    use std::mem::size_of;

    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    struct HandleGuard(HANDLE);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE && !self.0.is_invalid() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    pub(super) fn enumerate() -> Vec<String> {
        let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
            return Vec::new();
        };
        let _snap_guard = HandleGuard(snap);

        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut paths = Vec::new();
        let mut buf = vec![0u16; 1024];

        if unsafe { Process32FirstW(snap, &mut entry) }.is_ok() {
            loop {
                if entry.th32ProcessID != 0 {
                    if let Ok(proc_handle) = unsafe {
                        OpenProcess(
                            PROCESS_QUERY_LIMITED_INFORMATION,
                            false,
                            entry.th32ProcessID,
                        )
                    } {
                        let _pg = HandleGuard(proc_handle);
                        let mut len = buf.len() as u32;
                        if unsafe {
                            QueryFullProcessImageNameW(
                                proc_handle,
                                PROCESS_NAME_WIN32,
                                PWSTR(buf.as_mut_ptr()),
                                &mut len,
                            )
                        }
                        .is_ok()
                            && len > 0
                        {
                            paths.push(String::from_utf16_lossy(&buf[..len as usize]));
                        }
                    }
                }
                if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
                    break;
                }
            }
        }
        paths
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    use core_actions::{
        AuditActionType, AuditLogFilter, AuditLogStore, MockLockInspector, MockVolumeProbe,
        OneDriveAccountKind, PathGuard, QuarantineConfig, QuarantineFilter, QuarantineManager,
        QuarantineStore, VolumeCandidate,
    };
    use core_mft::{
        build_tree_from_mft, DataStream, FileNameAttr, FileNameNamespace, FileReference, MftRecord,
        FILE_ATTR_DIRECTORY, FILE_ATTR_REPARSE_POINT, FRN_ROOT_DIR,
    };
    use core_protocol::{
        BackendKind, DataDirMode, DataDirResolution, GhostBreakdown, HelperStatus,
        InstalledSoftwareInventoryPayload, IpcError, IpcErrorCode, PongInfo, PrivilegedBackend,
        ScanMode, ScanVolumeIpcOutput, ScanVolumeIpcRequest, UserContext, VolumeSummary,
    };
    use core_rules::{
        EnvContext, InstalledSoftwareInventory, OrphanConfig, SoftwareAttributionIndex,
        UninstallEntry, UninstallSource,
    };

    use crate::actions::{ExecuteSoftwarePlanRequest, PlanOverallStatus};
    use crate::explorer::build_classification_indices;
    use crate::state::{build_dir_hash_index, CachedVolumeScan, DesktopState};

    const NOW_MS: i64 = 1_750_000_000_000;
    const DAY_MS: i64 = 86_400_000;
    const FILETIME_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
    static SANDBOX_SEQ: AtomicU64 = AtomicU64::new(1);

    fn unix_ms_to_ft(ms: i64) -> u64 {
        FILETIME_UNIX_EPOCH_TICKS + (ms.max(0) as u64) * 10_000
    }

    fn temp_sandbox(tag: &str) -> PathBuf {
        let id = SANDBOX_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("diskpulse-e55a-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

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

    fn build_state_for_user(sandbox: &Path, user_profile: &str) -> DesktopState {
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
        let uctx = UserContext {
            user_sid: "S-1-5-21-1000-2000-3000-1001".to_string(),
            user_profile: user_profile.to_string(),
            local_app_data: format!(r"{user_profile}\AppData\Local"),
            username: Some("alice".to_string()),
            user_env_overrides: BTreeMap::new(),
        };
        let env = EnvContext::from_user_context(
            &uctx.user_profile,
            Some(&uctx.local_app_data),
            &uctx.user_env_overrides,
        );
        DesktopState::initialize_with(
            "0.1.0-test".to_string(),
            data_dir,
            &repo_rules,
            env,
            uctx,
            false,
            Arc::new(StubNoopBackend),
        )
        .expect("test DesktopState")
    }

    fn seed_synthetic_scan(
        state: &DesktopState,
        volume: &str,
        tree: DirectoryTree,
        inventory: InstalledSoftwareInventory,
    ) {
        let dir_hash_index = build_dir_hash_index(&tree);
        let software_index = Arc::new(SoftwareAttributionIndex::build(&inventory));
        let (cls, indices, attrs) = {
            let engine = state.rule_engine().read().unwrap();
            let cls =
                engine.classify_tree_with_inventory(&tree, &inventory, &OrphanConfig::default());
            let indices = build_classification_indices(&tree, &cls, &engine);
            let attrs =
                software_index.attribute_tree(&tree, engine.env(), engine.blacklist(), Some(&cls));
            (cls, indices, attrs)
        };
        state.set_last_inventory(inventory);
        let initial_alloc = tree.stats().file_allocated;
        state.cached_scans().write().unwrap().insert(
            volume.to_string(),
            CachedVolumeScan {
                summary: VolumeSummary {
                    volume: volume.to_string(),
                    label: Some("Test".to_string()),
                    filesystem: Some("NTFS".to_string()),
                    scan_mode: ScanMode::MftRaw,
                    total_capacity: 500_000_000_000,
                    total_used: initial_alloc + 100_000,
                    free_bytes: 500_000_000_000u64.saturating_sub(initial_alloc + 100_000),
                    file_allocated: initial_alloc,
                    ghost_bytes: 100_000,
                    meta_file_bytes: 0,
                    total_files: tree.stats().total_files,
                    total_dirs: tree.stats().total_dirs,
                    scanned_at: NOW_MS,
                    scan_duration_ms: 5,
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
                software_index,
                attributions_by_node: attrs,
                fallback_reason: None,
                auto_snapshot_id: None,
                scan_generation: 1,
            },
        );
    }

    struct MftFixture {
        next_frn: u64,
        records: Vec<MftRecord>,
        dirs: HashMap<(u64, String), u64>,
    }

    impl MftFixture {
        fn new() -> Self {
            Self {
                next_frn: 200,
                records: Vec::new(),
                dirs: HashMap::new(),
            }
        }

        fn ensure_dir(&mut self, segs: &[&str], mtime_ms: i64) -> u64 {
            self.ensure_dir_with_reparse(segs, mtime_ms, None)
        }

        fn ensure_dir_with_reparse(
            &mut self,
            segs: &[&str],
            mtime_ms: i64,
            reparse_tag: Option<u32>,
        ) -> u64 {
            let mut cur = FRN_ROOT_DIR;
            let ft = unix_ms_to_ft(mtime_ms);
            for (i, seg) in segs.iter().enumerate() {
                let is_last = i + 1 == segs.len();
                let key = (cur, seg.to_ascii_lowercase());
                if let Some(&existing) = self.dirs.get(&key) {
                    cur = existing;
                    continue;
                }
                let frn = self.next_frn;
                self.next_frn += 1;
                let tag = if is_last { reparse_tag } else { None };
                let attrs = FILE_ATTR_DIRECTORY
                    | if tag.is_some() {
                        FILE_ATTR_REPARSE_POINT
                    } else {
                        0
                    };
                self.records.push(MftRecord {
                    frn,
                    sequence_number: 1,
                    is_directory: true,
                    is_meta: false,
                    file_attributes: attrs,
                    created_time: ft,
                    modified_time: ft,
                    hard_link_count: 1,
                    reparse_tag: tag,
                    names: vec![FileNameAttr {
                        parent_ref: FileReference::from_parts(cur, 1),
                        created_time: ft,
                        modified_time: ft,
                        mft_modified_time: ft,
                        accessed_time: ft,
                        allocated_size: 0,
                        real_size: 0,
                        flags: attrs,
                        reparse_value: tag.unwrap_or(0),
                        namespace: FileNameNamespace::Win32,
                        name: (*seg).to_string(),
                    }],
                    streams: Vec::new(),
                    allocated_size: 0,
                    logical_size: 0,
                    is_compressed_or_sparse: false,
                    merged_extension_count: 0,
                });
                self.dirs.insert(key, frn);
                cur = frn;
            }
            cur
        }

        fn add_file(&mut self, parent: u64, name: &str, bytes: u64, mtime_ms: i64) {
            let frn = self.next_frn;
            self.next_frn += 1;
            let ft = unix_ms_to_ft(mtime_ms);
            self.records.push(MftRecord {
                frn,
                sequence_number: 1,
                is_directory: false,
                is_meta: false,
                file_attributes: 0x20,
                created_time: ft,
                modified_time: ft,
                hard_link_count: 1,
                reparse_tag: None,
                names: vec![FileNameAttr {
                    parent_ref: FileReference::from_parts(parent, 1),
                    created_time: ft,
                    modified_time: ft,
                    mft_modified_time: ft,
                    accessed_time: ft,
                    allocated_size: bytes,
                    real_size: bytes,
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
                    allocated_size: bytes,
                    logical_size: bytes,
                }],
                allocated_size: bytes,
                logical_size: bytes,
                is_compressed_or_sparse: false,
                merged_extension_count: 0,
            });
        }

        fn build(self, volume: &str) -> DirectoryTree {
            build_tree_from_mft(volume, &self.records).unwrap()
        }
    }

    #[test]
    fn e55a_version_family_plan_rejects_direct_delete_and_protected_active_bypass() {
        let sandbox = temp_sandbox("vf-guardrails");
        let state = build_state_for_user(&sandbox, r"C:\Users\alice");
        let old = NOW_MS - 90 * DAY_MS;

        let mut fx = MftFixture::new();
        let py_old = fx.ensure_dir(
            &[
                "Users",
                "alice",
                "AppData",
                "Local",
                "JetBrains",
                "PyCharm2023.3",
            ],
            old,
        );
        fx.add_file(py_old, "cache.bin", 60 * 1024 * 1024, old);
        let py_new = fx.ensure_dir(
            &[
                "Users",
                "alice",
                "AppData",
                "Local",
                "JetBrains",
                "PyCharm2024.3",
            ],
            NOW_MS - DAY_MS,
        );
        fx.add_file(py_new, "cache.bin", 120 * 1024 * 1024, NOW_MS - DAY_MS);

        let rust_old = fx.ensure_dir(
            &[
                "Users",
                "alice",
                ".rustup",
                "toolchains",
                "1.70.0-x86_64-pc-windows-msvc",
            ],
            old,
        );
        fx.add_file(rust_old, "rustc.exe", 200 * 1024 * 1024, old);
        let rust_stable = fx.ensure_dir(
            &[
                "Users",
                "alice",
                ".rustup",
                "toolchains",
                "stable-x86_64-pc-windows-msvc",
            ],
            old,
        );
        fx.add_file(rust_stable, "rustc.exe", 220 * 1024 * 1024, old);

        let tree = fx.build("C:");
        seed_synthetic_scan(&state, "C:", tree, InstalledSoftwareInventory::default());

        let guard = PathGuard::from_user_context(state.user_context());
        let locks = MockLockInspector::unlocked();
        let vols = MockVolumeProbe::new(vec![
            VolumeCandidate {
                drive: "C:".to_string(),
                is_fixed: true,
                available_bytes: 50_000_000_000,
                quarantine_root_override: None,
            },
            VolumeCandidate {
                drive: "D:".to_string(),
                is_fixed: true,
                available_bytes: 400_000_000_000,
                quarantine_root_override: None,
            },
        ]);
        let q_mgr = QuarantineManager::new(&guard, &locks, &vols, QuarantineConfig::default());
        let empty_signals = VersionFamilyActiveSignals::default();

        // 1. DirectDelete MUST be rejected with `direct_delete_not_allowed`
        let err_dd = state
            .preview_version_family_quarantine_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::VersionFamilyQuarantine,
                    volume: "C:".to_string(),
                    software_id: None,
                    clean_mode: Some(BatchCleanMode::DirectDelete),
                    quarantine_policy: None,
                    target_path: None,
                    options: BTreeMap::new(),
                },
                &q_mgr,
                &locks,
                Some(&empty_signals),
                Some(NOW_MS),
            )
            .unwrap_err();
        assert_eq!(err_dd.code, "direct_delete_not_allowed");

        // 2. Trying to bypass ProtectedActive by sending ONLY the active highest version MUST fail
        let mut bypass_opts = BTreeMap::new();
        bypass_opts.insert(
            "selected_paths".to_string(),
            serde_json::json!([r"C:\Users\alice\AppData\Local\JetBrains\PyCharm2024.3"]),
        );
        let err_prot = state
            .preview_version_family_quarantine_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::VersionFamilyQuarantine,
                    volume: "C:".to_string(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: None,
                    options: bypass_opts,
                },
                &q_mgr,
                &locks,
                Some(&empty_signals),
                Some(NOW_MS),
            )
            .unwrap_err();
        assert_eq!(err_prot.code, "protected_version_blocked");

        // 3. Normal preview strips ProtectedActive, keeps JetBrains old checked and SDK old UNCHECKED
        let plan = state
            .preview_version_family_quarantine_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::VersionFamilyQuarantine,
                    volume: "C:".to_string(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: None,
                    options: BTreeMap::new(),
                },
                &q_mgr,
                &locks,
                Some(&empty_signals),
                Some(NOW_MS),
            )
            .unwrap();
        assert_eq!(plan.recipe_kind, RecipeKind::VersionFamilyQuarantine);
        assert_eq!(plan.reversibility, PlanReversibility::Reversible);
        let q_steps: Vec<&PlanStep> = plan
            .steps
            .iter()
            .filter(|s| s.kind == PlanStepKind::QuarantineTarget)
            .collect();
        assert_eq!(q_steps.len(), 2);
        let jb_step = q_steps
            .iter()
            .find(|s| s.params_preview["family_kind"] == "jetbrains")
            .unwrap();
        assert!(jb_step.default_enabled);
        let sdk_step = q_steps
            .iter()
            .find(|s| s.params_preview["family_kind"] == "sdk_runtime")
            .unwrap();
        assert!(!sdk_step.default_enabled);
        assert!(q_steps
            .iter()
            .all(|s| !s.params_preview["path"].contains("2024.3")));
        assert!(q_steps
            .iter()
            .all(|s| !s.params_preview["path"].contains("stable-")));

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e55a_version_family_quarantine_executes_and_writes_audit_log() {
        let sandbox = temp_sandbox("vf-exec");
        let fake_profile = sandbox.join("Users").join("alice");
        let jb_local = fake_profile.join("AppData").join("Local").join("JetBrains");
        let old_dir = jb_local.join("PyCharm2023.3");
        let active_dir = jb_local.join("PyCharm2024.3");
        fs::create_dir_all(&old_dir).unwrap();
        fs::create_dir_all(&active_dir).unwrap();
        fs::write(old_dir.join("old.bin"), vec![0xABu8; 2 * 1024 * 1024]).unwrap();
        fs::write(active_dir.join("active.bin"), vec![0xCDu8; 3 * 1024 * 1024]).unwrap();

        let vol = extract_drive_upper(&sandbox.to_string_lossy()).unwrap();
        let state = build_state_for_user(&sandbox, &fake_profile.to_string_lossy());

        // Build tree matching the real sandbox paths so `execute_software_plan` moves the real dir!
        let rel_after_drive = sandbox
            .to_string_lossy()
            .trim_start_matches(&vol)
            .trim_start_matches('\\')
            .to_string();
        let base_segs: Vec<String> = rel_after_drive.split('\\').map(str::to_string).collect();
        let mut old_segs = base_segs.clone();
        old_segs.extend(
            [
                "Users",
                "alice",
                "AppData",
                "Local",
                "JetBrains",
                "PyCharm2023.3",
            ]
            .into_iter()
            .map(str::to_string),
        );
        let mut active_segs = base_segs;
        active_segs.extend(
            [
                "Users",
                "alice",
                "AppData",
                "Local",
                "JetBrains",
                "PyCharm2024.3",
            ]
            .into_iter()
            .map(str::to_string),
        );

        let old_refs: Vec<&str> = old_segs.iter().map(String::as_str).collect();
        let act_refs: Vec<&str> = active_segs.iter().map(String::as_str).collect();

        let mut fx = MftFixture::new();
        let d_old = fx.ensure_dir(&old_refs, NOW_MS - 90 * DAY_MS);
        fx.add_file(d_old, "old.bin", 2 * 1024 * 1024, NOW_MS - 90 * DAY_MS);
        let d_act = fx.ensure_dir(&act_refs, NOW_MS - DAY_MS);
        fx.add_file(d_act, "active.bin", 3 * 1024 * 1024, NOW_MS - DAY_MS);
        let tree = fx.build(&vol);

        seed_synthetic_scan(&state, &vol, tree, InstalledSoftwareInventory::default());

        let guard = PathGuard::from_user_context(state.user_context());
        let locks = MockLockInspector::unlocked();
        let vols = MockVolumeProbe::new(vec![VolumeCandidate {
            drive: vol.clone(),
            is_fixed: true,
            available_bytes: 100_000_000_000,
            quarantine_root_override: None,
        }]);
        let q_cfg = QuarantineConfig {
            mode_policy: QuarantineModePolicy::ForceSameDrive,
            same_drive_root_override: Some(sandbox.join("quarantine")),
            ..QuarantineConfig::default()
        };
        let q_mgr = QuarantineManager::new(&guard, &locks, &vols, q_cfg);
        let empty_signals = VersionFamilyActiveSignals::default();

        let plan = state
            .preview_version_family_quarantine_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::VersionFamilyQuarantine,
                    volume: vol.clone(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: Some(QuarantineModePolicy::ForceSameDrive),
                    target_path: None,
                    options: BTreeMap::new(),
                },
                &q_mgr,
                &locks,
                Some(&empty_signals),
                Some(NOW_MS),
            )
            .unwrap();

        let q_step_id = plan
            .steps
            .iter()
            .find(|s| s.kind == PlanStepKind::QuarantineTarget)
            .unwrap()
            .step_id
            .clone();

        let receipt = state
            .execute_software_plan_with(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan.plan_id.clone(),
                    selected_optional_step_ids: vec![q_step_id],
                    accepted_confirmation_keys: Vec::new(),
                    task_id: None,
                },
                &q_mgr,
                |_| {},
                &|_| None,
                &|_| {},
            )
            .unwrap();

        assert_eq!(receipt.overall_status, PlanOverallStatus::Succeeded);
        // Old version moved to quarantine; active version untouched!
        assert!(!old_dir.exists());
        assert!(active_dir.exists());
        // Same-drive quarantine MUST honestly report staged_bytes > 0 and 0 immediate reclaim!
        assert!(receipt.space_delta.same_volume_staged_bytes >= 2 * 1024 * 1024);
        assert_eq!(receipt.space_delta.cross_volume_moved_bytes, 0);

        let q_store = QuarantineStore::open_in_data_dir(state.data_dir()).unwrap();
        let q_items = q_store.list(&QuarantineFilter::default()).unwrap();
        assert_eq!(q_items.len(), 1);

        let audit_store = AuditLogStore::open_in_data_dir(state.data_dir()).unwrap();
        let logs = audit_store
            .list(&AuditLogFilter {
                action_type: Some(AuditActionType::VersionFamilyQuarantine),
                limit: Some(10),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(logs.len(), 1);
        assert!(logs[0].success);

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e55a_inspect_attributed_data_returns_top20_profiles_adapter_matches_and_keeps_unknown_purple(
    ) {
        let sandbox = temp_sandbox("attributed-drilldown");
        let state = build_state_for_user(&sandbox, r"C:\Users\alice");
        let old = NOW_MS - 45 * DAY_MS;

        let mut fx = MftFixture::new();
        // Software: "AcmeStudio" installed in Program Files + attributed data in LocalAppData\AcmeStudio
        let inst = fx.ensure_dir(&["Program Files", "AcmeStudio"], old);
        fx.add_file(inst, "AcmeStudio.exe", 80 * 1024 * 1024, old);

        let app_root = fx.ensure_dir(&["Users", "alice", "AppData", "Local", "AcmeStudio"], old);
        fx.add_file(app_root, "Update.exe", 2 * 1024 * 1024, old);

        // Squirrel versions under AcmeStudio: app-1.0.0 (old) + app-2.0.0 (active highest)
        let v_old = fx.ensure_dir(
            &[
                "Users",
                "alice",
                "AppData",
                "Local",
                "AcmeStudio",
                "app-1.0.0",
            ],
            old,
        );
        fx.add_file(v_old, "AcmeStudio.exe", 120 * 1024 * 1024, old);
        let v_new = fx.ensure_dir(
            &[
                "Users",
                "alice",
                "AppData",
                "Local",
                "AcmeStudio",
                "app-2.0.0",
            ],
            NOW_MS - DAY_MS,
        );
        fx.add_file(v_new, "AcmeStudio.exe", 150 * 1024 * 1024, NOW_MS - DAY_MS);

        // Large WOF-eligible binary subdir (>= 50 MiB, .dll/.pak)
        let wof_dir = fx.ensure_dir_with_reparse(
            &[
                "Users",
                "alice",
                "AppData",
                "Local",
                "AcmeStudio",
                "EngineBinaries",
            ],
            old,
            Some(IO_REPARSE_TAG_WOF),
        );
        fx.add_file(wof_dir, "engine.dll", 90 * 1024 * 1024, old);

        // 22 opaque unknown subdirs (e.g., user media/custom blobs) to verify Top 20 cap & purple unknown state
        for i in 0..22u64 {
            let name = format!("OpaqueData_{i:02}");
            let d = fx.ensure_dir(
                &["Users", "alice", "AppData", "Local", "AcmeStudio", &name],
                old,
            );
            fx.add_file(d, "blob.custom", (10 + i) * 1024 * 1024, old);
        }

        let tree = fx.build("C:");
        let inv = InstalledSoftwareInventory::from_entries(
            vec![UninstallEntry {
                registry_key: "AcmeStudio".to_string(),
                source: UninstallSource::Hklm64,
                display_name: Some("AcmeStudio".to_string()),
                publisher: Some("Acme Corp".to_string()),
                install_location: Some(r"C:\Program Files\AcmeStudio".to_string()),
                uninstall_string: None,
                display_icon: None,
                is_system_component: false,
            }],
            vec![],
        );
        seed_synthetic_scan(&state, "C:", tree, inv);

        let agg = state
            .get_software_aggregation(&SoftwareAggregationRequest {
                volume: "C:".to_string(),
                include_system: Some(true),
                min_total_bytes: Some(0),
                ..Default::default()
            })
            .unwrap();
        let acme = agg
            .items
            .iter()
            .find(|g| g.display_name == "AcmeStudio")
            .expect("AcmeStudio group must exist");
        assert!(acme.unknown_bytes > 0);

        let empty_signals = VersionFamilyActiveSignals::default();
        let inspection = state
            .inspect_software_attributed_data_with(
                &InspectSoftwareAttributedDataRequest {
                    volume: "C:".to_string(),
                    software_id: acme.software_id.clone(),
                    max_subdirs: None, // default Top 20
                },
                &[],
                Some(&empty_signals),
                Some(NOW_MS),
            )
            .unwrap();

        // Top 20 cap & descending allocated_bytes order
        assert_eq!(inspection.subdirs.len(), 20);
        for pair in inspection.subdirs.windows(2) {
            assert!(pair[0].allocated_bytes >= pair[1].allocated_bytes);
        }
        // Every single subdir MUST keep RiskStateDto::Unknown (never auto-promoted to Safe!)
        assert!(inspection
            .subdirs
            .iter()
            .all(|s| s.risk_state == RiskStateDto::Unknown));

        // Verify VersionFamily matches (both protected active & launchable old candidate)
        let active_sub = inspection
            .subdirs
            .iter()
            .find(|s| s.name == "app-2.0.0")
            .unwrap();
        let active_m = active_sub.matched_adapter.as_ref().unwrap();
        assert_eq!(active_m.adapter_kind, SoftwareAdapterKind::VersionFamily);
        assert!(!active_m.can_launch_plan);
        assert!(active_m.blocked_reason.is_some());

        let old_sub = inspection
            .subdirs
            .iter()
            .find(|s| s.name == "app-1.0.0")
            .unwrap();
        let old_m = old_sub.matched_adapter.as_ref().unwrap();
        assert_eq!(old_m.adapter_kind, SoftwareAdapterKind::VersionFamily);
        assert!(old_m.can_launch_plan);
        assert_eq!(old_m.recipe_kind, RecipeKind::VersionFamilyQuarantine);

        // Verify WOF match + reparse tag label
        let wof_sub = inspection
            .subdirs
            .iter()
            .find(|s| s.name == "EngineBinaries")
            .unwrap();
        assert_eq!(wof_sub.reparse_tag, Some(IO_REPARSE_TAG_WOF));
        assert_eq!(wof_sub.reparse_tag_label.as_deref(), Some("WOF 原地压缩"));
        assert_eq!(
            wof_sub.matched_adapter.as_ref().unwrap().adapter_kind,
            SoftwareAdapterKind::WofInPlaceCompress
        );

        // Verify opaque unknown subdirs stay strictly unmatched & purple Unknown with Top extensions
        let opaque = inspection
            .subdirs
            .iter()
            .find(|s| s.name == "OpaqueData_21")
            .unwrap();
        assert!(opaque.matched_adapter.is_none());
        assert_eq!(opaque.risk_state, RiskStateDto::Unknown);
        assert_eq!(opaque.extensions_top[0].extension, ".custom");

        // Verify SoftwareAdapterMetadataDto card lists both VersionFamily and WofInPlaceCompress
        assert!(inspection.adapter_metadata.executable_adapter_count >= 2);
        assert!(inspection
            .adapter_metadata
            .capabilities
            .iter()
            .any(|c| c.adapter_kind == SoftwareAdapterKind::VersionFamily && c.is_executable));
        assert!(inspection
            .adapter_metadata
            .capabilities
            .iter()
            .any(|c| c.adapter_kind == SoftwareAdapterKind::WofInPlaceCompress && c.is_executable));

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e55a_inspect_attributed_data_cross_matches_im_media_forbidden_db_and_onedrive() {
        let sandbox = temp_sandbox("attributed-im-od");
        let state = build_state_for_user(&sandbox, r"C:\Users\alice");
        let old = NOW_MS - 120 * DAY_MS;

        let mut fx = MftFixture::new();
        // Custom app pointing to a WeChat Files account subtree + OneDrive sync folder
        let wx_inst = fx.ensure_dir(&["Program Files", "CustomChat"], old);
        fx.add_file(wx_inst, "CustomChat.exe", 20 * 1024 * 1024, old);

        let wx_video = fx.ensure_dir(
            &[
                "Users",
                "alice",
                "Documents",
                "CustomChat",
                "WeChat Files",
                "wxid_demo1234",
                "FileStorage",
                "Video",
            ],
            old,
        );
        fx.add_file(wx_video, "clip.mp4", 150 * 1024 * 1024, old);

        let wx_msg = fx.ensure_dir(
            &[
                "Users",
                "alice",
                "Documents",
                "CustomChat",
                "WeChat Files",
                "wxid_demo1234",
                "Msg",
            ],
            old,
        );
        fx.add_file(wx_msg, "MSG0.db", 80 * 1024 * 1024, old);

        let od_dir = fx.ensure_dir(
            &["Users", "alice", "Documents", "CustomChat", "CloudSync"],
            old,
        );
        fx.add_file(od_dir, "deck.pptx", 60 * 1024 * 1024, old);

        let tree = fx.build("C:");
        let inv = InstalledSoftwareInventory::from_entries(
            vec![UninstallEntry {
                registry_key: "CustomChat".to_string(),
                source: UninstallSource::Hklm64,
                display_name: Some("CustomChat".to_string()),
                publisher: Some("Demo".to_string()),
                install_location: Some(r"C:\Program Files\CustomChat".to_string()),
                uninstall_string: None,
                display_icon: None,
                is_system_component: false,
            }],
            vec![],
        );
        seed_synthetic_scan(&state, "C:", tree, inv);

        let agg = state
            .get_software_aggregation(&SoftwareAggregationRequest {
                volume: "C:".to_string(),
                include_system: Some(true),
                min_total_bytes: Some(0),
                ..Default::default()
            })
            .unwrap();
        let group = agg
            .items
            .iter()
            .find(|g| g.display_name == "CustomChat")
            .unwrap();

        let od_roots = vec![OneDriveSyncRootInfo {
            path: r"C:\Users\alice\Documents\CustomChat\CloudSync".to_string(),
            canonical_path: r"c:\users\alice\documents\customchat\cloudsync".to_string(),
            account_kind: OneDriveAccountKind::Personal,
            label: "OneDrive - Personal".to_string(),
            source: "env_var".to_string(),
            is_active_cloud_sync_root: true,
            sync_root_file_id: Some(1),
            provider_name: Some("OneDrive".to_string()),
        }];

        let inspection = state
            .inspect_software_attributed_data_with(
                &InspectSoftwareAttributedDataRequest {
                    volume: "C:".to_string(),
                    software_id: group.software_id.clone(),
                    max_subdirs: Some(20),
                },
                &od_roots,
                Some(&VersionFamilyActiveSignals::default()),
                Some(NOW_MS),
            )
            .unwrap();

        let video_sub = inspection
            .subdirs
            .iter()
            .find(|s| s.name == "Video")
            .expect("WeChat Video subdir must appear");
        let vm = video_sub.matched_adapter.as_ref().unwrap();
        assert_eq!(vm.adapter_kind, SoftwareAdapterKind::ImColdMediaArchive);
        assert!(vm.can_launch_plan);

        let msg_sub = inspection
            .subdirs
            .iter()
            .find(|s| s.name == "Msg")
            .expect("WeChat Msg subdir must appear");
        let mm = msg_sub.matched_adapter.as_ref().unwrap();
        assert_eq!(mm.adapter_kind, SoftwareAdapterKind::ImColdMediaArchive);
        assert!(!mm.can_launch_plan);
        assert!(mm.blocked_reason.is_some());

        let cloud_sub = inspection
            .subdirs
            .iter()
            .find(|s| s.name == "CloudSync")
            .expect("CloudSync subdir must appear");
        let cm = cloud_sub.matched_adapter.as_ref().unwrap();
        assert_eq!(cm.adapter_kind, SoftwareAdapterKind::OneDriveDehydrate);
        assert!(cm.can_launch_plan);

        let _ = fs::remove_dir_all(&sandbox);
    }
}
