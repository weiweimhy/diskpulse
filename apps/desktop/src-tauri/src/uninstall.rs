//! Desktop-side official uninstall watch, post-uninstall residue review, and strictly
//! quarantine-only residue reclamation (`E6.2b`, Spec 10 §4 & §9.1).
//!
//! Capabilities & safety invariants:
//! - Runs strictly in the normal-privilege UI process (`diskpulse.exe`); machine-wide leftover
//!   directories (e.g. under `Program Files`) are routed through the existing whitelisted
//!   `ExecuteQuarantineAction` helper/service path with server-side `PathGuard` validation.
//! - `begin_uninstall_watch`: enforces target eligibility (rejects system components, Inbox Store
//!   apps, `System`, and `RuleOnly`), captures baseline paths and byte total, launches
//!   `ms-settings:appsfeatures` by default (or a strictly whitelisted interactive Win32 uninstaller
//!   only with explicit `confirm_launch_official_uninstaller = true`), and persists the session +
//!   `AuditActionType::UninstallLaunch` in the same SQLite transaction.
//! - `scan_uninstall_residue`: freshly re-collects `InstalledSoftwareInventory` (never relying on
//!   stale cache), enforces the uninstall confirmation hard gate (`StillInstalled` -> zero
//!   candidates), runs 4-layer anti-false-positive review (`review_uninstall_residue_*`) +
//!   `guard_uninstall_residue_paths_batch` (whole-`C:\Windows`, anti-cheat, symlink, and Restart
//!   Manager with explicit `truncated`), and persists the reviewed snapshot to `uninstall_sessions`.
//! - `RecipeKind::UninstallResidueReclaim`: strictly reversible dual-mode honest quarantine ONLY
//!   (`DirectDelete` hard-rejected with `direct_delete_not_allowed`); blocks any attempt to smuggle
//!   `Protected` / shared-vendor / non-session paths; reconciles in-memory `DirectoryTree` across
//!   all affected volumes; marks the session `reclaimed` with honest `reclaimed_bytes` (`0` for
//!   same-drive staging).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

use core_actions::{
    check_uninstall_target_eligibility, execute_uninstall_launch, generate_uninstall_session_id,
    guard_uninstall_residue_path, guard_uninstall_residue_paths_batch,
    is_permission_denied_action_error, path_requires_elevation_for_mutation,
    resolve_uninstall_launch_plan, ActionError, LockCheckOptions, LockInspector,
    NewUninstallSession, PathGuard, ProcessCloseContext, QuarantineManager, QuarantineModePolicy,
    QuarantineStore, UninstallEligibilityKind, UninstallInstallKind, UninstallLaunchMethod,
    UninstallLauncher, UninstallResidueDisposition, UninstallSessionFilter, UninstallSessionRecord,
    UninstallSessionStatus, UninstallSessionStore, UninstallTargetEligibilityInput,
    UninstallerRejection, VolumeProbe, WindowsRestartManager, WindowsUninstallLauncher,
};
use core_protocol::{normalize_path_for_hash, normalize_volume, CancelToken};
use core_rules::{
    review_uninstall_residue_with_probe, AppxPackageEntry, AppxSource, BlockedResiduePath,
    DiskResidueFsProbe, EnvContext, InstalledSoftwareEntity, InstalledSoftwareInventory,
    ResidueConfidence, ResidueContainerKind, ResidueFsProbe, ResidueScanStatus,
    SharedVendorProtection, SoftwareAttributionIndex, SoftwareInstallKind, UninstallEntry,
    UninstallVerificationResult, UninstallWatchTarget,
};
use serde::{Deserialize, Serialize};

use crate::actions::{
    compute_action_plan_fingerprint, current_epoch_ms_desktop, extract_drive_upper,
    generate_plan_uuid_v4, map_action_err, ActionPlan, BatchCleanMode, CachedActionPlan,
    LockingProcessDto, PlanLifecycleState, PlanReversibility, PlanStep, PlanStepKind,
    PlannedStepPayload, PreviewSoftwarePlanRequest, QuarantineStepArgs, SafeCacheStepOutcome,
    StepReceipt, StepStatus, DEFAULT_ACTION_PLAN_TTL_MS, PLAN_SETTLE_STEP_ID,
};
use crate::dto::{
    find_ignored_descendants, is_path_ignored, CommandError, EstimateConfidence,
    EstimatedReclaimRange, RecipeKind,
};
use crate::software::{aggregate_software_usage, SoftwareAggregationRequest, SoftwareEntryRole};
use crate::state::DesktopState;

// ============================================================================
// IPC Request / Response DTOs (Spec 10 §4 & §9.1)
// ============================================================================

/// Single baseline path captured before launching an official uninstaller.
///
/// Serialized as a JSON array in `uninstall_sessions.before_paths_json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallBaselinePathEntry {
    pub path: String,
    #[serde(default)]
    pub is_install_dir: bool,
    #[serde(default)]
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
}

/// Request payload for `begin_uninstall_watch` (Spec 10 §4.1 & §9.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeginUninstallWatchRequest {
    /// Volume where the software was observed (defaults to `"C:"` when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    /// Stable software identifier (e.g. `"win32:..."` / `"appx:..."`).
    pub software_id: String,
    /// Preferred launch method; defaults to `ms_settings` (`ms-settings:appsfeatures`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_method: Option<UninstallLaunchMethod>,
    /// Explicit confirmation required before attempting `validated_uninstaller`.
    #[serde(default)]
    pub confirm_launch_official_uninstaller: bool,
}

/// Response payload returned by `begin_uninstall_watch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeginUninstallWatchResponseDto {
    pub session: UninstallSessionRecord,
    pub launch_method: UninstallLaunchMethod,
    pub launched_target: String,
    pub downgraded_from_validated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downgrade_reason: Option<UninstallerRejection>,
    pub before_paths: Vec<String>,
    pub before_total_bytes: u64,
    pub audit_log_id: i64,
}

/// Request payload for `scan_uninstall_residue` (Spec 10 §4.2 & §9.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanUninstallResidueRequest {
    pub session_id: String,
}

/// Single reviewed leftover candidate enriched with `PathGuard` disposition, Restart Manager lock
/// inspection (`truncated` exposed explicitly), and elevation flag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewedUninstallResidueCandidateDto {
    pub path: String,
    pub normalized_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    pub container: ResidueContainerKind,
    pub confidence: ResidueConfidence,
    pub disposition: UninstallResidueDisposition,
    pub selectable: bool,
    pub default_selected: bool,
    pub requires_manual_review: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manual_review_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_only_guidance: Option<String>,
    pub size_bytes: u64,
    pub file_count: u64,
    pub is_empty_dir: bool,
    pub has_executables: bool,
    pub executable_count: usize,
    pub has_personal_documents: bool,
    #[serde(default)]
    pub personal_doc_extensions: Vec<String>,
    pub stats_truncated: bool,
    pub is_locked: bool,
    pub lock_check_truncated: bool,
    #[serde(default)]
    pub locking_processes: Vec<LockingProcessDto>,
    pub requires_elevation: bool,
    /// Strictly `true` for all actionable candidates: uninstall residue NEVER allows direct delete.
    pub quarantine_only: bool,
    pub reason: String,
}

/// Authoritative residue review snapshot persisted into `uninstall_sessions.residue_json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedUninstallResidueSnapshot {
    pub scanned_at_ms: i64,
    pub status: ResidueScanStatus,
    pub verification: UninstallVerificationResult,
    pub candidates: Vec<ReviewedUninstallResidueCandidateDto>,
    pub protected_shared_paths: Vec<SharedVendorProtection>,
    pub blocked_paths: Vec<BlockedResiduePath>,
    pub removed_by_uninstaller_paths: Vec<String>,
    pub total_selectable_bytes: u64,
    pub default_selected_bytes: u64,
    pub summary: String,
}

/// Response payload returned by `scan_uninstall_residue`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanUninstallResidueResponseDto {
    pub session: UninstallSessionRecord,
    pub status: ResidueScanStatus,
    pub verification: UninstallVerificationResult,
    pub candidates: Vec<ReviewedUninstallResidueCandidateDto>,
    pub protected_shared_paths: Vec<SharedVendorProtection>,
    pub blocked_paths: Vec<BlockedResiduePath>,
    pub removed_by_uninstaller_paths: Vec<String>,
    pub total_selectable_bytes: u64,
    pub default_selected_bytes: u64,
    pub summary: String,
}

/// Request payload for `list_uninstall_sessions` (Spec 10 §9.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListUninstallSessionsRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<UninstallSessionStatus>,
    #[serde(default)]
    pub active_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<usize>,
}

/// Response payload returned by `list_uninstall_sessions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallSessionListDto {
    pub items: Vec<UninstallSessionRecord>,
    pub total_count: u64,
    pub active_count: u64,
}

/// Request payload for `dismiss_uninstall_session` (Spec 10 §9.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DismissUninstallSessionRequest {
    pub session_id: String,
}

/// Backend-authoritative step payload for `RecipeKind::UninstallResidueReclaim`.
///
/// Intentionally omits `clean_mode`: uninstall residue cleanup is 100% dual-mode honest
/// quarantine ONLY and can NEVER be dispatched to `DirectDelete` (Spec 10 §4.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct UninstallResidueStepPayload {
    pub session_id: String,
    pub software_id: String,
    pub display_name: String,
    pub full_path: String,
    pub step_volume: String,
    pub identity: String,
    pub quarantine_policy: QuarantineModePolicy,
    pub expected_bytes: u64,
}

// ============================================================================
// DesktopState Implementation
// ============================================================================

impl DesktopState {
    /// Captures a software's pre-uninstall path baseline, launches the official uninstall entry
    /// point (`ms-settings:appsfeatures` by default, or a strictly whitelisted interactive Win32
    /// uninstaller only when confirmed), and persists the watch session in `uninstall_sessions`
    /// (normal-privilege UI only; Spec 10 §4.1 & §9.1).
    pub fn begin_uninstall_watch(
        &self,
        req: &BeginUninstallWatchRequest,
    ) -> Result<BeginUninstallWatchResponseDto, CommandError> {
        let inventory = self.get_or_collect_local_inventory();
        let launcher = WindowsUninstallLauncher;
        self.begin_uninstall_watch_with(req, &inventory, &launcher, true)
    }

    /// Testable entry point accepting deterministic [`InstalledSoftwareInventory`],
    /// [`UninstallLauncher`], and `verify_on_disk` control.
    pub(crate) fn begin_uninstall_watch_with(
        &self,
        req: &BeginUninstallWatchRequest,
        inventory: &InstalledSoftwareInventory,
        launcher: &dyn UninstallLauncher,
        verify_on_disk: bool,
    ) -> Result<BeginUninstallWatchResponseDto, CommandError> {
        let software_id = req.software_id.trim();
        if software_id.is_empty() {
            return Err(CommandError::new(
                "invalid_request",
                "缺少软件标识 software_id",
            ));
        }
        let canonical_vol = match req
            .volume
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(v) => normalize_volume(v)
                .map_err(|err| CommandError::new("invalid_request", err.to_string()))?,
            None => "C:".to_string(),
        };

        // 1. Resolve target metadata from the software inventory (and cached scan when present).
        let attr_index = SoftwareAttributionIndex::build(inventory);
        let entity_opt = attr_index.get_entity(software_id).cloned();

        let (group_opt, env_snapshot) =
            {
                let cache = self.cached_scans().read().map_err(|_| {
                    CommandError::new("internal_error", "cached_scans lock poisoned")
                })?;
                let engine = self.rule_engine().read().map_err(|_| {
                    CommandError::new("internal_error", "rule_engine lock poisoned")
                })?;
                let env_snap = engine.env().clone();
                let ignored_paths = self.ignored_paths_snapshot();
                let group = cache.get(&canonical_vol).and_then(|cached| {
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
                    agg.items.into_iter().find(|g| g.software_id == software_id)
                });
                (group, env_snap)
            };

        // Reject rule-only or system software groups upfront even if not in `attr_index`.
        let Some(entity) = entity_opt else {
            if let Some(group) = group_opt {
                let elig_input = UninstallTargetEligibilityInput {
                    software_id: group.software_id.clone(),
                    display_name: group.display_name.clone(),
                    install_kind: map_software_install_kind_to_eligibility(group.install_kind),
                    is_system_component: group.install_kind == SoftwareInstallKind::System,
                    is_inbox_store_app: false,
                    install_location: None,
                    uninstall_string: None,
                };
                if let Err(reason) = check_uninstall_target_eligibility(&elig_input) {
                    return Err(CommandError::new(
                        "uninstall_ineligible",
                        reason.to_string(),
                    ));
                }
            }
            if software_id.starts_with("rule:") {
                return Err(CommandError::new(
                    "uninstall_ineligible",
                    "仅由规则聚合识别的软件缺少官方安装记录，不支持发起官方卸载",
                ));
            }
            return Err(CommandError::new(
                "software_not_found",
                format!("未在本机已安装软件清单中找到 '{software_id}'"),
            ));
        };

        let matched_win32 = if entity.install_kind == SoftwareInstallKind::Win32 {
            find_matching_win32_entry(&entity, &inventory.uninstall_entries)
        } else {
            None
        };
        let matched_appx = if entity.install_kind == SoftwareInstallKind::Appx {
            find_matching_appx_entry(&entity, &inventory.appx_packages)
        } else {
            None
        };

        let is_inbox_store_app = matched_appx
            .as_ref()
            .is_some_and(|pkg| pkg.source == AppxSource::InboxStore);
        let is_system_component = entity.is_system_component
            || matched_win32
                .as_ref()
                .is_some_and(|e| e.is_system_component);
        let install_location = matched_win32
            .as_ref()
            .and_then(|e| e.install_location.clone())
            .or_else(|| {
                matched_appx
                    .as_ref()
                    .and_then(|p| p.install_location.clone())
            })
            .or_else(|| entity.install_dirs.first().cloned());
        let uninstall_string = matched_win32
            .as_ref()
            .and_then(|e| e.uninstall_string.clone());
        let registry_key = matched_win32.as_ref().map(|e| e.registry_key.clone());
        let package_family_name = entity
            .package_family_name
            .clone()
            .or_else(|| matched_appx.as_ref().map(|p| p.package_family_name.clone()));

        let eligibility_input = UninstallTargetEligibilityInput {
            software_id: entity.software_id.clone(),
            display_name: entity.display_name.clone(),
            install_kind: map_software_install_kind_to_eligibility(entity.install_kind),
            is_system_component,
            is_inbox_store_app,
            install_location: install_location.clone(),
            uninstall_string,
        };

        let guard = PathGuard::from_user_context(self.user_context());
        let preferred_method = req
            .launch_method
            .unwrap_or(UninstallLaunchMethod::MsSettings);

        let launch_plan = resolve_uninstall_launch_plan(
            &eligibility_input,
            preferred_method,
            req.confirm_launch_official_uninstaller,
            &guard,
            verify_on_disk,
        )
        .map_err(|reason| CommandError::new("uninstall_ineligible", reason.to_string()))?;

        // 2. Collect deduplicated pre-uninstall baseline paths + total bytes.
        let (baseline_entries, before_total_bytes) = collect_uninstall_baseline(
            &entity,
            install_location.as_deref(),
            package_family_name.as_deref(),
            group_opt.as_ref(),
            &env_snapshot,
        );
        let before_paths: Vec<String> = baseline_entries.iter().map(|e| e.path.clone()).collect();
        let before_paths_json = serde_json::to_string(&baseline_entries)
            .map_err(|err| CommandError::new("internal_error", err.to_string()))?;

        // 3. Launch official uninstall entry point BEFORE persisting the watch session so a failed
        //    launch does not create a ghost session.
        let launch_receipt =
            execute_uninstall_launch(&launch_plan, &guard, launcher).map_err(map_action_err)?;

        // 4. Persist session + immutable `uninstall_launch` audit row in one SQLite transaction.
        let _write_guard = self
            .action_write_lock()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "action_write_lock poisoned"))?;
        let mut store =
            UninstallSessionStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
        let session_id = generate_uninstall_session_id();
        let new_sess = NewUninstallSession {
            session_id,
            software_id: entity.software_id,
            display_name: entity.display_name,
            publisher: entity.publisher,
            install_kind: launch_plan.install_kind,
            registry_key,
            package_family_name,
            launch_method: launch_receipt.method,
            before_paths_json,
            before_total_bytes,
            created_at_ms: None,
        };
        let (session, audit) = store.create_session(&new_sess).map_err(map_action_err)?;

        Ok(BeginUninstallWatchResponseDto {
            session,
            launch_method: launch_receipt.method,
            launched_target: launch_receipt.launched_target,
            downgraded_from_validated: launch_receipt.downgraded_from_validated,
            downgrade_reason: launch_receipt.downgrade_reason,
            before_paths,
            before_total_bytes,
            audit_log_id: audit.id,
        })
    }

    /// Re-collects the live local [`InstalledSoftwareInventory`], verifies the software has truly
    /// been uninstalled (fail-closed hard gate), runs 4-layer anti-false-positive residue review +
    /// `PathGuard` / Restart Manager checks, and updates `uninstall_sessions` (Spec 10 §4.2 & §9.1).
    pub fn scan_uninstall_residue(
        &self,
        req: &ScanUninstallResidueRequest,
    ) -> Result<ScanUninstallResidueResponseDto, CommandError> {
        let env = {
            let engine = self
                .rule_engine()
                .read()
                .map_err(|_| CommandError::new("internal_error", "rule_engine lock poisoned"))?;
            engine.env().clone()
        };
        let user_sid = self.user_context().user_sid.trim();
        let user_sid_opt = (!user_sid.is_empty()).then_some(user_sid);
        let fresh_inventory =
            InstalledSoftwareInventory::collect_for_user_sid_with_env(user_sid_opt, &env);
        if !fresh_inventory.is_empty() {
            self.set_last_inventory(fresh_inventory.clone());
        }
        let fs_probe = DiskResidueFsProbe::default();
        let rm = WindowsRestartManager;
        self.scan_uninstall_residue_with(req, &fresh_inventory, &fs_probe, &rm)
    }

    /// Testable entry point accepting deterministic re-collected inventory, filesystem probe, and
    /// Restart Manager [`LockInspector`].
    pub(crate) fn scan_uninstall_residue_with<L: LockInspector>(
        &self,
        req: &ScanUninstallResidueRequest,
        fresh_inventory: &InstalledSoftwareInventory,
        fs_probe: &dyn ResidueFsProbe,
        lock_inspector: &L,
    ) -> Result<ScanUninstallResidueResponseDto, CommandError> {
        let session_id = req.session_id.trim();
        if session_id.is_empty() {
            return Err(CommandError::new(
                "invalid_request",
                "缺少卸载会话标识 session_id",
            ));
        }

        let existing = {
            let store =
                UninstallSessionStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
            store.get_session(session_id).map_err(map_action_err)?
        }
        .ok_or_else(|| {
            map_action_err(ActionError::UninstallSessionNotFound {
                session_id: session_id.to_string(),
            })
        })?;

        if !existing.status.is_active() {
            return Err(map_action_err(ActionError::InvalidUninstallSessionState {
                session_id: session_id.to_string(),
                current_status: existing.status.as_str().to_string(),
                expected: "waiting_uninstall | still_installed | residue_ready",
            }));
        }

        let (install_dirs, before_paths) = parse_baseline_paths(&existing.before_paths_json)?;
        let watch_target = UninstallWatchTarget {
            software_id: existing.software_id.clone(),
            display_name: existing.display_name.clone(),
            publisher: existing.publisher.clone(),
            install_kind: match existing.install_kind {
                UninstallInstallKind::Win32 => SoftwareInstallKind::Win32,
                UninstallInstallKind::Appx => SoftwareInstallKind::Appx,
            },
            registry_key: existing.registry_key.clone(),
            package_family_name: existing.package_family_name.clone(),
            install_dirs,
            before_paths,
        };

        let (env, blacklist) = {
            let engine = self
                .rule_engine()
                .read()
                .map_err(|_| CommandError::new("internal_error", "rule_engine lock poisoned"))?;
            (engine.env().clone(), engine.blacklist().clone())
        };

        let raw_report = review_uninstall_residue_with_probe(
            &watch_target,
            fresh_inventory,
            &env,
            &blacklist,
            fs_probe,
        );

        let now_ms = current_epoch_ms_desktop();

        // Hard gate: software is still installed (or registry hive unavailable).
        if raw_report.status == ResidueScanStatus::StillInstalled {
            let _write_guard = self
                .action_write_lock()
                .lock()
                .map_err(|_| CommandError::new("internal_error", "action_write_lock poisoned"))?;
            let mut store =
                UninstallSessionStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
            let updated = store
                .update_scan_result(
                    session_id,
                    UninstallSessionStatus::StillInstalled,
                    None,
                    Some(now_ms),
                )
                .map_err(map_action_err)?;
            return Ok(ScanUninstallResidueResponseDto {
                session: updated,
                status: ResidueScanStatus::StillInstalled,
                verification: raw_report.verification,
                candidates: Vec::new(),
                protected_shared_paths: Vec::new(),
                blocked_paths: Vec::new(),
                removed_by_uninstaller_paths: Vec::new(),
                total_selectable_bytes: 0,
                default_selected_bytes: 0,
                summary: raw_report.summary,
            });
        }

        // Apply `PathGuard` + whole-`C:\Windows` + anti-cheat + symlink + Restart Manager gate to
        // all selectable candidates in batch (Spec 10 §4.2 & E6.2a handoff contract).
        let guard = PathGuard::from_user_context(self.user_context());
        let lock_opts = LockCheckOptions::default();
        let close_ctx =
            ProcessCloseContext::for_current_process(self.user_context().user_sid.clone(), None);

        let selectable_paths: Vec<String> = raw_report
            .candidates
            .iter()
            .filter(|c| c.selectable)
            .map(|c| c.path.clone())
            .collect();
        let guard_reports = guard_uninstall_residue_paths_batch(
            &selectable_paths,
            &guard,
            lock_inspector,
            &lock_opts,
        );
        let mut guard_by_idx: HashMap<usize, core_actions::UninstallResidueGuardReport> =
            HashMap::new();
        {
            let mut g_iter = guard_reports.into_iter();
            for (idx, cand) in raw_report.candidates.iter().enumerate() {
                if cand.selectable {
                    if let Some(rep) = g_iter.next() {
                        guard_by_idx.insert(idx, rep);
                    }
                }
            }
        }

        let mut blocked_paths = raw_report.blocked_paths;
        let mut reviewed_candidates: Vec<ReviewedUninstallResidueCandidateDto> =
            Vec::with_capacity(raw_report.candidates.len());

        for (idx, cand) in raw_report.candidates.into_iter().enumerate() {
            let volume = extract_drive_upper(&cand.path);
            if !cand.selectable {
                reviewed_candidates.push(ReviewedUninstallResidueCandidateDto {
                    path: cand.path,
                    normalized_path: cand.normalized_path,
                    volume,
                    container: cand.container,
                    confidence: ResidueConfidence::Protected,
                    disposition: UninstallResidueDisposition::ProtectedReadOnly,
                    selectable: false,
                    default_selected: false,
                    requires_manual_review: true,
                    manual_review_reason: cand.manual_review_reason,
                    read_only_guidance: cand.read_only_guidance,
                    size_bytes: cand.size_bytes,
                    file_count: cand.file_count,
                    is_empty_dir: cand.is_empty_dir,
                    has_executables: cand.has_executables,
                    executable_count: cand.executable_count,
                    has_personal_documents: cand.has_personal_documents,
                    personal_doc_extensions: cand.personal_doc_extensions,
                    stats_truncated: cand.stats_truncated,
                    is_locked: false,
                    lock_check_truncated: false,
                    locking_processes: Vec::new(),
                    requires_elevation: false,
                    quarantine_only: true,
                    reason: cand.reason,
                });
                continue;
            }

            let Some(g_rep) = guard_by_idx.remove(&idx) else {
                blocked_paths.push(BlockedResiduePath {
                    path: cand.path,
                    reason: "缺少 PathGuard 安全门禁回执，已按默认拒绝拦截".to_string(),
                });
                continue;
            };

            match g_rep.disposition {
                UninstallResidueDisposition::Blocked => {
                    blocked_paths.push(BlockedResiduePath {
                        path: cand.path,
                        reason: g_rep.block_reason.unwrap_or_else(|| {
                            "已被引擎硬黑名单/反作弊/重解析门禁拦截".to_string()
                        }),
                    });
                }
                UninstallResidueDisposition::ProtectedReadOnly => {
                    let guidance = g_rep.block_reason.or(cand.read_only_guidance).or_else(|| {
                        Some("受系统保护的 UWP/MSIX 包数据容器，仅提供只读提示，禁止直接隔离或删除。".to_string())
                    });
                    reviewed_candidates.push(ReviewedUninstallResidueCandidateDto {
                        path: cand.path,
                        normalized_path: cand.normalized_path,
                        volume,
                        container: cand.container,
                        confidence: ResidueConfidence::Protected,
                        disposition: UninstallResidueDisposition::ProtectedReadOnly,
                        selectable: false,
                        default_selected: false,
                        requires_manual_review: true,
                        manual_review_reason: cand.manual_review_reason,
                        read_only_guidance: guidance,
                        size_bytes: cand.size_bytes,
                        file_count: cand.file_count,
                        is_empty_dir: cand.is_empty_dir,
                        has_executables: cand.has_executables,
                        executable_count: cand.executable_count,
                        has_personal_documents: cand.has_personal_documents,
                        personal_doc_extensions: cand.personal_doc_extensions,
                        stats_truncated: cand.stats_truncated,
                        is_locked: false,
                        lock_check_truncated: false,
                        locking_processes: Vec::new(),
                        requires_elevation: false,
                        quarantine_only: true,
                        reason: cand.reason,
                    });
                }
                UninstallResidueDisposition::QuarantineOnly => {
                    let locking_processes: Vec<LockingProcessDto> = g_rep
                        .lock_report
                        .map(|lr| {
                            lr.processes
                                .into_iter()
                                .map(|p| LockingProcessDto::from_process(p, &close_ctx))
                                .collect()
                        })
                        .unwrap_or_default();
                    let is_locked = g_rep.is_locked || !locking_processes.is_empty();
                    let lock_check_truncated = g_rep.lock_check_truncated;
                    let requires_manual_review =
                        cand.requires_manual_review || is_locked || lock_check_truncated;
                    let mut manual_review_reason = cand.manual_review_reason;
                    if is_locked {
                        let proc_names: Vec<String> = locking_processes
                            .iter()
                            .map(|p| p.app_name.clone())
                            .collect();
                        let lock_note = if proc_names.is_empty() {
                            "检测到进程占用，请先关闭相关程序后再移入隔离区。".to_string()
                        } else {
                            format!(
                                "当前被运行中进程占用（{}），已取消默认勾选。",
                                proc_names.join("、")
                            )
                        };
                        manual_review_reason = Some(match manual_review_reason {
                            Some(prev) => format!("{prev}；{lock_note}"),
                            None => lock_note,
                        });
                    } else if lock_check_truncated {
                        let trunc_note =
                            "Restart Manager 占用检测因文件数/深度上限被截断，已取消默认勾选，请人工确认无进程占用。"
                                .to_string();
                        manual_review_reason = Some(match manual_review_reason {
                            Some(prev) => format!("{prev}；{trunc_note}"),
                            None => trunc_note,
                        });
                    }

                    let default_selected =
                        cand.default_selected && !is_locked && !lock_check_truncated;
                    let requires_elevation = path_requires_elevation_for_mutation(
                        Path::new(&cand.path),
                        self.user_context(),
                    );

                    reviewed_candidates.push(ReviewedUninstallResidueCandidateDto {
                        path: cand.path,
                        normalized_path: cand.normalized_path,
                        volume,
                        container: cand.container,
                        confidence: cand.confidence,
                        disposition: UninstallResidueDisposition::QuarantineOnly,
                        selectable: true,
                        default_selected,
                        requires_manual_review,
                        manual_review_reason,
                        read_only_guidance: cand.read_only_guidance,
                        size_bytes: cand.size_bytes,
                        file_count: cand.file_count,
                        is_empty_dir: cand.is_empty_dir,
                        has_executables: cand.has_executables,
                        executable_count: cand.executable_count,
                        has_personal_documents: cand.has_personal_documents,
                        personal_doc_extensions: cand.personal_doc_extensions,
                        stats_truncated: cand.stats_truncated,
                        is_locked,
                        lock_check_truncated,
                        locking_processes,
                        requires_elevation,
                        quarantine_only: true,
                        reason: cand.reason,
                    });
                }
            }
        }

        let selectable_count = reviewed_candidates.iter().filter(|c| c.selectable).count();
        let total_selectable_bytes = reviewed_candidates
            .iter()
            .filter(|c| c.selectable)
            .fold(0u64, |acc, c| acc.saturating_add(c.size_bytes));
        let default_selected_bytes = reviewed_candidates
            .iter()
            .filter(|c| c.selectable && c.default_selected)
            .fold(0u64, |acc, c| acc.saturating_add(c.size_bytes));

        let (final_scan_status, final_session_status, summary) = if selectable_count > 0 {
            (
                ResidueScanStatus::ResidueReady,
                UninstallSessionStatus::ResidueReady,
                format!(
                    "已确认 '{}' 完成卸载，发现 {} 项可安全移入隔离区的残留目录（已排除 {} 项共享厂商目录、拦截 {} 项受保护路径）。",
                    existing.display_name,
                    selectable_count,
                    raw_report.protected_shared_paths.len(),
                    blocked_paths.len()
                ),
            )
        } else {
            (
                ResidueScanStatus::NoResidue,
                UninstallSessionStatus::NoResidue,
                format!(
                    "已确认 '{}' 完成卸载，未发现需要回收的独立残留目录（已保护 {} 项共享厂商目录）。",
                    existing.display_name,
                    raw_report.protected_shared_paths.len()
                ),
            )
        };

        let snapshot = PersistedUninstallResidueSnapshot {
            scanned_at_ms: now_ms,
            status: final_scan_status,
            verification: raw_report.verification.clone(),
            candidates: reviewed_candidates.clone(),
            protected_shared_paths: raw_report.protected_shared_paths.clone(),
            blocked_paths: blocked_paths.clone(),
            removed_by_uninstaller_paths: raw_report.removed_by_uninstaller_paths.clone(),
            total_selectable_bytes,
            default_selected_bytes,
            summary: summary.clone(),
        };
        let residue_json = serde_json::to_string(&snapshot)
            .map_err(|err| CommandError::new("internal_error", err.to_string()))?;

        let updated = {
            let _write_guard = self
                .action_write_lock()
                .lock()
                .map_err(|_| CommandError::new("internal_error", "action_write_lock poisoned"))?;
            let mut store =
                UninstallSessionStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
            store
                .update_scan_result(
                    session_id,
                    final_session_status,
                    Some(&residue_json),
                    Some(now_ms),
                )
                .map_err(map_action_err)?
        };

        Ok(ScanUninstallResidueResponseDto {
            session: updated,
            status: final_scan_status,
            verification: raw_report.verification,
            candidates: reviewed_candidates,
            protected_shared_paths: raw_report.protected_shared_paths,
            blocked_paths,
            removed_by_uninstaller_paths: raw_report.removed_by_uninstaller_paths,
            total_selectable_bytes,
            default_selected_bytes,
            summary,
        })
    }

    /// Lists persisted official uninstall tracking sessions newest-first (Spec 10 §9.1).
    pub fn list_uninstall_sessions(
        &self,
        req: &ListUninstallSessionsRequest,
    ) -> Result<UninstallSessionListDto, CommandError> {
        let store =
            UninstallSessionStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
        let filter = UninstallSessionFilter {
            status: req.status,
            active_only: req.active_only,
            limit: req.limit.map(|l| l.clamp(1, 500)),
            offset: req.offset,
        };
        let items = store.list_sessions(&filter).map_err(map_action_err)?;
        let total_count = store.count_sessions(&filter).map_err(map_action_err)?;
        let active_count = store
            .count_sessions(&UninstallSessionFilter {
                active_only: true,
                ..Default::default()
            })
            .map_err(map_action_err)?;
        Ok(UninstallSessionListDto {
            items,
            total_count,
            active_count,
        })
    }

    /// Archives/dismisses an existing uninstall tracking session (Spec 10 §9.1).
    pub fn dismiss_uninstall_session(
        &self,
        req: &DismissUninstallSessionRequest,
    ) -> Result<UninstallSessionRecord, CommandError> {
        let session_id = req.session_id.trim();
        if session_id.is_empty() {
            return Err(CommandError::new(
                "invalid_request",
                "缺少卸载会话标识 session_id",
            ));
        }
        let _write_guard = self
            .action_write_lock()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "action_write_lock poisoned"))?;
        let mut store =
            UninstallSessionStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
        store
            .dismiss_session(session_id, None)
            .map_err(map_action_err)
    }

    /// Generates an immutable, backend-cached, strictly quarantine-only [`ActionPlan`] for
    /// `RecipeKind::UninstallResidueReclaim` (Spec 10 §4.3).
    pub(crate) fn preview_uninstall_residue_reclaim_plan_with<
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
        // Hard invariant (Spec 10 §4.3): NEVER expose DirectDelete bypass for uninstall residue.
        let option_requests_direct_delete = req
            .options
            .get("clean_mode")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("direct_delete"));
        if req.clean_mode == Some(BatchCleanMode::DirectDelete) || option_requests_direct_delete {
            return Err(CommandError::new(
                "direct_delete_not_allowed",
                "官方卸载残留回收强制仅走双模式诚实隔离区（保留 7 天一键原位恢复），严禁直接永久删除。",
            ));
        }

        let session_id = req
            .options
            .get("session_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CommandError::new(
                    "invalid_request",
                    "生成卸载残留回收计划必须提供 options.session_id",
                )
            })?
            .to_string();

        let selected_paths = parse_optional_string_list_option(&req.options, "selected_paths")?;

        let session = {
            let store =
                UninstallSessionStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
            store.get_session(&session_id).map_err(map_action_err)?
        }
        .ok_or_else(|| {
            map_action_err(ActionError::UninstallSessionNotFound {
                session_id: session_id.clone(),
            })
        })?;

        match session.status {
            UninstallSessionStatus::WaitingUninstall | UninstallSessionStatus::StillInstalled => {
                return Err(CommandError::new(
                    "uninstall_not_confirmed",
                    format!(
                        "软件 '{}' 尚未完成卸载确认（当前状态：{}），请先完成官方卸载并扫描残留后再生成回收计划。",
                        session.display_name,
                        session.status.as_str()
                    ),
                ));
            }
            UninstallSessionStatus::ResidueReady => {}
            other => {
                return Err(map_action_err(ActionError::InvalidUninstallSessionState {
                    session_id: session_id.clone(),
                    current_status: other.as_str().to_string(),
                    expected: "residue_ready",
                }));
            }
        }

        let raw_residue_json = session.residue_json.as_deref().ok_or_else(|| {
            CommandError::new(
                "invalid_uninstall_session_state",
                "当前卸载会话缺少已审核的残留快照，请重新执行残留扫描。",
            )
        })?;
        let snapshot: PersistedUninstallResidueSnapshot = serde_json::from_str(raw_residue_json)
            .map_err(|err| {
                CommandError::with_detail(
                    "corrupted_data",
                    "解析卸载残留快照失败，请重新扫描残留",
                    err.to_string(),
                )
            })?;

        // Build authoritative candidate maps from the persisted residue review snapshot.
        let mut eligible_by_norm: HashMap<String, &ReviewedUninstallResidueCandidateDto> =
            HashMap::new();
        let mut protected_norms: HashMap<String, String> = HashMap::new();
        let mut ordered_eligible: Vec<&ReviewedUninstallResidueCandidateDto> = Vec::new();

        for cand in &snapshot.candidates {
            let norm = normalize_path_for_hash(&cand.path);
            if cand.selectable && cand.disposition == UninstallResidueDisposition::QuarantineOnly {
                eligible_by_norm.insert(norm, cand);
                ordered_eligible.push(cand);
            } else {
                protected_norms.insert(
                    norm,
                    cand.read_only_guidance
                        .clone()
                        .unwrap_or_else(|| "受系统保护容器，仅支持只读指引".to_string()),
                );
            }
        }
        for shared in &snapshot.protected_shared_paths {
            protected_norms.insert(normalize_path_for_hash(&shared.path), shared.reason.clone());
        }
        for blocked in &snapshot.blocked_paths {
            protected_norms.insert(
                normalize_path_for_hash(&blocked.path),
                blocked.reason.clone(),
            );
        }

        let chosen_candidates: Vec<&ReviewedUninstallResidueCandidateDto> = if let Some(
            ref raw_paths,
        ) = selected_paths
        {
            let mut seen = HashSet::new();
            let mut selected = Vec::new();
            for raw in raw_paths {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let norm = normalize_path_for_hash(trimmed);
                if !seen.insert(norm.clone()) {
                    continue;
                }
                if let Some(reason) = protected_norms.get(&norm) {
                    return Err(CommandError::new(
                        "protected_residue_blocked",
                        format!(
                            "路径「{trimmed}」受保护或共享厂商拦截，严禁纳入回收计划：{reason}"
                        ),
                    ));
                }
                if let Some(&cand) = eligible_by_norm.get(&norm) {
                    selected.push(cand);
                } else {
                    return Err(CommandError::new(
                            "residue_path_not_eligible",
                            format!(
                                "路径「{trimmed}」不属于本次卸载会话 '{session_id}' 的已审核可回收残留清单，已拒绝越界清理。"
                            ),
                        ));
                }
            }
            selected
        } else {
            ordered_eligible
        };

        let explicit_paths_provided = selected_paths.is_some();
        let quarantine_policy = req.quarantine_policy.unwrap_or(QuarantineModePolicy::Auto);
        let ignored_paths = self.ignored_paths_snapshot();
        let guard = PathGuard::from_user_context(self.user_context());
        let lock_opts = LockCheckOptions::default();

        // Determine primary plan volume.
        let req_vol_opt = (!req.volume.trim().is_empty())
            .then(|| normalize_volume(&req.volume))
            .transpose()
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;

        let mut step_volumes_seen: BTreeSet<String> = BTreeSet::new();
        for cand in &chosen_candidates {
            if let Some(v) = extract_drive_upper(&cand.path) {
                step_volumes_seen.insert(v);
            }
        }
        let primary_vol = if let Some(v) = req_vol_opt {
            v
        } else if let Some(first) = step_volumes_seen.iter().next() {
            first.clone()
        } else {
            "C:".to_string()
        };

        let volume_snapshot = q_mgr.list_quarantine_volume_snapshot(&primary_vol).ok();
        let has_cross_drive = volume_snapshot
            .as_ref()
            .is_some_and(|s| !s.cross_drive_candidates.is_empty());

        let mut warnings: Vec<String> = Vec::new();
        if !snapshot.protected_shared_paths.is_empty() {
            warnings.push(format!(
                "已自动保护 {} 个被其他在装软件共享的厂商/套件目录，严禁连带清理。",
                snapshot.protected_shared_paths.len()
            ));
        }
        if step_volumes_seen.len() > 1 {
            let vols_joined: Vec<String> = step_volumes_seen.iter().cloned().collect();
            warnings.push(format!(
                "本次残留分布于多个本地卷（{}），源卷可用空间对照仅展示主卷 {}，执行后全部受影响卷的内存目录树均将实时对账。",
                vols_joined.join(" / "),
                primary_vol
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
        let mut any_personal_docs = false;

        for cand in chosen_candidates {
            let Some(step_vol) = extract_drive_upper(&cand.path) else {
                warnings.push(format!("已跳过非法路径「{}」：缺少本地盘符。", cand.path));
                continue;
            };

            if is_path_ignored(&cand.path, &ignored_paths)
                || !find_ignored_descendants(&cand.path, &ignored_paths).is_empty()
            {
                warnings.push(format!(
                    "已跳过残留「{}」：目标或其子路径位于忽略列表中。",
                    cand.path
                ));
                continue;
            }

            let source_path = Path::new(&cand.path);
            let live_guard =
                guard_uninstall_residue_path(source_path, &guard, lock_inspector, &lock_opts);
            let mut requires_elevation = cand.requires_elevation
                || path_requires_elevation_for_mutation(source_path, self.user_context());

            match live_guard.disposition {
                UninstallResidueDisposition::QuarantineOnly => {}
                UninstallResidueDisposition::ProtectedReadOnly => {
                    warnings.push(format!(
                        "已跳过受保护容器「{}」：仅支持只读提示，禁止隔离。",
                        cand.path
                    ));
                    continue;
                }
                UninstallResidueDisposition::Blocked => {
                    // Distinguish genuine permission-denied metadata access on a machine-wide path
                    // that still passes lexical PathGuard from hard blacklist blocks.
                    let lex_ok = guard.ensure_delete_scope_allowed(&cand.path, false).is_ok()
                        && !is_exact_or_under_windows(&cand.path, &guard)
                        && core_actions::matching_anti_cheat_segment(&cand.path).is_none();
                    let is_perm_err = live_guard.block_reason.as_deref().is_some_and(|r| {
                        r.contains("Access is denied")
                            || r.contains("拒绝访问")
                            || r.contains("os error 5")
                    });
                    if lex_ok && is_perm_err {
                        requires_elevation = true;
                    } else {
                        warnings.push(format!(
                            "已拦截残留「{}」：{}",
                            cand.path,
                            live_guard
                                .block_reason
                                .unwrap_or_else(|| "未通过 PathGuard 安全校验".to_string())
                        ));
                        continue;
                    }
                }
            }

            let mut is_locked = live_guard.is_locked;
            let lock_truncated = live_guard.lock_check_truncated || cand.lock_check_truncated;
            if let Some(ref lr) = live_guard.lock_report {
                for proc_info in &lr.processes {
                    if !proc_info.app_name.trim().is_empty() {
                        interrupted_entities_set.insert(proc_info.app_name.clone());
                        is_locked = true;
                    }
                }
            }
            if lock_truncated {
                any_lock_truncated = true;
            }
            if cand.has_personal_documents
                || cand.container == ResidueContainerKind::PersonalLibrary
            {
                any_personal_docs = true;
            }
            if requires_elevation {
                any_requires_elevation = true;
            }

            let default_enabled = if explicit_paths_provided {
                !is_locked
            } else {
                cand.default_selected && !is_locked && !lock_truncated
            };

            let leaf_name = Path::new(&cand.path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&cand.path);
            let identity = format!("{} · {}", session.display_name, leaf_name);

            target_step_count += 1;
            let step_id = format!("uninstall-residue-{target_step_count:03}");
            let mut params_preview = BTreeMap::new();
            params_preview.insert("session_id".to_string(), session.session_id.clone());
            params_preview.insert("software_id".to_string(), session.software_id.clone());
            params_preview.insert("display_name".to_string(), session.display_name.clone());
            params_preview.insert("path".to_string(), cand.path.clone());
            params_preview.insert("volume".to_string(), step_vol.clone());
            params_preview.insert("identity".to_string(), identity.clone());
            params_preview.insert("bytes".to_string(), cand.size_bytes.to_string());
            params_preview.insert(
                "confidence".to_string(),
                residue_confidence_str(cand.confidence).to_string(),
            );
            params_preview.insert(
                "container".to_string(),
                residue_container_str(cand.container).to_string(),
            );
            params_preview.insert("clean_mode".to_string(), "quarantine".to_string());
            params_preview.insert("quarantine_only".to_string(), "true".to_string());
            params_preview.insert(
                "requires_manual_review".to_string(),
                cand.requires_manual_review.to_string(),
            );
            params_preview.insert(
                "has_personal_documents".to_string(),
                cand.has_personal_documents.to_string(),
            );
            params_preview.insert(
                "has_executables".to_string(),
                cand.has_executables.to_string(),
            );
            params_preview.insert("is_locked".to_string(), is_locked.to_string());
            params_preview.insert(
                "lock_check_truncated".to_string(),
                lock_truncated.to_string(),
            );
            params_preview.insert(
                "requires_elevation".to_string(),
                requires_elevation.to_string(),
            );

            if default_enabled {
                default_enabled_count += 1;
                default_reclaim_bytes = default_reclaim_bytes.saturating_add(cand.size_bytes);
            }

            steps.push(PlanStep {
                step_id: step_id.clone(),
                label: format!("隔离残留 {leaf_name}"),
                kind: PlanStepKind::ReclaimUninstallResidue,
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
                PlannedStepPayload::UninstallResidueReclaim(UninstallResidueStepPayload {
                    session_id: session.session_id.clone(),
                    software_id: session.software_id.clone(),
                    display_name: session.display_name.clone(),
                    full_path: cand.path.clone(),
                    step_volume: step_vol,
                    identity,
                    quarantine_policy,
                    expected_bytes: cand.size_bytes,
                }),
            );
        }

        if target_step_count == 0 {
            warnings.push(format!(
                "卸载会话 '{}' 当前无可纳入隔离计划的有效残留路径。",
                session.display_name
            ));
        }

        let is_same_drive_only = quarantine_policy == QuarantineModePolicy::ForceSameDrive
            || (quarantine_policy == QuarantineModePolicy::Auto && !has_cross_drive);
        if is_same_drive_only && target_step_count > 0 {
            warnings.push(format!(
                "当前隔离策略将采用同盘暂存，{primary_vol} 不会立即释放可用空间，需在隔离区手动确认清空后才彻底释放。"
            ));
        }
        if any_personal_docs {
            warnings.push(
                "部分残留位于个人文档库或包含个人文档/数据库文件，已默认取消勾选，请确认无需保留后再勾选移入隔离区。"
                    .to_string(),
            );
        }
        if any_lock_truncated {
            warnings.push(
                "部分残留目录的 Restart Manager 占用检测达到上限被截断，已取消默认勾选，请确认无相关进程占用后再执行。"
                    .to_string(),
            );
        }
        if any_requires_elevation {
            warnings.push(
                "部分残留目录位于 Program Files 等机器级目录，执行时将通过受白名单校验的提权通道安全移入隔离区。"
                    .to_string(),
            );
        }

        steps.push(PlanStep {
            step_id: PLAN_SETTLE_STEP_ID.to_string(),
            label: "更新卸载会话台账、对账目录树并写入审计日志".to_string(),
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
                basis: "cross_drive_uninstall_residue_quarantine".to_string(),
            })
        };

        let scan_generation = self.current_scan_generation(&primary_vol).unwrap_or(0);
        let plan_now_ms = current_epoch_ms_desktop();
        let plan_id = generate_plan_uuid_v4();
        let target_identity = format!("uninstall_session:{session_id}");
        let mut plan = ActionPlan {
            plan_id,
            recipe_kind: RecipeKind::UninstallResidueReclaim,
            volume: primary_vol,
            scan_generation,
            title: format!(
                "卸载残留隔离回收 · {}（{target_step_count} 项）",
                session.display_name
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

    /// Executes a single `PlanStepKind::ReclaimUninstallResidue` step strictly via dual-mode
    /// honest quarantine (re-verifying session state, ignore list, and `guard_uninstall_residue_path`
    /// right before mutation).
    pub(crate) fn execute_uninstall_residue_reclaim_step<'a, L: LockInspector, V: VolumeProbe>(
        &self,
        step_id: &str,
        payload: &UninstallResidueStepPayload,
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

        // 1. Re-verify uninstall session is still `residue_ready` (TOCTOU guard against dismiss/replay).
        let session_check = UninstallSessionStore::open_in_data_dir(self.data_dir())
            .and_then(|s| s.get_session(&payload.session_id));
        match session_check {
            Ok(Some(sess)) if sess.status == UninstallSessionStatus::ResidueReady => {}
            Ok(Some(sess)) => {
                return fail(
                    "invalid_uninstall_session_state",
                    format!(
                        "卸载会话 '{}' 当前状态为 '{}'，已拒绝执行残留隔离。",
                        payload.session_id,
                        sess.status.as_str()
                    ),
                );
            }
            Ok(None) => {
                return fail(
                    "uninstall_session_not_found",
                    format!(
                        "未找到卸载会话 '{}'，已拒绝执行残留隔离。",
                        payload.session_id
                    ),
                );
            }
            Err(err) => return fail(err.code(), err.to_string()),
        }

        // 2. Re-check live ignore list so newly ignored paths/subtrees are never moved.
        let ignored_paths = self.ignored_paths_snapshot();
        if is_path_ignored(&payload.full_path, &ignored_paths)
            || !find_ignored_descendants(&payload.full_path, &ignored_paths).is_empty()
        {
            return fail(
                "target_ignored",
                format!(
                    "已拦截「{}」：目标或其子路径已被加入忽略列表。",
                    payload.identity
                ),
            );
        }

        // 3. Re-verify whole-`C:\Windows` + anti-cheat + blacklist + symlink gate right before moving.
        let guard = PathGuard::from_user_context(self.user_context());
        let source_path = Path::new(&payload.full_path);
        let noop_locks = core_actions::MockLockInspector::unlocked();
        let pre_guard = guard_uninstall_residue_path(
            source_path,
            &guard,
            &noop_locks,
            &LockCheckOptions::default(),
        );
        match pre_guard.disposition {
            UninstallResidueDisposition::QuarantineOnly => {}
            UninstallResidueDisposition::ProtectedReadOnly => {
                return fail(
                    "protected_residue_blocked",
                    pre_guard
                        .block_reason
                        .unwrap_or_else(|| "受系统保护容器，禁止隔离".to_string()),
                );
            }
            UninstallResidueDisposition::Blocked => {
                let lex_ok = guard
                    .ensure_delete_scope_allowed(&payload.full_path, false)
                    .is_ok()
                    && !is_exact_or_under_windows(&payload.full_path, &guard)
                    && core_actions::matching_anti_cheat_segment(&payload.full_path).is_none();
                let is_perm_err = pre_guard.block_reason.as_deref().is_some_and(|r| {
                    r.contains("Access is denied")
                        || r.contains("拒绝访问")
                        || r.contains("os error 5")
                });
                if !(lex_ok && is_perm_err) {
                    return fail(
                        "blacklist_blocked",
                        pre_guard
                            .block_reason
                            .unwrap_or_else(|| "未通过 PathGuard 安全护栏校验".to_string()),
                    );
                }
            }
        }

        // Also re-check `ensure_delete_scope_allowed_on_disk` (allowing elevation fallback on perm denied).
        match guard.ensure_delete_scope_allowed_on_disk(source_path, false) {
            Ok(_) => {}
            Err(ref err) if is_permission_denied_action_error(err) => {
                if let Err(lex_err) = guard.ensure_delete_scope_allowed(&payload.full_path, false) {
                    return fail(lex_err.code(), lex_err.to_string());
                }
            }
            Err(err) => return fail(err.code(), err.to_string()),
        }

        // 4. Execute strictly via dual-mode honest quarantine (never DirectDelete).
        self.execute_quarantine_step_inner(
            QuarantineStepArgs {
                canonical_vol: &payload.step_volume,
                step_id,
                full_path: &payload.full_path,
                identity: &payload.identity,
                children_only: false,
                quarantine_policy: payload.quarantine_policy,
                summary_suffix: Some("（卸载残留已安全移入隔离区，7 天内可一键原位恢复）"),
            },
            q_mgr,
            q_store,
            cancel,
        )
    }

    /// Loads active (`waiting_uninstall` / `still_installed` / `residue_ready`) uninstall sessions
    /// mapped by `software_id` for read-only software workbench hints.
    pub(crate) fn active_uninstall_sessions_by_software_id(
        &self,
    ) -> HashMap<String, UninstallSessionRecord> {
        let Ok(store) = UninstallSessionStore::open_in_data_dir(self.data_dir()) else {
            return HashMap::new();
        };
        let Ok(rows) = store.list_sessions(&UninstallSessionFilter {
            active_only: true,
            limit: Some(128),
            ..Default::default()
        }) else {
            return HashMap::new();
        };
        let mut map = HashMap::new();
        for row in rows {
            map.entry(row.software_id.clone()).or_insert(row);
        }
        map
    }
}

// ============================================================================
// Internal Helpers
// ============================================================================

fn map_software_install_kind_to_eligibility(kind: SoftwareInstallKind) -> UninstallEligibilityKind {
    match kind {
        SoftwareInstallKind::Win32 => UninstallEligibilityKind::Win32,
        SoftwareInstallKind::Appx => UninstallEligibilityKind::Appx,
        SoftwareInstallKind::System => UninstallEligibilityKind::System,
        SoftwareInstallKind::RuleOnly => UninstallEligibilityKind::RuleOnly,
    }
}

fn compact_alnum_lower(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn clean_registry_dir(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('"').trim_end_matches(['\\', '/']);
    if trimmed.len() < 3 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn find_matching_win32_entry<'a>(
    entity: &InstalledSoftwareEntity,
    entries: &'a [UninstallEntry],
) -> Option<&'a UninstallEntry> {
    let entity_dirs: HashSet<String> = entity
        .install_dirs
        .iter()
        .map(|d| normalize_path_for_hash(d))
        .collect();
    let entity_name = entity.display_name.trim();
    let entity_pub = entity
        .publisher
        .as_deref()
        .map(compact_alnum_lower)
        .filter(|s| !s.is_empty());
    let entity_key_suffix = entity.software_id.strip_prefix("win32:");

    let mut best: Option<(u32, &'a UninstallEntry)> = None;
    for entry in entries {
        let mut score = 0u32;

        if let Some(key_suf) = entity_key_suffix {
            let entry_key_compact = entry
                .registry_key
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
                .collect::<String>()
                .to_ascii_lowercase();
            if !entry_key_compact.is_empty() && entry_key_compact == key_suf {
                score += 100;
            }
        }

        if let Some(loc) = entry
            .install_location
            .as_deref()
            .and_then(clean_registry_dir)
        {
            if entity_dirs.contains(&normalize_path_for_hash(&loc)) {
                score += 80;
            }
        }

        if let Some(name) = entry.display_name.as_deref().map(str::trim) {
            if !entity_name.is_empty() && name.eq_ignore_ascii_case(entity_name) {
                let pub_ok = match (
                    entity_pub.as_deref(),
                    entry
                        .publisher
                        .as_deref()
                        .map(compact_alnum_lower)
                        .filter(|s| !s.is_empty()),
                ) {
                    (Some(a), Some(b)) => a == b || a.contains(&b) || b.contains(a),
                    _ => true,
                };
                if pub_ok {
                    score += 60;
                }
            }
        }

        if score > 0 {
            if entry
                .uninstall_string
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            {
                score += 5;
            }
            if best.is_none_or(|(best_score, _)| score > best_score) {
                best = Some((score, entry));
            }
        }
    }

    best.map(|(_, entry)| entry)
}

fn find_matching_appx_entry<'a>(
    entity: &InstalledSoftwareEntity,
    packages: &'a [AppxPackageEntry],
) -> Option<&'a AppxPackageEntry> {
    let target_family = entity
        .package_family_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| entity.software_id.strip_prefix("appx:"));
    let fam = target_family?;
    packages
        .iter()
        .find(|p| p.package_family_name.trim().eq_ignore_ascii_case(fam))
}

fn collect_uninstall_baseline(
    entity: &InstalledSoftwareEntity,
    install_location: Option<&str>,
    package_family_name: Option<&str>,
    group: Option<&crate::software::SoftwareUsageGroupDto>,
    env: &EnvContext,
) -> (Vec<UninstallBaselinePathEntry>, u64) {
    let mut by_norm: BTreeMap<String, UninstallBaselinePathEntry> = BTreeMap::new();

    let mut insert_entry =
        |raw_path: &str, is_install_dir: bool, bytes: u64, role: Option<&str>| {
            let trimmed = raw_path.trim().trim_end_matches(['\\', '/']);
            if trimmed.len() < 3 {
                return;
            }
            let norm = normalize_path_for_hash(trimmed);
            by_norm
                .entry(norm)
                .and_modify(|existing| {
                    existing.is_install_dir |= is_install_dir;
                    if bytes > existing.bytes {
                        existing.bytes = bytes;
                    }
                    if existing.role.is_none() {
                        existing.role = role.map(ToString::to_string);
                    }
                })
                .or_insert_with(|| UninstallBaselinePathEntry {
                    path: trimmed.to_string(),
                    is_install_dir,
                    bytes,
                    role: role.map(ToString::to_string),
                });
        };

    for dir in &entity.install_dirs {
        insert_entry(dir, true, 0, Some("install_body"));
    }
    if let Some(loc) = install_location.and_then(clean_registry_dir) {
        insert_entry(&loc, true, 0, Some("install_body"));
    }

    let mut before_total_bytes = 0u64;
    if let Some(g) = group {
        before_total_bytes = g.total_bytes;
        for entry in &g.entries {
            let is_install = entry.role == SoftwareEntryRole::InstallBody;
            let role_str = match entry.role {
                SoftwareEntryRole::InstallBody => "install_body",
                SoftwareEntryRole::CacheSafe => "cache_safe",
                SoftwareEntryRole::CommandTarget => "command_target",
                SoftwareEntryRole::DataMigrate => "data_migrate",
                SoftwareEntryRole::Protected => "protected",
                SoftwareEntryRole::AttributedData => "attributed_data",
            };
            insert_entry(
                &entry.full_path,
                is_install,
                entry.allocated_bytes,
                Some(role_str),
            );
        }
    }

    // For Appx/MSIX apps, also track `%LOCALAPPDATA%\Packages\<PackageFamilyName>` so post-uninstall
    // review can surface read-only Protected guidance if Windows retains the container.
    if let Some(fam) = package_family_name.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(local_app_data) = env.get("LOCALAPPDATA") {
            let pkg_path = format!(
                "{}\\Packages\\{fam}",
                local_app_data.trim_end_matches(['\\', '/'])
            );
            insert_entry(&pkg_path, false, 0, Some("protected"));
        }
    }

    let entries: Vec<UninstallBaselinePathEntry> = by_norm.into_values().collect();
    if before_total_bytes == 0 {
        before_total_bytes = entries
            .iter()
            .fold(0u64, |acc, e| acc.saturating_add(e.bytes));
    }

    (entries, before_total_bytes)
}

fn parse_baseline_paths(
    before_paths_json: &str,
) -> Result<(Vec<String>, Vec<String>), CommandError> {
    if let Ok(entries) = serde_json::from_str::<Vec<UninstallBaselinePathEntry>>(before_paths_json)
    {
        let mut install_dirs = Vec::new();
        let mut before_paths = Vec::new();
        for e in entries {
            let trimmed = e.path.trim();
            if trimmed.is_empty() {
                continue;
            }
            if e.is_install_dir {
                install_dirs.push(trimmed.to_string());
            }
            before_paths.push(trimmed.to_string());
        }
        return Ok((install_dirs, before_paths));
    }

    // Backward-compatible fallback for legacy / test raw string arrays `["C:\\..."]`.
    let raw_paths: Vec<String> = serde_json::from_str(before_paths_json).map_err(|err| {
        CommandError::with_detail(
            "corrupted_data",
            "无法解析卸载会话的基线路径快照",
            err.to_string(),
        )
    })?;
    let cleaned: Vec<String> = raw_paths
        .into_iter()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect();
    Ok((Vec::new(), cleaned))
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
            format!("options.{key} 必须为字符串数组"),
        ));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(CommandError::new(
                "invalid_request",
                format!("options.{key} 必须仅包含字符串元素"),
            ));
        };
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            out.push(trimmed.to_string());
        }
    }
    Ok(Some(out))
}

fn is_exact_or_under_windows(path: &str, guard: &PathGuard) -> bool {
    let norm = normalize_path_for_hash(path);
    let win = normalize_path_for_hash(guard.windows_root());
    if norm == win {
        return true;
    }
    norm.strip_prefix(&win)
        .is_some_and(|rest| rest.starts_with('\\'))
}

fn residue_confidence_str(conf: ResidueConfidence) -> &'static str {
    match conf {
        ResidueConfidence::High => "high",
        ResidueConfidence::Medium => "medium",
        ResidueConfidence::Protected => "protected",
    }
}

fn residue_container_str(kind: ResidueContainerKind) -> &'static str {
    match kind {
        ResidueContainerKind::InstallLocation => "install_location",
        ResidueContainerKind::LocalAppData => "local_app_data",
        ResidueContainerKind::RoamingAppData => "roaming_app_data",
        ResidueContainerKind::LocalLowAppData => "local_low_app_data",
        ResidueContainerKind::ProgramData => "program_data",
        ResidueContainerKind::ProgramFiles => "program_files",
        ResidueContainerKind::PersonalLibrary => "personal_library",
        ResidueContainerKind::AppxPackages => "appx_packages",
        ResidueContainerKind::Other => "other",
    }
}

/// Extracts `session_id` from a `RecipeKind::UninstallResidueReclaim` plan's `target_identity`.
pub(crate) fn extract_uninstall_session_id_from_target_identity(
    target_identity: &str,
) -> Option<&str> {
    target_identity
        .strip_prefix("uninstall_session:")
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

// ============================================================================
// Unit Tests (E6.2b)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    use core_actions::{
        AuditActionType, AuditLogFilter, AuditLogStore, LockCheckReport, LockingAppType,
        LockingProcess, MockLockInspector, MockUninstallLauncher, MockVolumeProbe,
        QuarantineConfig, QuarantineFilter, QuarantineManager, QuarantineModePolicy,
        VolumeCandidate,
    };
    use core_mft::{walk_directory_tree, WalkOptions};
    use core_protocol::{
        compute_path_hash, BackendKind, DataDirMode, DataDirResolution, GhostBreakdown,
        HelperStatus, InstalledSoftwareInventoryPayload, IpcError, IpcErrorCode, PongInfo,
        PrivilegedBackend, ScanMode, ScanVolumeIpcOutput, ScanVolumeIpcRequest, UserContext,
        VolumeSummary,
    };
    use core_rules::{MockResidueFsProbe, ResiduePathStats, UninstallEntry, UninstallSource};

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

    /// Test `LockInspector` that deterministically reports `truncated = true` for a target path.
    struct TruncatedLockInspector {
        target_norm: String,
    }

    impl LockInspector for TruncatedLockInspector {
        fn inspect_path(
            &self,
            path: &Path,
            _options: &LockCheckOptions,
        ) -> Result<LockCheckReport, ActionError> {
            let norm = normalize_path_for_hash(&path.to_string_lossy());
            let truncated = norm == self.target_norm;
            Ok(LockCheckReport {
                target_path: path.to_path_buf(),
                scanned_file_count: if truncated { 4096 } else { 1 },
                truncated,
                processes: Vec::new(),
                reboot_reasons: 0,
            })
        }

        fn inspect_files(
            &self,
            target_path: &Path,
            files: &[PathBuf],
            _options: &LockCheckOptions,
        ) -> Result<LockCheckReport, ActionError> {
            Ok(LockCheckReport {
                target_path: target_path.to_path_buf(),
                scanned_file_count: files.len(),
                truncated: false,
                processes: Vec::new(),
                reboot_reasons: 0,
            })
        }
    }

    static UNINST_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_sandbox_dir(label: &str) -> PathBuf {
        let seq = UNINST_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "diskpulse-e62b-{label}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn build_sandbox_state(sandbox: &Path) -> (DesktopState, PathBuf, PathBuf) {
        let profile_dir = sandbox.join("Users").join("DevUser");
        let local_app_data = profile_dir.join("AppData").join("Local");
        let roaming_app_data = profile_dir.join("AppData").join("Roaming");
        let program_data = sandbox.join("ProgramData");
        let data_dir = sandbox.join("data");
        fs::create_dir_all(&local_app_data).unwrap();
        fs::create_dir_all(&roaming_app_data).unwrap();
        fs::create_dir_all(&program_data).unwrap();
        fs::create_dir_all(&data_dir).unwrap();

        let rules_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("rules");

        let user_ctx = UserContext {
            user_sid: "S-1-5-21-1000-2000-3000-1001".to_string(),
            user_profile: profile_dir.to_string_lossy().into_owned(),
            local_app_data: local_app_data.to_string_lossy().into_owned(),
            username: Some("DevUser".to_string()),
            user_env_overrides: BTreeMap::new(),
        };
        let env = EnvContext::from_user_context(
            &user_ctx.user_profile,
            Some(&user_ctx.local_app_data),
            &user_ctx.user_env_overrides,
        );

        let state = DesktopState::initialize_with(
            "1.7.0-test".to_string(),
            DataDirResolution {
                root: data_dir.clone(),
                mode: DataDirMode::Portable,
                portable_candidate: data_dir,
                fallback_reason: None,
            },
            &rules_dir,
            env,
            user_ctx,
            false,
            Arc::new(StubNoopBackend),
        )
        .expect("DesktopState::initialize_with");

        (state, profile_dir, local_app_data)
    }

    fn win32_entry(
        key: &str,
        name: &str,
        publisher: &str,
        install_loc: &str,
        uninstall_str: Option<&str>,
        is_sys: bool,
    ) -> UninstallEntry {
        UninstallEntry {
            registry_key: key.to_string(),
            source: UninstallSource::Hklm64,
            display_name: Some(name.to_string()),
            publisher: Some(publisher.to_string()),
            install_location: Some(install_loc.to_string()),
            uninstall_string: uninstall_str.map(ToString::to_string),
            display_icon: None,
            is_system_component: is_sys,
        }
    }

    fn insert_tree_from_root(state: &DesktopState, volume: &str, scan_root: &Path) {
        let root_label = scan_root.to_string_lossy();
        let tree = walk_directory_tree(scan_root, &root_label, &WalkOptions::default())
            .expect("walk_directory_tree");
        let root_node = tree.get(tree.root_id()).unwrap();
        let file_allocated = root_node.allocated_bytes;
        let total_files = root_node.file_count;
        let total_dirs = root_node.dir_count;
        let dir_hash_index = build_dir_hash_index(&tree);

        let summary = VolumeSummary {
            volume: volume.to_string(),
            label: Some("System".to_string()),
            filesystem: Some("NTFS".to_string()),
            scan_mode: ScanMode::MftRaw,
            total_capacity: 500 * 1024 * 1024 * 1024,
            total_used: file_allocated.saturating_add(10 * 1024 * 1024 * 1024),
            free_bytes: 490 * 1024 * 1024 * 1024,
            file_allocated,
            ghost_bytes: 0,
            meta_file_bytes: 0,
            total_files,
            total_dirs,
            scanned_at: current_epoch_ms_desktop(),
            scan_duration_ms: 10,
            ghost_breakdown: GhostBreakdown {
                vss_bytes: 0,
                vss_available: false,
                unaccounted_meta_bytes: 0,
            },
            system_highlights: Vec::new(),
        };

        let mut scans = state.cached_scans().write().unwrap();
        scans.insert(
            volume.to_string(),
            CachedVolumeScan {
                summary,
                tree,
                dir_hash_index,
                scan_generation: 1,
                classification: None,
                class_by_node: HashMap::new(),
                class_by_norm_path: HashMap::new(),
                risk_ancestor_mask: HashMap::new(),
                subtree_summaries: HashMap::new(),
                software_index: Arc::new(SoftwareAttributionIndex::default()),
                attributions_by_node: HashMap::new(),
                fallback_reason: None,
                auto_snapshot_id: None,
            },
        );
    }

    #[test]
    fn e62b_begin_uninstall_watch_enforces_eligibility_and_safe_launch_downgrade() {
        let sandbox = temp_sandbox_dir("begin-watch");
        let (state, _profile, local_app_data) = build_sandbox_state(&sandbox);

        let demo_install = local_app_data.join("Programs").join("DemoApp");
        fs::create_dir_all(&demo_install).unwrap();
        let uninst_exe = demo_install.join("uninstall.exe");
        fs::write(&uninst_exe, b"MZ-fake-uninstaller").unwrap();

        let inventory = InstalledSoftwareInventory::from_entries(
            vec![
                win32_entry(
                    "DemoApp",
                    "Demo App",
                    "DemoCorp",
                    &demo_install.to_string_lossy(),
                    Some(&format!("\"{}\"", uninst_exe.display())),
                    false,
                ),
                win32_entry(
                    "ShellInjectApp",
                    "Shell Inject App",
                    "BadCorp",
                    &demo_install.to_string_lossy(),
                    Some("cmd.exe /c del /f /q C:\\temp\\*"),
                    false,
                ),
                win32_entry(
                    "SysCoreComp",
                    "Windows Core Component",
                    "Microsoft Corporation",
                    &demo_install.to_string_lossy(),
                    None,
                    true,
                ),
            ],
            vec![AppxPackageEntry {
                package_full_name: "Microsoft.WindowsNotepad_11.0_x64__8wekyb3d8bbwe".to_string(),
                package_name: "Microsoft.WindowsNotepad".to_string(),
                package_family_name: "Microsoft.WindowsNotepad_8wekyb3d8bbwe".to_string(),
                source: AppxSource::InboxStore,
                display_name: Some("Notepad".to_string()),
                install_location: None,
            }],
        );
        let launcher = MockUninstallLauncher::succeeding();

        // 1. System component, Inbox Store app, and RuleOnly software must be hard-rejected.
        for bad_id in [
            "win32:syscorecomp",
            "appx:microsoft.windowsnotepad_8wekyb3d8bbwe",
            "rule:npm_cache",
        ] {
            let err = state
                .begin_uninstall_watch_with(
                    &BeginUninstallWatchRequest {
                        volume: Some("C:".to_string()),
                        software_id: bad_id.to_string(),
                        launch_method: Some(UninstallLaunchMethod::MsSettings),
                        confirm_launch_official_uninstaller: false,
                    },
                    &inventory,
                    &launcher,
                    true,
                )
                .unwrap_err();
            assert_eq!(err.code, "uninstall_ineligible", "id={bad_id}");
        }
        assert!(launcher.recorded_launches().is_empty());

        // 2. Requesting `ValidatedUninstaller` WITHOUT confirmation downgrades to `ms-settings`.
        let res_downgrade = state
            .begin_uninstall_watch_with(
                &BeginUninstallWatchRequest {
                    volume: Some("C:".to_string()),
                    software_id: "win32:demoapp".to_string(),
                    launch_method: Some(UninstallLaunchMethod::ValidatedUninstaller),
                    confirm_launch_official_uninstaller: false,
                },
                &inventory,
                &launcher,
                true,
            )
            .expect("downgraded launch should succeed");
        assert_eq!(
            res_downgrade.launch_method,
            UninstallLaunchMethod::MsSettings
        );
        assert!(res_downgrade.downgraded_from_validated);
        assert_eq!(
            res_downgrade.session.status,
            UninstallSessionStatus::WaitingUninstall
        );

        // 3. Malicious `cmd.exe /c` UninstallString downgrades to `ms-settings` even when confirmed.
        let res_cmd = state
            .begin_uninstall_watch_with(
                &BeginUninstallWatchRequest {
                    volume: Some("C:".to_string()),
                    software_id: "win32:shellinjectapp".to_string(),
                    launch_method: Some(UninstallLaunchMethod::ValidatedUninstaller),
                    confirm_launch_official_uninstaller: true,
                },
                &inventory,
                &launcher,
                true,
            )
            .expect("cmd.exe uninstaller must downgrade");
        assert_eq!(res_cmd.launch_method, UninstallLaunchMethod::MsSettings);
        assert!(res_cmd.downgraded_from_validated);
        assert!(res_cmd.downgrade_reason.is_some());

        // 4. Valid local `.exe` inside `%LOCALAPPDATA%\Programs` with confirmation launches directly.
        let res_valid = state
            .begin_uninstall_watch_with(
                &BeginUninstallWatchRequest {
                    volume: Some("C:".to_string()),
                    software_id: "win32:demoapp".to_string(),
                    launch_method: Some(UninstallLaunchMethod::ValidatedUninstaller),
                    confirm_launch_official_uninstaller: true,
                },
                &inventory,
                &launcher,
                true,
            )
            .expect("validated local uninstaller should launch");
        assert_eq!(
            res_valid.launch_method,
            UninstallLaunchMethod::ValidatedUninstaller
        );
        assert!(!res_valid.downgraded_from_validated);

        // Verify sessions + `UninstallLaunch` audit logs persisted.
        let listed = state
            .list_uninstall_sessions(&ListUninstallSessionsRequest {
                active_only: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(listed.items.len(), 3);
        assert_eq!(listed.active_count, 3);

        let audit_store = AuditLogStore::open_in_data_dir(state.data_dir()).unwrap();
        let audits = audit_store
            .list(&AuditLogFilter {
                action_type: Some(AuditActionType::UninstallLaunch),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(audits.len(), 3);

        drop(audit_store);
        drop(state);
        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e62b_scan_residue_hard_gate_shared_vendor_docs_rm_truncated_and_dismiss() {
        let sandbox = temp_sandbox_dir("scan-residue");
        let (state, profile_dir, local_app_data) = build_sandbox_state(&sandbox);

        let idea_install = local_app_data.join("Programs").join("IntelliJ IDEA");
        let jb_shared = local_app_data.join("JetBrains");
        let jb_idea_cache = jb_shared.join("IntelliJIdea2025.1");
        let jb_pycharm_cache = jb_shared.join("PyCharm2025.1");
        let docs_dir = profile_dir.join("Documents").join("IdeaProjects");
        let packages_dir = local_app_data.join("Packages").join("JetBrains.Idea_abc");
        fs::create_dir_all(&idea_install).unwrap();
        fs::create_dir_all(&jb_idea_cache).unwrap();
        fs::create_dir_all(&jb_pycharm_cache).unwrap();
        fs::create_dir_all(&docs_dir).unwrap();
        fs::create_dir_all(&packages_dir).unwrap();
        fs::write(jb_idea_cache.join("cache.dat"), vec![0u8; 4096]).unwrap();
        fs::write(docs_dir.join("notes.pdf"), vec![1u8; 2048]).unwrap();

        let pycharm_install = local_app_data.join("Programs").join("PyCharm");
        fs::create_dir_all(&pycharm_install).unwrap();

        let before_inventory = InstalledSoftwareInventory::from_entries(
            vec![
                win32_entry(
                    "IntelliJIDEA",
                    "IntelliJ IDEA",
                    "JetBrains s.r.o.",
                    &idea_install.to_string_lossy(),
                    None,
                    false,
                ),
                win32_entry(
                    "PyCharm",
                    "PyCharm",
                    "JetBrains s.r.o.",
                    &pycharm_install.to_string_lossy(),
                    None,
                    false,
                ),
            ],
            Vec::new(),
        );

        // Seed baseline paths directly through `begin_uninstall_watch_with`, then augment baseline
        // in SQLite so we exercise shared parent + personal docs + Packages in one session.
        let launcher = MockUninstallLauncher::succeeding();
        let watch = state
            .begin_uninstall_watch_with(
                &BeginUninstallWatchRequest {
                    volume: Some("C:".to_string()),
                    software_id: "win32:intellijidea".to_string(),
                    launch_method: Some(UninstallLaunchMethod::MsSettings),
                    confirm_launch_official_uninstaller: false,
                },
                &before_inventory,
                &launcher,
                false,
            )
            .unwrap();

        // Update baseline paths to include shared JetBrains container, Documents, and Packages.
        {
            let store = UninstallSessionStore::open_in_data_dir(state.data_dir()).unwrap();
            let baseline = vec![
                UninstallBaselinePathEntry {
                    path: idea_install.to_string_lossy().into_owned(),
                    is_install_dir: true,
                    bytes: 4096,
                    role: Some("install_body".to_string()),
                },
                UninstallBaselinePathEntry {
                    path: jb_shared.to_string_lossy().into_owned(),
                    is_install_dir: false,
                    bytes: 8192,
                    role: Some("cache_safe".to_string()),
                },
                UninstallBaselinePathEntry {
                    path: jb_idea_cache.to_string_lossy().into_owned(),
                    is_install_dir: false,
                    bytes: 4096,
                    role: Some("cache_safe".to_string()),
                },
                UninstallBaselinePathEntry {
                    path: docs_dir.to_string_lossy().into_owned(),
                    is_install_dir: false,
                    bytes: 2048,
                    role: Some("attributed_data".to_string()),
                },
                UninstallBaselinePathEntry {
                    path: packages_dir.to_string_lossy().into_owned(),
                    is_install_dir: false,
                    bytes: 1024,
                    role: Some("protected".to_string()),
                },
            ];
            let json = serde_json::to_string(&baseline).unwrap();
            store
                .connection()
                .execute(
                    "UPDATE uninstall_sessions SET before_paths_json = ?1 WHERE session_id = ?2",
                    rusqlite::params![json, &watch.session.session_id],
                )
                .unwrap();
        }

        let probe = DiskResidueFsProbe::default();
        let rm_ok = MockLockInspector::unlocked();

        // 1. Hard gate: IDEA is STILL installed -> must return `StillInstalled` & zero candidates.
        let still = state
            .scan_uninstall_residue_with(
                &ScanUninstallResidueRequest {
                    session_id: watch.session.session_id.clone(),
                },
                &before_inventory,
                &probe,
                &rm_ok,
            )
            .unwrap();
        assert_eq!(still.status, ResidueScanStatus::StillInstalled);
        assert_eq!(still.session.status, UninstallSessionStatus::StillInstalled);
        assert!(still.candidates.is_empty());

        // Attempting to preview `UninstallResidueReclaim` while `StillInstalled` MUST fail.
        let err_unconfirmed = state
            .preview_software_plan(&PreviewSoftwarePlanRequest {
                recipe_kind: RecipeKind::UninstallResidueReclaim,
                volume: "C:".to_string(),
                software_id: None,
                clean_mode: Some(BatchCleanMode::Quarantine),
                quarantine_policy: Some(QuarantineModePolicy::Auto),
                target_path: None,
                options: BTreeMap::from([(
                    "session_id".to_string(),
                    serde_json::json!(watch.session.session_id),
                )]),
            })
            .unwrap_err();
        assert_eq!(err_unconfirmed.code, "uninstall_not_confirmed");

        // 2. Now remove IDEA from inventory (PyCharm remains installed!) and remove install_dir.
        fs::remove_dir_all(&idea_install).unwrap();
        let after_inventory = InstalledSoftwareInventory::from_entries(
            vec![win32_entry(
                "PyCharm",
                "PyCharm",
                "JetBrains s.r.o.",
                &pycharm_install.to_string_lossy(),
                None,
                false,
            )],
            Vec::new(),
        );

        // Simulate Restart Manager truncation on `jb_idea_cache`.
        let rm_truncated = TruncatedLockInspector {
            target_norm: normalize_path_for_hash(&jb_idea_cache.to_string_lossy()),
        };

        let scanned = state
            .scan_uninstall_residue_with(
                &ScanUninstallResidueRequest {
                    session_id: watch.session.session_id.clone(),
                },
                &after_inventory,
                &probe,
                &rm_truncated,
            )
            .unwrap();
        assert_eq!(scanned.status, ResidueScanStatus::ResidueReady);
        assert_eq!(scanned.session.status, UninstallSessionStatus::ResidueReady);

        // Shared `JetBrains` parent must be protected; `PyCharm2025.1` must NOT appear as candidate.
        assert!(
            scanned
                .protected_shared_paths
                .iter()
                .any(|p| normalize_path_for_hash(&p.path)
                    == normalize_path_for_hash(&jb_shared.to_string_lossy())),
            "shared JetBrains parent must be protected: {:?}",
            scanned.protected_shared_paths
        );
        assert!(!scanned.candidates.iter().any(|c| {
            normalize_path_for_hash(&c.path)
                == normalize_path_for_hash(&jb_pycharm_cache.to_string_lossy())
        }));

        // IDEA-specific cache should be present, marked `lock_check_truncated = true`, and
        // forced `default_selected = false` due to RM truncation.
        let idea_cand = scanned
            .candidates
            .iter()
            .find(|c| {
                normalize_path_for_hash(&c.path)
                    == normalize_path_for_hash(&jb_idea_cache.to_string_lossy())
            })
            .expect("IDEA-specific child should be surfaced");
        assert!(idea_cand.selectable);
        assert!(idea_cand.lock_check_truncated);
        assert!(!idea_cand.default_selected);
        assert!(idea_cand.quarantine_only);

        // Documents folder with `.pdf` must be `requires_manual_review = true`, `default_selected = false`.
        let doc_cand = scanned
            .candidates
            .iter()
            .find(|c| {
                normalize_path_for_hash(&c.path)
                    == normalize_path_for_hash(&docs_dir.to_string_lossy())
            })
            .expect("Documents leftover should be surfaced for manual review");
        assert!(doc_cand.requires_manual_review);
        assert!(!doc_cand.default_selected);
        assert!(doc_cand.has_personal_documents);

        // Packages container must be `ProtectedReadOnly` (`selectable = false`).
        let pkg_cand = scanned
            .candidates
            .iter()
            .find(|c| {
                normalize_path_for_hash(&c.path)
                    == normalize_path_for_hash(&packages_dir.to_string_lossy())
            })
            .expect("Packages container should appear as read-only Protected");
        assert!(!pkg_cand.selectable);
        assert_eq!(pkg_cand.confidence, ResidueConfidence::Protected);
        assert_eq!(
            pkg_cand.disposition,
            UninstallResidueDisposition::ProtectedReadOnly
        );

        // 3. Dismissing the session prevents subsequent scanning or plan preview.
        let dismissed = state
            .dismiss_uninstall_session(&DismissUninstallSessionRequest {
                session_id: watch.session.session_id.clone(),
            })
            .unwrap();
        assert_eq!(dismissed.status, UninstallSessionStatus::Dismissed);

        let err_after_dismiss = state
            .scan_uninstall_residue_with(
                &ScanUninstallResidueRequest {
                    session_id: watch.session.session_id.clone(),
                },
                &after_inventory,
                &probe,
                &rm_ok,
            )
            .unwrap_err();
        assert_eq!(err_after_dismiss.code, "invalid_uninstall_session_state");

        drop(state);
        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e62b_uninstall_residue_reclaim_forbids_direct_delete_and_protected_bypass() {
        let sandbox = temp_sandbox_dir("reclaim-guards");
        let (state, _profile_dir, local_app_data) = build_sandbox_state(&sandbox);

        let app_cache = local_app_data.join("AcmeApp");
        let pkg_dir = local_app_data.join("Packages").join("Acme.App_1234");
        fs::create_dir_all(&app_cache).unwrap();
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(app_cache.join("a.bin"), vec![7u8; 4096]).unwrap();

        let before_inv = InstalledSoftwareInventory::from_entries(
            vec![win32_entry(
                "AcmeApp",
                "Acme App",
                "Acme",
                &app_cache.to_string_lossy(),
                None,
                false,
            )],
            Vec::new(),
        );
        let after_inv = InstalledSoftwareInventory::from_entries(
            vec![win32_entry(
                "OtherApp",
                "Other App",
                "Other",
                "C:\\Program Files\\Other",
                None,
                false,
            )],
            Vec::new(),
        );

        let launcher = MockUninstallLauncher::succeeding();
        let watch = state
            .begin_uninstall_watch_with(
                &BeginUninstallWatchRequest {
                    volume: Some("C:".to_string()),
                    software_id: "win32:acmeapp".to_string(),
                    launch_method: Some(UninstallLaunchMethod::MsSettings),
                    confirm_launch_official_uninstaller: false,
                },
                &before_inv,
                &launcher,
                false,
            )
            .unwrap();

        // Add Packages path into baseline for read-only test.
        {
            let store = UninstallSessionStore::open_in_data_dir(state.data_dir()).unwrap();
            let baseline = vec![
                UninstallBaselinePathEntry {
                    path: app_cache.to_string_lossy().into_owned(),
                    is_install_dir: false,
                    bytes: 4096,
                    role: Some("cache_safe".to_string()),
                },
                UninstallBaselinePathEntry {
                    path: pkg_dir.to_string_lossy().into_owned(),
                    is_install_dir: false,
                    bytes: 1024,
                    role: Some("protected".to_string()),
                },
            ];
            store
                .connection()
                .execute(
                    "UPDATE uninstall_sessions SET before_paths_json = ?1 WHERE session_id = ?2",
                    rusqlite::params![
                        serde_json::to_string(&baseline).unwrap(),
                        &watch.session.session_id
                    ],
                )
                .unwrap();
        }

        let probe = DiskResidueFsProbe::default();
        let rm = MockLockInspector::unlocked();
        let scanned = state
            .scan_uninstall_residue_with(
                &ScanUninstallResidueRequest {
                    session_id: watch.session.session_id.clone(),
                },
                &after_inv,
                &probe,
                &rm,
            )
            .unwrap();
        assert_eq!(scanned.status, ResidueScanStatus::ResidueReady);

        // 1. `clean_mode = DirectDelete` MUST be rejected.
        let err_dd = state
            .preview_software_plan(&PreviewSoftwarePlanRequest {
                recipe_kind: RecipeKind::UninstallResidueReclaim,
                volume: "C:".to_string(),
                software_id: None,
                clean_mode: Some(BatchCleanMode::DirectDelete),
                quarantine_policy: Some(QuarantineModePolicy::Auto),
                target_path: None,
                options: BTreeMap::from([(
                    "session_id".to_string(),
                    serde_json::json!(watch.session.session_id),
                )]),
            })
            .unwrap_err();
        assert_eq!(err_dd.code, "direct_delete_not_allowed");

        // 2. `options.clean_mode = "direct_delete"` MUST ALSO be rejected.
        let err_dd_opt = state
            .preview_software_plan(&PreviewSoftwarePlanRequest {
                recipe_kind: RecipeKind::UninstallResidueReclaim,
                volume: "C:".to_string(),
                software_id: None,
                clean_mode: None,
                quarantine_policy: Some(QuarantineModePolicy::Auto),
                target_path: None,
                options: BTreeMap::from([
                    (
                        "session_id".to_string(),
                        serde_json::json!(watch.session.session_id),
                    ),
                    ("clean_mode".to_string(), serde_json::json!("direct_delete")),
                ]),
            })
            .unwrap_err();
        assert_eq!(err_dd_opt.code, "direct_delete_not_allowed");

        // 3. Attempting to smuggle `%LOCALAPPDATA%\Packages\*` via `selected_paths` MUST fail.
        let err_pkg = state
            .preview_software_plan(&PreviewSoftwarePlanRequest {
                recipe_kind: RecipeKind::UninstallResidueReclaim,
                volume: "C:".to_string(),
                software_id: None,
                clean_mode: Some(BatchCleanMode::Quarantine),
                quarantine_policy: Some(QuarantineModePolicy::Auto),
                target_path: None,
                options: BTreeMap::from([
                    (
                        "session_id".to_string(),
                        serde_json::json!(watch.session.session_id),
                    ),
                    (
                        "selected_paths".to_string(),
                        serde_json::json!([pkg_dir.to_string_lossy()]),
                    ),
                ]),
            })
            .unwrap_err();
        assert_eq!(err_pkg.code, "protected_residue_blocked");

        // 4. Attempting to smuggle an arbitrary unreviewed path MUST fail.
        let err_arb = state
            .preview_software_plan(&PreviewSoftwarePlanRequest {
                recipe_kind: RecipeKind::UninstallResidueReclaim,
                volume: "C:".to_string(),
                software_id: None,
                clean_mode: Some(BatchCleanMode::Quarantine),
                quarantine_policy: Some(QuarantineModePolicy::Auto),
                target_path: None,
                options: BTreeMap::from([
                    (
                        "session_id".to_string(),
                        serde_json::json!(watch.session.session_id),
                    ),
                    (
                        "selected_paths".to_string(),
                        serde_json::json!([local_app_data.join("UnrelatedDir").to_string_lossy()]),
                    ),
                ]),
            })
            .unwrap_err();
        assert_eq!(err_arb.code, "residue_path_not_eligible");

        drop(state);
        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e62b_reclaim_end_to_end_quarantine_honest_same_drive_and_tree_reconcile() {
        let sandbox = temp_sandbox_dir("reclaim-e2e");
        let (state, _profile_dir, local_app_data) = build_sandbox_state(&sandbox);

        let leftover_dir = local_app_data.join("OldToolCache");
        let keep_dir = local_app_data.join("KeepDir");
        fs::create_dir_all(&leftover_dir).unwrap();
        fs::create_dir_all(&keep_dir).unwrap();
        let leftover_file = leftover_dir.join("blob.bin");
        let keep_file = keep_dir.join("stay.bin");
        fs::write(&leftover_file, vec![42u8; 8192]).unwrap();
        fs::write(&keep_file, vec![99u8; 4096]).unwrap();

        let vol = extract_drive_upper(&leftover_dir.to_string_lossy())
            .unwrap_or_else(|| "C:".to_string());
        insert_tree_from_root(&state, &vol, &local_app_data);

        let before_inv = InstalledSoftwareInventory::from_entries(
            vec![win32_entry(
                "OldTool",
                "Old Tool",
                "OldVendor",
                &leftover_dir.to_string_lossy(),
                None,
                false,
            )],
            Vec::new(),
        );
        let after_inv = InstalledSoftwareInventory::from_entries(
            vec![win32_entry(
                "AnotherTool",
                "Another Tool",
                "OtherVendor",
                "C:\\Program Files\\Another",
                None,
                false,
            )],
            Vec::new(),
        );

        let launcher = MockUninstallLauncher::succeeding();
        let watch = state
            .begin_uninstall_watch_with(
                &BeginUninstallWatchRequest {
                    volume: Some(vol.clone()),
                    software_id: "win32:oldtool".to_string(),
                    launch_method: Some(UninstallLaunchMethod::MsSettings),
                    confirm_launch_official_uninstaller: false,
                },
                &before_inv,
                &launcher,
                false,
            )
            .unwrap();

        let probe = DiskResidueFsProbe::default();
        let rm = MockLockInspector::unlocked();
        let scanned = state
            .scan_uninstall_residue_with(
                &ScanUninstallResidueRequest {
                    session_id: watch.session.session_id.clone(),
                },
                &after_inv,
                &probe,
                &rm,
            )
            .unwrap();
        assert_eq!(scanned.status, ResidueScanStatus::ResidueReady);
        assert_eq!(scanned.candidates.len(), 1);
        assert!(scanned.candidates[0].default_selected);

        // Configure QuarantineManager with sandbox-local same-drive root so the test does not touch
        // `C:\ProgramData` and proves honest same-drive staging accounting (`reclaimed_bytes == 0`).
        let guard = PathGuard::from_user_context(state.user_context());
        let vol_probe = MockVolumeProbe::new(vec![VolumeCandidate {
            drive: vol.clone(),
            available_bytes: 400 * 1024 * 1024 * 1024,
            is_fixed: true,
            quarantine_root_override: None,
        }]);
        let same_drive_root = sandbox.join("QuarantineSameDrive");
        let q_mgr = QuarantineManager::new(
            &guard,
            &rm,
            &vol_probe,
            QuarantineConfig {
                mode_policy: QuarantineModePolicy::ForceSameDrive,
                same_drive_root_override: Some(same_drive_root.clone()),
                ..QuarantineConfig::default()
            },
        );

        let plan = state
            .preview_uninstall_residue_reclaim_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::UninstallResidueReclaim,
                    volume: vol.clone(),
                    software_id: None,
                    clean_mode: Some(BatchCleanMode::Quarantine),
                    quarantine_policy: Some(QuarantineModePolicy::ForceSameDrive),
                    target_path: None,
                    options: BTreeMap::from([(
                        "session_id".to_string(),
                        serde_json::json!(watch.session.session_id),
                    )]),
                },
                &q_mgr,
                &rm,
            )
            .unwrap();
        assert_eq!(plan.recipe_kind, RecipeKind::UninstallResidueReclaim);
        assert_eq!(plan.reversibility, PlanReversibility::Reversible);
        assert_eq!(
            plan.estimated_reclaim.as_ref().map(|r| r.max_bytes),
            Some(0),
            "same-drive staging must honestly estimate 0 B immediate reclaim"
        );
        let residue_step = plan
            .steps
            .iter()
            .find(|s| s.kind == PlanStepKind::ReclaimUninstallResidue)
            .expect("must contain ReclaimUninstallResidue step");
        assert!(residue_step.default_enabled);

        let receipt = state
            .execute_software_plan_with(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan.plan_id.clone(),
                    selected_optional_step_ids: vec![residue_step.step_id.clone()],
                    accepted_confirmation_keys: Vec::new(),
                    task_id: None,
                },
                &q_mgr,
                |_| {},
                &|_| Some(400 * 1024 * 1024 * 1024),
                &|_| {},
            )
            .unwrap();
        assert_eq!(receipt.overall_status, PlanOverallStatus::Succeeded);
        assert!(
            receipt.space_delta.same_volume_staged_bytes >= 8192,
            "same-drive staging bytes must be recorded honestly"
        );
        assert_eq!(receipt.space_delta.cross_volume_moved_bytes, 0);
        assert_eq!(receipt.space_delta.target_physical_delta.bytes, Some(0));

        // Original leftover directory must be moved away from disk and recoverable in QuarantineStore.
        assert!(!leftover_dir.exists());
        assert!(keep_file.exists());
        let q_store = QuarantineStore::open_in_data_dir(state.data_dir()).unwrap();
        let q_items = q_store.list(&QuarantineFilter::default()).unwrap();
        assert_eq!(q_items.len(), 1);
        assert!(Path::new(&q_items[0].staged_path).exists());

        // In-memory DirectoryTree must be reconciled immediately: leftover gone, keep_file intact.
        {
            let scans = state.cached_scans().read().unwrap();
            let cached = scans.get(&vol).unwrap();
            assert!(
                cached
                    .tree
                    .find_by_path(&leftover_dir.to_string_lossy())
                    .is_none(),
                "leftover dir must be pruned from in-memory tree"
            );
            assert!(
                cached
                    .tree
                    .find_by_path(&keep_file.to_string_lossy())
                    .is_some(),
                "unrelated keep file must remain in in-memory tree"
            );
            assert!(
                cached.summary.file_allocated < 8192 + 4096
                    && cached.summary.file_allocated >= 4096,
                "in-memory file_allocated should shrink after leftover removal, got {}",
                cached.summary.file_allocated
            );
        }

        // Session must transition to `reclaimed` with honest `reclaimed_bytes == 0` (same-drive staged)
        // and exactly one `UninstallResidueReclaim` audit log row (no duplicate audit write).
        let uninst_store = UninstallSessionStore::open_in_data_dir(state.data_dir()).unwrap();
        let final_sess = uninst_store
            .get_session(&watch.session.session_id)
            .unwrap()
            .unwrap();
        assert_eq!(final_sess.status, UninstallSessionStatus::Reclaimed);
        assert_eq!(final_sess.reclaimed_bytes, 0);

        let audit_store = AuditLogStore::open_in_data_dir(state.data_dir()).unwrap();
        let reclaim_audits = audit_store
            .list(&AuditLogFilter {
                action_type: Some(AuditActionType::UninstallResidueReclaim),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(reclaim_audits.len(), 1);
        assert_eq!(reclaim_audits[0].reclaimed, 0);
        assert!(reclaim_audits[0].success);

        // Verify `MockResidueFsProbe` & `LockingProcess` paths compile cleanly as well.
        let mut mock_probe = MockResidueFsProbe::new();
        mock_probe.insert_path(
            "C:\\Dummy",
            ResiduePathStats {
                exists: true,
                is_dir: true,
                size_bytes: 128,
                file_count: 1,
                ..Default::default()
            },
        );
        let _dummy_proc = LockingProcess {
            pid: 42,
            process_start_time_100ns: 100,
            app_name: "Demo".to_string(),
            service_short_name: None,
            app_type: LockingAppType::MainWindow,
            session_id: 1,
            restartable: true,
            executable_path: None,
        };
        let _hash = compute_path_hash("C:\\Dummy");

        drop(audit_store);
        drop(uninst_store);
        drop(q_store);
        drop(state);
        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e62b_reclaim_blocks_when_dismissed_or_ignored_before_execution_and_keeps_session_on_failure()
    {
        let sandbox = temp_sandbox_dir("reclaim-toctou");
        let (state, _profile_dir, local_app_data) = build_sandbox_state(&sandbox);

        let leftover_dir = local_app_data.join("DismissedToolCache");
        fs::create_dir_all(&leftover_dir).unwrap();
        fs::write(leftover_dir.join("data.bin"), vec![1u8; 2048]).unwrap();
        let vol = extract_drive_upper(&leftover_dir.to_string_lossy())
            .unwrap_or_else(|| "C:".to_string());

        let before_inv = InstalledSoftwareInventory::from_entries(
            vec![win32_entry(
                "DismissedTool",
                "Dismissed Tool",
                "Vendor",
                &leftover_dir.to_string_lossy(),
                None,
                false,
            )],
            Vec::new(),
        );
        let after_inv = InstalledSoftwareInventory::from_entries(
            vec![win32_entry(
                "KeepApp",
                "Keep App",
                "Keep",
                "C:\\Program Files\\Keep",
                None,
                false,
            )],
            Vec::new(),
        );

        let launcher = MockUninstallLauncher::succeeding();
        let watch = state
            .begin_uninstall_watch_with(
                &BeginUninstallWatchRequest {
                    volume: Some(vol.clone()),
                    software_id: "win32:dismissedtool".to_string(),
                    launch_method: Some(UninstallLaunchMethod::MsSettings),
                    confirm_launch_official_uninstaller: false,
                },
                &before_inv,
                &launcher,
                false,
            )
            .unwrap();

        let probe = DiskResidueFsProbe::default();
        let rm = MockLockInspector::unlocked();
        state
            .scan_uninstall_residue_with(
                &ScanUninstallResidueRequest {
                    session_id: watch.session.session_id.clone(),
                },
                &after_inv,
                &probe,
                &rm,
            )
            .unwrap();

        let guard = PathGuard::from_user_context(state.user_context());
        let vol_probe = MockVolumeProbe::new(vec![VolumeCandidate {
            drive: vol.clone(),
            available_bytes: 400 * 1024 * 1024 * 1024,
            is_fixed: true,
            quarantine_root_override: None,
        }]);
        let q_mgr = QuarantineManager::new(
            &guard,
            &rm,
            &vol_probe,
            QuarantineConfig {
                mode_policy: QuarantineModePolicy::ForceSameDrive,
                same_drive_root_override: Some(sandbox.join("Q")),
                ..QuarantineConfig::default()
            },
        );

        // Preview plan while session is `residue_ready`.
        let plan = state
            .preview_uninstall_residue_reclaim_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::UninstallResidueReclaim,
                    volume: vol.clone(),
                    software_id: None,
                    clean_mode: Some(BatchCleanMode::Quarantine),
                    quarantine_policy: Some(QuarantineModePolicy::ForceSameDrive),
                    target_path: None,
                    options: BTreeMap::from([(
                        "session_id".to_string(),
                        serde_json::json!(watch.session.session_id),
                    )]),
                },
                &q_mgr,
                &rm,
            )
            .unwrap();
        let step_id = plan
            .steps
            .iter()
            .find(|s| s.kind == PlanStepKind::ReclaimUninstallResidue)
            .unwrap()
            .step_id
            .clone();

        // Add path to ignore list AFTER preview and BEFORE execution -> step must fail and
        // session must remain `residue_ready` (NOT falsely marked `reclaimed`).
        state
            .add_ignored_path(&leftover_dir.to_string_lossy(), Some("test ignore"))
            .unwrap();

        let receipt = state
            .execute_software_plan_with(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan.plan_id.clone(),
                    selected_optional_step_ids: vec![step_id],
                    accepted_confirmation_keys: Vec::new(),
                    task_id: None,
                },
                &q_mgr,
                |_| {},
                &|_| Some(400 * 1024 * 1024 * 1024),
                &|_| {},
            )
            .unwrap();
        assert_eq!(receipt.overall_status, PlanOverallStatus::Failed);
        assert!(leftover_dir.exists(), "ignored residue must stay untouched");

        let uninst_store = UninstallSessionStore::open_in_data_dir(state.data_dir()).unwrap();
        let sess_after = uninst_store
            .get_session(&watch.session.session_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            sess_after.status,
            UninstallSessionStatus::ResidueReady,
            "failed reclaim must NOT transition session to reclaimed"
        );

        drop(uninst_store);
        drop(state);
        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn e62b_reclaim_cross_drive_quarantine_records_immediate_reclaim_and_audit() {
        let sandbox = temp_sandbox_dir("reclaim-cross-drive");
        let (state, _profile_dir, local_app_data) = build_sandbox_state(&sandbox);

        let leftover_dir = local_app_data.join("CrossDriveAppCache");
        let keep_dir = local_app_data.join("StillNeeded");
        fs::create_dir_all(&leftover_dir).unwrap();
        fs::create_dir_all(&keep_dir).unwrap();
        let leftover_file = leftover_dir.join("payload.bin");
        let keep_file = keep_dir.join("keep.bin");
        fs::write(&leftover_file, vec![0x5Au8; 16_384]).unwrap();
        fs::write(&keep_file, vec![0xA5u8; 4_096]).unwrap();

        let src_vol = extract_drive_upper(&leftover_dir.to_string_lossy())
            .unwrap_or_else(|| "C:".to_string());
        let cross_drive = if src_vol == "Z:" { "Y:" } else { "Z:" };
        insert_tree_from_root(&state, &src_vol, &local_app_data);

        let before_inv = InstalledSoftwareInventory::from_entries(
            vec![win32_entry(
                "CrossApp",
                "Cross App",
                "CrossVendor",
                &leftover_dir.to_string_lossy(),
                None,
                false,
            )],
            Vec::new(),
        );
        let after_inv = InstalledSoftwareInventory::from_entries(
            vec![win32_entry(
                "OtherApp",
                "Other App",
                "OtherVendor",
                "C:\\Program Files\\Other",
                None,
                false,
            )],
            Vec::new(),
        );

        let launcher = MockUninstallLauncher::succeeding();
        let watch = state
            .begin_uninstall_watch_with(
                &BeginUninstallWatchRequest {
                    volume: Some(src_vol.clone()),
                    software_id: "win32:crossapp".to_string(),
                    launch_method: Some(UninstallLaunchMethod::MsSettings),
                    confirm_launch_official_uninstaller: false,
                },
                &before_inv,
                &launcher,
                false,
            )
            .unwrap();

        let probe = DiskResidueFsProbe::default();
        let rm = MockLockInspector::unlocked();
        state
            .scan_uninstall_residue_with(
                &ScanUninstallResidueRequest {
                    session_id: watch.session.session_id.clone(),
                },
                &after_inv,
                &probe,
                &rm,
            )
            .unwrap();

        let guard = PathGuard::from_user_context(state.user_context());
        let vol_probe = MockVolumeProbe::new(vec![
            VolumeCandidate {
                drive: src_vol.clone(),
                available_bytes: 50 * 1024 * 1024 * 1024,
                is_fixed: true,
                quarantine_root_override: None,
            },
            VolumeCandidate {
                drive: cross_drive.to_string(),
                available_bytes: 200 * 1024 * 1024 * 1024,
                is_fixed: true,
                quarantine_root_override: None,
            },
        ]);
        let q_mgr = QuarantineManager::new(
            &guard,
            &rm,
            &vol_probe,
            QuarantineConfig {
                mode_policy: QuarantineModePolicy::Auto,
                ..QuarantineConfig::default()
            },
        );

        let plan = state
            .preview_uninstall_residue_reclaim_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::UninstallResidueReclaim,
                    volume: src_vol.clone(),
                    software_id: None,
                    clean_mode: Some(BatchCleanMode::Quarantine),
                    quarantine_policy: Some(QuarantineModePolicy::Auto),
                    target_path: None,
                    options: BTreeMap::from([(
                        "session_id".to_string(),
                        serde_json::json!(watch.session.session_id),
                    )]),
                },
                &q_mgr,
                &rm,
            )
            .unwrap();
        let est = plan
            .estimated_reclaim
            .as_ref()
            .expect("cross-drive quarantine must estimate real immediate reclaim");
        assert_eq!(est.basis, "cross_drive_uninstall_residue_quarantine");
        assert!(est.min_bytes >= 16_384);
        assert!(est.max_bytes >= 16_384);

        // If the test host has a second drive at `CARGO_MANIFEST_DIR` different from `src_vol`,
        // also exercise real cross-drive quarantine execution into a temporary sandbox inside
        // `target/` (cleaned up immediately on drop) to prove `reclaimed_bytes >= 16_384`.
        let manifest_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let manifest_vol = extract_drive_upper(&manifest_path.to_string_lossy());
        if let Some(alt_vol) = manifest_vol.filter(|v| !v.eq_ignore_ascii_case(&src_vol)) {
            let cross_sandbox = manifest_path
                .join("..")
                .join("..")
                .join("..")
                .join("target")
                .join(format!(
                    "diskpulse-e62b-cross-q-{}-{}",
                    std::process::id(),
                    UNINST_TEST_SEQ.fetch_add(1, Ordering::Relaxed)
                ));
            let _ = fs::remove_dir_all(&cross_sandbox);
            fs::create_dir_all(&cross_sandbox).unwrap();

            let real_cross_probe = MockVolumeProbe::new(vec![
                VolumeCandidate {
                    drive: src_vol.clone(),
                    available_bytes: 50 * 1024 * 1024 * 1024,
                    is_fixed: true,
                    quarantine_root_override: None,
                },
                VolumeCandidate {
                    drive: alt_vol,
                    available_bytes: 200 * 1024 * 1024 * 1024,
                    is_fixed: true,
                    quarantine_root_override: Some(cross_sandbox.clone()),
                },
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

            let exec_plan = state
                .preview_uninstall_residue_reclaim_plan_with(
                    &PreviewSoftwarePlanRequest {
                        recipe_kind: RecipeKind::UninstallResidueReclaim,
                        volume: src_vol.clone(),
                        software_id: None,
                        clean_mode: Some(BatchCleanMode::Quarantine),
                        quarantine_policy: Some(QuarantineModePolicy::Auto),
                        target_path: None,
                        options: BTreeMap::from([(
                            "session_id".to_string(),
                            serde_json::json!(watch.session.session_id),
                        )]),
                    },
                    &real_q_mgr,
                    &rm,
                )
                .unwrap();
            let step_id = exec_plan
                .steps
                .iter()
                .find(|s| s.kind == PlanStepKind::ReclaimUninstallResidue)
                .unwrap()
                .step_id
                .clone();

            let receipt = state
                .execute_software_plan_with(
                    &ExecuteSoftwarePlanRequest {
                        plan_id: exec_plan.plan_id.clone(),
                        selected_optional_step_ids: vec![step_id],
                        accepted_confirmation_keys: Vec::new(),
                        task_id: None,
                    },
                    &real_q_mgr,
                    |_| {},
                    &|_| Some(50 * 1024 * 1024 * 1024),
                    &|_| {},
                )
                .unwrap();
            assert_eq!(receipt.overall_status, PlanOverallStatus::Succeeded);
            assert!(receipt.space_delta.cross_volume_moved_bytes >= 16_384);
            assert_eq!(receipt.space_delta.same_volume_staged_bytes, 0);
            assert!(receipt
                .space_delta
                .target_physical_delta
                .bytes
                .is_some_and(|d| d <= -16_384));
            assert!(!leftover_dir.exists());

            let uninst_store = UninstallSessionStore::open_in_data_dir(state.data_dir()).unwrap();
            let sess_final = uninst_store
                .get_session(&watch.session.session_id)
                .unwrap()
                .unwrap();
            assert_eq!(sess_final.status, UninstallSessionStatus::Reclaimed);
            assert!(sess_final.reclaimed_bytes >= 16_384);

            let audit_store = AuditLogStore::open_in_data_dir(state.data_dir()).unwrap();
            let reclaim_audits = audit_store
                .list(&AuditLogFilter {
                    action_type: Some(AuditActionType::UninstallResidueReclaim),
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(reclaim_audits.len(), 1);
            assert!(reclaim_audits[0].reclaimed >= 16_384);

            drop(audit_store);
            drop(uninst_store);
            let _ = fs::remove_dir_all(&cross_sandbox);
        }

        drop(state);
        let _ = fs::remove_dir_all(&sandbox);
    }
}
