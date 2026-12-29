//! Desktop-side MSIX `PackageManager.MovePackageToVolumeAsync` portable feasibility probe,
//! dual-gate `RecipeKind::MsixNativeMove` `ActionPlan`, and `relocation_records` rollback
//! (`E5.5b`, Spec 09 §9 & §10.1).
//!
//! Invariants:
//! - Never triggers an unexpected UAC popup during read-only `probe_msix_relocation` unless the
//!   caller explicitly sets `probe_with_elevation = true` (or a Helper is already connected).
//! - Unconditionally blocks execution when the active backend is `LocalSystem` (`DiskPulseSvc.exe`)
//!   or cross-account admin UAC (`helper_sid != user_sid`).
//! - On OS unpackaged-identity rejection (`E_ACCESSDENIED` / `APPMODEL_ERROR_NO_PACKAGE` /
//!   `E_ILLEGAL_METHOD_CALL`), gracefully downgrades to Gate B: preserves enumerated movable MSIX
//!   package sizes and target drive free space, and surfaces `ms-settings:appsfeatures` guidance.
//! - NEVER weakens `PathGuard` hard blacklists on `WindowsApps` or `%LOCALAPPDATA%\Packages`.

use std::collections::BTreeMap;
use std::path::Path;

use core_actions::{
    execute_msix_move_with, generate_relocation_record_id, normalize_msix_drive_letter,
    probe_msix_relocation_with, validate_msix_package_full_name, validate_msix_target_volume,
    ActionError, ActionProgress, CommandExecutionReport, CommandTemplate, LockCheckOptions,
    LockInspector, MsixAfterState, MsixBeforeState, MsixCapabilityStatus, MsixInventoryHint,
    MsixMovablePackageInfo, MsixMoveDeps, MsixMoveOutcome, MsixMoveRequest, MsixPackageVolumeInfo,
    MsixRuntime, MsixRuntimeBackendContext, MsixRuntimeError, MsixVolumeFsProbe,
    NewRelocationRecord, RelocationCompletion, RelocationKind, RelocationLedgerStore,
    RelocationRecord, RelocationStatus, VolumeProbe, WindowsMsixRuntime, WindowsMsixVolumeFsProbe,
    WindowsRestartManager, WindowsVolumeProbe, CONFIRM_ADD_MSIX_PACKAGE_VOLUME,
    CONFIRM_MSIX_VOLUME_MOVE, MSIX_CROSS_ACCOUNT_FALLBACK_GUIDANCE,
    MSIX_ELEVATION_REQUIRED_GUIDANCE, MSIX_FALLBACK_SETTINGS_URI,
    MSIX_MOVE_FREE_SPACE_MARGIN_PERCENT, MSIX_UNPACKAGED_FALLBACK_GUIDANCE,
};
use core_protocol::{
    compute_path_hash, normalize_path_for_hash, normalize_volume, BackendKind, CancelToken,
    HelperConnectionState, IpcError, CAP_MSIX_CROSS_ACCOUNT_V1, CAP_MSIX_SAME_USER_ELEVATED_V1,
};
use core_rules::{AppxSource, InstalledSoftwareInventory};
use serde::{Deserialize, Serialize};

use crate::actions::{
    compute_action_plan_fingerprint, current_epoch_ms_desktop, format_bytes_rust,
    generate_plan_uuid_v4, map_action_err, ActionPlan, CachedActionPlan, PlanConfirmation,
    PlanLifecycleState, PlanReversibility, PlanStep, PlanStepKind, PlannedStepPayload,
    PreviewSoftwarePlanRequest, SafeCacheStepOutcome, StepReceipt, StepStatus,
    DEFAULT_ACTION_PLAN_TTL_MS, PLAN_SETTLE_STEP_ID,
};
use crate::dto::{
    CommandError, EstimateConfidence, EstimatedReclaimRange, OperationProgressEventDto, RecipeKind,
};
use crate::known_folders::RollbackRelocationReportDto;
use crate::state::DesktopState;

pub(crate) const STEP_MSIX_ADD_VOLUME: &str = "msix-add-volume";
pub(crate) const STEP_MSIX_MOVE: &str = "msix-move";

/// Request payload for `probe_msix_relocation` (Spec 09 §9.1 & §10.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeMsixRelocationRequest {
    /// Optional scanned volume used to enrich MSIX install directories with exact physical sizes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    /// When `true`, explicitly launches/pings the on-demand Helper to test same-user elevation +
    /// WinRT `PackageManager` availability. Defaults to `false` (strictly zero-UAC read-only probe).
    #[serde(default)]
    pub probe_with_elevation: bool,
}

/// Complete read-only probe DTO returned by `probe_msix_relocation` (Spec 09 §9.1 & §10.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MsixRelocationProbeDto {
    pub capability_status: MsixCapabilityStatus,
    pub capability_reason: String,
    pub can_execute_native_move: bool,
    pub fallback_settings_uri: String,
    pub fallback_guidance: String,
    pub backend_kind: BackendKind,
    pub helper_connected: bool,
    pub helper_same_user_elevated: bool,
    pub volumes: Vec<MsixPackageVolumeInfo>,
    pub movable_packages: Vec<MsixMovablePackageInfo>,
    pub filtered_out_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hresult_code: Option<i32>,
    pub warnings: Vec<String>,
}

/// Backend-authoritative payload for `PlannedStepPayload::MsixAddPackageVolume` (confirm gate for
/// calling `AddPackageVolumeAsync` on an unregistered local fixed NTFS drive).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct MsixAddVolumeStepPayload {
    pub target_volume: String,
}

/// Backend-authoritative payload for `PlannedStepPayload::MsixNativeMove`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct MsixNativeMoveStepPayload {
    pub package_full_name: String,
    pub package_family_name: String,
    pub display_name: String,
    pub source_volume: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_volume_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_install_location: Option<String>,
    pub target_volume: String,
    pub add_package_volume_if_missing: bool,
    pub estimated_bytes: u64,
}

/// Injectable execution runner for MSIX moves (bridges to same-user elevated Helper in production,
/// or a deterministic `MockMsixRuntime` in desktop unit tests).
pub(crate) trait MsixPlanRunner {
    fn move_package(
        &self,
        req: &MsixMoveRequest,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ActionProgress),
    ) -> Result<MsixMoveOutcome, CommandError>;
}

/// Production runner dispatching `CommandTemplate::MsixMovePackage` through the same-user elevated
/// Helper (or executing locally only when the UI process itself is running elevated under the same
/// user SID).
struct ProductionMsixPlanRunner<'a> {
    state: &'a DesktopState,
}

impl MsixPlanRunner for ProductionMsixPlanRunner<'_> {
    fn move_package(
        &self,
        req: &MsixMoveRequest,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ActionProgress),
    ) -> Result<MsixMoveOutcome, CommandError> {
        let status = self.state.backend().status();
        if status.backend_kind == BackendKind::WindowsService {
            return Err(CommandError::new(
                "msix_blocked_cross_account_or_service",
                MSIX_CROSS_ACCOUNT_FALLBACK_GUIDANCE,
            ));
        }

        // If UI itself is running elevated under the same user (e.g. elevated test/dev launch),
        // run directly in-process with WindowsMsixRuntime.
        if self.state.is_ui_elevated() && status.state != HelperConnectionState::Connected {
            let ctx = MsixRuntimeBackendContext::ElevatedSameUser {
                user_sid: self.state.user_context().user_sid.clone(),
            };
            let runtime = WindowsMsixRuntime;
            let vol_probe = WindowsVolumeProbe;
            let fs_probe = WindowsMsixVolumeFsProbe;
            let msix_deps = MsixMoveDeps {
                runtime: &runtime,
                vol_probe: &vol_probe,
                fs_probe: &fs_probe,
            };
            let inventory_hints = self.state.collect_msix_inventory_hints(None);
            return execute_msix_move_with(
                &msix_deps,
                req,
                &ctx,
                &inventory_hints,
                Some(cancel),
                on_progress,
            )
            .map_err(map_msix_action_err);
        }

        // Otherwise require a same-user elevated Helper via Ping capability check.
        let pong = self
            .state
            .backend()
            .ping(self.state.user_context())
            .map_err(map_msix_ipc_err)?;
        if !pong.is_elevated {
            return Err(CommandError::new(
                "msix_requires_same_user_elevation",
                MSIX_ELEVATION_REQUIRED_GUIDANCE,
            ));
        }
        if pong.has_capability(CAP_MSIX_CROSS_ACCOUNT_V1)
            || !pong.has_capability(CAP_MSIX_SAME_USER_ELEVATED_V1)
        {
            return Err(CommandError::new(
                "msix_blocked_cross_account_or_service",
                MSIX_CROSS_ACCOUNT_FALLBACK_GUIDANCE,
            ));
        }

        let tpl_json = serde_json::to_string(&CommandTemplate::MsixMovePackage(req.clone()))
            .map_err(|err| {
                CommandError::with_detail(
                    "internal_error",
                    "序列化 MsixMovePackage 模板失败",
                    err.to_string(),
                )
            })?;

        let report_json = self
            .state
            .backend()
            .execute_command_template_with_progress(
                self.state.user_context(),
                &tpl_json,
                false,
                Some(cancel),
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
            .map_err(map_msix_ipc_err)?;

        let report: CommandExecutionReport = serde_json::from_str(&report_json).map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "解析 Helper 返回的 MSIX 执行回执失败",
                err.to_string(),
            )
        })?;
        report.msix_outcome.ok_or_else(|| {
            CommandError::new(
                "msix_operation_failed",
                "Helper 执行成功但未返回结构化 MsixMoveOutcome",
            )
        })
    }
}

/// Deterministic test runner executing `execute_msix_move_with` against an injected [`MsixRuntime`].
#[cfg(test)]
pub(crate) struct LocalMockMsixPlanRunner<'a, R, V, F> {
    pub runtime: &'a R,
    pub vol_probe: &'a V,
    pub fs_probe: &'a F,
    pub backend_ctx: MsixRuntimeBackendContext,
    pub inventory_hints: Vec<MsixInventoryHint>,
}

#[cfg(test)]
impl<R, V, F> MsixPlanRunner for LocalMockMsixPlanRunner<'_, R, V, F>
where
    R: MsixRuntime,
    V: VolumeProbe,
    F: MsixVolumeFsProbe,
{
    fn move_package(
        &self,
        req: &MsixMoveRequest,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ActionProgress),
    ) -> Result<MsixMoveOutcome, CommandError> {
        let msix_deps = MsixMoveDeps {
            runtime: self.runtime,
            vol_probe: self.vol_probe,
            fs_probe: self.fs_probe,
        };
        execute_msix_move_with(
            &msix_deps,
            req,
            &self.backend_ctx,
            &self.inventory_hints,
            Some(cancel),
            on_progress,
        )
        .map_err(map_msix_action_err)
    }
}

fn parse_hresult_from_detail(detail: &str) -> Option<i32> {
    let idx = detail.find("hresult=0x")?;
    let hex_str = detail.get(idx + 10..idx + 18)?;
    u32::from_str_radix(hex_str, 16).ok().map(|u| u as i32)
}

fn map_msix_ipc_err(err: IpcError) -> CommandError {
    let msg_lower = err.message.to_ascii_lowercase();
    let detail_str = err.detail.clone().unwrap_or_default();
    if msg_lower.contains("msix_blocked_by_unpackaged_identity")
        || detail_str.contains("msix_blocked_by_unpackaged_identity")
    {
        return CommandError::with_detail(
            "msix_blocked_by_unpackaged_identity",
            MSIX_UNPACKAGED_FALLBACK_GUIDANCE,
            format!("{detail_str} (fallback={MSIX_FALLBACK_SETTINGS_URI})"),
        );
    }
    if msg_lower.contains("msix_blocked_cross_account_or_service")
        || detail_str.contains("msix_blocked_cross_account_or_service")
    {
        return CommandError::with_detail(
            "msix_blocked_cross_account_or_service",
            MSIX_CROSS_ACCOUNT_FALLBACK_GUIDANCE,
            detail_str,
        );
    }
    if msg_lower.contains("msix_requires_same_user_elevation")
        || detail_str.contains("msix_requires_same_user_elevation")
    {
        return CommandError::with_detail(
            "msix_requires_same_user_elevation",
            MSIX_ELEVATION_REQUIRED_GUIDANCE,
            detail_str,
        );
    }
    if msg_lower.contains("msix_system_package_blocked") {
        return CommandError::with_detail(
            "msix_system_package_blocked",
            "该应用属于系统/框架/不可移除包，禁止移动",
            detail_str,
        );
    }
    if msg_lower.contains("msix_confirmation_required") {
        return CommandError::with_detail(
            "msix_confirmation_required",
            "目标卷尚未初始化为 MSIX PackageVolume，需要用户显式确认",
            detail_str,
        );
    }
    if err.code == core_protocol::IpcErrorCode::OperationCancelled {
        return CommandError::new("operation_cancelled", err.message);
    }
    if err.code == core_protocol::IpcErrorCode::ElevationCancelled {
        return CommandError::new("elevation_cancelled", err.message);
    }
    CommandError::with_detail("msix_operation_failed", err.message, detail_str)
}

fn map_msix_action_err(err: ActionError) -> CommandError {
    match err {
        ActionError::MsixBlockedByUnpackagedIdentity {
            operation,
            hresult,
            reason,
        } => CommandError::with_detail(
            "msix_blocked_by_unpackaged_identity",
            MSIX_UNPACKAGED_FALLBACK_GUIDANCE,
            format!(
                "operation={operation}; hresult={:?}; reason={reason}; fallback={MSIX_FALLBACK_SETTINGS_URI}",
                hresult.map(|h| format!("0x{:08X}", h as u32))
            ),
        ),
        ActionError::MsixBlockedCrossAccountOrService { reason } => CommandError::with_detail(
            "msix_blocked_cross_account_or_service",
            MSIX_CROSS_ACCOUNT_FALLBACK_GUIDANCE,
            reason,
        ),
        ActionError::MsixRequiresSameUserElevation { reason } => CommandError::with_detail(
            "msix_requires_same_user_elevation",
            MSIX_ELEVATION_REQUIRED_GUIDANCE,
            reason,
        ),
        other => map_action_err(other),
    }
}

/// Evaluates an elevated Helper's runtime MSIX capability via dry-run `probe_only` template.
fn probe_elevated_helper_winrt(state: &DesktopState) -> Result<(), MsixRuntimeError> {
    let tpl_json = serde_json::to_string(&CommandTemplate::MsixMovePackage(MsixMoveRequest {
        package_full_name: String::new(),
        target_volume: "D:".to_string(),
        add_package_volume_if_missing: false,
        probe_only: true,
    }))
    .map_err(|err| MsixRuntimeError::new("serialize_probe", None, err.to_string()))?;

    match state
        .backend()
        .execute_command_template(state.user_context(), &tpl_json, true)
    {
        Ok(_) => Ok(()),
        Err(err) => {
            let detail = err.detail.as_deref().unwrap_or("");
            let hr = parse_hresult_from_detail(detail).or_else(|| {
                if err.message.contains("msix_blocked_by_unpackaged_identity") {
                    Some(core_actions::HRESULT_E_ACCESSDENIED)
                } else {
                    None
                }
            });
            Err(MsixRuntimeError::new(
                "helper_winrt_probe",
                hr,
                if detail.is_empty() {
                    err.message
                } else {
                    format!("{}: {detail}", err.message)
                },
            ))
        }
    }
}

impl DesktopState {
    /// Collects [`MsixInventoryHint`]s from the cached or local `InstalledSoftwareInventory` and
    /// enriches each package's `estimated_bytes` from the in-memory scanned `DirectoryTree`.
    pub(crate) fn collect_msix_inventory_hints(
        &self,
        volume_hint: Option<&str>,
    ) -> Vec<MsixInventoryHint> {
        let inventory = self
            .last_inventory()
            .unwrap_or_else(InstalledSoftwareInventory::collect_local);

        let canonical_vol_hint = volume_hint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|v| normalize_volume(v).ok());

        let cache_guard = self.cached_scans().read().ok();

        inventory
            .appx_packages
            .iter()
            .map(|pkg| {
                let estimated_bytes = pkg
                    .install_location
                    .as_deref()
                    .and_then(|loc| {
                        let cache = cache_guard.as_ref()?;
                        let drive = core_actions::extract_drive_letter_from_path(loc)
                            .or_else(|| canonical_vol_hint.clone())?;
                        let scan = cache.get(&drive)?;
                        let norm = normalize_path_for_hash(loc);
                        let hash = compute_path_hash(&norm);
                        let &node_id = scan.dir_hash_index.get(&hash)?;
                        scan.tree.get(node_id).map(|n| n.allocated_bytes)
                    })
                    .unwrap_or(0);

                MsixInventoryHint {
                    package_full_name: pkg.package_full_name.clone(),
                    package_name: pkg.package_name.clone(),
                    package_family_name: pkg.package_family_name.clone(),
                    is_inbox_store: matches!(pkg.source, AppxSource::InboxStore),
                    display_name: pkg.display_name.clone(),
                    install_location: pkg.install_location.clone(),
                    estimated_bytes,
                }
            })
            .collect()
    }

    /// Probes MSIX PackageVolumes, user-movable third-party Store/MSIX packages, and the current
    /// portable runtime feasibility status (`ReadyElevatedSameUser` / `RequiresSameUserElevation` /
    /// `BlockedCrossAccountOrService` / `BlockedByUnpackagedIdentity`; Spec 09 §9.1 & §10.1).
    pub fn probe_msix_relocation(
        &self,
        req: &ProbeMsixRelocationRequest,
    ) -> Result<MsixRelocationProbeDto, CommandError> {
        let runtime = WindowsMsixRuntime;
        let vol_probe = WindowsVolumeProbe;
        let fs_probe = WindowsMsixVolumeFsProbe;
        self.probe_msix_relocation_with(req, &runtime, &vol_probe, &fs_probe, None)
    }

    /// Testable entry point allowing deterministic [`MsixRuntime`], [`VolumeProbe`],
    /// [`MsixVolumeFsProbe`], and optional [`MsixInventoryHint`] overrides.
    pub(crate) fn probe_msix_relocation_with<R, V, F>(
        &self,
        req: &ProbeMsixRelocationRequest,
        runtime: &R,
        vol_probe: &V,
        fs_probe: &F,
        inventory_hints_override: Option<&[MsixInventoryHint]>,
    ) -> Result<MsixRelocationProbeDto, CommandError>
    where
        R: MsixRuntime + 'static,
        V: VolumeProbe,
        F: MsixVolumeFsProbe,
    {
        let status = self.backend().status();
        let backend_kind = status.backend_kind;
        let mut helper_connected = status.state == HelperConnectionState::Connected;
        let mut helper_same_user_elevated = false;
        let mut extra_warnings = Vec::new();
        let mut helper_probe_override: Option<Result<(), MsixRuntimeError>> = None;

        let backend_ctx = if backend_kind == BackendKind::WindowsService {
            MsixRuntimeBackendContext::WindowsServiceLocalSystem
        } else if helper_connected || req.probe_with_elevation {
            match self.backend().ping(self.user_context()) {
                Ok(pong) => {
                    helper_connected = true;
                    if pong.is_elevated && pong.has_capability(CAP_MSIX_SAME_USER_ELEVATED_V1) {
                        helper_same_user_elevated = true;
                        // Empirically verify WinRT inside the elevated Helper process when not
                        // already overridden by a local test mock.
                        if std::any::TypeId::of::<R>()
                            == std::any::TypeId::of::<WindowsMsixRuntime>()
                        {
                            helper_probe_override = Some(probe_elevated_helper_winrt(self));
                        }
                        MsixRuntimeBackendContext::ElevatedSameUser {
                            user_sid: self.user_context().user_sid.clone(),
                        }
                    } else if pong.is_elevated
                        && (pong.has_capability(CAP_MSIX_CROSS_ACCOUNT_V1)
                            || !pong.has_capability(CAP_MSIX_SAME_USER_ELEVATED_V1))
                    {
                        MsixRuntimeBackendContext::CrossAccountElevated {
                            client_sid: self.user_context().user_sid.clone(),
                            helper_sid: "different-admin-sid".to_string(),
                        }
                    } else {
                        MsixRuntimeBackendContext::NormalUnprivilegedUi
                    }
                }
                Err(err) => {
                    extra_warnings.push(format!("同账号提权助手探测未完成: {}", err.message));
                    MsixRuntimeBackendContext::NormalUnprivilegedUi
                }
            }
        } else if self.is_ui_elevated() {
            helper_same_user_elevated = true;
            MsixRuntimeBackendContext::ElevatedSameUser {
                user_sid: self.user_context().user_sid.clone(),
            }
        } else {
            MsixRuntimeBackendContext::NormalUnprivilegedUi
        };

        let owned_hints;
        let hints: &[MsixInventoryHint] = match inventory_hints_override {
            Some(override_slice) => override_slice,
            None => {
                owned_hints = self.collect_msix_inventory_hints(req.volume.as_deref());
                &owned_hints
            }
        };

        let system_drive = std::env::var("SystemDrive")
            .ok()
            .and_then(|s| normalize_msix_drive_letter(&s))
            .or_else(|| Some("C:".to_string()));

        let mut report = probe_msix_relocation_with(
            runtime,
            vol_probe,
            fs_probe,
            &backend_ctx,
            hints,
            system_drive.as_deref(),
        );

        // If we empirically probed the elevated Helper process and it hit an OS unpackaged-identity
        // error, let that authoritative Helper result override the local UI probe status.
        if let Some(Err(helper_err)) = helper_probe_override {
            let (cap_status, cap_reason, guidance, hr) =
                core_actions::evaluate_msix_capability_status(&backend_ctx, Err(&helper_err));
            report.capability_status = cap_status;
            report.capability_reason = cap_reason;
            report.can_execute_native_move =
                cap_status == MsixCapabilityStatus::ReadyElevatedSameUser;
            report.fallback_guidance = guidance;
            report.hresult_code = hr;
        }

        report.warnings.extend(extra_warnings);

        Ok(MsixRelocationProbeDto {
            capability_status: report.capability_status,
            capability_reason: report.capability_reason,
            can_execute_native_move: report.can_execute_native_move,
            fallback_settings_uri: report.fallback_settings_uri,
            fallback_guidance: report.fallback_guidance,
            backend_kind,
            helper_connected,
            helper_same_user_elevated,
            volumes: report.volumes,
            movable_packages: report.movable_packages,
            filtered_out_count: report.filtered_out_count,
            hresult_code: report.hresult_code,
            warnings: report.warnings,
        })
    }

    /// Generates an immutable, backend-cached `RecipeKind::MsixNativeMove` [`ActionPlan`] under
    /// Gate A (`ReadyElevatedSameUser`) or returns an honest structured Gate B block error
    /// (`msix_blocked_by_unpackaged_identity` / `msix_blocked_cross_account_or_service` /
    /// `msix_requires_same_user_elevation`; Spec 09 §9.2).
    pub fn preview_msix_native_move_plan(
        &self,
        req: &PreviewSoftwarePlanRequest,
    ) -> Result<ActionPlan, CommandError> {
        let runtime = WindowsMsixRuntime;
        let vol_probe = WindowsVolumeProbe;
        let fs_probe = WindowsMsixVolumeFsProbe;
        let rm = WindowsRestartManager;
        let deps = MsixMoveDeps {
            runtime: &runtime,
            vol_probe: &vol_probe,
            fs_probe: &fs_probe,
        };
        self.preview_msix_native_move_plan_with(req, &deps, &rm, None)
    }

    pub(crate) fn preview_msix_native_move_plan_with<R, V, F, L>(
        &self,
        req: &PreviewSoftwarePlanRequest,
        deps: &MsixMoveDeps<'_, R, V, F>,
        lock_inspector: &L,
        inventory_hints_override: Option<&[MsixInventoryHint]>,
    ) -> Result<ActionPlan, CommandError>
    where
        R: MsixRuntime + 'static,
        V: VolumeProbe,
        F: MsixVolumeFsProbe,
        L: LockInspector,
    {
        let runtime = deps.runtime;
        let vol_probe = deps.vol_probe;
        let fs_probe = deps.fs_probe;
        let package_full_name_raw = req
            .options
            .get("package_full_name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CommandError::new(
                    "invalid_request",
                    "缺少 MSIX 包全名 options.package_full_name",
                )
            })?;
        let package_full_name =
            validate_msix_package_full_name(package_full_name_raw).map_err(map_msix_action_err)?;

        let target_volume_raw = req
            .options
            .get("target_volume")
            .and_then(|v| v.as_str())
            .or(req.target_path.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CommandError::new("invalid_request", "缺少目标迁移盘符 options.target_volume")
            })?;
        let target_volume =
            validate_msix_target_volume(target_volume_raw).map_err(map_msix_action_err)?;

        let probe_with_elevation = req
            .options
            .get("probe_with_elevation")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let probe = self.probe_msix_relocation_with(
            &ProbeMsixRelocationRequest {
                volume: if req.volume.trim().is_empty() {
                    None
                } else {
                    Some(req.volume.clone())
                },
                probe_with_elevation,
            },
            runtime,
            vol_probe,
            fs_probe,
            inventory_hints_override,
        )?;

        // Gate A / Gate B enforcement (Spec 09 §9.2): ONLY ReadyElevatedSameUser may create an
        // executable MSIX move plan; all other states fail honestly with exact Gate B guidance.
        match probe.capability_status {
            MsixCapabilityStatus::ReadyElevatedSameUser => {}
            MsixCapabilityStatus::BlockedByUnpackagedIdentity => {
                return Err(CommandError::with_detail(
                    "msix_blocked_by_unpackaged_identity",
                    probe.fallback_guidance,
                    format!(
                        "{} (hresult={:?}, fallback={})",
                        probe.capability_reason,
                        probe.hresult_code.map(|h| format!("0x{:08X}", h as u32)),
                        probe.fallback_settings_uri
                    ),
                ));
            }
            MsixCapabilityStatus::BlockedCrossAccountOrService => {
                return Err(CommandError::with_detail(
                    "msix_blocked_cross_account_or_service",
                    probe.fallback_guidance,
                    probe.capability_reason,
                ));
            }
            MsixCapabilityStatus::RequiresSameUserElevation => {
                return Err(CommandError::with_detail(
                    "msix_requires_same_user_elevation",
                    probe.fallback_guidance,
                    probe.capability_reason,
                ));
            }
        }

        // Locate package strictly inside the filtered movable list.
        let pkg = probe
            .movable_packages
            .iter()
            .find(|p| p.package_full_name.eq_ignore_ascii_case(&package_full_name))
            .ok_or_else(|| {
                CommandError::new(
                    "msix_package_not_movable",
                    format!(
                        "未在可移动第三方 MSIX 列表中找到 '{package_full_name}'（可能为系统/框架/不可移除包或未安装）"
                    ),
                )
            })?;

        let source_volume = pkg
            .current_volume
            .clone()
            .or_else(|| {
                if req.volume.trim().is_empty() {
                    None
                } else {
                    normalize_volume(&req.volume).ok()
                }
            })
            .unwrap_or_else(|| "C:".to_string());

        if source_volume.eq_ignore_ascii_case(&target_volume) {
            return Err(CommandError::new(
                "invalid_request",
                format!(
                    "应用「{}」已经位于目标盘 {}",
                    pkg.display_name, target_volume
                ),
            ));
        }

        // Validate target volume eligibility (must be local fixed NTFS, online, sufficient space).
        let target_vol = probe
            .volumes
            .iter()
            .find(|v| v.volume_letter.eq_ignore_ascii_case(&target_volume))
            .ok_or_else(|| {
                CommandError::new(
                    "unsupported_filesystem",
                    format!(
                        "目标卷 {target_volume} 不是可用的本地固定 NTFS 卷，无法用于 MSIX 应用迁移"
                    ),
                )
            })?;
        if !target_vol.is_ntfs_local_fixed {
            return Err(CommandError::new(
                "unsupported_filesystem",
                format!("目标卷 {target_volume} 不是本地固定 NTFS 卷"),
            ));
        }
        if target_vol.is_offline {
            return Err(CommandError::new(
                "msix_volume_offline",
                format!("目标包卷 {target_volume} 当前处于脱机状态"),
            ));
        }
        if pkg.estimated_bytes > 0 {
            let required = pkg.estimated_bytes.saturating_add(
                pkg.estimated_bytes
                    .saturating_mul(MSIX_MOVE_FREE_SPACE_MARGIN_PERCENT)
                    / 100,
            );
            if let Some(free) = target_vol.free_bytes {
                if free < required {
                    return Err(CommandError::new(
                        "insufficient_space",
                        format!(
                            "目标卷 {} 剩余空间不足（需约 {}，当前可用 {}）",
                            target_volume,
                            format_bytes_rust(required),
                            format_bytes_rust(free)
                        ),
                    ));
                }
            }
        }

        // Pre-move process occupancy check (Spec 09 §9.2): warn/block if target app is running.
        if let Some(ref install_loc) = pkg.install_location {
            let install_path = Path::new(install_loc);
            if install_path.exists() {
                if let Ok(lock_report) =
                    lock_inspector.inspect_path(install_path, &LockCheckOptions::default())
                {
                    if let Err(lock_err) = lock_report.ensure_unlocked() {
                        return Err(map_action_err(lock_err));
                    }
                }
            }
        }

        let canonical_vol = if req.volume.trim().is_empty() {
            source_volume.clone()
        } else {
            normalize_volume(&req.volume)
                .map_err(|err| CommandError::new("invalid_request", err.to_string()))?
        };
        let scan_generation = self.current_scan_generation(&canonical_vol).unwrap_or(0);

        let needs_add_volume = !target_vol.is_registered_package_volume;
        let mut steps = Vec::new();
        let mut payloads: BTreeMap<String, PlannedStepPayload> = BTreeMap::new();
        let mut confirmations = Vec::new();
        let mut move_depends_on = Vec::new();

        if needs_add_volume {
            confirmations.push(PlanConfirmation {
                key: CONFIRM_ADD_MSIX_PACKAGE_VOLUME.to_string(),
                label: format!(
                    "确认将 {} 初始化注册为 Windows MSIX 应用包卷（调用 AddPackageVolumeAsync，将在 {} 下建立受系统管理的 WindowsApps 容器）",
                    target_volume, target_volume
                ),
                required_by_step_ids: vec![STEP_MSIX_ADD_VOLUME.to_string()],
            });
            let mut add_params = BTreeMap::new();
            add_params.insert("target_volume".to_string(), target_volume.clone());
            steps.push(PlanStep {
                step_id: STEP_MSIX_ADD_VOLUME.to_string(),
                label: format!("将 {target_volume} 注册为 Windows MSIX PackageVolume"),
                kind: PlanStepKind::MoveMsixPackage,
                required: true,
                default_enabled: true,
                critical: true,
                depends_on: Vec::new(),
                reversible: true,
                requires_elevation: true,
                confirmation_key: Some(CONFIRM_ADD_MSIX_PACKAGE_VOLUME.to_string()),
                params_preview: add_params,
            });
            payloads.insert(
                STEP_MSIX_ADD_VOLUME.to_string(),
                PlannedStepPayload::MsixAddPackageVolume(MsixAddVolumeStepPayload {
                    target_volume: target_volume.clone(),
                }),
            );
            move_depends_on.push(STEP_MSIX_ADD_VOLUME.to_string());
        }

        confirmations.push(PlanConfirmation {
            key: CONFIRM_MSIX_VOLUME_MOVE.to_string(),
            label: format!(
                "确认调用 Windows PackageManager 将「{}」从 {} 迁移至 {}（请确保目标应用已关闭，迁移后可在治理台账一键迁回）",
                pkg.display_name, source_volume, target_volume
            ),
            required_by_step_ids: vec![STEP_MSIX_MOVE.to_string()],
        });

        let mut move_params = BTreeMap::new();
        move_params.insert(
            "package_full_name".to_string(),
            pkg.package_full_name.clone(),
        );
        move_params.insert("display_name".to_string(), pkg.display_name.clone());
        move_params.insert("source_volume".to_string(), source_volume.clone());
        move_params.insert("target_volume".to_string(), target_volume.clone());
        move_params.insert(
            "add_package_volume_if_missing".to_string(),
            needs_add_volume.to_string(),
        );
        move_params.insert(
            "estimated_bytes".to_string(),
            pkg.estimated_bytes.to_string(),
        );

        steps.push(PlanStep {
            step_id: STEP_MSIX_MOVE.to_string(),
            label: format!(
                "原生移动应用商店包「{}」({} -> {})",
                pkg.display_name, source_volume, target_volume
            ),
            kind: PlanStepKind::MoveMsixPackage,
            required: true,
            default_enabled: true,
            critical: true,
            depends_on: move_depends_on,
            reversible: true,
            requires_elevation: true,
            confirmation_key: Some(CONFIRM_MSIX_VOLUME_MOVE.to_string()),
            params_preview: move_params,
        });
        payloads.insert(
            STEP_MSIX_MOVE.to_string(),
            PlannedStepPayload::MsixNativeMove(MsixNativeMoveStepPayload {
                package_full_name: pkg.package_full_name.clone(),
                package_family_name: pkg.package_family_name.clone(),
                display_name: pkg.display_name.clone(),
                source_volume: source_volume.clone(),
                source_volume_name: pkg.current_volume_name.clone(),
                source_install_location: pkg.install_location.clone(),
                target_volume: target_volume.clone(),
                add_package_volume_if_missing: needs_add_volume,
                estimated_bytes: pkg.estimated_bytes,
            }),
        );

        steps.push(PlanStep {
            step_id: PLAN_SETTLE_STEP_ID.to_string(),
            label: "刷新本盘空间口径并记录 MSIX 迁移台账与审计日志".to_string(),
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

        let mut warnings = probe.warnings;
        warnings.push(format!(
            "跨盘迁移将把应用包从 {} 转移至 {}：可释放 {} 空间，同时 {} 将增加对应占用（并非全机净释放）；WindowsApps 目录仍受硬黑名单保护。",
            source_volume, target_volume, source_volume, target_volume
        ));
        if pkg.estimated_bytes == 0 {
            warnings.push(
                "当前未从扫描树命中该包体精确物理大小，实际释放量以迁移完成后系统卷变化为准。"
                    .to_string(),
            );
        }

        let estimated_reclaim = if pkg.estimated_bytes > 0 {
            Some(EstimatedReclaimRange {
                min_bytes: pkg.estimated_bytes,
                max_bytes: pkg.estimated_bytes,
                confidence: EstimateConfidence::Medium,
                basis: "msix_cross_volume_native_move".to_string(),
            })
        } else {
            None
        };

        let created_at_ms = current_epoch_ms_desktop();
        let target_identity = format!("msix:{}", pkg.package_full_name);

        let mut plan = ActionPlan {
            plan_id: generate_plan_uuid_v4(),
            recipe_kind: RecipeKind::MsixNativeMove,
            volume: canonical_vol,
            scan_generation,
            title: format!(
                "MSIX 原生迁移：{} ({} → {})",
                pkg.display_name, source_volume, target_volume
            ),
            created_at_ms,
            expires_at_ms: created_at_ms.saturating_add(DEFAULT_ACTION_PLAN_TTL_MS),
            requires_elevation: true,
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
            target_identity,
            clean_mode: None,
            quarantine_policy: None,
            payloads,
            state: PlanLifecycleState::Previewed,
        };
        self.cache_action_plan(cached, created_at_ms)?;
        Ok(plan)
    }

    /// Executes `PlannedStepPayload::MsixAddPackageVolume` (records explicit authorization for the
    /// subsequent `MsixNativeMove` step which performs the atomic `AddPackageVolumeAsync` +
    /// `MovePackageToVolumeAsync` inside the same-user elevated Helper).
    pub(crate) fn execute_msix_add_volume_plan_step(
        &self,
        step_id: &str,
        payload: &MsixAddVolumeStepPayload,
    ) -> SafeCacheStepOutcome {
        SafeCacheStepOutcome {
            receipt: StepReceipt {
                step_id: step_id.to_string(),
                status: StepStatus::Succeeded,
                summary: format!(
                    "已确认允许将 {} 注册为 Windows MSIX PackageVolume（将随原生迁移步骤初始化）",
                    payload.target_volume
                ),
                error_code: None,
                detail: None,
            },
            mutated_path: None,
            immediate_reclaim_bytes: 0,
            cross_volume_moved_bytes: 0,
            same_volume_staged_bytes: 0,
            dest_volume: Some(payload.target_volume.clone()),
            delta_unmeasured: false,
            was_cancelled: false,
        }
    }

    /// Executes `PlannedStepPayload::MsixNativeMove` inside `execute_software_plan`, persisting
    /// `relocation_records` (`relocation_kind = 'msix_move'`) and reporting honest cross-volume
    /// transfer metrics (Spec 09 §9.2).
    pub(crate) fn execute_msix_native_move_plan_step<F>(
        &self,
        step_id: &str,
        payload: &MsixNativeMoveStepPayload,
        cancel: &CancelToken,
        on_progress: &mut F,
    ) -> SafeCacheStepOutcome
    where
        F: FnMut(ActionProgress),
    {
        let runner = ProductionMsixPlanRunner { state: self };
        let rm = WindowsRestartManager;
        self.execute_msix_native_move_plan_step_with(
            step_id,
            payload,
            &runner,
            &rm,
            cancel,
            on_progress,
        )
    }

    pub(crate) fn execute_msix_native_move_plan_step_with<R, L, F>(
        &self,
        step_id: &str,
        payload: &MsixNativeMoveStepPayload,
        runner: &R,
        lock_inspector: &L,
        cancel: &CancelToken,
        on_progress: &mut F,
    ) -> SafeCacheStepOutcome
    where
        R: MsixPlanRunner,
        L: LockInspector,
        F: FnMut(ActionProgress),
    {
        let fail = |code: &str, summary: String, detail: Option<String>, cancelled: bool| {
            SafeCacheStepOutcome {
                receipt: StepReceipt {
                    step_id: step_id.to_string(),
                    status: if cancelled {
                        StepStatus::Cancelled
                    } else {
                        StepStatus::Failed
                    },
                    summary,
                    error_code: Some(code.to_string()),
                    detail,
                },
                mutated_path: None,
                immediate_reclaim_bytes: 0,
                cross_volume_moved_bytes: 0,
                same_volume_staged_bytes: 0,
                dest_volume: Some(payload.target_volume.clone()),
                delta_unmeasured: false,
                was_cancelled: cancelled,
            }
        };

        if cancel.is_cancelled() {
            return fail(
                "operation_cancelled",
                "MSIX 迁移在启动前已取消".to_string(),
                None,
                true,
            );
        }

        // Re-check process locks on install location before invoking MovePackageToVolumeAsync.
        if let Some(ref install_loc) = payload.source_install_location {
            let install_path = Path::new(install_loc);
            if install_path.exists() {
                if let Ok(lock_report) =
                    lock_inspector.inspect_path(install_path, &LockCheckOptions::default())
                {
                    if let Err(lock_err) = lock_report.ensure_unlocked() {
                        return fail(
                            lock_err.code(),
                            format!(
                                "目标应用正在运行，请先关闭后再迁移：{}",
                                payload.display_name
                            ),
                            Some(lock_err.to_string()),
                            false,
                        );
                    }
                }
            }
        }

        // Persist `status = 'running'` intent into `relocation_records` BEFORE invoking OS API.
        let mut store = match RelocationLedgerStore::open_in_data_dir(self.data_dir()) {
            Ok(s) => s,
            Err(err) => {
                return fail(
                    err.code(),
                    "无法打开迁移台账 relocation_records".to_string(),
                    Some(err.to_string()),
                    false,
                );
            }
        };
        let active_ids = self.active_relocation_record_ids_snapshot();
        let _ = store.mark_stale_running_as_interrupted(&active_ids, None);

        let record_id = generate_relocation_record_id();
        let before_state = MsixBeforeState {
            package_full_name: payload.package_full_name.clone(),
            package_family_name: payload.package_family_name.clone(),
            display_name: payload.display_name.clone(),
            source_volume: payload.source_volume.clone(),
            source_volume_name: payload.source_volume_name.clone(),
            source_install_location: payload.source_install_location.clone(),
            estimated_bytes: payload.estimated_bytes,
        };
        let before_state_json =
            serde_json::to_string(&before_state).unwrap_or_else(|_| "{}".to_string());
        let source_display = payload.source_install_location.clone().unwrap_or_else(|| {
            format!(
                r"{}\WindowsApps\{}",
                payload.source_volume, payload.package_full_name
            )
        });
        let target_display = format!(
            r"{}\WindowsApps\{}",
            payload.target_volume, payload.package_full_name
        );

        if let Err(err) = store.begin_record(&NewRelocationRecord {
            record_id: record_id.clone(),
            relocation_kind: RelocationKind::MsixMove,
            adapter_id: format!("msix:{}", payload.package_family_name),
            display_name: payload.display_name.clone(),
            source_path: source_display.clone(),
            target_path: target_display,
            reversible: true,
            before_state_json,
            config_backup_path: None,
            note: Some(format!(
                "MSIX native move {} -> {}",
                payload.source_volume, payload.target_volume
            )),
            created_at_ms: None,
        }) {
            return fail(
                err.code(),
                "写入 MSIX 迁移台账意图失败".to_string(),
                Some(err.to_string()),
                false,
            );
        }
        let _active_guard = self.register_active_relocation_record(record_id.clone());

        let move_req = MsixMoveRequest {
            package_full_name: payload.package_full_name.clone(),
            target_volume: payload.target_volume.clone(),
            add_package_volume_if_missing: payload.add_package_volume_if_missing,
            probe_only: false,
        };

        match runner.move_package(&move_req, cancel, on_progress) {
            Ok(outcome) => {
                let moved_at_ms = current_epoch_ms_desktop();
                let after_state = MsixAfterState {
                    target_volume: outcome.target_volume.clone(),
                    target_volume_name: outcome.target_volume_name.clone(),
                    added_package_volume: outcome.added_package_volume,
                    final_install_location: outcome.final_install_location.clone(),
                    moved_at_ms,
                };
                let after_state_json =
                    serde_json::to_string(&after_state).unwrap_or_else(|_| "{}".to_string());
                let note = format!(
                    "已原生迁移至 {}（{}）",
                    outcome.target_volume,
                    if outcome.added_package_volume {
                        "已新注册 PackageVolume"
                    } else {
                        "复用已有 PackageVolume"
                    }
                );
                let _ = store.finish_record(
                    &record_id,
                    &RelocationCompletion {
                        status: RelocationStatus::Active,
                        moved_bytes: payload.estimated_bytes,
                        file_count: 1,
                        after_state_json: Some(after_state_json),
                        config_backup_path: None,
                        note: Some(note.clone()),
                        reclaimed_audit_bytes: payload.estimated_bytes,
                        updated_at_ms: Some(moved_at_ms),
                    },
                );

                SafeCacheStepOutcome {
                    receipt: StepReceipt {
                        step_id: step_id.to_string(),
                        status: StepStatus::Succeeded,
                        summary: format!(
                            "已将「{}」原生迁移至 {}（跨盘转移，可在治理台账一键迁回 {}）",
                            payload.display_name, outcome.target_volume, payload.source_volume
                        ),
                        error_code: None,
                        detail: Some(format!("record_id={record_id}; {note}")),
                    },
                    mutated_path: payload.source_install_location.clone(),
                    immediate_reclaim_bytes: payload.estimated_bytes,
                    cross_volume_moved_bytes: payload.estimated_bytes,
                    same_volume_staged_bytes: 0,
                    dest_volume: Some(outcome.target_volume),
                    delta_unmeasured: payload.estimated_bytes == 0,
                    was_cancelled: false,
                }
            }
            Err(err) => {
                let was_cancelled = err.code == "operation_cancelled";
                if was_cancelled {
                    let _ = store.mark_interrupted(&record_id, &err.message, None);
                } else {
                    let _ = store.finish_record(
                        &record_id,
                        &RelocationCompletion {
                            status: RelocationStatus::Failed,
                            moved_bytes: 0,
                            file_count: 0,
                            after_state_json: None,
                            config_backup_path: None,
                            note: Some(format!("[{}] {}", err.code, err.message)),
                            reclaimed_audit_bytes: 0,
                            updated_at_ms: None,
                        },
                    );
                }
                fail(&err.code, err.message, err.detail, was_cancelled)
            }
        }
    }

    /// Executes one-click rollback for a persisted `RelocationKind::MsixMove` record in
    /// `relocation_records`, moving the package back to `before_state.source_volume` (typically
    /// the system volume) and marking the row `rolled_back` with atomic `RelocationRollback` audit
    /// (Spec 09 §9.2 & §10.1).
    pub(crate) fn rollback_msix_relocation_record<F>(
        &self,
        store: &mut RelocationLedgerStore,
        existing: &RelocationRecord,
        resolved_task_id: &str,
        cancel: &CancelToken,
        on_progress: &mut F,
    ) -> Result<RollbackRelocationReportDto, CommandError>
    where
        F: FnMut(OperationProgressEventDto),
    {
        let runner = ProductionMsixPlanRunner { state: self };
        self.rollback_msix_relocation_record_with(
            store,
            existing,
            &runner,
            resolved_task_id,
            cancel,
            on_progress,
        )
    }

    pub(crate) fn rollback_msix_relocation_record_with<R, F>(
        &self,
        store: &mut RelocationLedgerStore,
        existing: &RelocationRecord,
        runner: &R,
        resolved_task_id: &str,
        cancel: &CancelToken,
        on_progress: &mut F,
    ) -> Result<RollbackRelocationReportDto, CommandError>
    where
        R: MsixPlanRunner,
        F: FnMut(OperationProgressEventDto),
    {
        if !existing.can_rollback() {
            return Err(CommandError::new(
                "invalid_relocation_state",
                format!(
                    "迁移记录 '{}' 当前状态为 '{}'，不可执行迁回",
                    existing.record_id,
                    existing.status.as_str()
                ),
            ));
        }

        let before: MsixBeforeState =
            serde_json::from_str(&existing.before_state_json).map_err(|err| {
                CommandError::with_detail(
                    "corrupted_data",
                    "无法解析 MSIX 迁移前状态快照 before_state_json",
                    err.to_string(),
                )
            })?;
        let target_back_vol =
            validate_msix_target_volume(&before.source_volume).map_err(map_msix_action_err)?;
        let full_name = validate_msix_package_full_name(&before.package_full_name)
            .map_err(map_msix_action_err)?;

        let _active_guard = self.register_active_relocation_record(existing.record_id.clone());
        let started = std::time::Instant::now();

        let move_back_req = MsixMoveRequest {
            package_full_name: full_name,
            target_volume: target_back_vol.clone(),
            // Original volume (typically C: system volume) is already a registered PackageVolume.
            add_package_volume_if_missing: false,
            probe_only: false,
        };

        let outcome = runner.move_package(&move_back_req, cancel, &mut |p| {
            on_progress(OperationProgressEventDto {
                task_id: resolved_task_id.to_string(),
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
        })?;

        let rollback_note = format!(
            "已通过 PackageManager 原生迁回至原卷 {}（{}）",
            outcome.target_volume,
            outcome
                .final_install_location
                .as_deref()
                .unwrap_or(&existing.source_path)
        );
        let (record, _audit) = store
            .mark_rolled_back(&existing.record_id, Some(&rollback_note), None)
            .map_err(map_action_err)?;

        Ok(RollbackRelocationReportDto {
            record_id: existing.record_id.clone(),
            relocation_kind: RelocationKind::MsixMove,
            previous_path: outcome
                .final_install_location
                .unwrap_or_else(|| existing.source_path.clone()),
            restored_from_path: existing.target_path.clone(),
            moved_data_back: true,
            restored_files: 1,
            restored_bytes: existing.moved_bytes,
            skipped_conflict_files: Vec::new(),
            remaining_at_redirected_files: Vec::new(),
            shell_notified: false,
            restored_config_files: Vec::new(),
            removed_created_config_files: Vec::new(),
            restored_env_vars: Vec::new(),
            deleted_env_vars: Vec::new(),
            broadcast_delivered: None,
            warnings: Vec::new(),
            record,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use core_actions::{
        AuditActionType, AuditLogFilter, AuditLogStore, MockLockInspector, MockMsixRuntime,
        MockMsixVolumeFsProbe, MockVolumeProbe, MsixPackageVolumeInfo, MsixRawPackageInfo,
        MsixRuntimeError, MsixSignatureKind, VolumeCandidate, HRESULT_APPMODEL_ERROR_NO_PACKAGE,
        HRESULT_E_ACCESSDENIED,
    };
    use core_protocol::{
        BackendKind, DataDirMode, DataDirResolution, HelperConnectionState, HelperStatus,
        InstalledSoftwareInventoryPayload, IpcError, IpcErrorCode, PongInfo, PrivilegedBackend,
        ScanVolumeIpcOutput, ScanVolumeIpcRequest, UserContext, CAP_MSIX_CROSS_ACCOUNT_V1,
        CAP_MSIX_SAME_USER_ELEVATED_V1,
    };
    use core_rules::EnvContext;

    use super::*;
    use crate::actions::ExecuteSoftwarePlanRequest;

    struct ConfigurableBackend {
        backend_kind: BackendKind,
        connected: bool,
        pong: PongInfo,
    }

    impl PrivilegedBackend for ConfigurableBackend {
        fn backend_kind(&self) -> BackendKind {
            self.backend_kind
        }
        fn status(&self) -> HelperStatus {
            HelperStatus {
                backend_kind: self.backend_kind,
                state: if self.connected {
                    HelperConnectionState::Connected
                } else {
                    HelperConnectionState::Stopped
                },
                helper_pid: self.connected.then_some(4242),
                is_elevated: self.connected && self.pong.is_elevated,
                pipe_name: None,
                uptime_ms: Some(1000),
                idle_timeout_ms: 300_000,
                remaining_idle_ms: Some(299_000),
                last_error: None,
            }
        }
        fn ping(&self, _user_ctx: &UserContext) -> Result<PongInfo, IpcError> {
            Ok(self.pong.clone())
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

    fn make_test_state(
        backend: Arc<dyn PrivilegedBackend>,
        is_ui_elevated: bool,
    ) -> (DesktopState, PathBuf) {
        let tmp = std::env::temp_dir().join(format!(
            "diskpulse-e55b-test-{}-{}",
            std::process::id(),
            current_epoch_ms_desktop()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let data_dir = DataDirResolution {
            root: tmp.clone(),
            mode: DataDirMode::Portable,
            portable_candidate: tmp.clone(),
            fallback_reason: None,
        };
        let rules_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("rules");
        let user_ctx = UserContext {
            user_sid: "S-1-5-21-1001-1002-1003-1001".to_string(),
            user_profile: r"C:\Users\Tester".to_string(),
            local_app_data: r"C:\Users\Tester\AppData\Local".to_string(),
            username: Some("Tester".to_string()),
            user_env_overrides: BTreeMap::new(),
        };
        let env = EnvContext::from_user_context(
            &user_ctx.user_profile,
            Some(&user_ctx.local_app_data),
            &user_ctx.user_env_overrides,
        );
        let state = DesktopState::initialize_with(
            "1.6.0-test".to_string(),
            data_dir,
            &rules_dir,
            env,
            user_ctx,
            is_ui_elevated,
            backend,
        )
        .expect("DesktopState::initialize_with should succeed");
        (state, tmp)
    }

    fn sample_msix_fixture() -> (MockMsixRuntime, MockVolumeProbe, MockMsixVolumeFsProbe) {
        let vols = vec![MsixPackageVolumeInfo {
            name: r"\\?\Volume{sys-c}".to_string(),
            mount_point: r"C:\".to_string(),
            volume_letter: "C:".to_string(),
            package_store_path: r"C:\Program Files\WindowsApps".to_string(),
            is_system_volume: true,
            is_offline: false,
            supports_hard_links: true,
            is_registered_package_volume: true,
            is_ntfs_local_fixed: true,
            total_bytes: None,
            free_bytes: Some(50 * 1024 * 1024 * 1024),
        }];
        let pkgs = vec![
            MsixRawPackageInfo {
                package_full_name: "StudioAlpha.SpaceGame_2.1.0.0_x64__abc123def456".to_string(),
                package_name: "StudioAlpha.SpaceGame".to_string(),
                package_family_name: "StudioAlpha.SpaceGame_abc123def456".to_string(),
                display_name: "Space Game".to_string(),
                publisher_display_name: Some("Studio Alpha".to_string()),
                install_location: Some(
                    r"C:\Program Files\WindowsApps\StudioAlpha.SpaceGame_2.1.0.0_x64__abc123def456"
                        .to_string(),
                ),
                volume_letter: Some("C:".to_string()),
                volume_name: Some(r"\\?\Volume{sys-c}".to_string()),
                signature_kind: MsixSignatureKind::Store,
                is_framework: false,
                is_resource_package: false,
                is_optional: false,
                is_non_removable: false,
                is_inbox_store: false,
                is_stub: false,
                estimated_bytes: 3 * 1024 * 1024 * 1024,
            },
            MsixRawPackageInfo {
                package_full_name: "Microsoft.WindowsStore_22405.1401.0.0_x64__8wekyb3d8bbwe"
                    .to_string(),
                package_name: "Microsoft.WindowsStore".to_string(),
                package_family_name: "Microsoft.WindowsStore_8wekyb3d8bbwe".to_string(),
                display_name: "Microsoft Store".to_string(),
                publisher_display_name: None,
                install_location: None,
                volume_letter: Some("C:".to_string()),
                volume_name: None,
                signature_kind: MsixSignatureKind::Store,
                is_framework: false,
                is_resource_package: false,
                is_optional: false,
                is_non_removable: false,
                is_inbox_store: true,
                is_stub: false,
                estimated_bytes: 200_000_000,
            },
        ];
        let rt = MockMsixRuntime::new(vols, pkgs).with_progress_steps(vec![25, 80, 100]);
        let vp = MockVolumeProbe::new(vec![
            VolumeCandidate::fixed("C:", 50 * 1024 * 1024 * 1024),
            VolumeCandidate::fixed("D:", 250 * 1024 * 1024 * 1024),
        ]);
        let fsp = MockMsixVolumeFsProbe::with_ntfs_drives(["C:", "D:"]);
        (rt, vp, fsp)
    }

    #[test]
    fn probe_msix_relocation_covers_same_user_cross_account_service_and_unpackaged_downgrade() {
        let (rt, vp, fsp) = sample_msix_fixture();

        // 1. LocalSystem WindowsService -> BlockedCrossAccountOrService
        let svc_backend = Arc::new(ConfigurableBackend {
            backend_kind: BackendKind::WindowsService,
            connected: true,
            pong: PongInfo {
                helper_pid: 1,
                helper_version: "1.6.0".to_string(),
                is_elevated: true,
                uptime_ms: 100,
                idle_timeout_ms: 0,
                remaining_idle_ms: 0,
                capabilities: Vec::new(),
            },
        });
        let (state_svc, tmp_svc) = make_test_state(svc_backend, false);
        let svc_probe = state_svc
            .probe_msix_relocation_with(
                &ProbeMsixRelocationRequest::default(),
                &rt,
                &vp,
                &fsp,
                Some(&[]),
            )
            .unwrap();
        assert_eq!(
            svc_probe.capability_status,
            MsixCapabilityStatus::BlockedCrossAccountOrService
        );
        assert!(!svc_probe.can_execute_native_move);
        assert_eq!(svc_probe.fallback_settings_uri, MSIX_FALLBACK_SETTINGS_URI);
        assert_eq!(svc_probe.movable_packages.len(), 1);
        let _ = std::fs::remove_dir_all(&tmp_svc);

        // 2. Cross-account elevated Helper -> BlockedCrossAccountOrService
        let cross_backend = Arc::new(ConfigurableBackend {
            backend_kind: BackendKind::OnDemandHelper,
            connected: true,
            pong: PongInfo {
                helper_pid: 2,
                helper_version: "1.6.0".to_string(),
                is_elevated: true,
                uptime_ms: 100,
                idle_timeout_ms: 300_000,
                remaining_idle_ms: 299_000,
                capabilities: vec![CAP_MSIX_CROSS_ACCOUNT_V1.to_string()],
            },
        });
        let (state_cross, tmp_cross) = make_test_state(cross_backend, false);
        let cross_probe = state_cross
            .probe_msix_relocation_with(
                &ProbeMsixRelocationRequest::default(),
                &rt,
                &vp,
                &fsp,
                Some(&[]),
            )
            .unwrap();
        assert_eq!(
            cross_probe.capability_status,
            MsixCapabilityStatus::BlockedCrossAccountOrService
        );
        assert!(!cross_probe.helper_same_user_elevated);
        let _ = std::fs::remove_dir_all(&tmp_cross);

        // 3. Same-user elevated Helper with OS E_ACCESSDENIED -> Gate B BlockedByUnpackagedIdentity
        let same_user_backend = Arc::new(ConfigurableBackend {
            backend_kind: BackendKind::OnDemandHelper,
            connected: true,
            pong: PongInfo {
                helper_pid: 3,
                helper_version: "1.6.0".to_string(),
                is_elevated: true,
                uptime_ms: 100,
                idle_timeout_ms: 300_000,
                remaining_idle_ms: 299_000,
                capabilities: vec![CAP_MSIX_SAME_USER_ELEVATED_V1.to_string()],
            },
        });
        let (state_same, tmp_same) = make_test_state(same_user_backend, false);
        let blocked_rt = MockMsixRuntime::new(
            rt.enumerate_package_volumes().unwrap(),
            rt.enumerate_user_packages().unwrap(),
        )
        .with_probe_error(MsixRuntimeError::new(
            "probe_move_capability",
            Some(HRESULT_E_ACCESSDENIED),
            "Access is denied.",
        ));
        let gate_b = state_same
            .probe_msix_relocation_with(
                &ProbeMsixRelocationRequest::default(),
                &blocked_rt,
                &vp,
                &fsp,
                Some(&[]),
            )
            .unwrap();
        assert_eq!(
            gate_b.capability_status,
            MsixCapabilityStatus::BlockedByUnpackagedIdentity
        );
        assert!(!gate_b.can_execute_native_move);
        assert_eq!(gate_b.hresult_code, Some(HRESULT_E_ACCESSDENIED));
        assert_eq!(gate_b.movable_packages.len(), 1);
        assert!(gate_b
            .fallback_guidance
            .contains("ms-settings:appsfeatures"));
        let _ = std::fs::remove_dir_all(&tmp_same);
    }

    #[test]
    fn gate_a_msix_plan_requires_confirmations_persists_ledger_and_rolls_back_to_source_volume() {
        let (rt, vp, fsp) = sample_msix_fixture();
        let same_user_backend = Arc::new(ConfigurableBackend {
            backend_kind: BackendKind::OnDemandHelper,
            connected: true,
            pong: PongInfo {
                helper_pid: 9,
                helper_version: "1.6.0".to_string(),
                is_elevated: true,
                uptime_ms: 100,
                idle_timeout_ms: 300_000,
                remaining_idle_ms: 299_000,
                capabilities: vec![CAP_MSIX_SAME_USER_ELEVATED_V1.to_string()],
            },
        });
        let (state, tmp) = make_test_state(same_user_backend, false);
        let locks = MockLockInspector::unlocked();

        let mut opts = BTreeMap::new();
        opts.insert(
            "package_full_name".to_string(),
            serde_json::json!("StudioAlpha.SpaceGame_2.1.0.0_x64__abc123def456"),
        );
        opts.insert("target_volume".to_string(), serde_json::json!("D:"));

        let deps = MsixMoveDeps {
            runtime: &rt,
            vol_probe: &vp,
            fs_probe: &fsp,
        };
        let plan = state
            .preview_msix_native_move_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::MsixNativeMove,
                    volume: "C:".to_string(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: None,
                    options: opts,
                },
                &deps,
                &locks,
                Some(&[]),
            )
            .expect("Gate A MSIX plan preview should succeed");

        assert_eq!(plan.recipe_kind, RecipeKind::MsixNativeMove);
        assert!(plan.requires_elevation);
        assert_eq!(plan.reversibility, PlanReversibility::Reversible);
        // Unregistered D: MUST require BOTH confirm_add_msix_package_volume and confirm_msix_volume_move.
        let confirm_keys: Vec<&str> = plan.confirmations.iter().map(|c| c.key.as_str()).collect();
        assert_eq!(
            confirm_keys,
            vec![CONFIRM_ADD_MSIX_PACKAGE_VOLUME, CONFIRM_MSIX_VOLUME_MOVE]
        );

        // Execute plan step with mock runner (verifies confirmation closure & ledger persistence).
        let runner = LocalMockMsixPlanRunner {
            runtime: &rt,
            vol_probe: &vp,
            fs_probe: &fsp,
            backend_ctx: MsixRuntimeBackendContext::ElevatedSameUser {
                user_sid: state.user_context().user_sid.clone(),
            },
            inventory_hints: Vec::new(),
        };

        // Missing confirm_add_msix_package_volume MUST fail closure check!
        let missing_confirm_err = state
            .execute_software_plan(&ExecuteSoftwarePlanRequest {
                plan_id: plan.plan_id.clone(),
                selected_optional_step_ids: Vec::new(),
                accepted_confirmation_keys: vec![CONFIRM_MSIX_VOLUME_MOVE.to_string()],
                task_id: None,
            })
            .unwrap_err();
        assert_eq!(missing_confirm_err.code, "confirmation_required");

        // Execute MSIX move step directly against the mock runner & verify relocation_records + rollback.
        let payload = MsixNativeMoveStepPayload {
            package_full_name: "StudioAlpha.SpaceGame_2.1.0.0_x64__abc123def456".to_string(),
            package_family_name: "StudioAlpha.SpaceGame_abc123def456".to_string(),
            display_name: "Space Game".to_string(),
            source_volume: "C:".to_string(),
            source_volume_name: Some(r"\\?\Volume{sys-c}".to_string()),
            source_install_location: Some(
                r"C:\Program Files\WindowsApps\StudioAlpha.SpaceGame_2.1.0.0_x64__abc123def456"
                    .to_string(),
            ),
            target_volume: "D:".to_string(),
            add_package_volume_if_missing: true,
            estimated_bytes: 3 * 1024 * 1024 * 1024,
        };
        let cancel = CancelToken::new();
        let mut progress_count = 0usize;
        let outcome = state.execute_msix_native_move_plan_step_with(
            STEP_MSIX_MOVE,
            &payload,
            &runner,
            &locks,
            &cancel,
            &mut |_| progress_count += 1,
        );
        assert_eq!(outcome.receipt.status, StepStatus::Succeeded);
        assert_eq!(outcome.cross_volume_moved_bytes, 3 * 1024 * 1024 * 1024);
        assert_eq!(outcome.dest_volume.as_deref(), Some("D:"));
        assert!(progress_count >= 3);

        // Verify relocation_records row persisted as Active (`msix_move`).
        let mut store = RelocationLedgerStore::open_in_data_dir(state.data_dir()).unwrap();
        let records = store.list_records(&Default::default()).unwrap();
        assert_eq!(records.len(), 1);
        let rec = &records[0];
        assert_eq!(rec.relocation_kind, RelocationKind::MsixMove);
        assert_eq!(rec.status, RelocationStatus::Active);
        assert!(rec.can_rollback());

        // One-click rollback moves package back to C: and writes RelocationRollback audit log.
        let rb = state
            .rollback_msix_relocation_record_with(
                &mut store,
                rec,
                &runner,
                "task-rb-msix",
                &cancel,
                &mut |_| {},
            )
            .expect("MSIX rollback to source volume C: should succeed");
        assert_eq!(rb.relocation_kind, RelocationKind::MsixMove);
        assert_eq!(rb.record.status, RelocationStatus::RolledBack);
        assert!(rb.moved_data_back);

        let moves = rt.move_calls.lock().unwrap().clone();
        assert_eq!(moves.len(), 2);
        assert_eq!(
            moves[1].0,
            "StudioAlpha.SpaceGame_2.1.0.0_x64__abc123def456"
        );

        let audit = AuditLogStore::open_in_data_dir(state.data_dir()).unwrap();
        let rb_audits = audit
            .list(&AuditLogFilter {
                action_type: Some(AuditActionType::RelocationRollback),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(rb_audits.len(), 1);

        // Runtime APPMODEL_ERROR_NO_PACKAGE during move marks ledger Failed & surfaces Gate B code.
        let gate_b_rt = MockMsixRuntime::new(
            rt.enumerate_package_volumes().unwrap(),
            rt.enumerate_user_packages().unwrap(),
        )
        .with_move_error(MsixRuntimeError::new(
            "move_package_to_volume",
            Some(HRESULT_APPMODEL_ERROR_NO_PACKAGE),
            "The process has no package identity.",
        ));
        let gate_b_runner = LocalMockMsixPlanRunner {
            runtime: &gate_b_rt,
            vol_probe: &vp,
            fs_probe: &fsp,
            backend_ctx: MsixRuntimeBackendContext::ElevatedSameUser {
                user_sid: state.user_context().user_sid.clone(),
            },
            inventory_hints: Vec::new(),
        };
        let failed = state.execute_msix_native_move_plan_step_with(
            STEP_MSIX_MOVE,
            &payload,
            &gate_b_runner,
            &locks,
            &cancel,
            &mut |_| {},
        );
        assert_eq!(failed.receipt.status, StepStatus::Failed);
        assert_eq!(
            failed.receipt.error_code.as_deref(),
            Some("msix_blocked_by_unpackaged_identity")
        );
        assert!(failed.receipt.summary.contains("ms-settings:appsfeatures"));

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
