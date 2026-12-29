use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use core_protocol::CancelToken;
use serde::{Deserialize, Serialize};

use crate::audit::{AuditActionType, AuditLogStore, NewAuditLog};
use crate::docker_wsl::is_wsl_no_running_or_installed_message;
use crate::error::ActionError;
use crate::guardrails::{
    canonicalize_action_path, is_metadata_reparse_point, is_reparse_entry_allowed, PathGuard,
    ProtectedCategory, ReparseOperation,
};
use crate::msix::{
    validate_msix_package_full_name, validate_msix_target_volume, MsixMoveOutcome, MsixMoveRequest,
    MSIX_ELEVATION_REQUIRED_GUIDANCE,
};
use crate::quarantine::{normalize_display_path, physical_file_size, remove_path_cleanly};
use crate::restart_manager::{
    LockCheckOptions, LockInspector, LockingAppType, LockingProcess, WindowsRestartManager,
};
use crate::wof::WofAlgorithm;
use crate::wof_exec::{
    execute_wof_batch_with, resolve_system32_compact_exe, validate_wof_batch_request,
    WindowsWofBatchBackend, WofBatchBackend, WofBatchExecutionReport, WofCompactBatchRequest,
    WofCompactMode, WofTargetEntry,
};
use crate::ActionProgress;

/// Minimum allowed VSS shadow storage percentage (`1%`).
pub const MIN_VSS_PERCENT: u8 = 1;
/// Maximum allowed VSS shadow storage percentage (`100%`).
pub const MAX_VSS_PERCENT: u8 = 100;
/// Minimum allowed VSS shadow storage size in MiB (Windows VSS hard minimum: `320 MB`).
pub const MIN_VSS_MEGABYTES: u64 = 320;
/// Maximum allowed VSS shadow storage size in MiB (`1 TiB` = `1_048_576 MB`).
pub const MAX_VSS_MEGABYTES: u64 = 1_048_576;
/// Maximum number of `oemN.inf` driver packages allowed in a single `pnputil` batch.
pub const MAX_PNPUTIL_BATCH_SIZE: usize = 64;
/// Maximum allowed length for a WSL distribution name.
pub const MAX_WSL_DISTRO_NAME_LEN: usize = 64;
/// Minimum allowed `until_hours` filter for `docker builder prune` (`1` hour).
pub const MIN_DOCKER_BUILDER_PRUNE_UNTIL_HOURS: u32 = 1;
/// Maximum allowed `until_hours` filter for `docker builder prune` (`87,600` hours = 10 years).
pub const MAX_DOCKER_BUILDER_PRUNE_UNTIL_HOURS: u32 = 87_600;
/// Minimum allowed `keep_storage_mb` cap for `docker builder prune` (`128 MB`).
pub const MIN_DOCKER_BUILDER_PRUNE_KEEP_STORAGE_MB: u64 = 128;
/// Maximum allowed `keep_storage_mb` cap for `docker builder prune` (`10,485,760 MB` = 10 TiB).
pub const MAX_DOCKER_BUILDER_PRUNE_KEEP_STORAGE_MB: u64 = 10_485_760;
/// Maximum captured stdout or stderr bytes per subprocess invocation (`4 MiB`), preventing OOM
/// from runaway/chatty child processes while preserving diagnostic tail/head safely.
pub const MAX_COMMAND_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum polling window for independent `.vhdx` lock verification (`10s`, Spec 08 §5.4).
pub const DEFAULT_VHDX_LOCK_POLL_TIMEOUT: Duration = Duration::from_secs(10);
/// Default polling interval between `.vhdx` lock verification attempts (`1s`, Spec 08 §5.4).
pub const DEFAULT_VHDX_LOCK_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Authoritative whitelist of `template_id` values supported by [`CommandTemplate`].
///
/// Covers every built-in `rules/*.yaml` template ID plus `cargo_cache_clean` per Spec 02 §1.4.
pub const KNOWN_COMMAND_TEMPLATE_IDS: &[&str] = &[
    // Package managers & developer build caches
    "uv_cache_prune",
    "pip_cache_purge",
    "conda_clean_all",
    "npm_cache_clean",
    "pnpm_store_prune",
    "yarn_cache_clean",
    "cargo_cache_clean",
    "nuget_locals_clear",
    "go_clean_modcache",
    // Virtual disks & container runtimes
    "compact_vhdx",
    "wsl_manage_move",
    "docker_builder_prune",
    "docker_image_prune_dangling",
    // Native Windows system maintenance APIs / tools
    "dism_start_component_cleanup",
    "powercfg_hibernate_off",
    "vssadmin_resize_shadowstorage",
    "pnputil_delete_old_drivers",
    "windows_update_cache_clean",
    "windows_delivery_optimization_clean",
    "windows_search_rebuild",
    "empty_recycle_bin",
    // WOF in-place transparent compression (dual privilege-separated templates, E4.4c)
    "wof_compact_user",
    "wof_compact_privileged",
    // MSIX native volume relocation (same-user elevated Helper dual-gate pilot, E5.5b)
    "msix_move_package",
];

static DISKPART_SCRIPT_SEQ: AtomicU64 = AtomicU64::new(0);

/// Bounded VSS maximum shadow storage quota for `vssadmin resize shadowstorage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "unit", content = "value", rename_all = "snake_case")]
pub enum VssMaxSize {
    /// Percentage of the storage volume (`1..=100`).
    Percent(u8),
    /// Fixed quota in megabytes (`320..=1_048_576`, honoring Windows VSS's 320 MB floor).
    Megabytes(u64),
}

impl VssMaxSize {
    /// Validates bounds and renders the exact `vssadmin` `/MaxSize=<arg>` token.
    pub fn validate_and_format(&self) -> Result<String, ActionError> {
        match *self {
            Self::Percent(pct) => {
                if !(MIN_VSS_PERCENT..=MAX_VSS_PERCENT).contains(&pct) {
                    return Err(ActionError::InvalidCommandParameter {
                        template_id: "vssadmin_resize_shadowstorage",
                        parameter: "max_size_percent",
                        reason: format!(
                            "percentage must be within {MIN_VSS_PERCENT}..={MAX_VSS_PERCENT}, got {pct}"
                        ),
                    });
                }
                Ok(format!("{pct}%"))
            }
            Self::Megabytes(mb) => {
                if !(MIN_VSS_MEGABYTES..=MAX_VSS_MEGABYTES).contains(&mb) {
                    return Err(ActionError::InvalidCommandParameter {
                        template_id: "vssadmin_resize_shadowstorage",
                        parameter: "max_size_mb",
                        reason: format!(
                            "size must be within {MIN_VSS_MEGABYTES}..={MAX_VSS_MEGABYTES} MB, got {mb}"
                        ),
                    });
                }
                Ok(format!("{mb}MB"))
            }
        }
    }
}

/// Strongly-typed whitelist of all authorized command & native maintenance actions (`Spec 02 §1.4`).
///
/// Every variant validates structured parameters before execution and invokes native Win32 APIs or
/// direct executables (`Command::new(exe).args([...])`) — **never** `cmd.exe /C` or PowerShell
/// string interpolation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "template_id", rename_all = "snake_case")]
pub enum CommandTemplate {
    /// `uv cache prune`
    UvCachePrune,
    /// `pip cache purge`
    PipCachePurge,
    /// `conda clean --all --yes`
    CondaCleanAll,
    /// `npm cache clean --force`
    NpmCacheClean,
    /// `pnpm store prune`
    PnpmStorePrune,
    /// `yarn cache clean`
    YarnCacheClean,
    /// `cargo cache --autoclean`
    CargoCacheClean,
    /// `dotnet nuget locals all --clear`
    NugetLocalsClear,
    /// `go clean -modcache -cache`
    GoCleanModcache,
    /// `docker builder prune --force [--all] [--filter until=<N>h] [--keep-storage <N>MB]`
    ///
    /// All fields default to empty/`false` and are skipped when at their default values so legacy
    /// unit-variant JSON (`{"template_id":"docker_builder_prune"}`) stays bidirectionally
    /// compatible.
    DockerBuilderPrune {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until_hours: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keep_storage_mb: Option<u64>,
        #[serde(default, skip_serializing_if = "is_false")]
        all: bool,
    },
    /// `docker image prune --force` (dangling images only; never prunes volumes or tagged images).
    DockerImagePruneDangling,
    /// Native `virtdisk.dll` (`OpenVirtualDisk` + `CompactVirtualDisk`) compaction with optional
    /// `wsl --shutdown` pre-step and `diskpart /s` fallback for full Win10/11 Home & Pro support.
    ///
    /// `shutdown_wsl_first` defaults to `false` (Spec 08 §5.4) so global `wsl --shutdown` is never
    /// triggered implicitly without explicit caller opt-in and user confirmation; privileged
    /// backends reject non-dry-run `shutdown_wsl_first = true`.
    CompactVhdx {
        vhdx_path: PathBuf,
        #[serde(default)]
        shutdown_wsl_first: bool,
        #[serde(default = "default_true")]
        allow_diskpart_fallback: bool,
    },
    /// Official WSL2 native migration (`wsl --shutdown` + `wsl --manage <distro> --move <target_dir>`).
    WslManageMove {
        distro: String,
        target_dir: PathBuf,
        #[serde(default = "default_true")]
        shutdown_first: bool,
    },
    /// `dism.exe /Online /Cleanup-Image /StartComponentCleanup [/ResetBase]`
    DismStartComponentCleanup {
        #[serde(default)]
        reset_base: bool,
    },
    /// `powercfg.exe /hibernate off`
    PowercfgHibernateOff,
    /// `vssadmin.exe resize shadowstorage /For=<vol> /On=<vol> /MaxSize=<quota>`
    VssadminResizeShadowstorage {
        for_volume: String,
        on_volume: String,
        max_size: VssMaxSize,
    },
    /// `pnputil.exe /delete-driver <oemN.inf> [/force]` (strictly restricted to third-party `oemN.inf`).
    PnputilDeleteOldDrivers {
        oem_inf_names: Vec<String>,
        #[serde(default)]
        force: bool,
    },
    /// Stops `wuauserv`/`bits`, cleans contents of `%WINDIR%\SoftwareDistribution\Download`, and
    /// unconditionally restarts both services.
    WindowsUpdateCacheClean,
    /// Stops `DoSvc`, cleans contents of Windows Delivery Optimization cache directories, and
    /// unconditionally restarts `DoSvc`.
    WindowsDeliveryOptimizationClean,
    /// Stops `WSearch`, removes `Windows.edb`/`Windows.db`, and unconditionally restarts `WSearch`
    /// to rebuild a compact index.
    WindowsSearchRebuild,
    /// Empties the Windows Recycle Bin via native `SHEmptyRecycleBinW` (optional single volume).
    EmptyRecycleBin {
        #[serde(default)]
        volume: Option<String>,
    },
    /// Controlled in-place WOF transparent compression/decompression executed strictly inside the
    /// normal-privilege UI process (`requires_elevation() == false`, E4.4c).
    WofCompactUser(WofCompactBatchRequest),
    /// Controlled in-place WOF transparent compression/decompression routed to Helper/Service
    /// (`requires_elevation() == true`, E4.4c) after capability probing and independent
    /// privileged app-root whitelist verification.
    WofCompactPrivileged(WofCompactBatchRequest),
    /// MSIX / Store package native volume relocation via WinRT `PackageManager`
    /// (`requires_elevation() == true`, E5.5b). Strictly requires same-user elevated Helper
    /// (`helper_sid == client_sid`); unconditionally rejected by `LocalSystem` Service and
    /// cross-account UAC tokens.
    MsixMovePackage(MsixMoveRequest),
}

const fn default_true() -> bool {
    true
}

const fn is_false(value: &bool) -> bool {
    !*value
}

impl CommandTemplate {
    /// Returns the canonical snake_case `template_id` matching `rules/*.yaml`.
    pub const fn template_id(&self) -> &'static str {
        match self {
            Self::UvCachePrune => "uv_cache_prune",
            Self::PipCachePurge => "pip_cache_purge",
            Self::CondaCleanAll => "conda_clean_all",
            Self::NpmCacheClean => "npm_cache_clean",
            Self::PnpmStorePrune => "pnpm_store_prune",
            Self::YarnCacheClean => "yarn_cache_clean",
            Self::CargoCacheClean => "cargo_cache_clean",
            Self::NugetLocalsClear => "nuget_locals_clear",
            Self::GoCleanModcache => "go_clean_modcache",
            Self::DockerBuilderPrune { .. } => "docker_builder_prune",
            Self::DockerImagePruneDangling => "docker_image_prune_dangling",
            Self::CompactVhdx { .. } => "compact_vhdx",
            Self::WslManageMove { .. } => "wsl_manage_move",
            Self::DismStartComponentCleanup { .. } => "dism_start_component_cleanup",
            Self::PowercfgHibernateOff => "powercfg_hibernate_off",
            Self::VssadminResizeShadowstorage { .. } => "vssadmin_resize_shadowstorage",
            Self::PnputilDeleteOldDrivers { .. } => "pnputil_delete_old_drivers",
            Self::WindowsUpdateCacheClean => "windows_update_cache_clean",
            Self::WindowsDeliveryOptimizationClean => "windows_delivery_optimization_clean",
            Self::WindowsSearchRebuild => "windows_search_rebuild",
            Self::EmptyRecycleBin { .. } => "empty_recycle_bin",
            Self::WofCompactUser(_) => "wof_compact_user",
            Self::WofCompactPrivileged(_) => "wof_compact_privileged",
            Self::MsixMovePackage(_) => "msix_move_package",
        }
    }

    /// Returns `true` if this template requires Administrator elevation (routed through Helper).
    pub const fn requires_elevation(&self) -> bool {
        match self {
            Self::UvCachePrune
            | Self::PipCachePurge
            | Self::CondaCleanAll
            | Self::NpmCacheClean
            | Self::PnpmStorePrune
            | Self::YarnCacheClean
            | Self::CargoCacheClean
            | Self::NugetLocalsClear
            | Self::GoCleanModcache
            | Self::DockerBuilderPrune { .. }
            | Self::DockerImagePruneDangling
            | Self::WslManageMove { .. }
            | Self::EmptyRecycleBin { .. }
            | Self::WofCompactUser(_) => false,
            Self::CompactVhdx { .. }
            | Self::DismStartComponentCleanup { .. }
            | Self::PowercfgHibernateOff
            | Self::VssadminResizeShadowstorage { .. }
            | Self::PnputilDeleteOldDrivers { .. }
            | Self::WindowsUpdateCacheClean
            | Self::WindowsDeliveryOptimizationClean
            | Self::WindowsSearchRebuild
            | Self::WofCompactPrivileged(_)
            | Self::MsixMovePackage(_) => true,
        }
    }

    /// Parses a rule `template_id` and structured `params` map into a strongly-typed
    /// [`CommandTemplate`], strictly rejecting unknown template IDs or unexpected parameter keys.
    pub fn from_template_id(
        template_id: &str,
        params: &BTreeMap<String, String>,
    ) -> Result<Self, ActionError> {
        let trimmed = template_id.trim();
        match trimmed {
            "uv_cache_prune" => {
                reject_any_params("uv_cache_prune", params)?;
                Ok(Self::UvCachePrune)
            }
            "pip_cache_purge" => {
                reject_any_params("pip_cache_purge", params)?;
                Ok(Self::PipCachePurge)
            }
            "conda_clean_all" => {
                reject_any_params("conda_clean_all", params)?;
                Ok(Self::CondaCleanAll)
            }
            "npm_cache_clean" => {
                reject_any_params("npm_cache_clean", params)?;
                Ok(Self::NpmCacheClean)
            }
            "pnpm_store_prune" => {
                reject_any_params("pnpm_store_prune", params)?;
                Ok(Self::PnpmStorePrune)
            }
            "yarn_cache_clean" => {
                reject_any_params("yarn_cache_clean", params)?;
                Ok(Self::YarnCacheClean)
            }
            "cargo_cache_clean" => {
                reject_any_params("cargo_cache_clean", params)?;
                Ok(Self::CargoCacheClean)
            }
            "nuget_locals_clear" => {
                reject_any_params("nuget_locals_clear", params)?;
                Ok(Self::NugetLocalsClear)
            }
            "go_clean_modcache" => {
                reject_any_params("go_clean_modcache", params)?;
                Ok(Self::GoCleanModcache)
            }
            "docker_builder_prune" => {
                ensure_allowed_param_keys(
                    "docker_builder_prune",
                    params,
                    &["until_hours", "keep_storage_mb", "all"],
                )?;
                let until_hours = parse_optional_u32(
                    "docker_builder_prune",
                    params,
                    "until_hours",
                    MIN_DOCKER_BUILDER_PRUNE_UNTIL_HOURS,
                    MAX_DOCKER_BUILDER_PRUNE_UNTIL_HOURS,
                )?;
                let keep_storage_mb = parse_optional_u64(
                    "docker_builder_prune",
                    params,
                    "keep_storage_mb",
                    MIN_DOCKER_BUILDER_PRUNE_KEEP_STORAGE_MB,
                    MAX_DOCKER_BUILDER_PRUNE_KEEP_STORAGE_MB,
                )?;
                let all = parse_optional_bool("docker_builder_prune", params, "all", false)?;
                validate_docker_builder_prune_params(until_hours, keep_storage_mb)?;
                Ok(Self::DockerBuilderPrune {
                    until_hours,
                    keep_storage_mb,
                    all,
                })
            }
            "docker_image_prune_dangling" => {
                reject_any_params("docker_image_prune_dangling", params)?;
                Ok(Self::DockerImagePruneDangling)
            }
            "compact_vhdx" => {
                ensure_allowed_param_keys(
                    "compact_vhdx",
                    params,
                    &["vhdx_path", "shutdown_wsl_first", "allow_diskpart_fallback"],
                )?;
                let vhdx_path = require_nonempty_param("compact_vhdx", params, "vhdx_path")?;
                let shutdown_wsl_first =
                    parse_optional_bool("compact_vhdx", params, "shutdown_wsl_first", false)?;
                let allow_diskpart_fallback =
                    parse_optional_bool("compact_vhdx", params, "allow_diskpart_fallback", true)?;
                Ok(Self::CompactVhdx {
                    vhdx_path: PathBuf::from(vhdx_path),
                    shutdown_wsl_first,
                    allow_diskpart_fallback,
                })
            }
            "wsl_manage_move" => {
                ensure_allowed_param_keys(
                    "wsl_manage_move",
                    params,
                    &["distro", "target_dir", "shutdown_first"],
                )?;
                let distro = require_nonempty_param("wsl_manage_move", params, "distro")?;
                let target_dir = require_nonempty_param("wsl_manage_move", params, "target_dir")?;
                let shutdown_first =
                    parse_optional_bool("wsl_manage_move", params, "shutdown_first", true)?;
                Ok(Self::WslManageMove {
                    distro: distro.to_string(),
                    target_dir: PathBuf::from(target_dir),
                    shutdown_first,
                })
            }
            "dism_start_component_cleanup" => {
                ensure_allowed_param_keys("dism_start_component_cleanup", params, &["reset_base"])?;
                let reset_base = parse_optional_bool(
                    "dism_start_component_cleanup",
                    params,
                    "reset_base",
                    false,
                )?;
                Ok(Self::DismStartComponentCleanup { reset_base })
            }
            "powercfg_hibernate_off" => {
                reject_any_params("powercfg_hibernate_off", params)?;
                Ok(Self::PowercfgHibernateOff)
            }
            "vssadmin_resize_shadowstorage" => {
                ensure_allowed_param_keys(
                    "vssadmin_resize_shadowstorage",
                    params,
                    &["for_volume", "on_volume", "max_size_percent", "max_size_mb"],
                )?;
                let for_volume =
                    require_nonempty_param("vssadmin_resize_shadowstorage", params, "for_volume")?
                        .to_string();
                let on_volume = params
                    .get("on_volume")
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&for_volume)
                    .to_string();

                let pct_raw = params.get("max_size_percent").map(|s| s.trim());
                let mb_raw = params.get("max_size_mb").map(|s| s.trim());
                let max_size = match (pct_raw, mb_raw) {
                    (Some(_), Some(_)) => {
                        return Err(ActionError::InvalidCommandParameter {
                            template_id: "vssadmin_resize_shadowstorage",
                            parameter: "max_size",
                            reason: "specify either 'max_size_percent' or 'max_size_mb', not both"
                                .to_string(),
                        });
                    }
                    (Some(raw), None) => {
                        let parsed = raw.parse::<u8>().map_err(|_| {
                            ActionError::InvalidCommandParameter {
                                template_id: "vssadmin_resize_shadowstorage",
                                parameter: "max_size_percent",
                                reason: format!("expected integer percentage 1..=100, got '{raw}'"),
                            }
                        })?;
                        VssMaxSize::Percent(parsed)
                    }
                    (None, Some(raw)) => {
                        let parsed = raw.parse::<u64>().map_err(|_| {
                            ActionError::InvalidCommandParameter {
                                template_id: "vssadmin_resize_shadowstorage",
                                parameter: "max_size_mb",
                                reason: format!(
                                    "expected integer MB {MIN_VSS_MEGABYTES}..={MAX_VSS_MEGABYTES}, got '{raw}'"
                                ),
                            }
                        })?;
                        VssMaxSize::Megabytes(parsed)
                    }
                    (None, None) => {
                        return Err(ActionError::InvalidCommandParameter {
                            template_id: "vssadmin_resize_shadowstorage",
                            parameter: "max_size",
                            reason: "requires either 'max_size_percent' or 'max_size_mb'"
                                .to_string(),
                        });
                    }
                };
                Ok(Self::VssadminResizeShadowstorage {
                    for_volume,
                    on_volume,
                    max_size,
                })
            }
            "pnputil_delete_old_drivers" => {
                ensure_allowed_param_keys(
                    "pnputil_delete_old_drivers",
                    params,
                    &["oem_inf_names", "force"],
                )?;
                let raw_list =
                    require_nonempty_param("pnputil_delete_old_drivers", params, "oem_inf_names")?;
                let oem_inf_names: Vec<String> = raw_list
                    .split(',')
                    .map(|item| item.trim().to_string())
                    .filter(|item| !item.is_empty())
                    .collect();
                let force =
                    parse_optional_bool("pnputil_delete_old_drivers", params, "force", false)?;
                Ok(Self::PnputilDeleteOldDrivers {
                    oem_inf_names,
                    force,
                })
            }
            "windows_update_cache_clean" => {
                reject_any_params("windows_update_cache_clean", params)?;
                Ok(Self::WindowsUpdateCacheClean)
            }
            "windows_delivery_optimization_clean" => {
                reject_any_params("windows_delivery_optimization_clean", params)?;
                Ok(Self::WindowsDeliveryOptimizationClean)
            }
            "windows_search_rebuild" => {
                reject_any_params("windows_search_rebuild", params)?;
                Ok(Self::WindowsSearchRebuild)
            }
            "empty_recycle_bin" => {
                ensure_allowed_param_keys("empty_recycle_bin", params, &["volume"])?;
                let volume = params
                    .get("volume")
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty());
                Ok(Self::EmptyRecycleBin { volume })
            }
            "wof_compact_user" | "wof_compact_privileged" => {
                let tid: &'static str = if trimmed == "wof_compact_privileged" {
                    "wof_compact_privileged"
                } else {
                    "wof_compact_user"
                };
                if params.contains_key("file_list_path") {
                    return Err(ActionError::InvalidCommandParameter {
                        template_id: tid,
                        parameter: "file_list_path",
                        reason: "file_list_path is strictly forbidden to prevent TOCTOU; pass bounded structured relative_paths_json instead".to_string(),
                    });
                }
                ensure_allowed_param_keys(
                    tid,
                    params,
                    &[
                        "mode",
                        "algorithm",
                        "target_root",
                        "relative_paths_json",
                        "allow_compact_fallback",
                    ],
                )?;
                let mode_raw = require_nonempty_param(tid, params, "mode")?;
                let mode = match mode_raw.to_ascii_lowercase().as_str() {
                    "compress" => WofCompactMode::Compress,
                    "decompress" => WofCompactMode::Decompress,
                    _ => {
                        return Err(ActionError::InvalidCommandParameter {
                            template_id: tid,
                            parameter: "mode",
                            reason: format!(
                                "expected 'compress' or 'decompress', got '{mode_raw}'"
                            ),
                        });
                    }
                };
                let algorithm = match params.get("algorithm").map(|s| s.trim()) {
                    None | Some("") => WofAlgorithm::default(),
                    Some(raw) => serde_json::from_value::<WofAlgorithm>(serde_json::Value::String(
                        raw.to_ascii_lowercase(),
                    ))
                    .map_err(|_| ActionError::InvalidCommandParameter {
                        template_id: tid,
                        parameter: "algorithm",
                        reason: format!(
                            "expected one of xpress4k, xpress8k, xpress16k, lzx; got '{raw}'"
                        ),
                    })?,
                };
                let target_root = require_nonempty_param(tid, params, "target_root")?.to_string();
                let entries_json = require_nonempty_param(tid, params, "relative_paths_json")?;
                let relative_paths: Vec<WofTargetEntry> = serde_json::from_str(entries_json)
                    .map_err(|err| ActionError::InvalidCommandParameter {
                        template_id: tid,
                        parameter: "relative_paths_json",
                        reason: format!("invalid structured WofTargetEntry JSON array: {err}"),
                    })?;
                let allow_compact_fallback =
                    parse_optional_bool(tid, params, "allow_compact_fallback", true)?;
                let req = WofCompactBatchRequest {
                    mode,
                    algorithm,
                    target_root,
                    relative_paths,
                    allow_compact_fallback,
                };
                if tid == "wof_compact_privileged" {
                    Ok(Self::WofCompactPrivileged(req))
                } else {
                    Ok(Self::WofCompactUser(req))
                }
            }
            "msix_move_package" => {
                let tid = "msix_move_package";
                ensure_allowed_param_keys(
                    tid,
                    params,
                    &[
                        "package_full_name",
                        "target_volume",
                        "add_package_volume_if_missing",
                        "probe_only",
                    ],
                )?;
                let probe_only = parse_optional_bool(tid, params, "probe_only", false)?;
                let package_full_name = if probe_only {
                    params
                        .get("package_full_name")
                        .map(|s| s.trim().to_string())
                        .unwrap_or_default()
                } else {
                    require_nonempty_param(tid, params, "package_full_name")?.to_string()
                };
                let target_volume = if probe_only {
                    params
                        .get("target_volume")
                        .map(|s| s.trim().to_string())
                        .unwrap_or_else(|| "D:".to_string())
                } else {
                    require_nonempty_param(tid, params, "target_volume")?.to_string()
                };
                let add_package_volume_if_missing =
                    parse_optional_bool(tid, params, "add_package_volume_if_missing", false)?;
                Ok(Self::MsixMovePackage(MsixMoveRequest {
                    package_full_name,
                    target_volume,
                    add_package_volume_if_missing,
                    probe_only,
                }))
            }
            _ => Err(ActionError::UnknownCommandTemplate {
                template_id: template_id.to_string(),
            }),
        }
    }
}

/// Single zero-shell executable invocation (`Command::new(program).args(&args)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInvocation {
    pub program: String,
    pub args: Vec<String>,
    pub step_label: String,
    #[serde(default)]
    pub allow_nonzero_exit: bool,
}

impl ProcessInvocation {
    /// Renders a human-readable argv preview line (never passed to a shell).
    pub fn display_preview(&self) -> String {
        if self.args.is_empty() {
            return self.program.clone();
        }
        let mut out = quote_preview_token(&self.program);
        for arg in &self.args {
            out.push(' ');
            out.push_str(&quote_preview_token(arg));
        }
        out
    }
}

/// Captured result of running a single [`ProcessInvocation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Byte-preserving captured result of running a single [`ProcessInvocation`].
///
/// Required for executables whose stdout may be UTF-16LE (such as `wsl.exe --list --verbose`),
/// where lossy UTF-8 conversion would corrupt non-ASCII output before decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawProcessOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl ProcessOutput {
    pub fn success(stdout: impl Into<String>) -> Self {
        Self {
            exit_code: 0,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    pub fn failure(exit_code: i32, stderr: impl Into<String>) -> Self {
        Self {
            exit_code,
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }
}

/// Which underlying engine performed a `.vhdx` / `.vhd` compaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VhdxCompactionEngine {
    /// Native built-in `virtdisk.dll` (`OpenVirtualDisk` + `CompactVirtualDisk`).
    VirtDiskApi,
    /// Automatic fallback via `diskpart.exe /s <temp_script>`.
    DiskpartFallback,
}

impl VhdxCompactionEngine {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::VirtDiskApi => "virtdisk_api",
            Self::DiskpartFallback => "diskpart_fallback",
        }
    }
}

/// Measured before/after physical size outcome from a virtual disk compaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VhdxCompactionStats {
    pub path: PathBuf,
    pub bytes_before: u64,
    pub bytes_after: u64,
    pub reclaimed_bytes: u64,
    pub engine: VhdxCompactionEngine,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
}

/// Internal execution strategy resolved during Dry-run validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CommandExecutionMode {
    ProcessSteps,
    PnputilDeleteBatch,
    NativeVirtDisk {
        vhdx_path: PathBuf,
        shutdown_wsl_first: bool,
        allow_diskpart_fallback: bool,
    },
    WindowsUpdateCacheClean {
        download_dir: PathBuf,
    },
    WindowsDeliveryOptimizationClean {
        cache_dirs: Vec<PathBuf>,
    },
    WindowsSearchRebuild {
        search_data_dir: PathBuf,
    },
    NativeRecycleBin {
        volume: Option<String>,
    },
    WofCompactBatch {
        request: WofCompactBatchRequest,
        privileged: bool,
    },
    MsixNativeMove {
        request: MsixMoveRequest,
    },
}

/// Validated Dry-run execution plan ready for UI Step 2 preview and deterministic execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedCommandPlan {
    pub template_id: String,
    pub requires_elevation: bool,
    pub target_summary: String,
    pub preview_commands: Vec<String>,
    pub invocations: Vec<ProcessInvocation>,
    pub mode: CommandExecutionMode,
}

/// Per-step execution trace entry included in [`CommandExecutionReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandStepResult {
    pub step_label: String,
    pub command_preview: String,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub success: bool,
}

/// Final structured report returned by [`CommandExecutor::execute`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandExecutionReport {
    pub template_id: String,
    pub target_summary: String,
    pub requires_elevation: bool,
    pub reclaimed_bytes: u64,
    pub steps: Vec<CommandStepResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vhdx_stats: Option<VhdxCompactionStats>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wof_report: Option<WofBatchExecutionReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msix_outcome: Option<MsixMoveOutcome>,
    pub warnings: Vec<String>,
}

/// Low-level zero-shell process execution abstraction (mockable for unit/integration tests).
pub trait ProcessRunner: Send + Sync {
    fn run(
        &self,
        template_id: &'static str,
        invocation: &ProcessInvocation,
    ) -> Result<ProcessOutput, ActionError>;
}

/// Error returned by [`VhdxCompactor::compact_native_with_progress_and_cancel`], separating
/// user-initiated cooperative cancellation (which MUST NOT fall back to `diskpart`) from native
/// API failure (which may fall back to `diskpart`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VhdxCompactError {
    Cancelled { phase: String, message: String },
    Failed(String),
}

/// Low-level native `virtdisk.dll` virtual disk compactor abstraction.
pub trait VhdxCompactor: Send + Sync {
    fn compact_native(&self, vhdx_path: &Path) -> Result<VhdxCompactionStats, String>;

    fn compact_native_with_progress_and_cancel(
        &self,
        vhdx_path: &Path,
        cancel: Option<&CancelToken>,
        on_progress: &mut dyn FnMut(ActionProgress),
    ) -> Result<VhdxCompactionStats, VhdxCompactError> {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(VhdxCompactError::Cancelled {
                phase: "compacting_pass1".to_string(),
                message: "虚拟盘压缩在开始前已取消".to_string(),
            });
        }
        on_progress(ActionProgress {
            phase: "compacting_pass1".to_string(),
            phase_label: "正在执行原生 virtdisk.dll 虚拟盘压缩（阶段 1）".to_string(),
            files_done: 0,
            files_total: None,
            bytes_done: 0,
            bytes_total: None,
            percent: None,
            cancellable: true,
            current_item: Some(normalize_display_path(vhdx_path)),
        });
        let stats = self
            .compact_native(vhdx_path)
            .map_err(VhdxCompactError::Failed)?;
        Ok(stats)
    }
}

/// Low-level native Windows Recycle Bin cleaner abstraction (`SHEmptyRecycleBinW`).
pub trait RecycleBinCleaner: Send + Sync {
    fn empty(&self, volume: Option<&str>) -> Result<(), ActionError>;
}

/// Default upper-bound execution timeout for child processes spawned by [`WindowsProcessRunner`]
/// (15 minutes: generous for DISM / VHDX compaction while preventing indefinite hangs).
pub const DEFAULT_COMMAND_EXECUTION_TIMEOUT_SECS: u64 = 15 * 60;

/// Real Windows direct-argv process runner (`Command::new(program).args(&args)`).
///
/// Hard-rejects shell wrapper binaries (`cmd.exe`, `powershell.exe`, `pwsh.exe`, `sh`, `bash`)
/// as a defense-in-depth invariant against shell injection, and enforces a bounded execution
/// timeout so a hung external binary cannot freeze callers indefinitely.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsProcessRunner;

impl WindowsProcessRunner {
    pub fn run_with_timeout(
        &self,
        template_id: &'static str,
        invocation: &ProcessInvocation,
        timeout: std::time::Duration,
    ) -> Result<ProcessOutput, ActionError> {
        let raw = self.run_raw_with_timeout_and_env(template_id, invocation, timeout, &[])?;
        Ok(ProcessOutput {
            exit_code: raw.exit_code,
            stdout: String::from_utf8_lossy(&raw.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&raw.stderr).into_owned(),
        })
    }

    /// Runs a direct-argv executable with a bounded timeout, removing any environment variables
    /// listed in `env_remove` from the child process and returning raw stdout/stderr bytes.
    pub fn run_raw_with_timeout_and_env(
        &self,
        template_id: &'static str,
        invocation: &ProcessInvocation,
        timeout: std::time::Duration,
        env_remove: &[&str],
    ) -> Result<RawProcessOutput, ActionError> {
        ensure_not_shell_wrapper(template_id, &invocation.program)?;
        let resolved_program = resolve_program_without_cwd(template_id, &invocation.program)?;

        let mut cmd = Command::new(&resolved_program);
        cmd.args(&invocation.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for key in env_remove {
            if !key.is_empty() {
                cmd.env_remove(key);
            }
        }

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd
            .spawn()
            .map_err(|err| ActionError::CommandExecutionFailed {
                template_id,
                program: invocation.program.clone(),
                exit_code: None,
                stderr: String::new(),
                message: format!("failed to spawn executable: {err}"),
            })?;

        // REV-R1-033: Bind child to a Windows Job Object (`KILL_ON_JOB_CLOSE`) so timeouts
        // terminate the entire process tree (including grandchildren holding inherited pipe ends),
        // and cap stdout/stderr capture at `MAX_COMMAND_OUTPUT_BYTES` (4 MiB) to prevent OOM.
        #[cfg(windows)]
        let job_guard = WindowsJobGuard::attach_child(&child);

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let stdout_handle = std::thread::spawn(move || read_pipe_bounded(stdout_pipe));
        let stderr_handle = std::thread::spawn(move || read_pipe_bounded(stderr_pipe));

        let deadline = std::time::Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        #[cfg(windows)]
                        let job_terminated =
                            job_guard.as_ref().is_some_and(|job| job.terminate_all());
                        #[cfg(not(windows))]
                        let job_terminated = false;

                        let _ = child.kill();
                        let _ = child.wait();

                        let stderr_bytes = if job_terminated {
                            let _ = stdout_handle.join();
                            stderr_handle.join().unwrap_or_default()
                        } else {
                            // If Job attachment was unavailable on a restricted host, detach
                            // reader threads rather than risking an indefinite join deadlock.
                            drop(stdout_handle);
                            drop(stderr_handle);
                            Vec::new()
                        };
                        return Err(ActionError::CommandExecutionFailed {
                            template_id,
                            program: invocation.program.clone(),
                            exit_code: None,
                            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
                            message: format!(
                                "step '{}' timed out after {}s and was terminated",
                                invocation.step_label,
                                timeout.as_secs()
                            ),
                        });
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(err) => {
                    #[cfg(windows)]
                    let job_terminated = job_guard.as_ref().is_some_and(|job| job.terminate_all());
                    #[cfg(not(windows))]
                    let job_terminated = false;

                    let _ = child.kill();
                    let _ = child.wait();
                    if job_terminated {
                        let _ = stdout_handle.join();
                        let _ = stderr_handle.join();
                    } else {
                        drop(stdout_handle);
                        drop(stderr_handle);
                    }
                    return Err(ActionError::CommandExecutionFailed {
                        template_id,
                        program: invocation.program.clone(),
                        exit_code: None,
                        stderr: String::new(),
                        message: format!("failed waiting on executable: {err}"),
                    });
                }
            }
        };

        #[cfg(windows)]
        drop(job_guard);

        let stdout_bytes = stdout_handle.join().unwrap_or_default();
        let stderr_bytes = stderr_handle.join().unwrap_or_default();
        let exit_code = status.code().unwrap_or(-1);

        if !status.success() && !invocation.allow_nonzero_exit {
            let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();
            return Err(ActionError::CommandExecutionFailed {
                template_id,
                program: invocation.program.clone(),
                exit_code: Some(exit_code),
                stderr,
                message: format!(
                    "step '{}' returned non-zero exit code",
                    invocation.step_label
                ),
            });
        }

        Ok(RawProcessOutput {
            exit_code,
            stdout: stdout_bytes,
            stderr: stderr_bytes,
        })
    }
}

/// Reads at most [`MAX_COMMAND_OUTPUT_BYTES`] from a child stdout/stderr pipe into memory, then
/// drains any surplus bytes to `io::sink()` so the child cannot deadlock on a full OS pipe.
fn read_pipe_bounded<R: std::io::Read>(pipe: Option<R>) -> Vec<u8> {
    use std::io::Read;
    let Some(mut pipe) = pipe else {
        return Vec::new();
    };
    let mut buf = Vec::new();
    let cap = MAX_COMMAND_OUTPUT_BYTES as u64;
    let _ = pipe.by_ref().take(cap).read_to_end(&mut buf);
    let mut probe = [0u8; 1];
    if matches!(pipe.read(&mut probe), Ok(n) if n > 0) {
        buf.extend_from_slice(b"\n...[output truncated at 4 MiB]");
        let mut sink = std::io::sink();
        let _ = std::io::copy(&mut pipe, &mut sink);
    }
    buf
}

/// Encodes a `diskpart.exe /s` script as UTF-16 LE with a leading BOM (`0xFF 0xFE`) so
/// `diskpart.exe` accurately reads Unicode / Chinese paths on every Windows locale.
pub fn encode_diskpart_script_utf16le_bom(contents: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + contents.len() * 2);
    out.push(0xFF);
    out.push(0xFE);
    for unit in contents.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

#[cfg(windows)]
struct WindowsJobGuard {
    handle: windows::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl WindowsJobGuard {
    fn attach_child(child: &std::process::Child) -> Option<Self> {
        use std::os::windows::io::AsRawHandle;
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{CloseHandle, HANDLE};
        use windows::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
            SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };

        // SAFETY: Creating an anonymous Job Object with `KILL_ON_JOB_CLOSE` and assigning the
        // spawned child handle to it; handle is always closed in `Drop`.
        unsafe {
            let job = CreateJobObjectW(None, PCWSTR::null()).ok()?;
            if job.is_invalid() {
                return None;
            }
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let set_ok = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if set_ok.is_err() {
                let _ = CloseHandle(job);
                return None;
            }
            let proc_handle = HANDLE(child.as_raw_handle());
            if AssignProcessToJobObject(job, proc_handle).is_err() {
                let _ = CloseHandle(job);
                return None;
            }
            Some(Self { handle: job })
        }
    }

    fn terminate_all(&self) -> bool {
        use windows::Win32::System::JobObjects::TerminateJobObject;
        // SAFETY: `self.handle` is a valid owned Job Object handle.
        unsafe { TerminateJobObject(self.handle, 1).is_ok() }
    }
}

#[cfg(windows)]
impl Drop for WindowsJobGuard {
    fn drop(&mut self) {
        use windows::Win32::Foundation::CloseHandle;
        // SAFETY: closing our owned Job Object handle (also triggers KILL_ON_JOB_CLOSE).
        unsafe {
            let _ = CloseHandle(self.handle);
        }
    }
}

impl ProcessRunner for WindowsProcessRunner {
    fn run(
        &self,
        template_id: &'static str,
        invocation: &ProcessInvocation,
    ) -> Result<ProcessOutput, ActionError> {
        self.run_with_timeout(
            template_id,
            invocation,
            std::time::Duration::from_secs(DEFAULT_COMMAND_EXECUTION_TIMEOUT_SECS),
        )
    }
}

/// Deterministic mock [`ProcessRunner`] for unit and integration testing without mutating the OS.
#[derive(Debug, Default)]
pub struct MockProcessRunner {
    recorded: Mutex<Vec<ProcessInvocation>>,
    /// Map keyed by `program` (case-insensitive) or `"*"` wildcard fallback.
    responses: Mutex<BTreeMap<String, Vec<Result<ProcessOutput, String>>>>,
}

impl MockProcessRunner {
    pub fn new() -> Self {
        Self::default()
    }

    /// Enqueues a scripted response for invocations of `program` (matched case-insensitively on
    /// executable filename, or `"*"` for any program).
    pub fn enqueue_response(
        &self,
        program_key: impl Into<String>,
        response: Result<ProcessOutput, String>,
    ) {
        let key = program_key.into().to_ascii_lowercase();
        self.responses
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(key)
            .or_default()
            .push(response);
    }

    /// Returns a snapshot of every [`ProcessInvocation`] dispatched so far.
    pub fn recorded_invocations(&self) -> Vec<ProcessInvocation> {
        self.recorded
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

impl ProcessRunner for MockProcessRunner {
    fn run(
        &self,
        template_id: &'static str,
        invocation: &ProcessInvocation,
    ) -> Result<ProcessOutput, ActionError> {
        ensure_not_shell_wrapper(template_id, &invocation.program)?;
        self.recorded
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(invocation.clone());

        let file_key = Path::new(&invocation.program)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&invocation.program)
            .to_ascii_lowercase();

        let next = {
            let mut map = self.responses.lock().unwrap_or_else(|p| p.into_inner());
            let from_exact = map.get_mut(&file_key).and_then(|q| {
                if q.is_empty() {
                    None
                } else {
                    Some(q.remove(0))
                }
            });
            from_exact.or_else(|| {
                map.get_mut("*").and_then(|q| {
                    if q.is_empty() {
                        None
                    } else {
                        Some(q.remove(0))
                    }
                })
            })
        };

        let output = match next {
            Some(Ok(out)) => out,
            Some(Err(msg)) => {
                return Err(ActionError::CommandExecutionFailed {
                    template_id,
                    program: invocation.program.clone(),
                    exit_code: None,
                    stderr: String::new(),
                    message: msg,
                });
            }
            None => ProcessOutput::success("ok"),
        };

        if output.exit_code != 0 && !invocation.allow_nonzero_exit {
            return Err(ActionError::CommandExecutionFailed {
                template_id,
                program: invocation.program.clone(),
                exit_code: Some(output.exit_code),
                stderr: output.stderr,
                message: format!(
                    "step '{}' returned non-zero exit code",
                    invocation.step_label
                ),
            });
        }
        Ok(output)
    }
}

/// Real Windows `virtdisk.dll` virtual disk compactor (`OpenVirtualDisk` + `CompactVirtualDisk`).
///
/// Works on all Windows 10/11 editions including Home (zero dependency on Hyper-V `Optimize-VHD`).
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsVirtDiskCompactor;

impl VhdxCompactor for WindowsVirtDiskCompactor {
    fn compact_native(&self, vhdx_path: &Path) -> Result<VhdxCompactionStats, String> {
        #[cfg(windows)]
        {
            match win_virtdisk::compact_vhdx_native_with_progress_and_cancel(
                vhdx_path,
                None,
                &mut |_| {},
            ) {
                Ok(stats) => Ok(stats),
                Err(VhdxCompactError::Failed(msg)) => Err(msg),
                Err(VhdxCompactError::Cancelled { message, .. }) => Err(message),
            }
        }
        #[cfg(not(windows))]
        {
            let _ = vhdx_path;
            Err("virtdisk.dll compaction is only supported on Windows".to_string())
        }
    }

    fn compact_native_with_progress_and_cancel(
        &self,
        vhdx_path: &Path,
        cancel: Option<&CancelToken>,
        on_progress: &mut dyn FnMut(ActionProgress),
    ) -> Result<VhdxCompactionStats, VhdxCompactError> {
        #[cfg(windows)]
        {
            win_virtdisk::compact_vhdx_native_with_progress_and_cancel(
                vhdx_path,
                cancel,
                on_progress,
            )
        }
        #[cfg(not(windows))]
        {
            let _ = (vhdx_path, cancel, on_progress);
            Err(VhdxCompactError::Failed(
                "virtdisk.dll compaction is only supported on Windows".to_string(),
            ))
        }
    }
}

/// Deterministic mock [`VhdxCompactor`] for testing primary `virtdisk.dll` and `diskpart` fallback.
#[derive(Debug)]
pub struct MockVhdxCompactor {
    calls: Mutex<Vec<PathBuf>>,
    outcome: Mutex<Result<(u64, u64), String>>,
}

impl MockVhdxCompactor {
    pub fn succeeding(bytes_before: u64, bytes_after: u64) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            outcome: Mutex::new(Ok((bytes_before, bytes_after))),
        }
    }

    pub fn failing(error: impl Into<String>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            outcome: Mutex::new(Err(error.into())),
        }
    }

    pub fn recorded_paths(&self) -> Vec<PathBuf> {
        self.calls.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

impl VhdxCompactor for MockVhdxCompactor {
    fn compact_native(&self, vhdx_path: &Path) -> Result<VhdxCompactionStats, String> {
        self.calls
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(vhdx_path.to_path_buf());
        let outcome = self
            .outcome
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        match outcome {
            Ok((before, after)) => Ok(VhdxCompactionStats {
                path: vhdx_path.to_path_buf(),
                bytes_before: before,
                bytes_after: after,
                reclaimed_bytes: before.saturating_sub(after),
                engine: VhdxCompactionEngine::VirtDiskApi,
                fallback_reason: None,
            }),
            Err(err) => Err(err),
        }
    }

    fn compact_native_with_progress_and_cancel(
        &self,
        vhdx_path: &Path,
        cancel: Option<&CancelToken>,
        on_progress: &mut dyn FnMut(ActionProgress),
    ) -> Result<VhdxCompactionStats, VhdxCompactError> {
        let display = normalize_display_path(vhdx_path);
        for (phase, label, pct) in [
            (
                "compacting_pass1",
                "正在执行 virtdisk.dll 虚拟盘压缩（阶段 1：文件系统裁剪）",
                35u8,
            ),
            (
                "compacting_pass2",
                "正在执行 virtdisk.dll 虚拟盘压缩（阶段 2：零块回收）",
                80u8,
            ),
        ] {
            if cancel.is_some_and(CancelToken::is_cancelled) {
                return Err(VhdxCompactError::Cancelled {
                    phase: phase.to_string(),
                    message: "虚拟盘压缩已安全取消并卸载句柄".to_string(),
                });
            }
            on_progress(ActionProgress {
                phase: phase.to_string(),
                phase_label: label.to_string(),
                files_done: 0,
                files_total: None,
                bytes_done: 0,
                bytes_total: None,
                percent: Some(pct),
                cancellable: true,
                current_item: Some(display.clone()),
            });
            if cancel.is_some_and(CancelToken::is_cancelled) {
                return Err(VhdxCompactError::Cancelled {
                    phase: phase.to_string(),
                    message: "虚拟盘压缩已安全取消并卸载句柄".to_string(),
                });
            }
        }
        self.compact_native(vhdx_path)
            .map_err(VhdxCompactError::Failed)
    }
}

/// Real Windows Recycle Bin cleaner using Win32 `SHEmptyRecycleBinW`.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsRecycleBinCleaner;

impl RecycleBinCleaner for WindowsRecycleBinCleaner {
    fn empty(&self, volume: Option<&str>) -> Result<(), ActionError> {
        #[cfg(windows)]
        {
            win_shell::empty_recycle_bin_native(volume)
        }
        #[cfg(not(windows))]
        {
            let _ = volume;
            Err(ActionError::CommandExecutionFailed {
                template_id: "empty_recycle_bin",
                program: "shell32.dll::SHEmptyRecycleBinW".to_string(),
                exit_code: None,
                stderr: String::new(),
                message: "SHEmptyRecycleBinW is only supported on Windows".to_string(),
            })
        }
    }
}

/// Deterministic mock [`RecycleBinCleaner`] that never touches the live system Recycle Bin.
#[derive(Debug, Default)]
pub struct MockRecycleBinCleaner {
    calls: Mutex<Vec<Option<String>>>,
    fail_message: Mutex<Option<String>>,
}

impl MockRecycleBinCleaner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn failing(message: impl Into<String>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            fail_message: Mutex::new(Some(message.into())),
        }
    }

    pub fn recorded_calls(&self) -> Vec<Option<String>> {
        self.calls.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

impl RecycleBinCleaner for MockRecycleBinCleaner {
    fn empty(&self, volume: Option<&str>) -> Result<(), ActionError> {
        self.calls
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(volume.map(str::to_string));
        if let Some(msg) = self
            .fail_message
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
        {
            return Err(ActionError::CommandExecutionFailed {
                template_id: "empty_recycle_bin",
                program: "shell32.dll::SHEmptyRecycleBinW".to_string(),
                exit_code: None,
                stderr: String::new(),
                message: msg,
            });
        }
        Ok(())
    }
}

/// Single-attempt probe outcome when independently verifying that a `.vhdx` file has no open
/// handles prior to compaction (Spec 08 §5.4).
#[derive(Debug, Clone)]
pub enum VhdxLockProbeOutcome {
    Unlocked,
    Locked {
        processes: Vec<LockingProcess>,
        reason: String,
    },
    NotFound,
}

/// Independent, fail-closed `.vhdx` lock verifier (Restart Manager + exclusive open probe).
pub trait VhdxLockVerifier: Send + Sync {
    fn verify_unlocked(
        &self,
        vhdx_path: &Path,
        cancel: Option<&CancelToken>,
    ) -> Result<(), ActionError>;
}

/// Polls `probe_once` until `vhdx_path` is confirmed unlocked, cancellation is requested, or
/// `timeout` elapses (returning `ActionError::LockedByProcesses` when locked or unverified).
pub fn poll_vhdx_unlocked_with<F, S>(
    vhdx_path: &Path,
    timeout: Duration,
    interval: Duration,
    cancel: Option<&CancelToken>,
    mut probe_once: F,
    mut sleep_fn: S,
) -> Result<(), ActionError>
where
    F: FnMut(&Path) -> VhdxLockProbeOutcome,
    S: FnMut(Duration),
{
    let started = Instant::now();
    let mut virtual_elapsed = Duration::ZERO;
    let step_interval = if interval.is_zero() {
        Duration::from_millis(1)
    } else {
        interval
    };

    loop {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "verifying_lock".to_string(),
                message: "虚拟盘占用复验已安全取消".to_string(),
            });
        }

        match probe_once(vhdx_path) {
            VhdxLockProbeOutcome::Unlocked => return Ok(()),
            VhdxLockProbeOutcome::NotFound => {
                return Err(ActionError::PathNotFound {
                    path: vhdx_path.to_path_buf(),
                });
            }
            VhdxLockProbeOutcome::Locked { processes, reason } => {
                let real_elapsed = started.elapsed();
                let effective_elapsed = real_elapsed.max(virtual_elapsed);
                if effective_elapsed >= timeout {
                    let reported = if processes.is_empty() {
                        vec![LockingProcess {
                            pid: 0,
                            process_start_time_100ns: 0,
                            app_name: if reason.trim().is_empty() {
                                "未知或无法确认的占用进程".to_string()
                            } else {
                                reason
                            },
                            service_short_name: None,
                            app_type: LockingAppType::Unknown,
                            session_id: 0,
                            restartable: false,
                            executable_path: None,
                        }]
                    } else {
                        processes
                    };
                    return Err(ActionError::LockedByProcesses {
                        path: vhdx_path.to_path_buf(),
                        processes: reported,
                    });
                }
                let remaining = timeout.saturating_sub(effective_elapsed);
                let sleep_for = step_interval.min(remaining);
                sleep_fn(sleep_for);
                virtual_elapsed = virtual_elapsed.saturating_add(sleep_for);
            }
        }
    }
}

/// Real Windows `.vhdx` lock verifier combining Restart Manager inspection and Win32 exclusive
/// `CreateFileW(..., FILE_SHARE_NONE, ...)` probing with bounded polling (default: 10s / 1s).
#[derive(Debug, Clone, Copy)]
pub struct WindowsVhdxLockVerifier {
    pub timeout: Duration,
    pub interval: Duration,
}

impl Default for WindowsVhdxLockVerifier {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_VHDX_LOCK_POLL_TIMEOUT,
            interval: DEFAULT_VHDX_LOCK_POLL_INTERVAL,
        }
    }
}

impl VhdxLockVerifier for WindowsVhdxLockVerifier {
    fn verify_unlocked(
        &self,
        vhdx_path: &Path,
        cancel: Option<&CancelToken>,
    ) -> Result<(), ActionError> {
        poll_vhdx_unlocked_with(
            vhdx_path,
            self.timeout,
            self.interval,
            cancel,
            probe_vhdx_lock_once,
            |dur| {
                // Sleep in short slices so cooperative cancellation interrupts promptly.
                let mut left = dur;
                let slice = Duration::from_millis(100);
                while !left.is_zero() {
                    if cancel.is_some_and(CancelToken::is_cancelled) {
                        break;
                    }
                    let chunk = left.min(slice);
                    std::thread::sleep(chunk);
                    left = left.saturating_sub(chunk);
                }
            },
        )
    }
}

fn probe_vhdx_lock_once(vhdx_path: &Path) -> VhdxLockProbeOutcome {
    let meta = match fs::symlink_metadata(vhdx_path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return VhdxLockProbeOutcome::NotFound;
        }
        Err(err) => {
            return VhdxLockProbeOutcome::Locked {
                processes: Vec::new(),
                reason: format!("无法读取虚拟盘元数据，无法确认无占用 ({err})"),
            };
        }
    };
    if is_metadata_reparse_point(&meta) || !meta.is_file() {
        return VhdxLockProbeOutcome::Locked {
            processes: Vec::new(),
            reason: "目标不是普通虚拟盘文件或为重解析点".to_string(),
        };
    }

    let rm_opts = LockCheckOptions {
        include_self_process: true,
        ..LockCheckOptions::default()
    };
    match WindowsRestartManager.inspect_files(vhdx_path, &[vhdx_path.to_path_buf()], &rm_opts) {
        Ok(report) if report.is_locked() => {
            return VhdxLockProbeOutcome::Locked {
                processes: report.processes,
                reason: "Restart Manager 检测到虚拟盘仍被进程占用".to_string(),
            };
        }
        Ok(report) if report.truncated => {
            return VhdxLockProbeOutcome::Locked {
                processes: Vec::new(),
                reason: "Restart Manager 占用检查被截断，无法确认无占用".to_string(),
            };
        }
        Ok(_) => {}
        Err(ActionError::PathNotFound { .. }) => return VhdxLockProbeOutcome::NotFound,
        Err(err) => {
            return VhdxLockProbeOutcome::Locked {
                processes: Vec::new(),
                reason: format!("Restart Manager 占用检查失败，无法确认无占用: {err}"),
            };
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};
        use windows::Win32::Storage::FileSystem::{
            CreateFileW, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
            FILE_SHARE_NONE, OPEN_EXISTING,
        };

        let wide: Vec<u16> = vhdx_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let access = (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0;
        let handle_res = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                access,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
        };
        match handle_res {
            Ok(handle) => {
                unsafe {
                    let _ = CloseHandle(handle);
                }
                VhdxLockProbeOutcome::Unlocked
            }
            Err(err) => {
                let win32 = (err.code().0 as u32) & 0xFFFF;
                if win32 == ERROR_FILE_NOT_FOUND.0 || win32 == ERROR_PATH_NOT_FOUND.0 {
                    VhdxLockProbeOutcome::NotFound
                } else {
                    VhdxLockProbeOutcome::Locked {
                        processes: Vec::new(),
                        reason: format!("Win32 独占打开虚拟盘失败 (错误码 {win32})，文件可能仍被 WSL/Docker 占用"),
                    }
                }
            }
        }
    }

    #[cfg(not(windows))]
    {
        VhdxLockProbeOutcome::Unlocked
    }
}

/// Deterministic mock [`VhdxLockVerifier`] for unit and integration testing.
#[derive(Debug)]
pub struct MockVhdxLockVerifier {
    calls: AtomicUsize,
    outcomes: Mutex<Vec<VhdxLockProbeOutcome>>,
    last: Mutex<VhdxLockProbeOutcome>,
}

impl MockVhdxLockVerifier {
    pub fn unlocked() -> Self {
        Self::from_sequence(vec![VhdxLockProbeOutcome::Unlocked])
    }

    pub fn always_locked(reason: impl Into<String>) -> Self {
        Self::from_sequence(vec![VhdxLockProbeOutcome::Locked {
            processes: Vec::new(),
            reason: reason.into(),
        }])
    }

    pub fn always_locked_by(processes: Vec<LockingProcess>, reason: impl Into<String>) -> Self {
        Self::from_sequence(vec![VhdxLockProbeOutcome::Locked {
            processes,
            reason: reason.into(),
        }])
    }

    pub fn from_sequence(outcomes: Vec<VhdxLockProbeOutcome>) -> Self {
        let last = outcomes
            .last()
            .cloned()
            .unwrap_or(VhdxLockProbeOutcome::Unlocked);
        Self {
            calls: AtomicUsize::new(0),
            outcomes: Mutex::new(outcomes),
            last: Mutex::new(last),
        }
    }

    pub fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl VhdxLockVerifier for MockVhdxLockVerifier {
    fn verify_unlocked(
        &self,
        vhdx_path: &Path,
        cancel: Option<&CancelToken>,
    ) -> Result<(), ActionError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let outcome = {
            let mut queue = self.outcomes.lock().unwrap_or_else(|p| p.into_inner());
            if queue.is_empty() {
                self.last.lock().unwrap_or_else(|p| p.into_inner()).clone()
            } else {
                queue.remove(0)
            }
        };
        poll_vhdx_unlocked_with(
            vhdx_path,
            Duration::ZERO,
            Duration::ZERO,
            cancel,
            |_| outcome.clone(),
            |_| {},
        )
    }
}

/// Strongly-typed command whitelist validator & executor backed by [`PathGuard`], native Win32
/// APIs, zero-shell process execution, and immutable [`AuditLogStore`] recording.
pub struct CommandExecutor<
    P: ProcessRunner = WindowsProcessRunner,
    V: VhdxCompactor = WindowsVirtDiskCompactor,
    R: RecycleBinCleaner = WindowsRecycleBinCleaner,
> {
    guard: PathGuard,
    runner: P,
    vhdx_compactor: V,
    recycle_bin: R,
    vhdx_lock_verifier: Box<dyn VhdxLockVerifier>,
    wof_backend: Box<dyn WofBatchBackend>,
    windows_root: PathBuf,
    program_data_root: PathBuf,
    system32_dir: Option<PathBuf>,
}

impl CommandExecutor<WindowsProcessRunner, WindowsVirtDiskCompactor, WindowsRecycleBinCleaner> {
    /// Creates a production Windows [`CommandExecutor`] anchored to `guard`.
    pub fn new_windows(guard: PathGuard) -> Self {
        Self::new(
            guard,
            WindowsProcessRunner,
            WindowsVirtDiskCompactor,
            WindowsRecycleBinCleaner,
        )
    }
}

impl<P: ProcessRunner, V: VhdxCompactor, R: RecycleBinCleaner> CommandExecutor<P, V, R> {
    /// Creates a [`CommandExecutor`] with custom injectable backends.
    pub fn new(guard: PathGuard, runner: P, vhdx_compactor: V, recycle_bin: R) -> Self {
        let windows_root = std::env::var_os("SYSTEMROOT")
            .or_else(|| std::env::var_os("WINDIR"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let program_data_root = std::env::var_os("PROGRAMDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        let system32_dir = {
            let candidate = windows_root.join("System32");
            if candidate.is_dir() {
                Some(candidate)
            } else {
                None
            }
        };

        Self {
            guard,
            runner,
            vhdx_compactor,
            recycle_bin,
            vhdx_lock_verifier: Box::new(WindowsVhdxLockVerifier::default()),
            wof_backend: Box::new(WindowsWofBatchBackend),
            windows_root,
            program_data_root,
            system32_dir,
        }
    }

    /// Overrides the independent `.vhdx` lock verifier (defaults to [`WindowsVhdxLockVerifier`],
    /// which polls Restart Manager + Win32 exclusive open for up to 10s).
    pub fn with_vhdx_lock_verifier(mut self, verifier: impl VhdxLockVerifier + 'static) -> Self {
        self.vhdx_lock_verifier = Box::new(verifier);
        self
    }

    /// Overrides the handle-based WOF batch backend (defaults to [`WindowsWofBatchBackend`]).
    pub fn with_wof_backend(mut self, backend: impl WofBatchBackend + 'static) -> Self {
        self.wof_backend = Box::new(backend);
        self
    }

    /// Overrides the `%WINDIR%` root used by `WindowsUpdateCacheClean` (primarily for sandbox tests).
    pub fn with_windows_root_override(mut self, root: impl Into<PathBuf>) -> Self {
        self.windows_root = root.into();
        self
    }

    /// Overrides the `%PROGRAMDATA%` root used by `WindowsSearchRebuild` (primarily for sandbox tests).
    pub fn with_program_data_override(mut self, root: impl Into<PathBuf>) -> Self {
        self.program_data_root = root.into();
        self
    }

    /// Forces bare system executable names (e.g. `dism.exe`) instead of `%WINDIR%\System32\...`
    /// (useful for deterministic cross-environment plan assertions).
    pub fn with_bare_system_executables(mut self) -> Self {
        self.system32_dir = None;
        self
    }

    pub fn runner(&self) -> &P {
        &self.runner
    }

    pub fn vhdx_compactor(&self) -> &V {
        &self.vhdx_compactor
    }

    pub fn recycle_bin(&self) -> &R {
        &self.recycle_bin
    }

    fn system_exe(&self, exe_name: &str) -> String {
        if let Some(dir) = &self.system32_dir {
            let full = dir.join(exe_name);
            if full.is_file() {
                return full.to_string_lossy().into_owned();
            }
        }
        exe_name.to_string()
    }

    /// Validates all structured parameters and guardrails, returning an inspectable Dry-run plan
    /// without mutating the system.
    pub fn plan(&self, template: &CommandTemplate) -> Result<ValidatedCommandPlan, ActionError> {
        let tid = template.template_id();
        let requires_elevation = template.requires_elevation();

        match template {
            CommandTemplate::UvCachePrune => {
                let inv = ProcessInvocation {
                    program: "uv".to_string(),
                    args: vec!["cache".to_string(), "prune".to_string()],
                    step_label: "Prune Python uv cache".to_string(),
                    allow_nonzero_exit: false,
                };
                Ok(build_process_plan(
                    tid,
                    requires_elevation,
                    "uv cache",
                    vec![inv],
                ))
            }
            CommandTemplate::PipCachePurge => {
                let inv = ProcessInvocation {
                    program: "pip".to_string(),
                    args: vec!["cache".to_string(), "purge".to_string()],
                    step_label: "Purge Python pip cache".to_string(),
                    allow_nonzero_exit: false,
                };
                Ok(build_process_plan(
                    tid,
                    requires_elevation,
                    "pip cache",
                    vec![inv],
                ))
            }
            CommandTemplate::CondaCleanAll => {
                let inv = resolve_conda_invocation(
                    &["clean", "--all", "--yes"],
                    "Clean unused Conda package caches",
                );
                Ok(build_process_plan(
                    tid,
                    requires_elevation,
                    "conda pkgs",
                    vec![inv],
                ))
            }
            CommandTemplate::NpmCacheClean => {
                let inv = resolve_node_pkg_invocation(
                    "npm",
                    &["cache", "clean", "--force"],
                    "Clean npm cache",
                );
                Ok(build_process_plan(
                    tid,
                    requires_elevation,
                    "npm cache",
                    vec![inv],
                ))
            }
            CommandTemplate::PnpmStorePrune => {
                let inv = resolve_node_pkg_invocation(
                    "pnpm",
                    &["store", "prune"],
                    "Prune unreferenced pnpm store packages",
                );
                Ok(build_process_plan(
                    tid,
                    requires_elevation,
                    "pnpm store",
                    vec![inv],
                ))
            }
            CommandTemplate::YarnCacheClean => {
                let inv =
                    resolve_node_pkg_invocation("yarn", &["cache", "clean"], "Clean Yarn cache");
                Ok(build_process_plan(
                    tid,
                    requires_elevation,
                    "yarn cache",
                    vec![inv],
                ))
            }
            CommandTemplate::CargoCacheClean => {
                let inv = ProcessInvocation {
                    program: "cargo".to_string(),
                    args: vec!["cache".to_string(), "--autoclean".to_string()],
                    step_label: "Autoclean Rust Cargo cache".to_string(),
                    allow_nonzero_exit: false,
                };
                Ok(build_process_plan(
                    tid,
                    requires_elevation,
                    "cargo cache",
                    vec![inv],
                ))
            }
            CommandTemplate::NugetLocalsClear => {
                let inv = ProcessInvocation {
                    program: "dotnet".to_string(),
                    args: vec![
                        "nuget".to_string(),
                        "locals".to_string(),
                        "all".to_string(),
                        "--clear".to_string(),
                    ],
                    step_label: "Clear NuGet global caches".to_string(),
                    allow_nonzero_exit: false,
                };
                Ok(build_process_plan(
                    tid,
                    requires_elevation,
                    "nuget locals",
                    vec![inv],
                ))
            }
            CommandTemplate::GoCleanModcache => {
                let inv = ProcessInvocation {
                    program: "go".to_string(),
                    args: vec![
                        "clean".to_string(),
                        "-modcache".to_string(),
                        "-cache".to_string(),
                    ],
                    step_label: "Clean Go module and build cache".to_string(),
                    allow_nonzero_exit: false,
                };
                Ok(build_process_plan(
                    tid,
                    requires_elevation,
                    "go modcache/build cache",
                    vec![inv],
                ))
            }
            CommandTemplate::DockerBuilderPrune {
                until_hours,
                keep_storage_mb,
                all,
            } => {
                validate_docker_builder_prune_params(*until_hours, *keep_storage_mb)?;
                let mut args = vec![
                    "builder".to_string(),
                    "prune".to_string(),
                    "--force".to_string(),
                ];
                if *all {
                    args.push("--all".to_string());
                }
                if let Some(hours) = *until_hours {
                    args.push("--filter".to_string());
                    args.push(format!("until={hours}h"));
                }
                if let Some(mb) = *keep_storage_mb {
                    args.push("--keep-storage".to_string());
                    args.push(format!("{mb}MB"));
                }
                let inv = ProcessInvocation {
                    program: "docker".to_string(),
                    args,
                    step_label: "Prune Docker BuildKit cache".to_string(),
                    allow_nonzero_exit: false,
                };
                Ok(build_process_plan(
                    tid,
                    requires_elevation,
                    "docker builder cache",
                    vec![inv],
                ))
            }
            CommandTemplate::DockerImagePruneDangling => {
                let inv = ProcessInvocation {
                    program: "docker".to_string(),
                    args: vec![
                        "image".to_string(),
                        "prune".to_string(),
                        "--force".to_string(),
                    ],
                    step_label: "Prune dangling Docker images".to_string(),
                    allow_nonzero_exit: false,
                };
                Ok(build_process_plan(
                    tid,
                    requires_elevation,
                    "docker dangling images",
                    vec![inv],
                ))
            }
            CommandTemplate::CompactVhdx {
                vhdx_path,
                shutdown_wsl_first,
                allow_diskpart_fallback,
            } => {
                let (_canonical, clean_path) = validate_vhdx_path(vhdx_path, &self.guard)?;
                let mut invocations = Vec::new();
                let mut previews = Vec::new();
                if *shutdown_wsl_first {
                    let wsl_inv = ProcessInvocation {
                        program: self.system_exe("wsl.exe"),
                        args: vec!["--shutdown".to_string()],
                        step_label: "Shut down WSL2 instances before compaction".to_string(),
                        allow_nonzero_exit: true,
                    };
                    previews.push(wsl_inv.display_preview());
                    invocations.push(wsl_inv);
                }
                let display_path = normalize_display_path(&clean_path);
                previews.push(format!(
                    "virtdisk.dll::CompactVirtualDisk(\"{display_path}\"){}",
                    if *allow_diskpart_fallback {
                        " [fallback: diskpart.exe /s]"
                    } else {
                        ""
                    }
                ));
                Ok(ValidatedCommandPlan {
                    template_id: tid.to_string(),
                    requires_elevation,
                    target_summary: display_path,
                    preview_commands: previews,
                    invocations,
                    mode: CommandExecutionMode::NativeVirtDisk {
                        vhdx_path: clean_path,
                        shutdown_wsl_first: *shutdown_wsl_first,
                        allow_diskpart_fallback: *allow_diskpart_fallback,
                    },
                })
            }
            CommandTemplate::WslManageMove {
                distro,
                target_dir,
                shutdown_first,
            } => {
                let clean_distro = validate_wsl_distro_name(distro)?;
                let (_canon_target, clean_target) =
                    validate_wsl_move_target(target_dir, &self.guard)?;
                let target_str = normalize_display_path(&clean_target);
                let wsl_exe = self.system_exe("wsl.exe");
                let mut invocations = Vec::new();
                if *shutdown_first {
                    invocations.push(ProcessInvocation {
                        program: wsl_exe.clone(),
                        args: vec!["--shutdown".to_string()],
                        step_label: "Shut down WSL2 before distro move".to_string(),
                        allow_nonzero_exit: true,
                    });
                }
                invocations.push(ProcessInvocation {
                    program: wsl_exe,
                    args: vec![
                        "--manage".to_string(),
                        clean_distro.clone(),
                        "--move".to_string(),
                        target_str.clone(),
                    ],
                    step_label: format!("Move WSL distro '{clean_distro}' natively"),
                    allow_nonzero_exit: false,
                });
                Ok(build_process_plan(
                    tid,
                    requires_elevation,
                    format!("wsl:{clean_distro} -> {target_str}"),
                    invocations,
                ))
            }
            CommandTemplate::DismStartComponentCleanup { reset_base } => {
                let mut args = vec![
                    "/Online".to_string(),
                    "/Cleanup-Image".to_string(),
                    "/StartComponentCleanup".to_string(),
                ];
                if *reset_base {
                    args.push("/ResetBase".to_string());
                }
                let inv = ProcessInvocation {
                    program: self.system_exe("dism.exe"),
                    args,
                    step_label: if *reset_base {
                        "DISM StartComponentCleanup /ResetBase".to_string()
                    } else {
                        "DISM StartComponentCleanup".to_string()
                    },
                    allow_nonzero_exit: false,
                };
                Ok(build_process_plan(
                    tid,
                    requires_elevation,
                    r"WinSxS (DISM)",
                    vec![inv],
                ))
            }
            CommandTemplate::PowercfgHibernateOff => {
                let inv = ProcessInvocation {
                    program: self.system_exe("powercfg.exe"),
                    args: vec!["/hibernate".to_string(), "off".to_string()],
                    step_label: "Disable Windows hibernation (hiberfil.sys)".to_string(),
                    allow_nonzero_exit: false,
                };
                Ok(build_process_plan(
                    tid,
                    requires_elevation,
                    "hiberfil.sys",
                    vec![inv],
                ))
            }
            CommandTemplate::VssadminResizeShadowstorage {
                for_volume,
                on_volume,
                max_size,
            } => {
                let for_vol = validate_drive_letter(for_volume, tid, "for_volume")?;
                let on_vol = validate_drive_letter(on_volume, tid, "on_volume")?;
                let size_token = max_size.validate_and_format()?;
                let inv = ProcessInvocation {
                    program: self.system_exe("vssadmin.exe"),
                    args: vec![
                        "resize".to_string(),
                        "shadowstorage".to_string(),
                        format!("/For={for_vol}"),
                        format!("/On={on_vol}"),
                        format!("/MaxSize={size_token}"),
                    ],
                    step_label: format!(
                        "Resize VSS shadow storage for {for_vol} on {on_vol} to {size_token}"
                    ),
                    allow_nonzero_exit: false,
                };
                Ok(build_process_plan(
                    tid,
                    requires_elevation,
                    format!("VSS({for_vol} on {on_vol}, max={size_token})"),
                    vec![inv],
                ))
            }
            CommandTemplate::PnputilDeleteOldDrivers {
                oem_inf_names,
                force,
            } => {
                if oem_inf_names.is_empty() {
                    return Err(ActionError::InvalidCommandParameter {
                        template_id: tid,
                        parameter: "oem_inf_names",
                        reason: "at least one third-party oemN.inf package name is required"
                            .to_string(),
                    });
                }
                if oem_inf_names.len() > MAX_PNPUTIL_BATCH_SIZE {
                    return Err(ActionError::InvalidCommandParameter {
                        template_id: tid,
                        parameter: "oem_inf_names",
                        reason: format!(
                            "batch size {} exceeds maximum limit of {MAX_PNPUTIL_BATCH_SIZE}",
                            oem_inf_names.len()
                        ),
                    });
                }
                let mut seen = BTreeSet::new();
                let mut cleaned = Vec::with_capacity(oem_inf_names.len());
                for raw in oem_inf_names {
                    let norm = validate_oem_inf_name(raw)?;
                    if seen.insert(norm.clone()) {
                        cleaned.push(norm);
                    }
                }
                let pnputil_exe = self.system_exe("pnputil.exe");
                let invocations = cleaned
                    .iter()
                    .map(|inf| {
                        let mut args = vec!["/delete-driver".to_string(), inf.clone()];
                        if *force {
                            args.push("/force".to_string());
                        }
                        ProcessInvocation {
                            program: pnputil_exe.clone(),
                            args,
                            step_label: format!("Delete driver package {inf}"),
                            allow_nonzero_exit: true,
                        }
                    })
                    .collect();
                let mut plan = build_process_plan(
                    tid,
                    requires_elevation,
                    format!("DriverStore ({})", cleaned.join(", ")),
                    invocations,
                );
                plan.mode = CommandExecutionMode::PnputilDeleteBatch;
                Ok(plan)
            }
            CommandTemplate::WindowsUpdateCacheClean => {
                let download_dir = self
                    .windows_root
                    .join("SoftwareDistribution")
                    .join("Download");
                let sc_exe = self.system_exe("sc.exe");
                let display_dir = normalize_display_path(&download_dir);
                let previews = vec![
                    format!("{sc_exe} stop wuauserv"),
                    format!("{sc_exe} stop bits"),
                    format!("clean directory contents: {display_dir}"),
                    format!("{sc_exe} start bits"),
                    format!("{sc_exe} start wuauserv"),
                ];
                Ok(ValidatedCommandPlan {
                    template_id: tid.to_string(),
                    requires_elevation,
                    target_summary: display_dir,
                    preview_commands: previews,
                    invocations: Vec::new(),
                    mode: CommandExecutionMode::WindowsUpdateCacheClean { download_dir },
                })
            }
            CommandTemplate::WindowsDeliveryOptimizationClean => {
                let network_service_cache = self
                    .windows_root
                    .join("ServiceProfiles")
                    .join("NetworkService")
                    .join("AppData")
                    .join("Local")
                    .join("Microsoft")
                    .join("Windows")
                    .join("DeliveryOptimization")
                    .join("Cache");
                let program_data_cache = self
                    .program_data_root
                    .join("Microsoft")
                    .join("Windows")
                    .join("DeliveryOptimization")
                    .join("Cache");
                let sc_exe = self.system_exe("sc.exe");
                let display_primary = normalize_display_path(&network_service_cache);
                let mut previews = vec![
                    format!("{sc_exe} stop DoSvc"),
                    format!("clean directory contents: {display_primary}"),
                ];
                if program_data_cache.exists() {
                    let display_secondary = normalize_display_path(&program_data_cache);
                    previews.push(format!("clean directory contents: {display_secondary}"));
                }
                previews.push(format!("{sc_exe} start DoSvc"));
                let cache_dirs = vec![network_service_cache, program_data_cache];
                Ok(ValidatedCommandPlan {
                    template_id: tid.to_string(),
                    requires_elevation,
                    target_summary: display_primary,
                    preview_commands: previews,
                    invocations: Vec::new(),
                    mode: CommandExecutionMode::WindowsDeliveryOptimizationClean { cache_dirs },
                })
            }
            CommandTemplate::WindowsSearchRebuild => {
                let search_data_dir = self
                    .program_data_root
                    .join("Microsoft")
                    .join("Search")
                    .join("Data")
                    .join("Applications")
                    .join("Windows");
                let sc_exe = self.system_exe("sc.exe");
                let display_dir = normalize_display_path(&search_data_dir);
                let previews = vec![
                    format!("{sc_exe} qc WSearch (记录原启动模式并临时禁用，防止删除期间被 COM 自动拉起)"),
                    format!("{sc_exe} stop WSearch (等待 SearchIndexer 完整落盘退出)"),
                    format!(
                        "remove Windows.edb / Windows.db (-wal/-shm/-journal) in {display_dir}"
                    ),
                    format!("{sc_exe} config WSearch start= <原启动模式> && {sc_exe} start WSearch"),
                ];
                Ok(ValidatedCommandPlan {
                    template_id: tid.to_string(),
                    requires_elevation,
                    target_summary: display_dir,
                    preview_commands: previews,
                    invocations: Vec::new(),
                    mode: CommandExecutionMode::WindowsSearchRebuild { search_data_dir },
                })
            }
            CommandTemplate::EmptyRecycleBin { volume } => {
                let clean_vol = match volume {
                    Some(raw) => Some(validate_drive_letter(raw, tid, "volume")?),
                    None => None,
                };
                let target = match &clean_vol {
                    Some(v) => format!(r"{v}\$Recycle.Bin"),
                    None => "All local Recycle Bins".to_string(),
                };
                let preview = match &clean_vol {
                    Some(v) => format!(r#"shell32.dll::SHEmptyRecycleBinW("{v}\")"#),
                    None => "shell32.dll::SHEmptyRecycleBinW(NULL)".to_string(),
                };
                Ok(ValidatedCommandPlan {
                    template_id: tid.to_string(),
                    requires_elevation,
                    target_summary: target,
                    preview_commands: vec![preview],
                    invocations: Vec::new(),
                    mode: CommandExecutionMode::NativeRecycleBin { volume: clean_vol },
                })
            }
            CommandTemplate::WofCompactUser(req) | CommandTemplate::WofCompactPrivileged(req) => {
                let privileged = matches!(template, CommandTemplate::WofCompactPrivileged(_));
                let compact_hint = resolve_system32_compact_exe(&self.windows_root, tid).ok();
                let validated = validate_wof_batch_request(
                    req,
                    tid,
                    &self.guard,
                    privileged,
                    false,
                    compact_hint.as_deref(),
                )?;
                let op_name = match validated.mode {
                    WofCompactMode::Compress => {
                        format!(
                            "FSCTL_SET_EXTERNAL_BACKING ({})",
                            validated.algorithm.as_str()
                        )
                    }
                    WofCompactMode::Decompress => "FSCTL_DELETE_EXTERNAL_BACKING".to_string(),
                };
                let preview = format!(
                    "{op_name} on {} ({} file(s), fallback={})",
                    validated.normalized_root,
                    validated.normalized_entries.len(),
                    validated.allow_compact_fallback
                );
                Ok(ValidatedCommandPlan {
                    template_id: tid.to_string(),
                    requires_elevation,
                    target_summary: format!(
                        "{} ({} file(s))",
                        validated.normalized_root,
                        validated.normalized_entries.len()
                    ),
                    preview_commands: vec![preview],
                    invocations: Vec::new(),
                    mode: CommandExecutionMode::WofCompactBatch {
                        request: req.clone(),
                        privileged,
                    },
                })
            }
            CommandTemplate::MsixMovePackage(req) => {
                if req.probe_only {
                    return Ok(ValidatedCommandPlan {
                        template_id: tid.to_string(),
                        requires_elevation,
                        target_summary: "MSIX PackageManager runtime feasibility probe".to_string(),
                        preview_commands: vec![
                            "Windows.Management.Deployment.PackageManager::FindPackageVolumes() / GetDefaultPackageVolume()".to_string(),
                        ],
                        invocations: Vec::new(),
                        mode: CommandExecutionMode::MsixNativeMove {
                            request: req.clone(),
                        },
                    });
                }
                let full_name = validate_msix_package_full_name(&req.package_full_name)?;
                let target_vol = validate_msix_target_volume(&req.target_volume)?;
                let mut previews = Vec::new();
                if req.add_package_volume_if_missing {
                    previews.push(format!(
                        "PackageManager::AddPackageVolumeAsync(\"{target_vol}\\\\\") [if unregistered]"
                    ));
                }
                previews.push(format!(
                    "PackageManager::MovePackageToVolumeAsync(\"{full_name}\", DeploymentOptions::None, {target_vol})"
                ));
                Ok(ValidatedCommandPlan {
                    template_id: tid.to_string(),
                    requires_elevation,
                    target_summary: format!("{full_name} -> {target_vol}"),
                    preview_commands: previews,
                    invocations: Vec::new(),
                    mode: CommandExecutionMode::MsixNativeMove {
                        request: MsixMoveRequest {
                            package_full_name: full_name,
                            target_volume: target_vol,
                            add_package_volume_if_missing: req.add_package_volume_if_missing,
                            probe_only: false,
                        },
                    },
                })
            }
        }
    }

    /// Validates and executes a whitelisted [`CommandTemplate`], appending an immutable
    /// [`AuditActionType::CommandExec`] record to `audit` on both success and failure.
    pub fn execute(
        &self,
        template: &CommandTemplate,
        audit: Option<&mut AuditLogStore>,
    ) -> Result<CommandExecutionReport, ActionError> {
        self.execute_with_progress_and_cancel(template, audit, None, &mut |_| {})
    }

    /// Variant of [`Self::execute`] supporting streaming [`ActionProgress`] events and cooperative
    /// [`CancelToken`] cancellation (Spec 05 §5.4).
    pub fn execute_with_progress_and_cancel<F>(
        &self,
        template: &CommandTemplate,
        audit: Option<&mut AuditLogStore>,
        cancel: Option<&CancelToken>,
        on_progress: &mut F,
    ) -> Result<CommandExecutionReport, ActionError>
    where
        F: FnMut(ActionProgress),
    {
        let tid = template.template_id();
        let plan = match self.plan(template) {
            Ok(p) => p,
            Err(err) => {
                if let Some(store) = audit {
                    let _ = store.append(&NewAuditLog::failure(
                        AuditActionType::CommandExec,
                        tid,
                        format!("validation blocked template '{tid}': {err}"),
                    ));
                }
                return Err(err);
            }
        };

        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ActionError::Cancelled {
                phase: "preflight".to_string(),
                message: "命令执行在开始前已取消".to_string(),
            });
        }

        let result = match &plan.mode {
            CommandExecutionMode::ProcessSteps => {
                on_progress(ActionProgress {
                    phase: "running".to_string(),
                    phase_label: format!("正在执行官方命令：{tid}"),
                    files_done: 0,
                    files_total: Some(plan.invocations.len() as u64),
                    bytes_done: 0,
                    bytes_total: None,
                    percent: None,
                    cancellable: false,
                    current_item: Some(plan.target_summary.clone()),
                });
                let res = self.exec_process_steps(tid, &plan);
                if res.is_ok() {
                    on_progress(ActionProgress {
                        phase: "done".to_string(),
                        phase_label: "官方命令执行完成".to_string(),
                        files_done: plan.invocations.len() as u64,
                        files_total: Some(plan.invocations.len() as u64),
                        bytes_done: 0,
                        bytes_total: None,
                        percent: Some(100),
                        cancellable: false,
                        current_item: None,
                    });
                }
                res
            }
            CommandExecutionMode::PnputilDeleteBatch => {
                on_progress(ActionProgress {
                    phase: "running".to_string(),
                    phase_label: "正在清理选中的旧驱动包".to_string(),
                    files_done: 0,
                    files_total: Some(plan.invocations.len() as u64),
                    bytes_done: 0,
                    bytes_total: None,
                    percent: None,
                    cancellable: false,
                    current_item: Some(plan.target_summary.clone()),
                });
                let res = self.exec_pnputil_delete_batch(tid, &plan);
                if res.is_ok() {
                    on_progress(ActionProgress {
                        phase: "done".to_string(),
                        phase_label: "驱动包清理完成".to_string(),
                        files_done: plan.invocations.len() as u64,
                        files_total: Some(plan.invocations.len() as u64),
                        bytes_done: 0,
                        bytes_total: None,
                        percent: Some(100),
                        cancellable: false,
                        current_item: None,
                    });
                }
                res
            }
            CommandExecutionMode::NativeVirtDisk {
                vhdx_path,
                shutdown_wsl_first,
                allow_diskpart_fallback,
            } => self.exec_compact_vhdx_with_progress_and_cancel(
                tid,
                &plan,
                vhdx_path,
                *shutdown_wsl_first,
                *allow_diskpart_fallback,
                cancel,
                on_progress,
            ),
            CommandExecutionMode::WindowsUpdateCacheClean { download_dir } => {
                on_progress(ActionProgress {
                    phase: "running".to_string(),
                    phase_label: "正在安全维护 Windows Update 缓存（不可中断）".to_string(),
                    files_done: 0,
                    files_total: None,
                    bytes_done: 0,
                    bytes_total: None,
                    percent: None,
                    cancellable: false,
                    current_item: Some(plan.target_summary.clone()),
                });
                let res = self.exec_windows_update_clean(tid, &plan, download_dir);
                if res.is_ok() {
                    on_progress(ActionProgress {
                        phase: "done".to_string(),
                        phase_label: "Windows Update 缓存维护完成".to_string(),
                        files_done: 0,
                        files_total: None,
                        bytes_done: 0,
                        bytes_total: None,
                        percent: Some(100),
                        cancellable: false,
                        current_item: None,
                    });
                }
                res
            }
            CommandExecutionMode::WindowsDeliveryOptimizationClean { cache_dirs } => {
                on_progress(ActionProgress {
                    phase: "running".to_string(),
                    phase_label: "正在安全清理传递优化缓存（不可中断）".to_string(),
                    files_done: 0,
                    files_total: None,
                    bytes_done: 0,
                    bytes_total: None,
                    percent: None,
                    cancellable: false,
                    current_item: Some(plan.target_summary.clone()),
                });
                let res = self.exec_windows_delivery_optimization_clean(tid, &plan, cache_dirs);
                if res.is_ok() {
                    on_progress(ActionProgress {
                        phase: "done".to_string(),
                        phase_label: "传递优化缓存清理完成".to_string(),
                        files_done: 0,
                        files_total: None,
                        bytes_done: 0,
                        bytes_total: None,
                        percent: Some(100),
                        cancellable: false,
                        current_item: None,
                    });
                }
                res
            }
            CommandExecutionMode::WindowsSearchRebuild { search_data_dir } => {
                on_progress(ActionProgress {
                    phase: "running".to_string(),
                    phase_label: "正在安全重建 Windows 搜索索引（不可中断）".to_string(),
                    files_done: 0,
                    files_total: None,
                    bytes_done: 0,
                    bytes_total: None,
                    percent: None,
                    cancellable: false,
                    current_item: Some(plan.target_summary.clone()),
                });
                let res = self.exec_windows_search_rebuild(tid, &plan, search_data_dir);
                if res.is_ok() {
                    on_progress(ActionProgress {
                        phase: "done".to_string(),
                        phase_label: "Windows 搜索索引重建完成".to_string(),
                        files_done: 0,
                        files_total: None,
                        bytes_done: 0,
                        bytes_total: None,
                        percent: Some(100),
                        cancellable: false,
                        current_item: None,
                    });
                }
                res
            }
            CommandExecutionMode::NativeRecycleBin { volume } => {
                on_progress(ActionProgress {
                    phase: "running".to_string(),
                    phase_label: "正在清空回收站".to_string(),
                    files_done: 0,
                    files_total: None,
                    bytes_done: 0,
                    bytes_total: None,
                    percent: None,
                    cancellable: false,
                    current_item: Some(plan.target_summary.clone()),
                });
                let res = self.exec_empty_recycle_bin(tid, &plan, volume.as_deref());
                if res.is_ok() {
                    on_progress(ActionProgress {
                        phase: "done".to_string(),
                        phase_label: "回收站已清空".to_string(),
                        files_done: 0,
                        files_total: None,
                        bytes_done: 0,
                        bytes_total: None,
                        percent: Some(100),
                        cancellable: false,
                        current_item: None,
                    });
                }
                res
            }
            CommandExecutionMode::WofCompactBatch {
                request,
                privileged,
            } => self.exec_wof_compact_batch(tid, &plan, request, *privileged, cancel, on_progress),
            CommandExecutionMode::MsixNativeMove { .. } => {
                // Fail closed: MSIX native volume move must NEVER execute from an unverified
                // CommandExecutor without an explicit `MsixRuntimeBackendContext::ElevatedSameUser`
                // check (enforced by Helper IPC server or desktop elevated same-user runner).
                Err(ActionError::MsixRequiresSameUserElevation {
                    reason: MSIX_ELEVATION_REQUIRED_GUIDANCE.to_string(),
                })
            }
        };

        match result {
            Ok(report) => {
                if let Some(store) = audit {
                    let detail = format!(
                        "template={} steps={} reclaimed={} warnings={}",
                        report.template_id,
                        report.steps.len(),
                        report.reclaimed_bytes,
                        report.warnings.len()
                    );
                    let _ = store.append(&NewAuditLog::success(
                        AuditActionType::CommandExec,
                        report.target_summary.clone(),
                        detail,
                        report.reclaimed_bytes,
                    ));
                }
                Ok(report)
            }
            Err(err) => {
                if let Some(store) = audit {
                    let _ = store.append(&NewAuditLog::failure(
                        AuditActionType::CommandExec,
                        plan.target_summary.clone(),
                        format!("template={tid} failed: {err}"),
                    ));
                }
                Err(err)
            }
        }
    }

    fn exec_process_steps(
        &self,
        tid: &'static str,
        plan: &ValidatedCommandPlan,
    ) -> Result<CommandExecutionReport, ActionError> {
        let mut steps = Vec::with_capacity(plan.invocations.len());
        let mut warnings = Vec::new();
        for inv in &plan.invocations {
            let output = self.runner.run(tid, inv)?;
            if output.exit_code != 0 && inv.allow_nonzero_exit {
                warnings.push(format!(
                    "step '{}' exited with tolerated code {}",
                    inv.step_label, output.exit_code
                ));
            }
            steps.push(CommandStepResult {
                step_label: inv.step_label.clone(),
                command_preview: inv.display_preview(),
                exit_code: Some(output.exit_code),
                stdout: output.stdout,
                stderr: output.stderr,
                success: output.exit_code == 0 || inv.allow_nonzero_exit,
            });
        }
        Ok(CommandExecutionReport {
            template_id: plan.template_id.clone(),
            target_summary: plan.target_summary.clone(),
            requires_elevation: plan.requires_elevation,
            reclaimed_bytes: 0,
            steps,
            vhdx_stats: None,
            wof_report: None,
            msix_outcome: None,
            warnings,
        })
    }

    fn exec_pnputil_delete_batch(
        &self,
        tid: &'static str,
        plan: &ValidatedCommandPlan,
    ) -> Result<CommandExecutionReport, ActionError> {
        let mut steps = Vec::with_capacity(plan.invocations.len());
        let mut warnings = Vec::new();
        let mut succeeded_count = 0usize;
        let mut soft_skipped_count = 0usize;
        let mut first_hard_error: Option<(String, i32, String, String)> = None;

        for inv in &plan.invocations {
            let inf_name = inv
                .args
                .get(1)
                .cloned()
                .unwrap_or_else(|| inv.step_label.clone());
            let output = self.runner.run(tid, inv)?;
            let code = output.exit_code;

            match classify_pnputil_exit_code(code) {
                PnputilOutcome::Success => {
                    succeeded_count += 1;
                    steps.push(CommandStepResult {
                        step_label: inv.step_label.clone(),
                        command_preview: inv.display_preview(),
                        exit_code: Some(code),
                        stdout: output.stdout,
                        stderr: output.stderr,
                        success: true,
                    });
                }
                PnputilOutcome::SuccessRebootRequired => {
                    succeeded_count += 1;
                    warnings.push(format!(
                        "{inf_name} 已标记移除，重启系统后将彻底生效（exit=3010）。"
                    ));
                    steps.push(CommandStepResult {
                        step_label: inv.step_label.clone(),
                        command_preview: inv.display_preview(),
                        exit_code: Some(code),
                        stdout: output.stdout,
                        stderr: output.stderr,
                        success: true,
                    });
                }
                PnputilOutcome::SkippedInUse => {
                    soft_skipped_count += 1;
                    let reason = "正被系统、打印机或设备引用，Windows 已安全跳过（未强制删除）";
                    warnings.push(format!("{inf_name} {reason}（0x{:08X}）。", code as u32));
                    let detail_stderr = if output.stderr.trim().is_empty() {
                        reason.to_string()
                    } else {
                        output.stderr
                    };
                    steps.push(CommandStepResult {
                        step_label: inv.step_label.clone(),
                        command_preview: inv.display_preview(),
                        exit_code: Some(code),
                        stdout: output.stdout,
                        stderr: detail_stderr,
                        success: false,
                    });
                }
                PnputilOutcome::SkippedNotFound => {
                    soft_skipped_count += 1;
                    let reason = "驱动包已不存在或已被移除，已跳过";
                    warnings.push(format!("{inf_name} {reason}（0x{:08X}）。", code as u32));
                    let detail_stderr = if output.stderr.trim().is_empty() {
                        reason.to_string()
                    } else {
                        output.stderr
                    };
                    steps.push(CommandStepResult {
                        step_label: inv.step_label.clone(),
                        command_preview: inv.display_preview(),
                        exit_code: Some(code),
                        stdout: output.stdout,
                        stderr: detail_stderr,
                        success: false,
                    });
                }
                PnputilOutcome::HardFailure(reason_zh) => {
                    let hint = extract_pnputil_output_hint(&output.stderr, &output.stdout);
                    let readable = match &hint {
                        Some(h) => format!("{reason_zh}（0x{:08X}：{h}）", code as u32),
                        None => format!("{reason_zh}（0x{:08X}）", code as u32),
                    };
                    warnings.push(format!("{inf_name} 清理失败：{readable}"));
                    if first_hard_error.is_none() {
                        first_hard_error = Some((
                            inv.program.clone(),
                            code,
                            hint.unwrap_or_else(|| output.stderr.clone()),
                            format!("{inf_name}：{readable}"),
                        ));
                    }
                    let detail_stderr = if output.stderr.trim().is_empty() {
                        readable
                    } else {
                        output.stderr
                    };
                    steps.push(CommandStepResult {
                        step_label: inv.step_label.clone(),
                        command_preview: inv.display_preview(),
                        exit_code: Some(code),
                        stdout: output.stdout,
                        stderr: detail_stderr,
                        success: false,
                    });
                }
            }
        }

        if succeeded_count == 0 && soft_skipped_count == 0 {
            if let Some((program, exit_code, stderr, message)) = first_hard_error {
                return Err(ActionError::CommandExecutionFailed {
                    template_id: tid,
                    program,
                    exit_code: Some(exit_code),
                    stderr,
                    message,
                });
            }
        }

        Ok(CommandExecutionReport {
            template_id: plan.template_id.clone(),
            target_summary: plan.target_summary.clone(),
            requires_elevation: plan.requires_elevation,
            reclaimed_bytes: 0,
            steps,
            vhdx_stats: None,
            wof_report: None,
            msix_outcome: None,
            warnings,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_compact_vhdx_with_progress_and_cancel<F>(
        &self,
        tid: &'static str,
        plan: &ValidatedCommandPlan,
        vhdx_path: &Path,
        shutdown_wsl_first: bool,
        allow_diskpart_fallback: bool,
        cancel: Option<&CancelToken>,
        on_progress: &mut F,
    ) -> Result<CommandExecutionReport, ActionError>
    where
        F: FnMut(ActionProgress),
    {
        let mut steps = Vec::new();
        let mut warnings = Vec::new();
        let display_path = normalize_display_path(vhdx_path);

        if shutdown_wsl_first {
            if cancel.is_some_and(CancelToken::is_cancelled) {
                on_progress(ActionProgress {
                    phase: "cancelled".to_string(),
                    phase_label: "已取消虚拟盘压缩".to_string(),
                    files_done: 0,
                    files_total: None,
                    bytes_done: 0,
                    bytes_total: None,
                    percent: None,
                    cancellable: false,
                    current_item: Some(display_path),
                });
                return Err(ActionError::Cancelled {
                    phase: "shutting_down_wsl".to_string(),
                    message: "虚拟盘压缩在关闭 WSL 前已取消".to_string(),
                });
            }
            on_progress(ActionProgress {
                phase: "shutting_down_wsl".to_string(),
                phase_label: "正在安全关闭 WSL2 实例以释放虚拟盘句柄".to_string(),
                files_done: 0,
                files_total: None,
                bytes_done: 0,
                bytes_total: None,
                percent: None,
                cancellable: true,
                current_item: Some(display_path.clone()),
            });
            for inv in &plan.invocations {
                let output = self.runner.run(tid, inv)?;
                if output.exit_code != 0 {
                    if is_wsl_no_running_or_installed_message(&output.stdout, &output.stderr) {
                        warnings.push(format!(
                            "wsl --shutdown exited with code {} (no running or installed WSL distributions)",
                            output.exit_code
                        ));
                        steps.push(CommandStepResult {
                            step_label: inv.step_label.clone(),
                            command_preview: inv.display_preview(),
                            exit_code: Some(output.exit_code),
                            stdout: output.stdout,
                            stderr: output.stderr,
                            success: true,
                        });
                    } else {
                        steps.push(CommandStepResult {
                            step_label: inv.step_label.clone(),
                            command_preview: inv.display_preview(),
                            exit_code: Some(output.exit_code),
                            stdout: output.stdout.clone(),
                            stderr: output.stderr.clone(),
                            success: false,
                        });
                        return Err(ActionError::CommandExecutionFailed {
                            template_id: tid,
                            program: inv.program.clone(),
                            exit_code: Some(output.exit_code),
                            stderr: output.stderr,
                            message: format!(
                                "WSL 停机命令返回非零退出码 ({})，已中止虚拟盘压缩以防数据损坏",
                                output.exit_code
                            ),
                        });
                    }
                } else {
                    steps.push(CommandStepResult {
                        step_label: inv.step_label.clone(),
                        command_preview: inv.display_preview(),
                        exit_code: Some(output.exit_code),
                        stdout: output.stdout,
                        stderr: output.stderr,
                        success: true,
                    });
                }
            }
        }

        if cancel.is_some_and(CancelToken::is_cancelled) {
            on_progress(ActionProgress {
                phase: "cancelled".to_string(),
                phase_label: "已取消虚拟盘压缩".to_string(),
                files_done: 0,
                files_total: None,
                bytes_done: 0,
                bytes_total: None,
                percent: None,
                cancellable: false,
                current_item: Some(display_path),
            });
            return Err(ActionError::Cancelled {
                phase: "verifying_lock".to_string(),
                message: "虚拟盘压缩在占用复验前已取消".to_string(),
            });
        }

        // Spec 08 §5.4 #4: ALL `.vhdx` compaction entries (regardless of `shutdown_wsl_first`)
        // MUST independently verify the target `.vhdx` is unlocked via Restart Manager + exclusive
        // open polling before calling `CompactVirtualDisk` or `diskpart`.
        on_progress(ActionProgress {
            phase: "verifying_lock".to_string(),
            phase_label: "正在复验虚拟盘无进程占用（最多 10 秒）".to_string(),
            files_done: 0,
            files_total: None,
            bytes_done: 0,
            bytes_total: None,
            percent: None,
            cancellable: true,
            current_item: Some(display_path.clone()),
        });
        if let Err(err) = self.vhdx_lock_verifier.verify_unlocked(vhdx_path, cancel) {
            if matches!(err, ActionError::Cancelled { .. }) {
                on_progress(ActionProgress {
                    phase: "cancelled".to_string(),
                    phase_label: "已取消虚拟盘压缩".to_string(),
                    files_done: 0,
                    files_total: None,
                    bytes_done: 0,
                    bytes_total: None,
                    percent: None,
                    cancellable: false,
                    current_item: Some(display_path),
                });
            }
            return Err(err);
        }

        if cancel.is_some_and(CancelToken::is_cancelled) {
            on_progress(ActionProgress {
                phase: "cancelled".to_string(),
                phase_label: "已取消虚拟盘压缩".to_string(),
                files_done: 0,
                files_total: None,
                bytes_done: 0,
                bytes_total: None,
                percent: None,
                cancellable: false,
                current_item: Some(display_path),
            });
            return Err(ActionError::Cancelled {
                phase: "compacting_pass1".to_string(),
                message: "虚拟盘压缩在启动前已取消".to_string(),
            });
        }

        let bytes_before = measure_file_physical_bytes(vhdx_path);

        match self.vhdx_compactor.compact_native_with_progress_and_cancel(
            vhdx_path,
            cancel,
            on_progress,
        ) {
            Ok(stats) => {
                steps.push(CommandStepResult {
                    step_label: "Compact virtual disk via native virtdisk.dll".to_string(),
                    command_preview: format!(
                        "virtdisk.dll::CompactVirtualDisk(\"{}\")",
                        normalize_display_path(vhdx_path)
                    ),
                    exit_code: Some(0),
                    stdout: format!(
                        "before={} after={} reclaimed={}",
                        stats.bytes_before, stats.bytes_after, stats.reclaimed_bytes
                    ),
                    stderr: String::new(),
                    success: true,
                });
                let reclaimed = stats.reclaimed_bytes;
                on_progress(ActionProgress {
                    phase: "done".to_string(),
                    phase_label: "虚拟盘压缩已完成".to_string(),
                    files_done: 1,
                    files_total: Some(1),
                    bytes_done: stats.bytes_after,
                    bytes_total: Some(stats.bytes_before),
                    percent: Some(100),
                    cancellable: false,
                    current_item: Some(display_path),
                });
                Ok(CommandExecutionReport {
                    template_id: plan.template_id.clone(),
                    target_summary: plan.target_summary.clone(),
                    requires_elevation: plan.requires_elevation,
                    reclaimed_bytes: reclaimed,
                    steps,
                    vhdx_stats: Some(stats),
                    wof_report: None,
                    msix_outcome: None,
                    warnings,
                })
            }
            Err(VhdxCompactError::Cancelled { phase, message }) => {
                on_progress(ActionProgress {
                    phase: "cancelled".to_string(),
                    phase_label: "虚拟盘压缩已安全取消并卸载句柄".to_string(),
                    files_done: 0,
                    files_total: None,
                    bytes_done: 0,
                    bytes_total: Some(bytes_before),
                    percent: None,
                    cancellable: false,
                    current_item: Some(display_path),
                });
                Err(ActionError::Cancelled { phase, message })
            }
            Err(VhdxCompactError::Failed(primary_err)) => {
                if !allow_diskpart_fallback {
                    return Err(ActionError::VhdxCompactionFailed {
                        path: vhdx_path.to_path_buf(),
                        primary_error: primary_err,
                        fallback_error: None,
                    });
                }

                // Honor cancellation BEFORE launching non-cancellable `diskpart.exe`.
                if cancel.is_some_and(CancelToken::is_cancelled) {
                    on_progress(ActionProgress {
                        phase: "cancelled".to_string(),
                        phase_label: "已取消虚拟盘压缩".to_string(),
                        files_done: 0,
                        files_total: None,
                        bytes_done: 0,
                        bytes_total: Some(bytes_before),
                        percent: None,
                        cancellable: false,
                        current_item: Some(display_path),
                    });
                    return Err(ActionError::Cancelled {
                        phase: "diskpart_fallback".to_string(),
                        message: "虚拟盘压缩在切换 diskpart 兜底前已取消".to_string(),
                    });
                }

                // Re-verify lock-free right before launching non-cancellable `diskpart.exe`
                // so a lock acquired during or after `virtdisk.dll` failure cannot slip through.
                self.vhdx_lock_verifier.verify_unlocked(vhdx_path, cancel)?;

                warnings.push(format!(
                    "virtdisk.dll native compaction failed ({primary_err}); attempting diskpart fallback"
                ));

                // Spec 05 §5.4: `diskpart` fallback is strictly non-cancellable; NEVER force-kill
                // an active `diskpart.exe` writing a virtual disk or leave a VHDX attached.
                on_progress(ActionProgress {
                    phase: "diskpart_fallback".to_string(),
                    phase_label: "正在通过 diskpart 兜底压缩虚拟盘（不可中断）".to_string(),
                    files_done: 0,
                    files_total: None,
                    bytes_done: 0,
                    bytes_total: Some(bytes_before),
                    percent: None,
                    cancellable: false,
                    current_item: Some(display_path.clone()),
                });

                let script_text = build_diskpart_compact_script(vhdx_path)?;
                let script_guard = TempScriptGuard::write_temp(&script_text)?;
                let inv = ProcessInvocation {
                    program: self.system_exe("diskpart.exe"),
                    args: vec![
                        "/s".to_string(),
                        normalize_display_path(script_guard.path()),
                    ],
                    step_label: "Compact virtual disk via diskpart fallback".to_string(),
                    allow_nonzero_exit: false,
                };

                match self.runner.run(tid, &inv) {
                    Ok(output) => {
                        let bytes_after = measure_file_physical_bytes(vhdx_path);
                        let reclaimed = bytes_before.saturating_sub(bytes_after);
                        let stats = VhdxCompactionStats {
                            path: vhdx_path.to_path_buf(),
                            bytes_before,
                            bytes_after,
                            reclaimed_bytes: reclaimed,
                            engine: VhdxCompactionEngine::DiskpartFallback,
                            fallback_reason: Some(primary_err),
                        };
                        steps.push(CommandStepResult {
                            step_label: inv.step_label.clone(),
                            command_preview: inv.display_preview(),
                            exit_code: Some(output.exit_code),
                            stdout: output.stdout,
                            stderr: output.stderr,
                            success: true,
                        });
                        on_progress(ActionProgress {
                            phase: "done".to_string(),
                            phase_label: "虚拟盘压缩已完成（diskpart 兜底）".to_string(),
                            files_done: 1,
                            files_total: Some(1),
                            bytes_done: bytes_after,
                            bytes_total: Some(bytes_before),
                            percent: Some(100),
                            cancellable: false,
                            current_item: Some(display_path),
                        });
                        Ok(CommandExecutionReport {
                            template_id: plan.template_id.clone(),
                            target_summary: plan.target_summary.clone(),
                            requires_elevation: plan.requires_elevation,
                            reclaimed_bytes: reclaimed,
                            steps,
                            vhdx_stats: Some(stats),
                            wof_report: None,
                            msix_outcome: None,
                            warnings,
                        })
                    }
                    Err(fb_err) => Err(ActionError::VhdxCompactionFailed {
                        path: vhdx_path.to_path_buf(),
                        primary_error: primary_err,
                        fallback_error: Some(fb_err.to_string()),
                    }),
                }
            }
        }
    }

    fn exec_windows_update_clean(
        &self,
        tid: &'static str,
        plan: &ValidatedCommandPlan,
        download_dir: &Path,
    ) -> Result<CommandExecutionReport, ActionError> {
        let sc_exe = self.system_exe("sc.exe");
        let mut steps = Vec::new();
        let mut warnings = Vec::new();

        let mut stopped_services: Vec<&str> = Vec::new();
        for svc in ["wuauserv", "bits"] {
            let stop_inv = ProcessInvocation {
                program: sc_exe.clone(),
                args: vec!["stop".to_string(), svc.to_string()],
                step_label: format!("Stop Windows service {svc}"),
                allow_nonzero_exit: true,
            };
            let output = match self.runner.run(tid, &stop_inv) {
                Ok(out) => out,
                Err(stop_err) => {
                    // Never leave previously stopped services (e.g. `wuauserv`) stranded if
                    // stopping a subsequent service (`bits`) returns an error.
                    for prev_svc in stopped_services.iter().rev() {
                        let restart_inv = ProcessInvocation {
                            program: sc_exe.clone(),
                            args: vec!["start".to_string(), (*prev_svc).to_string()],
                            step_label: format!("Restart Windows service {prev_svc}"),
                            allow_nonzero_exit: true,
                        };
                        let _ = self.runner.run(tid, &restart_inv);
                    }
                    return Err(stop_err);
                }
            };
            stopped_services.push(svc);
            if output.exit_code != 0 {
                warnings.push(format!(
                    "service '{svc}' stop returned code {} (may already be stopped)",
                    output.exit_code
                ));
            } else {
                self.wait_for_service_stopped_if_pending(
                    tid,
                    &sc_exe,
                    svc,
                    &output.stdout,
                    &mut warnings,
                );
            }
            steps.push(CommandStepResult {
                step_label: stop_inv.step_label.clone(),
                command_preview: stop_inv.display_preview(),
                exit_code: Some(output.exit_code),
                stdout: output.stdout,
                stderr: output.stderr,
                // REV-R1-040: `sc stop` only succeeds on 0 (stopped) or 1062 (service not started).
                success: output.exit_code == 0 || output.exit_code == 1062,
            });
        }

        let clean_res = clean_directory_children_best_effort(download_dir);

        // Always restart services even if cleanup hit an error.
        for svc in ["bits", "wuauserv"] {
            let start_inv = ProcessInvocation {
                program: sc_exe.clone(),
                args: vec!["start".to_string(), svc.to_string()],
                step_label: format!("Restart Windows service {svc}"),
                allow_nonzero_exit: true,
            };
            match self.runner.run(tid, &start_inv) {
                Ok(output) => {
                    if output.exit_code != 0 {
                        warnings.push(format!(
                            "service '{svc}' start returned code {}",
                            output.exit_code
                        ));
                    }
                    steps.push(CommandStepResult {
                        step_label: start_inv.step_label.clone(),
                        command_preview: start_inv.display_preview(),
                        exit_code: Some(output.exit_code),
                        stdout: output.stdout,
                        stderr: output.stderr,
                        // REV-R1-040: Reflect real `sc start` exit status instead of hardcoding `true`.
                        success: output.exit_code == 0,
                    });
                }
                Err(err) => {
                    warnings.push(format!("failed to restart service '{svc}': {err}"));
                }
            }
        }

        let (reclaimed_bytes, skipped) = clean_res?;
        warnings.extend(skipped);
        steps.push(CommandStepResult {
            step_label: "Clean SoftwareDistribution\\Download contents".to_string(),
            command_preview: format!(
                "clean directory contents: {}",
                normalize_display_path(download_dir)
            ),
            exit_code: Some(0),
            stdout: format!("reclaimed={reclaimed_bytes}"),
            stderr: String::new(),
            success: true,
        });

        Ok(CommandExecutionReport {
            template_id: plan.template_id.clone(),
            target_summary: plan.target_summary.clone(),
            requires_elevation: plan.requires_elevation,
            reclaimed_bytes,
            steps,
            vhdx_stats: None,
            wof_report: None,
            msix_outcome: None,
            warnings,
        })
    }

    fn exec_windows_delivery_optimization_clean(
        &self,
        tid: &'static str,
        plan: &ValidatedCommandPlan,
        cache_dirs: &[PathBuf],
    ) -> Result<CommandExecutionReport, ActionError> {
        let sc_exe = self.system_exe("sc.exe");
        let mut steps = Vec::new();
        let mut warnings = Vec::new();

        let stop_inv = ProcessInvocation {
            program: sc_exe.clone(),
            args: vec!["stop".to_string(), "DoSvc".to_string()],
            step_label: "Stop Windows Delivery Optimization service (DoSvc)".to_string(),
            allow_nonzero_exit: true,
        };
        let stop_out = self.runner.run(tid, &stop_inv)?;
        if stop_out.exit_code != 0 {
            warnings.push(format!(
                "service 'DoSvc' stop returned code {} (may already be stopped)",
                stop_out.exit_code
            ));
        } else {
            self.wait_for_service_stopped_if_pending(
                tid,
                &sc_exe,
                "DoSvc",
                &stop_out.stdout,
                &mut warnings,
            );
        }
        steps.push(CommandStepResult {
            step_label: stop_inv.step_label.clone(),
            command_preview: stop_inv.display_preview(),
            exit_code: Some(stop_out.exit_code),
            stdout: stop_out.stdout,
            stderr: stop_out.stderr,
            success: stop_out.exit_code == 0 || stop_out.exit_code == 1062,
        });

        let mut total_reclaimed = 0u64;
        let mut clean_err: Option<ActionError> = None;
        for dir in cache_dirs {
            match clean_directory_children_best_effort(dir) {
                Ok((reclaimed, skipped)) => {
                    total_reclaimed = total_reclaimed.saturating_add(reclaimed);
                    warnings.extend(skipped);
                }
                Err(err) => {
                    if clean_err.is_none() {
                        clean_err = Some(err);
                    }
                }
            }
        }

        // Always restart DoSvc even if cleanup hit an error.
        let start_inv = ProcessInvocation {
            program: sc_exe.clone(),
            args: vec!["start".to_string(), "DoSvc".to_string()],
            step_label: "Restart Windows Delivery Optimization service (DoSvc)".to_string(),
            allow_nonzero_exit: true,
        };
        match self.runner.run(tid, &start_inv) {
            Ok(start_out) => {
                if start_out.exit_code != 0 && start_out.exit_code != 1056 {
                    warnings.push(format!(
                        "service 'DoSvc' start returned code {}",
                        start_out.exit_code
                    ));
                }
                steps.push(CommandStepResult {
                    step_label: start_inv.step_label.clone(),
                    command_preview: start_inv.display_preview(),
                    exit_code: Some(start_out.exit_code),
                    stdout: start_out.stdout,
                    stderr: start_out.stderr,
                    success: start_out.exit_code == 0 || start_out.exit_code == 1056,
                });
            }
            Err(err) => {
                warnings.push(format!("failed to restart service 'DoSvc': {err}"));
            }
        }

        if let Some(err) = clean_err {
            return Err(err);
        }

        steps.push(CommandStepResult {
            step_label: "Clean DeliveryOptimization\\Cache contents".to_string(),
            command_preview: format!("clean directory contents: {}", plan.target_summary),
            exit_code: Some(0),
            stdout: format!("reclaimed={total_reclaimed}"),
            stderr: String::new(),
            success: true,
        });

        Ok(CommandExecutionReport {
            template_id: plan.template_id.clone(),
            target_summary: plan.target_summary.clone(),
            requires_elevation: plan.requires_elevation,
            reclaimed_bytes: total_reclaimed,
            steps,
            vhdx_stats: None,
            wof_report: None,
            msix_outcome: None,
            warnings,
        })
    }

    fn exec_windows_search_rebuild(
        &self,
        tid: &'static str,
        plan: &ValidatedCommandPlan,
        search_data_dir: &Path,
    ) -> Result<CommandExecutionReport, ActionError> {
        let sc_exe = self.system_exe("sc.exe");
        let mut steps = Vec::new();
        let mut warnings = Vec::new();

        // 1. Inspect current WSearch start type and temporarily disable it during file removal so
        //    Windows Shell / SearchHost COM activation (`/Embedding`) cannot respawn
        //    `SearchIndexer.exe` mid-cleanup and re-lock `Windows.db` (os error 32).
        let qc_inv = ProcessInvocation {
            program: sc_exe.clone(),
            args: vec!["qc".to_string(), "WSearch".to_string()],
            step_label: "Query Windows Search service (WSearch) start configuration".to_string(),
            allow_nonzero_exit: true,
        };
        let original_start_type: Option<&'static str> = match self.runner.run(tid, &qc_inv) {
            Ok(out) if out.exit_code == 0 => parse_sc_start_type(&out.stdout),
            Ok(_) | Err(_) => None,
        };

        let mut temporarily_disabled = false;
        if let Some(orig) = original_start_type {
            if orig != "disabled" {
                let disable_inv = ProcessInvocation {
                    program: sc_exe.clone(),
                    args: vec![
                        "config".to_string(),
                        "WSearch".to_string(),
                        "start=".to_string(),
                        "disabled".to_string(),
                    ],
                    step_label: "Temporarily disable WSearch auto-restart during index reset"
                        .to_string(),
                    allow_nonzero_exit: true,
                };
                match self.runner.run(tid, &disable_inv) {
                    Ok(out) => {
                        let ok = out.exit_code == 0;
                        if ok {
                            temporarily_disabled = true;
                        } else {
                            warnings.push(format!(
                                "WSearch temporary disable returned code {}; continuing with stop",
                                out.exit_code
                            ));
                        }
                        steps.push(CommandStepResult {
                            step_label: disable_inv.step_label.clone(),
                            command_preview: disable_inv.display_preview(),
                            exit_code: Some(out.exit_code),
                            stdout: out.stdout,
                            stderr: out.stderr,
                            success: ok,
                        });
                    }
                    Err(err) => {
                        warnings.push(format!(
                            "failed to temporarily disable WSearch auto-restart: {err}"
                        ));
                    }
                }
            }
        }

        // 2. Stop WSearch and wait up to 15s for large SQLite `Windows.db` WAL checkpoint flush.
        let stop_inv = ProcessInvocation {
            program: sc_exe.clone(),
            args: vec!["stop".to_string(), "WSearch".to_string()],
            step_label: "Stop Windows Search service (WSearch)".to_string(),
            allow_nonzero_exit: true,
        };
        let stop_res = self.runner.run(tid, &stop_inv);
        let remove_res = match stop_res {
            Ok(stop_out) => {
                if stop_out.exit_code != 0 && stop_out.exit_code != 1062 {
                    warnings.push(format!(
                        "WSearch stop returned code {} (may already be stopped)",
                        stop_out.exit_code
                    ));
                } else if stop_out.exit_code == 0
                    && is_sc_state_pending_or_running(&stop_out.stdout)
                {
                    self.wait_for_service_stopped_with_timeout(
                        tid,
                        &sc_exe,
                        "WSearch",
                        60,
                        std::time::Duration::from_millis(250),
                        &mut warnings,
                    );
                }
                steps.push(CommandStepResult {
                    step_label: stop_inv.step_label.clone(),
                    command_preview: stop_inv.display_preview(),
                    exit_code: Some(stop_out.exit_code),
                    stdout: stop_out.stdout,
                    stderr: stop_out.stderr,
                    // REV-R1-040: `sc stop` only succeeds on 0 (stopped) or 1062 (service not started).
                    success: stop_out.exit_code == 0 || stop_out.exit_code == 1062,
                });

                remove_search_index_files(search_data_dir)
            }
            Err(stop_err) => Err(stop_err),
        };

        // 3. Unconditionally restore original start configuration and restart WSearch so Windows
        //    Search is never left disabled or stopped even if file removal failed.
        if temporarily_disabled {
            if let Some(orig) = original_start_type {
                let restore_inv = ProcessInvocation {
                    program: sc_exe.clone(),
                    args: vec![
                        "config".to_string(),
                        "WSearch".to_string(),
                        "start=".to_string(),
                        orig.to_string(),
                    ],
                    step_label: format!("Restore WSearch start type ({orig})"),
                    allow_nonzero_exit: true,
                };
                match self.runner.run(tid, &restore_inv) {
                    Ok(out) => {
                        if out.exit_code != 0 {
                            warnings.push(format!(
                                "WSearch start type restore ({orig}) returned code {}",
                                out.exit_code
                            ));
                        }
                        steps.push(CommandStepResult {
                            step_label: restore_inv.step_label.clone(),
                            command_preview: restore_inv.display_preview(),
                            exit_code: Some(out.exit_code),
                            stdout: out.stdout,
                            stderr: out.stderr,
                            success: out.exit_code == 0,
                        });
                    }
                    Err(err) => {
                        warnings.push(format!(
                            "failed to restore WSearch start type ({orig}): {err}"
                        ));
                    }
                }
            }
        }

        if original_start_type != Some("disabled") {
            let start_inv = ProcessInvocation {
                program: sc_exe,
                args: vec!["start".to_string(), "WSearch".to_string()],
                step_label: "Restart Windows Search service (WSearch)".to_string(),
                allow_nonzero_exit: true,
            };
            match self.runner.run(tid, &start_inv) {
                Ok(start_out) => {
                    if start_out.exit_code != 0 && start_out.exit_code != 1056 {
                        warnings.push(format!(
                            "WSearch start returned code {}",
                            start_out.exit_code
                        ));
                    }
                    steps.push(CommandStepResult {
                        step_label: start_inv.step_label.clone(),
                        command_preview: start_inv.display_preview(),
                        exit_code: Some(start_out.exit_code),
                        stdout: start_out.stdout,
                        stderr: start_out.stderr,
                        // REV-R1-040: Reflect real `sc start` exit status (0=started, 1056=already running).
                        success: start_out.exit_code == 0 || start_out.exit_code == 1056,
                    });
                }
                Err(err) => {
                    warnings.push(format!("failed to restart WSearch: {err}"));
                }
            }
        }

        let (reclaimed_bytes, removed_names) = remove_res?;
        steps.push(CommandStepResult {
            step_label: "Remove Windows Search index database files".to_string(),
            command_preview: format!(
                "remove Windows.edb / Windows.db (-wal/-shm/-journal) in {}",
                normalize_display_path(search_data_dir)
            ),
            exit_code: Some(0),
            stdout: format!(
                "removed=[{}] old_index_bytes={reclaimed_bytes}",
                removed_names.join(",")
            ),
            stderr: String::new(),
            success: true,
        });

        Ok(CommandExecutionReport {
            template_id: plan.template_id.clone(),
            target_summary: plan.target_summary.clone(),
            requires_elevation: plan.requires_elevation,
            reclaimed_bytes,
            steps,
            vhdx_stats: None,
            wof_report: None,
            msix_outcome: None,
            warnings,
        })
    }

    fn wait_for_service_stopped_if_pending(
        &self,
        tid: &'static str,
        sc_exe: &str,
        svc: &str,
        stop_stdout: &str,
        warnings: &mut Vec<String>,
    ) {
        if !stop_stdout.to_ascii_uppercase().contains("STOP_PENDING") {
            return;
        }
        self.wait_for_service_stopped_with_timeout(
            tid,
            sc_exe,
            svc,
            20,
            std::time::Duration::from_millis(250),
            warnings,
        );
    }

    fn wait_for_service_stopped_with_timeout(
        &self,
        tid: &'static str,
        sc_exe: &str,
        svc: &str,
        max_attempts: u32,
        poll_interval: std::time::Duration,
        warnings: &mut Vec<String>,
    ) {
        let query_inv = ProcessInvocation {
            program: sc_exe.to_string(),
            args: vec!["query".to_string(), svc.to_string()],
            step_label: format!("Wait for Windows service {svc} to stop"),
            allow_nonzero_exit: true,
        };
        for attempt in 0..max_attempts {
            if attempt > 0 {
                std::thread::sleep(poll_interval);
            }
            match self.runner.run(tid, &query_inv) {
                Ok(out) => {
                    if is_sc_state_stopped(&out.stdout) {
                        return;
                    }
                }
                Err(_) => break,
            }
        }
        let waited_secs = (max_attempts as u64 * poll_interval.as_millis() as u64) / 1000;
        warnings.push(format!(
            "service '{svc}' remained busy after waiting {waited_secs}s; continuing with best-effort cleanup"
        ));
    }

    fn exec_empty_recycle_bin(
        &self,
        _tid: &'static str,
        plan: &ValidatedCommandPlan,
        volume: Option<&str>,
    ) -> Result<CommandExecutionReport, ActionError> {
        self.recycle_bin.empty(volume)?;
        let preview = plan
            .preview_commands
            .first()
            .cloned()
            .unwrap_or_else(|| "shell32.dll::SHEmptyRecycleBinW".to_string());
        Ok(CommandExecutionReport {
            template_id: plan.template_id.clone(),
            target_summary: plan.target_summary.clone(),
            requires_elevation: plan.requires_elevation,
            reclaimed_bytes: 0,
            steps: vec![CommandStepResult {
                step_label: "Empty Windows Recycle Bin via SHEmptyRecycleBinW".to_string(),
                command_preview: preview,
                exit_code: Some(0),
                stdout: "ok".to_string(),
                stderr: String::new(),
                success: true,
            }],
            vhdx_stats: None,
            wof_report: None,
            msix_outcome: None,
            warnings: Vec::new(),
        })
    }

    fn exec_wof_compact_batch<F>(
        &self,
        tid: &'static str,
        plan: &ValidatedCommandPlan,
        request: &WofCompactBatchRequest,
        privileged: bool,
        cancel: Option<&CancelToken>,
        on_progress: &mut F,
    ) -> Result<CommandExecutionReport, ActionError>
    where
        F: FnMut(ActionProgress),
    {
        let compact_hint = resolve_system32_compact_exe(&self.windows_root, tid).ok();
        let validated = validate_wof_batch_request(
            request,
            tid,
            &self.guard,
            privileged,
            true,
            compact_hint.as_deref(),
        )?;
        let report = execute_wof_batch_with(
            &validated,
            tid,
            &self.guard,
            self.wof_backend.as_ref(),
            &self.runner,
            &self.windows_root,
            cancel,
            on_progress,
        )?;
        let reclaimed_bytes = report
            .before_physical_bytes
            .saturating_sub(report.after_physical_bytes);
        let preview = plan
            .preview_commands
            .first()
            .cloned()
            .unwrap_or_else(|| tid.to_string());
        let warnings = report.warnings.clone();
        let stdout = format!(
            "mode={} succeeded={} skipped={} failed={} before={} after={} fallback={}",
            report.mode.as_str(),
            report.succeeded_count,
            report.skipped_count,
            report.failed_count,
            report.before_physical_bytes,
            report.after_physical_bytes,
            report.used_compact_fallback
        );
        let success = report.failed_count == 0;
        Ok(CommandExecutionReport {
            template_id: plan.template_id.clone(),
            target_summary: plan.target_summary.clone(),
            requires_elevation: plan.requires_elevation,
            reclaimed_bytes,
            steps: vec![CommandStepResult {
                step_label: format!(
                    "WOF batch {} ({} file(s))",
                    report.mode.as_str(),
                    report.total_entries
                ),
                command_preview: preview,
                exit_code: Some(if success { 0 } else { 1 }),
                stdout,
                stderr: String::new(),
                success,
            }],
            vhdx_stats: None,
            wof_report: Some(report),
            msix_outcome: None,
            warnings,
        })
    }
}

/// Validates a strict Windows drive letter matching `^[A-Za-z]:$` and normalizes it to uppercase
/// (e.g. `"c:"` -> `"C:"`).
pub fn validate_drive_letter(
    raw: &str,
    template_id: &'static str,
    parameter: &'static str,
) -> Result<String, ActionError> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Ok(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter,
            reason: format!(
                "expected strict Windows drive letter matching ^[A-Za-z]:$, got '{raw}'"
            ),
        })
    }
}

/// Validates a safe WSL distribution name (`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`).
pub fn validate_wsl_distro_name(raw: &str) -> Result<String, ActionError> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_WSL_DISTRO_NAME_LEN {
        return Err(ActionError::InvalidCommandParameter {
            template_id: "wsl_manage_move",
            parameter: "distro",
            reason: format!(
                "WSL distro name length must be 1..={MAX_WSL_DISTRO_NAME_LEN}, got {}",
                bytes.len()
            ),
        });
    }
    if !bytes[0].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ActionError::InvalidCommandParameter {
            template_id: "wsl_manage_move",
            parameter: "distro",
            reason: format!("WSL distro name '{raw}' must match ^[A-Za-z0-9][A-Za-z0-9._-]*$"),
        });
    }
    Ok(trimmed.to_string())
}

/// Validates a third-party Windows driver package identifier matching `^oem[0-9]{1,6}\.inf$`
/// (case-insensitive) and returns the normalized lowercase name.
pub fn validate_oem_inf_name(raw: &str) -> Result<String, ActionError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let Some(rest) = trimmed.strip_prefix("oem") else {
        return Err(ActionError::InvalidCommandParameter {
            template_id: "pnputil_delete_old_drivers",
            parameter: "oem_inf_names",
            reason: format!("driver package must match ^oem[0-9]{{1,6}}\\.inf$, got '{raw}'"),
        });
    };
    let Some(digits) = rest.strip_suffix(".inf") else {
        return Err(ActionError::InvalidCommandParameter {
            template_id: "pnputil_delete_old_drivers",
            parameter: "oem_inf_names",
            reason: format!("driver package must match ^oem[0-9]{{1,6}}\\.inf$, got '{raw}'"),
        });
    };
    if digits.is_empty() || digits.len() > 6 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ActionError::InvalidCommandParameter {
            template_id: "pnputil_delete_old_drivers",
            parameter: "oem_inf_names",
            reason: format!("driver package must match ^oem[0-9]{{1,6}}\\.inf$, got '{raw}'"),
        });
    }
    Ok(trimmed)
}

/// Validates a `.vhdx` / `.vhd` file path for `CompactVhdx`.
///
/// Permits WSL2 and Docker Desktop virtual disks living inside `%LOCALAPPDATA%\Packages\...`,
/// `%LOCALAPPDATA%\wsl\...`, and `%LOCALAPPDATA%\Docker\wsl\...` (which are blocked for deletion
/// and Junctions, but explicitly intended for in-place compaction), while blocking OS system
/// directories (`C:\Windows`, `WindowsApps`, `System Volume Information`, `$Recycle.Bin`,
/// `OneDrive`), UNC shares, non-virtual-disk extensions, and script-injection characters.
pub fn validate_vhdx_path(
    path: &Path,
    guard: &PathGuard,
) -> Result<(String, PathBuf), ActionError> {
    let raw = path.to_str().ok_or_else(|| ActionError::InvalidPath {
        path: path.display().to_string(),
        reason: "path is not valid UTF-8".to_string(),
    })?;

    if raw.contains('"') || raw.contains('\r') || raw.contains('\n') {
        return Err(ActionError::InvalidCommandParameter {
            template_id: "compact_vhdx",
            parameter: "vhdx_path",
            reason: "virtual disk path must not contain quotes or line breaks".to_string(),
        });
    }

    let canonical = canonicalize_action_path(raw)?;
    if canonical.starts_with(r"\\") {
        return Err(ActionError::InvalidCommandParameter {
            template_id: "compact_vhdx",
            parameter: "vhdx_path",
            reason: "virtual disk path must be on a local drive, not a UNC share".to_string(),
        });
    }

    let ext_ok = canonical.ends_with(".vhdx") || canonical.ends_with(".vhd");
    if !ext_ok {
        return Err(ActionError::InvalidCommandParameter {
            template_id: "compact_vhdx",
            parameter: "vhdx_path",
            reason: "virtual disk file must have a .vhdx or .vhd extension".to_string(),
        });
    }

    check_vhdx_guard_boundary(guard, raw)?;
    if let Some(resolved) = crate::guardrails::resolve_real_path_if_exists(path)? {
        let resolved_str = resolved.to_str().ok_or_else(|| ActionError::InvalidPath {
            path: resolved.display().to_string(),
            reason: "resolved path is not valid UTF-8".to_string(),
        })?;
        let resolved_canonical = canonicalize_action_path(resolved_str)?;
        if resolved_canonical.starts_with(r"\\") {
            return Err(ActionError::InvalidCommandParameter {
                template_id: "compact_vhdx",
                parameter: "vhdx_path",
                reason: "virtual disk path resolves to a UNC share, which is forbidden".to_string(),
            });
        }
        check_vhdx_guard_boundary(guard, resolved_str)?;
    }

    let clean_path = PathBuf::from(normalize_display_path(path));
    Ok((canonical, clean_path))
}

fn check_vhdx_guard_boundary(guard: &PathGuard, path: &str) -> Result<(), ActionError> {
    if let Some(violation) = guard.check_delete_violation(path)? {
        // WSL2 & Docker Desktop virtual disks live under protected WSL/Packages directories;
        // non-destructive compaction is explicitly authorized for them (guardrails.rs §629).
        if matches!(
            violation.category,
            ProtectedCategory::WslDirectory | ProtectedCategory::LocalAppDataPackages
        ) {
            return Ok(());
        }
        return Err(violation.into_error());
    }
    Ok(())
}

/// Validates a native WSL2 migration target directory (`wsl --manage <distro> --move <target_dir>`).
pub fn validate_wsl_move_target(
    target_dir: &Path,
    guard: &PathGuard,
) -> Result<(String, PathBuf), ActionError> {
    let raw = target_dir
        .to_str()
        .ok_or_else(|| ActionError::InvalidPath {
            path: target_dir.display().to_string(),
            reason: "path is not valid UTF-8".to_string(),
        })?;
    let canonical = guard.ensure_junction_allowed(raw)?;
    if canonical.starts_with(r"\\") {
        return Err(ActionError::InvalidCommandParameter {
            template_id: "wsl_manage_move",
            parameter: "target_dir",
            reason: "WSL move target must be a local drive directory, not a UNC share".to_string(),
        });
    }
    if let Some(resolved) = crate::guardrails::resolve_real_path_if_exists(target_dir)? {
        let resolved_str = resolved.to_str().ok_or_else(|| ActionError::InvalidPath {
            path: resolved.display().to_string(),
            reason: "resolved path is not valid UTF-8".to_string(),
        })?;
        let resolved_canonical = guard.ensure_junction_allowed(resolved_str)?;
        if resolved_canonical.starts_with(r"\\") {
            return Err(ActionError::InvalidCommandParameter {
                template_id: "wsl_manage_move",
                parameter: "target_dir",
                reason: "WSL move target resolves to a UNC share, which is forbidden".to_string(),
            });
        }
    }
    Ok((canonical, PathBuf::from(normalize_display_path(target_dir))))
}

/// Renders a strictly validated `diskpart /s` script for `.vhdx` / `.vhd` compaction.
pub fn build_diskpart_compact_script(vhdx_path: &Path) -> Result<String, ActionError> {
    let display = normalize_display_path(vhdx_path);
    if display.is_empty() || display.contains('"') || display.chars().any(|c| c.is_control()) {
        return Err(ActionError::InvalidCommandParameter {
            template_id: "compact_vhdx",
            parameter: "vhdx_path",
            reason: "path contains disallowed characters for diskpart script".to_string(),
        });
    }
    Ok(format!(
        "select vdisk file=\"{display}\"\r\nattach vdisk readonly\r\ncompact vdisk\r\ndetach vdisk\r\nexit\r\n"
    ))
}

/// Returns `true` if `program` refers to an interactive shell wrapper (`cmd.exe`, `powershell.exe`,
/// `pwsh.exe`, `sh`, `bash`) that is strictly forbidden by Spec 02 §1.4.
pub fn is_forbidden_shell_program(program: &str) -> bool {
    let file = Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(program)
        .trim()
        .to_ascii_lowercase();
    matches!(
        file.as_str(),
        "cmd"
            | "cmd.exe"
            | "powershell"
            | "powershell.exe"
            | "pwsh"
            | "pwsh.exe"
            | "sh"
            | "sh.exe"
            | "bash"
            | "bash.exe"
    )
}

fn ensure_not_shell_wrapper(template_id: &'static str, program: &str) -> Result<(), ActionError> {
    if is_forbidden_shell_program(program) {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter: "program",
            reason: format!(
                "shell wrapper '{program}' is strictly forbidden; commands must execute native binaries directly"
            ),
        });
    }
    Ok(())
}

fn build_process_plan(
    template_id: &'static str,
    requires_elevation: bool,
    target_summary: impl Into<String>,
    invocations: Vec<ProcessInvocation>,
) -> ValidatedCommandPlan {
    let preview_commands = invocations
        .iter()
        .map(ProcessInvocation::display_preview)
        .collect();
    ValidatedCommandPlan {
        template_id: template_id.to_string(),
        requires_elevation,
        target_summary: target_summary.into(),
        preview_commands,
        invocations,
        mode: CommandExecutionMode::ProcessSteps,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PnputilOutcome {
    Success,
    SuccessRebootRequired,
    SkippedInUse,
    SkippedNotFound,
    HardFailure(&'static str),
}

fn classify_pnputil_exit_code(exit_code: i32) -> PnputilOutcome {
    const ERROR_SUCCESS_REBOOT_REQUIRED: u32 = 3010;
    const ERROR_FILE_NOT_FOUND: u32 = 2;
    const ERROR_PATH_NOT_FOUND: u32 = 3;
    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_BUSY: u32 = 170;
    const ERROR_NOT_FOUND: u32 = 1168;
    const SPAPI_E_NO_SUCH_DEVINST: u32 = 0xE000_020B;
    /// SetupAPI / PnP: driver package is currently in use by a device, printer, or service.
    const SPAPI_E_DRIVER_PACKAGE_IN_USE: u32 = 0xE000_023D;

    match exit_code as u32 {
        0 => PnputilOutcome::Success,
        ERROR_SUCCESS_REBOOT_REQUIRED => PnputilOutcome::SuccessRebootRequired,
        SPAPI_E_DRIVER_PACKAGE_IN_USE | ERROR_BUSY => PnputilOutcome::SkippedInUse,
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_NOT_FOUND | SPAPI_E_NO_SUCH_DEVINST => {
            PnputilOutcome::SkippedNotFound
        }
        ERROR_ACCESS_DENIED => PnputilOutcome::HardFailure("权限不足或受系统保护拒绝访问"),
        _ => PnputilOutcome::HardFailure("pnputil 返回异常退出码"),
    }
}

fn extract_pnputil_output_hint(stderr: &str, stdout: &str) -> Option<String> {
    let pick = |raw: &str| -> Option<String> {
        raw.lines()
            .rev()
            .map(str::trim)
            .find(|line| {
                !line.is_empty()
                    && !line.starts_with("Microsoft PnP")
                    && !line.starts_with("Microsoft PnP 实用工具")
            })
            .map(|line| {
                let mut s = line.to_string();
                if s.chars().count() > 160 {
                    s = s.chars().take(160).collect::<String>() + "…";
                }
                s
            })
    };
    pick(stderr).or_else(|| pick(stdout))
}

/// Resolves Node-ecosystem CLI tools (`npm` / `pnpm` / `yarn`) without ever invoking `cmd.exe`:
/// prefers a native `<tool>.exe` on `PATH`; for `npm`, falls back to `node.exe` + `npm-cli.js`
/// adjacent to `node.exe` when only `npm.cmd` shim exists.
fn resolve_node_pkg_invocation(
    tool: &str,
    sub_args: &[&str],
    step_label: &str,
) -> ProcessInvocation {
    let exe_name = format!("{tool}.exe");
    if !exists_exe_on_path(&exe_name) {
        let resolved_js = match tool {
            "npm" => find_node_with_npm_cli(),
            "pnpm" => find_node_with_js_cli(&[
                &["node_modules", "pnpm", "bin", "pnpm.cjs"],
                &["node_modules", "corepack", "dist", "pnpm.js"],
            ]),
            "yarn" => find_node_with_js_cli(&[
                &["node_modules", "yarn", "bin", "yarn.js"],
                &["node_modules", "corepack", "dist", "yarn.js"],
            ]),
            _ => None,
        };
        if let Some((node_exe, cli_js)) = resolved_js {
            let mut args = Vec::with_capacity(sub_args.len() + 1);
            args.push(normalize_display_path(&cli_js));
            args.extend(sub_args.iter().map(|s| (*s).to_string()));
            return ProcessInvocation {
                program: normalize_display_path(&node_exe),
                args,
                step_label: step_label.to_string(),
                allow_nonzero_exit: false,
            };
        }
    }
    ProcessInvocation {
        program: tool.to_string(),
        args: sub_args.iter().map(|s| (*s).to_string()).collect(),
        step_label: step_label.to_string(),
        allow_nonzero_exit: false,
    }
}

fn find_node_with_js_cli(rel_candidates: &[&[&str]]) -> Option<(PathBuf, PathBuf)> {
    let path_var = std::env::var_os("PATH")?;
    let dirs: Vec<PathBuf> = std::env::split_paths(&path_var)
        .filter(|d| d.is_absolute())
        .collect();
    let node_exe = dirs
        .iter()
        .map(|d| d.join("node.exe"))
        .find(|p| p.is_file())?;
    for dir in &dirs {
        for rel in rel_candidates {
            let mut candidate = dir.clone();
            for seg in *rel {
                candidate.push(seg);
            }
            if candidate.is_file() {
                return Some((node_exe, candidate));
            }
        }
    }
    None
}

fn exists_exe_on_path(exe_name: &str) -> bool {
    find_exe_on_path_absolute(exe_name).is_some()
}

/// Finds an executable exclusively inside absolute directories listed on `PATH`, skipping
/// relative entries (e.g. `.`) to prevent Windows `CreateProcessW` CWD binary hijacking.
fn find_exe_on_path_absolute(exe_name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if !dir.is_absolute() {
            continue;
        }
        let candidate = dir.join(exe_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Resolves bare executable names (without path separators) strictly from absolute `PATH`
/// directories so `Command::new` never falls back to Windows `CreateProcessW` CWD search order.
fn resolve_program_without_cwd(
    template_id: &'static str,
    program: &str,
) -> Result<String, ActionError> {
    if program.contains('\\') || program.contains('/') || program.contains(':') {
        let p = Path::new(program);
        if !p.is_absolute() {
            return Err(ActionError::CommandExecutionFailed {
                template_id,
                program: program.to_string(),
                exit_code: None,
                stderr: String::new(),
                message: format!(
                    "refused relative executable path '{program}' to prevent CWD hijacking"
                ),
            });
        }
        return Ok(program.to_string());
    }
    let has_pe_ext = program
        .rsplit('.')
        .next()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe") || ext.eq_ignore_ascii_case("com"));
    let candidate = if has_pe_ext {
        find_exe_on_path_absolute(program)
    } else if cfg!(windows) {
        // REV-R1-040: On Windows, match only native PE executables (`.exe` / `.com`) and never
        // fall back to extensionless POSIX shims (e.g. `#!/bin/sh` under `%APPDATA%\npm`) which
        // fail `CreateProcessW` with `ERROR_BAD_EXE_FORMAT (193)`.
        find_exe_on_path_absolute(&format!("{program}.exe"))
            .or_else(|| find_exe_on_path_absolute(&format!("{program}.com")))
    } else {
        find_exe_on_path_absolute(&format!("{program}.exe"))
            .or_else(|| find_exe_on_path_absolute(program))
    };
    match candidate {
        Some(full) => Ok(normalize_display_path(&full)),
        None => Err(ActionError::CommandExecutionFailed {
            template_id,
            program: program.to_string(),
            exit_code: None,
            stderr: String::new(),
            message: format!(
                "executable '{program}' was not found in absolute PATH directories (CWD lookup is disabled for security)"
            ),
        }),
    }
}

/// Resolves Conda on Windows without invoking `cmd.exe`:
/// Standard Windows Miniconda/Anaconda installs expose `condabin\conda.bat` (not `conda.exe`),
/// which fails direct `CreateProcessW("conda")`. Prefers `conda.exe` on `PATH` / `CONDA_EXE` /
/// sibling `Scripts\conda.exe`, or falls back to `<conda_root>\python.exe -m conda`.
fn resolve_conda_invocation(sub_args: &[&str], step_label: &str) -> ProcessInvocation {
    if exists_exe_on_path("conda.exe") {
        return ProcessInvocation {
            program: "conda".to_string(),
            args: sub_args.iter().map(|s| (*s).to_string()).collect(),
            step_label: step_label.to_string(),
            allow_nonzero_exit: false,
        };
    }

    // Check CONDA_EXE first if it points to a real absolute executable.
    if let Ok(conda_exe) = std::env::var("CONDA_EXE") {
        let p = PathBuf::from(conda_exe.trim());
        if p.is_absolute()
            && p.is_file()
            && p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        {
            return ProcessInvocation {
                program: normalize_display_path(&p),
                args: sub_args.iter().map(|s| (*s).to_string()).collect(),
                step_label: step_label.to_string(),
                allow_nonzero_exit: false,
            };
        }
    }

    // Derive conda root from absolute PATH entries containing `condabin\conda.bat` or `CONDA_PREFIX`.
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if !dir.is_absolute() {
                continue;
            }
            if dir.join("conda.bat").is_file() {
                if let Some(parent) = dir.parent() {
                    roots.push(parent.to_path_buf());
                }
            }
        }
    }
    if let Ok(prefix) = std::env::var("CONDA_PREFIX") {
        let p = PathBuf::from(prefix.trim());
        if p.is_absolute() && p.is_dir() {
            roots.push(p);
        }
    }

    for root in roots {
        let scripts_conda = root.join("Scripts").join("conda.exe");
        if scripts_conda.is_file() {
            return ProcessInvocation {
                program: normalize_display_path(&scripts_conda),
                args: sub_args.iter().map(|s| (*s).to_string()).collect(),
                step_label: step_label.to_string(),
                allow_nonzero_exit: false,
            };
        }
        let python_exe = root.join("python.exe");
        if python_exe.is_file() {
            let mut args = Vec::with_capacity(sub_args.len() + 2);
            args.push("-m".to_string());
            args.push("conda".to_string());
            args.extend(sub_args.iter().map(|s| (*s).to_string()));
            return ProcessInvocation {
                program: normalize_display_path(&python_exe),
                args,
                step_label: step_label.to_string(),
                allow_nonzero_exit: false,
            };
        }
    }

    ProcessInvocation {
        program: "conda".to_string(),
        args: sub_args.iter().map(|s| (*s).to_string()).collect(),
        step_label: step_label.to_string(),
        allow_nonzero_exit: false,
    }
}

fn find_node_with_npm_cli() -> Option<(PathBuf, PathBuf)> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if !dir.is_absolute() {
            continue;
        }
        let node = dir.join("node.exe");
        if node.is_file() {
            let cli = dir
                .join("node_modules")
                .join("npm")
                .join("bin")
                .join("npm-cli.js");
            if cli.is_file() {
                return Some((node, cli));
            }
        }
    }
    None
}

fn reject_any_params(
    template_id: &'static str,
    params: &BTreeMap<String, String>,
) -> Result<(), ActionError> {
    if let Some((first_key, _)) = params.iter().next() {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter: "params",
            reason: format!("template '{template_id}' accepts no parameters, got '{first_key}'"),
        });
    }
    Ok(())
}

fn ensure_allowed_param_keys(
    template_id: &'static str,
    params: &BTreeMap<String, String>,
    allowed: &[&str],
) -> Result<(), ActionError> {
    for key in params.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(ActionError::InvalidCommandParameter {
                template_id,
                parameter: "params",
                reason: format!("unexpected parameter '{key}' for template '{template_id}'"),
            });
        }
    }
    Ok(())
}

fn require_nonempty_param<'a>(
    template_id: &'static str,
    params: &'a BTreeMap<String, String>,
    key: &'static str,
) -> Result<&'a str, ActionError> {
    let Some(val) = params.get(key) else {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter: key,
            reason: format!("missing required parameter '{key}'"),
        });
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter: key,
            reason: format!("parameter '{key}' must not be empty"),
        });
    }
    Ok(trimmed)
}

/// Validates optional numeric bounds for [`CommandTemplate::DockerBuilderPrune`].
pub fn validate_docker_builder_prune_params(
    until_hours: Option<u32>,
    keep_storage_mb: Option<u64>,
) -> Result<(), ActionError> {
    if let Some(hours) = until_hours {
        if !(MIN_DOCKER_BUILDER_PRUNE_UNTIL_HOURS..=MAX_DOCKER_BUILDER_PRUNE_UNTIL_HOURS)
            .contains(&hours)
        {
            return Err(ActionError::InvalidCommandParameter {
                template_id: "docker_builder_prune",
                parameter: "until_hours",
                reason: format!(
                    "until_hours must be within {MIN_DOCKER_BUILDER_PRUNE_UNTIL_HOURS}..={MAX_DOCKER_BUILDER_PRUNE_UNTIL_HOURS}, got {hours}"
                ),
            });
        }
    }
    if let Some(mb) = keep_storage_mb {
        if !(MIN_DOCKER_BUILDER_PRUNE_KEEP_STORAGE_MB..=MAX_DOCKER_BUILDER_PRUNE_KEEP_STORAGE_MB)
            .contains(&mb)
        {
            return Err(ActionError::InvalidCommandParameter {
                template_id: "docker_builder_prune",
                parameter: "keep_storage_mb",
                reason: format!(
                    "keep_storage_mb must be within {MIN_DOCKER_BUILDER_PRUNE_KEEP_STORAGE_MB}..={MAX_DOCKER_BUILDER_PRUNE_KEEP_STORAGE_MB} MB, got {mb}"
                ),
            });
        }
    }
    Ok(())
}

fn parse_optional_u32(
    template_id: &'static str,
    params: &BTreeMap<String, String>,
    key: &'static str,
    min: u32,
    max: u32,
) -> Result<Option<u32>, ActionError> {
    let Some(raw) = params.get(key) else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let parsed = trimmed
        .parse::<u32>()
        .map_err(|_| ActionError::InvalidCommandParameter {
            template_id,
            parameter: key,
            reason: format!("expected integer within {min}..={max}, got '{trimmed}'"),
        })?;
    Ok(Some(parsed))
}

fn parse_optional_u64(
    template_id: &'static str,
    params: &BTreeMap<String, String>,
    key: &'static str,
    min: u64,
    max: u64,
) -> Result<Option<u64>, ActionError> {
    let Some(raw) = params.get(key) else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let parsed = trimmed
        .parse::<u64>()
        .map_err(|_| ActionError::InvalidCommandParameter {
            template_id,
            parameter: key,
            reason: format!("expected integer within {min}..={max}, got '{trimmed}'"),
        })?;
    Ok(Some(parsed))
}

fn parse_optional_bool(
    template_id: &'static str,
    params: &BTreeMap<String, String>,
    key: &'static str,
    default: bool,
) -> Result<bool, ActionError> {
    let Some(raw) = params.get(key) else {
        return Ok(default);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        other => Err(ActionError::InvalidCommandParameter {
            template_id,
            parameter: key,
            reason: format!("expected boolean ('true'/'false'), got '{other}'"),
        }),
    }
}

fn quote_preview_token(token: &str) -> String {
    if token.contains(' ') || token.contains('\t') {
        format!("\"{token}\"")
    } else {
        token.to_string()
    }
}

fn measure_file_physical_bytes(path: &Path) -> u64 {
    match fs::metadata(path) {
        Ok(meta) => physical_file_size(path, meta.len()),
        Err(_) => 0,
    }
}

fn measure_tree_physical_bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if !is_reparse_entry_allowed(path, &meta, ReparseOperation::CommandLeaf) {
        return 0;
    }
    if meta.is_file() {
        return physical_file_size(path, meta.len());
    }
    if meta.is_dir() {
        let mut total = 0u64;
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                total = total.saturating_add(measure_tree_physical_bytes(&entry.path()));
            }
        }
        return total;
    }
    0
}

/// Removes children inside `dir` (preserving `dir` itself), skipping locked entries with warnings.
fn clean_directory_children_best_effort(dir: &Path) -> Result<(u64, Vec<String>), ActionError> {
    if !dir.exists() {
        return Ok((0, Vec::new()));
    }
    let meta = fs::symlink_metadata(dir)?;
    if is_metadata_reparse_point(&meta) || !meta.is_dir() {
        return Err(ActionError::InvalidPath {
            path: dir.display().to_string(),
            reason: "cleanup target must be a real non-reparse directory".to_string(),
        });
    }

    let mut reclaimed = 0u64;
    let mut warnings = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let child = entry.path();
        let child_bytes = measure_tree_physical_bytes(&child);
        match remove_path_cleanly(&child) {
            Ok(()) => {
                reclaimed = reclaimed.saturating_add(child_bytes);
            }
            Err(err) => {
                warnings.push(format!(
                    "skipped locked or protected item '{}': {err}",
                    child.display()
                ));
            }
        }
    }
    Ok((reclaimed, warnings))
}

fn parse_sc_start_type(stdout: &str) -> Option<&'static str> {
    for line in stdout.lines() {
        let upper = line.to_ascii_uppercase();
        if !upper.contains("START_TYPE") {
            continue;
        }
        if upper.contains("DELAYED") {
            return Some("delayed-auto");
        }
        if upper.contains("AUTO_START") {
            return Some("auto");
        }
        if upper.contains("DEMAND_START") {
            return Some("demand");
        }
        if upper.contains("DISABLED") {
            return Some("disabled");
        }
        if let Some((_, rhs)) = upper.split_once(':') {
            match rhs.split_whitespace().next() {
                Some("2") => return Some("auto"),
                Some("3") => return Some("demand"),
                Some("4") => return Some("disabled"),
                _ => {}
            }
        }
    }
    None
}

fn is_sc_state_stopped(stdout: &str) -> bool {
    let upper = stdout.to_ascii_uppercase();
    if upper.contains("STOPPED") && !upper.contains("STOP_PENDING") {
        return true;
    }
    for line in upper.lines() {
        if !line.contains("STATE") {
            continue;
        }
        if let Some((_, rhs)) = line.split_once(':') {
            if rhs.split_whitespace().next() == Some("1") {
                return true;
            }
        }
    }
    false
}

fn is_sc_state_pending_or_running(stdout: &str) -> bool {
    let upper = stdout.to_ascii_uppercase();
    if upper.contains("STOP_PENDING")
        || upper.contains("RUNNING")
        || upper.contains("START_PENDING")
    {
        return true;
    }
    for line in upper.lines() {
        if !line.contains("STATE") {
            continue;
        }
        if let Some((_, rhs)) = line.split_once(':') {
            if matches!(rhs.split_whitespace().next(), Some("2" | "3" | "4")) {
                return true;
            }
        }
    }
    false
}

fn is_sharing_violation_error(err: &std::io::Error) -> bool {
    matches!(err.raw_os_error(), Some(32 | 33))
}

fn remove_file_with_sharing_retry(
    path: &Path,
    max_attempts: u32,
    retry_delay: std::time::Duration,
) -> std::io::Result<()> {
    let mut attempt = 0u32;
    loop {
        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) if is_sharing_violation_error(&err) && attempt + 1 < max_attempts => {
                attempt += 1;
                std::thread::sleep(retry_delay);
            }
            Err(err) => return Err(err),
        }
    }
}

fn remove_search_index_files(search_data_dir: &Path) -> Result<(u64, Vec<String>), ActionError> {
    remove_search_index_files_with_retry(search_data_dir, 10, std::time::Duration::from_millis(300))
}

fn remove_search_index_files_with_retry(
    search_data_dir: &Path,
    max_attempts: u32,
    retry_delay: std::time::Duration,
) -> Result<(u64, Vec<String>), ActionError> {
    let dir_meta = match fs::symlink_metadata(search_data_dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok((0, Vec::new())),
        Err(err) => return Err(ActionError::Io(err)),
    };
    if is_metadata_reparse_point(&dir_meta) || !dir_meta.is_dir() {
        return Err(ActionError::InvalidPath {
            path: search_data_dir.display().to_string(),
            reason: "Windows Search data directory is a reparse point or not a directory"
                .to_string(),
        });
    }
    let mut reclaimed = 0u64;
    let mut removed = Vec::new();
    // Clean both legacy ESE (`Windows.edb`) and Win11 SQLite (`Windows.db` + WAL/SHM/journal)
    // index files strictly from this fixed whitelist.
    for filename in [
        "Windows.edb",
        "Windows.db",
        "Windows.db-wal",
        "Windows.db-shm",
        "Windows.db-journal",
    ] {
        let file_path = search_data_dir.join(filename);
        let meta = match fs::symlink_metadata(&file_path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(ActionError::Io(err)),
        };
        if is_metadata_reparse_point(&meta) || !meta.is_file() {
            continue;
        }
        let bytes = physical_file_size(&file_path, meta.len());
        if let Err(err) = remove_file_with_sharing_retry(&file_path, max_attempts, retry_delay) {
            if is_sharing_violation_error(&err) {
                return Err(ActionError::CommandExecutionFailed {
                    template_id: "windows_search_rebuild",
                    program: "windows_search_rebuild".to_string(),
                    exit_code: err.raw_os_error(),
                    message: format!(
                        "索引文件 '{filename}' 在停服等待后仍被系统进程（通常为 SearchIndexer.exe 或安全软件）占用，已自动恢复 WSearch 服务且未损坏索引；请关闭任务栏搜索/杀毒实时扫描后重试，或在 Windows「索引选项 → 高级 → 重建」中触发重建"
                    ),
                    stderr: err.to_string(),
                });
            }
            return Err(ActionError::Io(err));
        }
        reclaimed = reclaimed.saturating_add(bytes);
        removed.push(filename.to_string());
    }
    Ok((reclaimed, removed))
}

/// RAII temporary file guard that creates an unpredictable script file with `create_new(true)`
/// and holds a Windows read-only share handle (`FILE_SHARE_READ`) open for the entire lifetime
/// of `diskpart.exe /s`, preventing any other process from modifying, deleting, or symlink-hijacking
/// the script before `diskpart.exe` reads it.
struct TempScriptGuard {
    path: PathBuf,
    /// Held open with `FILE_SHARE_READ` (no write/delete sharing) on Windows so no other process
    /// can tamper with the script while `diskpart.exe /s` executes.
    _lock_handle: Option<fs::File>,
}

impl TempScriptGuard {
    fn write_temp(contents: &str) -> Result<Self, ActionError> {
        use sha2::{Digest, Sha256};
        use std::io::Write;

        let base_dir = select_secure_script_temp_dir();
        let pid = std::process::id();

        for attempt in 0..16u32 {
            let seq = DISKPART_SCRIPT_SEQ.fetch_add(1, Ordering::Relaxed);
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let mut hasher = Sha256::new();
            hasher.update(pid.to_le_bytes());
            hasher.update(ts.to_le_bytes());
            hasher.update(seq.to_le_bytes());
            hasher.update(attempt.to_le_bytes());
            hasher.update((&attempt as *const u32 as usize).to_le_bytes());
            let digest = hasher.finalize();
            let mut hex = String::with_capacity(32);
            for b in &digest[..16] {
                use std::fmt::Write as _;
                let _ = write!(&mut hex, "{b:02x}");
            }

            let path = base_dir.join(format!("diskpulse_dp_{hex}.txt"));
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);

            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                const FILE_SHARE_READ: u32 = 0x0000_0001;
                const FILE_ATTRIBUTE_TEMPORARY: u32 = 0x0000_0100;
                const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
                // Strictly deny write/delete sharing while this guard is alive and refuse to
                // follow any pre-planted reparse point.
                opts.share_mode(FILE_SHARE_READ)
                    .attributes(FILE_ATTRIBUTE_TEMPORARY)
                    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
            }

            match opts.open(&path) {
                Ok(mut file) => {
                    // REV-R1-030: `diskpart.exe /s` decodes BOM-less scripts using the legacy
                    // system ANSI code page (e.g. CP936 on zh-CN Windows), corrupting Chinese
                    // paths. Writing UTF-16 LE with BOM (`0xFF 0xFE`) works across all Windows
                    // locales and Unicode usernames/paths.
                    let encoded = encode_diskpart_script_utf16le_bom(contents);
                    if let Err(err) = file.write_all(&encoded).and_then(|()| file.flush()) {
                        drop(file);
                        let _ = fs::remove_file(&path);
                        return Err(ActionError::Io(err));
                    }
                    return Ok(Self {
                        path,
                        _lock_handle: Some(file),
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(ActionError::Io(err)),
            }
        }

        Err(ActionError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique temporary diskpart script path",
        )))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempScriptGuard {
    fn drop(&mut self) {
        // Release the exclusive-write handle first so `remove_file` can unlink it on Windows.
        self._lock_handle.take();
        let _ = fs::remove_file(&self.path);
    }
}

fn select_secure_script_temp_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if is_current_process_elevated_windows() {
            if let Some(sys_root) =
                std::env::var_os("SYSTEMROOT").or_else(|| std::env::var_os("WINDIR"))
            {
                let win_temp = PathBuf::from(sys_root).join("Temp");
                if fs::symlink_metadata(&win_temp)
                    .is_ok_and(|m| m.is_dir() && !is_metadata_reparse_point(&m))
                {
                    return win_temp;
                }
            }
        }
    }
    std::env::temp_dir()
}

#[cfg(windows)]
fn is_current_process_elevated_windows() -> bool {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let proc_handle = unsafe { GetCurrentProcess() };
    let mut raw_token = HANDLE::default();
    if unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &mut raw_token) }.is_err() {
        return false;
    }
    let mut elevation = TOKEN_ELEVATION::default();
    let mut out_len: u32 = 0;
    let ok = unsafe {
        GetTokenInformation(
            raw_token,
            TokenElevation,
            Some((&mut elevation as *mut TOKEN_ELEVATION).cast()),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut out_len,
        )
    }
    .is_ok();
    let _ = unsafe { CloseHandle(raw_token) };
    ok && elevation.TokenIsElevated != 0
}

#[cfg(windows)]
mod win_virtdisk {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    use core_protocol::CancelToken;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_IO_PENDING, ERROR_OPERATION_ABORTED, ERROR_SUCCESS, HANDLE,
        WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows::Win32::Storage::Vhd::{
        AttachVirtualDisk, CompactVirtualDisk, DetachVirtualDisk, GetVirtualDiskOperationProgress,
        OpenVirtualDisk, ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER,
        ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY, ATTACH_VIRTUAL_DISK_PARAMETERS,
        ATTACH_VIRTUAL_DISK_PARAMETERS_0, ATTACH_VIRTUAL_DISK_PARAMETERS_0_0,
        ATTACH_VIRTUAL_DISK_VERSION_1, COMPACT_VIRTUAL_DISK_FLAG_NONE,
        COMPACT_VIRTUAL_DISK_PARAMETERS, COMPACT_VIRTUAL_DISK_PARAMETERS_0,
        COMPACT_VIRTUAL_DISK_PARAMETERS_0_0, COMPACT_VIRTUAL_DISK_VERSION_1,
        DETACH_VIRTUAL_DISK_FLAG_NONE, OPEN_VIRTUAL_DISK_FLAG_NONE, OPEN_VIRTUAL_DISK_PARAMETERS,
        OPEN_VIRTUAL_DISK_PARAMETERS_0, OPEN_VIRTUAL_DISK_PARAMETERS_0_0,
        OPEN_VIRTUAL_DISK_RW_DEPTH_DEFAULT, OPEN_VIRTUAL_DISK_VERSION_1,
        VIRTUAL_DISK_ACCESS_ATTACH_RO, VIRTUAL_DISK_ACCESS_DETACH, VIRTUAL_DISK_ACCESS_METAOPS,
        VIRTUAL_DISK_PROGRESS, VIRTUAL_STORAGE_TYPE, VIRTUAL_STORAGE_TYPE_DEVICE_VHD,
        VIRTUAL_STORAGE_TYPE_DEVICE_VHDX, VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
    };
    use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
    use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

    use super::{
        measure_file_physical_bytes, normalize_display_path, VhdxCompactError,
        VhdxCompactionEngine, VhdxCompactionStats,
    };
    use crate::ActionProgress;

    struct OwnedVirtualDiskHandle {
        handle: HANDLE,
        attached: bool,
    }

    impl Drop for OwnedVirtualDiskHandle {
        fn drop(&mut self) {
            unsafe {
                if self.attached {
                    let _ = DetachVirtualDisk(self.handle, DETACH_VIRTUAL_DISK_FLAG_NONE, 0);
                }
                if !self.handle.is_invalid() && !self.handle.0.is_null() {
                    let _ = CloseHandle(self.handle);
                }
            }
        }
    }

    struct OwnedEventHandle(HANDLE);

    impl Drop for OwnedEventHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() && !self.0 .0.is_null() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    /// RAII guard guaranteeing that any pending async `CompactVirtualDisk` IRP is cancelled and
    /// drained via `CancelIoEx` + `GetOverlappedResult(..., true)` before stack `OVERLAPPED` or
    /// `OwnedVirtualDiskHandle` (which calls `DetachVirtualDisk` + `CloseHandle`) leaves scope.
    struct PendingVirtDiskGuard<'a> {
        handle: HANDLE,
        overlapped: &'a mut OVERLAPPED,
        active: bool,
    }

    impl<'a> PendingVirtDiskGuard<'a> {
        fn new(handle: HANDLE, overlapped: &'a mut OVERLAPPED) -> Self {
            Self {
                handle,
                overlapped,
                active: true,
            }
        }

        fn overlapped_ptr(&self) -> *const OVERLAPPED {
            self.overlapped as *const OVERLAPPED
        }

        fn disarm(mut self) {
            self.active = false;
        }
    }

    impl Drop for PendingVirtDiskGuard<'_> {
        fn drop(&mut self) {
            if self.active {
                unsafe {
                    let _ = CancelIoEx(self.handle, Some(self.overlapped));
                    let mut transferred: u32 = 0;
                    let _ =
                        GetOverlappedResult(self.handle, self.overlapped, &mut transferred, true);
                }
                self.active = false;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_compact_pass_overlapped(
        handle: HANDLE,
        compact_params: &COMPACT_VIRTUAL_DISK_PARAMETERS,
        phase: &str,
        phase_label: &str,
        display_path: &str,
        cancel: Option<&CancelToken>,
        on_progress: &mut dyn FnMut(ActionProgress),
    ) -> Result<(), VhdxCompactError> {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(VhdxCompactError::Cancelled {
                phase: phase.to_string(),
                message: "虚拟盘压缩已安全取消并卸载句柄".to_string(),
            });
        }

        let raw_event =
            unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.map_err(|e| {
                VhdxCompactError::Failed(format!("CreateEventW failed for CompactVirtualDisk: {e}"))
            })?;
        let event = OwnedEventHandle(raw_event);
        let mut overlapped = OVERLAPPED {
            hEvent: event.0,
            ..Default::default()
        };

        on_progress(ActionProgress {
            phase: phase.to_string(),
            phase_label: phase_label.to_string(),
            files_done: 0,
            files_total: None,
            bytes_done: 0,
            bytes_total: None,
            percent: Some(0),
            cancellable: true,
            current_item: Some(display_path.to_string()),
        });

        let start_err = unsafe {
            CompactVirtualDisk(
                handle,
                COMPACT_VIRTUAL_DISK_FLAG_NONE,
                Some(compact_params),
                Some(&overlapped),
            )
        };

        if start_err == ERROR_SUCCESS {
            on_progress(ActionProgress {
                phase: phase.to_string(),
                phase_label: phase_label.to_string(),
                files_done: 0,
                files_total: None,
                bytes_done: 0,
                bytes_total: None,
                percent: Some(100),
                cancellable: true,
                current_item: Some(display_path.to_string()),
            });
            return Ok(());
        }

        if start_err != ERROR_IO_PENDING {
            return Err(VhdxCompactError::Failed(format!(
                "CompactVirtualDisk({phase}) failed (Win32 error {})",
                start_err.0
            )));
        }

        let pending = PendingVirtDiskGuard::new(handle, &mut overlapped);
        loop {
            if cancel.is_some_and(CancelToken::is_cancelled) {
                // Dropping `pending` synchronously invokes `CancelIoEx` + `GetOverlappedResult(..., true)`
                // so kernel cleanup completes BEFORE `OwnedVirtualDiskHandle::drop` detaches & closes.
                drop(pending);
                return Err(VhdxCompactError::Cancelled {
                    phase: phase.to_string(),
                    message: "虚拟盘压缩已安全取消并卸载句柄".to_string(),
                });
            }

            let mut progress = VIRTUAL_DISK_PROGRESS::default();
            let prog_err = unsafe {
                GetVirtualDiskOperationProgress(handle, pending.overlapped_ptr(), &mut progress)
            };
            if prog_err == ERROR_SUCCESS {
                let pct = progress
                    .CurrentValue
                    .saturating_mul(100)
                    .checked_div(progress.CompletionValue)
                    .map(|v| v.min(100) as u8);
                on_progress(ActionProgress {
                    phase: phase.to_string(),
                    phase_label: phase_label.to_string(),
                    files_done: 0,
                    files_total: None,
                    bytes_done: progress.CurrentValue,
                    bytes_total: (progress.CompletionValue > 0).then_some(progress.CompletionValue),
                    percent: pct,
                    cancellable: true,
                    current_item: Some(display_path.to_string()),
                });
            }

            let wait = unsafe { WaitForSingleObject(event.0, 200) };
            if wait == WAIT_OBJECT_0 {
                let mut final_prog = VIRTUAL_DISK_PROGRESS::default();
                let final_query = unsafe {
                    GetVirtualDiskOperationProgress(
                        handle,
                        pending.overlapped_ptr(),
                        &mut final_prog,
                    )
                };
                pending.disarm();
                if final_query == ERROR_SUCCESS {
                    if final_prog.OperationStatus == ERROR_SUCCESS.0 {
                        on_progress(ActionProgress {
                            phase: phase.to_string(),
                            phase_label: phase_label.to_string(),
                            files_done: 0,
                            files_total: None,
                            bytes_done: final_prog.CompletionValue,
                            bytes_total: (final_prog.CompletionValue > 0)
                                .then_some(final_prog.CompletionValue),
                            percent: Some(100),
                            cancellable: true,
                            current_item: Some(display_path.to_string()),
                        });
                        return Ok(());
                    }
                    if final_prog.OperationStatus == ERROR_OPERATION_ABORTED.0 {
                        return Err(VhdxCompactError::Cancelled {
                            phase: phase.to_string(),
                            message: "虚拟盘压缩已安全取消并卸载句柄".to_string(),
                        });
                    }
                    return Err(VhdxCompactError::Failed(format!(
                        "CompactVirtualDisk({phase}) completed with Win32 error {}",
                        final_prog.OperationStatus
                    )));
                }
                return Err(VhdxCompactError::Failed(format!(
                    "GetVirtualDiskOperationProgress({phase}) failed (Win32 error {})",
                    final_query.0
                )));
            } else if wait != WAIT_TIMEOUT {
                drop(pending);
                return Err(VhdxCompactError::Failed(format!(
                    "WaitForSingleObject({phase}) returned unexpected status 0x{:08X}",
                    wait.0
                )));
            }
        }
    }

    pub(super) fn compact_vhdx_native_with_progress_and_cancel(
        vhdx_path: &Path,
        cancel: Option<&CancelToken>,
        on_progress: &mut dyn FnMut(ActionProgress),
    ) -> Result<VhdxCompactionStats, VhdxCompactError> {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(VhdxCompactError::Cancelled {
                phase: "compacting_pass1".to_string(),
                message: "虚拟盘压缩在启动前已取消".to_string(),
            });
        }
        let meta = std::fs::symlink_metadata(vhdx_path).map_err(|err| {
            VhdxCompactError::Failed(format!(
                "virtual disk file does not exist or cannot be inspected '{}': {err}",
                vhdx_path.display()
            ))
        })?;
        if super::is_metadata_reparse_point(&meta) {
            return Err(VhdxCompactError::Failed(format!(
                "refusing to compact reparse point / symlink virtual disk path: '{}'",
                vhdx_path.display()
            )));
        }
        if !meta.is_file() {
            return Err(VhdxCompactError::Failed(format!(
                "virtual disk file does not exist: '{}'",
                vhdx_path.display()
            )));
        }

        let display_path = normalize_display_path(vhdx_path);
        let bytes_before = measure_file_physical_bytes(vhdx_path);
        let device_id = match vhdx_path
            .extension()
            .and_then(OsStr::to_str)
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("vhd") => VIRTUAL_STORAGE_TYPE_DEVICE_VHD,
            _ => VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
        };

        let storage_type = VIRTUAL_STORAGE_TYPE {
            DeviceId: device_id,
            VendorId: VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
        };
        let open_params = OPEN_VIRTUAL_DISK_PARAMETERS {
            Version: OPEN_VIRTUAL_DISK_VERSION_1,
            Anonymous: OPEN_VIRTUAL_DISK_PARAMETERS_0 {
                Version1: OPEN_VIRTUAL_DISK_PARAMETERS_0_0 {
                    RWDepth: OPEN_VIRTUAL_DISK_RW_DEPTH_DEFAULT,
                },
            },
        };
        let wide_path: Vec<u16> = vhdx_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let compact_params = COMPACT_VIRTUAL_DISK_PARAMETERS {
            Version: COMPACT_VIRTUAL_DISK_VERSION_1,
            Anonymous: COMPACT_VIRTUAL_DISK_PARAMETERS_0 {
                Version1: COMPACT_VIRTUAL_DISK_PARAMETERS_0_0 { Reserved: 0 },
            },
        };

        // Pass 1: File-system-aware read-only attach compaction (async OVERLAPPED + 200ms polling).
        let mut pass1_ok = false;
        let mut pass1_error: Option<String> = None;
        {
            let mut raw_handle = HANDLE::default();
            let access_full = VIRTUAL_DISK_ACCESS_METAOPS
                | VIRTUAL_DISK_ACCESS_ATTACH_RO
                | VIRTUAL_DISK_ACCESS_DETACH;
            let open_err = unsafe {
                OpenVirtualDisk(
                    &storage_type,
                    PCWSTR(wide_path.as_ptr()),
                    access_full,
                    OPEN_VIRTUAL_DISK_FLAG_NONE,
                    Some(&open_params),
                    &mut raw_handle,
                )
            };
            if open_err == ERROR_SUCCESS {
                let mut guard = OwnedVirtualDiskHandle {
                    handle: raw_handle,
                    attached: false,
                };
                let attach_params = ATTACH_VIRTUAL_DISK_PARAMETERS {
                    Version: ATTACH_VIRTUAL_DISK_VERSION_1,
                    Anonymous: ATTACH_VIRTUAL_DISK_PARAMETERS_0 {
                        Version1: ATTACH_VIRTUAL_DISK_PARAMETERS_0_0 { Reserved: 0 },
                    },
                };
                let attach_err = unsafe {
                    AttachVirtualDisk(
                        guard.handle,
                        None,
                        ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY
                            | ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER,
                        0,
                        Some(&attach_params),
                        None,
                    )
                };
                if attach_err == ERROR_SUCCESS {
                    guard.attached = true;
                    // Allow PnP/volume stack to settle briefly so NTFS/ReTrim metadata is visible.
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    match run_compact_pass_overlapped(
                        guard.handle,
                        &compact_params,
                        "compacting_pass1",
                        "正在压缩虚拟盘（阶段 1/2：文件系统空闲块裁剪）",
                        &display_path,
                        cancel,
                        on_progress,
                    ) {
                        Ok(()) => pass1_ok = true,
                        Err(VhdxCompactError::Cancelled { phase, message }) => {
                            drop(guard);
                            return Err(VhdxCompactError::Cancelled { phase, message });
                        }
                        Err(VhdxCompactError::Failed(msg)) => {
                            pass1_error = Some(format!("Pass 1 (RO-attached) {msg}"));
                        }
                    }
                } else {
                    pass1_error = Some(format!(
                        "Pass 1 AttachVirtualDisk(READ_ONLY|NO_DRIVE_LETTER) failed (Win32 error {})",
                        attach_err.0
                    ));
                }
                // Explicitly detach & close before Pass 2 opens the image detached.
                drop(guard);
            } else {
                pass1_error = Some(format!(
                    "Pass 1 OpenVirtualDisk(METAOPS|ATTACH_RO|DETACH) failed (Win32 error {})",
                    open_err.0
                ));
            }
        }

        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(VhdxCompactError::Cancelled {
                phase: "compacting_pass2".to_string(),
                message: "虚拟盘压缩已安全取消并卸载句柄".to_string(),
            });
        }

        // Pass 2: Detached file-system-agnostic zero-block scan (`OpenVirtualDisk(METAOPS)` only).
        let mut pass2_ok = false;
        let mut pass2_error: Option<String> = None;
        {
            const ERROR_SHARING_VIOLATION_CODE: u32 = 32;
            let mut raw_handle = HANDLE::default();
            let mut open_err = ERROR_SUCCESS;
            for attempt in 0..5u32 {
                if cancel.is_some_and(CancelToken::is_cancelled) {
                    return Err(VhdxCompactError::Cancelled {
                        phase: "compacting_pass2".to_string(),
                        message: "虚拟盘压缩已安全取消".to_string(),
                    });
                }
                open_err = unsafe {
                    OpenVirtualDisk(
                        &storage_type,
                        PCWSTR(wide_path.as_ptr()),
                        VIRTUAL_DISK_ACCESS_METAOPS,
                        OPEN_VIRTUAL_DISK_FLAG_NONE,
                        Some(&open_params),
                        &mut raw_handle,
                    )
                };
                if open_err == ERROR_SUCCESS
                    || open_err.0 != ERROR_SHARING_VIOLATION_CODE
                    || attempt == 4
                {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }

            if open_err == ERROR_SUCCESS {
                let guard = OwnedVirtualDiskHandle {
                    handle: raw_handle,
                    attached: false,
                };
                let pass2_res = run_compact_pass_overlapped(
                    guard.handle,
                    &compact_params,
                    "compacting_pass2",
                    "正在压缩虚拟盘（阶段 2/2：零块空间回收）",
                    &display_path,
                    cancel,
                    on_progress,
                );
                drop(guard);
                match pass2_res {
                    Ok(()) => pass2_ok = true,
                    Err(VhdxCompactError::Cancelled { phase, message }) => {
                        return Err(VhdxCompactError::Cancelled { phase, message });
                    }
                    Err(VhdxCompactError::Failed(msg)) => {
                        pass2_error = Some(format!("Pass 2 (detached) {msg}"));
                    }
                }
            } else {
                pass2_error = Some(format!(
                    "Pass 2 OpenVirtualDisk(METAOPS) failed (Win32 error {})",
                    open_err.0
                ));
            }
        }

        let bytes_after = measure_file_physical_bytes(vhdx_path);
        let reclaimed_bytes = bytes_before.saturating_sub(bytes_after);

        if !pass1_ok && !pass2_ok {
            return Err(VhdxCompactError::Failed(format!(
                "virtdisk.dll compaction failed in both passes: pass1=[{}], pass2=[{}]",
                pass1_error.unwrap_or_else(|| "unknown".to_string()),
                pass2_error.unwrap_or_else(|| "unknown".to_string()),
            )));
        }

        if reclaimed_bytes == 0 {
            if let Some(p2_err) = pass2_error {
                return Err(VhdxCompactError::Failed(format!(
                    "virtdisk.dll Pass 1 reclaimed 0 bytes and Pass 2 failed ({p2_err}); triggering diskpart fallback"
                )));
            }
            if let Some(p1_err) = pass1_error {
                return Err(VhdxCompactError::Failed(format!(
                    "virtdisk.dll Pass 1 failed ({p1_err}) and Pass 2 reclaimed 0 bytes; triggering diskpart fallback"
                )));
            }
        }

        Ok(VhdxCompactionStats {
            path: vhdx_path.to_path_buf(),
            bytes_before,
            bytes_after,
            reclaimed_bytes,
            engine: VhdxCompactionEngine::VirtDiskApi,
            fallback_reason: None,
        })
    }
}

#[cfg(windows)]
mod win_shell {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::E_UNEXPECTED;
    use windows::Win32::UI::Shell::{
        SHEmptyRecycleBinW, SHERB_NOCONFIRMATION, SHERB_NOPROGRESSUI, SHERB_NOSOUND,
    };

    use crate::error::ActionError;

    pub(super) fn empty_recycle_bin_native(volume: Option<&str>) -> Result<(), ActionError> {
        let wide_root: Option<Vec<u16>> = volume.map(|vol| {
            format!(r"{vol}\")
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect()
        });
        let root_ptr = match &wide_root {
            Some(buf) => PCWSTR(buf.as_ptr()),
            None => PCWSTR::null(),
        };
        let flags = SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND;
        let res = unsafe { SHEmptyRecycleBinW(None, root_ptr, flags) };
        match res {
            Ok(()) => Ok(()),
            // Windows returns E_UNEXPECTED (0x8000FFFF) when the Recycle Bin is already empty.
            Err(err) if err.code() == E_UNEXPECTED => Ok(()),
            Err(err) => Err(ActionError::CommandExecutionFailed {
                template_id: "empty_recycle_bin",
                program: "shell32.dll::SHEmptyRecycleBinW".to_string(),
                exit_code: Some(err.code().0),
                stderr: String::new(),
                message: format!("SHEmptyRecycleBinW failed: {err}"),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validators_enforce_drive_distro_and_oem_inf_regexes() {
        assert_eq!(
            validate_drive_letter("c:", "vssadmin_resize_shadowstorage", "for_volume").unwrap(),
            "C:"
        );
        assert!(
            validate_drive_letter(r"C:\", "vssadmin_resize_shadowstorage", "for_volume").is_err()
        );
        assert!(validate_drive_letter(
            "C: & whoami",
            "vssadmin_resize_shadowstorage",
            "for_volume"
        )
        .is_err());
        assert!(
            validate_drive_letter("1:", "vssadmin_resize_shadowstorage", "for_volume").is_err()
        );

        assert_eq!(
            validate_wsl_distro_name("Ubuntu-24.04").unwrap(),
            "Ubuntu-24.04"
        );
        assert!(validate_wsl_distro_name("--exec").is_err());
        assert!(validate_wsl_distro_name("Ubuntu;whoami").is_err());
        assert!(validate_wsl_distro_name("Ubuntu 24").is_err());

        assert_eq!(validate_oem_inf_name("OEM42.INF").unwrap(), "oem42.inf");
        assert!(validate_oem_inf_name("ntprint.inf").is_err());
        assert!(validate_oem_inf_name("oem.inf").is_err());
        assert!(validate_oem_inf_name("oem1234567.inf").is_err());
        assert!(validate_oem_inf_name(r"..\oem1.inf").is_err());
    }

    #[test]
    fn forbidden_shell_wrapper_detection_catches_all_shells() {
        for shell in [
            "cmd",
            "cmd.exe",
            r"C:\Windows\System32\cmd.exe",
            "powershell",
            "powershell.exe",
            "pwsh.exe",
            "bash",
        ] {
            assert!(is_forbidden_shell_program(shell), "must block {shell}");
        }
        assert!(!is_forbidden_shell_program("dism.exe"));
        assert!(!is_forbidden_shell_program(
            r"C:\Windows\System32\vssadmin.exe"
        ));
    }

    #[test]
    fn vss_max_size_enforces_numeric_bounds() {
        assert_eq!(VssMaxSize::Percent(1).validate_and_format().unwrap(), "1%");
        assert_eq!(
            VssMaxSize::Percent(100).validate_and_format().unwrap(),
            "100%"
        );
        assert!(VssMaxSize::Percent(0).validate_and_format().is_err());
        assert!(VssMaxSize::Percent(101).validate_and_format().is_err());

        assert_eq!(
            VssMaxSize::Megabytes(320).validate_and_format().unwrap(),
            "320MB"
        );
        assert!(VssMaxSize::Megabytes(319).validate_and_format().is_err());
        assert!(VssMaxSize::Megabytes(MAX_VSS_MEGABYTES + 1)
            .validate_and_format()
            .is_err());
    }

    #[cfg(windows)]
    #[test]
    fn temp_script_guard_locks_against_concurrent_writes_and_cleans_up() {
        let script_text = "select vdisk file=\"C:\\Users\\张三\\测试 目录\\ext4.vhdx\"\r\nexit\r\n";
        let guard = TempScriptGuard::write_temp(script_text).unwrap();
        let script_path = guard.path().to_path_buf();
        assert!(script_path.is_file());

        // REV-R1-030: Read-only access (like `diskpart.exe /s`) must succeed while guard is alive,
        // and the file MUST be UTF-16 LE with a leading `0xFF 0xFE` BOM so Chinese paths work on
        // all Windows locales without ANSI CP936 mojibake.
        let raw_bytes = fs::read(&script_path).unwrap();
        assert!(raw_bytes.len() >= 2 && raw_bytes[0] == 0xFF && raw_bytes[1] == 0xFE);
        assert_eq!((raw_bytes.len() - 2) % 2, 0);
        let units: Vec<u16> = raw_bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let decoded = String::from_utf16(&units).unwrap();
        assert_eq!(decoded, script_text);

        // Any concurrent writer trying to tamper with the script must be blocked by the kernel
        // `FILE_SHARE_READ` lock while `TempScriptGuard` is alive.
        let write_attempt = fs::OpenOptions::new().write(true).open(&script_path);
        assert!(
            write_attempt.is_err(),
            "TempScriptGuard must deny concurrent write access to prevent TOCTOU tampering"
        );

        let guard2 = TempScriptGuard::write_temp("exit\r\n").unwrap();
        assert_ne!(guard.path(), guard2.path());

        drop(guard);
        drop(guard2);
        assert!(
            !script_path.exists(),
            "TempScriptGuard must delete the temporary script on drop"
        );
    }

    #[test]
    fn windows_update_clean_restarts_wuauserv_when_bits_stop_fails() {
        use std::sync::Mutex;

        struct FailOnBitsStopRunner {
            calls: Mutex<Vec<Vec<String>>>,
        }

        impl ProcessRunner for FailOnBitsStopRunner {
            fn run(
                &self,
                template_id: &'static str,
                invocation: &ProcessInvocation,
            ) -> Result<ProcessOutput, ActionError> {
                self.calls.lock().unwrap().push(invocation.args.clone());
                if invocation.args == ["stop", "bits"] {
                    return Err(ActionError::CommandExecutionFailed {
                        template_id,
                        program: invocation.program.clone(),
                        exit_code: None,
                        stderr: "simulated spawn failure".to_string(),
                        message: "bits stop failed".to_string(),
                    });
                }
                Ok(ProcessOutput {
                    exit_code: 0,
                    stdout: "STOPPED".to_string(),
                    stderr: String::new(),
                })
            }
        }

        let runner = FailOnBitsStopRunner {
            calls: Mutex::new(Vec::new()),
        };
        let guard = PathGuard::from_user_profile(r"C:\Users\Alice");
        let exec = CommandExecutor::new(
            guard,
            runner,
            WindowsVirtDiskCompactor,
            WindowsRecycleBinCleaner,
        );
        let plan = exec
            .plan(&CommandTemplate::WindowsUpdateCacheClean)
            .unwrap();
        let err = exec
            .exec_windows_update_clean(
                "windows_update_clean",
                &plan,
                Path::new(r"C:\Windows\SoftwareDistribution\Download"),
            )
            .unwrap_err();
        assert_eq!(err.code(), "command_execution_failed");

        let recorded = exec.runner.calls.lock().unwrap().clone();
        assert!(
            recorded.iter().any(|args| args == &["start", "wuauserv"]),
            "wuauserv must be restarted if stopping bits returns an error; calls={recorded:?}"
        );
    }

    #[test]
    fn resolve_program_without_cwd_rejects_unknown_bare_executable() {
        let err = resolve_program_without_cwd(
            "uv_cache_prune",
            "definitely_nonexistent_diskpulse_tool_xyz_12345",
        )
        .unwrap_err();
        assert_eq!(err.code(), "command_execution_failed");
    }

    #[test]
    fn rev_r1_033_read_pipe_bounded_truncates_oversized_stream_at_4mib() {
        let oversized = vec![b'A'; MAX_COMMAND_OUTPUT_BYTES + 128 * 1024];
        let captured = read_pipe_bounded(Some(std::io::Cursor::new(oversized)));
        assert!(captured.len() <= MAX_COMMAND_OUTPUT_BYTES + 64);
        assert!(
            String::from_utf8_lossy(&captured).contains("output truncated at 4 MiB"),
            "expected truncation notice in bounded capture"
        );
    }

    #[cfg(windows)]
    #[test]
    fn rev_r1_033_windows_process_runner_times_out_and_kills_process_tree() {
        // Use a real non-shell Windows system binary (`ping.exe -n 20 127.0.0.1`) that runs ~19s,
        // with a tight 350ms timeout; Job Object + kill MUST terminate promptly without deadlocking.
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let ping_exe = PathBuf::from(system_root).join("System32").join("ping.exe");
        let runner = WindowsProcessRunner;
        let inv = ProcessInvocation {
            program: ping_exe.to_string_lossy().into_owned(),
            args: vec!["-n".to_string(), "20".to_string(), "127.0.0.1".to_string()],
            step_label: "rev-r1-033 timeout probe".to_string(),
            allow_nonzero_exit: false,
        };
        let started = std::time::Instant::now();
        let err = runner
            .run_with_timeout("dism_analyze", &inv, std::time::Duration::from_millis(350))
            .unwrap_err();
        let elapsed = started.elapsed();
        assert_eq!(err.code(), "command_execution_failed");
        assert!(
            err.to_string().contains("timed out"),
            "expected timeout message, got: {err}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "process tree timeout took too long: {elapsed:?}"
        );
    }

    #[test]
    fn compact_vhdx_streams_phases_and_cancel_never_triggers_diskpart_fallback() {
        let guard = PathGuard::from_user_profile(r"C:\Users\Alice");
        let runner = MockProcessRunner::new();
        let compactor = MockVhdxCompactor::succeeding(10_000, 4_000);
        let exec = CommandExecutor::new(
            guard.clone(),
            runner,
            compactor,
            MockRecycleBinCleaner::new(),
        )
        .with_vhdx_lock_verifier(MockVhdxLockVerifier::unlocked());
        let tpl = CommandTemplate::CompactVhdx {
            vhdx_path: PathBuf::from(r"C:\Users\Alice\AppData\Local\wsl\ext4.vhdx"),
            shutdown_wsl_first: true,
            allow_diskpart_fallback: true,
        };

        // 1. Normal execution emits shutting_down_wsl -> verifying_lock -> compacting_pass1 -> compacting_pass2 -> done.
        let mut phases = Vec::new();
        let rep = exec
            .execute_with_progress_and_cancel(&tpl, None, None, &mut |ev| {
                phases.push(ev.phase);
            })
            .unwrap();
        assert_eq!(rep.reclaimed_bytes, 6_000);
        assert_eq!(
            phases,
            vec![
                "shutting_down_wsl",
                "verifying_lock",
                "compacting_pass1",
                "compacting_pass2",
                "done"
            ]
        );

        // 2. Cancel during compacting_pass1 -> returns operation_cancelled and NEVER invokes diskpart!
        let runner2 = MockProcessRunner::new();
        let compactor2 = MockVhdxCompactor::succeeding(10_000, 4_000);
        let exec2 = CommandExecutor::new(
            guard.clone(),
            runner2,
            compactor2,
            MockRecycleBinCleaner::new(),
        )
        .with_vhdx_lock_verifier(MockVhdxLockVerifier::unlocked());
        let cancel = CancelToken::new();
        let cancel_clone = cancel.clone();
        let err = exec2
            .execute_with_progress_and_cancel(&tpl, None, Some(&cancel), &mut |ev| {
                if ev.phase == "compacting_pass1" {
                    cancel_clone.cancel();
                }
            })
            .unwrap_err();
        assert_eq!(err.code(), "operation_cancelled");
        assert!(
            exec2
                .runner()
                .recorded_invocations()
                .iter()
                .all(|inv| !inv.program.to_ascii_lowercase().contains("diskpart")),
            "cancelled virtdisk compaction must NEVER fall back to diskpart"
        );

        // 3. When native virtdisk fails and diskpart fallback runs, diskpart_fallback is non-cancellable.
        let runner3 = MockProcessRunner::new();
        let compactor3 = MockVhdxCompactor::failing("mock virtdisk failure");
        let exec3 = CommandExecutor::new(guard, runner3, compactor3, MockRecycleBinCleaner::new())
            .with_vhdx_lock_verifier(MockVhdxLockVerifier::unlocked());
        let mut saw_non_cancellable_diskpart = false;
        let _ = exec3
            .execute_with_progress_and_cancel(&tpl, None, None, &mut |ev| {
                if ev.phase == "diskpart_fallback" {
                    assert!(!ev.cancellable, "diskpart_fallback must be non-cancellable");
                    saw_non_cancellable_diskpart = true;
                }
            })
            .unwrap();
        assert!(saw_non_cancellable_diskpart);
    }

    #[cfg(windows)]
    #[test]
    fn e44a_command_measure_allows_wof_leaf_while_vhdx_probe_rejects_reparse() {
        let dir = std::env::temp_dir().join(format!(
            "diskpulse-cmd-wof-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("sample.bin");
        let logical_len = 512 * 1024;
        fs::write(&file, vec![b'Z'; logical_len]).unwrap();

        let sysroot = std::env::var("SYSTEMROOT").unwrap_or_else(|_| r"C:\Windows".to_string());
        let compact_ok =
            std::process::Command::new(PathBuf::from(sysroot).join(r"System32\compact.exe"))
                .args(["/c", "/f", "/exe:xpress8k"])
                .arg(&file)
                .output()
                .is_ok_and(|o| o.status.success())
                && matches!(
                    crate::guardrails::classify_reparse_point(&file),
                    Ok(crate::guardrails::ReparsePointKind::WofFileCompressed)
                );

        if compact_ok {
            let measured = measure_tree_physical_bytes(&dir);
            assert!(
                measured > 0 && measured < logical_len as u64,
                "measure_tree_physical_bytes should count compressed physical size for WOF leaf, got {measured}"
            );
        }

        // `.vhdx` lock probe MUST remain fail-closed for reparse points (e.g. NTFS Junction).
        let target_dir = dir.join("j_target");
        let link_dir = dir.join("j_link.vhdx");
        fs::create_dir_all(&target_dir).unwrap();
        crate::junction::create_junction(&link_dir, &target_dir).unwrap();
        assert!(matches!(
            probe_vhdx_lock_once(&link_dir),
            VhdxLockProbeOutcome::Locked { .. }
        ));
        assert_eq!(measure_tree_physical_bytes(&link_dir), 0);

        let _ = crate::junction::remove_junction(&link_dir);
        let _ = fs::remove_dir(&target_dir);
        let _ = fs::remove_file(&file);
        let _ = fs::remove_dir(&dir);
    }
}
