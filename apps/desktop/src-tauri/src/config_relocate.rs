//! Normal-privilege desktop bridge for V1.7 config-aware relocation
//! (`probe_config_relocations`, `RecipeKind::ConfigAwareRelocate`, and config-adapter mapping for
//! `GovernancePage` & `SoftwareUsageView`, `E5.3b`, Spec 09 §6 & §10.1).
//!
//! **Execution context invariant**: Probing, preflight, config patching, data migration, and
//! rollback MUST ONLY execute inside the normal-privilege interactive user process
//! (`diskpulse.exe`), NEVER routed to Helper or Service.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use core_actions::{
    execute_config_relocate_with, preflight_config_relocate_with,
    probe_all_config_relocations_with, resolve_env_redirect_target, ActionError, ActionProgress,
    CargoMigrationScope, ConfigAdapterId, ConfigAdapterProbeItem, ConfigConflict,
    ConfigRelocateAvailability, ConfigRelocateDeps, ConfigRelocateEnv, ConfigRelocateMechanism,
    ConfigRelocateReport, ConfigRelocateRequest, EnvChangeBroadcaster, EnvMigrationMode,
    EnvRegistryStore, LockInspector, PathGuard, ProcessNameProbe, RelocationLedgerStore,
    RelocationStatus, RunningProcessInfo, VolumeProbe, WindowsEnvBroadcaster,
    WindowsEnvRegistryStore, WindowsProcessNameProbe, WindowsRestartManager, WindowsVolumeProbe,
    CONFIRM_CARGO_HOME_PATH_IMPACT,
};
use core_protocol::{normalize_volume, CancelToken, UserContext, VolumeDriveInfo};
use core_rules::InstalledSoftwareInventory;
use diskpulse_helper::list_local_volumes;
use serde::{Deserialize, Serialize};

use crate::actions::{
    collect_target_drives, compute_action_plan_fingerprint, current_epoch_ms_desktop,
    generate_plan_uuid_v4, map_action_err, ActionPlan, CachedActionPlan, PlanConfirmation,
    PlanLifecycleState, PlanReversibility, PlanStep, PlanStepKind, PlannedStepPayload,
    PreviewSoftwarePlanRequest, StepReceipt, StepStatus, TargetDriveOptionDto,
    DEFAULT_ACTION_PLAN_TTL_MS, PLAN_SETTLE_STEP_ID,
};
use crate::dto::{CommandError, EstimateConfidence, EstimatedReclaimRange, RecipeKind};
use crate::governance::{
    find_executable_in_path_dirs, find_matching_installed_app, parse_process_path_dirs,
};
use crate::software::{SoftwareEntryRole, SoftwareUsageGroupDto};
use crate::state::DesktopState;

pub const STEP_CONFIG_RELOCATE_APPLY: &str = "cfg-patch-and-relocate";

/// Request payload for `probe_config_relocations` (Spec 09 §10.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeConfigRelocationsRequest {
    /// Optional scanned volume filter/hint (used to enrich adapters with zero-IO memory-tree sizes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    /// Optional preferred non-system target drive (e.g. `"D:"`) for generating `suggested_target_path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_target_drive: Option<String>,
}

/// Enriched probe item for one of the 18 V1.7 config-aware adapters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigAdapterProbeItemDto {
    pub adapter: ConfigAdapterId,
    pub adapter_id: String,
    pub display_name: String,
    pub rule_id: String,
    pub default_subdir: String,
    pub mechanism: ConfigRelocateMechanism,
    pub availability: ConfigRelocateAvailability,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downgrade_reason: Option<String>,
    pub manual_guide: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_env_var: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_env_value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_file_path: Option<String>,
    pub config_file_exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_config_value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_source_dir: Option<String>,
    pub source_exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_current_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_target_path: Option<String>,
    pub is_on_system_drive: bool,
    pub default_migration_mode: EnvMigrationMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_confirmation_key: Option<String>,
    #[serde(default)]
    pub running_processes: Vec<RunningProcessInfo>,
    #[serde(default)]
    pub conflicts: Vec<ConfigConflict>,
    #[serde(default)]
    pub advisories: Vec<String>,
    pub has_hub_symlinks: bool,
    pub hub_symlink_count: u64,
    #[serde(default)]
    pub is_tool_installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_signal: Option<String>,
    /// Physical bytes observed in the already-scanned in-memory `DirectoryTree` (`None` if not scanned).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanned_allocated_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanned_file_count: Option<u64>,
}

/// Aggregated response returned by `probe_config_relocations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigRelocationProbeReportDto {
    pub system_drive: String,
    pub available_target_drives: Vec<TargetDriveOptionDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_target_drive: Option<String>,
    pub adapters: Vec<ConfigAdapterProbeItemDto>,
    pub ready_count: usize,
    pub downgraded_count: usize,
    pub conflict_count: usize,
}

/// Backend-authoritative step payload for `RecipeKind::ConfigAwareRelocate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ConfigRelocateStepPayload {
    pub adapter: ConfigAdapterId,
    pub target_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_volume: Option<String>,
    pub target_volume: String,
    pub migration_mode: EnvMigrationMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub go_cache_target: Option<String>,
    pub cargo_scope: CargoMigrationScope,
    pub resolve_conflicts: bool,
    pub is_cross_volume: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_confirmation_key: Option<String>,
    pub expected_reclaimed_bytes: u64,
    pub expected_physical_bytes: u64,
    pub expected_file_count: u64,
}

/// Result of executing a `ConfigRelocateStepPayload` inside `execute_software_plan`.
pub(crate) struct ConfigRelocateStepExecutionOutcome {
    pub receipt: StepReceipt,
    pub mutated_path: Option<String>,
    pub dest_volume: Option<String>,
    pub immediate_reclaim_bytes: u64,
    pub cross_volume_moved_bytes: u64,
    pub delta_unmeasured: bool,
    pub was_cancelled: bool,
}

/// Injectable execution runtime for `RecipeKind::ConfigAwareRelocate` steps so desktop tests can
/// exercise the full `ActionPlan` pipeline without touching the real Windows Registry.
pub(crate) trait ConfigRelocateStepRuntime: Send + Sync {
    fn execute_config_relocate(
        &self,
        req: &ConfigRelocateRequest,
        ledger: &mut RelocationLedgerStore,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ActionProgress),
    ) -> Result<ConfigRelocateReport, ActionError>;
}

/// Production Windows runtime strictly bound to the real interactive user's normal-privilege
/// context (`HKCU\Environment` + user profile config files; zero `PrivilegedBackend` calls).
pub(crate) struct WindowsConfigRelocateStepRuntime<'a> {
    pub user_ctx: &'a UserContext,
    pub data_dir_root: &'a Path,
}

impl ConfigRelocateStepRuntime for WindowsConfigRelocateStepRuntime<'_> {
    fn execute_config_relocate(
        &self,
        req: &ConfigRelocateRequest,
        ledger: &mut RelocationLedgerStore,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ActionProgress),
    ) -> Result<ConfigRelocateReport, ActionError> {
        let guard = PathGuard::from_user_context(self.user_ctx);
        let env = ConfigRelocateEnv::from_user_context(self.user_ctx);
        let reg = WindowsEnvRegistryStore::current_user();
        let broadcaster = WindowsEnvBroadcaster::default();
        let locks = WindowsRestartManager;
        let vol = WindowsVolumeProbe;
        let procs = WindowsProcessNameProbe;
        let deps = ConfigRelocateDeps::new(
            &guard,
            &env,
            self.data_dir_root,
            &reg,
            &broadcaster,
            &locks,
            &vol,
            &procs,
        );
        execute_config_relocate_with(req, &deps, ledger, cancel, Some(on_progress))
    }
}

/// Maps a built-in YAML rule ID to its corresponding V1.7 [`ConfigAdapterId`].
pub(crate) fn config_adapter_for_rule_id(rule_id: &str) -> Option<ConfigAdapterId> {
    let trimmed = rule_id.trim();
    ConfigAdapterId::ALL
        .into_iter()
        .find(|adapter| adapter.rule_id().eq_ignore_ascii_case(trimmed))
}

/// Maps an `HKCU\Environment` variable name to its corresponding V1.7 [`ConfigAdapterId`].
pub(crate) fn config_adapter_for_env_var(env_var: &str) -> Option<ConfigAdapterId> {
    let key = env_var.trim().to_ascii_uppercase();
    if key == "GOMODCACHE" {
        return Some(ConfigAdapterId::Go);
    }
    ConfigAdapterId::ALL.into_iter().find(|adapter| {
        adapter
            .primary_env_var()
            .is_some_and(|v| v.eq_ignore_ascii_case(&key))
    })
}

/// Resolves a [`ConfigAdapterId`] from a software group's identity and active `DataMigrate` paths.
pub(crate) fn resolve_config_adapter_for_software_group(
    group: &SoftwareUsageGroupDto,
) -> Option<ConfigAdapterId> {
    let migrate_paths: Vec<&str> = group
        .entries
        .iter()
        .filter(|e| {
            !e.is_ignored && e.role == SoftwareEntryRole::DataMigrate && e.effective_bytes > 0
        })
        .map(|e| e.full_path.as_str())
        .collect();
    resolve_config_adapter_from_software_id(
        &group.software_id,
        Some(&group.display_name),
        &migrate_paths,
    )
}

/// Resolves a [`ConfigAdapterId`] from a `software_id`, optional `display_name`, and entry paths.
pub(crate) fn resolve_config_adapter_from_software_id(
    software_id: &str,
    display_name: Option<&str>,
    entry_paths: &[&str],
) -> Option<ConfigAdapterId> {
    let id_lower = software_id.trim().to_ascii_lowercase();
    let stripped = id_lower
        .strip_prefix("rule:")
        .or_else(|| id_lower.strip_prefix("win32:"))
        .or_else(|| id_lower.strip_prefix("appx:"))
        .unwrap_or(&id_lower);
    let dn_compact: String = display_name
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let paths_lower: Vec<String> = entry_paths
        .iter()
        .map(|p| p.replace('/', "\\").to_ascii_lowercase())
        .collect();

    if stripped == "ollama" || id_lower.contains("ollama") || dn_compact == "ollama" {
        return Some(ConfigAdapterId::Ollama);
    }
    if stripped == "huggingface"
        || id_lower.contains("huggingface")
        || dn_compact.contains("huggingface")
    {
        return Some(ConfigAdapterId::HuggingFace);
    }
    if stripped == "modelscope"
        || id_lower.contains("modelscope")
        || dn_compact.contains("modelscope")
    {
        return Some(ConfigAdapterId::ModelScope);
    }
    if stripped == "pytorch" || id_lower.contains("pytorch") || dn_compact.contains("pytorch") {
        if paths_lower
            .iter()
            .any(|p| p.contains("triton") || p.contains("inductor"))
        {
            return Some(ConfigAdapterId::Triton);
        }
        return Some(ConfigAdapterId::Torch);
    }
    if stripped == "uv" || id_lower == "win32:astraluv" || dn_compact == "uvpython" {
        if paths_lower
            .iter()
            .any(|p| p.contains("\\uv\\python") || p.ends_with("\\python"))
        {
            return Some(ConfigAdapterId::UvPython);
        }
        return Some(ConfigAdapterId::Uv);
    }
    if stripped == "pnpm" || dn_compact == "pnpm" {
        return Some(ConfigAdapterId::Pnpm);
    }
    if stripped == "nodejs-npm"
        || stripped == "nodejs"
        || dn_compact == "nodejsnpm"
        || dn_compact == "nodejs"
    {
        return Some(ConfigAdapterId::Npm);
    }
    if stripped == "python-pip" || dn_compact == "pythonpip" {
        return Some(ConfigAdapterId::Pip);
    }
    if stripped == "conda"
        || stripped.contains("miniconda")
        || stripped.contains("anaconda")
        || dn_compact.contains("conda")
    {
        if paths_lower.iter().any(|p| p.contains("\\envs")) {
            return Some(ConfigAdapterId::CondaEnvs);
        }
        return Some(ConfigAdapterId::CondaPkgs);
    }
    if stripped == "maven" || id_lower.contains("maven") || dn_compact.contains("maven") {
        return Some(ConfigAdapterId::Maven);
    }
    if stripped == "golang"
        || stripped == "goprogramminglanguage"
        || dn_compact == "go"
        || dn_compact == "golang"
        || dn_compact == "goprogramminglanguage"
    {
        return Some(ConfigAdapterId::Go);
    }
    if stripped == "gradle" || dn_compact == "gradle" {
        return Some(ConfigAdapterId::Gradle);
    }
    if stripped == "rust-cargo"
        || stripped == "rustup"
        || stripped == "cargo"
        || dn_compact.contains("rustcargo")
    {
        return Some(ConfigAdapterId::Cargo);
    }
    if stripped == "lmstudio" || id_lower.contains("lmstudio") || dn_compact.contains("lmstudio") {
        return Some(ConfigAdapterId::LmStudio);
    }
    if stripped == "jan" || stripped == "janai" || dn_compact == "jan" {
        return Some(ConfigAdapterId::Jan);
    }

    None
}

fn adapter_tool_probes(
    adapter: ConfigAdapterId,
) -> (&'static [&'static str], &'static [&'static str]) {
    match adapter {
        ConfigAdapterId::Ollama => (&["ollama.exe"], &["ollama"]),
        ConfigAdapterId::HuggingFace => (&["huggingface-cli.exe", "hf.exe"], &["hugging face"]),
        ConfigAdapterId::ModelScope => (&["modelscope.exe"], &["modelscope"]),
        ConfigAdapterId::Torch | ConfigAdapterId::Triton => (&[], &["pytorch"]),
        ConfigAdapterId::Uv | ConfigAdapterId::UvPython => (&["uv.exe"], &["astral uv", "uv"]),
        ConfigAdapterId::Pnpm => (&["pnpm.cmd", "pnpm.exe"], &["pnpm"]),
        ConfigAdapterId::Npm => (&["npm.cmd", "node.exe"], &["node.js"]),
        ConfigAdapterId::Pip => (
            &["pip.exe", "pip3.exe", "python.exe"],
            &["python 3", "python "],
        ),
        ConfigAdapterId::CondaPkgs | ConfigAdapterId::CondaEnvs => {
            (&["conda.exe", "conda.bat"], &["miniconda", "anaconda"])
        }
        ConfigAdapterId::Maven => (&["mvn.cmd", "mvn.bat"], &["apache maven", "maven"]),
        ConfigAdapterId::Go => (&["go.exe"], &["go programming language", "golang"]),
        ConfigAdapterId::Gradle => (&["gradle.bat", "gradle.exe"], &["gradle", "android studio"]),
        ConfigAdapterId::Cargo => (&["cargo.exe"], &["rustup", "rust"]),
        ConfigAdapterId::LmStudio => (&["lms.exe"], &["lm studio"]),
        ConfigAdapterId::Jan => (&[], &["jan"]),
    }
}

fn detect_config_adapter_installed(
    item: &ConfigAdapterProbeItem,
    path_dirs: &[PathBuf],
    inventory: &InstalledSoftwareInventory,
) -> (bool, Option<String>) {
    if item.current_env_value.is_some() {
        return (true, Some("已配置用户环境变量".to_string()));
    }
    if item.config_file_exists && item.current_config_value.is_some() {
        return (true, Some("已检测到工具配置文件路径项".to_string()));
    }
    if item.source_exists {
        return (true, Some("检测到本地默认数据目录".to_string()));
    }
    if item.config_file_exists {
        return (true, Some("检测到本地工具配置文件".to_string()));
    }
    if !item.running_processes.is_empty() {
        return (
            true,
            Some(format!(
                "检测到运行中进程：{}",
                item.running_processes[0].exe_name
            )),
        );
    }

    let (cli_exes, app_keywords) = adapter_tool_probes(item.adapter);
    if let Some(exe) = find_executable_in_path_dirs(cli_exes, path_dirs) {
        return (true, Some(format!("检测到命令 {exe}")));
    }
    if let Some(app_name) = find_matching_installed_app(app_keywords, inventory) {
        return (true, Some(format!("已安装应用：{app_name}")));
    }

    (false, None)
}

fn extract_volume_upper(path: &str) -> Option<String> {
    let bytes = path.trim().as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

fn parse_migration_mode_option(raw: &str) -> Result<EnvMigrationMode, CommandError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "redirect_only" => Ok(EnvMigrationMode::RedirectOnly),
        "copy_and_keep_source" => Ok(EnvMigrationMode::CopyAndKeepSource),
        "move_to_target" => Ok(EnvMigrationMode::MoveToTarget),
        other => Err(CommandError::new(
            "invalid_request",
            format!(
                "未知迁移模式 options.mode='{other}'（支持 redirect_only / copy_and_keep_source / move_to_target）"
            ),
        )),
    }
}

fn parse_cargo_scope_option(raw: &str) -> Result<CargoMigrationScope, CommandError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "redirect_only" => Ok(CargoMigrationScope::RedirectOnly),
        "registry_and_git_only" => Ok(CargoMigrationScope::RegistryAndGitOnly),
        "full_cargo_home" => Ok(CargoMigrationScope::FullCargoHome),
        other => Err(CommandError::new(
            "invalid_request",
            format!(
                "未知 Cargo 迁移范围 options.cargo_scope='{other}'（支持 redirect_only / registry_and_git_only / full_cargo_home）"
            ),
        )),
    }
}

fn mechanism_label(m: ConfigRelocateMechanism) -> &'static str {
    match m {
        ConfigRelocateMechanism::EnvOnly => "env_only",
        ConfigRelocateMechanism::ConfigFileOnly => "config_file_only",
        ConfigRelocateMechanism::EnvAndConfigFile => "env_and_config_file",
    }
}

fn migration_mode_label(m: EnvMigrationMode) -> &'static str {
    match m {
        EnvMigrationMode::RedirectOnly => "redirect_only",
        EnvMigrationMode::CopyAndKeepSource => "copy_and_keep_source",
        EnvMigrationMode::MoveToTarget => "move_to_target",
    }
}

fn cargo_scope_label(s: CargoMigrationScope) -> &'static str {
    match s {
        CargoMigrationScope::RedirectOnly => "redirect_only",
        CargoMigrationScope::RegistryAndGitOnly => "registry_and_git_only",
        CargoMigrationScope::FullCargoHome => "full_cargo_home",
    }
}

impl DesktopState {
    /// Probes all 18 V1.7 config-aware relocation adapters strictly inside the normal-privilege
    /// interactive user process (zero `PrivilegedBackend` calls; Spec 09 §6 & §10.1).
    pub fn probe_config_relocations(
        &self,
        req: &ProbeConfigRelocationsRequest,
    ) -> Result<ConfigRelocationProbeReportDto, CommandError> {
        let volumes = list_local_volumes();
        let guard = PathGuard::from_user_context(self.user_context());
        let env = ConfigRelocateEnv::from_user_context(self.user_context());
        let reg = WindowsEnvRegistryStore::current_user();
        let broadcaster = WindowsEnvBroadcaster::default();
        let locks = WindowsRestartManager;
        let vol_probe = WindowsVolumeProbe;
        let procs = WindowsProcessNameProbe;
        let deps = ConfigRelocateDeps::new(
            &guard,
            &env,
            self.data_dir().root.as_path(),
            &reg,
            &broadcaster,
            &locks,
            &vol_probe,
            &procs,
        );
        let path_dirs = parse_process_path_dirs();
        let inventory = self.get_or_collect_local_inventory();
        self.probe_config_relocations_with(req, &deps, &volumes, &path_dirs, &inventory)
    }

    pub(crate) fn probe_config_relocations_with<S, B, L, V, P>(
        &self,
        req: &ProbeConfigRelocationsRequest,
        deps: &ConfigRelocateDeps<'_, S, B, L, V, P>,
        volumes: &[VolumeDriveInfo],
        path_dirs: &[PathBuf],
        inventory: &InstalledSoftwareInventory,
    ) -> Result<ConfigRelocationProbeReportDto, CommandError>
    where
        S: EnvRegistryStore,
        B: EnvChangeBroadcaster,
        L: LockInspector,
        V: VolumeProbe,
        P: ProcessNameProbe,
    {
        let volume_filter = req
            .volume
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|v| {
                normalize_volume(v)
                    .map_err(|err| CommandError::new("invalid_request", err.to_string()))
            })
            .transpose()?;

        let system_drive = volumes
            .iter()
            .find(|v| v.is_system_drive)
            .map(|v| v.volume.clone())
            .unwrap_or_else(|| "C:".to_string());
        let available_target_drives = collect_target_drives(&system_drive, volumes);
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
                let pref = self.user_preferences_config().default_migrate_drive;
                pref.as_deref()
                    .and_then(|d| normalize_volume(d).ok())
                    .filter(|d| {
                        available_target_drives
                            .iter()
                            .any(|cand| cand.volume.eq_ignore_ascii_case(d))
                    })
            })
            .or_else(|| available_target_drives.first().map(|d| d.volume.clone()));

        let raw = probe_all_config_relocations_with(deps).map_err(map_action_err)?;
        let cache = self
            .cached_scans()
            .read()
            .map_err(|_| CommandError::new("internal_error", "cached_scans lock poisoned"))?;

        let adapters = raw
            .adapters
            .into_iter()
            .map(|item| {
                let effective_str = item
                    .effective_current_path
                    .as_ref()
                    .map(|p| p.display().to_string());
                let detected_str = item
                    .detected_source_dir
                    .as_ref()
                    .map(|p| p.display().to_string());
                let lookup_path = detected_str.as_deref().or(effective_str.as_deref());

                let is_on_system_drive = effective_str
                    .as_deref()
                    .or(detected_str.as_deref())
                    .and_then(extract_volume_upper)
                    .is_some_and(|vol| vol.eq_ignore_ascii_case(&system_drive));

                let suggested_target_path = selected_target_drive.as_deref().map(|drive| {
                    resolve_env_redirect_target(drive, &item.default_subdir)
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|_| format!(r"{drive}\{}", item.default_subdir))
                });

                let (is_tool_installed, installed_signal) =
                    detect_config_adapter_installed(&item, path_dirs, inventory);

                let (scanned_allocated_bytes, scanned_file_count) = lookup_path
                    .and_then(|path| {
                        let vol = extract_volume_upper(path)?;
                        if let Some(ref filter) = volume_filter {
                            if !vol.eq_ignore_ascii_case(filter) {
                                return None;
                            }
                        }
                        let cached = cache.get(&vol)?;
                        let node_id = cached.tree.find_by_path(path)?;
                        let node = cached.tree.get(node_id)?;
                        Some((node.allocated_bytes, node.file_count))
                    })
                    .map(|(b, c)| (Some(b), Some(c)))
                    .unwrap_or((None, None));

                ConfigAdapterProbeItemDto {
                    adapter: item.adapter,
                    adapter_id: item.adapter_id,
                    display_name: item.display_name,
                    rule_id: item.rule_id,
                    default_subdir: item.default_subdir,
                    mechanism: item.mechanism,
                    availability: item.availability,
                    downgrade_reason: item.downgrade_reason,
                    manual_guide: item.manual_guide,
                    primary_env_var: item.primary_env_var,
                    current_env_value: item.current_env_value,
                    config_file_path: item.config_file_path.map(|p| p.display().to_string()),
                    config_file_exists: item.config_file_exists,
                    current_config_value: item.current_config_value,
                    detected_source_dir: detected_str,
                    source_exists: item.source_exists,
                    effective_current_path: effective_str,
                    suggested_target_path,
                    is_on_system_drive,
                    default_migration_mode: item.default_migration_mode,
                    required_confirmation_key: item.required_confirmation_key,
                    running_processes: item.running_processes,
                    conflicts: item.conflicts,
                    advisories: item.advisories,
                    has_hub_symlinks: item.has_hub_symlinks,
                    hub_symlink_count: item.hub_symlink_count,
                    is_tool_installed,
                    installed_signal,
                    scanned_allocated_bytes,
                    scanned_file_count,
                }
            })
            .collect();

        Ok(ConfigRelocationProbeReportDto {
            system_drive,
            available_target_drives,
            selected_target_drive,
            adapters,
            ready_count: raw.ready_count,
            downgraded_count: raw.downgraded_count,
            conflict_count: raw.conflict_count,
        })
    }

    /// Generates an immutable, backend-cached `RecipeKind::ConfigAwareRelocate` [`ActionPlan`]
    /// strictly inside the normal-privilege interactive user process (Spec 09 §6 & §10.1).
    pub fn preview_config_aware_relocate_plan(
        &self,
        req: &PreviewSoftwarePlanRequest,
    ) -> Result<ActionPlan, CommandError> {
        let volumes = list_local_volumes();
        let guard = PathGuard::from_user_context(self.user_context());
        let env = ConfigRelocateEnv::from_user_context(self.user_context());
        let reg = WindowsEnvRegistryStore::current_user();
        let broadcaster = WindowsEnvBroadcaster::default();
        let locks = WindowsRestartManager;
        let vol_probe = WindowsVolumeProbe;
        let procs = WindowsProcessNameProbe;
        let deps = ConfigRelocateDeps::new(
            &guard,
            &env,
            self.data_dir().root.as_path(),
            &reg,
            &broadcaster,
            &locks,
            &vol_probe,
            &procs,
        );
        self.preview_config_aware_relocate_plan_with(req, &deps, &volumes)
    }

    pub(crate) fn preview_config_aware_relocate_plan_with<S, B, L, V, P>(
        &self,
        req: &PreviewSoftwarePlanRequest,
        deps: &ConfigRelocateDeps<'_, S, B, L, V, P>,
        volumes: &[VolumeDriveInfo],
    ) -> Result<ActionPlan, CommandError>
    where
        S: EnvRegistryStore,
        B: EnvChangeBroadcaster,
        L: LockInspector,
        V: VolumeProbe,
        P: ProcessNameProbe,
    {
        // 1. Resolve adapter from explicit `options.adapter_id` or fallback to `software_id`.
        let adapter: ConfigAdapterId = if let Some(raw_id) = req
            .options
            .get("adapter_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            raw_id.parse().map_err(map_action_err)?
        } else if let Some(sw_id) = req
            .software_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let hint_paths: Vec<String> =
                self.collect_software_migrate_paths_for_id(&req.volume, sw_id);
            let path_refs: Vec<&str> = hint_paths.iter().map(String::as_str).collect();
            resolve_config_adapter_from_software_id(sw_id, None, &path_refs).ok_or_else(|| {
                CommandError::new(
                    "invalid_request",
                    format!("软件 '{sw_id}' 未匹配到支持配置感知迁移的 V1.7 适配器，请显式传入 options.adapter_id"),
                )
            })?
        } else {
            return Err(CommandError::new(
                "invalid_request",
                "缺少配置感知迁移适配器标识 options.adapter_id（或匹配的 software_id）",
            ));
        };

        // 2. Resolve target directory (explicit target_path > options.target_drive > software_id default drive).
        let target_dir_str = if let Some(explicit) = req
            .target_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            explicit.to_string()
        } else if let Some(drive_raw) = req
            .options
            .get("target_drive")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let drive = normalize_volume(drive_raw)
                .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;
            resolve_env_redirect_target(&drive, adapter.default_subdir())
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| format!(r"{drive}\{}", adapter.default_subdir()))
        } else if req
            .software_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        {
            let system_drive = volumes
                .iter()
                .find(|v| v.is_system_drive)
                .map(|v| v.volume.as_str())
                .unwrap_or("C:");
            let candidates = collect_target_drives(system_drive, volumes);
            let pref_drive = self
                .user_preferences_config()
                .default_migrate_drive
                .as_deref()
                .and_then(|d| normalize_volume(d).ok())
                .filter(|d| candidates.iter().any(|c| c.volume.eq_ignore_ascii_case(d)))
                .or_else(|| candidates.first().map(|c| c.volume.clone()));
            let drive = pref_drive.ok_or_else(|| {
                CommandError::new(
                    "no_target_drive",
                    "当前未检测到除系统盘外的本地固定目标盘，请手动指定迁移目标路径 target_path",
                )
            })?;
            resolve_env_redirect_target(&drive, adapter.default_subdir())
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| format!(r"{drive}\{}", adapter.default_subdir()))
        } else {
            return Err(CommandError::new(
                "invalid_request",
                "缺少目标迁移路径 target_path（或 options.target_drive）",
            ));
        };

        // 3. Parse optional parameters (`mode`/`migration_mode`, `source_dir`, `go_cache_target`, `cargo_scope`, `resolve_conflicts`).
        let migration_mode = match req
            .options
            .get("mode")
            .or_else(|| req.options.get("migration_mode"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => parse_migration_mode_option(raw)?,
            None => adapter.default_migration_mode(),
        };

        let source_dir = req
            .options
            .get("source_dir")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);

        let go_cache_target = req
            .options
            .get("go_cache_target")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);

        let cargo_scope = match req
            .options
            .get("cargo_scope")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => parse_cargo_scope_option(raw)?,
            None => match (adapter, migration_mode) {
                (ConfigAdapterId::Cargo, EnvMigrationMode::RedirectOnly) => {
                    CargoMigrationScope::RedirectOnly
                }
                (ConfigAdapterId::Cargo, _) => CargoMigrationScope::RegistryAndGitOnly,
                _ => CargoMigrationScope::RedirectOnly,
            },
        };

        let resolve_conflicts = req
            .options
            .get("resolve_conflicts")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);

        // During preview, supply required confirmation keys (e.g. `CONFIRM_CARGO_HOME_PATH_IMPACT`)
        // so preflight validates the full schema/path/space/lock gates and produces a plan whose
        // `PatchToolConfig` step enforces the confirmation before `execute_software_plan` runs.
        let mut preview_confirmations = Vec::new();
        if let Some(key) = adapter.required_confirmation_key() {
            preview_confirmations.push(key.to_string());
        }

        let core_req = ConfigRelocateRequest {
            adapter,
            target_dir: PathBuf::from(&target_dir_str),
            source_dir: source_dir.clone(),
            migration_mode,
            go_cache_target: go_cache_target.clone(),
            cargo_scope,
            confirmations: preview_confirmations,
            resolve_conflicts,
            create_target_dir: true,
        };

        let preflight = preflight_config_relocate_with(&core_req, deps).map_err(map_action_err)?;

        let source_volume = preflight
            .source_dir
            .as_ref()
            .and_then(|p| extract_volume_upper(&p.to_string_lossy()));
        let target_volume = extract_volume_upper(&preflight.target_dir.to_string_lossy())
            .unwrap_or_else(|| "D:".to_string());

        let canonical_vol = if !req.volume.trim().is_empty() {
            normalize_volume(&req.volume)
                .map_err(|err| CommandError::new("invalid_request", err.to_string()))?
        } else if let Some(ref sv) = source_volume {
            sv.clone()
        } else {
            "C:".to_string()
        };
        let scan_generation = self.current_scan_generation(&canonical_vol).unwrap_or(0);

        let mut confirmations = Vec::new();
        let required_confirmation_key =
            adapter.required_confirmation_key().map(ToString::to_string);
        if let Some(ref key) = required_confirmation_key {
            let label = if key == CONFIRM_CARGO_HOME_PATH_IMPACT {
                "确认改道 CARGO_HOME：已了解并将在迁移后核对 PATH 中的 %CARGO_HOME%\\bin 条目，避免已安装 CLI 工具找不到"
                    .to_string()
            } else {
                format!(
                    "确认执行 {} 的配置感知迁移（{key}）",
                    adapter.display_name()
                )
            };
            confirmations.push(PlanConfirmation {
                key: key.clone(),
                label,
                required_by_step_ids: vec![STEP_CONFIG_RELOCATE_APPLY.to_string()],
            });
        }

        let mut step_params = BTreeMap::new();
        step_params.insert("adapter_id".to_string(), preflight.adapter_id.clone());
        step_params.insert(
            "mechanism".to_string(),
            mechanism_label(adapter.mechanism()).to_string(),
        );
        step_params.insert(
            "migration_mode".to_string(),
            migration_mode_label(preflight.migration_mode).to_string(),
        );
        step_params.insert(
            "target_path".to_string(),
            preflight.target_dir.display().to_string(),
        );
        if let Some(ref src) = preflight.source_dir {
            step_params.insert("source_path".to_string(), src.display().to_string());
        }
        if !preflight.env_mutations.is_empty() {
            let vars: Vec<&str> = preflight
                .env_mutations
                .iter()
                .map(|m| m.var_name.as_str())
                .collect();
            step_params.insert("env_vars".to_string(), vars.join(", "));
        }
        if !preflight.config_mutations.is_empty() {
            let cfgs: Vec<String> = preflight
                .config_mutations
                .iter()
                .map(|m| m.config_path.display().to_string())
                .collect();
            step_params.insert("config_files".to_string(), cfgs.join("; "));
        }
        step_params.insert(
            "conflict_count".to_string(),
            preflight.conflicts.len().to_string(),
        );
        step_params.insert(
            "file_count".to_string(),
            preflight.source_file_count.to_string(),
        );
        step_params.insert(
            "physical_bytes".to_string(),
            preflight.source_physical_bytes.to_string(),
        );
        step_params.insert(
            "is_cross_volume".to_string(),
            preflight.is_cross_volume.to_string(),
        );
        if adapter == ConfigAdapterId::Cargo {
            step_params.insert(
                "cargo_scope".to_string(),
                cargo_scope_label(preflight.cargo_scope).to_string(),
            );
        }
        if let Some(ref go_cache) = go_cache_target {
            step_params.insert(
                "go_cache_target".to_string(),
                go_cache.display().to_string(),
            );
        }

        let step_label = match preflight.migration_mode {
            EnvMigrationMode::RedirectOnly => format!(
                "备份并改写 {} 配置/环境变量至 {}（仅改道，不搬旧数据）",
                preflight.display_name,
                preflight.target_dir.display()
            ),
            EnvMigrationMode::CopyAndKeepSource => format!(
                "复制并 SHA-256 校验 {}（{} 个文件）至 {}，备份改写配置并保留旧目录",
                preflight.display_name,
                preflight.source_file_count,
                preflight.target_dir.display()
            ),
            EnvMigrationMode::MoveToTarget => format!(
                "迁移并 SHA-256 校验 {}（{} 个文件）至 {}，备份改写配置后安全清理源目录",
                preflight.display_name,
                preflight.source_file_count,
                preflight.target_dir.display()
            ),
        };

        let mut steps = Vec::with_capacity(2);
        let mut payloads: BTreeMap<String, PlannedStepPayload> = BTreeMap::new();

        steps.push(PlanStep {
            step_id: STEP_CONFIG_RELOCATE_APPLY.to_string(),
            label: step_label,
            kind: PlanStepKind::PatchToolConfig,
            required: true,
            default_enabled: true,
            critical: true,
            depends_on: Vec::new(),
            reversible: true,
            requires_elevation: false,
            confirmation_key: required_confirmation_key.clone(),
            params_preview: step_params,
        });
        payloads.insert(
            STEP_CONFIG_RELOCATE_APPLY.to_string(),
            PlannedStepPayload::ConfigRelocate(ConfigRelocateStepPayload {
                adapter,
                target_dir: preflight.target_dir.display().to_string(),
                source_dir: preflight
                    .source_dir
                    .as_ref()
                    .map(|p| p.display().to_string()),
                source_volume: source_volume.clone(),
                target_volume: target_volume.clone(),
                migration_mode: preflight.migration_mode,
                go_cache_target: go_cache_target.map(|p| p.display().to_string()),
                cargo_scope: preflight.cargo_scope,
                resolve_conflicts,
                is_cross_volume: preflight.is_cross_volume,
                required_confirmation_key,
                expected_reclaimed_bytes: preflight.expected_reclaimed_bytes,
                expected_physical_bytes: preflight.source_physical_bytes,
                expected_file_count: preflight.source_file_count,
            }),
        );

        steps.push(PlanStep {
            step_id: PLAN_SETTLE_STEP_ID.to_string(),
            label: "刷新本地空间口径并写入迁移台账与审计日志".to_string(),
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

        let mut warnings = preflight.warnings;
        for conflict in &preflight.conflicts {
            warnings.push(format!("[冲突检测] {}", conflict.message));
        }
        for adv in &preflight.advisories {
            if !warnings.contains(adv) {
                warnings.push(adv.clone());
            }
        }
        if preflight.is_cross_volume && preflight.migration_mode == EnvMigrationMode::MoveToTarget {
            warnings.push(format!(
                "跨盘配置感知迁移将从 {} 转移至 {}：释放 {} 空间的同时 {} 将增加对应占用（并非全机净释放）。",
                source_volume.as_deref().unwrap_or(&canonical_vol),
                target_volume,
                source_volume.as_deref().unwrap_or(&canonical_vol),
                target_volume
            ));
        } else if preflight.migration_mode == EnvMigrationMode::RedirectOnly {
            warnings.push(
                "当前为「仅改道」模式：只修改配置与环境变量使未来写入直落新路径，不释放现有旧目录空间。"
                    .to_string(),
            );
        }

        let estimated_reclaim = if preflight.expected_reclaimed_bytes > 0 {
            Some(EstimatedReclaimRange {
                min_bytes: preflight.expected_reclaimed_bytes,
                max_bytes: preflight.expected_reclaimed_bytes,
                confidence: EstimateConfidence::High,
                basis: "config_relocate_cross_volume_physical_transfer".to_string(),
            })
        } else {
            None
        };

        let created_at_ms = current_epoch_ms_desktop();
        let target_identity = format!(
            "config_relocate:{}:{}",
            preflight.adapter_id,
            preflight.target_dir.display()
        );

        let mut plan = ActionPlan {
            plan_id: generate_plan_uuid_v4(),
            recipe_kind: RecipeKind::ConfigAwareRelocate,
            volume: canonical_vol,
            scan_generation,
            title: format!("配置感知迁移：{}", preflight.display_name),
            created_at_ms,
            expires_at_ms: created_at_ms.saturating_add(DEFAULT_ACTION_PLAN_TTL_MS),
            requires_elevation: false,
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
            state: PlanLifecycleState::Previewed,
            target_identity,
            payloads,
            clean_mode: None,
            quarantine_policy: None,
        };
        self.cache_action_plan(cached, created_at_ms)?;
        Ok(plan)
    }

    fn collect_software_migrate_paths_for_id(
        &self,
        volume: &str,
        software_id: &str,
    ) -> Vec<String> {
        let Ok(canonical) = normalize_volume(volume) else {
            return Vec::new();
        };
        let Ok(agg) = self.get_software_aggregation(&crate::software::SoftwareAggregationRequest {
            volume: canonical,
            include_system: Some(true),
            min_total_bytes: Some(0),
            ..Default::default()
        }) else {
            return Vec::new();
        };
        agg.items
            .into_iter()
            .find(|g| g.software_id == software_id)
            .map(|g| {
                g.entries
                    .into_iter()
                    .filter(|e| !e.is_ignored && e.role == SoftwareEntryRole::DataMigrate)
                    .map(|e| e.full_path)
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Executes a `PlannedStepPayload::ConfigRelocate` step inside `execute_software_plan`.
pub(crate) fn execute_config_relocate_plan_step_with<CR, F>(
    state: &DesktopState,
    step_id: &str,
    payload: &ConfigRelocateStepPayload,
    accepted_confirmation_keys: &[String],
    runtime: &CR,
    cancel: &CancelToken,
    emit_progress: &F,
) -> ConfigRelocateStepExecutionOutcome
where
    CR: ConfigRelocateStepRuntime,
    F: Fn(&str, &str, bool, Option<String>),
{
    if let Some(ref req_key) = payload.required_confirmation_key {
        if !accepted_confirmation_keys
            .iter()
            .any(|k| k.trim() == req_key)
        {
            return ConfigRelocateStepExecutionOutcome {
                receipt: StepReceipt {
                    step_id: step_id.to_string(),
                    status: StepStatus::Failed,
                    summary: format!(
                        "执行 {} 配置感知迁移需要显式二次确认（{req_key}）",
                        payload.adapter.display_name()
                    ),
                    error_code: Some("config_relocate_confirmation_required".to_string()),
                    detail: None,
                },
                mutated_path: None,
                dest_volume: None,
                immediate_reclaim_bytes: 0,
                cross_volume_moved_bytes: 0,
                delta_unmeasured: false,
                was_cancelled: false,
            };
        }
    }

    let mut ledger = match RelocationLedgerStore::open_in_data_dir(state.data_dir()) {
        Ok(s) => s,
        Err(err) => {
            return ConfigRelocateStepExecutionOutcome {
                receipt: StepReceipt {
                    step_id: step_id.to_string(),
                    status: StepStatus::Failed,
                    summary: format!("无法打开迁移台账数据库：{err}"),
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

    let core_req = ConfigRelocateRequest {
        adapter: payload.adapter,
        target_dir: PathBuf::from(&payload.target_dir),
        source_dir: payload.source_dir.as_ref().map(PathBuf::from),
        migration_mode: payload.migration_mode,
        go_cache_target: payload.go_cache_target.as_ref().map(PathBuf::from),
        cargo_scope: payload.cargo_scope,
        confirmations: accepted_confirmation_keys.to_vec(),
        resolve_conflicts: payload.resolve_conflicts,
        create_target_dir: true,
    };

    let mut progress_cb = |p: ActionProgress| {
        emit_progress(&p.phase, &p.phase_label, p.cancellable, p.current_item);
    };

    match runtime.execute_config_relocate(&core_req, &mut ledger, cancel, &mut progress_cb) {
        Ok(report) => {
            let status = if report.record.status == RelocationStatus::Partial {
                StepStatus::Partial
            } else {
                StepStatus::Succeeded
            };
            let mut detail_parts = vec![format!("record_id={}", report.record_id)];
            if let Some(ref bak) = report.config_backup_dir_rel {
                detail_parts.push(format!("config_backup={bak}"));
            }
            if !report.modified_env_vars.is_empty() {
                detail_parts.push(format!("env_vars={}", report.modified_env_vars.join(",")));
            }
            if !report.modified_config_files.is_empty() {
                let paths: Vec<String> = report
                    .modified_config_files
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect();
                detail_parts.push(format!("config_files={}", paths.join(",")));
            }
            if !report.warnings.is_empty() {
                detail_parts.push(report.warnings.join("；"));
            }

            let summary = match report.migration_mode {
                EnvMigrationMode::RedirectOnly => format!(
                    "已完成 {} 仅改道至 {}（旧目录保留在原位，台账 {}）",
                    payload.adapter.display_name(),
                    report.target_dir.display(),
                    report.record_id
                ),
                EnvMigrationMode::CopyAndKeepSource => format!(
                    "已复制校验 {}（{} 个文件）至 {} 并改写配置，旧目录保留待观察（台账 {}）",
                    payload.adapter.display_name(),
                    report.migrated_files,
                    report.target_dir.display(),
                    report.record_id
                ),
                EnvMigrationMode::MoveToTarget => {
                    if report.source_removed {
                        format!(
                            "已将 {}（{} 个文件）配置感知迁移至 {} 并清理源目录（台账 {}）",
                            payload.adapter.display_name(),
                            report.migrated_files,
                            report.target_dir.display(),
                            report.record_id
                        )
                    } else {
                        format!(
                            "已将 {}（{} 个文件）复制并改写配置至 {}，源目录保留待手动复核（台账 {}）",
                            payload.adapter.display_name(),
                            report.migrated_files,
                            report.target_dir.display(),
                            report.record_id
                        )
                    }
                }
            };

            let mutated_path = if report.source_removed && report.reclaimed_source_bytes > 0 {
                report.source_dir.as_ref().map(|p| p.display().to_string())
            } else {
                None
            };
            let dest_volume = if report.cross_volume_moved_bytes > 0 {
                Some(payload.target_volume.clone())
            } else {
                None
            };

            ConfigRelocateStepExecutionOutcome {
                receipt: StepReceipt {
                    step_id: step_id.to_string(),
                    status,
                    summary,
                    error_code: None,
                    detail: Some(detail_parts.join("; ")),
                },
                mutated_path,
                dest_volume,
                immediate_reclaim_bytes: report.reclaimed_source_bytes,
                cross_volume_moved_bytes: report.cross_volume_moved_bytes,
                delta_unmeasured: false,
                was_cancelled: false,
            }
        }
        Err(err) => {
            let was_cancelled = matches!(err, ActionError::Cancelled { .. });
            let ui_err = map_action_err(err);
            ConfigRelocateStepExecutionOutcome {
                receipt: StepReceipt {
                    step_id: step_id.to_string(),
                    status: if was_cancelled {
                        StepStatus::Cancelled
                    } else {
                        StepStatus::Failed
                    },
                    summary: if was_cancelled {
                        "配置感知迁移已安全取消，源数据与原配置未受损".to_string()
                    } else {
                        ui_err.message.clone()
                    },
                    error_code: Some(ui_err.code),
                    detail: ui_err.detail.or(Some(ui_err.message)),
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
pub(crate) struct InjectedConfigRelocateRuntime<'a, S, B, L, V, P>
where
    S: EnvRegistryStore,
    B: EnvChangeBroadcaster,
    L: LockInspector,
    V: VolumeProbe,
    P: ProcessNameProbe,
{
    pub deps: &'a ConfigRelocateDeps<'a, S, B, L, V, P>,
}

#[cfg(test)]
impl<S, B, L, V, P> ConfigRelocateStepRuntime for InjectedConfigRelocateRuntime<'_, S, B, L, V, P>
where
    S: EnvRegistryStore,
    B: EnvChangeBroadcaster,
    L: LockInspector,
    V: VolumeProbe,
    P: ProcessNameProbe,
{
    fn execute_config_relocate(
        &self,
        req: &ConfigRelocateRequest,
        ledger: &mut RelocationLedgerStore,
        cancel: &CancelToken,
        on_progress: &mut dyn FnMut(ActionProgress),
    ) -> Result<ConfigRelocateReport, ActionError> {
        execute_config_relocate_with(req, self.deps, ledger, cancel, Some(on_progress))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use core_actions::{
        ConfigAdapterId, ConfigConflictKind, ConfigRelocateAvailability, ConfigRelocateDeps,
        ConfigRelocateEnv, EnvRegistryStore, EnvRegistryValue, KnownFolderDeps,
        KnownFolderTargetPolicy, MockCloudFilterRuntime, MockEnvBroadcaster, MockEnvRegistryStore,
        MockKnownFolderRuntime, MockLockInspector, MockProcessNameProbe, MockVolumeProbe,
        PathGuard, QuarantineConfig, QuarantineManager, RelocationKind, RelocationStatus,
        VolumeCandidate, CONFIRM_CARGO_HOME_PATH_IMPACT,
    };
    use core_mft::{
        build_tree_from_mft, FileNameAttr, FileNameNamespace, FileReference, MftRecord,
        FILE_ATTR_DIRECTORY, FRN_ROOT_DIR,
    };
    use core_protocol::{
        BackendKind, DataDirMode, DataDirResolution, GhostBreakdown, HelperStatus,
        InstalledSoftwareInventoryPayload, IpcError, IpcErrorCode, PongInfo, PrivilegedBackend,
        ScanMode, ScanVolumeIpcOutput, ScanVolumeIpcRequest, UserContext, VolumeDriveInfo,
        VolumeSummary,
    };
    use core_rules::{EnvContext, InstalledSoftwareInventory, SoftwareAttributionIndex};

    use super::*;
    use crate::actions::{ExecuteSoftwarePlanRequest, PlanOverallStatus, V17PlanRuntimes};
    use crate::docker_wsl::WindowsDockerWslStepRuntime;
    use crate::known_folders::{ListRelocationRecordsRequest, RollbackRelocationRequest};
    use crate::state::{build_dir_hash_index, CachedVolumeScan};

    struct PanicOnCallBackend {
        calls: AtomicUsize,
    }

    impl PanicOnCallBackend {
        fn new() -> Self {
            Self {
                calls: AtomicUsize::new(0),
            }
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
            panic!("PrivilegedBackend::ping must NEVER be called for config-aware relocation");
        }
        fn scan_volume(
            &self,
            _user_ctx: &UserContext,
            _req: &ScanVolumeIpcRequest,
        ) -> Result<ScanVolumeIpcOutput, IpcError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            panic!(
                "PrivilegedBackend::scan_volume must NEVER be called for config-aware relocation"
            );
        }
        fn collect_software_inventory(
            &self,
            _user_ctx: &UserContext,
        ) -> Result<InstalledSoftwareInventoryPayload, IpcError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(IpcError::new(
                IpcErrorCode::InternalError,
                "config relocation must never call PrivilegedBackend",
            ))
        }
        fn shutdown(&self) -> Result<(), IpcError> {
            Ok(())
        }
    }

    fn temp_sandbox(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "diskpulse-desktop-cfg-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn build_state_with_profile(
        sandbox: &Path,
        user_profile: &Path,
    ) -> (DesktopState, Arc<PanicOnCallBackend>) {
        let data_root = sandbox.join("data");
        fs::create_dir_all(&data_root).unwrap();
        let rules_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("rules");

        let app_data = user_profile.join("AppData").join("Roaming");
        let local_app_data = user_profile.join("AppData").join("Local");
        fs::create_dir_all(&app_data).unwrap();
        fs::create_dir_all(&local_app_data).unwrap();

        let mut env_overrides = BTreeMap::new();
        env_overrides.insert("APPDATA".to_string(), app_data.display().to_string());
        let user_ctx = UserContext {
            user_sid: "S-1-5-21-100-200-300-1001".to_string(),
            user_profile: user_profile.display().to_string(),
            local_app_data: local_app_data.display().to_string(),
            username: Some("Alice".to_string()),
            user_env_overrides: env_overrides,
        };
        let backend = Arc::new(PanicOnCallBackend::new());
        let data_dir = DataDirResolution {
            root: data_root.clone(),
            mode: DataDirMode::Portable,
            portable_candidate: data_root,
            fallback_reason: None,
        };
        let env_ctx = EnvContext::from_user_context(
            &user_ctx.user_profile,
            Some(&user_ctx.local_app_data),
            &user_ctx.user_env_overrides,
        );
        let state = DesktopState::initialize_with(
            "0.1.0-test".to_string(),
            data_dir,
            &rules_root,
            env_ctx,
            user_ctx,
            false,
            backend.clone(),
        )
        .expect("init desktop state");
        (state, backend)
    }

    fn fake_volumes() -> Vec<VolumeDriveInfo> {
        const GIB: u64 = 1024 * 1024 * 1024;
        vec![
            VolumeDriveInfo {
                volume: "C:".to_string(),
                label: Some("Windows".to_string()),
                filesystem: Some("NTFS".to_string()),
                drive_type: "fixed".to_string(),
                is_ntfs: true,
                is_system_drive: true,
                total_capacity: 500 * GIB,
                free_bytes: 50 * GIB,
                total_used: 450 * GIB,
            },
            VolumeDriveInfo {
                volume: "D:".to_string(),
                label: Some("Data".to_string()),
                filesystem: Some("NTFS".to_string()),
                drive_type: "fixed".to_string(),
                is_ntfs: true,
                is_system_drive: false,
                total_capacity: 1000 * GIB,
                free_bytes: 600 * GIB,
                total_used: 400 * GIB,
            },
        ]
    }

    fn mk_dir(frn: u64, parent_frn: u64, name: &str) -> MftRecord {
        MftRecord {
            frn,
            sequence_number: 1,
            is_directory: true,
            is_meta: false,
            file_attributes: FILE_ATTR_DIRECTORY,
            created_time: 0,
            modified_time: 0,
            hard_link_count: 1,
            reparse_tag: None,
            names: vec![FileNameAttr {
                parent_ref: FileReference::from_parts(parent_frn, 1),
                created_time: 0,
                modified_time: 0,
                mft_modified_time: 0,
                accessed_time: 0,
                allocated_size: 0,
                real_size: 0,
                flags: FILE_ATTR_DIRECTORY,
                reparse_value: 0,
                namespace: FileNameNamespace::Win32,
                name: name.to_string(),
            }],
            streams: Vec::new(),
            allocated_size: 0,
            logical_size: 0,
            is_compressed_or_sparse: false,
            merged_extension_count: 0,
        }
    }

    #[test]
    fn desktop_probe_config_relocations_detects_conflicts_and_zero_backend_calls() {
        let sandbox = temp_sandbox("probe");
        let profile = sandbox.join("Users").join("Alice");
        let (state, backend) = build_state_with_profile(&sandbox, &profile);

        // Seed `.npmrc` conflicting with `HKCU\Environment\NPM_CONFIG_CACHE`, plus existing Ollama models dir.
        let npmrc_path = profile.join(".npmrc");
        fs::write(
            &npmrc_path,
            "# keep comment\ncache=C:\\Legacy\\npm-cache\nregistry=https://registry.npmjs.org/\n",
        )
        .unwrap();
        let ollama_models = profile.join(".ollama").join("models");
        fs::create_dir_all(&ollama_models).unwrap();
        fs::write(ollama_models.join("model.bin"), vec![1u8; 4096]).unwrap();

        let guard = PathGuard::from_user_context(state.user_context());
        let cfg_env = ConfigRelocateEnv::from_user_context(state.user_context());
        let reg = MockEnvRegistryStore::default();
        reg.set_value(
            "NPM_CONFIG_CACHE",
            &EnvRegistryValue::expand_sz(r"D:\DevCache\npm-cache"),
        )
        .unwrap();
        let broadcaster = MockEnvBroadcaster::default();
        let locks = MockLockInspector::unlocked();
        let vol_probe = MockVolumeProbe::new(vec![
            VolumeCandidate {
                drive: "C:".to_string(),
                available_bytes: 50 * 1024 * 1024 * 1024,
                is_fixed: true,
                quarantine_root_override: None,
            },
            VolumeCandidate {
                drive: "D:".to_string(),
                available_bytes: 500 * 1024 * 1024 * 1024,
                is_fixed: true,
                quarantine_root_override: None,
            },
        ]);
        let procs = MockProcessNameProbe::none();
        let deps = ConfigRelocateDeps::new(
            &guard,
            &cfg_env,
            state.data_dir().root.as_path(),
            &reg,
            &broadcaster,
            &locks,
            &vol_probe,
            &procs,
        );

        let report = state
            .probe_config_relocations_with(
                &ProbeConfigRelocationsRequest {
                    volume: None,
                    preferred_target_drive: Some("D:".to_string()),
                },
                &deps,
                &fake_volumes(),
                &[],
                &InstalledSoftwareInventory::default(),
            )
            .expect("probe_config_relocations_with");

        assert_eq!(report.adapters.len(), 18);
        assert_eq!(report.selected_target_drive.as_deref(), Some("D:"));

        let npm_item = report
            .adapters
            .iter()
            .find(|a| a.adapter == ConfigAdapterId::Npm)
            .expect("npm item");
        assert_eq!(npm_item.availability, ConfigRelocateAvailability::Ready);
        assert!(npm_item
            .conflicts
            .iter()
            .any(|c| c.kind == ConfigConflictKind::ConfigOverridesEnv));
        assert_eq!(
            npm_item.suggested_target_path.as_deref(),
            Some(r"D:\DevCache\npm-cache")
        );
        assert!(npm_item.is_tool_installed);

        let ollama_item = report
            .adapters
            .iter()
            .find(|a| a.adapter == ConfigAdapterId::Ollama)
            .expect("ollama item");
        assert!(ollama_item.source_exists);
        assert!(ollama_item.is_tool_installed);

        // LM Studio with no settings.json -> downgraded to guide honestly.
        let lms_item = report
            .adapters
            .iter()
            .find(|a| a.adapter == ConfigAdapterId::LmStudio)
            .expect("lm_studio item");
        assert_eq!(
            lms_item.availability,
            ConfigRelocateAvailability::DowngradedToGuide
        );

        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn desktop_config_aware_relocate_plan_execute_list_and_rollback_e2e() {
        let sandbox = temp_sandbox("e2e");
        let profile = sandbox.join("Users").join("Alice");
        let (state, backend) = build_state_with_profile(&sandbox, &profile);

        // Seed source npm-cache and `.npmrc` with comment + conflicting cache key.
        let npm_cache_src = profile.join("AppData").join("Local").join("npm-cache");
        fs::create_dir_all(&npm_cache_src).unwrap();
        fs::write(npm_cache_src.join("pkg.tgz"), vec![7u8; 2048]).unwrap();
        let npmrc = profile.join(".npmrc");
        let orig_npmrc = "# user comment\ncache=C:\\OldNpm\nregistry=https://registry.npmjs.org/\n";
        fs::write(&npmrc, orig_npmrc).unwrap();

        let target_dir = sandbox.join("DataDrive").join("npm-cache");

        // Seed a minimal cached scan on C: so `reconcile_cached_scan_after_mutation` runs too.
        let tree = build_tree_from_mft(
            "C:",
            &[
                mk_dir(FRN_ROOT_DIR, FRN_ROOT_DIR, "."),
                mk_dir(10, FRN_ROOT_DIR, "Users"),
            ],
        )
        .unwrap();
        let dir_hash_index = build_dir_hash_index(&tree);
        state.cached_scans().write().unwrap().insert(
            "C:".to_string(),
            CachedVolumeScan {
                summary: VolumeSummary {
                    volume: "C:".to_string(),
                    label: None,
                    filesystem: Some("NTFS".to_string()),
                    scan_mode: ScanMode::MftRaw,
                    total_capacity: 500_000_000,
                    total_used: 100_000_000,
                    free_bytes: 400_000_000,
                    file_allocated: 90_000_000,
                    ghost_bytes: 10_000_000,
                    meta_file_bytes: 0,
                    total_files: 0,
                    total_dirs: 2,
                    scanned_at: 1_750_000_000_000,
                    scan_duration_ms: 10,
                    ghost_breakdown: GhostBreakdown::from_ghost_and_vss(10_000_000, None),
                    system_highlights: Vec::new(),
                },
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
                scan_generation: 1,
            },
        );

        let guard = PathGuard::from_user_context(state.user_context());
        let cfg_env = ConfigRelocateEnv::from_user_context(state.user_context());
        let reg = MockEnvRegistryStore::default();
        let broadcaster = MockEnvBroadcaster::default();
        let locks = MockLockInspector::unlocked();
        let vol_probe = MockVolumeProbe::new(vec![
            VolumeCandidate {
                drive: "C:".to_string(),
                available_bytes: 50 * 1024 * 1024 * 1024,
                is_fixed: true,
                quarantine_root_override: None,
            },
            VolumeCandidate {
                drive: "D:".to_string(),
                available_bytes: 500 * 1024 * 1024 * 1024,
                is_fixed: true,
                quarantine_root_override: None,
            },
        ]);
        let procs = MockProcessNameProbe::none();
        let deps = ConfigRelocateDeps::new(
            &guard,
            &cfg_env,
            state.data_dir().root.as_path(),
            &reg,
            &broadcaster,
            &locks,
            &vol_probe,
            &procs,
        );

        // 1. Preview `ConfigAwareRelocate` plan for `cfg:npm` (`move_to_target`).
        let mut opts = BTreeMap::new();
        opts.insert("adapter_id".to_string(), serde_json::json!("cfg:npm"));
        opts.insert("mode".to_string(), serde_json::json!("move_to_target"));
        opts.insert(
            "source_dir".to_string(),
            serde_json::json!(npm_cache_src.display().to_string()),
        );
        let plan = state
            .preview_config_aware_relocate_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::ConfigAwareRelocate,
                    volume: "C:".to_string(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: Some(target_dir.display().to_string()),
                    options: opts,
                },
                &deps,
                &fake_volumes(),
            )
            .expect("preview config relocate plan");
        assert_eq!(plan.recipe_kind, RecipeKind::ConfigAwareRelocate);
        assert!(!plan.requires_elevation);
        assert!(plan
            .steps
            .iter()
            .any(|s| s.kind == PlanStepKind::PatchToolConfig));
        assert!(plan.warnings.iter().any(|w| w.contains("冲突检测")));

        // 2. Execute plan via `execute_software_plan_with_v17_runtimes`.
        let q_mgr = QuarantineManager::new(&guard, &locks, &vol_probe, QuarantineConfig::default());
        let cf_rt = MockCloudFilterRuntime::new();
        let kf_rt = MockKnownFolderRuntime::new();
        let kf_policy = KnownFolderTargetPolicy::default();
        let kf_deps = KnownFolderDeps {
            guard: &guard,
            runtime: &kf_rt,
            lock_inspector: &locks,
            vol_probe: &vol_probe,
            policy: &kf_policy,
        };
        let cfg_rt = InjectedConfigRelocateRuntime { deps: &deps };
        let im_rt = crate::im_archive::WindowsImArchiveStepRuntime {
            user_ctx: state.user_context(),
        };
        let v17_rt = V17PlanRuntimes {
            docker_wsl_runtime: &WindowsDockerWslStepRuntime,
            cf_runtime: &cf_rt,
            kf_deps: &kf_deps,
            config_relocate_runtime: &cfg_rt,
            im_archive_runtime: &im_rt,
        };

        let receipt = state
            .execute_software_plan_with_v17_runtimes(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan.plan_id.clone(),
                    selected_optional_step_ids: Vec::new(),
                    accepted_confirmation_keys: Vec::new(),
                    task_id: None,
                },
                &q_mgr,
                |_| {},
                &|_| Some(50_000_000_000),
                &|_| {},
                &v17_rt,
            )
            .expect("execute config relocate plan");
        assert_eq!(receipt.overall_status, PlanOverallStatus::Succeeded);
        assert!(target_dir.join("pkg.tgz").is_file());
        assert!(!npm_cache_src.exists());
        assert_eq!(
            reg.get_value("NPM_CONFIG_CACHE").unwrap().unwrap().value,
            target_dir.display().to_string()
        );
        let patched_npmrc = fs::read_to_string(&npmrc).unwrap();
        assert!(patched_npmrc.contains("# user comment"));
        assert!(patched_npmrc.contains("registry=https://registry.npmjs.org/"));

        // 3. List persisted `relocation_records` filtered to `ConfigRelocate`.
        let page = state
            .list_relocation_records(&ListRelocationRecordsRequest {
                relocation_kind: Some(RelocationKind::ConfigRelocate),
                ..Default::default()
            })
            .expect("list_relocation_records");
        assert_eq!(page.items.len(), 1);
        let rec_id = page.items[0].record_id.clone();
        assert_eq!(page.items[0].adapter_id, "cfg:npm");
        assert_eq!(page.items[0].status, RelocationStatus::Active);
        assert!(page.items[0].config_backup_path.is_some());

        // 4. Simulate manual edit after apply -> rollback must refuse without `force_overwrite_modified`.
        fs::write(&npmrc, format!("{patched_npmrc}\n# manual edit\n")).unwrap();
        let drift_err = state
            .rollback_relocation_with_all_deps(
                &RollbackRelocationRequest {
                    record_id: rec_id.clone(),
                    move_data_back: None,
                    force_overwrite_modified: false,
                    task_id: None,
                },
                &kf_deps,
                &deps,
                |_| {},
            )
            .unwrap_err();
        assert_eq!(drift_err.code, "config_relocate_modified_since_apply");

        // 5. Rollback with `force_overwrite_modified: true` restores original `.npmrc` & deletes env var.
        let rb = state
            .rollback_relocation_with_all_deps(
                &RollbackRelocationRequest {
                    record_id: rec_id.clone(),
                    move_data_back: None,
                    force_overwrite_modified: true,
                    task_id: None,
                },
                &kf_deps,
                &deps,
                |_| {},
            )
            .expect("forced rollback");
        assert_eq!(rb.relocation_kind, RelocationKind::ConfigRelocate);
        assert_eq!(rb.record.status, RelocationStatus::RolledBack);
        assert_eq!(fs::read_to_string(&npmrc).unwrap(), orig_npmrc);
        assert!(reg.get_value("NPM_CONFIG_CACHE").unwrap().is_none());
        assert_eq!(rb.deleted_env_vars, vec!["NPM_CONFIG_CACHE".to_string()]);
        assert_eq!(rb.restored_config_files.len(), 1);
        assert_eq!(rb.broadcast_delivered, Some(true));

        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn desktop_config_relocate_cargo_enforces_confirmation_and_redirect_only_is_zero_reclaim() {
        let sandbox = temp_sandbox("cargo");
        let profile = sandbox.join("Users").join("Alice");
        let (state, backend) = build_state_with_profile(&sandbox, &profile);

        let target_dir = sandbox.join("DataDrive").join("cargo");
        let guard = PathGuard::from_user_context(state.user_context());
        let cfg_env = ConfigRelocateEnv::from_user_context(state.user_context()).with_path_env(
            format!(r"{}\.cargo\bin;C:\Windows\System32", profile.display()),
        );
        let reg = MockEnvRegistryStore::default();
        let broadcaster = MockEnvBroadcaster::default();
        let locks = MockLockInspector::unlocked();
        let vol_probe = MockVolumeProbe::new(vec![
            VolumeCandidate {
                drive: "C:".to_string(),
                available_bytes: 50 * 1024 * 1024 * 1024,
                is_fixed: true,
                quarantine_root_override: None,
            },
            VolumeCandidate {
                drive: "D:".to_string(),
                available_bytes: 500 * 1024 * 1024 * 1024,
                is_fixed: true,
                quarantine_root_override: None,
            },
        ]);
        let procs = MockProcessNameProbe::none();
        let deps = ConfigRelocateDeps::new(
            &guard,
            &cfg_env,
            state.data_dir().root.as_path(),
            &reg,
            &broadcaster,
            &locks,
            &vol_probe,
            &procs,
        );

        let mut opts = BTreeMap::new();
        opts.insert("adapter_id".to_string(), serde_json::json!("cfg:cargo"));
        let plan = state
            .preview_config_aware_relocate_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::ConfigAwareRelocate,
                    volume: "C:".to_string(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: Some(target_dir.display().to_string()),
                    options: opts,
                },
                &deps,
                &fake_volumes(),
            )
            .expect("preview cargo plan");

        assert_eq!(plan.confirmations.len(), 1);
        assert_eq!(plan.confirmations[0].key, CONFIRM_CARGO_HOME_PATH_IMPACT);
        assert!(plan.estimated_reclaim.is_none());

        let q_mgr = QuarantineManager::new(&guard, &locks, &vol_probe, QuarantineConfig::default());
        let cf_rt = MockCloudFilterRuntime::new();
        let kf_rt = MockKnownFolderRuntime::new();
        let kf_policy = KnownFolderTargetPolicy::default();
        let kf_deps = KnownFolderDeps {
            guard: &guard,
            runtime: &kf_rt,
            lock_inspector: &locks,
            vol_probe: &vol_probe,
            policy: &kf_policy,
        };
        let cfg_rt = InjectedConfigRelocateRuntime { deps: &deps };
        let im_rt = crate::im_archive::WindowsImArchiveStepRuntime {
            user_ctx: state.user_context(),
        };
        let v17_rt = V17PlanRuntimes {
            docker_wsl_runtime: &WindowsDockerWslStepRuntime,
            cf_runtime: &cf_rt,
            kf_deps: &kf_deps,
            config_relocate_runtime: &cfg_rt,
            im_archive_runtime: &im_rt,
        };

        // Missing mandatory confirmation must fail closed BEFORE execution.
        let missing_err = state
            .execute_software_plan_with_v17_runtimes(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan.plan_id.clone(),
                    selected_optional_step_ids: Vec::new(),
                    accepted_confirmation_keys: Vec::new(),
                    task_id: None,
                },
                &q_mgr,
                |_| {},
                &|_| Some(50_000_000_000),
                &|_| {},
                &v17_rt,
            )
            .unwrap_err();
        assert_eq!(missing_err.code, "confirmation_required");

        // Providing `confirm_cargo_home_path_impact` succeeds with honest 0 reclaim (`RedirectOnly`).
        let receipt = state
            .execute_software_plan_with_v17_runtimes(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan.plan_id.clone(),
                    selected_optional_step_ids: Vec::new(),
                    accepted_confirmation_keys: vec![CONFIRM_CARGO_HOME_PATH_IMPACT.to_string()],
                    task_id: None,
                },
                &q_mgr,
                |_| {},
                &|_| Some(50_000_000_000),
                &|_| {},
                &v17_rt,
            )
            .expect("execute cargo redirect_only");
        assert_eq!(receipt.overall_status, PlanOverallStatus::Succeeded);
        assert_eq!(receipt.space_delta.cross_volume_moved_bytes, 0);
        assert_eq!(receipt.space_delta.target_physical_delta.bytes, Some(0));
        assert_eq!(
            reg.get_value("CARGO_HOME").unwrap().unwrap().value,
            target_dir.display().to_string()
        );

        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn desktop_config_relocate_software_id_resolves_adapter_and_default_target_drive() {
        let sandbox = temp_sandbox("sw-id");
        let profile = sandbox.join("Users").join("Alice");
        let (state, backend) = build_state_with_profile(&sandbox, &profile);

        let guard = PathGuard::from_user_context(state.user_context());
        let cfg_env = ConfigRelocateEnv::from_user_context(state.user_context());
        let reg = MockEnvRegistryStore::default();
        let broadcaster = MockEnvBroadcaster::default();
        let locks = MockLockInspector::unlocked();
        let vol_probe = MockVolumeProbe::new(vec![
            VolumeCandidate {
                drive: "C:".to_string(),
                available_bytes: 50 * 1024 * 1024 * 1024,
                is_fixed: true,
                quarantine_root_override: None,
            },
            VolumeCandidate {
                drive: "D:".to_string(),
                available_bytes: 500 * 1024 * 1024 * 1024,
                is_fixed: true,
                quarantine_root_override: None,
            },
        ]);
        let procs = MockProcessNameProbe::none();
        let deps = ConfigRelocateDeps::new(
            &guard,
            &cfg_env,
            state.data_dir().root.as_path(),
            &reg,
            &broadcaster,
            &locks,
            &vol_probe,
            &procs,
        );

        // Passing `software_id: Some("rule:pnpm")` with `target_path: None` resolves `cfg:pnpm`
        // and picks `D:\DevCache\pnpm-store` from the available non-system fixed drive.
        let plan = state
            .preview_config_aware_relocate_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::ConfigAwareRelocate,
                    volume: "C:".to_string(),
                    software_id: Some("rule:pnpm".to_string()),
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: None,
                    options: BTreeMap::new(),
                },
                &deps,
                &fake_volumes(),
            )
            .expect("preview by software_id");
        assert_eq!(plan.recipe_kind, RecipeKind::ConfigAwareRelocate);
        assert_eq!(
            plan.steps[0]
                .params_preview
                .get("adapter_id")
                .map(String::as_str),
            Some("cfg:pnpm")
        );
        assert_eq!(
            plan.steps[0]
                .params_preview
                .get("target_path")
                .map(String::as_str),
            Some(r"D:\DevCache\pnpm-store")
        );
        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn desktop_config_relocate_downgrades_drifted_lmstudio_schema_and_precaptures_cross_volume_dest_free(
    ) {
        use core_actions::{ConfigRelocateReport, NewRelocationRecord, RelocationCompletion};
        use std::sync::atomic::AtomicBool;

        let sandbox = temp_sandbox("downgrade-and-xvol");
        let profile = sandbox.join("Users").join("Alice");
        let (state, backend) = build_state_with_profile(&sandbox, &profile);

        // 1. Seed LM Studio settings.json with drifted/unknown schema -> MUST downgrade to guide.
        let lms_dir = profile.join(".lmstudio");
        fs::create_dir_all(&lms_dir).unwrap();
        fs::write(lms_dir.join("settings.json"), r#"{"theme":"dark"}"#).unwrap();

        let guard = PathGuard::from_user_context(state.user_context());
        let cfg_env = ConfigRelocateEnv::from_user_context(state.user_context());
        let reg = MockEnvRegistryStore::default();
        let broadcaster = MockEnvBroadcaster::default();
        let locks = MockLockInspector::unlocked();
        let vol_probe = MockVolumeProbe::new(vec![
            VolumeCandidate {
                drive: "C:".to_string(),
                available_bytes: 50 * 1024 * 1024 * 1024,
                is_fixed: true,
                quarantine_root_override: None,
            },
            VolumeCandidate {
                drive: "D:".to_string(),
                available_bytes: 500 * 1024 * 1024 * 1024,
                is_fixed: true,
                quarantine_root_override: None,
            },
        ]);
        let procs = MockProcessNameProbe::none();
        let deps = ConfigRelocateDeps::new(
            &guard,
            &cfg_env,
            state.data_dir().root.as_path(),
            &reg,
            &broadcaster,
            &locks,
            &vol_probe,
            &procs,
        );

        let mut opts = BTreeMap::new();
        opts.insert("adapter_id".to_string(), serde_json::json!("cfg:lm_studio"));
        let err = state
            .preview_config_aware_relocate_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::ConfigAwareRelocate,
                    volume: "C:".to_string(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: Some(r"D:\AIModels\LMStudio".to_string()),
                    options: opts,
                },
                &deps,
                &fake_volumes(),
            )
            .unwrap_err();
        assert_eq!(err.code, "config_relocate_downgraded_to_guide");

        // 2. Verify cross-volume `dest_free_before` pre-capture for `PlannedStepPayload::ConfigRelocate`.
        struct FakeCrossVolumeConfigRuntime {
            executed: Arc<AtomicBool>,
        }
        impl ConfigRelocateStepRuntime for FakeCrossVolumeConfigRuntime {
            fn execute_config_relocate(
                &self,
                req: &ConfigRelocateRequest,
                ledger: &mut RelocationLedgerStore,
                _cancel: &CancelToken,
                _on_progress: &mut dyn FnMut(ActionProgress),
            ) -> Result<ConfigRelocateReport, ActionError> {
                self.executed.store(true, Ordering::SeqCst);
                let rec_id = "reloc-xvol-test".to_string();
                let new_rec = NewRelocationRecord {
                    record_id: rec_id.clone(),
                    relocation_kind: RelocationKind::ConfigRelocate,
                    adapter_id: req.adapter.adapter_id().to_string(),
                    display_name: req.adapter.display_name().to_string(),
                    source_path: r"C:\Users\Alice\.ollama\models".to_string(),
                    target_path: req.target_dir.display().to_string(),
                    reversible: true,
                    before_state_json: "{}".to_string(),
                    config_backup_path: None,
                    note: None,
                    created_at_ms: None,
                };
                ledger.begin_record(&new_rec)?;
                let (record, _audit) = ledger.finish_record(
                    &rec_id,
                    &RelocationCompletion {
                        status: RelocationStatus::Active,
                        moved_bytes: 4096,
                        file_count: 1,
                        reclaimed_audit_bytes: 4096,
                        after_state_json: Some("{}".to_string()),
                        config_backup_path: None,
                        note: None,
                        updated_at_ms: None,
                    },
                )?;
                Ok(ConfigRelocateReport {
                    record_id: rec_id,
                    adapter: req.adapter,
                    adapter_id: req.adapter.adapter_id().to_string(),
                    target_dir: req.target_dir.clone(),
                    source_dir: Some(PathBuf::from(r"C:\Users\Alice\.ollama\models")),
                    migration_mode: EnvMigrationMode::MoveToTarget,
                    is_cross_volume: true,
                    migrated_files: 1,
                    migrated_bytes: 4096,
                    reclaimed_source_bytes: 4096,
                    cross_volume_moved_bytes: 4096,
                    source_removed: true,
                    sha256_root: None,
                    modified_env_vars: vec!["OLLAMA_MODELS".to_string()],
                    modified_config_files: Vec::new(),
                    config_backup_dir_rel: None,
                    broadcast: None,
                    advisories: Vec::new(),
                    warnings: Vec::new(),
                    record,
                })
            }
        }

        // Seed Ollama source dir on C: (under profile) and preview against D:\AIModels\Ollama.
        let ollama_src = profile.join(".ollama").join("models");
        fs::create_dir_all(&ollama_src).unwrap();
        fs::write(ollama_src.join("blob.bin"), vec![9u8; 4096]).unwrap();
        let mut o_opts = BTreeMap::new();
        o_opts.insert("adapter_id".to_string(), serde_json::json!("cfg:ollama"));
        o_opts.insert("mode".to_string(), serde_json::json!("move_to_target"));
        let xvol_plan = state
            .preview_config_aware_relocate_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::ConfigAwareRelocate,
                    volume: "C:".to_string(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: Some(r"D:\AIModels\Ollama".to_string()),
                    options: o_opts,
                },
                &deps,
                &fake_volumes(),
            )
            .expect("preview cross-volume ollama");
        assert!(xvol_plan.estimated_reclaim.is_some());

        let executed = Arc::new(AtomicBool::new(false));
        let fake_cfg_rt = FakeCrossVolumeConfigRuntime {
            executed: Arc::clone(&executed),
        };
        let q_mgr = QuarantineManager::new(&guard, &locks, &vol_probe, QuarantineConfig::default());
        let cf_rt = MockCloudFilterRuntime::new();
        let kf_rt = MockKnownFolderRuntime::new();
        let kf_policy = KnownFolderTargetPolicy::default();
        let kf_deps = KnownFolderDeps {
            guard: &guard,
            runtime: &kf_rt,
            lock_inspector: &locks,
            vol_probe: &vol_probe,
            policy: &kf_policy,
        };
        let im_rt = crate::im_archive::WindowsImArchiveStepRuntime {
            user_ctx: state.user_context(),
        };
        let v17_rt = V17PlanRuntimes {
            docker_wsl_runtime: &WindowsDockerWslStepRuntime,
            cf_runtime: &cf_rt,
            kf_deps: &kf_deps,
            config_relocate_runtime: &fake_cfg_rt,
            im_archive_runtime: &im_rt,
        };

        let query_free = |vol: &str| -> Option<u64> {
            let after = executed.load(Ordering::SeqCst);
            if vol.eq_ignore_ascii_case("C:") {
                Some(if after {
                    50_000_004_096
                } else {
                    50_000_000_000
                })
            } else if vol.eq_ignore_ascii_case("D:") {
                Some(if after {
                    499_999_995_904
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
                    accepted_confirmation_keys: Vec::new(),
                    task_id: None,
                },
                &q_mgr,
                |_| {},
                &query_free,
                &|_| {},
                &v17_rt,
            )
            .expect("execute cross-volume ollama plan");
        assert_eq!(receipt.overall_status, PlanOverallStatus::Succeeded);
        assert_eq!(receipt.space_delta.cross_volume_moved_bytes, 4096);
        assert_eq!(receipt.space_delta.target_physical_delta.bytes, Some(-4096));
        assert_eq!(
            receipt.space_delta.source_volume_free_delta.bytes,
            Some(4096)
        );
        let dest_delta = receipt
            .space_delta
            .dest_volume_free_delta
            .expect("dest_volume_free_delta must be measured via pre-capture");
        assert_eq!(dest_delta.bytes, Some(-4096));
        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);

        let _ = fs::remove_dir_all(&sandbox);
    }
}
