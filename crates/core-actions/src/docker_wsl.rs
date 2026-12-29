//! Normal-privilege, real-user Docker & WSL environment probe (`E4.3a`, Spec 08 §5.2).
//!
//! **Strict execution context invariant**: Docker contexts, `DOCKER_HOST`/`DOCKER_CONTEXT`,
//! `HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss`, and WSL2 distributions belong to the
//! interactive Windows user's session. This module MUST only execute inside the normal-privilege
//! UI process (`asInvoker`) — never inside `LocalSystem` (`DiskPulseSvc.exe`) or a cross-account
//! elevated UAC Helper.
//!
//! **Hard remote-daemon gate**: Only the two explicit local Windows named pipes
//! (`npipe:////./pipe/dockerDesktopLinuxEngine` and `npipe:////./pipe/docker_engine`), or an
//! empty/default endpoint on the built-in `default` / `desktop-linux` contexts, are accepted.
//! Any `DOCKER_HOST` pointing outside that whitelist (`tcp://`, `ssh://`, `http://`, `https://`,
//! `unix://`, remote SMB named pipes, or custom local pipes) is blocked *before* contacting any
//! Docker daemon.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use core_protocol::CancelToken;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::audit::{AuditActionType, AuditLogStore, NewAuditLog};
use crate::command::{
    validate_docker_builder_prune_params, CommandExecutionReport, CommandStepResult,
    CommandTemplate, ProcessInvocation, RawProcessOutput, WindowsProcessRunner,
};
use crate::error::ActionError;
use crate::quarantine::{normalize_display_path, physical_file_size};
use crate::ActionProgress;

/// Per-command execution timeout for read-only Docker/WSL probing (`15s`, Spec 08 §5.2).
pub const DOCKER_WSL_PROBE_TIMEOUT: Duration = Duration::from_secs(15);

/// Per-command execution timeout for verified local Docker prune execution (`10m`).
pub const DOCKER_LOCAL_PRUNE_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// Canonical local Windows named pipe whitelist for Docker Desktop / Docker Engine.
pub const ALLOWED_LOCAL_DOCKER_ENDPOINTS: &[&str] = &[
    "npipe:////./pipe/dockerDesktopLinuxEngine",
    "npipe:////./pipe/docker_engine",
];

const DOCKER_CONTEXT_FORMAT: &str = "{{.Name}}\t{{.Endpoints.docker.Host}}";
const DOCKER_INFO_FORMAT: &str = "{{.ID}}\t{{.Name}}\t{{.OperatingSystem}}";
const MAX_DOCKER_CONTEXT_NAME_LEN: usize = 128;
const PROBE_TEMPLATE_ID: &str = "probe_docker_wsl";

/// Captured Docker-related environment variables for deterministic probing and tests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DockerEnvSnapshot {
    pub docker_host: Option<String>,
    pub docker_context: Option<String>,
}

impl DockerEnvSnapshot {
    /// Captures `DOCKER_HOST` and `DOCKER_CONTEXT` from the current process environment.
    pub fn from_process_env() -> Self {
        Self {
            docker_host: read_nonempty_env("DOCKER_HOST"),
            docker_context: read_nonempty_env("DOCKER_CONTEXT"),
        }
    }
}

/// Byte-preserving subprocess runner abstraction used by [`probe_docker_wsl_with`].
pub trait RawProcessRunner: Send + Sync {
    fn run_raw(
        &self,
        template_id: &'static str,
        invocation: &ProcessInvocation,
        env_remove: &[&str],
    ) -> Result<RawProcessOutput, ActionError>;
}

/// Real Windows subprocess runner enforcing [`DOCKER_WSL_PROBE_TIMEOUT`] and zero-shell execution.
#[derive(Debug, Clone, Copy)]
pub struct BoundedRawWindowsRunner(pub Duration);

impl Default for BoundedRawWindowsRunner {
    fn default() -> Self {
        Self(DOCKER_WSL_PROBE_TIMEOUT)
    }
}

impl RawProcessRunner for BoundedRawWindowsRunner {
    fn run_raw(
        &self,
        template_id: &'static str,
        invocation: &ProcessInvocation,
        env_remove: &[&str],
    ) -> Result<RawProcessOutput, ActionError> {
        WindowsProcessRunner.run_raw_with_timeout_and_env(
            template_id,
            invocation,
            self.0,
            env_remove,
        )
    }
}

/// Raw WSL distribution metadata read from `HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss\<GUID>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LxssDistroRecord {
    pub guid: String,
    pub distribution_name: String,
    pub base_path: Option<String>,
    pub version: Option<u32>,
    pub vhd_file_name: Option<String>,
}

/// Abstraction for reading current-user WSL `Lxss` registry records (mockable in tests).
pub trait WslRegistryReader: Send + Sync {
    fn list_distros(&self) -> Result<Vec<LxssDistroRecord>, String>;
}

/// Real Windows `HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss` reader.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsWslRegistryReader;

impl WslRegistryReader for WindowsWslRegistryReader {
    fn list_distros(&self) -> Result<Vec<LxssDistroRecord>, String> {
        #[cfg(windows)]
        {
            win_reg::read_hkcu_lxss_distros()
        }
        #[cfg(not(windows))]
        {
            Ok(Vec::new())
        }
    }
}

/// Measured host-filesystem size pair for a single `.vhdx` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VhdxFileStats {
    pub physical_bytes: u64,
    pub logical_bytes: u64,
}

/// Abstraction for inspecting `.vhdx` physical (`GetCompressedFileSizeW`) and logical sizes.
pub trait VhdxStatReader: Send + Sync {
    fn stat_vhdx(&self, path: &Path) -> Option<VhdxFileStats>;
}

/// Real filesystem `.vhdx` stat reader using `symlink_metadata` + `GetCompressedFileSizeW`.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsVhdxStatReader;

impl VhdxStatReader for WindowsVhdxStatReader {
    fn stat_vhdx(&self, path: &Path) -> Option<VhdxFileStats> {
        let meta = std::fs::symlink_metadata(path).ok()?;
        if !meta.is_file() {
            return None;
        }
        let logical_bytes = meta.len();
        let physical_bytes = physical_file_size(path, logical_bytes);
        Some(VhdxFileStats {
            physical_bytes,
            logical_bytes,
        })
    }
}

/// Overall reachability and safety status of the local Docker probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockerProbeStatus {
    /// Local whitelisted daemon responded and `context_name` + `daemon_id` are frozen.
    Ready,
    /// `docker` CLI executable was not found.
    NotInstalled,
    /// Blocked because `DOCKER_HOST`, `DOCKER_CONTEXT`, or the active context endpoint is remote,
    /// invalid, or outside the local named-pipe whitelist.
    BlockedRemote,
    /// Active context is local, but the daemon is stopped or unreachable.
    DaemonUnavailable,
    /// Unexpected CLI/parse error or missing daemon identity (`daemon_id`).
    Error,
}

/// Normalized category for a `docker system df` row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockerDfCategory {
    Images,
    Containers,
    /// Always `read_only: true`; DiskPulse V1.6 never auto-prunes Docker volumes.
    LocalVolumes,
    BuildCache,
    Other,
}

/// Single parsed entry from `docker system df --format json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerDfItem {
    pub category: DockerDfCategory,
    pub type_label: String,
    pub total_count: u64,
    pub active_count: u64,
    pub size_raw: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    pub reclaimable_raw: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reclaimable_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reclaimable_percent: Option<u8>,
    /// `true` for categories that must only be displayed read-only (e.g. `Local Volumes`).
    pub read_only: bool,
}

/// Single running container parsed from `docker ps --format json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerRunningContainer {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub status: String,
}

/// Docker portion of [`DockerWslProbeReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerProbeReport {
    pub status: DockerProbeStatus,
    /// `true` strictly when `status == Ready` with both `context_name` and `daemon_id` frozen.
    pub can_prune: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docker_host_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docker_context_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operating_system: Option<String>,
    #[serde(default)]
    pub df_items: Vec<DockerDfItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_cache_size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_cache_reclaimable_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub images_size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub images_reclaimable_bytes: Option<u64>,
    /// Read-only reported size for `Local Volumes` (never included in auto-clean).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_volumes_size_bytes: Option<u64>,
    /// Read-only reported reclaimable size for `Local Volumes` (never included in auto-clean).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_volumes_reclaimable_bytes: Option<u64>,
    pub running_containers_verified: bool,
    #[serde(default)]
    pub running_containers: Vec<DockerRunningContainer>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl DockerProbeReport {
    fn empty(status: DockerProbeStatus, env: &DockerEnvSnapshot) -> Self {
        Self {
            status,
            can_prune: false,
            block_reason_code: None,
            block_reason: None,
            docker_host_env: env.docker_host.as_deref().map(redact_endpoint_credentials),
            docker_context_env: env.docker_context.clone(),
            context_name: None,
            context_endpoint: None,
            daemon_id: None,
            daemon_name: None,
            operating_system: None,
            df_items: Vec::new(),
            build_cache_size_bytes: None,
            build_cache_reclaimable_bytes: None,
            images_size_bytes: None,
            images_reclaimable_bytes: None,
            local_volumes_size_bytes: None,
            local_volumes_reclaimable_bytes: None,
            running_containers_verified: false,
            running_containers: Vec::new(),
            warnings: Vec::new(),
        }
    }
}

/// Overall reachability status of the WSL probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WslProbeStatus {
    Ready,
    NoDistributions,
    NotInstalled,
    Unavailable,
}

/// Normalized lifecycle state of a WSL distribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WslDistroState {
    Running,
    Stopped,
    Installing,
    Converting,
    Uninstalling,
    Other,
}

/// Single WSL distribution entry enriched with `HKCU\...\Lxss` metadata and `.vhdx` sizes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WslDistroProbeInfo {
    pub name: String,
    pub state: WslDistroState,
    pub state_raw: String,
    pub version: u8,
    pub is_default: bool,
    pub is_docker_desktop: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_guid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vhdx_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vhdx_physical_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vhdx_logical_bytes: Option<u64>,
}

/// WSL portion of [`DockerWslProbeReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WslProbeReport {
    pub status: WslProbeStatus,
    #[serde(default)]
    pub distros: Vec<WslDistroProbeInfo>,
    #[serde(default)]
    pub running_distros: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Deduplicated virtual disk entry discovered from WSL `Lxss` or Docker Desktop's default paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VhdxDiskProbeInfo {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    pub label: String,
    /// `"wsl_distro"` or `"docker_desktop"`.
    pub owner_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distro_name: Option<String>,
    pub is_docker_desktop: bool,
    pub physical_bytes: u64,
    pub logical_bytes: u64,
}

/// Combined response returned by `probe_docker_wsl` (Spec 08 §5.2 & §7.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerWslProbeReport {
    pub probed_at_ms: i64,
    pub docker: DockerProbeReport,
    pub wsl: WslProbeReport,
    #[serde(default)]
    pub vhdx_disks: Vec<VhdxDiskProbeInfo>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Raw entry parsed from a single line of `wsl --list --verbose`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslListEntry {
    pub name: String,
    pub state: WslDistroState,
    pub state_raw: String,
    pub version: u8,
    pub is_default: bool,
}

/// Probes the local Docker daemon (with strict remote-host blocking and `daemon_id` freeze),
/// WSL distributions, `HKCU\...\Lxss` paths, and `.vhdx` sizes using the real Windows environment.
pub fn probe_docker_wsl(local_app_data: Option<&Path>) -> DockerWslProbeReport {
    let env = DockerEnvSnapshot::from_process_env();
    let runner = BoundedRawWindowsRunner::default();
    let registry = WindowsWslRegistryReader;
    let vhdx_stats = WindowsVhdxStatReader;
    let wsl_exe = resolve_system_wsl_exe();
    probe_docker_wsl_with(
        &env,
        local_app_data,
        &wsl_exe,
        &runner,
        &registry,
        &vhdx_stats,
    )
}

/// Dependency-injected entry point for deterministic unit & integration testing.
pub fn probe_docker_wsl_with<R, W, V>(
    env: &DockerEnvSnapshot,
    local_app_data: Option<&Path>,
    wsl_exe: &str,
    runner: &R,
    registry: &W,
    vhdx_stats: &V,
) -> DockerWslProbeReport
where
    R: RawProcessRunner,
    W: WslRegistryReader,
    V: VhdxStatReader,
{
    let docker = probe_docker_with(env, runner);
    let (wsl, vhdx_disks) = probe_wsl_with(local_app_data, wsl_exe, runner, registry, vhdx_stats);
    let mut warnings = Vec::new();
    warnings.extend(docker.warnings.iter().cloned());
    warnings.extend(wsl.warnings.iter().cloned());

    DockerWslProbeReport {
        probed_at_ms: current_epoch_ms(),
        docker,
        wsl,
        vhdx_disks,
        warnings,
    }
}

/// Re-verifies that `expected_context_name` still resolves to a whitelisted local Docker endpoint
/// and returns the exact frozen `expected_daemon_id` (clearing `DOCKER_HOST` on child invocations).
pub fn verify_docker_daemon_identity(
    expected_context_name: &str,
    expected_daemon_id: &str,
) -> Result<(), ActionError> {
    let runner = BoundedRawWindowsRunner::default();
    verify_docker_daemon_identity_with(expected_context_name, expected_daemon_id, &runner)
}

/// Dependency-injected variant of [`verify_docker_daemon_identity`].
pub fn verify_docker_daemon_identity_with<R: RawProcessRunner>(
    expected_context_name: &str,
    expected_daemon_id: &str,
    runner: &R,
) -> Result<(), ActionError> {
    let ctx = expected_context_name.trim();
    let expected_id = expected_daemon_id.trim();
    if !is_valid_docker_context_name(ctx) {
        return Err(ActionError::InvalidCommandParameter {
            template_id: PROBE_TEMPLATE_ID,
            parameter: "context_name",
            reason: format!("invalid Docker context name '{ctx}'"),
        });
    }
    if expected_id.is_empty() {
        return Err(ActionError::InvalidCommandParameter {
            template_id: PROBE_TEMPLATE_ID,
            parameter: "daemon_id",
            reason: "expected Docker daemon_id must not be empty".to_string(),
        });
    }

    let (actual_ctx, endpoint) = inspect_docker_context(Some(ctx), runner)?;
    if actual_ctx != ctx {
        return Err(ActionError::CommandExecutionFailed {
            template_id: PROBE_TEMPLATE_ID,
            program: "docker".to_string(),
            exit_code: None,
            stderr: String::new(),
            message: format!("Docker context mismatch: expected '{ctx}', got '{actual_ctx}'"),
        });
    }
    if !is_allowed_local_context_endpoint(&actual_ctx, &endpoint) {
        let display_ep = redact_endpoint_credentials(&endpoint);
        return Err(ActionError::CommandExecutionFailed {
            template_id: PROBE_TEMPLATE_ID,
            program: "docker".to_string(),
            exit_code: None,
            stderr: String::new(),
            message: format!(
                "Docker context '{actual_ctx}' points to non-local or unapproved endpoint '{display_ep}'"
            ),
        });
    }

    let info = inspect_docker_info(&actual_ctx, runner)?;
    if info.daemon_id.is_empty() || info.daemon_id != expected_id {
        return Err(ActionError::CommandExecutionFailed {
            template_id: PROBE_TEMPLATE_ID,
            program: "docker".to_string(),
            exit_code: None,
            stderr: String::new(),
            message: format!(
                "Docker daemon identity mismatch for context '{actual_ctx}': expected '{expected_id}', got '{}'",
                info.daemon_id
            ),
        });
    }
    Ok(())
}

/// Builds a direct-argv Docker prune [`ProcessInvocation`] pinned to `context_name` via
/// `--context <context_name>`. Callers MUST also remove `DOCKER_HOST` (and `DOCKER_CONTEXT`) from
/// the child process environment and call [`verify_docker_daemon_identity_with`] immediately
/// before executing (Spec 08 §5.2).
pub fn build_docker_prune_invocation(
    template: &CommandTemplate,
    context_name: &str,
) -> Result<ProcessInvocation, ActionError> {
    let ctx = context_name.trim();
    if !is_valid_docker_context_name(ctx) {
        return Err(ActionError::InvalidCommandParameter {
            template_id: template.template_id(),
            parameter: "context_name",
            reason: format!("invalid Docker context name '{ctx}'"),
        });
    }
    match template {
        CommandTemplate::DockerBuilderPrune {
            until_hours,
            keep_storage_mb,
            all,
        } => {
            validate_docker_builder_prune_params(*until_hours, *keep_storage_mb)?;
            let mut args = vec![
                "--context".to_string(),
                ctx.to_string(),
                "builder".to_string(),
                "prune".to_string(),
                "--force".to_string(),
            ];
            if *all {
                args.push("--all".to_string());
            }
            if let Some(hours) = until_hours {
                args.push("--filter".to_string());
                args.push(format!("until={hours}h"));
            }
            if let Some(mb) = keep_storage_mb {
                args.push("--keep-storage".to_string());
                args.push(format!("{mb}MB"));
            }
            Ok(ProcessInvocation {
                program: "docker".to_string(),
                args,
                step_label: format!("Prune Docker build cache (context: {ctx})"),
                allow_nonzero_exit: false,
            })
        }
        CommandTemplate::DockerImagePruneDangling => Ok(ProcessInvocation {
            program: "docker".to_string(),
            args: vec![
                "--context".to_string(),
                ctx.to_string(),
                "image".to_string(),
                "prune".to_string(),
                "--force".to_string(),
            ],
            step_label: format!("Prune dangling Docker images (context: {ctx})"),
            allow_nonzero_exit: false,
        }),
        other => Err(ActionError::InvalidCommandParameter {
            template_id: other.template_id(),
            parameter: "template",
            reason: format!(
                "template '{}' is not a context-pinned Docker prune command",
                other.template_id()
            ),
        }),
    }
}

/// Verified local Docker target frozen right before a single-action prune command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLocalDockerTarget {
    pub context_name: String,
    pub context_endpoint: String,
    pub daemon_id: String,
    pub warnings: Vec<String>,
}

/// Validates `DOCKER_HOST` / `DOCKER_CONTEXT`, inspects the active Docker context against the
/// local named-pipe whitelist, and freezes a non-empty `daemon_id` via `docker --context <name> info`.
///
/// Fails closed BEFORE spawning any `docker` CLI subprocess if `DOCKER_HOST` points outside the
/// local named-pipe whitelist or `DOCKER_CONTEXT` fails syntax validation.
pub fn resolve_verified_local_docker_target() -> Result<VerifiedLocalDockerTarget, ActionError> {
    let env = DockerEnvSnapshot::from_process_env();
    let runner = BoundedRawWindowsRunner::default();
    resolve_verified_local_docker_target_with(&env, &runner)
}

/// Dependency-injected variant of [`resolve_verified_local_docker_target`].
pub fn resolve_verified_local_docker_target_with<R: RawProcessRunner>(
    env: &DockerEnvSnapshot,
    runner: &R,
) -> Result<VerifiedLocalDockerTarget, ActionError> {
    if let Some(host_env) = env.docker_host.as_deref() {
        let trimmed = host_env.trim();
        if !trimmed.is_empty() && !is_whitelisted_local_docker_endpoint(trimmed) {
            let redacted = redact_endpoint_credentials(trimmed);
            return Err(ActionError::CommandExecutionFailed {
                template_id: PROBE_TEMPLATE_ID,
                program: "docker".to_string(),
                exit_code: None,
                stderr: String::new(),
                message: format!(
                    "docker_host_not_local_whitelist: 已拦截：环境变量 DOCKER_HOST ({redacted}) 不在本地白名单命名管道内，禁止对远端或转发 Docker 守护进程执行清理。"
                ),
            });
        }
    }

    if let Some(ctx_env) = env.docker_context.as_deref() {
        let trimmed = ctx_env.trim();
        if !trimmed.is_empty() && !is_valid_docker_context_name(trimmed) {
            return Err(ActionError::InvalidCommandParameter {
                template_id: PROBE_TEMPLATE_ID,
                parameter: "DOCKER_CONTEXT",
                reason: format!(
                    "invalid_docker_context_name: 环境变量 DOCKER_CONTEXT ({trimmed}) 包含非法字符或前导连字符"
                ),
            });
        }
    }

    let explicit_ctx = env
        .docker_context
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (context_name, context_endpoint) = inspect_docker_context(explicit_ctx, runner)?;
    if !is_valid_docker_context_name(&context_name) {
        return Err(ActionError::InvalidCommandParameter {
            template_id: PROBE_TEMPLATE_ID,
            parameter: "context_name",
            reason: format!(
                "invalid_docker_context_name: Docker 返回了非法 context 名称 ({context_name})"
            ),
        });
    }

    let redacted_endpoint = redact_endpoint_credentials(&context_endpoint);
    if !is_allowed_local_context_endpoint(&context_name, &context_endpoint) {
        return Err(ActionError::CommandExecutionFailed {
            template_id: PROBE_TEMPLATE_ID,
            program: "docker".to_string(),
            exit_code: None,
            stderr: String::new(),
            message: format!(
                "docker_context_endpoint_not_local: 已拦截：Docker context '{context_name}' 指向非本地白名单端点 '{redacted_endpoint}'，禁止执行清理。"
            ),
        });
    }

    let info = inspect_docker_info(&context_name, runner)?;
    if info.daemon_id.is_empty() {
        return Err(ActionError::CommandExecutionFailed {
            template_id: PROBE_TEMPLATE_ID,
            program: "docker".to_string(),
            exit_code: None,
            stderr: String::new(),
            message: "docker_daemon_id_missing: 无法从 `docker info` 读取 daemon_id，为防止远端或目标漂移，已阻断清理。".to_string(),
        });
    }

    let mut warnings = Vec::new();
    if env
        .docker_host
        .as_deref()
        .is_some_and(|h| !h.trim().is_empty())
    {
        warnings.push(
            "检测到环境变量 DOCKER_HOST 已设置（指向本地白名单管道）；已清除子进程 DOCKER_HOST/DOCKER_CONTEXT 并显式绑定本地 --context 执行。"
                .to_string(),
        );
    }

    Ok(VerifiedLocalDockerTarget {
        context_name,
        context_endpoint: redacted_endpoint,
        daemon_id: info.daemon_id,
        warnings,
    })
}

/// Executes a single-action `DockerBuilderPrune` or `DockerImagePruneDangling` command while
/// enforcing the full local Docker named-pipe whitelist, `daemon_id` verification, explicit
/// `--context <context_name>` pinning, and removal of `DOCKER_HOST` / `DOCKER_CONTEXT` from child
/// processes (P1-1).
pub fn execute_verified_local_docker_prune(
    template: &CommandTemplate,
    audit: Option<&mut AuditLogStore>,
    cancel: Option<&CancelToken>,
    on_progress: &mut dyn FnMut(ActionProgress),
) -> Result<CommandExecutionReport, ActionError> {
    let env = DockerEnvSnapshot::from_process_env();
    let probe_runner = BoundedRawWindowsRunner::default();
    let prune_runner = BoundedRawWindowsRunner(DOCKER_LOCAL_PRUNE_TIMEOUT);
    execute_verified_local_docker_prune_with(
        template,
        &env,
        &probe_runner,
        &prune_runner,
        audit,
        cancel,
        on_progress,
    )
}

/// Dependency-injected variant of [`execute_verified_local_docker_prune`].
#[allow(clippy::too_many_arguments)]
pub fn execute_verified_local_docker_prune_with<RP, RE>(
    template: &CommandTemplate,
    env: &DockerEnvSnapshot,
    probe_runner: &RP,
    prune_runner: &RE,
    mut audit: Option<&mut AuditLogStore>,
    cancel: Option<&CancelToken>,
    on_progress: &mut dyn FnMut(ActionProgress),
) -> Result<CommandExecutionReport, ActionError>
where
    RP: RawProcessRunner,
    RE: RawProcessRunner,
{
    let tid = template.template_id();
    let target_label = match template {
        CommandTemplate::DockerBuilderPrune {
            until_hours,
            keep_storage_mb,
            ..
        } => {
            validate_docker_builder_prune_params(*until_hours, *keep_storage_mb)?;
            "docker builder cache"
        }
        CommandTemplate::DockerImagePruneDangling => "docker dangling images",
        _ => {
            return Err(ActionError::InvalidCommandParameter {
                template_id: tid,
                parameter: "template",
                reason: format!("template '{tid}' is not a verified local Docker prune command"),
            });
        }
    };

    if cancel.is_some_and(CancelToken::is_cancelled) {
        return Err(ActionError::Cancelled {
            phase: "preflight".to_string(),
            message: "Docker 清理在本地白名单校验前已取消".to_string(),
        });
    }

    on_progress(ActionProgress {
        phase: "preflight".to_string(),
        phase_label: "正在校验本地 Docker 白名单与 daemon_id".to_string(),
        files_done: 0,
        files_total: Some(1),
        bytes_done: 0,
        bytes_total: None,
        percent: None,
        cancellable: true,
        current_item: Some(target_label.to_string()),
    });

    let target = match resolve_verified_local_docker_target_with(env, probe_runner) {
        Ok(t) => t,
        Err(err) => {
            if let Some(store) = audit.as_deref_mut() {
                let _ = store.append(&NewAuditLog::failure(
                    AuditActionType::CommandExec,
                    tid,
                    format!("blocked single-action Docker prune before execution: {err}"),
                ));
            }
            return Err(err);
        }
    };

    if cancel.is_some_and(CancelToken::is_cancelled) {
        return Err(ActionError::Cancelled {
            phase: "preflight".to_string(),
            message: "Docker 清理在守护进程身份复验前已取消".to_string(),
        });
    }

    if let Err(err) =
        verify_docker_daemon_identity_with(&target.context_name, &target.daemon_id, probe_runner)
    {
        if let Some(store) = audit.as_deref_mut() {
            let _ = store.append(&NewAuditLog::failure(
                AuditActionType::CommandExec,
                tid,
                format!(
                    "blocked single-action Docker prune on daemon_id re-verification (context={}): {err}",
                    target.context_name
                ),
            ));
        }
        return Err(err);
    }

    let inv = build_docker_prune_invocation(template, &target.context_name)?;
    let target_summary = format!("{target_label} (context: {})", target.context_name);

    on_progress(ActionProgress {
        phase: "running".to_string(),
        phase_label: format!(
            "正在执行官方命令：{tid}（本地 context: {}）",
            target.context_name
        ),
        files_done: 0,
        files_total: Some(1),
        bytes_done: 0,
        bytes_total: None,
        percent: None,
        cancellable: false,
        current_item: Some(target_summary.clone()),
    });

    let raw = match prune_runner.run_raw(tid, &inv, &["DOCKER_HOST", "DOCKER_CONTEXT"]) {
        Ok(out) => out,
        Err(err) => {
            if let Some(store) = audit.as_deref_mut() {
                let _ = store.append(&NewAuditLog::failure(
                    AuditActionType::CommandExec,
                    target_summary.clone(),
                    format!("template={tid} context={} error={err}", target.context_name),
                ));
            }
            return Err(err);
        }
    };

    let stdout = String::from_utf8_lossy(&raw.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&raw.stderr).into_owned();
    if raw.exit_code != 0 {
        let err = ActionError::CommandExecutionFailed {
            template_id: tid,
            program: inv.program.clone(),
            exit_code: Some(raw.exit_code),
            stderr: stderr.clone(),
            message: format!(
                "step '{}' returned non-zero exit code ({})",
                inv.step_label, raw.exit_code
            ),
        };
        if let Some(store) = audit.as_deref_mut() {
            let _ = store.append(&NewAuditLog::failure(
                AuditActionType::CommandExec,
                target_summary,
                format!("template={tid} context={} error={err}", target.context_name),
            ));
        }
        return Err(err);
    }

    let mut warnings = target.warnings;
    if let Some(internal_bytes) = parse_docker_prune_reclaimed_bytes(&stdout) {
        warnings.push(format!(
            "Docker 内部申报回收 {internal_bytes} 字节（仅反映虚拟盘内部块回收，宿主机真实释放需配合 .vhdx 压缩）。"
        ));
    }

    let step = CommandStepResult {
        step_label: inv.step_label.clone(),
        command_preview: inv.display_preview(),
        exit_code: Some(raw.exit_code),
        stdout,
        stderr,
        success: true,
    };
    let report = CommandExecutionReport {
        template_id: tid.to_string(),
        requires_elevation: false,
        target_summary: target_summary.clone(),
        steps: vec![step],
        reclaimed_bytes: 0,
        vhdx_stats: None,
        wof_report: None,
        msix_outcome: None,
        warnings,
    };

    if let Some(store) = audit {
        let detail = format!(
            "template={} context={} daemon_id={} steps={} reclaimed={} warnings={}",
            report.template_id,
            target.context_name,
            target.daemon_id,
            report.steps.len(),
            report.reclaimed_bytes,
            report.warnings.len()
        );
        let _ = store.append(&NewAuditLog::success(
            AuditActionType::CommandExec,
            target_summary,
            detail,
            0,
        ));
    }

    on_progress(ActionProgress {
        phase: "done".to_string(),
        phase_label: "官方命令执行完成".to_string(),
        files_done: 1,
        files_total: Some(1),
        bytes_done: 0,
        bytes_total: None,
        percent: Some(100),
        cancellable: false,
        current_item: None,
    });

    Ok(report)
}

/// Parses the tool-reported reclaimed byte count from `docker builder prune` (`Total: <size>`) or
/// `docker image prune` (`Total reclaimed space: <size>`). Returns `None` when absent/unparseable
/// so callers never fabricate `0`.
pub fn parse_docker_prune_reclaimed_bytes(stdout: &str) -> Option<u64> {
    let mut parsed = None;
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        let lower = line.to_ascii_lowercase();
        let rest = lower
            .strip_prefix("total reclaimed space:")
            .or_else(|| lower.strip_prefix("total:"))
            .map(|r| line[line.len() - r.len()..].trim());
        if let Some(size_str) = rest {
            if let Some(bytes) = parse_docker_human_size(size_str) {
                parsed = Some(bytes);
            }
        }
    }
    parsed
}

/// Returns `true` strictly when `raw` matches one of the explicit local Windows Docker named pipes
/// (ASCII case-insensitive). Rejects `tcp://`, `ssh://`, `http://`, `https://`, `unix://`, remote
/// SMB named pipes (`npipe:////server/pipe/...`), and arbitrary custom pipes.
pub fn is_whitelisted_local_docker_endpoint(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    ALLOWED_LOCAL_DOCKER_ENDPOINTS
        .iter()
        .any(|allowed| trimmed.eq_ignore_ascii_case(allowed))
}

/// Returns `true` when a context's endpoint is either an explicit whitelisted local named pipe, or
/// empty/default on the built-in `default` / `desktop-linux` contexts.
pub fn is_allowed_local_context_endpoint(context_name: &str, endpoint: &str) -> bool {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() || trimmed == "<no value>" {
        return context_name.eq_ignore_ascii_case("default")
            || context_name.eq_ignore_ascii_case("desktop-linux");
    }
    is_whitelisted_local_docker_endpoint(trimmed)
}

/// Validates a Docker context name against flag injection and whitespace/control characters.
pub fn is_valid_docker_context_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_DOCKER_CONTEXT_NAME_LEN
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Redacts embedded `user:pass@` or `user@` credentials inside a Docker endpoint URL for display.
pub fn redact_endpoint_credentials(endpoint: &str) -> String {
    let Some(scheme_idx) = endpoint.find("://") else {
        return endpoint.to_string();
    };
    let authority_start = scheme_idx + 3;
    let rest = &endpoint[authority_start..];
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let Some(at_idx) = authority.rfind('@') else {
        return endpoint.to_string();
    };
    format!(
        "{}***@{}",
        &endpoint[..authority_start],
        &rest[at_idx + 1..]
    )
}

/// Decodes raw bytes emitted by `wsl.exe` (supporting UTF-16LE with/without BOM, UTF-8 with/without
/// BOM, stripping stray NUL characters, and normalizing `\r\n` / `\r` to `\n`).
pub fn decode_wsl_output(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let decoded = if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        decode_utf16le(rest)
    } else if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        String::from_utf8_lossy(rest).into_owned()
    } else if looks_like_utf16le(bytes) {
        decode_utf16le(bytes)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    };

    decoded
        .trim_start_matches('\u{FEFF}')
        .replace('\0', "")
        .replace("\r\n", "\n")
        .replace('\r', "\n")
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn looks_like_utf16le(bytes: &[u8]) -> bool {
    if bytes.len() < 2 || !bytes.len().is_multiple_of(2) {
        return false;
    }
    let mut odd_nuls = 0usize;
    let mut even_nuls = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == 0 {
            if idx % 2 == 1 {
                odd_nuls += 1;
            } else {
                even_nuls += 1;
            }
        }
    }
    odd_nuls > 0 && odd_nuls > even_nuls
}

/// Parses decoded `wsl --list --verbose` output into structured entries.
pub fn parse_wsl_list_verbose(text: &str) -> Vec<WslListEntry> {
    let mut entries = Vec::new();
    for raw_line in text.lines() {
        let trimmed_end = raw_line.trim_end();
        let trimmed = trimmed_end.trim_start();
        if trimmed.is_empty() {
            continue;
        }
        let (is_default, rest) = if let Some(after_star) = trimmed.strip_prefix('*') {
            (true, after_star.trim_start())
        } else {
            (false, trimmed)
        };
        let Some((before_version, version_tok)) = split_last_whitespace_token(rest) else {
            continue;
        };
        let Ok(version) = version_tok.parse::<u8>() else {
            continue;
        };
        let Some((name_raw, state_tok)) = split_last_whitespace_token(before_version) else {
            continue;
        };
        let name = name_raw.trim();
        if name.is_empty() || state_tok.is_empty() {
            continue;
        }
        entries.push(WslListEntry {
            name: name.to_string(),
            state: classify_wsl_state(state_tok),
            state_raw: state_tok.to_string(),
            version,
            is_default,
        });
    }
    entries
}

fn split_last_whitespace_token(input: &str) -> Option<(&str, &str)> {
    let trimmed = input.trim_end();
    if trimmed.is_empty() {
        return None;
    }
    let split_idx = trimmed.rfind(char::is_whitespace)?;
    let (head, tail) = trimmed.split_at(split_idx);
    Some((head.trim_end(), tail.trim_start()))
}

fn classify_wsl_state(raw: &str) -> WslDistroState {
    match raw.trim().to_ascii_lowercase().as_str() {
        "running" | "正在运行" => WslDistroState::Running,
        "stopped" | "已停止" => WslDistroState::Stopped,
        "installing" | "正在安装" => WslDistroState::Installing,
        "converting" | "正在转换" => WslDistroState::Converting,
        "uninstalling" | "正在卸载" => WslDistroState::Uninstalling,
        _ => WslDistroState::Other,
    }
}

/// Parses `docker system df --format json` (NDJSON or JSON array) into structured items.
///
/// `Local Volumes` is always marked `read_only: true`.
pub fn parse_docker_system_df_json(raw: &str) -> Result<Vec<DockerDfItem>, String> {
    let values = parse_ndjson_or_array(raw)?;
    let mut items = Vec::with_capacity(values.len());
    for value in values {
        let obj = value
            .as_object()
            .ok_or_else(|| "expected JSON object in docker system df output".to_string())?;
        let type_label = obj
            .get("Type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if type_label.is_empty() {
            continue;
        }
        let category = match type_label.to_ascii_lowercase().as_str() {
            "images" => DockerDfCategory::Images,
            "containers" => DockerDfCategory::Containers,
            "local volumes" => DockerDfCategory::LocalVolumes,
            "build cache" => DockerDfCategory::BuildCache,
            _ => DockerDfCategory::Other,
        };
        let total_count = parse_json_u64(obj.get("TotalCount")).unwrap_or(0);
        let active_count = parse_json_u64(obj.get("Active")).unwrap_or(0);
        let size_raw = obj
            .get("Size")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let reclaimable_raw = obj
            .get("Reclaimable")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let (reclaimable_bytes, reclaimable_percent) = parse_docker_reclaimable(&reclaimable_raw);
        let read_only = !matches!(
            category,
            DockerDfCategory::Images | DockerDfCategory::BuildCache
        );
        items.push(DockerDfItem {
            category,
            type_label,
            total_count,
            active_count,
            size_bytes: parse_docker_human_size(&size_raw),
            size_raw,
            reclaimable_raw,
            reclaimable_bytes,
            reclaimable_percent,
            read_only,
        });
    }
    Ok(items)
}

/// Parses `docker ps --format json` (NDJSON or JSON array) into running container descriptors.
pub fn parse_docker_ps_json(raw: &str) -> Result<Vec<DockerRunningContainer>, String> {
    let values = parse_ndjson_or_array(raw)?;
    let mut containers = Vec::with_capacity(values.len());
    for value in values {
        let obj = value
            .as_object()
            .ok_or_else(|| "expected JSON object in docker ps output".to_string())?;
        let id = obj
            .get("ID")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let name = obj
            .get("Names")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let image = obj
            .get("Image")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let state = obj
            .get("State")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let status = obj
            .get("Status")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if id.is_empty() && name.is_empty() {
            continue;
        }
        containers.push(DockerRunningContainer {
            id,
            name,
            image,
            state,
            status,
        });
    }
    Ok(containers)
}

/// Parses a Docker `go-units` size string (e.g. `"0B"`, `"12.3kB"`, `"1.2GB"`, `"512MiB"`) into bytes.
pub fn parse_docker_human_size(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("n/a") {
        return None;
    }
    let size_part = trimmed.split('(').next()?.trim();
    if size_part.is_empty() {
        return None;
    }
    let num_end = size_part
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(size_part.len());
    let (num_str, unit_raw) = size_part.split_at(num_end);
    if num_str.is_empty() || num_str == "." {
        return None;
    }
    let number: f64 = num_str.parse().ok()?;
    if !number.is_finite() || number < 0.0 {
        return None;
    }
    let unit = unit_raw.trim();
    let multiplier: f64 = match unit.to_ascii_lowercase().as_str() {
        "" | "b" => 1.0,
        "kb" => 1_000.0,
        "mb" => 1_000_000.0,
        "gb" => 1_000_000_000.0,
        "tb" => 1_000_000_000_000.0,
        "pb" => 1_000_000_000_000_000.0,
        "kib" => 1_024.0,
        "mib" => 1_048_576.0,
        "gib" => 1_073_741_824.0,
        "tib" => 1_099_511_627_776.0,
        "pib" => 1_125_899_906_842_624.0,
        _ => return None,
    };
    let product = (number * multiplier).round();
    if !product.is_finite() || product < 0.0 || product > (u64::MAX as f64) {
        return None;
    }
    Some(product as u64)
}

fn parse_docker_reclaimable(raw: &str) -> (Option<u64>, Option<u8>) {
    let bytes = parse_docker_human_size(raw);
    let percent = raw.find('(').and_then(|start| {
        let rest = &raw[start + 1..];
        let end = rest.find(')')?;
        let inner = rest[..end].trim().trim_end_matches('%').trim();
        let pct = inner.parse::<u8>().ok()?;
        (pct <= 100).then_some(pct)
    });
    (bytes, percent)
}

fn parse_ndjson_or_array(raw: &str) -> Result<Vec<Value>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        return serde_json::from_str::<Vec<Value>>(trimmed)
            .map_err(|err| format!("failed to parse JSON array: {err}"));
    }
    let mut out = Vec::new();
    for line in trimmed.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(line)
            .map_err(|err| format!("failed to parse NDJSON line: {err}"))?;
        out.push(val);
    }
    Ok(out)
}

fn parse_json_u64(value: Option<&Value>) -> Option<u64> {
    match value? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

struct DockerInfoFields {
    daemon_id: String,
    daemon_name: String,
    operating_system: String,
}

fn probe_docker_with<R: RawProcessRunner>(
    env: &DockerEnvSnapshot,
    runner: &R,
) -> DockerProbeReport {
    // 1. Check DOCKER_HOST before spawning any Docker CLI process so remote endpoints are never contacted.
    if let Some(host_env) = env.docker_host.as_deref() {
        let trimmed = host_env.trim();
        if !trimmed.is_empty() && !is_whitelisted_local_docker_endpoint(trimmed) {
            let redacted = redact_endpoint_credentials(trimmed);
            let mut report = DockerProbeReport::empty(DockerProbeStatus::BlockedRemote, env);
            report.block_reason_code = Some("docker_host_not_local_whitelist".to_string());
            report.block_reason = Some(format!(
                "已拦截：环境变量 DOCKER_HOST ({redacted}) 不在本地白名单命名管道内，禁止对远端或转发 Docker 守护进程执行探测与清理。"
            ));
            return report;
        }
    }

    // 2. Validate DOCKER_CONTEXT against flag injection.
    if let Some(ctx_env) = env.docker_context.as_deref() {
        let trimmed = ctx_env.trim();
        if !trimmed.is_empty() && !is_valid_docker_context_name(trimmed) {
            let mut report = DockerProbeReport::empty(DockerProbeStatus::BlockedRemote, env);
            report.block_reason_code = Some("invalid_docker_context_name".to_string());
            report.block_reason = Some(format!(
                "已拦截：环境变量 DOCKER_CONTEXT ({trimmed}) 包含非法字符或前导连字符。"
            ));
            return report;
        }
    }

    let explicit_ctx = env
        .docker_context
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // 3. Inspect active Docker context (with DOCKER_HOST cleared so we match E4.3b execution).
    let (context_name, context_endpoint) = match inspect_docker_context(explicit_ctx, runner) {
        Ok(pair) => pair,
        Err(err) => {
            let status = if is_executable_not_found(&err) {
                DockerProbeStatus::NotInstalled
            } else {
                DockerProbeStatus::Error
            };
            let mut report = DockerProbeReport::empty(status, env);
            if status == DockerProbeStatus::Error {
                report
                    .warnings
                    .push(format!("Docker context 探测失败：{err}"));
            }
            return report;
        }
    };

    if !is_valid_docker_context_name(&context_name) {
        let mut report = DockerProbeReport::empty(DockerProbeStatus::BlockedRemote, env);
        report.context_name = Some(context_name.clone());
        report.block_reason_code = Some("invalid_docker_context_name".to_string());
        report.block_reason = Some(format!(
            "已拦截：Docker 返回了非法 context 名称 ({context_name})。"
        ));
        return report;
    }

    let redacted_endpoint = redact_endpoint_credentials(&context_endpoint);
    if !is_allowed_local_context_endpoint(&context_name, &context_endpoint) {
        let mut report = DockerProbeReport::empty(DockerProbeStatus::BlockedRemote, env);
        report.context_name = Some(context_name.clone());
        report.context_endpoint = Some(redacted_endpoint.clone());
        report.block_reason_code = Some("docker_context_endpoint_not_local".to_string());
        report.block_reason = Some(format!(
            "已拦截：Docker context '{context_name}' 指向非本地白名单端点 '{redacted_endpoint}'，禁止探测与清理。"
        ));
        return report;
    }

    // 4. Freeze daemon identity via `docker --context <name> info`.
    let info = match inspect_docker_info(&context_name, runner) {
        Ok(info) => info,
        Err(err) => {
            let mut report = DockerProbeReport::empty(DockerProbeStatus::DaemonUnavailable, env);
            report.context_name = Some(context_name);
            report.context_endpoint = Some(redacted_endpoint);
            report
                .warnings
                .push(format!("本地 Docker 守护进程未就绪或未运行：{err}"));
            return report;
        }
    };

    if info.daemon_id.is_empty() {
        let mut report = DockerProbeReport::empty(DockerProbeStatus::Error, env);
        report.context_name = Some(context_name);
        report.context_endpoint = Some(redacted_endpoint);
        report.daemon_name = (!info.daemon_name.is_empty()).then_some(info.daemon_name);
        report.operating_system =
            (!info.operating_system.is_empty()).then_some(info.operating_system);
        report.block_reason_code = Some("docker_daemon_id_missing".to_string());
        report.block_reason = Some(
            "无法从 `docker info` 读取 daemon_id，为防止执行期目标漂移，已禁用清理。".to_string(),
        );
        return report;
    }

    let mut report = DockerProbeReport::empty(DockerProbeStatus::Ready, env);
    report.can_prune = true;
    report.context_name = Some(context_name.clone());
    report.context_endpoint = Some(redacted_endpoint);
    report.daemon_id = Some(info.daemon_id);
    report.daemon_name = (!info.daemon_name.is_empty()).then_some(info.daemon_name);
    report.operating_system = (!info.operating_system.is_empty()).then_some(info.operating_system);

    if env
        .docker_host
        .as_deref()
        .is_some_and(|h| !h.trim().is_empty())
    {
        report.warnings.push(
            "检测到环境变量 DOCKER_HOST 已设置（指向本地白名单管道）；为确保探测与清理目标一致，命令已清除 DOCKER_HOST 并显式绑定 --context。"
                .to_string(),
        );
    }

    // 5. Parse `docker system df --format json`.
    let df_inv = ProcessInvocation {
        program: "docker".to_string(),
        args: vec![
            "--context".to_string(),
            context_name.clone(),
            "system".to_string(),
            "df".to_string(),
            "--format".to_string(),
            "json".to_string(),
        ],
        step_label: "Inspect Docker disk usage".to_string(),
        allow_nonzero_exit: false,
    };
    match runner.run_raw(PROBE_TEMPLATE_ID, &df_inv, &["DOCKER_HOST"]) {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            match parse_docker_system_df_json(&stdout) {
                Ok(items) => {
                    for item in &items {
                        match item.category {
                            DockerDfCategory::BuildCache => {
                                report.build_cache_size_bytes = item.size_bytes;
                                report.build_cache_reclaimable_bytes = item.reclaimable_bytes;
                            }
                            DockerDfCategory::Images => {
                                report.images_size_bytes = item.size_bytes;
                                report.images_reclaimable_bytes = item.reclaimable_bytes;
                            }
                            DockerDfCategory::LocalVolumes => {
                                report.local_volumes_size_bytes = item.size_bytes;
                                report.local_volumes_reclaimable_bytes = item.reclaimable_bytes;
                            }
                            DockerDfCategory::Containers | DockerDfCategory::Other => {}
                        }
                    }
                    report.df_items = items;
                }
                Err(err) => {
                    report
                        .warnings
                        .push(format!("解析 `docker system df` 输出失败：{err}"));
                }
            }
        }
        Err(err) => {
            report
                .warnings
                .push(format!("读取 `docker system df` 失败：{err}"));
        }
    }

    // 6. Parse `docker ps --format json` (running containers for `interrupted_entities`).
    let ps_inv = ProcessInvocation {
        program: "docker".to_string(),
        args: vec![
            "--context".to_string(),
            context_name,
            "ps".to_string(),
            "--format".to_string(),
            "json".to_string(),
        ],
        step_label: "List running Docker containers".to_string(),
        allow_nonzero_exit: false,
    };
    match runner.run_raw(PROBE_TEMPLATE_ID, &ps_inv, &["DOCKER_HOST"]) {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            match parse_docker_ps_json(&stdout) {
                Ok(containers) => {
                    report.running_containers = containers;
                    report.running_containers_verified = true;
                }
                Err(err) => {
                    report
                        .warnings
                        .push(format!("解析 `docker ps` 输出失败：{err}"));
                }
            }
        }
        Err(err) => {
            report
                .warnings
                .push(format!("读取 `docker ps` 失败：{err}"));
        }
    }

    report
}

fn inspect_docker_context<R: RawProcessRunner>(
    explicit_context: Option<&str>,
    runner: &R,
) -> Result<(String, String), ActionError> {
    let mut args = Vec::new();
    if let Some(ctx) = explicit_context {
        args.push("--context".to_string());
        args.push(ctx.to_string());
    }
    args.push("context".to_string());
    args.push("inspect".to_string());
    args.push("--format".to_string());
    args.push(DOCKER_CONTEXT_FORMAT.to_string());

    let inv = ProcessInvocation {
        program: "docker".to_string(),
        args,
        step_label: "Inspect active Docker context".to_string(),
        allow_nonzero_exit: false,
    };
    let env_remove: &[&str] = if explicit_context.is_some() {
        &["DOCKER_HOST", "DOCKER_CONTEXT"]
    } else {
        &["DOCKER_HOST"]
    };
    let out = runner.run_raw(PROBE_TEMPLATE_ID, &inv, env_remove)?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout
        .lines()
        .map(|l| l.trim_end_matches(&['\r', '\n'][..]))
        .find(|l| !l.trim().is_empty())
        .ok_or_else(|| ActionError::CommandExecutionFailed {
            template_id: PROBE_TEMPLATE_ID,
            program: "docker".to_string(),
            exit_code: Some(out.exit_code),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            message: "docker context inspect returned empty output".to_string(),
        })?;

    let (name_raw, endpoint_raw) = line.split_once('\t').unwrap_or((line, ""));
    let name = name_raw.trim().to_string();
    let endpoint = endpoint_raw.trim().to_string();
    if name.is_empty() {
        return Err(ActionError::CommandExecutionFailed {
            template_id: PROBE_TEMPLATE_ID,
            program: "docker".to_string(),
            exit_code: Some(out.exit_code),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            message: "docker context inspect returned empty context name".to_string(),
        });
    }
    Ok((name, endpoint))
}

fn inspect_docker_info<R: RawProcessRunner>(
    context_name: &str,
    runner: &R,
) -> Result<DockerInfoFields, ActionError> {
    let inv = ProcessInvocation {
        program: "docker".to_string(),
        args: vec![
            "--context".to_string(),
            context_name.to_string(),
            "info".to_string(),
            "--format".to_string(),
            DOCKER_INFO_FORMAT.to_string(),
        ],
        step_label: "Inspect local Docker daemon identity".to_string(),
        allow_nonzero_exit: false,
    };
    let out = runner.run_raw(PROBE_TEMPLATE_ID, &inv, &["DOCKER_HOST", "DOCKER_CONTEXT"])?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout
        .lines()
        .map(|l| l.trim_end_matches(&['\r', '\n'][..]))
        .find(|l| !l.trim().is_empty())
        .unwrap_or("");
    let mut parts = line.splitn(3, '\t');
    let daemon_id = parts.next().unwrap_or("").trim().to_string();
    let daemon_name = parts.next().unwrap_or("").trim().to_string();
    let operating_system = parts.next().unwrap_or("").trim().to_string();
    Ok(DockerInfoFields {
        daemon_id,
        daemon_name,
        operating_system,
    })
}

fn probe_wsl_with<R, W, V>(
    local_app_data: Option<&Path>,
    wsl_exe: &str,
    runner: &R,
    registry: &W,
    vhdx_stats: &V,
) -> (WslProbeReport, Vec<VhdxDiskProbeInfo>)
where
    R: RawProcessRunner,
    W: WslRegistryReader,
    V: VhdxStatReader,
{
    let mut warnings = Vec::new();
    let lxss_records = match registry.list_distros() {
        Ok(records) => records,
        Err(err) => {
            warnings.push(format!("读取 HKCU Lxss 注册表失败：{err}"));
            Vec::new()
        }
    };
    let mut lxss_by_name: BTreeMap<String, &LxssDistroRecord> = BTreeMap::new();
    for rec in &lxss_records {
        let key = rec.distribution_name.trim().to_ascii_lowercase();
        if !key.is_empty() {
            lxss_by_name.entry(key).or_insert(rec);
        }
    }

    let inv = ProcessInvocation {
        program: wsl_exe.to_string(),
        args: vec!["--list".to_string(), "--verbose".to_string()],
        step_label: "List WSL distributions".to_string(),
        allow_nonzero_exit: true,
    };

    let (status, raw_entries, list_succeeded) = match runner.run_raw(PROBE_TEMPLATE_ID, &inv, &[]) {
        Ok(out) => {
            let stdout_text = decode_wsl_output(&out.stdout);
            let stderr_text = decode_wsl_output(&out.stderr);
            let entries = parse_wsl_list_verbose(&stdout_text);
            if out.exit_code == 0 {
                let st = if entries.is_empty() {
                    WslProbeStatus::NoDistributions
                } else {
                    WslProbeStatus::Ready
                };
                (st, entries, true)
            } else if is_wsl_no_distributions_message(&stdout_text, &stderr_text) {
                (WslProbeStatus::NoDistributions, Vec::new(), true)
            } else {
                let snippet = if !stderr_text.trim().is_empty() {
                    stderr_text.trim().to_string()
                } else {
                    stdout_text.trim().to_string()
                };
                warnings.push(format!(
                    "`wsl --list --verbose` 返回非零退出码 ({})：{}",
                    out.exit_code,
                    truncate_snippet(&snippet, 240)
                ));
                (WslProbeStatus::Unavailable, entries, false)
            }
        }
        Err(err) => {
            if is_executable_not_found(&err) {
                (WslProbeStatus::NotInstalled, Vec::new(), false)
            } else {
                warnings.push(format!("探测 WSL 失败：{err}"));
                (WslProbeStatus::Unavailable, Vec::new(), false)
            }
        }
    };

    let mut distros = Vec::new();
    let mut vhdx_collector = VhdxDiskCollector::default();

    if list_succeeded || !raw_entries.is_empty() {
        for entry in raw_entries {
            let lxss = lxss_by_name.get(&entry.name.to_ascii_lowercase()).copied();
            let distro = vhdx_collector.build_distro_info(&entry, lxss, vhdx_stats);
            distros.push(distro);
        }
    } else if !lxss_records.is_empty() {
        // Fallback: expose HKCU Lxss metadata when `wsl.exe` failed/timed out so `.vhdx` paths stay visible.
        for rec in &lxss_records {
            let name = rec.distribution_name.trim();
            if name.is_empty() {
                continue;
            }
            let version = rec.version.and_then(|v| u8::try_from(v).ok()).unwrap_or(2);
            let fallback_entry = WslListEntry {
                name: name.to_string(),
                state: WslDistroState::Other,
                state_raw: "unknown".to_string(),
                version,
                is_default: false,
            };
            let distro = vhdx_collector.build_distro_info(&fallback_entry, Some(rec), vhdx_stats);
            distros.push(distro);
        }
    }

    // Probe Docker Desktop standalone `.vhdx` locations (deduplicated against Lxss entries).
    if let Some(local_app_data) = local_app_data {
        let candidates = [
            (
                local_app_data
                    .join("Docker")
                    .join("wsl")
                    .join("disk")
                    .join("docker_data.vhdx"),
                "Docker Desktop (docker_data.vhdx)",
            ),
            (
                local_app_data
                    .join("Docker")
                    .join("wsl")
                    .join("data")
                    .join("ext4.vhdx"),
                "Docker Desktop Data (ext4.vhdx)",
            ),
        ];
        for (candidate_path, label) in candidates {
            vhdx_collector.record_docker_desktop_disk(&candidate_path, label, vhdx_stats);
        }
    }

    let running_distros = distros
        .iter()
        .filter(|d| d.state == WslDistroState::Running)
        .map(|d| d.name.clone())
        .collect();

    let report = WslProbeReport {
        status,
        distros,
        running_distros,
        warnings,
    };
    (report, vhdx_collector.disks)
}

#[derive(Default)]
struct VhdxDiskCollector {
    disks: Vec<VhdxDiskProbeInfo>,
    seen_paths: BTreeSet<String>,
}

impl VhdxDiskCollector {
    fn build_distro_info<V: VhdxStatReader>(
        &mut self,
        entry: &WslListEntry,
        lxss: Option<&LxssDistroRecord>,
        vhdx_stats: &V,
    ) -> WslDistroProbeInfo {
        let is_docker_desktop = is_docker_desktop_distro_name(&entry.name);
        let registry_guid = lxss.map(|r| r.guid.clone());
        let base_path = lxss
            .and_then(|r| r.base_path.as_deref())
            .map(strip_extended_win32_prefix)
            .filter(|s| !s.is_empty());

        let mut vhdx_path = None;
        let mut vhdx_physical_bytes = None;
        let mut vhdx_logical_bytes = None;

        if let Some(base) = base_path.as_deref() {
            let vhd_file = lxss
                .and_then(|r| r.vhd_file_name.as_deref())
                .and_then(sanitize_simple_vhd_filename)
                .unwrap_or("ext4.vhdx");
            let candidate = PathBuf::from(base).join(vhd_file);
            if let Some(stats) = vhdx_stats.stat_vhdx(&candidate) {
                let display = normalize_display_path(&candidate);
                let key = display.to_ascii_lowercase();
                if self.seen_paths.insert(key) {
                    self.disks.push(VhdxDiskProbeInfo {
                        volume: extract_drive_volume(&display),
                        path: display.clone(),
                        label: format!("WSL2: {} ({vhd_file})", entry.name),
                        owner_kind: "wsl_distro".to_string(),
                        distro_name: Some(entry.name.clone()),
                        is_docker_desktop,
                        physical_bytes: stats.physical_bytes,
                        logical_bytes: stats.logical_bytes,
                    });
                }
                vhdx_path = Some(display);
                vhdx_physical_bytes = Some(stats.physical_bytes);
                vhdx_logical_bytes = Some(stats.logical_bytes);
            }
        }

        WslDistroProbeInfo {
            name: entry.name.clone(),
            state: entry.state,
            state_raw: entry.state_raw.clone(),
            version: entry.version,
            is_default: entry.is_default,
            is_docker_desktop,
            registry_guid,
            base_path,
            vhdx_path,
            vhdx_physical_bytes,
            vhdx_logical_bytes,
        }
    }

    fn record_docker_desktop_disk<V: VhdxStatReader>(
        &mut self,
        candidate_path: &Path,
        label: &str,
        vhdx_stats: &V,
    ) {
        let display = normalize_display_path(candidate_path);
        let key = display.to_ascii_lowercase();
        if self.seen_paths.contains(&key) {
            return;
        }
        if let Some(stats) = vhdx_stats.stat_vhdx(candidate_path) {
            self.seen_paths.insert(key);
            self.disks.push(VhdxDiskProbeInfo {
                volume: extract_drive_volume(&display),
                path: display,
                label: label.to_string(),
                owner_kind: "docker_desktop".to_string(),
                distro_name: None,
                is_docker_desktop: true,
                physical_bytes: stats.physical_bytes,
                logical_bytes: stats.logical_bytes,
            });
        }
    }
}

fn is_docker_desktop_distro_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("docker-desktop") || name.eq_ignore_ascii_case("docker-desktop-data")
}

fn sanitize_simple_vhd_filename(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\\')
        || trimmed.contains('/')
        || trimmed.contains(':')
        || trimmed.contains("..")
    {
        return None;
    }
    Some(trimmed)
}

fn strip_extended_win32_prefix(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(unc) = trimmed
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| trimmed.strip_prefix(r"\\?\unc\"))
    {
        return format!(r"\\{unc}");
    }
    if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        return rest.to_string();
    }
    trimmed.to_string()
}

fn extract_drive_volume(path: &str) -> Option<String> {
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

fn is_wsl_no_distributions_message(stdout: &str, stderr: &str) -> bool {
    let clean_out = stdout.replace('\0', "");
    let clean_err = stderr.replace('\0', "");
    let combined = format!("{clean_out}\n{clean_err}").to_ascii_lowercase();
    combined.contains("has no installed distributions")
        || combined.contains("wsl_e_default_distro_not_found")
        || clean_out.contains("没有已安装的分发")
        || clean_err.contains("没有已安装的分发")
}

/// Returns `true` strictly when `wsl.exe` output explicitly states that no WSL distributions are
/// installed or currently running (tolerating stray NUL bytes from lossy UTF-16LE decoding).
pub fn is_wsl_no_running_or_installed_message(stdout: &str, stderr: &str) -> bool {
    if is_wsl_no_distributions_message(stdout, stderr) {
        return true;
    }
    let clean_out = stdout.replace('\0', "");
    let clean_err = stderr.replace('\0', "");
    let combined = format!("{clean_out}\n{clean_err}").to_ascii_lowercase();
    combined.contains("no running distributions")
        || combined.contains("there is no running distribution")
        || combined.contains("is not running")
        || clean_out.contains("没有正在运行的分发")
        || clean_err.contains("没有正在运行的分发")
}

fn is_executable_not_found(err: &ActionError) -> bool {
    match err {
        ActionError::CommandExecutionFailed {
            exit_code: None,
            message,
            ..
        } => {
            let lower = message.to_ascii_lowercase();
            lower.contains("not found in absolute path")
                || lower.contains("os error 2")
                || lower.contains("cannot find the file")
                || lower.contains("no such file or directory")
        }
        _ => false,
    }
}

fn resolve_system_wsl_exe() -> String {
    if let Ok(sys_root) = std::env::var("SYSTEMROOT") {
        let trimmed = sys_root.trim();
        if !trimmed.is_empty() {
            let candidate = PathBuf::from(trimmed).join("System32").join("wsl.exe");
            if candidate.is_file() {
                return candidate.to_string_lossy().into_owned();
            }
        }
    }
    "wsl.exe".to_string()
}

fn read_nonempty_env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn truncate_snippet(text: &str, max_chars: usize) -> String {
    let mut out: String = text.chars().take(max_chars).collect();
    if text.chars().count() > max_chars {
        out.push('…');
    }
    out
}

fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(windows)]
mod win_reg {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_HANDLE, ERROR_MORE_DATA,
        ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
    };
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
    };

    use super::LxssDistroRecord;

    const LXSS_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Lxss";

    struct OwnedHkey(HKEY);

    impl Drop for OwnedHkey {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: `self.0` was opened via `RegOpenKeyExW` and is owned exclusively here.
                let _ = unsafe { RegCloseKey(self.0) };
            }
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn open_key_read(root: HKEY, subkey: &str) -> Result<OwnedHkey, u32> {
        let wide = to_wide_null(subkey);
        let mut handle = HKEY::default();
        // SAFETY: `wide` is NUL-terminated UTF-16 and `handle` is valid output storage.
        let status =
            unsafe { RegOpenKeyExW(root, PCWSTR(wide.as_ptr()), Some(0), KEY_READ, &mut handle) };
        if status == ERROR_SUCCESS {
            Ok(OwnedHkey(handle))
        } else {
            Err(status.0)
        }
    }

    fn enum_subkeys(parent: HKEY) -> Vec<String> {
        let mut names = Vec::new();
        let mut buf = vec![0u16; 256];
        let mut index = 0u32;
        let mut consecutive_errors = 0u32;

        loop {
            let mut len = buf.len() as u32;
            // SAFETY: `buf` is valid writable UTF-16 storage of length `len`.
            let status = unsafe {
                RegEnumKeyExW(
                    parent,
                    index,
                    Some(PWSTR(buf.as_mut_ptr())),
                    &mut len,
                    None,
                    None,
                    None,
                    None,
                )
            };
            if status == ERROR_SUCCESS {
                let actual = (len as usize).min(buf.len());
                names.push(String::from_utf16_lossy(&buf[..actual]));
                index = index.saturating_add(1);
                consecutive_errors = 0;
            } else if status == ERROR_NO_MORE_ITEMS
                || status == ERROR_ACCESS_DENIED
                || status == ERROR_INVALID_HANDLE
            {
                break;
            } else if status == ERROR_MORE_DATA && buf.len() < 16_384 {
                buf.resize(buf.len() * 2, 0);
            } else {
                index = index.saturating_add(1);
                consecutive_errors += 1;
                if consecutive_errors >= 16 || index > 4_096 {
                    break;
                }
            }
        }
        names
    }

    fn query_string_value(key: HKEY, value_name: &str) -> Option<String> {
        let wide_name = to_wide_null(value_name);
        let mut reg_type = REG_VALUE_TYPE(0);
        let mut byte_len = 0u32;
        // SAFETY: Querying required byte length with null data buffer is documented Win32 usage.
        let status = unsafe {
            RegQueryValueExW(
                key,
                PCWSTR(wide_name.as_ptr()),
                None,
                Some(&mut reg_type),
                None,
                Some(&mut byte_len),
            )
        };
        if status != ERROR_SUCCESS || byte_len == 0 || byte_len > 65_536 {
            return None;
        }
        if reg_type != REG_SZ && reg_type != REG_EXPAND_SZ {
            return None;
        }
        let mut bytes = vec![0u8; byte_len as usize];
        // SAFETY: `bytes` has length `byte_len`.
        let status = unsafe {
            RegQueryValueExW(
                key,
                PCWSTR(wide_name.as_ptr()),
                None,
                Some(&mut reg_type),
                Some(bytes.as_mut_ptr()),
                Some(&mut byte_len),
            )
        };
        if status != ERROR_SUCCESS && status != ERROR_MORE_DATA {
            return None;
        }
        let used = (byte_len as usize).min(bytes.len());
        let units: Vec<u16> = bytes[..used]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
            .collect();
        let trimmed_len = units.iter().position(|&u| u == 0).unwrap_or(units.len());
        let value = String::from_utf16_lossy(&units[..trimmed_len]);
        let trimmed = value.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    }

    fn query_dword_value(key: HKEY, value_name: &str) -> Option<u32> {
        let wide_name = to_wide_null(value_name);
        let mut reg_type = REG_VALUE_TYPE(0);
        let mut data = [0u8; 4];
        let mut byte_len = data.len() as u32;
        // SAFETY: `data` is 4 bytes matching `REG_DWORD`.
        let status = unsafe {
            RegQueryValueExW(
                key,
                PCWSTR(wide_name.as_ptr()),
                None,
                Some(&mut reg_type),
                Some(data.as_mut_ptr()),
                Some(&mut byte_len),
            )
        };
        if status == ERROR_SUCCESS && reg_type == REG_DWORD && byte_len == 4 {
            Some(u32::from_le_bytes(data))
        } else {
            None
        }
    }

    pub(super) fn read_hkcu_lxss_distros() -> Result<Vec<LxssDistroRecord>, String> {
        let parent = match open_key_read(HKEY_CURRENT_USER, LXSS_SUBKEY) {
            Ok(key) => key,
            Err(code) if code == ERROR_FILE_NOT_FOUND.0 => return Ok(Vec::new()),
            Err(code) => {
                return Err(format!(
                    "RegOpenKeyExW(HKCU\\{LXSS_SUBKEY}) failed with Win32 error {code}"
                ));
            }
        };

        let mut records = Vec::new();
        for guid in enum_subkeys(parent.0) {
            let Ok(child) = open_key_read(parent.0, &guid) else {
                continue;
            };
            let Some(distribution_name) = query_string_value(child.0, "DistributionName") else {
                continue;
            };
            let base_path = query_string_value(child.0, "BasePath");
            let version = query_dword_value(child.0, "Version");
            let vhd_file_name = query_string_value(child.0, "VhdFileName");
            records.push(LxssDistroRecord {
                guid,
                distribution_name,
                base_path,
                version,
                vhd_file_name,
            });
        }
        Ok(records)
    }
}
