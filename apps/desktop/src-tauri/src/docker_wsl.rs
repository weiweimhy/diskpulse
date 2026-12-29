//! Normal-privilege desktop bridge for `probe_docker_wsl` (`E4.3a`) and the `DockerWslSlim`
//! `ActionPlan` recipe (`E4.3b`, Spec 08 §5.2, §5.4, §5.5 & §7.1).
//!
//! Always executes Docker and WSL commands directly inside the interactive user's UI process
//! (`asInvoker`), passing the real user's `local_app_data` from [`core_protocol::UserContext`] and
//! routing **only** `CompactVhdx { shutdown_wsl_first: false }` to `PrivilegedBackend` (Helper or
//! `DiskPulseSvc.exe`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use core_actions::{
    build_docker_prune_invocation, decode_wsl_output, is_wsl_no_running_or_installed_message,
    parse_docker_prune_reclaimed_bytes, parse_wsl_list_verbose, probe_docker_wsl,
    validate_docker_builder_prune_params, validate_wsl_distro_name, verify_docker_daemon_identity,
    ActionError, CommandExecutionReport, CommandTemplate, DockerProbeStatus, DockerWslProbeReport,
    ProcessInvocation, RawProcessOutput, VhdxLockVerifier, WindowsProcessRunner,
    WindowsVhdxLockVerifier, WslDistroState, DOCKER_WSL_PROBE_TIMEOUT,
};
#[cfg(test)]
use core_actions::{
    probe_docker_wsl_with, DockerEnvSnapshot, RawProcessRunner, VhdxStatReader, WslRegistryReader,
};
use core_protocol::{normalize_volume, CancelToken, IpcErrorCode, UserContext};
use serde::Serialize;

use crate::actions::{
    compute_action_plan_fingerprint, current_epoch_ms_desktop, format_elevated_command_error,
    generate_plan_uuid_v4, is_wsl_timeout_message, resolve_user_wsl_executable, ActionPlan,
    CachedActionPlan, PlanConfirmation, PlanLifecycleState, PlanReversibility, PlanStep,
    PlanStepKind, PlannedStepPayload, PreviewSoftwarePlanRequest, StepReceipt, StepStatus,
    DEFAULT_ACTION_PLAN_TTL_MS, INTERACTIVE_WSL_SHUTDOWN_TIMEOUT, PLAN_SETTLE_STEP_ID,
};
use crate::dto::{CommandError, EstimateConfidence, EstimatedReclaimRange, RecipeKind};
use crate::state::DesktopState;

pub const STEP_DOCKER_BUILDER_PRUNE: &str = "docker-builder-prune";
pub const STEP_DOCKER_IMAGE_PRUNE_DANGLING: &str = "docker-image-prune-dangling";
pub const STEP_STOP_WSL: &str = "stop-wsl";
pub const STEP_HEALTH_CHECK: &str = "health-check";
pub const CONFIRM_WSL_SHUTDOWN_KEY: &str = "confirm_wsl_shutdown";

const DOCKER_PRUNE_TIMEOUT: Duration = Duration::from_secs(180);

/// Backend-authoritative payload for `docker builder prune` inside `DockerWslSlim`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct DockerBuilderPruneStepPayload {
    pub context_name: String,
    pub daemon_id: String,
    pub until_hours: Option<u32>,
    pub keep_storage_mb: Option<u64>,
    pub all: bool,
}

/// Backend-authoritative payload for `docker image prune --force` inside `DockerWslSlim`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct DockerImagePruneStepPayload {
    pub context_name: String,
    pub daemon_id: String,
}

/// WSL stop strategy for `DockerWslSlim` Step 3 (Spec 08 §5.4 & §5.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub(crate) enum WslStopMode {
    /// Terminate specific non-Docker WSL distributions via `wsl.exe --terminate <distro>`.
    TerminateDistros { distros: Vec<String> },
    /// Shut down the entire WSL2 VM via `wsl.exe --shutdown` (requires `confirm_wsl_shutdown`).
    ShutdownAll,
}

/// Backend-authoritative payload for stopping WSL and verifying `.vhdx` locks in user session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct StopWslStepPayload {
    pub stop_mode: WslStopMode,
    pub vhdx_paths: Vec<String>,
}

/// Backend-authoritative payload for privileged `.vhdx` compaction (`shutdown_wsl_first: false`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct CompactVhdxStepPayload {
    pub vhdx_path: String,
    pub label: String,
    pub allow_diskpart_fallback: bool,
}

/// Backend-authoritative payload for optional non-critical post-slim health observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct DockerWslHealthCheckPayload {
    pub had_running_distros: Vec<String>,
    pub had_running_containers: Vec<String>,
    pub context_name: Option<String>,
}

/// Injectable runtime boundary for executing `DockerWslSlim` user-space steps and lock checks.
///
/// Note that privileged `.vhdx` compaction always routes directly through
/// `DesktopState::backend().execute_command_template_with_progress(...)` so regression tests can
/// assert exact `PrivilegedBackend` invocation counts (`0` on WSL stop failure).
pub(crate) trait DockerWslStepRuntime {
    fn verify_docker_daemon(&self, context_name: &str, daemon_id: &str) -> Result<(), ActionError>;
    fn run_raw_command(
        &self,
        template_id: &'static str,
        invocation: &ProcessInvocation,
        timeout: Duration,
        env_remove: &[&str],
    ) -> Result<RawProcessOutput, ActionError>;
    fn resolve_wsl_exe(&self, user_ctx: &UserContext) -> Option<PathBuf>;
    fn verify_vhdx_unlocked(
        &self,
        vhdx_path: &Path,
        cancel: Option<&CancelToken>,
    ) -> Result<(), ActionError>;
}

/// Production Windows runtime for `DockerWslSlim` steps.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct WindowsDockerWslStepRuntime;

impl DockerWslStepRuntime for WindowsDockerWslStepRuntime {
    fn verify_docker_daemon(&self, context_name: &str, daemon_id: &str) -> Result<(), ActionError> {
        verify_docker_daemon_identity(context_name, daemon_id)
    }

    fn run_raw_command(
        &self,
        template_id: &'static str,
        invocation: &ProcessInvocation,
        timeout: Duration,
        env_remove: &[&str],
    ) -> Result<RawProcessOutput, ActionError> {
        WindowsProcessRunner.run_raw_with_timeout_and_env(
            template_id,
            invocation,
            timeout,
            env_remove,
        )
    }

    fn resolve_wsl_exe(&self, user_ctx: &UserContext) -> Option<PathBuf> {
        resolve_user_wsl_executable(user_ctx)
    }

    fn verify_vhdx_unlocked(
        &self,
        vhdx_path: &Path,
        cancel: Option<&CancelToken>,
    ) -> Result<(), ActionError> {
        WindowsVhdxLockVerifier::default().verify_unlocked(vhdx_path, cancel)
    }
}

/// Execution outcome of a single `DockerWslSlim` step returned to `actions.rs` plan loop.
pub(crate) struct DockerWslStepOutcome {
    pub receipt: StepReceipt,
    pub mutated_path: Option<String>,
    pub immediate_reclaim_bytes: u64,
    pub internal_reclaimed_bytes: Option<u64>,
    pub delta_unmeasured: bool,
    pub was_cancelled: bool,
}

impl DockerWslStepOutcome {
    fn simple(receipt: StepReceipt) -> Self {
        let was_cancelled = receipt.status == StepStatus::Cancelled;
        Self {
            receipt,
            mutated_path: None,
            immediate_reclaim_bytes: 0,
            internal_reclaimed_bytes: None,
            delta_unmeasured: false,
            was_cancelled,
        }
    }
}

fn parse_opt_bool(
    options: &BTreeMap<String, serde_json::Value>,
    key: &str,
    default: bool,
) -> Result<bool, CommandError> {
    match options.get(key) {
        None | Some(serde_json::Value::Null) => Ok(default),
        Some(serde_json::Value::Bool(b)) => Ok(*b),
        Some(_) => Err(CommandError::new(
            "invalid_request",
            format!("参数 '{key}' 必须为布尔值"),
        )),
    }
}

fn parse_opt_u64(
    options: &BTreeMap<String, serde_json::Value>,
    key: &str,
) -> Result<Option<u64>, CommandError> {
    match options.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Number(n)) => n.as_u64().map(Some).ok_or_else(|| {
            CommandError::new("invalid_request", format!("参数 '{key}' 必须为非负整数"))
        }),
        Some(_) => Err(CommandError::new(
            "invalid_request",
            format!("参数 '{key}' 必须为非负整数"),
        )),
    }
}

fn parse_opt_u32(
    options: &BTreeMap<String, serde_json::Value>,
    key: &str,
) -> Result<Option<u32>, CommandError> {
    match parse_opt_u64(options, key)? {
        None => Ok(None),
        Some(v) => u32::try_from(v).map(Some).map_err(|_| {
            CommandError::new("invalid_request", format!("参数 '{key}' 超出允许范围"))
        }),
    }
}

fn parse_opt_string_list(
    options: &BTreeMap<String, serde_json::Value>,
    key: &str,
) -> Result<Option<Vec<String>>, CommandError> {
    match options.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item.as_str().ok_or_else(|| {
                    CommandError::new(
                        "invalid_request",
                        format!("参数 '{key}' 的元素必须为字符串"),
                    )
                })?;
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_string());
                }
            }
            Ok(Some(out))
        }
        Some(_) => Err(CommandError::new(
            "invalid_request",
            format!("参数 '{key}' 必须为字符串数组"),
        )),
    }
}

impl DesktopState {
    /// Probes the local Docker daemon (with strict remote-host blocking and `daemon_id` freeze),
    /// WSL distributions, `HKCU\...\Lxss` metadata, and `.vhdx` sizes in the current user session.
    pub fn probe_docker_wsl(&self) -> Result<DockerWslProbeReport, CommandError> {
        let local_app_data = self.user_context().local_app_data.trim();
        let local_path = (!local_app_data.is_empty()).then(|| Path::new(local_app_data));
        Ok(probe_docker_wsl(local_path))
    }

    /// Dependency-injected variant used by desktop tests to verify user-context propagation and
    /// zero `PrivilegedBackend` usage.
    #[cfg(test)]
    pub(crate) fn probe_docker_wsl_with<R, W, V>(
        &self,
        env: &DockerEnvSnapshot,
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
        let local_app_data = self.user_context().local_app_data.trim();
        let local_path = (!local_app_data.is_empty()).then(|| Path::new(local_app_data));
        probe_docker_wsl_with(env, local_path, wsl_exe, runner, registry, vhdx_stats)
    }

    /// Builds and caches an immutable `DockerWslSlim` [`ActionPlan`] from a live normal-privilege
    /// `probe_docker_wsl` call (Spec 08 §5.2, §5.4 & §5.5).
    pub(crate) fn preview_docker_wsl_slim_plan(
        &self,
        req: &PreviewSoftwarePlanRequest,
    ) -> Result<ActionPlan, CommandError> {
        let report = self.probe_docker_wsl()?;
        self.preview_docker_wsl_slim_plan_from_report(req, &report)
    }

    /// Deterministic builder for `DockerWslSlim` backed by a pre-collected [`DockerWslProbeReport`].
    pub(crate) fn preview_docker_wsl_slim_plan_from_report(
        &self,
        req: &PreviewSoftwarePlanRequest,
        report: &DockerWslProbeReport,
    ) -> Result<ActionPlan, CommandError> {
        let canonical_vol = normalize_volume(&req.volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;

        let until_hours = parse_opt_u32(&req.options, "until_hours")?;
        let keep_storage_mb = parse_opt_u64(&req.options, "keep_storage_mb")?;
        let all = parse_opt_bool(&req.options, "all", false)?;
        let shutdown_wsl_all = parse_opt_bool(&req.options, "shutdown_wsl_all", false)?;
        let allow_diskpart_fallback =
            parse_opt_bool(&req.options, "allow_diskpart_fallback", true)?;
        let requested_vhdx = parse_opt_string_list(&req.options, "vhdx_paths")?;

        validate_docker_builder_prune_params(until_hours, keep_storage_mb)
            .map_err(crate::actions::map_action_err)?;

        // Only permit `.vhdx` paths discovered by the trusted local probe (never arbitrary caller
        // injected paths).
        let selected_vhdx = match requested_vhdx {
            Some(list) => {
                let mut matched = Vec::new();
                for req_path in &list {
                    let found = report
                        .vhdx_disks
                        .iter()
                        .find(|d| d.path.eq_ignore_ascii_case(req_path));
                    let Some(disk) = found else {
                        return Err(CommandError::new(
                            "invalid_request",
                            format!("指定的虚拟盘不在本机探测结果中：{req_path}"),
                        ));
                    };
                    if !matched.iter().any(|m: &&core_actions::VhdxDiskProbeInfo| {
                        m.path.eq_ignore_ascii_case(&disk.path)
                    }) {
                        matched.push(disk);
                    }
                }
                matched
            }
            None => {
                let target_filter = req
                    .target_path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| s.to_ascii_lowercase().ends_with(".vhdx"));
                if let Some(tp) = target_filter {
                    let found = report
                        .vhdx_disks
                        .iter()
                        .find(|d| d.path.eq_ignore_ascii_case(tp))
                        .ok_or_else(|| {
                            CommandError::new(
                                "invalid_request",
                                format!("指定的虚拟盘不在本机探测结果中：{tp}"),
                            )
                        })?;
                    vec![found]
                } else {
                    report.vhdx_disks.iter().collect()
                }
            }
        };

        let docker_identity = if report.docker.can_prune {
            match (
                report
                    .docker
                    .context_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
                report
                    .docker
                    .daemon_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
            ) {
                (Some(ctx), Some(id)) => Some((ctx.to_string(), id.to_string())),
                _ => None,
            }
        } else {
            None
        };

        let mut warnings = report.warnings.clone();
        if report.docker.status == DockerProbeStatus::BlockedRemote {
            let reason = report.docker.block_reason.clone().unwrap_or_else(|| {
                "当前 Docker 指向非本地或未在白名单内的端点，已禁用清理步骤".to_string()
            });
            if !warnings.iter().any(|w| w == &reason) {
                warnings.push(reason);
            }
        }
        if report.docker.local_volumes_size_bytes.unwrap_or(0) > 0
            || report
                .docker
                .df_items
                .iter()
                .any(|i| i.read_only && i.total_count > 0)
        {
            warnings.push(
                "Docker Local Volumes 仅作只读展示，本计划绝不自动清理任何数据卷。".to_string(),
            );
        }

        if docker_identity.is_none() && selected_vhdx.is_empty() {
            if report.docker.status == DockerProbeStatus::BlockedRemote {
                return Err(CommandError::with_detail(
                    "docker_remote_blocked",
                    "当前 Docker 连接指向远端或非白名单端点，且未选中可压缩的本地虚拟盘，已拒绝生成计划",
                    report.docker.block_reason.clone().unwrap_or_default(),
                ));
            }
            return Err(CommandError::new(
                "nothing_to_reclaim",
                "未检测到可清理的本地 Docker 缓存或可压缩的 WSL/Docker 虚拟磁盘",
            ));
        }

        let mut steps: Vec<PlanStep> = Vec::new();
        let mut payloads: BTreeMap<String, PlannedStepPayload> = BTreeMap::new();
        let mut confirmations: Vec<PlanConfirmation> = Vec::new();
        let mut has_docker_step = false;

        // Step 1 (optional, default enabled): Docker BuildKit cache prune.
        if let Some((ref ctx, ref daemon_id)) = docker_identity {
            has_docker_step = true;
            let mut preview = BTreeMap::new();
            preview.insert("context".to_string(), ctx.clone());
            preview.insert("daemon_id".to_string(), daemon_id.clone());
            preview.insert("all".to_string(), all.to_string());
            if let Some(h) = until_hours {
                preview.insert("until_hours".to_string(), h.to_string());
            }
            if let Some(mb) = keep_storage_mb {
                preview.insert("keep_storage_mb".to_string(), mb.to_string());
            }
            steps.push(PlanStep {
                step_id: STEP_DOCKER_BUILDER_PRUNE.to_string(),
                label: "清理 Docker BuildKit 构建缓存（用户态）".to_string(),
                kind: PlanStepKind::CommandTemplate,
                required: false,
                default_enabled: true,
                critical: false,
                depends_on: Vec::new(),
                reversible: false,
                requires_elevation: false,
                confirmation_key: None,
                params_preview: preview,
            });
            payloads.insert(
                STEP_DOCKER_BUILDER_PRUNE.to_string(),
                PlannedStepPayload::DockerBuilderPrune(DockerBuilderPruneStepPayload {
                    context_name: ctx.clone(),
                    daemon_id: daemon_id.clone(),
                    until_hours,
                    keep_storage_mb,
                    all,
                }),
            );

            // Step 2 (optional, default disabled): Dangling Docker images prune.
            let mut img_preview = BTreeMap::new();
            img_preview.insert("context".to_string(), ctx.clone());
            img_preview.insert("daemon_id".to_string(), daemon_id.clone());
            steps.push(PlanStep {
                step_id: STEP_DOCKER_IMAGE_PRUNE_DANGLING.to_string(),
                label: "清理悬空 Docker 镜像（仅未打标签镜像，用户态）".to_string(),
                kind: PlanStepKind::CommandTemplate,
                required: false,
                default_enabled: false,
                critical: false,
                depends_on: Vec::new(),
                reversible: false,
                requires_elevation: false,
                confirmation_key: None,
                params_preview: img_preview,
            });
            payloads.insert(
                STEP_DOCKER_IMAGE_PRUNE_DANGLING.to_string(),
                PlannedStepPayload::DockerImagePruneDangling(DockerImagePruneStepPayload {
                    context_name: ctx.clone(),
                    daemon_id: daemon_id.clone(),
                }),
            );
        }

        // Steps 3 & 4: Stop WSL (required, critical) + Compact selected `.vhdx` (depends_on Step 3).
        if !selected_vhdx.is_empty() {
            let mut validated_distros = Vec::new();
            let mut seen_distros = BTreeSet::new();
            let mut can_terminate_single = !shutdown_wsl_all;
            for disk in &selected_vhdx {
                if disk.is_docker_desktop {
                    can_terminate_single = false;
                    continue;
                }
                match disk.distro_name.as_deref().map(str::trim) {
                    Some(raw) if !raw.is_empty() => match validate_wsl_distro_name(raw) {
                        Ok(clean) => {
                            if seen_distros.insert(clean.to_ascii_lowercase()) {
                                validated_distros.push(clean);
                            }
                        }
                        Err(_) => {
                            can_terminate_single = false;
                        }
                    },
                    _ => {
                        can_terminate_single = false;
                    }
                }
            }

            let (stop_mode, stop_label, stop_confirmation_key) = if can_terminate_single
                && !validated_distros.is_empty()
            {
                let joined = validated_distros.join(", ");
                (
                    WslStopMode::TerminateDistros {
                        distros: validated_distros,
                    },
                    format!("停止目标 WSL 发行版（{joined}）并复验虚拟盘无占用"),
                    None,
                )
            } else {
                confirmations.push(PlanConfirmation {
                        key: CONFIRM_WSL_SHUTDOWN_KEY.to_string(),
                        label: "确认执行全局 wsl --shutdown（将中断所有运行中的 WSL2 发行版与 Docker Desktop）".to_string(),
                        required_by_step_ids: vec![STEP_STOP_WSL.to_string()],
                    });
                (
                    WslStopMode::ShutdownAll,
                    "关闭全部 WSL2 实例（wsl --shutdown）并复验虚拟盘无占用".to_string(),
                    Some(CONFIRM_WSL_SHUTDOWN_KEY.to_string()),
                )
            };

            let vhdx_path_strings: Vec<String> =
                selected_vhdx.iter().map(|d| d.path.clone()).collect();
            let mut stop_preview = BTreeMap::new();
            match &stop_mode {
                WslStopMode::TerminateDistros { distros } => {
                    stop_preview.insert("mode".to_string(), "terminate_distros".to_string());
                    stop_preview.insert("distros".to_string(), distros.join(","));
                }
                WslStopMode::ShutdownAll => {
                    stop_preview.insert("mode".to_string(), "shutdown_all".to_string());
                }
            }
            stop_preview.insert(
                "vhdx_count".to_string(),
                vhdx_path_strings.len().to_string(),
            );

            steps.push(PlanStep {
                step_id: STEP_STOP_WSL.to_string(),
                label: stop_label,
                kind: PlanStepKind::StopWsl,
                required: true,
                default_enabled: true,
                critical: true,
                depends_on: Vec::new(),
                reversible: true,
                requires_elevation: false,
                confirmation_key: stop_confirmation_key,
                params_preview: stop_preview,
            });
            payloads.insert(
                STEP_STOP_WSL.to_string(),
                PlannedStepPayload::StopWslAndVerifyLocks(StopWslStepPayload {
                    stop_mode,
                    vhdx_paths: vhdx_path_strings,
                }),
            );

            for (idx, disk) in selected_vhdx.iter().enumerate() {
                let step_id = format!("compact-vhdx-{idx}");
                let mut c_preview = BTreeMap::new();
                c_preview.insert("vhdx_path".to_string(), disk.path.clone());
                c_preview.insert("shutdown_wsl_first".to_string(), "false".to_string());
                c_preview.insert(
                    "allow_diskpart_fallback".to_string(),
                    allow_diskpart_fallback.to_string(),
                );
                steps.push(PlanStep {
                    step_id: step_id.clone(),
                    label: format!("压缩虚拟盘：{}（需管理员权限）", disk.label),
                    kind: PlanStepKind::CommandTemplate,
                    required: false,
                    default_enabled: true,
                    critical: true,
                    depends_on: vec![STEP_STOP_WSL.to_string()],
                    reversible: true,
                    requires_elevation: true,
                    confirmation_key: None,
                    params_preview: c_preview,
                });
                payloads.insert(
                    step_id,
                    PlannedStepPayload::CompactVhdx(CompactVhdxStepPayload {
                        vhdx_path: disk.path.clone(),
                        label: disk.label.clone(),
                        allow_diskpart_fallback,
                    }),
                );
            }
        }

        // Step 5 (optional, non-critical): Lightweight health observation (never fakes recovery).
        let running_containers: Vec<String> = report
            .docker
            .running_containers
            .iter()
            .map(|c| {
                if c.image.is_empty() {
                    c.name.clone()
                } else {
                    format!("{} ({})", c.name, c.image)
                }
            })
            .collect();
        if !report.wsl.running_distros.is_empty()
            || !running_containers.is_empty()
            || has_docker_step
        {
            steps.push(PlanStep {
                step_id: STEP_HEALTH_CHECK.to_string(),
                label: "轻量状态复检（只读探测，不伪造已恢复）".to_string(),
                kind: PlanStepKind::HealthCheck,
                required: false,
                default_enabled: true,
                critical: false,
                depends_on: Vec::new(),
                reversible: true,
                requires_elevation: false,
                confirmation_key: None,
                params_preview: BTreeMap::new(),
            });
            payloads.insert(
                STEP_HEALTH_CHECK.to_string(),
                PlannedStepPayload::DockerWslHealthCheck(DockerWslHealthCheckPayload {
                    had_running_distros: report.wsl.running_distros.clone(),
                    had_running_containers: running_containers.clone(),
                    context_name: docker_identity.as_ref().map(|(c, _)| c.clone()),
                }),
            );
        }

        // Step 6 (mandatory settlement & audit).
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

        let mut interrupted_entities = Vec::new();
        for distro in &report.wsl.running_distros {
            interrupted_entities.push(format!("WSL: {distro}"));
        }
        for c in &running_containers {
            interrupted_entities.push(format!("Docker: {c}"));
        }

        // Honest reclaim estimate (Spec 08 §1.2 & §3.1): never substitute `.vhdx` physical size!
        // Only surface Docker's internal `reclaimable_bytes` as `0..=max` with `Low` confidence.
        let estimated_reclaim = if has_docker_step {
            report
                .docker
                .build_cache_reclaimable_bytes
                .filter(|&b| b > 0)
                .map(|b| EstimatedReclaimRange {
                    min_bytes: 0,
                    max_bytes: b,
                    confidence: EstimateConfidence::Low,
                    basis: "docker_df_reported".to_string(),
                })
        } else {
            None
        };

        let reversibility = match (has_docker_step, !selected_vhdx.is_empty()) {
            (true, true) => PlanReversibility::PartiallyReversible,
            (true, false) => PlanReversibility::Irreversible,
            (false, _) => PlanReversibility::Reversible,
        };

        let created_at_ms = current_epoch_ms_desktop();
        let expires_at_ms = created_at_ms.saturating_add(DEFAULT_ACTION_PLAN_TTL_MS);
        let requires_elevation = steps.iter().any(|s| s.requires_elevation);
        let scan_generation = self.current_scan_generation(&canonical_vol).unwrap_or(0);
        let (ctx_tag, daemon_tag) = match &docker_identity {
            Some((c, d)) => (c.as_str(), d.as_str()),
            None => ("none", "none"),
        };
        let target_identity =
            format!("docker_wsl:{canonical_vol}:ctx={ctx_tag}:daemon={daemon_tag}");

        let mut plan = ActionPlan {
            plan_id: generate_plan_uuid_v4(),
            recipe_kind: RecipeKind::DockerWslSlim,
            volume: canonical_vol,
            scan_generation,
            title: "Docker / WSL 深度瘦身计划".to_string(),
            created_at_ms,
            expires_at_ms,
            requires_elevation,
            reversibility,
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
}

/// Executes a single `DockerWslSlim` step payload (Spec 08 §5.4 & §5.5).
pub(crate) fn execute_docker_wsl_step<R, P>(
    state: &DesktopState,
    step_id: &str,
    payload: &PlannedStepPayload,
    cancel: &CancelToken,
    runtime: &R,
    emit_progress: &P,
) -> DockerWslStepOutcome
where
    R: DockerWslStepRuntime,
    P: Fn(&str, &str, bool, Option<String>),
{
    match payload {
        PlannedStepPayload::DockerBuilderPrune(p) => {
            let tpl = CommandTemplate::DockerBuilderPrune {
                until_hours: p.until_hours,
                keep_storage_mb: p.keep_storage_mb,
                all: p.all,
            };
            execute_docker_prune_step(
                step_id,
                &tpl,
                &p.context_name,
                &p.daemon_id,
                "Docker BuildKit 构建缓存",
                cancel,
                runtime,
            )
        }
        PlannedStepPayload::DockerImagePruneDangling(p) => execute_docker_prune_step(
            step_id,
            &CommandTemplate::DockerImagePruneDangling,
            &p.context_name,
            &p.daemon_id,
            "悬空 Docker 镜像",
            cancel,
            runtime,
        ),
        PlannedStepPayload::StopWslAndVerifyLocks(p) => {
            execute_stop_wsl_step(state, step_id, p, cancel, runtime, emit_progress)
        }
        PlannedStepPayload::CompactVhdx(p) => {
            execute_compact_vhdx_step(state, step_id, p, cancel, runtime, emit_progress)
        }
        PlannedStepPayload::DockerWslHealthCheck(p) => {
            execute_health_check_step(state, step_id, p, runtime)
        }
        _ => DockerWslStepOutcome::simple(StepReceipt {
            step_id: step_id.to_string(),
            status: StepStatus::Failed,
            summary: "步骤载荷与 Docker/WSL 执行器不匹配".to_string(),
            error_code: Some("invalid_step_payload".to_string()),
            detail: None,
        }),
    }
}

fn execute_docker_prune_step<R: DockerWslStepRuntime>(
    step_id: &str,
    template: &CommandTemplate,
    context_name: &str,
    daemon_id: &str,
    friendly_name: &str,
    cancel: &CancelToken,
    runtime: &R,
) -> DockerWslStepOutcome {
    if cancel.is_cancelled() {
        return DockerWslStepOutcome::simple(StepReceipt {
            step_id: step_id.to_string(),
            status: StepStatus::Cancelled,
            summary: format!("已取消清理{friendly_name}"),
            error_code: Some("operation_cancelled".to_string()),
            detail: None,
        });
    }

    // Spec 08 §5.2: Re-verify frozen `context_name` + `daemon_id` immediately before pruning.
    if let Err(err) = runtime.verify_docker_daemon(context_name, daemon_id) {
        return DockerWslStepOutcome::simple(StepReceipt {
            step_id: step_id.to_string(),
            status: StepStatus::Failed,
            summary: format!("Docker 守护进程身份复验失败，已阻断清理{friendly_name}"),
            error_code: Some("docker_daemon_mismatch".to_string()),
            detail: Some(err.to_string()),
        });
    }

    let inv = match build_docker_prune_invocation(template, context_name) {
        Ok(i) => i,
        Err(err) => {
            return DockerWslStepOutcome::simple(StepReceipt {
                step_id: step_id.to_string(),
                status: StepStatus::Failed,
                summary: format!("构造{friendly_name}清理命令失败"),
                error_code: Some(err.code().to_string()),
                detail: Some(err.to_string()),
            });
        }
    };

    // Strip both `DOCKER_HOST` and `DOCKER_CONTEXT` so `--context <context_name>` is authoritative.
    let raw = match runtime.run_raw_command(
        template.template_id(),
        &inv,
        DOCKER_PRUNE_TIMEOUT,
        &["DOCKER_HOST", "DOCKER_CONTEXT"],
    ) {
        Ok(out) => out,
        Err(err) => {
            return DockerWslStepOutcome::simple(StepReceipt {
                step_id: step_id.to_string(),
                status: StepStatus::Failed,
                summary: format!("清理{friendly_name}失败"),
                error_code: Some(err.code().to_string()),
                detail: Some(err.to_string()),
            });
        }
    };

    let stdout = String::from_utf8_lossy(&raw.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&raw.stderr).into_owned();
    if raw.exit_code != 0 {
        return DockerWslStepOutcome::simple(StepReceipt {
            step_id: step_id.to_string(),
            status: StepStatus::Failed,
            summary: format!("清理{friendly_name}返回非零退出码 ({})", raw.exit_code),
            error_code: Some("command_execution_failed".to_string()),
            detail: if stderr.trim().is_empty() {
                Some(stdout.trim().to_string())
            } else {
                Some(stderr.trim().to_string())
            },
        });
    }

    let reported = parse_docker_prune_reclaimed_bytes(&stdout);
    let summary = match reported {
        Some(bytes) => format!(
            "已清理{friendly_name}（Docker 内部申报回收 {bytes} 字节，宿主机释放以 .vhdx 压缩为准）"
        ),
        None => format!("已清理{friendly_name}（Docker 未申报具体回收字节数）"),
    };
    DockerWslStepOutcome {
        receipt: StepReceipt {
            step_id: step_id.to_string(),
            status: StepStatus::Succeeded,
            summary,
            error_code: None,
            detail: Some(inv.display_preview()),
        },
        mutated_path: None,
        immediate_reclaim_bytes: 0,
        internal_reclaimed_bytes: reported,
        delta_unmeasured: false,
        was_cancelled: false,
    }
}

fn execute_stop_wsl_step<R, P>(
    state: &DesktopState,
    step_id: &str,
    payload: &StopWslStepPayload,
    cancel: &CancelToken,
    runtime: &R,
    emit_progress: &P,
) -> DockerWslStepOutcome
where
    R: DockerWslStepRuntime,
    P: Fn(&str, &str, bool, Option<String>),
{
    if cancel.is_cancelled() {
        return DockerWslStepOutcome::simple(StepReceipt {
            step_id: step_id.to_string(),
            status: StepStatus::Cancelled,
            summary: "在停止 WSL 前已取消".to_string(),
            error_code: Some("operation_cancelled".to_string()),
            detail: None,
        });
    }

    let Some(wsl_exe) = runtime.resolve_wsl_exe(state.user_context()) else {
        return DockerWslStepOutcome::simple(StepReceipt {
            step_id: step_id.to_string(),
            status: StepStatus::Failed,
            summary: "未在受信任系统路径找到 wsl.exe，已中止后续虚拟盘压缩".to_string(),
            error_code: Some("wsl_shutdown_failed".to_string()),
            detail: Some(
                r"expected %SystemRoot%\System32\wsl.exe or %LOCALAPPDATA%\Microsoft\WindowsApps\wsl.exe"
                    .to_string(),
            ),
        });
    };
    let wsl_str = wsl_exe.to_string_lossy().into_owned();

    let commands: Vec<(Vec<String>, &'static str, String)> = match &payload.stop_mode {
        WslStopMode::TerminateDistros { distros } => distros
            .iter()
            .map(|d| {
                (
                    vec!["--terminate".to_string(), d.clone()],
                    "wsl_terminate_failed",
                    format!("停止 WSL 发行版 {d}"),
                )
            })
            .collect(),
        WslStopMode::ShutdownAll => vec![(
            vec!["--shutdown".to_string()],
            "wsl_shutdown_failed",
            "关闭全部 WSL2 实例".to_string(),
        )],
    };

    let mut previews = Vec::new();
    for (args, fail_code, label) in commands {
        if cancel.is_cancelled() {
            return DockerWslStepOutcome::simple(StepReceipt {
                step_id: step_id.to_string(),
                status: StepStatus::Cancelled,
                summary: format!("在{label}前已取消"),
                error_code: Some("operation_cancelled".to_string()),
                detail: None,
            });
        }
        emit_progress("shutting_down_wsl", &format!("正在{label}"), true, None);
        let inv = ProcessInvocation {
            program: wsl_str.clone(),
            args,
            step_label: label.clone(),
            allow_nonzero_exit: true,
        };
        previews.push(inv.display_preview());
        let raw = match runtime.run_raw_command(
            "compact_vhdx",
            &inv,
            INTERACTIVE_WSL_SHUTDOWN_TIMEOUT,
            &[],
        ) {
            Ok(out) => out,
            Err(err) => {
                let msg = err.to_string();
                let code = if is_wsl_timeout_message(&msg) {
                    "wsl_shutdown_timeout"
                } else {
                    fail_code
                };
                return DockerWslStepOutcome::simple(StepReceipt {
                    step_id: step_id.to_string(),
                    status: StepStatus::Failed,
                    summary: format!("{label}失败，已中止后续虚拟盘压缩"),
                    error_code: Some(code.to_string()),
                    detail: Some(msg),
                });
            }
        };
        if cancel.is_cancelled() {
            return DockerWslStepOutcome::simple(StepReceipt {
                step_id: step_id.to_string(),
                status: StepStatus::Cancelled,
                summary: format!("在{label}后已取消"),
                error_code: Some("operation_cancelled".to_string()),
                detail: None,
            });
        }
        let stdout = decode_wsl_output(&raw.stdout);
        let stderr = decode_wsl_output(&raw.stderr);
        if raw.exit_code != 0 && !is_wsl_no_running_or_installed_message(&stdout, &stderr) {
            let detail = if !stderr.trim().is_empty() {
                stderr.trim().to_string()
            } else {
                format!("exit code {}", raw.exit_code)
            };
            return DockerWslStepOutcome::simple(StepReceipt {
                step_id: step_id.to_string(),
                status: StepStatus::Failed,
                summary: format!(
                    "{label}失败（退出码 {}），已中止后续虚拟盘压缩",
                    raw.exit_code
                ),
                error_code: Some(fail_code.to_string()),
                detail: Some(detail),
            });
        }
    }

    // Independently poll `.vhdx` locks after WSL stop before allowing privileged compaction.
    for vhdx in &payload.vhdx_paths {
        if cancel.is_cancelled() {
            return DockerWslStepOutcome::simple(StepReceipt {
                step_id: step_id.to_string(),
                status: StepStatus::Cancelled,
                summary: "在虚拟盘占用复验前已取消".to_string(),
                error_code: Some("operation_cancelled".to_string()),
                detail: None,
            });
        }
        emit_progress(
            "verifying_lock",
            "正在复验虚拟盘无进程占用（最多 10 秒）",
            true,
            Some(vhdx.clone()),
        );
        if let Err(err) = runtime.verify_vhdx_unlocked(Path::new(vhdx), Some(cancel)) {
            if matches!(err, ActionError::Cancelled { .. }) {
                return DockerWslStepOutcome::simple(StepReceipt {
                    step_id: step_id.to_string(),
                    status: StepStatus::Cancelled,
                    summary: "虚拟盘占用复验已取消".to_string(),
                    error_code: Some("operation_cancelled".to_string()),
                    detail: Some(vhdx.clone()),
                });
            }
            return DockerWslStepOutcome::simple(StepReceipt {
                step_id: step_id.to_string(),
                status: StepStatus::Failed,
                summary: format!("虚拟盘仍被占用或无法确认无占用，已中止压缩：{vhdx}"),
                error_code: Some(err.code().to_string()),
                detail: Some(err.to_string()),
            });
        }
    }

    DockerWslStepOutcome::simple(StepReceipt {
        step_id: step_id.to_string(),
        status: StepStatus::Succeeded,
        summary: format!(
            "已完成 WSL 停机并确认 {} 个虚拟盘无进程占用",
            payload.vhdx_paths.len()
        ),
        error_code: None,
        detail: Some(previews.join(" && ")),
    })
}

fn execute_compact_vhdx_step<R, P>(
    state: &DesktopState,
    step_id: &str,
    payload: &CompactVhdxStepPayload,
    cancel: &CancelToken,
    runtime: &R,
    emit_progress: &P,
) -> DockerWslStepOutcome
where
    R: DockerWslStepRuntime,
    P: Fn(&str, &str, bool, Option<String>),
{
    if cancel.is_cancelled() {
        return DockerWslStepOutcome::simple(StepReceipt {
            step_id: step_id.to_string(),
            status: StepStatus::Cancelled,
            summary: format!("已取消压缩 {}", payload.label),
            error_code: Some("operation_cancelled".to_string()),
            detail: None,
        });
    }

    // Re-check lock-free immediately before crossing IPC into the privileged backend.
    if let Err(err) = runtime.verify_vhdx_unlocked(Path::new(&payload.vhdx_path), Some(cancel)) {
        let status = if matches!(err, ActionError::Cancelled { .. }) {
            StepStatus::Cancelled
        } else {
            StepStatus::Failed
        };
        return DockerWslStepOutcome::simple(StepReceipt {
            step_id: step_id.to_string(),
            status,
            summary: format!("压缩前复验虚拟盘 {} 未通过", payload.label),
            error_code: Some(err.code().to_string()),
            detail: Some(err.to_string()),
        });
    }

    let tpl = CommandTemplate::CompactVhdx {
        vhdx_path: PathBuf::from(&payload.vhdx_path),
        shutdown_wsl_first: false,
        allow_diskpart_fallback: payload.allow_diskpart_fallback,
    };
    let tpl_json = match serde_json::to_string(&tpl) {
        Ok(j) => j,
        Err(err) => {
            return DockerWslStepOutcome::simple(StepReceipt {
                step_id: step_id.to_string(),
                status: StepStatus::Failed,
                summary: "序列化压缩模板失败".to_string(),
                error_code: Some("internal_error".to_string()),
                detail: Some(err.to_string()),
            });
        }
    };

    match state.backend().execute_command_template_with_progress(
        state.user_context(),
        &tpl_json,
        false,
        Some(cancel),
        &mut |ipc_ev| {
            emit_progress(
                &ipc_ev.phase,
                &ipc_ev.phase_label,
                ipc_ev.cancellable,
                ipc_ev.current_item,
            );
        },
    ) {
        Ok(report_json) => match serde_json::from_str::<CommandExecutionReport>(&report_json) {
            Ok(report) => {
                let reclaimed = report
                    .vhdx_stats
                    .as_ref()
                    .map(|s| s.reclaimed_bytes)
                    .unwrap_or(report.reclaimed_bytes);
                DockerWslStepOutcome {
                    receipt: StepReceipt {
                        step_id: step_id.to_string(),
                        status: StepStatus::Succeeded,
                        summary: format!(
                            "已完成 {} 压缩，实测回收 {reclaimed} 字节",
                            payload.label
                        ),
                        error_code: None,
                        detail: Some(payload.vhdx_path.clone()),
                    },
                    mutated_path: Some(payload.vhdx_path.clone()),
                    immediate_reclaim_bytes: reclaimed,
                    internal_reclaimed_bytes: None,
                    delta_unmeasured: false,
                    was_cancelled: false,
                }
            }
            Err(err) => DockerWslStepOutcome {
                receipt: StepReceipt {
                    step_id: step_id.to_string(),
                    status: StepStatus::Failed,
                    summary: "解析特权后端压缩回执失败".to_string(),
                    error_code: Some("internal_error".to_string()),
                    detail: Some(err.to_string()),
                },
                mutated_path: None,
                immediate_reclaim_bytes: 0,
                internal_reclaimed_bytes: None,
                delta_unmeasured: true,
                was_cancelled: false,
            },
        },
        Err(ipc_err) => {
            if ipc_err.code == IpcErrorCode::OperationCancelled {
                DockerWslStepOutcome {
                    receipt: StepReceipt {
                        step_id: step_id.to_string(),
                        status: StepStatus::Cancelled,
                        summary: format!("{} 压缩已安全取消", payload.label),
                        error_code: Some("operation_cancelled".to_string()),
                        detail: ipc_err.detail,
                    },
                    mutated_path: None,
                    immediate_reclaim_bytes: 0,
                    internal_reclaimed_bytes: None,
                    delta_unmeasured: true,
                    was_cancelled: true,
                }
            } else {
                let cmd_err = format_elevated_command_error("compact_vhdx", ipc_err);
                DockerWslStepOutcome {
                    receipt: StepReceipt {
                        step_id: step_id.to_string(),
                        status: StepStatus::Failed,
                        summary: cmd_err.message,
                        error_code: Some(cmd_err.code),
                        detail: cmd_err.detail,
                    },
                    mutated_path: None,
                    immediate_reclaim_bytes: 0,
                    internal_reclaimed_bytes: None,
                    delta_unmeasured: false,
                    was_cancelled: false,
                }
            }
        }
    }
}

fn execute_health_check_step<R: DockerWslStepRuntime>(
    state: &DesktopState,
    step_id: &str,
    payload: &DockerWslHealthCheckPayload,
    runtime: &R,
) -> DockerWslStepOutcome {
    let mut notes = Vec::new();
    let mut status = StepStatus::Succeeded;

    if let Some(wsl_exe) = runtime.resolve_wsl_exe(state.user_context()) {
        let inv = ProcessInvocation {
            program: wsl_exe.to_string_lossy().into_owned(),
            args: vec!["--list".to_string(), "--verbose".to_string()],
            step_label: "Observe WSL distribution states".to_string(),
            allow_nonzero_exit: true,
        };
        match runtime.run_raw_command("probe_docker_wsl", &inv, DOCKER_WSL_PROBE_TIMEOUT, &[]) {
            Ok(raw) => {
                let stdout = decode_wsl_output(&raw.stdout);
                let entries = parse_wsl_list_verbose(&stdout);
                let running: Vec<String> = entries
                    .into_iter()
                    .filter(|e| e.state == WslDistroState::Running)
                    .map(|e| e.name)
                    .collect();
                if running.is_empty() {
                    notes.push("当前观测到 0 个正在运行的 WSL 发行版".to_string());
                } else {
                    notes.push(format!(
                        "当前观测到运行中的 WSL 发行版：{}",
                        running.join(", ")
                    ));
                }
            }
            Err(err) => {
                status = StepStatus::Partial;
                notes.push(format!("WSL 状态复检未完成：{err}"));
            }
        }
    } else {
        notes.push("未找到受信任的 wsl.exe，跳过 WSL 状态探测".to_string());
    }

    if !payload.had_running_distros.is_empty() {
        notes.push(format!(
            "原运行中的发行版（{}）不会自动重启，请按需手动启动",
            payload.had_running_distros.join(", ")
        ));
    }
    if !payload.had_running_containers.is_empty() || payload.context_name.is_some() {
        notes.push(
            "如需继续使用容器，请手动重启 Docker Desktop（本步骤不会伪造“已恢复”）".to_string(),
        );
    }

    DockerWslStepOutcome::simple(StepReceipt {
        step_id: step_id.to_string(),
        status,
        summary: "已完成只读状态观测（不自动重启服务）".to_string(),
        error_code: None,
        detail: Some(notes.join("；")),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use core_actions::{
        ActionError, AuditLogStore, CommandExecutionReport, CommandStepResult, CommandTemplate,
        DockerEnvSnapshot, DockerProbeReport, DockerProbeStatus, DockerRunningContainer,
        DockerWslProbeReport, LxssDistroRecord, MockLockInspector, MockVhdxLockVerifier,
        MockVolumeProbe, PathGuard, ProcessInvocation, QuarantineConfig, QuarantineManager,
        RawProcessOutput, RawProcessRunner, VhdxCompactionEngine, VhdxCompactionStats,
        VhdxDiskProbeInfo, VhdxFileStats, VhdxLockVerifier, VhdxStatReader, VolumeCandidate,
        WslProbeReport, WslProbeStatus, WslRegistryReader,
    };
    use core_protocol::{
        BackendKind, CancelToken, DataDirMode, DataDirResolution, HelperStatus,
        InstalledSoftwareInventoryPayload, IpcError, IpcErrorCode, IpcProgressEvent, PongInfo,
        PrivilegedBackend, ScanVolumeIpcOutput, ScanVolumeIpcRequest, UserContext,
    };
    use core_rules::EnvContext;

    use super::*;
    use crate::actions::{
        ExecuteSoftwarePlanRequest, PlanOverallStatus, PreviewSoftwarePlanRequest, StepStatus,
        WslStopTarget,
    };
    use crate::state::DesktopState;

    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "diskpulse-docker-wsl-test-{}-{}-{label}",
                std::process::id(),
                id
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct RecordingBackend {
        ping_calls: AtomicUsize,
        exec_calls: AtomicUsize,
        executed_templates: Mutex<Vec<CommandTemplate>>,
        exec_reclaimed_bytes: u64,
        fail_ping: bool,
        fail_exec_code: Option<IpcErrorCode>,
    }

    impl RecordingBackend {
        fn new(reclaimed: u64) -> Self {
            Self {
                ping_calls: AtomicUsize::new(0),
                exec_calls: AtomicUsize::new(0),
                executed_templates: Mutex::new(Vec::new()),
                exec_reclaimed_bytes: reclaimed,
                fail_ping: false,
                fail_exec_code: None,
            }
        }
    }

    impl PrivilegedBackend for RecordingBackend {
        fn backend_kind(&self) -> BackendKind {
            BackendKind::OnDemandHelper
        }
        fn status(&self) -> HelperStatus {
            HelperStatus::stopped(BackendKind::OnDemandHelper, 300_000)
        }
        fn ping(&self, _: &UserContext) -> Result<PongInfo, IpcError> {
            self.ping_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_ping {
                return Err(IpcError::new(
                    IpcErrorCode::UnsupportedCommand,
                    "backend ping disabled in test",
                ));
            }
            Ok(PongInfo {
                helper_pid: 4242,
                helper_version: "1.5.0-test".to_string(),
                is_elevated: true,
                uptime_ms: 100,
                idle_timeout_ms: 300_000,
                remaining_idle_ms: 300_000,
                capabilities: Vec::new(),
            })
        }
        fn scan_volume(
            &self,
            _: &UserContext,
            _: &ScanVolumeIpcRequest,
        ) -> Result<ScanVolumeIpcOutput, IpcError> {
            Err(IpcError::new(
                IpcErrorCode::UnsupportedCommand,
                "scan_volume not expected",
            ))
        }
        fn collect_software_inventory(
            &self,
            _: &UserContext,
        ) -> Result<InstalledSoftwareInventoryPayload, IpcError> {
            Err(IpcError::new(
                IpcErrorCode::UnsupportedCommand,
                "collect_software_inventory not expected",
            ))
        }
        fn execute_command_template_with_progress(
            &self,
            _user_ctx: &UserContext,
            template_json: &str,
            _dry_run: bool,
            _cancel: Option<&CancelToken>,
            _on_progress: &mut dyn FnMut(IpcProgressEvent),
        ) -> Result<String, IpcError> {
            self.exec_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(code) = self.fail_exec_code {
                return Err(IpcError::new(code, "simulated backend exec failure"));
            }
            let tpl: CommandTemplate = serde_json::from_str(template_json).unwrap();
            self.executed_templates.lock().unwrap().push(tpl.clone());
            let path = match tpl {
                CommandTemplate::CompactVhdx { vhdx_path, .. } => vhdx_path,
                _ => PathBuf::new(),
            };
            let report = CommandExecutionReport {
                template_id: "compact_vhdx".to_string(),
                target_summary: path.display().to_string(),
                requires_elevation: true,
                reclaimed_bytes: self.exec_reclaimed_bytes,
                steps: vec![CommandStepResult {
                    step_label: "Compact virtual disk".to_string(),
                    command_preview: "virtdisk.dll".to_string(),
                    exit_code: Some(0),
                    stdout: String::new(),
                    stderr: String::new(),
                    success: true,
                }],
                vhdx_stats: Some(VhdxCompactionStats {
                    path,
                    bytes_before: 10_000_000_000,
                    bytes_after: 10_000_000_000u64.saturating_sub(self.exec_reclaimed_bytes),
                    reclaimed_bytes: self.exec_reclaimed_bytes,
                    engine: VhdxCompactionEngine::VirtDiskApi,
                    fallback_reason: None,
                }),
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

    fn build_state_with_backend(dir: &Path, backend: Arc<dyn PrivilegedBackend>) -> DesktopState {
        let data_root = dir.join("data");
        fs::create_dir_all(&data_root).unwrap();
        let profile = dir.join("Users").join("RealAlice");
        let local_app_data = profile.join("AppData").join("Local");
        let user_ctx = UserContext {
            user_sid: "S-1-5-21-1-2-3-1001".to_string(),
            user_profile: profile.to_string_lossy().to_string(),
            local_app_data: local_app_data.to_string_lossy().to_string(),
            username: Some("RealAlice".to_string()),
            user_env_overrides: BTreeMap::new(),
        };
        let env_ctx = EnvContext::from_user_context(
            &user_ctx.user_profile,
            Some(&user_ctx.local_app_data),
            &user_ctx.user_env_overrides,
        );
        let repo_rules = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("rules");
        DesktopState::initialize_with(
            "0.1.0-test".to_string(),
            DataDirResolution {
                root: data_root.clone(),
                mode: DataDirMode::Portable,
                portable_candidate: data_root,
                fallback_reason: None,
            },
            &repo_rules,
            env_ctx,
            user_ctx,
            false,
            backend,
        )
        .unwrap()
    }

    struct StubRunner;

    impl RawProcessRunner for StubRunner {
        fn run_raw(
            &self,
            _template_id: &'static str,
            inv: &ProcessInvocation,
            _env_remove: &[&str],
        ) -> Result<RawProcessOutput, ActionError> {
            if inv.program.eq_ignore_ascii_case("wsl.exe") {
                return Ok(RawProcessOutput {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                });
            }
            if inv.args.iter().any(|a| a == "context") {
                return Ok(RawProcessOutput {
                    exit_code: 0,
                    stdout: b"desktop-linux\tnpipe:////./pipe/dockerDesktopLinuxEngine\n".to_vec(),
                    stderr: Vec::new(),
                });
            }
            if inv.args.iter().any(|a| a == "info") {
                return Ok(RawProcessOutput {
                    exit_code: 0,
                    stdout: b"DAEMON-123\tdocker-desktop\tDocker Desktop\n".to_vec(),
                    stderr: Vec::new(),
                });
            }
            Ok(RawProcessOutput {
                exit_code: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
            })
        }
    }

    struct EmptyRegistry;
    impl WslRegistryReader for EmptyRegistry {
        fn list_distros(&self) -> Result<Vec<LxssDistroRecord>, String> {
            Ok(Vec::new())
        }
    }

    struct MatchingVhdxStat(PathBuf);
    impl VhdxStatReader for MatchingVhdxStat {
        fn stat_vhdx(&self, path: &Path) -> Option<VhdxFileStats> {
            if path
                .to_string_lossy()
                .eq_ignore_ascii_case(&self.0.to_string_lossy())
            {
                Some(VhdxFileStats {
                    physical_bytes: 1_500_000_000,
                    logical_bytes: 4_000_000_000,
                })
            } else {
                None
            }
        }
    }

    type RecordedCommand = (String, Vec<String>, Vec<String>);

    struct MockPlanRuntime {
        verify_err: Option<String>,
        wsl_exe: Option<PathBuf>,
        lock_err: Option<String>,
        recorded: Mutex<Vec<RecordedCommand>>,
        wsl_stop_exit: i32,
        wsl_stop_stderr: String,
        docker_prune_stdout: String,
    }

    impl MockPlanRuntime {
        fn ok() -> Self {
            Self {
                verify_err: None,
                wsl_exe: Some(PathBuf::from(r"C:\Windows\System32\wsl.exe")),
                lock_err: None,
                recorded: Mutex::new(Vec::new()),
                wsl_stop_exit: 0,
                wsl_stop_stderr: String::new(),
                docker_prune_stdout: "Total: 1.5GB\n".to_string(),
            }
        }
    }

    impl DockerWslStepRuntime for MockPlanRuntime {
        fn verify_docker_daemon(
            &self,
            _context_name: &str,
            _daemon_id: &str,
        ) -> Result<(), ActionError> {
            if let Some(ref msg) = self.verify_err {
                return Err(ActionError::CommandExecutionFailed {
                    template_id: "probe_docker_wsl",
                    program: "docker".to_string(),
                    exit_code: None,
                    stderr: String::new(),
                    message: msg.clone(),
                });
            }
            Ok(())
        }

        fn run_raw_command(
            &self,
            _template_id: &'static str,
            invocation: &ProcessInvocation,
            _timeout: Duration,
            env_remove: &[&str],
        ) -> Result<RawProcessOutput, ActionError> {
            self.recorded.lock().unwrap().push((
                invocation.program.clone(),
                invocation.args.clone(),
                env_remove.iter().map(|s| (*s).to_string()).collect(),
            ));
            if invocation.program.eq_ignore_ascii_case("docker") {
                return Ok(RawProcessOutput {
                    exit_code: 0,
                    stdout: self.docker_prune_stdout.as_bytes().to_vec(),
                    stderr: Vec::new(),
                });
            }
            if invocation.args.iter().any(|a| a == "--list") {
                return Ok(RawProcessOutput {
                    exit_code: 0,
                    stdout:
                        b"  NAME      STATE           VERSION\r\n* Ubuntu    Stopped         2\r\n"
                            .to_vec(),
                    stderr: Vec::new(),
                });
            }
            Ok(RawProcessOutput {
                exit_code: self.wsl_stop_exit,
                stdout: Vec::new(),
                stderr: self.wsl_stop_stderr.as_bytes().to_vec(),
            })
        }

        fn resolve_wsl_exe(&self, _user_ctx: &UserContext) -> Option<PathBuf> {
            self.wsl_exe.clone()
        }

        fn verify_vhdx_unlocked(
            &self,
            vhdx_path: &Path,
            _cancel: Option<&CancelToken>,
        ) -> Result<(), ActionError> {
            if let Some(ref reason) = self.lock_err {
                return MockVhdxLockVerifier::always_locked(reason.clone())
                    .verify_unlocked(vhdx_path, None);
            }
            Ok(())
        }
    }

    fn sample_docker_report(can_prune: bool, status: DockerProbeStatus) -> DockerProbeReport {
        DockerProbeReport {
            status,
            can_prune,
            block_reason_code: (status == DockerProbeStatus::BlockedRemote)
                .then(|| "remote_docker_host".to_string()),
            block_reason: (status == DockerProbeStatus::BlockedRemote)
                .then(|| "blocked ssh://example.com".to_string()),
            docker_host_env: None,
            docker_context_env: None,
            context_name: can_prune.then(|| "desktop-linux".to_string()),
            context_endpoint: can_prune
                .then(|| "npipe:////./pipe/dockerDesktopLinuxEngine".to_string()),
            daemon_id: can_prune.then(|| "DAEMON-XYZ".to_string()),
            daemon_name: Some("docker-desktop".to_string()),
            operating_system: Some("Docker Desktop".to_string()),
            df_items: Vec::new(),
            build_cache_size_bytes: Some(3_000_000_000),
            build_cache_reclaimable_bytes: Some(1_500_000_000),
            images_size_bytes: Some(2_000_000_000),
            images_reclaimable_bytes: Some(500_000_000),
            local_volumes_size_bytes: Some(8_000_000_000),
            local_volumes_reclaimable_bytes: Some(1_000_000_000),
            running_containers_verified: true,
            running_containers: vec![DockerRunningContainer {
                id: "abc".to_string(),
                name: "web".to_string(),
                image: "nginx:latest".to_string(),
                state: "running".to_string(),
                status: "Up 2 hours".to_string(),
            }],
            warnings: Vec::new(),
        }
    }

    #[test]
    fn desktop_probe_uses_real_user_local_app_data_and_never_calls_privileged_backend() {
        let dir = TempDir::new("user-ctx");
        let expected_vhdx = dir
            .0
            .join("Users")
            .join("RealAlice")
            .join("AppData")
            .join("Local")
            .join("Docker")
            .join("wsl")
            .join("disk")
            .join("docker_data.vhdx");

        let mut backend_raw = RecordingBackend::new(0);
        backend_raw.fail_ping = true;
        backend_raw.fail_exec_code = Some(IpcErrorCode::UnsupportedCommand);
        let backend = Arc::new(backend_raw);
        let state =
            build_state_with_backend(&dir.0, Arc::clone(&backend) as Arc<dyn PrivilegedBackend>);

        let report = state.probe_docker_wsl_with(
            &DockerEnvSnapshot::default(),
            "wsl.exe",
            &StubRunner,
            &EmptyRegistry,
            &MatchingVhdxStat(expected_vhdx.clone()),
        );

        assert_eq!(backend.ping_calls.load(Ordering::SeqCst), 0);
        assert_eq!(backend.exec_calls.load(Ordering::SeqCst), 0);
        assert_eq!(report.docker.status, DockerProbeStatus::Ready);
        assert!(report.docker.can_prune);
        assert_eq!(report.docker.daemon_id.as_deref(), Some("DAEMON-123"));
        assert_eq!(report.docker.context_name.as_deref(), Some("desktop-linux"));
        assert_eq!(report.wsl.status, WslProbeStatus::NoDistributions);
        assert_eq!(report.vhdx_disks.len(), 1);
        assert_eq!(report.vhdx_disks[0].owner_kind, "docker_desktop");
        assert!(report.vhdx_disks[0]
            .path
            .eq_ignore_ascii_case(&expected_vhdx.to_string_lossy()));
        assert_eq!(report.vhdx_disks[0].physical_bytes, 1_500_000_000);
        assert_eq!(report.vhdx_disks[0].logical_bytes, 4_000_000_000);
    }

    #[test]
    fn e43b_desktop_main_path_wsl_stop_failure_timeout_and_cancel_never_calls_backend_compact() {
        let dir = TempDir::new("main-path");
        let vhdx = dir.0.join("ext4.vhdx");
        fs::write(&vhdx, vec![0u8; 4096]).unwrap();

        let backend = Arc::new(RecordingBackend::new(500_000));
        let state =
            build_state_with_backend(&dir.0, Arc::clone(&backend) as Arc<dyn PrivilegedBackend>);
        let mut audit = AuditLogStore::open_in_data_dir(state.data_dir()).unwrap();
        let tpl = CommandTemplate::CompactVhdx {
            vhdx_path: vhdx.clone(),
            shutdown_wsl_first: true,
            allow_diskpart_fallback: true,
        };
        let unlocked = MockVhdxLockVerifier::unlocked();

        // 1. WSL shutdown failure -> aborts with 0 backend execute_command_template calls.
        let err = state
            .execute_elevated_command_template_with(
                &tpl,
                None,
                &vhdx.to_string_lossy(),
                &CancelToken::new(),
                &mut audit,
                &|_| CommandStepResult {
                    step_label: "wsl".to_string(),
                    command_preview: "wsl.exe --shutdown".to_string(),
                    exit_code: Some(1),
                    stdout: String::new(),
                    stderr: "access denied".to_string(),
                    success: false,
                },
                &unlocked,
                &|_| {},
            )
            .unwrap_err();
        assert_eq!(err.code, "wsl_shutdown_failed");
        assert_eq!(backend.exec_calls.load(Ordering::SeqCst), 0);

        // 2. WSL shutdown timeout -> wsl_shutdown_timeout, 0 backend calls.
        let err_to = state
            .execute_elevated_command_template_with(
                &tpl,
                None,
                &vhdx.to_string_lossy(),
                &CancelToken::new(),
                &mut audit,
                &|_| CommandStepResult {
                    step_label: "wsl".to_string(),
                    command_preview: "wsl.exe --shutdown".to_string(),
                    exit_code: None,
                    stdout: String::new(),
                    stderr: "command timed out after 15s".to_string(),
                    success: false,
                },
                &unlocked,
                &|_| {},
            )
            .unwrap_err();
        assert_eq!(err_to.code, "wsl_shutdown_timeout");
        assert_eq!(backend.exec_calls.load(Ordering::SeqCst), 0);

        // 3. Cancelled during WSL stop -> operation_cancelled, 0 backend calls.
        let cancel = CancelToken::new();
        let cancel_clone = cancel.clone();
        let err_cancel = state
            .execute_elevated_command_template_with(
                &tpl,
                None,
                &vhdx.to_string_lossy(),
                &cancel,
                &mut audit,
                &|_| {
                    cancel_clone.cancel();
                    CommandStepResult {
                        step_label: "wsl".to_string(),
                        command_preview: "wsl.exe --shutdown".to_string(),
                        exit_code: Some(0),
                        stdout: String::new(),
                        stderr: String::new(),
                        success: true,
                    }
                },
                &unlocked,
                &|_| {},
            )
            .unwrap_err();
        assert_eq!(err_cancel.code, "operation_cancelled");
        assert_eq!(backend.exec_calls.load(Ordering::SeqCst), 0);

        // 4. VHDX still locked after WSL stop -> locked_by_processes, 0 backend calls.
        let locked = MockVhdxLockVerifier::always_locked("vmmem.exe");
        let err_lock = state
            .execute_elevated_command_template_with(
                &tpl,
                None,
                &vhdx.to_string_lossy(),
                &CancelToken::new(),
                &mut audit,
                &|_| CommandStepResult {
                    step_label: "wsl".to_string(),
                    command_preview: "wsl.exe --shutdown".to_string(),
                    exit_code: Some(0),
                    stdout: String::new(),
                    stderr: String::new(),
                    success: true,
                },
                &locked,
                &|_| {},
            )
            .unwrap_err();
        assert_eq!(err_lock.code, "locked_by_processes");
        assert_eq!(backend.exec_calls.load(Ordering::SeqCst), 0);

        // 5. Single-distro `--terminate` succeeds -> backend called ONCE with shutdown_wsl_first=false.
        let seen_target: Mutex<Option<WslStopTarget>> = Mutex::new(None);
        let report = state
            .execute_elevated_command_template_with(
                &tpl,
                Some("Ubuntu-24.04"),
                &vhdx.to_string_lossy(),
                &CancelToken::new(),
                &mut audit,
                &|target| {
                    *seen_target.lock().unwrap() = Some(target.clone());
                    CommandStepResult {
                        step_label: "wsl".to_string(),
                        command_preview: "wsl.exe --terminate Ubuntu-24.04".to_string(),
                        exit_code: Some(0),
                        stdout: String::new(),
                        stderr: String::new(),
                        success: true,
                    }
                },
                &unlocked,
                &|_| {},
            )
            .unwrap();
        assert_eq!(
            *seen_target.lock().unwrap(),
            Some(WslStopTarget::TerminateDistro("Ubuntu-24.04".to_string()))
        );
        assert_eq!(backend.exec_calls.load(Ordering::SeqCst), 1);
        assert_eq!(report.reclaimed_bytes, 500_000);
        let sent = backend.executed_templates.lock().unwrap();
        assert!(matches!(
            sent[0],
            CommandTemplate::CompactVhdx {
                shutdown_wsl_first: false,
                ..
            }
        ));
    }

    #[test]
    fn e43b_docker_wsl_slim_single_distro_vs_global_shutdown_and_remote_block() {
        let dir = TempDir::new("preview-modes");
        let backend = Arc::new(RecordingBackend::new(0));
        let state =
            build_state_with_backend(&dir.0, Arc::clone(&backend) as Arc<dyn PrivilegedBackend>);
        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();
        let vp = MockVolumeProbe::new(vec![VolumeCandidate::fixed("C:", 50_000_000_000)]);
        let q_mgr = QuarantineManager::new(&guard, &rm, &vp, QuarantineConfig::default());

        let ubuntu_disk = VhdxDiskProbeInfo {
            path: r"C:\Users\RealAlice\AppData\Local\wsl\ubuntu\ext4.vhdx".to_string(),
            volume: Some("C:".to_string()),
            label: "WSL2: Ubuntu (ext4.vhdx)".to_string(),
            owner_kind: "wsl_distro".to_string(),
            distro_name: Some("Ubuntu".to_string()),
            is_docker_desktop: false,
            physical_bytes: 10_000_000_000,
            logical_bytes: 20_000_000_000,
        };
        let docker_disk = VhdxDiskProbeInfo {
            path: r"C:\Users\RealAlice\AppData\Local\Docker\wsl\disk\docker_data.vhdx".to_string(),
            volume: Some("C:".to_string()),
            label: "Docker Desktop (docker_data.vhdx)".to_string(),
            owner_kind: "docker_desktop".to_string(),
            distro_name: None,
            is_docker_desktop: true,
            physical_bytes: 12_000_000_000,
            logical_bytes: 64_000_000_000,
        };

        // Single non-Docker distro -> terminate_distros, no `confirm_wsl_shutdown`.
        let report_single = DockerWslProbeReport {
            probed_at_ms: 1,
            docker: sample_docker_report(true, DockerProbeStatus::Ready),
            wsl: WslProbeReport {
                status: WslProbeStatus::Ready,
                distros: Vec::new(),
                running_distros: vec!["Ubuntu".to_string()],
                warnings: Vec::new(),
            },
            vhdx_disks: vec![ubuntu_disk],
            warnings: Vec::new(),
        };
        let req = PreviewSoftwarePlanRequest {
            recipe_kind: RecipeKind::DockerWslSlim,
            volume: "C:".to_string(),
            software_id: None,
            clean_mode: None,
            quarantine_policy: None,
            target_path: None,
            options: BTreeMap::new(),
        };
        let plan_single = state
            .preview_docker_wsl_slim_plan_from_report(&req, &report_single)
            .unwrap();
        assert!(plan_single.confirmations.is_empty());
        assert!(plan_single
            .interrupted_entities
            .iter()
            .any(|e| e == "WSL: Ubuntu"));
        assert!(plan_single
            .interrupted_entities
            .iter()
            .any(|e| e.contains("Docker: web")));
        assert!(plan_single
            .warnings
            .iter()
            .any(|w| w.contains("Local Volumes")));
        let est = plan_single.estimated_reclaim.as_ref().unwrap();
        assert_eq!(est.min_bytes, 0);
        assert_eq!(est.max_bytes, 1_500_000_000);
        assert_eq!(est.basis, "docker_df_reported");

        // Docker disk -> shutdown_all requiring `confirm_wsl_shutdown`.
        let report_docker = DockerWslProbeReport {
            probed_at_ms: 1,
            docker: sample_docker_report(true, DockerProbeStatus::Ready),
            wsl: WslProbeReport {
                status: WslProbeStatus::Ready,
                distros: Vec::new(),
                running_distros: vec!["docker-desktop".to_string()],
                warnings: Vec::new(),
            },
            vhdx_disks: vec![docker_disk],
            warnings: Vec::new(),
        };
        let plan_docker = state
            .preview_docker_wsl_slim_plan_from_report(&req, &report_docker)
            .unwrap();
        assert!(plan_docker
            .confirmations
            .iter()
            .any(|c| c.key == CONFIRM_WSL_SHUTDOWN_KEY));
        let missing_conf = state
            .execute_software_plan_with_runtime(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan_docker.plan_id.clone(),
                    selected_optional_step_ids: vec!["compact-vhdx-0".to_string()],
                    accepted_confirmation_keys: Vec::new(),
                    task_id: None,
                },
                &q_mgr,
                |_| {},
                &|_| Some(50_000_000_000),
                &|_| {},
                &MockPlanRuntime::ok(),
            )
            .unwrap_err();
        assert_eq!(missing_conf.code, "confirmation_required");

        // Remote blocked Docker + no VHDX -> docker_remote_blocked.
        let report_remote = DockerWslProbeReport {
            probed_at_ms: 1,
            docker: sample_docker_report(false, DockerProbeStatus::BlockedRemote),
            wsl: WslProbeReport {
                status: WslProbeStatus::NoDistributions,
                distros: Vec::new(),
                running_distros: Vec::new(),
                warnings: Vec::new(),
            },
            vhdx_disks: Vec::new(),
            warnings: Vec::new(),
        };
        let err_remote = state
            .preview_docker_wsl_slim_plan_from_report(&req, &report_remote)
            .unwrap_err();
        assert_eq!(err_remote.code, "docker_remote_blocked");
    }

    #[test]
    fn e43b_docker_wsl_slim_daemon_mismatch_and_wsl_stop_failure_zero_backend_calls() {
        let dir = TempDir::new("exec-fail");
        let backend = Arc::new(RecordingBackend::new(2_000_000_000));
        let state =
            build_state_with_backend(&dir.0, Arc::clone(&backend) as Arc<dyn PrivilegedBackend>);
        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();
        let vp = MockVolumeProbe::new(vec![VolumeCandidate::fixed("C:", 50_000_000_000)]);
        let q_mgr = QuarantineManager::new(&guard, &rm, &vp, QuarantineConfig::default());

        let report = DockerWslProbeReport {
            probed_at_ms: 1,
            docker: sample_docker_report(true, DockerProbeStatus::Ready),
            wsl: WslProbeReport {
                status: WslProbeStatus::Ready,
                distros: Vec::new(),
                running_distros: vec!["Ubuntu".to_string()],
                warnings: Vec::new(),
            },
            vhdx_disks: vec![VhdxDiskProbeInfo {
                path: r"C:\Users\RealAlice\AppData\Local\wsl\ubuntu\ext4.vhdx".to_string(),
                volume: Some("C:".to_string()),
                label: "WSL2: Ubuntu".to_string(),
                owner_kind: "wsl_distro".to_string(),
                distro_name: Some("Ubuntu".to_string()),
                is_docker_desktop: false,
                physical_bytes: 5_000_000_000,
                logical_bytes: 10_000_000_000,
            }],
            warnings: Vec::new(),
        };
        let plan = state
            .preview_docker_wsl_slim_plan_from_report(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::DockerWslSlim,
                    volume: "C:".to_string(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: None,
                    options: BTreeMap::new(),
                },
                &report,
            )
            .unwrap();

        let mut rt = MockPlanRuntime::ok();
        rt.verify_err = Some("daemon_id mismatch".to_string());
        rt.wsl_stop_exit = 1;
        rt.wsl_stop_stderr = "failed to terminate".to_string();

        let receipt = state
            .execute_software_plan_with_runtime(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan.plan_id,
                    selected_optional_step_ids: vec![
                        STEP_DOCKER_BUILDER_PRUNE.to_string(),
                        "compact-vhdx-0".to_string(),
                        STEP_HEALTH_CHECK.to_string(),
                    ],
                    accepted_confirmation_keys: Vec::new(),
                    task_id: None,
                },
                &q_mgr,
                |_| {},
                &|_| Some(50_000_000_000),
                &|_| {},
                &rt,
            )
            .unwrap();

        assert_eq!(receipt.overall_status, PlanOverallStatus::Failed);
        assert_eq!(
            backend.exec_calls.load(Ordering::SeqCst),
            0,
            "privileged backend compaction MUST be called 0 times when WSL stop fails"
        );
        // Docker prune command was never invoked due to daemon_id mismatch.
        assert!(rt
            .recorded
            .lock()
            .unwrap()
            .iter()
            .all(|(prog, _, _)| !prog.eq_ignore_ascii_case("docker")));

        let prune_r = receipt
            .steps
            .iter()
            .find(|s| s.step_id == STEP_DOCKER_BUILDER_PRUNE)
            .unwrap();
        assert_eq!(prune_r.status, StepStatus::Failed);
        assert_eq!(
            prune_r.error_code.as_deref(),
            Some("docker_daemon_mismatch")
        );

        let stop_r = receipt
            .steps
            .iter()
            .find(|s| s.step_id == STEP_STOP_WSL)
            .unwrap();
        assert_eq!(stop_r.status, StepStatus::Failed);

        let compact_r = receipt
            .steps
            .iter()
            .find(|s| s.step_id == "compact-vhdx-0")
            .unwrap();
        assert_eq!(compact_r.status, StepStatus::Skipped);
        assert_eq!(
            compact_r.error_code.as_deref(),
            Some("skipped_due_to_prior_failure")
        );

        let settle_r = receipt
            .steps
            .iter()
            .find(|s| s.step_id == PLAN_SETTLE_STEP_ID)
            .unwrap();
        assert_eq!(settle_r.status, StepStatus::Succeeded);
    }

    #[test]
    fn e43b_docker_wsl_slim_happy_path_separates_internal_and_physical_deltas() {
        let dir = TempDir::new("exec-ok");
        let backend = Arc::new(RecordingBackend::new(2_500_000_000));
        let state =
            build_state_with_backend(&dir.0, Arc::clone(&backend) as Arc<dyn PrivilegedBackend>);
        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();
        let vp = MockVolumeProbe::new(vec![VolumeCandidate::fixed("C:", 50_000_000_000)]);
        let q_mgr = QuarantineManager::new(&guard, &rm, &vp, QuarantineConfig::default());

        let report = DockerWslProbeReport {
            probed_at_ms: 1,
            docker: sample_docker_report(true, DockerProbeStatus::Ready),
            wsl: WslProbeReport {
                status: WslProbeStatus::Ready,
                distros: Vec::new(),
                running_distros: vec!["Ubuntu".to_string()],
                warnings: Vec::new(),
            },
            vhdx_disks: vec![VhdxDiskProbeInfo {
                path: r"C:\Users\RealAlice\AppData\Local\wsl\ubuntu\ext4.vhdx".to_string(),
                volume: Some("C:".to_string()),
                label: "WSL2: Ubuntu".to_string(),
                owner_kind: "wsl_distro".to_string(),
                distro_name: Some("Ubuntu".to_string()),
                is_docker_desktop: false,
                physical_bytes: 5_000_000_000,
                logical_bytes: 10_000_000_000,
            }],
            warnings: Vec::new(),
        };
        let plan = state
            .preview_docker_wsl_slim_plan_from_report(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::DockerWslSlim,
                    volume: "C:".to_string(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: None,
                    options: BTreeMap::new(),
                },
                &report,
            )
            .unwrap();

        let rt = MockPlanRuntime::ok();
        let receipt = state
            .execute_software_plan_with_runtime(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan.plan_id,
                    selected_optional_step_ids: vec![
                        STEP_DOCKER_BUILDER_PRUNE.to_string(),
                        "compact-vhdx-0".to_string(),
                        STEP_HEALTH_CHECK.to_string(),
                    ],
                    accepted_confirmation_keys: Vec::new(),
                    task_id: None,
                },
                &q_mgr,
                |_| {},
                &|_| Some(50_000_000_000),
                &|_| {},
                &rt,
            )
            .unwrap();

        assert_eq!(receipt.overall_status, PlanOverallStatus::Succeeded);
        assert_eq!(backend.exec_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            receipt.space_delta.internal_reclaimed_bytes,
            Some(1_500_000_000)
        );
        assert_eq!(
            receipt.space_delta.target_physical_delta.bytes,
            Some(-2_500_000_000)
        );

        let recorded = rt.recorded.lock().unwrap();
        assert_eq!(recorded[0].0, "docker");
        assert!(recorded[0].1.starts_with(&[
            "--context".to_string(),
            "desktop-linux".to_string(),
            "builder".to_string(),
            "prune".to_string(),
        ]));
        assert!(recorded[0].2.contains(&"DOCKER_HOST".to_string()));
        assert_eq!(recorded[1].1, vec!["--terminate", "Ubuntu"]);

        let sent = backend.executed_templates.lock().unwrap();
        assert!(matches!(
            sent[0],
            CommandTemplate::CompactVhdx {
                shutdown_wsl_first: false,
                ..
            }
        ));
    }
}
