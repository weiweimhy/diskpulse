//! Desktop-side controlled autopilot schedule CRUD, execution history, periodic scheduler hook,
//! and optional Opt-in normal-user Windows Task Scheduler (`\DiskPulse\Schedule-<id>`,
//! `TASK_RUNLEVEL_LUA`) integration (`E6.5b`, Spec 10 §7.2 & §9.1).
//!
//! Security & safety invariants:
//! 1. **Normal-privilege interactive user only**: NEVER delegates scheduled execution to
//!    `DiskPulseSvc.exe` (`LocalSystem`) or `diskpulse-helper.exe`.
//! 2. **Single source of truth**: Every schedule validation, SHA-256 `policy_fingerprint`,
//!    narrow whitelist, scale/headroom circuit breaker, and unattended RM conservative skip runs
//!    through `core_actions::autopilot`.
//! 3. **Cross-process concurrency safety**: Acquires `<data_dir>/autopilot.lock` via
//!    [`AutopilotFileLock`] before recovery or schedule runs; busy lock skips quietly in the
//!    background scheduler and returns structured `autopilot_lock_busy` on manual trigger.
//! 4. **Opt-in zero-residue OS Task Scheduler**: Tasks live strictly under `\DiskPulse\Schedule-<id>`
//!    with `TASK_LOGON_INTERACTIVE_TOKEN` + `TASK_RUNLEVEL_LUA` (NEVER highest/SYSTEM), invoking
//!    sibling `diskpulse-cli.exe` with locked `--dry-run` or `--apply --confirm-policy-hash <hash>`.
//!    Unregistering or deleting a schedule deletes the task and removes empty `\DiskPulse`.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use core_actions::{
    build_validated_autopilot_schedule, compute_next_run_at_ms, discover_onedrive_sync_roots,
    evaluate_autopilot_run, evaluate_onedrive_tree_candidates, execute_onedrive_dehydrate,
    generate_autopilot_run_id, generate_autopilot_schedule_id, is_reparse_point, is_schedule_due,
    is_valid_autopilot_identifier, path_requires_elevation_for_mutation,
    verify_schedule_policy_integrity, ActionError, AutopilotCandidate, AutopilotCandidateKind,
    AutopilotEvaluationReport, AutopilotEvaluationRequest, AutopilotFileLock, AutopilotLedgerStore,
    AutopilotLedgerSummary, AutopilotRunCompletion, AutopilotRunFilter, AutopilotRunMode,
    AutopilotRunRecord, AutopilotRunStatus, AutopilotRunTriggerSource, AutopilotScheduleConfig,
    AutopilotScheduleDraft, AutopilotScheduleKind, AutopilotScheduleMode, AutopilotScheduleRecord,
    LockCheckMode, LockCheckOptions, LockInspector, NewAutopilotRun, OneDriveDehydrateRequest,
    OneDriveDiscoveryOptions, OneDriveFileOutcomeStatus, OneDriveSyncRootInfo,
    OneDriveTreeFileInput, PathGuard, QuarantineConfig, QuarantineLocationMode, QuarantineManager,
    QuarantineModePolicy, QuarantineMoveOptions, QuarantineStore, VolumeProbe,
    WindowsRestartManager, WindowsVolumeProbe, AUTOPILOT_DEFAULT_INTERVAL_HOURS,
    AUTOPILOT_DEFAULT_ITEMS, AUTOPILOT_DEFAULT_RECLAIM_BYTES, AUTOPILOT_DEFAULT_SCHEDULE_MODE,
    AUTOPILOT_MAX_SCHEDULE_ID_LEN, DEFAULT_ONEDRIVE_MIN_FILE_BYTES,
};
use core_mft::{decode_tree_binary, is_name_surrogate_reparse_tag, DirectoryTree};
use core_protocol::{normalize_path_for_hash, normalize_volume, BackendKind, CancelToken};
use core_rules::{
    discover_dormant_artifacts, ArtifactConfidence, DormantDiscoveryConfig, EnvContext,
    MatchOrigin, ProjectEcosystem, ProtectedBlacklist, RiskLevel,
};
use diskpulse_service::CLI_EXE_NAME;
use serde::{Deserialize, Serialize};

use crate::dto::{is_path_ignored, CommandError};
use crate::notifier::{DesktopNotificationRequest, DesktopNotificationSeverity};
use crate::state::DesktopState;

/// Fixed Task Scheduler folder name for Opt-in user-level tasks (`\DiskPulse`, Spec 10 §7.2).
pub const AUTOPILOT_OS_TASK_FOLDER_NAME: &str = "DiskPulse";
/// Fixed Task Scheduler folder path (`\DiskPulse`).
pub const AUTOPILOT_OS_TASK_FOLDER_PATH: &str = r"\DiskPulse";
/// Fixed task name prefix (`Schedule-<id>`).
pub const AUTOPILOT_OS_TASK_NAME_PREFIX: &str = "Schedule-";
/// Strictly enforced Windows Task Scheduler run level (normal interactive user, NEVER highest/SYSTEM).
pub const AUTOPILOT_OS_TASK_RUN_LEVEL: &str = "TASK_RUNLEVEL_LUA";

/// Formats and validates the OS Task Scheduler leaf name `Schedule-<id>`.
pub fn format_os_task_name(schedule_id: &str) -> Result<String, CommandError> {
    let trimmed = schedule_id.trim();
    if !is_valid_autopilot_identifier(trimmed, AUTOPILOT_MAX_SCHEDULE_ID_LEN) {
        return Err(CommandError::new(
            "invalid_request",
            format!("非法定时策略 schedule_id '{schedule_id}'，无法映射计划任务名"),
        ));
    }
    Ok(format!("{AUTOPILOT_OS_TASK_NAME_PREFIX}{trimmed}"))
}

/// Formats and validates the full OS Task Scheduler path `\DiskPulse\Schedule-<id>`.
pub fn format_os_task_full_path(schedule_id: &str) -> Result<String, CommandError> {
    let leaf = format_os_task_name(schedule_id)?;
    Ok(format!(r"{AUTOPILOT_OS_TASK_FOLDER_PATH}\{leaf}"))
}

/// Builds the exact CLI argument list for a schedule's read-only dry-run invocation.
pub fn build_cli_dry_run_args(schedule_id: &str) -> String {
    format!("schedule run --id {} --dry-run --json", schedule_id.trim())
}

/// Builds the exact CLI argument list for an `auto_execute` schedule bound to `policy_fingerprint`.
pub fn build_cli_apply_args(schedule_id: &str, policy_fingerprint: &str) -> String {
    format!(
        "schedule run --id {} --apply --confirm-policy-hash {} --json",
        schedule_id.trim(),
        policy_fingerprint.trim()
    )
}

/// Builds the exact CLI arguments invoked by Windows Task Scheduler for `schedule` (Spec 10 §7.2).
pub fn build_os_task_cli_args(schedule: &AutopilotScheduleRecord) -> String {
    match schedule.mode {
        AutopilotScheduleMode::PreflightOnly => build_cli_dry_run_args(&schedule.schedule_id),
        AutopilotScheduleMode::AutoExecute => {
            build_cli_apply_args(&schedule.schedule_id, &schedule.policy_fingerprint)
        }
    }
}

/// Locates sibling `diskpulse-cli.exe` beside `diskpulse.exe` (rejecting symlinks/reparse points).
pub fn resolve_cli_executable(override_path: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = override_path {
        if p.is_file() && !is_reparse_point(p).unwrap_or(true) {
            return Some(p.to_path_buf());
        }
        return None;
    }

    let exe = std::env::current_exe().ok()?;
    if let Some(dir) = exe.parent() {
        let sibling = dir.join(CLI_EXE_NAME);
        if sibling.is_file() && !is_reparse_point(&sibling).unwrap_or(true) {
            return Some(sibling);
        }
    }

    #[cfg(debug_assertions)]
    {
        for ancestor in exe.ancestors().skip(1).take(8) {
            for profile in ["debug", "release"] {
                let candidate = ancestor.join("target").join(profile).join(CLI_EXE_NAME);
                if candidate.is_file() && !is_reparse_point(&candidate).unwrap_or(true) {
                    return Some(candidate);
                }
                let direct = ancestor.join(profile).join(CLI_EXE_NAME);
                if direct.is_file() && !is_reparse_point(&direct).unwrap_or(true) {
                    return Some(direct);
                }
            }
        }
    }

    None
}

/// Verified parameters handed to [`OsTaskScheduler::register_task`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsTaskRegistrationSpec {
    pub schedule_id: String,
    pub task_name: String,
    pub task_full_path: String,
    pub description: String,
    pub cli_exe_path: PathBuf,
    pub working_dir: PathBuf,
    pub arguments: String,
    pub interval_hours: u32,
    pub enabled: bool,
    /// Always `"TASK_RUNLEVEL_LUA"` (normal interactive user, NEVER highest/SYSTEM).
    pub run_level: String,
}

/// Pluggable current-user Windows Task Scheduler controller (production COM `ITaskService` vs test mock).
pub trait OsTaskScheduler: Send + Sync {
    fn is_supported(&self) -> bool;
    fn register_task(&self, spec: &OsTaskRegistrationSpec) -> Result<(), CommandError>;
    /// Deletes `\DiskPulse\Schedule-<id>` (and removes empty `\DiskPulse` folder).
    /// Returns `Ok(true)` if an existing task was deleted, `Ok(false)` if already absent.
    fn unregister_task(&self, schedule_id: &str) -> Result<bool, CommandError>;
    fn is_task_registered(&self, schedule_id: &str) -> Result<bool, CommandError>;
}

/// Production Windows Task Scheduler 2.0 COM implementation (normal-user `TASK_RUNLEVEL_LUA` only).
#[derive(Debug, Default)]
pub struct WindowsTaskScheduler;

impl OsTaskScheduler for WindowsTaskScheduler {
    fn is_supported(&self) -> bool {
        cfg!(windows)
    }

    fn register_task(&self, spec: &OsTaskRegistrationSpec) -> Result<(), CommandError> {
        if spec.run_level != AUTOPILOT_OS_TASK_RUN_LEVEL {
            return Err(CommandError::new(
                "guard_blocked",
                format!("拒绝注册非普通用户权限计划任务（必须为 {AUTOPILOT_OS_TASK_RUN_LEVEL}）"),
            ));
        }
        #[cfg(windows)]
        {
            let spec_owned = spec.clone();
            let handle = std::thread::Builder::new()
                .name("diskpulse-task-scheduler-reg".to_string())
                .spawn(move || win32_register_user_task_sta(&spec_owned))
                .map_err(|err| {
                    CommandError::with_detail(
                        "internal_error",
                        "创建 Windows Task Scheduler STA 线程失败",
                        err.to_string(),
                    )
                })?;
            handle.join().map_err(|_| {
                CommandError::new("internal_error", "Windows Task Scheduler STA 线程异常中止")
            })?
        }
        #[cfg(not(windows))]
        {
            let _ = spec;
            Err(CommandError::new(
                "unsupported_platform",
                "仅 Windows 平台支持任务计划程序集成",
            ))
        }
    }

    fn unregister_task(&self, schedule_id: &str) -> Result<bool, CommandError> {
        let task_name = format_os_task_name(schedule_id)?;
        #[cfg(windows)]
        {
            let handle = std::thread::Builder::new()
                .name("diskpulse-task-scheduler-unreg".to_string())
                .spawn(move || win32_unregister_user_task_sta(&task_name))
                .map_err(|err| {
                    CommandError::with_detail(
                        "internal_error",
                        "创建 Windows Task Scheduler STA 线程失败",
                        err.to_string(),
                    )
                })?;
            handle.join().map_err(|_| {
                CommandError::new("internal_error", "Windows Task Scheduler STA 线程异常中止")
            })?
        }
        #[cfg(not(windows))]
        {
            let _ = task_name;
            Ok(false)
        }
    }

    fn is_task_registered(&self, schedule_id: &str) -> Result<bool, CommandError> {
        let task_name = format_os_task_name(schedule_id)?;
        #[cfg(windows)]
        {
            let handle = std::thread::Builder::new()
                .name("diskpulse-task-scheduler-query".to_string())
                .spawn(move || win32_is_user_task_registered_sta(&task_name))
                .map_err(|err| {
                    CommandError::with_detail(
                        "internal_error",
                        "创建 Windows Task Scheduler STA 线程失败",
                        err.to_string(),
                    )
                })?;
            handle.join().map_err(|_| {
                CommandError::new("internal_error", "Windows Task Scheduler STA 线程异常中止")
            })?
        }
        #[cfg(not(windows))]
        {
            let _ = task_name;
            Ok(false)
        }
    }
}

/// Deterministic in-memory [`OsTaskScheduler`] mock for unit & integration tests (zero OS side effects).
#[derive(Debug, Default)]
pub struct MockOsTaskScheduler {
    tasks: Mutex<std::collections::HashMap<String, OsTaskRegistrationSpec>>,
}

impl MockOsTaskScheduler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> Vec<OsTaskRegistrationSpec> {
        self.tasks
            .lock()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn get(&self, schedule_id: &str) -> Option<OsTaskRegistrationSpec> {
        self.tasks
            .lock()
            .ok()
            .and_then(|g| g.get(schedule_id).cloned())
    }
}

impl OsTaskScheduler for MockOsTaskScheduler {
    fn is_supported(&self) -> bool {
        true
    }

    fn register_task(&self, spec: &OsTaskRegistrationSpec) -> Result<(), CommandError> {
        if spec.run_level != AUTOPILOT_OS_TASK_RUN_LEVEL {
            return Err(CommandError::new(
                "guard_blocked",
                format!("must use {AUTOPILOT_OS_TASK_RUN_LEVEL}"),
            ));
        }
        let mut guard = self.tasks.lock().map_err(|_| {
            CommandError::new("internal_error", "MockOsTaskScheduler lock poisoned")
        })?;
        guard.insert(spec.schedule_id.clone(), spec.clone());
        Ok(())
    }

    fn unregister_task(&self, schedule_id: &str) -> Result<bool, CommandError> {
        let mut guard = self.tasks.lock().map_err(|_| {
            CommandError::new("internal_error", "MockOsTaskScheduler lock poisoned")
        })?;
        Ok(guard.remove(schedule_id).is_some())
    }

    fn is_task_registered(&self, schedule_id: &str) -> Result<bool, CommandError> {
        let guard = self.tasks.lock().map_err(|_| {
            CommandError::new("internal_error", "MockOsTaskScheduler lock poisoned")
        })?;
        Ok(guard.contains_key(schedule_id))
    }
}

#[cfg(windows)]
struct ComStaGuard;

#[cfg(windows)]
impl Drop for ComStaGuard {
    fn drop(&mut self) {
        // SAFETY: Paired with `CoInitializeEx` on the same dedicated STA thread.
        unsafe {
            windows::Win32::System::Com::CoUninitialize();
        }
    }
}

#[cfg(windows)]
fn win32_connect_task_service() -> Result<
    (
        ComStaGuard,
        windows::Win32::System::TaskScheduler::ITaskService,
    ),
    CommandError,
> {
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED,
        COINIT_DISABLE_OLE1DDE,
    };
    use windows::Win32::System::TaskScheduler::{ITaskService, TaskScheduler};
    use windows::Win32::System::Variant::VARIANT;

    // SAFETY: Runs on a dedicated thread created specifically for this Task Scheduler call.
    unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) }
        .ok()
        .map_err(|err| {
            CommandError::with_detail(
                "os_task_scheduler_failed",
                "初始化 COM STA 失败",
                err.to_string(),
            )
        })?;
    let sta_guard = ComStaGuard;

    // SAFETY: Standard COM activation of local Task Scheduler 2.0 service.
    let service: ITaskService =
        unsafe { CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER) }.map_err(|err| {
            CommandError::with_detail(
                "os_task_scheduler_failed",
                "创建 ITaskService 实例失败",
                err.to_string(),
            )
        })?;

    let empty = VARIANT::default();
    // SAFETY: Empty VARIANTs connect to the local machine as the current interactive user.
    unsafe { service.Connect(&empty, &empty, &empty, &empty) }.map_err(|err| {
        CommandError::with_detail(
            "os_task_scheduler_failed",
            "连接 Windows 任务计划程序服务失败",
            err.to_string(),
        )
    })?;

    Ok((sta_guard, service))
}

#[cfg(windows)]
fn is_win32_not_found_hresult(err: &windows::core::Error) -> bool {
    let code = err.code().0 as u32;
    // ERROR_FILE_NOT_FOUND (0x80070002) or ERROR_PATH_NOT_FOUND (0x80070003)
    code == 0x8007_0002 || code == 0x8007_0003
}

#[cfg(windows)]
fn format_iso8601_utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    // Civil date conversion (Howard Hinnant's algorithm) for ISO-8601 StartBoundary.
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(windows)]
fn win32_register_user_task_sta(spec: &OsTaskRegistrationSpec) -> Result<(), CommandError> {
    use windows::core::{Interface, BSTR};
    use windows::Win32::Foundation::{VARIANT_FALSE, VARIANT_TRUE};
    use windows::Win32::System::TaskScheduler::{
        IExecAction, ITimeTrigger, TASK_ACTION_EXEC, TASK_CREATE_OR_UPDATE,
        TASK_INSTANCES_IGNORE_NEW, TASK_LOGON_INTERACTIVE_TOKEN, TASK_RUNLEVEL_LUA,
        TASK_TRIGGER_TIME,
    };
    use windows::Win32::System::Variant::VARIANT;

    let (_sta, service) = win32_connect_task_service()?;
    let empty = VARIANT::default();

    // SAFETY: Standard COM Task Scheduler 2.0 folder lookup / creation for `\DiskPulse`.
    let root = unsafe { service.GetFolder(&BSTR::from(r"\")) }.map_err(|err| {
        CommandError::with_detail(
            "os_task_scheduler_failed",
            "打开计划任务根目录失败",
            err.to_string(),
        )
    })?;
    let folder = match unsafe { root.GetFolder(&BSTR::from(AUTOPILOT_OS_TASK_FOLDER_NAME)) } {
        Ok(f) => f,
        Err(_) => unsafe { root.CreateFolder(&BSTR::from(AUTOPILOT_OS_TASK_FOLDER_NAME), &empty) }
            .map_err(|err| {
                CommandError::with_detail(
                    "os_task_scheduler_failed",
                    "创建 \\DiskPulse 计划任务目录失败",
                    err.to_string(),
                )
            })?,
    };

    let task_def = unsafe { service.NewTask(0) }.map_err(|err| {
        CommandError::with_detail(
            "os_task_scheduler_failed",
            "创建 ITaskDefinition 失败",
            err.to_string(),
        )
    })?;

    if let Ok(reg_info) = unsafe { task_def.RegistrationInfo() } {
        let _ = unsafe { reg_info.SetAuthor(&BSTR::from("DiskPulse")) };
        let _ = unsafe { reg_info.SetDescription(&BSTR::from(spec.description.as_str())) };
    }

    // Hard security invariant (Spec 10 §7.2): normal interactive user `TASK_RUNLEVEL_LUA` ONLY!
    let principal = unsafe { task_def.Principal() }.map_err(|err| {
        CommandError::with_detail(
            "os_task_scheduler_failed",
            "获取任务 Principal 失败",
            err.to_string(),
        )
    })?;
    unsafe { principal.SetLogonType(TASK_LOGON_INTERACTIVE_TOKEN) }.map_err(|err| {
        CommandError::with_detail(
            "os_task_scheduler_failed",
            "设置交互用户登录类型失败",
            err.to_string(),
        )
    })?;
    unsafe { principal.SetRunLevel(TASK_RUNLEVEL_LUA) }.map_err(|err| {
        CommandError::with_detail(
            "os_task_scheduler_failed",
            "设置 TASK_RUNLEVEL_LUA 失败",
            err.to_string(),
        )
    })?;

    let settings = unsafe { task_def.Settings() }.map_err(|err| {
        CommandError::with_detail(
            "os_task_scheduler_failed",
            "获取任务 Settings 失败",
            err.to_string(),
        )
    })?;
    let enabled_flag = if spec.enabled {
        VARIANT_TRUE
    } else {
        VARIANT_FALSE
    };
    let _ = unsafe { settings.SetEnabled(enabled_flag) };
    let _ = unsafe { settings.SetStartWhenAvailable(VARIANT_TRUE) };
    let _ = unsafe { settings.SetDisallowStartIfOnBatteries(VARIANT_FALSE) };
    let _ = unsafe { settings.SetStopIfGoingOnBatteries(VARIANT_FALSE) };
    let _ = unsafe { settings.SetAllowDemandStart(VARIANT_TRUE) };
    let _ = unsafe { settings.SetMultipleInstances(TASK_INSTANCES_IGNORE_NEW) };

    let triggers = unsafe { task_def.Triggers() }.map_err(|err| {
        CommandError::with_detail(
            "os_task_scheduler_failed",
            "获取任务 Triggers 失败",
            err.to_string(),
        )
    })?;
    let trigger = unsafe { triggers.Create(TASK_TRIGGER_TIME) }.map_err(|err| {
        CommandError::with_detail(
            "os_task_scheduler_failed",
            "创建定时触发器失败",
            err.to_string(),
        )
    })?;
    let time_trigger: ITimeTrigger = trigger.cast().map_err(|err| {
        CommandError::with_detail(
            "os_task_scheduler_failed",
            "转换 ITimeTrigger 失败",
            err.to_string(),
        )
    })?;
    let _ = unsafe { time_trigger.SetEnabled(enabled_flag) };
    let _ = unsafe { time_trigger.SetStartBoundary(&BSTR::from(format_iso8601_utc_now())) };
    if let Ok(rep) = unsafe { time_trigger.Repetition() } {
        let interval = format!("PT{}H", spec.interval_hours.max(1));
        let _ = unsafe { rep.SetInterval(&BSTR::from(interval)) };
    }

    let actions = unsafe { task_def.Actions() }.map_err(|err| {
        CommandError::with_detail(
            "os_task_scheduler_failed",
            "获取任务 Actions 失败",
            err.to_string(),
        )
    })?;
    let action = unsafe { actions.Create(TASK_ACTION_EXEC) }.map_err(|err| {
        CommandError::with_detail(
            "os_task_scheduler_failed",
            "创建执行动作失败",
            err.to_string(),
        )
    })?;
    let exec_action: IExecAction = action.cast().map_err(|err| {
        CommandError::with_detail(
            "os_task_scheduler_failed",
            "转换 IExecAction 失败",
            err.to_string(),
        )
    })?;
    let exe_str = spec.cli_exe_path.to_string_lossy().to_string();
    let work_str = spec.working_dir.to_string_lossy().to_string();
    unsafe { exec_action.SetPath(&BSTR::from(exe_str)) }.map_err(|err| {
        CommandError::with_detail(
            "os_task_scheduler_failed",
            "设置 diskpulse-cli.exe 路径失败",
            err.to_string(),
        )
    })?;
    unsafe { exec_action.SetArguments(&BSTR::from(spec.arguments.as_str())) }.map_err(|err| {
        CommandError::with_detail(
            "os_task_scheduler_failed",
            "设置计划任务参数失败",
            err.to_string(),
        )
    })?;
    let _ = unsafe { exec_action.SetWorkingDirectory(&BSTR::from(work_str)) };

    unsafe {
        folder.RegisterTaskDefinition(
            &BSTR::from(spec.task_name.as_str()),
            &task_def,
            TASK_CREATE_OR_UPDATE.0,
            &empty,
            &empty,
            TASK_LOGON_INTERACTIVE_TOKEN,
            &empty,
        )
    }
    .map_err(|err| {
        CommandError::with_detail(
            "os_task_scheduler_failed",
            format!("注册计划任务 {} 失败", spec.task_full_path),
            err.to_string(),
        )
    })?;

    Ok(())
}

#[cfg(windows)]
fn win32_unregister_user_task_sta(task_name: &str) -> Result<bool, CommandError> {
    use windows::core::BSTR;

    let (_sta, service) = win32_connect_task_service()?;
    let root = unsafe { service.GetFolder(&BSTR::from(r"\")) }.map_err(|err| {
        CommandError::with_detail(
            "os_task_scheduler_failed",
            "打开计划任务根目录失败",
            err.to_string(),
        )
    })?;

    let folder = match unsafe { root.GetFolder(&BSTR::from(AUTOPILOT_OS_TASK_FOLDER_NAME)) } {
        Ok(f) => f,
        Err(err) if is_win32_not_found_hresult(&err) => return Ok(false),
        Err(err) => {
            return Err(CommandError::with_detail(
                "os_task_scheduler_failed",
                "打开 \\DiskPulse 计划任务目录失败",
                err.to_string(),
            ));
        }
    };

    let deleted = match unsafe { folder.DeleteTask(&BSTR::from(task_name), 0) } {
        Ok(()) => true,
        Err(err) if is_win32_not_found_hresult(&err) => false,
        Err(err) => {
            return Err(CommandError::with_detail(
                "os_task_scheduler_failed",
                format!("删除计划任务 \\DiskPulse\\{task_name} 失败"),
                err.to_string(),
            ));
        }
    };

    // Zero-residue cleanup: remove `\DiskPulse` folder once no tasks remain inside it.
    if let Ok(tasks) = unsafe { folder.GetTasks(0) } {
        if unsafe { tasks.Count() }.unwrap_or(1) == 0 {
            let _ = unsafe { root.DeleteFolder(&BSTR::from(AUTOPILOT_OS_TASK_FOLDER_NAME), 0) };
        }
    }

    Ok(deleted)
}

#[cfg(windows)]
fn win32_is_user_task_registered_sta(task_name: &str) -> Result<bool, CommandError> {
    use windows::core::BSTR;

    let (_sta, service) = win32_connect_task_service()?;
    let root = unsafe { service.GetFolder(&BSTR::from(r"\")) }.map_err(|err| {
        CommandError::with_detail(
            "os_task_scheduler_failed",
            "打开计划任务根目录失败",
            err.to_string(),
        )
    })?;
    let folder = match unsafe { root.GetFolder(&BSTR::from(AUTOPILOT_OS_TASK_FOLDER_NAME)) } {
        Ok(f) => f,
        Err(err) if is_win32_not_found_hresult(&err) => return Ok(false),
        Err(err) => {
            return Err(CommandError::with_detail(
                "os_task_scheduler_failed",
                "查询 \\DiskPulse 计划任务目录失败",
                err.to_string(),
            ));
        }
    };
    match unsafe { folder.GetTask(&BSTR::from(task_name)) } {
        Ok(_) => Ok(true),
        Err(err) if is_win32_not_found_hresult(&err) => Ok(false),
        Err(err) => Err(CommandError::with_detail(
            "os_task_scheduler_failed",
            "查询计划任务状态失败",
            err.to_string(),
        )),
    }
}

// ---------------------------------------------------------------------------
// Desktop Tauri IPC DTOs (Spec 10 §7.2 & §9.1)
// ---------------------------------------------------------------------------

/// Enriched autopilot schedule item returned to SettingsPage (`list_autopilot_schedules` / `save_autopilot_schedule`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutopilotScheduleItemDto {
    pub schedule_id: String,
    pub name: String,
    pub volume: String,
    pub schedule_kind: AutopilotScheduleKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub playbook_id: Option<String>,
    pub mode: AutopilotScheduleMode,
    pub enabled: bool,
    pub interval_hours: u32,
    pub max_reclaim_bytes: u64,
    pub max_items: u32,
    pub config: AutopilotScheduleConfig,
    pub config_json: String,
    pub policy_fingerprint: String,
    pub os_task_registered: bool,
    pub os_task_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_run_at_ms: Option<i64>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub cli_dry_run_command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_apply_command: Option<String>,
}

impl AutopilotScheduleItemDto {
    pub fn from_record(rec: AutopilotScheduleRecord) -> Self {
        let config: AutopilotScheduleConfig =
            serde_json::from_str(&rec.config_json).unwrap_or_default();
        let os_task_path = format_os_task_full_path(&rec.schedule_id).unwrap_or_else(|_| {
            format!(
                r"{AUTOPILOT_OS_TASK_FOLDER_PATH}\Schedule-{}",
                rec.schedule_id
            )
        });
        let cli_dry_run_command = format!(
            "{CLI_EXE_NAME} {}",
            build_cli_dry_run_args(&rec.schedule_id)
        );
        let cli_apply_command = if rec.mode == AutopilotScheduleMode::AutoExecute
            && !rec.schedule_kind.is_preflight_only_enforced()
        {
            Some(format!(
                "{CLI_EXE_NAME} {}",
                build_cli_apply_args(&rec.schedule_id, &rec.policy_fingerprint)
            ))
        } else {
            None
        };
        Self {
            schedule_id: rec.schedule_id,
            name: rec.name,
            volume: rec.volume,
            schedule_kind: rec.schedule_kind,
            playbook_id: rec.playbook_id,
            mode: rec.mode,
            enabled: rec.enabled,
            interval_hours: rec.interval_hours,
            max_reclaim_bytes: rec.max_reclaim_bytes,
            max_items: rec.max_items,
            config,
            config_json: rec.config_json,
            policy_fingerprint: rec.policy_fingerprint,
            os_task_registered: rec.os_task_registered,
            os_task_path,
            last_run_at_ms: rec.last_run_at_ms,
            next_run_at_ms: rec.next_run_at_ms,
            created_at_ms: rec.created_at_ms,
            updated_at_ms: rec.updated_at_ms,
            cli_dry_run_command,
            cli_apply_command,
        }
    }
}

/// Request payload for `list_autopilot_schedules`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListAutopilotSchedulesRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    #[serde(default)]
    pub enabled_only: bool,
}

/// Response payload for `list_autopilot_schedules`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutopilotScheduleListDto {
    pub schedules: Vec<AutopilotScheduleItemDto>,
    pub summary: AutopilotLedgerSummary,
    pub cli_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_exe_path: Option<String>,
    pub task_scheduler_supported: bool,
    pub preflight_cli_example: String,
}

/// Request payload for `save_autopilot_schedule` (create or update).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveAutopilotScheduleRequest {
    /// Omit or pass empty to generate a new `sched-...` identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_id: Option<String>,
    pub name: String,
    pub volume: String,
    pub schedule_kind: AutopilotScheduleKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub playbook_id: Option<String>,
    #[serde(default = "default_mode")]
    pub mode: AutopilotScheduleMode,
    /// Must be `true` when saving `mode == "auto_execute"`.
    #[serde(default)]
    pub confirm_autopilot_auto_execute: bool,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_interval")]
    pub interval_hours: u32,
    #[serde(default = "default_reclaim_bytes")]
    pub max_reclaim_bytes: u64,
    #[serde(default = "default_items")]
    pub max_items: u32,
    #[serde(default)]
    pub config: AutopilotScheduleConfig,
}

const fn default_mode() -> AutopilotScheduleMode {
    AUTOPILOT_DEFAULT_SCHEDULE_MODE
}
const fn default_interval() -> u32 {
    AUTOPILOT_DEFAULT_INTERVAL_HOURS
}
const fn default_reclaim_bytes() -> u64 {
    AUTOPILOT_DEFAULT_RECLAIM_BYTES
}
const fn default_items() -> u32 {
    AUTOPILOT_DEFAULT_ITEMS
}

/// Response payload for `delete_autopilot_schedule`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteAutopilotScheduleResponseDto {
    pub schedule_id: String,
    pub deleted: bool,
    pub os_task_removed: bool,
}

/// Request payload for `run_autopilot_schedule_now`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunAutopilotScheduleNowRequest {
    pub schedule_id: String,
    /// Defaults to `dry_run`. Passing `auto_execute` requires matching `confirm_policy_hash`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_mode: Option<AutopilotRunMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_policy_hash: Option<String>,
}

/// Response payload for `run_autopilot_schedule_now` and individual periodic scheduler executions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutopilotRunExecutionDto {
    pub run: AutopilotRunRecord,
    pub evaluation: AutopilotEvaluationReport,
    pub executed_items: usize,
    pub failed_items: usize,
    pub warnings: Vec<String>,
}

/// Request payload for `list_autopilot_runs`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListAutopilotRunsRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger_source: Option<AutopilotRunTriggerSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<AutopilotRunMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<AutopilotRunStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<usize>,
}

/// Paginated response payload for `list_autopilot_runs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutopilotRunListDto {
    pub items: Vec<AutopilotRunRecord>,
    pub summary: AutopilotLedgerSummary,
    pub total_count: usize,
    pub has_more: bool,
}

/// Request payload for `sync_autopilot_os_task` (Opt-in register or unregister).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncAutopilotOsTaskRequest {
    pub schedule_id: String,
    pub register: bool,
}

/// Response payload for `sync_autopilot_os_task`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncAutopilotOsTaskResponseDto {
    pub schedule: AutopilotScheduleItemDto,
    pub os_task_path: String,
    pub registered: bool,
    pub command_preview: String,
    pub run_level: String,
}

/// Event payload emitted on `"autopilot-schedule-run"` when `diskpulse-sentinel-scheduler`
/// finishes one or more due autopilot schedule runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutopilotScheduledRunEventDto {
    pub checked_at_ms: i64,
    pub executed_count: usize,
    pub runs: Vec<AutopilotRunRecord>,
}

/// Injectable execution dependencies for deterministic desktop autopilot tests.
pub(crate) struct AutopilotExecDeps<'a> {
    pub lock_inspector: &'a dyn LockInspector,
    pub volume_probe: &'a dyn VolumeProbe,
    pub sync_roots: &'a [OneDriveSyncRootInfo],
    pub quarantine_cross_drive_root_override: Option<PathBuf>,
    pub now_ms: i64,
}

fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn map_action_err(err: ActionError) -> CommandError {
    CommandError::new(err.code(), err.to_string())
}

impl DesktopState {
    /// Lists all configured autopilot schedules along with summary counts and CLI availability.
    pub fn list_autopilot_schedules(
        &self,
        req: &ListAutopilotSchedulesRequest,
    ) -> Result<AutopilotScheduleListDto, CommandError> {
        let cli_override = self.cli_exe_override();
        let cli_exe = resolve_cli_executable(cli_override.as_deref());
        let task_scheduler = self.os_task_scheduler();
        let store =
            AutopilotLedgerStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;

        let vol_filter = match req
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
        let records = store
            .list_schedules(vol_filter.as_deref(), req.enabled_only)
            .map_err(map_action_err)?;
        let summary = store.summary().map_err(map_action_err)?;
        let schedules = records
            .into_iter()
            .map(AutopilotScheduleItemDto::from_record)
            .collect();

        Ok(AutopilotScheduleListDto {
            schedules,
            summary,
            cli_available: cli_exe.is_some(),
            cli_exe_path: cli_exe.map(|p| p.display().to_string()),
            task_scheduler_supported: task_scheduler.is_supported(),
            preflight_cli_example: format!(
                "{CLI_EXE_NAME} preflight --volume C: --profile all --format markdown --redact-paths"
            ),
        })
    }

    /// Creates or updates a controlled autopilot schedule, enforcing default `preflight_only`,
    /// `confirm_autopilot_auto_execute`, clamped limits, canonical `config_json`, and SHA-256
    /// `policy_fingerprint`. If an existing schedule had an OS Task registered and its policy
    /// changed (or was disabled), keeps the OS Task in sync cleanly.
    pub fn save_autopilot_schedule(
        &self,
        req: &SaveAutopilotScheduleRequest,
    ) -> Result<AutopilotScheduleItemDto, CommandError> {
        self.save_autopilot_schedule_at(req, current_unix_ms())
    }

    pub(crate) fn save_autopilot_schedule_at(
        &self,
        req: &SaveAutopilotScheduleRequest,
        now_ms: i64,
    ) -> Result<AutopilotScheduleItemDto, CommandError> {
        let _write_guard = self
            .action_write_lock()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "action_write_lock poisoned"))?;

        let mut store =
            AutopilotLedgerStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;

        let schedule_id = req
            .schedule_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(generate_autopilot_schedule_id);

        let existing = store.get_schedule(&schedule_id).map_err(map_action_err)?;
        let prev_os_task_registered = existing.as_ref().is_some_and(|e| e.os_task_registered);
        let prev_last_run = existing.as_ref().and_then(|e| e.last_run_at_ms);

        let draft = AutopilotScheduleDraft {
            schedule_id: schedule_id.clone(),
            name: req.name.clone(),
            volume: req.volume.clone(),
            schedule_kind: req.schedule_kind,
            playbook_id: req.playbook_id.clone(),
            mode: req.mode,
            confirm_autopilot_auto_execute: req.confirm_autopilot_auto_execute,
            enabled: req.enabled,
            interval_hours: req.interval_hours,
            max_reclaim_bytes: req.max_reclaim_bytes,
            max_items: req.max_items,
            config: req.config.clone(),
            os_task_registered: prev_os_task_registered,
            last_run_at_ms: prev_last_run,
            next_run_at_ms: if req.enabled {
                Some(compute_next_run_at_ms(
                    req.interval_hours.clamp(
                        core_actions::AUTOPILOT_MIN_INTERVAL_HOURS,
                        core_actions::AUTOPILOT_MAX_INTERVAL_HOURS,
                    ),
                    prev_last_run.unwrap_or(now_ms),
                ))
            } else {
                None
            },
            now_ms: Some(now_ms),
        };

        let mut validated = build_validated_autopilot_schedule(&draft).map_err(map_action_err)?;
        let mut record = store.upsert_schedule(&validated).map_err(map_action_err)?;

        // If an OS task was previously registered, re-sync its arguments/fingerprint or unregister
        // if the schedule was disabled or CLI binary is missing, preventing stale policy hashes.
        // Fail closed if OS task unregistration fails so DB never claims unregistered while a
        // live `\DiskPulse\Schedule-<id>` task still exists in Windows Task Scheduler.
        if prev_os_task_registered {
            let scheduler = self.os_task_scheduler();
            if !record.enabled {
                scheduler.unregister_task(&record.schedule_id)?;
                validated.os_task_registered = false;
                record = store
                    .set_os_task_registered(&record.schedule_id, false, Some(now_ms))
                    .map_err(map_action_err)?;
            } else if let Some(cli_exe) = resolve_cli_executable(self.cli_exe_override().as_deref())
            {
                let spec = build_os_task_registration_spec(&record, &cli_exe)?;
                if let Err(err) = scheduler.register_task(&spec) {
                    // Best-effort unregister stale task; only clear DB flag if unregister succeeded.
                    if scheduler.unregister_task(&record.schedule_id).is_ok() {
                        let _ =
                            store.set_os_task_registered(&record.schedule_id, false, Some(now_ms));
                    }
                    return Err(err);
                }
            } else {
                // CLI executable is unavailable: unregister any stale OS task so it cannot run
                // with an outdated fingerprint, failing closed if unregister fails.
                scheduler.unregister_task(&record.schedule_id)?;
                validated.os_task_registered = false;
                record = store
                    .set_os_task_registered(&record.schedule_id, false, Some(now_ms))
                    .map_err(map_action_err)?;
            }
        }

        Ok(AutopilotScheduleItemDto::from_record(record))
    }

    /// Deletes a schedule and synchronously removes any registered `\DiskPulse\Schedule-<id>`
    /// OS task so zero system residue remains (Spec 10 §7.2).
    pub fn delete_autopilot_schedule(
        &self,
        schedule_id: &str,
    ) -> Result<DeleteAutopilotScheduleResponseDto, CommandError> {
        let trimmed = schedule_id.trim();
        if !is_valid_autopilot_identifier(trimmed, AUTOPILOT_MAX_SCHEDULE_ID_LEN) {
            return Err(CommandError::new(
                "invalid_request",
                format!("非法 schedule_id '{schedule_id}'"),
            ));
        }

        let _write_guard = self
            .action_write_lock()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "action_write_lock poisoned"))?;

        let scheduler = self.os_task_scheduler();
        let os_task_removed = scheduler.unregister_task(trimmed).unwrap_or(false);

        let mut store =
            AutopilotLedgerStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
        let deleted = store.delete_schedule(trimmed).map_err(map_action_err)?;

        Ok(DeleteAutopilotScheduleResponseDto {
            schedule_id: trimmed.to_string(),
            deleted,
            os_task_removed,
        })
    }

    /// Opt-in registers or unregisters the current-user Windows Task Scheduler task
    /// `\DiskPulse\Schedule-<id>` (`TASK_RUNLEVEL_LUA`, NEVER highest/SYSTEM, Spec 10 §7.2).
    pub fn sync_autopilot_os_task(
        &self,
        req: &SyncAutopilotOsTaskRequest,
    ) -> Result<SyncAutopilotOsTaskResponseDto, CommandError> {
        let trimmed = req.schedule_id.trim();
        let task_full_path = format_os_task_full_path(trimmed)?;

        let _write_guard = self
            .action_write_lock()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "action_write_lock poisoned"))?;

        let mut store =
            AutopilotLedgerStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
        let schedule = store
            .get_schedule(trimmed)
            .map_err(map_action_err)?
            .ok_or_else(|| {
                CommandError::new(
                    "autopilot_schedule_not_found",
                    format!("未找到定时策略 '{trimmed}'"),
                )
            })?;

        let scheduler = self.os_task_scheduler();
        let now_ms = current_unix_ms();

        if req.register {
            if !scheduler.is_supported() {
                return Err(CommandError::new(
                    "unsupported_platform",
                    "当前平台不支持 Windows 任务计划程序注册",
                ));
            }
            // Verify policy integrity before wiring it into an OS scheduled task!
            verify_schedule_policy_integrity(&schedule, None, false).map_err(map_action_err)?;

            let cli_exe =
                resolve_cli_executable(self.cli_exe_override().as_deref()).ok_or_else(|| {
                    CommandError::new(
                        "cli_not_found",
                        format!("未在 diskpulse.exe 同级目录找到 {CLI_EXE_NAME}，无法注册计划任务"),
                    )
                })?;
            let spec = build_os_task_registration_spec(&schedule, &cli_exe)?;
            let command_preview = format!("\"{}\" {}", spec.cli_exe_path.display(), spec.arguments);
            scheduler.register_task(&spec)?;

            let updated = store
                .set_os_task_registered(trimmed, true, Some(now_ms))
                .map_err(map_action_err)?;
            Ok(SyncAutopilotOsTaskResponseDto {
                schedule: AutopilotScheduleItemDto::from_record(updated),
                os_task_path: task_full_path,
                registered: true,
                command_preview,
                run_level: AUTOPILOT_OS_TASK_RUN_LEVEL.to_string(),
            })
        } else {
            let _ = scheduler.unregister_task(trimmed)?;
            let updated = store
                .set_os_task_registered(trimmed, false, Some(now_ms))
                .map_err(map_action_err)?;
            let command_preview = format!("{CLI_EXE_NAME} {}", build_os_task_cli_args(&updated));
            Ok(SyncAutopilotOsTaskResponseDto {
                schedule: AutopilotScheduleItemDto::from_record(updated),
                os_task_path: task_full_path,
                registered: false,
                command_preview,
                run_level: AUTOPILOT_OS_TASK_RUN_LEVEL.to_string(),
            })
        }
    }

    /// Queries paginated autopilot run history from `autopilot_runs`.
    pub fn list_autopilot_runs(
        &self,
        req: &ListAutopilotRunsRequest,
    ) -> Result<AutopilotRunListDto, CommandError> {
        let store =
            AutopilotLedgerStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
        let limit = req.limit.unwrap_or(50).clamp(1, 200);
        let offset = req.offset.unwrap_or(0);
        let filter = AutopilotRunFilter {
            schedule_id: req.schedule_id.clone(),
            trigger_source: req.trigger_source,
            mode: req.mode,
            status: req.status,
            limit: Some(limit.saturating_add(1)),
            offset: Some(offset),
        };
        let mut items = store.list_runs(&filter).map_err(map_action_err)?;
        let has_more = items.len() > limit;
        if has_more {
            items.truncate(limit);
        }
        let summary = store.summary().map_err(map_action_err)?;
        let total_count = summary.total_runs as usize;
        Ok(AutopilotRunListDto {
            items,
            summary,
            total_count,
            has_more,
        })
    }

    /// Executes a single schedule immediately (defaults to `dry_run`; `auto_execute` requires
    /// matching `confirm_policy_hash` and acquires `<data_dir>/autopilot.lock`).
    pub fn run_autopilot_schedule_now(
        &self,
        req: &RunAutopilotScheduleNowRequest,
    ) -> Result<AutopilotRunExecutionDto, CommandError> {
        let rm = WindowsRestartManager;
        let vp = WindowsVolumeProbe;
        let sync_roots = if self.local_path_probes_enabled() {
            discover_onedrive_sync_roots()
        } else {
            Vec::new()
        };
        let deps = AutopilotExecDeps {
            lock_inspector: &rm,
            volume_probe: &vp,
            sync_roots: &sync_roots,
            quarantine_cross_drive_root_override: None,
            now_ms: current_unix_ms(),
        };
        self.run_autopilot_schedule_now_with(req, &deps)
    }

    pub(crate) fn run_autopilot_schedule_now_with(
        &self,
        req: &RunAutopilotScheduleNowRequest,
        deps: &AutopilotExecDeps<'_>,
    ) -> Result<AutopilotRunExecutionDto, CommandError> {
        let requested_mode = req.requested_mode.unwrap_or(AutopilotRunMode::DryRun);
        let _file_lock =
            AutopilotFileLock::try_acquire_in_data_dir(self.data_dir()).map_err(map_action_err)?;

        let mut store =
            AutopilotLedgerStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
        let active_ids = self.active_autopilot_run_ids_snapshot();
        let _ = store.mark_stale_running_as_interrupted(&active_ids, Some(deps.now_ms));

        let schedule = store
            .get_schedule(req.schedule_id.trim())
            .map_err(map_action_err)?
            .ok_or_else(|| {
                CommandError::new(
                    "autopilot_schedule_not_found",
                    format!("未找到定时策略 '{}'", req.schedule_id),
                )
            })?;

        self.execute_schedule_holding_lock(
            &mut store,
            &schedule,
            AutopilotRunTriggerSource::ManualTest,
            requested_mode,
            req.confirm_policy_hash.as_deref(),
            requested_mode == AutopilotRunMode::AutoExecute,
            deps,
        )
    }

    /// Periodic scheduler entrypoint called by `diskpulse-sentinel-scheduler` in `lib.rs` (Spec 10 §7.2):
    /// - Non-blockingly acquires `<data_dir>/autopilot.lock`; if another process (e.g. `diskpulse-cli.exe`)
    ///   holds it, skips cleanly without error.
    /// - Evaluates every enabled due schedule (`is_schedule_due`) and records results to
    ///   `autopilot_runs` + `audit_logs`.
    /// - Sends a concise desktop notification summary when runs complete.
    pub fn run_due_autopilot_schedules(
        &self,
        now_ms: i64,
        hwnd: Option<isize>,
    ) -> Result<Vec<AutopilotRunExecutionDto>, CommandError> {
        let rm = WindowsRestartManager;
        let vp = WindowsVolumeProbe;
        let sync_roots = if self.local_path_probes_enabled() {
            discover_onedrive_sync_roots()
        } else {
            Vec::new()
        };
        let deps = AutopilotExecDeps {
            lock_inspector: &rm,
            volume_probe: &vp,
            sync_roots: &sync_roots,
            quarantine_cross_drive_root_override: None,
            now_ms,
        };
        self.run_due_autopilot_schedules_with(hwnd, &deps)
    }

    pub(crate) fn run_due_autopilot_schedules_with(
        &self,
        hwnd: Option<isize>,
        deps: &AutopilotExecDeps<'_>,
    ) -> Result<Vec<AutopilotRunExecutionDto>, CommandError> {
        let _file_lock = match AutopilotFileLock::try_acquire_in_data_dir(self.data_dir()) {
            Ok(guard) => guard,
            Err(ActionError::AutopilotLockBusy { .. }) => {
                // Spec 10 §3.2: desktop scheduler skips this tick cleanly when CLI holds the lock.
                return Ok(Vec::new());
            }
            Err(err) => return Err(map_action_err(err)),
        };

        let mut store =
            AutopilotLedgerStore::open_in_data_dir(self.data_dir()).map_err(map_action_err)?;
        let active_ids = self.active_autopilot_run_ids_snapshot();
        let _ = store.mark_stale_running_as_interrupted(&active_ids, Some(deps.now_ms));

        let enabled_schedules = store.list_schedules(None, true).map_err(map_action_err)?;
        let mut results = Vec::new();

        for schedule in enabled_schedules {
            if !is_schedule_due(&schedule, deps.now_ms) {
                continue;
            }
            let requested_mode = match schedule.mode {
                AutopilotScheduleMode::PreflightOnly => AutopilotRunMode::DryRun,
                AutopilotScheduleMode::AutoExecute => AutopilotRunMode::AutoExecute,
            };
            let confirm_hash = if requested_mode == AutopilotRunMode::AutoExecute {
                Some(schedule.policy_fingerprint.as_str())
            } else {
                None
            };

            match self.execute_schedule_holding_lock(
                &mut store,
                &schedule,
                AutopilotRunTriggerSource::DesktopScheduler,
                requested_mode,
                confirm_hash,
                requested_mode == AutopilotRunMode::AutoExecute,
                deps,
            ) {
                Ok(exec) => {
                    let severity = match exec.run.status {
                        AutopilotRunStatus::Blocked | AutopilotRunStatus::Partial => {
                            DesktopNotificationSeverity::Warning
                        }
                        AutopilotRunStatus::Failed => DesktopNotificationSeverity::Error,
                        _ => DesktopNotificationSeverity::Info,
                    };
                    let _ = self.send_desktop_notification_with_context(
                        hwnd,
                        false,
                        &DesktopNotificationRequest {
                            title: format!("DiskPulse 自治定时报告 · {}", schedule.name),
                            body: exec.run.summary.clone(),
                            severity,
                            duration_ms: Some(6_000),
                            force_when_focused: false,
                            dedup_key: Some(format!("autopilot-run-{}", exec.run.run_id)),
                        },
                    );
                    results.push(exec);
                }
                Err(err) => {
                    // Record policy integrity failure or unavailable volume in autopilot_runs so
                    // the user sees why a scheduled tick did not succeed, and advance next_run_at_ms
                    // to avoid tight failure loops.
                    let run_id = generate_autopilot_run_id();
                    let summary = format!(
                        "定时策略「{}」执行受阻 [{}]: {}",
                        schedule.name, err.code, err.message
                    );
                    if store
                        .begin_run(&NewAutopilotRun {
                            run_id: run_id.clone(),
                            schedule_id: Some(schedule.schedule_id.clone()),
                            trigger_source: AutopilotRunTriggerSource::DesktopScheduler,
                            mode: AutopilotRunMode::DryRun,
                            summary: summary.clone(),
                            started_at_ms: Some(deps.now_ms),
                        })
                        .is_ok()
                    {
                        let status = if err.code == "schedule_fingerprint_mismatch"
                            || err.code == "autopilot_auto_execute_not_allowed"
                        {
                            AutopilotRunStatus::Blocked
                        } else {
                            AutopilotRunStatus::Failed
                        };
                        let _ = store.finish_run(
                            &run_id,
                            &AutopilotRunCompletion {
                                status,
                                candidates_found: 0,
                                items_processed: 0,
                                reclaimed_bytes: 0,
                                cross_volume_moved_bytes: 0,
                                same_volume_staged_bytes: 0,
                                pending_async_bytes: 0,
                                summary,
                                report_json: None,
                                finished_at_ms: Some(deps.now_ms),
                            },
                        );
                    }
                    let next_run = compute_next_run_at_ms(schedule.interval_hours, deps.now_ms);
                    let _ = store.update_schedule_run_times(
                        &schedule.schedule_id,
                        deps.now_ms,
                        Some(next_run),
                        Some(deps.now_ms),
                    );
                }
            }
        }

        Ok(results)
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_schedule_holding_lock(
        &self,
        store: &mut AutopilotLedgerStore,
        schedule: &AutopilotScheduleRecord,
        trigger_source: AutopilotRunTriggerSource,
        requested_mode: AutopilotRunMode,
        confirm_policy_hash: Option<&str>,
        require_confirm_policy_hash: bool,
        deps: &AutopilotExecDeps<'_>,
    ) -> Result<AutopilotRunExecutionDto, CommandError> {
        let (canonical_cfg, _fp) = verify_schedule_policy_integrity(
            schedule,
            confirm_policy_hash,
            require_confirm_policy_hash,
        )
        .map_err(map_action_err)?;

        if requested_mode == AutopilotRunMode::AutoExecute
            && (schedule.mode != AutopilotScheduleMode::AutoExecute
                || schedule.schedule_kind.is_preflight_only_enforced())
        {
            return Err(CommandError::new(
                "autopilot_auto_execute_not_allowed",
                format!(
                    "策略 '{}' 当前为只读预检模式 ({} / {})，拒绝自动执行",
                    schedule.schedule_id, schedule.schedule_kind, schedule.mode
                ),
            ));
        }

        let (tree, from_snapshot) = self.acquire_tree_for_autopilot(&schedule.volume)?;
        let candidates = self.discover_desktop_autopilot_candidates(
            schedule,
            &canonical_cfg,
            &tree,
            deps.sync_roots,
            deps.now_ms,
            from_snapshot,
        )?;

        let mut guard = PathGuard::from_user_context(self.user_context());
        for root in deps.sync_roots {
            if root.is_active_cloud_sync_root {
                guard = guard.with_onedrive_root(&root.canonical_path);
            }
        }

        let eval_req = AutopilotEvaluationRequest {
            requested_mode,
            confirm_policy_hash: confirm_policy_hash.map(ToString::to_string),
            require_confirm_policy_hash,
            now_ms: deps.now_ms,
            lock_options: LockCheckOptions::default(),
        };

        let evaluation = evaluate_autopilot_run(
            schedule,
            &eval_req,
            &candidates,
            &guard,
            deps.lock_inspector,
            deps.volume_probe,
        )
        .map_err(map_action_err)?;

        let run_id = generate_autopilot_run_id();
        let _active_guard = self.register_active_autopilot_run(run_id.clone());

        store
            .begin_run(&NewAutopilotRun {
                run_id: run_id.clone(),
                schedule_id: Some(schedule.schedule_id.clone()),
                trigger_source,
                mode: evaluation.effective_mode,
                summary: format!(
                    "桌面端启动策略「{}」({})",
                    schedule.name, evaluation.effective_mode
                ),
                started_at_ms: Some(deps.now_ms),
            })
            .map_err(map_action_err)?;

        let mut executed_items = 0usize;
        let mut failed_items = 0usize;
        let mut reclaimed_bytes = 0u64;
        let mut cross_volume_moved_bytes = 0u64;
        let mut pending_async_bytes = 0u64;
        let mut warnings = Vec::new();
        let mut mutated_paths: Vec<String> = Vec::new();
        let mut final_status = evaluation.status;

        if evaluation.effective_mode == AutopilotRunMode::AutoExecute
            && evaluation.status == AutopilotRunStatus::Succeeded
            && !evaluation.approved_candidates.is_empty()
        {
            let target_strings: Vec<String> = evaluation
                .approved_candidates
                .iter()
                .map(|c| c.canonical_path.clone())
                .collect();
            let _suppress_guard = self.begin_self_mutation_suppression_at(
                crate::usn_advisor::SelfMutationKind::QuarantineWrite,
                &target_strings,
                deps.now_ms,
            );

            match schedule.schedule_kind {
                AutopilotScheduleKind::SafeCache | AutopilotScheduleKind::DormantHighConf => {
                    let q_cfg = QuarantineConfig {
                        preferred_cross_drive: evaluation.quarantine_target_volume.clone(),
                        cross_drive_root_override: deps
                            .quarantine_cross_drive_root_override
                            .clone(),
                        mode_policy: QuarantineModePolicy::ForceCrossDrive,
                        ..QuarantineConfig::default()
                    };
                    match QuarantineStore::open_in_data_dir(self.data_dir()) {
                        Ok(mut q_store) => {
                            let lock_ref = DesktopDynLockRef(deps.lock_inspector);
                            let vol_ref = DesktopDynVolRef(deps.volume_probe);
                            let q_mgr = QuarantineManager::new(&guard, &lock_ref, &vol_ref, q_cfg);
                            for item in &evaluation.approved_candidates {
                                let move_opts = QuarantineMoveOptions {
                                    now_ms: Some(deps.now_ms),
                                    lock_options: LockCheckOptions::default(),
                                    children_only: item.children_only,
                                    lock_check_mode: LockCheckMode::StrictPreflight,
                                };
                                match q_mgr.quarantine(&mut q_store, &item.path, &move_opts) {
                                    Ok(rep) => {
                                        executed_items += 1;
                                        mutated_paths.push(item.canonical_path.clone());
                                        if rep.item.location_mode
                                            == QuarantineLocationMode::CrossDrive
                                        {
                                            reclaimed_bytes = reclaimed_bytes
                                                .saturating_add(rep.immediate_reclaim_bytes);
                                            cross_volume_moved_bytes = cross_volume_moved_bytes
                                                .saturating_add(rep.immediate_reclaim_bytes);
                                        }
                                    }
                                    Err(err) => {
                                        failed_items += 1;
                                        warnings.push(format!(
                                            "隔离 '{}' 失败: {err}",
                                            item.path.display()
                                        ));
                                    }
                                }
                            }
                        }
                        Err(err) => {
                            failed_items = evaluation.approved_candidates.len();
                            warnings.push(format!("打开隔离区数据库失败: {err}"));
                        }
                    }
                }
                AutopilotScheduleKind::OneDriveDehydrate => {
                    let req = OneDriveDehydrateRequest {
                        file_paths: evaluation
                            .approved_candidates
                            .iter()
                            .map(|c| c.path.clone())
                            .collect(),
                        include_pinned: false,
                        confirm_unpin_onedrive_files: false,
                    };
                    let cancel = CancelToken::new();
                    match execute_onedrive_dehydrate(&guard, &req, None, Some(&cancel), &mut |_| {})
                    {
                        Ok(rep) => {
                            for outcome in &rep.outcomes {
                                match outcome.status {
                                    OneDriveFileOutcomeStatus::Dehydrated
                                    | OneDriveFileOutcomeStatus::PendingAsync => {
                                        executed_items += 1;
                                        mutated_paths.push(outcome.path.clone());
                                    }
                                    OneDriveFileOutcomeStatus::Failed => {
                                        failed_items += 1;
                                        if let Some(detail) = &outcome.note {
                                            warnings.push(format!(
                                                "脱水 '{}' 失败: {detail}",
                                                outcome.path
                                            ));
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            reclaimed_bytes = rep.reclaimed_bytes;
                            pending_async_bytes = rep.pending_async_bytes;
                        }
                        Err(err) => {
                            failed_items = evaluation.approved_candidates.len();
                            warnings.push(format!("OneDrive 官方脱水执行失败: {err}"));
                        }
                    }
                }
                AutopilotScheduleKind::PlaybookPreflight => {}
            }

            if !mutated_paths.is_empty() {
                self.reconcile_cached_scan_after_mutation(
                    &schedule.volume,
                    &mutated_paths,
                    reclaimed_bytes,
                );
            }
            if failed_items > 0 {
                final_status = if executed_items > 0 {
                    AutopilotRunStatus::Partial
                } else {
                    AutopilotRunStatus::Failed
                };
            }
        }

        let summary = if evaluation.effective_mode == AutopilotRunMode::AutoExecute
            && final_status != AutopilotRunStatus::Blocked
        {
            format!(
                "策略「{}」[受控自动执行/{}]：处理 {}/{} 项，实释 {} B，跨盘转移 {} B，待异步脱水 {} B，失败 {} 项",
                schedule.name,
                final_status,
                executed_items,
                evaluation.approved_candidates.len(),
                reclaimed_bytes,
                cross_volume_moved_bytes,
                pending_async_bytes,
                failed_items
            )
        } else {
            evaluation.summary.clone()
        };

        let report_json = serde_json::to_string(&evaluation).ok();
        let (finished_run, _audit) = store
            .finish_run(
                &run_id,
                &AutopilotRunCompletion {
                    status: final_status,
                    candidates_found: evaluation.candidates_evaluated as u64,
                    items_processed: if evaluation.effective_mode == AutopilotRunMode::AutoExecute {
                        executed_items as u64
                    } else {
                        evaluation.approved_candidates.len() as u64
                    },
                    reclaimed_bytes,
                    cross_volume_moved_bytes,
                    same_volume_staged_bytes: 0,
                    pending_async_bytes,
                    summary,
                    report_json,
                    finished_at_ms: Some(deps.now_ms),
                },
            )
            .map_err(map_action_err)?;

        let next_run = compute_next_run_at_ms(schedule.interval_hours, deps.now_ms);
        let _ = store.update_schedule_run_times(
            &schedule.schedule_id,
            deps.now_ms,
            Some(next_run),
            Some(deps.now_ms),
        );

        Ok(AutopilotRunExecutionDto {
            run: finished_run,
            evaluation,
            executed_items,
            failed_items,
            warnings,
        })
    }

    /// Acquires a volume `DirectoryTree` for autopilot evaluation without triggering UAC:
    /// 1. In-memory `cached_scans` (zero I/O);
    /// 2. Live Sentinel Service tree if `WindowsService` is connected (zero UAC);
    /// 3. Latest persisted SQLite snapshot (`DirectoryTree::from_snapshot_nodes`).
    fn acquire_tree_for_autopilot(
        &self,
        volume: &str,
    ) -> Result<(DirectoryTree, bool), CommandError> {
        let canonical = normalize_volume(volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;

        if let Ok(cache) = self.cached_scans().read() {
            if let Some(cached) = cache.get(&canonical) {
                return Ok((cached.tree.clone(), false));
            }
        }

        if self.backend().backend_kind() == BackendKind::WindowsService {
            if let Ok(live) =
                self.backend()
                    .get_live_tree_snapshot(self.user_context(), &canonical, false)
            {
                if let Ok(tree) = decode_tree_binary(&live.binary_tree_payload) {
                    return Ok((tree, false));
                }
            }
        }

        let snap_store = self
            .snapshot_store()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "snapshot_store lock poisoned"))?;
        let snaps = snap_store
            .list_snapshots(Some(&canonical))
            .map_err(CommandError::from_snapshot)?;
        if let Some(latest) = snaps.first() {
            let nodes = snap_store
                .load_snapshot_nodes(&latest.id)
                .map_err(CommandError::from_snapshot)?;
            let tree = DirectoryTree::from_snapshot_nodes(&canonical, &nodes).map_err(|err| {
                CommandError::new("scan_failed", format!("重建快照目录树失败: {err}"))
            })?;
            return Ok((tree, true));
        }

        Err(CommandError::new(
            "not_scanned",
            format!(
                "卷 {canonical} 尚未扫描且无历史快照，无法执行定时策略（请先扫描或启用哨兵服务）"
            ),
        ))
    }

    fn discover_desktop_autopilot_candidates(
        &self,
        schedule: &AutopilotScheduleRecord,
        config: &AutopilotScheduleConfig,
        tree: &DirectoryTree,
        sync_roots: &[OneDriveSyncRootInfo],
        now_ms: i64,
        from_snapshot: bool,
    ) -> Result<Vec<AutopilotCandidate>, CommandError> {
        let ignored = self.ignored_paths_snapshot();
        let env = EnvContext::from_current_process();
        let blacklist = ProtectedBlacklist::from_env(&env);

        match schedule.schedule_kind {
            AutopilotScheduleKind::SafeCache => {
                let engine = self.rule_engine().read().map_err(|_| {
                    CommandError::new("internal_error", "rule_engine lock poisoned")
                })?;
                let cls = engine.classify_tree(tree);
                let mut raw: Vec<(String, AutopilotCandidate)> = Vec::new();
                for (idx, item) in cls.items.into_iter().enumerate() {
                    if item.risk_level != RiskLevel::Safe {
                        continue;
                    }
                    let Some(node) = tree.get(item.node_id) else {
                        continue;
                    };
                    if node.allocated_bytes == 0 || node.is_meta || node.is_reparse_point {
                        continue;
                    }
                    if is_path_ignored(&item.path, &ignored) {
                        continue;
                    }
                    if matches!(item.origin, MatchOrigin::OrphanLeftover { .. }) {
                        continue;
                    }
                    let category = serde_json::to_value(item.category)
                        .ok()
                        .and_then(|v| v.as_str().map(ToString::to_string))
                        .unwrap_or_else(|| "dev".to_string());
                    let norm = normalize_path_for_hash(&item.path);
                    let req_elev = path_requires_elevation_for_mutation(
                        Path::new(&item.path),
                        self.user_context(),
                    );
                    let rule_children_only = item.actions.iter().any(|a| {
                        matches!(
                            a,
                            core_rules::RuleAction::Quarantine {
                                children_only: true,
                                ..
                            }
                        )
                    });
                    let children_only =
                        rule_children_only || self.should_use_children_only_quarantine(&item.path);
                    raw.push((
                        norm,
                        AutopilotCandidate {
                            candidate_id: format!("safe_{idx:04}"),
                            path: PathBuf::from(&item.path),
                            size_bytes: node.allocated_bytes,
                            kind: AutopilotCandidateKind::SafeCacheCrossDriveQuarantine,
                            requires_elevation: req_elev,
                            is_verified_safe_cache: true,
                            category: Some(category),
                            ecosystem: None,
                            is_high_confidence_dormant: false,
                            age_days: None,
                            is_onedrive_pinned: false,
                            is_onedrive_in_sync: false,
                            is_active_cloud_sync_root: false,
                            skip_live_fs_checks_in_dry_run: from_snapshot,
                            children_only,
                        },
                    ));
                }
                raw.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));
                let mut kept: Vec<String> = Vec::new();
                let mut out = Vec::new();
                for (norm, cand) in raw {
                    let covered = kept.iter().any(|anc| {
                        norm == *anc
                            || (norm.len() > anc.len()
                                && norm.starts_with(anc.as_str())
                                && norm.as_bytes()[anc.len()] == b'\\')
                    });
                    if !covered {
                        kept.push(norm);
                        out.push(cand);
                    }
                }
                out.sort_by(|a, b| {
                    b.size_bytes
                        .cmp(&a.size_bytes)
                        .then_with(|| a.path.cmp(&b.path))
                });
                Ok(out)
            }
            AutopilotScheduleKind::DormantHighConf => {
                let min_days = config.min_dormant_days.unwrap_or(60);
                let ecosystems: Vec<ProjectEcosystem> = config
                    .ecosystems
                    .iter()
                    .filter_map(|e| parse_desktop_ecosystem(e))
                    .collect();
                let cfg = DormantDiscoveryConfig {
                    min_dormant_days: min_days,
                    ecosystems: if ecosystems.is_empty() {
                        None
                    } else {
                        Some(ecosystems)
                    },
                    now_unix_ms: Some(now_ms),
                    ..DormantDiscoveryConfig::default()
                };
                let disc = discover_dormant_artifacts(tree, &blacklist, &cfg);
                Ok(disc
                    .artifacts
                    .into_iter()
                    .filter(|a| !is_path_ignored(&a.artifact_path, &ignored))
                    .enumerate()
                    .map(|(idx, art)| {
                        let req_elev = path_requires_elevation_for_mutation(
                            Path::new(&art.artifact_path),
                            self.user_context(),
                        );
                        AutopilotCandidate {
                            candidate_id: format!("dormant_{idx:04}"),
                            path: PathBuf::from(&art.artifact_path),
                            size_bytes: art.allocated_bytes,
                            kind: AutopilotCandidateKind::DormantHighConfCrossDriveQuarantine,
                            requires_elevation: req_elev,
                            is_verified_safe_cache: false,
                            category: None,
                            ecosystem: Some(desktop_ecosystem_str(art.ecosystem).to_string()),
                            is_high_confidence_dormant: art.detection_confidence
                                == ArtifactConfidence::High,
                            age_days: art.activity.days_since_activity,
                            is_onedrive_pinned: false,
                            is_onedrive_in_sync: false,
                            is_active_cloud_sync_root: false,
                            skip_live_fs_checks_in_dry_run: from_snapshot,
                            children_only: false,
                        }
                    })
                    .collect())
            }
            AutopilotScheduleKind::OneDriveDehydrate => {
                let active_roots: Vec<String> = sync_roots
                    .iter()
                    .filter(|r| r.is_active_cloud_sync_root)
                    .map(|r| normalize_path_for_hash(&r.canonical_path))
                    .collect();
                if active_roots.is_empty() {
                    return Ok(Vec::new());
                }
                let mut tree_files = Vec::new();
                for (node_id, node) in tree.iter_preorder() {
                    if node.is_dir
                        || node.is_meta
                        || node.is_cloud_placeholder
                        || node.is_hardlink_duplicate
                    {
                        continue;
                    }
                    if node.reparse_tag.is_some_and(is_name_surrogate_reparse_tag) {
                        continue;
                    }
                    let full_path = tree.full_path(node_id);
                    if is_path_ignored(&full_path, &ignored) {
                        continue;
                    }
                    let norm = normalize_path_for_hash(&full_path);
                    let under_root = active_roots.iter().any(|r| {
                        norm.len() > r.len()
                            && norm.starts_with(r.as_str())
                            && norm.as_bytes()[r.len()] == b'\\'
                    });
                    if !under_root {
                        continue;
                    }
                    let parent_dir = node
                        .parent
                        .map(|pid| tree.full_path(pid))
                        .unwrap_or_else(|| tree.volume().to_string());
                    tree_files.push(OneDriveTreeFileInput {
                        path: full_path,
                        parent_dir,
                        own_allocated_bytes: node.own_allocated_bytes,
                        logical_bytes: node.logical_bytes,
                        modified_time_ms: node.modified_time_ms,
                        file_attributes: node.file_attributes,
                        is_reparse_point: node.is_reparse_point,
                        reparse_tag: node.reparse_tag,
                        is_cloud_placeholder: node.is_cloud_placeholder,
                        is_hardlink_duplicate: node.is_hardlink_duplicate,
                    });
                }
                let opts = OneDriveDiscoveryOptions {
                    min_file_bytes: config
                        .min_file_bytes
                        .unwrap_or(DEFAULT_ONEDRIVE_MIN_FILE_BYTES),
                    min_age_days: config.min_age_days.unwrap_or(30),
                    include_pinned: config.include_pinned,
                    now_unix_ms: Some(now_ms),
                };
                let eval = evaluate_onedrive_tree_candidates(sync_roots, &tree_files, &opts);
                let mut out = Vec::new();
                let mut idx = 0usize;
                for grp in eval.folder_groups {
                    for f in grp.files {
                        out.push(AutopilotCandidate {
                            candidate_id: format!("od_{idx:04}"),
                            path: PathBuf::from(&f.path),
                            size_bytes: f.own_allocated_bytes,
                            kind: AutopilotCandidateKind::OneDriveDehydrate,
                            requires_elevation: false,
                            is_verified_safe_cache: false,
                            category: None,
                            ecosystem: None,
                            is_high_confidence_dormant: false,
                            age_days: f.age_days,
                            is_onedrive_pinned: f.is_pinned,
                            is_onedrive_in_sync: true,
                            is_active_cloud_sync_root: true,
                            skip_live_fs_checks_in_dry_run: from_snapshot,
                            children_only: false,
                        });
                        idx += 1;
                    }
                }
                Ok(out)
            }
            AutopilotScheduleKind::PlaybookPreflight => Ok(Vec::new()),
        }
    }
}

fn build_os_task_registration_spec(
    schedule: &AutopilotScheduleRecord,
    cli_exe: &Path,
) -> Result<OsTaskRegistrationSpec, CommandError> {
    let task_name = format_os_task_name(&schedule.schedule_id)?;
    let task_full_path = format_os_task_full_path(&schedule.schedule_id)?;
    let working_dir = cli_exe
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let arguments = build_os_task_cli_args(schedule);
    Ok(OsTaskRegistrationSpec {
        schedule_id: schedule.schedule_id.clone(),
        task_name,
        task_full_path,
        description: format!(
            "DiskPulse controlled autopilot schedule '{}' ({}, {}, normal-user LUA)",
            schedule.name, schedule.schedule_kind, schedule.mode
        ),
        cli_exe_path: cli_exe.to_path_buf(),
        working_dir,
        arguments,
        interval_hours: schedule.interval_hours,
        enabled: schedule.enabled,
        run_level: AUTOPILOT_OS_TASK_RUN_LEVEL.to_string(),
    })
}

fn parse_desktop_ecosystem(raw: &str) -> Option<ProjectEcosystem> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "cargo" | "rust" => Some(ProjectEcosystem::Cargo),
        "node" | "nodejs" | "npm" | "pnpm" => Some(ProjectEcosystem::Node),
        "dotnet" | ".net" => Some(ProjectEcosystem::Dotnet),
        "gradle" => Some(ProjectEcosystem::Gradle),
        "python" | "venv" => Some(ProjectEcosystem::Python),
        _ => None,
    }
}

fn desktop_ecosystem_str(eco: ProjectEcosystem) -> &'static str {
    match eco {
        ProjectEcosystem::Cargo => "cargo",
        ProjectEcosystem::Node => "node",
        ProjectEcosystem::Dotnet => "dotnet",
        ProjectEcosystem::Gradle => "gradle",
        ProjectEcosystem::Python => "python",
    }
}

struct DesktopDynLockRef<'a>(&'a dyn LockInspector);

impl LockInspector for DesktopDynLockRef<'_> {
    fn inspect_path(
        &self,
        path: &Path,
        options: &LockCheckOptions,
    ) -> Result<core_actions::LockCheckReport, ActionError> {
        self.0.inspect_path(path, options)
    }

    fn inspect_files(
        &self,
        root: &Path,
        files: &[PathBuf],
        options: &LockCheckOptions,
    ) -> Result<core_actions::LockCheckReport, ActionError> {
        self.0.inspect_files(root, files, options)
    }
}

struct DesktopDynVolRef<'a>(&'a dyn VolumeProbe);

impl VolumeProbe for DesktopDynVolRef<'_> {
    fn list_fixed_volumes(&self) -> Result<Vec<core_actions::VolumeCandidate>, ActionError> {
        self.0.list_fixed_volumes()
    }

    fn available_space(&self, path: &Path) -> Result<u64, ActionError> {
        self.0.available_space(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    use core_actions::{
        AuditActionType, AuditLogFilter, AuditLogStore, MockLockInspector, MockVolumeProbe,
        VolumeCandidate, AUTOPILOT_MAX_INTERVAL_HOURS, AUTOPILOT_MAX_ITEMS,
        AUTOPILOT_MAX_RECLAIM_BYTES, AUTOPILOT_MIN_INTERVAL_HOURS, AUTOPILOT_MIN_RECLAIM_BYTES,
    };
    use core_protocol::{
        compute_path_hash, normalize_path_for_hash, DataDirMode, DataDirResolution, HelperStatus,
        InstalledSoftwareInventoryPayload, IpcError, IpcErrorCode, PongInfo, PrivilegedBackend,
        ScanVolumeIpcOutput, ScanVolumeIpcRequest, SnapshotMeta, SnapshotNode, SnapshotTrigger,
        UserContext, UsnTelemetrySnapshot, ROOT_PARENT_HASH,
    };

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
                "unused in autopilot test",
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

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TestSandbox {
        dir: PathBuf,
    }

    impl TestSandbox {
        fn new(label: &str) -> Self {
            let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "diskpulse_desktop_e65b_{label}_{}_{}",
                std::process::id(),
                seq
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self { dir }
        }

        fn path(&self) -> &Path {
            &self.dir
        }
    }

    impl Drop for TestSandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn drive_of(path: &Path) -> String {
        let s = path.to_string_lossy();
        let b = s.as_bytes();
        if b.len() >= 2 && b[1] == b':' {
            format!("{}:", (b[0] as char).to_ascii_uppercase())
        } else {
            "C:".to_string()
        }
    }

    fn alt_drive(vol: &str) -> String {
        if vol.eq_ignore_ascii_case("D:") {
            "E:".to_string()
        } else {
            "D:".to_string()
        }
    }

    fn init_test_state(sandbox: &TestSandbox, extra_rule_path: Option<&Path>) -> DesktopState {
        let data_root = sandbox.path().join("data");
        let rules_root = sandbox.path().join("rules");
        fs::create_dir_all(&data_root).unwrap();
        fs::create_dir_all(&rules_root).unwrap();

        let target_path_str = extra_rule_path
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| {
                sandbox
                    .path()
                    .join("UnusedDummyCache")
                    .display()
                    .to_string()
            });
        let rule_yaml = format!(
            r#"rules:
  - id: desktop-e65b-safe-cache
    name: Desktop E65b Test Safe Cache
    category: dev
    risk_level: safe
    match:
      paths:
        - '{}'
    explain:
      summary: Test safe cache
      impact: Rebuildable
    actions:
      - type: quarantine
        label: "移入隔离区清理"
"#,
            target_path_str
        );
        fs::write(rules_root.join("dev.yaml"), rule_yaml).unwrap();

        let data_dir = DataDirResolution {
            root: data_root.clone(),
            mode: DataDirMode::Portable,
            portable_candidate: data_root,
            fallback_reason: None,
        };
        let fake_profile = sandbox.path().join("UserProfile");
        let user_ctx = UserContext {
            username: Some("DesktopTester".to_string()),
            user_sid: "S-1-5-21-1000-2000-3000-1001".to_string(),
            user_profile: fake_profile.display().to_string(),
            local_app_data: fake_profile
                .join("AppData")
                .join("Local")
                .display()
                .to_string(),
            user_env_overrides: std::collections::BTreeMap::new(),
        };
        let backend = Arc::new(DummyBackend);
        DesktopState::initialize_with(
            "1.7.0".to_string(),
            data_dir,
            &rules_root,
            EnvContext::new(),
            user_ctx,
            false,
            backend,
        )
        .expect("init test DesktopState")
    }

    fn seed_snapshot_for_path(state: &DesktopState, volume: &str, leaf_dir: &Path, size: u64) {
        let full = leaf_dir.display().to_string().replace('/', "\\");
        let stripped = full
            .strip_prefix(&format!(r"{volume}\"))
            .unwrap_or(&full)
            .trim_matches('\\');
        let segments: Vec<&str> = stripped.split('\\').filter(|s| !s.is_empty()).collect();

        let root_hash = compute_path_hash(&normalize_path_for_hash(volume));
        let mut nodes = vec![SnapshotNode {
            path_hash: root_hash,
            parent_hash: ROOT_PARENT_HASH,
            name: volume.to_string(),
            is_dir: true,
            allocated_bytes: size,
            logical_bytes: size,
            file_count: 1,
        }];
        let mut cur = volume.to_string();
        let mut parent = root_hash;
        for seg in segments {
            cur.push('\\');
            cur.push_str(seg);
            let h = compute_path_hash(&normalize_path_for_hash(&cur));
            nodes.push(SnapshotNode {
                path_hash: h,
                parent_hash: parent,
                name: seg.to_string(),
                is_dir: true,
                allocated_bytes: size,
                logical_bytes: size,
                file_count: 1,
            });
            parent = h;
        }
        let meta = SnapshotMeta {
            id: format!("snap-e65b-{}", TEST_SEQ.fetch_add(1, Ordering::Relaxed)),
            volume: volume.to_string(),
            created_at: 1_765_000_000_000,
            trigger_type: SnapshotTrigger::Manual,
            label: "baseline".to_string(),
            total_used: size,
            file_allocated: size,
            ghost_bytes: 0,
            is_pinned: false,
        };
        state
            .snapshot_store()
            .lock()
            .unwrap()
            .save_snapshot_nodes(meta, &nodes)
            .unwrap();
    }

    #[test]
    fn e65b_schedule_crud_defaults_confirmation_clamping_and_os_task_lua_zero_residue() {
        let sandbox = TestSandbox::new("crud_os_task");
        let state = init_test_state(&sandbox, None);
        let mock_sched = Arc::new(MockOsTaskScheduler::new());
        state.set_os_task_scheduler_for_tests(Arc::clone(&mock_sched) as Arc<dyn OsTaskScheduler>);

        // Create a dummy non-symlink CLI executable file for sibling path resolution
        let fake_cli = sandbox.path().join(CLI_EXE_NAME);
        fs::write(&fake_cli, b"MZ-test-cli").unwrap();
        state.set_cli_exe_override_for_tests(Some(fake_cli.clone()));

        // 1. auto_execute without confirmation is rejected
        let err = state
            .save_autopilot_schedule_at(
                &SaveAutopilotScheduleRequest {
                    schedule_id: Some("sched-deny".to_string()),
                    name: "Denied Auto".to_string(),
                    volume: "C:".to_string(),
                    schedule_kind: AutopilotScheduleKind::SafeCache,
                    playbook_id: None,
                    mode: AutopilotScheduleMode::AutoExecute,
                    confirm_autopilot_auto_execute: false,
                    enabled: true,
                    interval_hours: 24,
                    max_reclaim_bytes: AUTOPILOT_DEFAULT_RECLAIM_BYTES,
                    max_items: 50,
                    config: AutopilotScheduleConfig::default(),
                },
                1_765_000_000_000,
            )
            .expect_err("auto_execute without confirmation must fail");
        assert_eq!(err.code, "autopilot_confirmation_required");

        // 2. playbook_preflight with auto_execute is hard-rejected
        let pb_err = state
            .save_autopilot_schedule_at(
                &SaveAutopilotScheduleRequest {
                    schedule_id: Some("sched-pb".to_string()),
                    name: "Playbook Auto".to_string(),
                    volume: "C:".to_string(),
                    schedule_kind: AutopilotScheduleKind::PlaybookPreflight,
                    playbook_id: Some("weekly-dev".to_string()),
                    mode: AutopilotScheduleMode::AutoExecute,
                    confirm_autopilot_auto_execute: true,
                    enabled: true,
                    interval_hours: 24,
                    max_reclaim_bytes: AUTOPILOT_DEFAULT_RECLAIM_BYTES,
                    max_items: 50,
                    config: AutopilotScheduleConfig::default(),
                },
                1_765_000_000_000,
            )
            .expect_err("playbook_preflight must never allow auto_execute");
        assert_eq!(pb_err.code, "autopilot_auto_execute_not_allowed");

        // 3. Valid preflight_only schedule clamps out-of-range limits and generates SHA-256 fingerprint
        let saved = state
            .save_autopilot_schedule_at(
                &SaveAutopilotScheduleRequest {
                    schedule_id: Some("sched-daily-preflight".to_string()),
                    name: "每日预检".to_string(),
                    volume: "c:\\".to_string(),
                    schedule_kind: AutopilotScheduleKind::SafeCache,
                    playbook_id: None,
                    mode: AutopilotScheduleMode::PreflightOnly,
                    confirm_autopilot_auto_execute: false,
                    enabled: true,
                    interval_hours: 1,       // clamped to 6
                    max_reclaim_bytes: 1024, // clamped to 256 MiB
                    max_items: 9999,         // clamped to 500
                    config: AutopilotScheduleConfig {
                        categories: vec!["Dev".to_string(), "browser".to_string()],
                        ..AutopilotScheduleConfig::default()
                    },
                },
                1_765_000_000_000,
            )
            .unwrap();
        assert_eq!(saved.volume, "C:");
        assert_eq!(saved.interval_hours, AUTOPILOT_MIN_INTERVAL_HOURS);
        assert_eq!(saved.max_reclaim_bytes, AUTOPILOT_MIN_RECLAIM_BYTES);
        assert_eq!(saved.max_items, AUTOPILOT_MAX_ITEMS);
        assert_eq!(saved.policy_fingerprint.len(), 64);
        assert_eq!(
            saved.os_task_path,
            r"\DiskPulse\Schedule-sched-daily-preflight"
        );
        assert!(saved.cli_apply_command.is_none());

        // 4. Opt-in OS Task registration strictly uses TASK_RUNLEVEL_LUA + --dry-run
        let reg = state
            .sync_autopilot_os_task(&SyncAutopilotOsTaskRequest {
                schedule_id: "sched-daily-preflight".to_string(),
                register: true,
            })
            .unwrap();
        assert!(reg.registered);
        assert_eq!(reg.run_level, AUTOPILOT_OS_TASK_RUN_LEVEL);
        let registered_spec = mock_sched.get("sched-daily-preflight").unwrap();
        assert_eq!(registered_spec.run_level, "TASK_RUNLEVEL_LUA");
        assert_eq!(
            registered_spec.task_full_path,
            r"\DiskPulse\Schedule-sched-daily-preflight"
        );
        assert!(registered_spec.arguments.contains("--dry-run"));
        assert!(!registered_spec.arguments.contains("--apply"));

        // 5. Updating schedule to confirmed auto_execute automatically re-syncs OS task hash
        let upgraded = state
            .save_autopilot_schedule_at(
                &SaveAutopilotScheduleRequest {
                    schedule_id: Some("sched-daily-preflight".to_string()),
                    name: "每日安全隔离".to_string(),
                    volume: "C:".to_string(),
                    schedule_kind: AutopilotScheduleKind::SafeCache,
                    playbook_id: None,
                    mode: AutopilotScheduleMode::AutoExecute,
                    confirm_autopilot_auto_execute: true,
                    enabled: true,
                    interval_hours: 9999,        // clamped to 720
                    max_reclaim_bytes: u64::MAX, // clamped to 50 GiB
                    max_items: 25,
                    config: AutopilotScheduleConfig {
                        categories: vec!["dev".to_string()],
                        ..AutopilotScheduleConfig::default()
                    },
                },
                1_765_000_010_000,
            )
            .unwrap();
        assert_eq!(upgraded.interval_hours, AUTOPILOT_MAX_INTERVAL_HOURS);
        assert_eq!(upgraded.max_reclaim_bytes, AUTOPILOT_MAX_RECLAIM_BYTES);
        assert!(upgraded.cli_apply_command.is_some());
        let resynced = mock_sched.get("sched-daily-preflight").unwrap();
        assert!(resynced.arguments.contains("--apply"));
        assert!(resynced.arguments.contains(&format!(
            "--confirm-policy-hash {}",
            upgraded.policy_fingerprint
        )));

        // 6. Deleting schedule removes OS task synchronously (zero residue)
        let del = state
            .delete_autopilot_schedule("sched-daily-preflight")
            .unwrap();
        assert!(del.deleted);
        assert!(del.os_task_removed);
        assert!(mock_sched.snapshot().is_empty());

        let list_after = state
            .list_autopilot_schedules(&ListAutopilotSchedulesRequest::default())
            .unwrap();
        assert!(list_after.schedules.is_empty());
    }

    #[test]
    fn e65b_run_now_periodic_due_scheduler_lock_contention_and_runs_history() {
        let sandbox = TestSandbox::new("scheduler_runs");
        let cache_dir = sandbox.path().join("DevSafeCache");
        fs::create_dir_all(&cache_dir).unwrap();
        fs::write(cache_dir.join("a.bin"), vec![0x77u8; 64 * 1024]).unwrap();

        let vol = drive_of(&cache_dir);
        let alt_q_candidate = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
            .map(|ws| {
                ws.join("target").join(format!(
                    "diskpulse_desktop_e65b_q_{}_{}",
                    std::process::id(),
                    TEST_SEQ.fetch_add(1, Ordering::Relaxed)
                ))
            });
        struct CleanupAlt(Option<PathBuf>);
        impl Drop for CleanupAlt {
            fn drop(&mut self) {
                if let Some(ref p) = self.0 {
                    let _ = fs::remove_dir_all(p);
                }
            }
        }
        let (quarantine_root, _q_cleanup, has_real_cross_drive) = match alt_q_candidate {
            Some(ref alt_dir) if !drive_of(alt_dir).eq_ignore_ascii_case(&vol) => {
                fs::create_dir_all(alt_dir).unwrap();
                (alt_dir.clone(), CleanupAlt(Some(alt_dir.clone())), true)
            }
            _ => {
                let fallback_q = sandbox.path().join("CrossQuarantine");
                fs::create_dir_all(&fallback_q).unwrap();
                (fallback_q, CleanupAlt(None), false)
            }
        };
        let other_vol = if has_real_cross_drive {
            drive_of(&quarantine_root)
        } else {
            alt_drive(&vol)
        };

        let state = init_test_state(&sandbox, Some(&cache_dir));
        seed_snapshot_for_path(&state, &vol, &cache_dir, 64 * 1024);

        let t0 = 1_765_000_000_000i64;
        let saved = state
            .save_autopilot_schedule_at(
                &SaveAutopilotScheduleRequest {
                    schedule_id: Some("sched-auto-1".to_string()),
                    name: "自动安全缓存隔离".to_string(),
                    volume: vol.clone(),
                    schedule_kind: AutopilotScheduleKind::SafeCache,
                    playbook_id: None,
                    mode: AutopilotScheduleMode::AutoExecute,
                    confirm_autopilot_auto_execute: true,
                    enabled: true,
                    interval_hours: 6,
                    max_reclaim_bytes: AUTOPILOT_DEFAULT_RECLAIM_BYTES,
                    max_items: 50,
                    config: AutopilotScheduleConfig {
                        categories: vec!["dev".to_string()],
                        ..AutopilotScheduleConfig::default()
                    },
                },
                t0,
            )
            .unwrap();

        let rm = MockLockInspector::unlocked();
        let single_vp = MockVolumeProbe::single_drive(&vol, 40 * 1024 * 1024 * 1024);
        let dual_vp = MockVolumeProbe::new(vec![
            VolumeCandidate::fixed(&vol, 20 * 1024 * 1024 * 1024),
            VolumeCandidate::fixed(&other_vol, 50 * 1024 * 1024 * 1024)
                .with_root_override(&quarantine_root),
        ]);

        // 1. run_autopilot_schedule_now defaults to dry_run -> zero mutation
        let dry_deps = AutopilotExecDeps {
            lock_inspector: &rm,
            volume_probe: &dual_vp,
            sync_roots: &[],
            quarantine_cross_drive_root_override: None,
            now_ms: t0 + 1_000,
        };
        let dry_exec = state
            .run_autopilot_schedule_now_with(
                &RunAutopilotScheduleNowRequest {
                    schedule_id: saved.schedule_id.clone(),
                    requested_mode: None,
                    confirm_policy_hash: None,
                },
                &dry_deps,
            )
            .unwrap();
        assert_eq!(dry_exec.run.mode, AutopilotRunMode::DryRun);
        assert_eq!(dry_exec.run.status, AutopilotRunStatus::Succeeded);
        assert_eq!(dry_exec.executed_items, 0);
        assert!(cache_dir.join("a.bin").is_file());

        // 2. Single-drive auto_execute downgrades to Blocked with zero mutation
        let single_deps = AutopilotExecDeps {
            lock_inspector: &rm,
            volume_probe: &single_vp,
            sync_roots: &[],
            quarantine_cross_drive_root_override: None,
            now_ms: t0 + 2_000,
        };
        let blocked_exec = state
            .run_autopilot_schedule_now_with(
                &RunAutopilotScheduleNowRequest {
                    schedule_id: saved.schedule_id.clone(),
                    requested_mode: Some(AutopilotRunMode::AutoExecute),
                    confirm_policy_hash: Some(saved.policy_fingerprint.clone()),
                },
                &single_deps,
            )
            .unwrap();
        assert_eq!(blocked_exec.run.status, AutopilotRunStatus::Blocked);
        assert!(blocked_exec.evaluation.downgraded_to_preflight);
        assert!(cache_dir.join("a.bin").is_file());

        // 3. Periodic scheduler skips cleanly when autopilot.lock is held by CLI
        let due_time = t0 + 7 * 3_600_000;
        {
            let _cli_lock = AutopilotFileLock::try_acquire_in_data_dir(state.data_dir()).unwrap();
            let due_deps = AutopilotExecDeps {
                lock_inspector: &rm,
                volume_probe: &dual_vp,
                sync_roots: &[],
                quarantine_cross_drive_root_override: None,
                now_ms: due_time,
            };
            let skipped = state
                .run_due_autopilot_schedules_with(None, &due_deps)
                .unwrap();
            assert!(
                skipped.is_empty(),
                "busy autopilot.lock must skip tick quietly"
            );
        }

        // 4. Once lock is released and due_time >= next_run_at_ms, periodic scheduler executes!
        let due_deps = AutopilotExecDeps {
            lock_inspector: &rm,
            volume_probe: &dual_vp,
            sync_roots: &[],
            quarantine_cross_drive_root_override: None,
            now_ms: due_time,
        };
        let due_runs = state
            .run_due_autopilot_schedules_with(None, &due_deps)
            .unwrap();
        assert_eq!(due_runs.len(), 1);
        assert_eq!(
            due_runs[0].run.trigger_source,
            AutopilotRunTriggerSource::DesktopScheduler
        );
        assert_eq!(due_runs[0].run.mode, AutopilotRunMode::AutoExecute);
        if has_real_cross_drive {
            assert_eq!(due_runs[0].run.status, AutopilotRunStatus::Succeeded);
            assert_eq!(due_runs[0].executed_items, 1);
            assert!(
                !cache_dir.exists(),
                "approved safe cache moved to cross-drive quarantine"
            );
        } else {
            assert_eq!(due_runs[0].run.status, AutopilotRunStatus::Failed);
            assert!(cache_dir.exists());
        }

        // Self-mutation suppression must be active right after scheduled quarantine!
        assert!(
            state.is_usn_path_self_suppressed_at(&cache_dir.display().to_string(), due_time + 5_000),
            "scheduled quarantine must register self-mutation suppression to prevent USN feedback loops"
        );

        // Immediately ticking again does NOT re-run because next_run_at_ms was advanced
        let second_tick = state
            .run_due_autopilot_schedules_with(None, &due_deps)
            .unwrap();
        assert!(second_tick.is_empty());

        // Paginated list_autopilot_runs & immutable audit_logs verification
        let page = state
            .list_autopilot_runs(&ListAutopilotRunsRequest {
                schedule_id: Some(saved.schedule_id.clone()),
                limit: Some(2),
                offset: Some(0),
                ..ListAutopilotRunsRequest::default()
            })
            .unwrap();
        assert_eq!(page.items.len(), 2);
        assert!(page.has_more);
        assert_eq!(page.total_count, 3);

        let audit_store = AuditLogStore::open_in_data_dir(state.data_dir()).unwrap();
        let audit_rows = audit_store
            .list(&AuditLogFilter {
                action_type: Some(AuditActionType::AutopilotRun),
                ..AuditLogFilter::default()
            })
            .unwrap();
        assert!(audit_rows.len() >= 3);
    }

    struct FailingUnregisterScheduler;

    impl OsTaskScheduler for FailingUnregisterScheduler {
        fn is_supported(&self) -> bool {
            true
        }

        fn register_task(&self, _spec: &OsTaskRegistrationSpec) -> Result<(), CommandError> {
            Ok(())
        }

        fn unregister_task(&self, _schedule_id: &str) -> Result<bool, CommandError> {
            Err(CommandError::new(
                "os_task_unregister_failed",
                "simulated COM DeleteTask failure",
            ))
        }

        fn is_task_registered(&self, _schedule_id: &str) -> Result<bool, CommandError> {
            Ok(true)
        }
    }

    #[test]
    fn p2_p1_3_disabling_schedule_fails_closed_when_os_task_unregister_fails() {
        let sandbox = TestSandbox::new("p2_p1_3_unregister_fail");
        let state = init_test_state(&sandbox, None);
        let mock_sched = Arc::new(MockOsTaskScheduler::new());
        state.set_os_task_scheduler_for_tests(Arc::clone(&mock_sched) as Arc<dyn OsTaskScheduler>);

        let fake_cli = sandbox.path().join(CLI_EXE_NAME);
        fs::write(&fake_cli, b"MZ-test-cli").unwrap();
        state.set_cli_exe_override_for_tests(Some(fake_cli));

        let t0 = 1_765_000_000_000;
        let saved = state
            .save_autopilot_schedule_at(
                &SaveAutopilotScheduleRequest {
                    schedule_id: Some("sched-p1-3".to_string()),
                    name: "Auto Task".to_string(),
                    volume: "C:".to_string(),
                    schedule_kind: AutopilotScheduleKind::SafeCache,
                    playbook_id: None,
                    mode: AutopilotScheduleMode::AutoExecute,
                    confirm_autopilot_auto_execute: true,
                    enabled: true,
                    interval_hours: 24,
                    max_reclaim_bytes: AUTOPILOT_DEFAULT_RECLAIM_BYTES,
                    max_items: 50,
                    config: AutopilotScheduleConfig::default(),
                },
                t0,
            )
            .unwrap();
        let reg = state
            .sync_autopilot_os_task(&SyncAutopilotOsTaskRequest {
                schedule_id: saved.schedule_id.clone(),
                register: true,
            })
            .unwrap();
        assert!(reg.registered);

        // Switch to a failing unregister scheduler and attempt to disable the schedule.
        state.set_os_task_scheduler_for_tests(Arc::new(FailingUnregisterScheduler));
        let disable_err = state
            .save_autopilot_schedule_at(
                &SaveAutopilotScheduleRequest {
                    schedule_id: Some(saved.schedule_id.clone()),
                    name: "Auto Task".to_string(),
                    volume: "C:".to_string(),
                    schedule_kind: AutopilotScheduleKind::SafeCache,
                    playbook_id: None,
                    mode: AutopilotScheduleMode::AutoExecute,
                    confirm_autopilot_auto_execute: true,
                    enabled: false,
                    interval_hours: 24,
                    max_reclaim_bytes: AUTOPILOT_DEFAULT_RECLAIM_BYTES,
                    max_items: 50,
                    config: AutopilotScheduleConfig::default(),
                },
                t0 + 1_000,
            )
            .expect_err(
                "OS task unregister failure MUST propagate error instead of being swallowed",
            );
        assert_eq!(disable_err.code, "os_task_unregister_failed");

        // DB MUST still truthfully report `os_task_registered == true` (never falsely cleared).
        let ledger = AutopilotLedgerStore::open_in_data_dir(state.data_dir()).unwrap();
        let persisted = ledger.get_schedule(&saved.schedule_id).unwrap().unwrap();
        assert!(
            persisted.os_task_registered,
            "os_task_registered must remain true when OS task unregistration fails"
        );
    }
}
