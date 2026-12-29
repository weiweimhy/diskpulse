//! V1.5 Windows Sentinel Service (`DiskPulseService`) lifecycle controller, UAC single-shot
//! installer/uninstaller launcher, and pure notification/tray helpers (Spec 07 §6.2).

use std::path::{Path, PathBuf};

use core_protocol::{normalize_volume, SurgeWindowKind, UsnSurgeAlert, SERVICE_NAME};
use diskpulse_service::ServiceRuntimeStatus;

use crate::dto::CommandError;
use crate::notifier::{DesktopNotificationRequest, DesktopNotificationSeverity};
use crate::usn_advisor::SurgeAdvisoryNotificationSummaryDto;

/// Maximum wait time for elevated `DiskPulseSvc.exe install/uninstall` process completion.
#[cfg(windows)]
const SERVICE_INSTALLER_WAIT_MS: u32 = 30_000;

/// Abstraction over Windows SCM queries and elevated `DiskPulseSvc.exe install/uninstall`
/// execution so unit tests remain deterministic without touching host SCM or prompting UAC.
pub trait SentinelController: Send + Sync {
    fn query_scm_status(&self) -> Result<ServiceRuntimeStatus, CommandError>;
    fn resolve_service_exe(&self) -> Option<PathBuf>;
    fn install_service(
        &self,
        svc_exe: &Path,
        allowed_sid: &str,
        ui_exe: &Path,
        watched_volumes: &[String],
    ) -> Result<(), CommandError>;
    fn uninstall_service(&self, svc_exe: &Path, purge_config: bool) -> Result<(), CommandError>;
}

/// Deterministic no-op controller used by `DesktopState::initialize_with` unit tests.
pub struct NoopSentinelController;

impl SentinelController for NoopSentinelController {
    fn query_scm_status(&self) -> Result<ServiceRuntimeStatus, CommandError> {
        Ok(ServiceRuntimeStatus {
            service_name: SERVICE_NAME.to_string(),
            ..ServiceRuntimeStatus::default()
        })
    }

    fn resolve_service_exe(&self) -> Option<PathBuf> {
        None
    }

    fn install_service(
        &self,
        _svc_exe: &Path,
        _allowed_sid: &str,
        _ui_exe: &Path,
        _watched_volumes: &[String],
    ) -> Result<(), CommandError> {
        Err(CommandError::new(
            "unsupported_command",
            "NoopSentinelController cannot install Windows services in tests",
        ))
    }

    fn uninstall_service(&self, _svc_exe: &Path, _purge_config: bool) -> Result<(), CommandError> {
        Err(CommandError::new(
            "unsupported_command",
            "NoopSentinelController cannot uninstall Windows services in tests",
        ))
    }
}

/// Production Windows SCM + `ShellExecuteExW("runas")` sentinel service controller.
pub struct Win32SentinelController;

impl SentinelController for Win32SentinelController {
    fn query_scm_status(&self) -> Result<ServiceRuntimeStatus, CommandError> {
        diskpulse_service::query_service_status().map_err(CommandError::from_ipc)
    }

    fn resolve_service_exe(&self) -> Option<PathBuf> {
        diskpulse_service::resolve_service_executable(None).ok()
    }

    fn install_service(
        &self,
        svc_exe: &Path,
        allowed_sid: &str,
        ui_exe: &Path,
        watched_volumes: &[String],
    ) -> Result<(), CommandError> {
        let args = build_install_cli_args(allowed_sid, ui_exe, watched_volumes);
        run_elevated_service_cli(svc_exe, &args, "安装后台哨兵服务")
    }

    fn uninstall_service(&self, svc_exe: &Path, purge_config: bool) -> Result<(), CommandError> {
        let args = build_uninstall_cli_args(purge_config);
        run_elevated_service_cli(svc_exe, &args, "卸载后台哨兵服务")
    }
}

/// Normalizes and deduplicates monitored volume identifiers (e.g. `["c:\\", "D:"] -> ["C:", "D:"]`).
pub fn normalize_watched_volumes(volumes: &[String]) -> Result<Vec<String>, CommandError> {
    let mut out: Vec<String> = Vec::new();
    for raw in volumes {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let norm = normalize_volume(trimmed).map_err(|err| {
            CommandError::new(
                "invalid_request",
                format!("无效的监控卷标识 '{trimmed}': {err}"),
            )
        })?;
        if !out
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&norm))
        {
            out.push(norm);
        }
    }
    if out.is_empty() {
        out.push("C:".to_string());
    }
    Ok(out)
}

/// Builds CLI arguments for `DiskPulseSvc.exe install`.
pub fn build_install_cli_args(
    allowed_sid: &str,
    ui_exe: &Path,
    watched_volumes: &[String],
) -> Vec<String> {
    let volumes_arg = if watched_volumes.is_empty() {
        "C:".to_string()
    } else {
        watched_volumes.join(",")
    };
    vec![
        "install".to_string(),
        "--allowed-sid".to_string(),
        allowed_sid.trim().to_string(),
        "--ui-exe".to_string(),
        ui_exe.to_string_lossy().into_owned(),
        "--volumes".to_string(),
        volumes_arg,
    ]
}

/// Builds CLI arguments for `DiskPulseSvc.exe uninstall`.
pub fn build_uninstall_cli_args(purge_config: bool) -> Vec<String> {
    if purge_config {
        vec!["uninstall".to_string(), "--purge-config".to_string()]
    } else {
        vec!["uninstall".to_string()]
    }
}

/// Quotes a single command-line argument safely for Win32 `CreateProcessW` / `ShellExecuteExW`.
pub fn quote_win32_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        arg.to_string()
    } else {
        let escaped = arg.replace('"', "\\\"");
        format!("\"{escaped}\"")
    }
}

/// Evaluates whether clicking the main window close button should hide to tray instead of exiting
/// (Spec 07 §6.2).
pub const fn should_minimize_to_tray(
    minimize_to_tray_on_close: bool,
    service_running: bool,
    explicit_quit: bool,
) -> bool {
    !explicit_quit && minimize_to_tray_on_close && service_running
}

/// Formats the daily scheduled silent snapshot label (`SnapshotTrigger::Scheduled`, Spec 07 §6.2).
pub fn format_scheduled_snapshot_label(formatted_hm: &str) -> String {
    format!("每日静默快照 ({formatted_hm})")
}

/// Formats a [`UsnSurgeAlert`] into a [`DesktopNotificationRequest`] suitable for
/// [`crate::notifier::DesktopNotifier::notify`].
pub fn format_surge_alert_notification(alert: &UsnSurgeAlert) -> DesktopNotificationRequest {
    format_surge_alert_notification_with_advisory(alert, None)
}

/// Formats a [`UsnSurgeAlert`] together with an optional jumpable governance advisory summary into
/// a [`DesktopNotificationRequest`] (`E6.4b`, Spec 10 §6.1–§6.2). Strictly read-only guidance:
/// explicitly reminds the user to open DiskPulse for preflight and that surges never auto-delete.
pub fn format_surge_alert_notification_with_advisory(
    alert: &UsnSurgeAlert,
    advisory: Option<&SurgeAdvisoryNotificationSummaryDto>,
) -> DesktopNotificationRequest {
    let window_label = match alert.window_kind {
        SurgeWindowKind::TenMinutes => "10 分钟",
        SurgeWindowKind::OneHour => "1 小时",
    };
    let delta_str = format_iec_bytes_unsigned(alert.net_delta_bytes.max(0) as u64);
    let free_str = format_iec_bytes_unsigned(alert.volume_free_bytes);

    match advisory {
        Some(adv) => {
            let title = if adv.is_escalated {
                format!("磁盘空间持续暴涨高优预警 · {}\\", alert.volume)
            } else {
                format!("磁盘空间异常暴涨预警 · {}\\", alert.volume)
            };
            let compact_path = middle_truncate_notification_path(&adv.contributor_path, 56);
            let body = format!(
                "{window_label}内净增 +{delta_str}（剩余可用 {free_str}），主要写入：{compact_path}；建议：{}（打开 DiskPulse 预检，仅建议不自动删）",
                adv.action_label
            );
            DesktopNotificationRequest {
                title,
                body,
                severity: DesktopNotificationSeverity::Warning,
                duration_ms: Some(10_000),
                force_when_focused: false,
                dedup_key: Some(alert.alert_id.clone()),
            }
        }
        None => {
            let top_suffix = alert
                .top_contributors
                .first()
                .map(|c| format!("，主要写入：{}", c.path))
                .unwrap_or_default();

            DesktopNotificationRequest {
                title: format!("磁盘空间异常暴涨预警 · {}\\", alert.volume),
                body: format!(
                    "{window_label}内净增 +{delta_str}（剩余可用 {free_str}）{top_suffix}"
                ),
                severity: DesktopNotificationSeverity::Warning,
                duration_ms: Some(10_000),
                force_when_focused: false,
                dedup_key: Some(alert.alert_id.clone()),
            }
        }
    }
}

fn middle_truncate_notification_path(path: &str, max_chars: usize) -> String {
    let chars: Vec<char> = path.chars().collect();
    if chars.len() <= max_chars || max_chars < 12 {
        return path.to_string();
    }
    let keep = max_chars - 1;
    let head = keep / 2;
    let tail = keep - head;
    let mut out = String::with_capacity(path.len());
    for &c in &chars[..head] {
        out.push(c);
    }
    out.push('…');
    for &c in &chars[chars.len() - tail..] {
        out.push(c);
    }
    out
}

fn format_iec_bytes_unsigned(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MB", b / MIB)
    } else if b >= KIB {
        format!("{:.0} KB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(windows)]
fn run_elevated_service_cli(
    svc_exe: &Path,
    args: &[String],
    action_label: &str,
) -> Result<(), CommandError> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_CANCELLED, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND,
        WAIT_OBJECT_0,
    };
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS,
        SHELLEXECUTEINFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

    if !svc_exe.is_file() {
        return Err(CommandError::new(
            "helper_not_found",
            format!("未找到后台哨兵服务可执行文件 '{}'", svc_exe.display()),
        ));
    }

    let to_wide = |s: &OsStr| -> Vec<u16> { s.encode_wide().chain(std::iter::once(0)).collect() };

    let verb = to_wide(OsStr::new("runas"));
    let file = to_wide(svc_exe.as_os_str());
    let params_str = args
        .iter()
        .map(|a| quote_win32_arg(a))
        .collect::<Vec<_>>()
        .join(" ");
    let params = to_wide(OsStr::new(&params_str));
    let dir = svc_exe.parent().map(|p| to_wide(p.as_os_str()));

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        lpDirectory: dir.as_ref().map_or(PCWSTR::null(), |d| PCWSTR(d.as_ptr())),
        nShow: SW_HIDE.0,
        ..Default::default()
    };

    if let Err(err) = unsafe { ShellExecuteExW(&mut sei) } {
        let last = unsafe { GetLastError() };
        if last == ERROR_CANCELLED {
            return Err(CommandError::new(
                "elevation_cancelled",
                format!("用户取消了管理员权限确认（UAC），未执行{action_label}"),
            ));
        }
        if last == ERROR_FILE_NOT_FOUND || last == ERROR_PATH_NOT_FOUND {
            return Err(CommandError::with_detail(
                "helper_not_found",
                format!("未找到后台哨兵服务程序 '{}'", svc_exe.display()),
                err.to_string(),
            ));
        }
        return Err(CommandError::with_detail(
            "internal_error",
            format!("{action_label}启动提权失败"),
            format!("win32_error={}: {err}", last.0),
        ));
    }

    if sei.hProcess.is_invalid() || sei.hProcess.0.is_null() {
        return Err(CommandError::new(
            "internal_error",
            format!("{action_label}未返回进程句柄"),
        ));
    }

    struct ProcessHandleGuard(windows::Win32::Foundation::HANDLE);
    impl Drop for ProcessHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() && !self.0 .0.is_null() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }
    let handle_guard = ProcessHandleGuard(sei.hProcess);

    let wait_res = unsafe { WaitForSingleObject(handle_guard.0, SERVICE_INSTALLER_WAIT_MS) };
    if wait_res != WAIT_OBJECT_0 {
        return Err(CommandError::new(
            "helper_start_timeout",
            format!("{action_label}等待执行超时（30 秒）"),
        ));
    }

    let mut exit_code: u32 = 1;
    unsafe { GetExitCodeProcess(handle_guard.0, &mut exit_code) }.map_err(|err| {
        CommandError::with_detail(
            "internal_error",
            format!("读取{action_label}退出码失败"),
            err.to_string(),
        )
    })?;

    if exit_code != 0 {
        return Err(CommandError::with_detail(
            "internal_error",
            format!("{action_label}失败（退出码 {exit_code}）"),
            format!("command: {} {}", svc_exe.display(), params_str),
        ));
    }

    Ok(())
}

#[cfg(not(windows))]
fn run_elevated_service_cli(
    _svc_exe: &Path,
    _args: &[String],
    _action_label: &str,
) -> Result<(), CommandError> {
    Err(CommandError::new(
        "unsupported_command",
        "Windows Service management is only supported on Windows",
    ))
}

#[cfg(test)]
mod tests {
    use core_protocol::SurgeContributor;

    use super::*;

    #[test]
    fn watched_volumes_normalization_deduplicates_and_defaults_to_c() {
        assert_eq!(
            normalize_watched_volumes(&[]).unwrap(),
            vec!["C:".to_string()]
        );
        assert_eq!(
            normalize_watched_volumes(&[
                " c:\\ ".to_string(),
                "D:".to_string(),
                "C:".to_string(),
                "".to_string(),
            ])
            .unwrap(),
            vec!["C:".to_string(), "D:".to_string()]
        );
        assert!(normalize_watched_volumes(&["invalid_vol".to_string()]).is_err());
    }

    #[test]
    fn install_and_uninstall_cli_args_quote_paths_with_spaces() {
        let install_args = build_install_cli_args(
            "S-1-5-21-1-2-3-1001",
            Path::new(r"C:\Program Files\DiskPulse\diskpulse.exe"),
            &["C:".to_string(), "D:".to_string()],
        );
        assert_eq!(
            install_args,
            vec![
                "install",
                "--allowed-sid",
                "S-1-5-21-1-2-3-1001",
                "--ui-exe",
                r"C:\Program Files\DiskPulse\diskpulse.exe",
                "--volumes",
                "C:,D:",
            ]
        );
        assert_eq!(
            quote_win32_arg(r"C:\Program Files\DiskPulse\diskpulse.exe"),
            r#""C:\Program Files\DiskPulse\diskpulse.exe""#
        );
        assert_eq!(
            build_uninstall_cli_args(true),
            vec!["uninstall", "--purge-config"]
        );
        assert_eq!(build_uninstall_cli_args(false), vec!["uninstall"]);
    }

    #[test]
    fn minimize_to_tray_predicate_requires_opt_in_running_service_and_not_quitting() {
        assert!(!should_minimize_to_tray(false, true, false));
        assert!(!should_minimize_to_tray(true, false, false));
        assert!(!should_minimize_to_tray(true, true, true));
        assert!(should_minimize_to_tray(true, true, false));
    }

    #[test]
    fn surge_alert_notification_uses_warning_severity_and_scheduled_label_matches_spec() {
        let alert = UsnSurgeAlert {
            alert_id: "alert-1".to_string(),
            volume: "C:".to_string(),
            window_kind: SurgeWindowKind::TenMinutes,
            detected_at_ms: 1_765_000_000_000,
            net_delta_bytes: 3 * 1024 * 1024 * 1024,
            threshold_bytes: 2 * 1024 * 1024 * 1024,
            volume_free_bytes: 12 * 1024 * 1024 * 1024,
            top_contributors: vec![SurgeContributor {
                frn: 42,
                path: r"C:\Users\Alice\Downloads".to_string(),
                delta_bytes: 3 * 1024 * 1024 * 1024,
            }],
            acknowledged: false,
        };
        let req = format_surge_alert_notification(&alert);
        assert_eq!(req.severity, DesktopNotificationSeverity::Warning);
        assert!(req.title.contains("C:\\"));
        assert!(req.body.contains("10 分钟"));
        assert!(req.body.contains("3.00 GB"));
        assert!(req.body.contains("12.00 GB"));
        assert!(req.body.contains(r"C:\Users\Alice\Downloads"));

        assert_eq!(
            format_scheduled_snapshot_label("2026-12-12 08:30"),
            "每日静默快照 (2026-12-12 08:30)"
        );
    }

    #[test]
    fn surge_alert_notification_with_advisory_preserves_jump_hint_within_win32_utf16_budget() {
        use crate::dto::RecipeKind;
        use crate::usn_advisor::{
            UsnAdvisoryActionKind, UsnAdvisoryEscalationReason, UsnAdvisoryFollowUpAction,
            UsnAdvisoryJumpTargetKind, UsnAdvisoryPriority,
        };

        let long_path = format!(
            r"C:\Users\Alice\Very Long Workspace Name\{}\AppData\Local\npm-cache",
            "deep_nested_segment\\".repeat(8)
        );
        let alert = UsnSurgeAlert {
            alert_id: "alert-adv-1".to_string(),
            volume: "C:".to_string(),
            window_kind: SurgeWindowKind::OneHour,
            detected_at_ms: 1_765_000_000_000,
            net_delta_bytes: 9 * 1024 * 1024 * 1024,
            threshold_bytes: 5 * 1024 * 1024 * 1024,
            volume_free_bytes: 4 * 1024 * 1024 * 1024,
            top_contributors: vec![SurgeContributor {
                frn: 77,
                path: long_path.clone(),
                delta_bytes: 9 * 1024 * 1024 * 1024,
            }],
            acknowledged: false,
        };
        let summary = SurgeAdvisoryNotificationSummaryDto {
            advisory_id: "alert-adv-1:deadbeef1234".to_string(),
            cooldown_key: "deadbeef1234".to_string(),
            alert_id: "alert-adv-1".to_string(),
            volume: "C:".to_string(),
            contributor_path: long_path,
            matched_prefix: r"C:\Users\Alice\AppData\Local\npm-cache".to_string(),
            delta_bytes: 9 * 1024 * 1024 * 1024,
            action_kind: UsnAdvisoryActionKind::Recipe,
            suggested_recipe_kind: Some(RecipeKind::SoftwareSafeCache),
            cooldown_recipe_key: "software_safe_cache".to_string(),
            follow_up_actions: vec![UsnAdvisoryFollowUpAction::PreviewRecipe],
            jump_target: UsnAdvisoryJumpTargetKind::InspectorRecipePreflight,
            priority: UsnAdvisoryPriority::High,
            is_escalated: true,
            escalation_reason: Some(UsnAdvisoryEscalationReason::DeltaAndLowFreeSpace),
            action_label: "预检安全缓存清理".to_string(),
            title: "安全缓存快速增长".to_string(),
            summary: "npm 缓存激增".to_string(),
            read_only_advisory: true,
        };

        let req = format_surge_alert_notification_with_advisory(&alert, Some(&summary));
        assert_eq!(req.dedup_key.as_deref(), Some("alert-adv-1"));
        assert_eq!(req.severity, DesktopNotificationSeverity::Warning);
        assert!(req.title.contains("高优预警"));
        assert!(req.title.encode_utf16().count() <= 63);
        assert!(req.body.encode_utf16().count() <= 255);
        assert!(req.body.contains("建议：预检安全缓存清理"));
        assert!(req.body.contains("仅建议不自动删"));
    }
}
