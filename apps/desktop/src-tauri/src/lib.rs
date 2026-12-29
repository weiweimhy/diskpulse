//! Normal-privilege Tauri v2 desktop backend for DiskPulse.
//!
//! Architecture invariants (Spec 03):
//! - Main UI process always runs as normal user (`asInvoker`), never elevated.
//! - Owns `resolve_data_dir()` portable probe, SQLite `SnapshotStore`, `CompiledRuleEngine`,
//!   and the `PrivilegedBackend` IPC handle (`OnDemandHelperBackend` in V1).
//! - Explicitly invokes `backend.shutdown()` on window destruction / app exit so no elevated
//!   Helper lingers after the UI terminates.

pub mod actions;
pub mod autopilot;
pub mod backend_router;
pub mod commands;
pub mod config_relocate;
pub mod docker_wsl;
pub mod dormant;
pub mod dto;
pub mod duplicates;
pub mod explorer;
pub mod folder_picker;
pub mod governance;
pub mod im_archive;
pub mod known_folders;
pub mod msix;
pub mod notifier;
pub mod onedrive;
pub mod playbooks;
pub mod report_export;
pub mod sentinel;
pub mod software;
pub mod software_icons;
pub mod state;
pub mod uninstall;
pub mod updater;
pub mod user_rules;
pub mod usn_advisor;
pub mod version_family;
pub mod wof;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use core_protocol::BackendKind;
use tauri::menu::{MenuBuilder, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{
    AppHandle, Emitter, LogicalPosition, LogicalSize, Manager, RunEvent, WebviewWindow, Window,
    WindowEvent,
};

use crate::dto::WindowBoundsConfig;
use crate::notifier::{DesktopNotificationRequest, DesktopNotificationSeverity};
use crate::sentinel::should_minimize_to_tray;
use crate::state::DesktopState;

const SENTINEL_TRAY_ID: &str = "diskpulse-sentinel-tray";
const TRAY_MENU_OPEN_ID: &str = "sentinel_open";
const TRAY_MENU_CHECK_SURGE_ID: &str = "sentinel_check_surge";
const TRAY_MENU_QUIT_ID: &str = "sentinel_quit";
const SCHEDULED_SNAPSHOT_CHECK_INTERVAL: Duration = Duration::from_secs(15 * 60);
const SCHEDULED_AUTOPILOT_CHECK_INTERVAL: Duration = Duration::from_secs(5 * 60);

struct AppLifecycleFlags {
    explicit_quit: AtomicBool,
    stop_bg_worker: AtomicBool,
}

impl Default for AppLifecycleFlags {
    fn default() -> Self {
        Self {
            explicit_quit: AtomicBool::new(false),
            stop_bg_worker: AtomicBool::new(false),
        }
    }
}

fn show_and_focus_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

pub(crate) fn sync_tray_icon_visibility(app: &AppHandle, state: &DesktopState) {
    let Some(tray) = app.tray_by_id(SENTINEL_TRAY_ID) else {
        return;
    };
    let prefs = state.user_preferences_config();
    let service_running = state.backend().backend_kind() == BackendKind::WindowsService;
    let main_hidden = app
        .get_webview_window("main")
        .and_then(|w| w.is_visible().ok())
        .is_some_and(|visible| !visible);
    let visible = (prefs.minimize_to_tray_on_close && service_running) || main_hidden;
    let _ = tray.set_visible(visible);
}

fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

const MIN_VISIBLE_OVERLAP_WIDTH: i64 = 120;
const MIN_VISIBLE_OVERLAP_HEIGHT: i64 = 80;
const WINDOW_BOUNDS_DEBOUNCE: Duration = Duration::from_millis(450);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LogicalWorkArea {
    x: i32,
    y: i32,
    width: i32,
    height: i32,
}

/// Verifies that restoring `(x, y, width, height)` leaves at least `120×80` logical pixels
/// inside at least one currently attached monitor's work area (Spec 06 §5.4), preventing windows
/// from restoring off-screen after external displays are unplugged.
fn is_window_position_visible_on_monitors(
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    monitors: &[LogicalWorkArea],
) -> bool {
    let win_left = i64::from(x);
    let win_top = i64::from(y);
    let win_right = win_left.saturating_add(i64::from(width));
    let win_bottom = win_top.saturating_add(i64::from(height));

    monitors.iter().any(|m| {
        if m.width <= 0 || m.height <= 0 {
            return false;
        }
        let mon_left = i64::from(m.x);
        let mon_top = i64::from(m.y);
        let mon_right = mon_left.saturating_add(i64::from(m.width));
        let mon_bottom = mon_top.saturating_add(i64::from(m.height));

        let overlap_w = win_right.min(mon_right) - win_left.max(mon_left);
        let overlap_h = win_bottom.min(mon_bottom) - win_top.max(mon_top);
        overlap_w >= MIN_VISIBLE_OVERLAP_WIDTH
            && overlap_h >= MIN_VISIBLE_OVERLAP_HEIGHT
            && win_top >= mon_top - 16
    })
}

fn merge_captured_bounds(
    prev_normal: Option<WindowBoundsConfig>,
    width: u32,
    height: u32,
    x: i32,
    y: i32,
    maximized: bool,
) -> WindowBoundsConfig {
    if maximized {
        if let Some(prev) = prev_normal {
            return WindowBoundsConfig {
                maximized: true,
                ..prev.sanitized()
            };
        }
    }
    WindowBoundsConfig {
        width,
        height,
        x: Some(x),
        y: Some(y),
        maximized,
    }
    .sanitized()
}

struct WindowBoundsDebouncer {
    pending: Mutex<Option<(WindowBoundsConfig, Instant)>>,
    last_normal: Mutex<Option<WindowBoundsConfig>>,
    worker_running: AtomicBool,
}

impl WindowBoundsDebouncer {
    fn new(initial: Option<WindowBoundsConfig>) -> Self {
        let initial_normal = initial.map(|b| WindowBoundsConfig {
            maximized: false,
            ..b.sanitized()
        });
        Self {
            pending: Mutex::new(None),
            last_normal: Mutex::new(initial_normal),
            worker_running: AtomicBool::new(false),
        }
    }

    fn capture_window_bounds(&self, window: &Window) -> Option<WindowBoundsConfig> {
        if window.is_minimized().unwrap_or(false) {
            return None;
        }
        let scale = window.scale_factor().unwrap_or(1.0).max(0.5);
        let size = window.inner_size().ok()?;
        let pos = window.outer_position().ok()?;
        let maximized = window.is_maximized().unwrap_or(false);
        let logical_w = ((size.width as f64) / scale).round().max(1.0) as u32;
        let logical_h = ((size.height as f64) / scale).round().max(1.0) as u32;
        let logical_x = ((pos.x as f64) / scale).round() as i32;
        let logical_y = ((pos.y as f64) / scale).round() as i32;

        let prev_normal = self.last_normal.lock().ok().and_then(|g| *g);
        let merged = merge_captured_bounds(
            prev_normal,
            logical_w,
            logical_h,
            logical_x,
            logical_y,
            maximized,
        );
        if !maximized {
            if let Ok(mut guard) = self.last_normal.lock() {
                *guard = Some(merged);
            }
        }
        Some(merged)
    }

    fn schedule(self: &Arc<Self>, state: Arc<DesktopState>, bounds: WindowBoundsConfig) {
        if let Ok(mut guard) = self.pending.lock() {
            *guard = Some((bounds, Instant::now()));
        }
        if !self.worker_running.swap(true, Ordering::AcqRel) {
            let debouncer = Arc::clone(self);
            tauri::async_runtime::spawn_blocking(move || loop {
                let next_wait = {
                    let guard = debouncer.pending.lock().ok();
                    match guard.as_deref().copied().flatten() {
                        Some((_, ts)) => {
                            let elapsed = ts.elapsed();
                            if elapsed >= WINDOW_BOUNDS_DEBOUNCE {
                                None
                            } else {
                                Some(WINDOW_BOUNDS_DEBOUNCE - elapsed)
                            }
                        }
                        None => {
                            debouncer.worker_running.store(false, Ordering::Release);
                            return;
                        }
                    }
                };
                if let Some(wait_dur) = next_wait {
                    std::thread::sleep(wait_dur);
                    continue;
                }

                let to_save = debouncer
                    .pending
                    .lock()
                    .ok()
                    .and_then(|mut g| g.take())
                    .map(|(b, _)| b);
                if let Some(b) = to_save {
                    let _ = state.save_window_bounds(b);
                }

                debouncer.worker_running.store(false, Ordering::Release);
                let has_more = debouncer
                    .pending
                    .lock()
                    .ok()
                    .map(|g| g.is_some())
                    .unwrap_or(false);
                if has_more && !debouncer.worker_running.swap(true, Ordering::AcqRel) {
                    continue;
                }
                break;
            });
        }
    }

    fn flush_now(&self, state: &DesktopState, latest: Option<WindowBoundsConfig>) {
        let pending = self
            .pending
            .lock()
            .ok()
            .and_then(|mut g| g.take())
            .map(|(b, _)| b);
        if let Some(bounds) = latest.or(pending) {
            let _ = state.save_window_bounds(bounds);
        }
    }
}

fn restore_main_window_bounds(window: &WebviewWindow, bounds: WindowBoundsConfig) {
    let clamped = bounds.sanitized();
    let _ = window.set_size(LogicalSize::new(
        f64::from(clamped.width),
        f64::from(clamped.height),
    ));

    let monitors: Vec<LogicalWorkArea> = window
        .available_monitors()
        .unwrap_or_default()
        .into_iter()
        .map(|m| {
            let scale = m.scale_factor().max(0.5);
            let wa = m.work_area();
            LogicalWorkArea {
                x: ((wa.position.x as f64) / scale).round() as i32,
                y: ((wa.position.y as f64) / scale).round() as i32,
                width: ((wa.size.width as f64) / scale).round() as i32,
                height: ((wa.size.height as f64) / scale).round() as i32,
            }
        })
        .collect();

    if let (Some(x), Some(y)) = (clamped.x, clamped.y) {
        if is_window_position_visible_on_monitors(x, y, clamped.width, clamped.height, &monitors) {
            let _ = window.set_position(LogicalPosition::new(f64::from(x), f64::from(y)));
        } else {
            let _ = window.center();
        }
    } else {
        let _ = window.center();
    }

    if clamped.maximized {
        let _ = window.maximize();
    }
}

/// Launches the Tauri v2 desktop application.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = tauri::Builder::default()
        .setup(|app| {
            let resource_dir = app.path().resource_dir().ok();
            let desktop_state = DesktopState::initialize(resource_dir.as_deref())
                .map_err(std::io::Error::other)?;
            let saved_bounds = desktop_state.saved_window_bounds();
            let state_arc = Arc::new(desktop_state);
            let lifecycle = Arc::new(AppLifecycleFlags::default());
            app.manage(Arc::clone(&state_arc));
            app.manage(Arc::clone(&lifecycle));
            app.manage(Arc::new(WindowBoundsDebouncer::new(saved_bounds)));
            if let (Some(main_window), Some(bounds)) =
                (app.get_webview_window("main"), saved_bounds)
            {
                restore_main_window_bounds(&main_window, bounds);
            }

            // V1.5 Optional Tray Icon for zero-second wake & surge monitoring (Spec 07 §6.2)
            let open_item = MenuItemBuilder::with_id(TRAY_MENU_OPEN_ID, "打开 DiskPulse")
                .build(app)?;
            let check_item =
                MenuItemBuilder::with_id(TRAY_MENU_CHECK_SURGE_ID, "立即检查暴涨").build(app)?;
            let quit_item = MenuItemBuilder::with_id(TRAY_MENU_QUIT_ID, "彻底退出").build(app)?;
            let tray_menu = MenuBuilder::new(app)
                .items(&[&open_item, &check_item, &quit_item])
                .build()?;

            let mut tray_builder = TrayIconBuilder::with_id(SENTINEL_TRAY_ID)
                .tooltip("DiskPulse 磁盘哨兵")
                .menu(&tray_menu)
                .show_menu_on_left_click(false)
                .on_tray_icon_event(|tray, event| match event {
                    TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    }
                    | TrayIconEvent::DoubleClick {
                        button: MouseButton::Left,
                        ..
                    } => {
                        show_and_focus_main_window(tray.app_handle());
                    }
                    _ => {}
                })
                .on_menu_event(|app_handle, event| {
                    let id = event.id().as_ref();
                    if id == TRAY_MENU_OPEN_ID {
                        show_and_focus_main_window(app_handle);
                    } else if id == TRAY_MENU_CHECK_SURGE_ID {
                        let app_cloned = app_handle.clone();
                        tauri::async_runtime::spawn_blocking(move || {
                            let Some(state) = app_cloned.try_state::<Arc<DesktopState>>() else {
                                return;
                            };
                            #[cfg(windows)]
                            let hwnd = app_cloned
                                .get_webview_window("main")
                                .and_then(|w| w.hwnd().ok().map(|h| h.0 as isize));
                            #[cfg(not(windows))]
                            let hwnd: Option<isize> = None;

                            let check_result =
                                state.inspect_sentinel_surge_and_notify(hwnd, false, true);
                            let mut event_active_alerts = 0usize;
                            let mut event_summaries = Vec::new();
                            match check_result {
                                Ok(state::SentinelSurgeCheckOutcome::Healthy) => {
                                    let _ = state.send_desktop_notification_with_context(
                                        hwnd,
                                        false,
                                        &DesktopNotificationRequest {
                                            title: "DiskPulse 哨兵巡检".to_string(),
                                            body: "当前受监控卷写入速率正常，未发现异常暴涨。"
                                                .to_string(),
                                            severity: DesktopNotificationSeverity::Info,
                                            duration_ms: Some(4_000),
                                            force_when_focused: true,
                                            dedup_key: None,
                                        },
                                    );
                                }
                                Ok(state::SentinelSurgeCheckOutcome::BackendUnavailable) => {
                                    let _ = state.send_desktop_notification_with_context(
                                        hwnd,
                                        false,
                                        &DesktopNotificationRequest {
                                            title: "DiskPulse 哨兵未连接".to_string(),
                                            body: "哨兵服务未运行或未连接，无法执行实时写入巡检（请在设置页查看服务状态）。"
                                                .to_string(),
                                            severity: DesktopNotificationSeverity::Warning,
                                            duration_ms: Some(5_000),
                                            force_when_focused: true,
                                            dedup_key: None,
                                        },
                                    );
                                }
                                Ok(state::SentinelSurgeCheckOutcome::AlertsPresent {
                                    active_alert_count,
                                    dispatched_toasts: 0,
                                    toast_disabled,
                                    suppressed_by_advisor_count,
                                    advisory_summaries,
                                }) => {
                                    event_active_alerts = active_alert_count;
                                    let reason = if toast_disabled {
                                        "桌面暴涨通知已关闭"
                                    } else if suppressed_by_advisor_count >= active_alert_count
                                        && advisory_summaries.is_empty()
                                    {
                                        "相关路径已处于冷却/静音或自身操作自抑制期"
                                    } else {
                                        "通知已在当前会话去重"
                                    };
                                    let advisory_hint = advisory_summaries
                                        .first()
                                        .map(|s| {
                                            format!(
                                                "；首要建议：{}（打开主窗口预检，仅建议不自动删）",
                                                s.action_label
                                            )
                                        })
                                        .unwrap_or_else(|| "，请打开主窗口查看详情。".to_string());
                                    event_summaries = advisory_summaries;
                                    let _ = state.send_desktop_notification_with_context(
                                        hwnd,
                                        false,
                                        &DesktopNotificationRequest {
                                            title: "DiskPulse 哨兵巡检 · 存在异常告警".to_string(),
                                            body: format!(
                                                "检测到 {active_alert_count} 条未确认空间暴涨告警（{reason}）{advisory_hint}"
                                            ),
                                            severity: DesktopNotificationSeverity::Warning,
                                            duration_ms: Some(6_000),
                                            force_when_focused: true,
                                            dedup_key: None,
                                        },
                                    );
                                }
                                Ok(state::SentinelSurgeCheckOutcome::AlertsPresent {
                                    active_alert_count,
                                    advisory_summaries,
                                    ..
                                }) => {
                                    // Individual surge alert toasts with jumpable summaries were
                                    // just dispatched.
                                    event_active_alerts = active_alert_count;
                                    event_summaries = advisory_summaries;
                                }
                                Err(err) => {
                                    let _ = state.send_desktop_notification_with_context(
                                        hwnd,
                                        false,
                                        &DesktopNotificationRequest {
                                            title: "DiskPulse 哨兵巡检失败".to_string(),
                                            body: format!(
                                                "查询哨兵遥测失败：{}（请检查 DiskPulseSvc 服务状态）。",
                                                err.message
                                            ),
                                            severity: DesktopNotificationSeverity::Error,
                                            duration_ms: Some(6_000),
                                            force_when_focused: true,
                                            dedup_key: None,
                                        },
                                    );
                                }
                            }
                            let _ = app_cloned.emit(
                                "sentinel-surge-check",
                                state::SentinelSurgeCheckEventDto {
                                    checked_at_ms: current_unix_ms(),
                                    active_alert_count: event_active_alerts,
                                    advisory_summaries: event_summaries,
                                },
                            );
                        });
                    } else if id == TRAY_MENU_QUIT_ID {
                        if let Some(flags) = app_handle.try_state::<Arc<AppLifecycleFlags>>() {
                            flags.explicit_quit.store(true, Ordering::Release);
                            flags.stop_bg_worker.store(true, Ordering::Release);
                        }
                        if let Some(state) = app_handle.try_state::<Arc<DesktopState>>() {
                            state.shutdown_backend();
                        }
                        app_handle.exit(0);
                    }
                });
            if let Some(icon) = app.default_window_icon().cloned() {
                tray_builder = tray_builder.icon(icon);
            }
            let _ = tray_builder.build(app)?;
            sync_tray_icon_visibility(app.handle(), &state_arc);

            // Background scheduler: every 15 minutes checks daily silent scheduled snapshots
            // (`SnapshotTrigger::Scheduled`), every 5 minutes checks due controlled autopilot
            // schedules (`E6.5b`, Spec 10 §7.2), and dispatches background surge toasts when hidden.
            let bg_app = app.handle().clone();
            let bg_state = Arc::clone(&state_arc);
            let bg_flags = Arc::clone(&lifecycle);
            let _ = std::thread::Builder::new()
                .name("diskpulse-sentinel-scheduler".to_string())
                .spawn(move || {
                    let mut last_snapshot_check = Instant::now();
                    let mut last_autopilot_check = Instant::now();
                    let mut last_tray_poll = Instant::now();
                    while !bg_flags.stop_bg_worker.load(Ordering::Acquire) {
                        std::thread::sleep(Duration::from_secs(5));
                        if bg_flags.stop_bg_worker.load(Ordering::Acquire) {
                            break;
                        }
                        if last_snapshot_check.elapsed() >= SCHEDULED_SNAPSHOT_CHECK_INTERVAL {
                            last_snapshot_check = Instant::now();
                            if let Ok(reports) =
                                bg_state.run_scheduled_sentinel_snapshots_if_due(current_unix_ms())
                            {
                                if !reports.is_empty() {
                                    let _ = bg_app.emit("sentinel-snapshot-created", reports.len());
                                }
                            }
                        }
                        if last_autopilot_check.elapsed() >= SCHEDULED_AUTOPILOT_CHECK_INTERVAL {
                            last_autopilot_check = Instant::now();
                            #[cfg(windows)]
                            let hwnd = bg_app
                                .get_webview_window("main")
                                .and_then(|w| w.hwnd().ok().map(|h| h.0 as isize));
                            #[cfg(not(windows))]
                            let hwnd: Option<isize> = None;
                            let now_ms = current_unix_ms();
                            if let Ok(execs) = bg_state.run_due_autopilot_schedules(now_ms, hwnd) {
                                if !execs.is_empty() {
                                    let runs: Vec<_> = execs.into_iter().map(|e| e.run).collect();
                                    let executed_count = runs.len();
                                    let _ = bg_app.emit(
                                        "autopilot-schedule-run",
                                        autopilot::AutopilotScheduledRunEventDto {
                                            checked_at_ms: now_ms,
                                            executed_count,
                                            runs,
                                        },
                                    );
                                }
                            }
                        }
                        let main_hidden = bg_app
                            .get_webview_window("main")
                            .and_then(|w| w.is_visible().ok())
                            .is_some_and(|visible| !visible);
                        if main_hidden {
                            let poll_secs =
                                u64::from(bg_state.user_preferences_config().sentinel_poll_interval_secs.max(5));
                            if last_tray_poll.elapsed() >= Duration::from_secs(poll_secs) {
                                last_tray_poll = Instant::now();
                                #[cfg(windows)]
                                let hwnd = bg_app
                                    .get_webview_window("main")
                                    .and_then(|w| w.hwnd().ok().map(|h| h.0 as isize));
                                #[cfg(not(windows))]
                                let hwnd: Option<isize> = None;
                                if let Ok(state::SentinelSurgeCheckOutcome::AlertsPresent {
                                    active_alert_count,
                                    dispatched_toasts,
                                    advisory_summaries,
                                    ..
                                }) = bg_state.inspect_sentinel_surge_and_notify(hwnd, false, false)
                                {
                                    if dispatched_toasts > 0 {
                                        let _ = bg_app.emit(
                                            "sentinel-surge-check",
                                            state::SentinelSurgeCheckEventDto {
                                                checked_at_ms: current_unix_ms(),
                                                active_alert_count,
                                                advisory_summaries,
                                            },
                                        );
                                    }
                                }
                            }
                        }
                    }
                });

            Ok(())
        })
        .on_window_event(|window, event| match event {
            WindowEvent::Resized(_) | WindowEvent::Moved(_) => {
                if window.label() != "main" {
                    return;
                }
                if let (Some(state), Some(debouncer)) = (
                    window.app_handle().try_state::<Arc<DesktopState>>(),
                    window.app_handle().try_state::<Arc<WindowBoundsDebouncer>>(),
                ) {
                    if let Some(bounds) = debouncer.capture_window_bounds(window) {
                        debouncer.schedule(Arc::clone(state.inner()), bounds);
                    }
                }
            }
            WindowEvent::CloseRequested { api, .. } => {
                if window.label() != "main" {
                    return;
                }
                if let (Some(state), Some(debouncer)) = (
                    window.app_handle().try_state::<Arc<DesktopState>>(),
                    window.app_handle().try_state::<Arc<WindowBoundsDebouncer>>(),
                ) {
                    let latest = debouncer.capture_window_bounds(window);
                    debouncer.flush_now(state.inner(), latest);

                    let explicit_quit = window
                        .app_handle()
                        .try_state::<Arc<AppLifecycleFlags>>()
                        .is_some_and(|f| f.explicit_quit.load(Ordering::Acquire));
                    let prefs = state.user_preferences_config();
                    let service_running =
                        state.backend().backend_kind() == BackendKind::WindowsService;
                    if should_minimize_to_tray(
                        prefs.minimize_to_tray_on_close,
                        service_running,
                        explicit_quit,
                    ) {
                        api.prevent_close();
                        let _ = window.hide();
                        sync_tray_icon_visibility(window.app_handle(), state.inner());
                    }
                }
            }
            WindowEvent::Destroyed => {
                if let Some(state) = window.app_handle().try_state::<Arc<DesktopState>>() {
                    let state = Arc::clone(state.inner());
                    std::thread::spawn(move || {
                        state.shutdown_backend();
                    });
                }
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_app_bootstrap,
            commands::set_theme,
            commands::get_user_preferences,
            commands::update_user_preferences,
            commands::list_volumes,
            commands::get_helper_status,
            commands::release_helper,
            commands::scan_volume,
            commands::get_home_overview,
            commands::list_snapshots,
            commands::create_snapshot,
            commands::rename_snapshot,
            commands::set_snapshot_pinned,
            commands::delete_snapshot,
            commands::get_explorer_children,
            commands::get_treemap_tiles,
            commands::search_explorer_nodes,
            commands::get_node_profile,
            commands::get_large_files,
            commands::inspect_remediation_target,
            commands::preview_remediation_action,
            commands::execute_remediation_action,
            commands::preview_batch_safe_clean,
            commands::execute_batch_safe_clean,
            commands::preview_software_plan,
            commands::execute_software_plan,
            commands::discover_dormant_projects,
            commands::discover_onedrive_dehydrate_candidates,
            commands::probe_known_folders,
            commands::probe_config_relocations,
            commands::list_relocation_records,
            commands::rollback_relocation,
            commands::discover_im_cold_media,
            commands::list_im_archive_batches,
            commands::restore_im_archive_batch,
            commands::discover_version_families,
            commands::inspect_software_attributed_data,
            commands::probe_msix_relocation,
            commands::begin_uninstall_watch,
            commands::scan_uninstall_residue,
            commands::list_uninstall_sessions,
            commands::dismiss_uninstall_session,
            commands::discover_duplicate_files,
            commands::probe_docker_wsl,
            commands::estimate_wof_compression,
            commands::list_wof_batches,
            commands::undo_wof_batch,
            commands::get_governance_overview,
            commands::list_quarantine_items,
            commands::restore_quarantine_item,
            commands::restore_quarantine_batch,
            commands::purge_quarantine_item,
            commands::purge_quarantine_batch,
            commands::purge_quarantine_selected,
            commands::list_junction_entries,
            commands::recover_interrupted_junction,
            commands::restore_junction_entry,
            commands::list_env_redirects,
            commands::apply_env_redirect,
            commands::apply_env_redirects_batch,
            commands::revert_env_redirect,
            commands::list_audit_logs,
            commands::get_software_aggregation,
            commands::open_in_explorer,
            commands::pick_folder,
            commands::cancel_operation,
            commands::list_ignored_paths,
            commands::add_ignored_path,
            commands::remove_ignored_path,
            commands::list_user_rules,
            commands::delete_user_rule,
            commands::open_data_dir,
            commands::graceful_close_locking_process,
            commands::graceful_close_locking_processes_batch,
            commands::send_desktop_notification,
            commands::open_windows_apps_settings,
            commands::get_software_icons,
            commands::export_report,
            commands::get_sentinel_status,
            commands::install_sentinel_service,
            commands::uninstall_sentinel_service,
            commands::get_usn_telemetry,
            commands::acknowledge_usn_alerts,
            commands::update_sentinel_watch_config,
            commands::list_usn_governance_advisories,
            commands::snooze_usn_advisory,
            commands::mute_usn_advisory_path,
            commands::unmute_usn_advisory_path,
            commands::list_autopilot_schedules,
            commands::save_autopilot_schedule,
            commands::delete_autopilot_schedule,
            commands::run_autopilot_schedule_now,
            commands::list_autopilot_runs,
            commands::sync_autopilot_os_task,
            commands::list_user_playbooks,
            commands::save_user_playbook,
            commands::delete_user_playbook,
            commands::preview_user_playbook,
            commands::check_app_updates,
            commands::get_app_update_status,
            commands::get_app_update_download_state,
            commands::download_app_update,
            commands::cancel_app_update_download,
            commands::install_app_update,
            commands::open_external_url,
        ])
        .build(tauri::generate_context!())
        .expect("error while building DiskPulse Tauri application");

    app.run(|app_handle, event| {
        if matches!(event, RunEvent::Exit) {
            if let Some(flags) = app_handle.try_state::<Arc<AppLifecycleFlags>>() {
                flags.stop_bg_worker.store(true, Ordering::Release);
            }
            if let Some(state) = app_handle.try_state::<Arc<DesktopState>>() {
                state.shutdown_backend();
            }
        }
    });
}

#[cfg(test)]
mod window_bounds_tests {
    use super::*;
    use crate::dto::{MIN_WINDOW_HEIGHT, MIN_WINDOW_WIDTH};

    #[test]
    fn visible_monitor_check_accepts_on_screen_and_rejects_unplugged_display_coords() {
        let primary = LogicalWorkArea {
            x: 0,
            y: 0,
            width: 1920,
            height: 1040,
        };
        let monitors = [primary];

        // Normal on-screen placement
        assert!(is_window_position_visible_on_monitors(
            120, 80, 1280, 800, &monitors
        ));
        // Slightly overhanging right edge but still >= 120x80 visible
        assert!(is_window_position_visible_on_monitors(
            1780, 100, 1280, 800, &monitors
        ));
        // Previously on an unplugged right monitor (x = 2200): 0 overlap -> must reject & center
        assert!(!is_window_position_visible_on_monitors(
            2200, 100, 1280, 800, &monitors
        ));
        // Barely peeking by 80px horizontally (< 120px) -> must reject
        assert!(!is_window_position_visible_on_monitors(
            1840, 100, 1280, 800, &monitors
        ));
        // Titlebar lost way above top edge -> must reject
        assert!(!is_window_position_visible_on_monitors(
            200, -100, 1280, 800, &monitors
        ));
        // Empty monitor list -> fail safe to center
        assert!(!is_window_position_visible_on_monitors(
            100,
            100,
            1280,
            800,
            &[]
        ));
    }

    #[test]
    fn merge_captured_bounds_preserves_normal_geometry_when_maximized_and_clamps_small_sizes() {
        let prev = WindowBoundsConfig {
            width: 1360,
            height: 820,
            x: Some(90),
            y: Some(60),
            maximized: false,
        };
        let when_max = merge_captured_bounds(Some(prev), 1920, 1040, -8, -8, true);
        assert_eq!(when_max.width, 1360);
        assert_eq!(when_max.height, 820);
        assert_eq!(when_max.x, Some(90));
        assert_eq!(when_max.y, Some(60));
        assert!(when_max.maximized);

        let too_small = merge_captured_bounds(None, 400, 300, 10, 20, false);
        assert_eq!(too_small.width, MIN_WINDOW_WIDTH);
        assert_eq!(too_small.height, MIN_WINDOW_HEIGHT);
        assert!(!too_small.maximized);
    }
}
