//! Native Windows desktop notification dispatcher using Win32 `Shell_NotifyIconW` (Spec 06 §6.5).
//!
//! Design & portability invariants:
//! - Zero new third-party crates; reuses workspace `windows = "0.101"`.
//! - Zero persistent registry writes (no HKCU AUMID registration leftovers for portable builds).
//! - Uses a single fixed tray icon `uID = 0x4450_0001` bound to the main window `HWND`.
//! - Owns `HICON` via an RAII guard so `ExtractIconExW` handles are always destroyed cleanly
//!   without leaking GDI/USER objects (while never calling `DestroyIcon` on shared stock icons).
//! - Automatically removes the temporary tray icon via `NIM_DELETE` after 60s of inactivity
//!   (tracked via a monotonic generation counter) and synchronously on `RunEvent::Exit`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::dto::UserPreferencesConfig;

/// Fixed tray notification icon ID scoped to DiskPulse's main window `HWND` (Spec 06 §6.5).
pub const TRAY_ICON_UID: u32 = 0x4450_0001;

/// Default auto-removal delay so no stray tray icon lingers after a notification settles.
pub const DEFAULT_AUTO_CLEANUP_DELAY: Duration = Duration::from_secs(60);

/// Maximum path segment length preserved inside notification text before middle-ellipsis truncation.
pub const MAX_NOTIFICATION_PATH_CHARS: usize = 64;

/// Win32 `NOTIFYICONDATAW::szInfoTitle` holds 64 UTF-16 code units including the trailing NUL.
const MAX_TITLE_UTF16_UNITS: usize = 63;

/// Win32 `NOTIFYICONDATAW::szInfo` holds 256 UTF-16 code units including the trailing NUL.
const MAX_BODY_UTF16_UNITS: usize = 255;

/// Notification icon / severity tone mapped to Win32 `NIIF_*` flags.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopNotificationSeverity {
    #[default]
    Info,
    Warning,
    Error,
}

/// Request payload for `send_desktop_notification` (Spec 06 §6.5).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopNotificationRequest {
    pub title: String,
    pub body: String,
    #[serde(default)]
    pub severity: DesktopNotificationSeverity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default)]
    pub force_when_focused: bool,
    /// Optional deduplication key (e.g. `UsnSurgeAlert::alert_id`) shared between foreground
    /// polling and background tray notifications so an alert is toasted at most once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dedup_key: Option<String>,
}

/// Low-level platform backend abstraction enabling deterministic unit testing without live Win32 UI.
pub trait NotificationBackend: Send + Sync {
    fn show(
        &self,
        hwnd: isize,
        is_modify: bool,
        title: &str,
        body: &str,
        severity: DesktopNotificationSeverity,
    ) -> Result<(), String>;

    fn remove(&self, hwnd: isize);
}

#[derive(Debug, Default)]
struct NotifierLifecycleState {
    active_hwnd: Option<isize>,
    icon_added: bool,
    generation: u64,
}

/// Process-wide native desktop notification coordinator held inside [`crate::state::DesktopState`].
pub struct DesktopNotifier {
    backend: Arc<dyn NotificationBackend>,
    cleanup_delay: Duration,
    lifecycle: Arc<Mutex<NotifierLifecycleState>>,
}

impl DesktopNotifier {
    /// Constructs the production Windows notifier with a 60s auto-cleanup lifecycle.
    pub fn new_production() -> Self {
        #[cfg(windows)]
        let backend: Arc<dyn NotificationBackend> = Arc::new(win32::Win32NotifyIconBackend::new());
        #[cfg(not(windows))]
        let backend: Arc<dyn NotificationBackend> = Arc::new(NoopNotificationBackend);
        Self::with_backend(backend, DEFAULT_AUTO_CLEANUP_DELAY)
    }

    /// Deterministic constructor accepting an injected mock backend and custom cleanup delay.
    pub fn with_backend(backend: Arc<dyn NotificationBackend>, cleanup_delay: Duration) -> Self {
        Self {
            backend,
            cleanup_delay,
            lifecycle: Arc::new(Mutex::new(NotifierLifecycleState::default())),
        }
    }

    /// Evaluates user notification preferences and foreground focus suppression rules (Spec 06 §6.5).
    pub fn should_dispatch(
        prefs: &UserPreferencesConfig,
        is_window_focused: bool,
        force_when_focused: bool,
    ) -> bool {
        if !prefs.desktop_notifications_enabled {
            return false;
        }
        if prefs.notify_only_when_background && !force_when_focused && is_window_focused {
            return false;
        }
        true
    }

    /// Dispatches a sanitized native desktop notification and schedules auto-cleanup.
    ///
    /// Returns `Ok(true)` when a notification was actually shown, `Ok(false)` when body was empty.
    pub fn notify(
        &self,
        hwnd: isize,
        request: &DesktopNotificationRequest,
    ) -> Result<bool, String> {
        let body = sanitize_notification_text(&request.body, MAX_BODY_UTF16_UNITS);
        if body.is_empty() {
            return Ok(false);
        }
        let raw_title = sanitize_notification_text(&request.title, MAX_TITLE_UTF16_UNITS);
        let title = if raw_title.is_empty() {
            "DiskPulse".to_string()
        } else {
            raw_title
        };

        let expected_gen = {
            let mut state = self
                .lifecycle
                .lock()
                .map_err(|_| "desktop notifier lock poisoned".to_string())?;
            if state.icon_added && state.active_hwnd.is_some_and(|prev| prev != hwnd) {
                if let Some(prev_hwnd) = state.active_hwnd {
                    self.backend.remove(prev_hwnd);
                }
                state.icon_added = false;
            }
            let is_modify = state.icon_added && state.active_hwnd == Some(hwnd);
            self.backend
                .show(hwnd, is_modify, &title, &body, request.severity)?;
            state.icon_added = true;
            state.active_hwnd = Some(hwnd);
            state.generation = state.generation.saturating_add(1);
            state.generation
        };

        let lifecycle = Arc::clone(&self.lifecycle);
        let backend = Arc::clone(&self.backend);
        let delay = self.cleanup_delay;
        std::thread::spawn(move || {
            if !delay.is_zero() {
                std::thread::sleep(delay);
            }
            if let Ok(mut state) = lifecycle.lock() {
                if state.generation == expected_gen && state.icon_added {
                    if let Some(target_hwnd) = state.active_hwnd {
                        backend.remove(target_hwnd);
                    }
                    state.icon_added = false;
                }
            }
        });

        Ok(true)
    }

    /// Immediately removes any active notification icon and invalidates pending auto-cleanup timers.
    pub fn cleanup_now(&self) {
        if let Ok(mut state) = self.lifecycle.lock() {
            state.generation = state.generation.saturating_add(1);
            if state.icon_added {
                if let Some(hwnd) = state.active_hwnd {
                    self.backend.remove(hwnd);
                }
                state.icon_added = false;
            }
        }
    }
}

/// Sanitizes notification title/body text:
/// - Collapses line breaks/tabs/control chars into single spaces;
/// - Truncates any embedded Windows path exceeding 64 characters with middle ellipsis;
/// - Fits strictly within `max_utf16_units` (UTF-16 code units for Win32 fixed buffers).
pub fn sanitize_notification_text(raw: &str, max_utf16_units: usize) -> String {
    let collapsed: String = raw
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let normalized = collapsed.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.is_empty() {
        return String::new();
    }

    let truncated_paths = truncate_long_windows_paths(&normalized, MAX_NOTIFICATION_PATH_CHARS);
    truncate_to_utf16_units(&truncated_paths, max_utf16_units)
}

/// Middle-truncates embedded Windows drive paths (e.g. `C:\very\long\...`) over `max_chars`.
pub fn truncate_long_windows_paths(text: &str, max_chars: usize) -> String {
    let mut out = Vec::new();
    for token in text.split(' ') {
        if looks_like_windows_drive_path(token) && token.chars().count() > max_chars {
            out.push(middle_truncate_chars(token, max_chars));
        } else {
            out.push(token.to_string());
        }
    }
    out.join(" ")
}

fn looks_like_windows_drive_path(token: &str) -> bool {
    let trimmed = token.trim_matches(|c: char| {
        matches!(
            c,
            '「' | '」' | '(' | ')' | '"' | '\'' | ',' | '，' | '。' | ';'
        )
    });
    let bytes = trimmed.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn middle_truncate_chars(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars || max_chars < 8 {
        return chars.into_iter().take(max_chars).collect();
    }
    let keep_budget = max_chars - 1; // Reserve 1 char for '…'
    let head_len = keep_budget / 2;
    let tail_len = keep_budget - head_len;
    let mut result = String::with_capacity(s.len());
    for &c in &chars[..head_len] {
        result.push(c);
    }
    result.push('…');
    for &c in &chars[chars.len() - tail_len..] {
        result.push(c);
    }
    result
}

fn truncate_to_utf16_units(s: &str, max_units: usize) -> String {
    if max_units == 0 {
        return String::new();
    }
    if s.encode_utf16().count() <= max_units {
        return s.to_string();
    }
    let mut out = String::new();
    let mut used = 0usize;
    let target = max_units.saturating_sub(1);
    for ch in s.chars() {
        let len = ch.len_utf16();
        if used + len > target {
            break;
        }
        out.push(ch);
        used += len;
    }
    out.push('…');
    out
}

#[cfg(not(windows))]
struct NoopNotificationBackend;

#[cfg(not(windows))]
impl NotificationBackend for NoopNotificationBackend {
    fn show(
        &self,
        _hwnd: isize,
        _is_modify: bool,
        _title: &str,
        _body: &str,
        _severity: DesktopNotificationSeverity,
    ) -> Result<(), String> {
        Ok(())
    }

    fn remove(&self, _hwnd: isize) {}
}

#[cfg(windows)]
mod win32 {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::Shell::{
        ExtractIconExW, Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_SHOWTIP, NIF_TIP, NIIF_ERROR,
        NIIF_INFO, NIIF_RESPECT_QUIET_TIME, NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY,
        NOTIFYICONDATAW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, LoadIconW, HICON, IDI_APPLICATION};

    use super::{DesktopNotificationSeverity, NotificationBackend, TRAY_ICON_UID};

    /// RAII guard for a Win32 `HICON` handle.
    /// Destroys owned icons loaded via `ExtractIconExW` on drop, while never calling
    /// `DestroyIcon` on shared stock icons returned by `LoadIconW`.
    struct IconGuard {
        raw: isize,
        owned: bool,
    }

    impl IconGuard {
        fn load_app_or_default() -> Self {
            if let Ok(exe_path) = std::env::current_exe() {
                let wide: Vec<u16> = exe_path
                    .as_os_str()
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect();
                let mut small_icon = HICON::default();
                let extracted = unsafe {
                    ExtractIconExW(PCWSTR(wide.as_ptr()), 0, None, Some(&mut small_icon), 1)
                };
                if extracted > 0 && !small_icon.is_invalid() {
                    return Self {
                        raw: small_icon.0 as isize,
                        owned: true,
                    };
                }
            }

            let stock = unsafe { LoadIconW(None, IDI_APPLICATION) }.unwrap_or_default();
            Self {
                raw: stock.0 as isize,
                owned: false,
            }
        }

        fn as_hicon(&self) -> HICON {
            HICON(self.raw as *mut c_void)
        }
    }

    impl Drop for IconGuard {
        fn drop(&mut self) {
            if self.owned && self.raw != 0 {
                let _ = unsafe { DestroyIcon(HICON(self.raw as *mut c_void)) };
            }
        }
    }

    pub(super) struct Win32NotifyIconBackend {
        icon: IconGuard,
    }

    impl Win32NotifyIconBackend {
        pub(super) fn new() -> Self {
            Self {
                icon: IconGuard::load_app_or_default(),
            }
        }
    }

    fn write_utf16_fixed<const N: usize>(dst: &mut [u16; N], text: &str) {
        dst.fill(0);
        for (slot, unit) in dst
            .iter_mut()
            .take(N.saturating_sub(1))
            .zip(text.encode_utf16())
        {
            *slot = unit;
        }
    }

    impl NotificationBackend for Win32NotifyIconBackend {
        fn show(
            &self,
            hwnd: isize,
            is_modify: bool,
            title: &str,
            body: &str,
            severity: DesktopNotificationSeverity,
        ) -> Result<(), String> {
            if hwnd == 0 {
                return Err("missing valid main window HWND for Shell_NotifyIconW".to_string());
            }

            let severity_flag = match severity {
                DesktopNotificationSeverity::Info => NIIF_INFO,
                DesktopNotificationSeverity::Warning => NIIF_WARNING,
                DesktopNotificationSeverity::Error => NIIF_ERROR,
            };

            let mut nid = NOTIFYICONDATAW {
                cbSize: size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: HWND(hwnd as *mut c_void),
                uID: TRAY_ICON_UID,
                uFlags: NIF_ICON | NIF_TIP | NIF_INFO | NIF_SHOWTIP,
                hIcon: self.icon.as_hicon(),
                dwInfoFlags: severity_flag | NIIF_RESPECT_QUIET_TIME,
                ..Default::default()
            };
            write_utf16_fixed(&mut nid.szTip, "DiskPulse");
            write_utf16_fixed(&mut nid.szInfoTitle, title);
            write_utf16_fixed(&mut nid.szInfo, body);

            let ok = if is_modify {
                let modified = unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid).as_bool() };
                if modified {
                    true
                } else {
                    // Explorer may have restarted and dropped the previous tray entry; re-add cleanly.
                    unsafe { Shell_NotifyIconW(NIM_ADD, &nid).as_bool() }
                }
            } else {
                unsafe { Shell_NotifyIconW(NIM_ADD, &nid).as_bool() }
            };

            if ok {
                Ok(())
            } else {
                Err("Shell_NotifyIconW returned FALSE".to_string())
            }
        }

        fn remove(&self, hwnd: isize) {
            if hwnd == 0 {
                return;
            }
            let nid = NOTIFYICONDATAW {
                cbSize: size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: HWND(hwnd as *mut c_void),
                uID: TRAY_ICON_UID,
                ..Default::default()
            };
            let _ = unsafe { Shell_NotifyIconW(NIM_DELETE, &nid) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Call {
        Show {
            hwnd: isize,
            is_modify: bool,
            title: String,
            body: String,
            severity: DesktopNotificationSeverity,
        },
        Remove {
            hwnd: isize,
        },
    }

    #[derive(Default)]
    struct MockBackend {
        calls: Mutex<Vec<Call>>,
    }

    impl MockBackend {
        fn snapshot(&self) -> Vec<Call> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl NotificationBackend for MockBackend {
        fn show(
            &self,
            hwnd: isize,
            is_modify: bool,
            title: &str,
            body: &str,
            severity: DesktopNotificationSeverity,
        ) -> Result<(), String> {
            self.calls.lock().unwrap().push(Call::Show {
                hwnd,
                is_modify,
                title: title.to_string(),
                body: body.to_string(),
                severity,
            });
            Ok(())
        }

        fn remove(&self, hwnd: isize) {
            self.calls.lock().unwrap().push(Call::Remove { hwnd });
        }
    }

    #[test]
    fn should_dispatch_respects_enabled_and_background_focus_preferences() {
        let mut prefs = UserPreferencesConfig::default();
        assert!(prefs.desktop_notifications_enabled);
        assert!(prefs.notify_only_when_background);

        // Background window -> allowed; focused window -> suppressed unless forced.
        assert!(DesktopNotifier::should_dispatch(&prefs, false, false));
        assert!(!DesktopNotifier::should_dispatch(&prefs, true, false));
        assert!(DesktopNotifier::should_dispatch(&prefs, true, true));

        // Notify even when focused.
        prefs.notify_only_when_background = false;
        assert!(DesktopNotifier::should_dispatch(&prefs, true, false));

        // Master switch off -> always suppressed even if forced.
        prefs.desktop_notifications_enabled = false;
        assert!(!DesktopNotifier::should_dispatch(&prefs, false, true));
    }

    #[test]
    fn notifier_reuses_tray_icon_and_auto_cleans_after_generation_settles() {
        let backend = Arc::new(MockBackend::default());
        // Use a cleanup window wide enough to absorb Windows 15.6 ms timer granularity and
        // parallel test-suite scheduling jitter while still verifying generation handoff.
        let notifier = DesktopNotifier::with_backend(
            Arc::clone(&backend) as Arc<dyn NotificationBackend>,
            Duration::from_millis(400),
        );

        let sent1 = notifier
            .notify(
                0x1234,
                &DesktopNotificationRequest {
                    title: "搬家完成".to_string(),
                    body: "已搬迁至 D:\\AppDataLink\\Models".to_string(),
                    severity: DesktopNotificationSeverity::Info,
                    duration_ms: Some(6_200),
                    force_when_focused: false,
                    dedup_key: None,
                },
            )
            .unwrap();
        assert!(sent1);

        // Second notification well before first cleanup window -> must use NIM_MODIFY (is_modify = true)
        std::thread::sleep(Duration::from_millis(180));
        let sent2 = notifier
            .notify(
                0x1234,
                &DesktopNotificationRequest {
                    title: "压缩完成".to_string(),
                    body: "已释放 4.5 GB".to_string(),
                    severity: DesktopNotificationSeverity::Warning,
                    duration_ms: Some(9_000),
                    force_when_focused: false,
                    dedup_key: None,
                },
            )
            .unwrap();
        assert!(sent2);

        // Wait past first timer (>= 420 ms since notify1) while staying >= 160 ms ahead of second timer:
        // generation mismatch must keep the icon alive.
        std::thread::sleep(Duration::from_millis(240));
        let mid_calls = backend.snapshot();
        assert_eq!(mid_calls.len(), 2);
        assert!(matches!(
            &mid_calls[0],
            Call::Show {
                is_modify: false,
                ..
            }
        ));
        assert!(matches!(
            &mid_calls[1],
            Call::Show {
                is_modify: true,
                ..
            }
        ));

        // Wait past second timer with a bounded poll -> single NIM_DELETE emitted.
        let deadline = std::time::Instant::now() + Duration::from_millis(800);
        let final_calls = loop {
            let snap = backend.snapshot();
            if snap.len() >= 3 || std::time::Instant::now() >= deadline {
                break snap;
            }
            std::thread::sleep(Duration::from_millis(15));
        };
        assert_eq!(final_calls.len(), 3);
        assert_eq!(final_calls[2], Call::Remove { hwnd: 0x1234 });
    }

    #[test]
    fn cleanup_now_immediately_removes_icon_without_double_delete() {
        let backend = Arc::new(MockBackend::default());
        let notifier = DesktopNotifier::with_backend(
            Arc::clone(&backend) as Arc<dyn NotificationBackend>,
            Duration::from_millis(60),
        );

        notifier
            .notify(
                0x5678,
                &DesktopNotificationRequest {
                    title: "批量清理完成".to_string(),
                    body: "已真实释放 2.4 GB".to_string(),
                    severity: DesktopNotificationSeverity::Info,
                    duration_ms: None,
                    force_when_focused: false,
                    dedup_key: None,
                },
            )
            .unwrap();

        notifier.cleanup_now();
        notifier.cleanup_now();
        std::thread::sleep(Duration::from_millis(90));

        let calls = backend.snapshot();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1], Call::Remove { hwnd: 0x5678 });
    }

    #[test]
    fn sanitize_truncates_overlong_windows_paths_to_64_chars() {
        let long_path = r"C:\Users\Developer\AppData\Local\Packages\CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc\LocalState\ext4.vhdx";
        assert!(long_path.chars().count() > MAX_NOTIFICATION_PATH_CHARS);

        let sanitized = sanitize_notification_text(
            &format!("已完成虚拟盘压缩 {long_path}\n释放 6.2 GB"),
            MAX_BODY_UTF16_UNITS,
        );
        assert!(!sanitized.contains('\n'));
        assert!(sanitized.contains('…'));
        assert!(sanitized.contains("释放 6.2 GB"));
        let path_token = sanitized
            .split(' ')
            .find(|tok| tok.starts_with("C:\\"))
            .expect("truncated path token");
        assert!(path_token.chars().count() <= MAX_NOTIFICATION_PATH_CHARS);
    }
}
