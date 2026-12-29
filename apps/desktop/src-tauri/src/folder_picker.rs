//! Native Windows folder picker built directly on Win32 COM `IFileOpenDialog`
//! (Spec 05 §2: zero extra crates/plugins, dedicated STA thread, UNC rejection).

use std::path::PathBuf;

use crate::dto::CommandError;

/// Validates and normalizes a folder path returned by the native dialog (Spec 05 §2.2):
/// - Rejects UNC network shares (`\\server\share`) and non-local drive paths;
/// - Uppercases the ASCII drive letter (`d:\foo` -> `D:\foo`);
/// - Unifies slashes to `\` and trims trailing backslashes except on drive roots (`D:\`).
pub fn validate_and_normalize_picked_folder(raw: &str) -> Result<String, CommandError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CommandError::new(
            "invalid_target_path",
            "所选文件夹路径为空，请选择本地磁盘文件夹",
        ));
    }

    let unified = trimmed.replace('/', "\\");
    if unified.starts_with(r"\\") {
        return Err(CommandError::new(
            "invalid_target_path",
            "不支持网络共享路径，请选择本地磁盘文件夹",
        ));
    }

    let bytes = unified.as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return Err(CommandError::new(
            "invalid_target_path",
            "仅支持本地磁盘盘符路径，请选择本地磁盘文件夹",
        ));
    }
    if bytes.len() >= 3 && bytes[2] != b'\\' {
        return Err(CommandError::new(
            "invalid_target_path",
            "不支持相对盘符路径，请选择完整的本地磁盘文件夹",
        ));
    }

    let drive_upper = (bytes[0] as char).to_ascii_uppercase();
    let rest = &unified[2..];
    let mut normalized = String::with_capacity(unified.len() + 1);
    normalized.push(drive_upper);
    normalized.push(':');

    if rest.is_empty() || rest.chars().all(|c| c == '\\') {
        normalized.push('\\');
        return Ok(normalized);
    }

    // Collapse repeated backslashes in the subpath and strip trailing slashes.
    let mut prev_slash = false;
    for ch in rest.chars() {
        if ch == '\\' {
            if !prev_slash {
                normalized.push('\\');
                prev_slash = true;
            }
        } else {
            normalized.push(ch);
            prev_slash = false;
        }
    }
    while normalized.len() > 3 && normalized.ends_with('\\') {
        normalized.pop();
    }

    Ok(normalized)
}

/// Resolves an optional `initial_dir` hint to the nearest existing local directory on disk.
///
/// Rejects UNC paths so the dialog never stalls probing unreachable SMB shares.
pub fn resolve_existing_initial_dir(raw: Option<&str>) -> Option<PathBuf> {
    let candidate_raw = raw?.trim();
    if candidate_raw.is_empty() {
        return None;
    }
    let normalized = validate_and_normalize_picked_folder(candidate_raw).ok()?;
    let mut cursor = PathBuf::from(normalized);
    loop {
        if cursor.is_dir() {
            return Some(cursor);
        }
        match cursor.parent() {
            Some(parent) if parent != cursor => {
                cursor = parent.to_path_buf();
            }
            _ => return None,
        }
    }
}

/// Opens the native Win32 COM `IFileOpenDialog` folder picker on a dedicated STA thread
/// so the Tokio blocking thread pool's COM apartment state is never polluted (Spec 05 §2.2).
///
/// - Returns `Ok(None)` when the user cancels the dialog (`ERROR_CANCELLED`).
/// - Returns `Ok(Some(path))` with a normalized local disk folder path.
/// - Returns `Err(CommandError { code: "invalid_target_path", .. })` if a UNC or non-local path is picked.
pub fn pick_folder_dialog(
    owner_hwnd: Option<isize>,
    title: Option<String>,
    initial_dir: Option<String>,
) -> Result<Option<String>, CommandError> {
    let handle = std::thread::Builder::new()
        .name("diskpulse-folder-picker".to_string())
        .spawn(move || {
            pick_folder_on_sta_thread(owner_hwnd, title.as_deref(), initial_dir.as_deref())
        })
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "无法启动原生文件夹选择线程",
                err.to_string(),
            )
        })?;

    handle
        .join()
        .map_err(|_| CommandError::new("internal_error", "原生文件夹选择线程异常中止"))?
}

#[cfg(windows)]
fn pick_folder_on_sta_thread(
    owner_hwnd: Option<isize>,
    title: Option<&str>,
    initial_dir: Option<&str>,
) -> Result<Option<String>, CommandError> {
    use std::ffi::c_void;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{ERROR_CANCELLED, HWND, S_FALSE, S_OK};
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
    };
    use windows::Win32::UI::Shell::{
        FileOpenDialog, IFileOpenDialog, IShellItem, SHCreateItemFromParsingName,
        FOS_FORCEFILESYSTEM, FOS_NOCHANGEDIR, FOS_PATHMUSTEXIST, FOS_PICKFOLDERS,
        SIGDN_FILESYSPATH,
    };

    struct ComStaGuard {
        should_uninit: bool,
    }
    impl Drop for ComStaGuard {
        fn drop(&mut self) {
            if self.should_uninit {
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }

    struct CoTaskMemPwstrGuard(PWSTR);
    impl Drop for CoTaskMemPwstrGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CoTaskMemFree(Some(self.0 .0 as *const c_void));
                }
            }
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
    let should_uninit = hr == S_OK || hr == S_FALSE;
    if hr.is_err() && !should_uninit {
        return Err(CommandError::with_detail(
            "internal_error",
            "初始化 Windows COM 套间失败，无法打开文件夹选择弹窗",
            format!("HRESULT=0x{:08X}", hr.0 as u32),
        ));
    }
    let _com_guard = ComStaGuard { should_uninit };

    let dialog: IFileOpenDialog =
        unsafe { CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER) }.map_err(
            |err| {
                CommandError::with_detail(
                    "internal_error",
                    "无法创建系统文件夹选择弹窗 (IFileOpenDialog)",
                    err.to_string(),
                )
            },
        )?;

    let existing_opts = unsafe { dialog.GetOptions() }.map_err(|err| {
        CommandError::with_detail("internal_error", "读取弹窗选项失败", err.to_string())
    })?;
    let merged_opts =
        existing_opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR;
    unsafe { dialog.SetOptions(merged_opts) }.map_err(|err| {
        CommandError::with_detail("internal_error", "配置弹窗选项失败", err.to_string())
    })?;

    if let Some(title_text) = title.map(str::trim).filter(|s| !s.is_empty()) {
        let wide_title = to_wide_null(title_text);
        let _ = unsafe { dialog.SetTitle(PCWSTR(wide_title.as_ptr())) };
    }

    if let Some(initial_path) = resolve_existing_initial_dir(initial_dir) {
        if let Some(path_str) = initial_path.to_str() {
            let wide_dir = to_wide_null(path_str);
            let item: windows::core::Result<IShellItem> =
                unsafe { SHCreateItemFromParsingName(PCWSTR(wide_dir.as_ptr()), None) };
            if let Ok(shell_item) = item {
                let _ = unsafe { dialog.SetFolder(&shell_item) };
            }
        }
    }

    let hwnd = owner_hwnd
        .filter(|&raw| raw != 0)
        .map(|raw| HWND(raw as *mut c_void));
    let cancelled_hr = ERROR_CANCELLED.to_hresult();
    if let Err(err) = unsafe { dialog.Show(hwnd) } {
        if err.code() == cancelled_hr {
            return Ok(None);
        }
        return Err(CommandError::with_detail(
            "internal_error",
            "打开系统文件夹选择弹窗失败",
            err.to_string(),
        ));
    }

    let result_item = unsafe { dialog.GetResult() }.map_err(|err| {
        CommandError::with_detail("internal_error", "读取所选文件夹失败", err.to_string())
    })?;
    let raw_pwstr = unsafe { result_item.GetDisplayName(SIGDN_FILESYSPATH) }.map_err(|err| {
        CommandError::with_detail("internal_error", "解析所选文件夹路径失败", err.to_string())
    })?;
    let _mem_guard = CoTaskMemPwstrGuard(raw_pwstr);

    let selected = unsafe { raw_pwstr.to_string() }.map_err(|err| {
        CommandError::with_detail(
            "invalid_target_path",
            "所选路径包含无效 UTF-16 编码",
            err.to_string(),
        )
    })?;

    validate_and_normalize_picked_folder(&selected).map(Some)
}

#[cfg(not(windows))]
fn pick_folder_on_sta_thread(
    _owner_hwnd: Option<isize>,
    _title: Option<&str>,
    _initial_dir: Option<&str>,
) -> Result<Option<String>, CommandError> {
    Err(CommandError::new(
        "unsupported_command",
        "原生 Win32 文件夹选择弹窗仅支持 Windows 平台",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_and_normalize_accepts_local_paths_and_rejects_unc_and_relative() {
        assert_eq!(
            validate_and_normalize_picked_folder(r"d:\AIModels\Ollama\").unwrap(),
            r"D:\AIModels\Ollama"
        );
        assert_eq!(
            validate_and_normalize_picked_folder("e:/Games//Steam/").unwrap(),
            r"E:\Games\Steam"
        );
        assert_eq!(
            validate_and_normalize_picked_folder(r"d:\").unwrap(),
            r"D:\"
        );
        assert_eq!(validate_and_normalize_picked_folder("c:").unwrap(), r"C:\");

        let unc_err =
            validate_and_normalize_picked_folder(r"\\fileserver\share\models").unwrap_err();
        assert_eq!(unc_err.code, "invalid_target_path");
        assert!(unc_err.message.contains("不支持网络共享路径"));

        let fwd_unc_err = validate_and_normalize_picked_folder("//nas/share").unwrap_err();
        assert_eq!(fwd_unc_err.code, "invalid_target_path");

        let rel_err = validate_and_normalize_picked_folder(r"D:relative\dir").unwrap_err();
        assert_eq!(rel_err.code, "invalid_target_path");

        let bare_err = validate_and_normalize_picked_folder(r"relative\dir").unwrap_err();
        assert_eq!(bare_err.code, "invalid_target_path");
    }

    #[test]
    fn resolve_existing_initial_dir_walks_up_to_nearest_existing_ancestor() {
        let tmp =
            std::env::temp_dir().join(format!("diskpulse-picker-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let nested_missing = tmp.join("does_not_exist_yet").join("sub_folder");
        let resolved = resolve_existing_initial_dir(nested_missing.to_str());
        assert_eq!(
            resolved
                .as_deref()
                .map(|p| p.to_string_lossy().to_ascii_lowercase()),
            Some(tmp.to_string_lossy().to_ascii_lowercase())
        );

        // UNC hint must return None without probing network.
        assert_eq!(
            resolve_existing_initial_dir(Some(r"\\10.255.255.1\share")),
            None
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
