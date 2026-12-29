//! Safe Windows Apps settings launcher and on-demand local software icon extractor (E3.6, Spec 06 §7.1–7.2).
//!
//! Security & resource invariants:
//! - `open_windows_apps_settings` ONLY launches the hardcoded constant URI `ms-settings:appsfeatures`
//!   via `ShellExecuteW` and NEVER touches or executes registry `UninstallString`.
//! - `get_software_icons` NEVER accepts arbitrary file paths from the frontend: it resolves icon
//!   sources strictly by `software_id` against `CachedVolumeScan.software_index`, rejects UNC paths,
//!   caps each request at 40 IDs, and caches up to 256 encoded PNG Data URLs in-process.
//! - All Win32 `HICON`, `HBITMAP`, and `HDC` handles are owned by RAII Drop guards to eliminate
//!   GDI/USER handle leaks.
//! - PNG encoding uses a zero-dependency pure-Rust Stored-DEFLATE encoder (`IHDR` + `IDAT` + `IEND`
//!   + CRC32/Adler32) and Base64 encoder producing `data:image/png;base64,...` compatible with CSP.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use core_protocol::normalize_volume;
use core_rules::InstalledSoftwareEntity;

use crate::dto::CommandError;
use crate::state::DesktopState;

/// Maximum number of `software_id` entries accepted in a single `get_software_icons` batch (Spec 06 §7.2).
pub const MAX_SOFTWARE_ICON_BATCH: usize = 40;

/// Maximum number of cached icon entries retained in-process in [`DesktopState`] (Spec 06 §7.2).
pub const SOFTWARE_ICON_CACHE_CAPACITY: usize = 256;

/// Target square output dimension (pixels) for extracted software icons.
const TARGET_ICON_SIZE: usize = 32;

/// Maximum number of directory entries scanned when searching an `install_dir` for a level-1 `.exe`.
const MAX_INSTALL_DIR_SCAN_ENTRIES: usize = 64;

/// Bounded in-process cache mapping normalized `(icon_path, index)` keys to optional PNG Data URLs.
#[derive(Debug, Default)]
pub struct SoftwareIconCache {
    order: VecDeque<String>,
    entries: HashMap<String, Option<String>>,
}

impl SoftwareIconCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, key: &str) -> Option<&Option<String>> {
        self.entries.get(key)
    }

    pub fn insert(&mut self, key: String, value: Option<String>) {
        if let Some(existing) = self.entries.get_mut(&key) {
            *existing = value;
            return;
        }
        while self.entries.len() >= SOFTWARE_ICON_CACHE_CAPACITY {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, value);
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Opens Windows Settings -> Installed Apps (`ms-settings:appsfeatures`) using a hardcoded
/// constant URI whitelist under normal user privilege (Spec 06 §7.1).
///
/// Hard security invariant: never accepts user input and never executes registry `UninstallString`.
pub fn open_windows_apps_settings() -> Result<(), CommandError> {
    #[cfg(windows)]
    {
        use windows::core::{w, PCWSTR};
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let result = unsafe {
            ShellExecuteW(
                None,
                w!("open"),
                w!("ms-settings:appsfeatures"),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        let code = result.0 as isize;
        if code > 32 {
            Ok(())
        } else {
            Err(CommandError::with_detail(
                "open_settings_failed",
                "无法打开 Windows「已安装的应用」设置页，请手动打开系统设置进行卸载",
                format!("ShellExecuteW returned {code}"),
            ))
        }
    }
    #[cfg(not(windows))]
    {
        Err(CommandError::new(
            "unsupported_platform",
            "仅在 Windows 环境下支持打开系统「已安装的应用」设置页",
        ))
    }
}

/// Validates that a path string is a local non-UNC Windows drive path (`X:\...`).
pub(crate) fn is_safe_local_windows_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return false;
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return false;
    }
    let bytes = trimmed.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

/// Resolves the safest local `(file_path, signed_icon_index)` candidate for an installed entity.
///
/// Order:
/// 1. Validated non-UNC `entity.display_icon_path` that exists on disk as a regular file.
/// 2. Level-1 primary `.exe` inside one of `entity.install_dirs` (skipping uninstallers/updaters).
pub(crate) fn resolve_entity_icon_source(
    entity: &InstalledSoftwareEntity,
) -> Option<(PathBuf, i32)> {
    if let Some(raw_icon) = entity.display_icon_path.as_deref() {
        if is_safe_local_windows_path(raw_icon) {
            let candidate = PathBuf::from(raw_icon);
            if candidate.is_file() {
                return Some((candidate, entity.display_icon_index));
            }
        }
    }

    let compact_app = compact_ascii_alnum(&entity.display_name);
    for dir_raw in &entity.install_dirs {
        if !is_safe_local_windows_path(dir_raw) {
            continue;
        }
        let dir_path = Path::new(dir_raw);
        if !dir_path.is_dir() {
            continue;
        }
        if let Some(exe) = find_primary_exe_in_dir(dir_path, &compact_app) {
            return Some((exe, 0));
        }
    }

    None
}

fn find_primary_exe_in_dir(dir: &Path, compact_app_name: &str) -> Option<PathBuf> {
    let entries = std::fs::read_dir(dir).ok()?;
    let mut best: Option<((u8, u64, String), PathBuf)> = None;

    for (idx, entry_res) in entries.enumerate() {
        if idx >= MAX_INSTALL_DIR_SCAN_ENTRIES {
            break;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() {
            continue;
        }
        let path = entry.path();
        let is_exe = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
        if !is_exe {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if stem.is_empty() || is_skipped_helper_exe(&stem) {
            continue;
        }

        let compact_stem = compact_ascii_alnum(&stem);
        let name_score = if !compact_app_name.is_empty() && compact_stem == compact_app_name {
            3u8
        } else if !compact_app_name.is_empty()
            && compact_stem.len() >= 3
            && (compact_app_name.contains(&compact_stem) || compact_stem.contains(compact_app_name))
        {
            2u8
        } else {
            1u8
        };
        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
        let rank = (name_score, size, stem);

        let replace = match &best {
            None => true,
            Some((cur_rank, _)) => rank > *cur_rank,
        };
        if replace {
            best = Some((rank, path));
        }
    }

    best.map(|(_, p)| p)
}

fn is_skipped_helper_exe(stem_lower: &str) -> bool {
    stem_lower.starts_with("unins")
        || stem_lower.contains("uninstall")
        || matches!(
            stem_lower,
            "setup"
                | "install"
                | "installer"
                | "update"
                | "updater"
                | "squirrel"
                | "elevate"
                | "crashpad_handler"
                | "crashreporter"
                | "helper"
        )
}

fn compact_ascii_alnum(input: &str) -> String {
    input
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

impl DesktopState {
    /// Lazily extracts `32×32` PNG Data URL icons for up to 40 `software_id` entries belonging
    /// to the scanned `volume` (Spec 06 §7.2).
    ///
    /// Security & UX guarantees:
    /// - Only accepts `software_id` strings; never accepts file paths from the frontend.
    /// - Missing, inaccessible, or failed icons are silently omitted so the frontend keeps
    ///   Layer A semantic domain icons without error banners.
    pub fn get_software_icons(
        &self,
        volume: &str,
        software_ids: &[String],
    ) -> Result<HashMap<String, String>, CommandError> {
        if software_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let canonical = normalize_volume(volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;

        // Deduplicate & cap batch size strictly at MAX_SOFTWARE_ICON_BATCH (40).
        let mut unique_ids: Vec<String> =
            Vec::with_capacity(software_ids.len().min(MAX_SOFTWARE_ICON_BATCH));
        let mut seen: HashSet<&str> = HashSet::new();
        for raw in software_ids {
            let trimmed = raw.trim();
            if trimmed.is_empty() || !seen.insert(trimmed) {
                continue;
            }
            unique_ids.push(trimmed.to_string());
            if unique_ids.len() >= MAX_SOFTWARE_ICON_BATCH {
                break;
            }
        }
        if unique_ids.is_empty() {
            return Ok(HashMap::new());
        }

        // Snapshot only the matched entities while holding the read lock briefly.
        let entities: Vec<(String, InstalledSoftwareEntity)> = {
            let cache = self
                .cached_scans()
                .read()
                .map_err(|_| CommandError::new("internal_error", "cached_scans lock poisoned"))?;
            let Some(cached) = cache.get(&canonical) else {
                return Ok(HashMap::new());
            };
            unique_ids
                .iter()
                .filter_map(|id| {
                    cached
                        .software_index
                        .get_entity(id)
                        .cloned()
                        .map(|entity| (id.clone(), entity))
                })
                .collect()
        };

        let mut out = HashMap::new();
        for (software_id, entity) in entities {
            let Some((icon_path, icon_index)) = resolve_entity_icon_source(&entity) else {
                continue;
            };
            let cache_key = format!(
                "{}#{}",
                icon_path.to_string_lossy().to_ascii_lowercase(),
                icon_index
            );

            // Check in-process bounded cache first.
            let cached_entry = self
                .software_icon_cache()
                .lock()
                .ok()
                .and_then(|guard| guard.get(&cache_key).cloned());
            if let Some(hit) = cached_entry {
                if let Some(data_url) = hit {
                    out.insert(software_id, data_url);
                }
                continue;
            }

            let extracted = extract_icon_png_data_url(&icon_path, icon_index);
            if let Ok(mut guard) = self.software_icon_cache().lock() {
                guard.insert(cache_key, extracted.clone());
            }
            if let Some(data_url) = extracted {
                out.insert(software_id, data_url);
            }
        }

        Ok(out)
    }
}

/// Extracts a `32×32` RGBA icon from a validated local binary/icon path and encodes it as
/// `data:image/png;base64,...` using zero third-party image crates.
pub(crate) fn extract_icon_png_data_url(path: &Path, icon_index: i32) -> Option<String> {
    let path_str = path.to_str()?;
    if !is_safe_local_windows_path(path_str) || !path.is_file() {
        return None;
    }

    #[cfg(windows)]
    {
        win32_icon::extract_icon_png_data_url_windows(path_str, icon_index)
    }
    #[cfg(not(windows))]
    {
        let _ = icon_index;
        None
    }
}

#[cfg(windows)]
mod win32_icon {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};

    use windows::core::PCWSTR;
    use windows::Win32::Graphics::Gdi::{
        CreateCompatibleDC, DeleteDC, DeleteObject, GetDC, GetDIBits, GetObjectW, ReleaseDC,
        BITMAP, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP, HDC, HGDIOBJ,
    };
    use windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES;
    use windows::Win32::UI::Shell::{
        ExtractIconExW, SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON,
    };
    use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO};

    use super::{encode_png_data_url, resize_rgba_nearest, TARGET_ICON_SIZE};

    struct HiconGuard(HICON);
    impl Drop for HiconGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = DestroyIcon(self.0);
                }
            }
        }
    }

    struct HbitmapGuard(HBITMAP);
    impl Drop for HbitmapGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = DeleteObject(HGDIOBJ(self.0 .0));
                }
            }
        }
    }

    struct ScreenDcGuard(HDC);
    impl Drop for ScreenDcGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = ReleaseDC(None, self.0);
                }
            }
        }
    }

    struct MemDcGuard(HDC);
    impl Drop for MemDcGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = DeleteDC(self.0);
                }
            }
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn acquire_large_hicon(wide_path: &[u16], icon_index: i32) -> Option<HiconGuard> {
        // 1. Primary: ExtractIconExW with exact signed index / negative resource ID.
        let mut large = HICON::default();
        let extracted = unsafe {
            ExtractIconExW(
                PCWSTR(wide_path.as_ptr()),
                icon_index,
                Some(&mut large),
                None,
                1,
            )
        };
        if extracted > 0 && !large.is_invalid() {
            return Some(HiconGuard(large));
        }

        // 2. Fallback: retry index 0 when a non-zero index/resource ID failed.
        if icon_index != 0 {
            let mut large_zero = HICON::default();
            let extracted_zero = unsafe {
                ExtractIconExW(
                    PCWSTR(wide_path.as_ptr()),
                    0,
                    Some(&mut large_zero),
                    None,
                    1,
                )
            };
            if extracted_zero > 0 && !large_zero.is_invalid() {
                return Some(HiconGuard(large_zero));
            }
        }

        // 3. Fallback: SHGetFileInfoW(SHGFI_ICON | SHGFI_LARGEICON).
        let mut shfi: SHFILEINFOW = unsafe { zeroed() };
        let ok = unsafe {
            SHGetFileInfoW(
                PCWSTR(wide_path.as_ptr()),
                FILE_FLAGS_AND_ATTRIBUTES(0),
                Some(&mut shfi),
                size_of::<SHFILEINFOW>() as u32,
                SHGFI_ICON | SHGFI_LARGEICON,
            )
        };
        if ok != 0 && !shfi.hIcon.is_invalid() {
            return Some(HiconGuard(shfi.hIcon));
        }

        None
    }

    pub(super) fn extract_icon_png_data_url_windows(path: &str, icon_index: i32) -> Option<String> {
        let wide_path = to_wide_null(path);
        let hicon = acquire_large_hicon(&wide_path, icon_index)?;

        let mut icon_info: ICONINFO = unsafe { zeroed() };
        if unsafe { GetIconInfo(hicon.0, &mut icon_info) }.is_err() {
            return None;
        }
        let color_bmp = HbitmapGuard(icon_info.hbmColor);
        let mask_bmp = HbitmapGuard(icon_info.hbmMask);

        if color_bmp.0.is_invalid() {
            return None;
        }

        let mut bmp: BITMAP = unsafe { zeroed() };
        let got_obj = unsafe {
            GetObjectW(
                HGDIOBJ(color_bmp.0 .0),
                size_of::<BITMAP>() as i32,
                Some((&mut bmp as *mut BITMAP).cast::<c_void>()),
            )
        };
        if got_obj == 0 || bmp.bmWidth <= 0 || bmp.bmHeight <= 0 {
            return None;
        }

        let width = bmp.bmWidth as usize;
        let height = bmp.bmHeight as usize;
        if width > 512 || height > 512 {
            return None;
        }

        let screen_dc = ScreenDcGuard(unsafe { GetDC(None) });
        if screen_dc.0.is_invalid() {
            return None;
        }
        let mem_dc = MemDcGuard(unsafe { CreateCompatibleDC(Some(screen_dc.0)) });
        if mem_dc.0.is_invalid() {
            return None;
        }

        let mut bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width as i32,
                biHeight: -(height as i32), // Top-down scanlines
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                biSizeImage: 0,
                biXPelsPerMeter: 0,
                biYPelsPerMeter: 0,
                biClrUsed: 0,
                biClrImportant: 0,
            },
            bmiColors: [Default::default()],
        };

        let byte_len = width.checked_mul(height)?.checked_mul(4)?;
        let mut bgra = vec![0u8; byte_len];
        let lines = unsafe {
            GetDIBits(
                mem_dc.0,
                color_bmp.0,
                0,
                height as u32,
                Some(bgra.as_mut_ptr().cast::<c_void>()),
                &mut bmi,
                DIB_RGB_COLORS,
            )
        };
        if lines == 0 {
            return None;
        }

        // Legacy 24-bit/non-alpha icons often leave every alpha byte as 0; reconstruct alpha
        // from the monochrome `hbmMask` bitmap (mask pixel == 0 -> opaque pixel).
        let has_nonzero_alpha = bgra.as_chunks::<4>().0.iter().any(|px| px[3] != 0);
        if !has_nonzero_alpha && !mask_bmp.0.is_invalid() {
            let mut mask_bmi = bmi;
            let mut mask_bgra = vec![0u8; byte_len];
            let mask_lines = unsafe {
                GetDIBits(
                    mem_dc.0,
                    mask_bmp.0,
                    0,
                    height as u32,
                    Some(mask_bgra.as_mut_ptr().cast::<c_void>()),
                    &mut mask_bmi,
                    DIB_RGB_COLORS,
                )
            };
            if mask_lines > 0 {
                for (px, mask_px) in bgra
                    .as_chunks_mut::<4>()
                    .0
                    .iter_mut()
                    .zip(mask_bgra.as_chunks::<4>().0.iter())
                {
                    let transparent = mask_px[0] != 0 || mask_px[1] != 0 || mask_px[2] != 0;
                    px[3] = if transparent { 0 } else { 255 };
                }
            } else {
                for px in bgra.as_chunks_mut::<4>().0 {
                    px[3] = 255;
                }
            }
        }

        // Convert BGRA -> RGBA.
        let mut rgba = vec![0u8; byte_len];
        for (src, dst) in bgra
            .as_chunks::<4>()
            .0
            .iter()
            .zip(rgba.as_chunks_mut::<4>().0.iter_mut())
        {
            dst[0] = src[2];
            dst[1] = src[1];
            dst[2] = src[0];
            dst[3] = src[3];
        }

        let (final_w, final_h, final_rgba) =
            if width == TARGET_ICON_SIZE && height == TARGET_ICON_SIZE {
                (width, height, rgba)
            } else {
                (
                    TARGET_ICON_SIZE,
                    TARGET_ICON_SIZE,
                    resize_rgba_nearest(&rgba, width, height, TARGET_ICON_SIZE, TARGET_ICON_SIZE),
                )
            };

        Some(encode_png_data_url(
            final_w as u32,
            final_h as u32,
            &final_rgba,
        ))
    }
}

/// Resamples an RGBA image buffer to `(dst_w, dst_h)` using deterministic nearest-neighbor sampling.
pub(crate) fn resize_rgba_nearest(
    src: &[u8],
    src_w: usize,
    src_h: usize,
    dst_w: usize,
    dst_h: usize,
) -> Vec<u8> {
    let mut dst = vec![0u8; dst_w * dst_h * 4];
    if src_w == 0 || src_h == 0 || dst_w == 0 || dst_h == 0 {
        return dst;
    }
    for y in 0..dst_h {
        let sy = (y * src_h) / dst_h;
        for x in 0..dst_w {
            let sx = (x * src_w) / dst_w;
            let src_idx = (sy * src_w + sx) * 4;
            let dst_idx = (y * dst_w + x) * 4;
            dst[dst_idx..dst_idx + 4].copy_from_slice(&src[src_idx..src_idx + 4]);
        }
    }
    dst
}

/// Encodes an RGBA8 buffer into a `data:image/png;base64,...` string using zero external crates.
pub(crate) fn encode_png_data_url(width: u32, height: u32, rgba: &[u8]) -> String {
    let png_bytes = encode_rgba_png(width, height, rgba);
    format!("data:image/png;base64,{}", encode_base64(&png_bytes))
}

/// Encodes raw 8-bit RGBA pixels into a valid PNG byte stream using Stored-DEFLATE zlib blocks
/// (Spec 06 §7.2: PNG signature + `IHDR` + Stored-DEFLATE `IDAT` + `IEND` + CRC32/Adler32).
pub(crate) fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    let w = width as usize;
    let h = height as usize;
    debug_assert_eq!(rgba.len(), w * h * 4);

    // 1. Build raw PNG scanlines: 1 filter byte (0 = None) per row + w * 4 RGBA bytes.
    let row_bytes = w * 4;
    let mut raw_scanlines = Vec::with_capacity(h * (1 + row_bytes));
    for y in 0..h {
        raw_scanlines.push(0u8);
        let start = y * row_bytes;
        raw_scanlines.extend_from_slice(&rgba[start..start + row_bytes]);
    }

    // 2. Wrap scanlines in a valid zlib stream using Stored (uncompressed) DEFLATE blocks.
    let mut zlib = Vec::with_capacity(raw_scanlines.len() + 16);
    // Zlib header: CM=8 (DEFLATE), CINFO=7 (32K window) => 0x78; FCHECK=1 => (0x78*256 + 0x01) % 31 == 0.
    zlib.push(0x78);
    zlib.push(0x01);

    const MAX_STORED_BLOCK: usize = 65_535;
    if raw_scanlines.is_empty() {
        zlib.push(0x01); // BFINAL=1, BTYPE=00
        zlib.extend_from_slice(&0u16.to_le_bytes());
        zlib.extend_from_slice(&(!0u16).to_le_bytes());
    } else {
        let total_chunks = raw_scanlines.len().div_ceil(MAX_STORED_BLOCK);
        for (idx, chunk) in raw_scanlines.chunks(MAX_STORED_BLOCK).enumerate() {
            let is_final = idx + 1 == total_chunks;
            zlib.push(if is_final { 0x01 } else { 0x00 });
            let len = chunk.len() as u16;
            zlib.extend_from_slice(&len.to_le_bytes());
            zlib.extend_from_slice(&(!len).to_le_bytes());
            zlib.extend_from_slice(chunk);
        }
    }

    let adler = adler32(&raw_scanlines);
    zlib.extend_from_slice(&adler.to_be_bytes());

    // 3. Assemble PNG file: signature + IHDR + IDAT + IEND.
    let mut out = Vec::with_capacity(8 + 25 + 12 + zlib.len() + 12);
    out.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // Bit depth = 8
    ihdr[9] = 6; // Color type = 6 (RGBA)
    ihdr[10] = 0; // Compression = deflate
    ihdr[11] = 0; // Filter = adaptive
    ihdr[12] = 0; // Interlace = none
    write_png_chunk(&mut out, *b"IHDR", &ihdr);
    write_png_chunk(&mut out, *b"IDAT", &zlib);
    write_png_chunk(&mut out, *b"IEND", &[]);

    out
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: [u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(&chunk_type);
    out.extend_from_slice(data);
    let mut crc = crc32_update(0xFFFF_FFFF, &chunk_type);
    crc = crc32_update(crc, data);
    out.extend_from_slice(&(!crc).to_be_bytes());
}

fn crc32_update(mut crc: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    crc
}

fn adler32(bytes: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in bytes {
        a = (a + u32::from(byte)) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    (b << 16) | a
}

/// Standard RFC 4648 Base64 encoder (zero third-party dependencies).
pub(crate) fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let triple = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);

        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn png_encoder_produces_valid_png_signature_ihdr_crc_and_adler32() {
        // 2x2 RGBA test pattern: red, green, blue, transparent
        let rgba = [255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 0, 0, 0, 0];
        let png = encode_rgba_png(2, 2, &rgba);
        assert_eq!(&png[0..8], &[137, 80, 78, 71, 13, 10, 26, 10]);

        // Verify IHDR chunk
        let ihdr_len = u32::from_be_bytes(png[8..12].try_into().unwrap());
        assert_eq!(ihdr_len, 13);
        assert_eq!(&png[12..16], b"IHDR");
        let w = u32::from_be_bytes(png[16..20].try_into().unwrap());
        let h = u32::from_be_bytes(png[20..24].try_into().unwrap());
        assert_eq!((w, h), (2, 2));
        assert_eq!(png[24], 8);
        assert_eq!(png[25], 6);

        // Verify CRC of every chunk in stream
        let mut cursor = 8usize;
        let mut chunk_types = Vec::new();
        while cursor < png.len() {
            let len = u32::from_be_bytes(png[cursor..cursor + 4].try_into().unwrap()) as usize;
            let ctype: [u8; 4] = png[cursor + 4..cursor + 8].try_into().unwrap();
            let payload = &png[cursor + 8..cursor + 8 + len];
            let stored_crc =
                u32::from_be_bytes(png[cursor + 8 + len..cursor + 12 + len].try_into().unwrap());
            let computed = !crc32_update(crc32_update(0xFFFF_FFFF, &ctype), payload);
            assert_eq!(stored_crc, computed, "CRC mismatch on chunk {:?}", ctype);
            chunk_types.push(ctype);
            cursor += 12 + len;
        }
        assert_eq!(chunk_types, vec![*b"IHDR", *b"IDAT", *b"IEND"]);

        // Verify Data URL encoding
        let data_url = encode_png_data_url(2, 2, &rgba);
        assert!(data_url.starts_with("data:image/png;base64,iVBORw0KGgo"));
    }

    #[test]
    fn base64_encoder_matches_rfc4648_vectors() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn software_icon_cache_enforces_256_entry_bound() {
        let mut cache = SoftwareIconCache::new();
        for i in 0..300 {
            cache.insert(format!("k{i}"), Some(format!("v{i}")));
        }
        assert_eq!(cache.len(), SOFTWARE_ICON_CACHE_CAPACITY);
        assert!(cache.get("k0").is_none());
        assert_eq!(cache.get("k299").and_then(|v| v.as_deref()), Some("v299"));
    }

    #[test]
    fn safe_local_windows_path_rejects_unc_and_relative_paths() {
        assert!(is_safe_local_windows_path(r"C:\Windows\explorer.exe"));
        assert!(is_safe_local_windows_path(r"D:/Apps/Foo/app.exe"));
        assert!(!is_safe_local_windows_path(r"\\server\share\app.exe"));
        assert!(!is_safe_local_windows_path("//nas/share/app.exe"));
        assert!(!is_safe_local_windows_path(r"relative\app.exe"));
        assert!(!is_safe_local_windows_path(""));
    }

    #[cfg(windows)]
    #[test]
    fn extracts_valid_png_data_url_from_windows_explorer_and_shell32() {
        let explorer = Path::new(r"C:\Windows\explorer.exe");
        if explorer.is_file() {
            let data_url = extract_icon_png_data_url(explorer, 0)
                .expect("explorer.exe should yield an extracted PNG icon");
            assert!(data_url.starts_with("data:image/png;base64,iVBORw0KGgo"));
        }
        let shell32 = Path::new(r"C:\Windows\System32\shell32.dll");
        if shell32.is_file() {
            let data_url = extract_icon_png_data_url(shell32, 3)
                .expect("shell32.dll index 3 should yield an extracted PNG icon");
            assert!(data_url.starts_with("data:image/png;base64,iVBORw0KGgo"));
        }
    }
}
