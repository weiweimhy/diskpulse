use std::path::Path;

use serde::{Deserialize, Serialize};

/// Volume filesystem metadata retrieved from Windows (`GetVolumeInformationW`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeFilesystemInfo {
    pub filesystem: String,
    pub label: String,
    pub serial_number: u32,
}

/// Volume capacity and free-space totals returned by Win32 `GetDiskFreeSpaceExW`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeSpaceInfo {
    /// Total capacity of the volume in bytes (`lpTotalNumberOfBytes`).
    pub total_capacity: u64,
    /// Total free bytes on the volume (`lpTotalNumberOfFreeBytes`).
    pub free_bytes: u64,
    /// Free bytes available to the calling user (`lpFreeBytesAvailableToCaller`, subject to quotas).
    pub available_to_caller: u64,
}

impl VolumeSpaceInfo {
    /// Total used bytes on the volume (`total_capacity.saturating_sub(free_bytes)`).
    ///
    /// Uses `free_bytes` (`lpTotalNumberOfFreeBytes`) rather than `available_to_caller` so
    /// volume-wide conservation matches NTFS `$Bitmap` and Explorer/WizTree totals even when
    /// per-user disk quotas are active.
    #[inline]
    pub const fn total_used(&self) -> u64 {
        self.total_capacity.saturating_sub(self.free_bytes)
    }
}

/// Unique file identity on a Windows volume used for hard-link deduplication in fallback mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileIdentity {
    pub volume_serial: u32,
    pub file_index: u64,
    pub link_count: u32,
}

#[cfg(windows)]
mod imp {
    use std::ffi::OsStr;
    use std::io::{self, Read};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use core_protocol::normalize_volume;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, SetLastError, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE,
        NO_ERROR,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FindClose, FindFirstFileW, GetCompressedFileSizeW, GetDiskFreeSpaceExW,
        GetFileInformationByHandle, GetVolumeInformationW, ReadFile, SetFilePointerEx,
        BY_HANDLE_FILE_INFORMATION, FILE_BEGIN, FILE_FLAGS_AND_ATTRIBUTES,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_RANDOM_ACCESS,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, INVALID_FILE_SIZE, OPEN_EXISTING,
        WIN32_FIND_DATAW,
    };

    use super::{FileIdentity, VolumeFilesystemInfo, VolumeSpaceInfo};
    use crate::attributes::FILE_ATTR_REPARSE_POINT;
    use crate::error::MftError;
    use crate::reader::VolumeReader;

    /// Win32 process creation flag that suppresses console windows for helper CLI probes.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    /// Sector alignment used for raw volume I/O (`4096` satisfies both 512B and 4Kn disks).
    const RAW_VOLUME_ALIGNMENT: usize = 4096;

    /// Windows raw volume [`VolumeReader`] backed by a `\\.\X:` handle with automatic
    /// sector-aligned I/O framing (preventing `ERROR_INVALID_PARAMETER` on 4Kn NVMe disks).
    pub struct WindowsVolumeReader {
        handle: HANDLE,
        alignment: usize,
        scratch: Vec<u8>,
    }

    impl WindowsVolumeReader {
        /// Opens a local Windows volume (e.g. `"C:"`) for raw read-only `$MFT` scanning.
        ///
        /// Requires elevated privileges (`SeManageVolumePrivilege` / Administrator) on Windows.
        pub fn open(volume: &str) -> Result<Self, MftError> {
            let canonical = normalize_volume(volume).map_err(|_| MftError::InvalidVolume {
                input: volume.to_string(),
            })?;
            let device_path = format!(r"\\.\{canonical}");
            let wide = to_wide_null(OsStr::new(&device_path));

            // SAFETY: `wide` is a valid NUL-terminated UTF-16 string; we check for invalid handles
            // and take sole ownership of the returned `HANDLE` (closed in `Drop`).
            let handle = unsafe {
                CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    GENERIC_READ.0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAG_RANDOM_ACCESS,
                    None,
                )
            }
            .map_err(win_err_to_io)?;

            if handle == INVALID_HANDLE_VALUE {
                return Err(MftError::Io(io::Error::last_os_error()));
            }

            Ok(Self {
                handle,
                alignment: RAW_VOLUME_ALIGNMENT,
                scratch: Vec::new(),
            })
        }

        fn read_aligned_exact(
            &mut self,
            aligned_offset: u64,
            buf: &mut [u8],
        ) -> Result<(), MftError> {
            let seek_pos =
                i64::try_from(aligned_offset).map_err(|_| MftError::ArithmeticOverflow {
                    context: "raw volume seek offset",
                })?;

            // SAFETY: `self.handle` is a valid open volume handle owned by `self`.
            unsafe {
                SetFilePointerEx(self.handle, seek_pos, None, FILE_BEGIN).map_err(win_err_to_io)?;
            }

            let mut total_read = 0usize;
            while total_read < buf.len() {
                let mut bytes_read = 0u32;
                // SAFETY: slice `&mut buf[total_read..]` is valid for writing and `self.handle`
                // is open. Raw volume reads succeed cleanly on sector-aligned slices.
                unsafe {
                    ReadFile(
                        self.handle,
                        Some(&mut buf[total_read..]),
                        Some(&mut bytes_read),
                        None,
                    )
                    .map_err(win_err_to_io)?;
                }
                if bytes_read == 0 {
                    return Err(MftError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!(
                            "unexpected EOF reading raw volume at offset {} (read {}/{})",
                            aligned_offset + total_read as u64,
                            total_read,
                            buf.len()
                        ),
                    )));
                }
                total_read += bytes_read as usize;
            }
            Ok(())
        }
    }

    impl VolumeReader for WindowsVolumeReader {
        fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), MftError> {
            if buf.is_empty() {
                return Ok(());
            }

            let align = self.alignment as u64;
            if offset.is_multiple_of(align) && buf.len().is_multiple_of(self.alignment) {
                return self.read_aligned_exact(offset, buf);
            }

            let aligned_start = (offset / align) * align;
            let end = offset
                .checked_add(buf.len() as u64)
                .ok_or(MftError::ArithmeticOverflow {
                    context: "raw volume read end",
                })?;
            let aligned_end =
                end.div_ceil(align)
                    .checked_mul(align)
                    .ok_or(MftError::ArithmeticOverflow {
                        context: "raw volume aligned read end",
                    })?;
            let aligned_len = usize::try_from(aligned_end - aligned_start).map_err(|_| {
                MftError::ArithmeticOverflow {
                    context: "raw volume aligned read length",
                }
            })?;

            if self.scratch.len() < aligned_len {
                self.scratch.resize(aligned_len, 0);
            }
            let mut scratch = std::mem::take(&mut self.scratch);
            let res = self.read_aligned_exact(aligned_start, &mut scratch[..aligned_len]);
            let copy_offset = (offset - aligned_start) as usize;
            if res.is_ok() {
                buf.copy_from_slice(&scratch[copy_offset..copy_offset + buf.len()]);
            }
            self.scratch = scratch;
            res
        }
    }

    impl Drop for WindowsVolumeReader {
        fn drop(&mut self) {
            if !self.handle.is_invalid() {
                // SAFETY: `self.handle` is owned exclusively by `WindowsVolumeReader`.
                let _ = unsafe { CloseHandle(self.handle) };
            }
        }
    }

    /// Queries volume filesystem type (`"NTFS"`, `"FAT32"`, `"exFAT"`, `"ReFS"`, etc.) and label.
    pub fn query_volume_filesystem(volume: &str) -> Result<VolumeFilesystemInfo, MftError> {
        let canonical = normalize_volume(volume).map_err(|_| MftError::InvalidVolume {
            input: volume.to_string(),
        })?;
        let root_path = format!(r"{canonical}\");
        let wide_root = to_wide_null(OsStr::new(&root_path));

        let mut label_buf = [0u16; 261];
        let mut fs_buf = [0u16; 261];
        let mut serial = 0u32;

        // SAFETY: buffers are valid mutable UTF-16 slices and `wide_root` is NUL-terminated.
        unsafe {
            GetVolumeInformationW(
                PCWSTR(wide_root.as_ptr()),
                Some(&mut label_buf),
                Some(&mut serial),
                None,
                None,
                Some(&mut fs_buf),
            )
            .map_err(win_err_to_io)?;
        }

        Ok(VolumeFilesystemInfo {
            filesystem: decode_wide_z(&fs_buf),
            label: decode_wide_z(&label_buf),
            serial_number: serial,
        })
    }

    /// Queries volume capacity and free-space totals via Win32 `GetDiskFreeSpaceExW`.
    pub fn query_volume_space(volume: &str) -> Result<VolumeSpaceInfo, MftError> {
        let canonical = normalize_volume(volume).map_err(|_| MftError::InvalidVolume {
            input: volume.to_string(),
        })?;
        let root_path = format!(r"{canonical}\");
        let wide_root = to_wide_null(OsStr::new(&root_path));

        let mut available_to_caller = 0u64;
        let mut total_capacity = 0u64;
        let mut free_bytes = 0u64;

        // SAFETY: `wide_root` is NUL-terminated UTF-16 and all output pointers are valid stack locals.
        unsafe {
            GetDiskFreeSpaceExW(
                PCWSTR(wide_root.as_ptr()),
                Some(&mut available_to_caller),
                Some(&mut total_capacity),
                Some(&mut free_bytes),
            )
            .map_err(win_err_to_io)?;
        }

        Ok(VolumeSpaceInfo {
            total_capacity,
            free_bytes,
            available_to_caller,
        })
    }

    /// Maximum wait time for `vssadmin.exe list shadowstorage` before killing and falling back.
    const VSSADMIN_TIMEOUT: Duration = Duration::from_secs(8);
    /// Upper bound for captured stdout bytes from `vssadmin.exe` to prevent unbounded growth.
    const VSSADMIN_MAX_STDOUT_BYTES: usize = 2 * 1024 * 1024;
    /// Polling interval when waiting for a short-lived diagnostic subprocess.
    const SUBPROCESS_POLL_INTERVAL: Duration = Duration::from_millis(25);

    /// Invokes `%SystemRoot%\System32\vssadmin.exe list shadowstorage /on=<VOL>` directly
    /// (without a shell) with a hard timeout and returns raw stdout bytes when the read-only
    /// query succeeds.
    ///
    /// Returns `None` when the process lacks elevated permissions, VSS is unavailable, the
    /// command exits with a non-zero status, or the query exceeds [`VSSADMIN_TIMEOUT`].
    pub(crate) fn run_vssadmin_list_shadowstorage(volume: &str) -> Option<Vec<u8>> {
        let canonical = normalize_volume(volume).ok()?;
        let exe = resolve_system32_exe("vssadmin.exe");
        let on_arg = format!("/on={canonical}");

        let mut cmd = Command::new(exe);
        cmd.args(["list", "shadowstorage", &on_arg]);
        run_command_stdout_with_timeout(cmd, VSSADMIN_TIMEOUT, VSSADMIN_MAX_STDOUT_BYTES)
    }

    pub(crate) fn run_command_stdout_with_timeout(
        mut cmd: Command,
        timeout: Duration,
        max_stdout_bytes: usize,
    ) -> Option<Vec<u8>> {
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .ok()?;

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        let stdout_thread = std::thread::spawn(move || -> Vec<u8> {
            let mut buf = Vec::new();
            if let Some(pipe) = stdout_pipe {
                let mut limited = pipe.take(max_stdout_bytes as u64);
                let _ = limited.read_to_end(&mut buf);
                // Drain any remaining bytes without storing them so the child never blocks on a full pipe.
                let mut sink = std::io::sink();
                let _ = std::io::copy(&mut limited.into_inner(), &mut sink);
            }
            buf
        });

        let stderr_thread = std::thread::spawn(move || {
            if let Some(mut pipe) = stderr_pipe {
                let mut sink = std::io::sink();
                let _ = std::io::copy(&mut pipe, &mut sink);
            }
        });

        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {
                    let now = Instant::now();
                    if now >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    let sleep_for = deadline
                        .saturating_duration_since(now)
                        .min(SUBPROCESS_POLL_INTERVAL);
                    std::thread::sleep(sleep_for);
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };

        let Some(status) = status else {
            // Child was killed and waited; drop reader threads without risking an indefinite join
            // if an unexpected grandchild inherited pipe handles.
            drop(stdout_thread);
            drop(stderr_thread);
            return None;
        };

        let stdout_bytes = stdout_thread.join().unwrap_or_default();
        let _ = stderr_thread.join();

        if !status.success() {
            return None;
        }
        Some(stdout_bytes)
    }

    pub(crate) fn resolve_system32_exe(exe_name: &str) -> PathBuf {
        if let Some(sys_root) = std::env::var_os("SystemRoot") {
            let candidate = PathBuf::from(sys_root).join("System32").join(exe_name);
            if candidate.is_file() {
                return candidate;
            }
        }
        PathBuf::from(exe_name)
    }

    /// Returns the actual physical on-disk byte size of `path` using Win32 `GetCompressedFileSizeW`
    /// (accurately accounting for NTFS compression, WOF, and sparse files such as `.vhdx`).
    pub fn get_compressed_file_size(path: &Path) -> io::Result<u64> {
        let wide = path_to_wide_extended(path);
        let mut high = 0u32;

        // Clear thread-local LastError before calling `GetCompressedFileSizeW` so a valid file
        // whose low 32-bit size is `0xFFFF_FFFF` (`INVALID_FILE_SIZE`) cannot observe a stale error.
        // SAFETY: `SetLastError` only updates thread-local error state; `wide` is NUL-terminated
        // UTF-16 and `high` is a valid out-pointer.
        let low = unsafe {
            SetLastError(NO_ERROR);
            GetCompressedFileSizeW(PCWSTR(wide.as_ptr()), Some(&mut high))
        };
        if low == INVALID_FILE_SIZE {
            // SAFETY: immediately reading thread-local Win32 error after `GetCompressedFileSizeW`.
            let err = unsafe { GetLastError() };
            if err != NO_ERROR {
                return Err(io::Error::from_raw_os_error(err.0 as i32));
            }
        }

        Ok((u64::from(high) << 32) | u64::from(low))
    }

    /// Queries the NTFS reparse tag for `path` via `FindFirstFileW` (`WIN32_FIND_DATAW.dwReserved0`)
    /// without opening the file target or triggering cloud placeholder hydration.
    pub fn query_reparse_tag(path: &Path) -> io::Result<Option<u32>> {
        let wide = path_to_wide_extended(path);
        let mut data = WIN32_FIND_DATAW::default();

        // SAFETY: `wide` is NUL-terminated UTF-16 and `data` is a valid stack struct.
        let handle =
            unsafe { FindFirstFileW(PCWSTR(wide.as_ptr()), &mut data) }.map_err(win_err_to_io)?;

        // SAFETY: `handle` was successfully returned by `FindFirstFileW`.
        let _ = unsafe { FindClose(handle) };

        if (data.dwFileAttributes & FILE_ATTR_REPARSE_POINT) != 0 {
            Ok(Some(data.dwReserved0))
        } else {
            Ok(None)
        }
    }

    /// Queries the unique Windows `(volume_serial, file_index, link_count)` identity of `path`
    /// using metadata-only access (`dwDesiredAccess = 0`) and `FILE_FLAG_OPEN_REPARSE_POINT` so
    /// reparse targets are never followed.
    pub fn query_file_identity(path: &Path) -> io::Result<FileIdentity> {
        let wide = path_to_wide_extended(path);

        // SAFETY: `wide` is NUL-terminated UTF-16; handle is closed immediately after querying info.
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                0, // Metadata-only access: works on restricted files without reading file data.
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(
                    FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0,
                ),
                None,
            )
        }
        .map_err(win_err_to_io)?;

        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: `handle` is valid and `info` is a valid mutable stack struct.
        let query_res = unsafe { GetFileInformationByHandle(handle, &mut info) };
        // SAFETY: closing our owned handle unconditionally.
        let _ = unsafe { CloseHandle(handle) };

        query_res.map_err(win_err_to_io)?;

        let file_index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
        Ok(FileIdentity {
            volume_serial: info.dwVolumeSerialNumber,
            file_index,
            link_count: info.nNumberOfLinks,
        })
    }

    fn to_wide_null(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    /// Converts a filesystem path into a NUL-terminated UTF-16 buffer, automatically prepending
    /// `\\?\` (or `\\?\UNC\`) for long paths (`>= 240` UTF-16 code units) while normalizing `/`
    /// to `\` losslessly directly on UTF-16 code units (preserving unpaired surrogates).
    fn path_to_wide_extended(path: &Path) -> Vec<u16> {
        let raw_units: Vec<u16> = path.as_os_str().encode_wide().collect();
        path_to_wide_extended_units(&raw_units)
    }

    #[inline]
    fn is_ascii_letter_u16(unit: u16) -> bool {
        (b'A' as u16..=b'Z' as u16).contains(&unit) || (b'a' as u16..=b'z' as u16).contains(&unit)
    }

    pub(crate) fn path_to_wide_extended_units(raw_units: &[u16]) -> Vec<u16> {
        const SLASH: u16 = b'/' as u16;
        const BACKSLASH: u16 = b'\\' as u16;
        const COLON: u16 = b':' as u16;
        const QUESTION: u16 = b'?' as u16;
        const DOT: u16 = b'.' as u16;

        if raw_units.len() < 240 {
            let mut out = Vec::with_capacity(raw_units.len() + 1);
            out.extend_from_slice(raw_units);
            out.push(0);
            return out;
        }

        let normalized: Vec<u16> = raw_units
            .iter()
            .map(|&u| if u == SLASH { BACKSLASH } else { u })
            .collect();

        // Already prefixed with `\\?\` or `\\.\`.
        if normalized.len() >= 4
            && normalized[0] == BACKSLASH
            && normalized[1] == BACKSLASH
            && (normalized[2] == QUESTION || normalized[2] == DOT)
            && normalized[3] == BACKSLASH
        {
            let mut out = normalized;
            out.push(0);
            return out;
        }

        // UNC path `\\server\share\...` -> `\\?\UNC\server\share\...`.
        if normalized.len() >= 2 && normalized[0] == BACKSLASH && normalized[1] == BACKSLASH {
            let prefix: [u16; 8] = [
                BACKSLASH,
                BACKSLASH,
                QUESTION,
                BACKSLASH,
                b'U' as u16,
                b'N' as u16,
                b'C' as u16,
                BACKSLASH,
            ];
            let mut out = Vec::with_capacity(prefix.len() + normalized.len() - 2 + 1);
            out.extend_from_slice(&prefix);
            out.extend_from_slice(&normalized[2..]);
            out.push(0);
            return out;
        }

        // Drive-rooted path `X:\...` -> `\\?\X:\...`.
        if normalized.len() >= 3
            && is_ascii_letter_u16(normalized[0])
            && normalized[1] == COLON
            && normalized[2] == BACKSLASH
        {
            let prefix: [u16; 4] = [BACKSLASH, BACKSLASH, QUESTION, BACKSLASH];
            let mut out = Vec::with_capacity(prefix.len() + normalized.len() + 1);
            out.extend_from_slice(&prefix);
            out.extend_from_slice(&normalized);
            out.push(0);
            return out;
        }

        let mut out = normalized;
        out.push(0);
        out
    }

    fn decode_wide_z(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    fn win_err_to_io(err: windows::core::Error) -> io::Error {
        let code = err.code().0;
        // Convert Win32 HRESULT_FROM_WIN32 (`0x8007xxxx`) back into its raw Win32 error code
        // so `io::Error::kind()` maps accurately (e.g. `PermissionDenied`, `NotFound`).
        if (code as u32 & 0xFFFF_0000) == 0x8007_0000 {
            io::Error::from_raw_os_error((code as u32 & 0x0000_FFFF) as i32)
        } else {
            io::Error::other(err.to_string())
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::io;
    use std::path::Path;

    use super::{FileIdentity, VolumeFilesystemInfo, VolumeSpaceInfo};
    use crate::error::MftError;
    use crate::reader::VolumeReader;

    pub struct WindowsVolumeReader;

    impl WindowsVolumeReader {
        pub fn open(_volume: &str) -> Result<Self, MftError> {
            Err(MftError::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                "raw NTFS volume reading is only supported on Windows",
            )))
        }
    }

    impl VolumeReader for WindowsVolumeReader {
        fn read_exact_at(&mut self, _offset: u64, _buf: &mut [u8]) -> Result<(), MftError> {
            Err(MftError::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                "raw NTFS volume reading is only supported on Windows",
            )))
        }
    }

    pub fn query_volume_filesystem(_volume: &str) -> Result<VolumeFilesystemInfo, MftError> {
        Err(MftError::Io(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows volume queries are only supported on Windows",
        )))
    }

    pub fn query_volume_space(_volume: &str) -> Result<VolumeSpaceInfo, MftError> {
        Err(MftError::Io(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows volume space queries are only supported on Windows",
        )))
    }

    pub(crate) fn run_vssadmin_list_shadowstorage(_volume: &str) -> Option<Vec<u8>> {
        None
    }

    pub fn get_compressed_file_size(path: &Path) -> io::Result<u64> {
        Ok(std::fs::symlink_metadata(path)?.len())
    }

    pub fn query_reparse_tag(_path: &Path) -> io::Result<Option<u32>> {
        Ok(None)
    }

    pub fn query_file_identity(_path: &Path) -> io::Result<FileIdentity> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows file identity queries are only supported on Windows",
        ))
    }
}

pub(crate) use imp::run_vssadmin_list_shadowstorage;
pub use imp::{
    get_compressed_file_size, query_file_identity, query_reparse_tag, query_volume_filesystem,
    query_volume_space, WindowsVolumeReader,
};

/// Returns `true` if `path`'s physical size can be queried via [`get_compressed_file_size`],
/// falling back to `fallback_logical` if the OS denies access or does not support it.
#[inline]
pub fn physical_size_or_fallback(path: &Path, fallback_logical: u64) -> u64 {
    get_compressed_file_size(path).unwrap_or(fallback_logical)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn queries_system_drive_filesystem_info() {
        let info = query_volume_filesystem("C:").expect("C: volume info should be readable");
        assert!(!info.filesystem.is_empty());
    }

    #[test]
    fn queries_system_drive_disk_space_info() {
        let space = query_volume_space("C:").expect("C: disk space should be readable");
        assert!(space.total_capacity > 0);
        assert!(space.free_bytes <= space.total_capacity);
        assert_eq!(space.total_used(), space.total_capacity - space.free_bytes);
    }

    #[test]
    fn path_to_wide_extended_normalizes_slashes_and_preserves_unpaired_surrogates() {
        // REV-R1-004: long drive path with forward slashes + unpaired UTF-16 surrogate 0xD800.
        let mut units: Vec<u16> = "C:/Users/Test/".encode_utf16().collect();
        units.push(0xD800); // Legal NTFS UTF-16 code unit that cannot be represented in UTF-8
        units.extend("/".encode_utf16());
        for _ in 0..25 {
            units.extend("nested_dir/".encode_utf16());
        }
        assert!(units.len() >= 240);

        let wide = imp::path_to_wide_extended_units(&units);
        assert_eq!(wide.last(), Some(&0));
        let body = &wide[..wide.len() - 1];
        let expected_prefix: Vec<u16> = r"\\?\C:\Users\Test\".encode_utf16().collect();
        assert!(body.starts_with(&expected_prefix));
        assert!(
            body.contains(&0xD800),
            "unpaired UTF-16 surrogate must be preserved losslessly"
        );
        assert!(
            !body.contains(&(b'/' as u16)),
            "all forward slashes must be normalized to backslashes under \\\\?\\"
        );

        // Long UNC path with mixed slashes -> \\?\UNC\server\share\...
        let mut unc: Vec<u16> = "//fileserver/share/".encode_utf16().collect();
        for _ in 0..25 {
            unc.extend("segment_dir/".encode_utf16());
        }
        let unc_wide = imp::path_to_wide_extended_units(&unc);
        let unc_str = String::from_utf16_lossy(&unc_wide[..unc_wide.len() - 1]);
        assert!(unc_str.starts_with(r"\\?\UNC\fileserver\share\"));
        assert!(!unc_str.contains('/'));
    }

    #[test]
    fn subprocess_timeout_kills_stalled_command_and_returns_none() {
        use std::process::Command;
        use std::time::{Duration, Instant};

        // REV-R1-005: a long-running system command must be killed promptly on timeout.
        let ping_exe = imp::resolve_system32_exe("ping.exe");
        let mut slow_cmd = Command::new(&ping_exe);
        slow_cmd.args(["-n", "10", "127.0.0.1"]);

        let started = Instant::now();
        let res = imp::run_command_stdout_with_timeout(slow_cmd, Duration::from_millis(250), 65536);
        let elapsed = started.elapsed();

        assert!(res.is_none(), "timed out command must degrade to None");
        assert!(
            elapsed < Duration::from_secs(3),
            "timed out command took too long to terminate: {elapsed:?}"
        );

        // Fast succeeding command still returns stdout.
        let hostname_exe = imp::resolve_system32_exe("hostname.exe");
        let fast_cmd = Command::new(hostname_exe);
        let fast_res =
            imp::run_command_stdout_with_timeout(fast_cmd, Duration::from_secs(5), 65536);
        assert!(
            fast_res.is_some_and(|b| !b.is_empty()),
            "fast command should succeed with stdout"
        );
    }
}
