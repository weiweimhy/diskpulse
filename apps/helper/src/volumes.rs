//! Local Windows drive enumeration usable from both the privileged Helper (`ListVolumes`)
//! and the normal-privilege desktop host.

use core_protocol::VolumeDriveInfo;

/// Enumerates mounted local Windows volumes (`C:`, `D:`, etc.) with filesystem, drive type,
/// and capacity/free space statistics.
pub fn list_local_volumes() -> Vec<VolumeDriveInfo> {
    #[cfg(windows)]
    {
        imp::list_local_volumes_windows()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

#[cfg(windows)]
mod imp {
    use core_mft::{query_volume_filesystem, query_volume_space};
    use core_protocol::{normalize_volume, VolumeDriveInfo};
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDriveStringsW};

    // Standard Win32 DRIVE_* constants from winbase.h.
    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;
    const DRIVE_REMOTE: u32 = 4;
    const DRIVE_CDROM: u32 = 5;
    const DRIVE_RAMDISK: u32 = 6;

    pub fn list_local_volumes_windows() -> Vec<VolumeDriveInfo> {
        let system_drive = std::env::var("SystemDrive")
            .ok()
            .and_then(|s| normalize_volume(&s).ok())
            .unwrap_or_else(|| "C:".to_string());

        let mut buf = vec![0u16; 256];
        // SAFETY: `buf` is a writable UTF-16 slice.
        let mut len = unsafe { GetLogicalDriveStringsW(Some(&mut buf)) } as usize;
        if len == 0 {
            return Vec::new();
        }
        if len >= buf.len() {
            buf.resize(len + 1, 0);
            // SAFETY: resized buffer holds the entire multi-string list.
            len = unsafe { GetLogicalDriveStringsW(Some(&mut buf)) } as usize;
        }
        if len == 0 || len > buf.len() {
            return Vec::new();
        }

        let mut out = Vec::new();
        for entry in buf[..len].split(|&u| u == 0) {
            if entry.is_empty() {
                continue;
            }
            let root_str = String::from_utf16_lossy(entry);
            let Ok(canonical) = normalize_volume(&root_str) else {
                continue;
            };

            let mut wide_root = entry.to_vec();
            wide_root.push(0);
            // SAFETY: `wide_root` is NUL-terminated UTF-16.
            let drive_type_code = unsafe { GetDriveTypeW(PCWSTR(wide_root.as_ptr())) };
            let drive_type = match drive_type_code {
                DRIVE_FIXED => "fixed",
                DRIVE_REMOVABLE => "removable",
                DRIVE_REMOTE => "remote",
                DRIVE_CDROM => "cdrom",
                DRIVE_RAMDISK => "ramdisk",
                _ => "unknown",
            }
            .to_string();

            // Skip unmounted optical/removable slots whose disk space cannot be queried.
            let Ok(space) = query_volume_space(&canonical) else {
                continue;
            };

            let fs_info = query_volume_filesystem(&canonical).ok();
            let filesystem = fs_info
                .as_ref()
                .map(|i| i.filesystem.clone())
                .filter(|s| !s.is_empty());
            let label = fs_info
                .as_ref()
                .map(|i| i.label.clone())
                .filter(|s| !s.is_empty());
            let is_ntfs = filesystem
                .as_deref()
                .is_some_and(|fs| fs.eq_ignore_ascii_case("NTFS"));
            let is_system_drive = canonical.eq_ignore_ascii_case(&system_drive);

            out.push(VolumeDriveInfo {
                volume: canonical,
                label,
                filesystem,
                drive_type,
                total_capacity: space.total_capacity,
                free_bytes: space.free_bytes,
                total_used: space.total_used(),
                is_ntfs,
                is_system_drive,
            });
        }

        out.sort_by(|a, b| {
            b.is_system_drive
                .cmp(&a.is_system_drive)
                .then_with(|| a.volume.cmp(&b.volume))
        });

        out
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn enumerates_at_least_system_drive() {
        let volumes = list_local_volumes();
        assert!(!volumes.is_empty());
        assert!(volumes.iter().any(|v| v.is_system_drive));
        for v in &volumes {
            assert_eq!(v.total_used, v.total_capacity.saturating_sub(v.free_bytes));
        }
    }
}
