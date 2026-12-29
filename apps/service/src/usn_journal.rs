//! NTFS USN Change Journal binary parser, `OpenFileById` zero-content metadata probe, and
//! `UsnVolumeDriver` abstraction (Spec 07 §4.1–4.2).

use std::fmt;

use core_mft::{
    filetime_to_unix_ms, is_cloud_placeholder_attributes, is_cloud_reparse_tag, ReconcileOptions,
    ReconciledVolumeScan, ScanOptions, VolumeSpaceInfo, WalkOptions, IO_REPARSE_TAG_WOF,
};
use core_protocol::{IpcError, IpcErrorCode};

pub const FRN48_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

/// Default USN Journal maximum size when explicitly created (`32 MiB`, Spec 07 §4.1).
pub const DEFAULT_USN_MAX_SIZE_BYTES: u64 = 32 * 1024 * 1024;
/// Default USN Journal allocation delta when explicitly created (`4 MiB`, Spec 07 §4.1).
pub const DEFAULT_USN_ALLOCATION_DELTA_BYTES: u64 = 4 * 1024 * 1024;

// Win32 USN reason flags (matching WinIoCtl.h / windows::Win32::System::Ioctl).
pub const REASON_DATA_OVERWRITE: u32 = 0x0000_0001;
pub const REASON_DATA_EXTEND: u32 = 0x0000_0002;
pub const REASON_DATA_TRUNCATION: u32 = 0x0000_0004;
pub const REASON_FILE_CREATE: u32 = 0x0000_0100;
pub const REASON_FILE_DELETE: u32 = 0x0000_0200;
pub const REASON_RENAME_OLD_NAME: u32 = 0x0000_1000;
pub const REASON_RENAME_NEW_NAME: u32 = 0x0000_2000;
pub const REASON_BASIC_INFO_CHANGE: u32 = 0x0000_8000;
pub const REASON_HARD_LINK_CHANGE: u32 = 0x0001_0000;
pub const REASON_COMPRESSION_CHANGE: u32 = 0x0002_0000;
pub const REASON_REPARSE_POINT_CHANGE: u32 = 0x0010_0000;
pub const REASON_CLOSE: u32 = 0x8000_0000;

/// Spec 07 §4.2 monitored `ReasonMask`.
pub const USN_WATCH_REASON_MASK: u32 = REASON_DATA_OVERWRITE
    | REASON_DATA_EXTEND
    | REASON_DATA_TRUNCATION
    | REASON_FILE_CREATE
    | REASON_FILE_DELETE
    | REASON_RENAME_OLD_NAME
    | REASON_RENAME_NEW_NAME
    | REASON_HARD_LINK_CHANGE
    | REASON_REPARSE_POINT_CHANGE
    | REASON_COMPRESSION_CHANGE
    | REASON_BASIC_INFO_CHANGE
    | REASON_CLOSE;

const USN_RECORD_V2_MIN_LEN: usize = 60;

/// Metadata returned by `FSCTL_QUERY_USN_JOURNAL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsnJournalMeta {
    pub journal_id: u64,
    pub first_usn: i64,
    pub next_usn: i64,
    pub lowest_valid_usn: i64,
}

/// Decoded `USN_RECORD_V2` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUsnRecord {
    pub raw_frn64: u64,
    pub frn48: u64,
    pub raw_parent_frn64: u64,
    pub parent_frn48: u64,
    pub usn: i64,
    pub timestamp_ms: i64,
    pub reason: u32,
    pub file_attributes: u32,
    pub file_name: String,
}

/// Output batch from `FSCTL_READ_USN_JOURNAL`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsnReadBatch {
    pub next_usn: i64,
    pub records: Vec<ParsedUsnRecord>,
}

/// Zero-content metadata & physical footprint retrieved via `OpenFileById`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsnFilePhysicalInfo {
    pub is_dir: bool,
    pub file_attributes: u32,
    pub reparse_tag: Option<u32>,
    pub is_name_surrogate_reparse: bool,
    pub is_cloud_placeholder: bool,
    pub is_compressed_or_sparse: bool,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub hard_link_count: u16,
    pub normalized_path: Option<String>,
}

/// Drive eligibility probe result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeDriveSupport {
    pub is_fixed_ntfs: bool,
    pub reason: Option<String>,
    pub space: Option<VolumeSpaceInfo>,
}

/// Typed USN driver errors controlling `UsnVolumeState` transitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsnQueryError {
    NonNtfsUnsupported(String),
    JournalNotActive,
    JournalEntryDeleted,
    AccessDenied(String),
    Io(String),
}

impl fmt::Display for UsnQueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonNtfsUnsupported(msg) => write!(f, "non-NTFS/unsupported: {msg}"),
            Self::JournalNotActive => write!(f, "USN journal is not active on volume"),
            Self::JournalEntryDeleted => {
                write!(f, "USN journal entry was deleted or wrapped around")
            }
            Self::AccessDenied(msg) => write!(f, "access denied: {msg}"),
            Self::Io(msg) => write!(f, "USN I/O error: {msg}"),
        }
    }
}

/// Parses the raw output buffer of `FSCTL_READ_USN_JOURNAL` (`[next_usn: i64][USN_RECORD_V2...]`).
///
/// Enforces Spec 07 §4.2 bounds:
/// - Minimum 8 bytes for leading `next_usn`
/// - Every `USN_RECORD_V2` satisfies `RecordLength >= 60`, `MajorVersion == 2`, and valid
///   bounds on `FileNameOffset` / `FileNameLength`.
pub fn parse_usn_records_v2(buf: &[u8]) -> Result<UsnReadBatch, IpcError> {
    if buf.len() < 8 {
        return Err(IpcError::new(
            IpcErrorCode::InternalError,
            format!(
                "FSCTL_READ_USN_JOURNAL buffer too short ({} bytes)",
                buf.len()
            ),
        ));
    }

    let next_usn = i64::from_le_bytes(buf[0..8].try_into().unwrap());
    let mut records = Vec::new();
    let mut offset = 8usize;

    while offset < buf.len() {
        if offset + 8 > buf.len() {
            break;
        }
        let record_len = u32::from_le_bytes(buf[offset..offset + 4].try_into().unwrap()) as usize;
        let major_ver = u16::from_le_bytes(buf[offset + 4..offset + 6].try_into().unwrap());

        if record_len < 8 || offset + record_len > buf.len() {
            return Err(IpcError::new(
                IpcErrorCode::InternalError,
                format!(
                    "corrupt USN record_len={record_len} at offset {offset} (buf={})",
                    buf.len()
                ),
            ));
        }

        if major_ver == 2 {
            if record_len < USN_RECORD_V2_MIN_LEN {
                return Err(IpcError::new(
                    IpcErrorCode::InternalError,
                    format!("USN_RECORD_V2 RecordLength {record_len} < 60"),
                ));
            }
            let rec = &buf[offset..offset + record_len];
            let raw_frn64 = u64::from_le_bytes(rec[8..16].try_into().unwrap());
            let raw_parent_frn64 = u64::from_le_bytes(rec[16..24].try_into().unwrap());
            let usn = i64::from_le_bytes(rec[24..32].try_into().unwrap());
            let timestamp_ft = u64::from_le_bytes(rec[32..40].try_into().unwrap());
            let reason = u32::from_le_bytes(rec[40..44].try_into().unwrap());
            let file_attributes = u32::from_le_bytes(rec[52..56].try_into().unwrap());
            let name_len = u16::from_le_bytes(rec[56..58].try_into().unwrap()) as usize;
            let name_offset = u16::from_le_bytes(rec[58..60].try_into().unwrap()) as usize;

            if name_offset < USN_RECORD_V2_MIN_LEN
                || name_offset + name_len > record_len
                || !name_len.is_multiple_of(2)
            {
                return Err(IpcError::new(
                    IpcErrorCode::InternalError,
                    format!(
                        "invalid USN_RECORD_V2 filename slice offset={name_offset} len={name_len} record_len={record_len}"
                    ),
                ));
            }

            let name_bytes = &rec[name_offset..name_offset + name_len];
            let utf16: Vec<u16> = name_bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
                .collect();
            let file_name = String::from_utf16_lossy(&utf16);

            records.push(ParsedUsnRecord {
                raw_frn64,
                frn48: raw_frn64 & FRN48_MASK,
                raw_parent_frn64,
                parent_frn48: raw_parent_frn64 & FRN48_MASK,
                usn,
                timestamp_ms: filetime_to_unix_ms(timestamp_ft),
                reason,
                file_attributes,
                file_name,
            });
        }

        offset += record_len;
    }

    Ok(UsnReadBatch { next_usn, records })
}

/// Volume-level OS abstraction enabling deterministic unit/integration testing of the USN state
/// machine alongside the production Win32 IOCTL + `OpenFileById` implementation.
pub trait UsnVolumeDriver: Send + Sync {
    fn probe_volume_support(&self, volume: &str) -> Result<VolumeDriveSupport, UsnQueryError>;

    fn query_journal(&self, volume: &str) -> Result<UsnJournalMeta, UsnQueryError>;

    fn create_journal(
        &self,
        volume: &str,
        max_size_bytes: u64,
        allocation_delta_bytes: u64,
    ) -> Result<(), UsnQueryError>;

    fn read_journal_batch(
        &self,
        volume: &str,
        journal_id: u64,
        start_usn: i64,
        reason_mask: u32,
    ) -> Result<UsnReadBatch, UsnQueryError>;

    fn query_file_by_id(
        &self,
        volume: &str,
        raw_frn64: u64,
        frn48: u64,
        resolve_path: bool,
    ) -> Result<Option<UsnFilePhysicalInfo>, UsnQueryError>;

    fn resolve_path_by_id(&self, volume: &str, raw_frn64: u64, frn48: u64) -> Option<String>;

    fn scan_baseline_mft(&self, volume: &str) -> Result<ReconciledVolumeScan, IpcError>;

    fn query_volume_space(&self, volume: &str) -> Result<VolumeSpaceInfo, UsnQueryError>;

    /// Resolves `(raw_frn64, frn48)` for an accessible path without reading file content.
    fn resolve_path_frn(&self, _path: &str) -> Option<(u64, u64)> {
        None
    }
}

/// Computes effective physical allocated bytes from Win32 `FileAttributeTagInfo`,
/// `FileStandardInfo`, and optional `FileCompressionInfo.CompressedFileSize`.
pub fn compute_effective_physical_bytes(
    file_attributes: u32,
    reparse_tag: Option<u32>,
    std_allocation_size: u64,
    compressed_file_size: Option<u64>,
    compression_format: Option<u16>,
) -> (u64, bool, bool) {
    let is_cloud = is_cloud_placeholder_attributes(file_attributes)
        || reparse_tag.is_some_and(is_cloud_reparse_tag);
    if is_cloud {
        return (0, true, false);
    }

    const ATTR_COMPRESSED: u32 = 0x0000_0800;
    const ATTR_SPARSE: u32 = 0x0000_0200;
    let is_wof = reparse_tag == Some(IO_REPARSE_TAG_WOF);
    let has_comp_or_sparse_attr =
        (file_attributes & (ATTR_COMPRESSED | ATTR_SPARSE)) != 0 || is_wof;
    let is_actively_compressed = compression_format.is_some_and(|f| f != 0);

    if std_allocation_size == 0 && !has_comp_or_sparse_attr {
        // Resident small NTFS file occupies 0 bytes outside $MFT.
        return (0, false, false);
    }

    if has_comp_or_sparse_attr || is_actively_compressed {
        let physical = compressed_file_size.unwrap_or(std_allocation_size);
        return (physical, false, true);
    }

    (std_allocation_size, false, false)
}

/// Production Windows USN Change Journal & `OpenFileById` driver.
#[derive(Debug, Default)]
pub struct Win32UsnVolumeDriver;

impl UsnVolumeDriver for Win32UsnVolumeDriver {
    fn probe_volume_support(&self, volume: &str) -> Result<VolumeDriveSupport, UsnQueryError> {
        #[cfg(windows)]
        {
            win32_imp::probe_volume_support(volume)
        }
        #[cfg(not(windows))]
        {
            let _ = volume;
            Ok(VolumeDriveSupport {
                is_fixed_ntfs: false,
                reason: Some("USN Change Journal is only supported on Windows".to_string()),
                space: None,
            })
        }
    }

    fn query_journal(&self, volume: &str) -> Result<UsnJournalMeta, UsnQueryError> {
        #[cfg(windows)]
        {
            win32_imp::query_journal(volume)
        }
        #[cfg(not(windows))]
        {
            let _ = volume;
            Err(UsnQueryError::NonNtfsUnsupported("non-windows".to_string()))
        }
    }

    fn create_journal(
        &self,
        volume: &str,
        max_size_bytes: u64,
        allocation_delta_bytes: u64,
    ) -> Result<(), UsnQueryError> {
        #[cfg(windows)]
        {
            win32_imp::create_journal(volume, max_size_bytes, allocation_delta_bytes)
        }
        #[cfg(not(windows))]
        {
            let _ = (volume, max_size_bytes, allocation_delta_bytes);
            Err(UsnQueryError::NonNtfsUnsupported("non-windows".to_string()))
        }
    }

    fn read_journal_batch(
        &self,
        volume: &str,
        journal_id: u64,
        start_usn: i64,
        reason_mask: u32,
    ) -> Result<UsnReadBatch, UsnQueryError> {
        #[cfg(windows)]
        {
            win32_imp::read_journal_batch(volume, journal_id, start_usn, reason_mask)
        }
        #[cfg(not(windows))]
        {
            let _ = (volume, journal_id, start_usn, reason_mask);
            Err(UsnQueryError::NonNtfsUnsupported("non-windows".to_string()))
        }
    }

    fn query_file_by_id(
        &self,
        volume: &str,
        raw_frn64: u64,
        frn48: u64,
        resolve_path: bool,
    ) -> Result<Option<UsnFilePhysicalInfo>, UsnQueryError> {
        #[cfg(windows)]
        {
            win32_imp::query_file_by_id(volume, raw_frn64, frn48, resolve_path)
        }
        #[cfg(not(windows))]
        {
            let _ = (volume, raw_frn64, frn48, resolve_path);
            Ok(None)
        }
    }

    fn resolve_path_by_id(&self, volume: &str, raw_frn64: u64, frn48: u64) -> Option<String> {
        #[cfg(windows)]
        {
            win32_imp::resolve_path_by_id(volume, raw_frn64, frn48)
        }
        #[cfg(not(windows))]
        {
            let _ = (volume, raw_frn64, frn48);
            None
        }
    }

    fn scan_baseline_mft(&self, volume: &str) -> Result<ReconciledVolumeScan, IpcError> {
        let scan_opts = ScanOptions {
            allow_fallback: false,
            force_fallback: false,
            walk: WalkOptions::default(),
        };
        let reconcile_opts = ReconcileOptions::default();
        core_mft::scan_and_reconcile_volume(volume, &scan_opts, &reconcile_opts).map_err(|err| {
            IpcError::with_detail(
                IpcErrorCode::ScanFailed,
                format!("USN baseline $MFT scan failed on '{volume}'"),
                err.to_string(),
            )
        })
    }

    fn query_volume_space(&self, volume: &str) -> Result<VolumeSpaceInfo, UsnQueryError> {
        core_mft::query_volume_space(volume).map_err(|err| UsnQueryError::Io(err.to_string()))
    }

    fn resolve_path_frn(&self, path: &str) -> Option<(u64, u64)> {
        #[cfg(windows)]
        {
            core_mft::query_file_identity(std::path::Path::new(path))
                .ok()
                .map(|id| (id.file_index, id.file_index & FRN48_MASK))
        }
        #[cfg(not(windows))]
        {
            let _ = path;
            None
        }
    }
}

#[cfg(windows)]
mod win32_imp {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};

    use core_mft::{
        is_name_surrogate_reparse_tag, query_volume_filesystem, query_volume_space,
        FILE_ATTR_DIRECTORY, FILE_ATTR_REPARSE_POINT,
    };
    use core_protocol::normalize_volume;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        GetLastError, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER,
        ERROR_JOURNAL_ENTRY_DELETED, ERROR_JOURNAL_NOT_ACTIVE, ERROR_PATH_NOT_FOUND, GENERIC_READ,
        GENERIC_WRITE, HANDLE, WIN32_ERROR,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FileAttributeTagInfo, FileCompressionInfo, FileIdType, FileStandardInfo,
        GetDriveTypeW, GetFileInformationByHandleEx, GetFinalPathNameByHandleW, OpenFileById,
        FILE_ATTRIBUTE_TAG_INFO, FILE_COMPRESSION_INFO, FILE_FLAGS_AND_ATTRIBUTES,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_DESCRIPTOR,
        FILE_ID_DESCRIPTOR_0, FILE_NAME_NORMALIZED, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FILE_STANDARD_INFO, OPEN_EXISTING,
    };
    use windows::Win32::System::Ioctl::{
        CREATE_USN_JOURNAL_DATA, FSCTL_CREATE_USN_JOURNAL, FSCTL_QUERY_USN_JOURNAL,
        FSCTL_READ_USN_JOURNAL, READ_USN_JOURNAL_DATA_V0, USN_JOURNAL_DATA_V0,
    };
    use windows::Win32::System::IO::DeviceIoControl;

    use super::{
        compute_effective_physical_bytes, parse_usn_records_v2, UsnFilePhysicalInfo,
        UsnJournalMeta, UsnQueryError, UsnReadBatch, VolumeDriveSupport, FRN48_MASK,
    };
    use crate::security::{to_wide_null, OwnedHandle};

    const DRIVE_FIXED: u32 = 3;
    const USN_READ_BUFFER_BYTES: usize = 64 * 1024;

    pub fn probe_volume_support(volume: &str) -> Result<VolumeDriveSupport, UsnQueryError> {
        let canonical = normalize_volume(volume)
            .map_err(|_| UsnQueryError::NonNtfsUnsupported(format!("invalid volume '{volume}'")))?;
        let root = format!(r"{canonical}\");
        let wide_root = to_wide_null(&root);
        let drive_type = unsafe { GetDriveTypeW(PCWSTR(wide_root.as_ptr())) };
        if drive_type != DRIVE_FIXED {
            return Ok(VolumeDriveSupport {
                is_fixed_ntfs: false,
                reason: Some(format!("drive_type={drive_type} is not DRIVE_FIXED")),
                space: None,
            });
        }
        let fs_info = query_volume_filesystem(&canonical)
            .map_err(|err| UsnQueryError::NonNtfsUnsupported(err.to_string()))?;
        if !fs_info.filesystem.eq_ignore_ascii_case("NTFS") {
            return Ok(VolumeDriveSupport {
                is_fixed_ntfs: false,
                reason: Some(format!("filesystem '{}' is not NTFS", fs_info.filesystem)),
                space: None,
            });
        }
        let space = query_volume_space(&canonical).ok();
        Ok(VolumeDriveSupport {
            is_fixed_ntfs: true,
            reason: None,
            space,
        })
    }

    fn open_volume_device(volume: &str, access: u32) -> Result<OwnedHandle, UsnQueryError> {
        let canonical = normalize_volume(volume)
            .map_err(|_| UsnQueryError::NonNtfsUnsupported(format!("invalid volume '{volume}'")))?;
        let device = format!(r"\\.\{canonical}");
        let wide = to_wide_null(&device);
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(0),
                None,
            )
        }
        .map_err(map_win_error_to_usn)?;
        unsafe { OwnedHandle::from_raw(handle) }
            .ok_or_else(|| UsnQueryError::Io("CreateFileW returned invalid volume handle".into()))
    }

    fn open_volume_root_hint(volume: &str) -> Result<OwnedHandle, UsnQueryError> {
        let canonical = normalize_volume(volume)
            .map_err(|_| UsnQueryError::NonNtfsUnsupported(format!("invalid volume '{volume}'")))?;
        let root = format!(r"{canonical}\");
        let wide = to_wide_null(&root);
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                None,
            )
        }
        .map_err(map_win_error_to_usn)?;
        unsafe { OwnedHandle::from_raw(handle) }.ok_or_else(|| {
            UsnQueryError::Io("CreateFileW returned invalid root hint handle".into())
        })
    }

    pub fn query_journal(volume: &str) -> Result<UsnJournalMeta, UsnQueryError> {
        let vol = open_volume_device(volume, GENERIC_READ.0)?;
        let mut out = USN_JOURNAL_DATA_V0::default();
        let mut returned = 0u32;
        unsafe {
            DeviceIoControl(
                vol.raw(),
                FSCTL_QUERY_USN_JOURNAL,
                None,
                0,
                Some((&mut out as *mut USN_JOURNAL_DATA_V0).cast::<c_void>()),
                size_of::<USN_JOURNAL_DATA_V0>() as u32,
                Some(&mut returned),
                None,
            )
        }
        .map_err(map_win_error_to_usn)?;

        Ok(UsnJournalMeta {
            journal_id: out.UsnJournalID,
            first_usn: out.FirstUsn,
            next_usn: out.NextUsn,
            lowest_valid_usn: out.LowestValidUsn,
        })
    }

    pub fn create_journal(
        volume: &str,
        max_size_bytes: u64,
        allocation_delta_bytes: u64,
    ) -> Result<(), UsnQueryError> {
        let vol = open_volume_device(volume, GENERIC_READ.0 | GENERIC_WRITE.0)?;
        let input = CREATE_USN_JOURNAL_DATA {
            MaximumSize: max_size_bytes,
            AllocationDelta: allocation_delta_bytes,
        };
        let mut returned = 0u32;
        unsafe {
            DeviceIoControl(
                vol.raw(),
                FSCTL_CREATE_USN_JOURNAL,
                Some((&input as *const CREATE_USN_JOURNAL_DATA).cast::<c_void>()),
                size_of::<CREATE_USN_JOURNAL_DATA>() as u32,
                None,
                0,
                Some(&mut returned),
                None,
            )
        }
        .map_err(map_win_error_to_usn)
    }

    pub fn read_journal_batch(
        volume: &str,
        journal_id: u64,
        start_usn: i64,
        reason_mask: u32,
    ) -> Result<UsnReadBatch, UsnQueryError> {
        let vol = open_volume_device(volume, GENERIC_READ.0)?;
        let input = READ_USN_JOURNAL_DATA_V0 {
            StartUsn: start_usn,
            ReasonMask: reason_mask,
            ReturnOnlyOnClose: 0,
            Timeout: 0,
            BytesToWaitFor: 0,
            UsnJournalID: journal_id,
        };
        let mut buf = vec![0u8; USN_READ_BUFFER_BYTES];
        let mut returned = 0u32;
        unsafe {
            DeviceIoControl(
                vol.raw(),
                FSCTL_READ_USN_JOURNAL,
                Some((&input as *const READ_USN_JOURNAL_DATA_V0).cast::<c_void>()),
                size_of::<READ_USN_JOURNAL_DATA_V0>() as u32,
                Some(buf.as_mut_ptr().cast::<c_void>()),
                buf.len() as u32,
                Some(&mut returned),
                None,
            )
        }
        .map_err(map_win_error_to_usn)?;

        let used = (returned as usize).min(buf.len());
        parse_usn_records_v2(&buf[..used]).map_err(|err| UsnQueryError::Io(err.to_string()))
    }

    fn open_by_frn_candidates(
        root_hint: HANDLE,
        raw_frn64: u64,
        frn48: u64,
    ) -> Result<Option<OwnedHandle>, UsnQueryError> {
        let candidates: [u64; 2] = [raw_frn64, frn48 & FRN48_MASK];
        let mut last_err: Option<windows::core::Error> = None;
        for (idx, &id_val) in candidates.iter().enumerate() {
            if id_val == 0 || (idx == 1 && id_val == candidates[0]) {
                continue;
            }
            let desc = FILE_ID_DESCRIPTOR {
                dwSize: size_of::<FILE_ID_DESCRIPTOR>() as u32,
                Type: FileIdType,
                Anonymous: FILE_ID_DESCRIPTOR_0 {
                    FileId: id_val as i64,
                },
            };
            match unsafe {
                OpenFileById(
                    root_hint,
                    &desc,
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    None,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                )
            } {
                Ok(h) => {
                    if let Some(owned) = unsafe { OwnedHandle::from_raw(h) } {
                        return Ok(Some(owned));
                    }
                }
                Err(err) => {
                    let code = unsafe { GetLastError() };
                    if code == ERROR_ACCESS_DENIED {
                        return Err(UsnQueryError::AccessDenied(err.to_string()));
                    }
                    last_err = Some(err);
                }
            }
        }
        if let Some(err) = last_err {
            let code = WIN32_ERROR((err.code().0 & 0xFFFF) as u32);
            if code == ERROR_FILE_NOT_FOUND
                || code == ERROR_PATH_NOT_FOUND
                || code == ERROR_INVALID_PARAMETER
            {
                return Ok(None);
            }
            // P1-03: Surface transient OS/sharing/device errors instead of disguising them as
            // definite non-existence so the USN tracker can retry and avoid silent drift.
            return Err(UsnQueryError::Io(format!(
                "OpenFileById failed for FRN {frn48}: {err}"
            )));
        }
        Ok(None)
    }

    pub fn query_file_by_id(
        volume: &str,
        raw_frn64: u64,
        frn48: u64,
        resolve_path: bool,
    ) -> Result<Option<UsnFilePhysicalInfo>, UsnQueryError> {
        let root_hint = open_volume_root_hint(volume)?;
        let Some(handle) = open_by_frn_candidates(root_hint.raw(), raw_frn64, frn48)? else {
            return Ok(None);
        };

        let mut tag_info: FILE_ATTRIBUTE_TAG_INFO = unsafe { zeroed() };
        let has_tag = unsafe {
            GetFileInformationByHandleEx(
                handle.raw(),
                FileAttributeTagInfo,
                (&mut tag_info as *mut FILE_ATTRIBUTE_TAG_INFO).cast::<c_void>(),
                size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        }
        .is_ok();

        let mut std_info: FILE_STANDARD_INFO = unsafe { zeroed() };
        if let Err(err) = unsafe {
            GetFileInformationByHandleEx(
                handle.raw(),
                FileStandardInfo,
                (&mut std_info as *mut FILE_STANDARD_INFO).cast::<c_void>(),
                size_of::<FILE_STANDARD_INFO>() as u32,
            )
        } {
            return Err(UsnQueryError::Io(format!(
                "GetFileInformationByHandleEx(FileStandardInfo) failed for FRN {frn48}: {err}"
            )));
        }

        if std_info.DeletePending != 0 {
            return Ok(None);
        }

        let is_dir = std_info.Directory != 0
            || (has_tag && (tag_info.FileAttributes & FILE_ATTR_DIRECTORY) != 0);
        let file_attributes = if has_tag {
            tag_info.FileAttributes
        } else if is_dir {
            FILE_ATTR_DIRECTORY
        } else {
            0x20
        };
        let reparse_tag = if has_tag && (file_attributes & FILE_ATTR_REPARSE_POINT) != 0 {
            Some(tag_info.ReparseTag)
        } else {
            None
        };
        let is_name_surrogate = reparse_tag.is_some_and(is_name_surrogate_reparse_tag);

        let normalized_path = if resolve_path {
            query_final_normalized_path(handle.raw())
        } else {
            None
        };

        if is_dir {
            return Ok(Some(UsnFilePhysicalInfo {
                is_dir: true,
                file_attributes,
                reparse_tag,
                is_name_surrogate_reparse: is_name_surrogate,
                is_cloud_placeholder: false,
                is_compressed_or_sparse: false,
                allocated_bytes: 0,
                logical_bytes: 0,
                hard_link_count: std_info.NumberOfLinks.clamp(1, u32::from(u16::MAX)) as u16,
                normalized_path,
            }));
        }

        let std_alloc = std_info.AllocationSize.max(0) as u64;
        let logical_bytes = std_info.EndOfFile.max(0) as u64;

        let mut comp_info: FILE_COMPRESSION_INFO = unsafe { zeroed() };
        let (comp_size, comp_fmt) = if unsafe {
            GetFileInformationByHandleEx(
                handle.raw(),
                FileCompressionInfo,
                (&mut comp_info as *mut FILE_COMPRESSION_INFO).cast::<c_void>(),
                size_of::<FILE_COMPRESSION_INFO>() as u32,
            )
        }
        .is_ok()
        {
            (
                Some(comp_info.CompressedFileSize.max(0) as u64),
                Some(comp_info.CompressionFormat.0),
            )
        } else {
            (None, None)
        };

        let (allocated_bytes, is_cloud_placeholder, is_compressed_or_sparse) =
            compute_effective_physical_bytes(
                file_attributes,
                reparse_tag,
                std_alloc,
                comp_size,
                comp_fmt,
            );

        Ok(Some(UsnFilePhysicalInfo {
            is_dir: false,
            file_attributes,
            reparse_tag,
            is_name_surrogate_reparse: is_name_surrogate,
            is_cloud_placeholder,
            is_compressed_or_sparse,
            allocated_bytes,
            logical_bytes,
            hard_link_count: std_info.NumberOfLinks.clamp(1, u32::from(u16::MAX)) as u16,
            normalized_path,
        }))
    }

    pub fn resolve_path_by_id(volume: &str, raw_frn64: u64, frn48: u64) -> Option<String> {
        let root_hint = open_volume_root_hint(volume).ok()?;
        let handle = open_by_frn_candidates(root_hint.raw(), raw_frn64, frn48).ok()??;
        query_final_normalized_path(handle.raw())
    }

    fn query_final_normalized_path(handle: HANDLE) -> Option<String> {
        let mut buf = vec![0u16; 512];
        let len = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, FILE_NAME_NORMALIZED) };
        if len == 0 {
            return None;
        }
        let actual_len = if (len as usize) >= buf.len() {
            buf.resize(len as usize + 1, 0);
            unsafe { GetFinalPathNameByHandleW(handle, &mut buf, FILE_NAME_NORMALIZED) }
        } else {
            len
        };
        if actual_len == 0 || (actual_len as usize) > buf.len() {
            return None;
        }
        let raw = String::from_utf16_lossy(&buf[..actual_len as usize]);
        let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        Some(stripped.to_string())
    }

    fn map_win_error_to_usn(err: windows::core::Error) -> UsnQueryError {
        let raw_code = (err.code().0 & 0xFFFF) as u32;
        let win_err = WIN32_ERROR(raw_code);
        if win_err == ERROR_JOURNAL_NOT_ACTIVE {
            UsnQueryError::JournalNotActive
        } else if win_err == ERROR_JOURNAL_ENTRY_DELETED {
            UsnQueryError::JournalEntryDeleted
        } else if win_err == ERROR_ACCESS_DENIED {
            UsnQueryError::AccessDenied(err.to_string())
        } else {
            UsnQueryError::Io(err.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_raw_v2_record(
        frn: u64,
        parent_frn: u64,
        usn: i64,
        reason: u32,
        attrs: u32,
        name: &str,
    ) -> Vec<u8> {
        let name_u16: Vec<u16> = name.encode_utf16().collect();
        let name_bytes_len = name_u16.len() * 2;
        let unaligned_len = 60 + name_bytes_len;
        let record_len = (unaligned_len + 7) & !7; // 8-byte aligned like NTFS USN records
        let mut buf = vec![0u8; record_len];
        buf[0..4].copy_from_slice(&(record_len as u32).to_le_bytes());
        buf[4..6].copy_from_slice(&2u16.to_le_bytes()); // MajorVersion = 2
        buf[6..8].copy_from_slice(&0u16.to_le_bytes());
        buf[8..16].copy_from_slice(&frn.to_le_bytes());
        buf[16..24].copy_from_slice(&parent_frn.to_le_bytes());
        buf[24..32].copy_from_slice(&usn.to_le_bytes());
        buf[32..40].copy_from_slice(&133_500_000_000_000_000u64.to_le_bytes());
        buf[40..44].copy_from_slice(&reason.to_le_bytes());
        buf[52..56].copy_from_slice(&attrs.to_le_bytes());
        buf[56..58].copy_from_slice(&(name_bytes_len as u16).to_le_bytes());
        buf[58..60].copy_from_slice(&60u16.to_le_bytes());
        for (i, ch) in name_u16.iter().enumerate() {
            buf[60 + i * 2..62 + i * 2].copy_from_slice(&ch.to_le_bytes());
        }
        buf
    }

    #[test]
    fn parses_usn_v2_records_and_masks_48bit_frns() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&2048i64.to_le_bytes()); // next_usn
        payload.extend_from_slice(&make_raw_v2_record(
            (3u64 << 48) | 1001,
            (2u64 << 48) | 5,
            1024,
            REASON_FILE_CREATE | REASON_DATA_EXTEND | REASON_CLOSE,
            0x20,
            "model.gguf",
        ));
        payload.extend_from_slice(&make_raw_v2_record(
            (4u64 << 48) | 1002,
            (2u64 << 48) | 100,
            1536,
            REASON_FILE_DELETE | REASON_CLOSE,
            0x10,
            "TempDir",
        ));

        let batch = parse_usn_records_v2(&payload).unwrap();
        assert_eq!(batch.next_usn, 2048);
        assert_eq!(batch.records.len(), 2);
        assert_eq!(batch.records[0].frn48, 1001);
        assert_eq!(batch.records[0].parent_frn48, 5);
        assert_eq!(batch.records[0].file_name, "model.gguf");
        assert!(batch.records[0].timestamp_ms > 0);
        assert_eq!(batch.records[1].frn48, 1002);
        assert_eq!(batch.records[1].parent_frn48, 100);
        assert_eq!(batch.records[1].file_name, "TempDir");
    }

    #[test]
    fn compute_effective_physical_bytes_zeros_cloud_and_uses_compressed_for_sparse() {
        // OneDrive placeholder -> 0 bytes
        let (alloc, cloud, _) = compute_effective_physical_bytes(
            core_mft::FILE_ATTR_RECALL_ON_DATA_ACCESS,
            None,
            64 * 1024 * 1024,
            Some(64 * 1024 * 1024),
            Some(0),
        );
        assert_eq!(alloc, 0);
        assert!(cloud);

        // Sparse VHDX -> uses CompressedFileSize instead of logical/AllocationSize
        let (alloc_s, cloud_s, comp_sparse) = compute_effective_physical_bytes(
            core_mft::FILE_ATTR_SPARSE_FILE,
            None,
            10 * 1024 * 1024 * 1024,
            Some(512 * 1024 * 1024),
            Some(0),
        );
        assert_eq!(alloc_s, 512 * 1024 * 1024);
        assert!(!cloud_s);
        assert!(comp_sparse);

        // Normal uncompressed file -> cluster-aligned AllocationSize
        let (alloc_n, cloud_n, comp_n) =
            compute_effective_physical_bytes(0x20, None, 8192, Some(4097), Some(0));
        assert_eq!(alloc_n, 8192);
        assert!(!cloud_n);
        assert!(!comp_n);
    }

    #[cfg(windows)]
    #[test]
    fn win32_open_file_by_id_probes_real_temp_file_without_reading_content() {
        let dir = std::env::temp_dir().join(format!(
            "diskpulse_open_by_id_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file_path = dir.join("probe.bin");
        std::fs::write(&file_path, vec![0xABu8; 4097]).unwrap();

        let path_str = file_path.to_string_lossy().into_owned();
        let vol = core_protocol::normalize_volume(&path_str[..2]).unwrap();
        let support = Win32UsnVolumeDriver.probe_volume_support(&vol).unwrap();
        if support.is_fixed_ntfs {
            if let Ok(identity) = core_mft::query_file_identity(&file_path) {
                let raw_id = identity.file_index;
                let frn48 = raw_id & FRN48_MASK;
                let info = Win32UsnVolumeDriver
                    .query_file_by_id(&vol, raw_id, frn48, true)
                    .unwrap()
                    .expect("OpenFileById must resolve existing temp file");
                assert!(!info.is_dir);
                assert_eq!(info.logical_bytes, 4097);
                assert!(info.allocated_bytes >= 4097);
                assert!(info
                    .normalized_path
                    .as_deref()
                    .is_some_and(|p| p.ends_with("probe.bin")));
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
