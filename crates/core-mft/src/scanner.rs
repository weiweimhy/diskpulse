use std::path::PathBuf;
use std::time::Instant;

use core_protocol::{normalize_volume, CancelToken, ScanMode, VolumeSummary};
use serde::{Deserialize, Serialize};

use crate::accounting::{reconcile_scan_result, ReconcileOptions};
use crate::error::MftError;
use crate::reader::{
    parse_mft_from_volume, parse_mft_from_volume_with_progress_and_cancel, MftParseStats,
    VolumeReader,
};
use crate::tree::{build_tree_from_mft, DirectoryTree};
use crate::walker::{walk_directory_tree_with_progress_and_cancel, WalkOptions};
use crate::win32::{query_volume_filesystem, WindowsVolumeReader};

/// Streaming progress snapshot emitted by [`scan_volume_with_progress_and_cancel`] and
/// [`scan_and_reconcile_volume_with_progress_and_cancel`] (Spec 05 §5.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanProgress {
    pub phase: String,
    pub phase_label: String,
    pub files_done: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files_total: Option<u64>,
    pub bytes_done: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percent: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_item: Option<String>,
}

/// Options controlling [`scan_volume`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanOptions {
    /// When `true` (default), seamlessly fall back to parallel filesystem walk (`jwalk` +
    /// `GetCompressedFileSizeW`) if the volume is non-NTFS or raw volume access is denied.
    pub allow_fallback: bool,
    /// When `true`, skip raw `$MFT` parsing and force [`ScanMode::WalkFallback`].
    pub force_fallback: bool,
    /// Fallback traversal options (parallelism, hard-link dedup, sorting).
    pub walk: WalkOptions,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            allow_fallback: true,
            force_fallback: false,
            walk: WalkOptions::default(),
        }
    }
}

/// Result of scanning a single Windows volume via raw `$MFT` or parallel fallback traversal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeScanResult {
    /// Canonical volume identifier (e.g. `"C:"`).
    pub volume: String,
    pub volume_label: Option<String>,
    pub filesystem: Option<String>,
    pub scan_mode: ScanMode,
    pub tree: DirectoryTree,
    pub mft_stats: Option<MftParseStats>,
    /// Populated when [`ScanMode::WalkFallback`] was selected instead of [`ScanMode::MftRaw`].
    pub fallback_reason: Option<String>,
    pub scan_duration_ms: u64,
}

/// Scans a single Windows volume (`"C:"`, `"D:\\"`, etc.):
/// - On NTFS volumes (when `!options.force_fallback`), attempts raw `$MFT` parsing first.
/// - On non-NTFS volumes (FAT32 / exFAT / ReFS / network) or when raw handle access fails
///   (e.g. non-elevated process) and `options.allow_fallback` is `true`, seamlessly falls back
///   to parallel `jwalk` + `GetCompressedFileSizeW`.
pub fn scan_volume(volume: &str, options: &ScanOptions) -> Result<VolumeScanResult, MftError> {
    scan_volume_with_progress_and_cancel(volume, options, None, &mut |_| {})
}

/// Variant of [`scan_volume`] supporting cooperative [`CancelToken`] and phase/file/byte progress.
pub fn scan_volume_with_progress_and_cancel<F>(
    volume: &str,
    options: &ScanOptions,
    cancel: Option<&CancelToken>,
    on_progress: &mut F,
) -> Result<VolumeScanResult, MftError>
where
    F: FnMut(ScanProgress),
{
    if cancel.is_some_and(CancelToken::is_cancelled) {
        return Err(MftError::Cancelled);
    }
    let started = Instant::now();
    let canonical = normalize_volume(volume).map_err(|_| MftError::InvalidVolume {
        input: volume.to_string(),
    })?;

    let fs_info = query_volume_filesystem(&canonical).ok();
    let filesystem = fs_info.as_ref().map(|info| info.filesystem.clone());
    let volume_label = fs_info
        .as_ref()
        .map(|info| info.label.clone())
        .filter(|label| !label.is_empty());

    let is_ntfs = filesystem
        .as_deref()
        .is_some_and(|fs| fs.eq_ignore_ascii_case("NTFS"));

    let mut fallback_reason = None;

    if !options.force_fallback && is_ntfs {
        let open_and_parse = WindowsVolumeReader::open(&canonical).and_then(|mut reader| {
            parse_mft_from_volume_with_progress_and_cancel(&mut reader, cancel, &mut |p| {
                let pct = p
                    .bytes_done
                    .saturating_mul(100)
                    .checked_div(p.bytes_total)
                    .map(|v| v.min(100) as u8);
                on_progress(ScanProgress {
                    phase: "reading_mft".to_string(),
                    phase_label: format!("正在读取 {canonical} NTFS $MFT 索引"),
                    files_done: p.records_done,
                    files_total: Some(p.records_total),
                    bytes_done: p.bytes_done,
                    bytes_total: Some(p.bytes_total),
                    percent: pct,
                    current_item: None,
                });
            })
        });

        match open_and_parse {
            Ok(parsed) => {
                if cancel.is_some_and(CancelToken::is_cancelled) {
                    return Err(MftError::Cancelled);
                }
                on_progress(ScanProgress {
                    phase: "building_tree".to_string(),
                    phase_label: format!("正在构建 {canonical} 目录树"),
                    files_done: parsed.records.len() as u64,
                    files_total: Some(parsed.records.len() as u64),
                    bytes_done: parsed.layout.mft_data_size,
                    bytes_total: Some(parsed.layout.mft_data_size),
                    percent: None,
                    current_item: None,
                });
                let mut tree = build_tree_from_mft(&canonical, &parsed.records)?;
                if cancel.is_some_and(CancelToken::is_cancelled) {
                    return Err(MftError::Cancelled);
                }
                if options.walk.sort_by_allocated_desc {
                    tree.sort_children_by_allocated_desc();
                }
                return Ok(VolumeScanResult {
                    volume: canonical,
                    volume_label,
                    filesystem,
                    scan_mode: ScanMode::MftRaw,
                    tree,
                    mft_stats: Some(parsed.stats),
                    fallback_reason: None,
                    scan_duration_ms: started.elapsed().as_millis() as u64,
                });
            }
            Err(MftError::Cancelled) => return Err(MftError::Cancelled),
            Err(err) => {
                if !options.allow_fallback {
                    return Err(err);
                }
                fallback_reason = Some(format!("raw $MFT unavailable: {err}"));
            }
        }
    } else if options.force_fallback {
        fallback_reason = Some("forced fallback walk by ScanOptions".to_string());
    } else if !is_ntfs {
        let fs_desc = filesystem.as_deref().unwrap_or("unknown");
        fallback_reason = Some(check_non_ntfs_fallback(
            &canonical,
            fs_desc,
            options.allow_fallback,
        )?);
    }

    if cancel.is_some_and(CancelToken::is_cancelled) {
        return Err(MftError::Cancelled);
    }

    let root_path = PathBuf::from(format!(r"{canonical}\"));
    on_progress(ScanProgress {
        phase: "walking_fs".to_string(),
        phase_label: format!("正在遍历 {canonical} 目录树"),
        files_done: 0,
        files_total: None,
        bytes_done: 0,
        bytes_total: None,
        percent: None,
        current_item: Some(root_path.to_string_lossy().into_owned()),
    });
    let tree = walk_directory_tree_with_progress_and_cancel(
        &root_path,
        &canonical,
        &options.walk,
        cancel,
        &mut |p| {
            on_progress(ScanProgress {
                phase: "walking_fs".to_string(),
                phase_label: format!("正在遍历 {canonical} 目录树"),
                files_done: p.files_done,
                files_total: None,
                bytes_done: p.bytes_done,
                bytes_total: None,
                percent: None,
                current_item: p.current_item,
            });
        },
    )?;

    Ok(VolumeScanResult {
        volume: canonical,
        volume_label,
        filesystem,
        scan_mode: ScanMode::WalkFallback,
        tree,
        mft_stats: None,
        fallback_reason,
        scan_duration_ms: started.elapsed().as_millis() as u64,
    })
}

/// Deterministic end-to-end `$MFT` scan + flat Arena tree build over any [`VolumeReader`]
/// (e.g. an in-memory [`crate::SliceVolumeReader`] binary image fixture).
pub fn scan_from_volume_reader<R: VolumeReader>(
    volume: &str,
    reader: &mut R,
    sort_by_allocated_desc: bool,
) -> Result<VolumeScanResult, MftError> {
    let started = Instant::now();
    let canonical = normalize_volume(volume).map_err(|_| MftError::InvalidVolume {
        input: volume.to_string(),
    })?;
    let parsed = parse_mft_from_volume(reader)?;
    let mut tree = build_tree_from_mft(&canonical, &parsed.records)?;
    if sort_by_allocated_desc {
        tree.sort_children_by_allocated_desc();
    }

    Ok(VolumeScanResult {
        volume: canonical,
        volume_label: None,
        filesystem: Some("NTFS".to_string()),
        scan_mode: ScanMode::MftRaw,
        tree,
        mft_stats: Some(parsed.stats),
        fallback_reason: None,
        scan_duration_ms: started.elapsed().as_millis() as u64,
    })
}

/// Complete single-volume scan output pairing the flat Arena [`DirectoryTree`] with its
/// reconciled anti-double-count [`VolumeSummary`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconciledVolumeScan {
    pub scan: VolumeScanResult,
    pub summary: VolumeSummary,
}

/// Scans a single Windows volume (`"C:"`, `"D:\\"`, etc.) and reconciles its [`VolumeSummary`]
/// against `GetDiskFreeSpaceExW`, optional VSS shadow storage, and visible system highlights.
pub fn scan_and_reconcile_volume(
    volume: &str,
    scan_options: &ScanOptions,
    reconcile_options: &ReconcileOptions,
) -> Result<ReconciledVolumeScan, MftError> {
    scan_and_reconcile_volume_with_progress_and_cancel(
        volume,
        scan_options,
        reconcile_options,
        None,
        &mut |_| {},
    )
}

/// Variant of [`scan_and_reconcile_volume`] supporting cooperative [`CancelToken`] and progress.
pub fn scan_and_reconcile_volume_with_progress_and_cancel<F>(
    volume: &str,
    scan_options: &ScanOptions,
    reconcile_options: &ReconcileOptions,
    cancel: Option<&CancelToken>,
    on_progress: &mut F,
) -> Result<ReconciledVolumeScan, MftError>
where
    F: FnMut(ScanProgress),
{
    let scan = scan_volume_with_progress_and_cancel(volume, scan_options, cancel, on_progress)?;
    if cancel.is_some_and(CancelToken::is_cancelled) {
        return Err(MftError::Cancelled);
    }
    let stats = *scan.tree.stats();
    on_progress(ScanProgress {
        phase: "reconciling".to_string(),
        phase_label: format!("正在对账 {} 空间总账与系统大户", scan.volume),
        files_done: stats.total_files,
        files_total: Some(stats.total_files),
        bytes_done: stats.file_allocated,
        bytes_total: Some(stats.file_allocated),
        percent: None,
        current_item: None,
    });
    let summary = reconcile_scan_result(&scan, reconcile_options)?;
    if cancel.is_some_and(CancelToken::is_cancelled) {
        return Err(MftError::Cancelled);
    }
    Ok(ReconciledVolumeScan { scan, summary })
}

pub(crate) fn check_non_ntfs_fallback(
    canonical: &str,
    fs_desc: &str,
    allow_fallback: bool,
) -> Result<String, MftError> {
    if !allow_fallback {
        return Err(MftError::Io(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!("volume {canonical} is not NTFS ({fs_desc}) and fallback walk is disabled"),
        )));
    }
    Ok(format!("non-NTFS filesystem ({fs_desc})"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_ntfs_volume_rejects_fallback_when_allow_fallback_is_false() {
        // REV-R1-006: `--no-fallback` / `allow_fallback: false` must return explicit Unsupported error.
        let err = check_non_ntfs_fallback("E:", "exFAT", false).unwrap_err();
        match err {
            MftError::Io(io_err) => {
                assert_eq!(io_err.kind(), std::io::ErrorKind::Unsupported);
                assert!(io_err.to_string().contains("exFAT"));
            }
            other => panic!("expected Unsupported MftError::Io, got {other:?}"),
        }

        let reason = check_non_ntfs_fallback("E:", "exFAT", true).unwrap();
        assert!(reason.contains("exFAT"));
    }
}
