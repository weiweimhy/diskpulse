use std::time::SystemTime;

use core_protocol::{
    normalize_volume, GhostBreakdown, ScanMode, SystemHighlight, SystemHighlightKind, VolumeSummary,
};
use serde::{Deserialize, Serialize};

use crate::error::MftError;
use crate::scanner::VolumeScanResult;
use crate::tree::{system_time_to_unix_ms, DirectoryTree, NodeId};
use crate::win32::{query_volume_space, run_vssadmin_list_shadowstorage, VolumeSpaceInfo};

/// Default maximum number of `.vhdx` virtual disk entries surfaced in `system_highlights`.
pub const DEFAULT_MAX_VHDX_HIGHLIGHTS: usize = 32;

/// Options controlling anti-double-count reconciliation and system highlight extraction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileOptions {
    /// Whether to surface an aggregated `SystemHighlightKind::NtfsMeta` summary highlight
    /// when `tree.stats().meta_file_bytes > 0`. Defaults to `true`.
    pub include_ntfs_meta_highlight: bool,
    /// Minimum physical or logical byte threshold for surfacing `.vhdx` files. Defaults to `0`.
    pub min_vhdx_bytes: u64,
    /// Maximum number of `.vhdx` highlights to retain (sorted by `allocated_bytes` DESC).
    pub max_vhdx_highlights: usize,
    /// Whether live reconciliation should attempt querying Windows VSS shadow storage.
    pub query_vss: bool,
}

impl Default for ReconcileOptions {
    fn default() -> Self {
        Self {
            include_ntfs_meta_highlight: true,
            min_vhdx_bytes: 0,
            max_vhdx_highlights: DEFAULT_MAX_VHDX_HIGHLIGHTS,
            query_vss: true,
        }
    }
}

/// Parsed output of `vssadmin list shadowstorage /on=<VOL>`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VssStorageReport {
    /// Sum of `Used Shadow Copy Storage space` across associations stored on this volume.
    pub used_bytes: u64,
    /// Sum of `Allocated Shadow Copy Storage space` across associations stored on this volume.
    pub allocated_bytes: u64,
    /// Sum of finite `Maximum Shadow Copy Storage space` limits (`None` if any association is unbounded).
    pub max_bytes: Option<u64>,
    /// Number of shadow copy storage associations residing on this volume.
    pub association_count: usize,
}

impl VssStorageReport {
    /// Effective physical bytes consumed by VSS shadow storage on this volume.
    ///
    /// Prefers `allocated_bytes` (actual diff-area space deducted from volume free space by
    /// `volsnap.sys`), falling back to `used_bytes` if allocation was not reported.
    #[inline]
    pub const fn effective_bytes(&self) -> u64 {
        if self.allocated_bytes > 0 {
            self.allocated_bytes
        } else {
            self.used_bytes
        }
    }
}

/// Pure data inputs required to reconcile a [`DirectoryTree`] into a [`VolumeSummary`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileInput {
    /// Canonical single-volume identifier (e.g. `"C:"`).
    pub volume: String,
    pub label: Option<String>,
    pub filesystem: Option<String>,
    pub scan_mode: ScanMode,
    pub space: VolumeSpaceInfo,
    /// `Some(bytes)` when VSS shadow storage query succeeded (even if `0`), or `None` when
    /// unavailable/unprivileged.
    pub vss_bytes: Option<u64>,
    /// Scan completion timestamp (Unix epoch milliseconds).
    pub scanned_at: i64,
    pub scan_duration_ms: u64,
}

/// Queries Windows VSS shadow storage physically residing on `volume` via
/// `vssadmin list shadowstorage /on=<VOL>`.
///
/// Returns:
/// - `Some(report)` when the query succeeds (with `association_count == 0` / `0` bytes if no
///   shadow storage resides on the volume).
/// - `None` when the process lacks elevated permissions, the OS is non-Windows, or VSS fails.
pub fn query_vss_shadow_storage(volume: &str) -> Option<VssStorageReport> {
    let raw = run_vssadmin_list_shadowstorage(volume)?;
    parse_vssadmin_shadowstorage(&raw)
}

/// Reconciles a scanned [`DirectoryTree`] against volume capacity (`GetDiskFreeSpaceExW`),
/// optional VSS shadow storage usage, and visible system heavyweights without double counting.
///
/// Enforces the strict conservation contract:
/// - `total_used = space.total_capacity.saturating_sub(space.free_bytes)`
/// - `file_allocated = tree.stats().file_allocated` (FRN-deduplicated physical bytes incl. `is_meta`)
/// - `ghost_bytes = total_used.saturating_sub(file_allocated)`
/// - `ghost_breakdown = GhostBreakdown::from_ghost_and_vss(ghost_bytes, input.vss_bytes)`
/// - Every `system_highlights` entry is a disjoint visible subset of `file_allocated` with
///   `included_in_file_allocated == true`.
pub fn reconcile_volume_summary(
    tree: &DirectoryTree,
    input: ReconcileInput,
    options: &ReconcileOptions,
) -> VolumeSummary {
    let stats = tree.stats();
    let total_used = input.space.total_used();
    let file_allocated = stats.file_allocated;
    let ghost_bytes = VolumeSummary::compute_ghost_bytes(total_used, file_allocated);
    let ghost_breakdown = GhostBreakdown::from_ghost_and_vss(ghost_bytes, input.vss_bytes);
    let system_highlights = extract_system_highlights(tree, options);

    let canonical_volume = normalize_volume(&input.volume).unwrap_or(input.volume);

    let summary = VolumeSummary {
        volume: canonical_volume,
        label: input.label,
        filesystem: input.filesystem,
        scan_mode: input.scan_mode,
        total_capacity: input.space.total_capacity,
        free_bytes: input.space.free_bytes,
        total_used,
        file_allocated,
        ghost_bytes,
        meta_file_bytes: stats.meta_file_bytes,
        total_files: stats.total_files,
        total_dirs: stats.total_dirs,
        scanned_at: input.scanned_at,
        scan_duration_ms: input.scan_duration_ms,
        ghost_breakdown,
        system_highlights,
    };

    debug_assert!(
        summary.is_accounting_consistent(),
        "reconcile_volume_summary violated VolumeSummary conservation invariants"
    );
    summary
}

/// Reconciles a [`VolumeScanResult`] using caller-supplied [`VolumeSpaceInfo`] and optional VSS
/// bytes (ideal for deterministic offline image fixtures and unit/integration tests).
pub fn reconcile_scan_result_with_space(
    scan: &VolumeScanResult,
    space: VolumeSpaceInfo,
    vss_bytes: Option<u64>,
    scanned_at: i64,
    options: &ReconcileOptions,
) -> VolumeSummary {
    reconcile_volume_summary(
        &scan.tree,
        ReconcileInput {
            volume: scan.volume.clone(),
            label: scan.volume_label.clone(),
            filesystem: scan.filesystem.clone(),
            scan_mode: scan.scan_mode,
            space,
            vss_bytes,
            scanned_at,
            scan_duration_ms: scan.scan_duration_ms,
        },
        options,
    )
}

/// Reconciles a live [`VolumeScanResult`] by querying `GetDiskFreeSpaceExW` and (optionally)
/// Windows VSS shadow storage on the scanned volume.
pub fn reconcile_scan_result(
    scan: &VolumeScanResult,
    options: &ReconcileOptions,
) -> Result<VolumeSummary, MftError> {
    let space = query_volume_space(&scan.volume)?;
    let vss_bytes = if options.query_vss {
        query_vss_shadow_storage(&scan.volume).map(|report| report.effective_bytes())
    } else {
        None
    };
    let scanned_at = system_time_to_unix_ms(SystemTime::now());
    Ok(reconcile_scan_result_with_space(
        scan, space, vss_bytes, scanned_at, options,
    ))
}

/// Extracts visible high-impact system space consumers from `tree` as a disjoint subset of
/// `file_allocated`, explicitly marking every entry `included_in_file_allocated = true`.
///
/// Recognized highlights:
/// - `<VOL>\hiberfil.sys` ([`SystemHighlightKind::Hiberfil`])
/// - `<VOL>\pagefile.sys` ([`SystemHighlightKind::Pagefile`])
/// - `<VOL>\swapfile.sys` ([`SystemHighlightKind::Swapfile`])
/// - `<VOL>\Windows\System32\DriverStore\FileRepository` ([`SystemHighlightKind::DriverStore`])
/// - `<VOL>\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb` (and Win11 `Windows.db`)
///   ([`SystemHighlightKind::WindowsSearchIndex`])
/// - WSL2 / Docker / Hyper-V `.vhdx` virtual disks ([`SystemHighlightKind::VirtualDiskVhdx`])
///   with `compactable_hole_bytes` annotation when sparse/compressed headroom is present
/// - Aggregated NTFS system metafiles ([`SystemHighlightKind::NtfsMeta`]) when enabled and non-zero
pub fn extract_system_highlights(
    tree: &DirectoryTree,
    options: &ReconcileOptions,
) -> Vec<SystemHighlight> {
    let vol = tree.volume();
    let mut highlights: Vec<SystemHighlight> = Vec::new();

    // 1. Fixed root-level Windows system files.
    let fixed_files: [(&str, SystemHighlightKind, &str, &str); 3] = [
        (
            "hiberfil.sys",
            SystemHighlightKind::Hiberfil,
            "hiberfil.sys",
            "Windows 休眠文件（已计入文件实占，绝不重复加总）",
        ),
        (
            "pagefile.sys",
            SystemHighlightKind::Pagefile,
            "pagefile.sys",
            "Windows 虚拟内存分页文件（已计入文件实占，绝不重复加总）",
        ),
        (
            "swapfile.sys",
            SystemHighlightKind::Swapfile,
            "swapfile.sys",
            "Windows 应用交换文件（已计入文件实占，绝不重复加总）",
        ),
    ];

    for (rel_path, kind, display_name, note) in fixed_files {
        let query = format!(r"{vol}\{rel_path}");
        if let Some(id) = tree.find_by_path(&query) {
            if let Some(node) = tree.get(id) {
                if !node.is_dir
                    && !node.is_hardlink_duplicate
                    && !node.is_cloud_placeholder
                    && (node.allocated_bytes > 0 || node.logical_bytes > 0)
                {
                    let mut item = SystemHighlight::visible(
                        kind,
                        display_name,
                        canonicalize_display_path(&tree.full_path(id)),
                        node.allocated_bytes,
                        node.logical_bytes,
                    );
                    item.note = Some(note.to_string());
                    highlights.push(item);
                }
            }
        }
    }

    // 2. DriverStore\FileRepository directory.
    let driver_store_query = format!(r"{vol}\Windows\System32\DriverStore\FileRepository");
    if let Some(id) = tree.find_by_path(&driver_store_query) {
        if let Some(node) = tree.get(id) {
            if node.is_dir && node.allocated_bytes > 0 {
                let mut item = SystemHighlight::visible(
                    SystemHighlightKind::DriverStore,
                    r"DriverStore\FileRepository",
                    canonicalize_display_path(&tree.full_path(id)),
                    node.allocated_bytes,
                    node.logical_bytes,
                );
                item.note = Some(
                    "Windows 驱动仓库（已计入文件实占，可用 pnputil 清理旧版驱动）".to_string(),
                );
                highlights.push(item);
            }
        }
    }

    // 3. Windows Search Index (`Windows.edb`, plus Win11 SQLite `Windows.db` if present).
    for index_file in ["Windows.edb", "Windows.db"] {
        let search_query =
            format!(r"{vol}\ProgramData\Microsoft\Search\Data\Applications\Windows\{index_file}");
        if let Some(id) = tree.find_by_path(&search_query) {
            if let Some(node) = tree.get(id) {
                if !node.is_dir
                    && !node.is_hardlink_duplicate
                    && !node.is_cloud_placeholder
                    && (node.allocated_bytes > 0 || node.logical_bytes > 0)
                {
                    let mut item = SystemHighlight::visible(
                        SystemHighlightKind::WindowsSearchIndex,
                        index_file,
                        canonicalize_display_path(&tree.full_path(id)),
                        node.allocated_bytes,
                        node.logical_bytes,
                    );
                    item.note =
                        Some("Windows 搜索索引数据库（已计入文件实占，绝不重复加总）".to_string());
                    highlights.push(item);
                }
            }
        }
    }

    // 4. Single O(N) pre-order pass to discover `.vhdx` virtual disks and sum meta logical bytes.
    let mut vhdx_candidates: Vec<(NodeId, u64, u64, bool)> = Vec::new();
    let mut meta_logical_bytes = 0u64;

    for (id, node) in tree.iter_preorder() {
        if node.is_hardlink_duplicate || node.is_cloud_placeholder {
            continue;
        }
        if node.is_meta {
            if !node.is_dir {
                meta_logical_bytes = meta_logical_bytes.saturating_add(node.logical_bytes);
            }
            continue;
        }
        if node.is_dir {
            continue;
        }
        if ends_with_ignore_ascii_case(&node.name, ".vhdx") {
            let max_size = node.allocated_bytes.max(node.logical_bytes);
            if max_size > 0 && max_size >= options.min_vhdx_bytes {
                vhdx_candidates.push((
                    id,
                    node.allocated_bytes,
                    node.logical_bytes,
                    node.is_compressed_or_sparse,
                ));
            }
        }
    }

    if options.max_vhdx_highlights > 0 && !vhdx_candidates.is_empty() {
        vhdx_candidates.sort_unstable_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| a.0.cmp(&b.0))
        });
        vhdx_candidates.truncate(options.max_vhdx_highlights);

        for (id, allocated, logical, is_sparse_or_compressed) in vhdx_candidates {
            let Some(node) = tree.get(id) else {
                continue;
            };
            let full_path = canonicalize_display_path(&tree.full_path(id));
            let display_name = format_vhdx_display_name(&full_path, &node.name);
            let sparse_hole = logical.saturating_sub(allocated);

            let mut item = SystemHighlight::visible(
                SystemHighlightKind::VirtualDiskVhdx,
                display_name,
                full_path,
                allocated,
                logical,
            );
            if sparse_hole > 0 {
                item.compactable_hole_bytes = Some(sparse_hole);
                item.note = Some(
                    "虚拟磁盘文件（已计入文件实占；NTFS 稀疏/压缩已节省逻辑差额，动态镜像内部空闲块可经 virtdisk.dll CompactVirtualDisk 进一步压缩）"
                        .to_string(),
                );
            } else if is_sparse_or_compressed {
                item.note = Some(
                    "稀疏虚拟磁盘文件（已计入文件实占；可经 virtdisk.dll CompactVirtualDisk 回收内部空闲块）"
                        .to_string(),
                );
            } else {
                item.note = Some(
                    "虚拟磁盘文件（已计入文件实占；动态镜像内部可能含空闲块，可经 virtdisk.dll CompactVirtualDisk 压缩）"
                        .to_string(),
                );
            }
            highlights.push(item);
        }
    }

    // 5. Optional aggregated NTFS metadata highlight (disjoint from user/system files above).
    let meta_allocated = tree.stats().meta_file_bytes;
    if options.include_ntfs_meta_highlight && meta_allocated > 0 {
        let mut item = SystemHighlight::visible(
            SystemHighlightKind::NtfsMeta,
            "NTFS 元文件 ($MFT / $LogFile / $Extend)",
            canonicalize_display_path(&format!(r"{vol}\$MFT")),
            meta_allocated,
            meta_logical_bytes.max(meta_allocated),
        );
        item.note = Some("NTFS 文件系统元数据（已计入文件实占，与 WizTree 口径一致）".to_string());
        highlights.push(item);
    }

    // Sort deterministically: largest physical footprint first.
    highlights.sort_by(|a, b| {
        b.allocated_bytes
            .cmp(&a.allocated_bytes)
            .then_with(|| b.logical_bytes.cmp(&a.logical_bytes))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.path.to_lowercase().cmp(&b.path.to_lowercase()))
    });

    highlights
}

/// Parses raw stdout bytes from `vssadmin list shadowstorage /on=<VOL>` into a structured
/// [`VssStorageReport`].
///
/// Supports English, Simplified Chinese, Traditional Chinese, and non-UTF-8 OEM/localized Windows
/// consoles (falling back to positional parsing after the two `\\?\Volume{...}` lines within each
/// association block). Returns `None` if the output indicates an error or is unrecognizable.
pub fn parse_vssadmin_shadowstorage(raw: &[u8]) -> Option<VssStorageReport> {
    let text = decode_vssadmin_output(raw);
    let mut report = VssStorageReport::default();
    let mut any_unbounded = false;
    let mut max_sum = 0u64;
    let mut saw_any_max = false;
    let mut saw_vss_signature = false;
    let mut saw_volume_block = false;

    let mut in_block = false;
    let mut volume_lines_in_block = 0u8;
    let mut positional_metric_idx = 0u8;
    let mut cur_used: Option<u64> = None;
    let mut cur_alloc: Option<u64> = None;
    let mut cur_max: Option<Option<u64>> = None;

    let flush_block = |report: &mut VssStorageReport,
                       any_unbounded: &mut bool,
                       max_sum: &mut u64,
                       saw_any_max: &mut bool,
                       cur_used: &mut Option<u64>,
                       cur_alloc: &mut Option<u64>,
                       cur_max: &mut Option<Option<u64>>| {
        if cur_used.is_some() || cur_alloc.is_some() || cur_max.is_some() {
            report.association_count += 1;
            report.used_bytes = report.used_bytes.saturating_add(cur_used.unwrap_or(0));
            report.allocated_bytes = report
                .allocated_bytes
                .saturating_add(cur_alloc.unwrap_or(0));
            if let Some(m) = *cur_max {
                *saw_any_max = true;
                match m {
                    Some(limit) => *max_sum = max_sum.saturating_add(limit),
                    None => *any_unbounded = true,
                }
            }
            *cur_used = None;
            *cur_alloc = None;
            *cur_max = None;
        }
    };

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        let lower = line.to_ascii_lowercase();
        if lower.starts_with("error:")
            || lower.starts_with("fehler:")
            || lower.starts_with("erreur")
            || line.starts_with("错误:")
            || line.starts_with("错误：")
            || line.starts_with("錯誤:")
            || line.starts_with("錯誤：")
        {
            return None;
        }

        if lower.contains("vssadmin")
            || lower.contains("shadow copy storage")
            || lower.contains("no items found")
            || line.contains("卷影副本")
            || line.contains("卷影复制")
            || line.contains("陰影複製")
            || line.contains("找不到满足查询条件")
            || line.contains("找不到符合查詢")
        {
            saw_vss_signature = true;
        }

        if lower.contains(r"\\?\volume{") {
            saw_vss_signature = true;
            saw_volume_block = true;
            if in_block && (cur_used.is_some() || cur_alloc.is_some() || cur_max.is_some()) {
                flush_block(
                    &mut report,
                    &mut any_unbounded,
                    &mut max_sum,
                    &mut saw_any_max,
                    &mut cur_used,
                    &mut cur_alloc,
                    &mut cur_max,
                );
                volume_lines_in_block = 0;
                positional_metric_idx = 0;
            }
            in_block = true;
            volume_lines_in_block = volume_lines_in_block.saturating_add(1);
            continue;
        }

        let Some((key, value)) = split_key_value_line(line) else {
            continue;
        };

        let kind = classify_vss_metric_key(key).or_else(|| {
            if in_block
                && volume_lines_in_block >= 2
                && (parse_vss_size_bytes(value).is_some() || is_unbounded_token(value))
            {
                let fallback = match positional_metric_idx {
                    0 => Some(VssMetricKind::Used),
                    1 => Some(VssMetricKind::Allocated),
                    2 => Some(VssMetricKind::Maximum),
                    _ => None,
                };
                positional_metric_idx = positional_metric_idx.saturating_add(1);
                fallback
            } else {
                None
            }
        });

        let Some(metric_kind) = kind else {
            continue;
        };
        saw_vss_signature = true;

        match metric_kind {
            VssMetricKind::Used => {
                if cur_used.is_some() {
                    flush_block(
                        &mut report,
                        &mut any_unbounded,
                        &mut max_sum,
                        &mut saw_any_max,
                        &mut cur_used,
                        &mut cur_alloc,
                        &mut cur_max,
                    );
                }
                in_block = true;
                if let Some(bytes) = parse_vss_size_bytes(value) {
                    cur_used = Some(bytes);
                    positional_metric_idx = positional_metric_idx.max(1);
                }
            }
            VssMetricKind::Allocated => {
                in_block = true;
                if let Some(bytes) = parse_vss_size_bytes(value) {
                    cur_alloc = Some(bytes);
                    positional_metric_idx = positional_metric_idx.max(2);
                }
            }
            VssMetricKind::Maximum => {
                in_block = true;
                if is_unbounded_token(value) {
                    cur_max = Some(None);
                    positional_metric_idx = positional_metric_idx.max(3);
                } else if let Some(bytes) = parse_vss_size_bytes(value) {
                    cur_max = Some(Some(bytes));
                    positional_metric_idx = positional_metric_idx.max(3);
                }
            }
        }
    }

    flush_block(
        &mut report,
        &mut any_unbounded,
        &mut max_sum,
        &mut saw_any_max,
        &mut cur_used,
        &mut cur_alloc,
        &mut cur_max,
    );

    if report.association_count > 0 {
        report.max_bytes = if saw_any_max && !any_unbounded {
            Some(max_sum)
        } else {
            None
        };
        return Some(report);
    }

    // If `vssadmin` printed real volume association blocks (`\\?\Volume{...}`) yet we parsed
    // zero byte metrics (e.g. unsupported localized size units), fail closed (`None`) instead
    // of falsely reporting `vss_available = true, vss_bytes = 0`.
    if saw_vss_signature && !saw_volume_block {
        Some(VssStorageReport::default())
    } else {
        None
    }
}

/// Parses a single `vssadmin` size expression such as `"12.345 GB (2%)"`, `"0 bytes (0%)"`,
/// `"512.000 MB"`, or European comma-decimal `"12,345 GB"` into IEC binary bytes.
///
/// Returns `None` for `"UNBOUNDED"` or unparseable strings.
pub fn parse_vss_size_bytes(text: &str) -> Option<u64> {
    // Strip trailing percentage suffix like "(2%)" or "（2%）".
    let trimmed = text.split(['(', '（']).next().unwrap_or(text).trim();
    if trimmed.is_empty() || is_unbounded_token(trimmed) {
        return None;
    }

    // Split leading numeric token (digits + '.' + ',') from the unit suffix.
    let mut num_end = 0usize;
    for (idx, ch) in trimmed.char_indices() {
        if ch.is_ascii_digit() || ch == '.' || ch == ',' {
            num_end = idx + ch.len_utf8();
        } else {
            break;
        }
    }
    if num_end == 0 {
        return None;
    }

    let raw_num = &trimmed[..num_end];
    let unit_token = trimmed[num_end..].split_whitespace().next().unwrap_or("");
    if unit_token.is_empty() {
        return None;
    }

    let multiplier: f64 = match unit_token.to_ascii_lowercase().as_str() {
        "b" | "byte" | "bytes" => 1.0,
        "kb" | "kib" => 1024.0,
        "mb" | "mib" => 1024.0 * 1024.0,
        "gb" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "tb" | "tib" => 1024.0_f64.powi(4),
        "pb" | "pib" => 1024.0_f64.powi(5),
        _ => match unit_token {
            "字节" | "位元組" => 1.0,
            _ => return None,
        },
    };

    let is_byte_unit = multiplier == 1.0;
    let normalized_num = normalize_vss_number(raw_num, is_byte_unit)?;
    let value: f64 = normalized_num.parse().ok()?;
    if !value.is_finite() || value < 0.0 {
        return None;
    }

    let bytes = (value * multiplier).round();
    if !bytes.is_finite() || bytes < 0.0 || bytes > u64::MAX as f64 {
        return None;
    }
    Some(bytes as u64)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VssMetricKind {
    Used,
    Allocated,
    Maximum,
}

fn classify_vss_metric_key(key: &str) -> Option<VssMetricKind> {
    let lower = key.to_ascii_lowercase();
    if lower.contains("used shadow copy storage")
        || key.contains("已用卷影副本存储空间")
        || key.contains("已使用的陰影複製儲存空間")
    {
        return Some(VssMetricKind::Used);
    }
    if lower.contains("allocated shadow copy storage")
        || key.contains("已分配卷影副本存储空间")
        || key.contains("已配置的陰影複製儲存空間")
    {
        return Some(VssMetricKind::Allocated);
    }
    if lower.contains("maximum shadow copy storage")
        || key.contains("最大卷影副本存储空间")
        || key.contains("最大陰影複製儲存空間")
    {
        return Some(VssMetricKind::Maximum);
    }
    None
}

fn is_unbounded_token(value: &str) -> bool {
    let clean = value.split(['(', '（']).next().unwrap_or(value).trim();
    let lower = clean.to_ascii_lowercase();
    lower == "unbounded"
        || lower == "unbegrenzt"
        || lower == "illimite"
        || lower == "illimité"
        || clean == "无限制"
        || clean == "無限制"
        || clean == "无上限"
}

fn split_key_value_line(line: &str) -> Option<(&str, &str)> {
    // Support both ASCII ':' and full-width '：'.
    if let Some((k, v)) = line.split_once(':') {
        return Some((k.trim(), v.trim()));
    }
    if let Some((k, v)) = line.split_once('：') {
        return Some((k.trim(), v.trim()));
    }
    None
}

fn normalize_vss_number(raw: &str, is_byte_unit: bool) -> Option<String> {
    let dot_count = raw.matches('.').count();
    let comma_count = raw.matches(',').count();

    if dot_count > 0 && comma_count > 0 {
        // The last separator is the decimal separator; earlier ones are thousands separators.
        let last_dot = raw.rfind('.').unwrap_or(0);
        let last_comma = raw.rfind(',').unwrap_or(0);
        let decimal_sep = if last_dot > last_comma { '.' } else { ',' };
        let mut out = String::with_capacity(raw.len());
        for ch in raw.chars() {
            if ch.is_ascii_digit() {
                out.push(ch);
            } else if ch == decimal_sep {
                out.push('.');
            }
        }
        return Some(out);
    }

    if comma_count > 1 {
        return Some(raw.replace(',', ""));
    }
    if dot_count > 1 {
        return Some(raw.replace('.', ""));
    }

    if comma_count == 1 {
        let (_, frac) = raw.split_once(',')?;
        if is_byte_unit && frac.len() == 3 {
            return Some(raw.replace(',', ""));
        }
        return Some(raw.replace(',', "."));
    }

    Some(raw.to_string())
}

fn decode_vssadmin_output(raw: &[u8]) -> String {
    // Handle optional UTF-16LE BOM (`FF FE`) gracefully.
    if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE && raw.len().is_multiple_of(2) {
        let (pairs, _) = raw[2..].as_chunks::<2>();
        let units: Vec<u16> = pairs.iter().map(|&pair| u16::from_le_bytes(pair)).collect();
        return String::from_utf16_lossy(&units);
    }
    // Fast path: valid UTF-8 (also covers pure ASCII English output).
    if let Ok(utf8) = std::str::from_utf8(raw) {
        return utf8.to_string();
    }
    // Windows console tools such as `vssadmin.exe` emit active OEM codepage bytes (e.g. CP936/GBK
    // on Simplified Chinese Windows, CP950/Big5, CP932/Shift-JIS) when stdout is redirected.
    #[cfg(windows)]
    {
        const CP_OEMCP: u32 = 1;
        if let Some(decoded) = decode_multibyte_codepage_windows(CP_OEMCP, raw) {
            return decoded;
        }
    }
    String::from_utf8_lossy(raw).into_owned()
}

#[cfg(windows)]
fn decode_multibyte_codepage_windows(codepage: u32, raw: &[u8]) -> Option<String> {
    #[link(name = "kernel32")]
    extern "system" {
        fn MultiByteToWideChar(
            code_page: u32,
            dw_flags: u32,
            lp_multi_byte_str: *const u8,
            cb_multi_byte: i32,
            lp_wide_char_str: *mut u16,
            cch_wide_char: i32,
        ) -> i32;
    }

    if raw.is_empty() {
        return Some(String::new());
    }
    let byte_len = i32::try_from(raw.len()).ok()?;
    // SAFETY: Passing null output buffer and 0 length queries the exact required UTF-16 length.
    let needed = unsafe {
        MultiByteToWideChar(codepage, 0, raw.as_ptr(), byte_len, std::ptr::null_mut(), 0)
    };
    if needed <= 0 {
        return None;
    }
    let mut wide = vec![0u16; needed as usize];
    // SAFETY: `wide` has capacity `needed` UTF-16 code units matching the queried requirement.
    let written = unsafe {
        MultiByteToWideChar(
            codepage,
            0,
            raw.as_ptr(),
            byte_len,
            wide.as_mut_ptr(),
            needed,
        )
    };
    if written <= 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&wide[..written as usize]))
}

fn ends_with_ignore_ascii_case(haystack: &str, suffix: &str) -> bool {
    let h = haystack.as_bytes();
    let s = suffix.as_bytes();
    h.len() >= s.len() && h[h.len() - s.len()..].eq_ignore_ascii_case(s)
}

/// Ensures a leading Windows drive letter (`c:\...`) uses canonical uppercase (`C:\...`).
fn canonicalize_display_path(path: &str) -> String {
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_lowercase() && bytes[1] == b':' {
        let mut out = String::with_capacity(path.len());
        out.push(bytes[0].to_ascii_uppercase() as char);
        out.push_str(&path[1..]);
        out
    } else {
        path.to_string()
    }
}

/// Produces a friendly human-readable label for a `.vhdx` file based on well-known WSL2 and
/// Docker Desktop storage paths.
fn format_vhdx_display_name(full_path: &str, file_name: &str) -> String {
    let lower = full_path.to_ascii_lowercase();
    let lower_name = file_name.to_ascii_lowercase();

    if lower.contains(r"\docker\") {
        return format!("Docker Desktop ({file_name})");
    }

    // Standard Store-installed WSL2 distro path:
    // `...\AppData\Local\Packages\<Publisher>.<Distro>_<Hash>\LocalState\ext4.vhdx`
    if let Some(pkg_start) = lower.find(r"\packages\") {
        let after_pkg = &full_path[pkg_start + r"\packages\".len()..];
        if let Some(pkg_dir) = after_pkg.split('\\').next() {
            if !pkg_dir.is_empty() && lower_name == "ext4.vhdx" {
                let without_hash = pkg_dir.split('_').next().unwrap_or(pkg_dir);
                let distro = without_hash
                    .split_once('.')
                    .map(|(_, rest)| rest)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(without_hash);
                return format!("WSL2 {distro} ({file_name})");
            }
        }
    }

    // Custom / imported WSL2 distro path, e.g. `D:\WSL\Arch\ext4.vhdx` or `...\wsl\...\ext4.vhdx`.
    if lower_name == "ext4.vhdx" || lower.contains(r"\wsl\") || lower.contains(r"\wsl2\") {
        let segments: Vec<&str> = full_path.split('\\').collect();
        if segments.len() >= 2 {
            let parent = segments[segments.len() - 2];
            if !parent.is_empty()
                && !parent.ends_with(':')
                && !parent.eq_ignore_ascii_case("localstate")
                && !parent.eq_ignore_ascii_case("wsl")
                && !parent.eq_ignore_ascii_case("wsl2")
            {
                return format!("WSL2 {parent} ({file_name})");
            }
        }
        return format!("WSL2 ({file_name})");
    }

    file_name.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attributes::{
        FileNameAttr, FileNameNamespace, FileReference, FILE_ATTR_DIRECTORY,
        FILE_ATTR_RECALL_ON_DATA_ACCESS,
    };
    use crate::record::{MftRecord, FRN_ROOT_DIR};
    use crate::tree::build_tree_from_mft;

    fn make_fn(parent_frn: u64, name: &str) -> FileNameAttr {
        FileNameAttr {
            parent_ref: FileReference::from_parts(parent_frn, 1),
            created_time: 0,
            modified_time: 0,
            mft_modified_time: 0,
            accessed_time: 0,
            allocated_size: 0,
            real_size: 0,
            flags: 0,
            reparse_value: 0,
            namespace: FileNameNamespace::Win32,
            name: name.to_string(),
        }
    }

    fn dir_rec(frn: u64, parent_frn: u64, name: &str, is_meta: bool) -> MftRecord {
        MftRecord {
            frn,
            sequence_number: 1,
            is_directory: true,
            is_meta,
            file_attributes: FILE_ATTR_DIRECTORY,
            created_time: 0,
            modified_time: 0,
            hard_link_count: 1,
            reparse_tag: None,
            names: vec![make_fn(parent_frn, name)],
            streams: vec![],
            allocated_size: 0,
            logical_size: 0,
            is_compressed_or_sparse: false,
            merged_extension_count: 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn file_rec(
        frn: u64,
        parent_frn: u64,
        name: &str,
        allocated_size: u64,
        logical_size: u64,
        is_meta: bool,
        is_compressed_or_sparse: bool,
        file_attributes: u32,
    ) -> MftRecord {
        MftRecord {
            frn,
            sequence_number: 1,
            is_directory: false,
            is_meta,
            file_attributes,
            created_time: 0,
            modified_time: 0,
            hard_link_count: 1,
            reparse_tag: None,
            names: vec![make_fn(parent_frn, name)],
            streams: vec![],
            allocated_size,
            logical_size,
            is_compressed_or_sparse,
            merged_extension_count: 0,
        }
    }

    #[test]
    fn parses_english_vssadmin_shadowstorage_single_and_multi_association() {
        let single = br"
vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool
(C) Copyright 2001-2013 Microsoft Corp.

Shadow Copy Storage association
   For volume: (C:)\\?\Volume{11111111-2222-3333-4444-555555555555}\
   Shadow Copy Storage volume: (C:)\\?\Volume{11111111-2222-3333-4444-555555555555}\
   Used Shadow Copy Storage space: 10.500 GB (2%)
   Allocated Shadow Copy Storage space: 12.000 GB (2%)
   Maximum Shadow Copy Storage space: 50.000 GB (10%)
";
        let rep = parse_vssadmin_shadowstorage(single).expect("english vss output should parse");
        assert_eq!(rep.association_count, 1);
        assert_eq!(rep.used_bytes, (10.5 * 1024.0 * 1024.0 * 1024.0) as u64);
        assert_eq!(rep.allocated_bytes, 12 * 1024 * 1024 * 1024);
        assert_eq!(rep.max_bytes, Some(50 * 1024 * 1024 * 1024));
        assert_eq!(rep.effective_bytes(), 12 * 1024 * 1024 * 1024);

        let multi = br"
vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool
(C) Copyright 2001-2013 Microsoft Corp.

Shadow Copy Storage association
   For volume: (C:)\\?\Volume{11111111-2222-3333-4444-555555555555}\
   Shadow Copy Storage volume: (C:)\\?\Volume{11111111-2222-3333-4444-555555555555}\
   Used Shadow Copy Storage space: 1.000 GB (1%)
   Allocated Shadow Copy Storage space: 1.500 GB (1%)
   Maximum Shadow Copy Storage space: 20.000 GB (5%)

Shadow Copy Storage association
   For volume: (D:)\\?\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\
   Shadow Copy Storage volume: (C:)\\?\Volume{11111111-2222-3333-4444-555555555555}\
   Used Shadow Copy Storage space: 512.000 MB (0%)
   Allocated Shadow Copy Storage space: 512.000 MB (0%)
   Maximum Shadow Copy Storage space: UNBOUNDED (100%)
";
        let rep2 = parse_vssadmin_shadowstorage(multi).expect("multi-association should parse");
        assert_eq!(rep2.association_count, 2);
        assert_eq!(rep2.used_bytes, 1024 * 1024 * 1024 + 512 * 1024 * 1024);
        assert_eq!(rep2.allocated_bytes, 2 * 1024 * 1024 * 1024);
        assert_eq!(rep2.max_bytes, None);
    }

    #[test]
    fn parses_chinese_and_non_utf8_localized_vssadmin_outputs() {
        let zh_cn = "
vssadmin 1.1 - 卷影复制服务管理命令行工具
版权所有(C) 2001-2013 Microsoft Corp.

卷影副本存储关联
   对于卷: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   卷影副本存储卷: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   已用卷影副本存储空间: 4.000 GB (1%)
   已分配卷影副本存储空间: 4.500 GB (1%)
   最大卷影副本存储空间: 无限制 (100%)
";
        let rep = parse_vssadmin_shadowstorage(zh_cn.as_bytes()).expect("zh-CN should parse");
        assert_eq!(rep.association_count, 1);
        assert_eq!(rep.used_bytes, 4 * 1024 * 1024 * 1024);
        assert_eq!(
            rep.allocated_bytes,
            4 * 1024 * 1024 * 1024 + 512 * 1024 * 1024
        );
        assert_eq!(rep.max_bytes, None);

        // Simulated non-UTF-8 OEM/GBK bytes where non-ASCII labels decode as replacement chars,
        // exercising positional fallback + European comma decimal parsing.
        let mut oem_bytes = Vec::new();
        oem_bytes.extend_from_slice(b"vssadmin 1.1 - ");
        oem_bytes.extend_from_slice(&[0xBE, 0xED, 0xD3, 0xB0]); // invalid UTF-8 (GBK)
        oem_bytes.extend_from_slice(b"\r\n\r\n");
        oem_bytes.extend_from_slice(&[0xB6, 0xD4, 0xD3, 0xDA]);
        oem_bytes
            .extend_from_slice(b": (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\\r\n");
        oem_bytes.extend_from_slice(&[0xBE, 0xED, 0xD3, 0xB0]);
        oem_bytes
            .extend_from_slice(b": (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\\r\n");
        oem_bytes.extend_from_slice(&[0xD2, 0xD1, 0xD3, 0xC3]);
        oem_bytes.extend_from_slice(b": 2,500 GB (1%)\r\n");
        oem_bytes.extend_from_slice(&[0xD2, 0xD1, 0xB7, 0xD6]);
        oem_bytes.extend_from_slice(b": 3,000 GB (1%)\r\n");
        oem_bytes.extend_from_slice(&[0xD7, 0xEE, 0xB4, 0xF3]);
        oem_bytes.extend_from_slice(b": 10,000 GB (5%)\r\n");

        let rep_oem =
            parse_vssadmin_shadowstorage(&oem_bytes).expect("OEM non-UTF8 output should parse");
        assert_eq!(rep_oem.association_count, 1);
        assert_eq!(
            rep_oem.used_bytes,
            2 * 1024 * 1024 * 1024 + 512 * 1024 * 1024
        );
        assert_eq!(rep_oem.allocated_bytes, 3 * 1024 * 1024 * 1024);
        assert_eq!(rep_oem.max_bytes, Some(10 * 1024 * 1024 * 1024));
    }

    #[test]
    fn handles_empty_and_error_vssadmin_outputs_honestly() {
        let empty = b"vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool\r\nNo items found that satisfy the query.\r\n";
        let rep = parse_vssadmin_shadowstorage(empty).expect("empty query should succeed with 0");
        assert_eq!(rep.association_count, 0);
        assert_eq!(rep.effective_bytes(), 0);

        let denied = b"vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool\r\nError: You don't have the correct permissions to run this command.\r\n";
        assert!(parse_vssadmin_shadowstorage(denied).is_none());

        assert!(parse_vssadmin_shadowstorage(b"completely unrelated text").is_none());
    }

    #[test]
    fn parses_vss_size_units_and_edge_cases() {
        assert_eq!(parse_vss_size_bytes("0 bytes (0%)"), Some(0));
        assert_eq!(parse_vss_size_bytes("1,024 bytes"), Some(1024));
        assert_eq!(parse_vss_size_bytes("2.500 KB"), Some(2560));
        assert_eq!(parse_vss_size_bytes("64 MB (1%)"), Some(64 * 1024 * 1024));
        assert_eq!(parse_vss_size_bytes("1.000 TB"), Some(1024_u64.pow(4)));
        assert_eq!(parse_vss_size_bytes("UNBOUNDED (100%)"), None);
        assert_eq!(parse_vss_size_bytes("无限制"), None);
    }

    #[test]
    fn reconciles_system_highlights_and_conservation_without_double_counting() {
        let gib = 1024_u64 * 1024 * 1024;
        let records = vec![
            // NTFS meta
            file_rec(0, FRN_ROOT_DIR, "$MFT", gib, gib, true, false, 0),
            // Root system heavyweights
            file_rec(
                30,
                FRN_ROOT_DIR,
                "hiberfil.sys",
                12 * gib,
                12 * gib,
                false,
                false,
                0,
            ),
            file_rec(
                31,
                FRN_ROOT_DIR,
                "pagefile.sys",
                16 * gib,
                16 * gib,
                false,
                false,
                0,
            ),
            file_rec(
                32,
                FRN_ROOT_DIR,
                "swapfile.sys",
                256 * 1024 * 1024,
                256 * 1024 * 1024,
                false,
                false,
                0,
            ),
            // DriverStore\FileRepository
            dir_rec(40, FRN_ROOT_DIR, "Windows", false),
            dir_rec(41, 40, "System32", false),
            dir_rec(42, 41, "DriverStore", false),
            dir_rec(43, 42, "FileRepository", false),
            file_rec(
                44,
                43,
                "nv_dispig.inf_amd64_pkg.bin",
                6 * gib,
                6 * gib,
                false,
                false,
                0,
            ),
            // Windows.edb
            dir_rec(50, FRN_ROOT_DIR, "ProgramData", false),
            dir_rec(51, 50, "Microsoft", false),
            dir_rec(52, 51, "Search", false),
            dir_rec(53, 52, "Data", false),
            dir_rec(54, 53, "Applications", false),
            dir_rec(55, 54, "Windows", false),
            file_rec(56, 55, "Windows.edb", 3 * gib, 3 * gib, false, false, 0),
            // WSL2 sparse ext4.vhdx (64 GiB logical, 40 GiB allocated -> 24 GiB hole)
            dir_rec(60, FRN_ROOT_DIR, "Users", false),
            dir_rec(61, 60, "dev", false),
            dir_rec(62, 61, "AppData", false),
            dir_rec(63, 62, "Local", false),
            dir_rec(64, 63, "Packages", false),
            dir_rec(
                65,
                64,
                "CanonicalGroupLimited.Ubuntu22.04LTS_79rhkp1fndgsc",
                false,
            ),
            dir_rec(66, 65, "LocalState", false),
            file_rec(67, 66, "ext4.vhdx", 40 * gib, 64 * gib, false, true, 0),
            // Docker Desktop docker_data.vhdx (dense 20 GiB)
            dir_rec(68, 63, "Docker", false),
            dir_rec(69, 68, "wsl", false),
            dir_rec(70, 69, "disk", false),
            file_rec(
                71,
                70,
                "docker_data.vhdx",
                20 * gib,
                20 * gib,
                false,
                false,
                0,
            ),
            // Cloud-only placeholder .vhdx must NEVER be surfaced as physical highlight
            file_rec(
                72,
                61,
                "cloud_backup.vhdx",
                50 * gib,
                50 * gib,
                false,
                false,
                FILE_ATTR_RECALL_ON_DATA_ACCESS,
            ),
            // Regular user data
            file_rec(73, 61, "project.tar", 10 * gib, 10 * gib, false, false, 0),
        ];

        let tree = build_tree_from_mft("c:\\", &records).unwrap();
        let file_allocated = tree.stats().file_allocated;
        assert_eq!(
            file_allocated,
            gib + 12 * gib
                + 16 * gib
                + 256 * 1024 * 1024
                + 6 * gib
                + 3 * gib
                + 40 * gib
                + 20 * gib
                + 10 * gib
        );

        let ghost_expected = 18 * gib;
        let total_used = file_allocated + ghost_expected;
        let total_capacity = 512 * gib;
        let space = VolumeSpaceInfo {
            total_capacity,
            free_bytes: total_capacity - total_used,
            available_to_caller: total_capacity - total_used,
        };

        let summary = reconcile_volume_summary(
            &tree,
            ReconcileInput {
                volume: "c:\\".to_string(),
                label: Some("Windows".to_string()),
                filesystem: Some("NTFS".to_string()),
                scan_mode: ScanMode::MftRaw,
                space,
                vss_bytes: Some(12 * gib),
                scanned_at: 1_765_100_000_000,
                scan_duration_ms: 1_234,
            },
            &ReconcileOptions::default(),
        );

        assert!(summary.is_accounting_consistent());
        assert_eq!(summary.volume, "C:");
        assert_eq!(summary.total_used, total_used);
        assert_eq!(summary.file_allocated, file_allocated);
        assert_eq!(summary.ghost_bytes, ghost_expected);
        assert_eq!(summary.meta_file_bytes, gib);
        assert!(summary.ghost_breakdown.vss_available);
        assert_eq!(summary.ghost_breakdown.vss_bytes, 12 * gib);
        assert_eq!(summary.ghost_breakdown.unaccounted_meta_bytes, 6 * gib);

        // Highlights are a strict disjoint subset of file_allocated (excluding 10 GiB project.tar)
        assert_eq!(
            summary.total_system_highlights_bytes(),
            file_allocated - 10 * gib
        );
        assert!(summary.total_system_highlights_bytes() <= summary.file_allocated);
        assert!(summary
            .system_highlights
            .iter()
            .all(|h| h.included_in_file_allocated));

        // Verify WSL2 sparse .vhdx hole annotation and friendly name
        let wsl = summary
            .system_highlights
            .iter()
            .find(|h| h.kind == SystemHighlightKind::VirtualDiskVhdx && h.name.contains("WSL2"))
            .expect("WSL2 .vhdx should be highlighted");
        assert_eq!(wsl.name, "WSL2 Ubuntu22.04LTS (ext4.vhdx)");
        assert_eq!(wsl.allocated_bytes, 40 * gib);
        assert_eq!(wsl.logical_bytes, 64 * gib);
        assert_eq!(wsl.compactable_hole_bytes, Some(24 * gib));

        // Verify Docker Desktop .vhdx (dense -> compactable_hole_bytes is None, never fabricated)
        let docker = summary
            .system_highlights
            .iter()
            .find(|h| h.kind == SystemHighlightKind::VirtualDiskVhdx && h.name.contains("Docker"))
            .expect("Docker .vhdx should be highlighted");
        assert_eq!(docker.name, "Docker Desktop (docker_data.vhdx)");
        assert_eq!(docker.compactable_hole_bytes, None);

        // Cloud-only placeholder .vhdx must not appear
        assert!(!summary
            .system_highlights
            .iter()
            .any(|h| h.path.contains("cloud_backup.vhdx")));
    }

    #[test]
    fn saturates_ghost_and_unaccounted_on_concurrent_writes_or_large_vss() {
        let records = vec![file_rec(
            30,
            FRN_ROOT_DIR,
            "big.bin",
            10_000,
            10_000,
            false,
            false,
            0,
        )];
        let tree = build_tree_from_mft("D:", &records).unwrap();

        // Concurrent delete makes OS total_used slightly smaller than scanned file_allocated
        let summary = reconcile_volume_summary(
            &tree,
            ReconcileInput {
                volume: "D:".to_string(),
                label: None,
                filesystem: Some("NTFS".to_string()),
                scan_mode: ScanMode::MftRaw,
                space: VolumeSpaceInfo {
                    total_capacity: 50_000,
                    free_bytes: 41_000, // total_used = 9_000 < file_allocated (10_000)
                    available_to_caller: 41_000,
                },
                vss_bytes: Some(2_000),
                scanned_at: 100,
                scan_duration_ms: 5,
            },
            &ReconcileOptions::default(),
        );

        assert!(summary.is_accounting_consistent());
        assert_eq!(summary.total_used, 9_000);
        assert_eq!(summary.file_allocated, 10_000);
        assert_eq!(summary.ghost_bytes, 0);
        assert!(summary.ghost_breakdown.vss_available);
        assert_eq!(summary.ghost_breakdown.vss_bytes, 2_000);
        assert_eq!(summary.ghost_breakdown.unaccounted_meta_bytes, 0);
    }

    #[test]
    fn ends_with_ignore_ascii_case_handles_multibyte_utf8_boundaries() {
        // Suffix `.vhdx` is 5 bytes; slicing `haystack.len() - 5` would fall inside
        // the 3-byte UTF-8 char `'比'` if done on `&str` instead of `&[u8]`.
        assert!(!ends_with_ignore_ascii_case("对比.txt", ".vhdx"));
        assert!(!ends_with_ignore_ascii_case("数据对比.png", ".vhdx"));
        assert!(ends_with_ignore_ascii_case("对比.VHDX", ".vhdx"));
        assert!(ends_with_ignore_ascii_case("中文目录_备份.vhdx", ".vhdx"));
        assert!(!ends_with_ignore_ascii_case("比", ".vhdx"));

        // Verify full highlight extraction does not panic on non-ASCII filenames.
        let records = vec![
            file_rec(
                30,
                FRN_ROOT_DIR,
                "数据对比.txt",
                4096,
                4096,
                false,
                false,
                0,
            ),
            file_rec(
                31,
                FRN_ROOT_DIR,
                "备份对比.VHDX",
                256 * 1024 * 1024,
                256 * 1024 * 1024,
                false,
                false,
                0,
            ),
        ];
        let tree = build_tree_from_mft("C:", &records).unwrap();
        let highlights = extract_system_highlights(&tree, &ReconcileOptions::default());
        assert_eq!(highlights.len(), 1);
        assert_eq!(highlights[0].kind, SystemHighlightKind::VirtualDiskVhdx);
    }

    #[cfg(windows)]
    #[test]
    fn decode_multibyte_codepage_windows_decodes_cp936_chinese_vssadmin_output() {
        // GBK/CP936 bytes for: "已用卷影副本存储空间: 4096 字节\n最大卷影副本存储空间: 无限制"
        let gbk_bytes: &[u8] = &[
            0xD2, 0xD1, 0xD3, 0xC3, 0xBE, 0xED, 0xD3, 0xB0, 0xB8, 0xB1, 0xB1, 0xBE, 0xB4, 0xE6,
            0xB4, 0xA2, 0xBF, 0xD5, 0xBC, 0xE4, b':', b' ', b'4', b'0', b'9', b'6', b' ', 0xD7,
            0xD6, 0xBD, 0xDA, b'\n', 0xD7, 0xEE, 0xB4, 0xF3, 0xBE, 0xED, 0xD3, 0xB0, 0xB8, 0xB1,
            0xB1, 0xBE, 0xB4, 0xE6, 0xB4, 0xA2, 0xBF, 0xD5, 0xBC, 0xE4, b':', b' ', 0xCE, 0xDE,
            0xCF, 0xDE, 0xD6, 0xC6,
        ];
        let decoded = decode_multibyte_codepage_windows(936, gbk_bytes)
            .expect("CP936 decoding via MultiByteToWideChar should succeed");
        assert!(decoded.contains("已用卷影副本存储空间: 4096 字节"));
        assert!(decoded.contains("无限制"));
    }
}
