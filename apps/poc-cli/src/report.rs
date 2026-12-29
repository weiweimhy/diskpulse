use std::io::{self, Write};
use std::path::PathBuf;

use core_mft::{MftParseStats, TreeStats};
use core_protocol::{
    DataDirMode, DiffKind, DiffSummary, ScanMode, SnapshotMeta, SystemHighlightKind, VolumeSummary,
};
use core_snapshot::SaveSnapshotReport;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopEntry {
    pub path: String,
    pub name: String,
    pub is_dir: bool,
    pub is_meta: bool,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedSnapshotSection {
    pub db_path: PathBuf,
    pub db_size_bytes: Option<u64>,
    pub report: SaveSnapshotReport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffReport {
    pub db_path: PathBuf,
    pub duration_ms: u64,
    pub total_changed_nodes: usize,
    pub summary: DiffSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReport {
    pub target_description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_dir_mode: Option<DataDirMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_dir_root: Option<PathBuf>,
    pub summary: VolumeSummary,
    pub accounting_consistent: bool,
    pub tree_stats: TreeStats,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mft_stats: Option<MftParseStats>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    pub top_entries: Vec<TopEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_snapshot: Option<SavedSnapshotSection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_diff: Option<DiffReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_diff_note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotListEntry {
    pub meta: SnapshotMeta,
    pub node_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotsReport {
    pub db_path: PathBuf,
    pub db_size_bytes: Option<u64>,
    pub snapshots: Vec<SnapshotListEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfTestCheck {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfTestReport {
    pub passed: bool,
    pub sandbox_dir: PathBuf,
    pub kept_sandbox: bool,
    pub total_duration_ms: u64,
    pub checks: Vec<SelfTestCheck>,
    pub baseline_scan: ScanReport,
    pub target_scan: ScanReport,
    pub stored_diff: DiffReport,
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;

    let v = bytes as f64;
    if v >= TIB {
        format!("{:.2} TiB", v / TIB)
    } else if v >= GIB {
        format!("{:.2} GiB", v / GIB)
    } else if v >= MIB {
        format!("{:.2} MiB", v / MIB)
    } else if v >= KIB {
        format!("{:.2} KiB", v / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_signed_bytes(delta: i64) -> String {
    if delta == 0 {
        return "0 B".to_string();
    }
    let sign = if delta > 0 { "+" } else { "-" };
    format!("{sign}{}", format_bytes(delta.unsigned_abs()))
}

pub fn format_scan_mode(mode: ScanMode) -> &'static str {
    match mode {
        ScanMode::MftRaw => "MftRaw (NTFS $MFT 原始解析)",
        ScanMode::WalkFallback => "WalkFallback (并行降级遍历)",
    }
}

pub fn format_highlight_kind(kind: SystemHighlightKind) -> &'static str {
    match kind {
        SystemHighlightKind::Hiberfil => "hiberfil",
        SystemHighlightKind::Pagefile => "pagefile",
        SystemHighlightKind::Swapfile => "swapfile",
        SystemHighlightKind::DriverStore => "driver_store",
        SystemHighlightKind::WindowsSearchIndex => "search_index",
        SystemHighlightKind::VirtualDiskVhdx => "vhdx",
        SystemHighlightKind::NtfsMeta => "ntfs_meta",
        SystemHighlightKind::Other => "other",
    }
}

pub fn format_diff_kind(kind: DiffKind) -> &'static str {
    match kind {
        DiffKind::Added => "ADDED",
        DiffKind::Removed => "REMOVED",
        DiffKind::Grown => "GROWN",
        DiffKind::Shrunk => "SHRUNK",
        DiffKind::Unchanged => "SAME",
    }
}

pub fn write_scan_report_text<W: Write>(w: &mut W, report: &ScanReport) -> io::Result<()> {
    let s = &report.summary;
    writeln!(w, "=== DiskPulse P1 扫描总账报告 ===")?;
    writeln!(w, "目标       : {}", report.target_description)?;
    writeln!(
        w,
        "卷标识     : {} (标签: {}, 文件系统: {})",
        s.volume,
        s.label.as_deref().unwrap_or("-"),
        s.filesystem.as_deref().unwrap_or("-")
    )?;
    writeln!(w, "扫描模式   : {}", format_scan_mode(s.scan_mode))?;
    if let Some(reason) = &report.fallback_reason {
        writeln!(w, "降级原因   : {reason}")?;
    }
    writeln!(
        w,
        "扫描耗时   : {} ms ({:.2} s)",
        s.scan_duration_ms,
        s.scan_duration_ms as f64 / 1000.0
    )?;
    if let (Some(mode), Some(root)) = (report.data_dir_mode, &report.data_dir_root) {
        writeln!(w, "数据目录   : {:?} ({})", mode, root.display())?;
    }
    writeln!(w)?;

    writeln!(
        w,
        "[1] 总账守恒 (total_used = file_allocated + ghost_bytes)"
    )?;
    writeln!(
        w,
        "  卷总容量           : {:>12} ({} B)",
        format_bytes(s.total_capacity),
        s.total_capacity
    )?;
    writeln!(
        w,
        "  卷可用空间         : {:>12} ({} B)",
        format_bytes(s.free_bytes),
        s.free_bytes
    )?;
    writeln!(
        w,
        "  卷总已用(OS)       : {:>12} ({} B)",
        format_bytes(s.total_used),
        s.total_used
    )?;
    writeln!(
        w,
        "  文件实占(去重)     : {:>12} ({} B) [含 NTFS 元文件 {}]",
        format_bytes(s.file_allocated),
        s.file_allocated,
        format_bytes(s.meta_file_bytes)
    )?;
    writeln!(
        w,
        "  幽灵不可见差额     : {:>12} ({} B)",
        format_bytes(s.ghost_bytes),
        s.ghost_bytes
    )?;
    writeln!(
        w,
        "  总账守恒校验       : {}",
        if report.accounting_consistent {
            "PASS (无双计、守恒一致)"
        } else {
            "FAIL (总账不一致)"
        }
    )?;
    writeln!(w)?;

    writeln!(w, "[2] 幽灵空间拆解 (ghost_breakdown，仅解释 ghost_bytes)")?;
    writeln!(
        w,
        "  VSS 阴影副本       : {:>12} (查询状态: {})",
        format_bytes(s.ghost_breakdown.vss_bytes),
        if s.ghost_breakdown.vss_available {
            "可用"
        } else {
            "不可用/未提权/跳过"
        }
    )?;
    writeln!(
        w,
        "  卷保留区/未解释差额 : {:>12}",
        format_bytes(s.ghost_breakdown.unaccounted_meta_bytes)
    )?;
    writeln!(w)?;

    writeln!(
        w,
        "[3] 扫描结构统计 (唯一文件 {} / 目录 {} / 节点 {})",
        report.tree_stats.total_files, report.tree_stats.total_dirs, report.tree_stats.total_nodes
    )?;
    writeln!(
        w,
        "  硬链接去重项       : {} (避免重复计数 {})",
        report.tree_stats.hardlink_duplicate_entries,
        format_bytes(report.tree_stats.hardlink_deduped_bytes)
    )?;
    writeln!(
        w,
        "  云端占位符(0实占)  : {} (逻辑体积 {})",
        report.tree_stats.cloud_placeholder_files,
        format_bytes(report.tree_stats.cloud_placeholder_logical_bytes)
    )?;
    writeln!(
        w,
        "  重解析点/跳过目录  : {} / {} (孤儿挂根 {}, 断环 {}, 遍历错误 {})",
        report.tree_stats.reparse_point_nodes,
        report.tree_stats.skipped_reparse_dirs,
        report.tree_stats.orphan_nodes,
        report.tree_stats.cycles_broken,
        report.tree_stats.walk_errors
    )?;
    if let Some(mft) = &report.mft_stats {
        writeln!(
            w,
            "  $MFT 底层统计      : total_slots={} base_records={} ext_merged={} usa_errors={} invalid_magic={}",
            mft.total_record_slots,
            mft.merge.base_records,
            mft.merge.merged_extension_records,
            mft.usa_error_records,
            mft.invalid_magic_records
        )?;
    }
    writeln!(w)?;

    writeln!(
        w,
        "[4] 可见系统大户 (system_highlights，已计入 file_allocated，绝不重复加总)"
    )?;
    if s.system_highlights.is_empty() {
        writeln!(w, "  (无命中项)")?;
    } else {
        for item in &s.system_highlights {
            let hole = item
                .compactable_hole_bytes
                .map(|b| format!(", 可压缩空洞 ~{}", format_bytes(b)))
                .unwrap_or_default();
            writeln!(
                w,
                "  - [{:<12}] {:>12} (逻辑 {:>12}{}) | {} [included_in_file_allocated={}]",
                format_highlight_kind(item.kind),
                format_bytes(item.allocated_bytes),
                format_bytes(item.logical_bytes),
                hole,
                item.path,
                item.included_in_file_allocated
            )?;
        }
    }
    writeln!(w)?;

    writeln!(w, "[5] 顶层占用 Top {}", report.top_entries.len())?;
    if report.top_entries.is_empty() {
        writeln!(w, "  (无子节点)")?;
    } else {
        for (idx, entry) in report.top_entries.iter().enumerate() {
            let kind = if entry.is_dir {
                "DIR "
            } else if entry.is_meta {
                "META"
            } else {
                "FILE"
            };
            writeln!(
                w,
                "  {:>2}. [{}] {:>12} (逻辑 {:>12}, 文件 {:>7})  {}",
                idx + 1,
                kind,
                format_bytes(entry.allocated_bytes),
                format_bytes(entry.logical_bytes),
                entry.file_count,
                entry.path
            )?;
        }
    }

    if let Some(saved) = &report.saved_snapshot {
        writeln!(w)?;
        writeln!(w, "[6] 剪枝快照落盘结果")?;
        writeln!(w, "  快照 ID      : {}", saved.report.meta.id)?;
        writeln!(
            w,
            "  标签 / 钉选  : {} / {}",
            saved.report.meta.label, saved.report.meta.is_pinned
        )?;
        writeln!(w, "  写入耗时     : {} ms", saved.report.duration_ms)?;
        writeln!(
            w,
            "  落盘节点数   : {} (目录 {}, 大文件 {}, 已剪枝小文件 {})",
            saved.report.stored_node_count,
            saved.report.stored_dir_count,
            saved.report.stored_file_count,
            saved.report.pruned_file_count
        )?;
        writeln!(w, "  哈希碰撞告警 : {}", saved.report.collisions.len())?;
        writeln!(
            w,
            "  SQLite 路径  : {} (体积 {})",
            saved.db_path.display(),
            saved
                .db_size_bytes
                .map(format_bytes)
                .unwrap_or_else(|| "-".to_string())
        )?;
    }

    if let Some(diff) = &report.live_diff {
        writeln!(w)?;
        write_diff_report_text(w, diff, usize::MAX)?;
    } else if let Some(note) = &report.live_diff_note {
        writeln!(w)?;
        writeln!(w, "[Live Diff 提示] {note}")?;
    }

    Ok(())
}

pub fn write_snapshots_report_text<W: Write>(
    w: &mut W,
    report: &SnapshotsReport,
) -> io::Result<()> {
    writeln!(w, "=== DiskPulse 快照列表 ===")?;
    writeln!(
        w,
        "数据库: {} (体积 {})",
        report.db_path.display(),
        report
            .db_size_bytes
            .map(format_bytes)
            .unwrap_or_else(|| "-".to_string())
    )?;
    if report.snapshots.is_empty() {
        writeln!(w, "(当前无已保存快照)")?;
        return Ok(());
    }
    for entry in &report.snapshots {
        let m = &entry.meta;
        writeln!(
            w,
            "- {} | vol={} | pin={} | trigger={} | used={} | files={} | ghost={} | nodes={} | label={}",
            m.id,
            m.volume,
            if m.is_pinned { "Y" } else { "N" },
            m.trigger_type,
            format_bytes(m.total_used),
            format_bytes(m.file_allocated),
            format_bytes(m.ghost_bytes),
            entry.node_count,
            m.label
        )?;
    }
    Ok(())
}

pub fn write_diff_report_text<W: Write>(
    w: &mut W,
    report: &DiffReport,
    max_rows: usize,
) -> io::Result<()> {
    let s = &report.summary;
    writeln!(w, "=== DiskPulse 快照 Diff 报告 ===")?;
    writeln!(w, "卷标识       : {}", s.volume)?;
    writeln!(w, "基线快照     : {}", s.base_snapshot_id)?;
    writeln!(
        w,
        "目标快照     : {}",
        s.target_snapshot_id.as_deref().unwrap_or("<LIVE SCAN>")
    )?;
    writeln!(w, "Diff 耗时    : {} ms", report.duration_ms)?;
    writeln!(
        w,
        "噪声阈值     : {} ({} B)",
        format_bytes(s.noise_threshold_bytes),
        s.noise_threshold_bytes
    )?;
    writeln!(
        w,
        "总已用变化   : {} ({} -> {})",
        format_signed_bytes(s.delta_total_used),
        format_bytes(s.base_total_used),
        format_bytes(s.target_total_used)
    )?;
    writeln!(
        w,
        "文件实占变化 : {} ({} -> {})",
        format_signed_bytes(s.delta_file_allocated),
        format_bytes(s.base_file_allocated),
        format_bytes(s.target_file_allocated)
    )?;
    writeln!(
        w,
        "幽灵差额变化 : {} ({} -> {})",
        format_signed_bytes(s.delta_ghost_bytes),
        format_bytes(s.base_ghost_bytes),
        format_bytes(s.target_ghost_bytes)
    )?;
    writeln!(
        w,
        "命中节点数   : {} (展示前 {})",
        report.total_changed_nodes,
        s.nodes.len().min(max_rows)
    )?;

    if s.nodes.is_empty() {
        writeln!(w, "  (无超过噪声阈值的变化节点)")?;
    } else {
        for (idx, node) in s.nodes.iter().take(max_rows).enumerate() {
            let kind = if node.is_dir { "DIR " } else { "FILE" };
            let path = node.full_path.as_deref().unwrap_or(&node.name);
            writeln!(
                w,
                "  {:>2}. [{:<7}] [{}] {:>13} ({} -> {})  {}",
                idx + 1,
                format_diff_kind(node.kind),
                kind,
                format_signed_bytes(node.delta_bytes),
                format_bytes(node.before_bytes),
                format_bytes(node.after_bytes),
                path
            )?;
        }
    }

    Ok(())
}

pub fn write_self_test_report_text<W: Write>(w: &mut W, report: &SelfTestReport) -> io::Result<()> {
    writeln!(w, "=== DiskPulse P1 降级目录离线端到端自测 ===")?;
    writeln!(
        w,
        "总体结论 : {} (总耗时 {} ms)",
        if report.passed { "PASS" } else { "FAIL" },
        report.total_duration_ms
    )?;
    writeln!(
        w,
        "沙盒目录 : {} ({})",
        report.sandbox_dir.display(),
        if report.kept_sandbox {
            "已保留"
        } else {
            "已自动清理"
        }
    )?;
    writeln!(w)?;
    writeln!(w, "[分项核验]")?;
    for check in &report.checks {
        writeln!(
            w,
            "  [{}] {} — {}",
            if check.passed { "PASS" } else { "FAIL" },
            check.name,
            check.detail
        )?;
    }
    writeln!(w)?;
    write_diff_report_text(w, &report.stored_diff, 10)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_bytes_and_signed_deltas_cleanly() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.00 KiB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.00 MiB");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.00 GiB");

        assert_eq!(format_signed_bytes(0), "0 B");
        assert_eq!(format_signed_bytes(1024 * 1024), "+1.00 MiB");
        assert_eq!(format_signed_bytes(-2 * 1024 * 1024), "-2.00 MiB");
    }
}
