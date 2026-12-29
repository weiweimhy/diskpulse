//! Native Win32 `IFileSaveDialog` and multi-format diagnostic report exporter
//! (CSV / Markdown / JSON) for DiskPulse (E3.6, Spec 06 §7.3).
//!
//! Security & integrity invariants:
//! - `ExportReportRequest` NEVER accepts a frontend-supplied destination path; the Tauri command
//!   `export_report` ALWAYS obtains the target path via native Win32 COM `IFileSaveDialog` on a
//!   dedicated STA thread and rejects UNC shares.
//! - Path redaction (`redact_user_profile`, default `true`) replaces the current user's profile
//!   prefix case-insensitively with `%USERPROFILE%` across paths, parent paths, targets, and details.
//! - CSV writes a UTF-8 BOM (`0xEF 0xBB 0xBF`), uses RFC 4180 quoting, and applies a Formula
//!   Injection Guard (`=`, `+`, `-`, `@`, `\t`, `\r`, including after leading whitespace) on every
//!   text cell while keeping pure numeric columns directly parseable by Excel.
//! - Output files are committed atomically via sibling `.tmp` + `sync_all()` + `fs::rename()`.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use core_protocol::{normalize_volume, DEFAULT_DIFF_NOISE_THRESHOLD_BYTES};
use core_rules::RuleCategory;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::dto::{
    CommandError, ExplorerMode, ExplorerRiskFilter, ExplorerRowDto, LargeFileExtensionGroup,
    LargeFileSortBy, RiskStateDto, MAX_SEARCH_WINDOW,
};
use crate::explorer::{ExplorerChildrenRequest, LargeFilesRequest, SearchExplorerNodesRequest};
use crate::software::{rule_category_label, SoftwareAggregationRequest, SoftwareSortBy};
use crate::state::DesktopState;

/// Maximum rows emitted in Markdown tables for readability (Spec 06 §7.3).
pub const MAX_MARKDOWN_EXPORT_ROWS: usize = 2_000;

/// Maximum rows emitted in JSON & CSV diagnostic reports (Spec 06 §7.3).
pub const MAX_STRUCTURED_EXPORT_ROWS: usize = 5_000;

/// Report schema version embedded in JSON exports.
pub const REPORT_SCHEMA_VERSION: &str = "1.0";

static EXPORT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn default_true() -> bool {
    true
}

/// Supported diagnostic report datasets (Spec 06 §7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportReportKind {
    ExplorerTree,
    SnapshotDiff,
    LargeFiles,
    SoftwareUsage,
    AuditLogs,
}

impl ExportReportKind {
    pub const fn slug(self) -> &'static str {
        match self {
            Self::ExplorerTree => "explorer-tree",
            Self::SnapshotDiff => "snapshot-diff",
            Self::LargeFiles => "large-files",
            Self::SoftwareUsage => "software-usage",
            Self::AuditLogs => "audit-logs",
        }
    }

    pub const fn display_title(self) -> &'static str {
        match self {
            Self::ExplorerTree => "目录树空间占用",
            Self::SnapshotDiff => "快照增长对比 Diff",
            Self::LargeFiles => "全盘大文件 Top N",
            Self::SoftwareUsage => "按软件聚合占用",
            Self::AuditLogs => "不可变操作审计日志",
        }
    }
}

/// Supported export formats (Spec 06 §7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportReportFormat {
    Csv,
    Markdown,
    Json,
}

impl ExportReportFormat {
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Markdown => "md",
            Self::Json => "json",
        }
    }

    pub const fn filter_label(self) -> &'static str {
        match self {
            Self::Csv => "CSV 表格 (*.csv)",
            Self::Markdown => "Markdown 报告 (*.md)",
            Self::Json => "JSON 数据 (*.json)",
        }
    }

    pub const fn filter_pattern(self) -> &'static str {
        match self {
            Self::Csv => "*.csv",
            Self::Markdown => "*.md",
            Self::Json => "*.json",
        }
    }

    pub const fn max_rows(self) -> usize {
        match self {
            Self::Markdown => MAX_MARKDOWN_EXPORT_ROWS,
            Self::Csv | Self::Json => MAX_STRUCTURED_EXPORT_ROWS,
        }
    }
}

/// IPC request payload for `export_report` (Spec 06 §7.3).
///
/// Security invariant: NEVER exposes an output path override field; destination path is always
/// chosen interactively by the user through Win32 `IFileSaveDialog`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportReportRequest {
    pub kind: ExportReportKind,
    pub format: ExportReportFormat,
    /// Defaults to `true`: replaces current user profile prefix with `%USERPROFILE%`.
    #[serde(default = "default_true")]
    pub redact_user_profile: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_path_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_snapshot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_snapshot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_filter: Option<ExplorerRiskFilter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension_group: Option<LargeFileExtensionGroup>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub large_file_sort_by: Option<LargeFileSortBy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software_category: Option<RuleCategory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software_sort_by: Option<SoftwareSortBy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_system_software: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_action_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_success: Option<bool>,
}

/// IPC response returned by `export_report` after atomic commit (Spec 06 §7.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportReportResultDto {
    pub file_path: String,
    pub kind: ExportReportKind,
    pub format: ExportReportFormat,
    pub row_count: usize,
    pub bytes_written: u64,
    pub redacted: bool,
}

#[derive(Debug, Clone)]
enum CellValue {
    Text(String),
    Number(String),
}

struct PreparedReport {
    kind: ExportReportKind,
    volume: Option<String>,
    generated_at_ms: i64,
    redacted: bool,
    total_matched: usize,
    truncated: bool,
    summary_pairs: Vec<(String, String)>,
    summary_json: Value,
    headers: Vec<&'static str>,
    table_rows: Vec<Vec<CellValue>>,
    json_rows: Vec<Value>,
}

/// Interactive entrypoint wired to the Tauri `export_report` command:
/// 1. Builds the report payload first so scan/filter errors fail fast before opening the OS dialog.
/// 2. Opens native Win32 COM `IFileSaveDialog` on a dedicated STA thread.
/// 3. Atomically writes the formatted report to the user-selected local file.
pub fn export_report_interactive(
    state: &DesktopState,
    owner_hwnd: Option<isize>,
    request: &ExportReportRequest,
) -> Result<Option<ExportReportResultDto>, CommandError> {
    let prepared = build_prepared_report(state, request)?;
    let default_filename = build_default_export_filename(
        request.kind,
        request.format,
        prepared.volume.as_deref(),
        prepared.generated_at_ms,
    );

    let Some(selected_path) = pick_save_report_path(
        owner_hwnd,
        request.format,
        &default_filename,
        Some(&state.user_context().user_profile),
    )?
    else {
        return Ok(None);
    };

    let bytes = render_report_bytes(state, &prepared, request.format)?;
    let output_path = validate_export_output_path(Path::new(&selected_path), request.format)?;
    atomic_write_file(&output_path, &bytes)?;

    Ok(Some(ExportReportResultDto {
        file_path: output_path.to_string_lossy().to_string(),
        kind: request.kind,
        format: request.format,
        row_count: prepared.table_rows.len(),
        bytes_written: bytes.len() as u64,
        redacted: prepared.redacted,
    }))
}

/// Internal pure-Rust export helper used by unit/integration tests to verify serialization,
/// redaction, CSV formula injection protection, and atomic writes without spawning an OS dialog
/// (Spec 06 §7.3).
#[cfg(test)]
pub(crate) fn export_report_to_path(
    state: &DesktopState,
    request: &ExportReportRequest,
    output_path: &Path,
) -> Result<ExportReportResultDto, CommandError> {
    let validated_path = validate_export_output_path(output_path, request.format)?;
    let prepared = build_prepared_report(state, request)?;
    let bytes = render_report_bytes(state, &prepared, request.format)?;
    atomic_write_file(&validated_path, &bytes)?;

    Ok(ExportReportResultDto {
        file_path: validated_path.to_string_lossy().to_string(),
        kind: request.kind,
        format: request.format,
        row_count: prepared.table_rows.len(),
        bytes_written: bytes.len() as u64,
        redacted: prepared.redacted,
    })
}

/// Builds a sanitized default file name such as `DiskPulse-C-large-files-20261212.csv`.
pub fn build_default_export_filename(
    kind: ExportReportKind,
    format: ExportReportFormat,
    volume: Option<&str>,
    timestamp_ms: i64,
) -> String {
    let date_stamp = format_yyyymmdd_utc(timestamp_ms);
    let vol_tag = volume
        .and_then(|v| v.chars().find(|c| c.is_ascii_alphabetic()))
        .map(|c| format!("-{}", c.to_ascii_uppercase()))
        .unwrap_or_default();
    format!(
        "DiskPulse{vol_tag}-{}-{date_stamp}.{}",
        kind.slug(),
        format.extension()
    )
}

/// Replaces occurrences of `user_profile` (case-insensitive, boundary-aware, `\` or `/`) with
/// `%USERPROFILE%` when `enabled` is true.
pub fn redact_user_profile_in_text(text: &str, user_profile: &str, enabled: bool) -> String {
    if !enabled || text.is_empty() {
        return text.to_string();
    }
    let clean_profile = user_profile.trim().trim_end_matches(['\\', '/']);
    if clean_profile.len() < 4 {
        return text.to_string();
    }

    let backslash_variant = clean_profile.replace('/', "\\");
    let slash_variant = clean_profile.replace('\\', "/");

    let step1 = replace_case_insensitive_path_prefix(text, &backslash_variant, "%USERPROFILE%");
    if slash_variant != backslash_variant {
        replace_case_insensitive_path_prefix(&step1, &slash_variant, "%USERPROFILE%")
    } else {
        step1
    }
}

fn replace_case_insensitive_path_prefix(text: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() || text.len() < needle.len() {
        return text.to_string();
    }
    let text_lower = text.to_lowercase();
    let needle_lower = needle.to_lowercase();
    // Guard against exotic Unicode case-folding length shifts.
    if text_lower.len() != text.len() {
        return text.to_string();
    }

    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let bytes = text.as_bytes();

    while let Some(rel_pos) = text_lower[cursor..].find(&needle_lower) {
        let start = cursor + rel_pos;
        let end = start + needle_lower.len();

        let prev_ok = start == 0 || is_path_prefix_boundary_before(bytes[start - 1]);
        let next_ok = end == bytes.len() || is_path_prefix_boundary_after(bytes[end]);

        if prev_ok && next_ok {
            out.push_str(&text[cursor..start]);
            out.push_str(replacement);
            cursor = end;
        } else {
            let advance = text[start..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&text[cursor..start + advance]);
            cursor = start + advance;
        }
    }
    out.push_str(&text[cursor..]);
    out
}

fn is_path_prefix_boundary_before(b: u8) -> bool {
    !b.is_ascii_alphanumeric() && b != b'_'
}

fn is_path_prefix_boundary_after(b: u8) -> bool {
    matches!(
        b,
        b'\\'
            | b'/'
            | b' '
            | b'\t'
            | b'\r'
            | b'\n'
            | b'"'
            | b'\''
            | b','
            | b';'
            | b')'
            | b']'
            | b'}'
            | b'|'
    ) || b >= 0x80
}

/// Validates that an export destination path is a local non-UNC Windows path (or valid temp/local
/// path on non-Windows) and has a legal export extension (`.csv` / `.md` / `.json`).
pub fn validate_export_output_path(
    path: &Path,
    format: ExportReportFormat,
) -> Result<PathBuf, CommandError> {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(CommandError::new(
            "invalid_target_path",
            "导出文件路径不能为空",
        ));
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return Err(CommandError::new(
            "invalid_target_path",
            "不支持导出到网络共享 (UNC) 路径，请选择本地磁盘文件",
        ));
    }

    #[cfg(windows)]
    {
        let unified = trimmed.replace('/', "\\");
        let bytes = unified.as_bytes();
        if bytes.len() < 4
            || !bytes[0].is_ascii_alphabetic()
            || bytes[1] != b':'
            || bytes[2] != b'\\'
        {
            return Err(CommandError::new(
                "invalid_target_path",
                "仅支持导出到本地磁盘盘符路径",
            ));
        }
    }

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if ext != format.extension() {
        return Err(CommandError::new(
            "invalid_target_path",
            format!(
                "导出文件扩展名不合法（期望 .{}，仅允许与所选导出格式一致）",
                format.extension()
            ),
        ));
    }

    Ok(path.to_path_buf())
}

fn atomic_write_file(target: &Path, bytes: &[u8]) -> Result<(), CommandError> {
    let parent = target
        .parent()
        .ok_or_else(|| CommandError::new("invalid_target_path", "无法确定导出文件的父目录"))?;
    if !parent.is_dir() {
        fs::create_dir_all(parent).map_err(|err| {
            CommandError::with_detail(
                "export_write_failed",
                "创建导出文件目录失败",
                err.to_string(),
            )
        })?;
    }

    let seq = EXPORT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let base_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("report");
    let tmp_path = parent.join(format!(
        ".{base_name}.diskpulse-export-{}-{seq}.tmp",
        std::process::id()
    ));

    let write_res = (|| -> Result<(), CommandError> {
        let mut file = File::create(&tmp_path).map_err(|err| {
            CommandError::with_detail(
                "export_write_failed",
                "无法创建导出临时文件（请检查目标目录写权限）",
                err.to_string(),
            )
        })?;
        file.write_all(bytes).map_err(|err| {
            CommandError::with_detail(
                "export_write_failed",
                "写入导出报告内容失败",
                err.to_string(),
            )
        })?;
        file.sync_all().map_err(|err| {
            CommandError::with_detail(
                "export_write_failed",
                "刷新导出文件落盘失败",
                err.to_string(),
            )
        })?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CommandError::with_detail(
            "export_write_failed",
            "原子替换目标导出文件失败（文件可能正被其他程序占用）",
            err.to_string(),
        ));
    }

    Ok(())
}

fn build_prepared_report(
    state: &DesktopState,
    request: &ExportReportRequest,
) -> Result<PreparedReport, CommandError> {
    let generated_at_ms = current_epoch_ms();
    let max_rows = request.format.max_rows();
    let user_profile = &state.user_context().user_profile;
    let redact = request.redact_user_profile;
    let r = |s: &str| redact_user_profile_in_text(s, user_profile, redact);

    match request.kind {
        ExportReportKind::ExplorerTree => {
            let volume = resolve_required_volume(request.volume.as_deref())?;
            let (rows, total_matched, scope_path) =
                collect_explorer_rows(state, &volume, ExplorerMode::Stock, request, max_rows)?;
            let truncated = total_matched > rows.len();
            let total_bytes: u64 = rows
                .iter()
                .fold(0u64, |acc, row| acc.saturating_add(row.allocated_bytes));
            let safe_count = rows
                .iter()
                .filter(|row| row.risk_state == RiskStateDto::Safe)
                .count();
            let redacted_scope = r(&scope_path);

            let mut table_rows = Vec::with_capacity(rows.len());
            let mut json_rows = Vec::with_capacity(rows.len());
            for row in &rows {
                let path = r(&row.full_path);
                let name = r(&row.name);
                let identity = row.identity.as_deref().map(&r).unwrap_or_default();
                let category = row.category.map(rule_category_label).unwrap_or("");
                let sw_name = row
                    .attributed_software
                    .as_ref()
                    .map(|s| r(&s.display_name))
                    .unwrap_or_default();
                let risk = risk_state_slug(row.risk_state);

                table_rows.push(vec![
                    CellValue::Text(name.clone()),
                    CellValue::Text(path.clone()),
                    CellValue::Text(if row.is_dir { "目录" } else { "文件" }.to_string()),
                    CellValue::Number(row.allocated_bytes.to_string()),
                    CellValue::Number(row.logical_bytes.to_string()),
                    CellValue::Number(row.file_count.to_string()),
                    CellValue::Text(risk.to_string()),
                    CellValue::Text(identity.clone()),
                    CellValue::Text(category.to_string()),
                    CellValue::Text(sw_name.clone()),
                    CellValue::Text(if row.is_ignored { "true" } else { "false" }.to_string()),
                ]);
                json_rows.push(json!({
                    "name": name,
                    "full_path": path,
                    "is_dir": row.is_dir,
                    "allocated_bytes": row.allocated_bytes,
                    "logical_bytes": row.logical_bytes,
                    "file_count": row.file_count,
                    "dir_count": row.dir_count,
                    "risk_state": risk,
                    "identity": if identity.is_empty() { Value::Null } else { Value::String(identity) },
                    "category": row.category,
                    "attributed_software": if sw_name.is_empty() { Value::Null } else { Value::String(sw_name) },
                    "is_ignored": row.is_ignored,
                }));
            }

            Ok(PreparedReport {
                kind: request.kind,
                volume: Some(volume.clone()),
                generated_at_ms,
                redacted: redact,
                total_matched,
                truncated,
                summary_pairs: vec![
                    ("范围路径".to_string(), redacted_scope.clone()),
                    ("匹配总数".to_string(), total_matched.to_string()),
                    ("导出行数".to_string(), rows.len().to_string()),
                    (
                        "导出项物理实占合计".to_string(),
                        format_bytes_human(total_bytes),
                    ),
                    ("可直清项数".to_string(), safe_count.to_string()),
                ],
                summary_json: json!({
                    "scope_path": redacted_scope,
                    "total_matched": total_matched,
                    "exported_count": rows.len(),
                    "exported_allocated_bytes": total_bytes,
                    "safe_count": safe_count,
                }),
                headers: vec![
                    "name",
                    "full_path",
                    "entry_type",
                    "allocated_bytes",
                    "logical_bytes",
                    "file_count",
                    "risk_state",
                    "identity",
                    "category",
                    "attributed_software",
                    "is_ignored",
                ],
                table_rows,
                json_rows,
            })
        }

        ExportReportKind::SnapshotDiff => {
            let volume = resolve_required_volume(request.volume.as_deref())?;
            let (rows, total_matched, scope_path) =
                collect_explorer_rows(state, &volume, ExplorerMode::Diff, request, max_rows)?;
            let truncated = total_matched > rows.len();
            let net_delta: i64 = rows.iter().fold(0i64, |acc, row| {
                acc.saturating_add(row.delta_bytes.unwrap_or(0))
            });
            let positive_growth: i64 = rows
                .iter()
                .filter_map(|row| row.delta_bytes)
                .filter(|&d| d > 0)
                .fold(0i64, |acc, d| acc.saturating_add(d));
            let redacted_scope = r(&scope_path);

            let mut table_rows = Vec::with_capacity(rows.len());
            let mut json_rows = Vec::with_capacity(rows.len());
            for row in &rows {
                let path = r(&row.full_path);
                let name = r(&row.name);
                let identity = row.identity.as_deref().map(&r).unwrap_or_default();
                let before = row.before_bytes.unwrap_or(0);
                let delta = row.delta_bytes.unwrap_or(0);
                let diff_kind = row
                    .diff_kind
                    .map(|k| format!("{k:?}").to_ascii_lowercase())
                    .unwrap_or_else(|| "unchanged".to_string());
                let risk = risk_state_slug(row.risk_state);

                table_rows.push(vec![
                    CellValue::Text(name.clone()),
                    CellValue::Text(path.clone()),
                    CellValue::Text(if row.is_dir { "目录" } else { "文件" }.to_string()),
                    CellValue::Text(diff_kind.clone()),
                    CellValue::Number(before.to_string()),
                    CellValue::Number(row.allocated_bytes.to_string()),
                    CellValue::Number(delta.to_string()),
                    CellValue::Text(risk.to_string()),
                    CellValue::Text(identity.clone()),
                ]);
                json_rows.push(json!({
                    "name": name,
                    "full_path": path,
                    "is_dir": row.is_dir,
                    "diff_kind": diff_kind,
                    "before_bytes": before,
                    "after_bytes": row.allocated_bytes,
                    "delta_bytes": delta,
                    "risk_state": risk,
                    "identity": if identity.is_empty() { Value::Null } else { Value::String(identity) },
                }));
            }

            Ok(PreparedReport {
                kind: request.kind,
                volume: Some(volume),
                generated_at_ms,
                redacted: redact,
                total_matched,
                truncated,
                summary_pairs: vec![
                    ("对比范围".to_string(), redacted_scope.clone()),
                    ("变动项总数".to_string(), total_matched.to_string()),
                    ("导出行数".to_string(), rows.len().to_string()),
                    (
                        "正增长合计".to_string(),
                        format_bytes_human(positive_growth.max(0) as u64),
                    ),
                    ("净变化".to_string(), format_signed_bytes_human(net_delta)),
                ],
                summary_json: json!({
                    "scope_path": redacted_scope,
                    "base_snapshot_id": request.base_snapshot_id,
                    "target_snapshot_id": request.target_snapshot_id,
                    "total_matched": total_matched,
                    "exported_count": rows.len(),
                    "positive_growth_bytes": positive_growth,
                    "net_delta_bytes": net_delta,
                }),
                headers: vec![
                    "name",
                    "full_path",
                    "entry_type",
                    "diff_kind",
                    "before_bytes",
                    "after_bytes",
                    "delta_bytes",
                    "risk_state",
                    "identity",
                ],
                table_rows,
                json_rows,
            })
        }

        ExportReportKind::LargeFiles => {
            let volume = resolve_required_volume(request.volume.as_deref())?;
            let resp = state.get_large_files(&LargeFilesRequest {
                volume: volume.clone(),
                min_bytes: request.min_bytes,
                extension_group: request.extension_group,
                extensions: None,
                query: request.query.clone(),
                limit: Some(500.min(max_rows)),
                sort_by: request.large_file_sort_by,
            })?;
            let total_matched = resp.total_matched_count;
            let truncated = total_matched > resp.items.len();

            let mut table_rows = Vec::with_capacity(resp.items.len());
            let mut json_rows = Vec::with_capacity(resp.items.len());
            for item in &resp.items {
                let name = r(&item.name);
                let full_path = r(&item.full_path);
                let parent_path = r(&item.parent_path);
                let identity = item.identity.as_deref().map(&r).unwrap_or_default();
                let sw_name = item
                    .attributed_software
                    .as_ref()
                    .map(|s| r(&s.display_name))
                    .unwrap_or_default();
                let risk = risk_state_slug(item.risk_state);
                let hole = item.compactable_hole_bytes.unwrap_or(0);

                table_rows.push(vec![
                    CellValue::Text(name.clone()),
                    CellValue::Text(item.extension.clone()),
                    CellValue::Text(full_path.clone()),
                    CellValue::Text(parent_path.clone()),
                    CellValue::Number(item.allocated_bytes.to_string()),
                    CellValue::Number(item.logical_bytes.to_string()),
                    CellValue::Number(item.modified_time_ms.to_string()),
                    CellValue::Text(risk.to_string()),
                    CellValue::Text(identity.clone()),
                    CellValue::Text(sw_name.clone()),
                    CellValue::Number(hole.to_string()),
                ]);
                json_rows.push(json!({
                    "name": name,
                    "extension": item.extension,
                    "full_path": full_path,
                    "parent_path": parent_path,
                    "allocated_bytes": item.allocated_bytes,
                    "logical_bytes": item.logical_bytes,
                    "modified_time_ms": item.modified_time_ms,
                    "risk_state": risk,
                    "identity": if identity.is_empty() { Value::Null } else { Value::String(identity) },
                    "attributed_software": if sw_name.is_empty() { Value::Null } else { Value::String(sw_name) },
                    "compactable_hole_bytes": item.compactable_hole_bytes,
                    "is_ignored": item.is_ignored,
                }));
            }

            Ok(PreparedReport {
                kind: request.kind,
                volume: Some(volume),
                generated_at_ms,
                redacted: redact,
                total_matched,
                truncated,
                summary_pairs: vec![
                    ("体积门槛".to_string(), format_bytes_human(resp.min_bytes)),
                    (
                        "全盘命中大文件数".to_string(),
                        resp.total_matched_count.to_string(),
                    ),
                    (
                        "全盘命中总占用".to_string(),
                        format_bytes_human(resp.total_matched_bytes),
                    ),
                    ("导出 Top 行数".to_string(), resp.items.len().to_string()),
                ],
                summary_json: json!({
                    "min_bytes": resp.min_bytes,
                    "total_matched_count": resp.total_matched_count,
                    "total_matched_bytes": resp.total_matched_bytes,
                    "exported_count": resp.items.len(),
                }),
                headers: vec![
                    "name",
                    "extension",
                    "full_path",
                    "parent_path",
                    "allocated_bytes",
                    "logical_bytes",
                    "modified_time_ms",
                    "risk_state",
                    "identity",
                    "attributed_software",
                    "compactable_hole_bytes",
                ],
                table_rows,
                json_rows,
            })
        }

        ExportReportKind::SoftwareUsage => {
            let volume = resolve_required_volume(request.volume.as_deref())?;
            let resp = state.get_software_aggregation(&SoftwareAggregationRequest {
                volume: volume.clone(),
                category: request.software_category,
                query: request.query.clone(),
                sort_by: request.software_sort_by,
                include_system: request.include_system_software,
                min_total_bytes: request.min_bytes,
            })?;
            let total_matched = resp.items.len();
            let truncated = total_matched > max_rows;
            let sliced = &resp.items[..total_matched.min(max_rows)];

            let mut table_rows = Vec::with_capacity(sliced.len());
            let mut json_rows = Vec::with_capacity(sliced.len());
            for g in sliced {
                let display_name = r(&g.display_name);
                let publisher = g.publisher.as_deref().map(&r).unwrap_or_default();
                let cat_label = rule_category_label(g.category);
                let install_kind = format!("{:?}", g.install_kind).to_ascii_lowercase();
                let top_paths = g
                    .entries
                    .iter()
                    .take(3)
                    .map(|e| r(&e.full_path))
                    .collect::<Vec<_>>()
                    .join(" ; ");
                let entries_json: Vec<Value> = g
                    .entries
                    .iter()
                    .map(|e| {
                        json!({
                            "name": r(&e.name),
                            "full_path": r(&e.full_path),
                            "role": e.role,
                            "risk_state": risk_state_slug(e.risk_state),
                            "allocated_bytes": e.allocated_bytes,
                            "effective_bytes": e.effective_bytes,
                            "identity": r(&e.identity),
                            "is_nested_under_sibling": e.is_nested_under_sibling,
                            "is_ignored": e.is_ignored,
                        })
                    })
                    .collect();

                table_rows.push(vec![
                    CellValue::Text(g.software_id.clone()),
                    CellValue::Text(display_name.clone()),
                    CellValue::Text(publisher.clone()),
                    CellValue::Text(cat_label.to_string()),
                    CellValue::Text(install_kind.clone()),
                    CellValue::Text(if g.is_installed { "true" } else { "false" }.to_string()),
                    CellValue::Number(g.total_bytes.to_string()),
                    CellValue::Number(g.install_bytes.to_string()),
                    CellValue::Number(g.safe_bytes.to_string()),
                    CellValue::Number(g.command_bytes.to_string()),
                    CellValue::Number(g.migrate_bytes.to_string()),
                    CellValue::Number(g.forbidden_bytes.to_string()),
                    CellValue::Number(g.unknown_bytes.to_string()),
                    CellValue::Number(g.entry_count.to_string()),
                    CellValue::Text(top_paths),
                ]);
                json_rows.push(json!({
                    "software_id": g.software_id,
                    "display_name": display_name,
                    "publisher": if publisher.is_empty() { Value::Null } else { Value::String(publisher) },
                    "category": g.category,
                    "category_label": cat_label,
                    "install_kind": install_kind,
                    "is_installed": g.is_installed,
                    "total_bytes": g.total_bytes,
                    "install_bytes": g.install_bytes,
                    "safe_bytes": g.safe_bytes,
                    "command_bytes": g.command_bytes,
                    "migrate_bytes": g.migrate_bytes,
                    "forbidden_bytes": g.forbidden_bytes,
                    "unknown_bytes": g.unknown_bytes,
                    "entry_count": g.entry_count,
                    "entries": entries_json,
                }));
            }

            Ok(PreparedReport {
                kind: request.kind,
                volume: Some(volume),
                generated_at_ms,
                redacted: redact,
                total_matched,
                truncated,
                summary_pairs: vec![
                    ("软件数".to_string(), resp.total_software_count.to_string()),
                    (
                        "已归属总占用".to_string(),
                        format_bytes_human(resp.aggregated_total_bytes),
                    ),
                    (
                        "可直清合计".to_string(),
                        format_bytes_human(resp.total_safe_bytes),
                    ),
                    (
                        "专用瘦身合计".to_string(),
                        format_bytes_human(resp.total_command_bytes),
                    ),
                    (
                        "建议搬家合计".to_string(),
                        format_bytes_human(resp.total_migrate_bytes),
                    ),
                    (
                        "其余未归属".to_string(),
                        format_bytes_human(resp.unattributed_bytes),
                    ),
                ],
                summary_json: json!({
                    "total_software_count": resp.total_software_count,
                    "aggregated_total_bytes": resp.aggregated_total_bytes,
                    "total_safe_bytes": resp.total_safe_bytes,
                    "total_command_bytes": resp.total_command_bytes,
                    "total_migrate_bytes": resp.total_migrate_bytes,
                    "unattributed_bytes": resp.unattributed_bytes,
                    "exported_count": sliced.len(),
                }),
                headers: vec![
                    "software_id",
                    "display_name",
                    "publisher",
                    "category",
                    "install_kind",
                    "is_installed",
                    "total_bytes",
                    "install_bytes",
                    "safe_bytes",
                    "command_bytes",
                    "migrate_bytes",
                    "forbidden_bytes",
                    "unknown_bytes",
                    "entry_count",
                    "top_paths",
                ],
                table_rows,
                json_rows,
            })
        }

        ExportReportKind::AuditLogs => {
            let mut all_items = Vec::new();
            let mut total_filtered = 0usize;
            let mut total_reclaimed_all = 0u64;
            let mut offset = 0usize;

            loop {
                let remaining = max_rows.saturating_sub(all_items.len());
                if remaining == 0 {
                    break;
                }
                let page_limit = remaining.min(500);
                let page = state.list_audit_logs(
                    request.audit_action_type.as_deref(),
                    request.audit_success,
                    request.query.as_deref(),
                    Some(page_limit),
                    Some(offset),
                )?;
                if offset == 0 {
                    total_filtered = page.filtered_count as usize;
                    total_reclaimed_all = page.summary.total_reclaimed_bytes;
                }
                let fetched = page.items.len();
                all_items.extend(page.items);
                if !page.has_more || fetched == 0 {
                    break;
                }
                offset = offset.saturating_add(fetched);
            }

            let truncated = total_filtered > all_items.len();
            let exported_reclaimed: u64 = all_items
                .iter()
                .fold(0u64, |acc, it| acc.saturating_add(it.reclaimed));
            let succeeded = all_items.iter().filter(|it| it.success).count();
            let failed = all_items.len().saturating_sub(succeeded);

            let mut table_rows = Vec::with_capacity(all_items.len());
            let mut json_rows = Vec::with_capacity(all_items.len());
            for log in &all_items {
                let target = r(&log.target);
                let detail = r(&log.detail);
                table_rows.push(vec![
                    CellValue::Number(log.id.to_string()),
                    CellValue::Number(log.created_at.to_string()),
                    CellValue::Text(log.action_type.clone()),
                    CellValue::Text(target.clone()),
                    CellValue::Text(detail.clone()),
                    CellValue::Number(log.reclaimed.to_string()),
                    CellValue::Text(if log.success { "true" } else { "false" }.to_string()),
                ]);
                json_rows.push(json!({
                    "id": log.id,
                    "created_at": log.created_at,
                    "action_type": log.action_type,
                    "target": target,
                    "detail": detail,
                    "reclaimed": log.reclaimed,
                    "success": log.success,
                }));
            }

            Ok(PreparedReport {
                kind: request.kind,
                volume: None,
                generated_at_ms,
                redacted: redact,
                total_matched: total_filtered,
                truncated,
                summary_pairs: vec![
                    ("筛选匹配条数".to_string(), total_filtered.to_string()),
                    ("导出条数".to_string(), all_items.len().to_string()),
                    (
                        "成功 / 拦截失败".to_string(),
                        format!("{succeeded} / {failed}"),
                    ),
                    (
                        "本批实释合计".to_string(),
                        format_bytes_human(exported_reclaimed),
                    ),
                    (
                        "全表累计实释".to_string(),
                        format_bytes_human(total_reclaimed_all),
                    ),
                ],
                summary_json: json!({
                    "filtered_count": total_filtered,
                    "exported_count": all_items.len(),
                    "succeeded_count": succeeded,
                    "failed_count": failed,
                    "exported_reclaimed_bytes": exported_reclaimed,
                    "total_reclaimed_bytes": total_reclaimed_all,
                }),
                headers: vec![
                    "id",
                    "created_at",
                    "action_type",
                    "target",
                    "detail",
                    "reclaimed",
                    "success",
                ],
                table_rows,
                json_rows,
            })
        }
    }
}

fn resolve_required_volume(volume: Option<&str>) -> Result<String, CommandError> {
    let raw = volume
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("C:");
    normalize_volume(raw).map_err(|err| CommandError::new("invalid_request", err.to_string()))
}

fn collect_explorer_rows(
    state: &DesktopState,
    volume: &str,
    mode: ExplorerMode,
    request: &ExportReportRequest,
    max_rows: usize,
) -> Result<(Vec<ExplorerRowDto>, usize, String), CommandError> {
    let has_query = request
        .query
        .as_deref()
        .is_some_and(|q| !q.trim().is_empty());
    let is_flat_actionable_risk = matches!(
        request.risk_filter,
        Some(ExplorerRiskFilter::Safe | ExplorerRiskFilter::Command | ExplorerRiskFilter::Migrate)
    ) && request.root_path_hash.is_none();

    if has_query || is_flat_actionable_risk {
        let cap = max_rows.min(MAX_SEARCH_WINDOW);
        let mut rows = Vec::new();
        let mut total_matched = 0usize;
        let mut offset = 0usize;
        let query = request.query.as_deref().unwrap_or("").trim().to_string();

        loop {
            let remaining = cap.saturating_sub(rows.len());
            if remaining == 0 {
                break;
            }
            let page = state.search_explorer_nodes(&SearchExplorerNodesRequest {
                volume: volume.to_string(),
                mode,
                query: query.clone(),
                risk_filter: request.risk_filter,
                base_snapshot_id: request.base_snapshot_id.clone(),
                target_snapshot_id: request.target_snapshot_id.clone(),
                offset: Some(offset),
                limit: Some(remaining.min(500)),
            })?;
            if offset == 0 {
                total_matched = page.total_matched;
            }
            let fetched = page.items.len();
            rows.extend(page.items);
            if !page.has_more || fetched == 0 {
                break;
            }
            offset = offset.saturating_add(fetched);
        }
        let scope = if query.is_empty() {
            format!("{volume}\\（风险平铺视图）")
        } else {
            format!("{volume}\\（检索：{query}）")
        };
        return Ok((rows, total_matched, scope));
    }

    let mut rows = Vec::new();
    let mut total_children = 0usize;
    let mut scope_path = format!("{volume}\\");
    let mut offset = 0usize;

    loop {
        let remaining = max_rows.saturating_sub(rows.len());
        if remaining == 0 {
            break;
        }
        let page = state.get_explorer_children(&ExplorerChildrenRequest {
            volume: volume.to_string(),
            mode,
            parent_path_hash: request.root_path_hash.clone(),
            base_snapshot_id: request.base_snapshot_id.clone(),
            target_snapshot_id: request.target_snapshot_id.clone(),
            risk_filter: request.risk_filter,
            query: None,
            noise_threshold_bytes: (mode == ExplorerMode::Diff)
                .then_some(DEFAULT_DIFF_NOISE_THRESHOLD_BYTES),
            offset: Some(offset),
            limit: Some(remaining.min(1_000)),
        })?;
        if offset == 0 {
            total_children = page.total_children;
            scope_path = page.parent_path;
        }
        let fetched = page.items.len();
        rows.extend(page.items);
        if rows.len() >= total_children || fetched == 0 {
            break;
        }
        offset = offset.saturating_add(fetched);
    }

    Ok((rows, total_children, scope_path))
}

fn render_report_bytes(
    state: &DesktopState,
    report: &PreparedReport,
    format: ExportReportFormat,
) -> Result<Vec<u8>, CommandError> {
    match format {
        ExportReportFormat::Csv => Ok(render_csv(report)),
        ExportReportFormat::Markdown => {
            Ok(render_markdown(state.app_version(), report).into_bytes())
        }
        ExportReportFormat::Json => render_json(state.app_version(), report),
    }
}

/// Renders UTF-8 BOM + RFC 4180 CSV with strict Formula Injection Guard on all text cells.
fn render_csv(report: &PreparedReport) -> Vec<u8> {
    let mut out = String::with_capacity(4096);
    // UTF-8 BOM so Chinese Windows Excel opens without mojibake (Spec 06 §7.3).
    out.push('\u{FEFF}');

    for (idx, h) in report.headers.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&escape_csv_text_cell(h));
    }
    out.push_str("\r\n");

    for row in &report.table_rows {
        for (idx, cell) in row.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            match cell {
                CellValue::Number(num) => out.push_str(num),
                CellValue::Text(text) => out.push_str(&escape_csv_text_cell(text)),
            }
        }
        out.push_str("\r\n");
    }

    out.into_bytes()
}

/// Applies CSV Formula Injection Guard (`=`, `+`, `-`, `@`, `\t`, `\r` at start or after leading
/// whitespace) and RFC 4180 quoting to a text CSV cell (Spec 06 §7.3).
pub fn escape_csv_text_cell(raw: &str) -> String {
    let guarded = guard_csv_formula_injection(raw);
    let needs_quotes = guarded.contains([',', '"', '\r', '\n']);
    if needs_quotes {
        let escaped = guarded.replace('"', "\"\"");
        format!("\"{escaped}\"")
    } else {
        guarded
    }
}

fn guard_csv_formula_injection(raw: &str) -> String {
    let starts_dangerous = |s: &str| {
        s.chars()
            .next()
            .is_some_and(|ch| matches!(ch, '=' | '+' | '-' | '@' | '\t' | '\r'))
    };
    if starts_dangerous(raw) || starts_dangerous(raw.trim_start()) {
        let mut out = String::with_capacity(raw.len() + 1);
        out.push('\'');
        out.push_str(raw);
        out
    } else {
        raw.to_string()
    }
}

fn render_markdown(app_version: &str, report: &PreparedReport) -> String {
    let mut out = String::with_capacity(4096);
    out.push_str(&format!(
        "# DiskPulse 诊断报告 — {}\n\n",
        report.kind.display_title()
    ));
    out.push_str(&format!(
        "- **生成时间 (UTC)**：{}\n",
        format_iso8601_utc(report.generated_at_ms)
    ));
    out.push_str(&format!("- **DiskPulse 版本**：v{app_version}\n"));
    if let Some(vol) = &report.volume {
        out.push_str(&format!("- **目标卷**：`{vol}\\`\n"));
    }
    out.push_str(&format!(
        "- **路径脱敏状态**：{}\n",
        if report.redacted {
            "已脱敏（用户目录已替换为 `%USERPROFILE%`）"
        } else {
            "未脱敏（包含原始本机路径，分享前请自行复核）"
        }
    ));
    for (k, v) in &report.summary_pairs {
        out.push_str(&format!(
            "- **{}**：{}\n",
            escape_md_cell(k),
            escape_md_cell(v)
        ));
    }
    out.push('\n');

    // GFM table header
    out.push('|');
    for h in &report.headers {
        out.push(' ');
        out.push_str(&escape_md_cell(h));
        out.push_str(" |");
    }
    out.push('\n');

    out.push('|');
    for _ in &report.headers {
        out.push_str(" :--- |");
    }
    out.push('\n');

    for row in &report.table_rows {
        out.push('|');
        for cell in row {
            out.push(' ');
            match cell {
                CellValue::Number(n) => out.push_str(&escape_md_cell(n)),
                CellValue::Text(t) => out.push_str(&escape_md_cell(t)),
            }
            out.push_str(" |");
        }
        out.push('\n');
    }

    if report.truncated {
        out.push_str(&format!(
            "\n> 注：Markdown 报告最多展示 {} 行（共匹配 {} 行，其余已截断；如需更完整明细请导出 CSV 或 JSON 格式）。\n",
            MAX_MARKDOWN_EXPORT_ROWS, report.total_matched
        ));
    }

    out
}

/// Escapes `|` and flattens CR/LF line breaks so GFM table rows never fracture.
pub fn escape_md_cell(raw: &str) -> String {
    raw.replace("\r\n", " ")
        .replace(['\r', '\n'], " ")
        .replace('|', "\\|")
}

fn render_json(app_version: &str, report: &PreparedReport) -> Result<Vec<u8>, CommandError> {
    let payload = json!({
        "schema_version": REPORT_SCHEMA_VERSION,
        "app_version": app_version,
        "generated_at_ms": report.generated_at_ms,
        "kind": report.kind,
        "volume": report.volume,
        "redacted": report.redacted,
        "truncated": report.truncated,
        "total_matched": report.total_matched,
        "exported_count": report.json_rows.len(),
        "summary": report.summary_json,
        "rows": report.json_rows,
    });
    serde_json::to_vec_pretty(&payload).map_err(|err| {
        CommandError::with_detail(
            "export_serialize_failed",
            "序列化 JSON 报告失败",
            err.to_string(),
        )
    })
}

fn risk_state_slug(risk: RiskStateDto) -> &'static str {
    match risk {
        RiskStateDto::Safe => "safe",
        RiskStateDto::Command => "command",
        RiskStateDto::Migrate => "migrate",
        RiskStateDto::Forbidden => "forbidden",
        RiskStateDto::Unknown => "unknown",
    }
}

fn format_bytes_human(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn format_signed_bytes_human(delta: i64) -> String {
    if delta > 0 {
        format!("+{}", format_bytes_human(delta as u64))
    } else if delta < 0 {
        format!("-{}", format_bytes_human(delta.unsigned_abs()))
    } else {
        "0 B".to_string()
    }
}

fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Converts Unix epoch milliseconds to civil `(year, month, day, hour, min, sec)` in UTC
/// using Howard Hinnant's zero-dependency civil-from-days algorithm.
fn civil_from_epoch_ms(ms: i64) -> (i32, u32, u32, u32, u32, u32) {
    let total_secs = ms.div_euclid(1_000);
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400) as u32;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = (y + i64::from(m <= 2)) as i32;

    (year, m, d, hour, minute, second)
}

fn format_yyyymmdd_utc(ms: i64) -> String {
    let (y, m, d, _, _, _) = civil_from_epoch_ms(ms);
    format!("{y:04}{m:02}{d:02}")
}

fn format_iso8601_utc(ms: i64) -> String {
    let (y, m, d, h, min, s) = civil_from_epoch_ms(ms);
    format!("{y:04}-{m:02}-{d:02} {h:02}:{min:02}:{s:02} UTC")
}

/// Opens the native Win32 COM `IFileSaveDialog` on a dedicated STA thread (matching
/// `folder_picker.rs` isolation), returning `Ok(None)` when the user cancels (Spec 06 §7.3).
pub fn pick_save_report_path(
    owner_hwnd: Option<isize>,
    format: ExportReportFormat,
    default_filename: &str,
    initial_dir: Option<&str>,
) -> Result<Option<String>, CommandError> {
    let default_name = default_filename.to_string();
    let initial = initial_dir.map(str::to_string);
    let handle = std::thread::Builder::new()
        .name("diskpulse-report-save-dialog".to_string())
        .spawn(move || {
            pick_save_report_on_sta_thread(owner_hwnd, format, &default_name, initial.as_deref())
        })
        .map_err(|err| {
            CommandError::with_detail(
                "internal_error",
                "无法启动原生报告保存对话框线程",
                err.to_string(),
            )
        })?;

    handle
        .join()
        .map_err(|_| CommandError::new("internal_error", "原生报告保存对话框线程异常中止"))?
}

#[cfg(windows)]
fn pick_save_report_on_sta_thread(
    owner_hwnd: Option<isize>,
    format: ExportReportFormat,
    default_filename: &str,
    initial_dir: Option<&str>,
) -> Result<Option<String>, CommandError> {
    use std::ffi::c_void;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{ERROR_CANCELLED, HWND, S_FALSE, S_OK};
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
    };
    use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
    use windows::Win32::UI::Shell::{
        FileSaveDialog, IFileSaveDialog, IShellItem, SHCreateItemFromParsingName,
        FOS_FORCEFILESYSTEM, FOS_NOCHANGEDIR, FOS_OVERWRITEPROMPT, FOS_PATHMUSTEXIST,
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
            "初始化 Windows COM 套间失败，无法打开报告保存弹窗",
            format!("HRESULT=0x{:08X}", hr.0 as u32),
        ));
    }
    let _com_guard = ComStaGuard { should_uninit };

    let dialog: IFileSaveDialog =
        unsafe { CoCreateInstance(&FileSaveDialog, None, CLSCTX_INPROC_SERVER) }.map_err(
            |err| {
                CommandError::with_detail(
                    "internal_error",
                    "无法创建系统保存文件弹窗 (IFileSaveDialog)",
                    err.to_string(),
                )
            },
        )?;

    let existing_opts = unsafe { dialog.GetOptions() }.map_err(|err| {
        CommandError::with_detail("internal_error", "读取保存弹窗选项失败", err.to_string())
    })?;
    let merged_opts = existing_opts
        | FOS_OVERWRITEPROMPT
        | FOS_FORCEFILESYSTEM
        | FOS_PATHMUSTEXIST
        | FOS_NOCHANGEDIR;
    unsafe { dialog.SetOptions(merged_opts) }.map_err(|err| {
        CommandError::with_detail("internal_error", "配置保存弹窗选项失败", err.to_string())
    })?;

    let title_wide = to_wide_null("导出 DiskPulse 诊断报告");
    let _ = unsafe { dialog.SetTitle(PCWSTR(title_wide.as_ptr())) };

    let filter_name = to_wide_null(format.filter_label());
    let filter_spec = to_wide_null(format.filter_pattern());
    let filters = [COMDLG_FILTERSPEC {
        pszName: PCWSTR(filter_name.as_ptr()),
        pszSpec: PCWSTR(filter_spec.as_ptr()),
    }];
    let _ = unsafe { dialog.SetFileTypes(&filters) };
    let _ = unsafe { dialog.SetFileTypeIndex(1) };

    let default_ext = to_wide_null(format.extension());
    let _ = unsafe { dialog.SetDefaultExtension(PCWSTR(default_ext.as_ptr())) };

    let default_name_wide = to_wide_null(default_filename);
    let _ = unsafe { dialog.SetFileName(PCWSTR(default_name_wide.as_ptr())) };

    if let Some(initial_path) = crate::folder_picker::resolve_existing_initial_dir(initial_dir) {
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
            "打开系统报告保存弹窗失败",
            err.to_string(),
        ));
    }

    let result_item = unsafe { dialog.GetResult() }.map_err(|err| {
        CommandError::with_detail("internal_error", "读取所选保存路径失败", err.to_string())
    })?;
    let raw_pwstr = unsafe { result_item.GetDisplayName(SIGDN_FILESYSPATH) }.map_err(|err| {
        CommandError::with_detail("internal_error", "解析保存文件路径失败", err.to_string())
    })?;
    let _mem_guard = CoTaskMemPwstrGuard(raw_pwstr);

    let selected = unsafe { raw_pwstr.to_string() }.map_err(|err| {
        CommandError::with_detail(
            "invalid_target_path",
            "所选保存路径包含无效 UTF-16 编码",
            err.to_string(),
        )
    })?;

    let validated = validate_export_output_path(Path::new(&selected), format)?;
    Ok(Some(validated.to_string_lossy().to_string()))
}

#[cfg(not(windows))]
fn pick_save_report_on_sta_thread(
    _owner_hwnd: Option<isize>,
    _format: ExportReportFormat,
    _default_filename: &str,
    _initial_dir: Option<&str>,
) -> Result<Option<String>, CommandError> {
    Err(CommandError::new(
        "unsupported_command",
        "原生 Win32 保存文件弹窗仅支持 Windows 平台",
    ))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use core_actions::{AuditActionType, AuditLogStore, NewAuditLog};
    use core_mft::{
        build_tree_from_mft, encode_tree_binary, DataStream, FileNameAttr, FileNameNamespace,
        FileReference, MftRecord, FRN_ROOT_DIR,
    };
    use core_protocol::{
        BackendKind, DataDirMode, DataDirResolution, GhostBreakdown, HelperConnectionState,
        HelperStatus, InstalledSoftwareInventoryPayload, IpcError, PongInfo, PrivilegedBackend,
        ScanMode, ScanVolumeIpcOutput, ScanVolumeIpcRequest, ScanVolumeMeta, UserContext,
        VolumeSummary, DEFAULT_HELPER_IDLE_TIMEOUT_SECS,
    };
    use core_rules::{EnvContext, InstalledSoftwareInventory, UninstallEntry, UninstallSource};

    use super::*;

    struct MockReportBackend {
        tree_bytes: Vec<u8>,
        node_count: u32,
        summary: VolumeSummary,
        inventory: InstalledSoftwareInventory,
    }

    impl PrivilegedBackend for MockReportBackend {
        fn backend_kind(&self) -> BackendKind {
            BackendKind::OnDemandHelper
        }

        fn ping(&self, _user_ctx: &UserContext) -> Result<PongInfo, IpcError> {
            Ok(PongInfo {
                helper_version: "1.4.0".to_string(),
                helper_pid: 1,
                is_elevated: true,
                uptime_ms: 100,
                idle_timeout_ms: DEFAULT_HELPER_IDLE_TIMEOUT_SECS * 1000,
                remaining_idle_ms: DEFAULT_HELPER_IDLE_TIMEOUT_SECS * 1000,
                capabilities: Vec::new(),
            })
        }

        fn status(&self) -> HelperStatus {
            HelperStatus {
                backend_kind: BackendKind::OnDemandHelper,
                state: HelperConnectionState::Connected,
                helper_pid: Some(1),
                is_elevated: true,
                pipe_name: None,
                uptime_ms: Some(100),
                idle_timeout_ms: DEFAULT_HELPER_IDLE_TIMEOUT_SECS * 1000,
                remaining_idle_ms: Some(DEFAULT_HELPER_IDLE_TIMEOUT_SECS * 1000),
                last_error: None,
            }
        }

        fn scan_volume(
            &self,
            _user_ctx: &UserContext,
            _req: &ScanVolumeIpcRequest,
        ) -> Result<ScanVolumeIpcOutput, IpcError> {
            Ok(ScanVolumeIpcOutput {
                meta: ScanVolumeMeta {
                    summary: self.summary.clone(),
                    fallback_reason: None,
                    mft_record_count: Some(u64::from(self.node_count)),
                    binary_node_count: self.node_count,
                    binary_byte_len: self.tree_bytes.len() as u64,
                },
                binary_tree_payload: self.tree_bytes.clone(),
            })
        }

        fn collect_software_inventory(
            &self,
            _user_ctx: &UserContext,
        ) -> Result<InstalledSoftwareInventoryPayload, IpcError> {
            let json = serde_json::to_string(&self.inventory).unwrap();
            Ok(InstalledSoftwareInventoryPayload { json })
        }

        fn shutdown(&self) -> Result<(), IpcError> {
            Ok(())
        }
    }

    fn mk_dir_record(frn: u64, parent_frn: u64, name: &str) -> MftRecord {
        MftRecord {
            frn,
            sequence_number: 1,
            is_directory: true,
            is_meta: false,
            file_attributes: 0x10,
            created_time: 0,
            modified_time: 0,
            hard_link_count: 1,
            reparse_tag: None,
            names: vec![FileNameAttr {
                parent_ref: FileReference::from_parts(parent_frn, 1),
                created_time: 0,
                modified_time: 0,
                mft_modified_time: 0,
                accessed_time: 0,
                allocated_size: 0,
                real_size: 0,
                flags: 0x10,
                reparse_value: 0,
                namespace: FileNameNamespace::Win32,
                name: name.to_string(),
            }],
            streams: Vec::new(),
            allocated_size: 0,
            logical_size: 0,
            is_compressed_or_sparse: false,
            merged_extension_count: 0,
        }
    }

    fn mk_file_record(
        frn: u64,
        parent_frn: u64,
        name: &str,
        bytes: u64,
        filetime: u64,
    ) -> MftRecord {
        MftRecord {
            frn,
            sequence_number: 1,
            is_directory: false,
            is_meta: false,
            file_attributes: 0x20,
            created_time: filetime,
            modified_time: filetime,
            hard_link_count: 1,
            reparse_tag: None,
            names: vec![FileNameAttr {
                parent_ref: FileReference::from_parts(parent_frn, 1),
                created_time: filetime,
                modified_time: filetime,
                mft_modified_time: filetime,
                accessed_time: filetime,
                allocated_size: bytes,
                real_size: bytes,
                flags: 0x20,
                reparse_value: 0,
                namespace: FileNameNamespace::Win32,
                name: name.to_string(),
            }],
            streams: vec![DataStream {
                name: String::new(),
                is_resident: false,
                is_compressed: false,
                is_sparse: false,
                compression_unit: 0,
                allocated_size: bytes,
                logical_size: bytes,
            }],
            allocated_size: bytes,
            logical_size: bytes,
            is_compressed_or_sparse: false,
            merged_extension_count: 0,
        }
    }

    fn build_sandbox_state(label: &str) -> (DesktopState, PathBuf) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "diskpulse_report_export_{label}_{}_{}_{}",
            std::process::id(),
            nanos,
            EXPORT_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        let data_root = root.join("data");
        let rules_dir = root.join("rules");
        fs::create_dir_all(&data_root).unwrap();
        fs::create_dir_all(&rules_dir).unwrap();
        fs::write(
            rules_dir.join("dev.yaml"),
            r#"
rules:
  - id: dev-npm-cache
    name: npm 缓存
    category: dev
    risk_level: safe
    match:
      paths:
        - "%USERPROFILE%\\AppData\\Local\\npm-cache"
    explain:
      summary: "npm 缓存"
      impact: "可重新下载"
    actions:
      - type: quarantine
        label: "移入隔离区"
"#,
        )
        .unwrap();

        let records = vec![
            mk_dir_record(FRN_ROOT_DIR, FRN_ROOT_DIR, "."),
            mk_dir_record(10, FRN_ROOT_DIR, "Users"),
            mk_dir_record(11, 10, "Alice"),
            mk_dir_record(12, 11, "AppData"),
            mk_dir_record(13, 12, "Local"),
            mk_dir_record(14, 13, "npm-cache"),
            mk_file_record(
                15,
                14,
                "=CMD|' /C calc'!A0.tgz",
                250 * 1024 * 1024,
                134_000_000_000_000_000,
            ),
            mk_dir_record(16, 13, "Programs"),
            mk_dir_record(17, 16, "Cursor"),
            mk_file_record(
                18,
                17,
                "model|pipe.gguf",
                600 * 1024 * 1024,
                134_100_000_000_000_000,
            ),
        ];
        let tree = build_tree_from_mft("C:", &records).unwrap();

        let summary = VolumeSummary {
            volume: "C:".to_string(),
            label: Some("Windows".to_string()),
            filesystem: Some("NTFS".to_string()),
            scan_mode: ScanMode::MftRaw,
            total_capacity: 500 * 1024 * 1024 * 1024,
            free_bytes: 200 * 1024 * 1024 * 1024,
            total_used: 300 * 1024 * 1024 * 1024,
            file_allocated: 850 * 1024 * 1024,
            ghost_bytes: 0,
            meta_file_bytes: 0,
            total_files: 2,
            total_dirs: 8,
            scanned_at: 1_765_000_000_000,
            scan_duration_ms: 42,
            ghost_breakdown: GhostBreakdown::from_ghost_and_vss(0, Some(0)),
            system_highlights: Vec::new(),
        };

        let inv = InstalledSoftwareInventory::from_entries(
            vec![UninstallEntry {
                registry_key: "Cursor".to_string(),
                source: UninstallSource::Hkcu,
                display_name: Some("Cursor".to_string()),
                publisher: Some("Anysphere".to_string()),
                install_location: Some(r"C:\Users\Alice\AppData\Local\Programs\Cursor".to_string()),
                uninstall_string: None,
                display_icon: Some(
                    r#""C:\Users\Alice\AppData\Local\Programs\Cursor\Cursor.exe",0"#.to_string(),
                ),
                is_system_component: false,
            }],
            vec![],
        );

        let tree_bytes = encode_tree_binary(&tree).unwrap();
        let node_count = tree.len() as u32;
        let backend = Arc::new(MockReportBackend {
            tree_bytes,
            node_count,
            summary,
            inventory: inv,
        });

        let env = EnvContext::from_user_profile(r"C:\Users\Alice");
        let user_ctx = UserContext {
            username: Some("Alice".to_string()),
            user_sid: "S-1-5-21-1000".to_string(),
            user_profile: r"C:\Users\Alice".to_string(),
            local_app_data: r"C:\Users\Alice\AppData\Local".to_string(),
            user_env_overrides: BTreeMap::new(),
        };

        let data_dir = DataDirResolution {
            root: data_root.clone(),
            mode: DataDirMode::Portable,
            portable_candidate: data_root,
            fallback_reason: None,
        };

        let state = DesktopState::initialize_with(
            "1.4.0".to_string(),
            data_dir,
            &rules_dir,
            env,
            user_ctx,
            false,
            backend,
        )
        .unwrap();
        state.scan_volume("C:", true, false, None).unwrap();

        // Seed an audit log entry containing user profile & formula-like string
        let mut audit = AuditLogStore::open_in_data_dir(state.data_dir()).unwrap();
        audit
            .append(&NewAuditLog::success(
                AuditActionType::QuarantineMove,
                r"C:\Users\Alice\AppData\Local\npm-cache",
                r"+SUM(1,1) moved from C:\Users\Alice\AppData\Local\npm-cache",
                250 * 1024 * 1024,
            ))
            .unwrap();

        (state, root)
    }

    #[test]
    fn csv_formula_injection_guard_blocks_all_leading_triggers_and_whitespace() {
        assert_eq!(
            escape_csv_text_cell("=CMD|' /C calc'!A0"),
            "'=CMD|' /C calc'!A0"
        );
        assert_eq!(escape_csv_text_cell("+1+1"), "'+1+1");
        assert_eq!(escape_csv_text_cell("-2+3"), "'-2+3");
        assert_eq!(escape_csv_text_cell("@SUM(A1:A2)"), "'@SUM(A1:A2)");
        assert_eq!(
            escape_csv_text_cell("  =HYPERLINK(\"http://x\")"),
            "\"'  =HYPERLINK(\"\"http://x\"\")\""
        );
        assert_eq!(escape_csv_text_cell("\t=1+1"), "'\t=1+1");
        assert_eq!(escape_csv_text_cell("plain,text"), "\"plain,text\"");
    }

    #[test]
    fn redact_user_profile_replaces_case_insensitively_without_partial_username_collision() {
        assert_eq!(
            redact_user_profile_in_text(
                r"c:\users\alice\AppData\Local\npm-cache",
                r"C:\Users\Alice",
                true
            ),
            r"%USERPROFILE%\AppData\Local\npm-cache"
        );
        // Must NOT corrupt sibling user `Alice2`
        assert_eq!(
            redact_user_profile_in_text(
                r"C:\Users\Alice2\Documents\note.txt",
                r"C:\Users\Alice",
                true
            ),
            r"C:\Users\Alice2\Documents\note.txt"
        );
        // Disabled leaves path intact
        assert_eq!(
            redact_user_profile_in_text(r"C:\Users\Alice\Documents", r"C:\Users\Alice", false),
            r"C:\Users\Alice\Documents"
        );
    }

    #[test]
    fn export_report_to_path_verifies_csv_bom_formula_guard_md_escaping_json_schema_and_redaction()
    {
        let (state, sandbox) = build_sandbox_state("all_formats");

        // 1. LargeFiles CSV with default redaction = true: BOM + %USERPROFILE% + Formula Guard
        let csv_path = sandbox.join("large-files.csv");
        let csv_req = ExportReportRequest {
            kind: ExportReportKind::LargeFiles,
            format: ExportReportFormat::Csv,
            redact_user_profile: true,
            volume: Some("C:".to_string()),
            root_path_hash: None,
            base_snapshot_id: None,
            target_snapshot_id: None,
            risk_filter: None,
            query: None,
            min_bytes: Some(100 * 1024 * 1024),
            extension_group: Some(LargeFileExtensionGroup::All),
            large_file_sort_by: Some(LargeFileSortBy::SizeDesc),
            software_category: None,
            software_sort_by: None,
            include_system_software: None,
            audit_action_type: None,
            audit_success: None,
        };
        let csv_res = export_report_to_path(&state, &csv_req, &csv_path).unwrap();
        assert_eq!(csv_res.row_count, 2);
        assert!(csv_res.redacted);
        let raw_csv_bytes = fs::read(&csv_path).unwrap();
        assert_eq!(
            &raw_csv_bytes[0..3],
            &[0xEF, 0xBB, 0xBF],
            "CSV must start with UTF-8 BOM"
        );
        let csv_text = String::from_utf8(raw_csv_bytes[3..].to_vec()).unwrap();
        assert!(csv_text.contains("%USERPROFILE%\\AppData\\Local\\npm-cache"));
        assert!(
            !csv_text.contains("Alice"),
            "Redacted CSV must not leak username"
        );
        assert!(
            csv_text.contains("'=CMD|' /C calc'!A0.tgz"),
            "Formula-like filename must be prefixed with single quote"
        );

        // 2. LargeFiles Markdown with redaction = false & pipe escaping
        let md_path = sandbox.join("large-files.md");
        let mut md_req = csv_req.clone();
        md_req.format = ExportReportFormat::Markdown;
        md_req.redact_user_profile = false;
        let md_res = export_report_to_path(&state, &md_req, &md_path).unwrap();
        assert!(!md_res.redacted);
        let md_text = fs::read_to_string(&md_path).unwrap();
        assert!(md_text.contains("# DiskPulse 诊断报告 — 全盘大文件 Top N"));
        assert!(md_text.contains(r"model\|pipe.gguf"));
        assert!(md_text.contains(r"C:\Users\Alice\AppData\Local\Programs\Cursor"));

        // 3. SoftwareUsage JSON with schema_version & redaction
        let json_path = sandbox.join("software.json");
        let sw_req = ExportReportRequest {
            kind: ExportReportKind::SoftwareUsage,
            format: ExportReportFormat::Json,
            redact_user_profile: true,
            volume: Some("C:".to_string()),
            root_path_hash: None,
            base_snapshot_id: None,
            target_snapshot_id: None,
            risk_filter: None,
            query: None,
            min_bytes: Some(1_048_576),
            extension_group: None,
            large_file_sort_by: None,
            software_category: None,
            software_sort_by: Some(SoftwareSortBy::TotalDesc),
            include_system_software: Some(true),
            audit_action_type: None,
            audit_success: None,
        };
        let sw_res = export_report_to_path(&state, &sw_req, &json_path).unwrap();
        assert!(sw_res.row_count >= 1);
        let parsed: Value = serde_json::from_str(&fs::read_to_string(&json_path).unwrap()).unwrap();
        assert_eq!(parsed["schema_version"], "1.0");
        assert_eq!(parsed["app_version"], "1.4.0");
        assert_eq!(parsed["redacted"], true);
        assert_eq!(parsed["kind"], "software_usage");
        let serialized_json = parsed.to_string();
        assert!(!serialized_json.contains("Alice"));
        assert!(serialized_json.contains("%USERPROFILE%"));

        // 4. AuditLogs CSV with formula guard on detail & redaction
        let audit_csv_path = sandbox.join("audit.csv");
        let audit_req = ExportReportRequest {
            kind: ExportReportKind::AuditLogs,
            format: ExportReportFormat::Csv,
            redact_user_profile: true,
            volume: None,
            root_path_hash: None,
            base_snapshot_id: None,
            target_snapshot_id: None,
            risk_filter: None,
            query: None,
            min_bytes: None,
            extension_group: None,
            large_file_sort_by: None,
            software_category: None,
            software_sort_by: None,
            include_system_software: None,
            audit_action_type: None,
            audit_success: Some(true),
        };
        let audit_res = export_report_to_path(&state, &audit_req, &audit_csv_path).unwrap();
        assert_eq!(audit_res.row_count, 1);
        let audit_csv =
            String::from_utf8(fs::read(&audit_csv_path).unwrap()[3..].to_vec()).unwrap();
        assert!(audit_csv.contains("'+SUM(1,1)"));
        assert!(audit_csv.contains("%USERPROFILE%\\AppData\\Local\\npm-cache"));
        assert!(!audit_csv.contains("Alice"));

        // 5. ExplorerTree & SnapshotDiff exports
        let tree_json_path = sandbox.join("tree.json");
        let tree_req = ExportReportRequest {
            kind: ExportReportKind::ExplorerTree,
            format: ExportReportFormat::Json,
            redact_user_profile: true,
            volume: Some("C:".to_string()),
            root_path_hash: None,
            base_snapshot_id: None,
            target_snapshot_id: None,
            risk_filter: Some(ExplorerRiskFilter::Safe),
            query: None,
            min_bytes: None,
            extension_group: None,
            large_file_sort_by: None,
            software_category: None,
            software_sort_by: None,
            include_system_software: None,
            audit_action_type: None,
            audit_success: None,
        };
        let tree_res = export_report_to_path(&state, &tree_req, &tree_json_path).unwrap();
        assert_eq!(tree_res.row_count, 1);
        let tree_json_text = fs::read_to_string(&tree_json_path).unwrap();
        let tree_parsed: Value = serde_json::from_str(&tree_json_text).unwrap();
        assert_eq!(
            tree_parsed["rows"][0]["full_path"],
            r"%USERPROFILE%\AppData\Local\npm-cache"
        );
        assert!(!tree_json_text.contains("Alice"));

        let snap = state.create_snapshot("C:", "baseline", false).unwrap();
        let diff_md_path = sandbox.join("diff.md");
        let diff_req = ExportReportRequest {
            kind: ExportReportKind::SnapshotDiff,
            format: ExportReportFormat::Markdown,
            redact_user_profile: true,
            volume: Some("C:".to_string()),
            root_path_hash: None,
            base_snapshot_id: Some(snap.meta.id),
            target_snapshot_id: None,
            risk_filter: None,
            query: None,
            min_bytes: None,
            extension_group: None,
            large_file_sort_by: None,
            software_category: None,
            software_sort_by: None,
            include_system_software: None,
            audit_action_type: None,
            audit_success: None,
        };
        let diff_res = export_report_to_path(&state, &diff_req, &diff_md_path).unwrap();
        assert!(diff_res.bytes_written > 0);
        let diff_md = fs::read_to_string(&diff_md_path).unwrap();
        assert!(diff_md.contains("# DiskPulse 诊断报告 — 快照增长对比 Diff"));

        // 6. Reject UNC path and illegal extension
        let unc_err = export_report_to_path(
            &state,
            &audit_req,
            Path::new(r"\\fileserver\share\report.csv"),
        )
        .unwrap_err();
        assert_eq!(unc_err.code, "invalid_target_path");

        let bad_ext =
            export_report_to_path(&state, &audit_req, &sandbox.join("report.exe")).unwrap_err();
        assert_eq!(bad_ext.code, "invalid_target_path");

        let mismatched_ext =
            export_report_to_path(&state, &audit_req, &sandbox.join("report.json")).unwrap_err();
        assert_eq!(mismatched_ext.code, "invalid_target_path");

        drop(state);
        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn desktop_state_get_software_icons_enforces_batch_cap_and_ignores_unknown_or_unc_ids() {
        let (state, sandbox) = build_sandbox_state("icons_batch");
        // Empty input returns empty map without errors
        assert!(state.get_software_icons("C:", &[]).unwrap().is_empty());

        // Over 40 IDs + unknown IDs + arbitrary path injection attempt must NEVER error or leak paths
        let mut ids: Vec<String> = (0..55).map(|i| format!("win32:missing-{i}")).collect();
        ids.push(r"C:\Windows\explorer.exe".to_string());
        ids.push(r"\\fileserver\share\evil.exe".to_string());
        let map = state.get_software_icons("C:", &ids).unwrap();
        assert!(map.is_empty());

        // Unscanned volume returns empty map cleanly without breaking UI
        assert!(state
            .get_software_icons("Z:", &["win32:cursor".to_string()])
            .unwrap()
            .is_empty());

        drop(state);
        let _ = fs::remove_dir_all(&sandbox);
    }
}
