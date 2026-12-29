//! Formatting, path redaction (`--redact-paths`), and symlink-safe output writing for `diskpulse-cli.exe`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use core_actions::is_reparse_point;
use core_rules::{redact_embedded_paths_in_text, redact_user_path, EnvContext};
use serde::{Deserialize, Serialize};

use crate::agent_inspect::{
    PageInfoDto, PrivacyInfoDto, RuleEngineStatusDto, ScanQualityDto, SourceInfoDto,
};
use crate::args::{OutputFormat, PreflightProfile};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PreflightSafeCacheItem {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    pub rule_name: String,
    pub category: String,
    pub origin: serde_json::Value,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub requires_elevation: bool,
    #[serde(default)]
    pub rule_children_only: bool,
    #[serde(default)]
    pub guard_children_only: bool,
    #[serde(default)]
    pub children_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explain_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explain_impact: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recommended_actions: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightDormantItem {
    pub artifact_path: String,
    pub project_root_path: String,
    pub ecosystem: String,
    /// Confidence that this directory matches a build-artifact pattern (`high` | `medium` | `low`).
    pub detection_confidence: String,
    /// Confidence in the project's last-activity timestamp (`high` | `low`).
    pub activity_confidence: String,
    pub activity_time_source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_activity_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_file_mtime_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_dir_mtime_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days_since_activity: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub degrade_reasons: Vec<String>,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub has_shared_hardlinks: bool,
    pub shared_hardlink_file_count: u64,
    pub primary_shared_allocated_bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_markers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_lockfile: Option<bool>,
    pub folded_nested_count: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightDuplicateMemberItem {
    pub path: String,
    pub logical_bytes: u64,
    pub own_allocated_bytes: u64,
    pub modified_time_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frn: Option<String>,
    pub hard_link_count: Option<u16>,
    pub is_policy_primary: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightDuplicateGroupItem {
    /// `true` only when `--verify-duplicate-hashes` explicitly read file bytes and verified SHA-256.
    /// `false` for pure-metadata same-size candidate groups (`file_contents_read == false`).
    pub identity_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub retention_policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_path: Option<String>,
    pub member_count: usize,
    pub logical_bytes: u64,
    pub total_physical_bytes: u64,
    pub wasted_physical_bytes: u64,
    pub members: Vec<PreflightDuplicateMemberItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightAiVenvEnvItem {
    pub venv_path: String,
    pub project_root_path: String,
    pub total_venv_bytes: u64,
    pub heavy_ai_libs_bytes: u64,
    pub matched_libraries: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightAiVenvDuplicationDto {
    pub env_count: usize,
    pub total_venv_bytes: u64,
    pub total_heavy_ai_libs_bytes: u64,
    pub estimated_redundant_ai_libs_bytes: u64,
    pub environments: Vec<PreflightAiVenvEnvItem>,
    pub recommendation: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PreflightReport {
    pub schema_version: u32,
    pub volume: String,
    pub profile: PreflightProfile,
    pub tree_source: String,
    pub source: SourceInfoDto,
    pub privacy: PrivacyInfoDto,
    pub rule_engine: RuleEngineStatusDto,
    pub scan_quality: ScanQualityDto,
    pub read_only: bool,
    pub paths_redacted: bool,
    pub file_contents_read: bool,
    pub duplicate_hashes_verified: bool,
    pub total_files: u64,
    pub total_dirs: u64,
    pub file_allocated_bytes: u64,
    pub safe_cache_count: usize,
    pub safe_cache_bytes: u64,
    pub safe_cache_page: PageInfoDto,
    pub safe_cache_items: Vec<PreflightSafeCacheItem>,
    pub dormant_count: usize,
    pub dormant_high_conf_count: usize,
    pub dormant_bytes: u64,
    pub dormant_page: PageInfoDto,
    pub dormant_items: Vec<PreflightDormantItem>,
    pub duplicate_group_count: usize,
    pub duplicate_wasted_bytes: u64,
    pub duplicate_already_hardlinked_skipped: u64,
    pub duplicate_page: PageInfoDto,
    pub duplicate_groups: Vec<PreflightDuplicateGroupItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_venv_duplication: Option<PreflightAiVenvDuplicationDto>,
    pub warnings: Vec<String>,
}

fn redact_json_value(
    val: serde_json::Value,
    env: &EnvContext,
    user_profile: Option<&str>,
) -> serde_json::Value {
    match val {
        serde_json::Value::String(s) => {
            let p = redact_path(&s, env, user_profile);
            serde_json::Value::String(redact_embedded_paths_in_text(&p, env))
        }
        serde_json::Value::Array(arr) => serde_json::Value::Array(
            arr.into_iter()
                .map(|v| redact_json_value(v, env, user_profile))
                .collect(),
        ),
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.into_iter()
                .map(|(k, v)| (k, redact_json_value(v, env, user_profile)))
                .collect(),
        ),
        other => other,
    }
}

impl PreflightReport {
    /// Applies `%USERPROFILE%` redaction to every path inside the report when `--redact-paths` is set.
    pub fn redact_paths_with_env(&mut self, env: &EnvContext, user_profile: Option<&str>) {
        self.paths_redacted = true;
        self.privacy.paths_redacted = true;
        let mut text_env = env.clone();
        if let Some(profile) = user_profile.map(str::trim).filter(|s| !s.is_empty()) {
            if text_env.get("USERPROFILE").is_none() {
                text_env.set("USERPROFILE", profile);
            }
        }
        if let Some(raw_dir) = self.tree_source.strip_prefix("walk_dir:") {
            self.tree_source =
                format!("walk_dir:{}", redact_path(raw_dir, &text_env, user_profile));
        } else {
            self.tree_source = redact_embedded_paths_in_text(&self.tree_source, &text_env);
        }
        self.source.detail = self.tree_source.clone();
        for item in &mut self.safe_cache_items {
            item.path = redact_path(&item.path, &text_env, user_profile);
            item.origin = redact_json_value(item.origin.clone(), &text_env, user_profile);
            if let Some(ref mut s) = item.explain_summary {
                *s = redact_embedded_paths_in_text(s, &text_env);
            }
            if let Some(ref mut s) = item.explain_impact {
                *s = redact_embedded_paths_in_text(s, &text_env);
            }
            item.recommended_actions = item
                .recommended_actions
                .drain(..)
                .map(|v| redact_json_value(v, &text_env, user_profile))
                .collect();
        }
        for item in &mut self.dormant_items {
            item.artifact_path = redact_path(&item.artifact_path, &text_env, user_profile);
            item.project_root_path = redact_path(&item.project_root_path, &text_env, user_profile);
            for w in &mut item.warnings {
                *w = redact_embedded_paths_in_text(w, &text_env);
            }
        }
        for group in &mut self.duplicate_groups {
            if let Some(ref mut primary) = group.primary_path {
                *primary = redact_path(primary, &text_env, user_profile);
            }
            for member in &mut group.members {
                member.path = redact_path(&member.path, &text_env, user_profile);
                if let Some(ref mut r) = member.retention_reason {
                    *r = redact_embedded_paths_in_text(r, &text_env);
                }
            }
        }
        if let Some(ref mut venv_dup) = self.ai_venv_duplication {
            for env_item in &mut venv_dup.environments {
                env_item.venv_path = redact_path(&env_item.venv_path, &text_env, user_profile);
                env_item.project_root_path =
                    redact_path(&env_item.project_root_path, &text_env, user_profile);
            }
        }
        for warning in &mut self.warnings {
            *warning = redact_embedded_paths_in_text(warning, &text_env);
        }
        for warning in &mut self.rule_engine.warnings {
            *warning = redact_embedded_paths_in_text(warning, &text_env);
        }
        if let Some(ref mut err) = self.rule_engine.error {
            *err = redact_embedded_paths_in_text(err, &text_env);
        }
    }
}

pub fn redact_path(raw: &str, env: &EnvContext, user_profile: Option<&str>) -> String {
    let mut out = redact_user_path(raw, env);
    if let Some(profile) = user_profile.map(str::trim).filter(|s| !s.is_empty()) {
        let norm_profile = profile
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_string();
        let norm_out = out.replace('/', "\\");
        if norm_out
            .get(..norm_profile.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(&norm_profile))
        {
            let rest = &norm_out[norm_profile.len()..];
            if rest.is_empty() || rest.starts_with('\\') {
                out = format!("%USERPROFILE%{rest}");
            }
        }
    }
    out
}

pub fn format_preflight_report(
    report: &PreflightReport,
    format: OutputFormat,
    compact_json: bool,
) -> Result<String, String> {
    match format {
        OutputFormat::Json => {
            if compact_json {
                serde_json::to_string(report).map_err(|err| format!("JSON 序列化失败: {err}"))
            } else {
                serde_json::to_string_pretty(report)
                    .map_err(|err| format!("JSON 序列化失败: {err}"))
            }
        }
        OutputFormat::Markdown => Ok(format_preflight_markdown(report)),
        OutputFormat::Table => Ok(format_preflight_table(report)),
    }
}

pub fn format_bytes_human(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let v = bytes as f64;
    if v >= GIB {
        format!("{:.2} GiB", v / GIB)
    } else if v >= MIB {
        format!("{:.2} MiB", v / MIB)
    } else if v >= KIB {
        format!("{:.1} KiB", v / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn format_preflight_markdown(report: &PreflightReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("# DiskPulse 只读预检报告 ({})\n\n", report.volume));
    out.push_str(&format!(
        "- 模式：`{}`（100% 只读 | 内容读取：`{}` | 重复哈希核验：`{}`）\n- 数据来源：`{}`\n- 路径脱敏：`{}`\n- 文件总数：{} | 目录总数：{} | 实占体积：{}（扫描错误跳过：{}）\n\n",
        report.profile.as_str(),
        report.file_contents_read,
        report.duplicate_hashes_verified,
        report.tree_source,
        if report.paths_redacted { "已脱敏" } else { "未脱敏" },
        report.total_files,
        report.total_dirs,
        format_bytes_human(report.file_allocated_bytes),
        report.scan_quality.walk_errors,
    ));

    out.push_str("## 汇总\n\n");
    out.push_str("| 类别 | 数量 | 估计可回收 / 冗余体积 |\n| :--- | ---: | ---: |\n");
    out.push_str(&format!(
        "| 🟢 规则安全缓存 | {} | {} |\n",
        report.safe_cache_count,
        format_bytes_human(report.safe_cache_bytes)
    ));
    out.push_str(&format!(
        "| 💤 休眠项目产物 | {} (识别&活跃双高置信 {}) | {} |\n",
        report.dormant_count,
        report.dormant_high_conf_count,
        format_bytes_human(report.dormant_bytes)
    ));
    out.push_str(&format!(
        "| 📄 重复文件组 | {} ({}, 跳过同 FRN 硬链接 {}) | {} |\n\n",
        report.duplicate_group_count,
        if report.duplicate_hashes_verified {
            "SHA-256 已核验"
        } else {
            "仅同大小元数据候选"
        },
        report.duplicate_already_hardlinked_skipped,
        format_bytes_human(report.duplicate_wasted_bytes)
    ));

    if !report.safe_cache_items.is_empty() {
        out.push_str("## 🟢 规则安全缓存候选 (Top 20)\n\n| 体积 | 分类 | 规则 | 路径 |\n| ---: | :--- | :--- | :--- |\n");
        for item in report.safe_cache_items.iter().take(20) {
            out.push_str(&format!(
                "| {} | {} | {} | `{}` |\n",
                format_bytes_human(item.allocated_bytes),
                item.category,
                item.rule_name.replace('|', "/"),
                item.path.replace('`', "'")
            ));
        }
        out.push('\n');
    }

    if !report.dormant_items.is_empty() {
        out.push_str("## 💤 休眠项目构建产物 (Top 20)\n\n| 体积 | 生态 | 识别/活跃置信度 | 休眠天数 | 路径 |\n| ---: | :--- | :--- | ---: | :--- |\n");
        for item in report.dormant_items.iter().take(20) {
            out.push_str(&format!(
                "| {} | {} | {}/{} | {} | `{}` |\n",
                format_bytes_human(item.allocated_bytes),
                item.ecosystem,
                item.detection_confidence,
                item.activity_confidence,
                item.days_since_activity
                    .map(|d| d.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                item.artifact_path.replace('`', "'")
            ));
        }
        out.push('\n');
    }

    if !report.duplicate_groups.is_empty() {
        out.push_str("## 📄 重复文件组 (Top 20)\n\n| 冗余体积 | 副本数 | 核验状态 | 成员路径示例 |\n| ---: | ---: | :--- | :--- |\n");
        for grp in report.duplicate_groups.iter().take(20) {
            let sample = grp
                .primary_path
                .as_deref()
                .or_else(|| grp.members.first().map(|m| m.path.as_str()))
                .unwrap_or("-");
            out.push_str(&format!(
                "| {} | {} | {} | `{}` |\n",
                format_bytes_human(grp.wasted_physical_bytes),
                grp.member_count,
                if grp.identity_verified {
                    "sha256"
                } else {
                    "size_only"
                },
                sample.replace('`', "'")
            ));
        }
        out.push('\n');
    }

    if let Some(ref venv_dup) = report.ai_venv_duplication {
        out.push_str(&format!(
            "## 🤖 跨项目重复 PyTorch / CUDA 虚拟环境 ({} 个环境，估算重复运行库 {})\n\n| 环境总占 | 重型 AI/CUDA 库 | 代表库 | 环境路径 |\n| ---: | ---: | :--- | :--- |\n",
            venv_dup.env_count,
            format_bytes_human(venv_dup.estimated_redundant_ai_libs_bytes)
        ));
        for env_it in &venv_dup.environments {
            out.push_str(&format!(
                "| {} | {} | {} | `{}` |\n",
                format_bytes_human(env_it.total_venv_bytes),
                format_bytes_human(env_it.heavy_ai_libs_bytes),
                env_it.matched_libraries.join(", "),
                env_it.venv_path.replace('`', "'")
            ));
        }
        out.push_str(&format!("\n> {}\n\n", venv_dup.recommendation));
    }

    if !report.warnings.is_empty() {
        out.push_str("## 提示\n\n");
        for w in &report.warnings {
            out.push_str(&format!("- {w}\n"));
        }
    }
    out
}

fn format_preflight_table(report: &PreflightReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "DiskPulse Preflight [{}] profile={} source={} read_only=true file_contents_read={}\n",
        report.volume,
        report.profile.as_str(),
        report.tree_source,
        report.file_contents_read,
    ));
    out.push_str(&format!(
        "  Files: {} | Dirs: {} | Allocated: {} | WalkErrors: {}\n",
        report.total_files,
        report.total_dirs,
        format_bytes_human(report.file_allocated_bytes),
        report.scan_quality.walk_errors,
    ));
    out.push_str(&format!(
        "  Safe Cache : {:>4} items | {}\n",
        report.safe_cache_count,
        format_bytes_human(report.safe_cache_bytes)
    ));
    out.push_str(&format!(
        "  Dormant    : {:>4} items (high_conf={}) | {}\n",
        report.dormant_count,
        report.dormant_high_conf_count,
        format_bytes_human(report.dormant_bytes)
    ));
    out.push_str(&format!(
        "  Duplicates : {:>4} groups (verified={}, hardlinks_skipped={}) | wasted {}\n",
        report.duplicate_group_count,
        report.duplicate_hashes_verified,
        report.duplicate_already_hardlinked_skipped,
        format_bytes_human(report.duplicate_wasted_bytes)
    ));
    for item in report.safe_cache_items.iter().take(10) {
        out.push_str(&format!(
            "  [safe]    {:>10}  [{}] {}\n",
            format_bytes_human(item.allocated_bytes),
            item.category,
            item.path
        ));
    }
    for item in report.dormant_items.iter().take(10) {
        out.push_str(&format!(
            "  [dormant] {:>10}  [{}|det={}|act={}] {}\n",
            format_bytes_human(item.allocated_bytes),
            item.ecosystem,
            item.detection_confidence,
            item.activity_confidence,
            item.artifact_path
        ));
    }
    for grp in report.duplicate_groups.iter().take(10) {
        let sample = grp
            .primary_path
            .as_deref()
            .or_else(|| grp.members.first().map(|m| m.path.as_str()))
            .unwrap_or("-");
        out.push_str(&format!(
            "  [dup]     {:>10}  ({} copies, verified={}, sample={})\n",
            format_bytes_human(grp.wasted_physical_bytes),
            grp.member_count,
            grp.identity_verified,
            sample
        ));
    }
    if let Some(ref venv_dup) = report.ai_venv_duplication {
        out.push_str(&format!(
            "  AI .venv   : {:>4} envs | total {} | redundant torch/cuda ~{}\n",
            venv_dup.env_count,
            format_bytes_human(venv_dup.total_venv_bytes),
            format_bytes_human(venv_dup.estimated_redundant_ai_libs_bytes)
        ));
    }
    for w in &report.warnings {
        out.push_str(&format!("  [warn] {w}\n"));
    }
    out
}

/// Structured error distinguishing security/policy denials (exit code `3`) from plain I/O
/// failures (exit code `1`) when writing `--output` reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafeOutputError {
    PolicyDenied(String),
    Io(String),
}

impl SafeOutputError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::PolicyDenied(_) => core_actions::autopilot_exit_codes::POLICY_OR_GUARD_DENIED,
            Self::Io(_) => core_actions::autopilot_exit_codes::INTERNAL_ERROR,
        }
    }
}

impl std::fmt::Display for SafeOutputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PolicyDenied(m) | Self::Io(m) => f.write_str(m),
        }
    }
}

/// Returns `true` if a path component's stem (before the first `.`) is a Windows reserved DOS
/// device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1..=9`, `LPT1..=9`).
fn is_windows_reserved_device_name(component: &str) -> bool {
    let trimmed = component.trim_end_matches(['.', ' ']);
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn validate_output_path_syntax(path: &Path) -> Result<(), SafeOutputError> {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SafeOutputError::PolicyDenied(
            "安全拒绝空的输出路径".to_string(),
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(SafeOutputError::PolicyDenied(
            "安全拒绝包含控制字符的输出路径".to_string(),
        ));
    }
    let normalized_slashes = trimmed.replace('/', "\\");
    if normalized_slashes.starts_with(r"\\.\")
        || normalized_slashes.starts_with(r"\\?\")
        || normalized_slashes.starts_with(r"\\")
    {
        return Err(SafeOutputError::PolicyDenied(format!(
            "安全拒绝 UNC 或 Windows 设备路径作为输出目标: '{}'",
            path.display()
        )));
    }

    for comp in path.components() {
        if let std::path::Component::Normal(os_seg) = comp {
            let seg = os_seg.to_string_lossy();
            if seg.ends_with('.') || seg.ends_with(' ') {
                return Err(SafeOutputError::PolicyDenied(format!(
                    "安全拒绝尾点或尾空格非法 Windows 路径段 '{seg}'"
                )));
            }
            if is_windows_reserved_device_name(&seg) {
                return Err(SafeOutputError::PolicyDenied(format!(
                    "安全拒绝 Windows 保留设备名输出路径: '{}'",
                    path.display()
                )));
            }
            if seg.contains(':') {
                return Err(SafeOutputError::PolicyDenied(format!(
                    "安全拒绝包含 NTFS ADS 冒号的输出路径段 '{seg}'"
                )));
            }
        }
    }

    let Some(file_name) = path.file_name() else {
        return Err(SafeOutputError::PolicyDenied(format!(
            "输出路径 '{}' 缺少有效文件名",
            path.display()
        )));
    };
    let name_str = file_name.to_string_lossy();
    if name_str.is_empty() || is_windows_reserved_device_name(&name_str) {
        return Err(SafeOutputError::PolicyDenied(format!(
            "安全拒绝 Windows 保留设备名输出文件: '{}'",
            path.display()
        )));
    }
    Ok(())
}

/// Fail-closed check: returns `Err(PolicyDenied)` if `p` exists and is a symlink/reparse point OR
/// if Win32 reparse inspection fails (`unwrap_or(true)`).
fn ensure_existing_path_not_reparse(
    p: &Path,
    label: &str,
) -> Result<Option<fs::Metadata>, SafeOutputError> {
    match fs::symlink_metadata(p) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || is_reparse_point(p).unwrap_or(true) {
                return Err(SafeOutputError::PolicyDenied(format!(
                    "安全拒绝穿越或写入符号链接/重解析点 ({label}): '{}'",
                    p.display()
                )));
            }
            Ok(Some(meta))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(SafeOutputError::PolicyDenied(format!(
            "无法安全核验 {label} '{}' 元数据（Fail-Closed 拒绝）: {err}",
            p.display()
        ))),
    }
}

/// Safely writes UTF-8 output to `path`, blocking UNC / device paths / Windows reserved device
/// names, checking EVERY existing ancestor directory up to the volume root for Junctions/symlinks
/// (fail-closed), canonicalizing the parent directory before opening, and re-verifying non-reparse
/// after opening.
pub fn write_output_file_safely(path: &Path, content: &str) -> Result<(), SafeOutputError> {
    validate_output_path_syntax(path)?;

    let abs_path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|err| SafeOutputError::Io(format!("获取当前工作目录失败: {err}")))?
            .join(path)
    };

    // 1. Walk EVERY existing ancestor directory up to the volume root; fail closed on any
    //    Junction / symlink or metadata inspection error.
    let mut cursor = abs_path.parent();
    while let Some(dir) = cursor {
        if dir.parent().is_none() {
            break;
        }
        ensure_existing_path_not_reparse(dir, "祖先目录")?;
        cursor = dir.parent();
    }

    // 2. Check target leaf itself before creating/opening.
    if let Some(meta) = ensure_existing_path_not_reparse(&abs_path, "输出目标")? {
        if meta.is_dir() {
            return Err(SafeOutputError::PolicyDenied(format!(
                "输出路径 '{}' 是目录而非文件",
                path.display()
            )));
        }
    }

    // 3. Create missing parent directories safely and canonicalize the verified parent directory.
    let parent = abs_path.parent().ok_or_else(|| {
        SafeOutputError::PolicyDenied(format!("无法确定输出路径 '{}' 的父目录", path.display()))
    })?;
    if !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent).map_err(|err| {
            SafeOutputError::Io(format!("创建输出目录 '{}' 失败: {err}", parent.display()))
        })?;
        ensure_existing_path_not_reparse(parent, "父目录")?;
    }

    let canon_parent = fs::canonicalize(parent).map_err(|err| {
        SafeOutputError::Io(format!(
            "规范化输出父目录 '{}' 失败: {err}",
            parent.display()
        ))
    })?;
    // Re-check canonicalized parent and its ancestors to defend against TOCTOU.
    let mut canon_cursor = Some(canon_parent.as_path());
    while let Some(dir) = canon_cursor {
        if dir.parent().is_none() {
            break;
        }
        ensure_existing_path_not_reparse(dir, "规范化祖先目录")?;
        canon_cursor = dir.parent();
    }

    let file_name = abs_path.file_name().ok_or_else(|| {
        SafeOutputError::PolicyDenied(format!("输出路径 '{}' 缺少文件名", path.display()))
    })?;
    let safe_target = canon_parent.join(file_name);
    if let Some(meta) = ensure_existing_path_not_reparse(&safe_target, "规范化输出目标")? {
        if meta.is_dir() {
            return Err(SafeOutputError::PolicyDenied(format!(
                "输出路径 '{}' 是目录而非文件",
                safe_target.display()
            )));
        }
    }

    // Atomic write via sibling temp file + rename so mid-write I/O failures never leave a
    // truncated or corrupted output file (e.g. an existing plan.json).
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(
        ".{}.diskpulse-tmp-{}-{nonce}",
        file_name.to_string_lossy(),
        std::process::id()
    );
    let tmp_path = canon_parent.join(tmp_name);
    ensure_existing_path_not_reparse(&tmp_path, "临时输出目标")?;

    let write_res = (|| -> Result<(), SafeOutputError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|err| {
                SafeOutputError::Io(format!("创建临时输出文件 '{}' 失败: {err}", path.display()))
            })?;
        ensure_existing_path_not_reparse(&tmp_path, "已打开临时输出目标")?;
        file.write_all(content.as_bytes()).map_err(|err| {
            SafeOutputError::Io(format!("写入输出文件 '{}' 失败: {err}", path.display()))
        })?;
        file.sync_all().map_err(|err| {
            SafeOutputError::Io(format!("落盘输出文件 '{}' 失败: {err}", path.display()))
        })?;
        drop(file);

        // Re-verify destination is still not a reparse point right before atomic replacement.
        if let Some(meta) = ensure_existing_path_not_reparse(&safe_target, "规范化输出目标")?
        {
            if meta.is_dir() {
                return Err(SafeOutputError::PolicyDenied(format!(
                    "输出路径 '{}' 是目录而非文件",
                    safe_target.display()
                )));
            }
        }
        fs::rename(&tmp_path, &safe_target).map_err(|err| {
            SafeOutputError::Io(format!("替换输出文件 '{}' 失败: {err}", path.display()))
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

/// Safely reads a UTF-8 input file (such as `apply --plan-file`) after rejecting UNC/device paths,
/// checking EVERY existing ancestor directory and the leaf file for symlinks/Junctions/reparse
/// points (fail-closed), canonicalizing the verified parent directory, enforcing `max_bytes`, and
/// re-verifying the leaf non-reparse invariant after opening.
pub fn read_input_file_safely(path: &Path, max_bytes: u64) -> Result<String, SafeOutputError> {
    validate_output_path_syntax(path)?;

    let abs_path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|err| SafeOutputError::Io(format!("获取当前工作目录失败: {err}")))?
            .join(path)
    };

    let mut cursor = abs_path.parent();
    while let Some(dir) = cursor {
        if dir.parent().is_none() {
            break;
        }
        ensure_existing_path_not_reparse(dir, "祖先目录")?;
        cursor = dir.parent();
    }

    let Some(meta) = ensure_existing_path_not_reparse(&abs_path, "输入文件")? else {
        return Err(SafeOutputError::Io(format!(
            "输入文件 '{}' 不存在或无法访问",
            path.display()
        )));
    };
    if !meta.is_file() {
        return Err(SafeOutputError::PolicyDenied(format!(
            "安全门禁拒绝：输入路径 '{}' 不是普通文件",
            path.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(SafeOutputError::PolicyDenied(format!(
            "安全门禁拒绝：输入文件超过 {max_bytes} 字节上限"
        )));
    }

    let parent = abs_path.parent().ok_or_else(|| {
        SafeOutputError::PolicyDenied(format!("无法确定输入路径 '{}' 的父目录", path.display()))
    })?;
    let canon_parent = fs::canonicalize(parent).map_err(|err| {
        SafeOutputError::Io(format!(
            "规范化输入父目录 '{}' 失败: {err}",
            parent.display()
        ))
    })?;
    let mut canon_cursor = Some(canon_parent.as_path());
    while let Some(dir) = canon_cursor {
        if dir.parent().is_none() {
            break;
        }
        ensure_existing_path_not_reparse(dir, "规范化祖先目录")?;
        canon_cursor = dir.parent();
    }

    let file_name = abs_path.file_name().ok_or_else(|| {
        SafeOutputError::PolicyDenied(format!("输入路径 '{}' 缺少文件名", path.display()))
    })?;
    let safe_target = canon_parent.join(file_name);
    let Some(safe_meta) = ensure_existing_path_not_reparse(&safe_target, "规范化输入文件")?
    else {
        return Err(SafeOutputError::Io(format!(
            "输入文件 '{}' 不存在或无法访问",
            path.display()
        )));
    };
    if !safe_meta.is_file() {
        return Err(SafeOutputError::PolicyDenied(format!(
            "安全门禁拒绝：输入路径 '{}' 不是普通文件",
            safe_target.display()
        )));
    }
    if safe_meta.len() > max_bytes {
        return Err(SafeOutputError::PolicyDenied(format!(
            "安全门禁拒绝：输入文件超过 {max_bytes} 字节上限"
        )));
    }

    let raw = fs::read_to_string(&safe_target).map_err(|err| {
        SafeOutputError::Io(format!("读取输入文件 '{}' 失败: {err}", path.display()))
    })?;
    if raw.len() as u64 > max_bytes {
        return Err(SafeOutputError::PolicyDenied(format!(
            "安全门禁拒绝：输入文件超过 {max_bytes} 字节上限"
        )));
    }
    ensure_existing_path_not_reparse(&safe_target, "已读取输入文件")?;
    Ok(raw)
}
