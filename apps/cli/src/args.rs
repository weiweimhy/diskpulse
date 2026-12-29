//! Zero-dependency argument parser for `diskpulse-cli.exe` (`E6.5b` + Agent-Ready CLI).

use std::fmt;
use std::path::PathBuf;

use core_actions::{autopilot_exit_codes, QuarantineModePolicy};
use core_protocol::SnapshotTrigger;
use serde::{Deserialize, Serialize};

/// Hard cap on the number of target paths in a single `diskpulse-cli plan` / `apply` batch.
pub const MAX_CLI_PLAN_TARGETS: usize = 1024;
/// Hard cap on the number of target paths in a single batch `diskpulse-cli inspect` call.
pub const MAX_CLI_INSPECT_PATHS: usize = 64;
/// Hard cap on the number of root paths in a single batch `diskpulse-cli tree` call.
pub const MAX_CLI_TREE_PATHS: usize = 64;

/// Progressive disclosure level for read-only inspection commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetailLevel {
    Compact,
    Standard,
    Full,
}

impl DetailLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compact => "compact",
            Self::Standard => "standard",
            Self::Full => "full",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, CliParseError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "compact" | "brief" => Ok(Self::Compact),
            "standard" | "default" => Ok(Self::Standard),
            "full" | "all" => Ok(Self::Full),
            other => Err(CliParseError::invalid_args(format!(
                "无效 --detail 值 '{other}'，仅支持 compact | standard | full"
            ))),
        }
    }
}

/// Optional metadata/evidence sections that can be explicitly expanded via `--include`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncludeSection {
    Filesystem,
    Rules,
    Attribution,
    Profile,
    Children,
    Paths,
    Members,
    Activity,
    AgeBuckets,
}

impl IncludeSection {
    pub fn parse_list(raw: &str) -> Result<Vec<Self>, CliParseError> {
        let mut out = Vec::new();
        for token in raw.split(',') {
            let trimmed = token.trim().to_ascii_lowercase();
            if trimmed.is_empty() {
                continue;
            }
            let sec = match trimmed.as_str() {
                "filesystem" | "fs" => Self::Filesystem,
                "rules" | "rule" => Self::Rules,
                "attribution" | "software" => Self::Attribution,
                "profile" | "extensions" => Self::Profile,
                "children" | "entries" => Self::Children,
                "paths" | "path" => Self::Paths,
                "members" | "member" => Self::Members,
                "activity" | "dormant" => Self::Activity,
                "age_buckets" | "age-buckets" | "age" => Self::AgeBuckets,
                other => {
                    return Err(CliParseError::invalid_args(format!(
                        "无效 --include 分段 '{other}'，仅支持 filesystem | rules | attribution | profile | children | paths | members | activity | age_buckets"
                    )));
                }
            };
            if !out.contains(&sec) {
                out.push(sec);
            }
        }
        Ok(out)
    }
}

/// Retention heuristic for duplicate file preflight (`manual` by default so CLI does not decide primary).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliDuplicateRetentionPolicy {
    KeepOldest,
    KeepNewest,
    KeepShortest,
    KeepOutsideDownloads,
    Manual,
}

impl CliDuplicateRetentionPolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KeepOldest => "keep_oldest",
            Self::KeepNewest => "keep_newest",
            Self::KeepShortest => "keep_shortest",
            Self::KeepOutsideDownloads => "keep_outside_downloads",
            Self::Manual => "manual",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, CliParseError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "keep-oldest" | "keep_oldest" | "oldest" => Ok(Self::KeepOldest),
            "keep-newest" | "keep_newest" | "newest" => Ok(Self::KeepNewest),
            "keep-shortest" | "keep_shortest" | "shortest" => Ok(Self::KeepShortest),
            "keep-outside-downloads" | "keep_outside_downloads" | "outside-downloads" => {
                Ok(Self::KeepOutsideDownloads)
            }
            "manual" | "none" => Ok(Self::Manual),
            other => Err(CliParseError::invalid_args(format!(
                "无效 --retention-policy 值 '{other}'，仅支持 manual | keep-oldest | keep-newest | keep-shortest | keep-outside-downloads"
            ))),
        }
    }

    pub fn to_core(self) -> core_rules::DuplicateRetentionPolicy {
        match self {
            Self::KeepOldest => core_rules::DuplicateRetentionPolicy::KeepOldest,
            Self::KeepNewest => core_rules::DuplicateRetentionPolicy::KeepNewest,
            Self::KeepShortest => core_rules::DuplicateRetentionPolicy::KeepShortestPath,
            Self::KeepOutsideDownloads => {
                core_rules::DuplicateRetentionPolicy::KeepOutsideDownloads
            }
            Self::Manual => core_rules::DuplicateRetentionPolicy::Manual,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreflightProfile {
    SafeCache,
    Dormant,
    Duplicates,
    All,
}

impl PreflightProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SafeCache => "safe-cache",
            Self::Dormant => "dormant",
            Self::Duplicates => "duplicates",
            Self::All => "all",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, CliParseError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "safe-cache" | "safe_cache" => Ok(Self::SafeCache),
            "dormant" => Ok(Self::Dormant),
            "duplicates" => Ok(Self::Duplicates),
            "all" => Ok(Self::All),
            other => Err(CliParseError::invalid_args(format!(
                "无效 --profile 值 '{other}'，仅支持 safe-cache | dormant | duplicates | all"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputFormat {
    Json,
    Markdown,
    Table,
}

impl OutputFormat {
    pub fn parse(raw: &str) -> Result<Self, CliParseError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "markdown" | "md" => Ok(Self::Markdown),
            "table" => Ok(Self::Table),
            other => Err(CliParseError::invalid_args(format!(
                "无效 --format 值 '{other}'，仅支持 json | markdown | table"
            ))),
        }
    }
}

/// Output format supported by `diskpulse-cli report` (adds SARIF 2.1.0 for CI / security / audit tooling).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportFormat {
    Markdown,
    Json,
    Sarif,
    Table,
}

impl ReportFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Markdown => "markdown",
            Self::Json => "json",
            Self::Sarif => "sarif",
            Self::Table => "table",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, CliParseError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "markdown" | "md" => Ok(Self::Markdown),
            "json" => Ok(Self::Json),
            "sarif" | "sarif2" | "sarif-json" => Ok(Self::Sarif),
            "table" => Ok(Self::Table),
            other => Err(CliParseError::invalid_args(format!(
                "无效 report --format 值 '{other}'，仅支持 markdown | json | sarif | table"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliRiskFilter {
    Safe,
    Command,
    Migrate,
    Forbidden,
    Unknown,
}

impl CliRiskFilter {
    pub fn parse(raw: &str) -> Result<Self, CliParseError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "safe" => Ok(Self::Safe),
            "command" => Ok(Self::Command),
            "migrate" => Ok(Self::Migrate),
            "forbidden" => Ok(Self::Forbidden),
            "unknown" => Ok(Self::Unknown),
            other => Err(CliParseError::invalid_args(format!(
                "无效 --risk 值 '{other}'，仅支持 safe | command | migrate | forbidden | unknown"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Safe => "safe",
            Self::Command => "command",
            Self::Migrate => "migrate",
            Self::Forbidden => "forbidden",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineStatusFilter {
    Active,
    Restored,
    Purged,
    All,
}

impl QuarantineStatusFilter {
    pub fn parse(raw: &str) -> Result<Self, CliParseError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "active" => Ok(Self::Active),
            "restored" => Ok(Self::Restored),
            "purged" => Ok(Self::Purged),
            "all" => Ok(Self::All),
            other => Err(CliParseError::invalid_args(format!(
                "无效 --status 值 '{other}'，仅支持 active | restored | purged | all"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliPlanActionKind {
    Quarantine,
    Dehydrate,
}

impl CliPlanActionKind {
    pub fn parse(raw: &str) -> Result<Self, CliParseError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "quarantine" => Ok(Self::Quarantine),
            "dehydrate" | "onedrive-dehydrate" | "onedrive_dehydrate" => Ok(Self::Dehydrate),
            "delete" | "direct-delete" | "direct_delete" | "rm" | "purge" => {
                Err(CliParseError::policy_denied(
                    "安全门禁拒绝：CLI 严禁直接永久删除（仅允许 quarantine 诚实隔离区或 dehydrate OneDrive 官方脱水）",
                ))
            }
            other => Err(CliParseError::invalid_args(format!(
                "无效 --action 值 '{other}'，仅支持 quarantine | dehydrate"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Quarantine => "quarantine",
            Self::Dehydrate => "dehydrate",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreeSourceArgs {
    /// Default: try `DiskPulseService` read-only Named Pipe (zero UAC); exit 4 if unavailable.
    ServicePreferred,
    /// Load latest pruned snapshot for the target volume from `<data_dir>/diskpulse.db`.
    FromSnapshot,
    /// Normal-privilege parallel filesystem walk over `<volume>\`.
    Fallback,
    /// Deterministic sandbox directory walk (primarily for offline testing/diagnostics).
    WalkDir(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    Help(Option<String>),
    Version,
    // Agent-ready read-only inspection commands
    Summary(SummaryArgs),
    Report(ReportArgs),
    Tree(TreeArgs),
    Hotspots(HotspotsArgs),
    Inspect(InspectArgs),
    LargeFiles(LargeFilesArgs),
    Software(SoftwareArgs),
    Snapshots(SnapshotsArgs),
    SnapshotCreate(SnapshotCreateArgs),
    Diff(DiffArgs),
    QuarantineList(QuarantineListArgs),
    QuarantinePurge(QuarantinePurgeArgs),
    QuarantineGc(QuarantineGcArgs),
    // Agent-ready two-stage controlled plan & apply commands
    Plan(PlanArgs),
    Apply(ApplyArgs),
    // V1.8 autopilot / preflight / playbook commands
    Preflight(PreflightArgs),
    ScheduleList(ScheduleListArgs),
    ScheduleShow(ScheduleShowArgs),
    ScheduleValidate(ScheduleValidateArgs),
    ScheduleRun(ScheduleRunArgs),
    PlaybookList(PlaybookListArgs),
    PlaybookValidate(PlaybookValidateArgs),
    PlaybookPreview(PlaybookPreviewArgs),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryArgs {
    pub volume: String,
    pub tree_source: TreeSourceArgs,
    pub top: usize,
    pub detail: DetailLevel,
    pub include: Vec<IncludeSection>,
    pub format: OutputFormat,
    pub compact_json: bool,
    pub redact_paths: bool,
    pub output: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub rules_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportArgs {
    pub volume: String,
    pub tree_source: TreeSourceArgs,
    pub format: ReportFormat,
    pub compact_json: bool,
    /// Defaults to `true` so shareable health cards and SARIF reports automatically hide personal usernames.
    pub redact_paths: bool,
    pub top: usize,
    pub min_size_mb: u64,
    pub min_dormant_days: u32,
    pub min_dup_mb: u64,
    pub include_system: bool,
    pub output: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub rules_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeArgs {
    pub volume: String,
    pub paths: Vec<String>,
    pub depth: usize,
    pub depth_explicit: bool,
    pub min_size_mb: u64,
    pub limit: usize,
    pub offset: usize,
    pub risk_filter: Option<CliRiskFilter>,
    pub older_than_ms: Option<i64>,
    pub detail: DetailLevel,
    pub include: Vec<IncludeSection>,
    pub tree_source: TreeSourceArgs,
    pub format: OutputFormat,
    pub compact_json: bool,
    pub redact_paths: bool,
    pub output: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub rules_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotspotsArgs {
    pub volume: String,
    pub path: Option<String>,
    pub min_size_mb: u64,
    pub limit: usize,
    pub offset: usize,
    pub risk_filter: Option<CliRiskFilter>,
    pub older_than_ms: Option<i64>,
    pub detail: DetailLevel,
    pub include: Vec<IncludeSection>,
    pub tree_source: TreeSourceArgs,
    pub format: OutputFormat,
    pub compact_json: bool,
    pub redact_paths: bool,
    pub output: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub rules_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectArgs {
    pub paths: Vec<String>,
    pub volume: Option<String>,
    pub check_locks: bool,
    pub probe_signatures: bool,
    pub older_than_ms: Option<i64>,
    pub detail: DetailLevel,
    pub include: Vec<IncludeSection>,
    pub top_extensions: usize,
    pub subdir_limit: usize,
    pub children_limit: usize,
    pub tree_source: TreeSourceArgs,
    pub format: OutputFormat,
    pub compact_json: bool,
    pub redact_paths: bool,
    pub output: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub rules_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LargeFilesArgs {
    pub volume: String,
    pub path: Option<String>,
    pub min_size_mb: u64,
    pub limit: usize,
    pub offset: usize,
    pub extensions: Vec<String>,
    pub older_than_ms: Option<i64>,
    pub detail: DetailLevel,
    pub include: Vec<IncludeSection>,
    pub tree_source: TreeSourceArgs,
    pub format: OutputFormat,
    pub compact_json: bool,
    pub redact_paths: bool,
    pub output: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub rules_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftwareArgs {
    pub volume: String,
    pub search: Option<String>,
    pub limit: usize,
    pub offset: usize,
    pub path_limit: Option<usize>,
    pub detail: DetailLevel,
    pub include: Vec<IncludeSection>,
    pub tree_source: TreeSourceArgs,
    pub format: OutputFormat,
    pub compact_json: bool,
    pub redact_paths: bool,
    pub output: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub rules_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotsArgs {
    pub volume: Option<String>,
    pub limit: usize,
    pub offset: usize,
    pub format: OutputFormat,
    pub compact_json: bool,
    pub data_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotCreateArgs {
    pub volume: String,
    pub label: Option<String>,
    pub is_pinned: bool,
    pub trigger_type: SnapshotTrigger,
    pub keep_unpinned: Option<usize>,
    pub min_file_mb: u64,
    pub tree_source: TreeSourceArgs,
    pub format: OutputFormat,
    pub compact_json: bool,
    pub redact_paths: bool,
    pub output: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffArgs {
    pub volume: String,
    pub base_snapshot_id: Option<String>,
    pub target_snapshot_id: Option<String>,
    pub min_delta_mb: u64,
    pub limit: usize,
    pub offset: usize,
    pub detail: DetailLevel,
    pub include: Vec<IncludeSection>,
    pub tree_source: TreeSourceArgs,
    pub format: OutputFormat,
    pub compact_json: bool,
    pub redact_paths: bool,
    pub output: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub rules_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineListArgs {
    pub volume: Option<String>,
    pub status: QuarantineStatusFilter,
    pub limit: usize,
    pub offset: usize,
    pub format: OutputFormat,
    pub compact_json: bool,
    pub redact_paths: bool,
    pub data_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantinePurgeArgs {
    pub ids: Vec<String>,
    pub all_active: bool,
    pub expired_only: bool,
    pub volume: Option<String>,
    pub confirm_purge_hash: Option<String>,
    /// Defaults to `false` (`--dry-run`). Only `true` when `--execute` is explicitly passed.
    pub execute: bool,
    pub format: OutputFormat,
    pub compact_json: bool,
    pub redact_paths: bool,
    pub data_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineGcArgs {
    pub names: Vec<String>,
    pub all: bool,
    pub volume: Option<String>,
    pub confirm_gc_hash: Option<String>,
    /// Defaults to `false` (`--dry-run`). Only `true` when `--execute` is explicitly passed.
    pub execute: bool,
    pub format: OutputFormat,
    pub compact_json: bool,
    pub redact_paths: bool,
    pub data_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanArgs {
    pub action: CliPlanActionKind,
    pub volume: String,
    pub targets: Vec<String>,
    pub target_file: Option<PathBuf>,
    pub older_than_ms: Option<i64>,
    pub quarantine_drive: Option<String>,
    pub quarantine_policy: QuarantineModePolicy,
    pub format: OutputFormat,
    pub compact_json: bool,
    pub redact_paths: bool,
    pub output: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub rules_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyArgs {
    pub plan_file: PathBuf,
    pub confirm_plan_hash: String,
    /// Defaults to `false` (`--dry-run`). Only `true` when `--execute` is explicitly passed.
    pub execute: bool,
    pub format: OutputFormat,
    pub compact_json: bool,
    pub data_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightArgs {
    pub volume: String,
    pub profile: PreflightProfile,
    pub detail: DetailLevel,
    pub include: Vec<IncludeSection>,
    pub verify_duplicate_hashes: bool,
    pub include_system: bool,
    pub retention_policy: CliDuplicateRetentionPolicy,
    pub min_dormant_days: u32,
    pub min_dup_mb: u64,
    pub limit: usize,
    pub offset: usize,
    pub tree_source: TreeSourceArgs,
    pub format: OutputFormat,
    pub compact_json: bool,
    pub redact_paths: bool,
    pub output: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub rules_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleListArgs {
    pub volume: Option<String>,
    pub enabled_only: bool,
    pub json: bool,
    pub data_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleShowArgs {
    pub id: String,
    pub json: bool,
    pub data_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleValidateArgs {
    pub id: String,
    pub confirm_policy_hash: Option<String>,
    pub json: bool,
    pub data_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleRunArgs {
    pub id: String,
    /// Defaults to `false` (`--dry-run`). Only `true` when `--apply` is explicitly passed.
    pub apply: bool,
    pub confirm_policy_hash: Option<String>,
    pub tree_source: TreeSourceArgs,
    pub json: bool,
    pub data_dir: Option<PathBuf>,
    pub rules_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaybookListArgs {
    pub json: bool,
    pub data_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaybookValidateArgs {
    pub id: String,
    pub json: bool,
    pub data_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaybookPreviewArgs {
    pub id: String,
    pub volume: String,
    pub tree_source: TreeSourceArgs,
    pub json: bool,
    pub data_dir: Option<PathBuf>,
    pub rules_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliParseError {
    pub exit_code: i32,
    pub message: String,
}

impl CliParseError {
    pub fn invalid_args(message: impl Into<String>) -> Self {
        Self {
            exit_code: autopilot_exit_codes::INVALID_ARGS,
            message: message.into(),
        }
    }

    pub fn policy_denied(message: impl Into<String>) -> Self {
        Self {
            exit_code: autopilot_exit_codes::POLICY_OR_GUARD_DENIED,
            message: message.into(),
        }
    }
}

impl fmt::Display for CliParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliParseError {}

pub fn help_text() -> &'static str {
    r#"DiskPulse Agent-Ready 无头命令行工具 (diskpulse-cli · 普通权限 asInvoker)
面向外部 AI Agent（Claude Code / Codex / Antigravity / Cursor 等）与自动化脚本的确定性磁盘勘察、
安全规划与受控治理工具；严禁直接永久删除与任意 Shell 执行。

用法:
  diskpulse-cli <SUBCOMMAND> [OPTIONS]
  diskpulse-cli <SUBCOMMAND> --help
  diskpulse-cli help <SUBCOMMAND>

只读勘察命令（100% 只读，推荐 Agent 传 --json；Schema v2 四层分离：facts / evidence / policy / decision）:
  summary                  卷空间总账、扫描质量（walk_errors/硬链接/云占位符）、规则与未分类分布、快照与隔离区
  report                   导出可分享脱敏“磁盘体检摘要卡”（默认 Markdown + 自动隐藏用户名；支持 json / sarif 2.1.0 / table）
  tree                     按体积降序分层浏览目录树（支持多 --path 批量下钻、--depth、--risk 全树穿透、--older-than、--include age_buckets）
  hotspots                 自动穿透 Users/AppData/Local/Roaming 等结构容器，一步给出全盘真正可治理的 Top N 热点目录
  inspect                  单/批量路径深度取证（可重复 --path 最多 64 个；输出完整元数据、规则/命令模板/归属/画像/年龄分桶与护栏）
  large-files              全盘或指定目录大文件 Top N（支持 --ext、--older-than、物理/逻辑体积、硬链接、云占位符、规则/归属）
  software                 按已安装软件防双计聚合占用（自动合并 Win32/Appx 重复归因、区分多版本 Appx 并分流规则缓存）
  snapshots [list|create]  列出历史快照，或通过 snapshots create 创建剪枝快照（支持 --label/--tag/--pin/--keep-unpinned）
  diff                     对比两份快照或最新快照与当前树的空间增减（附变更节点护栏与规则/归属上下文）
  quarantine list|purge|gc 查看诚实隔离区台账（含磁盘孤儿核对）、清空台账项或回收无台账孤儿目录（默认 --dry-run）
  preflight                一键只读治理预检（默认 100% 纯元数据；休眠/重复默认排除软件安装与系统目录，传 --include-system 放开）

受控两阶段处置命令（仅开放可逆原语：quarantine / dehydrate）:
  plan                     只读生成带黑名单/占用预检与 SHA-256 plan_hash 的处置计划（支持 --target-file 与 --older-than）
  apply                    按 --plan-file 与 --confirm-plan-hash 执行计划（默认 --dry-run，需显式 --execute）

定时治理与自定义剧本命令:
  schedule list|show|validate|run   查看、校验或执行受控定时治理策略
  playbook list|validate|preview    查看、校验或只读预检 <data_dir>/playbooks/*.yaml 剧本
  help [SUBCOMMAND]        显示总帮助或指定子命令专属帮助（等价 `<SUBCOMMAND> --help`）
  --version                显示版本号

通用卷参数与数据源选项（适用于需目录树的命令）:
  --volume <C:> / --drive <C:> / 位置参数 C:   指定目标卷（三者等价）
  (默认数据源)             优先连接 DiskPulseService 只读 Named Pipe（免 UAC，服务未运行返回退出码 4）
  --from-snapshot          从 <data_dir>/diskpulse.db 加载目标卷最新剪枝快照（缺失元数据标为 null 与 unavailable_fields）
  --fallback               普通权限并行遍历目标卷（无需服务与 UAC）
  --walk-dir <PATH>        遍历指定目录（离线诊断与沙盒测试）

通用输出与渐进披露选项:
  --format <json|markdown|table>  输出格式（默认 table；传 --json 等价 --format json）
  --detail <compact|standard|full> 信息详略档位（不隐式开启内容读取或敏感探测）
  --include <sec1,sec2>    按需展开分段（filesystem,rules,attribution,profile,children,paths,members,activity,age_buckets）
  --compact-json           输出紧凑单行 JSON 以减少 Agent 上下文 Token 消耗
  --offset <N> / --limit <N> 稳定分页与返回上限（截断必然伴随 total_matched / truncated 元数据）
  --redact-paths           将个人用户目录前缀脱敏为 %USERPROFILE%
  --output <PATH>          将报告写入指定文件（拒绝符号链接）
  --data-dir <PATH>        显式覆盖 DiskPulse 数据目录
  --rules-dir <PATH>       显式覆盖内置规则目录

确定性退出码:
  0  成功
  1  内部 / IO 错误
  2  参数语法错误
  3  安全护栏 / 黑名单 / 策略或计划指纹不匹配 / 权限拒绝
  4  并发锁 autopilot.lock 被占用或目标卷 / 哨兵服务不可用
  5  部分完成（存在跳过或失败项）
"#
}

pub fn help_text_for(topic: Option<&str>) -> &'static str {
    let Some(raw) = topic else {
        return help_text();
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "report" | "health-card" => {
            r#"用法:
  diskpulse-cli report <C:> [OPTIONS]
  diskpulse-cli report --volume <C:> [--format markdown|json|sarif|table] [--output <PATH>] [OPTIONS]

说明:
  一次建树生成综合磁盘体检报告，整合卷容量与幽灵空间、健康评级、风险与 8 大场景域分布、
  壳层穿透 Top 热点、安全缓存/休眠项目产物/重复文件元数据候选/跨项目 AI .venv 画像与隔离区台账。
  100% 只读且零文件内容读取（file_contents_read: false）；默认开启路径脱敏（自动隐藏用户名并替换为 %USERPROFILE%），
  便于直接分享给团队、GitHub Issue、外部 AI Agent 或接入 SARIF 2.1.0 审计流水线。

专属选项:
  --volume, --drive, -v <C:>           目标卷（必填，也支持位置参数 C:）
  --format <markdown|json|sarif|table> 导出格式（默认 markdown 脱敏体检摘要卡）
  --markdown / --json / --sarif / --table  格式快捷标志
  --compact-json                       紧凑单行输出（适用于 json 与 sarif 格式）
  --redact-paths                       开启路径脱敏（report 默认已开启）
  --no-redact                          关闭路径脱敏，输出本机原始路径（与 --redact-paths 互斥）
  --top, --limit <1..=100>             各分段返回条目上限（默认 10）
  --min-size-mb <N>                    热点最小物理体积阈值（MiB，默认 10）
  --min-dormant-days <1..=3650>        休眠项目最小静默天数（默认 30）
  --min-dup-mb <0..=10240>             重复文件元数据候选最小单文件体积（MiB，默认 10）
  --include-system                     在重复候选统计中纳入系统与软件目录（默认排除）
  --from-snapshot | --fallback | --walk-dir <PATH>
  --output, -o <PATH>                  原子写入目标文件（自动拒绝符号链接/重解析点）
  --data-dir <PATH> / --rules-dir <PATH>

示例:
  diskpulse-cli report C: --output .\diskpulse-health-card.md
  diskpulse-cli report C: --format sarif --output .\diskpulse-audit.sarif
  diskpulse-cli report C: --format json --compact-json --from-snapshot
"#
        }
        "summary" => {
            r#"用法:
  diskpulse-cli summary --volume <C:> [OPTIONS]
  diskpulse-cli summary C: [OPTIONS]

说明:
  输出卷空间总账、扫描质量（walk_errors/硬链接去重/云占位符）、规则风险与分类分布、未分类体积、Top 目录、最新快照与隔离区汇总。

专属选项:
  --volume, --drive, -v <C:>     目标卷（也支持直接传位置参数 C: 或 C）
  --top, --limit <1..=200>       返回的顶层目录数量（默认 15）
  --detail <compact|standard|full>
  --include <sections>           filesystem,rules,attribution
  --json / --format <json|markdown|table> / --compact-json
  --from-snapshot | --fallback | --walk-dir <PATH>
  --redact-paths / --output <PATH> / --data-dir <PATH> / --rules-dir <PATH>

示例:
  diskpulse-cli summary C: --json --compact-json
  diskpulse-cli summary --drive C --fallback --redact-paths --format markdown
"#
        }
        "tree" => {
            r#"用法:
  diskpulse-cli tree --volume <C:> [OPTIONS]
  diskpulse-cli tree --path <DIR1> [--path <DIR2> ...] [OPTIONS]

说明:
  按物理占用降序分层浏览目录树。
  - 支持重复传入 --path（或逗号分隔 --paths，最多 64 个）在单次进程内批量下钻多个目录。
  - 指定 --risk 且未显式指定 --depth 时，自动穿透整棵子树返回所有匹配该风险等级的深层节点。
  - 支持 --older-than <15d|30d|24h> 按时间筛选/统计旧文件，及 --include age_buckets 输出年龄分布桶。

专属选项:
  --volume, --drive, -v <C:>     目标卷（指定 --path 时可自动从路径推断，也支持位置参数 C:）
  --path, -p <PATH>              下钻起点目录（可重复最多 64 次；支持 %USERPROFILE% 占位符）
  --paths <p1,p2,...>            逗号分隔的批量下钻目录列表
  --depth <1..=6>                展开深度（默认 2；传 --risk 且未指定 --depth 时自动全树穿透）
  --min-size-mb <N>              最小物理体积阈值（MiB，默认 0）
  --risk <safe|command|migrate|forbidden|unknown>  按风险分类过滤
  --older-than <DURATION>        仅保留/统计修改时间早于指定时长的内容（如 7d, 15d, 30d, 24h）
  --limit <1..=500> / --offset <N>
  --detail <compact|standard|full>
  --include <sections>           filesystem,rules,attribution,age_buckets
  --json / --format <json|markdown|table> / --compact-json
  --from-snapshot | --fallback | --walk-dir <PATH>
  --redact-paths / --output <PATH> / --data-dir <PATH> / --rules-dir <PATH>

示例:
  diskpulse-cli tree C: --risk command --limit 20 --json --compact-json
  diskpulse-cli tree --path %USERPROFILE%\.gemini --path %USERPROFILE%\.codex --older-than 15d --include age_buckets --json
"#
        }
        "hotspots" => {
            r#"用法:
  diskpulse-cli hotspots --volume <C:> [OPTIONS]
  diskpulse-cli hotspots C: [OPTIONS]

说明:
  自动穿透 Users / %USERPROFILE% / AppData / Local / Roaming / ProgramData / 单一大子目录壳层等结构容器，
  一步列出全盘（或指定子树）真正可治理的 Top N 热点目录，显著减少逐层 tree 下钻轮次。

专属选项:
  --volume, --drive, -v <C:>     目标卷（也支持位置参数 C: 或从 --path 推断）
  --path, -p <PATH>              限定扫描子树起点（可选，默认整卷）
  --min-size-mb <N>              最小物理体积阈值（MiB，默认 50）
  --risk <safe|command|migrate|forbidden|unknown>  按风险过滤
  --older-than <DURATION>        附带统计超过指定时长的文件体积/数量并仅保留含超期文件的热点（如 15d, 30d）
  --limit <1..=200> / --offset <N>  返回条数（默认 30）
  --detail <compact|standard|full>
  --include <sections>           filesystem,rules,attribution,age_buckets
  --json / --format <json|markdown|table> / --compact-json
  --from-snapshot | --fallback | --walk-dir <PATH>
  --redact-paths / --output <PATH> / --data-dir <PATH> / --rules-dir <PATH>

示例:
  diskpulse-cli hotspots C: --limit 30 --json --compact-json
  diskpulse-cli hotspots --volume C: --min-size-mb 100 --include age_buckets --format markdown
"#
        }
        "inspect" => {
            r#"用法:
  diskpulse-cli inspect --path <PATH> [--path <PATH2> ...] [OPTIONS]

说明:
  对单/多个路径（最多 64 个）执行深度取证，输出 facts / evidence（规则+原生命令模板/归属/画像/子项/年龄分桶）/ policy（护栏+能力状态）。
  100% 只读且绝不读取用户文件内容。

专属选项:
  --path, -p <PATH>              目标路径（必填，可重复最多 64 次；支持 %USERPROFILE%）
  --paths <p1,p2,...>            逗号分隔的批量路径列表
  --volume, --drive, -v <C:>     目标卷（通常自动从 --path 推断）
  --older-than <DURATION>        统计目标目录下修改时间早于指定时长的文件数与物理体积（如 15d, 30d）
  --check-locks                  调用 Restart Manager 检测文件/目录占用进程
  --probe-signatures             对关联 PE 可执行文件离线校验 Authenticode 签名
  --top-extensions <1..=100>     画像 Top 扩展名数量（默认 10）
  --subdir-limit <1..=200>       depth-2 子目录画像上限（默认 20）
  --children-limit <1..=200>     直接子项列表上限（默认 20）
  --detail <compact|standard|full>
  --include <sections>           filesystem,rules,attribution,profile,children,age_buckets,activity
  --json / --format <json|markdown|table> / --compact-json
  --from-snapshot | --fallback | --walk-dir <PATH>
  --redact-paths / --output <PATH> / --data-dir <PATH> / --rules-dir <PATH>

示例:
  diskpulse-cli inspect --path %USERPROFILE%\.gemini --include age_buckets,children --older-than 15d --json
  diskpulse-cli inspect --path C:\PathA --path C:\PathB --check-locks --detail full --json --compact-json
"#
        }
        "large-files" | "large_files" => {
            r#"用法:
  diskpulse-cli large-files --volume <C:> [OPTIONS]
  diskpulse-cli large-files C: [OPTIONS]

说明:
  检索全盘或指定目录下按物理占用降序排列的大文件 Top N，含稀疏/压缩双口径、硬链接、云占位符、时间与规则/归属上下文。

专属选项:
  --volume, --drive, -v <C:>     目标卷（也支持位置参数 C: 或从 --path 推断）
  --path, -p <PATH>              限定检索子目录（可选）
  --min-size-mb <N>              最小物理体积（MiB，默认 100）
  --ext <ext1,ext2>              按扩展名过滤（如 vhdx,iso,mp4,zip）
  --older-than <DURATION>        仅返回修改时间早于指定时长的大文件（如 15d, 30d, 90d）
  --limit <1..=500> / --offset <N>
  --detail <compact|standard|full>
  --include <sections>           filesystem,rules,attribution
  --json / --format <json|markdown|table> / --compact-json
  --from-snapshot | --fallback | --walk-dir <PATH>
  --redact-paths / --output <PATH> / --data-dir <PATH> / --rules-dir <PATH>

示例:
  diskpulse-cli large-files C: --min-size-mb 200 --limit 30 --json --compact-json
  diskpulse-cli large-files --path %USERPROFILE%\Downloads --older-than 30d --ext iso,zip,exe --json
"#
        }
        "software" => {
            r#"用法:
  diskpulse-cli software --volume <C:> [OPTIONS]
  diskpulse-cli software C: [OPTIONS]

说明:
  按本机已安装软件（Win32 + Appx/MSIX + Scoop）防双计聚合磁盘占用：
  - 自动合并同名 Win32+Appx 与同目录重复注册表项，为同名多版本 Appx 标注包/版本标识；
  - 自动识别 Scoop 应用与关联 persist 目录，并标出孤儿 persist、安装失败残包与解包依赖；
  - 自动解析常见环境变量（OLLAMA_MODELS / ANDROID_HOME / UV_* / GOBIN 等）与 Windows 服务数据目录参数（如 PostgreSQL -D），将外置数据归并到对应软件名下。

专属选项:
  --volume, --drive, -v <C:>     目标卷（也支持位置参数 C:）
  --search, -q <KEYWORD>         按软件名/发行商/ID 过滤
  --limit <1..=500> / --offset <N>
  --path-limit <1..=500>         单个软件展开归属路径数量上限
  --detail <compact|standard|full>
  --include <sections>           paths,activity
  --json / --format <json|markdown|table> / --compact-json
  --from-snapshot | --fallback | --walk-dir <PATH>
  --redact-paths / --output <PATH> / --data-dir <PATH> / --rules-dir <PATH>

示例:
  diskpulse-cli software C: --limit 30 --json --compact-json
  diskpulse-cli software C: --search JetBrains --include paths --format markdown
"#
        }
        "snapshots" | "snapshot" | "snapshots list" => {
            r#"用法:
  diskpulse-cli snapshots [list] [--volume <C:>] [OPTIONS]
  diskpulse-cli snapshots create --volume <C:> [--label|--tag <TEXT>] [--pin] [OPTIONS]

说明:
  管理存储在 <data_dir>/diskpulse.db 的目录体积剪枝快照（仅写元数据索引，不触碰任何用户文件）。
  默认动作为 list；使用 `diskpulse-cli snapshots create --help` 查看创建选项。

list 选项:
  --volume, --drive, -v <C:>     按卷过滤（可选，也支持位置参数 C:）
  --limit <1..=200> / --offset <N>
  --json / --format <json|markdown|table> / --compact-json
  --data-dir <PATH>

示例:
  diskpulse-cli snapshots C: --json
  diskpulse-cli snapshots create C: --tag "清理前基线" --pin --json --compact-json
"#
        }
        "snapshots create" | "snapshot create" => {
            r#"用法:
  diskpulse-cli snapshots create --volume <C:> [OPTIONS]
  diskpulse-cli snapshots create C: --tag "清理前基线" --pin

说明:
  对当前卷实时目录树创建剪枝快照并持久化到 <data_dir>/diskpulse.db（100% 不触碰用户文件，
  创建后立即可用于 `diff`、`--from-snapshot` 与桌面端时间轴）。不支持 --from-snapshot。

专属选项:
  --volume, --drive, -v <C:>     目标卷（必填，也支持位置参数 C:）
  --label, --tag, -l <TEXT>      快照备注标签（如 "清理前基线"）
  --pin, --pinned                钉选保护该快照（滚动保留清理时永不自动删除）
  --trigger <manual|auto_scan|scheduled>  触发来源（默认 manual）
  --keep-unpinned <1..=1000>     创建后按卷滚动保留最近 N 份未钉选快照（可选）
  --min-file-mb <0..=10240>      单文件剪枝入库阈值（MiB，默认 10）
  --fallback | --walk-dir <PATH> （默认走 DiskPulseService 实时内存树）
  --json / --format <json|markdown|table> / --compact-json
  --redact-paths / --output <PATH> / --data-dir <PATH>

示例:
  diskpulse-cli snapshots create C: --tag "清理前基线" --pin --json --compact-json
  diskpulse-cli snapshots create --volume C: --label "清理后验收" --fallback --json
"#
        }
        "diff" => {
            r#"用法:
  diskpulse-cli diff --volume <C:> [OPTIONS]
  diskpulse-cli diff C: [OPTIONS]

说明:
  对比两份快照，或对比最新基线快照与当前实时目录树的空间增减，附带变更节点规则/归属与安全护栏。

专属选项:
  --volume, --drive, -v <C:>     目标卷（必填，也支持位置参数 C:）
  --base <SNAPSHOT_ID>           基准快照 ID（默认该卷最新快照）
  --target <SNAPSHOT_ID>         目标快照 ID（默认当前实时目录树）
  --min-delta-mb <N>             最小变化体积阈值（MiB，默认 10）
  --limit <1..=500> / --offset <N>
  --detail <compact|standard|full>
  --include <sections>           rules,attribution
  --json / --format <json|markdown|table> / --compact-json
  --from-snapshot | --fallback | --walk-dir <PATH>
  --redact-paths / --output <PATH> / --data-dir <PATH> / --rules-dir <PATH>

示例:
  diskpulse-cli diff C: --min-delta-mb 50 --limit 30 --detail standard --json --compact-json
  diskpulse-cli diff C: --base snap_a --target snap_b --format markdown
"#
        }
        "quarantine" | "quarantine list" => {
            r#"用法:
  diskpulse-cli quarantine list [OPTIONS]
  diskpulse-cli quarantine purge [--id <ID>... | --all-active | --expired] [OPTIONS]
  diskpulse-cli quarantine gc [--all | --name <qrn-...>...] [OPTIONS]

说明:
  查看诚实隔离区台账（自动核对各卷 \.DiskPulseQuarantine\qrn-* 磁盘实况并报告无台账孤儿目录），
  或通过两阶段强确认指纹彻底清空隔离区 / 回收无台账孤儿目录。
  运行 `diskpulse-cli quarantine purge --help` 或 `diskpulse-cli quarantine gc --help` 查看详细参数。

list 选项:
  --volume, --drive, -v <C:>     按原路径所在卷或孤儿目录所在卷过滤（可选，也支持位置参数 C:）
  --status <active|restored|purged|all>  状态过滤（默认 active）
  --limit <1..=500> / --offset <N>
  --json / --format <json|markdown|table> / --compact-json
  --redact-paths / --data-dir <PATH>

示例:
  diskpulse-cli quarantine list --status active --json
  diskpulse-cli quarantine purge --expired --json
  diskpulse-cli quarantine gc --all --json
"#
        }
        "quarantine gc" => {
            r#"用法:
  diskpulse-cli quarantine gc (--all | --name <qrn-...>...) [OPTIONS]

说明:
  两阶段受控回收磁盘上存在但台账中已无 active 记录的无台账孤儿隔离目录（\.DiskPulseQuarantine\qrn-*）：
  1. 默认 --dry-run（只读）：列出孤儿隔离目录、物理体积与台账状态，并签发确定性 SHA-256 `gc_hash`。
  2. 真实回收：必须同时传入 `--execute` 与 `--confirm-gc-hash <SHA256>`，引擎强制校验目录位于
     DiskPulse 隔离根下、名称以 `qrn-` 开头且非重解析点，加锁后安全删除。

专属选项:
  --name <qrn-...>               指定要回收的孤儿目录名（可重复）
  --names <n1,n2,...>            逗号分隔的孤儿目录名列表
  --all                          选中全部发现的无台账孤儿隔离目录（可配合 --volume 过滤）
  --volume, --drive, -v <D:>     限定扫描孤儿目录的卷（可选，也支持位置参数 D:）
  --dry-run                      只读预演并计算 gc_hash（默认）
  --execute                      执行真实永久回收（必须同时传 --confirm-gc-hash）
  --confirm-gc-hash <SHA256>     人工核对后的确定性 SHA-256 回收指纹
  --json / --format <json|markdown|table> / --compact-json
  --redact-paths / --data-dir <PATH>

示例:
  diskpulse-cli quarantine gc --all --volume D: --json
  diskpulse-cli quarantine gc --all --volume D: --confirm-gc-hash <SHA256> --execute --json
"#
        }
        "quarantine purge" => {
            r#"用法:
  diskpulse-cli quarantine purge (--id <ID>... | --all-active | --expired) [OPTIONS]

说明:
  两阶段受控清空诚实隔离区：
  1. 默认 --dry-run（只读）：列出待清空条目、诚实空间释放口径（同盘释放 C 盘 vs 跨盘释放隔离盘）并签发确定性 SHA-256 `purge_hash`。
  2. 真实清空：必须同时传入 `--execute` 与 `--confirm-purge-hash <SHA256>`，引擎自动加锁、核查占用并写入审计日志。

专属选项:
  --id <ITEM_ID>                 指定要清空的隔离条目 ID（可重复）
  --ids <id1,id2,...>            逗号分隔的隔离条目 ID 列表
  --all-active                   选中全部 active 状态隔离条目（可配合 --volume 缩小范围）
  --expired                      仅选中已过保留期的 active 隔离条目
  --volume, --drive, -v <C:>     按原路径所属卷过滤（可选）
  --dry-run                      只读预演并计算 purge_hash（默认）
  --execute                      执行真实永久清空（必须同时传 --confirm-purge-hash）
  --confirm-purge-hash <SHA256>  人工核对后的确定性 SHA-256 清空指纹
  --json / --format <json|markdown|table> / --compact-json
  --redact-paths / --data-dir <PATH>

示例:
  diskpulse-cli quarantine purge --all-active --volume C: --json
  diskpulse-cli quarantine purge --all-active --volume C: --confirm-purge-hash <SHA256> --execute --json
"#
        }
        "plan" => {
            r#"用法:
  diskpulse-cli plan --action <quarantine|dehydrate> (--target <PATH>... | --target-file <FILE>) [OPTIONS]

说明:
  100% 只读规划两阶段受控处置方案（仅开放可逆原语 quarantine / dehydrate，严禁直接永久删除），
  执行黑名单/PathGuard/重解析点/占用/目标盘剩余空间预检并签发确定性 SHA-256 `plan_hash`。

专属选项:
  --action <quarantine|dehydrate>  动作类型（必填）
  --volume, --drive, -v <C:>       目标卷（通常自动从首个目标路径推断）
  --target <PATH>                  目标路径（可重复；与 --target-file 可组合，上限 1024 项）
  --targets <p1,p2,...>            逗号分隔的目标路径列表
  --target-file <PATH>             从 UTF-8 文本文件逐行读取目标路径（忽略空行与 # 注释，拒绝符号链接）
  --older-than <DURATION>          时间门槛（如 15d/30d）：目录自动展开内部超期文件，单文件未超期则拦截
  --quarantine-drive <D:>          指定首选跨盘隔离目标盘
  --quarantine-policy <auto|force-cross-drive|force-same-drive>  隔离落盘策略（默认 auto）
  --output, -o <PATH>              输出计划 JSON 文件（供 apply --plan-file 读取）
  --json / --format <json|markdown|table> / --compact-json
  --redact-paths / --data-dir <PATH> / --rules-dir <PATH>

示例:
  diskpulse-cli plan --action quarantine --target %USERPROFILE%\AppData\Local\uv\cache --output plan.json --json
  diskpulse-cli plan --action quarantine --target %USERPROFILE%\.gemini\antigravity-cli\brain --older-than 15d --output old.json --json
"#
        }
        "apply" => {
            r#"用法:
  diskpulse-cli apply --plan-file <PATH> --confirm-plan-hash <SHA256> [--dry-run | --execute] [OPTIONS]

说明:
  按 `plan` 签发的标准计划 JSON 执行受控处置。默认 `--dry-run` 只读校验；
  真实落盘必须同时传入 `--execute` 与精确匹配的 `--confirm-plan-hash <SHA256>`。

专属选项:
  --plan-file <PATH>               计划 JSON 文件路径（必填，拒绝符号链接）
  --confirm-plan-hash <SHA256>     人工核对的 SHA-256 计划指纹（必填）
  --dry-run                        只读重检不落盘（默认）
  --execute                        执行真实隔离或 OneDrive 脱水并写入审计日志
  --json / --format <json|markdown|table> / --compact-json
  --data-dir <PATH>

示例:
  diskpulse-cli apply --plan-file plan.json --confirm-plan-hash <SHA256> --dry-run --json
  diskpulse-cli apply --plan-file plan.json --confirm-plan-hash <SHA256> --execute --json
"#
        }
        "preflight" => {
            r#"用法:
  diskpulse-cli preflight --volume <C:> [OPTIONS]
  diskpulse-cli preflight C: [OPTIONS]

说明:
  一键只读治理预检（安全缓存 / 休眠项目产物 / 重复文件）。
  - 休眠项目已自动排除软件安装与运行态容器（Program Files/AppData\Local\Programs/resources\app/extensions/runtimes/binaries）。
  - 重复文件默认 100% 纯元数据同大小分组且排除系统与软件安装目录；传 --verify-duplicate-hashes 才读文件内容算 SHA-256，传 --include-system 放开系统/软件目录。

专属选项:
  --volume, --drive, -v <C:>     目标卷（必填，也支持位置参数 C:）
  --profile <safe-cache|dormant|duplicates|all>  预检剖面（默认 all）
  --verify-duplicate-hashes      显式允许读取文件内容计算 SHA-256 精确核验重复文件
  --include-system               重复文件预检放开系统目录与软件安装目录（默认排除以降低误报噪音）
  --retention-policy <manual|keep-oldest|keep-newest|keep-shortest|keep-outside-downloads>
  --min-dormant-days <0..=3650>  休眠项目最少未活跃天数（默认 30）
  --min-dup-mb <N>               重复文件最小体积（MiB，默认 1）
  --limit <1..=500> / --offset <N>
  --detail <compact|standard|full>
  --include <sections>           rules,activity,members
  --json / --format <json|markdown|table> / --compact-json
  --from-snapshot | --fallback | --walk-dir <PATH>
  --redact-paths / --output <PATH> / --data-dir <PATH> / --rules-dir <PATH>

示例:
  diskpulse-cli preflight C: --profile safe-cache --json --compact-json
  diskpulse-cli preflight C: --profile duplicates --min-dup-mb 10 --verify-duplicate-hashes --json
"#
        }
        "schedule" | "schedule list" | "schedule show" | "schedule validate" | "schedule run" => {
            r#"用法:
  diskpulse-cli schedule list [--volume <C:>] [--enabled-only] [--json]
  diskpulse-cli schedule show --id <ID> [--json]
  diskpulse-cli schedule validate --id <ID> [--confirm-policy-hash <SHA256>] [--json]
  diskpulse-cli schedule run --id <ID> [--dry-run | --apply --confirm-policy-hash <SHA256>] [OPTIONS]

说明:
  查看、校验防篡改 SHA-256 策略指纹，或执行桌面端配置的受控定时治理策略（默认 --dry-run）。

示例:
  diskpulse-cli schedule list --volume C: --json
  diskpulse-cli schedule run --id sched_01 --dry-run --json
"#
        }
        "playbook" | "playbook list" | "playbook validate" | "playbook preview" => {
            r#"用法:
  diskpulse-cli playbook list [--json] [--data-dir <PATH>]
  diskpulse-cli playbook validate --id <ID> [--json] [--data-dir <PATH>]
  diskpulse-cli playbook preview --id <ID> --volume <C:> [--json] [数据源选项]

说明:
  列举、校验或 100% 只读预检 <data_dir>/playbooks/*.yaml 自定义治理剧本。

示例:
  diskpulse-cli playbook list --json
  diskpulse-cli playbook preview --id weekly-clean --volume C: --json
"#
        }
        _ => help_text(),
    }
}

pub fn parse_args<I, S>(args: I) -> Result<CliCommand, CliParseError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let items: Vec<String> = args.into_iter().map(Into::into).collect();
    if items.is_empty() {
        return Ok(CliCommand::Help(None));
    }

    match items[0].as_str() {
        "-h" | "--help" => Ok(CliCommand::Help(None)),
        "help" => {
            if items.len() == 1 {
                Ok(CliCommand::Help(None))
            } else {
                let topic = items[1..].join(" ");
                Ok(CliCommand::Help(Some(topic)))
            }
        }
        "-V" | "--version" | "version" => Ok(CliCommand::Version),
        "summary" => parse_summary(&items[1..]),
        "report" | "health-card" => parse_report(&items[1..]),
        "tree" => parse_tree(&items[1..]),
        "hotspots" | "hotspot" => parse_hotspots(&items[1..]),
        "inspect" => parse_inspect(&items[1..]),
        "large-files" | "large_files" => parse_large_files(&items[1..]),
        "software" => parse_software(&items[1..]),
        "snapshots" | "snapshot" => parse_snapshots(&items[1..]),
        "diff" => parse_diff(&items[1..]),
        "quarantine" => parse_quarantine(&items[1..]),
        "plan" => parse_plan(&items[1..]),
        "apply" => parse_apply(&items[1..]),
        "preflight" => parse_preflight(&items[1..]),
        "schedule" => parse_schedule(&items[1..]),
        "playbook" => parse_playbook(&items[1..]),
        other => Err(CliParseError::invalid_args(format!(
            "未知子命令 '{other}'，请运行 `diskpulse-cli --help` 查看用法"
        ))),
    }
}

/// Parses a human-readable age duration (e.g. `15d`, `30d`, `2w`, `24h`, `60m`, `30s`, or bare
/// positive integer treated as days) into milliseconds.
pub fn parse_duration_ms(raw: &str, flag: &str) -> Result<i64, CliParseError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err(CliParseError::invalid_args(format!(
            "{flag} 需要正时长（例如 7d、15d、30d、24h）"
        )));
    }
    let (num_str, unit_ms): (&str, i64) = if let Some(s) = trimmed.strip_suffix("ms") {
        (s, 1)
    } else if let Some(s) = trimmed.strip_suffix('w') {
        (s, 7 * 86_400_000)
    } else if let Some(s) = trimmed.strip_suffix('d') {
        (s, 86_400_000)
    } else if let Some(s) = trimmed.strip_suffix('h') {
        (s, 3_600_000)
    } else if let Some(s) = trimmed.strip_suffix('m') {
        (s, 60_000)
    } else if let Some(s) = trimmed.strip_suffix('s') {
        (s, 1_000)
    } else {
        // Plain integer defaults to days (e.g. `--older-than 15`).
        (trimmed.as_str(), 86_400_000)
    };

    let amount = num_str.trim().parse::<u64>().map_err(|_| {
        CliParseError::invalid_args(format!(
            "无效 {flag} 值 '{raw}'，示例：7d | 15d | 30d | 90d | 24h"
        ))
    })?;
    if amount == 0 {
        return Err(CliParseError::invalid_args(format!(
            "{flag} 必须大于 0，收到 '{raw}'"
        )));
    }
    let ms = i64::try_from(amount)
        .ok()
        .and_then(|v| v.checked_mul(unit_ms))
        .ok_or_else(|| CliParseError::invalid_args(format!("{flag} 数值过大溢出: '{raw}'")))?;
    Ok(ms)
}

/// Returns `true` when `raw` looks like a positional Windows drive/volume token (`C`, `C:`, `C:\`, `C:/`).
fn looks_like_positional_volume(raw: &str) -> bool {
    let b = raw.trim().as_bytes();
    match b.len() {
        1 => b[0].is_ascii_alphabetic(),
        2 => b[0].is_ascii_alphabetic() && b[1] == b':',
        3 => b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/'),
        _ => false,
    }
}

fn try_consume_positional_volume(raw: &str, volume: &mut Option<String>) -> bool {
    if volume.is_none() && looks_like_positional_volume(raw) {
        *volume = Some(raw.trim().to_string());
        true
    } else {
        false
    }
}

fn parse_usize_bounded(
    raw: &str,
    flag: &str,
    min: usize,
    max: usize,
) -> Result<usize, CliParseError> {
    let val = raw
        .trim()
        .parse::<usize>()
        .map_err(|_| CliParseError::invalid_args(format!("{flag} 需要正整数，收到 '{raw}'")))?;
    if val < min || val > max {
        return Err(CliParseError::invalid_args(format!(
            "{flag} 取值必须在 {min}..={max} 之间，收到 {val}"
        )));
    }
    Ok(val)
}

fn parse_u64_arg(raw: &str, flag: &str) -> Result<u64, CliParseError> {
    raw.trim()
        .parse::<u64>()
        .map_err(|_| CliParseError::invalid_args(format!("{flag} 需要非负整数，收到 '{raw}'")))
}

fn parse_quarantine_policy(raw: &str) -> Result<QuarantineModePolicy, CliParseError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" | "prefer-cross-drive" | "prefer_cross_drive" => Ok(QuarantineModePolicy::Auto),
        "force-cross-drive" | "force_cross_drive" | "cross-drive" => {
            Ok(QuarantineModePolicy::ForceCrossDrive)
        }
        "force-same-drive" | "force_same_drive" | "same-drive" => {
            Ok(QuarantineModePolicy::ForceSameDrive)
        }
        other => Err(CliParseError::invalid_args(format!(
            "无效 --quarantine-policy 值 '{other}'，仅支持 auto | force-cross-drive | force-same-drive"
        ))),
    }
}

fn parse_u32_bounded(raw: &str, flag: &str, min: u32, max: u32) -> Result<u32, CliParseError> {
    let val = raw
        .trim()
        .parse::<u32>()
        .map_err(|_| CliParseError::invalid_args(format!("{flag} 需要非负整数，收到 '{raw}'")))?;
    if val < min || val > max {
        return Err(CliParseError::invalid_args(format!(
            "{flag} 取值必须在 {min}..={max} 之间，收到 {val}"
        )));
    }
    Ok(val)
}

fn push_include_sections(target: &mut Vec<IncludeSection>, raw: &str) -> Result<(), CliParseError> {
    for sec in IncludeSection::parse_list(raw)? {
        if !target.contains(&sec) {
            target.push(sec);
        }
    }
    Ok(())
}

fn parse_summary(args: &[String]) -> Result<CliCommand, CliParseError> {
    let mut volume: Option<String> = None;
    let mut from_snapshot = false;
    let mut fallback = false;
    let mut walk_dir: Option<PathBuf> = None;
    let mut top = 15usize;
    let mut detail = DetailLevel::Compact;
    let mut include: Vec<IncludeSection> = Vec::new();
    let mut format = OutputFormat::Table;
    let mut compact_json = false;
    let mut redact_paths = false;
    let mut output: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut rules_dir: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help(Some("summary".to_string()))),
            "--volume" | "--drive" | "-v" => volume = Some(next_value(args, &mut i, "--volume")?),
            "--top" | "--limit" => {
                top = parse_usize_bounded(&next_value(args, &mut i, "--top")?, "--top", 1, 200)?;
            }
            "--detail" => detail = DetailLevel::parse(&next_value(args, &mut i, "--detail")?)?,
            "--include" => {
                push_include_sections(&mut include, &next_value(args, &mut i, "--include")?)?
            }
            "--compact-json" => compact_json = true,
            "--from-snapshot" => from_snapshot = true,
            "--fallback" => fallback = true,
            "--walk-dir" => walk_dir = Some(PathBuf::from(next_value(args, &mut i, "--walk-dir")?)),
            "--format" => format = OutputFormat::parse(&next_value(args, &mut i, "--format")?)?,
            "--json" => format = OutputFormat::Json,
            "--redact-paths" => redact_paths = true,
            "--output" | "-o" => {
                output = Some(PathBuf::from(next_value(args, &mut i, "--output")?))
            }
            "--data-dir" => data_dir = Some(PathBuf::from(next_value(args, &mut i, "--data-dir")?)),
            "--rules-dir" => {
                rules_dir = Some(PathBuf::from(next_value(args, &mut i, "--rules-dir")?))
            }
            flag => {
                if !try_consume_positional_volume(flag, &mut volume) {
                    return Err(CliParseError::invalid_args(format!(
                        "summary 未知参数: '{flag}'"
                    )));
                }
            }
        }
        i += 1;
    }

    let volume = volume
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| CliParseError::invalid_args("summary 缺少必填参数 --volume <C:>"))?;
    let tree_source = resolve_tree_source(from_snapshot, fallback, walk_dir)?;

    Ok(CliCommand::Summary(SummaryArgs {
        volume,
        tree_source,
        top,
        detail,
        include,
        format,
        compact_json,
        redact_paths,
        output,
        data_dir,
        rules_dir,
    }))
}

fn parse_tree(args: &[String]) -> Result<CliCommand, CliParseError> {
    let mut volume: Option<String> = None;
    let mut paths: Vec<String> = Vec::new();
    let mut depth = 2usize;
    let mut depth_explicit = false;
    let mut min_size_mb = 0u64;
    let mut limit = 50usize;
    let mut offset = 0usize;
    let mut risk_filter: Option<CliRiskFilter> = None;
    let mut older_than_ms: Option<i64> = None;
    let mut detail = DetailLevel::Compact;
    let mut include: Vec<IncludeSection> = Vec::new();
    let mut from_snapshot = false;
    let mut fallback = false;
    let mut walk_dir: Option<PathBuf> = None;
    let mut format = OutputFormat::Table;
    let mut compact_json = false;
    let mut redact_paths = false;
    let mut output: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut rules_dir: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help(Some("tree".to_string()))),
            "--volume" | "--drive" | "-v" => volume = Some(next_value(args, &mut i, "--volume")?),
            "--path" | "-p" => {
                let raw = next_value(args, &mut i, "--path")?;
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    paths.push(trimmed.to_string());
                }
            }
            "--paths" => {
                let raw = next_value(args, &mut i, "--paths")?;
                for part in raw.split(',') {
                    let trimmed = part.trim();
                    if !trimmed.is_empty() {
                        paths.push(trimmed.to_string());
                    }
                }
            }
            "--depth" => {
                depth =
                    parse_usize_bounded(&next_value(args, &mut i, "--depth")?, "--depth", 1, 6)?;
                depth_explicit = true;
            }
            "--min-size-mb" => {
                min_size_mb =
                    parse_u64_arg(&next_value(args, &mut i, "--min-size-mb")?, "--min-size-mb")?;
            }
            "--limit" => {
                limit =
                    parse_usize_bounded(&next_value(args, &mut i, "--limit")?, "--limit", 1, 500)?;
            }
            "--offset" => {
                offset = parse_usize_bounded(
                    &next_value(args, &mut i, "--offset")?,
                    "--offset",
                    0,
                    1_000_000,
                )?;
            }
            "--risk" => {
                risk_filter = Some(CliRiskFilter::parse(&next_value(args, &mut i, "--risk")?)?);
            }
            "--older-than" => {
                older_than_ms = Some(parse_duration_ms(
                    &next_value(args, &mut i, "--older-than")?,
                    "--older-than",
                )?);
            }
            "--detail" => detail = DetailLevel::parse(&next_value(args, &mut i, "--detail")?)?,
            "--include" => {
                push_include_sections(&mut include, &next_value(args, &mut i, "--include")?)?
            }
            "--compact-json" => compact_json = true,
            "--from-snapshot" => from_snapshot = true,
            "--fallback" => fallback = true,
            "--walk-dir" => walk_dir = Some(PathBuf::from(next_value(args, &mut i, "--walk-dir")?)),
            "--format" => format = OutputFormat::parse(&next_value(args, &mut i, "--format")?)?,
            "--json" => format = OutputFormat::Json,
            "--redact-paths" => redact_paths = true,
            "--output" | "-o" => {
                output = Some(PathBuf::from(next_value(args, &mut i, "--output")?))
            }
            "--data-dir" => data_dir = Some(PathBuf::from(next_value(args, &mut i, "--data-dir")?)),
            "--rules-dir" => {
                rules_dir = Some(PathBuf::from(next_value(args, &mut i, "--rules-dir")?))
            }
            flag => {
                if !try_consume_positional_volume(flag, &mut volume) {
                    return Err(CliParseError::invalid_args(format!(
                        "tree 未知参数: '{flag}'"
                    )));
                }
            }
        }
        i += 1;
    }

    if paths.len() > MAX_CLI_TREE_PATHS {
        return Err(CliParseError::invalid_args(format!(
            "tree 单次批量最多支持 {MAX_CLI_TREE_PATHS} 个 --path，收到 {}",
            paths.len()
        )));
    }

    let volume = volume
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .or_else(|| paths.iter().find_map(|p| infer_volume_from_path(p)))
        .or_else(|| {
            paths
                .iter()
                .any(|p| starts_with_user_profile_placeholder(p))
                .then(String::new)
        })
        .ok_or_else(|| CliParseError::invalid_args("tree 缺少必填参数 --volume <C:>"))?;
    let expected_drive = infer_volume_from_path(&volume).or_else(|| {
        let trimmed = volume.trim().trim_end_matches(['\\', '/']);
        let b = trimmed.as_bytes();
        if b.len() == 1 && b[0].is_ascii_alphabetic() {
            Some(format!("{}:", (b[0] as char).to_ascii_uppercase()))
        } else {
            None
        }
    });
    if let Some(ref exp_vol) = expected_drive {
        for p in &paths {
            if let Some(p_vol) = infer_volume_from_path(p) {
                if !p_vol.eq_ignore_ascii_case(exp_vol) {
                    return Err(CliParseError::invalid_args(format!(
                        "tree 单次仅支持同卷批量下钻：路径 '{p}' 属于卷 {p_vol}，与目标卷 {exp_vol} 不一致；请分卷查询或改用多卷 inspect"
                    )));
                }
            }
        }
    }
    let tree_source = resolve_tree_source(from_snapshot, fallback, walk_dir)?;

    Ok(CliCommand::Tree(TreeArgs {
        volume,
        paths,
        depth,
        depth_explicit,
        min_size_mb,
        limit,
        offset,
        risk_filter,
        older_than_ms,
        detail,
        include,
        tree_source,
        format,
        compact_json,
        redact_paths,
        output,
        data_dir,
        rules_dir,
    }))
}

fn parse_hotspots(args: &[String]) -> Result<CliCommand, CliParseError> {
    let mut volume: Option<String> = None;
    let mut path: Option<String> = None;
    let mut min_size_mb = 50u64;
    let mut limit = 30usize;
    let mut offset = 0usize;
    let mut risk_filter: Option<CliRiskFilter> = None;
    let mut older_than_ms: Option<i64> = None;
    let mut detail = DetailLevel::Compact;
    let mut include: Vec<IncludeSection> = Vec::new();
    let mut from_snapshot = false;
    let mut fallback = false;
    let mut walk_dir: Option<PathBuf> = None;
    let mut format = OutputFormat::Table;
    let mut compact_json = false;
    let mut redact_paths = false;
    let mut output: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut rules_dir: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help(Some("hotspots".to_string()))),
            "--volume" | "--drive" | "-v" => volume = Some(next_value(args, &mut i, "--volume")?),
            "--path" | "-p" => path = Some(next_value(args, &mut i, "--path")?),
            "--min-size-mb" => {
                min_size_mb =
                    parse_u64_arg(&next_value(args, &mut i, "--min-size-mb")?, "--min-size-mb")?;
            }
            "--limit" | "--top" => {
                limit =
                    parse_usize_bounded(&next_value(args, &mut i, "--limit")?, "--limit", 1, 200)?;
            }
            "--offset" => {
                offset = parse_usize_bounded(
                    &next_value(args, &mut i, "--offset")?,
                    "--offset",
                    0,
                    1_000_000,
                )?;
            }
            "--risk" => {
                risk_filter = Some(CliRiskFilter::parse(&next_value(args, &mut i, "--risk")?)?);
            }
            "--older-than" => {
                older_than_ms = Some(parse_duration_ms(
                    &next_value(args, &mut i, "--older-than")?,
                    "--older-than",
                )?);
            }
            "--detail" => detail = DetailLevel::parse(&next_value(args, &mut i, "--detail")?)?,
            "--include" => {
                push_include_sections(&mut include, &next_value(args, &mut i, "--include")?)?
            }
            "--compact-json" => compact_json = true,
            "--from-snapshot" => from_snapshot = true,
            "--fallback" => fallback = true,
            "--walk-dir" => walk_dir = Some(PathBuf::from(next_value(args, &mut i, "--walk-dir")?)),
            "--format" => format = OutputFormat::parse(&next_value(args, &mut i, "--format")?)?,
            "--json" => format = OutputFormat::Json,
            "--redact-paths" => redact_paths = true,
            "--output" | "-o" => {
                output = Some(PathBuf::from(next_value(args, &mut i, "--output")?))
            }
            "--data-dir" => data_dir = Some(PathBuf::from(next_value(args, &mut i, "--data-dir")?)),
            "--rules-dir" => {
                rules_dir = Some(PathBuf::from(next_value(args, &mut i, "--rules-dir")?))
            }
            flag => {
                if !try_consume_positional_volume(flag, &mut volume) {
                    return Err(CliParseError::invalid_args(format!(
                        "hotspots 未知参数: '{flag}'"
                    )));
                }
            }
        }
        i += 1;
    }

    let volume = volume
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .or_else(|| path.as_deref().and_then(infer_volume_from_path))
        .or_else(|| {
            path.as_deref()
                .filter(|p| starts_with_user_profile_placeholder(p))
                .map(|_| String::new())
        })
        .ok_or_else(|| CliParseError::invalid_args("hotspots 缺少必填参数 --volume <C:>"))?;
    let tree_source = resolve_tree_source(from_snapshot, fallback, walk_dir)?;

    Ok(CliCommand::Hotspots(HotspotsArgs {
        volume,
        path: path.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        min_size_mb,
        limit,
        offset,
        risk_filter,
        older_than_ms,
        detail,
        include,
        tree_source,
        format,
        compact_json,
        redact_paths,
        output,
        data_dir,
        rules_dir,
    }))
}

fn parse_inspect(args: &[String]) -> Result<CliCommand, CliParseError> {
    let mut paths: Vec<String> = Vec::new();
    let mut volume: Option<String> = None;
    let mut check_locks = false;
    let mut probe_signatures = false;
    let mut older_than_ms: Option<i64> = None;
    let mut detail = DetailLevel::Standard;
    let mut include: Vec<IncludeSection> = Vec::new();
    let mut top_extensions = 10usize;
    let mut subdir_limit = 20usize;
    let mut children_limit = 20usize;
    let mut from_snapshot = false;
    let mut fallback = false;
    let mut walk_dir: Option<PathBuf> = None;
    let mut format = OutputFormat::Table;
    let mut compact_json = false;
    let mut redact_paths = false;
    let mut output: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut rules_dir: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help(Some("inspect".to_string()))),
            "--path" | "-p" => {
                let raw = next_value(args, &mut i, "--path")?;
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    paths.push(trimmed.to_string());
                }
            }
            "--paths" => {
                let raw = next_value(args, &mut i, "--paths")?;
                for part in raw.split(',') {
                    let trimmed = part.trim();
                    if !trimmed.is_empty() {
                        paths.push(trimmed.to_string());
                    }
                }
            }
            "--volume" | "--drive" | "-v" => volume = Some(next_value(args, &mut i, "--volume")?),
            "--check-locks" => check_locks = true,
            "--probe-signatures" => probe_signatures = true,
            "--older-than" => {
                older_than_ms = Some(parse_duration_ms(
                    &next_value(args, &mut i, "--older-than")?,
                    "--older-than",
                )?);
            }
            "--detail" => detail = DetailLevel::parse(&next_value(args, &mut i, "--detail")?)?,
            "--include" => {
                push_include_sections(&mut include, &next_value(args, &mut i, "--include")?)?
            }
            "--top-extensions" => {
                top_extensions = parse_usize_bounded(
                    &next_value(args, &mut i, "--top-extensions")?,
                    "--top-extensions",
                    1,
                    100,
                )?;
            }
            "--subdir-limit" => {
                subdir_limit = parse_usize_bounded(
                    &next_value(args, &mut i, "--subdir-limit")?,
                    "--subdir-limit",
                    1,
                    200,
                )?;
            }
            "--children-limit" => {
                children_limit = parse_usize_bounded(
                    &next_value(args, &mut i, "--children-limit")?,
                    "--children-limit",
                    1,
                    200,
                )?;
            }
            "--compact-json" => compact_json = true,
            "--from-snapshot" => from_snapshot = true,
            "--fallback" => fallback = true,
            "--walk-dir" => walk_dir = Some(PathBuf::from(next_value(args, &mut i, "--walk-dir")?)),
            "--format" => format = OutputFormat::parse(&next_value(args, &mut i, "--format")?)?,
            "--json" => format = OutputFormat::Json,
            "--redact-paths" => redact_paths = true,
            "--output" | "-o" => {
                output = Some(PathBuf::from(next_value(args, &mut i, "--output")?))
            }
            "--data-dir" => data_dir = Some(PathBuf::from(next_value(args, &mut i, "--data-dir")?)),
            "--rules-dir" => {
                rules_dir = Some(PathBuf::from(next_value(args, &mut i, "--rules-dir")?))
            }
            flag => {
                return Err(CliParseError::invalid_args(format!(
                    "inspect 未知参数: '{flag}'"
                )));
            }
        }
        i += 1;
    }

    if paths.is_empty() {
        return Err(CliParseError::invalid_args(
            "inspect 缺少必填参数 --path <PATH>（可重复传入最多 64 个路径）",
        ));
    }
    if paths.len() > MAX_CLI_INSPECT_PATHS {
        return Err(CliParseError::invalid_args(format!(
            "inspect 单次批量最多支持 {MAX_CLI_INSPECT_PATHS} 个路径，收到 {}",
            paths.len()
        )));
    }
    let tree_source = resolve_tree_source(from_snapshot, fallback, walk_dir)?;

    Ok(CliCommand::Inspect(InspectArgs {
        paths,
        volume: volume
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        check_locks,
        probe_signatures,
        older_than_ms,
        detail,
        include,
        top_extensions,
        subdir_limit,
        children_limit,
        tree_source,
        format,
        compact_json,
        redact_paths,
        output,
        data_dir,
        rules_dir,
    }))
}

fn parse_large_files(args: &[String]) -> Result<CliCommand, CliParseError> {
    let mut volume: Option<String> = None;
    let mut path: Option<String> = None;
    let mut min_size_mb = 100u64;
    let mut limit = 50usize;
    let mut offset = 0usize;
    let mut extensions: Vec<String> = Vec::new();
    let mut older_than_ms: Option<i64> = None;
    let mut detail = DetailLevel::Standard;
    let mut include: Vec<IncludeSection> = Vec::new();
    let mut from_snapshot = false;
    let mut fallback = false;
    let mut walk_dir: Option<PathBuf> = None;
    let mut format = OutputFormat::Table;
    let mut compact_json = false;
    let mut redact_paths = false;
    let mut output: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut rules_dir: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help(Some("large-files".to_string()))),
            "--volume" | "--drive" | "-v" => volume = Some(next_value(args, &mut i, "--volume")?),
            "--path" | "-p" => path = Some(next_value(args, &mut i, "--path")?),
            "--min-size-mb" => {
                min_size_mb =
                    parse_u64_arg(&next_value(args, &mut i, "--min-size-mb")?, "--min-size-mb")?;
            }
            "--limit" => {
                limit =
                    parse_usize_bounded(&next_value(args, &mut i, "--limit")?, "--limit", 1, 500)?;
            }
            "--offset" => {
                offset = parse_usize_bounded(
                    &next_value(args, &mut i, "--offset")?,
                    "--offset",
                    0,
                    1_000_000,
                )?;
            }
            "--ext" => {
                let raw = next_value(args, &mut i, "--ext")?;
                for token in raw.split(',') {
                    let clean = token.trim().trim_start_matches('.').to_ascii_lowercase();
                    if !clean.is_empty() {
                        extensions.push(format!(".{clean}"));
                    }
                }
            }
            "--older-than" => {
                older_than_ms = Some(parse_duration_ms(
                    &next_value(args, &mut i, "--older-than")?,
                    "--older-than",
                )?);
            }
            "--detail" => detail = DetailLevel::parse(&next_value(args, &mut i, "--detail")?)?,
            "--include" => {
                push_include_sections(&mut include, &next_value(args, &mut i, "--include")?)?
            }
            "--compact-json" => compact_json = true,
            "--from-snapshot" => from_snapshot = true,
            "--fallback" => fallback = true,
            "--walk-dir" => walk_dir = Some(PathBuf::from(next_value(args, &mut i, "--walk-dir")?)),
            "--format" => format = OutputFormat::parse(&next_value(args, &mut i, "--format")?)?,
            "--json" => format = OutputFormat::Json,
            "--redact-paths" => redact_paths = true,
            "--output" | "-o" => {
                output = Some(PathBuf::from(next_value(args, &mut i, "--output")?))
            }
            "--data-dir" => data_dir = Some(PathBuf::from(next_value(args, &mut i, "--data-dir")?)),
            "--rules-dir" => {
                rules_dir = Some(PathBuf::from(next_value(args, &mut i, "--rules-dir")?))
            }
            flag => {
                if !try_consume_positional_volume(flag, &mut volume) {
                    return Err(CliParseError::invalid_args(format!(
                        "large-files 未知参数: '{flag}'"
                    )));
                }
            }
        }
        i += 1;
    }

    let volume = volume
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .or_else(|| path.as_deref().and_then(infer_volume_from_path))
        .or_else(|| {
            path.as_deref()
                .filter(|p| starts_with_user_profile_placeholder(p))
                .map(|_| String::new())
        })
        .ok_or_else(|| CliParseError::invalid_args("large-files 缺少必填参数 --volume <C:>"))?;
    let tree_source = resolve_tree_source(from_snapshot, fallback, walk_dir)?;

    Ok(CliCommand::LargeFiles(LargeFilesArgs {
        volume,
        path: path.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        min_size_mb,
        limit,
        offset,
        extensions,
        older_than_ms,
        detail,
        include,
        tree_source,
        format,
        compact_json,
        redact_paths,
        output,
        data_dir,
        rules_dir,
    }))
}

fn parse_software(args: &[String]) -> Result<CliCommand, CliParseError> {
    let mut volume: Option<String> = None;
    let mut search: Option<String> = None;
    let mut limit = 50usize;
    let mut offset = 0usize;
    let mut path_limit: Option<usize> = None;
    let mut detail = DetailLevel::Compact;
    let mut include: Vec<IncludeSection> = Vec::new();
    let mut from_snapshot = false;
    let mut fallback = false;
    let mut walk_dir: Option<PathBuf> = None;
    let mut format = OutputFormat::Table;
    let mut compact_json = false;
    let mut redact_paths = false;
    let mut output: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut rules_dir: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help(Some("software".to_string()))),
            "--volume" | "--drive" | "-v" => volume = Some(next_value(args, &mut i, "--volume")?),
            "--search" | "-q" => search = Some(next_value(args, &mut i, "--search")?),
            "--limit" => {
                limit =
                    parse_usize_bounded(&next_value(args, &mut i, "--limit")?, "--limit", 1, 500)?;
            }
            "--offset" => {
                offset = parse_usize_bounded(
                    &next_value(args, &mut i, "--offset")?,
                    "--offset",
                    0,
                    1_000_000,
                )?;
            }
            "--path-limit" => {
                path_limit = Some(parse_usize_bounded(
                    &next_value(args, &mut i, "--path-limit")?,
                    "--path-limit",
                    1,
                    500,
                )?);
            }
            "--detail" => detail = DetailLevel::parse(&next_value(args, &mut i, "--detail")?)?,
            "--include" => {
                push_include_sections(&mut include, &next_value(args, &mut i, "--include")?)?
            }
            "--compact-json" => compact_json = true,
            "--from-snapshot" => from_snapshot = true,
            "--fallback" => fallback = true,
            "--walk-dir" => walk_dir = Some(PathBuf::from(next_value(args, &mut i, "--walk-dir")?)),
            "--format" => format = OutputFormat::parse(&next_value(args, &mut i, "--format")?)?,
            "--json" => format = OutputFormat::Json,
            "--redact-paths" => redact_paths = true,
            "--output" | "-o" => {
                output = Some(PathBuf::from(next_value(args, &mut i, "--output")?))
            }
            "--data-dir" => data_dir = Some(PathBuf::from(next_value(args, &mut i, "--data-dir")?)),
            "--rules-dir" => {
                rules_dir = Some(PathBuf::from(next_value(args, &mut i, "--rules-dir")?))
            }
            flag => {
                if !try_consume_positional_volume(flag, &mut volume) {
                    return Err(CliParseError::invalid_args(format!(
                        "software 未知参数: '{flag}'"
                    )));
                }
            }
        }
        i += 1;
    }

    let volume = volume
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| CliParseError::invalid_args("software 缺少必填参数 --volume <C:>"))?;
    let tree_source = resolve_tree_source(from_snapshot, fallback, walk_dir)?;

    Ok(CliCommand::Software(SoftwareArgs {
        volume,
        search: search
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        limit,
        offset,
        path_limit,
        detail,
        include,
        tree_source,
        format,
        compact_json,
        redact_paths,
        output,
        data_dir,
        rules_dir,
    }))
}

fn parse_snapshot_trigger(raw: &str) -> Result<SnapshotTrigger, CliParseError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "manual" => Ok(SnapshotTrigger::Manual),
        "auto_scan" | "auto-scan" | "autoscan" => Ok(SnapshotTrigger::AutoScan),
        "scheduled" | "schedule" => Ok(SnapshotTrigger::Scheduled),
        other => Err(CliParseError::invalid_args(format!(
            "无效 --trigger 值 '{other}'，仅支持 manual | auto_scan | scheduled"
        ))),
    }
}

fn parse_snapshots(args: &[String]) -> Result<CliCommand, CliParseError> {
    if let Some(first) = args.first().map(String::as_str) {
        match first {
            "create" => return parse_snapshot_create(&args[1..]),
            "list" => return parse_snapshots_list(&args[1..]),
            "-h" | "--help" | "help" => return Ok(CliCommand::Help(Some("snapshots".to_string()))),
            other if !other.starts_with('-') && !looks_like_positional_volume(other) => {
                return Err(CliParseError::invalid_args(format!(
                    "未知 snapshots 动作 '{other}'，仅支持 list | create"
                )));
            }
            _ => {}
        }
    }
    parse_snapshots_list(args)
}

fn parse_snapshots_list(args: &[String]) -> Result<CliCommand, CliParseError> {
    let mut volume: Option<String> = None;
    let mut limit = 20usize;
    let mut offset = 0usize;
    let mut format = OutputFormat::Table;
    let mut compact_json = false;
    let mut data_dir: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help(Some("snapshots list".to_string()))),
            "--volume" | "--drive" | "-v" => volume = Some(next_value(args, &mut i, "--volume")?),
            "--limit" => {
                limit =
                    parse_usize_bounded(&next_value(args, &mut i, "--limit")?, "--limit", 1, 200)?;
            }
            "--offset" => {
                offset = parse_usize_bounded(
                    &next_value(args, &mut i, "--offset")?,
                    "--offset",
                    0,
                    1_000_000,
                )?;
            }
            "--compact-json" => compact_json = true,
            "--format" => format = OutputFormat::parse(&next_value(args, &mut i, "--format")?)?,
            "--json" => format = OutputFormat::Json,
            "--data-dir" => data_dir = Some(PathBuf::from(next_value(args, &mut i, "--data-dir")?)),
            flag => {
                if !try_consume_positional_volume(flag, &mut volume) {
                    return Err(CliParseError::invalid_args(format!(
                        "snapshots 未知参数: '{flag}'"
                    )));
                }
            }
        }
        i += 1;
    }

    Ok(CliCommand::Snapshots(SnapshotsArgs {
        volume: volume
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        limit,
        offset,
        format,
        compact_json,
        data_dir,
    }))
}

fn parse_snapshot_create(args: &[String]) -> Result<CliCommand, CliParseError> {
    let mut volume: Option<String> = None;
    let mut label: Option<String> = None;
    let mut is_pinned = false;
    let mut trigger_type = SnapshotTrigger::Manual;
    let mut keep_unpinned: Option<usize> = None;
    let mut min_file_mb = 10u64;
    let mut from_snapshot = false;
    let mut fallback = false;
    let mut walk_dir: Option<PathBuf> = None;
    let mut format = OutputFormat::Table;
    let mut compact_json = false;
    let mut redact_paths = false;
    let mut output: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help(Some("snapshots create".to_string()))),
            "--volume" | "--drive" | "-v" => volume = Some(next_value(args, &mut i, "--volume")?),
            "--label" | "--tag" | "-l" => label = Some(next_value(args, &mut i, "--label")?),
            "--pin" | "--pinned" => is_pinned = true,
            "--trigger" => {
                trigger_type = parse_snapshot_trigger(&next_value(args, &mut i, "--trigger")?)?;
            }
            "--keep-unpinned" => {
                keep_unpinned = Some(parse_usize_bounded(
                    &next_value(args, &mut i, "--keep-unpinned")?,
                    "--keep-unpinned",
                    1,
                    1000,
                )?);
            }
            "--min-file-mb" => {
                let raw = next_value(args, &mut i, "--min-file-mb")?;
                let val = parse_u64_arg(&raw, "--min-file-mb")?;
                if val > 10_240 {
                    return Err(CliParseError::invalid_args(format!(
                        "--min-file-mb 取值必须在 0..=10240 之间，收到 {val}"
                    )));
                }
                min_file_mb = val;
            }
            "--from-snapshot" => from_snapshot = true,
            "--fallback" => fallback = true,
            "--walk-dir" => walk_dir = Some(PathBuf::from(next_value(args, &mut i, "--walk-dir")?)),
            "--compact-json" => compact_json = true,
            "--format" => format = OutputFormat::parse(&next_value(args, &mut i, "--format")?)?,
            "--json" => format = OutputFormat::Json,
            "--redact-paths" => redact_paths = true,
            "--output" | "-o" => {
                output = Some(PathBuf::from(next_value(args, &mut i, "--output")?))
            }
            "--data-dir" => data_dir = Some(PathBuf::from(next_value(args, &mut i, "--data-dir")?)),
            flag => {
                if !try_consume_positional_volume(flag, &mut volume) {
                    return Err(CliParseError::invalid_args(format!(
                        "snapshots create 未知参数: '{flag}'"
                    )));
                }
            }
        }
        i += 1;
    }

    if from_snapshot {
        return Err(CliParseError::invalid_args(
            "snapshots create 不支持 --from-snapshot，请使用默认 DiskPulseService、--fallback 或 --walk-dir",
        ));
    }

    let volume = volume
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            CliParseError::invalid_args("snapshots create 缺少必填参数 --volume <C:>")
        })?;
    let tree_source = resolve_tree_source(false, fallback, walk_dir)?;

    Ok(CliCommand::SnapshotCreate(SnapshotCreateArgs {
        volume,
        label: label
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        is_pinned,
        trigger_type,
        keep_unpinned,
        min_file_mb,
        tree_source,
        format,
        compact_json,
        redact_paths,
        output,
        data_dir,
    }))
}

fn parse_diff(args: &[String]) -> Result<CliCommand, CliParseError> {
    let mut volume: Option<String> = None;
    let mut base_snapshot_id: Option<String> = None;
    let mut target_snapshot_id: Option<String> = None;
    let mut min_delta_mb = 10u64;
    let mut limit = 50usize;
    let mut offset = 0usize;
    let mut detail = DetailLevel::Compact;
    let mut include: Vec<IncludeSection> = Vec::new();
    let mut from_snapshot = false;
    let mut fallback = false;
    let mut walk_dir: Option<PathBuf> = None;
    let mut format = OutputFormat::Table;
    let mut compact_json = false;
    let mut redact_paths = false;
    let mut output: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut rules_dir: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help(Some("diff".to_string()))),
            "--volume" | "--drive" | "-v" => volume = Some(next_value(args, &mut i, "--volume")?),
            "--base" => base_snapshot_id = Some(next_value(args, &mut i, "--base")?),
            "--target" => target_snapshot_id = Some(next_value(args, &mut i, "--target")?),
            "--min-delta-mb" => {
                min_delta_mb = parse_u64_arg(
                    &next_value(args, &mut i, "--min-delta-mb")?,
                    "--min-delta-mb",
                )?;
            }
            "--limit" => {
                limit =
                    parse_usize_bounded(&next_value(args, &mut i, "--limit")?, "--limit", 1, 500)?;
            }
            "--offset" => {
                offset = parse_usize_bounded(
                    &next_value(args, &mut i, "--offset")?,
                    "--offset",
                    0,
                    1_000_000,
                )?;
            }
            "--detail" => detail = DetailLevel::parse(&next_value(args, &mut i, "--detail")?)?,
            "--include" => {
                push_include_sections(&mut include, &next_value(args, &mut i, "--include")?)?
            }
            "--compact-json" => compact_json = true,
            "--from-snapshot" => from_snapshot = true,
            "--fallback" => fallback = true,
            "--walk-dir" => walk_dir = Some(PathBuf::from(next_value(args, &mut i, "--walk-dir")?)),
            "--format" => format = OutputFormat::parse(&next_value(args, &mut i, "--format")?)?,
            "--json" => format = OutputFormat::Json,
            "--redact-paths" => redact_paths = true,
            "--output" | "-o" => {
                output = Some(PathBuf::from(next_value(args, &mut i, "--output")?))
            }
            "--data-dir" => data_dir = Some(PathBuf::from(next_value(args, &mut i, "--data-dir")?)),
            "--rules-dir" => {
                rules_dir = Some(PathBuf::from(next_value(args, &mut i, "--rules-dir")?))
            }
            flag => {
                if !try_consume_positional_volume(flag, &mut volume) {
                    return Err(CliParseError::invalid_args(format!(
                        "diff 未知参数: '{flag}'"
                    )));
                }
            }
        }
        i += 1;
    }

    let volume = volume
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| CliParseError::invalid_args("diff 缺少必填参数 --volume <C:>"))?;
    let tree_source = resolve_tree_source(from_snapshot, fallback, walk_dir)?;

    Ok(CliCommand::Diff(DiffArgs {
        volume,
        base_snapshot_id: base_snapshot_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        target_snapshot_id: target_snapshot_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        min_delta_mb,
        limit,
        offset,
        detail,
        include,
        tree_source,
        format,
        compact_json,
        redact_paths,
        output,
        data_dir,
        rules_dir,
    }))
}

fn parse_quarantine(args: &[String]) -> Result<CliCommand, CliParseError> {
    if args.is_empty() {
        return Err(CliParseError::invalid_args(
            "quarantine 缺少动作，仅支持 list | purge | gc",
        ));
    }
    match args[0].as_str() {
        "-h" | "--help" | "help" => Ok(CliCommand::Help(Some("quarantine".to_string()))),
        "list" => parse_quarantine_list(&args[1..]),
        "purge" => parse_quarantine_purge(&args[1..]),
        "gc" => parse_quarantine_gc(&args[1..]),
        other => Err(CliParseError::invalid_args(format!(
            "未知 quarantine 动作 '{other}'，仅支持 list | purge | gc"
        ))),
    }
}

fn parse_quarantine_list(args: &[String]) -> Result<CliCommand, CliParseError> {
    let mut volume: Option<String> = None;
    let mut status = QuarantineStatusFilter::Active;
    let mut limit = 50usize;
    let mut offset = 0usize;
    let mut format = OutputFormat::Table;
    let mut compact_json = false;
    let mut redact_paths = false;
    let mut data_dir: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help(Some("quarantine list".to_string()))),
            "--volume" | "--drive" | "-v" => volume = Some(next_value(args, &mut i, "--volume")?),
            "--status" => {
                status = QuarantineStatusFilter::parse(&next_value(args, &mut i, "--status")?)?;
            }
            "--limit" => {
                limit =
                    parse_usize_bounded(&next_value(args, &mut i, "--limit")?, "--limit", 1, 500)?;
            }
            "--offset" => {
                offset = parse_usize_bounded(
                    &next_value(args, &mut i, "--offset")?,
                    "--offset",
                    0,
                    1_000_000,
                )?;
            }
            "--compact-json" => compact_json = true,
            "--format" => format = OutputFormat::parse(&next_value(args, &mut i, "--format")?)?,
            "--json" => format = OutputFormat::Json,
            "--redact-paths" => redact_paths = true,
            "--data-dir" => data_dir = Some(PathBuf::from(next_value(args, &mut i, "--data-dir")?)),
            flag => {
                if !try_consume_positional_volume(flag, &mut volume) {
                    return Err(CliParseError::invalid_args(format!(
                        "quarantine list 未知参数: '{flag}'"
                    )));
                }
            }
        }
        i += 1;
    }

    Ok(CliCommand::QuarantineList(QuarantineListArgs {
        volume: volume
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        status,
        limit,
        offset,
        format,
        compact_json,
        redact_paths,
        data_dir,
    }))
}

fn parse_quarantine_purge(args: &[String]) -> Result<CliCommand, CliParseError> {
    let mut ids: Vec<String> = Vec::new();
    let mut all_active = false;
    let mut expired_only = false;
    let mut volume: Option<String> = None;
    let mut confirm_purge_hash: Option<String> = None;
    let mut dry_run = false;
    let mut execute = false;
    let mut format = OutputFormat::Json;
    let mut compact_json = false;
    let mut redact_paths = false;
    let mut data_dir: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help(Some("quarantine purge".to_string()))),
            "--id" => {
                let raw = next_value(args, &mut i, "--id")?;
                let trimmed = raw.trim();
                if !trimmed.is_empty() && !ids.iter().any(|x| x == trimmed) {
                    ids.push(trimmed.to_string());
                }
            }
            "--ids" => {
                let raw = next_value(args, &mut i, "--ids")?;
                for part in raw.split(',') {
                    let trimmed = part.trim();
                    if !trimmed.is_empty() && !ids.iter().any(|x| x == trimmed) {
                        ids.push(trimmed.to_string());
                    }
                }
            }
            "--all-active" => all_active = true,
            "--expired" => expired_only = true,
            "--volume" | "--drive" | "-v" => volume = Some(next_value(args, &mut i, "--volume")?),
            "--confirm-purge-hash" => {
                confirm_purge_hash = Some(next_value(args, &mut i, "--confirm-purge-hash")?);
            }
            "--dry-run" => dry_run = true,
            "--execute" => execute = true,
            "--compact-json" => compact_json = true,
            "--format" => format = OutputFormat::parse(&next_value(args, &mut i, "--format")?)?,
            "--json" => format = OutputFormat::Json,
            "--redact-paths" => redact_paths = true,
            "--data-dir" => data_dir = Some(PathBuf::from(next_value(args, &mut i, "--data-dir")?)),
            flag => {
                if !try_consume_positional_volume(flag, &mut volume) {
                    return Err(CliParseError::invalid_args(format!(
                        "quarantine purge 未知参数: '{flag}'"
                    )));
                }
            }
        }
        i += 1;
    }

    if dry_run && execute {
        return Err(CliParseError::invalid_args(
            "--dry-run 与 --execute 互斥，请仅指定其一",
        ));
    }

    let selector_count =
        usize::from(!ids.is_empty()) + usize::from(all_active) + usize::from(expired_only);
    if selector_count == 0 {
        return Err(CliParseError::invalid_args(
            "quarantine purge 需要指定清空范围：--id <ID>、--all-active 或 --expired",
        ));
    }
    if selector_count > 1 {
        return Err(CliParseError::invalid_args(
            "--id、--all-active 与 --expired 互斥，请仅指定其一",
        ));
    }

    let confirm_purge_hash = confirm_purge_hash
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if execute && confirm_purge_hash.is_none() {
        return Err(CliParseError::policy_denied(
            "安全门禁拒绝：quarantine purge --execute 必须同时提供 --confirm-purge-hash <SHA256>（先不传 --execute 运行只读预演获取指纹）",
        ));
    }

    Ok(CliCommand::QuarantinePurge(QuarantinePurgeArgs {
        ids,
        all_active,
        expired_only,
        volume: volume
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        confirm_purge_hash,
        execute,
        format,
        compact_json,
        redact_paths,
        data_dir,
    }))
}

fn parse_quarantine_gc(args: &[String]) -> Result<CliCommand, CliParseError> {
    let mut names: Vec<String> = Vec::new();
    let mut all = false;
    let mut volume: Option<String> = None;
    let mut confirm_gc_hash: Option<String> = None;
    let mut dry_run = false;
    let mut execute = false;
    let mut format = OutputFormat::Json;
    let mut compact_json = false;
    let mut redact_paths = false;
    let mut data_dir: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help(Some("quarantine gc".to_string()))),
            "--name" => {
                let raw = next_value(args, &mut i, "--name")?;
                let trimmed = raw.trim();
                if !trimmed.is_empty() && !names.iter().any(|x| x.eq_ignore_ascii_case(trimmed)) {
                    names.push(trimmed.to_string());
                }
            }
            "--names" => {
                let raw = next_value(args, &mut i, "--names")?;
                for part in raw.split(',') {
                    let trimmed = part.trim();
                    if !trimmed.is_empty() && !names.iter().any(|x| x.eq_ignore_ascii_case(trimmed))
                    {
                        names.push(trimmed.to_string());
                    }
                }
            }
            "--all" => all = true,
            "--volume" | "--drive" | "-v" => volume = Some(next_value(args, &mut i, "--volume")?),
            "--confirm-gc-hash" => {
                confirm_gc_hash = Some(next_value(args, &mut i, "--confirm-gc-hash")?);
            }
            "--dry-run" => dry_run = true,
            "--execute" => execute = true,
            "--compact-json" => compact_json = true,
            "--format" => format = OutputFormat::parse(&next_value(args, &mut i, "--format")?)?,
            "--json" => format = OutputFormat::Json,
            "--redact-paths" => redact_paths = true,
            "--data-dir" => data_dir = Some(PathBuf::from(next_value(args, &mut i, "--data-dir")?)),
            flag => {
                if !try_consume_positional_volume(flag, &mut volume) {
                    return Err(CliParseError::invalid_args(format!(
                        "quarantine gc 未知参数: '{flag}'"
                    )));
                }
            }
        }
        i += 1;
    }

    if dry_run && execute {
        return Err(CliParseError::invalid_args(
            "--dry-run 与 --execute 互斥，请仅指定其一",
        ));
    }

    if !names.is_empty() && all {
        return Err(CliParseError::invalid_args(
            "--name 与 --all 互斥，请仅指定其一",
        ));
    }
    if names.is_empty() && !all {
        all = true;
    }

    let confirm_gc_hash = confirm_gc_hash
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if execute && confirm_gc_hash.is_none() {
        return Err(CliParseError::policy_denied(
            "安全门禁拒绝：quarantine gc --execute 必须同时提供 --confirm-gc-hash <SHA256>（先不传 --execute 运行只读预演获取指纹）",
        ));
    }

    Ok(CliCommand::QuarantineGc(QuarantineGcArgs {
        names,
        all,
        volume: volume
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        confirm_gc_hash,
        execute,
        format,
        compact_json,
        redact_paths,
        data_dir,
    }))
}

fn parse_plan(args: &[String]) -> Result<CliCommand, CliParseError> {
    let mut action: Option<CliPlanActionKind> = None;
    let mut volume: Option<String> = None;
    let mut targets: Vec<String> = Vec::new();
    let mut target_file: Option<PathBuf> = None;
    let mut older_than_ms: Option<i64> = None;
    let mut quarantine_drive: Option<String> = None;
    let mut quarantine_policy = QuarantineModePolicy::Auto;
    let mut quarantine_policy_explicit = false;
    let mut format = OutputFormat::Json;
    let mut compact_json = false;
    let mut redact_paths = false;
    let mut output: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut rules_dir: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help(Some("plan".to_string()))),
            "--action" => {
                action = Some(CliPlanActionKind::parse(&next_value(
                    args, &mut i, "--action",
                )?)?)
            }
            "--volume" | "--drive" | "-v" => volume = Some(next_value(args, &mut i, "--volume")?),
            "--target" => {
                let t = next_value(args, &mut i, "--target")?;
                let trimmed = t.trim();
                if !trimmed.is_empty() {
                    targets.push(trimmed.to_string());
                }
            }
            "--targets" => {
                let raw = next_value(args, &mut i, "--targets")?;
                for part in raw.split(',') {
                    let trimmed = part.trim();
                    if !trimmed.is_empty() {
                        targets.push(trimmed.to_string());
                    }
                }
            }
            "--target-file" => {
                target_file = Some(PathBuf::from(next_value(args, &mut i, "--target-file")?));
            }
            "--older-than" => {
                older_than_ms = Some(parse_duration_ms(
                    &next_value(args, &mut i, "--older-than")?,
                    "--older-than",
                )?);
            }
            "--quarantine-drive" => {
                quarantine_drive = Some(next_value(args, &mut i, "--quarantine-drive")?);
            }
            "--quarantine-policy" => {
                quarantine_policy =
                    parse_quarantine_policy(&next_value(args, &mut i, "--quarantine-policy")?)?;
                quarantine_policy_explicit = true;
            }
            "--compact-json" => compact_json = true,
            "--format" => format = OutputFormat::parse(&next_value(args, &mut i, "--format")?)?,
            "--json" => format = OutputFormat::Json,
            "--redact-paths" => redact_paths = true,
            "--output" | "-o" => {
                output = Some(PathBuf::from(next_value(args, &mut i, "--output")?))
            }
            "--data-dir" => data_dir = Some(PathBuf::from(next_value(args, &mut i, "--data-dir")?)),
            "--rules-dir" => {
                rules_dir = Some(PathBuf::from(next_value(args, &mut i, "--rules-dir")?))
            }
            flag => {
                return Err(CliParseError::invalid_args(format!(
                    "plan 未知参数: '{flag}'"
                )));
            }
        }
        i += 1;
    }

    let action = action.ok_or_else(|| {
        CliParseError::invalid_args("plan 缺少必填参数 --action <quarantine|dehydrate>")
    })?;
    if action == CliPlanActionKind::Dehydrate
        && (quarantine_drive.is_some() || quarantine_policy_explicit)
    {
        return Err(CliParseError::invalid_args(
            "--action dehydrate 不能与 --quarantine-drive 或 --quarantine-policy 同时使用",
        ));
    }
    if targets.is_empty() && target_file.is_none() {
        return Err(CliParseError::invalid_args(
            "plan 至少需要提供一个 --target <PATH>、--targets <p1,p2> 或 --target-file <FILE>",
        ));
    }
    if targets.len() > MAX_CLI_PLAN_TARGETS {
        return Err(CliParseError::policy_denied(format!(
            "安全门禁拒绝：单次 CLI plan 最多包含 {MAX_CLI_PLAN_TARGETS} 个目标路径"
        )));
    }

    let volume = volume
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .or_else(|| targets.first().and_then(|t| infer_volume_from_path(t)))
        .or_else(|| {
            targets
                .iter()
                .any(|t| starts_with_user_profile_placeholder(t))
                .then(String::new)
        })
        .or_else(|| target_file.as_ref().map(|_| String::new()))
        .ok_or_else(|| CliParseError::invalid_args("plan 缺少必填参数 --volume <C:>"))?;

    Ok(CliCommand::Plan(PlanArgs {
        action,
        volume,
        targets,
        target_file,
        older_than_ms,
        quarantine_drive: quarantine_drive
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        quarantine_policy,
        format,
        compact_json,
        redact_paths,
        output,
        data_dir,
        rules_dir,
    }))
}

fn parse_apply(args: &[String]) -> Result<CliCommand, CliParseError> {
    let mut plan_file: Option<PathBuf> = None;
    let mut confirm_plan_hash: Option<String> = None;
    let mut dry_run = false;
    let mut execute = false;
    let mut format = OutputFormat::Json;
    let mut compact_json = false;
    let mut data_dir: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help(Some("apply".to_string()))),
            "--plan-file" => {
                plan_file = Some(PathBuf::from(next_value(args, &mut i, "--plan-file")?));
            }
            "--confirm-plan-hash" => {
                confirm_plan_hash = Some(next_value(args, &mut i, "--confirm-plan-hash")?);
            }
            "--dry-run" => dry_run = true,
            "--execute" => execute = true,
            "--compact-json" => compact_json = true,
            "--format" => format = OutputFormat::parse(&next_value(args, &mut i, "--format")?)?,
            "--json" => format = OutputFormat::Json,
            "--data-dir" => data_dir = Some(PathBuf::from(next_value(args, &mut i, "--data-dir")?)),
            flag => {
                return Err(CliParseError::invalid_args(format!(
                    "apply 未知参数: '{flag}'"
                )));
            }
        }
        i += 1;
    }

    if dry_run && execute {
        return Err(CliParseError::invalid_args(
            "--dry-run 与 --execute 互斥，请仅指定其一",
        ));
    }

    let plan_file = plan_file
        .ok_or_else(|| CliParseError::invalid_args("apply 缺少必填参数 --plan-file <PATH>"))?;
    let confirm_plan_hash = confirm_plan_hash
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CliParseError::policy_denied(
                "安全门禁拒绝：apply 必须提供 --confirm-plan-hash <SHA256> 以验证计划未被篡改",
            )
        })?;

    Ok(CliCommand::Apply(ApplyArgs {
        plan_file,
        confirm_plan_hash,
        execute,
        format,
        compact_json,
        data_dir,
    }))
}

fn infer_volume_from_path(raw: &str) -> Option<String> {
    let bytes = raw.trim().as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

fn starts_with_user_profile_placeholder(raw: &str) -> bool {
    const TOKEN: &str = "%USERPROFILE%";
    let trimmed = raw.trim();
    if trimmed.len() < TOKEN.len() {
        return false;
    }
    let Some(head) = trimmed.get(..TOKEN.len()) else {
        return false;
    };
    if !head.eq_ignore_ascii_case(TOKEN) {
        return false;
    }
    let rest = &trimmed[TOKEN.len()..];
    rest.is_empty() || rest.starts_with('\\') || rest.starts_with('/')
}

fn parse_preflight(args: &[String]) -> Result<CliCommand, CliParseError> {
    let mut volume: Option<String> = None;
    let mut profile = PreflightProfile::All;
    let mut detail = DetailLevel::Standard;
    let mut include: Vec<IncludeSection> = Vec::new();
    let mut verify_duplicate_hashes = false;
    let mut include_system = false;
    let mut retention_policy = CliDuplicateRetentionPolicy::Manual;
    let mut min_dormant_days = 30u32;
    let mut min_dup_mb = 1u64;
    let mut limit = 50usize;
    let mut offset = 0usize;
    let mut from_snapshot = false;
    let mut fallback = false;
    let mut walk_dir: Option<PathBuf> = None;
    let mut format = OutputFormat::Table;
    let mut compact_json = false;
    let mut redact_paths = false;
    let mut output: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut rules_dir: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help(Some("preflight".to_string()))),
            "--volume" | "--drive" | "-v" => volume = Some(next_value(args, &mut i, "--volume")?),
            "--profile" => {
                profile = PreflightProfile::parse(&next_value(args, &mut i, "--profile")?)?
            }
            "--detail" => detail = DetailLevel::parse(&next_value(args, &mut i, "--detail")?)?,
            "--include" => {
                push_include_sections(&mut include, &next_value(args, &mut i, "--include")?)?
            }
            "--verify-duplicate-hashes" => verify_duplicate_hashes = true,
            "--include-system" => include_system = true,
            "--retention-policy" => {
                retention_policy = CliDuplicateRetentionPolicy::parse(&next_value(
                    args,
                    &mut i,
                    "--retention-policy",
                )?)?;
            }
            "--min-dormant-days" => {
                min_dormant_days = parse_u32_bounded(
                    &next_value(args, &mut i, "--min-dormant-days")?,
                    "--min-dormant-days",
                    0,
                    3650,
                )?;
            }
            "--min-dup-mb" => {
                min_dup_mb =
                    parse_u64_arg(&next_value(args, &mut i, "--min-dup-mb")?, "--min-dup-mb")?;
            }
            "--limit" => {
                limit =
                    parse_usize_bounded(&next_value(args, &mut i, "--limit")?, "--limit", 1, 500)?;
            }
            "--offset" => {
                offset = parse_usize_bounded(
                    &next_value(args, &mut i, "--offset")?,
                    "--offset",
                    0,
                    1_000_000,
                )?;
            }
            "--compact-json" => compact_json = true,
            "--from-snapshot" => from_snapshot = true,
            "--fallback" => fallback = true,
            "--walk-dir" => walk_dir = Some(PathBuf::from(next_value(args, &mut i, "--walk-dir")?)),
            "--format" => format = OutputFormat::parse(&next_value(args, &mut i, "--format")?)?,
            "--json" => format = OutputFormat::Json,
            "--redact-paths" => redact_paths = true,
            "--output" | "-o" => {
                output = Some(PathBuf::from(next_value(args, &mut i, "--output")?))
            }
            "--data-dir" => data_dir = Some(PathBuf::from(next_value(args, &mut i, "--data-dir")?)),
            "--rules-dir" => {
                rules_dir = Some(PathBuf::from(next_value(args, &mut i, "--rules-dir")?))
            }
            flag => {
                if !try_consume_positional_volume(flag, &mut volume) {
                    return Err(CliParseError::invalid_args(format!(
                        "preflight 未知参数: '{flag}'"
                    )));
                }
            }
        }
        i += 1;
    }

    let volume = volume
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| CliParseError::invalid_args("preflight 缺少必填参数 --volume <C:>"))?;

    let tree_source = resolve_tree_source(from_snapshot, fallback, walk_dir)?;

    Ok(CliCommand::Preflight(PreflightArgs {
        volume,
        profile,
        detail,
        include,
        verify_duplicate_hashes,
        include_system,
        retention_policy,
        min_dormant_days,
        min_dup_mb,
        limit,
        offset,
        tree_source,
        format,
        compact_json,
        redact_paths,
        output,
        data_dir,
        rules_dir,
    }))
}

fn parse_schedule(args: &[String]) -> Result<CliCommand, CliParseError> {
    if args.is_empty() {
        return Err(CliParseError::invalid_args(
            "schedule 缺少动作，仅支持 list | show | validate | run",
        ));
    }
    match args[0].as_str() {
        "-h" | "--help" | "help" => Ok(CliCommand::Help(Some("schedule".to_string()))),
        "list" => parse_schedule_list(&args[1..]),
        "show" => parse_schedule_show(&args[1..]),
        "validate" => parse_schedule_validate(&args[1..]),
        "run" => parse_schedule_run(&args[1..]),
        other => Err(CliParseError::invalid_args(format!(
            "未知 schedule 动作 '{other}'，仅支持 list | show | validate | run"
        ))),
    }
}

fn parse_schedule_list(args: &[String]) -> Result<CliCommand, CliParseError> {
    let mut volume: Option<String> = None;
    let mut enabled_only = false;
    let mut json = false;
    let mut data_dir: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help(Some("schedule list".to_string()))),
            "--volume" | "--drive" | "-v" => volume = Some(next_value(args, &mut i, "--volume")?),
            "--enabled-only" => enabled_only = true,
            "--json" => json = true,
            "--data-dir" => data_dir = Some(PathBuf::from(next_value(args, &mut i, "--data-dir")?)),
            flag => {
                if !try_consume_positional_volume(flag, &mut volume) {
                    return Err(CliParseError::invalid_args(format!(
                        "schedule list 未知参数: '{flag}'"
                    )));
                }
            }
        }
        i += 1;
    }
    Ok(CliCommand::ScheduleList(ScheduleListArgs {
        volume,
        enabled_only,
        json,
        data_dir,
    }))
}

fn parse_schedule_show(args: &[String]) -> Result<CliCommand, CliParseError> {
    let mut id: Option<String> = None;
    let mut json = false;
    let mut data_dir: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help(Some("schedule show".to_string()))),
            "--id" => id = Some(next_value(args, &mut i, "--id")?),
            "--json" => json = true,
            "--data-dir" => data_dir = Some(PathBuf::from(next_value(args, &mut i, "--data-dir")?)),
            flag => {
                return Err(CliParseError::invalid_args(format!(
                    "schedule show 未知参数: '{flag}'"
                )));
            }
        }
        i += 1;
    }
    let id = id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CliParseError::invalid_args("schedule show 缺少必填参数 --id <ID>"))?;
    Ok(CliCommand::ScheduleShow(ScheduleShowArgs {
        id,
        json,
        data_dir,
    }))
}

fn parse_schedule_validate(args: &[String]) -> Result<CliCommand, CliParseError> {
    let mut id: Option<String> = None;
    let mut confirm_policy_hash: Option<String> = None;
    let mut json = false;
    let mut data_dir: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help(Some("schedule validate".to_string()))),
            "--id" => id = Some(next_value(args, &mut i, "--id")?),
            "--confirm-policy-hash" => {
                confirm_policy_hash = Some(next_value(args, &mut i, "--confirm-policy-hash")?);
            }
            "--json" => json = true,
            "--data-dir" => data_dir = Some(PathBuf::from(next_value(args, &mut i, "--data-dir")?)),
            flag => {
                return Err(CliParseError::invalid_args(format!(
                    "schedule validate 未知参数: '{flag}'"
                )));
            }
        }
        i += 1;
    }
    let id = id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CliParseError::invalid_args("schedule validate 缺少必填参数 --id <ID>"))?;
    Ok(CliCommand::ScheduleValidate(ScheduleValidateArgs {
        id,
        confirm_policy_hash,
        json,
        data_dir,
    }))
}

fn parse_schedule_run(args: &[String]) -> Result<CliCommand, CliParseError> {
    let mut id: Option<String> = None;
    let mut dry_run = false;
    let mut apply = false;
    let mut confirm_policy_hash: Option<String> = None;
    let mut from_snapshot = false;
    let mut fallback = false;
    let mut walk_dir: Option<PathBuf> = None;
    let mut json = false;
    let mut data_dir: Option<PathBuf> = None;
    let mut rules_dir: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help(Some("schedule run".to_string()))),
            "--id" => id = Some(next_value(args, &mut i, "--id")?),
            "--dry-run" => dry_run = true,
            "--apply" => apply = true,
            "--confirm-policy-hash" => {
                confirm_policy_hash = Some(next_value(args, &mut i, "--confirm-policy-hash")?);
            }
            "--from-snapshot" => from_snapshot = true,
            "--fallback" => fallback = true,
            "--walk-dir" => walk_dir = Some(PathBuf::from(next_value(args, &mut i, "--walk-dir")?)),
            "--json" => json = true,
            "--data-dir" => data_dir = Some(PathBuf::from(next_value(args, &mut i, "--data-dir")?)),
            "--rules-dir" => {
                rules_dir = Some(PathBuf::from(next_value(args, &mut i, "--rules-dir")?))
            }
            flag => {
                return Err(CliParseError::invalid_args(format!(
                    "schedule run 未知参数: '{flag}'"
                )));
            }
        }
        i += 1;
    }

    if dry_run && apply {
        return Err(CliParseError::invalid_args(
            "--dry-run 与 --apply 互斥，请仅指定其一",
        ));
    }

    let id = id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CliParseError::invalid_args("schedule run 缺少必填参数 --id <ID>"))?;

    if apply
        && confirm_policy_hash
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
    {
        return Err(CliParseError::policy_denied(
            "安全门禁拒绝：--apply 必须同时提供 --confirm-policy-hash <sha256>（默认不传 --apply 为只读 --dry-run）",
        ));
    }

    if apply && rules_dir.is_some() {
        return Err(CliParseError::policy_denied(
            "安全门禁拒绝：schedule run --apply 禁止使用 --rules-dir 覆盖内置规则目录（防止绕过 policy_fingerprint 绑定）",
        ));
    }

    if apply && walk_dir.is_some() {
        return Err(CliParseError::policy_denied(
            "安全门禁拒绝：schedule run --apply 禁止使用 --walk-dir 覆盖扫描来源",
        ));
    }

    let tree_source = resolve_tree_source(from_snapshot, fallback, walk_dir)?;

    Ok(CliCommand::ScheduleRun(ScheduleRunArgs {
        id,
        apply,
        confirm_policy_hash,
        tree_source,
        json,
        data_dir,
        rules_dir,
    }))
}

fn parse_playbook(args: &[String]) -> Result<CliCommand, CliParseError> {
    if args.is_empty() {
        return Err(CliParseError::invalid_args(
            "playbook 缺少动作，仅支持 list | validate | preview",
        ));
    }
    match args[0].as_str() {
        "-h" | "--help" | "help" => Ok(CliCommand::Help(Some("playbook".to_string()))),
        "list" => parse_playbook_list(&args[1..]),
        "validate" => parse_playbook_validate(&args[1..]),
        "preview" => parse_playbook_preview(&args[1..]),
        other => Err(CliParseError::invalid_args(format!(
            "未知 playbook 动作 '{other}'，仅支持 list | validate | preview"
        ))),
    }
}

fn parse_playbook_list(args: &[String]) -> Result<CliCommand, CliParseError> {
    let mut json = false;
    let mut data_dir: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help(Some("playbook list".to_string()))),
            "--json" => json = true,
            "--data-dir" => data_dir = Some(PathBuf::from(next_value(args, &mut i, "--data-dir")?)),
            flag => {
                return Err(CliParseError::invalid_args(format!(
                    "playbook list 未知参数: '{flag}'"
                )));
            }
        }
        i += 1;
    }
    Ok(CliCommand::PlaybookList(PlaybookListArgs {
        json,
        data_dir,
    }))
}

fn parse_playbook_validate(args: &[String]) -> Result<CliCommand, CliParseError> {
    let mut id: Option<String> = None;
    let mut json = false;
    let mut data_dir: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help(Some("playbook validate".to_string()))),
            "--id" => id = Some(next_value(args, &mut i, "--id")?),
            "--json" => json = true,
            "--data-dir" => data_dir = Some(PathBuf::from(next_value(args, &mut i, "--data-dir")?)),
            flag => {
                return Err(CliParseError::invalid_args(format!(
                    "playbook validate 未知参数: '{flag}'"
                )));
            }
        }
        i += 1;
    }
    let id = id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CliParseError::invalid_args("playbook validate 缺少必填参数 --id <ID>"))?;
    Ok(CliCommand::PlaybookValidate(PlaybookValidateArgs {
        id,
        json,
        data_dir,
    }))
}

fn parse_playbook_preview(args: &[String]) -> Result<CliCommand, CliParseError> {
    let mut id: Option<String> = None;
    let mut volume: Option<String> = None;
    let mut from_snapshot = false;
    let mut fallback = false;
    let mut walk_dir: Option<PathBuf> = None;
    let mut json = false;
    let mut data_dir: Option<PathBuf> = None;
    let mut rules_dir: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help(Some("playbook preview".to_string()))),
            "--id" => id = Some(next_value(args, &mut i, "--id")?),
            "--volume" | "--drive" | "-v" => volume = Some(next_value(args, &mut i, "--volume")?),
            "--from-snapshot" => from_snapshot = true,
            "--fallback" => fallback = true,
            "--walk-dir" => walk_dir = Some(PathBuf::from(next_value(args, &mut i, "--walk-dir")?)),
            "--json" => json = true,
            "--data-dir" => data_dir = Some(PathBuf::from(next_value(args, &mut i, "--data-dir")?)),
            "--rules-dir" => {
                rules_dir = Some(PathBuf::from(next_value(args, &mut i, "--rules-dir")?))
            }
            flag => {
                if !try_consume_positional_volume(flag, &mut volume) {
                    return Err(CliParseError::invalid_args(format!(
                        "playbook preview 未知参数: '{flag}'"
                    )));
                }
            }
        }
        i += 1;
    }

    let id = id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CliParseError::invalid_args("playbook preview 缺少必填参数 --id <ID>"))?;
    let volume = volume
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            CliParseError::invalid_args("playbook preview 缺少必填参数 --volume <C:>")
        })?;
    let tree_source = resolve_tree_source(from_snapshot, fallback, walk_dir)?;

    Ok(CliCommand::PlaybookPreview(PlaybookPreviewArgs {
        id,
        volume,
        tree_source,
        json,
        data_dir,
        rules_dir,
    }))
}

fn parse_report(args: &[String]) -> Result<CliCommand, CliParseError> {
    let mut volume: Option<String> = None;
    let mut format = ReportFormat::Markdown;
    let mut compact_json = false;
    let mut explicit_redact = false;
    let mut no_redact = false;
    let mut top = 10usize;
    let mut min_size_mb = 10u64;
    let mut min_dormant_days = 30u32;
    let mut min_dup_mb = 10u64;
    let mut include_system = false;
    let mut from_snapshot = false;
    let mut fallback = false;
    let mut walk_dir: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut rules_dir: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help(Some("report".to_string()))),
            "--volume" | "--drive" | "-v" => volume = Some(next_value(args, &mut i, "--volume")?),
            "--format" => format = ReportFormat::parse(&next_value(args, &mut i, "--format")?)?,
            "--markdown" | "--md" => format = ReportFormat::Markdown,
            "--json" => format = ReportFormat::Json,
            "--sarif" => format = ReportFormat::Sarif,
            "--table" => format = ReportFormat::Table,
            "--compact-json" => compact_json = true,
            "--redact-paths" => explicit_redact = true,
            "--no-redact" => no_redact = true,
            "--top" | "--limit" => {
                top = parse_usize_bounded(&next_value(args, &mut i, "--top")?, "--top", 1, 100)?;
            }
            "--min-size-mb" => {
                min_size_mb =
                    parse_u64_arg(&next_value(args, &mut i, "--min-size-mb")?, "--min-size-mb")?;
                if min_size_mb > 1_048_576 {
                    return Err(CliParseError::invalid_args(
                        "--min-size-mb 必须在 0..=1048576 范围内",
                    ));
                }
            }
            "--min-dormant-days" => {
                min_dormant_days = parse_u32_bounded(
                    &next_value(args, &mut i, "--min-dormant-days")?,
                    "--min-dormant-days",
                    1,
                    3650,
                )?;
            }
            "--min-dup-mb" => {
                min_dup_mb =
                    parse_u64_arg(&next_value(args, &mut i, "--min-dup-mb")?, "--min-dup-mb")?;
                if min_dup_mb > 10_240 {
                    return Err(CliParseError::invalid_args(
                        "--min-dup-mb 必须在 0..=10240 范围内",
                    ));
                }
            }
            "--include-system" => include_system = true,
            "--from-snapshot" => from_snapshot = true,
            "--fallback" => fallback = true,
            "--walk-dir" => walk_dir = Some(PathBuf::from(next_value(args, &mut i, "--walk-dir")?)),
            "--output" | "-o" => {
                output = Some(PathBuf::from(next_value(args, &mut i, "--output")?))
            }
            "--data-dir" => data_dir = Some(PathBuf::from(next_value(args, &mut i, "--data-dir")?)),
            "--rules-dir" => {
                rules_dir = Some(PathBuf::from(next_value(args, &mut i, "--rules-dir")?))
            }
            flag => {
                if !try_consume_positional_volume(flag, &mut volume) {
                    return Err(CliParseError::invalid_args(format!(
                        "report 未知参数: '{flag}'"
                    )));
                }
            }
        }
        i += 1;
    }

    if explicit_redact && no_redact {
        return Err(CliParseError::invalid_args(
            "--redact-paths 与 --no-redact 互斥，请仅指定其一",
        ));
    }

    let volume = volume
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| CliParseError::invalid_args("report 缺少必填参数 --volume <C:>"))?;

    let tree_source = resolve_tree_source(from_snapshot, fallback, walk_dir)?;

    Ok(CliCommand::Report(ReportArgs {
        volume,
        tree_source,
        format,
        compact_json,
        redact_paths: !no_redact,
        top,
        min_size_mb,
        min_dormant_days,
        min_dup_mb,
        include_system,
        output,
        data_dir,
        rules_dir,
    }))
}

fn resolve_tree_source(
    from_snapshot: bool,
    fallback: bool,
    walk_dir: Option<PathBuf>,
) -> Result<TreeSourceArgs, CliParseError> {
    let specified =
        usize::from(from_snapshot) + usize::from(fallback) + usize::from(walk_dir.is_some());
    if specified > 1 {
        return Err(CliParseError::invalid_args(
            "--from-snapshot、--fallback 与 --walk-dir 互不兼容，请仅指定其一",
        ));
    }
    if from_snapshot {
        Ok(TreeSourceArgs::FromSnapshot)
    } else if fallback {
        Ok(TreeSourceArgs::Fallback)
    } else if let Some(dir) = walk_dir {
        Ok(TreeSourceArgs::WalkDir(dir))
    } else {
        Ok(TreeSourceArgs::ServicePreferred)
    }
}

fn next_value(args: &[String], idx: &mut usize, flag: &str) -> Result<String, CliParseError> {
    let next = *idx + 1;
    if next >= args.len() {
        return Err(CliParseError::invalid_args(format!("参数 {flag} 缺少取值")));
    }
    *idx = next;
    Ok(args[next].clone())
}
