use std::fmt;
use std::path::PathBuf;

use core_protocol::{DEFAULT_DIFF_NOISE_THRESHOLD_BYTES, DEFAULT_PRUNE_MIN_FILE_BYTES};
use core_snapshot::DiffSortMode;

pub const MIB: u64 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Help,
    Scan(ScanArgs),
    Walk(WalkArgs),
    Snapshots(SnapshotsArgs),
    Diff(DiffArgs),
    SelfTest(SelfTestArgs),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanArgs {
    pub volume: String,
    pub force_fallback: bool,
    pub allow_fallback: bool,
    pub query_vss: bool,
    pub top: usize,
    pub db: Option<PathBuf>,
    pub save: bool,
    pub label: Option<String>,
    pub pin: bool,
    pub min_file_bytes: u64,
    pub diff_latest: bool,
    pub diff_against: Option<String>,
    pub noise_threshold_bytes: u64,
    pub preserve_ancestors: bool,
    pub json: bool,
}

impl Default for ScanArgs {
    fn default() -> Self {
        Self {
            volume: "C:".to_string(),
            force_fallback: false,
            allow_fallback: true,
            query_vss: true,
            top: 15,
            db: None,
            save: false,
            label: None,
            pin: false,
            min_file_bytes: DEFAULT_PRUNE_MIN_FILE_BYTES,
            diff_latest: false,
            diff_against: None,
            noise_threshold_bytes: DEFAULT_DIFF_NOISE_THRESHOLD_BYTES,
            preserve_ancestors: false,
            json: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkArgs {
    pub dir: PathBuf,
    pub volume: Option<String>,
    pub simulated_used_bytes: Option<u64>,
    pub simulated_vss_bytes: Option<u64>,
    pub top: usize,
    pub db: Option<PathBuf>,
    pub save: bool,
    pub label: Option<String>,
    pub pin: bool,
    pub min_file_bytes: u64,
    pub diff_latest: bool,
    pub diff_against: Option<String>,
    pub noise_threshold_bytes: u64,
    pub preserve_ancestors: bool,
    pub json: bool,
}

impl Default for WalkArgs {
    fn default() -> Self {
        Self {
            dir: PathBuf::new(),
            volume: None,
            simulated_used_bytes: None,
            simulated_vss_bytes: None,
            top: 15,
            db: None,
            save: false,
            label: None,
            pin: false,
            min_file_bytes: DEFAULT_PRUNE_MIN_FILE_BYTES,
            diff_latest: false,
            diff_against: None,
            noise_threshold_bytes: DEFAULT_DIFF_NOISE_THRESHOLD_BYTES,
            preserve_ancestors: false,
            json: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnapshotsArgs {
    pub db: Option<PathBuf>,
    pub volume: Option<String>,
    pub pinned_only: bool,
    pub limit: Option<usize>,
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffArgs {
    pub base_id: String,
    pub target_id: String,
    pub db: Option<PathBuf>,
    pub noise_threshold_bytes: u64,
    pub top: usize,
    pub sort_mode: DiffSortMode,
    pub preserve_ancestors: bool,
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SelfTestArgs {
    pub dir: Option<PathBuf>,
    pub keep: bool,
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    pub message: String,
}

impl CliError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

pub fn help_text() -> &'static str {
    r#"DiskPulse P1 命令行 POC (diskpulse-poc)
用于验证单卷扫描总账、幽灵空间防双计对账、SQLite 剪枝快照、双快照线性 Diff 与降级目录离线自测。

用法:
  diskpulse-poc <SUBCOMMAND> [OPTIONS]

子命令:
  scan [VOLUME]            扫描指定本地卷（默认 C:；NTFS 优先 raw $MFT，受限时自动降级并行遍历）
  walk <DIR>               离线降级模式扫描任意目录（无需提权，支持模拟幽灵空间对账、快照与 Diff）
  snapshots                列出 SQLite 中已保存的剪枝快照
  diff <BASE> <TARGET>     对比两份已保存快照并输出线性 Diff 报告与耗时
  self-test                在临时沙盒目录运行完整 P1 离线端到端闭环自测
  help                     显示本帮助信息

常用选项:
  scan:
    --volume <C:>          目标盘符（也可直接作为位置参数）
    --fallback             强制使用并行遍历降级模式 (WalkFallback)
    --no-fallback          禁止降级（NTFS raw $MFT 不可用时报错退出）
    --no-vss               跳过 vssadmin VSS 阴影副本查询
    --top <N>              展示顶层目录/大户前 N 项（默认 15）
    --db <PATH>            显式指定 SQLite 路径（默认自动探测便携 data\diskpulse.db 或 %LOCALAPPDATA%）
    --save                 剪枝落盘为快照并输出写入耗时与节点统计
    --label <TEXT>         配合 --save 指定快照标签
    --pin                  配合 --save 将快照钉选保护
    --min-file-mb <N>      剪枝保留单文件阈值 MiB（默认 10）
    --min-file-bytes <N>   按字节指定剪枝单文件阈值
    --diff-latest          与同卷最新历史快照做 live Diff
    --diff-against <ID>    与指定历史快照 ID 做 live Diff
    --noise-mb <N>         Diff 噪声过滤阈值 MiB（默认 1）
    --noise-bytes <N>      按字节指定 Diff 噪声阈值
    --preserve-ancestors   Diff 输出保留变化节点的祖先目录链
    --json                 输出完整结构化 JSON

  walk <DIR>:
    --volume <V:>          逻辑卷标识（默认取目录盘符或 X:）
    --simulated-used-bytes <N>  模拟卷总已用字节（用于离线验证总账守恒与幽灵差额）
    --simulated-vss-bytes <N>   模拟 VSS 已用字节（用于离线验证 ghost_breakdown）
    其余支持与 scan 相同的 --top / --db / --save / --label / --pin / --min-file-* / --diff-* / --noise-* / --preserve-ancestors / --json

  snapshots:
    --db <PATH>            显式指定 SQLite 路径
    --volume <C:>          仅过滤指定盘符
    --pinned-only          仅显示已钉选快照
    --limit <N>            最多返回 N 条
    --json                 输出 JSON

  diff <BASE_ID> <TARGET_ID>:
    --db <PATH>            显式指定 SQLite 路径
    --noise-mb <N>         噪声过滤阈值 MiB（默认 1）
    --noise-bytes <N>      按字节指定噪声过滤阈值
    --top <N>              输出前 N 条变化（默认 20）
    --sort <delta|abs|hash> 排序方式（默认 delta）
    --preserve-ancestors   保留变化节点的祖先目录链
    --json                 输出 JSON

  self-test:
    --dir <PATH>           指定沙盒目录（默认系统临时目录）
    --keep                 自测完成后保留沙盒目录与 SQLite 文件
    --json                 输出 JSON

M-P1 实机核验示例（提权终端）:
  diskpulse-poc scan C: --no-fallback --save --label "M-P1 基线"
  diskpulse-poc scan C: --no-fallback --diff-latest --save --label "M-P1 复测"
  diskpulse-poc snapshots --volume C:
  diskpulse-poc diff <BASE_ID> <TARGET_ID>
  diskpulse-poc self-test
"#
}

pub fn parse_args<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let items: Vec<String> = args.into_iter().map(Into::into).collect();
    if items.is_empty() {
        return Ok(Command::Help);
    }

    match items[0].as_str() {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "scan" => parse_scan(&items[1..]),
        "walk" => parse_walk(&items[1..]),
        "snapshots" => parse_snapshots(&items[1..]),
        "diff" => parse_diff(&items[1..]),
        "self-test" | "selftest" => parse_self_test(&items[1..]),
        other => Err(CliError::new(format!(
            "未知子命令 '{other}'，运行 `diskpulse-poc --help` 查看用法"
        ))),
    }
}

fn parse_scan(args: &[String]) -> Result<Command, CliError> {
    let mut out = ScanArgs::default();
    let mut positional_volume_set = false;
    let mut i = 0usize;

    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--volume" | "-v" => {
                out.volume = next_value(args, &mut i, "--volume")?;
                positional_volume_set = true;
            }
            "--fallback" => out.force_fallback = true,
            "--no-fallback" => out.allow_fallback = false,
            "--no-vss" => out.query_vss = false,
            "--top" => out.top = parse_usize(&next_value(args, &mut i, "--top")?, "--top")?,
            "--db" => out.db = Some(PathBuf::from(next_value(args, &mut i, "--db")?)),
            "--save" => out.save = true,
            "--label" => out.label = Some(next_value(args, &mut i, "--label")?),
            "--pin" => out.pin = true,
            "--min-file-mb" => {
                let mb = parse_u64(&next_value(args, &mut i, "--min-file-mb")?, "--min-file-mb")?;
                out.min_file_bytes = mb.saturating_mul(MIB);
            }
            "--min-file-bytes" => {
                out.min_file_bytes = parse_u64(
                    &next_value(args, &mut i, "--min-file-bytes")?,
                    "--min-file-bytes",
                )?;
            }
            "--diff-latest" => out.diff_latest = true,
            "--diff-against" => {
                out.diff_against = Some(next_value(args, &mut i, "--diff-against")?)
            }
            "--noise-mb" => {
                let mb = parse_u64(&next_value(args, &mut i, "--noise-mb")?, "--noise-mb")?;
                out.noise_threshold_bytes = mb.saturating_mul(MIB);
            }
            "--noise-bytes" => {
                out.noise_threshold_bytes =
                    parse_u64(&next_value(args, &mut i, "--noise-bytes")?, "--noise-bytes")?;
            }
            "--preserve-ancestors" => out.preserve_ancestors = true,
            "--json" => out.json = true,
            raw if raw.starts_with('-') => {
                return Err(CliError::new(format!("scan 不支持的选项 '{raw}'")));
            }
            positional => {
                if positional_volume_set {
                    return Err(CliError::new(format!(
                        "scan 收到多余的位置参数 '{positional}'"
                    )));
                }
                out.volume = positional.to_string();
                positional_volume_set = true;
            }
        }
        i += 1;
    }

    if out.force_fallback && !out.allow_fallback {
        return Err(CliError::new("不能同时指定 --fallback 与 --no-fallback"));
    }
    if out.diff_latest && out.diff_against.is_some() {
        return Err(CliError::new(
            "不能同时指定 --diff-latest 与 --diff-against",
        ));
    }

    Ok(Command::Scan(out))
}

fn parse_walk(args: &[String]) -> Result<Command, CliError> {
    let mut out = WalkArgs::default();
    let mut dir_set = false;
    let mut i = 0usize;

    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--volume" | "-v" => out.volume = Some(next_value(args, &mut i, "--volume")?),
            "--simulated-used-bytes" => {
                out.simulated_used_bytes = Some(parse_u64(
                    &next_value(args, &mut i, "--simulated-used-bytes")?,
                    "--simulated-used-bytes",
                )?);
            }
            "--simulated-vss-bytes" => {
                out.simulated_vss_bytes = Some(parse_u64(
                    &next_value(args, &mut i, "--simulated-vss-bytes")?,
                    "--simulated-vss-bytes",
                )?);
            }
            "--top" => out.top = parse_usize(&next_value(args, &mut i, "--top")?, "--top")?,
            "--db" => out.db = Some(PathBuf::from(next_value(args, &mut i, "--db")?)),
            "--save" => out.save = true,
            "--label" => out.label = Some(next_value(args, &mut i, "--label")?),
            "--pin" => out.pin = true,
            "--min-file-mb" => {
                let mb = parse_u64(&next_value(args, &mut i, "--min-file-mb")?, "--min-file-mb")?;
                out.min_file_bytes = mb.saturating_mul(MIB);
            }
            "--min-file-bytes" => {
                out.min_file_bytes = parse_u64(
                    &next_value(args, &mut i, "--min-file-bytes")?,
                    "--min-file-bytes",
                )?;
            }
            "--diff-latest" => out.diff_latest = true,
            "--diff-against" => {
                out.diff_against = Some(next_value(args, &mut i, "--diff-against")?)
            }
            "--noise-mb" => {
                let mb = parse_u64(&next_value(args, &mut i, "--noise-mb")?, "--noise-mb")?;
                out.noise_threshold_bytes = mb.saturating_mul(MIB);
            }
            "--noise-bytes" => {
                out.noise_threshold_bytes =
                    parse_u64(&next_value(args, &mut i, "--noise-bytes")?, "--noise-bytes")?;
            }
            "--preserve-ancestors" => out.preserve_ancestors = true,
            "--json" => out.json = true,
            raw if raw.starts_with('-') => {
                return Err(CliError::new(format!("walk 不支持的选项 '{raw}'")));
            }
            positional => {
                if dir_set {
                    return Err(CliError::new(format!(
                        "walk 收到多余的位置参数 '{positional}'"
                    )));
                }
                out.dir = PathBuf::from(positional);
                dir_set = true;
            }
        }
        i += 1;
    }

    if !dir_set {
        return Err(CliError::new(
            "walk 缺少必填目录参数，例如: `diskpulse-poc walk D:\\sandbox`",
        ));
    }
    if out.diff_latest && out.diff_against.is_some() {
        return Err(CliError::new(
            "不能同时指定 --diff-latest 与 --diff-against",
        ));
    }

    Ok(Command::Walk(out))
}

fn parse_snapshots(args: &[String]) -> Result<Command, CliError> {
    let mut out = SnapshotsArgs::default();
    let mut i = 0usize;

    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--db" => out.db = Some(PathBuf::from(next_value(args, &mut i, "--db")?)),
            "--volume" | "-v" => out.volume = Some(next_value(args, &mut i, "--volume")?),
            "--pinned-only" => out.pinned_only = true,
            "--limit" => {
                out.limit = Some(parse_usize(
                    &next_value(args, &mut i, "--limit")?,
                    "--limit",
                )?);
            }
            "--json" => out.json = true,
            other => {
                return Err(CliError::new(format!("snapshots 不支持的参数 '{other}'")));
            }
        }
        i += 1;
    }

    Ok(Command::Snapshots(out))
}

fn parse_diff(args: &[String]) -> Result<Command, CliError> {
    let mut base_id: Option<String> = None;
    let mut target_id: Option<String> = None;
    let mut db: Option<PathBuf> = None;
    let mut noise_threshold_bytes = DEFAULT_DIFF_NOISE_THRESHOLD_BYTES;
    let mut top = 20usize;
    let mut sort_mode = DiffSortMode::DeltaDesc;
    let mut preserve_ancestors = false;
    let mut json = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--db" => db = Some(PathBuf::from(next_value(args, &mut i, "--db")?)),
            "--noise-mb" => {
                let mb = parse_u64(&next_value(args, &mut i, "--noise-mb")?, "--noise-mb")?;
                noise_threshold_bytes = mb.saturating_mul(MIB);
            }
            "--noise-bytes" => {
                noise_threshold_bytes =
                    parse_u64(&next_value(args, &mut i, "--noise-bytes")?, "--noise-bytes")?;
            }
            "--top" => top = parse_usize(&next_value(args, &mut i, "--top")?, "--top")?,
            "--sort" => {
                let raw = next_value(args, &mut i, "--sort")?;
                sort_mode = match raw.to_ascii_lowercase().as_str() {
                    "delta" | "delta_desc" => DiffSortMode::DeltaDesc,
                    "abs" | "abs_delta_desc" => DiffSortMode::AbsDeltaDesc,
                    "hash" | "path_hash_asc" => DiffSortMode::PathHashAsc,
                    other => {
                        return Err(CliError::new(format!(
                            "--sort 值 '{other}' 无效，可选: delta | abs | hash"
                        )));
                    }
                };
            }
            "--preserve-ancestors" => preserve_ancestors = true,
            "--json" => json = true,
            raw if raw.starts_with('-') => {
                return Err(CliError::new(format!("diff 不支持的选项 '{raw}'")));
            }
            positional => {
                if base_id.is_none() {
                    base_id = Some(positional.to_string());
                } else if target_id.is_none() {
                    target_id = Some(positional.to_string());
                } else {
                    return Err(CliError::new(format!(
                        "diff 收到多余的位置参数 '{positional}'"
                    )));
                }
            }
        }
        i += 1;
    }

    let (Some(base_id), Some(target_id)) = (base_id, target_id) else {
        return Err(CliError::new(
            "diff 需要两个快照 ID 参数，例如: `diskpulse-poc diff <BASE_ID> <TARGET_ID>`",
        ));
    };

    Ok(Command::Diff(DiffArgs {
        base_id,
        target_id,
        db,
        noise_threshold_bytes,
        top,
        sort_mode,
        preserve_ancestors,
        json,
    }))
}

fn parse_self_test(args: &[String]) -> Result<Command, CliError> {
    let mut out = SelfTestArgs::default();
    let mut i = 0usize;

    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--dir" => out.dir = Some(PathBuf::from(next_value(args, &mut i, "--dir")?)),
            "--keep" => out.keep = true,
            "--json" => out.json = true,
            other => {
                return Err(CliError::new(format!("self-test 不支持的参数 '{other}'")));
            }
        }
        i += 1;
    }

    Ok(Command::SelfTest(out))
}

fn next_value(args: &[String], index: &mut usize, flag: &str) -> Result<String, CliError> {
    if *index + 1 >= args.len() {
        return Err(CliError::new(format!("选项 '{flag}' 缺少参数值")));
    }
    *index += 1;
    Ok(args[*index].clone())
}

fn parse_u64(raw: &str, flag: &str) -> Result<u64, CliError> {
    raw.parse::<u64>()
        .map_err(|_| CliError::new(format!("选项 '{flag}' 需要非负整数，收到 '{raw}'")))
}

fn parse_usize(raw: &str, flag: &str) -> Result<usize, CliError> {
    raw.parse::<usize>()
        .map_err(|_| CliError::new(format!("选项 '{flag}' 需要非负整数，收到 '{raw}'")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_scan_defaults_and_flags() {
        let cmd = parse_args(["scan"]).unwrap();
        assert_eq!(cmd, Command::Scan(ScanArgs::default()));

        let cmd = parse_args([
            "scan",
            "D:",
            "--no-fallback",
            "--no-vss",
            "--top",
            "8",
            "--save",
            "--label",
            "Baseline",
            "--pin",
            "--min-file-mb",
            "5",
            "--diff-latest",
            "--noise-mb",
            "2",
            "--preserve-ancestors",
            "--json",
        ])
        .unwrap();

        match cmd {
            Command::Scan(args) => {
                assert_eq!(args.volume, "D:");
                assert!(!args.allow_fallback);
                assert!(!args.query_vss);
                assert_eq!(args.top, 8);
                assert!(args.save);
                assert_eq!(args.label.as_deref(), Some("Baseline"));
                assert!(args.pin);
                assert_eq!(args.min_file_bytes, 5 * MIB);
                assert!(args.diff_latest);
                assert_eq!(args.noise_threshold_bytes, 2 * MIB);
                assert!(args.preserve_ancestors);
                assert!(args.json);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn rejects_conflicting_flags_and_missing_positionals() {
        assert!(parse_args(["scan", "--fallback", "--no-fallback"]).is_err());
        assert!(parse_args(["scan", "--diff-latest", "--diff-against", "s1"]).is_err());
        assert!(parse_args(["walk"]).is_err());
        assert!(parse_args(["diff", "only-one"]).is_err());
        assert!(parse_args(["unknown-cmd"]).is_err());
    }

    #[test]
    fn parses_diff_and_self_test() {
        let cmd = parse_args([
            "diff",
            "snap-1",
            "snap-2",
            "--sort",
            "abs",
            "--noise-bytes",
            "4096",
            "--top",
            "10",
        ])
        .unwrap();
        match cmd {
            Command::Diff(d) => {
                assert_eq!(d.base_id, "snap-1");
                assert_eq!(d.target_id, "snap-2");
                assert_eq!(d.sort_mode, DiffSortMode::AbsDeltaDesc);
                assert_eq!(d.noise_threshold_bytes, 4096);
                assert_eq!(d.top, 10);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cmd = parse_args(["self-test", "--keep", "--json"]).unwrap();
        assert_eq!(
            cmd,
            Command::SelfTest(SelfTestArgs {
                dir: None,
                keep: true,
                json: true,
            })
        );
    }
}
