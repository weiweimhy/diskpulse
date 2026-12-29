//! User-defined declarative YAML remediation playbook engine (`<data_dir>/playbooks/*.yaml`,
//! E6.6a, Spec 10 §8.2).
//!
//! Enforces all 6 Spec 10 §8.2 security constraints:
//! 1. **Closed step recipe enum (`PlaybookRecipeKind`)**: 8 controlled recipes only; zero arbitrary
//!    shell commands, executable paths, or raw `CommandTemplate` strings.
//! 2. **Strict anti-injection & size bounds**: `#[serde(deny_unknown_fields)]`, `schema_version == 1`,
//!    `<= 256 KiB` per YAML file, `1..=16` steps per playbook, `id` & `step_id` validated via
//!    [`is_valid_rule_id`] (preventing path traversal), recursive rejection of [`FORBIDDEN_SHELL_KEYS`],
//!    and per-recipe parameter whitelists.
//! 3. **Canonical directory containment**: All scan/load/save/delete operations stay strictly inside
//!    canonical `<data_dir>/playbooks/`, rejecting symlinks/reparse points and isolating corrupt YAML
//!    files into `parse_warnings` without blocking valid playbooks.
//! 4. **Portable redacted export / validated import**: Export redacts personal user profile path
//!    prefixes before emitting YAML; import validates fail-closed before atomic persistence.

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use core_protocol::normalize_volume;
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};

use crate::env::EnvContext;
use crate::redact::{redact_embedded_paths_in_text, FORBIDDEN_SHELL_KEYS};
use crate::schema::{is_safe_relative_subdir, is_valid_rule_id, RuleCategory};

/// Supported YAML playbook schema version (Spec 10 §8.2).
pub const PLAYBOOK_SCHEMA_VERSION: u32 = 1;

/// Maximum YAML playbook file size in bytes (`256 KiB`, Spec 10 §8.2).
pub const MAX_PLAYBOOK_FILE_BYTES: u64 = 256 * 1024;

/// Maximum number of steps allowed in a single playbook (`16`, Spec 10 §8.2).
pub const MAX_PLAYBOOK_STEPS: usize = 16;

/// Maximum length of playbook display name in characters.
pub const MAX_PLAYBOOK_NAME_CHARS: usize = 120;

/// Maximum length of playbook description in characters.
pub const MAX_PLAYBOOK_DESCRIPTION_CHARS: usize = 500;

/// Maximum nesting depth permitted inside a step's `params` JSON map.
pub const MAX_PLAYBOOK_PARAM_DEPTH: usize = 6;

/// Maximum total key count across a single step's `params` JSON map.
pub const MAX_PLAYBOOK_PARAM_KEYS: usize = 64;

/// Maximum cumulative AST nodes/elements allowed across a single step's `params` tree
/// (defense-in-depth hard cap against Billion Laughs and nested sequence OOM).
pub const MAX_PLAYBOOK_TOTAL_NODES: usize = 1024;

/// Extra disallowed command/template keys rejected in playbook parameters alongside [`FORBIDDEN_SHELL_KEYS`].
const EXTRA_FORBIDDEN_PLAYBOOK_KEYS: &[&str] = &[
    "template_id",
    "raw_command",
    "binary",
    "program",
    "command_line",
    "cmdline",
    "executable_path",
    "exe",
];

/// Strict closed whitelist of allowed playbook step recipes (Spec 10 §8.2 #1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaybookRecipeKind {
    SoftwareSafeCache,
    DormantProjectArtifacts,
    DockerWslSlim,
    WofInPlaceCompress,
    #[serde(rename = "onedrive_dehydrate", alias = "one_drive_dehydrate")]
    OneDriveDehydrate,
    ImColdMediaArchive,
    VersionFamilyQuarantine,
    DuplicateQuarantine,
}

/// All 8 permitted playbook step recipes in canonical order.
pub const ALL_PLAYBOOK_RECIPES: [PlaybookRecipeKind; 8] = [
    PlaybookRecipeKind::SoftwareSafeCache,
    PlaybookRecipeKind::DormantProjectArtifacts,
    PlaybookRecipeKind::DockerWslSlim,
    PlaybookRecipeKind::WofInPlaceCompress,
    PlaybookRecipeKind::OneDriveDehydrate,
    PlaybookRecipeKind::ImColdMediaArchive,
    PlaybookRecipeKind::VersionFamilyQuarantine,
    PlaybookRecipeKind::DuplicateQuarantine,
];

impl PlaybookRecipeKind {
    /// Canonical snake_case wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SoftwareSafeCache => "software_safe_cache",
            Self::DormantProjectArtifacts => "dormant_project_artifacts",
            Self::DockerWslSlim => "docker_wsl_slim",
            Self::WofInPlaceCompress => "wof_in_place_compress",
            Self::OneDriveDehydrate => "onedrive_dehydrate",
            Self::ImColdMediaArchive => "im_cold_media_archive",
            Self::VersionFamilyQuarantine => "version_family_quarantine",
            Self::DuplicateQuarantine => "duplicate_quarantine",
        }
    }
}

/// Strictly bounded YAML schema for a user custom playbook (Spec 10 §8.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserPlaybookDefinition {
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_volume: Option<String>,
    pub steps: Vec<UserPlaybookStep>,
}

/// Single step inside a custom playbook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserPlaybookStep {
    pub step_id: String,
    pub recipe_kind: PlaybookRecipeKind,
    #[serde(default = "default_true")]
    pub enabled_by_default: bool,
    #[serde(default, deserialize_with = "deserialize_bounded_param_map")]
    pub params: Map<String, Value>,
}

const fn default_true() -> bool {
    true
}

/// Validated playbook file metadata + definition discovered inside `<data_dir>/playbooks/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaybookFileEntry {
    pub id: String,
    pub name: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_volume: Option<String>,
    pub step_count: usize,
    pub file_name: String,
    pub file_path: String,
    pub raw_yaml: String,
    pub definition: UserPlaybookDefinition,
}

/// Non-fatal parse or policy warning for an individual corrupted/rejected YAML file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaybookParseWarning {
    pub file_name: String,
    pub reason: String,
}

/// Scan result for `<data_dir>/playbooks/*.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaybookScanReport {
    pub playbooks_dir: String,
    pub playbooks: Vec<PlaybookFileEntry>,
    pub parse_warnings: Vec<PlaybookParseWarning>,
}

/// Result returned after safely deleting a playbook file from `<data_dir>/playbooks/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaybookDeleteResult {
    pub deleted_id: String,
    pub file_name: String,
    pub file_path: String,
}

/// Errors produced by playbook validation, scanning, loading, saving, or deletion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlaybookError {
    NotFound(String),
    AlreadyExists(String),
    SizeLimitExceeded {
        bytes: u64,
        max_bytes: u64,
    },
    SymlinkOrContainment(String),
    SchemaViolation(String),
    ForbiddenShellParam {
        step_id: String,
        key: String,
    },
    InvalidStepParam {
        step_id: String,
        key: String,
        reason: String,
    },
    Io(String),
}

impl PlaybookError {
    /// Stable machine-readable error code for Tauri / CLI propagation.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NotFound(_) => "playbook_not_found",
            Self::AlreadyExists(_) => "playbook_already_exists",
            Self::SizeLimitExceeded { .. } => "playbook_too_large",
            Self::SymlinkOrContainment(_) => "playbook_guard_blocked",
            Self::SchemaViolation(_) => "playbook_schema_invalid",
            Self::ForbiddenShellParam { .. } => "forbidden_shell_payload",
            Self::InvalidStepParam { .. } => "playbook_invalid_param",
            Self::Io(_) => "io_error",
        }
    }
}

impl fmt::Display for PlaybookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(m)
            | Self::AlreadyExists(m)
            | Self::SymlinkOrContainment(m)
            | Self::SchemaViolation(m)
            | Self::Io(m) => f.write_str(m),
            Self::SizeLimitExceeded { bytes, max_bytes } => write!(
                f,
                "剧本文件体积 {bytes} 字节超出上限 {max_bytes} 字节 (256 KiB)"
            ),
            Self::ForbiddenShellParam { step_id, key } => write!(
                f,
                "安全护栏拦截：剧本步骤 '{step_id}' 参数包含禁止的 Shell/命令键 '{key}'"
            ),
            Self::InvalidStepParam {
                step_id,
                key,
                reason,
            } => write!(f, "剧本步骤 '{step_id}' 参数 '{key}' 校验失败：{reason}"),
        }
    }
}

impl std::error::Error for PlaybookError {}

/// Parses and validates raw YAML text into a canonical [`UserPlaybookDefinition`].
pub fn parse_and_validate_playbook_yaml(
    raw_yaml: &str,
) -> Result<UserPlaybookDefinition, PlaybookError> {
    if raw_yaml.len() as u64 > MAX_PLAYBOOK_FILE_BYTES {
        return Err(PlaybookError::SizeLimitExceeded {
            bytes: raw_yaml.len() as u64,
            max_bytes: MAX_PLAYBOOK_FILE_BYTES,
        });
    }

    // Strict lexical pre-check BEFORE `serde_yml::from_str` allocates any AST/heap tree:
    // blocks YAML anchors (`&a`), aliases (`*a`), merge keys (`<<:`), and multi-document streams
    // to prevent Billion Laughs amplification attacks.
    precheck_yaml_anti_bomb(raw_yaml)?;

    let def: UserPlaybookDefinition = serde_yml::from_str(raw_yaml)
        .map_err(|err| PlaybookError::SchemaViolation(format!("YAML 剧本契约校验失败：{err}")))?;
    validate_playbook_definition(&def)
}

const MAX_PLAYBOOK_PARAM_ARRAY_LEN: usize = 64;
const MAX_PLAYBOOK_PARAM_STRING_CHARS: usize = 512;

#[derive(Debug, Clone, Copy)]
struct BlockScalarState {
    parent_indent: usize,
    content_indent: Option<usize>,
}

#[derive(Debug, Default)]
struct YamlPrecheckState {
    seen_doc_start: bool,
    seen_content: bool,
    seen_doc_end: bool,
    flow_depth: usize,
    flow_at_token_start: bool,
    block_plain_scalar_indent: Option<usize>,
    pending_block_value_owner_indent: Option<usize>,
    block_scalar: Option<BlockScalarState>,
}

/// Splits YAML text on all YAML 1.2 / libyaml line break characters (`\r\n`, `\n`, `\r`,
/// `\u{0085}`, `\u{2028}`, `\u{2029}`) so bare `\r` cannot smuggle tokens behind `#` comments.
fn split_yaml_lines(raw_yaml: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0usize;
    let mut iter = raw_yaml.char_indices().peekable();
    while let Some((idx, ch)) = iter.next() {
        match ch {
            '\r' => {
                lines.push(&raw_yaml[start..idx]);
                if let Some(&(_, '\n')) = iter.peek() {
                    let (nl_idx, _) = iter.next().unwrap();
                    start = nl_idx + 1;
                } else {
                    start = idx + 1;
                }
            }
            '\n' | '\u{0085}' | '\u{2028}' | '\u{2029}' => {
                lines.push(&raw_yaml[start..idx]);
                start = idx + ch.len_utf8();
            }
            _ => {}
        }
    }
    if start <= raw_yaml.len() {
        lines.push(&raw_yaml[start..]);
    }
    lines
}

/// Validates the remainder of a YAML 1.2 block scalar header after `|` or `>`.
/// Returns `Some(explicit_indent_offset)` only when the tail contains strictly valid
/// chomping (`+`/`-`) and/or single-digit indentation (`1..=9`) modifiers plus optional
/// whitespace and `# comment`.
fn parse_block_scalar_header_tail(tail: &[char]) -> Option<Option<usize>> {
    let mut j = 0usize;
    let mut seen_chomping = false;
    let mut indent_offset: Option<usize> = None;

    while j < tail.len() {
        let c = tail[j];
        if matches!(c, '+' | '-') {
            if seen_chomping {
                return None;
            }
            seen_chomping = true;
            j += 1;
        } else if matches!(c, '1'..='9') {
            if indent_offset.is_some() {
                return None;
            }
            indent_offset = Some((c as u8 - b'0') as usize);
            j += 1;
        } else {
            break;
        }
    }

    let mut saw_ws = false;
    while j < tail.len() {
        match tail[j] {
            ' ' | '\t' => {
                saw_ws = true;
                j += 1;
            }
            '#' => {
                if !saw_ws {
                    return None;
                }
                return Some(indent_offset);
            }
            _ => return None,
        }
    }

    Some(indent_offset)
}

/// Rejects unquoted YAML anchors (`&...`), aliases (`*...`), merge keys (`<<:`), multiline
/// quoted scalars, and multi-document streams (`---` / `...`) BEFORE invoking `serde_yml::from_str`.
fn precheck_yaml_anti_bomb(raw_yaml: &str) -> Result<(), PlaybookError> {
    let normalized = raw_yaml.strip_prefix('\u{FEFF}').unwrap_or(raw_yaml);
    let mut state = YamlPrecheckState::default();

    for line in split_yaml_lines(normalized) {
        let indent = line.bytes().take_while(|&b| b == b' ').count();

        if let Some(ref mut bs) = state.block_scalar {
            if line.bytes().all(|b| b == b' ') {
                continue;
            }
            let still_in_block =
                indent > bs.parent_indent && bs.content_indent.is_none_or(|ci| indent >= ci);
            if still_in_block {
                if bs.content_indent.is_none() {
                    bs.content_indent = Some(indent);
                }
                continue;
            }
            state.block_scalar = None;
        }

        let trimmed = line.trim_matches(|c| matches!(c, ' ' | '\t'));
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if state.seen_doc_end {
            return Err(PlaybookError::SchemaViolation(
                "安全护栏拒绝多文档 YAML 流（文档结束符 '...' 后仍存在内容）".to_string(),
            ));
        }

        let is_doc_start = line == "---" || line.starts_with("--- ") || line.starts_with("---\t");
        if is_doc_start {
            if state.seen_doc_start || state.seen_content {
                return Err(PlaybookError::SchemaViolation(
                    "安全护栏拒绝多文档 YAML 流（检测到多个或非首部 '---' 文档分隔符）".to_string(),
                ));
            }
            state.seen_doc_start = true;
            state.block_plain_scalar_indent = None;
            state.pending_block_value_owner_indent = None;
            let rest = &line[3..];
            if !rest.trim_matches(|c| matches!(c, ' ' | '\t')).is_empty() {
                scan_yaml_line_for_anchors_aliases_merge(rest, 0, &mut state)?;
            }
            continue;
        }

        let is_doc_end = line == "..." || line.starts_with("... ") || line.starts_with("...\t");
        if is_doc_end {
            state.seen_doc_end = true;
            state.block_plain_scalar_indent = None;
            state.pending_block_value_owner_indent = None;
            let rest = &line[3..];
            if !rest.trim_matches(|c| matches!(c, ' ' | '\t')).is_empty() {
                scan_yaml_line_for_anchors_aliases_merge(rest, 0, &mut state)?;
            }
            continue;
        }

        state.seen_content = true;
        scan_yaml_line_for_anchors_aliases_merge(line, indent, &mut state)?;
    }

    Ok(())
}

/// Scans a single non-block-scalar YAML line using strict token-boundary tracking so mid-scalar
/// quotes (`don't`, `hello "`), multiline quotes, and fake block scalars (`a->`, `a:|`, or
/// sequence-indented `- step_id: |-`) can NEVER desynchronize and bypass anchor/alias/merge checks.
fn scan_yaml_line_for_anchors_aliases_merge(
    line: &str,
    indent: usize,
    state: &mut YamlPrecheckState,
) -> Result<(), PlaybookError> {
    let chars: Vec<char> = line.chars().collect();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut just_closed_json_like = false;

    let mut at_token_start = if state.flow_depth > 0 {
        state.flow_at_token_start
    } else if let Some(ps_indent) = state.block_plain_scalar_indent {
        if indent > ps_indent {
            false
        } else {
            state.block_plain_scalar_indent = None;
            true
        }
    } else {
        true
    };

    let inherited_pending_owner = if state.flow_depth == 0 {
        match state.pending_block_value_owner_indent {
            Some(owner) if indent > owner => Some(owner),
            _ => {
                state.pending_block_value_owner_indent = None;
                None
            }
        }
    } else {
        state.pending_block_value_owner_indent = None;
        None
    };

    let mut line_owner_indent = indent;
    let mut current_key_start_col: Option<usize> = None;
    let mut has_block_indicator_on_line = false;
    let mut ended_with_empty_block_indicator = false;
    let mut active_block_plain_scalar = state.flow_depth == 0 && !at_token_start;
    let mut i = 0usize;

    while i < chars.len() {
        let ch = chars[i];

        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
                just_closed_json_like = true;
            }
            i += 1;
            continue;
        }
        if in_single {
            if ch == '\'' {
                if i + 1 < chars.len() && chars[i + 1] == '\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
                just_closed_json_like = true;
            }
            i += 1;
            continue;
        }

        match ch {
            ' ' | '\t' => {}
            '#' if i == 0 || matches!(chars[i - 1], ' ' | '\t') => {
                break;
            }
            '"' => {
                if at_token_start {
                    if current_key_start_col.is_none() && state.flow_depth == 0 {
                        current_key_start_col = Some(i);
                    }
                    in_double = true;
                    at_token_start = false;
                    just_closed_json_like = false;
                    ended_with_empty_block_indicator = false;
                    active_block_plain_scalar = false;
                } else {
                    just_closed_json_like = false;
                    ended_with_empty_block_indicator = false;
                }
            }
            '\'' => {
                if at_token_start {
                    if current_key_start_col.is_none() && state.flow_depth == 0 {
                        current_key_start_col = Some(i);
                    }
                    in_single = true;
                    at_token_start = false;
                    just_closed_json_like = false;
                    ended_with_empty_block_indicator = false;
                    active_block_plain_scalar = false;
                } else {
                    just_closed_json_like = false;
                    ended_with_empty_block_indicator = false;
                }
            }
            '&' | '*' => {
                let prev_ok = i == 0
                    || chars[i - 1].is_whitespace()
                    || matches!(chars[i - 1], ':' | '-' | '[' | '{' | ',' | '?');
                let next_is_anchor_char = chars.get(i + 1).is_some_and(|&n| {
                    !matches!(n, ' ' | '\t' | '\r' | '\n' | ',' | '[' | ']' | '{' | '}')
                });
                if prev_ok && next_is_anchor_char {
                    return Err(PlaybookError::SchemaViolation(
                        "安全护栏禁止 YAML 锚点(&)与别名(*)，防范 Billion Laughs 膨胀攻击"
                            .to_string(),
                    ));
                }
                if current_key_start_col.is_none() && state.flow_depth == 0 {
                    current_key_start_col = Some(i);
                }
                at_token_start = false;
                just_closed_json_like = false;
                ended_with_empty_block_indicator = false;
                if state.flow_depth == 0 {
                    active_block_plain_scalar = true;
                }
            }
            '<' if i + 1 < chars.len() && chars[i + 1] == '<' => {
                let prev_ok = i == 0
                    || chars[i - 1].is_whitespace()
                    || matches!(chars[i - 1], '{' | ',' | '-' | '?');
                if prev_ok {
                    let mut j = i + 2;
                    while j < chars.len() && matches!(chars[j], ' ' | '\t') {
                        j += 1;
                    }
                    if j == chars.len() || matches!(chars[j], ':' | '#') {
                        return Err(PlaybookError::SchemaViolation(
                            "安全护栏禁止 YAML 合并键 (<<:)".to_string(),
                        ));
                    }
                }
                if current_key_start_col.is_none() && state.flow_depth == 0 {
                    current_key_start_col = Some(i);
                }
                at_token_start = false;
                just_closed_json_like = false;
                ended_with_empty_block_indicator = false;
                if state.flow_depth == 0 {
                    active_block_plain_scalar = true;
                }
            }
            '[' | '{' => {
                if at_token_start {
                    state.flow_depth += 1;
                    at_token_start = true;
                    just_closed_json_like = false;
                    ended_with_empty_block_indicator = false;
                    active_block_plain_scalar = false;
                } else {
                    just_closed_json_like = false;
                    ended_with_empty_block_indicator = false;
                }
            }
            ']' | '}' => {
                if state.flow_depth > 0 {
                    state.flow_depth -= 1;
                    at_token_start = false;
                    just_closed_json_like = true;
                    ended_with_empty_block_indicator = false;
                    active_block_plain_scalar = false;
                } else {
                    just_closed_json_like = false;
                    ended_with_empty_block_indicator = false;
                }
            }
            ',' if state.flow_depth > 0 => {
                at_token_start = true;
                just_closed_json_like = false;
                ended_with_empty_block_indicator = false;
            }
            ':' => {
                let next_is_sep = match chars.get(i + 1) {
                    None | Some(' ' | '\t') => true,
                    Some(',' | ']' | '}') if state.flow_depth > 0 => true,
                    _ => just_closed_json_like,
                };
                if next_is_sep {
                    if state.flow_depth == 0 {
                        if let Some(col) = current_key_start_col {
                            line_owner_indent = col;
                        }
                        has_block_indicator_on_line = true;
                        ended_with_empty_block_indicator = true;
                        active_block_plain_scalar = false;
                    }
                    at_token_start = true;
                    just_closed_json_like = false;
                } else {
                    if current_key_start_col.is_none() && state.flow_depth == 0 {
                        current_key_start_col = Some(i);
                    }
                    at_token_start = false;
                    just_closed_json_like = false;
                    ended_with_empty_block_indicator = false;
                    if state.flow_depth == 0 {
                        active_block_plain_scalar = true;
                    }
                }
            }
            '-' => {
                let next_is_ws_or_eol = chars.get(i + 1).is_none_or(|&n| matches!(n, ' ' | '\t'));
                if state.flow_depth == 0 && at_token_start && next_is_ws_or_eol {
                    line_owner_indent = i;
                    current_key_start_col = None;
                    has_block_indicator_on_line = true;
                    ended_with_empty_block_indicator = true;
                    active_block_plain_scalar = false;
                    at_token_start = true;
                    just_closed_json_like = false;
                } else {
                    if current_key_start_col.is_none() && state.flow_depth == 0 {
                        current_key_start_col = Some(i);
                    }
                    at_token_start = false;
                    just_closed_json_like = false;
                    ended_with_empty_block_indicator = false;
                    if state.flow_depth == 0 {
                        active_block_plain_scalar = true;
                    }
                }
            }
            '?' => {
                let next_is_ws_or_eol = chars.get(i + 1).is_none_or(|&n| matches!(n, ' ' | '\t'));
                if at_token_start && next_is_ws_or_eol {
                    if state.flow_depth == 0 {
                        line_owner_indent = i;
                        current_key_start_col = None;
                        has_block_indicator_on_line = true;
                        ended_with_empty_block_indicator = true;
                        active_block_plain_scalar = false;
                    }
                    at_token_start = true;
                    just_closed_json_like = false;
                } else {
                    if current_key_start_col.is_none() && state.flow_depth == 0 {
                        current_key_start_col = Some(i);
                    }
                    at_token_start = false;
                    just_closed_json_like = false;
                    ended_with_empty_block_indicator = false;
                    if state.flow_depth == 0 {
                        active_block_plain_scalar = true;
                    }
                }
            }
            '|' | '>' => {
                if state.flow_depth == 0
                    && at_token_start
                    && (has_block_indicator_on_line || inherited_pending_owner.is_some())
                {
                    if let Some(explicit_offset) = parse_block_scalar_header_tail(&chars[i + 1..]) {
                        let owner_indent = if has_block_indicator_on_line {
                            line_owner_indent
                        } else {
                            inherited_pending_owner.unwrap_or(line_owner_indent)
                        };
                        state.block_scalar = Some(BlockScalarState {
                            parent_indent: owner_indent,
                            content_indent: explicit_offset.map(|d| owner_indent + d),
                        });
                        state.block_plain_scalar_indent = None;
                        state.pending_block_value_owner_indent = None;
                        return Ok(());
                    }
                }
                if current_key_start_col.is_none() && state.flow_depth == 0 {
                    current_key_start_col = Some(i);
                }
                at_token_start = false;
                just_closed_json_like = false;
                ended_with_empty_block_indicator = false;
                if state.flow_depth == 0 {
                    active_block_plain_scalar = true;
                }
            }
            _ => {
                if current_key_start_col.is_none() && state.flow_depth == 0 {
                    current_key_start_col = Some(i);
                }
                at_token_start = false;
                just_closed_json_like = false;
                ended_with_empty_block_indicator = false;
                if state.flow_depth == 0 {
                    active_block_plain_scalar = true;
                }
            }
        }
        i += 1;
    }

    if in_double || in_single {
        return Err(PlaybookError::SchemaViolation(
            "安全护栏禁止跨行引号标量（请使用单行引号或标准块标量 | / >）".to_string(),
        ));
    }

    if state.flow_depth > 0 {
        state.flow_at_token_start = at_token_start;
        state.block_plain_scalar_indent = None;
        state.pending_block_value_owner_indent = None;
    } else {
        state.flow_at_token_start = true;
        if ended_with_empty_block_indicator {
            state.pending_block_value_owner_indent = Some(line_owner_indent);
            state.block_plain_scalar_indent = None;
        } else if active_block_plain_scalar {
            state.block_plain_scalar_indent = Some(line_owner_indent);
            state.pending_block_value_owner_indent = None;
        } else {
            state.block_plain_scalar_indent = None;
            state.pending_block_value_owner_indent = None;
        }
    }

    Ok(())
}

struct BoundedParamState {
    key_count: usize,
    remaining_nodes: usize,
}

impl BoundedParamState {
    const fn new() -> Self {
        Self {
            key_count: 0,
            remaining_nodes: MAX_PLAYBOOK_TOTAL_NODES,
        }
    }

    fn consume_node<E: de::Error>(&mut self) -> Result<(), E> {
        if self.remaining_nodes == 0 {
            return Err(de::Error::custom(format!(
                "params total node/element count exceeds limit ({MAX_PLAYBOOK_TOTAL_NODES})"
            )));
        }
        self.remaining_nodes -= 1;
        Ok(())
    }
}

struct BoundedParamMapSeed<'a> {
    depth: usize,
    state: &'a mut BoundedParamState,
}

struct BoundedParamValueSeed<'a> {
    depth: usize,
    state: &'a mut BoundedParamState,
}

fn deserialize_bounded_param_map<'de, D>(deserializer: D) -> Result<Map<String, Value>, D::Error>
where
    D: Deserializer<'de>,
{
    let mut state = BoundedParamState::new();
    deserializer.deserialize_any(BoundedParamMapSeed {
        depth: 0,
        state: &mut state,
    })
}

fn visit_bounded_map_entries<'de, A: MapAccess<'de>>(
    depth: usize,
    state: &mut BoundedParamState,
    mut access: A,
) -> Result<Map<String, Value>, A::Error> {
    if depth > MAX_PLAYBOOK_PARAM_DEPTH {
        return Err(de::Error::custom(format!(
            "params nesting depth exceeds limit ({MAX_PLAYBOOK_PARAM_DEPTH})"
        )));
    }
    let mut map = Map::new();
    while let Some(key) = access.next_key::<String>()? {
        if key.chars().count() > MAX_PLAYBOOK_PARAM_STRING_CHARS {
            return Err(de::Error::custom(format!(
                "param key length exceeds limit ({MAX_PLAYBOOK_PARAM_STRING_CHARS})"
            )));
        }
        state.key_count += 1;
        if state.key_count > MAX_PLAYBOOK_PARAM_KEYS {
            return Err(de::Error::custom(format!(
                "params key count exceeds limit ({MAX_PLAYBOOK_PARAM_KEYS})"
            )));
        }
        if map.contains_key(&key) {
            return Err(de::Error::custom(format!(
                "duplicate param key '{key}' is forbidden"
            )));
        }
        let val = access.next_value_seed(BoundedParamValueSeed {
            depth: depth + 1,
            state,
        })?;
        map.insert(key, val);
    }
    Ok(map)
}

impl<'de> Visitor<'de> for BoundedParamMapSeed<'_> {
    type Value = Map<String, Value>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded YAML/JSON mapping for playbook step params")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        self.state.consume_node()?;
        Ok(Map::new())
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        self.state.consume_node()?;
        Ok(Map::new())
    }

    fn visit_map<A: MapAccess<'de>>(self, access: A) -> Result<Self::Value, A::Error> {
        self.state.consume_node()?;
        visit_bounded_map_entries(self.depth, self.state, access)
    }
}

impl<'de> DeserializeSeed<'de> for BoundedParamValueSeed<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        if self.depth > MAX_PLAYBOOK_PARAM_DEPTH {
            return Err(de::Error::custom(format!(
                "params nesting depth exceeds limit ({MAX_PLAYBOOK_PARAM_DEPTH})"
            )));
        }
        self.state.consume_node()?;
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for BoundedParamValueSeed<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded YAML/JSON value for playbook step params")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| de::Error::custom("non-finite float in playbook params"))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        if v.chars().count() > MAX_PLAYBOOK_PARAM_STRING_CHARS {
            return Err(de::Error::custom(format!(
                "param string length exceeds limit ({MAX_PLAYBOOK_PARAM_STRING_CHARS})"
            )));
        }
        Ok(Value::String(v.to_string()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        if v.chars().count() > MAX_PLAYBOOK_PARAM_STRING_CHARS {
            return Err(de::Error::custom(format!(
                "param string length exceeds limit ({MAX_PLAYBOOK_PARAM_STRING_CHARS})"
            )));
        }
        Ok(Value::String(v))
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
        if self.depth >= MAX_PLAYBOOK_PARAM_DEPTH {
            return Err(de::Error::custom(format!(
                "params nesting depth exceeds limit ({MAX_PLAYBOOK_PARAM_DEPTH})"
            )));
        }
        let mut arr = Vec::new();
        while let Some(elem) = access.next_element_seed(BoundedParamValueSeed {
            depth: self.depth + 1,
            state: self.state,
        })? {
            if arr.len() >= MAX_PLAYBOOK_PARAM_ARRAY_LEN {
                return Err(de::Error::custom(format!(
                    "params array length exceeds limit ({MAX_PLAYBOOK_PARAM_ARRAY_LEN})"
                )));
            }
            arr.push(elem);
        }
        Ok(Value::Array(arr))
    }

    fn visit_map<A: MapAccess<'de>>(self, access: A) -> Result<Self::Value, A::Error> {
        let map = visit_bounded_map_entries(self.depth, self.state, access)?;
        Ok(Value::Object(map))
    }
}

/// Validates and normalizes a [`UserPlaybookDefinition`] against all Spec 10 §8.2 invariants.
pub fn validate_playbook_definition(
    input: &UserPlaybookDefinition,
) -> Result<UserPlaybookDefinition, PlaybookError> {
    if input.schema_version != PLAYBOOK_SCHEMA_VERSION {
        return Err(PlaybookError::SchemaViolation(format!(
            "不支持的 schema_version={}（仅支持 {}）",
            input.schema_version, PLAYBOOK_SCHEMA_VERSION
        )));
    }

    let id = input.id.trim().to_string();
    if !is_valid_rule_id(&id) {
        return Err(PlaybookError::SchemaViolation(format!(
            "非法剧本 id '{}'（仅允许 [a-z0-9][a-z0-9_-]*，长度 <= 64，禁止路径穿越）",
            input.id
        )));
    }

    let name = input.name.trim().to_string();
    let name_chars = name.chars().count();
    if name_chars == 0 || name_chars > MAX_PLAYBOOK_NAME_CHARS {
        return Err(PlaybookError::SchemaViolation(format!(
            "剧本名称长度必须为 1..={MAX_PLAYBOOK_NAME_CHARS} 字符（当前 {name_chars}）"
        )));
    }
    if name.chars().any(char::is_control) {
        return Err(PlaybookError::SchemaViolation(
            "剧本名称禁止包含控制字符".to_string(),
        ));
    }

    let description = input.description.trim().to_string();
    if description.chars().count() > MAX_PLAYBOOK_DESCRIPTION_CHARS {
        return Err(PlaybookError::SchemaViolation(format!(
            "剧本描述长度超出上限（<= {MAX_PLAYBOOK_DESCRIPTION_CHARS} 字符）"
        )));
    }

    let target_volume = match &input.target_volume {
        Some(raw_vol) if !raw_vol.trim().is_empty() => {
            let norm = normalize_volume(raw_vol).map_err(|_| {
                PlaybookError::SchemaViolation(format!("非法 target_volume '{raw_vol}'"))
            })?;
            Some(norm)
        }
        _ => None,
    };

    if input.steps.is_empty() || input.steps.len() > MAX_PLAYBOOK_STEPS {
        return Err(PlaybookError::SchemaViolation(format!(
            "剧本步骤数必须为 1..={MAX_PLAYBOOK_STEPS}（当前 {}）",
            input.steps.len()
        )));
    }

    let mut seen_steps: HashSet<String> = HashSet::with_capacity(input.steps.len());
    let mut normalized_steps = Vec::with_capacity(input.steps.len());

    for step in &input.steps {
        let step_id = step.step_id.trim().to_string();
        if !is_valid_rule_id(&step_id) {
            return Err(PlaybookError::SchemaViolation(format!(
                "非法步骤 step_id '{}'（仅允许 [a-z0-9][a-z0-9_-]*，长度 <= 64）",
                step.step_id
            )));
        }
        if !seen_steps.insert(step_id.to_ascii_lowercase()) {
            return Err(PlaybookError::SchemaViolation(format!(
                "剧本包含重复步骤 step_id '{step_id}'"
            )));
        }

        let mut key_count = 0usize;
        let mut total_nodes = 0usize;
        check_param_tree_safety(
            &step_id,
            &Value::Object(step.params.clone()),
            0,
            &mut key_count,
            &mut total_nodes,
        )?;
        validate_step_params_for_recipe(&step_id, step.recipe_kind, &step.params)?;

        normalized_steps.push(UserPlaybookStep {
            step_id,
            recipe_kind: step.recipe_kind,
            enabled_by_default: step.enabled_by_default,
            params: step.params.clone(),
        });
    }

    Ok(UserPlaybookDefinition {
        schema_version: PLAYBOOK_SCHEMA_VERSION,
        id,
        name,
        description,
        target_volume,
        steps: normalized_steps,
    })
}

/// Serializes a validated [`UserPlaybookDefinition`] to canonical YAML text.
pub fn serialize_playbook_yaml(def: &UserPlaybookDefinition) -> Result<String, PlaybookError> {
    let validated = validate_playbook_definition(def)?;
    let yaml = serde_yml::to_string(&validated)
        .map_err(|err| PlaybookError::SchemaViolation(format!("序列化剧本 YAML 失败：{err}")))?;
    if yaml.len() as u64 > MAX_PLAYBOOK_FILE_BYTES {
        return Err(PlaybookError::SizeLimitExceeded {
            bytes: yaml.len() as u64,
            max_bytes: MAX_PLAYBOOK_FILE_BYTES,
        });
    }
    Ok(yaml)
}

/// Exports a playbook to portable YAML after redacting any personal user profile path prefixes
/// inside `description` and step `params` (Spec 10 §8.2 #6).
pub fn export_playbook_yaml_redacted(
    def: &UserPlaybookDefinition,
    env: &EnvContext,
) -> Result<String, PlaybookError> {
    let mut validated = validate_playbook_definition(def)?;
    validated.description = redact_embedded_paths_in_text(&validated.description, env);
    for step in &mut validated.steps {
        let mut redacted_map = Map::with_capacity(step.params.len());
        for (k, v) in &step.params {
            redacted_map.insert(k.clone(), redact_json_strings(v, env));
        }
        step.params = redacted_map;
    }
    serialize_playbook_yaml(&validated)
}

/// Scans `<data_dir>/playbooks/*.yaml` (and `*.yml`), enforcing canonical containment and symlink
/// rejection, isolating corrupted/invalid YAML files into `parse_warnings`.
pub fn scan_playbooks_dir(playbooks_dir: &Path) -> Result<PlaybookScanReport, PlaybookError> {
    let mut playbooks = Vec::new();
    let mut parse_warnings = Vec::new();

    if !playbooks_dir.exists() {
        return Ok(PlaybookScanReport {
            playbooks_dir: playbooks_dir.display().to_string(),
            playbooks,
            parse_warnings,
        });
    }

    let canon_dir = canonicalize_safe_playbooks_dir(playbooks_dir)?;

    let mut entries: Vec<PathBuf> = fs::read_dir(&canon_dir)
        .map_err(|err| PlaybookError::Io(format!("读取 playbooks 目录失败：{err}")))?
        .filter_map(|e| e.ok().map(|ent| ent.path()))
        .collect();
    entries.sort();

    let mut seen_ids: HashSet<String> = HashSet::new();
    for path in entries {
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        if !ext.eq_ignore_ascii_case("yaml") && !ext.eq_ignore_ascii_case("yml") {
            continue;
        }
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();

        match load_and_validate_playbook_file(&canon_dir, &path) {
            Ok((def, raw_yaml, canon_file)) => {
                let id_key = def.id.to_ascii_lowercase();
                if !seen_ids.insert(id_key) {
                    parse_warnings.push(PlaybookParseWarning {
                        file_name,
                        reason: format!("重复的剧本 id '{}'", def.id),
                    });
                    continue;
                }
                playbooks.push(PlaybookFileEntry {
                    id: def.id.clone(),
                    name: def.name.clone(),
                    description: def.description.clone(),
                    target_volume: def.target_volume.clone(),
                    step_count: def.steps.len(),
                    file_name,
                    file_path: canon_file.to_string_lossy().into_owned(),
                    raw_yaml,
                    definition: def,
                });
            }
            Err(err) => {
                parse_warnings.push(PlaybookParseWarning {
                    file_name,
                    reason: err.to_string(),
                });
            }
        }
    }

    Ok(PlaybookScanReport {
        playbooks_dir: playbooks_dir.display().to_string(),
        playbooks,
        parse_warnings,
    })
}

/// Locates and validates a single playbook by `id` inside `<data_dir>/playbooks/`.
pub fn load_playbook_by_id(
    playbooks_dir: &Path,
    id: &str,
) -> Result<PlaybookFileEntry, PlaybookError> {
    let trimmed = id.trim();
    if !is_valid_rule_id(trimmed) {
        return Err(PlaybookError::SchemaViolation(format!(
            "非法剧本 id '{trimmed}'（仅允许 [a-z0-9][a-z0-9_-]*，禁止路径穿越）"
        )));
    }
    if !playbooks_dir.exists() {
        return Err(PlaybookError::NotFound(format!(
            "未找到剧本 '{trimmed}'（目录 '{}' 不存在）",
            playbooks_dir.display()
        )));
    }

    let canon_dir = canonicalize_safe_playbooks_dir(playbooks_dir)?;

    // Fast path: `<id>.yaml` or `<id>.yml`
    for ext in ["yaml", "yml"] {
        let candidate = canon_dir.join(format!("{trimmed}.{ext}"));
        if candidate.exists() {
            let (def, raw_yaml, canon_file) =
                load_and_validate_playbook_file(&canon_dir, &candidate)?;
            if def.id.eq_ignore_ascii_case(trimmed) {
                return Ok(PlaybookFileEntry {
                    id: def.id.clone(),
                    name: def.name.clone(),
                    description: def.description.clone(),
                    target_volume: def.target_volume.clone(),
                    step_count: def.steps.len(),
                    file_name: format!("{trimmed}.{ext}"),
                    file_path: canon_file.to_string_lossy().into_owned(),
                    raw_yaml,
                    definition: def,
                });
            }
        }
    }

    let report = scan_playbooks_dir(playbooks_dir)?;
    if let Some(found) = report
        .playbooks
        .into_iter()
        .find(|p| p.id.eq_ignore_ascii_case(trimmed))
    {
        return Ok(found);
    }

    if let Some(warn) = report.parse_warnings.into_iter().find(|w| {
        w.file_name.eq_ignore_ascii_case(&format!("{trimmed}.yaml"))
            || w.file_name.eq_ignore_ascii_case(&format!("{trimmed}.yml"))
    }) {
        return Err(PlaybookError::SchemaViolation(warn.reason));
    }

    Err(PlaybookError::NotFound(format!("未找到剧本 '{trimmed}'")))
}

/// Validates, round-trip verifies, and atomically saves a playbook to `<data_dir>/playbooks/<id>.yaml`.
pub fn save_playbook_to_dir(
    playbooks_dir: &Path,
    def: &UserPlaybookDefinition,
) -> Result<PlaybookFileEntry, PlaybookError> {
    let validated = validate_playbook_definition(def)?;
    let yaml = serialize_playbook_yaml(&validated)?;
    // Round-trip parse verification before touching disk.
    let parsed_back = parse_and_validate_playbook_yaml(&yaml)?;
    if parsed_back != validated {
        return Err(PlaybookError::SchemaViolation(
            "剧本 YAML 序列化回读校验不一致，已中止写入".to_string(),
        ));
    }

    if !playbooks_dir.exists() {
        fs::create_dir_all(playbooks_dir)
            .map_err(|err| PlaybookError::Io(format!("创建 playbooks 目录失败：{err}")))?;
    }
    let canon_dir = canonicalize_safe_playbooks_dir(playbooks_dir)?;

    let file_name = format!("{}.yaml", validated.id);
    let target_path = canon_dir.join(&file_name);

    if target_path.exists() {
        let meta = fs::symlink_metadata(&target_path)
            .map_err(|err| PlaybookError::Io(format!("检查目标剧本元数据失败：{err}")))?;
        if meta.is_dir() || is_symlink_or_reparse(&meta) {
            return Err(PlaybookError::SymlinkOrContainment(
                "安全拦截：目标剧本路径为目录或符号链接/重解析点，拒绝覆盖".to_string(),
            ));
        }
        let canon_target = fs::canonicalize(&target_path)
            .map_err(|err| PlaybookError::Io(format!("规范化目标剧本路径失败：{err}")))?;
        if !canon_target.starts_with(&canon_dir) {
            return Err(PlaybookError::SymlinkOrContainment(
                "安全拦截：目标剧本路径逃逸出 playbooks 目录边界".to_string(),
            ));
        }
    }

    atomic_write_file(&target_path, yaml.as_bytes())?;

    // If an older `.yml` file exists with the exact same `<id>.yml` name, remove it so scan_playbooks_dir
    // never observes a duplicate ID conflict after saving to `<id>.yaml`.
    let alt_yml = canon_dir.join(format!("{}.yml", validated.id));
    if alt_yml.exists() {
        if let Ok(meta) = fs::symlink_metadata(&alt_yml) {
            if meta.is_file() && !is_symlink_or_reparse(&meta) {
                if let Ok(canon_alt) = fs::canonicalize(&alt_yml) {
                    if canon_alt.starts_with(&canon_dir) {
                        let _ = fs::remove_file(&canon_alt);
                    }
                }
            }
        }
    }

    let canon_saved = fs::canonicalize(&target_path).unwrap_or(target_path);

    Ok(PlaybookFileEntry {
        id: validated.id.clone(),
        name: validated.name.clone(),
        description: validated.description.clone(),
        target_volume: validated.target_volume.clone(),
        step_count: validated.steps.len(),
        file_name,
        file_path: canon_saved.to_string_lossy().into_owned(),
        raw_yaml: yaml,
        definition: validated,
    })
}

/// Validates and imports raw YAML text into `<data_dir>/playbooks/<id>.yaml`.
pub fn import_playbook_yaml(
    playbooks_dir: &Path,
    raw_yaml: &str,
    overwrite: bool,
) -> Result<PlaybookFileEntry, PlaybookError> {
    let def = parse_and_validate_playbook_yaml(raw_yaml)?;
    if !overwrite && playbooks_dir.exists() {
        if let Ok(existing) = load_playbook_by_id(playbooks_dir, &def.id) {
            return Err(PlaybookError::AlreadyExists(format!(
                "剧本 '{}' 已存在（文件 {}），请勾选覆盖或更换剧本 ID",
                existing.id, existing.file_name
            )));
        }
    }
    save_playbook_to_dir(playbooks_dir, &def)
}

/// Safely deletes a playbook by `id` strictly inside canonical `<data_dir>/playbooks/`.
pub fn delete_playbook_from_dir(
    playbooks_dir: &Path,
    id: &str,
) -> Result<PlaybookDeleteResult, PlaybookError> {
    let trimmed = id.trim();
    if !is_valid_rule_id(trimmed) {
        return Err(PlaybookError::SchemaViolation(format!(
            "非法剧本 id '{trimmed}'（仅允许 [a-z0-9][a-z0-9_-]*，禁止路径穿越）"
        )));
    }
    if !playbooks_dir.exists() {
        return Err(PlaybookError::NotFound(format!("未找到剧本 '{trimmed}'")));
    }

    let canon_dir = canonicalize_safe_playbooks_dir(playbooks_dir)?;
    let entry = load_playbook_by_id(playbooks_dir, trimmed)?;
    let target_path = PathBuf::from(&entry.file_path);

    let meta = fs::symlink_metadata(&target_path)
        .map_err(|err| PlaybookError::Io(format!("读取剧本文件元数据失败：{err}")))?;
    if !meta.is_file() || is_symlink_or_reparse(&meta) {
        return Err(PlaybookError::SymlinkOrContainment(
            "安全拦截：禁止删除符号链接或非普通文件".to_string(),
        ));
    }
    let canon_target = fs::canonicalize(&target_path)
        .map_err(|err| PlaybookError::Io(format!("规范化剧本路径失败：{err}")))?;
    if !canon_target.starts_with(&canon_dir) {
        return Err(PlaybookError::SymlinkOrContainment(
            "安全拦截：目标剧本位于 playbooks 目录之外，拒绝删除".to_string(),
        ));
    }

    fs::remove_file(&canon_target)
        .map_err(|err| PlaybookError::Io(format!("删除剧本文件失败：{err}")))?;

    Ok(PlaybookDeleteResult {
        deleted_id: entry.id,
        file_name: entry.file_name,
        file_path: entry.file_path,
    })
}

fn canonicalize_safe_playbooks_dir(playbooks_dir: &Path) -> Result<PathBuf, PlaybookError> {
    let meta = fs::symlink_metadata(playbooks_dir)
        .map_err(|err| PlaybookError::Io(format!("读取 playbooks 目录元数据失败：{err}")))?;
    if !meta.is_dir() {
        return Err(PlaybookError::SymlinkOrContainment(format!(
            "playbooks 路径 '{}' 不是普通目录",
            playbooks_dir.display()
        )));
    }
    if is_symlink_or_reparse(&meta) {
        return Err(PlaybookError::SymlinkOrContainment(format!(
            "playbooks 目录 '{}' 为符号链接/重解析点，已安全拒绝",
            playbooks_dir.display()
        )));
    }
    fs::canonicalize(playbooks_dir)
        .map_err(|err| PlaybookError::Io(format!("无法规范化 playbooks 目录：{err}")))
}

fn load_and_validate_playbook_file(
    canon_dir: &Path,
    path: &Path,
) -> Result<(UserPlaybookDefinition, String, PathBuf), PlaybookError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|err| PlaybookError::Io(format!("读取剧本文件元数据失败：{err}")))?;
    if meta.is_dir() {
        return Err(PlaybookError::SymlinkOrContainment(
            "剧本路径指向目录而非文件".to_string(),
        ));
    }
    if is_symlink_or_reparse(&meta) {
        return Err(PlaybookError::SymlinkOrContainment(
            "拒绝加载符号链接或重解析点剧本文件".to_string(),
        ));
    }
    if meta.len() > MAX_PLAYBOOK_FILE_BYTES {
        return Err(PlaybookError::SizeLimitExceeded {
            bytes: meta.len(),
            max_bytes: MAX_PLAYBOOK_FILE_BYTES,
        });
    }

    let canon_file = fs::canonicalize(path)
        .map_err(|err| PlaybookError::Io(format!("规范化剧本路径失败：{err}")))?;
    if !canon_file.starts_with(canon_dir) {
        return Err(PlaybookError::SymlinkOrContainment(
            "剧本文件逃逸出 <data_dir>/playbooks 目录边界".to_string(),
        ));
    }

    let content = fs::read_to_string(&canon_file)
        .map_err(|err| PlaybookError::Io(format!("读取剧本 YAML 失败：{err}")))?;
    let def = parse_and_validate_playbook_yaml(&content)?;
    Ok((def, content, canon_file))
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn check_param_tree_safety(
    step_id: &str,
    value: &Value,
    depth: usize,
    key_count: &mut usize,
    total_nodes: &mut usize,
) -> Result<(), PlaybookError> {
    if depth > MAX_PLAYBOOK_PARAM_DEPTH {
        return Err(PlaybookError::SchemaViolation(format!(
            "步骤 '{step_id}' 参数嵌套深度超出上限 ({MAX_PLAYBOOK_PARAM_DEPTH})"
        )));
    }
    *total_nodes += 1;
    if *total_nodes > MAX_PLAYBOOK_TOTAL_NODES {
        return Err(PlaybookError::SchemaViolation(format!(
            "步骤 '{step_id}' 参数节点总数超出上限 ({MAX_PLAYBOOK_TOTAL_NODES})"
        )));
    }
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                *key_count += 1;
                if *key_count > MAX_PLAYBOOK_PARAM_KEYS {
                    return Err(PlaybookError::SchemaViolation(format!(
                        "步骤 '{step_id}' 参数键总数超出上限 ({MAX_PLAYBOOK_PARAM_KEYS})"
                    )));
                }
                let lower = k.trim().to_ascii_lowercase();
                if FORBIDDEN_SHELL_KEYS.contains(&lower.as_str())
                    || EXTRA_FORBIDDEN_PLAYBOOK_KEYS.contains(&lower.as_str())
                {
                    return Err(PlaybookError::ForbiddenShellParam {
                        step_id: step_id.to_string(),
                        key: k.clone(),
                    });
                }
                check_param_tree_safety(step_id, v, depth + 1, key_count, total_nodes)?;
            }
        }
        Value::Array(arr) => {
            if arr.len() > 64 {
                return Err(PlaybookError::SchemaViolation(format!(
                    "步骤 '{step_id}' 参数数组长度 ({}) 超出上限 (64)",
                    arr.len()
                )));
            }
            for item in arr {
                check_param_tree_safety(step_id, item, depth + 1, key_count, total_nodes)?;
            }
        }
        Value::String(s) => {
            if s.chars().count() > 512 {
                return Err(PlaybookError::SchemaViolation(format!(
                    "步骤 '{step_id}' 参数字符串长度超出上限 (512)"
                )));
            }
            if contains_shell_or_control_chars(s) {
                return Err(PlaybookError::SchemaViolation(format!(
                    "步骤 '{step_id}' 参数字符串包含禁止的 Shell 元字符或控制字符"
                )));
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_step_params_for_recipe(
    step_id: &str,
    recipe: PlaybookRecipeKind,
    params: &Map<String, Value>,
) -> Result<(), PlaybookError> {
    for (key, val) in params {
        match (recipe, key.as_str()) {
            // 1. SoftwareSafeCache
            (PlaybookRecipeKind::SoftwareSafeCache, "categories") => {
                let items = expect_string_array(step_id, key, val)?;
                for item in items {
                    let parsed: Result<RuleCategory, _> =
                        serde_json::from_value(Value::String(item.to_string()));
                    if parsed.is_err() {
                        return Err(PlaybookError::InvalidStepParam {
                            step_id: step_id.to_string(),
                            key: key.clone(),
                            reason: format!("未知场景域分类 '{item}'"),
                        });
                    }
                }
            }
            (PlaybookRecipeKind::SoftwareSafeCache, "clean_mode") => {
                let mode = expect_str(step_id, key, val)?;
                if !matches!(mode, "quarantine" | "direct_delete") {
                    return Err(PlaybookError::InvalidStepParam {
                        step_id: step_id.to_string(),
                        key: key.clone(),
                        reason: format!("仅允许 'quarantine' 或 'direct_delete'，当前为 '{mode}'"),
                    });
                }
            }
            (PlaybookRecipeKind::SoftwareSafeCache, "software_ids") => {
                let items = expect_string_array(step_id, key, val)?;
                if items.iter().any(|s| s.trim().is_empty()) {
                    return Err(PlaybookError::InvalidStepParam {
                        step_id: step_id.to_string(),
                        key: key.clone(),
                        reason: "software_ids 不能包含空字符串".to_string(),
                    });
                }
            }
            (PlaybookRecipeKind::SoftwareSafeCache, "max_items") => {
                expect_u64_range(step_id, key, val, 1, 500)?;
            }

            // 2. DormantProjectArtifacts
            (PlaybookRecipeKind::DormantProjectArtifacts, "ecosystems") => {
                let items = expect_string_array(step_id, key, val)?;
                for item in items {
                    if !matches!(
                        item.to_ascii_lowercase().as_str(),
                        "cargo" | "node" | "dotnet" | "gradle" | "python"
                    ) {
                        return Err(PlaybookError::InvalidStepParam {
                            step_id: step_id.to_string(),
                            key: key.clone(),
                            reason: format!(
                                "不支持的休眠项目生态 '{item}'（仅允许 cargo/node/dotnet/gradle/python）"
                            ),
                        });
                    }
                }
            }
            (PlaybookRecipeKind::DormantProjectArtifacts, "min_dormant_days") => {
                expect_u64_range(step_id, key, val, 7, 3650)?;
            }
            (PlaybookRecipeKind::DormantProjectArtifacts, "min_bytes") => {
                expect_u64_range(step_id, key, val, 0, 1024 * 1024 * 1024 * 1024)?;
            }
            (
                PlaybookRecipeKind::DormantProjectArtifacts,
                "include_python_venv" | "high_confidence_only",
            ) => {
                expect_bool(step_id, key, val)?;
            }

            // 3. DockerWslSlim
            (
                PlaybookRecipeKind::DockerWslSlim,
                "prune_builder" | "prune_dangling_images" | "compact_vhdx",
            ) => {
                expect_bool(step_id, key, val)?;
            }
            (PlaybookRecipeKind::DockerWslSlim, "keep_storage" | "until") => {
                let s = expect_str(step_id, key, val)?;
                if s.trim().is_empty()
                    || s.len() > 32
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
                {
                    return Err(PlaybookError::InvalidStepParam {
                        step_id: step_id.to_string(),
                        key: key.clone(),
                        reason: format!("非法时间/容量过滤器值 '{s}'"),
                    });
                }
            }
            (PlaybookRecipeKind::DockerWslSlim, "distros") => {
                let items = expect_string_array(step_id, key, val)?;
                for item in items {
                    if item.trim().is_empty() || item.len() > 64 {
                        return Err(PlaybookError::InvalidStepParam {
                            step_id: step_id.to_string(),
                            key: key.clone(),
                            reason: format!("非法 WSL 发行版名称 '{item}'"),
                        });
                    }
                }
            }

            // 4. WofInPlaceCompress
            (PlaybookRecipeKind::WofInPlaceCompress, "algorithm") => {
                let alg = expect_str(step_id, key, val)?;
                if !matches!(
                    alg.to_ascii_lowercase().as_str(),
                    "xpress4k" | "xpress8k" | "xpress16k" | "lzx"
                ) {
                    return Err(PlaybookError::InvalidStepParam {
                        step_id: step_id.to_string(),
                        key: key.clone(),
                        reason: format!(
                            "不支持的 WOF 算法 '{alg}'（仅允许 xpress4k/xpress8k/xpress16k/lzx）"
                        ),
                    });
                }
            }
            (PlaybookRecipeKind::WofInPlaceCompress, "software_ids") => {
                let items = expect_string_array(step_id, key, val)?;
                if items.iter().any(|s| s.trim().is_empty()) {
                    return Err(PlaybookError::InvalidStepParam {
                        step_id: step_id.to_string(),
                        key: key.clone(),
                        reason: "software_ids 不能包含空字符串".to_string(),
                    });
                }
            }
            (PlaybookRecipeKind::WofInPlaceCompress, "min_saving_ratio") => {
                let n = val
                    .as_f64()
                    .ok_or_else(|| PlaybookError::InvalidStepParam {
                        step_id: step_id.to_string(),
                        key: key.clone(),
                        reason: "必须为 0.0..=1.0 之间的数字".to_string(),
                    })?;
                if !n.is_finite() || !(0.0..=1.0).contains(&n) {
                    return Err(PlaybookError::InvalidStepParam {
                        step_id: step_id.to_string(),
                        key: key.clone(),
                        reason: "必须为 0.0..=1.0 之间的有限数字".to_string(),
                    });
                }
            }

            // 5. OneDriveDehydrate
            (PlaybookRecipeKind::OneDriveDehydrate, "min_age_days") => {
                expect_u64_range(step_id, key, val, 0, 3650)?;
            }
            (PlaybookRecipeKind::OneDriveDehydrate, "min_file_bytes") => {
                expect_u64_range(step_id, key, val, 0, 1024 * 1024 * 1024 * 1024)?;
            }
            (PlaybookRecipeKind::OneDriveDehydrate, "include_pinned") => {
                expect_bool(step_id, key, val)?;
            }
            (PlaybookRecipeKind::OneDriveDehydrate, "subpaths") => {
                let items = expect_string_array(step_id, key, val)?;
                for sub in items {
                    if !is_safe_relative_subdir(sub) {
                        return Err(PlaybookError::InvalidStepParam {
                            step_id: step_id.to_string(),
                            key: key.clone(),
                            reason: format!("非法相对子路径 '{sub}'（禁止 '..' 或盘符根）"),
                        });
                    }
                }
            }

            // 6. ImColdMediaArchive
            (PlaybookRecipeKind::ImColdMediaArchive, "clients") => {
                let items = expect_string_array(step_id, key, val)?;
                for item in items {
                    if !matches!(
                        item.to_ascii_lowercase().as_str(),
                        "wechat" | "weixin4" | "qq" | "ntqq"
                    ) {
                        return Err(PlaybookError::InvalidStepParam {
                            step_id: step_id.to_string(),
                            key: key.clone(),
                            reason: format!(
                                "不支持的 IM 客户端 '{item}'（仅允许 wechat/weixin4/qq/ntqq）"
                            ),
                        });
                    }
                }
            }
            (PlaybookRecipeKind::ImColdMediaArchive, "categories") => {
                let items = expect_string_array(step_id, key, val)?;
                for item in items {
                    if !matches!(
                        item.to_ascii_lowercase().as_str(),
                        "image" | "video" | "file"
                    ) {
                        return Err(PlaybookError::InvalidStepParam {
                            step_id: step_id.to_string(),
                            key: key.clone(),
                            reason: format!("不支持的媒体分类 '{item}'（仅允许 image/video/file）"),
                        });
                    }
                }
            }
            (PlaybookRecipeKind::ImColdMediaArchive, "min_age_days") => {
                expect_u64_range(step_id, key, val, 7, 3650)?;
            }
            (PlaybookRecipeKind::ImColdMediaArchive, "min_file_bytes") => {
                expect_u64_range(step_id, key, val, 0, 1024 * 1024 * 1024 * 1024)?;
            }
            (PlaybookRecipeKind::ImColdMediaArchive, "dest_volume") => {
                let vol = expect_str(step_id, key, val)?;
                if normalize_volume(vol).is_err() {
                    return Err(PlaybookError::InvalidStepParam {
                        step_id: step_id.to_string(),
                        key: key.clone(),
                        reason: format!("非法目标卷 '{vol}'"),
                    });
                }
            }

            // 7. VersionFamilyQuarantine
            (PlaybookRecipeKind::VersionFamilyQuarantine, "family_kinds") => {
                let items = expect_string_array(step_id, key, val)?;
                for item in items {
                    if !matches!(
                        item.to_ascii_lowercase().as_str(),
                        "jetbrains" | "electron_squirrel" | "im_browser" | "sdk_runtime"
                    ) {
                        return Err(PlaybookError::InvalidStepParam {
                            step_id: step_id.to_string(),
                            key: key.clone(),
                            reason: format!("不支持的多版本家族 '{item}'"),
                        });
                    }
                }
            }
            (PlaybookRecipeKind::VersionFamilyQuarantine, "keep_recent_days") => {
                expect_u64_range(step_id, key, val, 0, 3650)?;
            }
            (PlaybookRecipeKind::VersionFamilyQuarantine, "keep_count") => {
                expect_u64_range(step_id, key, val, 1, 20)?;
            }

            // 8. DuplicateQuarantine
            (PlaybookRecipeKind::DuplicateQuarantine, "retention_policy") => {
                let policy = expect_str(step_id, key, val)?;
                if !matches!(
                    policy.to_ascii_lowercase().as_str(),
                    "keep_oldest"
                        | "keep_newest"
                        | "keep_shortest_path"
                        | "keep_outside_downloads"
                        | "manual"
                ) {
                    return Err(PlaybookError::InvalidStepParam {
                        step_id: step_id.to_string(),
                        key: key.clone(),
                        reason: format!("不支持的重复文件保留策略 '{policy}'"),
                    });
                }
            }
            (PlaybookRecipeKind::DuplicateQuarantine, "min_file_bytes") => {
                expect_u64_range(step_id, key, val, 64 * 1024, 10 * 1024 * 1024 * 1024)?;
            }
            (PlaybookRecipeKind::DuplicateQuarantine, "max_groups") => {
                expect_u64_range(step_id, key, val, 1, 5000)?;
            }
            (PlaybookRecipeKind::DuplicateQuarantine, "scope_subpath") => {
                let sub = expect_str(step_id, key, val)?;
                if !is_safe_relative_subdir(sub) {
                    return Err(PlaybookError::InvalidStepParam {
                        step_id: step_id.to_string(),
                        key: key.clone(),
                        reason: format!("scope_subpath '{sub}' 必须为安全相对子路径"),
                    });
                }
            }

            // Any undeclared parameter key is rejected fail-closed.
            _ => {
                return Err(PlaybookError::InvalidStepParam {
                    step_id: step_id.to_string(),
                    key: key.clone(),
                    reason: format!("步骤类型 '{}' 不支持未知参数键 '{key}'", recipe.as_str()),
                });
            }
        }
    }
    Ok(())
}

fn expect_str<'a>(step_id: &str, key: &str, val: &'a Value) -> Result<&'a str, PlaybookError> {
    val.as_str().ok_or_else(|| PlaybookError::InvalidStepParam {
        step_id: step_id.to_string(),
        key: key.to_string(),
        reason: "必须为字符串".to_string(),
    })
}

fn expect_bool(step_id: &str, key: &str, val: &Value) -> Result<bool, PlaybookError> {
    val.as_bool()
        .ok_or_else(|| PlaybookError::InvalidStepParam {
            step_id: step_id.to_string(),
            key: key.to_string(),
            reason: "必须为布尔值".to_string(),
        })
}

fn expect_u64_range(
    step_id: &str,
    key: &str,
    val: &Value,
    min: u64,
    max: u64,
) -> Result<u64, PlaybookError> {
    let n = val
        .as_u64()
        .ok_or_else(|| PlaybookError::InvalidStepParam {
            step_id: step_id.to_string(),
            key: key.to_string(),
            reason: format!("必须为 {min}..={max} 的非负整数"),
        })?;
    if n < min || n > max {
        return Err(PlaybookError::InvalidStepParam {
            step_id: step_id.to_string(),
            key: key.to_string(),
            reason: format!("数值 {n} 超出允许范围 {min}..={max}"),
        });
    }
    Ok(n)
}

fn expect_string_array<'a>(
    step_id: &str,
    key: &str,
    val: &'a Value,
) -> Result<Vec<&'a str>, PlaybookError> {
    let arr = val
        .as_array()
        .ok_or_else(|| PlaybookError::InvalidStepParam {
            step_id: step_id.to_string(),
            key: key.to_string(),
            reason: "必须为字符串数组".to_string(),
        })?;
    let mut out = Vec::with_capacity(arr.len());
    for elem in arr {
        let s = elem
            .as_str()
            .ok_or_else(|| PlaybookError::InvalidStepParam {
                step_id: step_id.to_string(),
                key: key.to_string(),
                reason: "数组元素必须全为字符串".to_string(),
            })?;
        out.push(s);
    }
    Ok(out)
}

fn contains_shell_or_control_chars(value: &str) -> bool {
    value
        .chars()
        .any(|c| c.is_control() || matches!(c, '|' | '&' | ';' | '`' | '>' | '<'))
}

fn redact_json_strings(val: &Value, env: &EnvContext) -> Value {
    match val {
        Value::String(s) => Value::String(redact_embedded_paths_in_text(s, env)),
        Value::Array(arr) => {
            Value::Array(arr.iter().map(|e| redact_json_strings(e, env)).collect())
        }
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.clone(), redact_json_strings(v, env));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn atomic_write_file(target_file: &Path, bytes: &[u8]) -> Result<(), PlaybookError> {
    let parent = target_file
        .parent()
        .ok_or_else(|| PlaybookError::Io("无法定位 playbooks 父目录".to_string()))?;
    let stem = target_file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("playbook.yaml");
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_file = parent.join(format!(".{stem}.{}.{ts}.tmp", std::process::id()));

    fs::write(&tmp_file, bytes)
        .map_err(|err| PlaybookError::Io(format!("写入剧本临时文件失败：{err}")))?;

    if let Err(err) = fs::rename(&tmp_file, target_file) {
        let prev = fs::read(target_file).ok();
        let _ = fs::remove_file(target_file);
        if let Err(err2) = fs::rename(&tmp_file, target_file) {
            let _ = fs::remove_file(&tmp_file);
            if let Some(prev_bytes) = prev {
                let _ = fs::write(target_file, prev_bytes);
            }
            return Err(PlaybookError::Io(format!(
                "原子替换剧本文件失败：{err}; retry: {err2}"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_playbooks_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "diskpulse-playbook-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn spec_example_yaml() -> &'static str {
        r#"schema_version: 1
id: "weekly-dev-relief"
name: "每周开发环境减负剧本"
description: "隔离 60 天休眠构建产物并清理安全开发缓存"
target_volume: "C:"
steps:
  - step_id: "safe-dev-cache"
    recipe_kind: "software_safe_cache"
    enabled_by_default: true
    params:
      categories: ["dev", "ai"]
      clean_mode: "quarantine"
  - step_id: "dormant-builds"
    recipe_kind: "dormant_project_artifacts"
    enabled_by_default: true
    params:
      ecosystems: ["cargo", "node", "dotnet"]
      min_dormant_days: 60
"#
    }

    #[test]
    fn parses_spec_example_yaml_and_supports_all_8_closed_recipes() {
        let parsed =
            parse_and_validate_playbook_yaml(spec_example_yaml()).expect("valid spec yaml");
        assert_eq!(parsed.schema_version, 1);
        assert_eq!(parsed.id, "weekly-dev-relief");
        assert_eq!(parsed.target_volume.as_deref(), Some("C:"));
        assert_eq!(parsed.steps.len(), 2);
        assert_eq!(
            parsed.steps[0].recipe_kind,
            PlaybookRecipeKind::SoftwareSafeCache
        );
        assert_eq!(
            parsed.steps[1].recipe_kind,
            PlaybookRecipeKind::DormantProjectArtifacts
        );

        // Verify all 8 closed recipes deserialize & validate cleanly.
        let all_steps_yaml = r#"schema_version: 1
id: all-8-recipes
name: Full Recipe Coverage
steps:
  - step_id: s1
    recipe_kind: software_safe_cache
    params: { categories: ["dev"], clean_mode: "quarantine" }
  - step_id: s2
    recipe_kind: dormant_project_artifacts
    params: { ecosystems: ["cargo", "python"], min_dormant_days: 90, include_python_venv: false }
  - step_id: s3
    recipe_kind: docker_wsl_slim
    params: { prune_builder: true, prune_dangling_images: true, compact_vhdx: false, keep_storage: "2GB" }
  - step_id: s4
    recipe_kind: wof_in_place_compress
    params: { algorithm: "xpress8k", min_saving_ratio: 0.15 }
  - step_id: s5
    recipe_kind: onedrive_dehydrate
    params: { min_age_days: 30, include_pinned: false, subpaths: ["Documents/Archive"] }
  - step_id: s6
    recipe_kind: im_cold_media_archive
    params: { clients: ["wechat", "ntqq"], categories: ["video", "file"], min_age_days: 180, dest_volume: "D:" }
  - step_id: s7
    recipe_kind: version_family_quarantine
    params: { family_kinds: ["jetbrains"], keep_recent_days: 30, keep_count: 2 }
  - step_id: s8
    recipe_kind: duplicate_quarantine
    params: { retention_policy: "keep_oldest", min_file_bytes: 1048576, max_groups: 200, scope_subpath: "Downloads" }
"#;
        let all_def = parse_and_validate_playbook_yaml(all_steps_yaml).expect("all 8 valid");
        assert_eq!(all_def.steps.len(), 8);
    }

    #[test]
    fn rejects_unknown_fields_invalid_id_traversal_over_16_steps_and_over_256_kib() {
        // 1. deny_unknown_fields at root and step level
        let unknown_root = r#"schema_version: 1
id: bad-root
name: Bad
evil_extra: true
steps:
  - step_id: s1
    recipe_kind: software_safe_cache
"#;
        assert_eq!(
            parse_and_validate_playbook_yaml(unknown_root)
                .unwrap_err()
                .code(),
            "playbook_schema_invalid"
        );

        let unknown_step = r#"schema_version: 1
id: bad-step
name: Bad
steps:
  - step_id: s1
    recipe_kind: software_safe_cache
    shell: "whoami"
"#;
        assert_eq!(
            parse_and_validate_playbook_yaml(unknown_step)
                .unwrap_err()
                .code(),
            "playbook_schema_invalid"
        );

        // 2. Path traversal / uppercase IDs rejected by is_valid_rule_id
        for bad_id in ["../escape", "UpperCase", "-leading", "a/b", ""] {
            let yaml = format!(
                "schema_version: 1\nid: \"{bad_id}\"\nname: Bad\nsteps:\n  - step_id: s1\n    recipe_kind: software_safe_cache\n"
            );
            assert_eq!(
                parse_and_validate_playbook_yaml(&yaml).unwrap_err().code(),
                "playbook_schema_invalid",
                "id '{bad_id}' must be rejected"
            );
        }

        // 3. > 16 steps rejected
        let mut too_many_steps =
            String::from("schema_version: 1\nid: many-steps\nname: Too Many\nsteps:\n");
        for i in 1..=17 {
            too_many_steps.push_str(&format!(
                "  - step_id: step-{i}\n    recipe_kind: software_safe_cache\n"
            ));
        }
        assert_eq!(
            parse_and_validate_playbook_yaml(&too_many_steps)
                .unwrap_err()
                .code(),
            "playbook_schema_invalid"
        );

        // 4. > 256 KiB rejected
        let oversized = format!(
            "schema_version: 1\nid: huge\nname: Huge\ndescription: \"{}\"\nsteps:\n  - step_id: s1\n    recipe_kind: software_safe_cache\n",
            "a".repeat(260 * 1024)
        );
        assert_eq!(
            parse_and_validate_playbook_yaml(&oversized)
                .unwrap_err()
                .code(),
            "playbook_too_large"
        );
    }

    #[test]
    fn rejects_disallowed_recipe_shell_keys_and_unknown_params() {
        // Disallowed recipe (e.g., arbitrary shell or non-playbook meta recipe)
        let bad_recipe = r#"schema_version: 1
id: bad-recipe
name: Bad Recipe
steps:
  - step_id: s1
    recipe_kind: run_powershell
"#;
        assert_eq!(
            parse_and_validate_playbook_yaml(bad_recipe)
                .unwrap_err()
                .code(),
            "playbook_schema_invalid"
        );

        // Forbidden shell/command keys inside params (even null/empty!)
        for key in [
            "shell",
            "powershell",
            "cmd",
            "command",
            "script",
            "args",
            "template_id",
        ] {
            let yaml = format!(
                "schema_version: 1\nid: shell-in-params\nname: Evil\nsteps:\n  - step_id: s1\n    recipe_kind: software_safe_cache\n    params:\n      {key}: \"calc.exe\"\n"
            );
            assert_eq!(
                parse_and_validate_playbook_yaml(&yaml).unwrap_err().code(),
                "forbidden_shell_payload",
                "key '{key}' must be blocked"
            );
        }

        // Unknown param key rejected fail-closed
        let unknown_param = r#"schema_version: 1
id: unknown-param
name: Unknown Param
steps:
  - step_id: s1
    recipe_kind: software_safe_cache
    params:
      unexpected_flag: true
"#;
        assert_eq!(
            parse_and_validate_playbook_yaml(unknown_param)
                .unwrap_err()
                .code(),
            "playbook_invalid_param"
        );

        // Shell metacharacters inside string param rejected
        let metachar_param = r#"schema_version: 1
id: metachar
name: Metachar
steps:
  - step_id: s1
    recipe_kind: software_safe_cache
    params:
      software_ids: ["foo & calc.exe"]
"#;
        assert_eq!(
            parse_and_validate_playbook_yaml(metachar_param)
                .unwrap_err()
                .code(),
            "playbook_schema_invalid"
        );
    }

    #[test]
    fn crud_scan_warning_isolation_and_redacted_export_import() {
        let dir = temp_playbooks_dir("crud");
        let def = parse_and_validate_playbook_yaml(spec_example_yaml()).unwrap();

        // Save valid playbook
        let saved = save_playbook_to_dir(&dir, &def).expect("save ok");
        assert_eq!(saved.id, "weekly-dev-relief");
        assert_eq!(saved.file_name, "weekly-dev-relief.yaml");

        // Write a corrupt YAML file and an oversized file alongside it -> isolated into parse_warnings
        fs::write(dir.join("broken.yaml"), "schema_version: [broken\n").unwrap();
        fs::write(dir.join("oversized.yaml"), vec![b'x'; 260 * 1024]).unwrap();

        let report = scan_playbooks_dir(&dir).expect("scan succeeds despite broken sibling");
        assert_eq!(report.playbooks.len(), 1);
        assert_eq!(report.playbooks[0].id, "weekly-dev-relief");
        assert_eq!(report.parse_warnings.len(), 2);

        // Load by ID works; traversal ID rejected
        let loaded = load_playbook_by_id(&dir, "weekly-dev-relief").unwrap();
        assert_eq!(loaded.definition, def);
        assert_eq!(
            load_playbook_by_id(&dir, "../etc/passwd")
                .unwrap_err()
                .code(),
            "playbook_schema_invalid"
        );

        // Portable export redacts embedded personal profile path
        let mut env = EnvContext::default();
        env.set("USERPROFILE", r"C:\Users\Alice");
        let mut personal_def = def.clone();
        personal_def.id = "portable-export-test".to_string();
        personal_def.description = r"清理 C:\Users\Alice\AppData\Local\Cache 缓存".to_string();
        let exported = export_playbook_yaml_redacted(&personal_def, &env).unwrap();
        assert!(!exported.contains("Alice"));
        assert!(exported.contains("%USERPROFILE%"));

        // Import exported YAML (reject duplicate when overwrite=false, allow when overwrite=true)
        let imported = import_playbook_yaml(&dir, &exported, false).unwrap();
        assert_eq!(imported.id, "portable-export-test");
        assert_eq!(
            import_playbook_yaml(&dir, &exported, false)
                .unwrap_err()
                .code(),
            "playbook_already_exists"
        );
        let overwritten = import_playbook_yaml(&dir, &exported, true).unwrap();
        assert_eq!(overwritten.id, "portable-export-test");

        // Delete playbook cleanly
        let deleted = delete_playbook_from_dir(&dir, "portable-export-test").unwrap();
        assert_eq!(deleted.deleted_id, "portable-export-test");
        assert_eq!(
            load_playbook_by_id(&dir, "portable-export-test")
                .unwrap_err()
                .code(),
            "playbook_not_found"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn p2_p1_4_blocks_yaml_anchors_aliases_merge_keys_multidoc_and_bounded_params() {
        // 1. Billion Laughs anchor/alias bomb MUST be rejected before deserialization.
        let bomb = r#"schema_version: 1
id: bomb
name: Bomb
steps:
  - step_id: s1
    recipe_kind: software_safe_cache
    params:
      a: &a ["x", "x", "x", "x"]
      b: &b [*a, *a, *a, *a]
      c: [*b, *b, *b, *b]
"#;
        assert_eq!(
            parse_and_validate_playbook_yaml(bomb).unwrap_err().code(),
            "playbook_schema_invalid"
        );

        // 2. YAML merge key (`<<:`) MUST be rejected.
        let merge = r#"schema_version: 1
id: merge-test
name: Merge
steps:
  - step_id: s1
    recipe_kind: software_safe_cache
    params:
      <<: { clean_mode: quarantine }
"#;
        assert_eq!(
            parse_and_validate_playbook_yaml(merge).unwrap_err().code(),
            "playbook_schema_invalid"
        );

        // 3. Multi-document YAML stream MUST be rejected.
        let multidoc = r#"---
schema_version: 1
id: doc1
name: Doc 1
steps:
  - step_id: s1
    recipe_kind: software_safe_cache
---
schema_version: 1
id: doc2
name: Doc 2
steps:
  - step_id: s2
    recipe_kind: software_safe_cache
"#;
        assert_eq!(
            parse_and_validate_playbook_yaml(multidoc)
                .unwrap_err()
                .code(),
            "playbook_schema_invalid"
        );

        // 4. Excessive array length (>64) & deep nesting (>6) rejected during bounded deserialize.
        let many_items = (0..70)
            .map(|i| format!("\"s{i}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let huge_arr = format!(
            "schema_version: 1\nid: huge-arr\nname: Huge\nsteps:\n  - step_id: s1\n    recipe_kind: software_safe_cache\n    params:\n      software_ids: [{many_items}]\n"
        );
        assert_eq!(
            parse_and_validate_playbook_yaml(&huge_arr)
                .unwrap_err()
                .code(),
            "playbook_schema_invalid"
        );

        let deep_nest = r#"schema_version: 1
id: deep
name: Deep
steps:
  - step_id: s1
    recipe_kind: software_safe_cache
    params:
      a: { b: { c: { d: { e: { f: { g: 1 } } } } } }
"#;
        assert_eq!(
            parse_and_validate_playbook_yaml(deep_nest)
                .unwrap_err()
                .code(),
            "playbook_schema_invalid"
        );

        // 5. Quoted '&' or '*' inside normal display strings MUST still be accepted (no false positive).
        let quoted_ok = r#"---
schema_version: 1
id: quoted-ok
name: "Cache & Build * Cleanup"
description: "Safe & reversible cleanup for C++ & Rust"
steps:
  - step_id: s1
    recipe_kind: software_safe_cache
    params:
      clean_mode: quarantine
"#;
        let parsed = parse_and_validate_playbook_yaml(quoted_ok).expect("quoted &/* must pass");
        assert_eq!(parsed.id, "quoted-ok");
    }

    #[test]
    fn p2_p1_4_r2_closes_all_lexical_desync_bypasses_and_total_node_cap() {
        // Bypass 1a: mid-scalar apostrophe (`don't`) in single-line flow YAML followed by `<<:` merge key.
        let bypass_apostrophe_merge = "{ schema_version: 1, id: x, name: don't, steps: [{ step_id: s1, recipe_kind: software_safe_cache, params: { <<: { clean_mode: quarantine } } }] }";
        assert_eq!(
            precheck_yaml_anti_bomb(bypass_apostrophe_merge)
                .unwrap_err()
                .code(),
            "playbook_schema_invalid"
        );
        assert_eq!(
            parse_and_validate_playbook_yaml(bypass_apostrophe_merge)
                .unwrap_err()
                .code(),
            "playbook_schema_invalid"
        );

        // Bypass 1b: mid-scalar apostrophe (`a'b`) followed by anchor/alias on the same flow line.
        let bypass_apostrophe_anchor = "{ schema_version: 1, id: x, name: a'b, steps: [{ step_id: s1, recipe_kind: software_safe_cache, params: { a: &a [1, 2], b: [*a, *a] } }] }";
        assert_eq!(
            precheck_yaml_anti_bomb(bypass_apostrophe_anchor)
                .unwrap_err()
                .code(),
            "playbook_schema_invalid"
        );

        // Bypass 1c: mid-plain-scalar whitespace + double quote (`hello " ... x "`) wrapping anchors.
        let bypass_plain_quote_pair = r#"{ schema_version: 1, id: x, name: hello ", steps: [{ step_id: s1, recipe_kind: software_safe_cache, params: { a: &a [1], b: [*a] } }], description: x " }"#;
        assert_eq!(
            precheck_yaml_anti_bomb(bypass_plain_quote_pair)
                .unwrap_err()
                .code(),
            "playbook_schema_invalid"
        );

        // Bypass 2a: multiline double-quoted string closed on next line followed by `&a`/`*a`.
        let bypass_multiline_quote_inline = "schema_version: 1\nid: mq1\ndescription: \"line 1\n  line 2\" &a [*a]\nsteps:\n  - step_id: s1\n    recipe_kind: software_safe_cache\n";
        assert_eq!(
            precheck_yaml_anti_bomb(bypass_multiline_quote_inline)
                .unwrap_err()
                .code(),
            "playbook_schema_invalid"
        );

        // Bypass 2b: multiline double-quoted string with subsequent params containing `&a`/`*a`.
        let bypass_multiline_quote_block = "schema_version: 1\nid: mq2\nname: \"hello\n  world\"\nsteps:\n  - step_id: s1\n    recipe_kind: software_safe_cache\n    params:\n      a: &a [1, 2]\n      b: [*a, *a]\n";
        assert_eq!(
            precheck_yaml_anti_bomb(bypass_multiline_quote_block)
                .unwrap_err()
                .code(),
            "playbook_schema_invalid"
        );

        // Bypass 3a: fake block scalar `step_id: a->` attempting to skip indented `params:`.
        let bypass_fake_block_arrow = r#"schema_version: 1
id: fake-arrow
name: Fake Arrow
steps:
  - step_id: a->
    recipe_kind: software_safe_cache
    params:
      a: &a [1, 2]
      b: [*a, *a]
"#;
        assert_eq!(
            precheck_yaml_anti_bomb(bypass_fake_block_arrow)
                .unwrap_err()
                .code(),
            "playbook_schema_invalid"
        );

        // Bypass 3b: fake block scalar `step_id: a:|` attempting to skip indented `params:`.
        let bypass_fake_block_pipe = r#"schema_version: 1
id: fake-pipe
name: Fake Pipe
steps:
  - step_id: a:|
    recipe_kind: software_safe_cache
    params:
      <<: { clean_mode: quarantine }
"#;
        assert_eq!(
            precheck_yaml_anti_bomb(bypass_fake_block_pipe)
                .unwrap_err()
                .code(),
            "playbook_schema_invalid"
        );

        // Bypass 3c: sequence-indented real block scalar (`  - step_id: |-`) MUST track key col 4
        // (not dash col 2), so sibling `recipe_kind` & `params` at col 4 are NOT skipped.
        let bypass_seq_block_indent = r#"schema_version: 1
id: seq-block-indent
name: Seq Block Indent
steps:
  - step_id: |-
      s1
    recipe_kind: software_safe_cache
    params:
      a: &a [1, 2]
      b: [*a, *a]
"#;
        assert_eq!(
            precheck_yaml_anti_bomb(bypass_seq_block_indent)
                .unwrap_err()
                .code(),
            "playbook_schema_invalid"
        );

        // Bypass 3d: bare CR (`\r`) comment smuggling MUST be split just like libyaml.
        let bypass_bare_cr = "schema_version: 1\n# harmless\rid: cr-smuggle\rname: CR\rsteps:\r  - step_id: s1\r    recipe_kind: software_safe_cache\r    params:\r      a: &a [1, 2]\r      b: [*a, *a]\n";
        assert_eq!(
            precheck_yaml_anti_bomb(bypass_bare_cr).unwrap_err().code(),
            "playbook_schema_invalid"
        );

        // Bypass 4a: 5-layer 64-element nested alias Billion Laughs (64^5 nodes) MUST be blocked by
        // BOTH precheck AND BoundedParamState total node cap (defense-in-depth).
        let ones = vec!["1"; 64].join(", ");
        let ref_a = vec!["*a"; 64].join(", ");
        let ref_b = vec!["*b"; 64].join(", ");
        let ref_c = vec!["*c"; 64].join(", ");
        let ref_d = vec!["*d"; 64].join(", ");
        let billion_laughs_5 = format!(
            "schema_version: 1\nid: bl5\nname: BL5\nsteps:\n  - step_id: s1\n    recipe_kind: software_safe_cache\n    params:\n      a: &a [{ones}]\n      b: &b [{ref_a}]\n      c: &c [{ref_b}]\n      d: &d [{ref_c}]\n      e: [{ref_d}]\n"
        );
        assert_eq!(
            parse_and_validate_playbook_yaml(&billion_laughs_5)
                .unwrap_err()
                .code(),
            "playbook_schema_invalid"
        );
        // Directly exercise BoundedParamState (skipping precheck) to prove total node cap aborts
        // exponential expansion cleanly without OOM.
        let direct_err = serde_yml::from_str::<UserPlaybookDefinition>(&billion_laughs_5)
            .expect_err("BoundedParamState MUST abort 5-layer Billion Laughs at total node limit");
        assert!(
            direct_err
                .to_string()
                .contains("total node/element count exceeds limit"),
            "unexpected error: {direct_err}"
        );

        // Bypass 4b: anchor-free nested sequence bomb (20 * 64 = 1280 > MAX_PLAYBOOK_TOTAL_NODES,
        // depth=3 <= 6, key_count=1 <= 64, each array len <= 64) MUST also be rejected.
        let row = format!("[{ones}]");
        let rows = vec![row; 20].join(", ");
        let anchor_free_seq_bomb = format!(
            "schema_version: 1\nid: seq-bomb\nname: Seq Bomb\nsteps:\n  - step_id: s1\n    recipe_kind: software_safe_cache\n    params:\n      matrix: [{rows}]\n"
        );
        let seq_err = parse_and_validate_playbook_yaml(&anchor_free_seq_bomb)
            .expect_err("anchor-free sequence bomb exceeding total node cap must fail");
        assert_eq!(seq_err.code(), "playbook_schema_invalid");
        assert!(
            seq_err
                .to_string()
                .contains("total node/element count exceeds limit"),
            "unexpected error: {seq_err}"
        );

        // Positive regressions: legitimate playbooks MUST remain unaffected.
        let valid_apostrophe_and_block = r#"schema_version: 1
id: valid-edge-cases
name: don't touch user docs
description: |
  清理 *.tmp & *.log 临时文件
  支持安全可逆隔离 (<< 仅说明文本)
steps:
  - step_id: |-
      s1
    recipe_kind: software_safe_cache
    params:
      clean_mode: quarantine
"#;
        let ok_def = parse_and_validate_playbook_yaml(valid_apostrophe_and_block)
            .expect("legitimate apostrophe + block scalar playbook must pass");
        assert_eq!(ok_def.id, "valid-edge-cases");
        assert_eq!(ok_def.name, "don't touch user docs");
        assert_eq!(ok_def.steps[0].step_id, "s1");

        let valid_json_flow = r#"{"schema_version":1,"id":"json-flow-ok","name":"Clean *.tmp & Cache","steps":[{"step_id":"s1","recipe_kind":"software_safe_cache","params":{"clean_mode":"quarantine"}}]}"#;
        let ok_json = parse_and_validate_playbook_yaml(valid_json_flow)
            .expect("legitimate compact JSON-style YAML playbook must pass");
        assert_eq!(ok_json.id, "json-flow-ok");
    }
}
