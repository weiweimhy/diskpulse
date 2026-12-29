use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::RuleError;

/// Semantic category for a declarative rule or structural fingerprint.
///
/// Unified into 8 orthogonal scenario domains (V1.2 Spec 04 §2), preserving serde
/// deserialization aliases for legacy V1.0 user YAML rules (`ai_dev` -> `Dev`, `im` -> `Social`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleCategory {
    /// AI tools, AI IDEs, and local LLM runtimes.
    Ai,
    /// Developer package managers, IDEs, compilers, containers, and virtual disks
    /// (backwards-compatible with legacy `ai_dev`).
    #[serde(alias = "ai_dev")]
    Dev,
    /// Office suites, mail clients, notes, and cloud drive sync tools.
    Office,
    /// Instant messaging, video conferencing, and team collaboration
    /// (backwards-compatible with legacy `im`).
    #[serde(alias = "im")]
    Social,
    /// Creative media, video editing, gaming platforms, and Android emulators.
    Entertainment,
    /// Mainstream browser disk caches.
    Browser,
    /// Windows OS core, driver store, logs, and GPU shader caches.
    System,
    /// Uninstalled software orphan leftovers discovered via Uninstall/Appx cross-check.
    Orphan,
}

/// Risk level aligned with DiskPulse's 5-state semantic model (the 5th state is unclassified/unknown).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    /// Safe caches, temp files, old logs, and verified orphan leftovers (🟢).
    Safe,
    /// Requires dedicated official command/API (DISM, virtdisk.dll, powercfg, etc.) (🟡).
    Command,
    /// Large model weights or core app data; recommend native move / env redirect / Junction (🟠).
    Migrate,
    /// Hard-protected OS directories; never directly deletable or Junction-eligible (🔴).
    Forbidden,
}

impl RiskLevel {
    /// Precedence rank used when resolving conflicting rule matches on the same path.
    /// Higher severity wins (`Forbidden` always dominates for safety).
    #[inline]
    pub const fn safety_rank(self) -> u8 {
        match self {
            Self::Safe => 0,
            Self::Migrate => 1,
            Self::Command => 2,
            Self::Forbidden => 3,
        }
    }
}

/// Origin tier of a loaded rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleSource {
    Builtin,
    User,
}

/// Path matching specification declared under `match:` in a YAML rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleMatchSpec {
    /// Path templates supporting `%ENV_VAR%` expansion and `*` / `?` / `**` glob segments.
    pub paths: Vec<String>,
    /// Optional path exclusion templates that prevent this rule from matching specific subpaths.
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    /// Optional minimum physical size threshold in bytes before this rule activates on a tree node.
    #[serde(default)]
    pub min_size_bytes: Option<u64>,
}

/// Human-readable explanation displayed in the Inspector Drawer Step 1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleExplain {
    pub summary: String,
    pub impact: String,
}

/// Controlled remediation action bound to a rule.
///
/// Arbitrary shell strings are prohibited by schema (`deny_unknown_fields` + validated `template_id`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum RuleAction {
    /// Invokes a strongly-typed `CommandTemplate` ID in `core-actions` (never raw shell).
    Command {
        label: String,
        template_id: String,
        #[serde(default)]
        params: BTreeMap<String, String>,
    },
    /// Moves the matched target into the dual-mode honest quarantine area.
    ///
    /// When `children_only` is `true`, only unlocked non-reparse direct children inside the
    /// directory are quarantined while the root directory itself (e.g. `%TEMP%`, `%WINDIR%\Temp`)
    /// is preserved intact.
    Quarantine {
        label: String,
        #[serde(default)]
        children_only: bool,
    },
    /// Performs the 6-step transactional NTFS Junction migration.
    Migrate {
        label: String,
        #[serde(default)]
        default_subdir: Option<String>,
    },
    /// Guides or invokes an application's native migration mechanism (e.g., `wsl --manage --move`).
    NativeMove {
        label: String,
        #[serde(default)]
        guide: Option<String>,
        #[serde(default)]
        template_id: Option<String>,
    },
    /// Redirects future writes via `HKCU\Environment` variable + optional move.
    EnvRedirect {
        label: String,
        env_var: String,
        default_subdir: String,
    },
}

impl RuleAction {
    /// Returns the human-readable UI label for this action.
    pub fn label(&self) -> &str {
        match self {
            Self::Command { label, .. }
            | Self::Quarantine { label, .. }
            | Self::Migrate { label, .. }
            | Self::NativeMove { label, .. }
            | Self::EnvRedirect { label, .. } => label,
        }
    }

    /// Returns the canonical snake_case action type identifier.
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::Command { .. } => "command",
            Self::Quarantine { .. } => "quarantine",
            Self::Migrate { .. } => "migrate",
            Self::NativeMove { .. } => "native_move",
            Self::EnvRedirect { .. } => "env_redirect",
        }
    }
}

/// Single declarative rule definition parsed from YAML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDefinition {
    pub id: String,
    pub name: String,
    pub category: RuleCategory,
    pub risk_level: RiskLevel,
    #[serde(rename = "match")]
    pub match_spec: RuleMatchSpec,
    pub explain: RuleExplain,
    #[serde(default)]
    pub actions: Vec<RuleAction>,
}

/// Validates semantic invariants on a single [`RuleDefinition`].
pub fn validate_rule(rule: &RuleDefinition, origin: Option<&PathBuf>) -> Result<(), RuleError> {
    let err = |reason: String| RuleError::Validation {
        rule_id: rule.id.clone(),
        origin: origin.cloned(),
        reason,
    };

    if !is_valid_rule_id(&rule.id) {
        return Err(err(
            "rule id must be non-empty lowercase ASCII matching [a-z0-9][a-z0-9_-]*".to_string(),
        ));
    }

    if rule.name.trim().is_empty() {
        return Err(err("rule name must not be empty".to_string()));
    }

    if rule.match_spec.paths.is_empty() {
        return Err(err(
            "match.paths must contain at least one path pattern".to_string()
        ));
    }
    for (idx, path) in rule.match_spec.paths.iter().enumerate() {
        if path.trim().is_empty() {
            return Err(err(format!("match.paths[{idx}] must not be empty")));
        }
    }
    for (idx, path) in rule.match_spec.exclude_paths.iter().enumerate() {
        if path.trim().is_empty() {
            return Err(err(format!("match.exclude_paths[{idx}] must not be empty")));
        }
    }

    if rule.explain.summary.trim().is_empty() {
        return Err(err("explain.summary must not be empty".to_string()));
    }
    if rule.explain.impact.trim().is_empty() {
        return Err(err("explain.impact must not be empty".to_string()));
    }

    if rule.risk_level != RiskLevel::Forbidden && rule.actions.is_empty() {
        return Err(err(
            "non-forbidden rule must declare at least one controlled action".to_string(),
        ));
    }

    for (idx, action) in rule.actions.iter().enumerate() {
        if action.label().trim().is_empty() {
            return Err(err(format!("actions[{idx}].label must not be empty")));
        }

        if rule.risk_level == RiskLevel::Forbidden
            && matches!(
                action,
                RuleAction::Quarantine { .. } | RuleAction::Migrate { .. }
            )
        {
            return Err(err(format!(
                "forbidden rule must not declare destructive/junction action '{}'",
                action.kind_str()
            )));
        }

        match action {
            RuleAction::Command {
                template_id,
                params,
                ..
            } => {
                if !is_valid_template_id(template_id) {
                    return Err(err(format!(
                        "actions[{idx}].template_id '{template_id}' must be a safe ASCII whitelist identifier [a-z0-9][a-z0-9_-]*"
                    )));
                }
                for (k, v) in params {
                    if !is_valid_template_id(k) {
                        return Err(err(format!(
                            "actions[{idx}].params key '{k}' must be a safe ASCII identifier"
                        )));
                    }
                    if contains_shell_control_chars(v) {
                        return Err(err(format!(
                            "actions[{idx}].params['{k}'] contains disallowed control/shell characters"
                        )));
                    }
                }
            }
            RuleAction::Quarantine { .. } => {}
            RuleAction::Migrate { default_subdir, .. } => {
                if let Some(subdir) = default_subdir {
                    if !is_safe_relative_subdir(subdir) {
                        return Err(err(format!(
                            "actions[{idx}].default_subdir '{subdir}' must be a safe relative subdirectory without '..' or drive root"
                        )));
                    }
                }
            }
            RuleAction::NativeMove {
                guide, template_id, ..
            } => {
                if let Some(tid) = template_id {
                    if !is_valid_template_id(tid) {
                        return Err(err(format!(
                            "actions[{idx}].template_id '{tid}' must be a safe ASCII whitelist identifier"
                        )));
                    }
                }
                if let Some(text) = guide {
                    if text.trim().is_empty() {
                        return Err(err(format!(
                            "actions[{idx}].guide must not be blank when provided"
                        )));
                    }
                }
            }
            RuleAction::EnvRedirect {
                env_var,
                default_subdir,
                ..
            } => {
                if !is_valid_env_var_name(env_var) {
                    return Err(err(format!(
                        "actions[{idx}].env_var '{env_var}' is not a valid Windows environment variable name"
                    )));
                }
                if !is_safe_relative_subdir(default_subdir) {
                    return Err(err(format!(
                        "actions[{idx}].default_subdir '{default_subdir}' must be a safe relative subdirectory without '..' or drive root"
                    )));
                }
            }
        }
    }

    Ok(())
}

/// Checks whether `id` matches `[a-z0-9][a-z0-9_-]*` (non-empty, max 64 chars).
pub fn is_valid_rule_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Checks whether a `template_id` is a safe whitelist identifier (no spaces or shell metacharacters).
pub fn is_valid_template_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Checks whether `name` is a valid Windows environment variable name (e.g., `UV_CACHE_DIR`).
pub fn is_valid_env_var_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Checks that `subdir` is a non-empty relative path without drive roots, UNC prefixes, or `..`.
pub fn is_safe_relative_subdir(subdir: &str) -> bool {
    let trimmed = subdir.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with('\\') || trimmed.starts_with('/') || trimmed.contains(':') {
        return false;
    }
    let normalized = trimmed.replace('/', "\\");
    for seg in normalized.split('\\') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
        if seg
            .chars()
            .any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*' | '\0'))
        {
            return false;
        }
    }
    true
}

fn contains_shell_control_chars(value: &str) -> bool {
    value
        .chars()
        .any(|c| c.is_control() || matches!(c, '|' | '&' | ';' | '`' | '>' | '<'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validators_enforce_safe_identifiers_and_subdirs() {
        assert!(is_valid_rule_id("ai-uv-cache"));
        assert!(is_valid_rule_id("win_temp_01"));
        assert!(!is_valid_rule_id(""));
        assert!(!is_valid_rule_id("UpperCase"));
        assert!(!is_valid_rule_id("-leading-dash"));
        assert!(!is_valid_rule_id("has space"));

        assert!(is_valid_template_id("uv_cache_prune"));
        assert!(!is_valid_template_id("rm -rf /"));
        assert!(!is_valid_template_id("dism;whoami"));

        assert!(is_valid_env_var_name("UV_CACHE_DIR"));
        assert!(!is_valid_env_var_name("1BAD"));
        assert!(!is_valid_env_var_name("A=B"));

        assert!(is_safe_relative_subdir(r"DevCache\uv"));
        assert!(is_safe_relative_subdir("Models/Ollama"));
        assert!(!is_safe_relative_subdir(r"D:\DevCache\uv"));
        assert!(!is_safe_relative_subdir(r"..\escape"));
        assert!(!is_safe_relative_subdir(r"\rooted"));
    }

    #[test]
    fn rule_category_serializes_canonical_8_domains_and_accepts_legacy_aliases() {
        let canonical = [
            (RuleCategory::Ai, "ai"),
            (RuleCategory::Dev, "dev"),
            (RuleCategory::Office, "office"),
            (RuleCategory::Social, "social"),
            (RuleCategory::Entertainment, "entertainment"),
            (RuleCategory::Browser, "browser"),
            (RuleCategory::System, "system"),
            (RuleCategory::Orphan, "orphan"),
        ];
        for (variant, expected) in canonical {
            let json = serde_json::to_string(&variant).unwrap();
            assert_eq!(json, format!("\"{expected}\""));
            let back: RuleCategory = serde_json::from_str(&json).unwrap();
            assert_eq!(back, variant);
        }

        // Legacy V1.0 aliases must deserialize cleanly and re-serialize to canonical V1.2 names.
        let legacy_ai_dev: RuleCategory = serde_json::from_str("\"ai_dev\"").unwrap();
        assert_eq!(legacy_ai_dev, RuleCategory::Dev);
        assert_eq!(serde_json::to_string(&legacy_ai_dev).unwrap(), "\"dev\"");

        let legacy_im: RuleCategory = serde_json::from_str("\"im\"").unwrap();
        assert_eq!(legacy_im, RuleCategory::Social);
        assert_eq!(serde_json::to_string(&legacy_im).unwrap(), "\"social\"");

        let legacy_yaml_dev: RuleCategory = serde_yml::from_str("ai_dev").unwrap();
        assert_eq!(legacy_yaml_dev, RuleCategory::Dev);
        let legacy_yaml_im: RuleCategory = serde_yml::from_str("im").unwrap();
        assert_eq!(legacy_yaml_im, RuleCategory::Social);
    }
}
