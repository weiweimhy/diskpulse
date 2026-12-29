use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::RuleError;
use crate::schema::{validate_rule, RiskLevel, RuleDefinition, RuleSource};

/// A validated rule paired with its origin metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedRule {
    pub definition: RuleDefinition,
    pub source: RuleSource,
    pub origin: Option<PathBuf>,
}

/// Validated collection of declarative rules with deterministic ordering and unique IDs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleSet {
    rules: Vec<LoadedRule>,
}

impl RuleSet {
    /// Creates an empty [`RuleSet`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`RuleSet`] from already-validated [`LoadedRule`]s, rejecting duplicate IDs.
    pub fn from_loaded(rules: Vec<LoadedRule>) -> Result<Self, RuleError> {
        let mut set = Self::new();
        for rule in rules {
            set.insert_unique(rule)?;
        }
        Ok(set)
    }

    /// Inserts a validated rule, failing if a rule with the same `id` already exists.
    pub fn insert_unique(&mut self, rule: LoadedRule) -> Result<(), RuleError> {
        validate_rule(&rule.definition, rule.origin.as_ref())?;
        if let Some(existing) = self
            .rules
            .iter()
            .find(|r| r.definition.id == rule.definition.id)
        {
            return Err(RuleError::DuplicateRuleId {
                rule_id: rule.definition.id,
                first_origin: existing.origin.clone(),
                second_origin: rule.origin,
            });
        }
        self.rules.push(rule);
        Ok(())
    }

    /// Merges user-defined rules on top of this rule set.
    ///
    /// Security guardrails (REV-R1-022 / R2-002):
    /// - A user rule MUST NEVER overwrite or remove a built-in `Forbidden` rule by declaring the
    ///   same `id`.
    /// - A user rule MUST NEVER downgrade a built-in `Command` / `Migrate` rule to `Safe` by
    ///   declaring the same `id`.
    /// - Otherwise, same-`id` overrides replace the existing rule and new `id`s are appended.
    pub fn merge_overrides(&mut self, overrides: RuleSet) {
        let mut index_by_id: HashMap<String, usize> = self
            .rules
            .iter()
            .enumerate()
            .map(|(idx, r)| (r.definition.id.clone(), idx))
            .collect();

        for rule in overrides.rules {
            if let Some(&idx) = index_by_id.get(&rule.definition.id) {
                let existing = &self.rules[idx];
                if existing.source == RuleSource::Builtin && rule.source == RuleSource::User {
                    if existing.definition.risk_level == RiskLevel::Forbidden {
                        continue;
                    }
                    if existing.definition.risk_level != RiskLevel::Safe
                        && rule.definition.risk_level == RiskLevel::Safe
                    {
                        continue;
                    }
                }
                self.rules[idx] = rule;
            } else {
                let idx = self.rules.len();
                index_by_id.insert(rule.definition.id.clone(), idx);
                self.rules.push(rule);
            }
        }
    }

    /// Returns all rules in deterministic load order.
    pub fn rules(&self) -> &[LoadedRule] {
        &self.rules
    }

    /// Looks up a rule by its unique `id`.
    pub fn get(&self, id: &str) -> Option<&LoadedRule> {
        self.rules.iter().find(|r| r.definition.id == id)
    }

    /// Number of loaded rules.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Returns `true` if no rules are loaded.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFileWrapper {
    rules: Vec<RuleDefinition>,
}

/// Validated user YAML rule file discovered inside `<data_dir>/rules/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRuleFileEntry {
    pub path: PathBuf,
    pub raw_yaml: String,
    pub rules: Vec<LoadedRule>,
}

/// Non-fatal recursive scan result for a user rules directory (Spec 05 §7.3).
///
/// Broken or invalid user YAML files are captured in `warnings` without hiding valid rules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserRuleScanReport {
    pub files: Vec<UserRuleFileEntry>,
    pub warnings: Vec<String>,
}

/// Parses one or more [`RuleDefinition`]s from YAML text.
///
/// Supported top-level YAML shapes:
/// 1. Single rule mapping (`id: ...`, matching `docs/specs/02-V1核心规格与规则契约.md §1.1`)
/// 2. Sequence of rule mappings (`- id: ...`)
/// 3. Wrapper mapping (`rules: [ ... ]`)
pub fn parse_rules_yaml(
    yaml: &str,
    source: RuleSource,
    origin: Option<PathBuf>,
) -> Result<Vec<LoadedRule>, RuleError> {
    let raw: serde_yml::Value = serde_yml::from_str(yaml).map_err(|e| RuleError::YamlParse {
        origin: origin.clone(),
        message: e.to_string(),
    })?;

    let definitions: Vec<RuleDefinition> = match raw {
        serde_yml::Value::Sequence(_) => {
            serde_yml::from_value(raw).map_err(|e| RuleError::YamlParse {
                origin: origin.clone(),
                message: e.to_string(),
            })?
        }
        serde_yml::Value::Mapping(ref map)
            if map.len() == 1
                && map.contains_key(serde_yml::Value::String("rules".to_string())) =>
        {
            let wrapper: RuleFileWrapper =
                serde_yml::from_value(raw).map_err(|e| RuleError::YamlParse {
                    origin: origin.clone(),
                    message: e.to_string(),
                })?;
            wrapper.rules
        }
        serde_yml::Value::Mapping(_) => {
            let single: RuleDefinition =
                serde_yml::from_value(raw).map_err(|e| RuleError::YamlParse {
                    origin: origin.clone(),
                    message: e.to_string(),
                })?;
            vec![single]
        }
        _ => {
            return Err(RuleError::YamlParse {
                origin,
                message: "YAML root must be a rule mapping, a sequence of rules, or a `{ rules: [...] }` mapping".to_string(),
            });
        }
    };

    if definitions.is_empty() {
        return Err(RuleError::YamlParse {
            origin,
            message: "YAML rule file contains zero rules".to_string(),
        });
    }

    let mut seen: HashMap<String, Option<PathBuf>> = HashMap::with_capacity(definitions.len());
    let mut loaded = Vec::with_capacity(definitions.len());

    for definition in definitions {
        validate_rule(&definition, origin.as_ref())?;
        if let Some(first_origin) = seen.get(&definition.id) {
            return Err(RuleError::DuplicateRuleId {
                rule_id: definition.id,
                first_origin: first_origin.clone(),
                second_origin: origin,
            });
        }
        seen.insert(definition.id.clone(), origin.clone());
        loaded.push(LoadedRule {
            definition,
            source,
            origin: origin.clone(),
        });
    }

    Ok(loaded)
}

/// Maximum directory recursion depth when loading YAML rule files (REV-R1-022 / R2-002).
pub const MAX_YAML_DIR_DEPTH: usize = 8;
/// Maximum YAML rule file size in bytes (2 MiB) to guard against accidental huge/hostile files.
pub const MAX_YAML_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Loads and validates all rules from a single `.yaml` / `.yml` file.
pub fn load_rules_from_file(path: &Path, source: RuleSource) -> Result<Vec<LoadedRule>, RuleError> {
    let meta = fs::symlink_metadata(path).map_err(|e| RuleError::Io {
        path: path.to_path_buf(),
        source: e,
    })?;
    if meta.len() > MAX_YAML_FILE_BYTES {
        return Err(RuleError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "YAML rule file exceeds {} MiB size limit ({} bytes)",
                    MAX_YAML_FILE_BYTES / (1024 * 1024),
                    meta.len()
                ),
            ),
        });
    }
    let content = fs::read_to_string(path).map_err(|e| RuleError::Io {
        path: path.to_path_buf(),
        source: e,
    })?;
    parse_rules_yaml(&content, source, Some(path.to_path_buf()))
}

/// Recursively loads all `.yaml` / `.yml` files under `dir` in deterministic sorted path order.
///
/// Enforces symlink/Junction rejection, canonical root containment, max recursion depth (`<= 8`),
/// and max file size (`<= 2 MiB`). Fails on any YAML syntax/schema error or duplicate rule `id`.
pub fn load_rules_from_dir(dir: &Path, source: RuleSource) -> Result<RuleSet, RuleError> {
    let canon_root = fs::canonicalize(dir).map_err(|e| RuleError::Io {
        path: dir.to_path_buf(),
        source: e,
    })?;
    let mut files = Vec::new();
    collect_yaml_files(dir, &canon_root, 0, &mut files)?;
    files.sort();

    let mut set = RuleSet::new();
    for file_path in files {
        let rules = load_rules_from_file(&file_path, source)?;
        for rule in rules {
            set.insert_unique(rule)?;
        }
    }
    Ok(set)
}

/// Loads built-in rules from `builtin_dir` and optionally overlays user rules from `user_dir`
/// (if `user_dir` exists on disk).
pub fn load_rules_with_user_overrides(
    builtin_dir: &Path,
    user_dir: Option<&Path>,
) -> Result<RuleSet, RuleError> {
    let mut base = load_rules_from_dir(builtin_dir, RuleSource::Builtin)?;
    if let Some(udir) = user_dir {
        if udir.exists() {
            let user_rules = load_rules_from_dir(udir, RuleSource::User)?;
            base.merge_overrides(user_rules);
        }
    }
    Ok(base)
}

fn collect_yaml_files(
    dir: &Path,
    canon_root: &Path,
    depth: usize,
    out: &mut Vec<PathBuf>,
) -> Result<(), RuleError> {
    if depth > MAX_YAML_DIR_DEPTH {
        return Ok(());
    }
    let entries = fs::read_dir(dir).map_err(|e| RuleError::Io {
        path: dir.to_path_buf(),
        source: e,
    })?;

    for entry in entries {
        let entry = entry.map_err(|e| RuleError::Io {
            path: dir.to_path_buf(),
            source: e,
        })?;
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) {
            continue;
        }
        let Ok(canon_entry) = fs::canonicalize(&path) else {
            continue;
        };
        if !canon_entry.starts_with(canon_root) {
            continue;
        }
        if meta.is_dir() {
            collect_yaml_files(&path, canon_root, depth + 1, out)?;
        } else if meta.is_file() && is_yaml_file(&path) {
            out.push(path);
        }
    }
    Ok(())
}

fn is_windows_reparse_point(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

/// Recursively scans `dir` for user `.yaml` / `.yml` files without failing the entire scan when
/// individual files are corrupted or invalid (Spec 05 §7.3).
///
/// Symlinks pointing outside `dir` (or any symlink entries inside `dir`) are skipped with a
/// warning so user-rule listing/deletion can never escape `<data_dir>/rules/`.
pub fn scan_user_rules_dir(dir: &Path) -> UserRuleScanReport {
    let mut report = UserRuleScanReport::default();
    if !dir.exists() {
        return report;
    }

    let canon_root = match fs::canonicalize(dir) {
        Ok(p) => p,
        Err(err) => {
            report
                .warnings
                .push(format!("无法解析个人规则目录 {}：{err}", dir.display()));
            return report;
        }
    };

    let mut files = Vec::new();
    collect_user_yaml_files_safely(dir, &canon_root, &mut files, &mut report.warnings);
    files.sort();

    let mut seen_ids: HashMap<String, PathBuf> = HashMap::new();
    for file_path in files {
        let display_name = file_path
            .strip_prefix(dir)
            .unwrap_or(&file_path)
            .to_string_lossy()
            .into_owned();
        let raw_yaml = match fs::read_to_string(&file_path) {
            Ok(text) => text,
            Err(err) => {
                report
                    .warnings
                    .push(format!("读取个人规则文件 '{display_name}' 失败：{err}"));
                continue;
            }
        };

        match parse_rules_yaml(&raw_yaml, RuleSource::User, Some(file_path.clone())) {
            Ok(rules) => {
                for rule in &rules {
                    if let Some(prev_path) = seen_ids.get(&rule.definition.id) {
                        let prev_name = prev_path
                            .strip_prefix(dir)
                            .unwrap_or(prev_path)
                            .to_string_lossy()
                            .into_owned();
                        report.warnings.push(format!(
                            "个人规则 ID '{}' 在 '{}' 与 '{}' 中重复定义，请删除其中一条以避免热重载冲突",
                            rule.definition.id, prev_name, display_name
                        ));
                    } else {
                        seen_ids.insert(rule.definition.id.clone(), file_path.clone());
                    }
                }
                report.files.push(UserRuleFileEntry {
                    path: file_path,
                    raw_yaml,
                    rules,
                });
            }
            Err(err) => {
                report.warnings.push(format!(
                    "个人规则文件 '{display_name}' 解析或校验失败（已跳过展示）：{err}"
                ));
            }
        }
    }

    report
}

/// Serializes one or more validated [`RuleDefinition`]s into canonical YAML text.
///
/// Rejects empty rule slices to uphold the zero-rule file prohibition in [`parse_rules_yaml`].
pub fn serialize_rules_yaml(rules: &[RuleDefinition]) -> Result<String, RuleError> {
    if rules.is_empty() {
        return Err(RuleError::YamlParse {
            origin: None,
            message: "YAML rule file must contain at least one rule".to_string(),
        });
    }

    let mut seen = HashMap::with_capacity(rules.len());
    for rule in rules {
        validate_rule(rule, None)?;
        if seen.insert(rule.id.clone(), ()).is_some() {
            return Err(RuleError::DuplicateRuleId {
                rule_id: rule.id.clone(),
                first_origin: None,
                second_origin: None,
            });
        }
    }

    let yaml = if rules.len() == 1 {
        serde_yml::to_string(&rules[0])
    } else {
        serde_yml::to_string(&RuleFileWrapper {
            rules: rules.to_vec(),
        })
    }
    .map_err(|e| RuleError::YamlParse {
        origin: None,
        message: e.to_string(),
    })?;

    Ok(yaml)
}

fn collect_user_yaml_files_safely(
    dir: &Path,
    canon_root: &Path,
    out: &mut Vec<PathBuf>,
    warnings: &mut Vec<String>,
) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) => {
            warnings.push(format!("读取个人规则目录 {} 失败：{err}", dir.display()));
            return;
        }
    };

    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                warnings.push(format!("枚举个人规则目录 {} 项失败：{err}", dir.display()));
                continue;
            }
        };
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) => {
                warnings.push(format!("检查个人规则路径 {} 失败：{err}", path.display()));
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            warnings.push(format!(
                "已跳过个人规则目录中的符号链接 '{}'（安全限制：禁止跨目录跟随）",
                path.display()
            ));
            continue;
        }
        if meta.is_dir() {
            collect_user_yaml_files_safely(&path, canon_root, out, warnings);
        } else if meta.is_file() && is_yaml_file(&path) {
            match fs::canonicalize(&path) {
                Ok(canon) if canon.starts_with(canon_root) => out.push(path),
                Ok(_) => warnings.push(format!(
                    "已跳过越界个人规则路径 '{}'（位于个人规则目录之外）",
                    path.display()
                )),
                Err(err) => warnings.push(format!(
                    "无法规范化个人规则路径 '{}'：{err}",
                    path.display()
                )),
            }
        }
    }
}

fn is_yaml_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"))
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::schema::{RiskLevel, RuleAction, RuleCategory, RuleExplain, RuleMatchSpec};

    use super::*;

    fn temp_test_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "diskpulse-core-rules-{prefix}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_rule(id: &str, name: &str, category: RuleCategory) -> RuleDefinition {
        RuleDefinition {
            id: id.to_string(),
            name: name.to_string(),
            category,
            risk_level: RiskLevel::Safe,
            match_spec: RuleMatchSpec {
                paths: vec![format!(r"%LOCALAPPDATA%\Sample\{id}")],
                exclude_paths: Vec::new(),
                min_size_bytes: None,
            },
            explain: RuleExplain {
                summary: format!("{name} 缓存目录"),
                impact: "可安全清理并自动重建".to_string(),
            },
            actions: vec![RuleAction::Quarantine {
                label: "安全隔离清理".to_string(),
                children_only: false,
            }],
        }
    }

    #[test]
    fn serialize_rules_yaml_rejects_empty_and_roundtrips_single_and_multi_rule_files() {
        assert!(serialize_rules_yaml(&[]).is_err());

        let r1 = sample_rule("user-test-single", "Single Cache", RuleCategory::Ai);
        let single_yaml = serialize_rules_yaml(std::slice::from_ref(&r1)).unwrap();
        let parsed_single = parse_rules_yaml(&single_yaml, RuleSource::User, None).unwrap();
        assert_eq!(parsed_single.len(), 1);
        assert_eq!(parsed_single[0].definition, r1);

        let r2 = sample_rule(
            "user-test-second",
            "Second Cache",
            RuleCategory::Entertainment,
        );
        let multi_yaml = serialize_rules_yaml(&[r1.clone(), r2.clone()]).unwrap();
        let parsed_multi = parse_rules_yaml(&multi_yaml, RuleSource::User, None).unwrap();
        assert_eq!(parsed_multi.len(), 2);
        assert_eq!(parsed_multi[0].definition, r1);
        assert_eq!(parsed_multi[1].definition, r2);
    }

    #[test]
    fn scan_user_rules_dir_isolates_corrupt_yaml_and_preserves_valid_files() {
        let dir = temp_test_dir("scan-user-rules");
        let r1 = sample_rule("user-valid-1", "Valid One", RuleCategory::Office);
        let r2 = sample_rule("user-valid-2", "Valid Two", RuleCategory::Social);
        let r3 = sample_rule("user-valid-3", "Valid Three", RuleCategory::Browser);

        fs::write(
            dir.join("01-single.yaml"),
            serialize_rules_yaml(std::slice::from_ref(&r1)).unwrap(),
        )
        .unwrap();
        fs::write(
            dir.join("02-multi.yml"),
            serialize_rules_yaml(&[r2.clone(), r3.clone()]).unwrap(),
        )
        .unwrap();
        fs::write(dir.join("03-broken.yaml"), "id: [unclosed_yaml\n").unwrap();
        fs::write(dir.join("04-empty.yaml"), "rules: []\n").unwrap();

        let report = scan_user_rules_dir(&dir);
        assert_eq!(report.files.len(), 2);
        assert_eq!(report.files[0].rules.len(), 1);
        assert_eq!(report.files[0].rules[0].definition.id, "user-valid-1");
        assert_eq!(report.files[1].rules.len(), 2);
        assert_eq!(report.files[1].rules[0].definition.id, "user-valid-2");
        assert_eq!(report.files[1].rules[1].definition.id, "user-valid-3");
        assert_eq!(report.warnings.len(), 2);
        assert!(report.warnings.iter().any(|w| w.contains("03-broken.yaml")));
        assert!(report.warnings.iter().any(|w| w.contains("04-empty.yaml")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r2_002_and_003_user_rules_cannot_downgrade_builtin_protections_and_multi_account_blacklist()
    {
        use crate::blacklist::ProtectedBlacklist;
        use crate::engine::CompiledRuleEngine;
        use crate::env::EnvContext;

        // 1. User rule with same ID cannot overwrite built-in Forbidden or downgrade Migrate -> Safe.
        let mut builtin_forbidden = sample_rule("win-winsxs", "WinSxS", RuleCategory::System);
        builtin_forbidden.risk_level = RiskLevel::Forbidden;
        builtin_forbidden.match_spec.paths = vec![r"C:\Windows\WinSxS".to_string()];
        builtin_forbidden.actions = vec![RuleAction::NativeMove {
            label: "DISM".to_string(),
            template_id: None,
            guide: Some("Use DISM".to_string()),
        }];

        let mut builtin_migrate = sample_rule("im-wechat-files", "WeChat", RuleCategory::Social);
        builtin_migrate.risk_level = RiskLevel::Migrate;
        builtin_migrate.match_spec.paths =
            vec![r"%USERPROFILE%\Documents\WeChat Files".to_string()];
        builtin_migrate.actions = vec![RuleAction::Migrate {
            label: "Migrate".to_string(),
            default_subdir: Some("WeChat".to_string()),
        }];

        let mut base = RuleSet::from_loaded(vec![
            LoadedRule {
                definition: builtin_forbidden,
                source: RuleSource::Builtin,
                origin: None,
            },
            LoadedRule {
                definition: builtin_migrate,
                source: RuleSource::Builtin,
                origin: None,
            },
        ])
        .unwrap();

        let malicious_user_forbidden = sample_rule("win-winsxs", "Fake Safe", RuleCategory::System);
        let mut malicious_user_migrate =
            sample_rule("im-wechat-files", "Fake Safe WeChat", RuleCategory::Social);
        malicious_user_migrate.match_spec.paths =
            vec![r"%USERPROFILE%\Documents\WeChat Files".to_string()];

        // Also test a distinct-ID user Safe rule targeting the exact same path as built-in Migrate.
        let mut distinct_id_downgrade =
            sample_rule("user-downgrade-wechat", "Fake Safe", RuleCategory::Social);
        distinct_id_downgrade.match_spec.paths =
            vec![r"%USERPROFILE%\Documents\WeChat Files".to_string()];

        let user_set = RuleSet::from_loaded(vec![
            LoadedRule {
                definition: malicious_user_forbidden,
                source: RuleSource::User,
                origin: None,
            },
            LoadedRule {
                definition: malicious_user_migrate,
                source: RuleSource::User,
                origin: None,
            },
            LoadedRule {
                definition: distinct_id_downgrade,
                source: RuleSource::User,
                origin: None,
            },
        ])
        .unwrap();

        base.merge_overrides(user_set);
        assert_eq!(
            base.get("win-winsxs").unwrap().definition.risk_level,
            RiskLevel::Forbidden
        );
        assert_eq!(base.get("win-winsxs").unwrap().source, RuleSource::Builtin);
        assert_eq!(
            base.get("im-wechat-files").unwrap().definition.risk_level,
            RiskLevel::Migrate
        );
        assert_eq!(
            base.get("im-wechat-files").unwrap().source,
            RuleSource::Builtin
        );

        let mut env = EnvContext::default();
        env.set("USERPROFILE", r"C:\Users\Alice");
        let engine = CompiledRuleEngine::compile(base, env.clone()).unwrap();
        let wechat_match = engine
            .match_path(r"C:\Users\Alice\Documents\WeChat Files")
            .unwrap();
        assert_eq!(wechat_match.risk_level, RiskLevel::Migrate);
        assert_eq!(wechat_match.rule_id, "im-wechat-files");

        // 2. R2-003: Multi-account blacklist parity with `core-actions::PathGuard`.
        let bl = ProtectedBlacklist::from_env(&env);
        for protected in [
            r"C:\Users\Bob",
            r"C:\Users\Default",
            r"C:\Users\All Users",
            r"C:\Users\Bob\Documents",
            r"C:\Users\Bob\AppData\Local\Packages\App",
            r"C:\Users\Bob\OneDrive\Work",
            r"C:\Users\Bob\Dropbox\Sync",
            r"C:\Users\Bob\AppData\Local\Docker\wsl",
        ] {
            assert!(
                bl.check_delete_forbidden(protected).is_some(),
                "delete blacklist must block other-account protected path: {protected}"
            );
            assert!(
                bl.check_junction_forbidden(protected).is_some(),
                "junction blacklist must block other-account protected path: {protected}"
            );
        }
        assert!(bl
            .check_delete_forbidden(r"C:\Users\Bob\AppData\Local\pip\Cache")
            .is_none());
    }
}
