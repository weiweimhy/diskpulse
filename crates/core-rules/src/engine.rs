use std::collections::{HashMap, HashSet};

use core_mft::{DirectoryTree, NodeId};
use core_protocol::{compute_normalized_path_hash, compute_path_hash, normalize_path_for_hash};
use serde::{Deserialize, Serialize};

use crate::blacklist::{
    is_diskpulse_quarantine_normalized_path, is_diskpulse_quarantine_path,
    match_precompiled_segments, path_pattern_matches, ProtectedBlacklist,
};
use crate::env::{EnvContext, PathExpansionOutcome};
use crate::error::RuleError;
use crate::fingerprint::{
    compute_tree_rollups, detect_file_fingerprint, detect_fingerprint_for_node,
    evaluate_node_with_rollup, is_file_fingerprint_candidate, FingerprintConfig,
    FingerprintEvidence, FingerprintKind, FingerprintMatch,
};
use crate::inventory::InstalledSoftwareInventory;
use crate::loader::{LoadedRule, RuleSet};
use crate::orphan::{
    detect_orphan_leftovers, OrphanConfidence, OrphanConfig, OrphanContainerKind, OrphanEvidence,
    OrphanMatch,
};
use crate::path_probes::{DynamicPathBinding, DynamicPathHints};
use crate::profile::{
    profile_directory, profile_directory_with_verifier, DirectoryProfile, ProfileConfig,
};
use crate::schema::{RiskLevel, RuleAction, RuleCategory, RuleExplain, RuleSource};
use crate::signature::SignatureVerifier;

/// Pattern recorded when an optional `%VAR%` was absent during compilation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnresolvedPattern {
    pub rule_id: String,
    pub template: String,
    pub missing_vars: Vec<String>,
}

/// Pattern skipped during compilation because an optional host environment variable expanded
/// to a non-absolute, cyclic, or protected path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedEnvPattern {
    pub rule_id: String,
    pub template: String,
    pub reason: String,
}

/// Summary of rule expansion and compilation diagnostics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompileDiagnostics {
    pub loaded_rule_count: usize,
    pub exact_pattern_count: usize,
    pub wildcard_pattern_count: usize,
    #[serde(default)]
    pub dynamic_pattern_count: usize,
    pub unresolved_patterns: Vec<UnresolvedPattern>,
    #[serde(default)]
    pub skipped_env_patterns: Vec<SkippedEnvPattern>,
    #[serde(default)]
    pub probe_warnings: Vec<String>,
}

/// Source that produced a classification hit in Layer 1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MatchOrigin {
    YamlRule {
        rule_id: String,
        source: RuleSource,
        matched_pattern: String,
    },
    StructuralFingerprint {
        fingerprint: FingerprintKind,
    },
    OrphanLeftover {
        container: OrphanContainerKind,
        confidence: OrphanConfidence,
    },
}

/// Result of matching a path against the compiled YAML rule index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleMatch {
    pub rule_id: String,
    pub source: RuleSource,
    pub matched_pattern: String,
    pub name: String,
    pub category: RuleCategory,
    pub risk_level: RiskLevel,
    pub explain: RuleExplain,
    pub actions: Vec<RuleAction>,
}

/// Unified Layer 1 classification attached to a [`DirectoryTree`] node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeClassification {
    pub node_id: NodeId,
    pub path: String,
    pub allocated_bytes: u64,
    pub name: String,
    pub category: RuleCategory,
    pub risk_level: RiskLevel,
    pub explain: RuleExplain,
    pub actions: Vec<RuleAction>,
    pub origin: MatchOrigin,
    pub fingerprint_evidence: Option<FingerprintEvidence>,
    #[serde(default)]
    pub orphan_evidence: Option<OrphanEvidence>,
}

/// Tree-wide Layer 1 classification report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeClassification {
    pub items: Vec<NodeClassification>,
    pub yaml_match_count: usize,
    pub fingerprint_match_count: usize,
    #[serde(default)]
    pub orphan_match_count: usize,
}

#[derive(Debug, Clone)]
struct CompiledRule {
    loaded: LoadedRule,
    exclude_patterns: Vec<String>,
}

#[derive(Debug, Clone)]
struct ExactPatternEntry {
    rule_index: usize,
    normalized_path: String,
    original_template: String,
}

#[derive(Debug, Clone)]
struct WildcardPatternEntry {
    rule_index: usize,
    normalized_pattern: String,
    original_template: String,
    literal_segments: usize,
    /// Exact lowercase literal prefix up to (and including) the last `\` before the first
    /// wildcard segment, used for O(1) zero-allocation prefix pruning.
    literal_prefix: String,
    /// Pre-split pattern segments to avoid repeated `split('\\').collect()` during tree scans.
    segments: Vec<String>,
    has_double_star: bool,
}

/// Compiled Layer 1 rule engine combining YAML path rules (exact `xxh3_64` hash + UTF-8 glob),
/// engine-level protected blacklist validation, and the 3 generic structural fingerprints.
#[derive(Debug, Clone)]
pub struct CompiledRuleEngine {
    rules: Vec<CompiledRule>,
    exact_index: HashMap<u64, Vec<ExactPatternEntry>>,
    wildcard_patterns: Vec<WildcardPatternEntry>,
    /// Wildcard patterns indexed by their first 2 literal path segments (e.g. `c:\windows`).
    wildcard_by_prefix2: HashMap<String, Vec<usize>>,
    /// Wildcard patterns indexed by their first 4 literal path segments (e.g. `c:\users\alice\appdata`).
    wildcard_by_prefix4: HashMap<String, Vec<usize>>,
    /// Wildcard patterns with `< 2` leading literal segments or UNC prefixes (always scanned).
    wildcard_unbucketed: Vec<usize>,
    /// Exact normalized paths of `RiskLevel::Forbidden` rules mapped to their rule indices,
    /// used to prevent descendant YAML rules (e.g. env-redirected Safe caches) from bypassing
    /// a protected ancestor such as `%APPDATA%\Bitcoin`, `%APPDATA%\Bitwarden`, or `.ssh`.
    forbidden_exact_rules: HashMap<String, Vec<usize>>,
    /// Indices into `wildcard_patterns` whose compiled rule has `RiskLevel::Forbidden`.
    forbidden_wildcard_indices: Vec<usize>,
    env: EnvContext,
    blacklist: ProtectedBlacklist,
    fingerprint_config: FingerprintConfig,
    diagnostics: CompileDiagnostics,
}

impl CompiledRuleEngine {
    /// Compiles a [`RuleSet`] against `env` using default [`FingerprintConfig`].
    pub fn compile(rule_set: RuleSet, env: EnvContext) -> Result<Self, RuleError> {
        Self::compile_with_config(rule_set, env, FingerprintConfig::default())
    }

    /// Compiles a [`RuleSet`] against `env` with custom [`FingerprintConfig`].
    ///
    /// Every expanded rule path is validated against [`ProtectedBlacklist`] at compile time so
    /// non-compliant destructive or Junction rules fail fast.
    pub fn compile_with_config(
        rule_set: RuleSet,
        env: EnvContext,
        fingerprint_config: FingerprintConfig,
    ) -> Result<Self, RuleError> {
        Self::compile_with_dynamic_paths(
            rule_set,
            env,
            fingerprint_config,
            &DynamicPathHints::default(),
        )
    }

    /// Compiles a [`RuleSet`] against `env`, merging read-only [`DynamicPathHints`] (e.g. Steam
    /// `libraryfolders.vdf`, WeChat / QQ custom data roots) into the same exact/wildcard indexes
    /// and [`ProtectedBlacklist`] compliance checks without modifying any YAML files on disk.
    ///
    /// Any dynamic hint that fails path validation or blacklist compliance is skipped with a
    /// non-fatal warning in [`CompileDiagnostics`] rather than aborting engine compilation.
    pub fn compile_with_dynamic_paths(
        rule_set: RuleSet,
        env: EnvContext,
        fingerprint_config: FingerprintConfig,
        dynamic_paths: &DynamicPathHints,
    ) -> Result<Self, RuleError> {
        let blacklist = ProtectedBlacklist::from_env(&env);
        let mut compiled_rules = Vec::with_capacity(rule_set.len());
        let mut exact_index: HashMap<u64, Vec<ExactPatternEntry>> = HashMap::new();
        let mut wildcard_patterns = Vec::new();
        let mut diagnostics = CompileDiagnostics {
            loaded_rule_count: rule_set.len(),
            probe_warnings: dynamic_paths.warnings.clone(),
            ..CompileDiagnostics::default()
        };

        let mut dynamic_by_rule: HashMap<&str, Vec<&DynamicPathBinding>> = HashMap::new();
        for binding in &dynamic_paths.bindings {
            dynamic_by_rule
                .entry(binding.rule_id.as_str())
                .or_default()
                .push(binding);
        }
        let mut matched_dynamic_rule_ids: HashSet<&str> = HashSet::new();

        for (rule_index, loaded) in rule_set.rules().iter().cloned().enumerate() {
            let mut strict_expanded_paths = Vec::new();
            let mut pending_patterns = Vec::new();
            let mut rule_seen_patterns: HashSet<String> = HashSet::new();

            for template in &loaded.definition.match_spec.paths {
                let is_optional_builtin_env = loaded.source == RuleSource::Builtin
                    && template_uses_optional_custom_env_var(template);
                match env.expand_path_template(template) {
                    Ok(PathExpansionOutcome::Expanded(exp)) => {
                        if is_optional_builtin_env {
                            if !is_valid_absolute_drive_path(&exp.normalized) {
                                diagnostics.skipped_env_patterns.push(SkippedEnvPattern {
                                    rule_id: loaded.definition.id.clone(),
                                    template: template.clone(),
                                    reason: format!(
                                        "optional env var expanded to non-absolute path '{}'",
                                        exp.normalized
                                    ),
                                });
                                continue;
                            }
                            if let Err(err) = blacklist.check_rule_compliance(
                                &loaded.definition,
                                std::slice::from_ref(&exp.normalized),
                            ) {
                                diagnostics.skipped_env_patterns.push(SkippedEnvPattern {
                                    rule_id: loaded.definition.id.clone(),
                                    template: template.clone(),
                                    reason: err.to_string(),
                                });
                                continue;
                            }
                        } else {
                            strict_expanded_paths.push(exp.normalized.clone());
                        }
                        rule_seen_patterns.insert(exp.normalized.clone());
                        pending_patterns.push((exp, template.clone(), false));
                    }
                    Ok(PathExpansionOutcome::Unresolved {
                        template,
                        missing_vars,
                    }) => {
                        diagnostics.unresolved_patterns.push(UnresolvedPattern {
                            rule_id: loaded.definition.id.clone(),
                            template,
                            missing_vars,
                        });
                    }
                    Err(err @ RuleError::EnvExpansionCycle { .. }) if is_optional_builtin_env => {
                        diagnostics.skipped_env_patterns.push(SkippedEnvPattern {
                            rule_id: loaded.definition.id.clone(),
                            template: template.clone(),
                            reason: err.to_string(),
                        });
                    }
                    Err(err) => return Err(err),
                }
            }

            blacklist.check_rule_compliance(&loaded.definition, &strict_expanded_paths)?;

            if let Some((&rule_key, bindings)) =
                dynamic_by_rule.get_key_value(loaded.definition.id.as_str())
            {
                matched_dynamic_rule_ids.insert(rule_key);
                for binding in bindings {
                    match env.expand_path_template(&binding.path_template) {
                        Ok(PathExpansionOutcome::Expanded(exp)) => {
                            if !is_valid_absolute_drive_path(&exp.normalized) {
                                let reason = format!(
                                    "dynamic probe path '{}' from '{}' is not a valid local absolute drive path",
                                    exp.normalized, binding.probe_source
                                );
                                diagnostics.probe_warnings.push(reason.clone());
                                diagnostics.skipped_env_patterns.push(SkippedEnvPattern {
                                    rule_id: loaded.definition.id.clone(),
                                    template: binding.path_template.clone(),
                                    reason,
                                });
                                continue;
                            }
                            if !exp.has_wildcard
                                && blacklist
                                    .classify_structural_container(&exp.normalized)
                                    .is_some()
                            {
                                let reason = format!(
                                    "dynamic probe path '{}' from '{}' targets a structural container root",
                                    exp.normalized, binding.probe_source
                                );
                                diagnostics.probe_warnings.push(reason.clone());
                                diagnostics.skipped_env_patterns.push(SkippedEnvPattern {
                                    rule_id: loaded.definition.id.clone(),
                                    template: binding.path_template.clone(),
                                    reason,
                                });
                                continue;
                            }
                            if let Err(err) = blacklist.check_rule_compliance(
                                &loaded.definition,
                                std::slice::from_ref(&exp.normalized),
                            ) {
                                let reason = format!(
                                    "dynamic probe path '{}' from '{}' blocked by blacklist: {err}",
                                    exp.normalized, binding.probe_source
                                );
                                diagnostics.probe_warnings.push(reason.clone());
                                diagnostics.skipped_env_patterns.push(SkippedEnvPattern {
                                    rule_id: loaded.definition.id.clone(),
                                    template: binding.path_template.clone(),
                                    reason,
                                });
                                continue;
                            }
                            if rule_seen_patterns.insert(exp.normalized.clone()) {
                                pending_patterns.push((exp, binding.path_template.clone(), true));
                            }
                        }
                        Ok(PathExpansionOutcome::Unresolved {
                            template,
                            missing_vars,
                        }) => {
                            diagnostics.probe_warnings.push(format!(
                                "dynamic probe template '{template}' for rule '{}' has unresolved vars {:?}",
                                loaded.definition.id, missing_vars
                            ));
                        }
                        Err(err) => {
                            let reason = format!(
                                "dynamic probe template '{}' from '{}' failed expansion: {err}",
                                binding.path_template, binding.probe_source
                            );
                            diagnostics.probe_warnings.push(reason.clone());
                            diagnostics.skipped_env_patterns.push(SkippedEnvPattern {
                                rule_id: loaded.definition.id.clone(),
                                template: binding.path_template.clone(),
                                reason,
                            });
                        }
                    }
                }
            }

            for (exp, original_template, is_dynamic) in pending_patterns {
                if exp.has_wildcard {
                    let segments: Vec<String> =
                        exp.normalized.split('\\').map(str::to_string).collect();
                    let has_double_star = segments.iter().any(|s| s == "**");
                    let literal_segments = segments
                        .iter()
                        .filter(|s| !s.contains('*') && !s.contains('?'))
                        .count();
                    let literal_prefix = compute_wildcard_literal_prefix(&segments);
                    wildcard_patterns.push(WildcardPatternEntry {
                        rule_index,
                        normalized_pattern: exp.normalized,
                        original_template,
                        literal_segments,
                        literal_prefix,
                        segments,
                        has_double_star,
                    });
                    diagnostics.wildcard_pattern_count += 1;
                } else {
                    let hash = compute_path_hash(&exp.normalized);
                    exact_index
                        .entry(hash)
                        .or_default()
                        .push(ExactPatternEntry {
                            rule_index,
                            normalized_path: exp.normalized,
                            original_template,
                        });
                    diagnostics.exact_pattern_count += 1;
                }
                if is_dynamic {
                    diagnostics.dynamic_pattern_count += 1;
                }
            }

            let mut exclude_patterns = Vec::new();
            for ex_tpl in &loaded.definition.match_spec.exclude_paths {
                let is_optional_builtin_env = loaded.source == RuleSource::Builtin
                    && template_uses_optional_custom_env_var(ex_tpl);
                match env.expand_path_template(ex_tpl) {
                    Ok(PathExpansionOutcome::Expanded(exp)) => {
                        exclude_patterns.push(exp.normalized);
                    }
                    Ok(PathExpansionOutcome::Unresolved { .. }) => {}
                    Err(RuleError::EnvExpansionCycle { .. }) if is_optional_builtin_env => {
                        diagnostics.skipped_env_patterns.push(SkippedEnvPattern {
                            rule_id: loaded.definition.id.clone(),
                            template: ex_tpl.clone(),
                            reason: "exclude_paths env expansion cycle skipped".to_string(),
                        });
                    }
                    Err(err) => return Err(err),
                }
            }

            compiled_rules.push(CompiledRule {
                loaded,
                exclude_patterns,
            });
        }

        for rule_id in dynamic_by_rule.keys() {
            if !matched_dynamic_rule_ids.contains(rule_id) {
                diagnostics.probe_warnings.push(format!(
                    "dynamic probe bindings for unknown rule_id '{rule_id}' were ignored"
                ));
            }
        }

        let mut wildcard_by_prefix2: HashMap<String, Vec<usize>> = HashMap::new();
        let mut wildcard_by_prefix4: HashMap<String, Vec<usize>> = HashMap::new();
        let mut wildcard_unbucketed: Vec<usize> = Vec::new();
        let mut forbidden_exact_rules: HashMap<String, Vec<usize>> = HashMap::new();
        let mut forbidden_wildcard_indices: Vec<usize> = Vec::new();
        for entries in exact_index.values() {
            for entry in entries {
                if compiled_rules[entry.rule_index]
                    .loaded
                    .definition
                    .risk_level
                    == RiskLevel::Forbidden
                {
                    let list = forbidden_exact_rules
                        .entry(entry.normalized_path.clone())
                        .or_default();
                    if !list.contains(&entry.rule_index) {
                        list.push(entry.rule_index);
                    }
                }
            }
        }
        for (idx, wp) in wildcard_patterns.iter().enumerate() {
            if compiled_rules[wp.rule_index].loaded.definition.risk_level == RiskLevel::Forbidden {
                forbidden_wildcard_indices.push(idx);
            }
            if wp.normalized_pattern.starts_with(r"\\") {
                wildcard_unbucketed.push(idx);
                continue;
            }
            let leading_literals = wp
                .segments
                .iter()
                .take_while(|s| !s.contains('*') && !s.contains('?'))
                .count();
            if leading_literals >= 4 {
                let key = wp.segments[..4].join("\\");
                wildcard_by_prefix4.entry(key).or_default().push(idx);
            } else if leading_literals >= 2 {
                let key = wp.segments[..2].join("\\");
                wildcard_by_prefix2.entry(key).or_default().push(idx);
            } else {
                wildcard_unbucketed.push(idx);
            }
        }

        Ok(Self {
            rules: compiled_rules,
            exact_index,
            wildcard_patterns,
            wildcard_by_prefix2,
            wildcard_by_prefix4,
            wildcard_unbucketed,
            forbidden_exact_rules,
            forbidden_wildcard_indices,
            env,
            blacklist,
            fingerprint_config,
            diagnostics,
        })
    }

    /// Returns the environment context used to compile this engine.
    pub fn env(&self) -> &EnvContext {
        &self.env
    }

    /// Returns the protected path blacklist derived from the engine's environment.
    pub fn blacklist(&self) -> &ProtectedBlacklist {
        &self.blacklist
    }

    /// Returns the fingerprint configuration active in this engine.
    pub fn fingerprint_config(&self) -> &FingerprintConfig {
        &self.fingerprint_config
    }

    /// Returns compile-time pattern counts and skipped unresolved templates.
    pub fn diagnostics(&self) -> &CompileDiagnostics {
        &self.diagnostics
    }

    /// Matches a single Windows path against compiled YAML rules (ignoring `min_size_bytes`).
    pub fn match_path(&self, path: &str) -> Option<RuleMatch> {
        self.match_path_internal(path, None)
    }

    /// Matches a single Windows path against compiled YAML rules, enforcing `min_size_bytes`.
    pub fn match_path_with_size(&self, path: &str, allocated_bytes: u64) -> Option<RuleMatch> {
        self.match_path_internal(path, Some(allocated_bytes))
    }

    fn match_path_internal(&self, path: &str, size_bytes: Option<u64>) -> Option<RuleMatch> {
        let norm = normalize_path_for_hash(path);
        if norm.is_empty() {
            return None;
        }
        self.match_normalized_path(&norm, size_bytes)
    }

    fn match_normalized_path(&self, norm: &str, size_bytes: Option<u64>) -> Option<RuleMatch> {
        self.match_normalized_path_with_forbidden_hint(norm, size_bytes, None)
    }

    fn match_normalized_path_with_forbidden_hint(
        &self,
        norm: &str,
        size_bytes: Option<u64>,
        under_forbidden_ancestor: Option<bool>,
    ) -> Option<RuleMatch> {
        if norm.is_empty() {
            return None;
        }
        let hash = compute_normalized_path_hash(norm);

        let mut best: Option<(MatchRank<'_>, usize, &str)> = None;

        // 1. Exact O(1) hash lookup (with string equality check against hash collision).
        if let Some(entries) = self.exact_index.get(&hash) {
            for entry in entries {
                if entry.normalized_path != norm {
                    continue;
                }
                let rule = &self.rules[entry.rule_index];
                if !rule_passes_filters(rule, norm, size_bytes) {
                    continue;
                }
                let rank = MatchRank::new(
                    rule.loaded.definition.risk_level,
                    true,
                    entry.normalized_path.len(),
                    rule.loaded.source,
                    &rule.loaded.definition.id,
                );
                if best.as_ref().is_none_or(|(b, _, _)| rank.is_better_than(b)) {
                    best = Some((rank, entry.rule_index, entry.original_template.as_str()));
                }
            }
        }

        // 2. Wildcard glob patterns via O(1) zero-allocation 2/4-segment prefix buckets +
        //    unbucketed fallback, preserving exact equivalence to a full scan.
        let mut eval_wildcard_slice = |indices: &[usize]| {
            for &idx in indices {
                let entry = &self.wildcard_patterns[idx];
                if !entry.literal_prefix.is_empty() && !norm.starts_with(&entry.literal_prefix) {
                    continue;
                }
                if !match_precompiled_segments(&entry.segments, entry.has_double_star, norm) {
                    continue;
                }
                let rule = &self.rules[entry.rule_index];
                if !rule_passes_filters(rule, norm, size_bytes) {
                    continue;
                }
                let rank = MatchRank::new(
                    rule.loaded.definition.risk_level,
                    false,
                    entry.literal_segments * 16 + entry.normalized_pattern.len(),
                    rule.loaded.source,
                    &rule.loaded.definition.id,
                );
                if best.as_ref().is_none_or(|(b, _, _)| rank.is_better_than(b)) {
                    best = Some((rank, entry.rule_index, entry.original_template.as_str()));
                }
            }
        };

        if !self.wildcard_unbucketed.is_empty() {
            eval_wildcard_slice(&self.wildcard_unbucketed);
        }
        if !norm.starts_with(r"\\") {
            if !self.wildcard_by_prefix2.is_empty() {
                if let Some(p2) = path_prefix_n_segments(norm, 2) {
                    if let Some(bucket) = self.wildcard_by_prefix2.get(p2) {
                        eval_wildcard_slice(bucket);
                    }
                }
            }
            if !self.wildcard_by_prefix4.is_empty() {
                if let Some(p4) = path_prefix_n_segments(norm, 4) {
                    if let Some(bucket) = self.wildcard_by_prefix4.get(p4) {
                        eval_wildcard_slice(bucket);
                    }
                }
            }
        }

        let (_, rule_index, matched_pattern) = best?;
        let loaded = &self.rules[rule_index].loaded;
        let rm = RuleMatch {
            rule_id: loaded.definition.id.clone(),
            source: loaded.source,
            matched_pattern: matched_pattern.to_string(),
            name: loaded.definition.name.clone(),
            category: loaded.definition.category,
            risk_level: loaded.definition.risk_level,
            explain: loaded.definition.explain.clone(),
            actions: loaded.definition.actions.clone(),
        };

        // Security guardrail: a descendant of any `RiskLevel::Forbidden` YAML rule (such as
        // `%APPDATA%\Bitcoin`, `%APPDATA%\Bitwarden`, `.ssh`, `gnupg`, or `OneDrive`) must NEVER
        // be classified as `Safe`, `Migrate`, user-overridden, or Quarantine/Migrate-actionable
        // (e.g. via an env var like `HF_XET_CACHE=%APPDATA%\Bitcoin\cache`). Only built-in
        // non-destructive `Forbidden` or `Command` rules (such as `win-driverstore` under
        // `win-system32`, using `pnputil` only) remain eligible inside a forbidden ancestor.
        if !is_allowed_under_forbidden_ancestor(&rm) {
            let blocked_by_ancestor = under_forbidden_ancestor
                .unwrap_or_else(|| self.has_forbidden_yaml_ancestor_normalized(norm));
            if blocked_by_ancestor {
                return None;
            }
        }

        Some(rm)
    }

    fn has_forbidden_yaml_ancestor_normalized(&self, norm: &str) -> bool {
        if self.forbidden_exact_rules.is_empty() && self.forbidden_wildcard_indices.is_empty() {
            return false;
        }
        let bytes = norm.as_bytes();
        for (idx, &b) in bytes.iter().enumerate() {
            if b != b'\\' || idx <= 1 {
                continue;
            }
            // Note: do NOT skip `idx == 2 && bytes[1] == b':'` so drive-root Forbidden rules
            // (e.g. `D:\`, normalized as `"d:"`) protect all descendants (`D:\Projects\Cache`).
            let anc = &norm[..idx];
            if let Some(rule_indices) = self.forbidden_exact_rules.get(anc) {
                for &ri in rule_indices {
                    if rule_passes_filters(&self.rules[ri], anc, None) {
                        return true;
                    }
                }
            }
            for &wi in &self.forbidden_wildcard_indices {
                let entry = &self.wildcard_patterns[wi];
                if !entry.literal_prefix.is_empty() && !anc.starts_with(&entry.literal_prefix) {
                    continue;
                }
                if match_precompiled_segments(&entry.segments, entry.has_double_star, anc)
                    && rule_passes_filters(&self.rules[entry.rule_index], anc, None)
                {
                    return true;
                }
            }
        }
        false
    }

    /// Classifies a single node in `tree`: YAML rules take precedence; if none match and the node
    /// is a non-protected directory, runs the 3 generic structural fingerprints.
    pub fn classify_node(
        &self,
        tree: &DirectoryTree,
        node_id: NodeId,
    ) -> Option<NodeClassification> {
        let node = tree.get(node_id)?;
        let full_path = tree.full_path(node_id);
        let norm = normalize_path_for_hash(&full_path);
        let under_forbidden = self.has_forbidden_yaml_ancestor_normalized(&norm)
            || self.has_forbidden_yaml_ancestor(tree, node_id);

        if let Some(rm) = self.match_normalized_path_with_forbidden_hint(
            &norm,
            Some(node.allocated_bytes),
            Some(under_forbidden),
        ) {
            return Some(classification_from_rule(
                node_id,
                full_path,
                node.allocated_bytes,
                rm,
            ));
        }

        // Mirror `classify_tree` Pass 3: never fire a generic structural fingerprint inside a
        // subtree whose ancestor is explicitly matched by a `RiskLevel::Forbidden` YAML rule
        // (e.g. `.ssh`, `gnupg`, password managers, crypto wallets, `Package Cache`).
        if under_forbidden {
            return None;
        }

        if node.is_dir {
            if let Some(fp) = detect_fingerprint_for_node(
                tree,
                node_id,
                &self.blacklist,
                &self.fingerprint_config,
            ) {
                return Some(classification_from_fingerprint(
                    node_id,
                    full_path,
                    node.allocated_bytes,
                    fp,
                ));
            }
        } else if !self.blacklist.is_fingerprint_excluded(&full_path) {
            if let Some(fp) = detect_file_fingerprint(node, &full_path, None) {
                return Some(classification_from_fingerprint(
                    node_id,
                    full_path,
                    node.allocated_bytes,
                    fp,
                ));
            }
        }

        None
    }

    fn has_forbidden_yaml_ancestor(&self, tree: &DirectoryTree, node_id: NodeId) -> bool {
        let mut cur = tree.get(node_id).and_then(|n| n.parent);
        let mut steps = 0usize;
        while let Some(anc_id) = cur {
            if steps >= tree.len() {
                break;
            }
            steps += 1;
            let Some(anc) = tree.get(anc_id) else {
                break;
            };
            let anc_path = tree.full_path(anc_id);
            if self
                .match_path_with_size(&anc_path, anc.allocated_bytes)
                .is_some_and(|rm| rm.risk_level == RiskLevel::Forbidden)
            {
                return true;
            }
            if anc_id == tree.root_id() {
                break;
            }
            cur = anc.parent;
        }
        false
    }

    /// Classifies an entire [`DirectoryTree`] in linear O(N) passes:
    /// 1. Match all nodes against compiled YAML rules first.
    /// 2. Compute bottom-up structural rollups excluding subtrees already claimed by YAML rules.
    /// 3. Evaluate the 3 generic structural fingerprints on unclaimed, non-protected directories.
    pub fn classify_tree(&self, tree: &DirectoryTree) -> TreeClassification {
        let mut report = TreeClassification::default();
        if tree.is_empty() {
            return report;
        }

        let mut yaml_matched = vec![false; tree.len()];
        // Only store full paths for directories (consumed by Pass 3), saving ~90% path memory on
        // million-file volumes (REV-R1-019).
        let mut dir_paths: Vec<String> = vec![String::new(); tree.len()];

        // Pass 1: YAML rule matching across the full tree in deterministic pre-order using
        // reusable display & normalized path buffers to avoid per-file String allocations.
        let mut path_buf = String::with_capacity(260);
        let mut norm_buf = String::with_capacity(260);
        let mut children_scratch: Vec<NodeId> = Vec::with_capacity(64);
        let root_under_forbidden = tree
            .get(tree.root_id())
            .map(|r| normalize_path_for_hash(&r.name))
            .is_some_and(|rn| self.has_forbidden_yaml_ancestor_normalized(&rn));
        let mut stack: Vec<(NodeId, usize, usize, bool, bool)> =
            vec![(tree.root_id(), 0, 0, false, root_under_forbidden)];
        while let Some((
            id,
            base_len,
            norm_base_len,
            parent_norm_fast_ok,
            under_forbidden_ancestor,
        )) = stack.pop()
        {
            let Some(node) = tree.get(id) else {
                continue;
            };
            path_buf.truncate(base_len);
            if base_len > 0 && !path_buf.ends_with('\\') {
                path_buf.push('\\');
            }
            path_buf.push_str(&node.name);
            let cur_len = path_buf.len();

            if parent_norm_fast_ok && is_fast_normalizable_segment(&node.name) {
                norm_buf.truncate(norm_base_len);
                if norm_base_len > 0 && !norm_buf.ends_with('\\') {
                    norm_buf.push('\\');
                }
                for b in node.name.bytes() {
                    norm_buf.push(b.to_ascii_lowercase() as char);
                }
            } else {
                norm_buf.clear();
                norm_buf.push_str(&normalize_path_for_hash(&path_buf));
            }
            let cur_norm_len = norm_buf.len();
            // Children can only safely reuse `norm_buf` incrementally if the current normalized
            // buffer was not altered by trimming trailing whitespace (which `normalize_path_for_hash`
            // preserves once a child segment is appended) and is not a UNC path.
            let cur_norm_fast_ok = !norm_buf.is_empty()
                && !norm_buf.starts_with(r"\\")
                && !path_buf.ends_with(char::is_whitespace)
                && (base_len == 0
                    || (parent_norm_fast_ok
                        && !node.name.is_empty()
                        && !node.name.ends_with(['/', '\\'])));

            if is_diskpulse_quarantine_normalized_path(&norm_buf) {
                continue;
            }

            let mut child_under_forbidden = under_forbidden_ancestor;
            if let Some(rm) = self.match_normalized_path_with_forbidden_hint(
                &norm_buf,
                Some(node.allocated_bytes),
                Some(under_forbidden_ancestor),
            ) {
                if rm.risk_level == RiskLevel::Forbidden {
                    child_under_forbidden = true;
                }
                report.items.push(classification_from_rule(
                    id,
                    path_buf.clone(),
                    node.allocated_bytes,
                    rm,
                ));
                report.yaml_match_count += 1;
                yaml_matched[id.index()] = true;
            } else if under_forbidden_ancestor {
                // Prevent Pass 3 from ever firing structural fingerprints inside a forbidden
                // subtree (including `--walk-dir` rooted below a `RiskLevel::Forbidden` ancestor).
                yaml_matched[id.index()] = true;
            }

            if node.is_dir {
                dir_paths[id.index()] = path_buf.clone();
                if !node.is_name_surrogate_reparse() {
                    children_scratch.clear();
                    children_scratch.extend(tree.children(id));
                    for &cid in children_scratch.iter().rev() {
                        stack.push((
                            cid,
                            cur_len,
                            cur_norm_len,
                            cur_norm_fast_ok,
                            child_under_forbidden,
                        ));
                    }
                }
            }
        }

        // Pass 2: Bottom-up structural rollups preserving true subtree total_bytes while marking
        // YAML-claimed subtrees so ancestors can never be misclassified as 🟢 Safe logs/caches.
        let rollups = compute_tree_rollups(tree, Some(&yaml_matched));

        // Pass 3: Top-down structural fingerprint matching on unclaimed directories and
        // high-signal non-protected leaf files (stale incomplete downloads, oversized .pdb, etc.).
        let mut fp_stack = vec![tree.root_id()];
        while let Some(id) = fp_stack.pop() {
            let Some(node) = tree.get(id) else {
                continue;
            };
            if !node.is_dir || node.is_name_surrogate_reparse() || yaml_matched[id.index()] {
                continue;
            }

            let full_path = &dir_paths[id.index()];
            if full_path.is_empty() || is_diskpulse_quarantine_path(full_path) {
                continue;
            }
            if node.parent.is_some() {
                if self.blacklist.is_fingerprint_excluded(full_path) {
                    // Never descend into protected OS/cloud/WSL subtrees for generic fingerprints,
                    // while still descending through structural container roots (`C:\Users`, `AppData`, etc.).
                    if self.blacklist.is_protected_subtree_pruned(full_path) {
                        continue;
                    }
                } else if let Some(fp) = evaluate_node_with_rollup(
                    tree,
                    id,
                    rollups[id.index()],
                    Some(&rollups),
                    &self.fingerprint_config,
                ) {
                    // Extra defense-in-depth: never let a Safe cleanup fingerprint claim an
                    // ancestor of any YAML-matched node.
                    if !(rollups[id.index()].has_yaml_claimed && fp.risk_level == RiskLevel::Safe) {
                        report.items.push(classification_from_fingerprint(
                            id,
                            full_path.clone(),
                            node.allocated_bytes,
                            fp,
                        ));
                        report.fingerprint_match_count += 1;
                        continue;
                    }
                }
            }

            children_scratch.clear();
            children_scratch.extend(tree.children(id));
            for &cid in children_scratch.iter().rev() {
                let Some(c) = tree.get(cid) else {
                    continue;
                };
                if c.is_dir {
                    fp_stack.push(cid);
                } else if !yaml_matched[cid.index()]
                    && !c.is_meta
                    && is_file_fingerprint_candidate(c)
                {
                    let file_path = if full_path.ends_with('\\') {
                        format!("{full_path}{}", c.name)
                    } else {
                        format!("{full_path}\\{}", c.name)
                    };
                    if !self.blacklist.is_fingerprint_excluded(&file_path) {
                        if let Some(fp) = detect_file_fingerprint(c, &file_path, None) {
                            report.items.push(classification_from_fingerprint(
                                cid,
                                file_path,
                                c.allocated_bytes,
                                fp,
                            ));
                            report.fingerprint_match_count += 1;
                        }
                    }
                }
            }
        }

        report
    }

    /// Runs the full Layer 1 pipeline across `tree`:
    /// 1. Curated YAML rules (`RuleSet`)
    /// 2. Three generic structural fingerprints (on unclaimed, non-protected subtrees)
    /// 3. Uninstall registry & Appx orphan leftover detection (skipping already-classified nodes
    ///    and any directory whose descendants were already claimed by YAML rules)
    pub fn classify_tree_with_inventory(
        &self,
        tree: &DirectoryTree,
        inventory: &InstalledSoftwareInventory,
        orphan_config: &OrphanConfig,
    ) -> TreeClassification {
        let mut report = self.classify_tree(tree);
        if tree.is_empty() || inventory.is_empty() {
            return report;
        }

        // Exclude any node already classified by YAML/fingerprints AND ancestors of YAML-matched
        // or StructuralFingerprint-matched nodes so an app root (e.g. `AppData\Local\uv` or an
        // Electron app whose `Cache_Data` matched a fingerprint) is never misreported as an orphan.
        let mut excluded: HashSet<NodeId> = HashSet::with_capacity(report.items.len() * 2);
        for item in &report.items {
            excluded.insert(item.node_id);
            if matches!(
                item.origin,
                MatchOrigin::YamlRule { .. } | MatchOrigin::StructuralFingerprint { .. }
            ) {
                let mut cur = tree.get(item.node_id).and_then(|n| n.parent);
                while let Some(anc) = cur {
                    excluded.insert(anc);
                    cur = tree.get(anc).and_then(|n| n.parent);
                }
            }
        }

        let orphans = detect_orphan_leftovers(
            tree,
            &self.env,
            &self.blacklist,
            inventory,
            orphan_config,
            Some(&excluded),
        );
        report.orphan_match_count = orphans.len();
        for orphan in orphans {
            report.items.push(classification_from_orphan(orphan));
        }

        report
    }

    /// Computes a Layer 2 local structural profile (Top 3 extensions, latest mtime, depth-2
    /// subdirs, and offline Authenticode signature of associated PE executables) for `node_id`.
    pub fn profile_node(
        &self,
        tree: &DirectoryTree,
        node_id: NodeId,
        config: &ProfileConfig,
    ) -> Option<DirectoryProfile> {
        profile_directory(tree, node_id, Some(&self.blacklist), config)
    }

    /// Computes a Layer 2 local structural profile for `node_id` using an explicit
    /// [`SignatureVerifier`].
    pub fn profile_node_with_verifier(
        &self,
        tree: &DirectoryTree,
        node_id: NodeId,
        config: &ProfileConfig,
        verifier: &dyn SignatureVerifier,
    ) -> Option<DirectoryProfile> {
        profile_directory_with_verifier(tree, node_id, Some(&self.blacklist), config, verifier)
    }
}

fn rule_passes_filters(rule: &CompiledRule, norm_path: &str, size_bytes: Option<u64>) -> bool {
    if let (Some(min_bytes), Some(actual)) =
        (rule.loaded.definition.match_spec.min_size_bytes, size_bytes)
    {
        if actual < min_bytes {
            return false;
        }
    }
    for ex in &rule.exclude_patterns {
        if path_pattern_matches(ex, norm_path) {
            return false;
        }
    }
    true
}

fn classification_from_rule(
    node_id: NodeId,
    path: String,
    allocated_bytes: u64,
    rm: RuleMatch,
) -> NodeClassification {
    NodeClassification {
        node_id,
        path,
        allocated_bytes,
        name: rm.name,
        category: rm.category,
        risk_level: rm.risk_level,
        explain: rm.explain,
        actions: rm.actions,
        origin: MatchOrigin::YamlRule {
            rule_id: rm.rule_id,
            source: rm.source,
            matched_pattern: rm.matched_pattern,
        },
        fingerprint_evidence: None,
        orphan_evidence: None,
    }
}

fn classification_from_fingerprint(
    node_id: NodeId,
    path: String,
    allocated_bytes: u64,
    fp: FingerprintMatch,
) -> NodeClassification {
    NodeClassification {
        node_id,
        path,
        allocated_bytes,
        name: fp.name,
        category: fp.category,
        risk_level: fp.risk_level,
        explain: fp.explain,
        actions: fp.actions,
        origin: MatchOrigin::StructuralFingerprint {
            fingerprint: fp.kind,
        },
        fingerprint_evidence: Some(fp.evidence),
        orphan_evidence: None,
    }
}

fn classification_from_orphan(orphan: OrphanMatch) -> NodeClassification {
    let allocated_bytes = orphan.evidence.allocated_bytes;
    let container = orphan.evidence.container;
    let confidence = orphan.evidence.confidence;
    NodeClassification {
        node_id: orphan.node_id,
        path: orphan.path,
        allocated_bytes,
        name: orphan.name,
        category: orphan.category,
        risk_level: orphan.risk_level,
        explain: orphan.explain,
        actions: orphan.actions,
        origin: MatchOrigin::OrphanLeftover {
            container,
            confidence,
        },
        fingerprint_evidence: None,
        orphan_evidence: Some(orphan.evidence),
    }
}

#[derive(Debug, Clone, Copy)]
struct MatchRank<'a> {
    forbidden_priority: bool,
    is_exact: bool,
    specificity: usize,
    is_user_rule: bool,
    risk_level: RiskLevel,
    rule_id: &'a str,
}

impl<'a> MatchRank<'a> {
    fn new(
        risk_level: RiskLevel,
        is_exact: bool,
        specificity: usize,
        source: RuleSource,
        rule_id: &'a str,
    ) -> Self {
        Self {
            forbidden_priority: risk_level == RiskLevel::Forbidden,
            is_exact,
            specificity,
            is_user_rule: source == RuleSource::User,
            risk_level,
            rule_id,
        }
    }

    /// Deterministic precedence (R2-002):
    /// 1. `Forbidden` always beats non-forbidden (safety first)
    /// 2. Exact path match beats wildcard glob
    /// 3. Higher path specificity wins
    /// 4. Strict total order protection tier at equal exactness & specificity:
    ///    `User non-Safe (3) > Builtin non-Safe (2) > User Safe (1) > Builtin Safe (0)`
    ///    (prevents a user `Safe` rule from downgrading a built-in `Migrate`/`Command` rule
    ///    without introducing non-transitive cycles, REV-R3-008)
    /// 5. Lexicographically smaller `rule_id` wins deterministically
    fn is_better_than(&self, other: &Self) -> bool {
        let tier = |r: &Self| -> u8 {
            match (r.is_user_rule, r.risk_level == RiskLevel::Safe) {
                (true, false) => 3,
                (false, false) => 2,
                (true, true) => 1,
                (false, true) => 0,
            }
        };
        let key = (
            self.forbidden_priority,
            self.is_exact,
            self.specificity,
            tier(self),
        );
        let other_key = (
            other.forbidden_priority,
            other.is_exact,
            other.specificity,
            tier(other),
        );
        match key.cmp(&other_key) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Less => false,
            std::cmp::Ordering::Equal => other.rule_id.cmp(self.rule_id).is_gt(),
        }
    }
}

/// Returns `true` if `template` references at least one optional non-standard custom `%VAR%`
/// (such as `%PLAYWRIGHT_BROWSERS_PATH%`, `%PIP_CACHE_DIR%`, `%HF_HOME%`, `%ANDROID_HOME%`),
/// rather than only core Windows system/profile variables or static literal paths.
fn template_uses_optional_custom_env_var(template: &str) -> bool {
    const STANDARD_BASE_VARS: &[&str] = &[
        "SYSTEMDRIVE",
        "WINDIR",
        "SYSTEMROOT",
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "TEMP",
        "TMP",
        "PROGRAMDATA",
        "ALLUSERSPROFILE",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PUBLIC",
        "HOMEDRIVE",
        "HOMEPATH",
        "ONEDRIVE",
        "ONEDRIVECONSUMER",
        "ONEDRIVECOMMERCIAL",
    ];

    let chars: Vec<char> = template.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%' {
            if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == '%') {
                let end = i + 1 + rel_end;
                let var: String = chars[i + 1..end].iter().collect();
                if !var.is_empty()
                    && var
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '(' | ')' | '-'))
                {
                    let upper = var.to_ascii_uppercase();
                    if !STANDARD_BASE_VARS.contains(&upper.as_str()) {
                        return true;
                    }
                    i = end + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
    false
}

/// Returns `true` when `norm` starts with an absolute Windows drive prefix (`x:\...` or `x:`).
fn is_valid_absolute_drive_path(norm: &str) -> bool {
    let bytes = norm.as_bytes();
    bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || bytes[2] == b'\\')
}

/// Returns `true` if a non-root tree segment can be incrementally normalized in-place via
/// ASCII lowercase without changing `normalize_path_for_hash` semantics.
#[inline]
fn is_fast_normalizable_segment(seg: &str) -> bool {
    if seg.is_empty() || !seg.is_ascii() {
        return false;
    }
    let bytes = seg.as_bytes();
    if bytes[0].is_ascii_whitespace() || bytes[bytes.len() - 1].is_ascii_whitespace() {
        return false;
    }
    !bytes.iter().any(|&b| b == b'/' || b == b'\\')
}

/// Zero-allocation slice covering the first `n` backslash-delimited segments of a normalized
/// non-UNC path (`n >= 1`). Returns `None` if `norm` has fewer than `n` segments.
#[inline]
fn path_prefix_n_segments(norm: &str, n: usize) -> Option<&str> {
    let bytes = norm.as_bytes();
    if bytes.is_empty() || n == 0 {
        return None;
    }
    let mut seps_seen = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\\' {
            seps_seen += 1;
            if seps_seen == n {
                return Some(&norm[..idx]);
            }
        }
    }
    // If `norm` has exactly `n` segments (i.e. `n - 1` separators) and ends with a non-empty segment:
    if seps_seen + 1 == n && !bytes.ends_with(b"\\") {
        Some(norm)
    } else {
        None
    }
}

/// Returns `true` only for built-in non-destructive `Forbidden` or `Command` rules (such as
/// `win-driverstore` under `win-system32`, using official `pnputil` only) that may remain visible
/// inside a `RiskLevel::Forbidden` YAML ancestor. All `Safe`, `Migrate`, user-defined, or
/// `Quarantine`/`Migrate`-actionable rules are strictly suppressed under a forbidden ancestor.
fn is_allowed_under_forbidden_ancestor(rm: &RuleMatch) -> bool {
    rm.source == RuleSource::Builtin
        && matches!(rm.risk_level, RiskLevel::Forbidden | RiskLevel::Command)
        && !rm.actions.iter().any(|a| {
            matches!(
                a,
                RuleAction::Quarantine { .. } | RuleAction::Migrate { .. }
            )
        })
}

/// Computes the exact lowercase literal prefix before the first wildcard segment (`*`, `?`, `**`).
///
/// Appends a trailing `\` only when the first wildcard segment is NOT `**`: because `**` matches
/// zero or more segments (so `c:\users\alice\**` must also match `c:\users\alice`), omitting the
/// trailing `\` for `**` keeps `target.starts_with(&prefix)` 100% sound.
fn compute_wildcard_literal_prefix(segments: &[String]) -> String {
    let mut prefix_segs: Vec<&str> = Vec::new();
    let mut first_wildcard_is_double_star = false;
    for seg in segments {
        if seg.contains('*') || seg.contains('?') {
            first_wildcard_is_double_star = seg == "**";
            break;
        }
        prefix_segs.push(seg.as_str());
    }
    if prefix_segs.is_empty() {
        return String::new();
    }
    let mut out = prefix_segs.join("\\");
    if !first_wildcard_is_double_star {
        out.push('\\');
    }
    out
}

#[cfg(test)]
mod match_rank_tests {
    use super::*;

    #[test]
    fn rev_r3_008_match_rank_is_strict_total_order_without_cycles() {
        let mk = |rule_id: &'static str, is_user_rule: bool, risk_level: RiskLevel| MatchRank {
            forbidden_priority: risk_level == RiskLevel::Forbidden,
            is_exact: true,
            specificity: 20,
            is_user_rule,
            risk_level,
            rule_id,
        };
        let builtin_safe = mk("a-builtin-safe", false, RiskLevel::Safe);
        let user_safe = mk("b-user-safe", true, RiskLevel::Safe);
        let builtin_migrate = mk("z-builtin-migrate", false, RiskLevel::Migrate);
        let user_migrate = mk("m-user-migrate", true, RiskLevel::Migrate);

        // Strict total order: user_migrate > builtin_migrate > user_safe > builtin_safe
        let ordered = [user_migrate, builtin_migrate, user_safe, builtin_safe];
        for i in 0..ordered.len() {
            for j in 0..ordered.len() {
                if i < j {
                    assert!(
                        ordered[i].is_better_than(&ordered[j]),
                        "{} should beat {}",
                        ordered[i].rule_id,
                        ordered[j].rule_id
                    );
                    assert!(
                        !ordered[j].is_better_than(&ordered[i]),
                        "{} must not beat {}",
                        ordered[j].rule_id,
                        ordered[i].rule_id
                    );
                } else if i == j {
                    assert!(!ordered[i].is_better_than(&ordered[j]));
                }
            }
        }
    }
}
