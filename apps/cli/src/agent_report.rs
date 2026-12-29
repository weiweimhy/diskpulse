//! Shareable redacted health card (Markdown), structured JSON, and SARIF 2.1.0 report export
//! for `diskpulse-cli report`.
//!
//! Strictly 100% read-only (`file_contents_read: false`) and privacy-redacted by default
//! (`paths_redacted: true`) so exported reports can be shared in GitHub issues, team chats,
//! CI code-scanning pipelines, or external AI Agents without leaking personal Windows usernames.

use std::collections::{BTreeMap, HashMap, HashSet};

use core_actions::{
    autopilot_exit_codes, discover_onedrive_sync_roots, PathGuard, QuarantineStore,
    QuarantineSummary,
};
use core_mft::{query_volume_space, NodeId};
use core_protocol::{
    compute_path_hash, normalize_path_for_hash, normalize_volume, GhostBreakdown, SnapshotMeta,
    VolumeSummary,
};
use core_rules::{
    discover_dormant_artifacts, redact_embedded_paths_in_text, DormantDiscoveryConfig, EnvContext,
    NodeClassification, ProtectedBlacklist, RiskLevel, RuleAction, SoftwareAttributionIndex,
};
use core_snapshot::SnapshotStore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::agent_inspect::{
    build_rule_engine_status, build_scan_quality, build_source_info, build_tree_entry_dto,
    category_label, classify_tree_full, is_hotspot_penetrable_shell, load_software_inventory,
    risk_label, CategoryBucketDto, PrivacyInfoDto, RiskBucketDto, RuleEngineStatusDto,
    ScanQualityDto, SourceInfoDto, TreeEntryDto, CLI_READONLY_SCHEMA_VERSION,
};
use crate::args::{ReportArgs, ReportFormat, TreeSourceArgs};
use crate::engine::{
    acquire_volume_tree_with_meta, build_path_guard_with_sync_roots, confidence_to_str,
    current_epoch_ms, discover_duplicate_ai_venvs, discover_metadata_duplicate_candidates,
    discover_safe_cache_items_from_classification, ecosystem_to_str, enum_snake, is_path_ignored,
    load_compiled_rule_engine_with_status, load_ignored_paths, resolve_cli_data_dir_read_only,
    resolve_env_context, resolve_user_context, CliExecutionResult, CliRuntimeOverrides,
};
use crate::output::{
    format_bytes_human, redact_path, write_output_file_safely, PreflightAiVenvDuplicationDto,
    PreflightDormantItem, PreflightSafeCacheItem,
};

const MIB: u64 = 1024 * 1024;
const SARIF_SCHEMA_URI: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const REPOSITORY_URI: &str = env!("CARGO_PKG_REPOSITORY");

/// Summary of pure-metadata reclaimable space opportunities included in [`HealthReportDto`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReportReclaimSummaryDto {
    pub safe_cache_count: usize,
    pub safe_cache_bytes: u64,
    pub safe_cache_items: Vec<PreflightSafeCacheItem>,
    pub dormant_count: usize,
    pub dormant_high_conf_count: usize,
    pub dormant_bytes: u64,
    pub dormant_items: Vec<PreflightDormantItem>,
    pub duplicate_group_count: usize,
    pub duplicate_wasted_bytes: u64,
    pub duplicate_already_hardlinked_skipped: u64,
    pub duplicate_hashes_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_venv_duplication: Option<PreflightAiVenvDuplicationDto>,
}

/// Unified Schema v2 read-only disk health report exported by `diskpulse-cli report`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthReportDto {
    pub schema_version: u32,
    pub volume: String,
    pub generated_at_ms: i64,
    pub tree_source: String,
    pub source: SourceInfoDto,
    pub privacy: PrivacyInfoDto,
    pub rule_engine: RuleEngineStatusDto,
    pub read_only: bool,
    pub paths_redacted: bool,
    pub file_contents_read: bool,
    pub health_grade: String,
    pub health_summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_capacity: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_used: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub free_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_usage_pct: Option<f64>,
    pub file_allocated_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ghost_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ghost_breakdown: Option<GhostBreakdown>,
    pub total_files: u64,
    pub total_dirs: u64,
    pub scan_quality: ScanQualityDto,
    pub risk_breakdown: Vec<RiskBucketDto>,
    pub unclassified_allocated_bytes: u64,
    pub category_breakdown: Vec<CategoryBucketDto>,
    pub top_hotspots: Vec<TreeEntryDto>,
    pub reclaim_opportunities: ReportReclaimSummaryDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_snapshot: Option<SnapshotMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_summary: Option<QuarantineSummary>,
    pub warnings: Vec<String>,
}

/// Executes `diskpulse-cli report`, producing a read-only, privacy-redacted-by-default health
/// report in Markdown (shareable card), structured JSON, SARIF 2.1.0, or compact table format.
pub fn execute_report(args: &ReportArgs, overrides: &CliRuntimeOverrides) -> CliExecutionResult {
    let data_dir = match resolve_cli_data_dir_read_only(args.data_dir.as_deref()) {
        Ok(d) => d,
        Err(res) => return res,
    };
    let user_context = match resolve_user_context(overrides) {
        Ok(u) => u,
        Err(res) => return res,
    };
    let canonical_vol = match normalize_volume(&args.volume) {
        Ok(v) => v,
        Err(err) => {
            return CliExecutionResult::err(
                autopilot_exit_codes::INVALID_ARGS,
                format!("无效卷参数 '{}': {err}", args.volume),
            );
        }
    };

    let acquired = match acquire_volume_tree_with_meta(
        &canonical_vol,
        &args.tree_source,
        &data_dir,
        &user_context,
        overrides,
    ) {
        Ok(a) => a,
        Err(res) => return res,
    };
    let tree = &acquired.tree;
    let now_ms = current_epoch_ms(overrides);

    let env = resolve_env_context(overrides);
    let mut text_env = env.clone();
    if !user_context.user_profile.trim().is_empty() {
        text_env.set("USERPROFILE", &user_context.user_profile);
    }
    let user_profile_opt = Some(user_context.user_profile.as_str());

    let blacklist = ProtectedBlacklist::from_env(&env);
    let sync_roots = overrides
        .onedrive_sync_roots
        .clone()
        .unwrap_or_else(discover_onedrive_sync_roots);
    let guard = build_path_guard_with_sync_roots(&user_context, &sync_roots);
    let ignored_paths = load_ignored_paths(&data_dir);
    let (rule_engine, rule_err) =
        load_compiled_rule_engine_with_status(&data_dir, args.rules_dir.as_deref(), &env);
    let inv = load_software_inventory(overrides, Some(&user_context.user_sid), &env);
    let sw_index = SoftwareAttributionIndex::build(&inv);
    let (cls_report, cls_map) = classify_tree_full(tree, rule_engine.as_ref(), &inv);
    let rule_status = build_rule_engine_status(
        rule_engine.as_ref(),
        cls_report.as_ref(),
        rule_err,
        args.redact_paths,
        &text_env,
    );

    let mut warnings = Vec::new();
    if !rule_status.loaded {
        warnings.push(rule_status.error.clone().unwrap_or_else(|| {
            "未加载 YAML 规则引擎，本次体检仅包含客观文件系统与通用结构统计。".to_string()
        }));
    }
    if tree.stats().walk_errors > 0 {
        warnings.push(format!(
            "底层扫描存在 {} 处权限拒绝或 I/O 跳过（scan_quality.walk_errors），部分受限目录可能未计入。",
            tree.stats().walk_errors
        ));
    }
    if acquired.is_pruned_snapshot {
        warnings.push(
            "当前数据源为剪枝历史快照：缺少部分实时文件系统属性（详见 source.unavailable_fields）。"
                .to_string(),
        );
    }

    let mut latest_snapshot = SnapshotStore::open_read_only_in_data_dir(&data_dir)
        .ok()
        .flatten()
        .and_then(|store| store.latest_snapshot(&canonical_vol).ok().flatten());
    let quarantine_summary = QuarantineStore::open_read_only_in_data_dir(&data_dir)
        .ok()
        .flatten()
        .and_then(|store| store.summary(Some(now_ms)).ok());

    // 1. Volume capacity & ghost space reconciliation:
    //    - Sentinel service live scan: reuse atomic reconciled `acquired.volume_summary`.
    //    - Pruned snapshot (`--from-snapshot`): never mix live host `query_volume_space` with a
    //      historical snapshot's tree; carry the snapshot's own recorded `total_used`/`ghost_bytes`.
    //    - `--walk-dir`: directory-scoped fixture, leave volume-level capacity fields `None`.
    //    - `--fallback`: live local volume walk, query volume space directly.
    let (total_capacity, total_used, free_bytes, disk_usage_pct, ghost_bytes, ghost_breakdown) =
        if let Some(ref summary) = acquired.volume_summary {
            let usage_pct = if summary.total_capacity > 0 {
                Some(
                    ((summary.total_used as f64 / summary.total_capacity as f64) * 1000.0).round()
                        / 10.0,
                )
            } else {
                None
            };
            (
                Some(summary.total_capacity),
                Some(summary.total_used),
                Some(summary.free_bytes),
                usage_pct,
                Some(summary.ghost_bytes),
                Some(summary.ghost_breakdown.clone()),
            )
        } else if acquired.is_pruned_snapshot {
            if let Some(ref snap) = latest_snapshot {
                if acquired.tree_source == format!("snapshot:{}", snap.id) {
                    (
                        None,
                        Some(snap.total_used),
                        None,
                        None,
                        Some(snap.ghost_bytes),
                        Some(GhostBreakdown::from_ghost_and_vss(snap.ghost_bytes, None)),
                    )
                } else {
                    (None, None, None, None, None, None)
                }
            } else {
                (None, None, None, None, None, None)
            }
        } else if matches!(args.tree_source, TreeSourceArgs::WalkDir(_)) {
            (None, None, None, None, None, None)
        } else if let Ok(space) = query_volume_space(&canonical_vol) {
            let used = space.total_capacity.saturating_sub(space.free_bytes);
            let usage_pct = if space.total_capacity > 0 {
                Some(((used as f64 / space.total_capacity as f64) * 1000.0).round() / 10.0)
            } else {
                None
            };
            let ghost = VolumeSummary::compute_ghost_bytes(used, tree.root().allocated_bytes);
            let breakdown = GhostBreakdown::from_ghost_and_vss(ghost, None);
            (
                Some(space.total_capacity),
                Some(used),
                Some(space.free_bytes),
                usage_pct,
                Some(ghost),
                Some(breakdown),
            )
        } else {
            (None, None, None, None, None, None)
        };

    // 2. Deduplicated Risk & 8-Domain Breakdown
    let (risk_breakdown, category_breakdown, unclassified_allocated_bytes) =
        compute_risk_and_category_breakdowns(
            tree,
            tree.root().allocated_bytes,
            &cls_map,
            &blacklist,
            &guard,
        );

    // 3. Penetrate structural shells for Top N actionable hotspots
    let min_bytes = args.min_size_mb.saturating_mul(MIB);
    let raw_hotspots = collect_hotspots_from_root(
        tree,
        min_bytes,
        acquired.is_pruned_snapshot,
        &cls_map,
        &blacklist,
    );
    let mut hotspot_pairs: Vec<(String, TreeEntryDto)> = raw_hotspots
        .into_iter()
        .map(|(nid, depth)| {
            let raw_path = tree.full_path(nid);
            let dto = build_tree_entry_dto(
                tree,
                nid,
                depth,
                acquired.is_pruned_snapshot,
                false,
                true,
                false,
                true,
                &cls_map,
                Some(&sw_index),
                &blacklist,
                &guard,
                &sync_roots,
                &ignored_paths,
                &user_context,
                args.redact_paths,
                &text_env,
                user_profile_opt,
            );
            (raw_path, dto)
        })
        .collect();
    hotspot_pairs.sort_by(|a, b| {
        b.1.facts
            .allocated_bytes
            .cmp(&a.1.facts.allocated_bytes)
            .then_with(|| a.1.path.cmp(&b.1.path))
            .then_with(|| a.0.cmp(&b.0))
    });
    hotspot_pairs.truncate(args.top);
    let (hotspot_raw_paths, mut top_hotspots): (Vec<String>, Vec<TreeEntryDto>) =
        hotspot_pairs.into_iter().unzip();

    // 4. Reclaim Opportunities (100% pure metadata, file_contents_read = false; reuses `cls_report`)
    let mut safe_cache_items = match cls_report.as_ref() {
        Some(cls) => discover_safe_cache_items_from_classification(
            tree,
            cls,
            &blacklist,
            &guard,
            &ignored_paths,
            &user_context,
            &[],
        ),
        None => Vec::new(),
    };
    let safe_cache_count = safe_cache_items.len();
    let safe_cache_bytes: u64 = safe_cache_items.iter().map(|i| i.allocated_bytes).sum();
    safe_cache_items.truncate(args.top);

    let dormant_cfg = DormantDiscoveryConfig {
        min_dormant_days: args.min_dormant_days,
        now_unix_ms: Some(now_ms),
        ..DormantDiscoveryConfig::default()
    };
    let dormant_disc = discover_dormant_artifacts(tree, &blacklist, &dormant_cfg);
    let mut dormant_items: Vec<PreflightDormantItem> = dormant_disc
        .artifacts
        .into_iter()
        .filter(|a| {
            !is_path_ignored(&a.artifact_path, &ignored_paths)
                && guard
                    .ensure_delete_scope_allowed(&a.artifact_path, false)
                    .is_ok()
        })
        .map(|a| PreflightDormantItem {
            artifact_path: a.artifact_path,
            project_root_path: a.project_root_path,
            ecosystem: ecosystem_to_str(a.ecosystem).to_string(),
            detection_confidence: confidence_to_str(a.detection_confidence).to_string(),
            activity_confidence: confidence_to_str(a.activity.confidence).to_string(),
            activity_time_source: enum_snake(&a.activity.time_source, "unavailable"),
            last_activity_ms: a.activity.last_activity_ms,
            latest_file_mtime_ms: None,
            latest_dir_mtime_ms: None,
            days_since_activity: a.activity.days_since_activity,
            degrade_reasons: Vec::new(),
            allocated_bytes: a.allocated_bytes,
            logical_bytes: a.logical_bytes,
            file_count: a.file_count,
            has_shared_hardlinks: a.hardlinks.has_shared_hardlinks,
            shared_hardlink_file_count: a.hardlinks.shared_hardlink_file_count,
            primary_shared_allocated_bytes: a.hardlinks.primary_shared_allocated_bytes,
            matched_markers: Vec::new(),
            has_lockfile: a.evidence.has_lockfile,
            folded_nested_count: a.evidence.folded_nested_count,
            warnings: a.warnings,
        })
        .collect();
    let dormant_count = dormant_items.len();
    let dormant_high_conf_count = dormant_items
        .iter()
        .filter(|i| i.detection_confidence == "high" && i.activity_confidence == "high")
        .count();
    let dormant_bytes: u64 = dormant_items.iter().map(|i| i.allocated_bytes).sum();
    dormant_items.truncate(args.top);

    let min_dup_bytes = args.min_dup_mb.saturating_mul(MIB);
    let (dup_groups, duplicate_wasted_bytes, duplicate_already_hardlinked_skipped) =
        discover_metadata_duplicate_candidates(
            tree,
            &env,
            &blacklist,
            &ignored_paths,
            min_dup_bytes,
            acquired.is_pruned_snapshot,
            args.include_system,
        );
    let duplicate_group_count = dup_groups.len();
    let mut ai_venv_duplication =
        discover_duplicate_ai_venvs(tree, &blacklist, &guard, &ignored_paths);

    // Capture unredacted path identities BEFORE redaction so SARIF deduplication and
    // fingerprints never silently merge findings belonging to different Windows user profiles.
    let sarif_raw_keys = SarifRawPathKeys {
        primary_user_profile_norm: user_profile_opt
            .filter(|p| !p.trim().is_empty())
            .map(normalize_path_for_hash),
        hotspot_raw_paths,
        safe_cache_raw_paths: safe_cache_items.iter().map(|i| i.path.clone()).collect(),
        dormant_raw_paths: dormant_items
            .iter()
            .map(|i| i.artifact_path.clone())
            .collect(),
    };

    // Redact hotspot free-text (dual env/text_env), reclaim items, snapshot labels & warnings
    // when redact_paths is active (default true).
    if args.redact_paths {
        let redact_text = |s: &str| redact_text_all(s, &env, &text_env);
        for h in &mut top_hotspots {
            if let Some(ref mut rm) = h.evidence.rule_match {
                rm.name = redact_text(&rm.name);
                if let Some(ref mut s) = rm.explain_summary {
                    *s = redact_text(s);
                }
                if let Some(ref mut s) = rm.explain_impact {
                    *s = redact_text(s);
                }
            }
            if let Some(ref mut sw) = h.evidence.software_attribution {
                sw.display_name = redact_text(&sw.display_name);
                if let Some(ref mut p) = sw.publisher {
                    *p = redact_text(p);
                }
                sw.reason = redact_text(&sw.reason);
            }
        }
        for item in &mut safe_cache_items {
            item.path = redact_path(&item.path, &text_env, user_profile_opt);
            item.rule_name = redact_text(&item.rule_name);
            item.origin = redact_json_value(item.origin.clone(), &env, &text_env, user_profile_opt);
            if let Some(ref mut s) = item.explain_summary {
                *s = redact_text(s);
            }
            if let Some(ref mut s) = item.explain_impact {
                *s = redact_text(s);
            }
            item.recommended_actions = item
                .recommended_actions
                .drain(..)
                .map(|v| redact_json_value(v, &env, &text_env, user_profile_opt))
                .collect();
        }
        for item in &mut dormant_items {
            item.artifact_path = redact_path(&item.artifact_path, &text_env, user_profile_opt);
            item.project_root_path =
                redact_path(&item.project_root_path, &text_env, user_profile_opt);
            for w in &mut item.warnings {
                *w = redact_text(w);
            }
        }
        if let Some(ref mut venv_dup) = ai_venv_duplication {
            for env_item in &mut venv_dup.environments {
                env_item.venv_path = redact_path(&env_item.venv_path, &text_env, user_profile_opt);
                env_item.project_root_path =
                    redact_path(&env_item.project_root_path, &text_env, user_profile_opt);
            }
            venv_dup.recommendation = redact_text(&venv_dup.recommendation);
        }
        if let Some(ref mut snap) = latest_snapshot {
            snap.label = redact_text(&snap.label);
        }
        for w in &mut warnings {
            *w = redact_text(w);
        }
    }

    let (health_grade, health_summary) = compute_health_grade(
        total_capacity,
        free_bytes,
        tree.root().allocated_bytes,
        safe_cache_bytes.saturating_add(dormant_bytes),
    );

    let source = build_source_info(&acquired, args.redact_paths, &text_env, user_profile_opt);

    let report = HealthReportDto {
        schema_version: CLI_READONLY_SCHEMA_VERSION,
        volume: canonical_vol,
        generated_at_ms: now_ms,
        tree_source: source.detail.clone(),
        source,
        privacy: PrivacyInfoDto {
            read_only: true,
            paths_redacted: args.redact_paths,
            file_contents_read: false,
        },
        rule_engine: rule_status,
        read_only: true,
        paths_redacted: args.redact_paths,
        file_contents_read: false,
        health_grade: health_grade.to_string(),
        health_summary,
        total_capacity,
        total_used,
        free_bytes,
        disk_usage_pct,
        file_allocated_bytes: tree.root().allocated_bytes,
        ghost_bytes,
        ghost_breakdown,
        total_files: tree.stats().total_files,
        total_dirs: tree.stats().total_dirs,
        scan_quality: build_scan_quality(tree),
        risk_breakdown,
        unclassified_allocated_bytes,
        category_breakdown,
        top_hotspots,
        reclaim_opportunities: ReportReclaimSummaryDto {
            safe_cache_count,
            safe_cache_bytes,
            safe_cache_items,
            dormant_count,
            dormant_high_conf_count,
            dormant_bytes,
            dormant_items,
            duplicate_group_count,
            duplicate_wasted_bytes,
            duplicate_already_hardlinked_skipped,
            duplicate_hashes_verified: false,
            ai_venv_duplication,
        },
        latest_snapshot,
        quarantine_summary,
        warnings,
    };

    let formatted = match render_report_with_keys(
        &report,
        args.format,
        args.compact_json,
        Some(&sarif_raw_keys),
    ) {
        Ok(text) => text,
        Err(err) => {
            return CliExecutionResult::err(autopilot_exit_codes::INTERNAL_ERROR, err);
        }
    };

    if let Some(ref out_path) = args.output {
        if let Err(err) = write_output_file_safely(out_path, &formatted) {
            return CliExecutionResult::err(err.exit_code(), err.to_string());
        }
    }

    CliExecutionResult::ok(formatted)
}

fn has_ancestor_in_set(norm: &str, set: &HashSet<String>) -> bool {
    if set.contains(norm) {
        return true;
    }
    for (idx, &b) in norm.as_bytes().iter().enumerate() {
        if b == b'\\' && idx > 0 && set.contains(&norm[..idx]) {
            return true;
        }
    }
    false
}

fn compute_risk_and_category_breakdowns(
    tree: &core_mft::DirectoryTree,
    root_allocated_bytes: u64,
    cls_map: &HashMap<NodeId, NodeClassification>,
    blacklist: &ProtectedBlacklist,
    guard: &PathGuard,
) -> (Vec<RiskBucketDto>, Vec<CategoryBucketDto>, u64) {
    let mut risk_counts: BTreeMap<&'static str, (usize, u64)> = BTreeMap::new();
    let mut cat_counts: BTreeMap<String, (usize, u64)> = BTreeMap::new();
    let mut classified_nodes: Vec<(String, &NodeClassification)> = cls_map
        .values()
        .map(|c| (normalize_path_for_hash(&c.path), c))
        .collect();
    classified_nodes.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));

    let mut seen_prefixes_by_risk: HashMap<&'static str, HashSet<String>> = HashMap::new();
    let mut seen_prefixes_by_cat: HashMap<String, HashSet<String>> = HashMap::new();
    let mut seen_prefixes_union: HashSet<String> = HashSet::with_capacity(classified_nodes.len());
    let mut union_classified_bytes = 0u64;

    for (norm, cls) in classified_nodes {
        if !has_ancestor_in_set(&norm, &seen_prefixes_union) {
            seen_prefixes_union.insert(norm.clone());
            union_classified_bytes = union_classified_bytes.saturating_add(cls.allocated_bytes);
        }

        let r = if cls.risk_level == RiskLevel::Safe {
            let is_dir = tree.get(cls.node_id).is_none_or(|n| n.is_dir);
            let rule_children_only = is_dir
                && cls.actions.iter().any(|a| {
                    matches!(
                        a,
                        RuleAction::Quarantine {
                            children_only: true,
                            ..
                        }
                    )
                });
            let guard_children_only = is_dir && guard.requires_children_only_for_delete(&norm);
            let children_only = rule_children_only || guard_children_only;
            if blacklist.check_delete_forbidden(&cls.path).is_some()
                || guard
                    .ensure_delete_scope_allowed(&cls.path, children_only)
                    .is_err()
            {
                "forbidden"
            } else {
                "safe"
            }
        } else {
            risk_label(cls.risk_level)
        };
        let risk_prefixes = seen_prefixes_by_risk.entry(r).or_default();
        if !has_ancestor_in_set(&norm, risk_prefixes) {
            risk_prefixes.insert(norm.clone());
            let entry = risk_counts.entry(r).or_insert((0, 0));
            entry.0 += 1;
            entry.1 = entry.1.saturating_add(cls.allocated_bytes);
        }

        let cat = category_label(cls.category);
        let cat_prefixes = seen_prefixes_by_cat.entry(cat.clone()).or_default();
        if !has_ancestor_in_set(&norm, cat_prefixes) {
            cat_prefixes.insert(norm);
            let c_entry = cat_counts.entry(cat).or_insert((0, 0));
            c_entry.0 += 1;
            c_entry.1 = c_entry.1.saturating_add(cls.allocated_bytes);
        }
    }

    let unclassified_allocated_bytes = root_allocated_bytes.saturating_sub(union_classified_bytes);

    let mut risk_breakdown: Vec<RiskBucketDto> = risk_counts
        .into_iter()
        .map(|(risk_hint, (count, allocated_bytes))| RiskBucketDto {
            risk_hint: risk_hint.to_string(),
            count,
            allocated_bytes,
        })
        .collect();
    if unclassified_allocated_bytes > 0 {
        risk_breakdown.push(RiskBucketDto {
            risk_hint: "unknown".to_string(),
            count: 0,
            allocated_bytes: unclassified_allocated_bytes,
        });
    }

    let mut category_breakdown: Vec<CategoryBucketDto> = cat_counts
        .into_iter()
        .map(|(category, (count, allocated_bytes))| CategoryBucketDto {
            category,
            count,
            allocated_bytes,
        })
        .collect();
    category_breakdown.sort_by_key(|a| std::cmp::Reverse(a.allocated_bytes));

    (
        risk_breakdown,
        category_breakdown,
        unclassified_allocated_bytes,
    )
}

fn collect_hotspots_from_root(
    tree: &core_mft::DirectoryTree,
    min_bytes: u64,
    is_pruned_snapshot: bool,
    cls_map: &HashMap<NodeId, NodeClassification>,
    blacklist: &ProtectedBlacklist,
) -> Vec<(NodeId, usize)> {
    let mut raw_hotspots: Vec<(NodeId, usize)> = Vec::new();
    let mut stack: Vec<(NodeId, usize)> = vec![(NodeId::ROOT, 0)];
    let mut visited: HashSet<NodeId> = HashSet::new();

    while let Some((dir_id, depth)) = stack.pop() {
        for cid in tree.children(dir_id) {
            let Some(child) = tree.get(cid) else {
                continue;
            };
            if child.is_meta || child.is_hardlink_duplicate || child.allocated_bytes < min_bytes {
                continue;
            }
            let child_depth = depth + 1;
            if !child.is_dir {
                if visited.insert(cid) {
                    raw_hotspots.push((cid, child_depth));
                }
                continue;
            }
            if !is_pruned_snapshot && child.is_name_surrogate_reparse() {
                continue;
            }

            let child_path = tree.full_path(cid);
            let is_classified = cls_map.contains_key(&cid);
            let is_pruned_protected = blacklist.is_protected_subtree_pruned(&child_path);
            let is_shell = is_hotspot_penetrable_shell(&child_path, &child.name, blacklist);

            if is_pruned_protected || (is_classified && !is_shell) {
                if visited.insert(cid) {
                    raw_hotspots.push((cid, child_depth));
                }
                continue;
            }

            let mut large_child_dirs: Vec<(NodeId, u64)> = Vec::new();
            let mut large_child_files: usize = 0;
            for gcid in tree.children(cid) {
                let Some(gc) = tree.get(gcid) else {
                    continue;
                };
                if gc.is_meta || gc.is_hardlink_duplicate || gc.allocated_bytes < min_bytes {
                    continue;
                }
                if gc.is_dir {
                    large_child_dirs.push((gcid, gc.allocated_bytes));
                } else {
                    large_child_files += 1;
                }
            }

            let has_dominant_child_dir = large_child_dirs.iter().any(|&(_, bytes)| {
                child.allocated_bytes > 0
                    && bytes.saturating_mul(100) >= child.allocated_bytes.saturating_mul(85)
            });

            let should_penetrate = child_depth < 12
                && ((is_shell && (!large_child_dirs.is_empty() || large_child_files > 0))
                    || has_dominant_child_dir);

            if should_penetrate {
                stack.push((cid, child_depth));
            } else if visited.insert(cid) {
                raw_hotspots.push((cid, child_depth));
            }
        }
    }

    raw_hotspots
}

fn compute_health_grade(
    total_capacity: Option<u64>,
    free_bytes: Option<u64>,
    file_allocated_bytes: u64,
    reclaimable_bytes: u64,
) -> (&'static str, String) {
    if let (Some(cap), Some(free)) = (total_capacity, free_bytes) {
        if cap > 0 {
            let free_pct = (free as f64 / cap as f64) * 100.0;
            let reclaim_pct = (reclaimable_bytes as f64 / cap as f64) * 100.0;
            if free_pct < 8.0 {
                return (
                    "D",
                    format!(
                        "空间告急：可用空间仅余 {:.1}%，建议立即治理安全缓存或将大模型/软件迁出系统盘。",
                        free_pct
                    ),
                );
            }
            if free_pct < 15.0 {
                return (
                    "C",
                    format!(
                        "空间偏紧：可用空间 {:.1}%，建议清理安全缓存并梳理休眠项目产物。",
                        free_pct
                    ),
                );
            }
            if free_pct < 25.0 || reclaim_pct >= 12.0 {
                return (
                    "B",
                    format!(
                        "总体可控：可用空间 {:.1}%，发现约 {} 潜在可回收空间（安全缓存 + 休眠产物）。",
                        free_pct,
                        format_bytes_human(reclaimable_bytes)
                    ),
                );
            }
            return ("A", format!("状态健康：可用空间充裕（{:.1}%）。", free_pct));
        }
    }

    if file_allocated_bytes == 0 {
        return ("A", "目录为空或无物理占用。".to_string());
    }
    let reclaim_pct = (reclaimable_bytes as f64 / file_allocated_bytes as f64) * 100.0;
    if reclaim_pct >= 30.0 {
        (
            "C",
            format!(
                "目录内存在较高比例潜在可回收缓存/休眠产物（{:.1}%，约 {}）。",
                reclaim_pct,
                format_bytes_human(reclaimable_bytes)
            ),
        )
    } else if reclaim_pct >= 10.0 {
        (
            "B",
            format!(
                "目录内存在一定比例潜在可回收缓存/休眠产物（{:.1}%，约 {}）。",
                reclaim_pct,
                format_bytes_human(reclaimable_bytes)
            ),
        )
    } else {
        ("A", "目录空间占用结构健康。".to_string())
    }
}

fn redact_text_all(text: &str, env: &EnvContext, text_env: &EnvContext) -> String {
    let first = redact_embedded_paths_in_text(text, text_env);
    if env.get("USERPROFILE") != text_env.get("USERPROFILE") {
        redact_embedded_paths_in_text(&first, env)
    } else {
        first
    }
}

fn redact_json_value(
    val: Value,
    env: &EnvContext,
    text_env: &EnvContext,
    user_profile: Option<&str>,
) -> Value {
    match val {
        Value::String(s) => {
            let p = redact_path(&s, text_env, user_profile);
            Value::String(redact_text_all(&p, env, text_env))
        }
        Value::Array(arr) => Value::Array(
            arr.into_iter()
                .map(|v| redact_json_value(v, env, text_env, user_profile))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (k, redact_json_value(v, env, text_env, user_profile)))
                .collect(),
        ),
        other => other,
    }
}

fn effective_hotspot_risk(h: &TreeEntryDto) -> &str {
    if h.policy.delete_policy == "forbidden" {
        "forbidden"
    } else if let Some(ref rm) = h.evidence.rule_match {
        rm.risk_hint.as_str()
    } else {
        "unknown"
    }
}

/// Unredacted path identity keys captured prior to privacy redaction so SARIF 2.1.0 deduplication
/// and `partialFingerprints` distinguish findings from different Windows user profiles without
/// ever emitting personal usernames into the exported report.
struct SarifRawPathKeys {
    primary_user_profile_norm: Option<String>,
    hotspot_raw_paths: Vec<String>,
    safe_cache_raw_paths: Vec<String>,
    dormant_raw_paths: Vec<String>,
}

/// Formats [`HealthReportDto`] into the requested export representation.
pub fn render_report(
    report: &HealthReportDto,
    format: ReportFormat,
    compact_json: bool,
) -> Result<String, String> {
    render_report_with_keys(report, format, compact_json, None)
}

fn render_report_with_keys(
    report: &HealthReportDto,
    format: ReportFormat,
    compact_json: bool,
    raw_keys: Option<&SarifRawPathKeys>,
) -> Result<String, String> {
    match format {
        ReportFormat::Json => {
            if compact_json {
                serde_json::to_string(report).map_err(|e| format!("JSON 序列化失败: {e}"))
            } else {
                serde_json::to_string_pretty(report).map_err(|e| format!("JSON 序列化失败: {e}"))
            }
        }
        ReportFormat::Sarif => {
            let sarif = build_sarif_report_with_keys(report, raw_keys);
            if compact_json {
                serde_json::to_string(&sarif).map_err(|e| format!("SARIF 序列化失败: {e}"))
            } else {
                serde_json::to_string_pretty(&sarif).map_err(|e| format!("SARIF 序列化失败: {e}"))
            }
        }
        ReportFormat::Markdown => Ok(render_markdown_health_card(report)),
        ReportFormat::Table => Ok(render_table_report(report)),
    }
}

fn risk_badge(risk: &str) -> &'static str {
    match risk {
        "safe" => "🟢 安全缓存",
        "command" => "🟡 专用命令",
        "migrate" => "🟠 建议搬家",
        "forbidden" => "🔴 系统/高敏保护",
        _ => "⚪ 未分类",
    }
}

fn render_usage_bar(usage_pct: f64) -> String {
    let clamped = usage_pct.clamp(0.0, 100.0);
    let filled = ((clamped / 5.0).round() as usize).min(20);
    let empty = 20usize.saturating_sub(filled);
    format!(
        "[{}{}] {:.1}%",
        "█".repeat(filled),
        "░".repeat(empty),
        clamped
    )
}

fn render_markdown_health_card(report: &HealthReportDto) -> String {
    let mut out = String::new();
    let privacy_badge = if report.paths_redacted {
        "🔒 路径已自动脱敏 (`%USERPROFILE%`)"
    } else {
        "⚠️ 含本机原始路径 (`--no-redact`)"
    };
    out.push_str(&format!(
        "# DiskPulse 磁盘体检摘要卡 ({})\n\n",
        report.volume
    ));
    out.push_str(&format!(
        "> **健康评级：`{}`** · {}  \n> {} · 📖 100% 只读 · 零文件内容读取 (`file_contents_read: false`) · 规则引擎：{}\n\n",
        report.health_grade,
        report.health_summary,
        privacy_badge,
        if report.rule_engine.loaded {
            format!("{} 条内置/用户规则", report.rule_engine.rules_loaded)
        } else {
            "未加载".to_string()
        }
    ));

    // Capacity & Ghost Overview
    out.push_str("## 一、容量总览与可回收速览\n\n");
    if let (Some(cap), Some(used), Some(free), Some(pct)) = (
        report.total_capacity,
        report.total_used,
        report.free_bytes,
        report.disk_usage_pct,
    ) {
        out.push_str(&format!(
            "- **磁盘占用**：`{}`（已用 {} / 总计 {}，可用 {}）\n",
            render_usage_bar(pct),
            format_bytes_human(used),
            format_bytes_human(cap),
            format_bytes_human(free)
        ));
    } else if let Some(used) = report.total_used {
        if report.source.is_pruned_snapshot {
            out.push_str(&format!(
                "- **快照记录已用空间**：{}（历史快照未记录卷总容量与实时可用空间）\n",
                format_bytes_human(used)
            ));
        } else {
            out.push_str(&format!(
                "- **已用空间**：{}（未获取卷总容量或实时可用空间）\n",
                format_bytes_human(used)
            ));
        }
    }
    if let Some(ghost) = report.ghost_bytes {
        let used_label = if report.source.is_pruned_snapshot && report.total_capacity.is_none() {
            "快照记录已用"
        } else {
            "系统报告已用"
        };
        out.push_str(&format!(
            "- **幽灵空间差值**：{}（{} − 可见文件实占 {}）\n",
            format_bytes_human(ghost),
            used_label,
            format_bytes_human(report.file_allocated_bytes)
        ));
    }
    out.push_str(&format!(
        "- **扫描数据源**：`{}`（文件数 {} | 目录数 {} | 扫描跳过 {} | 硬链接去重 {}）\n\n",
        report.tree_source.replace('`', "'"),
        report.total_files,
        report.total_dirs,
        report.scan_quality.walk_errors,
        format_bytes_human(report.scan_quality.hardlink_deduped_bytes)
    ));

    out.push_str("| 体检维度 | 数量 | 物理体积口径 |\n| :--- | ---: | ---: |\n");
    out.push_str(&format!(
        "| 📦 可见文件物理实占 | {} 文件 / {} 目录 | {} |\n",
        report.total_files,
        report.total_dirs,
        format_bytes_human(report.file_allocated_bytes)
    ));
    out.push_str(&format!(
        "| 🟢 规则安全缓存（可一键隔离） | {} 项 | {} |\n",
        report.reclaim_opportunities.safe_cache_count,
        format_bytes_human(report.reclaim_opportunities.safe_cache_bytes)
    ));
    out.push_str(&format!(
        "| 💤 休眠项目构建产物 | {} 项（双高置信 {}） | {} |\n",
        report.reclaim_opportunities.dormant_count,
        report.reclaim_opportunities.dormant_high_conf_count,
        format_bytes_human(report.reclaim_opportunities.dormant_bytes)
    ));
    out.push_str(&format!(
        "| 📄 同大小重复文件候选（未读内容） | {} 组（跳过硬链接 {}） | {} |\n",
        report.reclaim_opportunities.duplicate_group_count,
        report
            .reclaim_opportunities
            .duplicate_already_hardlinked_skipped,
        format_bytes_human(report.reclaim_opportunities.duplicate_wasted_bytes)
    ));
    out.push_str(&format!(
        "| ⚪ 未分类空间 | - | {} |\n",
        format_bytes_human(report.unclassified_allocated_bytes)
    ));
    if let Some(ref q) = report.quarantine_summary {
        out.push_str(&format!(
            "| 🛡️ 隔离区暂存（活跃） | {} 项 | 跨盘实释 {} / 同盘暂存 {} |\n",
            q.active_count,
            format_bytes_human(q.cross_drive_reclaimed_bytes),
            format_bytes_human(q.same_drive_staged_bytes)
        ));
    }
    out.push('\n');

    // Risk & Domain Breakdown
    if !report.risk_breakdown.is_empty() {
        out.push_str("## 二、风险等级与场景域分布\n\n");
        out.push_str("| 风险等级 | 命中项数 | 物理实占 |\n| :--- | ---: | ---: |\n");
        for rb in &report.risk_breakdown {
            out.push_str(&format!(
                "| {} | {} | {} |\n",
                risk_badge(&rb.risk_hint),
                rb.count,
                format_bytes_human(rb.allocated_bytes)
            ));
        }
        out.push('\n');
    }

    if !report.category_breakdown.is_empty() {
        out.push_str("| 场景域 | 命中项数 | 物理实占 |\n| :--- | ---: | ---: |\n");
        for cb in &report.category_breakdown {
            out.push_str(&format!(
                "| `{}` | {} | {} |\n",
                cb.category,
                cb.count,
                format_bytes_human(cb.allocated_bytes)
            ));
        }
        out.push('\n');
    }

    // Top Hotspots
    if !report.top_hotspots.is_empty() {
        out.push_str("## 三、全盘穿透 Top 治理热点\n\n");
        out.push_str(
            "| 物理实占 | 风险 | 规则 / 软件归属 | 路径 |\n| ---: | :--- | :--- | :--- |\n",
        );
        for h in &report.top_hotspots {
            let risk = effective_hotspot_risk(h);
            let label = h
                .evidence
                .rule_match
                .as_ref()
                .map(|r| r.name.as_str())
                .or_else(|| {
                    h.evidence
                        .software_attribution
                        .as_ref()
                        .map(|s| s.display_name.as_str())
                })
                .unwrap_or("未匹配规则");
            out.push_str(&format!(
                "| {} | {} | {} | `{}` |\n",
                format_bytes_human(h.facts.allocated_bytes),
                risk_badge(risk),
                label.replace('|', "/"),
                h.path.replace('`', "'").replace('|', "/")
            ));
        }
        out.push('\n');
    }

    // Reclaim Details
    if !report.reclaim_opportunities.safe_cache_items.is_empty() {
        out.push_str("## 四、安全缓存候选（Top）\n\n");
        out.push_str("| 体积 | 分类 | 规则名称 | 路径 |\n| ---: | :--- | :--- | :--- |\n");
        for item in &report.reclaim_opportunities.safe_cache_items {
            out.push_str(&format!(
                "| {} | `{}` | {} | `{}` |\n",
                format_bytes_human(item.allocated_bytes),
                item.category,
                item.rule_name.replace('|', "/"),
                item.path.replace('`', "'").replace('|', "/")
            ));
        }
        out.push('\n');
    }

    if !report.reclaim_opportunities.dormant_items.is_empty() {
        out.push_str("## 五、休眠项目构建产物（Top）\n\n");
        out.push_str("| 体积 | 生态 | 置信度（识别/活跃） | 静默天数 | 路径 |\n| ---: | :--- | :--- | ---: | :--- |\n");
        for item in &report.reclaim_opportunities.dormant_items {
            out.push_str(&format!(
                "| {} | `{}` | {}/{} | {} | `{}` |\n",
                format_bytes_human(item.allocated_bytes),
                item.ecosystem,
                item.detection_confidence,
                item.activity_confidence,
                item.days_since_activity
                    .map(|d| d.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                item.artifact_path.replace('`', "'").replace('|', "/")
            ));
        }
        out.push('\n');
    }

    if let Some(ref venv_dup) = report.reclaim_opportunities.ai_venv_duplication {
        out.push_str(&format!(
            "## 🤖 跨项目重复 AI / CUDA 虚拟环境（{} 个环境，估算冗余 {}）\n\n",
            venv_dup.env_count,
            format_bytes_human(venv_dup.estimated_redundant_ai_libs_bytes)
        ));
        out.push_str(&format!("> {}\n\n", venv_dup.recommendation));
    }

    if !report.warnings.is_empty() {
        out.push_str("## 诊断提示\n\n");
        for w in &report.warnings {
            out.push_str(&format!("- {w}\n"));
        }
        out.push('\n');
    }

    out.push_str("## 下一步受控操作建议\n\n");
    out.push_str("```powershell\n");
    out.push_str(&format!(
        "# 1. 深度取证目标目录（含进程占用与年龄分布，100% 只读）：\ndiskpulse-cli inspect --path \"<TARGET_PATH>\" --check-locks --include age_buckets,activity --json\n\n# 2. 生成可逆隔离计划并人工核对 plan_hash：\ndiskpulse-cli plan --action quarantine --volume {} --target \"<TARGET_PATH>\" --output .\\plan.json --json\n```\n",
        report.volume
    ));

    out
}

fn render_table_report(report: &HealthReportDto) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "DiskPulse Health Report [{}] grade={} redacted={} read_only=true file_contents_read=false\n",
        report.volume, report.health_grade, report.paths_redacted
    ));
    out.push_str(&format!("  Summary    : {}\n", report.health_summary));
    if let (Some(cap), Some(used), Some(free), Some(pct)) = (
        report.total_capacity,
        report.total_used,
        report.free_bytes,
        report.disk_usage_pct,
    ) {
        out.push_str(&format!(
            "  Capacity   : {} ({} used / {} total, {} free)\n",
            render_usage_bar(pct),
            format_bytes_human(used),
            format_bytes_human(cap),
            format_bytes_human(free)
        ));
    } else if let Some(used) = report.total_used {
        if report.source.is_pruned_snapshot {
            out.push_str(&format!(
                "  Used (snap): {} (total capacity/free unavailable in snapshot)\n",
                format_bytes_human(used)
            ));
        } else {
            out.push_str(&format!(
                "  Used       : {} (total capacity/free unavailable)\n",
                format_bytes_human(used)
            ));
        }
    }
    if let Some(ghost) = report.ghost_bytes {
        out.push_str(&format!(
            "  Ghost Space: {} (reported used - visible {})\n",
            format_bytes_human(ghost),
            format_bytes_human(report.file_allocated_bytes)
        ));
    }
    out.push_str(&format!(
        "  Scanned    : {} ({} files, {} dirs, walk_errors={})\n",
        format_bytes_human(report.file_allocated_bytes),
        report.total_files,
        report.total_dirs,
        report.scan_quality.walk_errors
    ));
    out.push_str(&format!(
        "  Reclaim    : safe_cache={} ({}) | dormant={} ({}) | dup_candidates={} ({})\n",
        report.reclaim_opportunities.safe_cache_count,
        format_bytes_human(report.reclaim_opportunities.safe_cache_bytes),
        report.reclaim_opportunities.dormant_count,
        format_bytes_human(report.reclaim_opportunities.dormant_bytes),
        report.reclaim_opportunities.duplicate_group_count,
        format_bytes_human(report.reclaim_opportunities.duplicate_wasted_bytes)
    ));
    for h in report.top_hotspots.iter().take(10) {
        let risk = effective_hotspot_risk(h);
        out.push_str(&format!(
            "  [hotspot] {:>10}  [{:<9}] {}\n",
            format_bytes_human(h.facts.allocated_bytes),
            risk,
            h.path
        ));
    }
    out
}

/// Percent-encodes a single URI path segment using a strict RFC 3986 `segment-nz-nc` safe subset
/// (encoding `%`, spaces, `:`, `#`, `?`, brackets, control chars, and all non-ASCII UTF-8 bytes).
fn encode_rfc3986_path_segment(seg: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(seg.len());
    for &b in seg.as_bytes() {
        let is_safe = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b'@'
            );
        if is_safe {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

fn encode_rfc3986_relative_path(rel: &str) -> String {
    let encoded: Vec<String> = rel
        .split(['\\', '/'])
        .filter(|s| !s.is_empty())
        .map(encode_rfc3986_path_segment)
        .collect();
    if encoded.is_empty() {
        ".".to_string()
    } else {
        encoded.join("/")
    }
}

/// Converts a Windows display path (or `%USERPROFILE%`-redacted path) into an OASIS SARIF 2.1.0
/// compliant `artifactLocation` with a strictly valid RFC 3986 URI / URI-reference:
/// - `%USERPROFILE%\...` -> `uriBaseId: "USERPROFILE"` + percent-encoded relative `uri` (avoids
///   illegal `%US` percent-escapes under RFC 3986).
/// - `C:\...` -> RFC 8089 `file:///C:/...` (avoids misinterpreting drive letter `C:` as URI scheme).
/// - `\\host\share\...` -> RFC 8089 `file://host/share/...`.
fn extract_personal_user_profile_root_norm(
    raw_norm: &str,
    primary_profile_norm: Option<&str>,
) -> Option<String> {
    const NON_PERSONAL: &[&str] = &["public", "default", "default user", "all users"];
    if let Some(primary) = primary_profile_norm.filter(|p| !p.is_empty()) {
        if raw_norm == primary
            || (raw_norm.len() > primary.len()
                && raw_norm.starts_with(primary)
                && raw_norm.as_bytes()[primary.len()] == b'\\')
        {
            return Some(primary.to_string());
        }
    }
    let bytes = raw_norm.as_bytes();
    if bytes.len() >= 9 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        let mut parts = raw_norm[3..].split('\\');
        if parts.next().is_some_and(|s| s == "users") {
            if let Some(user) = parts.next().filter(|u| !u.is_empty()) {
                if !NON_PERSONAL.contains(&user) {
                    return Some(format!("{}\\users\\{user}", &raw_norm[..2]));
                }
            }
        }
    } else if let Some(unc_tail) = raw_norm.strip_prefix(r"\\") {
        let mut parts = unc_tail.split('\\');
        let host = parts.next().filter(|s| !s.is_empty())?;
        let share = parts.next().filter(|s| !s.is_empty())?;
        if parts.next() == Some("users") {
            if let Some(user) = parts.next().filter(|u| !u.is_empty()) {
                if !NON_PERSONAL.contains(&user) {
                    return Some(format!(r"\\{host}\{share}\users\{user}"));
                }
            }
        }
    }
    None
}

fn build_anonymous_userprofile_base_map(
    raw_keys: Option<&SarifRawPathKeys>,
) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(keys) = raw_keys else {
        return map;
    };
    let mut distinct_roots: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for raw in keys
        .hotspot_raw_paths
        .iter()
        .chain(keys.safe_cache_raw_paths.iter())
        .chain(keys.dormant_raw_paths.iter())
    {
        let norm = normalize_path_for_hash(raw);
        if let Some(root) = extract_personal_user_profile_root_norm(
            &norm,
            keys.primary_user_profile_norm.as_deref(),
        ) {
            if seen.insert(root.clone()) {
                distinct_roots.push(root);
            }
        }
    }
    if distinct_roots.len() <= 1 {
        if let Some(only) = distinct_roots.into_iter().next() {
            map.insert(only, "USERPROFILE".to_string());
        }
        return map;
    }
    distinct_roots.sort();
    let primary_root = keys
        .primary_user_profile_norm
        .as_deref()
        .filter(|p| seen.contains(*p))
        .map(ToString::to_string)
        .unwrap_or_else(|| distinct_roots[0].clone());
    map.insert(primary_root.clone(), "USERPROFILE".to_string());
    let mut next_idx = 2usize;
    for root in distinct_roots {
        if root != primary_root {
            map.insert(root, format!("USERPROFILE_{next_idx}"));
            next_idx += 1;
        }
    }
    map
}

fn build_sarif_artifact_location_with_base(
    path: &str,
    userprofile_base_id: &str,
    used_base_ids: &mut BTreeMap<String, String>,
) -> Value {
    let raw_trimmed = path.trim();
    // Strip Windows extended-length prefix (`\\?\` / `\\?\UNC\`) before URI conversion.
    let normalized_ext;
    let trimmed = if let Some(rest) = raw_trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| raw_trimmed.strip_prefix("//?/"))
    {
        if let Some(unc_rest) = rest
            .strip_prefix(r"UNC\")
            .or_else(|| rest.strip_prefix(r"unc\"))
            .or_else(|| rest.strip_prefix("UNC/"))
            .or_else(|| rest.strip_prefix("unc/"))
        {
            normalized_ext = format!(r"\\{unc_rest}");
            normalized_ext.as_str()
        } else {
            rest
        }
    } else {
        raw_trimmed
    };

    // 1. Redacted `%USERPROFILE%` paths -> SARIF 2.1.0 `uriBaseId` + relative URI
    if trimmed
        .as_bytes()
        .get(..13)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"%USERPROFILE%"))
    {
        let rest = &trimmed[13..];
        if rest.is_empty() || rest.starts_with(['\\', '/']) {
            used_base_ids
                .entry(userprofile_base_id.to_string())
                .or_insert_with(|| {
                    if userprofile_base_id == "USERPROFILE" {
                        "Redacted Windows user profile directory (%USERPROFILE%); personal username omitted for privacy.".to_string()
                    } else {
                        let suffix = userprofile_base_id
                            .strip_prefix("USERPROFILE_")
                            .unwrap_or(userprofile_base_id);
                        format!(
                            "Redacted Windows user profile directory #{suffix} (%USERPROFILE%); distinct user root anonymized for privacy."
                        )
                    }
                });
            let rel_uri = encode_rfc3986_relative_path(rest);
            return json!({
                "uri": rel_uri,
                "uriBaseId": userprofile_base_id,
                "description": { "text": trimmed }
            });
        }
    }

    // 2. UNC path `\\host\share\...` -> RFC 8089 `file://host/share/...`
    if let Some(unc_rest) = trimmed
        .strip_prefix(r"\\")
        .or_else(|| trimmed.strip_prefix("//"))
    {
        let mut parts = unc_rest.split(['\\', '/']).filter(|s| !s.is_empty());
        if let Some(host) = parts.next() {
            let encoded_host = encode_rfc3986_path_segment(host);
            let encoded_tail: Vec<String> = parts.map(encode_rfc3986_path_segment).collect();
            let uri = if encoded_tail.is_empty() {
                format!("file://{encoded_host}/")
            } else {
                format!("file://{encoded_host}/{}", encoded_tail.join("/"))
            };
            return json!({ "uri": uri });
        }
    }

    // 3. Absolute Windows drive path `C:\...` or `C:` -> RFC 8089 `file:///C:/...`
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || matches!(bytes[2], b'\\' | b'/'))
    {
        let drive = (bytes[0] as char).to_ascii_uppercase();
        let tail = if bytes.len() > 2 { &trimmed[3..] } else { "" };
        let encoded_tail: Vec<String> = tail
            .split(['\\', '/'])
            .filter(|s| !s.is_empty())
            .map(encode_rfc3986_path_segment)
            .collect();
        let uri = if encoded_tail.is_empty() {
            format!("file:///{drive}:/")
        } else {
            format!("file:///{drive}:/{}", encoded_tail.join("/"))
        };
        return json!({ "uri": uri });
    }

    // 4. Fallback strict RFC 3986 relative URI reference
    json!({ "uri": encode_rfc3986_relative_path(trimmed) })
}

#[cfg(test)]
fn build_sarif_artifact_location(path: &str, used_userprofile_base: &mut bool) -> Value {
    let mut used = BTreeMap::new();
    let loc = build_sarif_artifact_location_with_base(path, "USERPROFILE", &mut used);
    if !used.is_empty() {
        *used_userprofile_base = true;
    }
    loc
}

fn sarif_level_for_finding(risk_hint: &str, allocated_bytes: u64) -> &'static str {
    match risk_hint {
        "safe" if allocated_bytes >= 500 * MIB => "warning",
        "command" | "migrate" if allocated_bytes >= 1024 * MIB => "warning",
        _ => "note",
    }
}

fn derive_sarif_fingerprint_subtype(
    fingerprint: &str,
    fingerprint_evidence: Option<&Value>,
    rule_name: &str,
) -> Option<&'static str> {
    let markers: Vec<&str> = fingerprint_evidence
        .and_then(|ev| ev.get("matched_markers"))
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();

    match fingerprint {
        "ai_model_weights" => {
            if markers.contains(&"ollama_blobs") || rule_name.contains("Ollama") {
                Some("ollama_blobs")
            } else {
                None
            }
        }
        "workspace_temp_and_caches" => {
            if (markers.contains(&"Assets") && markers.contains(&"ProjectSettings"))
                || rule_name.contains("Unity 工程")
            {
                if rule_name.contains("PackageCache") {
                    Some("unity_package_cache")
                } else {
                    Some("unity_library")
                }
            } else if markers.contains(&".worktrees") || rule_name.contains("Worktree") {
                Some("git_worktrees")
            } else if markers.contains(&".pdb") || rule_name.contains(".pdb") {
                Some("oversized_pdb")
            } else if markers.contains(&"jetbrains_plugin_zip") || rule_name.contains("JetBrains") {
                Some("jetbrains_plugin_zip")
            } else if markers.contains(&"CachedExtensionVSIXs")
                || rule_name.contains("CachedExtensionVSIXs")
            {
                Some("vscode_cached_vsix")
            } else if markers.contains(&"scoop_nodejs_cache") || rule_name.contains("Scoop Node.js")
            {
                Some("scoop_nodejs_cache")
            } else if markers
                .iter()
                .any(|m| m.starts_with(".gocache") || *m == ".system-test")
                || rule_name.contains("工作区临时构建")
            {
                Some("workspace_build_cache")
            } else if markers.iter().any(|m| {
                m.starts_with("chromiumx")
                    || m.starts_with("chromium_headless_shellx")
                    || m.starts_with("firefoxx")
                    || m.starts_with("webkitx")
                    || m.starts_with("ffmpegx")
            }) || rule_name.contains("Playwright")
            {
                Some("playwright_multi_version")
            } else {
                None
            }
        }
        _ => None,
    }
}

fn derive_sarif_base_rule_id(
    rule_id: Option<&str>,
    origin: &Value,
    fingerprint_evidence: Option<&Value>,
    rule_name: &str,
    category: &str,
    risk_hint: &str,
) -> String {
    if let Some(rid) = rule_id {
        return rid.to_string();
    }
    let kind = origin
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("evidence");
    if let Some(fp) = origin.get("fingerprint").and_then(Value::as_str) {
        if let Some(subtype) = derive_sarif_fingerprint_subtype(fp, fingerprint_evidence, rule_name)
        {
            format!("diskpulse.{kind}.{fp}.{subtype}.{category}.{risk_hint}")
        } else {
            format!("diskpulse.{kind}.{fp}.{category}.{risk_hint}")
        }
    } else if let Some(container) = origin.get("container").and_then(Value::as_str) {
        format!("diskpulse.{kind}.{container}.{category}.{risk_hint}")
    } else {
        format!("diskpulse.{kind}.{category}.{risk_hint}")
    }
}

/// Builds a SARIF 2.1.0 JSON document from [`HealthReportDto`].
pub fn build_sarif_report(report: &HealthReportDto) -> Value {
    build_sarif_report_with_keys(report, None)
}

fn build_sarif_report_with_keys(
    report: &HealthReportDto,
    raw_keys: Option<&SarifRawPathKeys>,
) -> Value {
    let mut rules_map: BTreeMap<String, Value> = BTreeMap::new();
    let mut results: Vec<Value> = Vec::new();
    let mut emitted_paths: HashSet<String> = HashSet::new();
    let mut used_base_ids: BTreeMap<String, String> = BTreeMap::new();
    let profile_base_map = build_anonymous_userprofile_base_map(raw_keys);
    let primary_profile_norm = raw_keys.and_then(|k| k.primary_user_profile_norm.as_deref());

    let resolve_base_id = |raw_norm: &str| -> String {
        if let Some(root) = extract_personal_user_profile_root_norm(raw_norm, primary_profile_norm)
        {
            if let Some(base_id) = profile_base_map.get(&root) {
                return base_id.clone();
            }
        }
        "USERPROFILE".to_string()
    };

    let mut register_rule = |rule_id: &str,
                             name: &str,
                             short_desc: &str,
                             full_desc: &str,
                             default_level: &str,
                             category: &str,
                             risk_hint: &str| {
        match rules_map.entry(rule_id.to_string()) {
            std::collections::btree_map::Entry::Vacant(e) => {
                e.insert(json!({
                    "id": rule_id,
                    "name": name,
                    "shortDescription": { "text": short_desc },
                    "fullDescription": { "text": full_desc },
                    "defaultConfiguration": { "level": default_level },
                    "properties": {
                        "category": category,
                        "risk_hint": risk_hint,
                        "tags": ["disk-space", category, risk_hint]
                    }
                }));
            }
            std::collections::btree_map::Entry::Occupied(mut e) => {
                // Keep `defaultConfiguration.level` order-independent by promoting monotonically
                // (`"warning"` > `"note"`) whenever any finding for this rule warrants `"warning"`.
                if default_level == "warning" {
                    if let Some(cfg) = e
                        .get_mut()
                        .get_mut("defaultConfiguration")
                        .and_then(Value::as_object_mut)
                    {
                        cfg.insert("level".to_string(), json!("warning"));
                    }
                }
            }
        }
    };

    // 1. Emit Top Hotspots
    for (idx, h) in report.top_hotspots.iter().enumerate() {
        let dedup_source = raw_keys
            .and_then(|k| k.hotspot_raw_paths.get(idx))
            .map(String::as_str)
            .unwrap_or(h.path.as_str());
        let norm_key = normalize_path_for_hash(dedup_source);
        if !emitted_paths.insert(norm_key.clone()) {
            continue;
        }
        let eff_risk = effective_hotspot_risk(h).to_string();
        let (rule_id, rule_name, category, short_desc, full_desc) = if let Some(ref rm) =
            h.evidence.rule_match
        {
            let base_rid = derive_sarif_base_rule_id(
                rm.rule_id.as_deref(),
                &rm.origin,
                rm.fingerprint_evidence.as_ref(),
                &rm.name,
                &rm.category,
                &rm.risk_hint,
            );
            let summary = rm
                .explain_summary
                .clone()
                .unwrap_or_else(|| rm.name.clone());
            let impact = rm.explain_impact.clone().unwrap_or_else(|| summary.clone());
            if eff_risk == "forbidden" && rm.risk_hint != "forbidden" {
                (
                        format!("{base_rid}.forbidden"),
                        format!("{}（受安全护栏禁止删除）", rm.name),
                        rm.category.clone(),
                        format!(
                            "{summary}（该路径位于受系统、云同步或安全护栏保护范围内，delete_policy=forbidden，禁止删除或自动清理。）"
                        ),
                        "尽管该路径命中规则或结构指纹，但因命中 DiskPulse 安全护栏（delete_policy=forbidden），已强制降级为只读观测；严禁直接删除或强套 Junction。".to_string(),
                    )
            } else {
                (
                    base_rid,
                    rm.name.clone(),
                    rm.category.clone(),
                    summary,
                    impact,
                )
            }
        } else if eff_risk == "forbidden" {
            (
                    "diskpulse.hotspot.forbidden".to_string(),
                    "受系统或安全护栏保护的高占用目录".to_string(),
                    "protected".to_string(),
                    "受 DiskPulse 系统黑名单、云同步根或安全护栏保护的高占用目录，严禁直接删除或强套 Junction。"
                        .to_string(),
                    "该目录命中只读安全护栏（delete_policy=forbidden），仅作磁盘占用观测展示；请结合 diskpulse-cli inspect 查看安全原生迁移或云盘脱水建议。"
                        .to_string(),
                )
        } else {
            (
                "diskpulse.hotspot.unclassified".to_string(),
                "未分类高占用热点目录".to_string(),
                "unknown".to_string(),
                "高物理占用且尚未命中内置规则的目录，建议结合 diskpulse-cli inspect 核实归属。"
                    .to_string(),
                "仅作客观磁盘占用观测，不代表可自动删除。".to_string(),
            )
        };

        let level = sarif_level_for_finding(&eff_risk, h.facts.allocated_bytes);
        register_rule(
            &rule_id,
            &rule_name,
            &short_desc,
            &full_desc,
            level,
            &category,
            &eff_risk,
        );

        let base_id = resolve_base_id(&norm_key);
        let artifact_loc =
            build_sarif_artifact_location_with_base(&h.path, &base_id, &mut used_base_ids);
        let path_fp = format!("{:016x}", compute_path_hash(&norm_key));
        let msg = format!(
            "[{}] {} 占用 {}（{} 文件，delete_policy={}）",
            eff_risk,
            rule_name,
            format_bytes_human(h.facts.allocated_bytes),
            h.facts.file_count,
            h.policy.delete_policy
        );
        results.push(json!({
            "ruleId": rule_id,
            "level": level,
            "message": { "text": msg },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": artifact_loc
                }
            }],
            "partialFingerprints": {
                "diskpulsePathHash/v1": path_fp
            },
            "properties": {
                "allocated_bytes": h.facts.allocated_bytes,
                "logical_bytes": h.facts.logical_bytes,
                "file_count": h.facts.file_count,
                "risk_hint": eff_risk,
                "category": category,
                "delete_policy": h.policy.delete_policy,
                "finding_source": "hotspot"
            }
        }));
    }

    // 2. Emit Safe Cache Candidates (deduplicated against already-emitted hotspot paths)
    for (idx, item) in report
        .reclaim_opportunities
        .safe_cache_items
        .iter()
        .enumerate()
    {
        let dedup_source = raw_keys
            .and_then(|k| k.safe_cache_raw_paths.get(idx))
            .map(String::as_str)
            .unwrap_or(item.path.as_str());
        let norm_key = normalize_path_for_hash(dedup_source);
        if !emitted_paths.insert(norm_key.clone()) {
            continue;
        }
        let rule_id = derive_sarif_base_rule_id(
            item.rule_id.as_deref(),
            &item.origin,
            None,
            &item.rule_name,
            &item.category,
            "safe",
        );
        let level = sarif_level_for_finding("safe", item.allocated_bytes);
        let summary = item
            .explain_summary
            .clone()
            .unwrap_or_else(|| item.rule_name.clone());
        let impact = item
            .explain_impact
            .clone()
            .unwrap_or_else(|| "可移入诚实隔离区清理".to_string());
        register_rule(
            &rule_id,
            &item.rule_name,
            &summary,
            &impact,
            level,
            &item.category,
            "safe",
        );

        let base_id = resolve_base_id(&norm_key);
        let artifact_loc =
            build_sarif_artifact_location_with_base(&item.path, &base_id, &mut used_base_ids);
        let path_fp = format!("{:016x}", compute_path_hash(&norm_key));
        let msg = format!(
            "[safe] {} 占用 {}（{} 文件，children_only={}）",
            item.rule_name,
            format_bytes_human(item.allocated_bytes),
            item.file_count,
            item.children_only
        );
        results.push(json!({
            "ruleId": rule_id,
            "level": level,
            "message": { "text": msg },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": artifact_loc
                }
            }],
            "partialFingerprints": {
                "diskpulsePathHash/v1": path_fp
            },
            "properties": {
                "allocated_bytes": item.allocated_bytes,
                "logical_bytes": item.logical_bytes,
                "file_count": item.file_count,
                "risk_hint": "safe",
                "category": item.category,
                "children_only": item.children_only,
                "requires_elevation": item.requires_elevation,
                "finding_source": "safe_cache"
            }
        }));
    }

    // 3. Emit Dormant Project Build Artifacts
    for (idx, item) in report
        .reclaim_opportunities
        .dormant_items
        .iter()
        .enumerate()
    {
        let dedup_source = raw_keys
            .and_then(|k| k.dormant_raw_paths.get(idx))
            .map(String::as_str)
            .unwrap_or(item.artifact_path.as_str());
        let norm_key = normalize_path_for_hash(dedup_source);
        if !emitted_paths.insert(norm_key.clone()) {
            continue;
        }
        let rule_id = format!("diskpulse.dormant.{}", item.ecosystem);
        let level = if item.detection_confidence == "high"
            && item.activity_confidence == "high"
            && item.allocated_bytes >= 500 * MIB
        {
            "warning"
        } else {
            "note"
        };
        let rule_name = format!("休眠 {} 项目构建产物", item.ecosystem);
        register_rule(
            &rule_id,
            &rule_name,
            "长期未活跃的本地开发项目构建产物目录，可通过隔离区可逆回收。",
            "仅在确认项目处于休眠状态时回收，严禁直接永久删除项目源码。",
            level,
            "dev",
            "safe",
        );

        let base_id = resolve_base_id(&norm_key);
        let artifact_loc = build_sarif_artifact_location_with_base(
            &item.artifact_path,
            &base_id,
            &mut used_base_ids,
        );
        let path_fp = format!("{:016x}", compute_path_hash(&norm_key));
        let msg = format!(
            "[dormant:{}] 占用 {}（识别={}, 活跃={}, 静默={} 天）",
            item.ecosystem,
            format_bytes_human(item.allocated_bytes),
            item.detection_confidence,
            item.activity_confidence,
            item.days_since_activity
                .map(|d| d.to_string())
                .unwrap_or_else(|| "unknown".to_string())
        );
        results.push(json!({
            "ruleId": rule_id,
            "level": level,
            "message": { "text": msg },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": artifact_loc
                }
            }],
            "partialFingerprints": {
                "diskpulsePathHash/v1": path_fp
            },
            "properties": {
                "allocated_bytes": item.allocated_bytes,
                "logical_bytes": item.logical_bytes,
                "file_count": item.file_count,
                "risk_hint": "safe",
                "ecosystem": item.ecosystem,
                "detection_confidence": item.detection_confidence,
                "activity_confidence": item.activity_confidence,
                "days_since_activity": item.days_since_activity,
                "finding_source": "dormant_artifact"
            }
        }));
    }

    // Materialize deterministic `tool.driver.rules` array and stamp matching `ruleIndex` onto every result.
    let mut rule_index_by_id: HashMap<String, usize> = HashMap::with_capacity(rules_map.len());
    let mut rules: Vec<Value> = Vec::with_capacity(rules_map.len());
    for (idx, (rid, rule_val)) in rules_map.into_iter().enumerate() {
        rule_index_by_id.insert(rid, idx);
        rules.push(rule_val);
    }
    for res in &mut results {
        if let Some(obj) = res.as_object_mut() {
            if let Some(rid) = obj.get("ruleId").and_then(Value::as_str) {
                if let Some(&ridx) = rule_index_by_id.get(rid) {
                    obj.insert("ruleIndex".to_string(), json!(ridx));
                }
            }
        }
    }

    let mut run_obj = serde_json::Map::new();
    run_obj.insert(
        "tool".to_string(),
        json!({
            "driver": {
                "name": "DiskPulse",
                "semanticVersion": env!("CARGO_PKG_VERSION"),
                "informationUri": REPOSITORY_URI,
                "rules": rules
            }
        }),
    );
    if !used_base_ids.is_empty() {
        let mut bases = serde_json::Map::new();
        for (base_id, desc) in used_base_ids {
            bases.insert(
                base_id,
                json!({
                    "description": {
                        "text": desc
                    }
                }),
            );
        }
        run_obj.insert("originalUriBaseIds".to_string(), Value::Object(bases));
    }
    run_obj.insert(
        "invocations".to_string(),
        json!([{
            "executionSuccessful": true,
            "properties": {
                "volume": report.volume,
                "tree_source": report.tree_source,
                "paths_redacted": report.paths_redacted,
                "file_contents_read": report.file_contents_read,
                "walk_errors": report.scan_quality.walk_errors
            }
        }]),
    );
    run_obj.insert("results".to_string(), Value::Array(results));
    run_obj.insert(
        "properties".to_string(),
        json!({
            "schema_version": report.schema_version,
            "volume": report.volume,
            "health_grade": report.health_grade,
            "health_summary": report.health_summary,
            "file_allocated_bytes": report.file_allocated_bytes,
            "safe_cache_bytes": report.reclaim_opportunities.safe_cache_bytes,
            "dormant_bytes": report.reclaim_opportunities.dormant_bytes,
            "duplicate_wasted_bytes": report.reclaim_opportunities.duplicate_wasted_bytes,
            "paths_redacted": report.paths_redacted,
            "file_contents_read": report.file_contents_read
        }),
    );

    json!({
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [Value::Object(run_obj)]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sarif_artifact_location_emits_rfc3986_compliant_uris_for_all_windows_forms() {
        let mut used_base = false;
        let loc_redacted = build_sarif_artifact_location(
            r"%USERPROFILE%\AppData\Local\Google\Chrome SxS\User Data\Cache",
            &mut used_base,
        );
        assert!(used_base);
        assert_eq!(loc_redacted["uriBaseId"].as_str(), Some("USERPROFILE"));
        assert_eq!(
            loc_redacted["uri"].as_str(),
            Some("AppData/Local/Google/Chrome%20SxS/User%20Data/Cache")
        );

        let mut used_bare = false;
        let loc_bare = build_sarif_artifact_location("%USERPROFILE%", &mut used_bare);
        assert!(used_bare);
        assert_eq!(loc_bare["uriBaseId"].as_str(), Some("USERPROFILE"));
        assert_eq!(loc_bare["uri"].as_str(), Some("."));

        let mut used_abs = false;
        let loc_unicode =
            build_sarif_artifact_location(r"C:\Users\张三\100% #1?x\cache", &mut used_abs);
        assert!(!used_abs);
        assert!(loc_unicode.get("uriBaseId").is_none());
        assert_eq!(
            loc_unicode["uri"].as_str(),
            Some("file:///C:/Users/%E5%BC%A0%E4%B8%89/100%25%20%231%3Fx/cache")
        );

        let loc_ext = build_sarif_artifact_location(r"\\?\C:\Program Files\My App", &mut used_abs);
        assert_eq!(
            loc_ext["uri"].as_str(),
            Some("file:///C:/Program%20Files/My%20App")
        );

        let loc_unc =
            build_sarif_artifact_location(r"\\?\UNC\filesrv\share\dir name", &mut used_abs);
        assert_eq!(
            loc_unc["uri"].as_str(),
            Some("file://filesrv/share/dir%20name")
        );

        let loc_root = build_sarif_artifact_location("c:", &mut used_abs);
        assert_eq!(loc_root["uri"].as_str(), Some("file:///C:/"));
    }

    #[test]
    fn has_ancestor_in_set_respects_path_segment_boundaries() {
        let mut set = HashSet::new();
        set.insert(r"c:\users\alice\cache".to_string());
        assert!(has_ancestor_in_set(r"c:\users\alice\cache", &set));
        assert!(has_ancestor_in_set(
            r"c:\users\alice\cache\sub\file.bin",
            &set
        ));
        assert!(!has_ancestor_in_set(r"c:\users\alice\cache2", &set));
        assert!(!has_ancestor_in_set(
            r"c:\users\alice\cache_extra\file.bin",
            &set
        ));
    }

    fn make_minimal_report(hotspots: Vec<TreeEntryDto>) -> HealthReportDto {
        HealthReportDto {
            schema_version: CLI_READONLY_SCHEMA_VERSION,
            volume: "C:".to_string(),
            generated_at_ms: 1_765_500_000_000,
            tree_source: "snapshot:snap-1".to_string(),
            source: SourceInfoDto {
                kind: "snapshot".to_string(),
                detail: "snapshot:snap-1".to_string(),
                observed_at_ms: Some(1_765_500_000_000),
                is_pruned_snapshot: true,
                unavailable_fields: vec!["total_capacity".to_string(), "free_bytes".to_string()],
            },
            privacy: PrivacyInfoDto {
                read_only: true,
                paths_redacted: true,
                file_contents_read: false,
            },
            rule_engine: RuleEngineStatusDto {
                loaded: true,
                rules_loaded: 224,
                yaml_matches: 1,
                fingerprint_matches: 0,
                orphan_matches: 0,
                unresolved_patterns: 0,
                skipped_env_patterns: 0,
                warnings: Vec::new(),
                error: None,
            },
            read_only: true,
            paths_redacted: true,
            file_contents_read: false,
            health_grade: "B".to_string(),
            health_summary: "快照摘要测试".to_string(),
            total_capacity: None,
            total_used: Some(120 * 1024 * 1024 * 1024),
            free_bytes: None,
            disk_usage_pct: None,
            file_allocated_bytes: 95 * 1024 * 1024 * 1024,
            ghost_bytes: Some(25 * 1024 * 1024 * 1024),
            ghost_breakdown: Some(GhostBreakdown::from_ghost_and_vss(
                25 * 1024 * 1024 * 1024,
                None,
            )),
            total_files: 1000,
            total_dirs: 100,
            scan_quality: ScanQualityDto {
                total_logical_bytes: 95 * 1024 * 1024 * 1024,
                meta_file_bytes: 0,
                total_nodes: 1100,
                walk_errors: 0,
                hardlink_duplicate_entries: 0,
                hardlink_deduped_bytes: 0,
                cloud_placeholder_files: 0,
                cloud_placeholder_logical_bytes: 0,
                skipped_reparse_dirs: 0,
            },
            risk_breakdown: Vec::new(),
            unclassified_allocated_bytes: 0,
            category_breakdown: Vec::new(),
            top_hotspots: hotspots,
            reclaim_opportunities: ReportReclaimSummaryDto {
                safe_cache_count: 0,
                safe_cache_bytes: 0,
                safe_cache_items: Vec::new(),
                dormant_count: 0,
                dormant_high_conf_count: 0,
                dormant_bytes: 0,
                dormant_items: Vec::new(),
                duplicate_group_count: 0,
                duplicate_wasted_bytes: 0,
                duplicate_already_hardlinked_skipped: 0,
                duplicate_hashes_verified: false,
                ai_venv_duplication: None,
            },
            latest_snapshot: None,
            quarantine_summary: None,
            warnings: Vec::new(),
        }
    }

    fn make_hotspot_entry(
        path: &str,
        allocated_bytes: u64,
        delete_policy: &str,
        rule_match: Option<crate::agent_inspect::RuleEvidenceDto>,
    ) -> TreeEntryDto {
        use crate::agent_inspect::{NodeEvidenceDto, NodeFactsDto, NodePolicyDto};
        TreeEntryDto {
            path: path.to_string(),
            name: path.rsplit('\\').next().unwrap_or(path).to_string(),
            depth: 3,
            facts: NodeFactsDto {
                is_dir: true,
                allocated_bytes,
                logical_bytes: allocated_bytes,
                own_allocated_bytes: 0,
                file_count: 10,
                dir_count: 1,
                modified_time_ms: None,
                latest_descendant_modified_ms: None,
                extension: None,
                filesystem: None,
            },
            evidence: NodeEvidenceDto {
                rule_match,
                software_attribution: None,
                profile: None,
                direct_children: None,
                direct_children_total: None,
                age_buckets: None,
                older_than: None,
                activity_anchors: None,
            },
            policy: NodePolicyDto {
                delete_policy: delete_policy.to_string(),
                junction_policy: if delete_policy == "forbidden" {
                    "forbidden".to_string()
                } else {
                    "allowed".to_string()
                },
                protection_kind: if delete_policy == "forbidden" {
                    Some("onedrive_root".to_string())
                } else {
                    None
                },
                structural_container: None,
                requires_elevation: false,
                children_only_required: false,
                is_ignored: false,
                locks: None,
                cli_capabilities: None,
            },
        }
    }

    #[test]
    fn snapshot_markdown_and_table_render_total_used_and_ghost_without_total_capacity() {
        let report = make_minimal_report(Vec::new());
        let md = render_markdown_health_card(&report);
        assert!(
            md.contains("快照记录已用空间") && md.contains("120.00 GiB"),
            "Markdown snapshot report must render total_used even without total_capacity:\n{md}"
        );
        assert!(
            md.contains("幽灵空间差值") && md.contains("25.00 GiB"),
            "Markdown snapshot report must render ghost_bytes even without total_capacity:\n{md}"
        );

        let table = render_table_report(&report);
        assert!(
            table.contains("Used (snap): 120.00 GiB"),
            "Table snapshot report must render total_used even without total_capacity:\n{table}"
        );
        assert!(
            table.contains("Ghost Space: 25.00 GiB"),
            "Table snapshot report must render ghost_bytes even without total_capacity:\n{table}"
        );
    }

    #[test]
    fn sarif_separates_forbidden_override_rule_id_and_uses_protected_description_for_forbidden_hotspot(
    ) {
        use crate::agent_inspect::RuleEvidenceDto;

        let mk_safe_rule = || RuleEvidenceDto {
            origin: json!({ "kind": "yaml_rule", "rule_id": "custom-app-cache" }),
            rule_id: Some("custom-app-cache".to_string()),
            name: "测试应用缓存".to_string(),
            category: "dev".to_string(),
            risk_hint: "safe".to_string(),
            explain_summary: Some("测试应用可清理缓存目录。".to_string()),
            explain_impact: Some("清理后下次自动重建。".to_string()),
            recommended_actions: Vec::new(),
            command_examples: Vec::new(),
            fingerprint_evidence: None,
            orphan_evidence: None,
            inherited_from: None,
        };

        let forbidden_unmatched = make_hotspot_entry(
            r"%USERPROFILE%\OneDrive\ProtectedDocs",
            800 * MIB,
            "forbidden",
            None,
        );
        let overridden_rule_hotspot = make_hotspot_entry(
            r"%USERPROFILE%\OneDrive\AppCache",
            700 * MIB,
            "forbidden",
            Some(mk_safe_rule()),
        );
        let normal_rule_hotspot = make_hotspot_entry(
            r"%USERPROFILE%\AppData\Local\AppCache",
            600 * MIB,
            "allowed",
            Some(mk_safe_rule()),
        );

        // Verify both orderings: forbidden-overridden before normal, and normal before forbidden-overridden.
        for hotspots in [
            vec![
                forbidden_unmatched.clone(),
                overridden_rule_hotspot.clone(),
                normal_rule_hotspot.clone(),
            ],
            vec![
                normal_rule_hotspot,
                overridden_rule_hotspot,
                forbidden_unmatched,
            ],
        ] {
            let report = make_minimal_report(hotspots);
            let sarif = build_sarif_report(&report);
            let run = &sarif["runs"][0];
            let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
            let results = run["results"].as_array().unwrap();
            assert_eq!(results.len(), 3);
            assert_eq!(
                rules.len(),
                3,
                "expected 3 distinct SARIF rules (unmatched forbidden, rule, rule.forbidden): {rules:?}"
            );

            let find_rule = |id: &str| {
                rules
                    .iter()
                    .find(|r| r["id"].as_str() == Some(id))
                    .unwrap_or_else(|| panic!("missing SARIF rule '{id}' in {rules:?}"))
            };

            let r_unmatched_forbidden = find_rule("diskpulse.hotspot.forbidden");
            let short_text = r_unmatched_forbidden["shortDescription"]["text"]
                .as_str()
                .unwrap();
            assert!(
                !short_text.contains("尚未命中内置规则"),
                "diskpulse.hotspot.forbidden must not reuse unclassified description: {short_text}"
            );
            assert!(
                short_text.contains("黑名单") || short_text.contains("护栏"),
                "diskpulse.hotspot.forbidden must describe guardrail protection: {short_text}"
            );
            assert_eq!(
                r_unmatched_forbidden["properties"]["risk_hint"].as_str(),
                Some("forbidden")
            );
            assert_eq!(
                r_unmatched_forbidden["defaultConfiguration"]["level"].as_str(),
                Some("note")
            );

            let r_normal = find_rule("custom-app-cache");
            assert_eq!(r_normal["properties"]["risk_hint"].as_str(), Some("safe"));
            assert_eq!(
                r_normal["defaultConfiguration"]["level"].as_str(),
                Some("warning")
            );

            let r_overridden = find_rule("custom-app-cache.forbidden");
            assert_eq!(
                r_overridden["properties"]["risk_hint"].as_str(),
                Some("forbidden")
            );
            assert_eq!(
                r_overridden["defaultConfiguration"]["level"].as_str(),
                Some("note")
            );
            assert!(r_overridden["shortDescription"]["text"]
                .as_str()
                .unwrap()
                .contains("delete_policy=forbidden"));

            // Every result's `ruleIndex` must point cleanly to its matching rule entry.
            for res in results {
                let rid = res["ruleId"].as_str().unwrap();
                let ridx = res["ruleIndex"].as_u64().unwrap() as usize;
                assert_eq!(rules[ridx]["id"].as_str(), Some(rid));
                assert_eq!(
                    rules[ridx]["properties"]["risk_hint"].as_str(),
                    res["properties"]["risk_hint"].as_str(),
                    "rule driver risk_hint must agree with result risk_hint for '{rid}'"
                );
            }
        }
    }

    #[test]
    fn sarif_disambiguates_polymorphic_workspace_fingerprints_and_promotes_level_order_independently(
    ) {
        use crate::agent_inspect::RuleEvidenceDto;

        let mk_fp_hotspot = |path: &str, bytes: u64, name: &str, markers: Vec<&str>| {
            make_hotspot_entry(
                path,
                bytes,
                "allowed",
                Some(RuleEvidenceDto {
                    origin: json!({
                        "kind": "structural_fingerprint",
                        "fingerprint": "workspace_temp_and_caches"
                    }),
                    rule_id: None,
                    name: name.to_string(),
                    category: "dev".to_string(),
                    risk_hint: "migrate".to_string(),
                    explain_summary: Some(format!("{name} 摘要")),
                    explain_impact: Some(format!("{name} 影响")),
                    recommended_actions: Vec::new(),
                    command_examples: Vec::new(),
                    fingerprint_evidence: Some(json!({ "matched_markers": markers })),
                    orphan_evidence: None,
                    inherited_from: None,
                }),
            )
        };

        let unity_h = mk_fp_hotspot(
            r"D:\UnityGame\Library",
            2 * 1024 * MIB,
            "Unity 工程本地构建与导入缓存（Library 结构指纹）",
            vec!["Assets", "ProjectSettings", "Library/Artifacts"],
        );
        let wt_h = mk_fp_hotspot(
            r"D:\Repo\.worktrees",
            1500 * MIB,
            "Git Worktree 并行工作树容器（结构指纹）",
            vec![".worktrees"],
        );
        let pw_h = mk_fp_hotspot(
            r"D:\ms-playwright",
            1200 * MIB,
            "Playwright 多版本浏览器内核并存（结构指纹）",
            vec!["chromiumx2"],
        );
        let pdb_h = mk_fp_hotspot(
            r"D:\Mongo\mongod.pdb",
            300 * MIB,
            "超大调试符号文件（.pdb 结构指纹）",
            vec![".pdb"],
        );

        // Two findings sharing the same YAML rule_id: one small (`note`) and one large (`warning`)
        let mk_same_rule = |path: &str, bytes: u64| {
            make_hotspot_entry(
                path,
                bytes,
                "allowed",
                Some(RuleEvidenceDto {
                    origin: json!({ "kind": "yaml_rule", "rule_id": "dev-npm-cache" }),
                    rule_id: Some("dev-npm-cache".to_string()),
                    name: "npm 缓存".to_string(),
                    category: "dev".to_string(),
                    risk_hint: "safe".to_string(),
                    explain_summary: Some("npm cache".to_string()),
                    explain_impact: Some("rebuildable".to_string()),
                    recommended_actions: Vec::new(),
                    command_examples: Vec::new(),
                    fingerprint_evidence: None,
                    orphan_evidence: None,
                    inherited_from: None,
                }),
            )
        };

        for (small_first, hotspots) in [
            (
                true,
                vec![
                    mk_same_rule(r"D:\SmallNpm", 100 * MIB),
                    mk_same_rule(r"D:\BigNpm", 700 * MIB),
                    wt_h.clone(),
                    unity_h.clone(),
                    pw_h.clone(),
                    pdb_h.clone(),
                ],
            ),
            (
                false,
                vec![
                    mk_same_rule(r"D:\BigNpm", 700 * MIB),
                    mk_same_rule(r"D:\SmallNpm", 100 * MIB),
                    unity_h,
                    wt_h,
                    pdb_h,
                    pw_h,
                ],
            ),
        ] {
            let mut report = make_minimal_report(hotspots);
            // Also include a structural-fingerprint safe_cache item (`ChromiumElectronCache`)
            report
                .reclaim_opportunities
                .safe_cache_items
                .push(PreflightSafeCacheItem {
                    path: r"D:\MyElectronApp\GPUCache".to_string(),
                    rule_id: None,
                    rule_name: "Chromium / Electron 应用缓存（结构指纹）".to_string(),
                    category: "browser".to_string(),
                    origin: json!({
                        "kind": "structural_fingerprint",
                        "fingerprint": "chromium_electron_cache"
                    }),
                    allocated_bytes: 50 * MIB,
                    logical_bytes: 50 * MIB,
                    file_count: 20,
                    requires_elevation: false,
                    rule_children_only: false,
                    guard_children_only: false,
                    children_only: false,
                    explain_summary: Some("Chromium cache".to_string()),
                    explain_impact: Some("rebuildable".to_string()),
                    recommended_actions: Vec::new(),
                });

            let sarif = build_sarif_report(&report);
            let run = &sarif["runs"][0];
            let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
            let results = run["results"].as_array().unwrap();

            // Expect 6 distinct SARIF rules: 4 workspace_temp_and_caches subtypes + dev-npm-cache + chromium fp
            assert_eq!(
                rules.len(),
                6,
                "small_first={small_first} expected 6 distinct SARIF rules, got: {rules:?}"
            );
            let find_rule = |id: &str| {
                rules
                    .iter()
                    .find(|r| r["id"].as_str() == Some(id))
                    .unwrap_or_else(|| panic!("missing SARIF rule '{id}' in {rules:?}"))
            };

            assert!(find_rule(
                "diskpulse.structural_fingerprint.workspace_temp_and_caches.unity_library.dev.migrate"
            )["name"]
                .as_str()
                .unwrap()
                .contains("Unity"));
            assert!(find_rule(
                "diskpulse.structural_fingerprint.workspace_temp_and_caches.git_worktrees.dev.migrate"
            )["name"]
                .as_str()
                .unwrap()
                .contains("Worktree"));
            assert!(find_rule(
                "diskpulse.structural_fingerprint.workspace_temp_and_caches.playwright_multi_version.dev.migrate"
            )["name"]
                .as_str()
                .unwrap()
                .contains("Playwright"));
            assert!(find_rule(
                "diskpulse.structural_fingerprint.workspace_temp_and_caches.oversized_pdb.dev.migrate"
            )["name"]
                .as_str()
                .unwrap()
                .contains(".pdb"));
            assert_eq!(
                find_rule("diskpulse.structural_fingerprint.chromium_electron_cache.browser.safe")
                    ["properties"]["risk_hint"]
                    .as_str(),
                Some("safe")
            );
            assert_eq!(
                find_rule("dev-npm-cache")["defaultConfiguration"]["level"].as_str(),
                Some("warning"),
                "defaultConfiguration.level must promote monotonically to warning regardless of order (small_first={small_first})"
            );

            for res in results {
                let rid = res["ruleId"].as_str().unwrap();
                let ridx = res["ruleIndex"].as_u64().unwrap() as usize;
                assert_eq!(rules[ridx]["id"].as_str(), Some(rid));
            }
        }
    }

    #[test]
    fn non_snapshot_partial_total_used_does_not_mislabel_as_snapshot() {
        let mut report = make_minimal_report(Vec::new());
        report.source.is_pruned_snapshot = false;
        report.source.kind = "fallback_walk".to_string();
        report.tree_source = "fallback_walk".to_string();

        let md = render_markdown_health_card(&report);
        assert!(
            md.contains("- **已用空间**：120.00 GiB") && !md.contains("快照记录已用空间"),
            "non-snapshot partial report must not mislabel total_used as snapshot:\n{md}"
        );
        let tbl = render_table_report(&report);
        assert!(
            tbl.contains("  Used       : 120.00 GiB") && !tbl.contains("Used (snap):"),
            "non-snapshot partial table must not mislabel total_used as snapshot:\n{tbl}"
        );
    }
}
