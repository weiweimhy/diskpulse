use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use core_actions::{
    probe_config_adapter_with, ConfigAdapterId, ConfigAdapterProbeItem, ConfigRelocateAvailability,
    ConfigRelocateDeps, ConfigRelocateEnv, ConfigRelocateMechanism, MockEnvBroadcaster,
    MockLockInspector, MockProcessNameProbe, MockVolumeProbe, PathGuard, WindowsEnvRegistryStore,
};
use core_mft::NodeId;
use core_protocol::{compute_path_hash, normalize_path_for_hash, normalize_volume};
use core_rules::{
    AttributionConfidence, InstalledSoftwareEntity, MatchOrigin, RiskLevel, RuleAction,
    RuleCategory, SoftwareAttributionIndex, SoftwareInstallKind,
};
use serde::{Deserialize, Serialize};

use crate::config_relocate::{
    config_adapter_for_rule_id, resolve_config_adapter_for_software_group,
};
use crate::dto::{
    encode_path_hash, is_path_ignored, match_origin_kind, CommandError, IgnoredPathEntry,
    RiskStateDto,
};
pub use crate::dto::{EstimateConfidence, EstimatedReclaimRange, RecipeKind};
use crate::state::{CachedVolumeScan, DesktopState};

/// Default minimum total size (1 MiB) for a software group returned by `get_software_aggregation`.
pub const DEFAULT_MIN_SOFTWARE_BYTES: u64 = 1_048_576;

/// Canonical 8-domain display order aligned with Spec 04 §2.2.
pub const RULE_CATEGORY_ORDER: [RuleCategory; 8] = [
    RuleCategory::Ai,
    RuleCategory::Dev,
    RuleCategory::Office,
    RuleCategory::Social,
    RuleCategory::Entertainment,
    RuleCategory::Browser,
    RuleCategory::System,
    RuleCategory::Orphan,
];

/// Returns the canonical Chinese display label for each of the 8 scenario domains (Spec 04 §2.2).
pub const fn rule_category_label(category: RuleCategory) -> &'static str {
    match category {
        RuleCategory::Ai => "AI 与模型",
        RuleCategory::Dev => "开发工具",
        RuleCategory::Office => "办公与网盘",
        RuleCategory::Social => "社交协作",
        RuleCategory::Entertainment => "影音游戏",
        RuleCategory::Browser => "浏览器",
        RuleCategory::System => "系统与驱动",
        RuleCategory::Orphan => "孤儿残留",
    }
}

/// Sort mode for `get_software_aggregation` (Spec 04 §6.3, Spec 08 §3.4).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SoftwareSortBy {
    #[default]
    TotalDesc,
    ReclaimableDesc,
    /// Sort strictly by `safe_bytes` descending (never mixes in `command_bytes`).
    SafeCacheDesc,
    /// Sort strictly by `estimated_reclaim.min_bytes` descending; `None` always ranks after
    /// measured items and never falls back to `safe_bytes`.
    EstimatedReclaimDesc,
    MigrateDesc,
    NameAsc,
}

/// Semantic role of a single node entry inside an aggregated software group (Spec 04 §6.3).
///
/// Maps 1-to-1 to the 6 accounting buckets on [`SoftwareUsageGroupDto`]:
/// - `InstallBody` -> `install_bytes`
/// - `CacheSafe` -> `safe_bytes`
/// - `CommandTarget` -> `command_bytes`
/// - `DataMigrate` -> `migrate_bytes`
/// - `Protected` -> `forbidden_bytes`
/// - `AttributedData` -> `unknown_bytes`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SoftwareEntryRole {
    InstallBody,
    CacheSafe,
    CommandTarget,
    DataMigrate,
    Protected,
    AttributedData,
}

/// Per-category aggregate summary across the 8 scenario domains (Spec 04 §6.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwareCategorySummaryDto {
    pub category: RuleCategory,
    pub label: String,
    pub software_count: usize,
    pub total_bytes: u64,
    pub safe_bytes: u64,
    pub command_bytes: u64,
    pub migrate_bytes: u64,
}

/// Single directory/file entry aggregated under a [`SoftwareUsageGroupDto`] (Spec 04 §6.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwareUsageEntryDto {
    pub path_hash: String,
    pub name: String,
    pub full_path: String,
    pub is_dir: bool,
    pub allocated_bytes: u64,
    pub effective_bytes: u64,
    pub role: SoftwareEntryRole,
    pub risk_state: RiskStateDto,
    pub identity: String,
    pub origin_kind: String,
    pub action_labels: Vec<String>,
    pub is_nested_under_sibling: bool,
    #[serde(default)]
    pub is_ignored: bool,
}

/// High-level deterministic recommendation category for a software group
/// (Spec 08 §3.4 & §7.2, extended in Spec 09 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SoftwarePlanHintKind {
    SafeCache,
    DockerWslSlim,
    CommandSlim,
    ManualGuideOnly,
    InspectOnly,
    /// Executable config-aware relocation / Known Folder / MSIX native move (V1.7).
    NativeRelocate,
    /// Official OneDrive cloud placeholder dehydration (V1.7).
    CloudDehydrate,
    /// WeChat / QQ cold media cross-drive archiving (V1.7).
    ColdMediaArchive,
    /// Multi-version software family old-version quarantine cleanup (V1.7).
    OldVersionCleanup,
    /// Pending post-uninstall residue review session or high-confidence orphan leftovers (V1.8).
    UninstallResidueReview,
}

/// Deterministic recommendation summary attached to [`SoftwareUsageGroupDto`] (Spec 08 §3.4).
///
/// `target_bytes` is strictly the actionable/candidate volume (never an `estimated_reclaim`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwarePlanHintDto {
    pub hint_kind: SoftwarePlanHintKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipe_kind: Option<RecipeKind>,
    pub is_executable: bool,
    pub requires_confirmation: bool,
    pub target_bytes: u64,
    pub target_entry_count: usize,
    pub headline: String,
    pub action_label: String,
    pub detail: String,
    /// Optional V1.7 relocation adapter ID (e.g. `"cfg:ollama"`, `"cfg:pnpm"`, E5.3b).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter_id: Option<String>,
    /// Number of detected config/env precedence conflicts when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_count: Option<usize>,
}

/// Deduplicated per-software disk usage group combining install body, matched caches 🟢,
/// command targets 🟡, migrate targets 🟠, protected containers 🔴, and positively attributed
/// unrecognized directories 🟣 without double-counting (Spec 04 §6.1 & §6.3, Spec 08 §1.2 & §3.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwareUsageGroupDto {
    pub software_id: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    pub category: RuleCategory,
    pub is_installed: bool,
    pub install_kind: SoftwareInstallKind,
    pub total_bytes: u64,
    #[serde(default)]
    pub ignored_bytes: u64,
    pub install_bytes: u64,
    pub safe_bytes: u64,
    pub command_bytes: u64,
    pub migrate_bytes: u64,
    pub forbidden_bytes: u64,
    pub unknown_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_reclaim: Option<EstimatedReclaimRange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_plan_hint: Option<SoftwarePlanHintDto>,
    pub entry_count: usize,
    pub entries: Vec<SoftwareUsageEntryDto>,
}

/// Response payload returned by `get_software_aggregation` (Spec 04 §6.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwareAggregationResponse {
    pub volume: String,
    pub total_software_count: usize,
    pub aggregated_total_bytes: u64,
    pub total_safe_bytes: u64,
    pub total_command_bytes: u64,
    pub total_migrate_bytes: u64,
    pub unattributed_bytes: u64,
    pub category_summaries: Vec<SoftwareCategorySummaryDto>,
    pub items: Vec<SoftwareUsageGroupDto>,
}

/// Query arguments for `get_software_aggregation` (Spec 04 §6.3).
#[derive(Debug, Clone, Default)]
pub struct SoftwareAggregationRequest {
    pub volume: String,
    pub category: Option<RuleCategory>,
    pub query: Option<String>,
    pub sort_by: Option<SoftwareSortBy>,
    pub include_system: Option<bool>,
    pub min_total_bytes: Option<u64>,
}

/// Canonical software group identity resolved deterministically from a YAML rule hit (Spec 04 §6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSoftwareGroupSpec {
    pub canonical_key: String,
    pub display_name: String,
    pub publisher: Option<String>,
    pub category: RuleCategory,
    /// Compact alphanumeric lowercase aliases used to merge with [`InstalledSoftwareEntity`].
    pub match_aliases: &'static [&'static str],
    /// When `true`, also merges `publisher:<key>` container attributions sharing an alias
    /// (restricted to publisher-wide rule families such as JetBrains / Adobe).
    pub merge_publisher_container: bool,
}

impl DesktopState {
    /// Computes deduplicated per-software disk usage aggregation for a single scanned volume
    /// (normal privilege, zero UAC; Spec 04 §6).
    pub fn get_software_aggregation(
        &self,
        req: &SoftwareAggregationRequest,
    ) -> Result<SoftwareAggregationResponse, CommandError> {
        let canonical = normalize_volume(&req.volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;

        let cache = self
            .cached_scans()
            .read()
            .map_err(|_| CommandError::new("internal_error", "cached_scans lock poisoned"))?;
        let Some(cached) = cache.get(&canonical) else {
            return Err(CommandError::new(
                "not_scanned",
                format!("卷 {canonical} 尚未在当前会话扫描，请先执行扫描后再按软件聚合占用"),
            ));
        };

        let engine = self
            .rule_engine()
            .read()
            .map_err(|_| CommandError::new("internal_error", "rule_engine lock poisoned"))?;
        let ignored_paths = self.ignored_paths_snapshot();

        let mut response = aggregate_software_usage(
            &canonical,
            cached,
            engine.env(),
            engine.blacklist(),
            req,
            &ignored_paths,
        );

        // Enrich groups that have active `DataMigrate` bytes matching a V1.7 config-aware adapter
        // with read-only local config conflict & schema availability probing (normal-privilege UI,
        // zero PrivilegedBackend calls; E5.3b, Spec 09 §6).
        let guard = PathGuard::from_user_context(self.user_context());
        let cfg_env = ConfigRelocateEnv::from_user_context(self.user_context());
        let reg = WindowsEnvRegistryStore::current_user();
        let noop_broadcaster = MockEnvBroadcaster::default();
        let noop_locks = MockLockInspector::unlocked();
        let noop_vols = MockVolumeProbe::new(Vec::new());
        let noop_procs = MockProcessNameProbe::none();
        let cfg_deps = ConfigRelocateDeps::new(
            &guard,
            &cfg_env,
            self.data_dir().root.as_path(),
            &reg,
            &noop_broadcaster,
            &noop_locks,
            &noop_vols,
            &noop_procs,
        );
        let mut probe_cache: HashMap<ConfigAdapterId, Option<ConfigAdapterProbeItem>> =
            HashMap::new();
        let active_uninstalls = self.active_uninstall_sessions_by_software_id();
        for group in &mut response.items {
            if let Some(sess) = active_uninstalls.get(&group.software_id) {
                let is_ready = sess.status == core_actions::UninstallSessionStatus::ResidueReady;
                group.recommended_plan_hint = Some(SoftwarePlanHintDto {
                    hint_kind: SoftwarePlanHintKind::UninstallResidueReview,
                    recipe_kind: is_ready.then_some(RecipeKind::UninstallResidueReclaim),
                    is_executable: is_ready,
                    requires_confirmation: false,
                    target_bytes: group.total_bytes,
                    target_entry_count: group.entry_count,
                    headline: if is_ready {
                        "已检测到卸载残留，可隔离回收".to_string()
                    } else {
                        "官方卸载追踪中，待确认并扫描残留".to_string()
                    },
                    action_label: if is_ready {
                        "审查并隔离残留".to_string()
                    } else {
                        "扫描卸载残留".to_string()
                    },
                    detail: if is_ready {
                        "已完成卸载确认并完成共享厂商保护审查，所有残留仅移入双模式诚实隔离区（7 天可恢复）。"
                            .to_string()
                    } else {
                        "完成系统官方卸载后，点击扫描残留以验证卸载并检查可安全隔离的残留目录。"
                            .to_string()
                    },
                    adapter_id: Some(format!("uninstall_session:{}", sess.session_id)),
                    conflict_count: None,
                });
                continue;
            }
            if group.safe_bytes == 0 && group.command_bytes == 0 && group.migrate_bytes > 0 {
                let adapter = resolve_group_config_adapter(group, cached);
                if let Some(adp) = adapter {
                    let probed = probe_cache
                        .entry(adp)
                        .or_insert_with(|| probe_config_adapter_with(adp, &cfg_deps).ok())
                        .as_ref();
                    group.recommended_plan_hint =
                        derive_recommended_plan_hint_with_config(group, Some(adp), probed);
                }
            }
        }

        Ok(response)
    }
}

/// Metadata accumulated for a software group prior to entry materialization.
#[derive(Debug, Clone)]
struct GroupMetadata {
    software_id: String,
    display_name: String,
    publisher: Option<String>,
    category: RuleCategory,
    category_is_authoritative: bool,
    is_installed: bool,
    install_kind: SoftwareInstallKind,
}

/// Single claimed node (strictly at most one owner per [`NodeId`]).
#[derive(Debug, Clone)]
struct ClaimedNode {
    software_id: String,
    name: String,
    full_path: String,
    is_dir: bool,
    allocated_bytes: u64,
    role: SoftwareEntryRole,
    risk_state: RiskStateDto,
    identity: String,
    origin_kind: String,
    action_labels: Vec<String>,
}

/// Core pure aggregation function enforcing all 3 anti-double-count invariants (Spec 04 §6.1):
/// 1. Single node -> single `software_id`.
/// 2. Intra-group & cross-group minimal ancestor deduplication (`is_nested_under_sibling` +
///    bottom-up `effective_bytes` subtraction on the claimed ancestor-descendant graph).
/// 3. Strict bucket & ignore conservation (Spec 04 §6.1, Spec 08 §3.4):
///    - `group.total_bytes == install + safe + command + migrate + forbidden + unknown`
///    - `group.total_bytes + group.ignored_bytes` equals the group's deduplicated pre-ignore total
///    - `Σ items.total_bytes == aggregated_total_bytes <= volume.file_allocated`
///    - `unattributed_bytes == volume.file_allocated.saturating_sub(aggregated_total_bytes)`
pub(crate) fn aggregate_software_usage(
    canonical_volume: &str,
    cached: &CachedVolumeScan,
    env: &core_rules::EnvContext,
    blacklist: &core_rules::ProtectedBlacklist,
    req: &SoftwareAggregationRequest,
    ignored_paths: &[IgnoredPathEntry],
) -> SoftwareAggregationResponse {
    let software_index = cached.software_index.as_ref();
    let entity_alias_lookup = build_entity_alias_lookup(software_index);
    let mut canonical_to_entity: HashMap<String, String> = HashMap::new();
    let mut publisher_container_to_group: HashMap<String, String> = HashMap::new();

    let mut groups_meta: HashMap<String, GroupMetadata> = HashMap::new();
    let mut claimed: HashMap<NodeId, ClaimedNode> = HashMap::new();

    // Helper: register or enrich group metadata.
    let register_group = |groups: &mut HashMap<String, GroupMetadata>, meta: GroupMetadata| {
        groups
            .entry(meta.software_id.clone())
            .and_modify(|existing| {
                if !existing.category_is_authoritative && meta.category_is_authoritative {
                    existing.category = meta.category;
                    existing.category_is_authoritative = true;
                }
                if existing.publisher.is_none() && meta.publisher.is_some() {
                    existing.publisher = meta.publisher.clone();
                }
                if !existing.is_installed && meta.is_installed {
                    existing.is_installed = true;
                    existing.install_kind = meta.install_kind;
                }
            })
            .or_insert(meta);
    };

    // -------------------------------------------------------------------------
    // Phase 1: Claim YAML rule matches (highest priority; Spec 04 §6.1.1)
    // -------------------------------------------------------------------------
    if let Some(cls) = cached.classification.as_ref() {
        for item in &cls.items {
            let MatchOrigin::YamlRule { rule_id, .. } = &item.origin else {
                continue;
            };
            let Some(node) = cached.tree.get(item.node_id) else {
                continue;
            };
            if node.is_name_surrogate_reparse() {
                continue;
            }
            if claimed.contains_key(&item.node_id) {
                continue;
            }

            let spec = resolve_rule_software_group(rule_id, &item.name, item.category, &item.path);
            let matched_entity = resolve_bound_entity(
                &spec,
                software_index,
                &entity_alias_lookup,
                &mut canonical_to_entity,
            );

            let (software_id, display_name, publisher, is_installed, install_kind) =
                if let Some(entity) = matched_entity {
                    (
                        entity.software_id.clone(),
                        spec.display_name.clone(),
                        entity.publisher.clone().or(spec.publisher.clone()),
                        true,
                        entity.install_kind,
                    )
                } else {
                    let is_sys = spec.category == RuleCategory::System;
                    (
                        format!("rule:{}", spec.canonical_key),
                        spec.display_name.clone(),
                        spec.publisher.clone(),
                        is_sys,
                        if is_sys {
                            SoftwareInstallKind::System
                        } else {
                            SoftwareInstallKind::RuleOnly
                        },
                    )
                };

            if spec.merge_publisher_container {
                for &alias in spec.match_aliases {
                    publisher_container_to_group
                        .entry(format!("publisher:{alias}"))
                        .or_insert_with(|| software_id.clone());
                }
            }

            register_group(
                &mut groups_meta,
                GroupMetadata {
                    software_id: software_id.clone(),
                    display_name,
                    publisher,
                    category: spec.category,
                    category_is_authoritative: true,
                    is_installed,
                    install_kind,
                },
            );

            let role = risk_level_to_role(item.risk_level);
            claimed.insert(
                item.node_id,
                ClaimedNode {
                    software_id,
                    name: node.name.clone(),
                    full_path: item.path.clone(),
                    is_dir: node.is_dir,
                    allocated_bytes: node.allocated_bytes,
                    role,
                    risk_state: RiskStateDto::from(item.risk_level),
                    identity: item.name.clone(),
                    origin_kind: match_origin_kind(&item.origin).to_string(),
                    action_labels: collect_action_labels(&item.actions),
                },
            );
        }

        // ---------------------------------------------------------------------
        // Phase 2: Claim Structural Fingerprint matches
        // ---------------------------------------------------------------------
        for item in &cls.items {
            let MatchOrigin::StructuralFingerprint { .. } = &item.origin else {
                continue;
            };
            let Some(node) = cached.tree.get(item.node_id) else {
                continue;
            };
            if node.is_name_surrogate_reparse() || claimed.contains_key(&item.node_id) {
                continue;
            }

            // Try to link fingerprint hit to an installed software via its path or parent container.
            let linked_attr = find_installed_attribution_for_path(software_index, &item.path, env);

            let (software_id, display_name, publisher, category, is_installed, install_kind) =
                if let Some(attr) = linked_attr {
                    let resolved_id = publisher_container_to_group
                        .get(&attr.software_id)
                        .cloned()
                        .unwrap_or_else(|| attr.software_id.clone());
                    let cat = software_index
                        .get_entity(&resolved_id)
                        .map(|e| e.inferred_category)
                        .unwrap_or(item.category);
                    (
                        resolved_id,
                        attr.display_name,
                        attr.publisher,
                        cat,
                        true,
                        attr.source_kind,
                    )
                } else {
                    let (slug, label) = derive_fingerprint_software_group(&item.path, &item.name);
                    (
                        format!("rule:fp-{slug}"),
                        label,
                        None,
                        item.category,
                        false,
                        SoftwareInstallKind::RuleOnly,
                    )
                };

            register_group(
                &mut groups_meta,
                GroupMetadata {
                    software_id: software_id.clone(),
                    display_name,
                    publisher,
                    category,
                    category_is_authoritative: false,
                    is_installed,
                    install_kind,
                },
            );

            claimed.insert(
                item.node_id,
                ClaimedNode {
                    software_id,
                    name: node.name.clone(),
                    full_path: item.path.clone(),
                    is_dir: node.is_dir,
                    allocated_bytes: node.allocated_bytes,
                    role: risk_level_to_role(item.risk_level),
                    risk_state: RiskStateDto::from(item.risk_level),
                    identity: item.name.clone(),
                    origin_kind: match_origin_kind(&item.origin).to_string(),
                    action_labels: collect_action_labels(&item.actions),
                },
            );
        }
    }

    // -------------------------------------------------------------------------
    // Phase 3: Claim ExactPath installed bodies & Appx containers
    // -------------------------------------------------------------------------
    // 3a. Direct `ExactPath` entries from `attributions_by_node` (deterministic sorted order).
    let mut attr_entries: Vec<(NodeId, &core_rules::SoftwareAttribution)> = cached
        .attributions_by_node
        .iter()
        .map(|(&nid, attr)| (nid, attr))
        .collect();
    attr_entries.sort_unstable_by_key(|(nid, _)| *nid);

    for (node_id, attr) in &attr_entries {
        if attr.confidence != AttributionConfidence::ExactPath {
            continue;
        }
        claim_attributed_node(
            *node_id,
            attr,
            cached,
            blacklist,
            software_index,
            &publisher_container_to_group,
            &mut groups_meta,
            &mut claimed,
        );
    }

    // 3b. Any installed entity `install_dirs` present on this volume that were not already claimed.
    for entity in software_index.entities() {
        for install_dir in &entity.install_dirs {
            let hash = compute_path_hash(install_dir);
            let Some(&node_id) = cached.dir_hash_index.get(&hash) else {
                continue;
            };
            if claimed.contains_key(&node_id) {
                continue;
            }
            let Some(node) = cached.tree.get(node_id) else {
                continue;
            };
            if !node.is_dir || node.is_meta || node.is_name_surrogate_reparse() {
                continue;
            }
            let full_path = cached.tree.full_path(node_id);
            if blacklist
                .classify_structural_container(&full_path)
                .is_some()
            {
                continue;
            }
            let is_protected = blacklist.check_delete_forbidden(&full_path).is_some();
            let (role, risk_state) = if is_protected {
                (SoftwareEntryRole::Protected, RiskStateDto::Forbidden)
            } else {
                (SoftwareEntryRole::InstallBody, RiskStateDto::Unknown)
            };

            register_group(
                &mut groups_meta,
                GroupMetadata {
                    software_id: entity.software_id.clone(),
                    display_name: entity.display_name.clone(),
                    publisher: entity.publisher.clone(),
                    category: entity.inferred_category,
                    category_is_authoritative: false,
                    is_installed: true,
                    install_kind: entity.install_kind,
                },
            );

            claimed.insert(
                node_id,
                ClaimedNode {
                    software_id: entity.software_id.clone(),
                    name: node.name.clone(),
                    full_path,
                    is_dir: true,
                    allocated_bytes: node.allocated_bytes,
                    role,
                    risk_state,
                    identity: format!("{} 安装目录", entity.display_name),
                    origin_kind: "installed_software".to_string(),
                    action_labels: Vec::new(),
                },
            );
        }
    }

    // -------------------------------------------------------------------------
    // Phase 4: Claim StrongName & PublisherContainer attributions
    // -------------------------------------------------------------------------
    for (node_id, attr) in &attr_entries {
        if attr.confidence == AttributionConfidence::ExactPath {
            continue;
        }
        claim_attributed_node(
            *node_id,
            attr,
            cached,
            blacklist,
            software_index,
            &publisher_container_to_group,
            &mut groups_meta,
            &mut claimed,
        );
    }

    // -------------------------------------------------------------------------
    // Phase 5: Claim Orphan Leftover entries (`orphan:<folder>`)
    // -------------------------------------------------------------------------
    if let Some(cls) = cached.classification.as_ref() {
        for item in &cls.items {
            let MatchOrigin::OrphanLeftover { .. } = &item.origin else {
                continue;
            };
            let Some(node) = cached.tree.get(item.node_id) else {
                continue;
            };
            if node.is_name_surrogate_reparse() || claimed.contains_key(&item.node_id) {
                continue;
            }

            let folder_slug = sanitize_id_slug(&node.name);
            let software_id = if folder_slug.is_empty() {
                format!("orphan:{}", sanitize_id_slug(&item.name))
            } else {
                format!("orphan:{folder_slug}")
            };
            let display_name = item.name.clone();

            register_group(
                &mut groups_meta,
                GroupMetadata {
                    software_id: software_id.clone(),
                    display_name,
                    publisher: None,
                    category: RuleCategory::Orphan,
                    category_is_authoritative: true,
                    is_installed: false,
                    install_kind: SoftwareInstallKind::RuleOnly,
                },
            );

            claimed.insert(
                item.node_id,
                ClaimedNode {
                    software_id,
                    name: node.name.clone(),
                    full_path: item.path.clone(),
                    is_dir: node.is_dir,
                    allocated_bytes: node.allocated_bytes,
                    role: risk_level_to_role(item.risk_level),
                    risk_state: RiskStateDto::from(item.risk_level),
                    identity: item.name.clone(),
                    origin_kind: match_origin_kind(&item.origin).to_string(),
                    action_labels: collect_action_labels(&item.actions),
                },
            );
        }
    }

    // -------------------------------------------------------------------------
    // Phase 6: Global & Intra-Group Ancestor-Descendant Deduplication
    // -------------------------------------------------------------------------
    // For each claimed node `u`, walk `tree.parent` upward to locate:
    // - `nearest_claimed_ancestor`: nearest strict ancestor in `claimed` (any software)
    // - `is_nested_under_sibling`: whether any strict ancestor in `claimed` has the same `software_id`
    let mut child_claimed_bytes: HashMap<NodeId, u64> = HashMap::new();
    let mut nested_under_sibling: HashMap<NodeId, bool> = HashMap::with_capacity(claimed.len());
    let mut nearest_claimed_ancestor: HashMap<NodeId, Option<NodeId>> =
        HashMap::with_capacity(claimed.len());

    for (&node_id, cnode) in &claimed {
        let mut nearest_anc: Option<NodeId> = None;
        let mut has_same_group_anc = false;
        let mut cur = cached.tree.get(node_id).and_then(|n| n.parent);
        let mut depth_guard = 0usize;

        while let Some(anc_id) = cur {
            depth_guard += 1;
            if depth_guard > 512 {
                break;
            }
            if let Some(anc_claimed) = claimed.get(&anc_id) {
                if nearest_anc.is_none() {
                    nearest_anc = Some(anc_id);
                }
                if anc_claimed.software_id == cnode.software_id {
                    has_same_group_anc = true;
                    break;
                }
            }
            cur = cached.tree.get(anc_id).and_then(|n| n.parent);
        }

        nested_under_sibling.insert(node_id, has_same_group_anc);
        nearest_claimed_ancestor.insert(node_id, nearest_anc);
        if let Some(anc_id) = nearest_anc {
            let entry = child_claimed_bytes.entry(anc_id).or_insert(0);
            *entry = entry.saturating_add(cnode.allocated_bytes);
        }
    }

    let claimed_is_ignored: HashMap<NodeId, bool> = claimed
        .iter()
        .map(|(&nid, cnode)| (nid, is_path_ignored(&cnode.full_path, ignored_paths)))
        .collect();
    let unattributed_ignored_by_node = compute_unattributed_ignored_subtrees(
        cached,
        &claimed,
        &claimed_is_ignored,
        &nearest_claimed_ancestor,
        ignored_paths,
    );

    // -------------------------------------------------------------------------
    // Phase 7: Materialize SoftwareUsageGroupDto with strict bucket conservation
    // -------------------------------------------------------------------------
    let mut entries_by_group: HashMap<String, Vec<SoftwareUsageEntryDto>> = HashMap::new();
    let mut unattr_ignored_by_group: HashMap<String, u64> = HashMap::new();

    for (&node_id, cnode) in &claimed {
        let sub_claimed = child_claimed_bytes.get(&node_id).copied().unwrap_or(0);
        let raw_effective = cnode.allocated_bytes.saturating_sub(sub_claimed);
        let is_ignored = claimed_is_ignored.get(&node_id).copied().unwrap_or(false);
        let effective_bytes = if is_ignored {
            raw_effective
        } else {
            let unattr_ignored = unattributed_ignored_by_node
                .get(&node_id)
                .copied()
                .unwrap_or(0)
                .min(raw_effective);
            if unattr_ignored > 0 {
                let entry = unattr_ignored_by_group
                    .entry(cnode.software_id.clone())
                    .or_insert(0);
                *entry = entry.saturating_add(unattr_ignored);
            }
            raw_effective.saturating_sub(unattr_ignored)
        };
        let path_hash = encode_path_hash(compute_path_hash(&cnode.full_path));
        let is_nested = nested_under_sibling.get(&node_id).copied().unwrap_or(false);

        entries_by_group
            .entry(cnode.software_id.clone())
            .or_default()
            .push(SoftwareUsageEntryDto {
                path_hash,
                name: cnode.name.clone(),
                full_path: cnode.full_path.clone(),
                is_dir: cnode.is_dir,
                allocated_bytes: cnode.allocated_bytes,
                effective_bytes,
                role: cnode.role,
                risk_state: cnode.risk_state,
                identity: cnode.identity.clone(),
                origin_kind: cnode.origin_kind.clone(),
                action_labels: cnode.action_labels.clone(),
                is_nested_under_sibling: is_nested,
                is_ignored,
            });
    }

    let include_system = req.include_system.unwrap_or(true);
    let min_total_bytes = req.min_total_bytes.unwrap_or(DEFAULT_MIN_SOFTWARE_BYTES);
    let query_lower = req
        .query
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase);
    let sort_by = req.sort_by.unwrap_or_default();

    let mut all_eligible_groups: Vec<SoftwareUsageGroupDto> =
        Vec::with_capacity(entries_by_group.len());

    for (software_id, mut entries) in entries_by_group {
        let Some(meta) = groups_meta.get(&software_id) else {
            continue;
        };

        // Sort entries deterministically: effective_bytes DESC -> allocated_bytes DESC -> path ASC.
        entries.sort_by(|a, b| {
            b.effective_bytes
                .cmp(&a.effective_bytes)
                .then_with(|| b.allocated_bytes.cmp(&a.allocated_bytes))
                .then_with(|| a.full_path.to_lowercase().cmp(&b.full_path.to_lowercase()))
        });

        let mut ignored_bytes: u64 = unattr_ignored_by_group
            .get(&software_id)
            .copied()
            .unwrap_or(0);
        let mut install_bytes: u64 = 0;
        let mut safe_bytes: u64 = 0;
        let mut command_bytes: u64 = 0;
        let mut migrate_bytes: u64 = 0;
        let mut forbidden_bytes: u64 = 0;
        let mut unknown_bytes: u64 = 0;

        for e in &entries {
            if e.is_ignored {
                ignored_bytes = ignored_bytes.saturating_add(e.effective_bytes);
                continue;
            }
            match e.role {
                SoftwareEntryRole::InstallBody => {
                    install_bytes = install_bytes.saturating_add(e.effective_bytes);
                }
                SoftwareEntryRole::CacheSafe => {
                    safe_bytes = safe_bytes.saturating_add(e.effective_bytes);
                }
                SoftwareEntryRole::CommandTarget => {
                    command_bytes = command_bytes.saturating_add(e.effective_bytes);
                }
                SoftwareEntryRole::DataMigrate => {
                    migrate_bytes = migrate_bytes.saturating_add(e.effective_bytes);
                }
                SoftwareEntryRole::Protected => {
                    forbidden_bytes = forbidden_bytes.saturating_add(e.effective_bytes);
                }
                SoftwareEntryRole::AttributedData => {
                    unknown_bytes = unknown_bytes.saturating_add(e.effective_bytes);
                }
            }
        }

        let total_bytes = install_bytes
            .saturating_add(safe_bytes)
            .saturating_add(command_bytes)
            .saturating_add(migrate_bytes)
            .saturating_add(forbidden_bytes)
            .saturating_add(unknown_bytes);

        if !include_system && meta.category == RuleCategory::System {
            continue;
        }
        if total_bytes < min_total_bytes {
            continue;
        }
        if let Some(ref q) = query_lower {
            if !group_matches_query(meta, &entries, q) {
                continue;
            }
        }

        let entry_count = entries.len();
        let mut group = SoftwareUsageGroupDto {
            software_id,
            display_name: meta.display_name.clone(),
            publisher: meta.publisher.clone(),
            category: meta.category,
            is_installed: meta.is_installed,
            install_kind: meta.install_kind,
            total_bytes,
            ignored_bytes,
            install_bytes,
            safe_bytes,
            command_bytes,
            migrate_bytes,
            forbidden_bytes,
            unknown_bytes,
            // Aggregation never synthesizes an estimate from `total_bytes` or `safe_bytes`
            // (Spec 08 §1.2); measured reclaim ranges are populated only by explicit measurement/plan preview.
            estimated_reclaim: None,
            recommended_plan_hint: None,
            entry_count,
            entries,
        };
        group.recommended_plan_hint = derive_recommended_plan_hint(&group);
        all_eligible_groups.push(group);
    }

    // Build 8-domain category summaries across all groups passing `include_system`/`min_total_bytes`/`query`
    // BEFORE applying the `category` filter, so UI domain tabs always keep accurate per-domain totals.
    let mut summary_map: HashMap<RuleCategory, SoftwareCategorySummaryDto> = RULE_CATEGORY_ORDER
        .iter()
        .map(|&cat| {
            (
                cat,
                SoftwareCategorySummaryDto {
                    category: cat,
                    label: rule_category_label(cat).to_string(),
                    software_count: 0,
                    total_bytes: 0,
                    safe_bytes: 0,
                    command_bytes: 0,
                    migrate_bytes: 0,
                },
            )
        })
        .collect();

    for g in &all_eligible_groups {
        if let Some(s) = summary_map.get_mut(&g.category) {
            s.software_count += 1;
            s.total_bytes = s.total_bytes.saturating_add(g.total_bytes);
            s.safe_bytes = s.safe_bytes.saturating_add(g.safe_bytes);
            s.command_bytes = s.command_bytes.saturating_add(g.command_bytes);
            s.migrate_bytes = s.migrate_bytes.saturating_add(g.migrate_bytes);
        }
    }

    let category_summaries: Vec<SoftwareCategorySummaryDto> = RULE_CATEGORY_ORDER
        .iter()
        .filter_map(|cat| summary_map.remove(cat))
        .collect();

    // Apply optional category filter.
    let mut items: Vec<SoftwareUsageGroupDto> = if let Some(cat_filter) = req.category {
        all_eligible_groups
            .into_iter()
            .filter(|g| g.category == cat_filter)
            .collect()
    } else {
        all_eligible_groups
    };

    // Deterministic sort according to `sort_by`.
    items.sort_by(|a, b| compare_software_groups(a, b, sort_by));

    let aggregated_total_bytes = items
        .iter()
        .fold(0u64, |acc, g| acc.saturating_add(g.total_bytes));
    let total_safe_bytes = items
        .iter()
        .fold(0u64, |acc, g| acc.saturating_add(g.safe_bytes));
    let total_command_bytes = items
        .iter()
        .fold(0u64, |acc, g| acc.saturating_add(g.command_bytes));
    let total_migrate_bytes = items
        .iter()
        .fold(0u64, |acc, g| acc.saturating_add(g.migrate_bytes));

    let file_allocated = cached.summary.file_allocated;
    let unattributed_bytes = file_allocated.saturating_sub(aggregated_total_bytes);

    SoftwareAggregationResponse {
        volume: canonical_volume.to_string(),
        total_software_count: items.len(),
        aggregated_total_bytes,
        total_safe_bytes,
        total_command_bytes,
        total_migrate_bytes,
        unattributed_bytes,
        category_summaries,
        items,
    }
}

#[allow(clippy::too_many_arguments)]
fn claim_attributed_node(
    node_id: NodeId,
    attr: &core_rules::SoftwareAttribution,
    cached: &CachedVolumeScan,
    blacklist: &core_rules::ProtectedBlacklist,
    software_index: &SoftwareAttributionIndex,
    publisher_container_to_group: &HashMap<String, String>,
    groups_meta: &mut HashMap<String, GroupMetadata>,
    claimed: &mut HashMap<NodeId, ClaimedNode>,
) {
    if claimed.contains_key(&node_id) {
        return;
    }
    let Some(node) = cached.tree.get(node_id) else {
        return;
    };
    if node.is_name_surrogate_reparse() {
        return;
    }

    let full_path = cached.tree.full_path(node_id);
    let is_protected = blacklist.check_delete_forbidden(&full_path).is_some();

    let (role, risk_state, identity) = if is_protected {
        (
            SoftwareEntryRole::Protected,
            RiskStateDto::Forbidden,
            format!("{} 受保护应用容器", attr.display_name),
        )
    } else if attr.confidence == AttributionConfidence::ExactPath {
        (
            SoftwareEntryRole::InstallBody,
            RiskStateDto::Unknown,
            format!("{} 安装目录", attr.display_name),
        )
    } else {
        (
            SoftwareEntryRole::AttributedData,
            RiskStateDto::Unknown,
            format!("{} 关联数据目录", attr.display_name),
        )
    };

    let software_id = publisher_container_to_group
        .get(&attr.software_id)
        .cloned()
        .unwrap_or_else(|| attr.software_id.clone());

    let category = software_index
        .get_entity(&software_id)
        .map(|e| e.inferred_category)
        .unwrap_or_else(|| {
            infer_category_from_attribution(
                &attr.display_name,
                attr.publisher.as_deref(),
                attr.source_kind,
            )
        });

    groups_meta
        .entry(software_id.clone())
        .and_modify(|existing| {
            if existing.publisher.is_none() && attr.publisher.is_some() {
                existing.publisher = attr.publisher.clone();
            }
            if !existing.is_installed {
                existing.is_installed = true;
                existing.install_kind = attr.source_kind;
            }
        })
        .or_insert_with(|| GroupMetadata {
            software_id: software_id.clone(),
            display_name: attr.display_name.clone(),
            publisher: attr.publisher.clone(),
            category,
            category_is_authoritative: false,
            is_installed: true,
            install_kind: attr.source_kind,
        });

    claimed.insert(
        node_id,
        ClaimedNode {
            software_id,
            name: node.name.clone(),
            full_path,
            is_dir: node.is_dir,
            allocated_bytes: node.allocated_bytes,
            role,
            risk_state,
            identity,
            origin_kind: "installed_software".to_string(),
            action_labels: Vec::new(),
        },
    );
}

/// Computes, for every non-ignored claimed node `u`, the net physical bytes inside `u`'s
/// exclusively owned subtree covered by ignored paths that have no independent claimed node
/// between `u` and the ignored root (Spec 08 §3.4).
///
/// Keeps only minimal (outermost) ignored roots resolved in `cached.tree` so duplicates, nested
/// ignored paths, and string-prefix-sharing siblings (e.g. `app` vs `app-old` vs `app\sub`) never
/// double-deduct or false-match. When a claimed node `v` sits strictly inside an unattributed
/// ignored root `ig` whose nearest strict claimed ancestor is `u`, `v.allocated_bytes` is
/// subtracted from `ig.allocated_bytes` so `v` is not deducted from `u` twice.
fn compute_unattributed_ignored_subtrees(
    cached: &CachedVolumeScan,
    claimed: &HashMap<NodeId, ClaimedNode>,
    claimed_is_ignored: &HashMap<NodeId, bool>,
    nearest_claimed_ancestor: &HashMap<NodeId, Option<NodeId>>,
    ignored_paths: &[IgnoredPathEntry],
) -> HashMap<NodeId, u64> {
    if ignored_paths.is_empty() || claimed.is_empty() {
        return HashMap::new();
    }

    let mut seen_norm: HashSet<&str> = HashSet::with_capacity(ignored_paths.len());
    let mut resolved_ignored: HashSet<NodeId> = HashSet::with_capacity(ignored_paths.len());

    for entry in ignored_paths {
        let norm = entry.normalized_path.as_str();
        if norm.is_empty() || !seen_norm.insert(norm) {
            continue;
        }
        let hash = compute_path_hash(norm);
        let node_id = cached
            .dir_hash_index
            .get(&hash)
            .copied()
            .filter(|&nid| normalize_path_for_hash(&cached.tree.full_path(nid)) == norm)
            .or_else(|| cached.tree.find_by_path(norm));
        if let Some(nid) = node_id {
            resolved_ignored.insert(nid);
        }
    }

    if resolved_ignored.is_empty() {
        return HashMap::new();
    }

    let mut unclaimed_ignored_owner: HashMap<NodeId, NodeId> = HashMap::new();

    for &ig_nid in &resolved_ignored {
        if claimed.contains_key(&ig_nid) {
            continue;
        }
        let Some(ig_node) = cached.tree.get(ig_nid) else {
            continue;
        };
        if ig_node.is_name_surrogate_reparse() || ig_node.allocated_bytes == 0 {
            continue;
        }

        let mut covered_by_ignored_anc = false;
        let mut nearest_claimed_anc: Option<NodeId> = None;
        let mut cur = ig_node.parent;
        let mut depth_guard = 0usize;

        while let Some(anc_id) = cur {
            depth_guard += 1;
            if depth_guard > 512 {
                break;
            }
            if resolved_ignored.contains(&anc_id) {
                covered_by_ignored_anc = true;
                break;
            }
            if nearest_claimed_anc.is_none() && claimed.contains_key(&anc_id) {
                nearest_claimed_anc = Some(anc_id);
            }
            cur = cached.tree.get(anc_id).and_then(|n| n.parent);
        }

        if covered_by_ignored_anc {
            continue;
        }
        let Some(owner_u) = nearest_claimed_anc else {
            continue;
        };
        if claimed_is_ignored.get(&owner_u).copied().unwrap_or(false) {
            continue;
        }
        unclaimed_ignored_owner.insert(ig_nid, owner_u);
    }

    if unclaimed_ignored_owner.is_empty() {
        return HashMap::new();
    }

    let owner_set: HashSet<NodeId> = unclaimed_ignored_owner.values().copied().collect();
    let mut claimed_inside_ignored: HashMap<NodeId, u64> = HashMap::new();

    for (&v_id, v_node) in claimed {
        let Some(Some(v_anc)) = nearest_claimed_ancestor.get(&v_id).copied() else {
            continue;
        };
        if !owner_set.contains(&v_anc) {
            continue;
        }
        let mut cur = cached.tree.get(v_id).and_then(|n| n.parent);
        let mut depth_guard = 0usize;
        while let Some(anc_id) = cur {
            if anc_id == v_anc {
                break;
            }
            depth_guard += 1;
            if depth_guard > 512 {
                break;
            }
            if unclaimed_ignored_owner.contains_key(&anc_id) {
                let entry = claimed_inside_ignored.entry(anc_id).or_insert(0);
                *entry = entry.saturating_add(v_node.allocated_bytes);
                break;
            }
            cur = cached.tree.get(anc_id).and_then(|n| n.parent);
        }
    }

    let mut result: HashMap<NodeId, u64> = HashMap::new();
    for (ig_nid, owner_u) in unclaimed_ignored_owner {
        let ig_alloc = cached
            .tree
            .get(ig_nid)
            .map(|n| n.allocated_bytes)
            .unwrap_or(0);
        let sub_claimed = claimed_inside_ignored.get(&ig_nid).copied().unwrap_or(0);
        let net_ignored = ig_alloc.saturating_sub(sub_claimed);
        if net_ignored > 0 {
            let entry = result.entry(owner_u).or_insert(0);
            *entry = entry.saturating_add(net_ignored);
        }
    }

    result
}

fn is_docker_or_wsl_group(software_id: &str, display_name: &str) -> bool {
    let id_lower = software_id.to_ascii_lowercase();
    if matches!(id_lower.as_str(), "rule:docker-desktop" | "rule:wsl2")
        || id_lower.contains("docker-desktop")
        || id_lower.contains("dockerdesktop")
        || id_lower.contains("windowssubsystemforlinux")
    {
        return true;
    }
    let dn = compact_alnum(display_name);
    dn == "wsl"
        || dn.starts_with("wsl2")
        || dn.contains("dockerdesktop")
        || dn.contains("windowssubsystemforlinux")
}

/// Resolves the best matching V1.7 [`ConfigAdapterId`] for a software group, preferring exact
/// YAML `rule_id` classification hits on active `DataMigrate` entries before falling back to
/// deterministic `software_id` / path matching.
fn resolve_group_config_adapter(
    group: &SoftwareUsageGroupDto,
    cached: &CachedVolumeScan,
) -> Option<ConfigAdapterId> {
    if let Some(cls) = cached.classification.as_ref() {
        for entry in &group.entries {
            if entry.is_ignored
                || entry.role != SoftwareEntryRole::DataMigrate
                || entry.effective_bytes == 0
            {
                continue;
            }
            let norm = normalize_path_for_hash(&entry.full_path);
            if let Some(&idx) = cached.class_by_norm_path.get(&norm) {
                if let Some(item) = cls.items.get(idx) {
                    if let MatchOrigin::YamlRule { ref rule_id, .. } = item.origin {
                        if let Some(adapter) = config_adapter_for_rule_id(rule_id) {
                            return Some(adapter);
                        }
                    }
                }
            }
        }
    }
    resolve_config_adapter_for_software_group(group)
}

/// Deterministically derives the primary recommendation hint for a [`SoftwareUsageGroupDto`]
/// (Spec 08 §3.4 & §7.2, extended in Spec 09 §6 & §10.2 for V1.7 config-aware relocation).
///
/// Only considers non-ignored entries with `effective_bytes > 0`. Returns `None` when
/// `total_bytes == 0` or only install-body / protected containers remain.
pub fn derive_recommended_plan_hint(group: &SoftwareUsageGroupDto) -> Option<SoftwarePlanHintDto> {
    let matched_adapter =
        if group.safe_bytes == 0 && group.command_bytes == 0 && group.migrate_bytes > 0 {
            resolve_config_adapter_for_software_group(group)
        } else {
            None
        };
    derive_recommended_plan_hint_with_config(group, matched_adapter, None)
}

/// Derives the recommendation hint for a [`SoftwareUsageGroupDto`] with optional V1.7
/// config-aware adapter & conflict probe results (E5.3b).
pub(crate) fn derive_recommended_plan_hint_with_config(
    group: &SoftwareUsageGroupDto,
    matched_adapter: Option<ConfigAdapterId>,
    probe: Option<&ConfigAdapterProbeItem>,
) -> Option<SoftwarePlanHintDto> {
    if group.total_bytes == 0 {
        return None;
    }

    let count_active = |role: SoftwareEntryRole| -> usize {
        group
            .entries
            .iter()
            .filter(|e| !e.is_ignored && e.role == role && e.effective_bytes > 0)
            .count()
    };

    if group.safe_bytes > 0 {
        let count = count_active(SoftwareEntryRole::CacheSafe);
        return Some(SoftwarePlanHintDto {
            hint_kind: SoftwarePlanHintKind::SafeCache,
            recipe_kind: Some(RecipeKind::SoftwareSafeCache),
            is_executable: true,
            requires_confirmation: false,
            target_bytes: group.safe_bytes,
            target_entry_count: count,
            headline: format!("可优先预检清理 {count} 项安全缓存"),
            action_label: "预检安全缓存".to_string(),
            detail: "仅涵盖当前未忽略的安全缓存目录，将在执行前预览隔离或清理计划，不触碰软件本体与个人数据。".to_string(),
            adapter_id: None,
            conflict_count: None,
        });
    }

    if group.command_bytes > 0 {
        let count = count_active(SoftwareEntryRole::CommandTarget);
        if is_docker_or_wsl_group(&group.software_id, &group.display_name) {
            return Some(SoftwarePlanHintDto {
                hint_kind: SoftwarePlanHintKind::DockerWslSlim,
                recipe_kind: Some(RecipeKind::DockerWslSlim),
                is_executable: true,
                requires_confirmation: true,
                target_bytes: group.command_bytes,
                target_entry_count: count,
                headline: "可进入 Docker / WSL 深度瘦身向导".to_string(),
                action_label: "生成瘦身计划".to_string(),
                detail: "支持在用户态清理构建缓存与悬空镜像，并在停机复验后压缩虚拟盘（需显式确认，不默认清理数据卷）。".to_string(),
                adapter_id: None,
                conflict_count: None,
            });
        }
        return Some(SoftwarePlanHintDto {
            hint_kind: SoftwarePlanHintKind::CommandSlim,
            recipe_kind: None,
            is_executable: false,
            requires_confirmation: true,
            target_bytes: group.command_bytes,
            target_entry_count: count,
            headline: format!("含 {count} 项专用瘦身目标，建议展开抽屉按项处理"),
            action_label: "查看瘦身项".to_string(),
            detail:
                "当前目录需使用专用清理或维护命令处理，请展开明细并在处置抽屉确认具体参数后执行。"
                    .to_string(),
            adapter_id: None,
            conflict_count: None,
        });
    }

    if group.migrate_bytes > 0 {
        let count = count_active(SoftwareEntryRole::DataMigrate);
        if let Some(adapter) = matched_adapter {
            let conflict_count = probe.map(|p| p.conflicts.len()).unwrap_or(0);
            let conflict_count_opt = (conflict_count > 0).then_some(conflict_count);
            let downgraded = probe
                .is_some_and(|p| p.availability == ConfigRelocateAvailability::DowngradedToGuide);

            if downgraded {
                let reason = probe
                    .and_then(|p| p.downgrade_reason.as_deref())
                    .unwrap_or("配置文件结构与预期不一致");
                let guide = probe
                    .map(|p| p.manual_guide.as_str())
                    .unwrap_or_else(|| adapter.manual_guide());
                return Some(SoftwarePlanHintDto {
                    hint_kind: SoftwarePlanHintKind::ManualGuideOnly,
                    recipe_kind: None,
                    is_executable: false,
                    requires_confirmation: true,
                    target_bytes: group.migrate_bytes,
                    target_entry_count: count,
                    headline: "检测到配置结构需人工核对，已降级为安全迁移指引".to_string(),
                    action_label: "查看迁移指引".to_string(),
                    detail: format!("{reason}。建议：{guide}"),
                    adapter_id: Some(adapter.adapter_id().to_string()),
                    conflict_count: conflict_count_opt,
                });
            }

            let mech_hint = match adapter.mechanism() {
                ConfigRelocateMechanism::EnvOnly => "写入 HKCU 环境变量并校验迁移数据",
                ConfigRelocateMechanism::ConfigFileOnly => "备份并原子改写工具配置文件",
                ConfigRelocateMechanism::EnvAndConfigFile => {
                    "同步协调环境变量与工具配置文件（防高优先级配置覆盖）"
                }
            };
            let headline = if conflict_count > 0 {
                format!("支持配置感知迁移（发现 {conflict_count} 项配置冲突，执行时自动协调）")
            } else {
                format!("支持配置感知迁移，改道并迁移 {count} 项数据目录至数据盘")
            };
            let mut detail = format!(
                "已匹配 V1.7 适配器 {}：{}，全程保留 SHA-256 备份支持一键回滚。",
                adapter.adapter_id(),
                mech_hint
            );
            if let Some(first_conflict) = probe.and_then(|p| p.conflicts.first()) {
                detail.push_str(&format!(" 当前冲突：{}", first_conflict.message));
            }
            return Some(SoftwarePlanHintDto {
                hint_kind: SoftwarePlanHintKind::NativeRelocate,
                recipe_kind: Some(RecipeKind::ConfigAwareRelocate),
                is_executable: true,
                requires_confirmation: true,
                target_bytes: group.migrate_bytes,
                target_entry_count: count,
                headline,
                action_label: "配置感知迁移".to_string(),
                detail,
                adapter_id: Some(adapter.adapter_id().to_string()),
                conflict_count: conflict_count_opt,
            });
        }

        return Some(SoftwarePlanHintDto {
            hint_kind: SoftwarePlanHintKind::ManualGuideOnly,
            recipe_kind: None,
            is_executable: false,
            requires_confirmation: true,
            target_bytes: group.migrate_bytes,
            target_entry_count: count,
            headline: format!("含 {count} 项可迁移数据目录，建议按指引迁移至其他盘"),
            action_label: "查看迁移指引".to_string(),
            detail: "数据目录不可直接删除；请展开明细优先查看软件原生迁移设置、环境变量改道或安全搬家选项。".to_string(),
            adapter_id: None,
            conflict_count: None,
        });
    }

    if group.unknown_bytes > 0 {
        let count = count_active(SoftwareEntryRole::AttributedData);
        return Some(SoftwarePlanHintDto {
            hint_kind: SoftwarePlanHintKind::InspectOnly,
            recipe_kind: None,
            is_executable: false,
            requires_confirmation: false,
            target_bytes: group.unknown_bytes,
            target_entry_count: count,
            headline: format!("含 {count} 项未细分的关联数据目录，建议先查看明细"),
            action_label: "查看明细".to_string(),
            detail:
                "已归属到该软件但尚未细分内部可清理项，请展开目录或按需使用脱敏 AI 鉴定后再决定。"
                    .to_string(),
            adapter_id: None,
            conflict_count: None,
        });
    }

    None
}

fn compare_software_groups(
    a: &SoftwareUsageGroupDto,
    b: &SoftwareUsageGroupDto,
    sort_by: SoftwareSortBy,
) -> Ordering {
    let cmp = match sort_by {
        SoftwareSortBy::TotalDesc => b.total_bytes.cmp(&a.total_bytes),
        SoftwareSortBy::ReclaimableDesc => b
            .safe_bytes
            .saturating_add(b.command_bytes)
            .cmp(&a.safe_bytes.saturating_add(a.command_bytes))
            .then_with(|| b.total_bytes.cmp(&a.total_bytes)),
        SoftwareSortBy::SafeCacheDesc => b
            .safe_bytes
            .cmp(&a.safe_bytes)
            .then_with(|| b.total_bytes.cmp(&a.total_bytes)),
        SoftwareSortBy::EstimatedReclaimDesc => {
            match (a.estimated_reclaim.as_ref(), b.estimated_reclaim.as_ref()) {
                (Some(ea), Some(eb)) => eb
                    .min_bytes
                    .cmp(&ea.min_bytes)
                    .then_with(|| eb.max_bytes.cmp(&ea.max_bytes))
                    .then_with(|| b.total_bytes.cmp(&a.total_bytes)),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => b.total_bytes.cmp(&a.total_bytes),
            }
        }
        SoftwareSortBy::MigrateDesc => b
            .migrate_bytes
            .cmp(&a.migrate_bytes)
            .then_with(|| b.total_bytes.cmp(&a.total_bytes)),
        SoftwareSortBy::NameAsc => a
            .display_name
            .to_lowercase()
            .cmp(&b.display_name.to_lowercase())
            .then_with(|| b.total_bytes.cmp(&a.total_bytes)),
    };

    cmp.then_with(|| {
        a.display_name
            .to_lowercase()
            .cmp(&b.display_name.to_lowercase())
    })
    .then_with(|| a.software_id.cmp(&b.software_id))
}

fn group_matches_query(
    meta: &GroupMetadata,
    entries: &[SoftwareUsageEntryDto],
    query_lower: &str,
) -> bool {
    if meta.display_name.to_lowercase().contains(query_lower) {
        return true;
    }
    if meta
        .publisher
        .as_deref()
        .is_some_and(|p| p.to_lowercase().contains(query_lower))
    {
        return true;
    }
    entries.iter().any(|e| {
        e.full_path.to_lowercase().contains(query_lower)
            || e.name.to_lowercase().contains(query_lower)
            || e.identity.to_lowercase().contains(query_lower)
    })
}

const fn risk_level_to_role(level: RiskLevel) -> SoftwareEntryRole {
    match level {
        RiskLevel::Safe => SoftwareEntryRole::CacheSafe,
        RiskLevel::Command => SoftwareEntryRole::CommandTarget,
        RiskLevel::Migrate => SoftwareEntryRole::DataMigrate,
        RiskLevel::Forbidden => SoftwareEntryRole::Protected,
    }
}

fn collect_action_labels(actions: &[RuleAction]) -> Vec<String> {
    actions
        .iter()
        .map(|a| match a {
            RuleAction::Command { label, .. }
            | RuleAction::Quarantine { label, .. }
            | RuleAction::Migrate { label, .. }
            | RuleAction::NativeMove { label, .. }
            | RuleAction::EnvRedirect { label, .. } => label.clone(),
        })
        .collect()
}

fn find_installed_attribution_for_path(
    software_index: &SoftwareAttributionIndex,
    full_path: &str,
    env: &core_rules::EnvContext,
) -> Option<core_rules::SoftwareAttribution> {
    if software_index.is_empty() {
        return None;
    }
    if let Some(hit) = software_index.match_directory_path(full_path, env) {
        return Some(hit);
    }
    // Walk up at most 2 parent levels (e.g. `AppData\Roaming\Cursor\Cache` -> `AppData\Roaming\Cursor`).
    let mut cur = full_path.trim_end_matches('\\');
    for _ in 0..2 {
        let Some((parent, _)) = cur.rsplit_once('\\') else {
            break;
        };
        if parent.len() <= 2 {
            break;
        }
        if let Some(hit) = software_index.match_directory_path(parent, env) {
            return Some(hit);
        }
        cur = parent;
    }
    None
}

fn derive_fingerprint_software_group(full_path: &str, fallback_name: &str) -> (String, String) {
    let norm = normalize_path_for_hash(full_path);
    let segs: Vec<&str> = norm.split('\\').filter(|s| !s.is_empty()).collect();
    // Pick meaningful app folder segment (avoiding generic cache leaf names).
    let generic_leaves = [
        "cache",
        "cache_data",
        "code cache",
        "gpucache",
        "dawncache",
        "logs",
        "log",
        "crashes",
        "crashdumps",
        "dumps",
        "temp",
        "tmp",
        "models",
        "weights",
    ];
    for seg in segs.iter().rev() {
        if !generic_leaves.contains(seg)
            && !matches!(
                *seg,
                "appdata" | "local" | "roaming" | "locallow" | "programdata" | "users" | "c:"
            )
        {
            let slug = sanitize_id_slug(seg);
            if !slug.is_empty() {
                // Find original casing from `full_path`
                let orig = full_path
                    .split('\\')
                    .rev()
                    .find(|s| s.eq_ignore_ascii_case(seg))
                    .unwrap_or(seg);
                return (slug, orig.to_string());
            }
        }
    }
    (sanitize_id_slug(fallback_name), fallback_name.to_string())
}

fn infer_category_from_attribution(
    display_name: &str,
    publisher: Option<&str>,
    source_kind: SoftwareInstallKind,
) -> RuleCategory {
    if source_kind == SoftwareInstallKind::System {
        return RuleCategory::System;
    }
    let hay = format!(
        "{} {}",
        display_name.to_lowercase(),
        publisher.unwrap_or_default().to_lowercase()
    );
    if hay.contains("jetbrains")
        || hay.contains("python")
        || hay.contains("docker")
        || hay.contains("visual studio")
        || hay.contains("git")
    {
        RuleCategory::Dev
    } else if hay.contains("adobe") || hay.contains("steam") || hay.contains("epic") {
        RuleCategory::Entertainment
    } else if hay.contains("tencent") || hay.contains("wechat") || hay.contains("discord") {
        RuleCategory::Social
    } else if hay.contains("chrome") || hay.contains("firefox") || hay.contains("edge") {
        RuleCategory::Browser
    } else if hay.contains("kingsoft") || hay.contains("wps") || hay.contains("notion") {
        RuleCategory::Office
    } else {
        RuleCategory::Dev
    }
}

/// Compact alphanumeric + CJK lowercase identifier matching `core-rules::inventory::compact_identifier`.
fn compact_alnum(input: &str) -> String {
    input
        .chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn sanitize_id_slug(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_dash = false;
    for ch in input.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_matches('-').to_string()
}

/// Builds a compact-alias -> sorted candidate entity indices map from [`SoftwareAttributionIndex`].
fn build_entity_alias_lookup(
    software_index: &SoftwareAttributionIndex,
) -> HashMap<String, Vec<usize>> {
    let mut lookup: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, entity) in software_index.entities().iter().enumerate() {
        let mut keys: HashSet<String> = HashSet::new();

        let dn = compact_alnum(&entity.display_name);
        if !dn.is_empty() {
            keys.insert(dn);
        }
        // Strip trailing version/arch suffixes like "Visual Studio Code (User)" or "Python 3.12.4 (64-bit)"
        let stripped = strip_trailing_noise(&entity.display_name);
        let s_compact = compact_alnum(&stripped);
        if !s_compact.is_empty() {
            keys.insert(s_compact);
        }

        if let Some((_, key_part)) = entity.software_id.split_once(':') {
            let sk = compact_alnum(key_part);
            if !sk.is_empty() {
                keys.insert(sk);
            }
        }
        for dir in &entity.install_dirs {
            if let Some(leaf) = dir.trim_end_matches('\\').rsplit('\\').next() {
                let lk = compact_alnum(leaf);
                if lk.len() >= 2 {
                    keys.insert(lk);
                }
            }
        }

        for k in keys {
            let list = lookup.entry(k).or_default();
            if !list.contains(&idx) {
                list.push(idx);
            }
        }
    }
    lookup
}

fn strip_trailing_noise(name: &str) -> String {
    let before_paren = name.split('(').next().unwrap_or(name).trim();
    let mut tokens: Vec<&str> = before_paren.split_whitespace().collect();
    while let Some(&last) = tokens.last() {
        let low = last.to_ascii_lowercase();
        let is_ver = last.chars().next().is_some_and(|c| c.is_ascii_digit())
            && last
                .chars()
                .all(|c| c.is_ascii_digit() || matches!(c, '.' | '-' | '_' | 'v' | 'V'));
        let is_arch = matches!(
            low.as_str(),
            "x64" | "x86" | "arm64" | "64-bit" | "32-bit" | "user" | "setup" | "installer"
        );
        if is_ver || is_arch {
            tokens.pop();
        } else {
            break;
        }
    }
    tokens.join(" ")
}

fn resolve_bound_entity<'a>(
    spec: &RuleSoftwareGroupSpec,
    software_index: &'a SoftwareAttributionIndex,
    alias_lookup: &HashMap<String, Vec<usize>>,
    canonical_to_entity: &mut HashMap<String, String>,
) -> Option<&'a InstalledSoftwareEntity> {
    if let Some(existing_id) = canonical_to_entity.get(&spec.canonical_key) {
        return software_index.get_entity(existing_id);
    }
    if spec.match_aliases.is_empty() || software_index.is_empty() {
        return None;
    }

    #[derive(Clone, Copy)]
    struct EntityMatchRank<'r> {
        non_system: bool,
        has_install_dirs: bool,
        alias_priority: usize,
        software_id: &'r str,
    }

    let mut best: Option<(usize, EntityMatchRank<'_>)> = None;
    for (alias_rank, &alias) in spec.match_aliases.iter().enumerate() {
        let key = compact_alnum(alias);
        let Some(indices) = alias_lookup.get(&key) else {
            continue;
        };
        for &idx in indices {
            let entity = &software_index.entities()[idx];
            // Rank: non-system > has install_dirs > earlier alias in priority list > stable software_id.
            let rank = EntityMatchRank {
                non_system: !entity.is_system_component,
                has_install_dirs: !entity.install_dirs.is_empty(),
                alias_priority: usize::MAX - alias_rank,
                software_id: entity.software_id.as_str(),
            };
            let is_better = match best {
                None => true,
                Some((_, best_rank)) => {
                    let cur_key = (rank.non_system, rank.has_install_dirs, rank.alias_priority);
                    let best_key = (
                        best_rank.non_system,
                        best_rank.has_install_dirs,
                        best_rank.alias_priority,
                    );
                    cur_key > best_key
                        || (cur_key == best_key && rank.software_id < best_rank.software_id)
                }
            };
            if is_better {
                best = Some((idx, rank));
            }
        }
    }

    let (winner_idx, _) = best?;
    let entity = &software_index.entities()[winner_idx];
    canonical_to_entity.insert(spec.canonical_key.clone(), entity.software_id.clone());
    Some(entity)
}

/// Deterministic mapping table resolving any built-in or user YAML rule into a canonical software
/// group so caches 🟢, command targets 🟡, migrate targets 🟠, and protected roots 🔴 for the same
/// product merge cleanly into a single row (Spec 04 §6.2).
pub fn resolve_rule_software_group(
    rule_id: &str,
    rule_name: &str,
    category: RuleCategory,
    full_path: &str,
) -> RuleSoftwareGroupSpec {
    let path_lower = full_path.to_lowercase();

    let make = |key: &str,
                display: &str,
                publisher: Option<&str>,
                cat: RuleCategory,
                aliases: &'static [&'static str],
                merge_pub: bool| {
        RuleSoftwareGroupSpec {
            canonical_key: key.to_string(),
            display_name: display.to_string(),
            publisher: publisher.map(str::to_string),
            category: cat,
            match_aliases: aliases,
            merge_publisher_container: merge_pub,
        }
    };

    match rule_id {
        // ==================== AI & Models ====================
        "ai-cursor-cache" | "ai-cursor-extensions" => make(
            "cursor",
            "Cursor",
            Some("Anysphere"),
            RuleCategory::Ai,
            &["cursor", "cursorusersetup"],
            false,
        ),
        "ai-vscode-cache" | "ai-vscode-extensions" => make(
            "vscode",
            "Visual Studio Code",
            Some("Microsoft"),
            RuleCategory::Ai,
            &[
                "microsoftvisualstudiocode",
                "visualstudiocode",
                "vscode",
                "code",
            ],
            false,
        ),
        "ai-windsurf-cache" | "ai-windsurf-extensions" => make(
            "windsurf",
            "Windsurf",
            Some("Codeium"),
            RuleCategory::Ai,
            &["windsurf"],
            false,
        ),
        "ai-trae-cache" | "ai-trae-extensions" => make(
            "trae",
            "Trae",
            Some("ByteDance"),
            RuleCategory::Ai,
            &["trae"],
            false,
        ),
        "ai-ide-workspace-storage" => {
            if path_lower.contains("\\cursor\\") {
                make(
                    "cursor",
                    "Cursor",
                    Some("Anysphere"),
                    RuleCategory::Ai,
                    &["cursor", "cursorusersetup"],
                    false,
                )
            } else if path_lower.contains("\\windsurf\\") {
                make(
                    "windsurf",
                    "Windsurf",
                    Some("Codeium"),
                    RuleCategory::Ai,
                    &["windsurf"],
                    false,
                )
            } else if path_lower.contains("\\trae\\") {
                make(
                    "trae",
                    "Trae",
                    Some("ByteDance"),
                    RuleCategory::Ai,
                    &["trae"],
                    false,
                )
            } else {
                make(
                    "vscode",
                    "Visual Studio Code",
                    Some("Microsoft"),
                    RuleCategory::Ai,
                    &[
                        "microsoftvisualstudiocode",
                        "visualstudiocode",
                        "vscode",
                        "code",
                    ],
                    false,
                )
            }
        }
        "ai-claude-desktop-cache" => make(
            "claude-desktop",
            "Claude Desktop",
            Some("Anthropic"),
            RuleCategory::Ai,
            &["claude", "claudedesktop"],
            false,
        ),
        "ai-antigravity-cache" => make(
            "antigravity",
            "Antigravity",
            Some("Google"),
            RuleCategory::Ai,
            &["antigravity"],
            false,
        ),
        "ai-codex-logs" => make(
            "codex",
            "Codex CLI",
            Some("OpenAI"),
            RuleCategory::Ai,
            &["codex", "openaicodex"],
            false,
        ),
        "ai-uv-cache" | "dev-uv-python" => make(
            "uv",
            "uv (Python)",
            Some("Astral"),
            category,
            &["uv", "astraluv"],
            false,
        ),
        "ai-ollama-models" => make(
            "ollama",
            "Ollama",
            Some("Ollama"),
            RuleCategory::Ai,
            &["ollama"],
            false,
        ),
        "ai-lmstudio-models" | "ai-lmstudio-cache" => make(
            "lmstudio",
            "LM Studio",
            Some("Element Labs"),
            RuleCategory::Ai,
            &["lmstudio"],
            false,
        ),
        "ai-huggingface-hub" => make(
            "huggingface",
            "Hugging Face Hub",
            Some("Hugging Face"),
            RuleCategory::Ai,
            &["huggingface"],
            false,
        ),
        "ai-modelscope-cache" => make(
            "modelscope",
            "魔搭 ModelScope",
            Some("Alibaba"),
            RuleCategory::Ai,
            &["modelscope"],
            false,
        ),
        "ai-torch-cache" | "ai-triton-inductor-cache" => make(
            "pytorch",
            "PyTorch / Triton",
            Some("PyTorch"),
            RuleCategory::Ai,
            &["pytorch"],
            false,
        ),
        "ai-cuda-nv-cache" => make(
            "nvidia-cuda",
            "NVIDIA CUDA / 着色器缓存",
            Some("NVIDIA"),
            RuleCategory::Ai,
            &["nvidiacuda"],
            false,
        ),
        "ai-comfyui-models" | "ai-comfyui-cache" => make(
            "comfyui",
            "ComfyUI",
            Some("Comfy Org"),
            RuleCategory::Ai,
            &["comfyui", "comfyuidesktop"],
            false,
        ),
        "ai-anythingllm-storage" | "ai-anythingllm-cache" => make(
            "anythingllm",
            "AnythingLLM",
            Some("Mintplex Labs"),
            RuleCategory::Ai,
            &["anythingllm", "anythingllmdesktop"],
            false,
        ),
        "ai-whisper-onnx-cache" => make(
            "whisper-onnx",
            "Whisper / ONNX 推理缓存",
            None,
            RuleCategory::Ai,
            &[],
            false,
        ),
        "ai-desktop-chat-caches" => {
            if path_lower.contains("cherrystudio") {
                make(
                    "cherrystudio",
                    "Cherry Studio",
                    None,
                    RuleCategory::Ai,
                    &["cherrystudio"],
                    false,
                )
            } else if path_lower.contains("chatbox") {
                make(
                    "chatbox",
                    "Chatbox",
                    None,
                    RuleCategory::Ai,
                    &["chatbox", "xyzchatboxappapp"],
                    false,
                )
            } else {
                make(
                    "jan",
                    "Jan",
                    Some("Jan"),
                    RuleCategory::Ai,
                    &["jan", "janai"],
                    false,
                )
            }
        }
        "ai-jan-models" => make(
            "jan",
            "Jan",
            Some("Jan"),
            RuleCategory::Ai,
            &["jan", "janai"],
            false,
        ),
        "ai-sd-forge-models" => make(
            "stability-matrix",
            "Stability Matrix / SD Forge",
            None,
            RuleCategory::Ai,
            &["stabilitymatrix"],
            false,
        ),

        // ==================== Development Tools ====================
        "dev-pip-cache" => make(
            "python-pip",
            "Python / pip",
            Some("Python Software Foundation"),
            RuleCategory::Dev,
            &["python", "pythonlauncher"],
            false,
        ),
        "dev-conda-pkgs" | "dev-conda-envs" => make(
            "conda",
            "Conda / Miniconda / Anaconda",
            Some("Anaconda"),
            RuleCategory::Dev,
            &["miniconda3", "miniconda", "anaconda3", "anaconda", "conda"],
            false,
        ),
        "dev-npm-cache" => make(
            "nodejs-npm",
            "Node.js / npm",
            Some("Node.js Foundation"),
            RuleCategory::Dev,
            &["nodejs"],
            false,
        ),
        "dev-pnpm-store" => make("pnpm", "pnpm", None, RuleCategory::Dev, &["pnpm"], false),
        "dev-yarn-cache" => make("yarn", "Yarn", None, RuleCategory::Dev, &["yarn"], false),
        "dev-bun-cache" => make(
            "bun",
            "Bun",
            Some("Oven"),
            RuleCategory::Dev,
            &["bun"],
            false,
        ),
        "dev-cargo-registry-cache" | "dev-rustup-downloads" => make(
            "rust-cargo",
            "Rust (Cargo / Rustup)",
            Some("Rust Foundation"),
            RuleCategory::Dev,
            &["rustup", "cargo"],
            false,
        ),
        "dev-gradle-cache" => make(
            "gradle",
            "Gradle",
            Some("Gradle Inc."),
            RuleCategory::Dev,
            &["gradle"],
            false,
        ),
        "dev-maven-repo" => make(
            "maven",
            "Apache Maven",
            Some("Apache"),
            RuleCategory::Dev,
            &["maven", "apachemaven"],
            false,
        ),
        "dev-nuget-packages" => make(
            "dotnet-nuget",
            ".NET / NuGet",
            Some("Microsoft"),
            RuleCategory::Dev,
            &["microsoftnet", "dotnet", "nuget"],
            false,
        ),
        "dev-go-mod-cache" => make(
            "golang",
            "Go",
            Some("Google"),
            RuleCategory::Dev,
            &["goprogramminglanguage", "golang"],
            false,
        ),
        "dev-playwright-browsers" => make(
            "playwright",
            "Playwright",
            Some("Microsoft"),
            RuleCategory::Dev,
            &["playwright"],
            false,
        ),
        "dev-docker-vhdx" => make(
            "docker-desktop",
            "Docker Desktop",
            Some("Docker Inc."),
            RuleCategory::Dev,
            &["dockerdesktop"],
            false,
        ),
        "dev-wsl-vhdx" => make(
            "wsl2",
            "WSL2 (Windows Subsystem for Linux)",
            Some("Microsoft"),
            RuleCategory::Dev,
            &["windowssubsystemforlinux", "wsl"],
            false,
        ),
        "dev-jetbrains-caches" => make(
            "jetbrains",
            "JetBrains IDE",
            Some("JetBrains s.r.o."),
            RuleCategory::Dev,
            &["jetbrains", "jetbrainstoolbox"],
            true,
        ),
        "dev-android-avd" | "dev-android-sdk" => make(
            "android-studio",
            "Android Studio / SDK",
            Some("Google"),
            RuleCategory::Dev,
            &["androidstudio"],
            false,
        ),
        "dev-vcpkg-cache" => make(
            "vcpkg",
            "vcpkg",
            Some("Microsoft"),
            RuleCategory::Dev,
            &["vcpkg"],
            false,
        ),
        "dev-pkg-installers-cache" => {
            if path_lower.contains("scoop") {
                make("scoop", "Scoop", None, RuleCategory::Dev, &["scoop"], false)
            } else if path_lower.contains("chocolatey") {
                make(
                    "chocolatey",
                    "Chocolatey",
                    None,
                    RuleCategory::Dev,
                    &["chocolatey"],
                    false,
                )
            } else {
                make(
                    "winget",
                    "WinGet",
                    Some("Microsoft"),
                    RuleCategory::Dev,
                    &["winget", "appinstaller"],
                    false,
                )
            }
        }
        "dev-electron-gyp-cache" => make(
            "electron-gyp",
            "Electron / node-gyp 构建缓存",
            None,
            RuleCategory::Dev,
            &[],
            false,
        ),
        "dev-copilot-mcp-cache" => make(
            "mcp-logs",
            "MCP Server 调试缓存",
            None,
            RuleCategory::Dev,
            &[],
            false,
        ),
        "dev-vs-cache" | "dev-package-cache" => make(
            "visual-studio",
            "Visual Studio",
            Some("Microsoft"),
            RuleCategory::Dev,
            &[
                "visualstudio",
                "visualstudiocommunity",
                "visualstudioprofessional",
                "visualstudioenterprise",
                "visualstudioinstaller",
            ],
            false,
        ),
        "dev-unreal-ddc" => make(
            "unreal-engine",
            "Unreal Engine",
            Some("Epic Games"),
            RuleCategory::Dev,
            &["unrealengine"],
            false,
        ),
        "dev-unity-cache" | "dev-unity-assets" => make(
            "unity",
            "Unity",
            Some("Unity Technologies"),
            RuleCategory::Dev,
            &["unityhub", "unity"],
            false,
        ),
        "dev-vm-images" => {
            if path_lower.contains("virtualbox") {
                make(
                    "virtualbox",
                    "VirtualBox",
                    Some("Oracle"),
                    RuleCategory::Dev,
                    &["oraclevmvirtualbox", "virtualbox"],
                    false,
                )
            } else {
                make(
                    "vmware",
                    "VMware Workstation",
                    Some("VMware"),
                    RuleCategory::Dev,
                    &["vmwareworkstation", "vmwareplayer", "vmware"],
                    false,
                )
            }
        }
        "dev-podman-machine" => make(
            "podman",
            "Podman Desktop",
            Some("Red Hat"),
            RuleCategory::Dev,
            &["podmandesktop", "podman"],
            false,
        ),
        "dev-e2e-browser-caches" => {
            if path_lower.contains("cypress") {
                make(
                    "cypress",
                    "Cypress",
                    None,
                    RuleCategory::Dev,
                    &["cypress"],
                    false,
                )
            } else {
                make(
                    "puppeteer",
                    "Puppeteer",
                    None,
                    RuleCategory::Dev,
                    &["puppeteer"],
                    false,
                )
            }
        }
        "dev-flutter-pub-cache" => make(
            "flutter-pub",
            "Flutter / Dart Pub",
            Some("Google"),
            RuleCategory::Dev,
            &["flutter", "dart"],
            false,
        ),

        // ==================== Office & Cloud ====================
        "office-wps-cache" | "office-wps-backup" => make(
            "wps-office",
            "WPS Office",
            Some("Kingsoft"),
            RuleCategory::Office,
            &["wpsoffice", "wps", "kingsoftoffice"],
            false,
        ),
        "office-outlook-mail" => make(
            "outlook",
            "Microsoft Outlook",
            Some("Microsoft"),
            RuleCategory::Office,
            &["microsoftoutlook", "outlook"],
            false,
        ),
        "office-thunderbird-cache" | "office-thunderbird-mail" => make(
            "thunderbird",
            "Mozilla Thunderbird",
            Some("Mozilla"),
            RuleCategory::Office,
            &["mozillathunderbird", "thunderbird"],
            false,
        ),
        "office-foxmail-data" => make(
            "foxmail",
            "Foxmail",
            Some("Tencent"),
            RuleCategory::Office,
            &["foxmail"],
            false,
        ),
        "office-baidunetdisk-cache" | "office-baidunetdisk-data" => make(
            "baidunetdisk",
            "百度网盘",
            Some("Baidu"),
            RuleCategory::Office,
            &["百度网盘", "baidunetdisk"],
            false,
        ),
        "office-aliyundrive-cache" => make(
            "aliyundrive",
            "阿里云盘",
            Some("Alibaba"),
            RuleCategory::Office,
            &["阿里云盘", "aliyundrive", "adrive"],
            false,
        ),
        "office-quarkclouddrive-cache" => make(
            "quarkclouddrive",
            "夸克网盘",
            Some("Quark"),
            RuleCategory::Office,
            &["夸克网盘", "quarkclouddrive"],
            false,
        ),
        "office-cloud-sync-roots" => {
            if path_lower.contains("drivefs") {
                make(
                    "google-drive",
                    "Google Drive",
                    Some("Google"),
                    RuleCategory::Office,
                    &["googledrive", "drivefs"],
                    false,
                )
            } else if path_lower.contains("dropbox") {
                make(
                    "dropbox",
                    "Dropbox",
                    Some("Dropbox, Inc."),
                    RuleCategory::Office,
                    &["dropbox"],
                    false,
                )
            } else {
                make(
                    "icloud",
                    "iCloud Drive",
                    Some("Apple"),
                    RuleCategory::Office,
                    &["icloud", "icloudforwindows"],
                    false,
                )
            }
        }
        "office-notion-cache" => make(
            "notion",
            "Notion",
            Some("Notion Labs"),
            RuleCategory::Office,
            &["notion"],
            false,
        ),
        "office-yuque-cache" => make(
            "yuque",
            "语雀",
            Some("Ant Group"),
            RuleCategory::Office,
            &["语雀", "yuque", "yuquedesktop"],
            false,
        ),
        "office-msoffice-cache" => make(
            "microsoft-office",
            "Microsoft Office",
            Some("Microsoft"),
            RuleCategory::Office,
            &["microsoft365", "microsoftoffice"],
            false,
        ),

        // ==================== Social & Collaboration ====================
        "im-wechat-cache" | "im-wechat-files" => make(
            "wechat",
            "微信",
            Some("Tencent"),
            RuleCategory::Social,
            &["微信", "wechat", "weixin"],
            false,
        ),
        "im-wecom-cache" | "im-wecom-data" => make(
            "wecom",
            "企业微信",
            Some("Tencent"),
            RuleCategory::Social,
            &["企业微信", "wxwork", "wecom"],
            false,
        ),
        "im-qq-cache" | "im-qq-data" => make(
            "qq",
            "QQ",
            Some("Tencent"),
            RuleCategory::Social,
            &["qq", "tencentqq", "ntqq"],
            false,
        ),
        "im-dingtalk-cache" | "im-dingtalk-files" => make(
            "dingtalk",
            "钉钉",
            Some("Alibaba"),
            RuleCategory::Social,
            &["钉钉", "dingtalk"],
            false,
        ),
        "im-feishu-cache" | "social-feishu-data" => make(
            "feishu",
            "飞书 / Lark",
            Some("ByteDance"),
            RuleCategory::Social,
            &["飞书", "feishu", "lark", "larkshell"],
            false,
        ),
        "social-telegram-cache" | "social-telegram-data" => make(
            "telegram",
            "Telegram Desktop",
            Some("Telegram"),
            RuleCategory::Social,
            &["telegramdesktop", "telegram"],
            false,
        ),
        "social-discord-cache" => make(
            "discord",
            "Discord",
            Some("Discord Inc."),
            RuleCategory::Social,
            &["discord"],
            false,
        ),
        "social-tencent-meeting-cache" | "social-tencent-meeting-recordings" => make(
            "wemeet",
            "腾讯会议",
            Some("Tencent"),
            RuleCategory::Social,
            &["腾讯会议", "wemeet", "voovmeeting"],
            false,
        ),
        "social-zoom-cache" | "social-zoom-recordings" => make(
            "zoom",
            "Zoom",
            Some("Zoom Video Communications"),
            RuleCategory::Social,
            &["zoom", "zoomworkplace"],
            false,
        ),
        "social-slack-cache" => make(
            "slack",
            "Slack",
            Some("Slack Technologies"),
            RuleCategory::Social,
            &["slack"],
            false,
        ),
        "social-teams-cache" => make(
            "teams",
            "Microsoft Teams",
            Some("Microsoft"),
            RuleCategory::Social,
            &["microsoftteams", "teams"],
            false,
        ),

        // ==================== Entertainment & Creation ====================
        "ent-adobe-media-cache" => make(
            "adobe",
            "Adobe Creative Cloud",
            Some("Adobe Inc."),
            RuleCategory::Entertainment,
            &[
                "adobecreativecloud",
                "adobepremierepro",
                "adobeaftereffects",
                "adobe",
            ],
            true,
        ),
        "ent-jianying-cache" | "ent-jianying-projects" => make(
            "jianying",
            "剪映 / CapCut",
            Some("ByteDance"),
            RuleCategory::Entertainment,
            &["剪映专业版", "剪映", "jianyingpro", "capcut"],
            false,
        ),
        "ent-steam-cache" | "ent-steam-library" => make(
            "steam",
            "Steam",
            Some("Valve"),
            RuleCategory::Entertainment,
            &["steam"],
            false,
        ),
        "ent-epic-cache" => make(
            "epic-games",
            "Epic Games Launcher",
            Some("Epic Games"),
            RuleCategory::Entertainment,
            &["epicgameslauncher", "epicgames"],
            false,
        ),
        "ent-battlenet-cache" => make(
            "battlenet",
            "Battle.net 暴雪战网",
            Some("Blizzard Entertainment"),
            RuleCategory::Entertainment,
            &["battlenet"],
            false,
        ),
        "ent-wegame-cache" => make(
            "wegame",
            "WeGame",
            Some("Tencent"),
            RuleCategory::Entertainment,
            &["wegame", "腾讯wegame"],
            false,
        ),
        "ent-hoyoplay-cache" => make(
            "hoyoplay",
            "米哈游 HoYoPlay",
            Some("miHoYo / Cognosphere"),
            RuleCategory::Entertainment,
            &["hoyoplay", "米哈游启动器"],
            false,
        ),
        "ent-netease-music-cache" => make(
            "netease-music",
            "网易云音乐",
            Some("NetEase"),
            RuleCategory::Entertainment,
            &["网易云音乐", "cloudmusic"],
            false,
        ),
        "ent-qqmusic-cache" => make(
            "qqmusic",
            "QQ 音乐",
            Some("Tencent"),
            RuleCategory::Entertainment,
            &["qq音乐", "qqmusic"],
            false,
        ),
        "ent-spotify-cache" => make(
            "spotify",
            "Spotify",
            Some("Spotify AB"),
            RuleCategory::Entertainment,
            &["spotify"],
            false,
        ),
        "ent-bilibili-cache" | "ent-bilibili-downloads" => make(
            "bilibili",
            "哔哩哔哩（B 站）",
            Some("Bilibili"),
            RuleCategory::Entertainment,
            &["哔哩哔哩", "bilibili"],
            false,
        ),
        "ent-obs-logs" => make(
            "obs-studio",
            "OBS Studio",
            Some("OBS Project"),
            RuleCategory::Entertainment,
            &["obsstudio"],
            false,
        ),
        "ent-android-emulators" => {
            if path_lower.contains("bluestacks") {
                make(
                    "bluestacks",
                    "BlueStacks 蓝叠模拟器",
                    Some("BlueStacks"),
                    RuleCategory::Entertainment,
                    &["bluestacks", "bluestacksnxt"],
                    false,
                )
            } else if path_lower.contains("xuanzhi") {
                make(
                    "ldplayer",
                    "雷电模拟器",
                    None,
                    RuleCategory::Entertainment,
                    &["雷电模拟器", "ldplayer", "xuanzhi9"],
                    false,
                )
            } else {
                make(
                    "mumu",
                    "MuMu 模拟器",
                    Some("NetEase"),
                    RuleCategory::Entertainment,
                    &["mumu模拟器", "mumuplayer"],
                    false,
                )
            }
        }

        // ==================== Browsers ====================
        "browser-chrome-cache" => make(
            "chrome",
            "Google Chrome",
            Some("Google"),
            RuleCategory::Browser,
            &["googlechrome", "chrome"],
            false,
        ),
        "browser-edge-cache" => make(
            "edge",
            "Microsoft Edge",
            Some("Microsoft"),
            RuleCategory::Browser,
            &["microsoftedge", "msedge", "edge"],
            false,
        ),
        "browser-firefox-cache" => make(
            "firefox",
            "Mozilla Firefox",
            Some("Mozilla"),
            RuleCategory::Browser,
            &["mozillafirefox", "firefox"],
            false,
        ),
        "browser-brave-cache" => make(
            "brave",
            "Brave Browser",
            Some("Brave Software"),
            RuleCategory::Browser,
            &["brave", "bravebrowser"],
            false,
        ),
        "browser-vivaldi-cache" => make(
            "vivaldi",
            "Vivaldi",
            Some("Vivaldi Technologies"),
            RuleCategory::Browser,
            &["vivaldi"],
            false,
        ),
        "browser-opera-cache" => make(
            "opera",
            "Opera / Opera GX",
            Some("Opera Software"),
            RuleCategory::Browser,
            &["operagx", "opera", "operastable"],
            false,
        ),
        "browser-qqbrowser-cache" => make(
            "qqbrowser",
            "QQ 浏览器",
            Some("Tencent"),
            RuleCategory::Browser,
            &["qq浏览器", "qqbrowser"],
            false,
        ),
        "browser-360-cache" => make(
            "360browser",
            "360 浏览器",
            Some("360"),
            RuleCategory::Browser,
            &["360安全浏览器", "360极速浏览器", "360se", "360chrome"],
            false,
        ),
        "browser-quark-cache" => make(
            "quark-browser",
            "夸克浏览器",
            Some("Quark"),
            RuleCategory::Browser,
            &["夸克浏览器", "quark"],
            false,
        ),
        "browser-sogou-cache" => make(
            "sogou-browser",
            "搜狗高速浏览器",
            Some("Sogou"),
            RuleCategory::Browser,
            &["搜狗高速浏览器", "sogouexplorer"],
            false,
        ),

        // ==================== Windows System Subsystems ====================
        "win-winsxs"
        | "win-system32"
        | "win-syswow64"
        | "win-windowsapps"
        | "win-installer-cache" => make(
            "windows-core",
            "Windows 核心系统组件",
            Some("Microsoft"),
            RuleCategory::System,
            &[],
            false,
        ),
        "win-hiberfil" | "win-pagefile" => make(
            "windows-memory",
            "Windows 休眠与虚拟内存",
            Some("Microsoft"),
            RuleCategory::System,
            &[],
            false,
        ),
        "win-driverstore" => make(
            "windows-driverstore",
            "Windows 驱动程序存储区",
            Some("Microsoft"),
            RuleCategory::System,
            &[],
            false,
        ),
        "win-software-distribution" | "win-delivery-optimization" | "win-windows-old" => make(
            "windows-update",
            "Windows 更新与系统备份",
            Some("Microsoft"),
            RuleCategory::System,
            &[],
            false,
        ),
        "win-search-edb" => make(
            "windows-search",
            "Windows Search 索引",
            Some("Microsoft"),
            RuleCategory::System,
            &[],
            false,
        ),
        "win-crash-dumps" | "win-temp-dirs" | "win-system-logs" => make(
            "windows-temp-logs",
            "Windows 临时文件与系统日志",
            Some("Microsoft"),
            RuleCategory::System,
            &[],
            false,
        ),
        "win-directx-shader-cache" => make(
            "windows-directx",
            "DirectX 与显卡着色器缓存",
            Some("Microsoft"),
            RuleCategory::System,
            &[],
            false,
        ),
        "win-system-volume-info" | "win-recycle-bin" => make(
            "windows-volume-meta",
            "Windows 卷影副本与回收站",
            Some("Microsoft"),
            RuleCategory::System,
            &[],
            false,
        ),
        "win-onedrive-root" => make(
            "onedrive",
            "Microsoft OneDrive",
            Some("Microsoft"),
            RuleCategory::System,
            &["microsoftonedrive", "onedrive"],
            false,
        ),

        // ==================== User Custom / Fallback Rules ====================
        _ => {
            let slug = sanitize_id_slug(rule_id);
            let key = if slug.is_empty() {
                sanitize_id_slug(rule_name)
            } else {
                slug
            };
            RuleSoftwareGroupSpec {
                canonical_key: key,
                display_name: rule_name.to_string(),
                publisher: None,
                category,
                match_aliases: &[],
                merge_publisher_container: false,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    use core_mft::{walk_directory_tree, DirectoryTree, WalkOptions};
    use core_protocol::{
        BackendKind, DataDirMode, DataDirResolution, GhostBreakdown, HelperStatus,
        InstalledSoftwareInventoryPayload, IpcError, IpcErrorCode, PongInfo, PrivilegedBackend,
        ScanMode, ScanVolumeIpcOutput, ScanVolumeIpcRequest, UserContext, VolumeSummary,
    };
    use core_rules::{
        AppxPackageEntry, AppxSource, EnvContext, InstalledSoftwareInventory, UninstallEntry,
        UninstallSource,
    };

    use super::*;
    use crate::dto::ExplorerMode;
    use crate::explorer::{ExplorerChildrenRequest, SearchExplorerNodesRequest};

    const KIB: u64 = 1024;
    static TEST_SANDBOX_SEQ: AtomicU64 = AtomicU64::new(1);

    struct SandboxDir {
        path: PathBuf,
    }

    impl SandboxDir {
        fn new(label: &str) -> Self {
            let seq = TEST_SANDBOX_SEQ.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("diskpulse_e15_{label}_{pid}_{seq}"));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for SandboxDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct StubBackend;
    impl PrivilegedBackend for StubBackend {
        fn backend_kind(&self) -> BackendKind {
            BackendKind::OnDemandHelper
        }
        fn status(&self) -> HelperStatus {
            HelperStatus::stopped(BackendKind::OnDemandHelper, 300_000)
        }
        fn ping(&self, _user: &UserContext) -> Result<PongInfo, IpcError> {
            Err(IpcError::new(IpcErrorCode::UnsupportedCommand, "stub"))
        }
        fn scan_volume(
            &self,
            _user: &UserContext,
            _req: &ScanVolumeIpcRequest,
        ) -> Result<ScanVolumeIpcOutput, IpcError> {
            Err(IpcError::new(IpcErrorCode::UnsupportedCommand, "stub"))
        }
        fn collect_software_inventory(
            &self,
            _user: &UserContext,
        ) -> Result<InstalledSoftwareInventoryPayload, IpcError> {
            Err(IpcError::new(IpcErrorCode::UnsupportedCommand, "stub"))
        }
        fn shutdown(&self) -> Result<(), IpcError> {
            Ok(())
        }
    }

    fn builtin_rules_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../rules")
    }

    fn make_test_state(sandbox: &SandboxDir) -> DesktopState {
        let data_root = sandbox.path.join("data");
        fs::create_dir_all(&data_root).unwrap();
        let data_dir = DataDirResolution {
            root: data_root.clone(),
            mode: DataDirMode::Portable,
            portable_candidate: data_root,
            fallback_reason: None,
        };
        let env = EnvContext::from_user_profile(r"C:\Users\Alice");
        let user_ctx = UserContext {
            username: Some("Alice".to_string()),
            user_profile: r"C:\Users\Alice".to_string(),
            local_app_data: r"C:\Users\Alice\AppData\Local".to_string(),
            user_sid: "S-1-5-21-1000-1000-1000-1001".to_string(),
            user_env_overrides: BTreeMap::new(),
        };
        DesktopState::initialize_with(
            "1.2.0-test".to_string(),
            data_dir,
            &builtin_rules_dir(),
            env,
            user_ctx,
            false,
            Arc::new(StubBackend),
        )
        .unwrap()
    }

    fn write_sized_file(root: &Path, rel_path: &str, bytes: usize) {
        let full = root.join(rel_path);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&full, vec![0x5Au8; bytes]).unwrap();
    }

    fn make_uninstall(
        key: &str,
        name: &str,
        publisher: Option<&str>,
        install_loc: Option<&str>,
    ) -> UninstallEntry {
        UninstallEntry {
            registry_key: key.to_string(),
            display_name: Some(name.to_string()),
            publisher: publisher.map(str::to_string),
            install_location: install_loc.map(str::to_string),
            uninstall_string: None,
            display_icon: None,
            is_system_component: false,
            source: UninstallSource::Hklm64,
        }
    }

    fn build_rich_test_tree_and_inventory(
        sandbox: &SandboxDir,
    ) -> (DirectoryTree, VolumeSummary, InstalledSoftwareInventory) {
        let root = sandbox.path.join("vol_c");
        fs::create_dir_all(&root).unwrap();

        // 1. Program Files\Cursor (install body: 20 KiB)
        write_sized_file(
            &root,
            r"Program Files\Cursor\Cursor.exe",
            (20 * KIB) as usize,
        );

        // 2. Program Files\CustomStudio (install body 12 KiB + cross-nested EmbeddedHelper 8 KiB)
        write_sized_file(
            &root,
            r"Program Files\CustomStudio\studio.exe",
            (12 * KIB) as usize,
        );
        write_sized_file(
            &root,
            r"Program Files\CustomStudio\EmbeddedHelper\helper.exe",
            (8 * KIB) as usize,
        );

        // 3a. Cursor extensions (🟠 migrate: 16 KiB)
        write_sized_file(
            &root,
            r"Users\Alice\.cursor\extensions\ext.vsix",
            (16 * KIB) as usize,
        );

        // 3b. AppData\Roaming\Cursor (attributed 🟣 net 8 KiB + nested Cache 🟢 24 KiB)
        write_sized_file(
            &root,
            r"Users\Alice\AppData\Roaming\Cursor\global.db",
            (8 * KIB) as usize,
        );
        write_sized_file(
            &root,
            r"Users\Alice\AppData\Roaming\Cursor\Cache\cache.bin",
            (24 * KIB) as usize,
        );

        // 3c. Documents\WeChat Files (🟠 migrate 64 KiB total: 48 KiB net + nested 🟢 Cache 16 KiB)
        write_sized_file(
            &root,
            r"Users\Alice\Documents\WeChat Files\chat_media.dat",
            (48 * KIB) as usize,
        );
        write_sized_file(
            &root,
            r"Users\Alice\Documents\WeChat Files\wxid_alice\FileStorage\Cache\thumb.jpg",
            (16 * KIB) as usize,
        );

        // 3d. AppData\Local\Packages\Contoso.Notes_8wekyb3d8bbwe (Appx 🔴 Protected: 12 KiB)
        write_sized_file(
            &root,
            r"Users\Alice\AppData\Local\Packages\Contoso.Notes_8wekyb3d8bbwe\store.db",
            (12 * KIB) as usize,
        );

        // 3e. AppData\Local\JetBrains (PublisherContainer 8 KiB net + nested rule cache 16 KiB)
        write_sized_file(
            &root,
            r"Users\Alice\AppData\Local\JetBrains\shared.idx",
            (8 * KIB) as usize,
        );
        write_sized_file(
            &root,
            r"Users\Alice\AppData\Local\JetBrains\PyCharm2025.1\caches\content.dat",
            (16 * KIB) as usize,
        );

        // 3f. AppData\Local\CustomStudio (StrongName attributed 🟣: 12 KiB)
        write_sized_file(
            &root,
            r"Users\Alice\AppData\Local\CustomStudio\workspace.bin",
            (12 * KIB) as usize,
        );

        // 3g. C:\Windows\Temp (System 🟢 safe: 8 KiB)
        write_sized_file(&root, r"Windows\Temp\setup.tmp", (8 * KIB) as usize);

        // 3h. Unattributed personal folder C:\MyPhotos (32 KiB)
        write_sized_file(&root, r"MyPhotos\trip.raw", (32 * KIB) as usize);

        let tree = walk_directory_tree(&root, "C:", &WalkOptions::default()).unwrap();
        let file_allocated = tree.stats().file_allocated;
        let summary = VolumeSummary {
            volume: "C:".to_string(),
            label: Some("Windows".to_string()),
            filesystem: Some("NTFS".to_string()),
            scan_mode: ScanMode::MftRaw,
            total_capacity: 500_000_000_000,
            total_used: file_allocated,
            free_bytes: 500_000_000_000u64.saturating_sub(file_allocated),
            file_allocated,
            ghost_bytes: 0,
            meta_file_bytes: 0,
            total_files: tree.stats().total_files,
            total_dirs: tree.stats().total_dirs,
            scan_duration_ms: 12,
            ghost_breakdown: GhostBreakdown::from_ghost_and_vss(0, Some(0)),
            system_highlights: Vec::new(),
            scanned_at: 1_765_200_000_000,
        };

        let inventory = InstalledSoftwareInventory::from_entries(
            vec![
                make_uninstall(
                    "Cursor",
                    "Cursor",
                    Some("Anysphere"),
                    Some(r"C:\Program Files\Cursor"),
                ),
                make_uninstall("WeChat", "微信", Some("Tencent"), None),
                make_uninstall(
                    "CustomStudio",
                    "CustomStudio",
                    Some("Custom Labs"),
                    Some(r"C:\Program Files\CustomStudio"),
                ),
                make_uninstall(
                    "EmbeddedHelper",
                    "EmbeddedHelper",
                    Some("Other Vendor"),
                    Some(r"C:\Program Files\CustomStudio\EmbeddedHelper"),
                ),
                make_uninstall("PyCharm", "PyCharm 2025.1", Some("JetBrains s.r.o."), None),
                make_uninstall(
                    "RustRover",
                    "RustRover 2025.1",
                    Some("JetBrains s.r.o."),
                    None,
                ),
            ],
            vec![AppxPackageEntry {
                package_family_name: "Contoso.Notes_8wekyb3d8bbwe".to_string(),
                package_full_name: "Contoso.Notes_1.0.0.0_x64__8wekyb3d8bbwe".to_string(),
                package_name: "Contoso.Notes".to_string(),
                display_name: Some("Contoso Notes".to_string()),
                install_location: None,
                source: AppxSource::AllUserStore,
            }],
        );

        (tree, summary, inventory)
    }

    #[test]
    fn aggregation_enforces_strict_anti_double_count_conservation_invariants() {
        let sandbox = SandboxDir::new("conservation");
        let state = make_test_state(&sandbox);
        let (tree, summary, inventory) = build_rich_test_tree_and_inventory(&sandbox);
        let file_allocated = summary.file_allocated;

        let dir_bytes = |path: &str| -> u64 {
            let nid = tree
                .find_by_path(path)
                .unwrap_or_else(|| panic!("missing {path}"));
            tree.get(nid).unwrap().allocated_bytes
        };
        let b_pf_cursor = dir_bytes(r"C:\Program Files\Cursor");
        let b_cursor_ext = dir_bytes(r"C:\Users\Alice\.cursor\extensions");
        let b_cursor_roam = dir_bytes(r"C:\Users\Alice\AppData\Roaming\Cursor");
        let b_cursor_cache = dir_bytes(r"C:\Users\Alice\AppData\Roaming\Cursor\Cache");
        let b_wx_files = dir_bytes(r"C:\Users\Alice\Documents\WeChat Files");
        let b_wx_cache =
            dir_bytes(r"C:\Users\Alice\Documents\WeChat Files\wxid_alice\FileStorage\Cache");
        let b_pf_custom = dir_bytes(r"C:\Program Files\CustomStudio");
        let b_pf_embedded = dir_bytes(r"C:\Program Files\CustomStudio\EmbeddedHelper");
        let b_local_custom = dir_bytes(r"C:\Users\Alice\AppData\Local\CustomStudio");
        let b_appx =
            dir_bytes(r"C:\Users\Alice\AppData\Local\Packages\Contoso.Notes_8wekyb3d8bbwe");
        let b_jb_root = dir_bytes(r"C:\Users\Alice\AppData\Local\JetBrains");
        let b_jb_cache = dir_bytes(r"C:\Users\Alice\AppData\Local\JetBrains\PyCharm2025.1\caches");
        let b_photos = dir_bytes(r"C:\MyPhotos");

        state
            .ingest_scan_result(
                "C:".to_string(),
                summary,
                tree,
                None,
                false,
                None,
                &inventory,
            )
            .unwrap();

        let resp = state
            .get_software_aggregation(&SoftwareAggregationRequest {
                volume: "C:".to_string(),
                min_total_bytes: Some(0),
                ..Default::default()
            })
            .unwrap();

        // Invariant 1 & 2: Every group's buckets sum strictly to `total_bytes`, and no node is duplicated.
        let mut sum_groups_total: u64 = 0;
        let mut seen_hashes: HashSet<String> = HashSet::new();
        for g in &resp.items {
            assert_eq!(
                g.total_bytes,
                g.install_bytes
                    + g.safe_bytes
                    + g.command_bytes
                    + g.migrate_bytes
                    + g.forbidden_bytes
                    + g.unknown_bytes,
                "bucket conservation failed for group {}",
                g.software_id
            );
            assert_eq!(g.entry_count, g.entries.len());
            for e in &g.entries {
                assert!(
                    seen_hashes.insert(e.path_hash.clone()),
                    "duplicate node across software groups: {}",
                    e.full_path
                );
            }
            sum_groups_total += g.total_bytes;
        }

        // Invariant 3: Global volume ledger conservation (zero double counting).
        assert_eq!(sum_groups_total, resp.aggregated_total_bytes);
        assert!(resp.aggregated_total_bytes <= file_allocated);
        assert_eq!(
            resp.unattributed_bytes,
            file_allocated - resp.aggregated_total_bytes
        );

        // Verify WeChat nested dedup: Cache 🟢 is nested under WeChat Files 🟠, net sum == b_wx_files.
        let wechat = resp
            .items
            .iter()
            .find(|g| g.display_name == "微信")
            .expect("WeChat group must exist");
        assert!(wechat.is_installed);
        assert_eq!(wechat.category, RuleCategory::Social);
        assert_eq!(wechat.total_bytes, b_wx_files);
        assert_eq!(wechat.safe_bytes, b_wx_cache);
        assert_eq!(wechat.migrate_bytes, b_wx_files - b_wx_cache);
        let wx_cache_entry = wechat
            .entries
            .iter()
            .find(|e| e.role == SoftwareEntryRole::CacheSafe)
            .expect("WeChat cache entry");
        assert!(wx_cache_entry.is_nested_under_sibling);
        assert_eq!(wx_cache_entry.effective_bytes, b_wx_cache);

        // Verify Cursor merges install body + extensions 🟠 + Cache 🟢 + Roaming\Cursor net 🟣!
        let cursor = resp
            .items
            .iter()
            .find(|g| g.display_name == "Cursor")
            .expect("Cursor group must exist");
        assert!(cursor.is_installed);
        assert_eq!(cursor.category, RuleCategory::Ai);
        assert_eq!(cursor.install_bytes, b_pf_cursor);
        assert_eq!(cursor.migrate_bytes, b_cursor_ext);
        assert_eq!(cursor.safe_bytes, b_cursor_cache);
        assert_eq!(cursor.unknown_bytes, b_cursor_roam - b_cursor_cache);
        assert_eq!(
            cursor.total_bytes,
            b_pf_cursor + b_cursor_ext + b_cursor_roam
        );

        // Verify cross-software nesting dedup: CustomStudio & EmbeddedHelper do NOT double-count.
        let custom = resp
            .items
            .iter()
            .find(|g| g.display_name == "CustomStudio")
            .expect("CustomStudio group");
        let embedded = resp
            .items
            .iter()
            .find(|g| g.display_name == "EmbeddedHelper")
            .expect("EmbeddedHelper group");
        assert_eq!(custom.install_bytes, b_pf_custom - b_pf_embedded);
        assert_eq!(custom.unknown_bytes, b_local_custom);
        assert_eq!(
            custom.total_bytes,
            (b_pf_custom - b_pf_embedded) + b_local_custom
        );
        assert_eq!(embedded.install_bytes, b_pf_embedded);
        assert_eq!(embedded.total_bytes, b_pf_embedded);

        // Verify Appx protected container keeps Forbidden 🔴 role & risk_state!
        let appx = resp
            .items
            .iter()
            .find(|g| g.display_name == "Contoso Notes")
            .expect("Contoso Notes Appx group");
        assert_eq!(appx.install_kind, SoftwareInstallKind::Appx);
        assert_eq!(appx.forbidden_bytes, b_appx);
        assert_eq!(appx.safe_bytes, 0);
        assert_eq!(appx.entries[0].risk_state, RiskStateDto::Forbidden);
        assert_eq!(appx.entries[0].role, SoftwareEntryRole::Protected);

        // Verify JetBrains publisher container + nested YAML cache merge with zero double-count.
        let jb = resp
            .items
            .iter()
            .find(|g| g.display_name.contains("JetBrains"))
            .expect("JetBrains group");
        assert_eq!(jb.total_bytes, b_jb_root);
        assert_eq!(jb.safe_bytes, b_jb_cache);
        assert_eq!(jb.unknown_bytes, b_jb_root - b_jb_cache);

        // Verify unattributed C:\MyPhotos stays in `unattributed_bytes`.
        assert_eq!(resp.unattributed_bytes, b_photos);
    }

    #[test]
    fn aggregation_supports_filtering_sorting_and_not_scanned_error() {
        let sandbox = SandboxDir::new("filters");
        let state = make_test_state(&sandbox);

        // Unscanned volume returns `not_scanned`.
        let err = state
            .get_software_aggregation(&SoftwareAggregationRequest {
                volume: "C:".to_string(),
                ..Default::default()
            })
            .unwrap_err();
        assert_eq!(err.code, "not_scanned");

        let (tree, summary, inventory) = build_rich_test_tree_and_inventory(&sandbox);
        state
            .ingest_scan_result(
                "C:".to_string(),
                summary,
                tree,
                None,
                false,
                None,
                &inventory,
            )
            .unwrap();

        // Filter out system rules
        let no_sys = state
            .get_software_aggregation(&SoftwareAggregationRequest {
                volume: "C:".to_string(),
                include_system: Some(false),
                min_total_bytes: Some(0),
                ..Default::default()
            })
            .unwrap();
        assert!(no_sys
            .items
            .iter()
            .all(|g| g.category != RuleCategory::System));

        // Category filter keeps all 8 category_summaries while filtering `items`.
        let ai_only = state
            .get_software_aggregation(&SoftwareAggregationRequest {
                volume: "C:".to_string(),
                category: Some(RuleCategory::Ai),
                min_total_bytes: Some(0),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(ai_only.category_summaries.len(), 8);
        assert!(!ai_only.items.is_empty());
        assert!(ai_only.items.iter().all(|g| g.category == RuleCategory::Ai));

        // Sort by name_asc
        let by_name = state
            .get_software_aggregation(&SoftwareAggregationRequest {
                volume: "C:".to_string(),
                sort_by: Some(SoftwareSortBy::NameAsc),
                min_total_bytes: Some(0),
                ..Default::default()
            })
            .unwrap();
        for win in by_name.items.windows(2) {
            assert!(
                win[0].display_name.to_lowercase() <= win[1].display_name.to_lowercase(),
                "expected ascending names: {} vs {}",
                win[0].display_name,
                win[1].display_name
            );
        }

        // Query filter matches publisher ("Anysphere")
        let q_pub = state
            .get_software_aggregation(&SoftwareAggregationRequest {
                volume: "C:".to_string(),
                query: Some("anysphere".to_string()),
                min_total_bytes: Some(0),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(q_pub.items.len(), 1);
        assert_eq!(q_pub.items[0].display_name, "Cursor");

        // Verify `ExplorerRowDto` & `RemediationInspectionDto` expose `attributed_software` without altering risk_state.
        let local_hash = encode_path_hash(compute_path_hash(r"C:\Users\Alice\AppData\Local"));
        let children = state
            .get_explorer_children(&ExplorerChildrenRequest {
                volume: "C:".to_string(),
                mode: ExplorerMode::Stock,
                parent_path_hash: Some(local_hash),
                base_snapshot_id: None,
                target_snapshot_id: None,
                risk_filter: None,
                query: None,
                noise_threshold_bytes: None,
                offset: None,
                limit: None,
            })
            .unwrap();
        let custom_row = children
            .items
            .iter()
            .find(|r| r.name == "CustomStudio")
            .expect("CustomStudio row in AppData\\Local");
        assert_eq!(custom_row.risk_state, RiskStateDto::Unknown);
        let attr = custom_row
            .attributed_software
            .as_ref()
            .expect("CustomStudio row must carry attributed_software");
        assert_eq!(attr.display_name, "CustomStudio");
        assert_eq!(attr.publisher.as_deref(), Some("Custom Labs"));

        // Search by publisher finds attributed directory.
        let search = state
            .search_explorer_nodes(&SearchExplorerNodesRequest {
                volume: "C:".to_string(),
                mode: ExplorerMode::Stock,
                query: "Custom Labs".to_string(),
                risk_filter: None,
                base_snapshot_id: None,
                target_snapshot_id: None,
                offset: None,
                limit: Some(20),
            })
            .unwrap();
        assert!(search.items.iter().any(|r| r.name == "CustomStudio"));

        // Inspector Drawer DTO exposes `attributed_software` too.
        let inspection = state
            .inspect_remediation_target(
                "C:",
                Some(&custom_row.path_hash),
                Some(&custom_row.full_path),
                None,
            )
            .unwrap();
        assert_eq!(inspection.risk_state, RiskStateDto::Unknown);
        assert_eq!(
            inspection
                .attributed_software
                .as_ref()
                .map(|a| a.display_name.as_str()),
            Some("CustomStudio")
        );
    }

    fn make_ignored_entry(display_path: &str) -> IgnoredPathEntry {
        let volume = display_path.get(..2).unwrap_or("C:").to_ascii_uppercase();
        IgnoredPathEntry {
            normalized_path: normalize_path_for_hash(display_path),
            display_path: display_path.to_string(),
            volume,
            note: None,
            created_at_ms: 1_765_200_000_000,
        }
    }

    #[derive(Default)]
    struct SyntheticBuckets {
        install: u64,
        safe: u64,
        command: u64,
        migrate: u64,
        forbidden: u64,
        unknown: u64,
    }

    fn make_synthetic_group(
        id: &str,
        name: &str,
        b: SyntheticBuckets,
        estimated_reclaim: Option<EstimatedReclaimRange>,
    ) -> SoftwareUsageGroupDto {
        let total = b.install + b.safe + b.command + b.migrate + b.forbidden + b.unknown;
        let mut entries = Vec::new();
        let mut push_entry = |suffix: &str, bytes: u64, role: SoftwareEntryRole| {
            if bytes > 0 {
                let path = format!(r"C:\Apps\{id}\{suffix}");
                entries.push(SoftwareUsageEntryDto {
                    path_hash: encode_path_hash(compute_path_hash(&path)),
                    name: suffix.to_string(),
                    full_path: path,
                    is_dir: true,
                    allocated_bytes: bytes,
                    effective_bytes: bytes,
                    role,
                    risk_state: RiskStateDto::Unknown,
                    identity: suffix.to_string(),
                    origin_kind: "yaml_rule".to_string(),
                    action_labels: Vec::new(),
                    is_nested_under_sibling: false,
                    is_ignored: false,
                });
            }
        };
        push_entry("install", b.install, SoftwareEntryRole::InstallBody);
        push_entry("cache", b.safe, SoftwareEntryRole::CacheSafe);
        push_entry("cmd", b.command, SoftwareEntryRole::CommandTarget);
        push_entry("migrate", b.migrate, SoftwareEntryRole::DataMigrate);
        push_entry("protected", b.forbidden, SoftwareEntryRole::Protected);
        push_entry("unknown", b.unknown, SoftwareEntryRole::AttributedData);

        SoftwareUsageGroupDto {
            software_id: id.to_string(),
            display_name: name.to_string(),
            publisher: None,
            category: RuleCategory::Dev,
            is_installed: true,
            install_kind: SoftwareInstallKind::Win32,
            total_bytes: total,
            ignored_bytes: 0,
            install_bytes: b.install,
            safe_bytes: b.safe,
            command_bytes: b.command,
            migrate_bytes: b.migrate,
            forbidden_bytes: b.forbidden,
            unknown_bytes: b.unknown,
            estimated_reclaim,
            recommended_plan_hint: None,
            entry_count: entries.len(),
            entries,
        }
    }

    fn assert_all_group_buckets_and_conservation(
        resp: &SoftwareAggregationResponse,
        baseline_totals: &HashMap<String, u64>,
    ) {
        let mut sum_total = 0u64;
        for g in &resp.items {
            assert_eq!(
                g.total_bytes,
                g.install_bytes
                    + g.safe_bytes
                    + g.command_bytes
                    + g.migrate_bytes
                    + g.forbidden_bytes
                    + g.unknown_bytes,
                "6-bucket conservation violated for {}",
                g.software_id
            );
            if let Some(&orig) = baseline_totals.get(&g.software_id) {
                assert_eq!(
                    g.total_bytes + g.ignored_bytes,
                    orig,
                    "total_bytes + ignored_bytes conservation violated for {} (total={}, ignored={}, orig={})",
                    g.software_id,
                    g.total_bytes,
                    g.ignored_bytes,
                    orig
                );
            }
            assert!(
                g.estimated_reclaim.is_none(),
                "aggregate_software_usage must never fabricate estimated_reclaim for {}",
                g.software_id
            );
            sum_total += g.total_bytes;
        }
        assert_eq!(sum_total, resp.aggregated_total_bytes);
    }

    #[test]
    fn ignore_deduction_covers_claimed_parent_child_and_cross_group_with_conservation() {
        let sandbox = SandboxDir::new("ignore_claimed");
        let state = make_test_state(&sandbox);
        let (tree, summary, inventory) = build_rich_test_tree_and_inventory(&sandbox);

        let dir_bytes = |path: &str| -> u64 {
            let nid = tree
                .find_by_path(path)
                .unwrap_or_else(|| panic!("missing {path}"));
            tree.get(nid).unwrap().allocated_bytes
        };
        let b_cursor_cache = dir_bytes(r"C:\Users\Alice\AppData\Roaming\Cursor\Cache");
        let b_cursor_roam = dir_bytes(r"C:\Users\Alice\AppData\Roaming\Cursor");
        let b_pf_cursor = dir_bytes(r"C:\Program Files\Cursor");
        let b_cursor_ext = dir_bytes(r"C:\Users\Alice\.cursor\extensions");
        let b_wx_files = dir_bytes(r"C:\Users\Alice\Documents\WeChat Files");
        let b_wx_cache =
            dir_bytes(r"C:\Users\Alice\Documents\WeChat Files\wxid_alice\FileStorage\Cache");
        let b_pf_custom = dir_bytes(r"C:\Program Files\CustomStudio");
        let b_pf_embedded = dir_bytes(r"C:\Program Files\CustomStudio\EmbeddedHelper");
        let b_local_custom = dir_bytes(r"C:\Users\Alice\AppData\Local\CustomStudio");

        state
            .ingest_scan_result(
                "C:".to_string(),
                summary,
                tree,
                None,
                false,
                None,
                &inventory,
            )
            .unwrap();

        let base = state
            .get_software_aggregation(&SoftwareAggregationRequest {
                volume: "C:".to_string(),
                min_total_bytes: Some(0),
                ..Default::default()
            })
            .unwrap();
        let baseline_totals: HashMap<String, u64> = base
            .items
            .iter()
            .map(|g| (g.software_id.clone(), g.total_bytes))
            .collect();
        assert!(base.items.iter().all(|g| g.ignored_bytes == 0));

        // 1. Ignore child claimed cache under Cursor (non-ignored parent Roaming\Cursor remains active).
        // 2. Ignore parent WeChat Files AND its nested claimed Cache (same group, no double deduction).
        // 3. Ignore CustomStudio install root which contains cross-group EmbeddedHelper.
        state
            .add_ignored_path(r"C:\Users\Alice\AppData\Roaming\Cursor\Cache", None)
            .unwrap();
        state
            .add_ignored_path(r"C:\Users\Alice\Documents\WeChat Files", None)
            .unwrap();
        state
            .add_ignored_path(
                r"C:\Users\Alice\Documents\WeChat Files\wxid_alice\FileStorage\Cache",
                None,
            )
            .unwrap();
        state
            .add_ignored_path(r"C:\Program Files\CustomStudio", None)
            .unwrap();

        let resp = state
            .get_software_aggregation(&SoftwareAggregationRequest {
                volume: "C:".to_string(),
                min_total_bytes: Some(0),
                ..Default::default()
            })
            .unwrap();
        assert_all_group_buckets_and_conservation(&resp, &baseline_totals);

        let cursor = resp
            .items
            .iter()
            .find(|g| g.display_name == "Cursor")
            .unwrap();
        assert_eq!(cursor.safe_bytes, 0);
        assert_eq!(cursor.ignored_bytes, b_cursor_cache);
        assert_eq!(cursor.unknown_bytes, b_cursor_roam - b_cursor_cache);
        assert_eq!(
            cursor.total_bytes,
            b_pf_cursor + b_cursor_ext + (b_cursor_roam - b_cursor_cache)
        );
        // Because Cursor's safe cache is ignored, hint must fall through to ManualGuideOnly (extensions).
        assert_eq!(
            cursor.recommended_plan_hint.as_ref().map(|h| h.hint_kind),
            Some(SoftwarePlanHintKind::ManualGuideOnly)
        );

        let wechat = resp
            .items
            .iter()
            .find(|g| g.display_name == "微信")
            .unwrap();
        assert_eq!(wechat.total_bytes, 0);
        assert_eq!(wechat.safe_bytes, 0);
        assert_eq!(wechat.migrate_bytes, 0);
        assert_eq!(wechat.ignored_bytes, b_wx_files);
        assert!(wechat.recommended_plan_hint.is_none());

        let custom = resp
            .items
            .iter()
            .find(|g| g.display_name == "CustomStudio")
            .unwrap();
        assert_eq!(custom.install_bytes, 0);
        assert_eq!(custom.unknown_bytes, b_local_custom);
        assert_eq!(custom.ignored_bytes, b_pf_custom - b_pf_embedded);

        let embedded = resp
            .items
            .iter()
            .find(|g| g.display_name == "EmbeddedHelper")
            .unwrap();
        assert_eq!(embedded.total_bytes, 0);
        assert_eq!(embedded.ignored_bytes, b_pf_embedded);
        assert!(embedded.recommended_plan_hint.is_none());

        // Category summaries & top-level safe_bytes must also exclude ignored Cursor & WeChat caches.
        let ai_sum = resp
            .category_summaries
            .iter()
            .find(|s| s.category == RuleCategory::Ai)
            .unwrap();
        assert_eq!(ai_sum.safe_bytes, 0);
        assert_eq!(
            resp.total_safe_bytes,
            base.total_safe_bytes - b_cursor_cache - b_wx_cache
        );
    }

    #[test]
    fn ignore_deduction_handles_unattributed_subtrees_prefix_siblings_and_duplicates() {
        let sandbox = SandboxDir::new("ignore_unattr");
        let state = make_test_state(&sandbox);
        let root = sandbox.path.join("vol_c");
        fs::create_dir_all(&root).unwrap();

        // WeChat Files (claimed parent, migrate) with:
        // - root file: 40 KiB
        // - FileStorage\MsgAttach\a.bin (unclaimed): 12 KiB
        // - FileStorage\MsgAttach\Sub\b.bin (unclaimed, nested): 8 KiB
        // - FileStorage\MsgAttach-old\c.bin (unclaimed, shares string prefix with MsgAttach): 16 KiB
        // - FileStorage\Cache\thumb.jpg (claimed child, safe): 20 KiB
        write_sized_file(
            &root,
            r"Users\Alice\Documents\WeChat Files\chat.dat",
            (40 * KIB) as usize,
        );
        write_sized_file(
            &root,
            r"Users\Alice\Documents\WeChat Files\wxid_alice\FileStorage\MsgAttach\a.bin",
            (12 * KIB) as usize,
        );
        write_sized_file(
            &root,
            r"Users\Alice\Documents\WeChat Files\wxid_alice\FileStorage\MsgAttach\Sub\b.bin",
            (8 * KIB) as usize,
        );
        write_sized_file(
            &root,
            r"Users\Alice\Documents\WeChat Files\wxid_alice\FileStorage\MsgAttach-old\c.bin",
            (16 * KIB) as usize,
        );
        write_sized_file(
            &root,
            r"Users\Alice\Documents\WeChat Files\wxid_alice\FileStorage\Cache\thumb.jpg",
            (20 * KIB) as usize,
        );
        // CustomStudio (claimed) containing an unclaimed intermediate dir `Plugins` that wraps
        // cross-group claimed `EmbeddedHelper` + unclaimed `notes.bin`, plus a single ignored file.
        write_sized_file(
            &root,
            r"Program Files\CustomStudio\studio.exe",
            (24 * KIB) as usize,
        );
        write_sized_file(
            &root,
            r"Program Files\CustomStudio\single.pak",
            (4 * KIB) as usize,
        );
        write_sized_file(
            &root,
            r"Program Files\CustomStudio\Plugins\notes.bin",
            (12 * KIB) as usize,
        );
        write_sized_file(
            &root,
            r"Program Files\CustomStudio\Plugins\EmbeddedHelper\helper.exe",
            (16 * KIB) as usize,
        );

        let tree = walk_directory_tree(&root, "C:", &WalkOptions::default()).unwrap();
        let bytes_of = |p: &str| {
            tree.get(tree.find_by_path(p).unwrap())
                .unwrap()
                .allocated_bytes
        };
        let b_wx_files = bytes_of(r"C:\Users\Alice\Documents\WeChat Files");
        let b_wx_msg =
            bytes_of(r"C:\Users\Alice\Documents\WeChat Files\wxid_alice\FileStorage\MsgAttach");
        let b_wx_msg_old =
            bytes_of(r"C:\Users\Alice\Documents\WeChat Files\wxid_alice\FileStorage\MsgAttach-old");
        let b_wx_fs = bytes_of(r"C:\Users\Alice\Documents\WeChat Files\wxid_alice\FileStorage");
        let b_wx_cache =
            bytes_of(r"C:\Users\Alice\Documents\WeChat Files\wxid_alice\FileStorage\Cache");
        let b_custom = bytes_of(r"C:\Program Files\CustomStudio");
        let b_single = bytes_of(r"C:\Program Files\CustomStudio\single.pak");
        let b_plugins = bytes_of(r"C:\Program Files\CustomStudio\Plugins");
        let b_embedded = bytes_of(r"C:\Program Files\CustomStudio\Plugins\EmbeddedHelper");

        let file_allocated = tree.stats().file_allocated;
        let summary = VolumeSummary {
            volume: "C:".to_string(),
            label: Some("Windows".to_string()),
            filesystem: Some("NTFS".to_string()),
            scan_mode: ScanMode::MftRaw,
            total_capacity: 500_000_000_000,
            total_used: file_allocated,
            free_bytes: 500_000_000_000u64.saturating_sub(file_allocated),
            file_allocated,
            ghost_bytes: 0,
            meta_file_bytes: 0,
            total_files: tree.stats().total_files,
            total_dirs: tree.stats().total_dirs,
            scan_duration_ms: 5,
            ghost_breakdown: GhostBreakdown::from_ghost_and_vss(0, Some(0)),
            system_highlights: Vec::new(),
            scanned_at: 1_765_200_000_000,
        };
        let inventory = InstalledSoftwareInventory::from_entries(
            vec![
                make_uninstall("WeChat", "微信", Some("Tencent"), None),
                make_uninstall(
                    "CustomStudio",
                    "CustomStudio",
                    Some("Custom Labs"),
                    Some(r"C:\Program Files\CustomStudio"),
                ),
                make_uninstall(
                    "EmbeddedHelper",
                    "EmbeddedHelper",
                    Some("Other Vendor"),
                    Some(r"C:\Program Files\CustomStudio\Plugins\EmbeddedHelper"),
                ),
            ],
            Vec::new(),
        );

        state
            .ingest_scan_result(
                "C:".to_string(),
                summary,
                tree,
                None,
                false,
                None,
                &inventory,
            )
            .unwrap();

        let req = SoftwareAggregationRequest {
            volume: "C:".to_string(),
            min_total_bytes: Some(0),
            ..Default::default()
        };
        let base = state.get_software_aggregation(&req).unwrap();
        let baseline_totals: HashMap<String, u64> = base
            .items
            .iter()
            .map(|g| (g.software_id.clone(), g.total_bytes))
            .collect();

        let cache_guard = state.cached_scans().read().unwrap();
        let cached = cache_guard.get("C:").unwrap();
        let engine = state.rule_engine().read().unwrap();

        // Case 1: Ignore unattributed `MsgAttach` (with duplicate + nested `Sub`), leaving
        // `MsgAttach-old` (prefix-sharing sibling) untouched! Also ignore nonexistent & D: paths.
        let ignored_case1 = vec![
            make_ignored_entry(
                r"C:\Users\Alice\Documents\WeChat Files\wxid_alice\FileStorage\MsgAttach",
            ),
            make_ignored_entry(
                r"C:\Users\Alice\Documents\WeChat Files\wxid_alice\FileStorage\MsgAttach",
            ),
            make_ignored_entry(
                r"C:\Users\Alice\Documents\WeChat Files\wxid_alice\FileStorage\MsgAttach\Sub",
            ),
            make_ignored_entry(r"C:\Users\Alice\Documents\WeChat Files\DoesNotExist"),
            make_ignored_entry(r"D:\Users\Alice\Documents\WeChat Files"),
        ];
        let resp1 = aggregate_software_usage(
            "C:",
            cached,
            engine.env(),
            engine.blacklist(),
            &req,
            &ignored_case1,
        );
        assert_all_group_buckets_and_conservation(&resp1, &baseline_totals);
        let wx1 = resp1
            .items
            .iter()
            .find(|g| g.display_name == "微信")
            .unwrap();
        assert_eq!(wx1.ignored_bytes, b_wx_msg);
        assert_eq!(wx1.safe_bytes, b_wx_cache);
        assert_eq!(wx1.migrate_bytes, b_wx_files - b_wx_cache - b_wx_msg);

        // Case 1b: Ignoring `MsgAttach`, `MsgAttach-old`, AND `MsgAttach\Sub` simultaneously
        // (in ASCII `'-' < '\\'`, testing that `MsgAttach-old` never hides `MsgAttach` from `Sub`).
        let ignored_case1b = vec![
            make_ignored_entry(
                r"C:\Users\Alice\Documents\WeChat Files\wxid_alice\FileStorage\MsgAttach",
            ),
            make_ignored_entry(
                r"C:\Users\Alice\Documents\WeChat Files\wxid_alice\FileStorage\MsgAttach-old",
            ),
            make_ignored_entry(
                r"C:\Users\Alice\Documents\WeChat Files\wxid_alice\FileStorage\MsgAttach\Sub",
            ),
        ];
        let resp1b = aggregate_software_usage(
            "C:",
            cached,
            engine.env(),
            engine.blacklist(),
            &req,
            &ignored_case1b,
        );
        assert_all_group_buckets_and_conservation(&resp1b, &baseline_totals);
        let wx1b = resp1b
            .items
            .iter()
            .find(|g| g.display_name == "微信")
            .unwrap();
        assert_eq!(wx1b.ignored_bytes, b_wx_msg + b_wx_msg_old);

        // Case 2: Ignore unattributed `FileStorage` (which wraps BOTH unclaimed dirs AND claimed `Cache`),
        // plus unattributed `Plugins` (wrapping cross-group claimed `EmbeddedHelper`), plus `single.pak`.
        // Note: `Cache` and `EmbeddedHelper` must NOT be double-subtracted from their ancestors!
        let ignored_case2 = vec![
            make_ignored_entry(r"C:\Users\Alice\Documents\WeChat Files\wxid_alice\FileStorage"),
            make_ignored_entry(
                r"C:\Users\Alice\Documents\WeChat Files\wxid_alice\FileStorage\MsgAttach",
            ),
            make_ignored_entry(r"C:\Program Files\CustomStudio\Plugins"),
            make_ignored_entry(r"C:\Program Files\CustomStudio\single.pak"),
        ];
        let resp2 = aggregate_software_usage(
            "C:",
            cached,
            engine.env(),
            engine.blacklist(),
            &req,
            &ignored_case2,
        );
        assert_all_group_buckets_and_conservation(&resp2, &baseline_totals);

        let wx2 = resp2
            .items
            .iter()
            .find(|g| g.display_name == "微信")
            .unwrap();
        assert_eq!(wx2.safe_bytes, 0);
        assert_eq!(wx2.migrate_bytes, b_wx_files - b_wx_fs);
        assert_eq!(wx2.ignored_bytes, b_wx_fs);
        let wx_parent_entry = wx2
            .entries
            .iter()
            .find(|e| e.role == SoftwareEntryRole::DataMigrate)
            .unwrap();
        assert!(!wx_parent_entry.is_ignored);
        assert_eq!(wx_parent_entry.effective_bytes, b_wx_files - b_wx_fs);

        let custom2 = resp2
            .items
            .iter()
            .find(|g| g.display_name == "CustomStudio")
            .unwrap();
        let expected_custom_ignored = (b_plugins - b_embedded) + b_single;
        assert_eq!(custom2.ignored_bytes, expected_custom_ignored);
        assert_eq!(custom2.install_bytes, b_custom - b_plugins - b_single);

        let emb2 = resp2
            .items
            .iter()
            .find(|g| g.display_name == "EmbeddedHelper")
            .unwrap();
        assert_eq!(emb2.total_bytes, 0);
        assert_eq!(emb2.ignored_bytes, b_embedded);
    }

    #[test]
    fn sorting_separates_safe_cache_and_estimated_reclaim_without_fallback() {
        let mut groups = [
            make_synthetic_group(
                "none-huge-safe",
                "NoneHugeSafe",
                SyntheticBuckets {
                    safe: 900,
                    ..Default::default()
                },
                None,
            ),
            make_synthetic_group(
                "none-huge-total",
                "NoneHugeTotal",
                SyntheticBuckets {
                    install: 2000,
                    ..Default::default()
                },
                None,
            ),
            make_synthetic_group(
                "measured-zero",
                "MeasuredZero",
                SyntheticBuckets {
                    install: 10,
                    ..Default::default()
                },
                Some(EstimatedReclaimRange {
                    min_bytes: 0,
                    max_bytes: 0,
                    confidence: EstimateConfidence::Low,
                    basis: "sampled_wof".to_string(),
                }),
            ),
            make_synthetic_group(
                "measured-high",
                "MeasuredHigh",
                SyntheticBuckets {
                    install: 100,
                    safe: 10,
                    ..Default::default()
                },
                Some(EstimatedReclaimRange {
                    min_bytes: 50,
                    max_bytes: 120,
                    confidence: EstimateConfidence::Medium,
                    basis: "sampled_wof".to_string(),
                }),
            ),
            make_synthetic_group(
                "measured-low-huge-safe",
                "MeasuredLowHugeSafe",
                SyntheticBuckets {
                    safe: 500,
                    command: 1000,
                    ..Default::default()
                },
                Some(EstimatedReclaimRange {
                    min_bytes: 20,
                    max_bytes: 80,
                    confidence: EstimateConfidence::High,
                    basis: "docker_df_reported".to_string(),
                }),
            ),
            make_synthetic_group(
                "measured-high-tie-bigger-max",
                "MeasuredHighTieMax",
                SyntheticBuckets {
                    install: 100,
                    ..Default::default()
                },
                Some(EstimatedReclaimRange {
                    min_bytes: 50,
                    max_bytes: 200,
                    confidence: EstimateConfidence::Medium,
                    basis: "sampled_wof".to_string(),
                }),
            ),
        ];

        // SafeCacheDesc ignores command_bytes (900 > 500 even though 500 has 1000 command_bytes).
        groups.sort_by(|a, b| compare_software_groups(a, b, SoftwareSortBy::SafeCacheDesc));
        let safe_ids: Vec<&str> = groups.iter().map(|g| g.software_id.as_str()).collect();
        assert_eq!(safe_ids[0], "none-huge-safe");
        assert_eq!(safe_ids[1], "measured-low-huge-safe");
        assert_eq!(safe_ids[2], "measured-high");

        // Legacy ReclaimableDesc still sums safe + command (1500 > 900).
        groups.sort_by(|a, b| compare_software_groups(a, b, SoftwareSortBy::ReclaimableDesc));
        assert_eq!(groups[0].software_id, "measured-low-huge-safe");
        assert_eq!(groups[1].software_id, "none-huge-safe");

        // EstimatedReclaimDesc: Some ordered by min_bytes DESC (then max_bytes DESC),
        // Some(0) ranks ahead of ALL None items (even None with safe_bytes=900),
        // and None items break ties by total_bytes DESC (NOT safe_bytes!).
        groups.sort_by(|a, b| compare_software_groups(a, b, SoftwareSortBy::EstimatedReclaimDesc));
        let est_ids: Vec<&str> = groups.iter().map(|g| g.software_id.as_str()).collect();
        assert_eq!(
            est_ids,
            vec![
                "measured-high-tie-bigger-max",
                "measured-high",
                "measured-low-huge-safe",
                "measured-zero",
                "none-huge-total",
                "none-huge-safe",
            ]
        );
    }

    #[test]
    fn recommended_plan_hint_is_deterministic_and_respects_priority_and_ignore() {
        // 1. SafeCache takes priority & is executable.
        let g_safe = make_synthetic_group(
            "app-a",
            "AppA",
            SyntheticBuckets {
                install: 100,
                safe: 50,
                command: 200,
                migrate: 300,
                unknown: 400,
                ..Default::default()
            },
            None,
        );
        let h_safe = derive_recommended_plan_hint(&g_safe).expect("safe hint");
        assert_eq!(h_safe.hint_kind, SoftwarePlanHintKind::SafeCache);
        assert_eq!(h_safe.recipe_kind, Some(RecipeKind::SoftwareSafeCache));
        assert!(h_safe.is_executable);
        assert!(!h_safe.requires_confirmation);
        assert_eq!(h_safe.target_bytes, 50);
        assert_eq!(h_safe.target_entry_count, 1);

        // 2. Docker/WSL command target -> DockerWslSlim (executable, requires confirmation).
        let g_docker = make_synthetic_group(
            "rule:docker-desktop",
            "Docker Desktop",
            SyntheticBuckets {
                install: 100,
                command: 500,
                ..Default::default()
            },
            None,
        );
        let h_docker = derive_recommended_plan_hint(&g_docker).expect("docker hint");
        assert_eq!(h_docker.hint_kind, SoftwarePlanHintKind::DockerWslSlim);
        assert_eq!(h_docker.recipe_kind, Some(RecipeKind::DockerWslSlim));
        assert!(h_docker.is_executable);
        assert!(h_docker.requires_confirmation);
        assert_eq!(h_docker.target_bytes, 500);

        let g_wsl = make_synthetic_group(
            "uninstall:wsl2",
            "WSL2 (Windows Subsystem for Linux)",
            SyntheticBuckets {
                command: 300,
                ..Default::default()
            },
            None,
        );
        assert_eq!(
            derive_recommended_plan_hint(&g_wsl).map(|h| h.recipe_kind),
            Some(Some(RecipeKind::DockerWslSlim))
        );

        // 3. Non-Docker command target -> CommandSlim (not executable via RecipeKind).
        let g_cmd = make_synthetic_group(
            "rule:win-update",
            "Windows 更新",
            SyntheticBuckets {
                command: 400,
                ..Default::default()
            },
            None,
        );
        let h_cmd = derive_recommended_plan_hint(&g_cmd).expect("cmd hint");
        assert_eq!(h_cmd.hint_kind, SoftwarePlanHintKind::CommandSlim);
        assert_eq!(h_cmd.recipe_kind, None);
        assert!(!h_cmd.is_executable);

        // 4. Migrate only -> ManualGuideOnly.
        let g_mig = make_synthetic_group(
            "app-m",
            "AppM",
            SyntheticBuckets {
                install: 100,
                migrate: 250,
                unknown: 100,
                ..Default::default()
            },
            None,
        );
        let h_mig = derive_recommended_plan_hint(&g_mig).expect("migrate hint");
        assert_eq!(h_mig.hint_kind, SoftwarePlanHintKind::ManualGuideOnly);
        assert!(!h_mig.is_executable);
        assert_eq!(h_mig.target_bytes, 250);

        // 5. Unknown/attributed data only -> InspectOnly.
        let g_unk = make_synthetic_group(
            "app-u",
            "AppU",
            SyntheticBuckets {
                install: 100,
                unknown: 180,
                ..Default::default()
            },
            None,
        );
        let h_unk = derive_recommended_plan_hint(&g_unk).expect("inspect hint");
        assert_eq!(h_unk.hint_kind, SoftwarePlanHintKind::InspectOnly);
        assert!(!h_unk.is_executable);

        // 6. Install-only, protected-only, or zero-total (all ignored) -> None.
        let g_inst = make_synthetic_group(
            "app-i",
            "AppI",
            SyntheticBuckets {
                install: 100,
                ..Default::default()
            },
            None,
        );
        assert!(derive_recommended_plan_hint(&g_inst).is_none());
        let g_prot = make_synthetic_group(
            "app-p",
            "AppP",
            SyntheticBuckets {
                forbidden: 100,
                ..Default::default()
            },
            None,
        );
        assert!(derive_recommended_plan_hint(&g_prot).is_none());
        let mut g_empty = make_synthetic_group("app-e", "AppE", SyntheticBuckets::default(), None);
        g_empty.ignored_bytes = 500;
        assert!(derive_recommended_plan_hint(&g_empty).is_none());

        // 7. Ignored CacheSafe entry is excluded when safe_bytes is 0.
        let mut g_ign_cache = make_synthetic_group(
            "app-ic",
            "AppIC",
            SyntheticBuckets {
                install: 100,
                safe: 50,
                migrate: 200,
                ..Default::default()
            },
            None,
        );
        g_ign_cache
            .entries
            .iter_mut()
            .find(|e| e.role == SoftwareEntryRole::CacheSafe)
            .unwrap()
            .is_ignored = true;
        g_ign_cache.safe_bytes = 0;
        g_ign_cache.ignored_bytes = 50;
        g_ign_cache.total_bytes = 300;
        let h_ign = derive_recommended_plan_hint(&g_ign_cache).expect("fallback hint");
        assert_eq!(h_ign.hint_kind, SoftwarePlanHintKind::ManualGuideOnly);
    }

    #[test]
    fn software_sort_by_and_group_dto_serde_backwards_compatible() {
        assert_eq!(
            serde_json::to_string(&SoftwareSortBy::SafeCacheDesc).unwrap(),
            "\"safe_cache_desc\""
        );
        assert_eq!(
            serde_json::to_string(&SoftwareSortBy::EstimatedReclaimDesc).unwrap(),
            "\"estimated_reclaim_desc\""
        );
        assert_eq!(
            serde_json::from_str::<SoftwareSortBy>("\"reclaimable_desc\"").unwrap(),
            SoftwareSortBy::ReclaimableDesc
        );

        let legacy_json = serde_json::json!({
            "software_id": "rule:chrome",
            "display_name": "Google Chrome",
            "category": "browser",
            "is_installed": true,
            "install_kind": "win32",
            "total_bytes": 100,
            "install_bytes": 40,
            "safe_bytes": 60,
            "command_bytes": 0,
            "migrate_bytes": 0,
            "forbidden_bytes": 0,
            "unknown_bytes": 0,
            "entry_count": 0,
            "entries": []
        });
        let parsed: SoftwareUsageGroupDto = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(parsed.ignored_bytes, 0);
        assert!(parsed.estimated_reclaim.is_none());
        assert!(parsed.recommended_plan_hint.is_none());

        let reserialized = serde_json::to_value(&parsed).unwrap();
        assert_eq!(
            reserialized.get("ignored_bytes").and_then(|v| v.as_u64()),
            Some(0)
        );
        assert!(reserialized.get("estimated_reclaim").is_none());
        assert!(reserialized.get("recommended_plan_hint").is_none());
    }

    #[test]
    fn derive_recommended_plan_hint_upgrades_config_aware_adapters_and_honors_conflicts_and_downgrade_e53b(
    ) {
        use core_actions::{
            ConfigConflict, ConfigConflictKind, ConfigRelocateAvailability, EnvMigrationMode,
        };

        // 1. Ollama migrate-only group -> NativeRelocate + ConfigAwareRelocate (executable).
        let g_ollama = make_synthetic_group(
            "rule:ollama",
            "Ollama",
            SyntheticBuckets {
                install: 200,
                migrate: 8_000,
                ..Default::default()
            },
            None,
        );
        let h_ollama = derive_recommended_plan_hint(&g_ollama).expect("ollama hint");
        assert_eq!(h_ollama.hint_kind, SoftwarePlanHintKind::NativeRelocate);
        assert_eq!(h_ollama.recipe_kind, Some(RecipeKind::ConfigAwareRelocate));
        assert!(h_ollama.is_executable);
        assert!(h_ollama.requires_confirmation);
        assert_eq!(h_ollama.adapter_id.as_deref(), Some("cfg:ollama"));
        assert_eq!(h_ollama.target_bytes, 8_000);

        // 2. pnpm group with conflict probe -> carries `conflict_count` and conflict messaging.
        let g_npm = make_synthetic_group(
            "rule:nodejs-npm",
            "Node.js / npm",
            SyntheticBuckets {
                migrate: 2_000,
                ..Default::default()
            },
            None,
        );
        let npm_probe = ConfigAdapterProbeItem {
            adapter: ConfigAdapterId::Npm,
            adapter_id: "cfg:npm".to_string(),
            display_name: "npm 全局包缓存".to_string(),
            rule_id: "dev-npm-cache".to_string(),
            default_subdir: r"DevCache\npm-cache".to_string(),
            mechanism: ConfigRelocateMechanism::EnvAndConfigFile,
            availability: ConfigRelocateAvailability::Ready,
            downgrade_reason: None,
            manual_guide: ConfigAdapterId::Npm.manual_guide().to_string(),
            primary_env_var: Some("NPM_CONFIG_CACHE".to_string()),
            current_env_value: Some(r"D:\DevCache\npm-cache".to_string()),
            config_file_path: Some(std::path::PathBuf::from(r"C:\Users\Alice\.npmrc")),
            config_file_exists: true,
            current_config_value: Some(r"C:\LegacyNpm".to_string()),
            detected_source_dir: None,
            source_exists: false,
            effective_current_path: None,
            default_migration_mode: EnvMigrationMode::MoveToTarget,
            required_confirmation_key: None,
            running_processes: Vec::new(),
            conflicts: vec![ConfigConflict {
                kind: ConfigConflictKind::ConfigOverridesEnv,
                source_label: ".npmrc (cache=)".to_string(),
                current_value: Some(r"C:\LegacyNpm".to_string()),
                auto_resolvable: true,
                message: ".npmrc 中的 cache= 覆盖了 NPM_CONFIG_CACHE".to_string(),
            }],
            advisories: Vec::new(),
            has_hub_symlinks: false,
            hub_symlink_count: 0,
        };
        let h_npm = derive_recommended_plan_hint_with_config(
            &g_npm,
            Some(ConfigAdapterId::Npm),
            Some(&npm_probe),
        )
        .expect("npm hint");
        assert_eq!(h_npm.hint_kind, SoftwarePlanHintKind::NativeRelocate);
        assert_eq!(h_npm.recipe_kind, Some(RecipeKind::ConfigAwareRelocate));
        assert_eq!(h_npm.conflict_count, Some(1));
        assert!(h_npm.headline.contains("1 项配置冲突"));
        assert!(h_npm.detail.contains(".npmrc"));

        // 3. LM Studio downgraded probe -> honestly falls back to ManualGuideOnly (not executable).
        let g_lms = make_synthetic_group(
            "rule:lmstudio",
            "LM Studio",
            SyntheticBuckets {
                migrate: 12_000,
                ..Default::default()
            },
            None,
        );
        let lms_probe = ConfigAdapterProbeItem {
            adapter: ConfigAdapterId::LmStudio,
            adapter_id: "cfg:lm_studio".to_string(),
            display_name: "LM Studio 本地模型仓库".to_string(),
            rule_id: "ai-lmstudio-models".to_string(),
            default_subdir: r"AIModels\LMStudio".to_string(),
            mechanism: ConfigRelocateMechanism::ConfigFileOnly,
            availability: ConfigRelocateAvailability::DowngradedToGuide,
            downgrade_reason: Some("settings.json 缺少已知 modelsDirectory 字段".to_string()),
            manual_guide: ConfigAdapterId::LmStudio.manual_guide().to_string(),
            primary_env_var: None,
            current_env_value: None,
            config_file_path: None,
            config_file_exists: false,
            current_config_value: None,
            detected_source_dir: None,
            source_exists: false,
            effective_current_path: None,
            default_migration_mode: EnvMigrationMode::MoveToTarget,
            required_confirmation_key: None,
            running_processes: Vec::new(),
            conflicts: Vec::new(),
            advisories: Vec::new(),
            has_hub_symlinks: false,
            hub_symlink_count: 0,
        };
        let h_lms = derive_recommended_plan_hint_with_config(
            &g_lms,
            Some(ConfigAdapterId::LmStudio),
            Some(&lms_probe),
        )
        .expect("lmstudio downgraded hint");
        assert_eq!(h_lms.hint_kind, SoftwarePlanHintKind::ManualGuideOnly);
        assert!(h_lms.recipe_kind.is_none());
        assert!(!h_lms.is_executable);
        assert_eq!(h_lms.adapter_id.as_deref(), Some("cfg:lm_studio"));
    }
}
