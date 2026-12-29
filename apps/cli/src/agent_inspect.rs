//! Agent-ready 100% read-only inspection commands for `diskpulse-cli.exe` (Schema v2).
//!
//! Architectural contract — 4-layer semantic separation:
//! - `facts`: objective filesystem, accounting, timing, and scan-quality observations (with
//!   explicit `null` + `source.unavailable_fields` when pruned snapshots lack raw attributes).
//! - `evidence`: traceable domain annotations (YAML rules, structural fingerprints, orphan
//!   leftovers, installed software attribution, directory profile, Authenticode details) that AI
//!   can inspect and weigh against user intent.
//! - `policy`: non-bypassable engine guardrails (OS forbidden roots vs drillable structural
//!   containers, elevation boundary, `children_only` requirement, 4-state lock inspection, and
//!   honest CLI capability eligibility — never auto-recommending cleanup on unknown/migrate paths).
//! - `decision`: left strictly to the AI Agent and user.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use core_actions::{
    autopilot_exit_codes, discover_onedrive_sync_roots, path_requires_elevation_for_mutation,
    LockCheckOptions, LockInspector, LockingProcess, OneDriveSyncRootInfo, PathGuard,
    QuarantineFilter, QuarantineItemStatus, QuarantineStore, QuarantineSummary,
    WindowsRestartManager,
};
use core_mft::{
    is_cloud_reparse_tag, is_name_surrogate_reparse_tag, query_volume_space, DirectoryTree, NodeId,
    TreeNode, IO_REPARSE_TAG_APPEXECLINK, IO_REPARSE_TAG_LX_SYMLINK, IO_REPARSE_TAG_MOUNT_POINT,
    IO_REPARSE_TAG_SYMLINK, IO_REPARSE_TAG_WOF,
};
use core_protocol::{
    normalize_path_for_hash, normalize_volume, GhostBreakdown, ScanMode, SnapshotMeta,
    SnapshotTrigger, VolumeSummary,
};
use core_rules::{
    extract_canonical_extension, profile_directory, redact_embedded_paths_in_text,
    CompiledRuleEngine, EnvContext, InstalledSoftwareInventory, MatchOrigin, NodeClassification,
    OrphanConfig, ProfileConfig, ProtectedBlacklist, ProtectedPathKind, RiskLevel, RuleAction,
    SoftwareAttributionIndex, StructuralContainerKind, TreeClassification,
};
use core_snapshot::{
    generate_snapshot_id, DiffOptions, DiffSortMode, HashCollisionWarning, PruneOptions,
    RetentionReport, SnapshotStore,
};
use serde::{Deserialize, Serialize};

use crate::activity_probe::{
    collect_host_activity_snapshot, discover_external_data_pointers, discover_scoop_in_tree,
    match_activity_anchors_for_path, ActivityAnchorsDto, HostActivitySnapshot, ScoopDiagnosticsDto,
};
use crate::agent_plan::{discover_orphaned_quarantine_dirs, OrphanedQuarantineDirDto};
use crate::args::{
    CliRiskFilter, DetailLevel, DiffArgs, HotspotsArgs, IncludeSection, InspectArgs,
    LargeFilesArgs, OutputFormat, QuarantineListArgs, QuarantineStatusFilter, SnapshotCreateArgs,
    SnapshotsArgs, SoftwareArgs, SummaryArgs, TreeArgs, TreeSourceArgs,
};
use crate::engine::{
    acquire_volume_tree_with_meta, current_epoch_ms, is_path_ignored,
    load_compiled_rule_engine_with_status, load_ignored_paths, resolve_cli_data_dir,
    resolve_env_context, resolve_user_context, AcquiredVolumeTree, CliExecutionResult,
    CliRuntimeOverrides,
};
use crate::output::{format_bytes_human, redact_path, write_output_file_safely};

pub const CLI_READONLY_SCHEMA_VERSION: u32 = 2;
const MIB: u64 = 1024 * 1024;

pub const SNAPSHOT_UNAVAILABLE_FIELDS: &[&str] = &[
    "frn",
    "file_attributes",
    "is_reparse_point",
    "reparse_tag",
    "reparse_kind",
    "is_cloud_placeholder",
    "is_compressed_or_sparse",
    "hard_link_count",
    "is_hardlink_duplicate",
    "modified_time_ms",
];

// ============================================================================
// Shared Schema v2 Metadata / Provenance / Guardrail DTOs
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceInfoDto {
    pub kind: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at_ms: Option<i64>,
    pub is_pruned_snapshot: bool,
    pub unavailable_fields: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyInfoDto {
    pub read_only: bool,
    pub paths_redacted: bool,
    pub file_contents_read: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleEngineStatusDto {
    pub loaded: bool,
    pub rules_loaded: usize,
    pub yaml_matches: usize,
    pub fingerprint_matches: usize,
    pub orphan_matches: usize,
    pub unresolved_patterns: usize,
    pub skipped_env_patterns: usize,
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageInfoDto {
    pub total_matched: usize,
    pub returned: usize,
    pub offset: usize,
    pub limit: usize,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub omitted_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanQualityDto {
    pub total_logical_bytes: u64,
    pub meta_file_bytes: u64,
    pub total_nodes: u64,
    pub walk_errors: u64,
    pub hardlink_duplicate_entries: u64,
    pub hardlink_deduped_bytes: u64,
    pub cloud_placeholder_files: u64,
    pub cloud_placeholder_logical_bytes: u64,
    pub skipped_reparse_dirs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesystemFactsDto {
    /// 64-bit NTFS FRN serialized as string to avoid IEEE-754 precision loss in JS consumers.
    pub frn: Option<String>,
    pub file_attributes: Option<u32>,
    pub is_reparse_point: Option<bool>,
    pub reparse_tag: Option<u32>,
    pub reparse_kind: Option<String>,
    pub is_cloud_placeholder: Option<bool>,
    pub is_compressed_or_sparse: Option<bool>,
    pub hard_link_count: Option<u16>,
    pub is_hardlink_duplicate: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeFactsDto {
    pub is_dir: bool,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub own_allocated_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub modified_time_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_descendant_modified_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filesystem: Option<FilesystemFactsDto>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleEvidenceDto {
    pub origin: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    pub name: String,
    pub category: String,
    pub risk_hint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explain_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explain_impact: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recommended_actions: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command_examples: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint_evidence: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orphan_evidence: Option<serde_json::Value>,
    /// Populated when a single file (e.g. in `large-files`) inherits a rule reference from an
    /// ancestor directory rather than matching directly on its own path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inherited_from: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwareAttributionDto {
    pub software_id: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    pub source_kind: String,
    pub confidence: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_ancestor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InspectExtensionDto {
    pub extension: String,
    pub bytes: u64,
    pub file_count: u64,
    pub share_pct: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubdirProfileItemDto {
    pub rel_path: String,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub modified_time_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectChildFactDto {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub modified_time_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension: Option<String>,
    pub is_reparse_point: Option<bool>,
    pub is_cloud_placeholder: Option<bool>,
    pub is_compressed_or_sparse: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DirectoryProfileEvidenceDto {
    pub extensions_top: Vec<InspectExtensionDto>,
    pub extensions_total_count: usize,
    pub other_extensions_bytes: u64,
    pub depth2_subdirs: Vec<SubdirProfileItemDto>,
    pub depth2_subdirs_total: usize,
    pub depth2_subdirs_truncated: bool,
    pub latest_modified_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_modified_days_ago: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub associated_executable: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticode: Option<serde_json::Value>,
    pub signer_summary: String,
    pub signatures_probed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgeBucketItemDto {
    pub label: String,
    pub min_days: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_days: Option<u32>,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgeDistributionDto {
    pub reference_time_ms: i64,
    pub buckets: Vec<AgeBucketItemDto>,
    pub unknown_mtime_bytes: u64,
    pub unknown_mtime_file_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OlderThanSummaryDto {
    pub threshold_ms: i64,
    pub cutoff_time_ms: i64,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NodeEvidenceDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_match: Option<RuleEvidenceDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software_attribution: Option<SoftwareAttributionDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<DirectoryProfileEvidenceDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_children: Option<Vec<DirectChildFactDto>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_children_total: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub age_buckets: Option<AgeDistributionDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub older_than: Option<OlderThanSummaryDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity_anchors: Option<ActivityAnchorsDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuralContainerInfoDto {
    pub kind: String,
    pub drilldown_recommended: bool,
    pub identity: String,
    pub explain_summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockInspectionDto {
    /// Four-state lock probe status: `not_requested` | `checked` | `unavailable` | `error`.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processes: Option<Vec<LockingProcess>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliCapabilityStateDto {
    /// `candidate` | `denied` | `not_applicable`
    pub status: String,
    pub requires_live_plan: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reason_codes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unchecked: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliCapabilitiesDto {
    pub quarantine: CliCapabilityStateDto,
    pub dehydrate: CliCapabilityStateDto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodePolicyDto {
    /// `allowed` | `children_only` | `forbidden`
    pub delete_policy: String,
    /// `allowed` | `forbidden`
    pub junction_policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structural_container: Option<StructuralContainerInfoDto>,
    pub requires_elevation: bool,
    pub children_only_required: bool,
    pub is_ignored: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locks: Option<LockInspectionDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_capabilities: Option<CliCapabilitiesDto>,
}

// ============================================================================
// Command Report DTOs (Schema v2)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskBucketDto {
    pub risk_hint: String,
    pub count: usize,
    pub allocated_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryBucketDto {
    pub category: String,
    pub count: usize,
    pub allocated_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TreeEntryDto {
    pub path: String,
    pub name: String,
    pub depth: usize,
    pub facts: NodeFactsDto,
    pub evidence: NodeEvidenceDto,
    pub policy: NodePolicyDto,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SummaryReportDto {
    pub schema_version: u32,
    pub volume: String,
    pub tree_source: String,
    pub source: SourceInfoDto,
    pub privacy: PrivacyInfoDto,
    pub rule_engine: RuleEngineStatusDto,
    pub read_only: bool,
    pub paths_redacted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_capacity: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_used: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub free_bytes: Option<u64>,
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
    pub top_directories: Vec<TreeEntryDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_snapshot: Option<SnapshotMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_summary: Option<QuarantineSummary>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TreeReportDto {
    pub schema_version: u32,
    pub volume: String,
    pub root_path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roots: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_roots: Vec<String>,
    pub tree_source: String,
    pub source: SourceInfoDto,
    pub privacy: PrivacyInfoDto,
    pub rule_engine: RuleEngineStatusDto,
    pub read_only: bool,
    pub paths_redacted: bool,
    pub max_depth: usize,
    pub min_size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub older_than_ms: Option<i64>,
    pub page: PageInfoDto,
    pub entries: Vec<TreeEntryDto>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HotspotsReportDto {
    pub schema_version: u32,
    pub volume: String,
    pub root_path: String,
    pub tree_source: String,
    pub source: SourceInfoDto,
    pub privacy: PrivacyInfoDto,
    pub rule_engine: RuleEngineStatusDto,
    pub read_only: bool,
    pub paths_redacted: bool,
    pub min_size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub older_than_ms: Option<i64>,
    pub page: PageInfoDto,
    pub entries: Vec<TreeEntryDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InspectTargetDto {
    pub requested_path: String,
    pub volume: Option<String>,
    /// `ok` | `not_found` | `error`
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facts: Option<NodeFactsDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<NodeEvidenceDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<NodePolicyDto>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InspectReportDto {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    pub tree_source: String,
    pub source: SourceInfoDto,
    pub privacy: PrivacyInfoDto,
    pub rule_engine: RuleEngineStatusDto,
    pub read_only: bool,
    pub file_contents_read: bool,
    pub paths_redacted: bool,
    pub total_requested: usize,
    pub found_count: usize,
    pub not_found_count: usize,
    pub items: Vec<InspectTargetDto>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LargeFileItemDto {
    pub path: String,
    pub name: String,
    pub extension: String,
    pub facts: NodeFactsDto,
    pub evidence: NodeEvidenceDto,
    pub policy: NodePolicyDto,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LargeFilesReportDto {
    pub schema_version: u32,
    pub volume: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_path: Option<String>,
    pub tree_source: String,
    pub source: SourceInfoDto,
    pub privacy: PrivacyInfoDto,
    pub rule_engine: RuleEngineStatusDto,
    pub read_only: bool,
    pub paths_redacted: bool,
    pub min_size_bytes: u64,
    pub total_matched_bytes: u64,
    pub page: PageInfoDto,
    pub items: Vec<LargeFileItemDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwareAttributedPathDto {
    pub path: String,
    /// `install_body` | `rule_safe_cache` | `rule_command` | `rule_migrate` | `other_attributed`
    pub role: String,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution_confidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwareUsageItemDto {
    pub software_id: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    pub install_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_family_name: Option<String>,
    pub is_system_component: bool,
    pub category: String,
    pub total_bytes: u64,
    pub install_body_bytes: u64,
    pub rule_safe_cache_bytes: u64,
    pub rule_command_bytes: u64,
    pub rule_migrate_bytes: u64,
    pub other_attributed_bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub install_dirs: Vec<String>,
    pub paths_total: usize,
    pub paths_truncated: bool,
    pub paths: Vec<SoftwareAttributedPathDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity_anchors: Option<ActivityAnchorsDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwareReportDto {
    pub schema_version: u32,
    pub volume: String,
    pub tree_source: String,
    pub source: SourceInfoDto,
    pub privacy: PrivacyInfoDto,
    pub rule_engine: RuleEngineStatusDto,
    pub read_only: bool,
    pub paths_redacted: bool,
    pub page: PageInfoDto,
    pub items: Vec<SoftwareUsageItemDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scoop_diagnostics: Option<ScoopDiagnosticsDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotsReportDto {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    pub page: PageInfoDto,
    pub items: Vec<SnapshotMeta>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotCreateReportDto {
    pub schema_version: u32,
    pub volume: String,
    pub tree_source: String,
    pub source: SourceInfoDto,
    pub privacy: PrivacyInfoDto,
    pub scan_quality: ScanQualityDto,
    pub paths_redacted: bool,
    pub min_file_bytes: u64,
    pub snapshot: SnapshotMeta,
    pub stored_node_count: usize,
    pub stored_dir_count: usize,
    pub stored_file_count: usize,
    pub pruned_file_count: usize,
    pub collision_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub collisions: Vec<HashCollisionWarning>,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention: Option<RetentionReport>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffItemDto {
    pub path: String,
    pub is_dir: bool,
    pub kind: String,
    pub before_bytes: u64,
    pub after_bytes: u64,
    pub delta_bytes: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_time_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<NodeEvidenceDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<NodePolicyDto>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffReportDto {
    pub schema_version: u32,
    pub volume: String,
    pub base_snapshot_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_snapshot_created_at_ms: Option<i64>,
    pub target_source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_observed_at_ms: Option<i64>,
    pub source: SourceInfoDto,
    pub privacy: PrivacyInfoDto,
    pub rule_engine: RuleEngineStatusDto,
    pub read_only: bool,
    pub paths_redacted: bool,
    pub min_delta_bytes: u64,
    pub delta_total_used: i64,
    pub delta_file_allocated: i64,
    pub page: PageInfoDto,
    pub items: Vec<DiffItemDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineListItemDto {
    pub id: String,
    pub orig_path: String,
    pub staged_path: String,
    pub location_mode: String,
    pub reclaims_source_immediately: bool,
    pub size_bytes: u64,
    pub moved_at: i64,
    pub expire_at: i64,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineListReportDto {
    pub schema_version: u32,
    pub privacy: PrivacyInfoDto,
    pub read_only: bool,
    pub paths_redacted: bool,
    pub summary: QuarantineSummary,
    pub page: PageInfoDto,
    pub items: Vec<QuarantineListItemDto>,
    #[serde(default)]
    pub orphaned_dir_count: usize,
    #[serde(default)]
    pub orphaned_total_bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub orphaned_quarantine_dirs: Vec<OrphanedQuarantineDirDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

// ============================================================================
// Shared Helpers (Provenance, Metadata Extraction, Redaction, Guardrails)
// ============================================================================

pub(crate) fn risk_label(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Safe => "safe",
        RiskLevel::Command => "command",
        RiskLevel::Migrate => "migrate",
        RiskLevel::Forbidden => "forbidden",
    }
}

pub(crate) fn category_label(cat: core_rules::RuleCategory) -> String {
    serde_json::to_value(cat)
        .ok()
        .and_then(|v| v.as_str().map(ToString::to_string))
        .unwrap_or_else(|| "dev".to_string())
}

fn enum_snake_label<T: Serialize>(value: &T, fallback: &str) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(ToString::to_string))
        .unwrap_or_else(|| fallback.to_string())
}

pub(crate) fn decode_reparse_tag(tag: Option<u32>) -> Option<String> {
    let t = tag?;
    let label = if t == IO_REPARSE_TAG_MOUNT_POINT {
        "mount_point_or_junction"
    } else if t == IO_REPARSE_TAG_SYMLINK {
        "symlink"
    } else if t == IO_REPARSE_TAG_WOF {
        "wof_compressed"
    } else if t == IO_REPARSE_TAG_APPEXECLINK {
        "app_exec_link"
    } else if t == IO_REPARSE_TAG_LX_SYMLINK {
        "wsl_lx_symlink"
    } else if is_cloud_reparse_tag(t) {
        "cloud_placeholder"
    } else if is_name_surrogate_reparse_tag(t) {
        "other_name_surrogate"
    } else {
        "other"
    };
    Some(label.to_string())
}

pub(crate) fn build_source_info(
    acquired: &AcquiredVolumeTree,
    redact: bool,
    env: &EnvContext,
    user_profile: Option<&str>,
) -> SourceInfoDto {
    let unavailable_fields = if acquired.is_pruned_snapshot {
        SNAPSHOT_UNAVAILABLE_FIELDS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        Vec::new()
    };
    SourceInfoDto {
        kind: acquired.source_kind.clone(),
        detail: maybe_redact_tree_source(&acquired.tree_source, redact, env, user_profile),
        observed_at_ms: acquired.observed_at_ms,
        is_pruned_snapshot: acquired.is_pruned_snapshot,
        unavailable_fields,
    }
}

pub(crate) fn build_scan_quality(tree: &DirectoryTree) -> ScanQualityDto {
    let s = tree.stats();
    ScanQualityDto {
        total_logical_bytes: s.total_logical_bytes,
        meta_file_bytes: s.meta_file_bytes,
        total_nodes: s.total_nodes,
        walk_errors: s.walk_errors,
        hardlink_duplicate_entries: s.hardlink_duplicate_entries,
        hardlink_deduped_bytes: s.hardlink_deduped_bytes,
        cloud_placeholder_files: s.cloud_placeholder_files,
        cloud_placeholder_logical_bytes: s.cloud_placeholder_logical_bytes,
        skipped_reparse_dirs: s.skipped_reparse_dirs,
    }
}

pub(crate) fn build_rule_engine_status(
    engine: Option<&CompiledRuleEngine>,
    cls: Option<&TreeClassification>,
    load_error: Option<String>,
    redact: bool,
    env: &EnvContext,
) -> RuleEngineStatusDto {
    match engine {
        Some(eng) => {
            let diag = eng.diagnostics();
            let warnings = diag
                .probe_warnings
                .iter()
                .map(|w| {
                    if redact {
                        redact_embedded_paths_in_text(w, env)
                    } else {
                        w.clone()
                    }
                })
                .collect();
            RuleEngineStatusDto {
                loaded: true,
                rules_loaded: diag.loaded_rule_count,
                yaml_matches: cls.map_or(0, |c| c.yaml_match_count),
                fingerprint_matches: cls.map_or(0, |c| c.fingerprint_match_count),
                orphan_matches: cls.map_or(0, |c| c.orphan_match_count),
                unresolved_patterns: diag.unresolved_patterns.len(),
                skipped_env_patterns: diag.skipped_env_patterns.len(),
                warnings,
                error: None,
            }
        }
        None => RuleEngineStatusDto {
            loaded: false,
            rules_loaded: 0,
            yaml_matches: 0,
            fingerprint_matches: 0,
            orphan_matches: 0,
            unresolved_patterns: 0,
            skipped_env_patterns: 0,
            warnings: Vec::new(),
            error: load_error.map(|e| {
                if redact {
                    redact_embedded_paths_in_text(&e, env)
                } else {
                    e
                }
            }),
        },
    }
}

pub(crate) fn maybe_redact(
    raw: &str,
    redact: bool,
    env: &EnvContext,
    user_profile: Option<&str>,
) -> String {
    if redact {
        redact_path(raw, env, user_profile)
    } else {
        raw.to_string()
    }
}

pub(crate) fn expand_user_profile_placeholder(raw: &str, user_profile: &str) -> String {
    let trimmed = raw.trim();
    let profile_clean = user_profile.trim().trim_end_matches(['\\', '/']);
    if profile_clean.is_empty() {
        return trimmed.to_string();
    }
    const TOKEN: &str = "%USERPROFILE%";
    if trimmed.len() >= TOKEN.len()
        && trimmed
            .get(..TOKEN.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(TOKEN))
    {
        let rest = &trimmed[TOKEN.len()..];
        if rest.is_empty() {
            return profile_clean.replace('/', "\\");
        }
        if rest.starts_with('\\') || rest.starts_with('/') {
            return format!(
                "{}{}",
                profile_clean.replace('/', "\\"),
                rest.replace('/', "\\")
            );
        }
    }
    trimmed.to_string()
}

pub(crate) fn maybe_redact_tree_source(
    src: &str,
    redact: bool,
    env: &EnvContext,
    user_profile: Option<&str>,
) -> String {
    if !redact {
        return src.to_string();
    }
    if let Some(raw_dir) = src.strip_prefix("walk_dir:") {
        return format!("walk_dir:{}", redact_path(raw_dir, env, user_profile));
    }
    redact_embedded_paths_in_text(src, env)
}

fn redact_locking_processes_in_place(
    procs: &mut [LockingProcess],
    redact: bool,
    env: &EnvContext,
    user_profile: Option<&str>,
) {
    if !redact {
        return;
    }
    for proc in procs {
        if let Some(ref exe) = proc.executable_path {
            proc.executable_path = Some(redact_path(exe, env, user_profile));
        }
    }
}

fn redact_rel_subpath_if_needed(
    full_path: &str,
    rel_subpath: &str,
    redact: bool,
    env: &EnvContext,
    user_profile: Option<&str>,
) -> String {
    if !redact {
        return rel_subpath.to_string();
    }
    let base = full_path.trim().replace('/', "\\");
    let base_trimmed = base.trim_end_matches('\\');
    let base_redacted = redact_path(base_trimmed, env, user_profile);
    let base_already_inside_profile = base_redacted.starts_with("%USERPROFILE%");
    if !base_already_inside_profile {
        let full = format!(r"{base_trimmed}\{rel_subpath}");
        let redacted = redact_path(&full, env, user_profile);
        if redacted.starts_with("%USERPROFILE%") {
            return redacted;
        }
    }
    redact_embedded_paths_in_text(rel_subpath, env)
}

fn redact_json_value_paths(
    val: serde_json::Value,
    redact: bool,
    env: &EnvContext,
    user_profile: Option<&str>,
) -> serde_json::Value {
    if !redact {
        return val;
    }
    match val {
        serde_json::Value::String(s) => {
            let p = redact_path(&s, env, user_profile);
            serde_json::Value::String(redact_embedded_paths_in_text(&p, env))
        }
        serde_json::Value::Array(arr) => serde_json::Value::Array(
            arr.into_iter()
                .map(|v| redact_json_value_paths(v, true, env, user_profile))
                .collect(),
        ),
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.into_iter()
                .map(|(k, v)| (k, redact_json_value_paths(v, true, env, user_profile)))
                .collect(),
        ),
        other => other,
    }
}

pub(crate) fn classify_tree_full(
    tree: &DirectoryTree,
    rule_engine: Option<&CompiledRuleEngine>,
    inv: &InstalledSoftwareInventory,
) -> (
    Option<TreeClassification>,
    HashMap<NodeId, NodeClassification>,
) {
    let mut map = HashMap::new();
    let Some(engine) = rule_engine else {
        return (None, map);
    };
    let classified = engine.classify_tree_with_inventory(tree, inv, &OrphanConfig::default());
    for item in &classified.items {
        map.insert(item.node_id, item.clone());
    }
    (Some(classified), map)
}

pub(crate) fn load_software_inventory(
    overrides: &CliRuntimeOverrides,
    user_sid: Option<&str>,
    env: &EnvContext,
) -> InstalledSoftwareInventory {
    if let Some(inv) = &overrides.software_inventory {
        return inv.clone();
    }
    InstalledSoftwareInventory::collect_for_user_sid_with_env(user_sid, env)
}

fn section_enabled(detail: DetailLevel, include: &[IncludeSection], sec: IncludeSection) -> bool {
    include.contains(&sec)
        || match detail {
            DetailLevel::Full => true,
            DetailLevel::Standard => matches!(
                sec,
                IncludeSection::Filesystem
                    | IncludeSection::Rules
                    | IncludeSection::Attribution
                    | IncludeSection::Profile
                    | IncludeSection::Children
                    | IncludeSection::Members
                    | IncludeSection::Activity
            ),
            DetailLevel::Compact => false,
        }
}

fn build_filesystem_facts(node: &TreeNode, is_pruned_snapshot: bool) -> FilesystemFactsDto {
    if is_pruned_snapshot {
        return FilesystemFactsDto {
            frn: None,
            file_attributes: None,
            is_reparse_point: None,
            reparse_tag: None,
            reparse_kind: None,
            is_cloud_placeholder: None,
            is_compressed_or_sparse: None,
            hard_link_count: None,
            is_hardlink_duplicate: None,
        };
    }
    FilesystemFactsDto {
        frn: node.frn.map(|f| f.to_string()),
        file_attributes: Some(node.file_attributes),
        is_reparse_point: Some(node.is_reparse_point),
        reparse_tag: node.reparse_tag,
        reparse_kind: decode_reparse_tag(node.reparse_tag),
        is_cloud_placeholder: Some(node.is_cloud_placeholder),
        is_compressed_or_sparse: Some(node.is_compressed_or_sparse),
        hard_link_count: Some(node.hard_link_count),
        is_hardlink_duplicate: Some(node.is_hardlink_duplicate),
    }
}

fn build_node_facts(
    node: &TreeNode,
    is_pruned_snapshot: bool,
    include_filesystem: bool,
    latest_descendant_modified_ms: Option<i64>,
) -> NodeFactsDto {
    let modified_time_ms = if is_pruned_snapshot || node.modified_time_ms <= 0 {
        None
    } else {
        Some(node.modified_time_ms)
    };
    let extension = if node.is_dir {
        None
    } else {
        Some(extract_canonical_extension(&node.name))
    };
    NodeFactsDto {
        is_dir: node.is_dir,
        allocated_bytes: node.allocated_bytes,
        logical_bytes: node.logical_bytes,
        own_allocated_bytes: node.own_allocated_bytes,
        file_count: node.file_count,
        dir_count: node.dir_count,
        modified_time_ms,
        latest_descendant_modified_ms,
        extension,
        filesystem: include_filesystem.then(|| build_filesystem_facts(node, is_pruned_snapshot)),
    }
}

pub(crate) fn command_example_for_template_id(template_id: &str) -> Option<&'static str> {
    match template_id {
        "uv_cache_prune" => Some("uv cache prune"),
        "pip_cache_purge" => Some("pip cache purge"),
        "conda_clean_all" => Some("conda clean --all --yes"),
        "npm_cache_clean" => Some("npm cache clean --force"),
        "pnpm_store_prune" => Some("pnpm store prune"),
        "yarn_cache_clean" => Some("yarn cache clean"),
        "cargo_cache_clean" => Some("cargo cache --autoclean"),
        "nuget_locals_clear" => Some("dotnet nuget locals all --clear"),
        "go_clean_modcache" => Some("go clean -modcache -cache"),
        "docker_builder_prune" => Some("docker builder prune --force"),
        "docker_image_prune_dangling" => Some("docker image prune --force"),
        "compact_vhdx" => Some("wsl --shutdown; Optimize-VHD -Path <vhdx_path> -Mode Full"),
        "wsl_manage_move" => Some("wsl --shutdown; wsl --manage <Distro> --move <TargetDir>"),
        "dism_start_component_cleanup" => {
            Some("dism.exe /Online /Cleanup-Image /StartComponentCleanup")
        }
        "powercfg_hibernate_off" => Some("powercfg.exe /hibernate off"),
        "vssadmin_resize_shadowstorage" => {
            Some("vssadmin.exe resize shadowstorage /For=C: /On=C: /MaxSize=5%")
        }
        "pnputil_delete_old_drivers" => Some("pnputil.exe /delete-driver <oemN.inf>"),
        "windows_update_cache_clean" => Some(
            "Stop-Service wuauserv,bits; Remove-Item C:\\Windows\\SoftwareDistribution\\Download\\* -Recurse -Force; Start-Service wuauserv,bits",
        ),
        "windows_delivery_optimization_clean" => {
            Some("Delete-DeliveryOptimizationCache -Force")
        }
        "windows_search_rebuild" => Some(
            "Stop-Service WSearch; Remove-Item C:\\ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows\\Windows.edb -Force; Start-Service WSearch",
        ),
        "empty_recycle_bin" => Some("Clear-RecycleBin -Force"),
        "wof_compact_user" | "wof_compact_privileged" => {
            Some("compact.exe /c /s:<TargetDir> /exe:xpress8k")
        }
        "msix_move_package" => Some("Move-AppxPackage -Package <PackageFullName> -Volume <Volume>"),
        _ => None,
    }
}

pub(crate) fn enrich_action_json_with_command_example(
    mut val: serde_json::Value,
) -> serde_json::Value {
    if let Some(obj) = val.as_object_mut() {
        if let Some(tid) = obj.get("template_id").and_then(|v| v.as_str()) {
            if let Some(example) = command_example_for_template_id(tid) {
                obj.insert(
                    "command_example".to_string(),
                    serde_json::Value::String(example.to_string()),
                );
            }
        }
    }
    val
}

fn compute_subtree_age_stats(
    tree: &DirectoryTree,
    root_id: NodeId,
    now_ms: i64,
    is_pruned_snapshot: bool,
    older_than_ms: Option<i64>,
    want_buckets: bool,
) -> (Option<AgeDistributionDto>, Option<OlderThanSummaryDto>) {
    const MS_PER_DAY: i64 = 86_400_000;
    if !want_buckets && older_than_ms.is_none() {
        return (None, None);
    }

    let cutoff_ms = older_than_ms.map(|d| now_ms.saturating_sub(d));
    let mut older_alloc = 0u64;
    let mut older_logical = 0u64;
    let mut older_files = 0u64;

    // Buckets: 0: <7d, 1: 7d-15d, 2: 15d-30d, 3: 30d-90d, 4: 90d+
    let mut b_alloc = [0u64; 5];
    let mut b_logical = [0u64; 5];
    let mut b_files = [0u64; 5];
    let mut unk_alloc = 0u64;
    let mut unk_files = 0u64;

    let mut stack = vec![root_id];
    while let Some(nid) = stack.pop() {
        let Some(node) = tree.get(nid) else {
            continue;
        };
        if node.is_meta {
            continue;
        }
        if node.is_dir {
            if !is_pruned_snapshot && node.is_name_surrogate_reparse() {
                continue;
            }
            for cid in tree.children(nid) {
                stack.push(cid);
            }
            continue;
        }
        if node.is_hardlink_duplicate {
            continue;
        }
        let alloc = node.own_allocated_bytes;
        let logical = node.logical_bytes;
        let mtime = if is_pruned_snapshot {
            0
        } else {
            node.modified_time_ms
        };
        if mtime <= 0 {
            unk_alloc = unk_alloc.saturating_add(alloc);
            unk_files = unk_files.saturating_add(1);
            continue;
        }
        if let Some(cut) = cutoff_ms {
            if mtime <= cut {
                older_alloc = older_alloc.saturating_add(alloc);
                older_logical = older_logical.saturating_add(logical);
                older_files = older_files.saturating_add(1);
            }
        }
        if want_buckets {
            let age_ms = now_ms.saturating_sub(mtime).max(0);
            let age_days = age_ms / MS_PER_DAY;
            let idx = if age_days < 7 {
                0
            } else if age_days < 15 {
                1
            } else if age_days < 30 {
                2
            } else if age_days < 90 {
                3
            } else {
                4
            };
            b_alloc[idx] = b_alloc[idx].saturating_add(alloc);
            b_logical[idx] = b_logical[idx].saturating_add(logical);
            b_files[idx] = b_files[idx].saturating_add(1);
        }
    }

    let age_buckets = want_buckets.then(|| AgeDistributionDto {
        reference_time_ms: now_ms,
        buckets: vec![
            AgeBucketItemDto {
                label: "<7d".to_string(),
                min_days: 0,
                max_days: Some(7),
                allocated_bytes: b_alloc[0],
                logical_bytes: b_logical[0],
                file_count: b_files[0],
            },
            AgeBucketItemDto {
                label: "7d-15d".to_string(),
                min_days: 7,
                max_days: Some(15),
                allocated_bytes: b_alloc[1],
                logical_bytes: b_logical[1],
                file_count: b_files[1],
            },
            AgeBucketItemDto {
                label: "15d-30d".to_string(),
                min_days: 15,
                max_days: Some(30),
                allocated_bytes: b_alloc[2],
                logical_bytes: b_logical[2],
                file_count: b_files[2],
            },
            AgeBucketItemDto {
                label: "30d-90d".to_string(),
                min_days: 30,
                max_days: Some(90),
                allocated_bytes: b_alloc[3],
                logical_bytes: b_logical[3],
                file_count: b_files[3],
            },
            AgeBucketItemDto {
                label: "90d+".to_string(),
                min_days: 90,
                max_days: None,
                allocated_bytes: b_alloc[4],
                logical_bytes: b_logical[4],
                file_count: b_files[4],
            },
        ],
        unknown_mtime_bytes: unk_alloc,
        unknown_mtime_file_count: unk_files,
    });

    let older_than = older_than_ms.map(|threshold_ms| OlderThanSummaryDto {
        threshold_ms,
        cutoff_time_ms: cutoff_ms.unwrap_or(now_ms),
        allocated_bytes: older_alloc,
        logical_bytes: older_logical,
        file_count: older_files,
    });

    (age_buckets, older_than)
}

fn build_rule_evidence(
    cls: &NodeClassification,
    include_full_explain: bool,
    redact: bool,
    env: &EnvContext,
    user_profile: Option<&str>,
) -> RuleEvidenceDto {
    let rule_id = match &cls.origin {
        MatchOrigin::YamlRule { rule_id, .. } => Some(rule_id.clone()),
        _ => None,
    };
    let origin = redact_json_value_paths(
        serde_json::to_value(&cls.origin).unwrap_or(serde_json::Value::Null),
        redact,
        env,
        user_profile,
    );
    let mut command_examples: Vec<String> = Vec::new();
    let recommended_actions: Vec<serde_json::Value> = cls
        .actions
        .iter()
        .filter_map(|a| {
            if let RuleAction::Command { template_id, .. }
            | RuleAction::NativeMove {
                template_id: Some(template_id),
                ..
            } = a
            {
                if let Some(ex) = command_example_for_template_id(template_id) {
                    if !command_examples.iter().any(|s| s == ex) {
                        command_examples.push(ex.to_string());
                    }
                }
            }
            serde_json::to_value(a).ok()
        })
        .map(enrich_action_json_with_command_example)
        .map(|v| redact_json_value_paths(v, redact, env, user_profile))
        .collect();
    let fingerprint_evidence = cls
        .fingerprint_evidence
        .as_ref()
        .and_then(|fe| serde_json::to_value(fe).ok())
        .map(|v| redact_json_value_paths(v, redact, env, user_profile));
    let orphan_evidence = cls
        .orphan_evidence
        .as_ref()
        .and_then(|oe| serde_json::to_value(oe).ok())
        .map(|v| redact_json_value_paths(v, redact, env, user_profile));
    let (explain_summary, explain_impact) = if include_full_explain {
        (
            Some(if redact {
                redact_embedded_paths_in_text(&cls.explain.summary, env)
            } else {
                cls.explain.summary.clone()
            }),
            Some(if redact {
                redact_embedded_paths_in_text(&cls.explain.impact, env)
            } else {
                cls.explain.impact.clone()
            }),
        )
    } else {
        (None, None)
    };
    RuleEvidenceDto {
        origin,
        rule_id,
        name: if redact {
            redact_embedded_paths_in_text(&cls.name, env)
        } else {
            cls.name.clone()
        },
        category: category_label(cls.category),
        risk_hint: risk_label(cls.risk_level).to_string(),
        explain_summary,
        explain_impact,
        recommended_actions,
        command_examples,
        fingerprint_evidence,
        orphan_evidence,
        inherited_from: None,
    }
}

fn find_software_attribution(
    tree: &DirectoryTree,
    node_id: NodeId,
    sw_index: &SoftwareAttributionIndex,
    redact: bool,
    env: &EnvContext,
    user_profile: Option<&str>,
) -> Option<SoftwareAttributionDto> {
    let node = tree.get(node_id)?;
    let mut cursor = Some(if node.is_dir {
        node_id
    } else {
        node.parent.unwrap_or(node_id)
    });
    while let Some(cid) = cursor {
        let cpath = tree.full_path(cid);
        if let Some(a) = sw_index.match_directory_path(&cpath, env) {
            return Some(SoftwareAttributionDto {
                software_id: a.software_id,
                display_name: if redact {
                    redact_embedded_paths_in_text(&a.display_name, env)
                } else {
                    a.display_name
                },
                publisher: a.publisher.map(|p| {
                    if redact {
                        redact_embedded_paths_in_text(&p, env)
                    } else {
                        p
                    }
                }),
                source_kind: enum_snake_label(&a.source_kind, "win32"),
                confidence: enum_snake_label(&a.confidence, "strong_name"),
                reason: if redact {
                    redact_embedded_paths_in_text(&a.reason, env)
                } else {
                    a.reason
                },
                matched_ancestor: Some(maybe_redact(&cpath, redact, env, user_profile)),
            });
        }
        cursor = tree.get(cid).and_then(|n| n.parent);
    }
    None
}

fn has_yaml_ancestor_in_map(
    tree: &DirectoryTree,
    node_id: NodeId,
    cls_map: &HashMap<NodeId, NodeClassification>,
) -> bool {
    let mut cur = tree.get(node_id).and_then(|n| n.parent);
    let mut steps = 0usize;
    while let Some(anc_id) = cur {
        if anc_id == tree.root_id() || steps >= tree.len() {
            break;
        }
        steps += 1;
        if cls_map
            .get(&anc_id)
            .is_some_and(|c| matches!(c.origin, MatchOrigin::YamlRule { .. }))
        {
            return true;
        }
        cur = tree.get(anc_id).and_then(|n| n.parent);
    }
    false
}

fn is_under_active_onedrive_root(full_path: &str, sync_roots: &[OneDriveSyncRootInfo]) -> bool {
    let norm = normalize_path_for_hash(full_path);
    sync_roots.iter().any(|r| {
        if !r.is_active_cloud_sync_root {
            return false;
        }
        let rn = normalize_path_for_hash(&r.canonical_path);
        norm.len() > rn.len() && norm.starts_with(rn.as_str()) && norm.as_bytes()[rn.len()] == b'\\'
    })
}

fn structural_container_info(kind: StructuralContainerKind) -> StructuralContainerInfoDto {
    StructuralContainerInfoDto {
        kind: enum_snake_label(&kind, "enclosing_container"),
        drilldown_recommended: true,
        identity: kind.identity().to_string(),
        explain_summary: kind.explain_summary().to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_node_policy(
    full_path: &str,
    node: &TreeNode,
    is_pruned_snapshot: bool,
    cls: Option<&NodeClassification>,
    blacklist: &ProtectedBlacklist,
    guard: &PathGuard,
    sync_roots: &[OneDriveSyncRootInfo],
    ignored_paths: &[String],
    user_context: &core_protocol::UserContext,
    locks: Option<LockInspectionDto>,
    include_capabilities: bool,
) -> NodePolicyDto {
    let norm = normalize_path_for_hash(full_path);
    let blacklist_delete_kind = blacklist.check_delete_forbidden(full_path);
    let blacklist_junction_kind = blacklist.check_junction_forbidden(full_path);
    let structural_kind = blacklist.classify_structural_container(full_path);
    // `children_only` applies strictly to directory containers (never to single files).
    let rule_children_only = node.is_dir
        && cls.is_some_and(|c| {
            c.actions.iter().any(|a| {
                matches!(
                    a,
                    RuleAction::Quarantine {
                        children_only: true,
                        ..
                    }
                )
            })
        });
    let guard_children_only = node.is_dir && guard.requires_children_only_for_delete(&norm);
    let children_only_required = rule_children_only || guard_children_only;

    let guard_delete_err = guard.ensure_delete_scope_allowed(full_path, children_only_required);
    let guard_junction_err = guard.ensure_junction_allowed(full_path);

    let is_delete_forbidden = blacklist_delete_kind.is_some() || guard_delete_err.is_err();
    let is_junction_forbidden = blacklist_junction_kind.is_some() || guard_junction_err.is_err();

    let delete_policy = if is_delete_forbidden {
        "forbidden"
    } else if children_only_required {
        "children_only"
    } else {
        "allowed"
    };
    let junction_policy = if is_junction_forbidden {
        "forbidden"
    } else {
        "allowed"
    };

    let protection_kind = blacklist_delete_kind
        .or(blacklist_junction_kind)
        .map(|k| enum_snake_label(&k, "protected"))
        .or_else(|| {
            if is_delete_forbidden && is_under_active_onedrive_root(full_path, sync_roots) {
                Some(enum_snake_label(
                    &ProtectedPathKind::OneDriveRoot,
                    "one_drive_root",
                ))
            } else {
                None
            }
        });

    let requires_elevation =
        path_requires_elevation_for_mutation(Path::new(full_path), user_context);
    let is_ignored = is_path_ignored(full_path, ignored_paths);

    let cli_capabilities = if include_capabilities {
        // Quarantine capability assessment (candidate != recommended).
        let mut q_reasons = Vec::new();
        let mut q_unchecked = Vec::new();
        if is_delete_forbidden {
            q_reasons.push(
                protection_kind
                    .clone()
                    .unwrap_or_else(|| "delete_protected".to_string()),
            );
        }
        if requires_elevation {
            q_reasons.push("elevation_required".to_string());
        }
        if !is_pruned_snapshot && node.is_reparse_point {
            // Single leaf files tagged `IO_REPARSE_TAG_WOF` (e.g. DiskPulse/Windows transparent
            // WOF file compression) are permitted by `is_reparse_kind_allowed` once live `plan`
            // verifies `WOF_PROVIDER_FILE`; directory reparse points & all other tags are denied.
            let maybe_wof_leaf = !node.is_dir && node.reparse_tag == Some(IO_REPARSE_TAG_WOF);
            if maybe_wof_leaf {
                q_unchecked.push("wof_provider_verification".to_string());
            } else {
                q_reasons.push("reparse_point".to_string());
            }
        }
        if is_pruned_snapshot {
            q_unchecked.push("reparse_point".to_string());
        }
        match locks.as_ref().map(|l| l.status.as_str()) {
            Some("checked") => {
                if !children_only_required
                    && locks
                        .as_ref()
                        .and_then(|l| l.processes.as_ref())
                        .is_some_and(|p| !p.is_empty())
                {
                    q_reasons.push("file_locked".to_string());
                }
            }
            Some("error") => {
                q_unchecked.push("locks_probe_failed".to_string());
            }
            _ => {
                q_unchecked.push("locks".to_string());
            }
        }
        q_unchecked.push("destination_free_space".to_string());
        q_unchecked.push("live_disk_path_guard".to_string());

        let quarantine = CliCapabilityStateDto {
            status: if q_reasons.is_empty() {
                "candidate".to_string()
            } else {
                "denied".to_string()
            },
            requires_live_plan: true,
            reason_codes: q_reasons,
            unchecked: q_unchecked,
        };

        // OneDrive dehydrate capability assessment (single file inside active OneDrive sync root).
        let under_onedrive = is_under_active_onedrive_root(full_path, sync_roots);
        let dehydrate = if node.is_dir {
            CliCapabilityStateDto {
                status: "not_applicable".to_string(),
                requires_live_plan: true,
                reason_codes: vec!["dehydrate_requires_file".to_string()],
                unchecked: Vec::new(),
            }
        } else if !under_onedrive {
            CliCapabilityStateDto {
                status: "not_applicable".to_string(),
                requires_live_plan: true,
                reason_codes: vec!["outside_onedrive_sync_root".to_string()],
                unchecked: Vec::new(),
            }
        } else {
            let mut d_reasons = Vec::new();
            let mut d_unchecked = vec![
                "cloud_filter_in_sync_state".to_string(),
                "pinned_attribute".to_string(),
            ];
            if requires_elevation {
                d_reasons.push("elevation_required".to_string());
            }
            if !is_pruned_snapshot && node.is_cloud_placeholder && node.own_allocated_bytes == 0 {
                d_reasons.push("already_dehydrated".to_string());
            }
            if !is_pruned_snapshot && node.is_name_surrogate_reparse() {
                d_reasons.push("reparse_point".to_string());
            }
            if is_pruned_snapshot {
                d_unchecked.push("cloud_placeholder_state".to_string());
            }
            CliCapabilityStateDto {
                status: if d_reasons.is_empty() {
                    "candidate".to_string()
                } else {
                    "denied".to_string()
                },
                requires_live_plan: true,
                reason_codes: d_reasons,
                unchecked: d_unchecked,
            }
        };

        Some(CliCapabilitiesDto {
            quarantine,
            dehydrate,
        })
    } else {
        None
    };

    NodePolicyDto {
        delete_policy: delete_policy.to_string(),
        junction_policy: junction_policy.to_string(),
        protection_kind,
        structural_container: structural_kind.map(structural_container_info),
        requires_elevation,
        children_only_required,
        is_ignored,
        locks,
        cli_capabilities,
    }
}

#[derive(Clone, Copy)]
struct RedactCtx<'a> {
    redact: bool,
    env: &'a EnvContext,
    user_profile: Option<&'a str>,
}

fn collect_structured_depth2_subdirs(
    tree: &DirectoryTree,
    root_id: NodeId,
    full_path: &str,
    limit: usize,
    is_pruned_snapshot: bool,
    rctx: RedactCtx<'_>,
) -> (Vec<SubdirProfileItemDto>, usize, bool) {
    let mut rows: Vec<SubdirProfileItemDto> = Vec::new();
    for c1 in tree.children(root_id) {
        let Some(n1) = tree.get(c1) else {
            continue;
        };
        if !n1.is_dir || n1.is_meta {
            continue;
        }
        rows.push(SubdirProfileItemDto {
            rel_path: redact_rel_subpath_if_needed(
                full_path,
                &n1.name,
                rctx.redact,
                rctx.env,
                rctx.user_profile,
            ),
            allocated_bytes: n1.allocated_bytes,
            logical_bytes: n1.logical_bytes,
            file_count: n1.file_count,
            dir_count: n1.dir_count,
            modified_time_ms: if is_pruned_snapshot || n1.modified_time_ms <= 0 {
                None
            } else {
                Some(n1.modified_time_ms)
            },
        });
        if !n1.is_name_surrogate_reparse() {
            for c2 in tree.children(c1) {
                let Some(n2) = tree.get(c2) else {
                    continue;
                };
                if !n2.is_dir || n2.is_meta {
                    continue;
                }
                let raw_rel = format!(r"{}\{}", n1.name, n2.name);
                rows.push(SubdirProfileItemDto {
                    rel_path: redact_rel_subpath_if_needed(
                        full_path,
                        &raw_rel,
                        rctx.redact,
                        rctx.env,
                        rctx.user_profile,
                    ),
                    allocated_bytes: n2.allocated_bytes,
                    logical_bytes: n2.logical_bytes,
                    file_count: n2.file_count,
                    dir_count: n2.dir_count,
                    modified_time_ms: if is_pruned_snapshot || n2.modified_time_ms <= 0 {
                        None
                    } else {
                        Some(n2.modified_time_ms)
                    },
                });
            }
        }
    }
    rows.sort_by(|a, b| {
        b.allocated_bytes
            .cmp(&a.allocated_bytes)
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });
    let total = rows.len();
    let truncated = total > limit;
    rows.truncate(limit);
    (rows, total, truncated)
}

fn collect_direct_children_facts(
    tree: &DirectoryTree,
    node_id: NodeId,
    limit: usize,
    is_pruned_snapshot: bool,
    redact: bool,
    env: &EnvContext,
    user_profile: Option<&str>,
) -> (Vec<DirectChildFactDto>, usize) {
    let mut rows: Vec<DirectChildFactDto> = tree
        .children(node_id)
        .filter_map(|cid| {
            let n = tree.get(cid)?;
            if n.is_meta || n.is_hardlink_duplicate {
                return None;
            }
            let fp = tree.full_path(cid);
            let display_path = maybe_redact(&fp, redact, env, user_profile);
            let display_name = if redact && display_path == "%USERPROFILE%" {
                "%USERPROFILE%".to_string()
            } else {
                n.name.clone()
            };
            Some(DirectChildFactDto {
                name: display_name,
                path: display_path,
                is_dir: n.is_dir,
                allocated_bytes: n.allocated_bytes,
                logical_bytes: n.logical_bytes,
                file_count: n.file_count,
                dir_count: n.dir_count,
                modified_time_ms: if is_pruned_snapshot || n.modified_time_ms <= 0 {
                    None
                } else {
                    Some(n.modified_time_ms)
                },
                extension: if n.is_dir {
                    None
                } else {
                    Some(extract_canonical_extension(&n.name))
                },
                is_reparse_point: (!is_pruned_snapshot).then_some(n.is_reparse_point),
                is_cloud_placeholder: (!is_pruned_snapshot).then_some(n.is_cloud_placeholder),
                is_compressed_or_sparse: (!is_pruned_snapshot).then_some(n.is_compressed_or_sparse),
            })
        })
        .collect();
    rows.sort_by(|a, b| {
        b.allocated_bytes
            .cmp(&a.allocated_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    let total = rows.len();
    rows.truncate(limit);
    (rows, total)
}

fn count_distinct_extensions_in_subtree(tree: &DirectoryTree, root_id: NodeId) -> usize {
    let mut set = std::collections::HashSet::new();
    let mut stack = vec![root_id];
    while let Some(nid) = stack.pop() {
        let Some(node) = tree.get(nid) else {
            continue;
        };
        if node.is_meta || node.is_hardlink_duplicate {
            continue;
        }
        if node.is_dir {
            if nid == root_id || !node.is_name_surrogate_reparse() {
                for cid in tree.children(nid) {
                    stack.push(cid);
                }
            }
        } else {
            set.insert(extract_canonical_extension(&node.name));
        }
    }
    set.len()
}

fn slice_page<T>(
    mut all: Vec<T>,
    offset: usize,
    limit: usize,
    bytes_of: impl Fn(&T) -> u64,
) -> (Vec<T>, PageInfoDto) {
    let total_matched = all.len();
    let start = offset.min(total_matched);
    let end = start.saturating_add(limit).min(total_matched);
    let omitted_bytes = if end < total_matched {
        Some(all[end..].iter().map(&bytes_of).sum())
    } else {
        None
    };
    let page_items: Vec<T> = all.drain(start..end).collect();
    let returned = page_items.len();
    let truncated = end < total_matched;
    let page = PageInfoDto {
        total_matched,
        returned,
        offset: start,
        limit,
        truncated,
        omitted_bytes,
    };
    (page_items, page)
}

fn emit_formatted<T: Serialize>(
    value: &T,
    format: OutputFormat,
    compact_json: bool,
    markdown_fn: impl FnOnce() -> String,
    table_fn: impl FnOnce() -> String,
    output_path: Option<&Path>,
) -> CliExecutionResult {
    let rendered = match format {
        OutputFormat::Json => {
            let res = if compact_json {
                serde_json::to_string(value)
            } else {
                serde_json::to_string_pretty(value)
            };
            match res {
                Ok(s) => s,
                Err(err) => {
                    return CliExecutionResult::err(
                        autopilot_exit_codes::INTERNAL_ERROR,
                        format!("JSON 序列化失败: {err}"),
                    );
                }
            }
        }
        OutputFormat::Markdown => markdown_fn(),
        OutputFormat::Table => table_fn(),
    };

    if let Some(path) = output_path {
        if let Err(err) = write_output_file_safely(path, &rendered) {
            return CliExecutionResult::err(err.exit_code(), err.to_string());
        }
    }
    CliExecutionResult::ok(rendered)
}

// ============================================================================
// 1. `diskpulse-cli summary`
// ============================================================================

pub fn execute_summary(args: &SummaryArgs, overrides: &CliRuntimeOverrides) -> CliExecutionResult {
    let data_dir = match resolve_cli_data_dir(args.data_dir.as_deref()) {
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

    let env = resolve_env_context(overrides);
    let blacklist = ProtectedBlacklist::from_env(&env);
    let sync_roots = overrides
        .onedrive_sync_roots
        .clone()
        .unwrap_or_else(discover_onedrive_sync_roots);
    let mut guard = PathGuard::from_user_context(&user_context);
    for root in &sync_roots {
        if root.is_active_cloud_sync_root {
            guard = guard.with_onedrive_root(&root.canonical_path);
        }
    }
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
        &env,
    );

    let mut warnings = Vec::new();
    if !rule_status.loaded {
        warnings.push(rule_status.error.clone().unwrap_or_else(|| {
            "未加载 YAML 规则引擎，本次汇总仅包含客观文件系统统计。".to_string()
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

    let (total_capacity, total_used, free_bytes, ghost_bytes, ghost_breakdown) =
        if matches!(args.tree_source, TreeSourceArgs::WalkDir(_)) {
            (None, None, None, None, None)
        } else if let Ok(space) = query_volume_space(&canonical_vol) {
            let used = space.total_capacity.saturating_sub(space.free_bytes);
            let ghost = VolumeSummary::compute_ghost_bytes(used, tree.root().allocated_bytes);
            let breakdown = GhostBreakdown::from_ghost_and_vss(ghost, None);
            (
                Some(space.total_capacity),
                Some(used),
                Some(space.free_bytes),
                Some(ghost),
                Some(breakdown),
            )
        } else {
            (None, None, None, None, None)
        };

    // Deduplicated per-risk & per-category buckets + union-deduped total classified bytes so
    // `unclassified_allocated_bytes` reconciles cleanly against `file_allocated_bytes`.
    let mut risk_counts: BTreeMap<&'static str, (usize, u64)> = BTreeMap::new();
    let mut cat_counts: BTreeMap<String, (usize, u64)> = BTreeMap::new();
    let mut classified_nodes: Vec<(String, &NodeClassification)> = cls_map
        .values()
        .map(|c| (normalize_path_for_hash(&c.path), c))
        .collect();
    classified_nodes.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));

    let is_prefix_covered = |norm: &str, prefixes: &[String]| {
        prefixes.iter().any(|p| {
            norm == *p
                || (norm.len() > p.len()
                    && norm.starts_with(p.as_str())
                    && norm.as_bytes()[p.len()] == b'\\')
        })
    };

    let mut seen_prefixes_by_risk: HashMap<&'static str, Vec<String>> = HashMap::new();
    let mut seen_prefixes_by_cat: HashMap<String, Vec<String>> = HashMap::new();
    let mut seen_prefixes_union: Vec<String> = Vec::new();
    let mut union_classified_bytes = 0u64;

    for (norm, cls) in classified_nodes {
        if !is_prefix_covered(&norm, &seen_prefixes_union) {
            seen_prefixes_union.push(norm.clone());
            union_classified_bytes = union_classified_bytes.saturating_add(cls.allocated_bytes);
        }

        let r = risk_label(cls.risk_level);
        let risk_prefixes = seen_prefixes_by_risk.entry(r).or_default();
        if !is_prefix_covered(&norm, risk_prefixes) {
            risk_prefixes.push(norm.clone());
            let entry = risk_counts.entry(r).or_insert((0, 0));
            entry.0 += 1;
            entry.1 = entry.1.saturating_add(cls.allocated_bytes);
        }

        let cat = category_label(cls.category);
        let cat_prefixes = seen_prefixes_by_cat.entry(cat.clone()).or_default();
        if !is_prefix_covered(&norm, cat_prefixes) {
            cat_prefixes.push(norm);
            let c_entry = cat_counts.entry(cat).or_insert((0, 0));
            c_entry.0 += 1;
            c_entry.1 = c_entry.1.saturating_add(cls.allocated_bytes);
        }
    }

    let unclassified_allocated_bytes = tree
        .root()
        .allocated_bytes
        .saturating_sub(union_classified_bytes);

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

    let include_fs = section_enabled(args.detail, &args.include, IncludeSection::Filesystem);
    let include_rules = section_enabled(args.detail, &args.include, IncludeSection::Rules);
    let include_attr = section_enabled(args.detail, &args.include, IncludeSection::Attribution);
    let include_full_explain = args.detail == DetailLevel::Full;

    let mut top_dirs: Vec<TreeEntryDto> = tree
        .children(NodeId::ROOT)
        .filter_map(|cid| {
            let node = tree.get(cid)?;
            if !node.is_dir || node.is_meta {
                return None;
            }
            Some(build_tree_entry_dto(
                tree,
                cid,
                1,
                acquired.is_pruned_snapshot,
                include_fs,
                include_rules,
                include_full_explain,
                include_attr,
                &cls_map,
                Some(&sw_index),
                &blacklist,
                &guard,
                &sync_roots,
                &ignored_paths,
                &user_context,
                args.redact_paths,
                &env,
                Some(&user_context.user_profile),
            ))
        })
        .collect();
    top_dirs.sort_by_key(|a| std::cmp::Reverse(a.facts.allocated_bytes));
    top_dirs.truncate(args.top);

    let latest_snapshot = SnapshotStore::open_in_data_dir(&data_dir)
        .ok()
        .and_then(|store| store.latest_snapshot(&canonical_vol).ok().flatten());
    let quarantine_summary = QuarantineStore::open_in_data_dir(&data_dir)
        .ok()
        .and_then(|store| store.summary(Some(current_epoch_ms(overrides))).ok());

    let source = build_source_info(
        &acquired,
        args.redact_paths,
        &env,
        Some(&user_context.user_profile),
    );
    let report = SummaryReportDto {
        schema_version: CLI_READONLY_SCHEMA_VERSION,
        volume: canonical_vol,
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
        total_capacity,
        total_used,
        free_bytes,
        file_allocated_bytes: tree.root().allocated_bytes,
        ghost_bytes,
        ghost_breakdown,
        total_files: tree.root().file_count,
        total_dirs: tree.root().dir_count,
        scan_quality: build_scan_quality(tree),
        risk_breakdown,
        unclassified_allocated_bytes,
        category_breakdown,
        top_directories: top_dirs,
        latest_snapshot,
        quarantine_summary,
        warnings,
    };

    emit_formatted(
        &report,
        args.format,
        args.compact_json,
        || format_summary_markdown(&report),
        || format_summary_table(&report),
        args.output.as_deref(),
    )
}

// ============================================================================
// 2. `diskpulse-cli tree`
// ============================================================================

pub fn execute_tree(args: &TreeArgs, overrides: &CliRuntimeOverrides) -> CliExecutionResult {
    let data_dir = match resolve_cli_data_dir(args.data_dir.as_deref()) {
        Ok(d) => d,
        Err(res) => return res,
    };
    let user_context = match resolve_user_context(overrides) {
        Ok(u) => u,
        Err(res) => return res,
    };
    let raw_volume = if !args.volume.trim().is_empty() {
        args.volume.clone()
    } else if let Some(inferred) = args.paths.iter().find_map(|p| {
        let expanded = expand_user_profile_placeholder(p, &user_context.user_profile);
        let b = expanded.trim().as_bytes();
        (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
            .then(|| format!("{}:", (b[0] as char).to_ascii_uppercase()))
    }) {
        inferred
    } else {
        return CliExecutionResult::err(
            autopilot_exit_codes::INVALID_ARGS,
            "tree 无法从 --path 推断卷，请显式传入 --volume <C:>",
        );
    };
    let canonical_vol = match normalize_volume(&raw_volume) {
        Ok(v) => v,
        Err(err) => {
            return CliExecutionResult::err(
                autopilot_exit_codes::INVALID_ARGS,
                format!("无效卷参数 '{raw_volume}': {err}"),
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

    let env = resolve_env_context(overrides);
    let mut start_nodes: Vec<NodeId> = Vec::new();
    let mut found_roots: Vec<String> = Vec::new();
    let mut missing_roots: Vec<String> = Vec::new();

    if args.paths.is_empty() {
        start_nodes.push(NodeId::ROOT);
        found_roots.push(maybe_redact(
            &tree.full_path(NodeId::ROOT),
            args.redact_paths,
            &env,
            Some(&user_context.user_profile),
        ));
    } else {
        for raw_path in &args.paths {
            let expanded = expand_user_profile_placeholder(raw_path, &user_context.user_profile);
            if let Some(p_vol) = {
                let b = expanded.trim().as_bytes();
                (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
                    .then(|| format!("{}:", (b[0] as char).to_ascii_uppercase()))
            } {
                if !p_vol.eq_ignore_ascii_case(&canonical_vol) {
                    let display_raw = maybe_redact(
                        raw_path,
                        args.redact_paths,
                        &env,
                        Some(&user_context.user_profile),
                    );
                    return CliExecutionResult::err(
                        autopilot_exit_codes::INVALID_ARGS,
                        format!(
                            "tree 单次仅支持同卷批量下钻：路径 '{display_raw}' 展开后属于卷 {p_vol}，与目标卷 {canonical_vol} 不一致；请分卷查询或改用多卷 inspect"
                        ),
                    );
                }
            }
            match tree.find_by_path(&expanded) {
                Some(id) => {
                    if !start_nodes.contains(&id) {
                        start_nodes.push(id);
                    }
                    found_roots.push(maybe_redact(
                        &tree.full_path(id),
                        args.redact_paths,
                        &env,
                        Some(&user_context.user_profile),
                    ));
                }
                None => {
                    missing_roots.push(maybe_redact(
                        raw_path,
                        args.redact_paths,
                        &env,
                        Some(&user_context.user_profile),
                    ));
                }
            }
        }
        if start_nodes.is_empty() {
            if args.paths.len() == 1 {
                let display_missing = maybe_redact(
                    &args.paths[0],
                    args.redact_paths,
                    &env,
                    Some(&user_context.user_profile),
                );
                return CliExecutionResult::err(
                    autopilot_exit_codes::LOCK_BUSY_OR_UNAVAILABLE,
                    format!("在卷 {canonical_vol} 目录树中未找到路径 '{display_missing}'"),
                );
            }
            return CliExecutionResult::err(
                autopilot_exit_codes::LOCK_BUSY_OR_UNAVAILABLE,
                format!(
                    "在卷 {canonical_vol} 目录树中未找到全部 {} 个请求路径",
                    args.paths.len()
                ),
            );
        }
    }

    let blacklist = ProtectedBlacklist::from_env(&env);
    let sync_roots = overrides
        .onedrive_sync_roots
        .clone()
        .unwrap_or_else(discover_onedrive_sync_roots);
    let mut guard = PathGuard::from_user_context(&user_context);
    for root in &sync_roots {
        if root.is_active_cloud_sync_root {
            guard = guard.with_onedrive_root(&root.canonical_path);
        }
    }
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
        &env,
    );
    let min_bytes = args.min_size_mb.saturating_mul(MIB);
    let now_ms = current_epoch_ms(overrides);

    // When `--risk` is requested without an explicit `--depth`, penetrate the entire subtree so
    // deep rule matches (`command` / `migrate` / `safe`) are never hidden behind shallow depth=2.
    let effective_max_depth = if args.risk_filter.is_some() && !args.depth_explicit {
        64
    } else {
        args.depth
    };

    let include_fs = section_enabled(args.detail, &args.include, IncludeSection::Filesystem);
    let include_rules = section_enabled(args.detail, &args.include, IncludeSection::Rules);
    let include_attr = section_enabled(args.detail, &args.include, IncludeSection::Attribution);
    let include_age_buckets = args.include.contains(&IncludeSection::AgeBuckets);
    let include_full_explain = args.detail == DetailLevel::Full;

    let mut seen_nodes: HashSet<NodeId> = HashSet::new();
    let mut matched_entries: Vec<(NodeId, TreeEntryDto)> = Vec::new();
    for &start_node in &start_nodes {
        collect_tree_entries(
            tree,
            start_node,
            0,
            effective_max_depth,
            min_bytes,
            args.risk_filter,
            args.older_than_ms,
            now_ms,
            acquired.is_pruned_snapshot,
            include_fs,
            include_rules,
            include_full_explain,
            include_attr,
            &cls_map,
            Some(&sw_index),
            &blacklist,
            &guard,
            &sync_roots,
            &ignored_paths,
            &user_context,
            args.redact_paths,
            &env,
            Some(&user_context.user_profile),
            &mut seen_nodes,
            &mut matched_entries,
        );
    }

    if args.older_than_ms.is_some() {
        matched_entries.sort_by(|(_, a), (_, b)| {
            let a_old = a
                .evidence
                .older_than
                .as_ref()
                .map_or(a.facts.allocated_bytes, |o| o.allocated_bytes);
            let b_old = b
                .evidence
                .older_than
                .as_ref()
                .map_or(b.facts.allocated_bytes, |o| o.allocated_bytes);
            b_old
                .cmp(&a_old)
                .then_with(|| b.facts.allocated_bytes.cmp(&a.facts.allocated_bytes))
                .then_with(|| a.path.cmp(&b.path))
        });
    } else {
        matched_entries.sort_by(|(_, a), (_, b)| {
            b.facts
                .allocated_bytes
                .cmp(&a.facts.allocated_bytes)
                .then_with(|| a.path.cmp(&b.path))
        });
    }

    let (mut page_pairs, page) = slice_page(matched_entries, args.offset, args.limit, |(_, e)| {
        e.facts.allocated_bytes
    });
    if include_age_buckets {
        for (nid, entry) in &mut page_pairs {
            let (buckets, _) = compute_subtree_age_stats(
                tree,
                *nid,
                now_ms,
                acquired.is_pruned_snapshot,
                None,
                true,
            );
            entry.evidence.age_buckets = buckets;
        }
    }
    let entries: Vec<TreeEntryDto> = page_pairs.into_iter().map(|(_, e)| e).collect();

    let root_path_display = found_roots
        .first()
        .cloned()
        .unwrap_or_else(|| canonical_vol.clone());
    let multi_roots = if args.paths.len() > 1 {
        found_roots
    } else {
        Vec::new()
    };
    let has_missing = !missing_roots.is_empty();
    let source = build_source_info(
        &acquired,
        args.redact_paths,
        &env,
        Some(&user_context.user_profile),
    );
    let report = TreeReportDto {
        schema_version: CLI_READONLY_SCHEMA_VERSION,
        volume: canonical_vol,
        root_path: root_path_display,
        roots: multi_roots,
        missing_roots,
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
        max_depth: effective_max_depth,
        min_size_bytes: min_bytes,
        older_than_ms: args.older_than_ms,
        page,
        entries,
    };

    let mut res = emit_formatted(
        &report,
        args.format,
        args.compact_json,
        || format_tree_markdown(&report),
        || format_tree_table(&report),
        args.output.as_deref(),
    );
    if res.exit_code == autopilot_exit_codes::SUCCESS && has_missing {
        res.exit_code = autopilot_exit_codes::PARTIAL;
    }
    res
}

#[allow(clippy::too_many_arguments)]
fn collect_tree_entries(
    tree: &DirectoryTree,
    parent: NodeId,
    current_depth: usize,
    max_depth: usize,
    min_bytes: u64,
    risk_filter: Option<CliRiskFilter>,
    older_than_ms: Option<i64>,
    now_ms: i64,
    is_pruned_snapshot: bool,
    include_fs: bool,
    include_rules: bool,
    include_full_explain: bool,
    include_attr: bool,
    cls_map: &HashMap<NodeId, NodeClassification>,
    sw_index: Option<&SoftwareAttributionIndex>,
    blacklist: &ProtectedBlacklist,
    guard: &PathGuard,
    sync_roots: &[OneDriveSyncRootInfo],
    ignored_paths: &[String],
    user_context: &core_protocol::UserContext,
    redact: bool,
    env: &EnvContext,
    user_profile: Option<&str>,
    seen_nodes: &mut HashSet<NodeId>,
    out: &mut Vec<(NodeId, TreeEntryDto)>,
) {
    if current_depth >= max_depth {
        return;
    }
    let next_depth = current_depth + 1;
    let mut children: Vec<(NodeId, u64)> = tree
        .children(parent)
        .filter_map(|cid| {
            let n = tree.get(cid)?;
            if n.is_meta || n.is_hardlink_duplicate {
                return None;
            }
            Some((cid, n.allocated_bytes))
        })
        .collect();
    children.sort_by_key(|a| std::cmp::Reverse(a.1));

    for (cid, alloc) in children {
        let Some(node) = tree.get(cid) else {
            continue;
        };
        if alloc < min_bytes {
            continue;
        }

        let mut entry = build_tree_entry_dto(
            tree,
            cid,
            next_depth,
            is_pruned_snapshot,
            include_fs,
            include_rules,
            include_full_explain,
            include_attr,
            cls_map,
            sw_index,
            blacklist,
            guard,
            sync_roots,
            ignored_paths,
            user_context,
            redact,
            env,
            user_profile,
        );
        // Evaluate `--risk` against the underlying classification even when `--detail compact`
        // omits `evidence.rule_match` from the emitted JSON.
        let effective_filter_tag = if entry.policy.delete_policy == "forbidden" {
            "forbidden"
        } else if let Some(cls) = cls_map.get(&cid) {
            risk_label(cls.risk_level)
        } else {
            "unknown"
        };
        let risk_ok = risk_filter.is_none_or(|rf| effective_filter_tag == rf.as_str());

        if risk_ok && !seen_nodes.contains(&cid) {
            let age_ok = if let Some(threshold_ms) = older_than_ms {
                if is_pruned_snapshot {
                    false
                } else if node.is_dir {
                    let (_, older) = compute_subtree_age_stats(
                        tree,
                        cid,
                        now_ms,
                        false,
                        Some(threshold_ms),
                        false,
                    );
                    if let Some(summary) = older {
                        let ok = summary.file_count > 0 && summary.allocated_bytes >= min_bytes;
                        if ok {
                            entry.evidence.older_than = Some(summary);
                        }
                        ok
                    } else {
                        false
                    }
                } else {
                    let cutoff = now_ms.saturating_sub(threshold_ms);
                    node.modified_time_ms > 0 && node.modified_time_ms <= cutoff
                }
            } else {
                true
            };

            if age_ok && seen_nodes.insert(cid) {
                out.push((cid, entry));
            }
        }

        if node.is_dir && next_depth < max_depth {
            collect_tree_entries(
                tree,
                cid,
                next_depth,
                max_depth,
                min_bytes,
                risk_filter,
                older_than_ms,
                now_ms,
                is_pruned_snapshot,
                include_fs,
                include_rules,
                include_full_explain,
                include_attr,
                cls_map,
                sw_index,
                blacklist,
                guard,
                sync_roots,
                ignored_paths,
                user_context,
                redact,
                env,
                user_profile,
                seen_nodes,
                out,
            );
        }
    }
}

// ============================================================================
// 2b. `diskpulse-cli hotspots` (Auto-penetrating Governable Hotspots)
// ============================================================================

/// Returns `true` when `dir_path` is a pure structural/vendor shell that `hotspots` should
/// penetrate through (unless directly matched by a classification rule).
pub(crate) fn is_hotspot_penetrable_shell(
    dir_path: &str,
    dir_name: &str,
    blacklist: &ProtectedBlacklist,
) -> bool {
    if blacklist.classify_structural_container(dir_path).is_some() {
        return true;
    }
    let norm = normalize_path_for_hash(dir_path);
    // Common vendor shells inside AppData\Local or AppData\Roaming (`AppData\Local\Microsoft`,
    // `AppData\Roaming\Tencent`, `AppData\Local\Programs`, etc.) are penetrated to surface actual
    // governable subtrees underneath.
    if norm.ends_with(r"\appdata\local\programs") {
        return true;
    }
    let segs: Vec<&str> = norm.split('\\').collect();
    segs.len() == 6
        && segs[1] == "users"
        && segs[3] == "appdata"
        && matches!(segs[4], "local" | "roaming" | "locallow")
        && matches!(
            dir_name.to_ascii_lowercase().as_str(),
            "microsoft" | "tencent" | "google" | "jetbrains" | "kingsoft" | "adobe" | "nvidia"
        )
}

pub fn execute_hotspots(
    args: &HotspotsArgs,
    overrides: &CliRuntimeOverrides,
) -> CliExecutionResult {
    let data_dir = match resolve_cli_data_dir(args.data_dir.as_deref()) {
        Ok(d) => d,
        Err(res) => return res,
    };
    let user_context = match resolve_user_context(overrides) {
        Ok(u) => u,
        Err(res) => return res,
    };
    let raw_volume = if !args.volume.trim().is_empty() {
        args.volume.clone()
    } else if let Some(inferred) = args.path.as_deref().and_then(|p| {
        let expanded = expand_user_profile_placeholder(p, &user_context.user_profile);
        let b = expanded.trim().as_bytes();
        (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
            .then(|| format!("{}:", (b[0] as char).to_ascii_uppercase()))
    }) {
        inferred
    } else {
        return CliExecutionResult::err(
            autopilot_exit_codes::INVALID_ARGS,
            "hotspots 无法从 --path 推断卷，请显式传入 --volume <C:>",
        );
    };
    let canonical_vol = match normalize_volume(&raw_volume) {
        Ok(v) => v,
        Err(err) => {
            return CliExecutionResult::err(
                autopilot_exit_codes::INVALID_ARGS,
                format!("无效卷参数 '{raw_volume}': {err}"),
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
    let env = resolve_env_context(overrides);

    let start_node = if let Some(ref raw_path) = args.path {
        let expanded = expand_user_profile_placeholder(raw_path, &user_context.user_profile);
        match tree.find_by_path(&expanded) {
            Some(id) => id,
            None => {
                let display_missing = maybe_redact(
                    raw_path,
                    args.redact_paths,
                    &env,
                    Some(&user_context.user_profile),
                );
                return CliExecutionResult::err(
                    autopilot_exit_codes::LOCK_BUSY_OR_UNAVAILABLE,
                    format!("在卷 {canonical_vol} 目录树中未找到路径 '{display_missing}'"),
                );
            }
        }
    } else {
        NodeId::ROOT
    };

    let blacklist = ProtectedBlacklist::from_env(&env);
    let sync_roots = overrides
        .onedrive_sync_roots
        .clone()
        .unwrap_or_else(discover_onedrive_sync_roots);
    let mut guard = PathGuard::from_user_context(&user_context);
    for root in &sync_roots {
        if root.is_active_cloud_sync_root {
            guard = guard.with_onedrive_root(&root.canonical_path);
        }
    }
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
        &env,
    );

    let min_bytes = args.min_size_mb.saturating_mul(MIB);
    let now_ms = current_epoch_ms(overrides);
    let include_fs = section_enabled(args.detail, &args.include, IncludeSection::Filesystem);
    let include_rules = section_enabled(args.detail, &args.include, IncludeSection::Rules);
    let include_attr = section_enabled(args.detail, &args.include, IncludeSection::Attribution);
    let include_age_buckets = args.include.contains(&IncludeSection::AgeBuckets);
    let include_full_explain = args.detail == DetailLevel::Full;

    let mut warnings = Vec::new();
    if args.older_than_ms.is_some() && acquired.is_pruned_snapshot {
        warnings.push(
            "快照数据源不含文件修改时间，--older-than 过滤在 --from-snapshot 模式下无法匹配文件。"
                .to_string(),
        );
    }

    // Penetrate structural containers and single-dominant-child shells (>85%) to surface
    // governable leaf/semantic hotspots in a single pass.
    let mut raw_hotspots: Vec<(NodeId, usize)> = Vec::new();
    let mut stack: Vec<(NodeId, usize)> = vec![(start_node, 0)];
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
            if !acquired.is_pruned_snapshot && child.is_name_surrogate_reparse() {
                continue;
            }

            let child_path = tree.full_path(cid);
            let is_classified = cls_map.contains_key(&cid);
            let is_pruned_protected = blacklist.is_protected_subtree_pruned(&child_path);

            // If this directory is directly matched by a rule/fingerprint/orphan (and is NOT a
            // pure structural container shell), or is a pruned OS protected root (`WinSxS`,
            // `WindowsApps`, `OneDrive`), emit it as a hotspot directly without shattering it.
            let is_shell = is_hotspot_penetrable_shell(&child_path, &child.name, &blacklist);
            if is_pruned_protected || (is_classified && !is_shell) {
                if visited.insert(cid) {
                    raw_hotspots.push((cid, child_depth));
                }
                continue;
            }

            // Decide whether to penetrate into `cid`:
            // 1. Always penetrate structural/vendor shells when they contain child dirs/files >= min_bytes.
            // 2. Penetrate non-rule directories when a single child dir accounts for > 85% of the
            //    directory's bytes (e.g. `.gemini` -> `antigravity-cli` -> `brain`).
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

    let mut matched: Vec<(NodeId, TreeEntryDto)> = Vec::new();
    for (nid, depth) in raw_hotspots {
        let Some(node) = tree.get(nid) else {
            continue;
        };
        let mut entry = build_tree_entry_dto(
            tree,
            nid,
            depth,
            acquired.is_pruned_snapshot,
            include_fs,
            include_rules,
            include_full_explain,
            include_attr,
            &cls_map,
            Some(&sw_index),
            &blacklist,
            &guard,
            &sync_roots,
            &ignored_paths,
            &user_context,
            args.redact_paths,
            &env,
            Some(&user_context.user_profile),
        );

        let effective_filter_tag = if entry.policy.delete_policy == "forbidden" {
            "forbidden"
        } else if let Some(cls) = cls_map.get(&nid) {
            risk_label(cls.risk_level)
        } else {
            "unknown"
        };
        if args
            .risk_filter
            .is_some_and(|rf| effective_filter_tag != rf.as_str())
        {
            continue;
        }

        if let Some(threshold_ms) = args.older_than_ms {
            if acquired.is_pruned_snapshot {
                continue;
            }
            if node.is_dir {
                let (_, older) =
                    compute_subtree_age_stats(tree, nid, now_ms, false, Some(threshold_ms), false);
                let Some(summary) = older else {
                    continue;
                };
                if summary.file_count == 0 || summary.allocated_bytes < min_bytes {
                    continue;
                }
                entry.evidence.older_than = Some(summary);
            } else {
                let cutoff = now_ms.saturating_sub(threshold_ms);
                if node.modified_time_ms <= 0 || node.modified_time_ms > cutoff {
                    continue;
                }
            }
        }

        matched.push((nid, entry));
    }

    if args.older_than_ms.is_some() {
        matched.sort_by(|(_, a), (_, b)| {
            let a_old = a
                .evidence
                .older_than
                .as_ref()
                .map_or(a.facts.allocated_bytes, |o| o.allocated_bytes);
            let b_old = b
                .evidence
                .older_than
                .as_ref()
                .map_or(b.facts.allocated_bytes, |o| o.allocated_bytes);
            b_old
                .cmp(&a_old)
                .then_with(|| b.facts.allocated_bytes.cmp(&a.facts.allocated_bytes))
                .then_with(|| a.path.cmp(&b.path))
        });
    } else {
        matched.sort_by(|(_, a), (_, b)| {
            b.facts
                .allocated_bytes
                .cmp(&a.facts.allocated_bytes)
                .then_with(|| a.path.cmp(&b.path))
        });
    }

    let (mut page_pairs, page) = slice_page(matched, args.offset, args.limit, |(_, e)| {
        e.facts.allocated_bytes
    });
    if include_age_buckets {
        for (nid, entry) in &mut page_pairs {
            let (buckets, _) = compute_subtree_age_stats(
                tree,
                *nid,
                now_ms,
                acquired.is_pruned_snapshot,
                None,
                true,
            );
            entry.evidence.age_buckets = buckets;
        }
    }
    let entries: Vec<TreeEntryDto> = page_pairs.into_iter().map(|(_, e)| e).collect();

    let root_path_raw = tree.full_path(start_node);
    let source = build_source_info(
        &acquired,
        args.redact_paths,
        &env,
        Some(&user_context.user_profile),
    );
    let report = HotspotsReportDto {
        schema_version: CLI_READONLY_SCHEMA_VERSION,
        volume: canonical_vol,
        root_path: maybe_redact(
            &root_path_raw,
            args.redact_paths,
            &env,
            Some(&user_context.user_profile),
        ),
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
        min_size_bytes: min_bytes,
        older_than_ms: args.older_than_ms,
        page,
        entries,
        warnings,
    };

    emit_formatted(
        &report,
        args.format,
        args.compact_json,
        || format_hotspots_markdown(&report),
        || format_hotspots_table(&report),
        args.output.as_deref(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_tree_entry_dto(
    tree: &DirectoryTree,
    node_id: NodeId,
    depth: usize,
    is_pruned_snapshot: bool,
    include_fs: bool,
    include_rules: bool,
    include_full_explain: bool,
    include_attr: bool,
    cls_map: &HashMap<NodeId, NodeClassification>,
    sw_index: Option<&SoftwareAttributionIndex>,
    blacklist: &ProtectedBlacklist,
    guard: &PathGuard,
    sync_roots: &[OneDriveSyncRootInfo],
    ignored_paths: &[String],
    user_context: &core_protocol::UserContext,
    redact: bool,
    env: &EnvContext,
    user_profile: Option<&str>,
) -> TreeEntryDto {
    let node = tree.get(node_id).expect("valid node_id");
    let full_path = tree.full_path(node_id);
    let cls = cls_map.get(&node_id);

    let rule_match = if include_rules {
        cls.map(|c| build_rule_evidence(c, include_full_explain, redact, env, user_profile))
    } else {
        None
    };
    let software_attribution = if include_attr {
        sw_index.and_then(|idx| {
            find_software_attribution(tree, node_id, idx, redact, env, user_profile)
        })
    } else {
        None
    };

    let policy = build_node_policy(
        &full_path,
        node,
        is_pruned_snapshot,
        cls,
        blacklist,
        guard,
        sync_roots,
        ignored_paths,
        user_context,
        None,
        false,
    );

    let display_path = maybe_redact(&full_path, redact, env, user_profile);
    let display_name = if redact && display_path == "%USERPROFILE%" {
        "%USERPROFILE%".to_string()
    } else {
        node.name.clone()
    };

    TreeEntryDto {
        path: display_path,
        name: display_name,
        depth,
        facts: build_node_facts(node, is_pruned_snapshot, include_fs, None),
        evidence: NodeEvidenceDto {
            rule_match,
            software_attribution,
            profile: None,
            direct_children: None,
            direct_children_total: None,
            age_buckets: None,
            older_than: None,
            activity_anchors: None,
        },
        policy,
    }
}

// ============================================================================
// 3. `diskpulse-cli inspect` (Single & Batch Multi-Path Evidence Dossier)
// ============================================================================

pub fn execute_inspect(args: &InspectArgs, overrides: &CliRuntimeOverrides) -> CliExecutionResult {
    let data_dir = match resolve_cli_data_dir(args.data_dir.as_deref()) {
        Ok(d) => d,
        Err(res) => return res,
    };
    let user_context = match resolve_user_context(overrides) {
        Ok(u) => u,
        Err(res) => return res,
    };

    let env = resolve_env_context(overrides);
    let blacklist = ProtectedBlacklist::from_env(&env);
    let sync_roots = overrides
        .onedrive_sync_roots
        .clone()
        .unwrap_or_else(discover_onedrive_sync_roots);
    let mut guard = PathGuard::from_user_context(&user_context);
    for root in &sync_roots {
        if root.is_active_cloud_sync_root {
            guard = guard.with_onedrive_root(&root.canonical_path);
        }
    }
    let ignored_paths = load_ignored_paths(&data_dir);
    let (rule_engine, rule_err) =
        load_compiled_rule_engine_with_status(&data_dir, args.rules_dir.as_deref(), &env);
    let inv = load_software_inventory(overrides, Some(&user_context.user_sid), &env);
    let sw_index = SoftwareAttributionIndex::build(&inv);

    // Resolve each requested path's canonical volume so targets sharing a volume reuse a single
    // tree acquisition and classification map.
    let explicit_vol = match args.volume.as_deref() {
        Some(v) => match normalize_volume(v) {
            Ok(norm) => Some(norm),
            Err(err) => {
                return CliExecutionResult::err(
                    autopilot_exit_codes::INVALID_ARGS,
                    format!("无效卷参数 '{v}': {err}"),
                );
            }
        },
        None => None,
    };

    let mut resolved_requests: Vec<(String, String, String)> = Vec::with_capacity(args.paths.len());
    for raw_p in &args.paths {
        let expanded = expand_user_profile_placeholder(raw_p, &user_context.user_profile);
        let inferred = explicit_vol.clone().or_else(|| {
            let bytes = expanded.as_bytes();
            if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
                Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
            } else {
                None
            }
        });
        let Some(raw_vol) = inferred else {
            return CliExecutionResult::err(
                autopilot_exit_codes::INVALID_ARGS,
                format!("inspect 无法从 --path '{raw_p}' 推断盘符，请显式传入 --volume <C:>"),
            );
        };
        let canonical_vol = match normalize_volume(&raw_vol) {
            Ok(v) => v,
            Err(err) => {
                return CliExecutionResult::err(
                    autopilot_exit_codes::INVALID_ARGS,
                    format!("无效卷参数 '{raw_vol}': {err}"),
                );
            }
        };
        resolved_requests.push((raw_p.clone(), expanded, canonical_vol));
    }

    struct VolumeContext {
        acquired: AcquiredVolumeTree,
        cls_report: Option<TreeClassification>,
        cls_map: HashMap<NodeId, NodeClassification>,
    }

    let mut vol_cache: BTreeMap<String, VolumeContext> = BTreeMap::new();
    for (_, _, vol) in &resolved_requests {
        if vol_cache.contains_key(vol) {
            continue;
        }
        let acquired = match acquire_volume_tree_with_meta(
            vol,
            &args.tree_source,
            &data_dir,
            &user_context,
            overrides,
        ) {
            Ok(a) => a,
            Err(res) => return res,
        };
        let (cls_report, cls_map) = classify_tree_full(&acquired.tree, rule_engine.as_ref(), &inv);
        vol_cache.insert(
            vol.clone(),
            VolumeContext {
                acquired,
                cls_report,
                cls_map,
            },
        );
    }

    let include_fs = section_enabled(args.detail, &args.include, IncludeSection::Filesystem);
    let include_profile = section_enabled(args.detail, &args.include, IncludeSection::Profile);
    let include_children = section_enabled(args.detail, &args.include, IncludeSection::Children);
    let include_age_buckets =
        args.include.contains(&IncludeSection::AgeBuckets) || args.detail == DetailLevel::Full;
    let include_activity =
        args.include.contains(&IncludeSection::Activity) || args.detail == DetailLevel::Full;
    let include_full_explain = args.detail != DetailLevel::Compact;
    let now_ms = current_epoch_ms(overrides);

    let activity_snapshot: Option<HostActivitySnapshot> = if include_activity {
        Some(
            overrides
                .host_activity_snapshot
                .clone()
                .unwrap_or_else(|| collect_host_activity_snapshot(&env)),
        )
    } else {
        None
    };

    let mut items: Vec<InspectTargetDto> = Vec::with_capacity(resolved_requests.len());
    let mut found_count = 0usize;
    let mut not_found_count = 0usize;

    for (raw_req, expanded, vol) in &resolved_requests {
        let ctx = vol_cache.get(vol).expect("volume cached");
        let tree = &ctx.acquired.tree;
        let display_req = maybe_redact(
            raw_req,
            args.redact_paths,
            &env,
            Some(&user_context.user_profile),
        );

        let Some(node_id) = tree.find_by_path(expanded) else {
            not_found_count += 1;
            items.push(InspectTargetDto {
                requested_path: display_req,
                volume: Some(vol.clone()),
                status: "not_found".to_string(),
                error: Some(format!("在卷 {vol} 目录树中未找到该路径")),
                path: None,
                facts: None,
                evidence: None,
                policy: None,
            });
            continue;
        };

        found_count += 1;
        let node = tree.get(node_id).expect("valid node_id");
        let full_path = tree.full_path(node_id);
        let fallback_cls = if ctx.cls_map.contains_key(&node_id)
            || has_yaml_ancestor_in_map(tree, node_id, &ctx.cls_map)
            || guard.is_onedrive_path_canonical(&normalize_path_for_hash(&full_path))
        {
            None
        } else {
            rule_engine
                .as_ref()
                .and_then(|eng| eng.classify_node(tree, node_id))
        };
        let cls = ctx.cls_map.get(&node_id).or(fallback_cls.as_ref());
        let is_snap = ctx.acquired.is_pruned_snapshot;

        let rule_match = cls.map(|c| {
            build_rule_evidence(
                c,
                include_full_explain,
                args.redact_paths,
                &env,
                Some(&user_context.user_profile),
            )
        });
        let software_attribution = find_software_attribution(
            tree,
            node_id,
            &sw_index,
            args.redact_paths,
            &env,
            Some(&user_context.user_profile),
        );

        let mut latest_descendant_modified_ms: Option<i64> = None;
        let profile = if node.is_dir && include_profile {
            let profile_cfg = ProfileConfig {
                top_extensions_limit: args.top_extensions,
                max_depth2_subdirs: args.subdir_limit,
                probe_authenticode: args.probe_signatures,
                now_unix_ms: Some(current_epoch_ms(overrides)),
                ..ProfileConfig::default()
            };
            let (depth2_subdirs, depth2_total, depth2_truncated) =
                collect_structured_depth2_subdirs(
                    tree,
                    node_id,
                    &full_path,
                    args.subdir_limit,
                    is_snap,
                    RedactCtx {
                        redact: args.redact_paths,
                        env: &env,
                        user_profile: Some(&user_context.user_profile),
                    },
                );
            let ext_total = count_distinct_extensions_in_subtree(tree, node_id);
            if let Some(prof) = profile_directory(tree, node_id, Some(&blacklist), &profile_cfg) {
                let latest_ms = if is_snap || prof.latest_modified_ms <= 0 {
                    None
                } else {
                    Some(prof.latest_modified_ms)
                };
                latest_descendant_modified_ms = latest_ms;
                let exts: Vec<InspectExtensionDto> = prof
                    .extensions_top
                    .into_iter()
                    .map(|e| InspectExtensionDto {
                        extension: e.extension,
                        bytes: e.bytes,
                        file_count: e.file_count,
                        share_pct: (e.share_bps as f64) / 100.0,
                    })
                    .collect();
                let assoc_exe = prof.associated_executable.map(|p| {
                    maybe_redact(
                        &p,
                        args.redact_paths,
                        &env,
                        Some(&user_context.user_profile),
                    )
                });
                let authenticode_val = prof
                    .authenticode
                    .and_then(|a| serde_json::to_value(a).ok())
                    .map(|v| {
                        redact_json_value_paths(
                            v,
                            args.redact_paths,
                            &env,
                            Some(&user_context.user_profile),
                        )
                    });
                let signer_summary = if args.redact_paths {
                    redact_embedded_paths_in_text(&prof.signer_summary, &env)
                } else {
                    prof.signer_summary
                };
                Some(DirectoryProfileEvidenceDto {
                    extensions_top: exts,
                    extensions_total_count: ext_total,
                    other_extensions_bytes: prof.other_extensions_bytes,
                    depth2_subdirs,
                    depth2_subdirs_total: depth2_total,
                    depth2_subdirs_truncated: depth2_truncated,
                    latest_modified_ms: latest_ms,
                    last_modified_days_ago: if is_snap {
                        None
                    } else {
                        prof.last_modified_days_ago
                    },
                    associated_executable: assoc_exe,
                    authenticode: authenticode_val,
                    signer_summary,
                    signatures_probed: args.probe_signatures,
                })
            } else {
                None
            }
        } else {
            None
        };

        let (direct_children, direct_children_total) = if node.is_dir && include_children {
            let (rows, total) = collect_direct_children_facts(
                tree,
                node_id,
                args.children_limit,
                is_snap,
                args.redact_paths,
                &env,
                Some(&user_context.user_profile),
            );
            (Some(rows), Some(total))
        } else {
            (None, None)
        };

        // Four-state lock inspection (never fold failure/unavailability into checked empty list).
        let locks = if !args.check_locks {
            LockInspectionDto {
                status: "not_requested".to_string(),
                processes: None,
                error_code: None,
                error_message: None,
            }
        } else if overrides.lock_inspector.is_none() && !Path::new(&full_path).exists() {
            LockInspectionDto {
                status: "unavailable".to_string(),
                processes: None,
                error_code: Some("path_not_on_live_disk".to_string()),
                error_message: Some(
                    "目标路径在当前实时磁盘上不可访问（如离线快照或沙盒 walk-dir 虚拟路径），无法执行 Restart Manager 占用探测"
                        .to_string(),
                ),
            }
        } else {
            let default_rm = WindowsRestartManager;
            let inspector: &dyn LockInspector = match &overrides.lock_inspector {
                Some(l) => l.as_ref(),
                None => &default_rm,
            };
            match inspector.inspect_path(Path::new(&full_path), &LockCheckOptions::default()) {
                Ok(mut r) => {
                    redact_locking_processes_in_place(
                        &mut r.processes,
                        args.redact_paths,
                        &env,
                        Some(&user_context.user_profile),
                    );
                    LockInspectionDto {
                        status: "checked".to_string(),
                        processes: Some(r.processes),
                        error_code: None,
                        error_message: None,
                    }
                }
                Err(err) => LockInspectionDto {
                    status: "error".to_string(),
                    processes: None,
                    error_code: Some(err.code().to_string()),
                    error_message: Some(if args.redact_paths {
                        redact_embedded_paths_in_text(&err.to_string(), &env)
                    } else {
                        err.to_string()
                    }),
                },
            }
        };

        let policy = build_node_policy(
            &full_path,
            node,
            is_snap,
            cls,
            &blacklist,
            &guard,
            &sync_roots,
            &ignored_paths,
            &user_context,
            Some(locks),
            true,
        );

        let facts = build_node_facts(node, is_snap, include_fs, latest_descendant_modified_ms);
        let display_path = maybe_redact(
            &full_path,
            args.redact_paths,
            &env,
            Some(&user_context.user_profile),
        );

        let (age_buckets, older_than) = if node.is_dir {
            compute_subtree_age_stats(
                tree,
                node_id,
                now_ms,
                is_snap,
                args.older_than_ms,
                include_age_buckets,
            )
        } else {
            (None, None)
        };

        let activity_anchors = activity_snapshot.as_ref().map(|snap| {
            match_activity_anchors_for_path(
                &full_path,
                snap,
                args.redact_paths,
                &env,
                Some(&user_context.user_profile),
            )
        });

        items.push(InspectTargetDto {
            requested_path: display_req,
            volume: Some(vol.clone()),
            status: "ok".to_string(),
            error: None,
            path: Some(display_path),
            facts: Some(facts),
            evidence: Some(NodeEvidenceDto {
                rule_match,
                software_attribution,
                profile,
                direct_children,
                direct_children_total,
                age_buckets,
                older_than,
                activity_anchors,
            }),
            policy: Some(policy),
        });
    }

    // Preserve deterministic exit code 4 when ALL targets are missing (including single-path inspect).
    if found_count == 0 && resolved_requests.len() == 1 {
        let display_missing = maybe_redact(
            &resolved_requests[0].0,
            args.redact_paths,
            &env,
            Some(&user_context.user_profile),
        );
        return CliExecutionResult::err(
            autopilot_exit_codes::LOCK_BUSY_OR_UNAVAILABLE,
            format!(
                "在卷 {} 目录树中未找到路径 '{display_missing}'",
                resolved_requests[0].2
            ),
        );
    }

    let primary_vol = (vol_cache.len() == 1).then(|| vol_cache.keys().next().unwrap().clone());
    let first_ctx = vol_cache.values().next().expect("non-empty volume cache");
    let source = build_source_info(
        &first_ctx.acquired,
        args.redact_paths,
        &env,
        Some(&user_context.user_profile),
    );
    let rule_status = build_rule_engine_status(
        rule_engine.as_ref(),
        first_ctx.cls_report.as_ref(),
        rule_err,
        args.redact_paths,
        &env,
    );

    let report = InspectReportDto {
        schema_version: CLI_READONLY_SCHEMA_VERSION,
        volume: primary_vol,
        tree_source: source.detail.clone(),
        source,
        privacy: PrivacyInfoDto {
            read_only: true,
            paths_redacted: args.redact_paths,
            file_contents_read: false,
        },
        rule_engine: rule_status,
        read_only: true,
        file_contents_read: false,
        paths_redacted: args.redact_paths,
        total_requested: resolved_requests.len(),
        found_count,
        not_found_count,
        items,
    };

    let mut res = emit_formatted(
        &report,
        args.format,
        args.compact_json,
        || format_inspect_markdown(&report),
        || format_inspect_table(&report),
        args.output.as_deref(),
    );
    if res.exit_code == autopilot_exit_codes::SUCCESS {
        if found_count == 0 {
            res.exit_code = autopilot_exit_codes::LOCK_BUSY_OR_UNAVAILABLE;
        } else if not_found_count > 0 {
            res.exit_code = autopilot_exit_codes::PARTIAL;
        }
    }
    res
}

// ============================================================================
// 4. `diskpulse-cli large-files`
// ============================================================================

pub fn execute_large_files(
    args: &LargeFilesArgs,
    overrides: &CliRuntimeOverrides,
) -> CliExecutionResult {
    let data_dir = match resolve_cli_data_dir(args.data_dir.as_deref()) {
        Ok(d) => d,
        Err(res) => return res,
    };
    let user_context = match resolve_user_context(overrides) {
        Ok(u) => u,
        Err(res) => return res,
    };
    let raw_volume = if !args.volume.trim().is_empty() {
        args.volume.clone()
    } else if let Some(inferred) = args.path.as_deref().and_then(|p| {
        let expanded = expand_user_profile_placeholder(p, &user_context.user_profile);
        let b = expanded.trim().as_bytes();
        (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
            .then(|| format!("{}:", (b[0] as char).to_ascii_uppercase()))
    }) {
        inferred
    } else {
        return CliExecutionResult::err(
            autopilot_exit_codes::INVALID_ARGS,
            "large-files 无法从 --path 推断卷，请显式传入 --volume <C:>",
        );
    };
    let canonical_vol = match normalize_volume(&raw_volume) {
        Ok(v) => v,
        Err(err) => {
            return CliExecutionResult::err(
                autopilot_exit_codes::INVALID_ARGS,
                format!("无效卷参数 '{raw_volume}': {err}"),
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

    let env = resolve_env_context(overrides);
    let blacklist = ProtectedBlacklist::from_env(&env);
    let sync_roots = overrides
        .onedrive_sync_roots
        .clone()
        .unwrap_or_else(discover_onedrive_sync_roots);
    let mut guard = PathGuard::from_user_context(&user_context);
    for root in &sync_roots {
        if root.is_active_cloud_sync_root {
            guard = guard.with_onedrive_root(&root.canonical_path);
        }
    }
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
        &env,
    );

    let min_bytes = args.min_size_mb.saturating_mul(MIB);
    let expanded_scope = args
        .path
        .as_deref()
        .map(|p| expand_user_profile_placeholder(p, &user_context.user_profile));
    let scope_norm = expanded_scope.as_deref().map(normalize_path_for_hash);

    let include_fs = section_enabled(args.detail, &args.include, IncludeSection::Filesystem);
    let include_rules = section_enabled(args.detail, &args.include, IncludeSection::Rules);
    let include_attr = section_enabled(args.detail, &args.include, IncludeSection::Attribution);
    let include_full_explain = args.detail == DetailLevel::Full;

    struct LargeFileCandidate {
        nid: NodeId,
        full_path: String,
        allocated_bytes: u64,
        ext: String,
    }

    let mut candidates: Vec<LargeFileCandidate> = Vec::new();
    let mut total_matched_bytes = 0u64;

    let now_ms = current_epoch_ms(overrides);
    let older_cutoff_ms = args.older_than_ms.map(|d| now_ms.saturating_sub(d));

    for (nid, node) in tree.iter_preorder() {
        if node.is_dir || node.is_meta || node.is_hardlink_duplicate {
            continue;
        }
        if node.allocated_bytes < min_bytes {
            continue;
        }
        if let Some(cutoff) = older_cutoff_ms {
            if acquired.is_pruned_snapshot
                || node.modified_time_ms <= 0
                || node.modified_time_ms > cutoff
            {
                continue;
            }
        }
        let full_path = tree.full_path(nid);
        if let Some(ref scope) = scope_norm {
            let norm = normalize_path_for_hash(&full_path);
            let under = norm == *scope
                || (norm.len() > scope.len()
                    && norm.starts_with(scope.as_str())
                    && norm.as_bytes()[scope.len()] == b'\\');
            if !under {
                continue;
            }
        }
        let ext = extract_canonical_extension(&node.name);
        if !args.extensions.is_empty() && !args.extensions.iter().any(|wanted| wanted == &ext) {
            continue;
        }
        total_matched_bytes = total_matched_bytes.saturating_add(node.allocated_bytes);
        candidates.push(LargeFileCandidate {
            nid,
            full_path,
            allocated_bytes: node.allocated_bytes,
            ext,
        });
    }

    candidates.sort_by(|a, b| {
        b.allocated_bytes
            .cmp(&a.allocated_bytes)
            .then_with(|| a.full_path.cmp(&b.full_path))
    });
    let (page_candidates, page) =
        slice_page(candidates, args.offset, args.limit, |c| c.allocated_bytes);

    // Enrich only the paginated slice (`<= limit`) with rule evidence, software attribution, and policy.
    let items: Vec<LargeFileItemDto> = page_candidates
        .into_iter()
        .filter_map(|cand| {
            let node = tree.get(cand.nid)?;
            let direct_cls = cls_map.get(&cand.nid);
            let (cls_hit, inherited_from) = if let Some(c) = direct_cls {
                (Some(c), None)
            } else {
                let mut cur = node.parent;
                let mut found = None;
                while let Some(pid) = cur {
                    if let Some(c) = cls_map.get(&pid) {
                        let ancestor_path = tree.full_path(pid);
                        found = Some((
                            c,
                            Some(maybe_redact(
                                &ancestor_path,
                                args.redact_paths,
                                &env,
                                Some(&user_context.user_profile),
                            )),
                        ));
                        break;
                    }
                    cur = tree.get(pid).and_then(|n| n.parent);
                }
                match found {
                    Some((c, anc)) => (Some(c), anc),
                    None => (None, None),
                }
            };

            let rule_match = if include_rules {
                cls_hit.map(|c| {
                    let mut dto = build_rule_evidence(
                        c,
                        include_full_explain,
                        args.redact_paths,
                        &env,
                        Some(&user_context.user_profile),
                    );
                    dto.inherited_from = inherited_from;
                    dto
                })
            } else {
                None
            };
            let software_attribution = if include_attr {
                find_software_attribution(
                    tree,
                    cand.nid,
                    &sw_index,
                    args.redact_paths,
                    &env,
                    Some(&user_context.user_profile),
                )
            } else {
                None
            };
            // Evaluate single-file policy strictly against direct file match (never inherit
            // directory-level `children_only` rules onto a leaf file).
            let policy = build_node_policy(
                &cand.full_path,
                node,
                acquired.is_pruned_snapshot,
                direct_cls,
                &blacklist,
                &guard,
                &sync_roots,
                &ignored_paths,
                &user_context,
                None,
                args.detail != DetailLevel::Compact,
            );

            Some(LargeFileItemDto {
                path: maybe_redact(
                    &cand.full_path,
                    args.redact_paths,
                    &env,
                    Some(&user_context.user_profile),
                ),
                name: node.name.clone(),
                extension: cand.ext,
                facts: build_node_facts(node, acquired.is_pruned_snapshot, include_fs, None),
                evidence: NodeEvidenceDto {
                    rule_match,
                    software_attribution,
                    profile: None,
                    direct_children: None,
                    direct_children_total: None,
                    age_buckets: None,
                    older_than: None,
                    activity_anchors: None,
                },
                policy,
            })
        })
        .collect();

    let source = build_source_info(
        &acquired,
        args.redact_paths,
        &env,
        Some(&user_context.user_profile),
    );
    let report = LargeFilesReportDto {
        schema_version: CLI_READONLY_SCHEMA_VERSION,
        volume: canonical_vol,
        scope_path: expanded_scope
            .as_deref()
            .map(|p| maybe_redact(p, args.redact_paths, &env, Some(&user_context.user_profile))),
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
        min_size_bytes: min_bytes,
        total_matched_bytes,
        page,
        items,
    };

    emit_formatted(
        &report,
        args.format,
        args.compact_json,
        || format_large_files_markdown(&report),
        || format_large_files_table(&report),
        args.output.as_deref(),
    )
}

// ============================================================================
// 5. `diskpulse-cli software`
// ============================================================================

pub fn execute_software(
    args: &SoftwareArgs,
    overrides: &CliRuntimeOverrides,
) -> CliExecutionResult {
    let data_dir = match resolve_cli_data_dir(args.data_dir.as_deref()) {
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

    let env = resolve_env_context(overrides);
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
        &env,
    );
    let include_activity =
        args.include.contains(&IncludeSection::Activity) || args.detail == DetailLevel::Full;
    let host_activity = overrides
        .host_activity_snapshot
        .clone()
        .unwrap_or_else(|| collect_host_activity_snapshot(&env));

    let effective_path_limit = args.path_limit.unwrap_or_else(|| {
        if args.include.contains(&IncludeSection::Paths) || args.detail == DetailLevel::Full {
            200
        } else if args.detail == DetailLevel::Standard {
            25
        } else {
            8
        }
    });

    struct Accum {
        software_id: String,
        display_name: String,
        publisher: Option<String>,
        install_kind: String,
        package_family_name: Option<String>,
        is_system_component: bool,
        category: String,
        install_body_bytes: u64,
        rule_safe_cache_bytes: u64,
        rule_command_bytes: u64,
        rule_migrate_bytes: u64,
        other_attributed_bytes: u64,
        install_dirs: Vec<String>,
        counted_prefixes: Vec<String>,
        paths: Vec<(String, SoftwareAttributedPathDto)>,
    }

    fn collect_outermost_rule_descendants<'a>(
        tree: &DirectoryTree,
        root_id: NodeId,
        cls_map: &'a HashMap<NodeId, NodeClassification>,
    ) -> Vec<(NodeId, &'a NodeClassification)> {
        let mut out = Vec::new();
        let mut stack: Vec<NodeId> = tree.children(root_id).collect();
        while let Some(cid) = stack.pop() {
            let Some(node) = tree.get(cid) else {
                continue;
            };
            if node.is_meta || node.is_hardlink_duplicate || node.allocated_bytes == 0 {
                continue;
            }
            if let Some(cls) = cls_map.get(&cid) {
                if matches!(
                    cls.risk_level,
                    RiskLevel::Safe | RiskLevel::Command | RiskLevel::Migrate
                ) {
                    out.push((cid, cls));
                    // Outermost rule match covers its own subtree; do not double-count nested rules.
                    continue;
                }
            }
            if node.is_dir && !node.is_name_surrogate_reparse() {
                for gcid in tree.children(cid) {
                    stack.push(gcid);
                }
            }
        }
        out
    }

    fn is_covered_by_prefixes(norm: &str, prefixes: &[String]) -> bool {
        prefixes.iter().any(|p| {
            norm == *p
                || (norm.len() > p.len()
                    && norm.starts_with(p.as_str())
                    && norm.as_bytes()[p.len()] == b'\\')
        })
    }

    fn is_strict_descendant_of(child: &str, ancestor: &str) -> bool {
        child.len() > ancestor.len()
            && child.starts_with(ancestor)
            && child.as_bytes()[ancestor.len()] == b'\\'
    }

    /// Removes any already-counted descendant entries strictly nested under `parent_norm` from
    /// `acc` (deducting their bytes from the corresponding accounting buckets) before inserting
    /// `parent_norm`, guaranteeing zero double-counting even when parent/child paths arrive out of
    /// order across Win32, Appx, Scoop, or external-pointer merges.
    fn evict_descendants_before_adding_parent(acc: &mut Accum, parent_norm: &str) {
        let has_descendant = acc
            .counted_prefixes
            .iter()
            .any(|p| is_strict_descendant_of(p, parent_norm))
            || acc
                .paths
                .iter()
                .any(|(p, _)| is_strict_descendant_of(p, parent_norm));
        if !has_descendant {
            return;
        }
        acc.counted_prefixes
            .retain(|p| !is_strict_descendant_of(p, parent_norm));
        let mut kept_paths = Vec::with_capacity(acc.paths.len());
        for (pnorm, dto) in std::mem::take(&mut acc.paths) {
            if is_strict_descendant_of(&pnorm, parent_norm) {
                match dto.role.as_str() {
                    "install_body" => {
                        acc.install_body_bytes =
                            acc.install_body_bytes.saturating_sub(dto.allocated_bytes);
                    }
                    "rule_safe_cache" => {
                        acc.rule_safe_cache_bytes = acc
                            .rule_safe_cache_bytes
                            .saturating_sub(dto.allocated_bytes);
                    }
                    "rule_command" => {
                        acc.rule_command_bytes =
                            acc.rule_command_bytes.saturating_sub(dto.allocated_bytes);
                    }
                    "rule_migrate" => {
                        acc.rule_migrate_bytes =
                            acc.rule_migrate_bytes.saturating_sub(dto.allocated_bytes);
                    }
                    _ => {
                        acc.other_attributed_bytes = acc
                            .other_attributed_bytes
                            .saturating_sub(dto.allocated_bytes);
                    }
                }
            } else {
                kept_paths.push((pnorm, dto));
            }
        }
        acc.paths = kept_paths;
    }

    /// Token-aware software keyword matcher for external data pointers (`GOPATH`, `UV_CACHE_DIR`,
    /// `OLLAMA_MODELS`, etc.). Short keywords (`<= 4` chars like `"go"`, `"uv"`, `"java"`, `"jdk"`,
    /// `"npm"`) require exact word-token equality so `"Google Chrome"` or `"MongoDB"` never
    /// falsely claims Go/uv caches.
    fn software_matches_external_keyword(display_name: &str, software_id: &str, kw: &str) -> bool {
        let kw_lower = kw.trim().to_ascii_lowercase();
        if kw_lower.len() < 2 {
            return false;
        }
        let hay = format!(
            "{} {}",
            display_name.to_ascii_lowercase(),
            software_id.to_ascii_lowercase()
        );
        let tokens_match = hay
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|tok| !tok.is_empty() && tok == kw_lower);
        if tokens_match {
            return true;
        }
        if kw_lower.len() <= 4 {
            return false;
        }
        hay.contains(kw_lower.as_str())
    }

    let mut groups: HashMap<String, Accum> = HashMap::new();

    for entity in sw_index.entities() {
        let mut entity_body = 0u64;
        let mut prefixes = Vec::new();
        let mut paths = Vec::new();
        let mut sorted_install_dirs: Vec<(String, &String)> = entity
            .install_dirs
            .iter()
            .map(|d| (normalize_path_for_hash(d), d))
            .collect();
        sorted_install_dirs.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));

        let redacted_install_dirs: Vec<String> = entity
            .install_dirs
            .iter()
            .map(|d| maybe_redact(d, args.redact_paths, &env, Some(&user_context.user_profile)))
            .collect();

        for (norm, dir) in sorted_install_dirs {
            if let Some(nid) = tree.find_by_path(dir) {
                if let Some(node) = tree.get(nid) {
                    if node.allocated_bytes > 0 && !is_covered_by_prefixes(&norm, &prefixes) {
                        entity_body = entity_body.saturating_add(node.allocated_bytes);
                        prefixes.push(norm.clone());
                        paths.push((
                            norm,
                            SoftwareAttributedPathDto {
                                path: maybe_redact(
                                    &tree.full_path(nid),
                                    args.redact_paths,
                                    &env,
                                    Some(&user_context.user_profile),
                                ),
                                role: "install_body".to_string(),
                                allocated_bytes: node.allocated_bytes,
                                logical_bytes: node.logical_bytes,
                                file_count: node.file_count,
                                rule_id: None,
                                risk_hint: None,
                                attribution_confidence: Some("exact_path".to_string()),
                                attribution_reason: Some(
                                    "installed_software_install_dir".to_string(),
                                ),
                            },
                        ));
                    }
                }
            }
        }
        if entity_body > 0 {
            groups.insert(
                entity.software_id.clone(),
                Accum {
                    software_id: entity.software_id.clone(),
                    display_name: entity.display_name.clone(),
                    publisher: entity.publisher.clone(),
                    install_kind: enum_snake_label(&entity.install_kind, "win32"),
                    package_family_name: entity.package_family_name.clone(),
                    is_system_component: entity.is_system_component,
                    category: category_label(entity.inferred_category),
                    install_body_bytes: entity_body,
                    rule_safe_cache_bytes: 0,
                    rule_command_bytes: 0,
                    rule_migrate_bytes: 0,
                    other_attributed_bytes: 0,
                    install_dirs: redacted_install_dirs,
                    counted_prefixes: prefixes,
                    paths,
                },
            );
        }
    }

    let mut dir_candidates: Vec<(String, NodeId, u64)> = tree
        .iter_preorder()
        .filter_map(|(nid, node)| {
            if !node.is_dir || node.is_meta || node.allocated_bytes == 0 || nid == NodeId::ROOT {
                return None;
            }
            let p = tree.full_path(nid);
            Some((normalize_path_for_hash(&p), nid, node.allocated_bytes))
        })
        .collect();
    dir_candidates.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));

    for (norm, nid, alloc) in dir_candidates {
        let full_path = tree.full_path(nid);
        let Some(att) = sw_index.match_directory_path(&full_path, &env) else {
            continue;
        };
        let Some(node) = tree.get(nid) else {
            continue;
        };
        let acc = groups.entry(att.software_id.clone()).or_insert_with(|| {
            let entity_opt = sw_index.get_entity(&att.software_id);
            let cat = entity_opt
                .map(|e| category_label(e.inferred_category))
                .unwrap_or_else(|| "dev".to_string());
            let install_dirs = entity_opt
                .map(|e| {
                    e.install_dirs
                        .iter()
                        .map(|d| {
                            maybe_redact(
                                d,
                                args.redact_paths,
                                &env,
                                Some(&user_context.user_profile),
                            )
                        })
                        .collect()
                })
                .unwrap_or_default();
            Accum {
                software_id: att.software_id.clone(),
                display_name: att.display_name.clone(),
                publisher: att.publisher.clone(),
                install_kind: enum_snake_label(&att.source_kind, "win32"),
                package_family_name: entity_opt.and_then(|e| e.package_family_name.clone()),
                is_system_component: entity_opt.is_some_and(|e| e.is_system_component),
                category: cat,
                install_body_bytes: 0,
                rule_safe_cache_bytes: 0,
                rule_command_bytes: 0,
                rule_migrate_bytes: 0,
                other_attributed_bytes: 0,
                install_dirs,
                counted_prefixes: Vec::new(),
                paths: Vec::new(),
            }
        });

        if is_covered_by_prefixes(&norm, &acc.counted_prefixes) {
            continue;
        }
        acc.counted_prefixes.push(norm.clone());

        let att_conf = enum_snake_label(&att.confidence, "strong_name");
        let att_reason = if args.redact_paths {
            redact_embedded_paths_in_text(&att.reason, &env)
        } else {
            att.reason
        };

        if let Some(c) = cls_map.get(&nid) {
            let rid = match &c.origin {
                MatchOrigin::YamlRule { rule_id, .. } => Some(rule_id.clone()),
                _ => None,
            };
            let rh = risk_label(c.risk_level).to_string();
            let role = match c.risk_level {
                RiskLevel::Safe => {
                    acc.rule_safe_cache_bytes = acc.rule_safe_cache_bytes.saturating_add(alloc);
                    "rule_safe_cache"
                }
                RiskLevel::Command => {
                    acc.rule_command_bytes = acc.rule_command_bytes.saturating_add(alloc);
                    "rule_command"
                }
                RiskLevel::Migrate => {
                    acc.rule_migrate_bytes = acc.rule_migrate_bytes.saturating_add(alloc);
                    "rule_migrate"
                }
                RiskLevel::Forbidden => {
                    acc.other_attributed_bytes = acc.other_attributed_bytes.saturating_add(alloc);
                    "other_attributed"
                }
            };
            acc.paths.push((
                norm,
                SoftwareAttributedPathDto {
                    path: maybe_redact(
                        &full_path,
                        args.redact_paths,
                        &env,
                        Some(&user_context.user_profile),
                    ),
                    role: role.to_string(),
                    allocated_bytes: alloc,
                    logical_bytes: node.logical_bytes,
                    file_count: node.file_count,
                    rule_id: rid,
                    risk_hint: Some(rh),
                    attribution_confidence: Some(att_conf),
                    attribution_reason: Some(att_reason),
                },
            ));
        } else {
            // Carve out rule-classified descendants (Safe / Command / Migrate) inside this
            // attributed container (e.g. `AppData\Local\JetBrains\Toolbox\cache\download` inside
            // `AppData\Local\JetBrains`) so they are credited to their proper buckets rather than
            // swallowed into `other_attributed_bytes`.
            let rule_descendants = collect_outermost_rule_descendants(tree, nid, &cls_map);
            let mut carved_alloc = 0u64;
            let mut carved_logical = 0u64;
            let mut carved_files = 0u64;
            for (dnid, dcls) in rule_descendants {
                let Some(dnode) = tree.get(dnid) else {
                    continue;
                };
                let dalloc = dnode.allocated_bytes;
                let dfull = tree.full_path(dnid);
                let dnorm = normalize_path_for_hash(&dfull);
                let rid = match &dcls.origin {
                    MatchOrigin::YamlRule { rule_id, .. } => Some(rule_id.clone()),
                    _ => None,
                };
                let rh = risk_label(dcls.risk_level).to_string();
                let role = match dcls.risk_level {
                    RiskLevel::Safe => {
                        acc.rule_safe_cache_bytes =
                            acc.rule_safe_cache_bytes.saturating_add(dalloc);
                        "rule_safe_cache"
                    }
                    RiskLevel::Command => {
                        acc.rule_command_bytes = acc.rule_command_bytes.saturating_add(dalloc);
                        "rule_command"
                    }
                    RiskLevel::Migrate => {
                        acc.rule_migrate_bytes = acc.rule_migrate_bytes.saturating_add(dalloc);
                        "rule_migrate"
                    }
                    RiskLevel::Forbidden => continue,
                };
                carved_alloc = carved_alloc.saturating_add(dalloc);
                carved_logical = carved_logical.saturating_add(dnode.logical_bytes);
                carved_files = carved_files.saturating_add(dnode.file_count);
                acc.paths.push((
                    dnorm,
                    SoftwareAttributedPathDto {
                        path: maybe_redact(
                            &dfull,
                            args.redact_paths,
                            &env,
                            Some(&user_context.user_profile),
                        ),
                        role: role.to_string(),
                        allocated_bytes: dalloc,
                        logical_bytes: dnode.logical_bytes,
                        file_count: dnode.file_count,
                        rule_id: rid,
                        risk_hint: Some(rh),
                        attribution_confidence: Some(att_conf.clone()),
                        attribution_reason: Some(att_reason.clone()),
                    },
                ));
            }
            let rem_alloc = alloc.saturating_sub(carved_alloc);
            if rem_alloc > 0 {
                acc.other_attributed_bytes = acc.other_attributed_bytes.saturating_add(rem_alloc);
                acc.paths.push((
                    norm,
                    SoftwareAttributedPathDto {
                        path: maybe_redact(
                            &full_path,
                            args.redact_paths,
                            &env,
                            Some(&user_context.user_profile),
                        ),
                        role: "other_attributed".to_string(),
                        allocated_bytes: rem_alloc,
                        logical_bytes: node.logical_bytes.saturating_sub(carved_logical),
                        file_count: node.file_count.saturating_sub(carved_files),
                        rule_id: None,
                        risk_hint: None,
                        attribution_confidence: Some(att_conf),
                        attribution_reason: Some(att_reason),
                    },
                ));
            }
        }
    }

    // Merge duplicate Win32 + Appx attribution entries sharing the exact same display name (e.g.
    // `Microsoft Edge`, `Copilot`) while keeping side-by-side versioned MSIX runtimes separate.
    let mut name_to_win32_id: HashMap<String, String> = HashMap::new();
    for (id, acc) in &groups {
        if id.starts_with("win32:") {
            let key = acc.display_name.trim().to_ascii_lowercase();
            if !key.is_empty() {
                name_to_win32_id.entry(key).or_insert_with(|| id.clone());
            }
        }
    }
    let appx_merge_pairs: Vec<(String, String)> = groups
        .iter()
        .filter_map(|(id, acc)| {
            if !id.starts_with("appx:") {
                return None;
            }
            // Keep explicit version-suffixed runtimes (e.g. `OpenAI.CodexPrimaryRuntime.v26-1130-87-0`)
            // as separate entries so users can see and uninstall old runtime versions individually.
            let is_versioned_runtime = acc.package_family_name.as_deref().is_some_and(|fam| {
                let low = fam.to_ascii_lowercase();
                low.contains(".v") || low.contains("runtime")
            });
            if is_versioned_runtime {
                return None;
            }
            let key = acc.display_name.trim().to_ascii_lowercase();
            name_to_win32_id
                .get(&key)
                .map(|target_id| (id.clone(), target_id.clone()))
        })
        .collect();

    /// Merges all paths and accounting buckets from `src` into `target` without double-counting
    /// AND without evicting `src`'s own carved rule-cache descendants when `src`'s carved parent
    /// remainder entry is processed in the same merge.
    fn merge_software_accum_paths(target: &mut Accum, src: Accum) {
        let mut src_prefixes = src.counted_prefixes;
        src_prefixes.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
        let mut new_prefixes: Vec<String> = Vec::new();
        for prefix in src_prefixes {
            if is_covered_by_prefixes(&prefix, &target.counted_prefixes)
                || is_covered_by_prefixes(&prefix, &new_prefixes)
            {
                continue;
            }
            evict_descendants_before_adding_parent(target, &prefix);
            new_prefixes.push(prefix);
        }

        for (pnorm, dto) in src.paths {
            if is_covered_by_prefixes(&pnorm, &target.counted_prefixes) {
                continue;
            }
            match dto.role.as_str() {
                "install_body" => {
                    target.install_body_bytes = target
                        .install_body_bytes
                        .saturating_add(dto.allocated_bytes);
                }
                "rule_safe_cache" => {
                    target.rule_safe_cache_bytes = target
                        .rule_safe_cache_bytes
                        .saturating_add(dto.allocated_bytes);
                }
                "rule_command" => {
                    target.rule_command_bytes = target
                        .rule_command_bytes
                        .saturating_add(dto.allocated_bytes);
                }
                "rule_migrate" => {
                    target.rule_migrate_bytes = target
                        .rule_migrate_bytes
                        .saturating_add(dto.allocated_bytes);
                }
                _ => {
                    target.other_attributed_bytes = target
                        .other_attributed_bytes
                        .saturating_add(dto.allocated_bytes);
                }
            }
            target.paths.push((pnorm, dto));
        }

        target.counted_prefixes.extend(new_prefixes);
    }

    for (appx_id, win32_id) in appx_merge_pairs {
        let Some(appx_acc) = groups.remove(&appx_id) else {
            continue;
        };
        let Some(target) = groups.get_mut(&win32_id) else {
            groups.insert(appx_id, appx_acc);
            continue;
        };
        target.install_kind = "win32+appx".to_string();
        if target.package_family_name.is_none() {
            target.package_family_name = appx_acc.package_family_name.clone();
        }
        target.is_system_component &= appx_acc.is_system_component;
        for d in &appx_acc.install_dirs {
            if !target.install_dirs.contains(d) {
                target.install_dirs.push(d.clone());
            }
        }
        merge_software_accum_paths(target, appx_acc);
    }

    // 2. Scoop package manager integration (`apps\<app>` + `persist\<app>` + orphan persist /
    //    failed install / helper dep diagnostics) so non-registry Scoop software on data volumes
    //    (e.g. `D:\Scoop`) is first-class in `software` reports.
    let scoop_disc = discover_scoop_in_tree(tree, &env);
    let mut scoop_diagnostics = if !scoop_disc.diagnostics.scoop_roots.is_empty() {
        let mut diag = scoop_disc.diagnostics;
        if args.redact_paths {
            for r in &mut diag.scoop_roots {
                *r = maybe_redact(r, true, &env, Some(&user_context.user_profile));
            }
            for o in &mut diag.orphan_persist_dirs {
                o.path = maybe_redact(&o.path, true, &env, Some(&user_context.user_profile));
            }
            for f in &mut diag.failed_installs {
                f.path = maybe_redact(&f.path, true, &env, Some(&user_context.user_profile));
            }
        }
        Some(diag)
    } else {
        None
    };

    for sapp in scoop_disc.apps {
        let app_norm = normalize_path_for_hash(&sapp.app_dir_path);
        // Check if an existing Win32 registry entry already claims this exact Scoop app directory.
        let existing_id = groups.iter().find_map(|(gid, acc)| {
            let hits_dir = acc.counted_prefixes.iter().any(|p| {
                *p == app_norm
                    || (p.len() > app_norm.len()
                        && p.starts_with(app_norm.as_str())
                        && p.as_bytes()[app_norm.len()] == b'\\')
            });
            hits_dir.then(|| gid.clone())
        });

        let target_id =
            existing_id.unwrap_or_else(|| format!("scoop:{}", sapp.app_name.to_ascii_lowercase()));
        let acc = groups.entry(target_id.clone()).or_insert_with(|| {
            let publisher = sapp
                .bucket
                .as_ref()
                .map(|b| format!("Scoop ({b})"))
                .or_else(|| Some("Scoop".to_string()));
            let install_dirs = vec![maybe_redact(
                &sapp.app_dir_path,
                args.redact_paths,
                &env,
                Some(&user_context.user_profile),
            )];
            Accum {
                software_id: target_id.clone(),
                display_name: sapp.display_name.clone(),
                publisher,
                install_kind: "scoop".to_string(),
                package_family_name: None,
                is_system_component: false,
                category: "dev".to_string(),
                install_body_bytes: 0,
                rule_safe_cache_bytes: 0,
                rule_command_bytes: 0,
                rule_migrate_bytes: 0,
                other_attributed_bytes: 0,
                install_dirs,
                counted_prefixes: Vec::new(),
                paths: Vec::new(),
            }
        });

        if !is_covered_by_prefixes(&app_norm, &acc.counted_prefixes) {
            if let Some(anode) = tree.get(sapp.app_dir_node) {
                if anode.allocated_bytes > 0 {
                    evict_descendants_before_adding_parent(acc, &app_norm);
                    acc.counted_prefixes.push(app_norm.clone());
                    acc.install_body_bytes =
                        acc.install_body_bytes.saturating_add(anode.allocated_bytes);
                    acc.paths.push((
                        app_norm,
                        SoftwareAttributedPathDto {
                            path: maybe_redact(
                                &sapp.app_dir_path,
                                args.redact_paths,
                                &env,
                                Some(&user_context.user_profile),
                            ),
                            role: "install_body".to_string(),
                            allocated_bytes: anode.allocated_bytes,
                            logical_bytes: anode.logical_bytes,
                            file_count: anode.file_count,
                            rule_id: None,
                            risk_hint: None,
                            attribution_confidence: Some("exact_path".to_string()),
                            attribution_reason: Some(if sapp.is_helper_dep {
                                "scoop_app_dir (helper_dependency)".to_string()
                            } else {
                                "scoop_app_dir".to_string()
                            }),
                        },
                    ));
                }
            }
        }

        if let (Some(pnid), Some(ppath)) = (sapp.persist_dir_node, sapp.persist_dir_path) {
            let pnorm = normalize_path_for_hash(&ppath);
            if !is_covered_by_prefixes(&pnorm, &acc.counted_prefixes) {
                if let Some(pnode) = tree.get(pnid) {
                    if pnode.allocated_bytes > 0 {
                        evict_descendants_before_adding_parent(acc, &pnorm);
                        acc.counted_prefixes.push(pnorm.clone());
                        let rule_descendants =
                            collect_outermost_rule_descendants(tree, pnid, &cls_map);
                        let mut carved_alloc = 0u64;
                        let mut carved_logical = 0u64;
                        let mut carved_files = 0u64;
                        for (dnid, dcls) in rule_descendants {
                            let Some(dnode) = tree.get(dnid) else {
                                continue;
                            };
                            let dalloc = dnode.allocated_bytes;
                            let dfull = tree.full_path(dnid);
                            let dnorm = normalize_path_for_hash(&dfull);
                            let rid = match &dcls.origin {
                                MatchOrigin::YamlRule { rule_id, .. } => Some(rule_id.clone()),
                                _ => None,
                            };
                            let rh = risk_label(dcls.risk_level).to_string();
                            let role = match dcls.risk_level {
                                RiskLevel::Safe => {
                                    acc.rule_safe_cache_bytes =
                                        acc.rule_safe_cache_bytes.saturating_add(dalloc);
                                    "rule_safe_cache"
                                }
                                RiskLevel::Command => {
                                    acc.rule_command_bytes =
                                        acc.rule_command_bytes.saturating_add(dalloc);
                                    "rule_command"
                                }
                                RiskLevel::Migrate => {
                                    acc.rule_migrate_bytes =
                                        acc.rule_migrate_bytes.saturating_add(dalloc);
                                    "rule_migrate"
                                }
                                RiskLevel::Forbidden => continue,
                            };
                            carved_alloc = carved_alloc.saturating_add(dalloc);
                            carved_logical = carved_logical.saturating_add(dnode.logical_bytes);
                            carved_files = carved_files.saturating_add(dnode.file_count);
                            acc.paths.push((
                                dnorm,
                                SoftwareAttributedPathDto {
                                    path: maybe_redact(
                                        &dfull,
                                        args.redact_paths,
                                        &env,
                                        Some(&user_context.user_profile),
                                    ),
                                    role: role.to_string(),
                                    allocated_bytes: dalloc,
                                    logical_bytes: dnode.logical_bytes,
                                    file_count: dnode.file_count,
                                    rule_id: rid,
                                    risk_hint: Some(rh),
                                    attribution_confidence: Some("exact_path".to_string()),
                                    attribution_reason: Some(
                                        "scoop_persist_rule_match".to_string(),
                                    ),
                                },
                            ));
                        }
                        let rem_alloc = pnode.allocated_bytes.saturating_sub(carved_alloc);
                        if rem_alloc > 0 {
                            acc.other_attributed_bytes =
                                acc.other_attributed_bytes.saturating_add(rem_alloc);
                            acc.paths.push((
                                pnorm,
                                SoftwareAttributedPathDto {
                                    path: maybe_redact(
                                        &ppath,
                                        args.redact_paths,
                                        &env,
                                        Some(&user_context.user_profile),
                                    ),
                                    role: "scoop_persist".to_string(),
                                    allocated_bytes: rem_alloc,
                                    logical_bytes: pnode
                                        .logical_bytes
                                        .saturating_sub(carved_logical),
                                    file_count: pnode.file_count.saturating_sub(carved_files),
                                    rule_id: None,
                                    risk_hint: None,
                                    attribution_confidence: Some("exact_path".to_string()),
                                    attribution_reason: Some("scoop_persist_dir".to_string()),
                                },
                            ));
                        }
                    }
                }
            }
        }
    }

    // 3. Deduplicate any remaining Win32 entries pointing at the exact same primary install_body
    //    directory (e.g. `WorkBuddy` vs `WorkBuddy AI 5.12.3` sharing one install folder).
    let mut install_body_owner: HashMap<String, String> = HashMap::new();
    let mut dup_win32_merges: Vec<(String, String)> = Vec::new();
    let mut win32_ids: Vec<String> = groups
        .keys()
        .filter(|id| id.starts_with("win32:"))
        .cloned()
        .collect();
    win32_ids.sort_by(|a, b| {
        let len_a = groups.get(a).map_or(0, |g| g.display_name.len());
        let len_b = groups.get(b).map_or(0, |g| g.display_name.len());
        len_b.cmp(&len_a).then_with(|| a.cmp(b))
    });
    for id in win32_ids {
        let Some(acc) = groups.get(&id) else {
            continue;
        };
        let body_dirs: Vec<String> = acc
            .paths
            .iter()
            .filter(|(_, dto)| dto.role == "install_body")
            .map(|(pnorm, _)| pnorm.clone())
            .collect();
        let mut merge_into: Option<String> = None;
        for bd in &body_dirs {
            if let Some(owner) = install_body_owner.get(bd) {
                if owner != &id {
                    merge_into = Some(owner.clone());
                    break;
                }
            }
        }
        if let Some(target_id) = merge_into {
            dup_win32_merges.push((id, target_id));
        } else {
            for bd in body_dirs {
                install_body_owner.entry(bd).or_insert_with(|| id.clone());
            }
        }
    }
    for (dup_id, target_id) in dup_win32_merges {
        let Some(dup_acc) = groups.remove(&dup_id) else {
            continue;
        };
        let Some(target) = groups.get_mut(&target_id) else {
            groups.insert(dup_id, dup_acc);
            continue;
        };
        for d in &dup_acc.install_dirs {
            if !target.install_dirs.contains(d) {
                target.install_dirs.push(d.clone());
            }
        }
        merge_software_accum_paths(target, dup_acc);
    }

    // 4. External data directory attribution via environment variables (e.g. `OLLAMA_MODELS`,
    //    `ANDROID_HOME`, `ANDROID_AVD_HOME`, `GOBIN`, `UV_*`, `PLAYWRIGHT_BROWSERS_PATH`) and
    //    Windows service data-dir flags (e.g. PostgreSQL `-D D:\AppDatas\postgresqlDB`).
    let external_ptrs = discover_external_data_pointers(&host_activity);
    for ptr in external_ptrs {
        let Some(data_nid) = tree.find_by_path(&ptr.data_dir) else {
            continue;
        };
        let Some(data_node) = tree.get(data_nid) else {
            continue;
        };
        if !data_node.is_dir || data_node.is_meta || data_node.allocated_bytes == 0 {
            continue;
        }
        let data_full = tree.full_path(data_nid);
        let data_norm = normalize_path_for_hash(&data_full);

        // Locate owning software group:
        // 1) Prefer already-discovered software groups on the scanned volume;
        // 2) Fallback to the full installed software inventory (`sw_index.entities()`) so cross-drive
        //    layouts (e.g. Ollama/PostgreSQL installed on `C:` with data redirected to `D:`) still
        //    attribute `D:` external data accurately under the installed software.
        let mut target_group_id: Option<String> = None;
        if let Some(ref exe_path) = ptr.anchor_executable {
            let exe_norm = normalize_path_for_hash(exe_path);
            for (gid, acc) in &groups {
                if acc.counted_prefixes.iter().any(|p| {
                    exe_norm == *p
                        || (exe_norm.len() > p.len()
                            && exe_norm.starts_with(p.as_str())
                            && exe_norm.as_bytes()[p.len()] == b'\\')
                }) {
                    target_group_id = Some(gid.clone());
                    break;
                }
            }
        }
        if target_group_id.is_none() {
            let mut candidates: Vec<(String, u64)> = groups
                .iter()
                .filter_map(|(gid, acc)| {
                    let matched = ptr
                        .software_keywords
                        .iter()
                        .any(|kw| software_matches_external_keyword(&acc.display_name, gid, kw));
                    matched.then(|| (gid.clone(), acc.install_body_bytes))
                })
                .collect();
            candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            target_group_id = candidates.into_iter().next().map(|(id, _)| id);
        }
        if target_group_id.is_none() {
            let mut fallback_entity = None;
            if let Some(ref exe_path) = ptr.anchor_executable {
                let exe_norm = normalize_path_for_hash(exe_path);
                for entity in sw_index.entities() {
                    let hits_install_dir = entity.install_dirs.iter().any(|d| {
                        let dnorm = normalize_path_for_hash(d);
                        !dnorm.is_empty()
                            && (exe_norm == dnorm
                                || (exe_norm.len() > dnorm.len()
                                    && exe_norm.starts_with(dnorm.as_str())
                                    && exe_norm.as_bytes()[dnorm.len()] == b'\\'))
                    });
                    if hits_install_dir {
                        fallback_entity = Some(entity);
                        break;
                    }
                }
            }
            if fallback_entity.is_none() {
                let mut inv_candidates: Vec<_> = sw_index
                    .entities()
                    .iter()
                    .filter(|entity| {
                        ptr.software_keywords.iter().any(|kw| {
                            software_matches_external_keyword(
                                &entity.display_name,
                                &entity.software_id,
                                kw,
                            )
                        })
                    })
                    .collect();
                inv_candidates.sort_by(|a, b| {
                    a.is_system_component
                        .cmp(&b.is_system_component)
                        .then_with(|| a.install_dirs.is_empty().cmp(&b.install_dirs.is_empty()))
                        .then_with(|| a.software_id.cmp(&b.software_id))
                });
                fallback_entity = inv_candidates.into_iter().next();
            }
            if let Some(entity) = fallback_entity {
                let gid = entity.software_id.clone();
                groups.entry(gid.clone()).or_insert_with(|| {
                    let install_dirs = entity
                        .install_dirs
                        .iter()
                        .map(|d| {
                            maybe_redact(
                                d,
                                args.redact_paths,
                                &env,
                                Some(&user_context.user_profile),
                            )
                        })
                        .collect();
                    Accum {
                        software_id: entity.software_id.clone(),
                        display_name: entity.display_name.clone(),
                        publisher: entity.publisher.clone(),
                        install_kind: enum_snake_label(&entity.install_kind, "win32"),
                        package_family_name: entity.package_family_name.clone(),
                        is_system_component: entity.is_system_component,
                        category: category_label(entity.inferred_category),
                        install_body_bytes: 0,
                        rule_safe_cache_bytes: 0,
                        rule_command_bytes: 0,
                        rule_migrate_bytes: 0,
                        other_attributed_bytes: 0,
                        install_dirs,
                        counted_prefixes: Vec::new(),
                        paths: Vec::new(),
                    }
                });
                target_group_id = Some(gid);
            }
        }

        let Some(gid) = target_group_id else {
            continue;
        };
        let Some(acc) = groups.get_mut(&gid) else {
            continue;
        };
        if is_covered_by_prefixes(&data_norm, &acc.counted_prefixes) {
            continue;
        }
        evict_descendants_before_adding_parent(acc, &data_norm);
        acc.counted_prefixes.push(data_norm.clone());
        let alloc = data_node.allocated_bytes;
        if let Some(c) = cls_map.get(&data_nid) {
            let rid = match &c.origin {
                MatchOrigin::YamlRule { rule_id, .. } => Some(rule_id.clone()),
                _ => None,
            };
            let rh = risk_label(c.risk_level).to_string();
            let role = match c.risk_level {
                RiskLevel::Safe => {
                    acc.rule_safe_cache_bytes = acc.rule_safe_cache_bytes.saturating_add(alloc);
                    "rule_safe_cache"
                }
                RiskLevel::Command => {
                    acc.rule_command_bytes = acc.rule_command_bytes.saturating_add(alloc);
                    "rule_command"
                }
                RiskLevel::Migrate => {
                    acc.rule_migrate_bytes = acc.rule_migrate_bytes.saturating_add(alloc);
                    "rule_migrate"
                }
                RiskLevel::Forbidden => {
                    acc.other_attributed_bytes = acc.other_attributed_bytes.saturating_add(alloc);
                    "external_data"
                }
            };
            acc.paths.push((
                data_norm,
                SoftwareAttributedPathDto {
                    path: maybe_redact(
                        &data_full,
                        args.redact_paths,
                        &env,
                        Some(&user_context.user_profile),
                    ),
                    role: role.to_string(),
                    allocated_bytes: alloc,
                    logical_bytes: data_node.logical_bytes,
                    file_count: data_node.file_count,
                    rule_id: rid,
                    risk_hint: Some(rh),
                    attribution_confidence: Some("exact_path".to_string()),
                    attribution_reason: Some(format!("external_pointer:{}", ptr.source_label)),
                },
            ));
        } else {
            acc.other_attributed_bytes = acc.other_attributed_bytes.saturating_add(alloc);
            acc.paths.push((
                data_norm,
                SoftwareAttributedPathDto {
                    path: maybe_redact(
                        &data_full,
                        args.redact_paths,
                        &env,
                        Some(&user_context.user_profile),
                    ),
                    role: "external_data".to_string(),
                    allocated_bytes: alloc,
                    logical_bytes: data_node.logical_bytes,
                    file_count: data_node.file_count,
                    rule_id: None,
                    risk_hint: None,
                    attribution_confidence: Some("exact_path".to_string()),
                    attribution_reason: Some(format!("external_pointer:{}", ptr.source_label)),
                },
            ));
        }
    }

    // Disambiguate any remaining entries sharing an identical `display_name` (such as multiple
    // side-by-side Appx runtime versions `OpenAI.CodexPrimaryRuntime.v26-1130-87-0` vs `v26-1201-...`).
    let mut display_name_counts: HashMap<String, usize> = HashMap::new();
    for acc in groups.values() {
        let total = acc
            .install_body_bytes
            .saturating_add(acc.rule_safe_cache_bytes)
            .saturating_add(acc.rule_command_bytes)
            .saturating_add(acc.rule_migrate_bytes)
            .saturating_add(acc.other_attributed_bytes);
        if total > 0 {
            *display_name_counts
                .entry(acc.display_name.trim().to_ascii_lowercase())
                .or_default() += 1;
        }
    }
    for acc in groups.values_mut() {
        let key = acc.display_name.trim().to_ascii_lowercase();
        if display_name_counts.get(&key).copied().unwrap_or(0) > 1 {
            let qualifier = acc
                .package_family_name
                .as_deref()
                .map(|fam| {
                    core_rules::split_package_family_name(fam)
                        .map(|(pkg_name, _)| pkg_name)
                        .unwrap_or(fam)
                        .to_string()
                })
                .unwrap_or_else(|| acc.software_id.clone());
            if !acc.display_name.contains(&qualifier) {
                acc.display_name = format!("{} [{}]", acc.display_name, qualifier);
            }
        }
    }

    let search_lower = args.search.as_deref().map(str::to_lowercase);
    let mut items: Vec<SoftwareUsageItemDto> = groups
        .into_iter()
        .filter_map(|(software_id, mut acc)| {
            let total_bytes = acc
                .install_body_bytes
                .saturating_add(acc.rule_safe_cache_bytes)
                .saturating_add(acc.rule_command_bytes)
                .saturating_add(acc.rule_migrate_bytes)
                .saturating_add(acc.other_attributed_bytes);
            if total_bytes == 0 {
                return None;
            }
            if let Some(ref q) = search_lower {
                let hay = format!(
                    "{} {} {} {}",
                    acc.display_name,
                    acc.publisher.as_deref().unwrap_or(""),
                    acc.package_family_name.as_deref().unwrap_or(""),
                    software_id
                )
                .to_lowercase();
                if !hay.contains(q) {
                    return None;
                }
            }
            let activity_anchors = if include_activity {
                let mut merged = ActivityAnchorsDto {
                    has_active_anchors: false,
                    running_processes: Vec::new(),
                    bound_services: Vec::new(),
                    env_refs: Vec::new(),
                };
                let mut seen_pids = HashSet::new();
                let mut seen_svcs = HashSet::new();
                let mut seen_envs = HashSet::new();
                for pnorm in &acc.counted_prefixes {
                    let a = match_activity_anchors_for_path(
                        pnorm,
                        &host_activity,
                        args.redact_paths,
                        &env,
                        Some(&user_context.user_profile),
                    );
                    for p in a.running_processes {
                        if seen_pids.insert(p.pid) {
                            merged.running_processes.push(p);
                        }
                    }
                    for s in a.bound_services {
                        if seen_svcs.insert(s.service_name.to_ascii_lowercase()) {
                            merged.bound_services.push(s);
                        }
                    }
                    for e in a.env_refs {
                        if seen_envs.insert(format!("{}:{}", e.var_name, e.value)) {
                            merged.env_refs.push(e);
                        }
                    }
                }
                merged.has_active_anchors = !merged.is_empty();
                Some(merged)
            } else {
                None
            };
            acc.paths.sort_by(|(_, a), (_, b)| {
                b.allocated_bytes
                    .cmp(&a.allocated_bytes)
                    .then_with(|| a.path.cmp(&b.path))
            });
            let paths_total = acc.paths.len();
            let paths_truncated = paths_total > effective_path_limit;
            let paths: Vec<SoftwareAttributedPathDto> = acc
                .paths
                .into_iter()
                .take(effective_path_limit)
                .map(|(_, dto)| dto)
                .collect();
            Some(SoftwareUsageItemDto {
                software_id,
                display_name: acc.display_name,
                publisher: acc.publisher,
                install_kind: acc.install_kind,
                package_family_name: acc.package_family_name,
                is_system_component: acc.is_system_component,
                category: acc.category,
                total_bytes,
                install_body_bytes: acc.install_body_bytes,
                rule_safe_cache_bytes: acc.rule_safe_cache_bytes,
                rule_command_bytes: acc.rule_command_bytes,
                rule_migrate_bytes: acc.rule_migrate_bytes,
                other_attributed_bytes: acc.other_attributed_bytes,
                install_dirs: acc.install_dirs,
                paths_total,
                paths_truncated,
                paths,
                activity_anchors,
            })
        })
        .collect();

    items.sort_by(|a, b| {
        b.total_bytes
            .cmp(&a.total_bytes)
            .then_with(|| a.display_name.cmp(&b.display_name))
    });
    let (items, page) = slice_page(items, args.offset, args.limit, |i| i.total_bytes);

    let source = build_source_info(
        &acquired,
        args.redact_paths,
        &env,
        Some(&user_context.user_profile),
    );
    // If search filter excluded scoop_diagnostics items, keep scoop_diagnostics intact as volume context.
    let _ = &mut scoop_diagnostics;
    let report = SoftwareReportDto {
        schema_version: CLI_READONLY_SCHEMA_VERSION,
        volume: canonical_vol,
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
        page,
        items,
        scoop_diagnostics,
    };

    emit_formatted(
        &report,
        args.format,
        args.compact_json,
        || format_software_markdown(&report),
        || format_software_table(&report),
        args.output.as_deref(),
    )
}

// ============================================================================
// 6. `diskpulse-cli snapshots`
// ============================================================================

pub fn execute_snapshots(args: &SnapshotsArgs) -> CliExecutionResult {
    let data_dir = match resolve_cli_data_dir(args.data_dir.as_deref()) {
        Ok(d) => d,
        Err(res) => return res,
    };
    let vol_opt = match args.volume.as_deref() {
        Some(v) => match normalize_volume(v) {
            Ok(norm) => Some(norm),
            Err(err) => {
                return CliExecutionResult::err(
                    autopilot_exit_codes::INVALID_ARGS,
                    format!("无效卷参数 '{v}': {err}"),
                );
            }
        },
        None => None,
    };
    let store = match SnapshotStore::open_in_data_dir(&data_dir) {
        Ok(s) => s,
        Err(err) => {
            return CliExecutionResult::err(
                autopilot_exit_codes::INTERNAL_ERROR,
                format!("打开快照数据库失败: {err}"),
            );
        }
    };
    let raw_items = match store.list_snapshots(vol_opt.as_deref()) {
        Ok(list) => list,
        Err(err) => {
            return CliExecutionResult::err(
                autopilot_exit_codes::INTERNAL_ERROR,
                format!("查询快照列表失败: {err}"),
            );
        }
    };
    let (items, page) = slice_page(raw_items, args.offset, args.limit, |s| s.total_used);

    let report = SnapshotsReportDto {
        schema_version: CLI_READONLY_SCHEMA_VERSION,
        volume: vol_opt,
        page,
        items,
    };

    emit_formatted(
        &report,
        args.format,
        args.compact_json,
        || format_snapshots_markdown(&report),
        || format_snapshots_table(&report),
        None,
    )
}

// ============================================================================
// 6b. `diskpulse-cli snapshots create`
// ============================================================================

pub fn execute_snapshot_create(
    args: &SnapshotCreateArgs,
    overrides: &CliRuntimeOverrides,
) -> CliExecutionResult {
    if matches!(args.tree_source, TreeSourceArgs::FromSnapshot) {
        return CliExecutionResult::err(
            autopilot_exit_codes::INVALID_ARGS,
            "snapshots create 不支持 --from-snapshot，请使用默认 DiskPulseService、--fallback 或 --walk-dir",
        );
    }

    let data_dir = match resolve_cli_data_dir(args.data_dir.as_deref()) {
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

    let env = resolve_env_context(overrides);
    let mut warnings = Vec::new();
    let scan_quality = build_scan_quality(&acquired.tree);
    if scan_quality.walk_errors > 0 {
        warnings.push(format!(
            "底层扫描存在 {} 处权限拒绝或 I/O 跳过（scan_quality.walk_errors），部分受限目录可能未计入快照。",
            scan_quality.walk_errors
        ));
    }

    let (created_at, total_used, file_allocated, ghost_bytes) = if let Some(ref svc_summary) =
        acquired.volume_summary
    {
        let ts = current_epoch_ms(overrides).max(svc_summary.scanned_at);
        let used = svc_summary.total_used;
        let alloc = svc_summary.file_allocated;
        let ghost = VolumeSummary::compute_ghost_bytes(used, alloc);
        (ts, used, alloc, ghost)
    } else {
        let ts = current_epoch_ms(overrides);
        let alloc = acquired.tree.stats().file_allocated;
        if matches!(args.tree_source, TreeSourceArgs::WalkDir(_)) {
            warnings.push(
                    "本次快照基于 --walk-dir 局部目录遍历生成，并非整卷全量空间对账（ghost_bytes 为 0）。"
                        .to_string(),
                );
            (ts, alloc, alloc, 0)
        } else if let Ok(space) = query_volume_space(&canonical_vol) {
            let used = space.total_used();
            let ghost = VolumeSummary::compute_ghost_bytes(used, alloc);
            (ts, used, alloc, ghost)
        } else {
            warnings.push(format!(
                    "未能读取卷 {canonical_vol} 的系统容量对账信息，快照 total_used 已回退为文件实占体积。"
                ));
            (ts, alloc, alloc, 0)
        }
    };

    let mut store = match SnapshotStore::open_in_data_dir(&data_dir) {
        Ok(s) => s,
        Err(err) => {
            return CliExecutionResult::err(
                autopilot_exit_codes::INTERNAL_ERROR,
                format!("打开快照数据库失败: {err}"),
            );
        }
    };

    let effective_label = match args
        .label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(custom) => custom.to_string(),
        None => {
            let formatted_hm = store.format_local_timestamp_hm(created_at);
            match args.trigger_type {
                SnapshotTrigger::Manual => {
                    format!("CLI 快照 ({canonical_vol} {formatted_hm})")
                }
                SnapshotTrigger::AutoScan => format!("CLI 自动基线 ({formatted_hm})"),
                SnapshotTrigger::Scheduled => format!("CLI 定时快照 ({formatted_hm})"),
            }
        }
    };

    let meta = SnapshotMeta {
        id: generate_snapshot_id(created_at),
        volume: canonical_vol.clone(),
        created_at,
        trigger_type: args.trigger_type,
        label: effective_label,
        total_used,
        file_allocated,
        ghost_bytes,
        is_pinned: args.is_pinned,
    };

    let min_file_bytes = args.min_file_mb.saturating_mul(MIB);
    let prune_opts = PruneOptions { min_file_bytes };

    let (save_report, retention_report) = match store.save_directory_tree_and_prune(
        meta,
        &acquired.tree,
        &prune_opts,
        args.keep_unpinned,
    ) {
        Ok(res) => res,
        Err(err) => {
            return CliExecutionResult::err(
                autopilot_exit_codes::INTERNAL_ERROR,
                format!("保存快照失败: {err}"),
            );
        }
    };

    if !save_report.collisions.is_empty() {
        warnings.push(format!(
            "快照写入前检测到 {} 处 path_hash 冲突，已按确定性规则处理（详见 collisions）。",
            save_report.collisions.len()
        ));
    }

    let user_profile = Some(user_context.user_profile.as_str());
    let mut collisions = save_report.collisions;
    if args.redact_paths {
        for c in &mut collisions {
            c.existing_path = maybe_redact(&c.existing_path, true, &env, user_profile);
            c.colliding_path = maybe_redact(&c.colliding_path, true, &env, user_profile);
        }
        for w in &mut warnings {
            *w = redact_embedded_paths_in_text(w, &env);
        }
    }

    let source = build_source_info(&acquired, args.redact_paths, &env, user_profile);
    let report = SnapshotCreateReportDto {
        schema_version: CLI_READONLY_SCHEMA_VERSION,
        volume: canonical_vol,
        tree_source: source.detail.clone(),
        source,
        privacy: PrivacyInfoDto {
            read_only: false,
            paths_redacted: args.redact_paths,
            file_contents_read: false,
        },
        scan_quality,
        paths_redacted: args.redact_paths,
        min_file_bytes,
        snapshot: save_report.meta,
        stored_node_count: save_report.stored_node_count,
        stored_dir_count: save_report.stored_dir_count,
        stored_file_count: save_report.stored_file_count,
        pruned_file_count: save_report.pruned_file_count,
        collision_count: collisions.len(),
        collisions,
        duration_ms: save_report.duration_ms,
        retention: args.keep_unpinned.map(|_| retention_report),
        warnings,
    };

    emit_formatted(
        &report,
        args.format,
        args.compact_json,
        || format_snapshot_create_markdown(&report),
        || format_snapshot_create_table(&report),
        args.output.as_deref(),
    )
}

// ============================================================================
// 7. `diskpulse-cli diff`
// ============================================================================

pub fn execute_diff(args: &DiffArgs, overrides: &CliRuntimeOverrides) -> CliExecutionResult {
    let data_dir = match resolve_cli_data_dir(args.data_dir.as_deref()) {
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

    let store = match SnapshotStore::open_in_data_dir(&data_dir) {
        Ok(s) => s,
        Err(err) => {
            return CliExecutionResult::err(
                autopilot_exit_codes::INTERNAL_ERROR,
                format!("打开快照数据库失败: {err}"),
            );
        }
    };

    let all_snaps = store
        .list_snapshots(Some(&canonical_vol))
        .unwrap_or_default();
    let find_snap_created = |id: &str| all_snaps.iter().find(|s| s.id == id).map(|s| s.created_at);

    let min_delta_bytes = args.min_delta_mb.saturating_mul(MIB);
    // Fetch un-truncated diff so pagination (`offset`/`limit`) reports accurate `total_matched`.
    let diff_opts = DiffOptions {
        noise_threshold_bytes: min_delta_bytes,
        include_unchanged: false,
        preserve_ancestor_dirs: false,
        resolve_full_paths: true,
        sort_mode: DiffSortMode::AbsDeltaDesc,
        limit: None,
    };

    let (summary, target_source, target_observed_at_ms, is_pruned_snapshot, target_tree_opt) =
        if let Some(ref target_id) = args.target_snapshot_id {
            let base_id = match &args.base_snapshot_id {
                Some(id) => id.clone(),
                None => {
                    let Some(target_idx) = all_snaps.iter().position(|s| s.id == *target_id) else {
                        return CliExecutionResult::err(
                            autopilot_exit_codes::LOCK_BUSY_OR_UNAVAILABLE,
                            format!("在卷 {canonical_vol} 中未找到目标快照 '{target_id}'"),
                        );
                    };
                    let Some(prev) = all_snaps.get(target_idx + 1) else {
                        return CliExecutionResult::err(
                            autopilot_exit_codes::LOCK_BUSY_OR_UNAVAILABLE,
                            format!(
                                "目标快照 '{target_id}' 之前没有更早的基准快照可供对比，请显式传入 --base <snapshot_id>"
                            ),
                        );
                    };
                    prev.id.clone()
                }
            };
            let diff = match store.diff_snapshots(&base_id, target_id, &diff_opts) {
                Ok(d) => d,
                Err(err) => {
                    return CliExecutionResult::err(
                        autopilot_exit_codes::INTERNAL_ERROR,
                        format!("对比快照 {base_id} -> {target_id} 失败: {err}"),
                    );
                }
            };
            let snap_tree = store
                .load_snapshot_nodes(target_id)
                .ok()
                .and_then(|nodes| DirectoryTree::from_snapshot_nodes(&canonical_vol, &nodes).ok());
            (
                diff,
                format!("snapshot:{target_id}"),
                find_snap_created(target_id),
                true,
                snap_tree,
            )
        } else if matches!(args.tree_source, TreeSourceArgs::FromSnapshot) {
            let Some(latest) = all_snaps.first() else {
                return CliExecutionResult::err(
                    autopilot_exit_codes::LOCK_BUSY_OR_UNAVAILABLE,
                    format!(
                        "卷 {canonical_vol} 尚无历史快照可供 Diff，可先运行 `diskpulse-cli snapshots create --volume {canonical_vol}` 或在桌面端保存基线快照"
                    ),
                );
            };
            let base_id = match &args.base_snapshot_id {
                Some(id) => id.clone(),
                None => {
                    let Some(prev) = all_snaps.get(1) else {
                        return CliExecutionResult::err(
                            autopilot_exit_codes::LOCK_BUSY_OR_UNAVAILABLE,
                            format!(
                                "卷 {canonical_vol} 仅有 1 份快照，使用 --from-snapshot 需要至少 2 份历史快照；若要对比最新快照与当前实时磁盘，请改用 --fallback 或连接哨兵服务"
                            ),
                        );
                    };
                    prev.id.clone()
                }
            };
            let diff = match store.diff_snapshots(&base_id, &latest.id, &diff_opts) {
                Ok(d) => d,
                Err(err) => {
                    return CliExecutionResult::err(
                        autopilot_exit_codes::INTERNAL_ERROR,
                        format!("对比快照 {base_id} -> {} 失败: {err}", latest.id),
                    );
                }
            };
            let snap_tree = store
                .load_snapshot_nodes(&latest.id)
                .ok()
                .and_then(|nodes| DirectoryTree::from_snapshot_nodes(&canonical_vol, &nodes).ok());
            (
                diff,
                format!("snapshot:{}", latest.id),
                Some(latest.created_at),
                true,
                snap_tree,
            )
        } else {
            let base_id = match &args.base_snapshot_id {
                Some(id) => id.clone(),
                None => match store.latest_snapshot(&canonical_vol) {
                    Ok(Some(meta)) => meta.id,
                    Ok(None) => {
                        return CliExecutionResult::err(
                            autopilot_exit_codes::LOCK_BUSY_OR_UNAVAILABLE,
                            format!(
                                "卷 {canonical_vol} 尚无历史快照可供 Diff，可先运行 `diskpulse-cli snapshots create --volume {canonical_vol}` 或在桌面端保存基线快照"
                            ),
                        );
                    }
                    Err(err) => {
                        return CliExecutionResult::err(
                            autopilot_exit_codes::INTERNAL_ERROR,
                            format!("读取最新快照失败: {err}"),
                        );
                    }
                },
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
            let file_alloc = acquired.tree.root().allocated_bytes;
            let (total_capacity, free_bytes, total_used, ghost_bytes) =
                if matches!(args.tree_source, TreeSourceArgs::WalkDir(_)) {
                    (file_alloc, 0, file_alloc, 0)
                } else if let Ok(space) = query_volume_space(&canonical_vol) {
                    let used = space.total_capacity.saturating_sub(space.free_bytes);
                    let ghost = VolumeSummary::compute_ghost_bytes(used, file_alloc);
                    (space.total_capacity, space.free_bytes, used, ghost)
                } else {
                    (file_alloc, 0, file_alloc, 0)
                };
            let live_summary = VolumeSummary {
                volume: canonical_vol.clone(),
                label: None,
                filesystem: None,
                scan_mode: ScanMode::WalkFallback,
                total_capacity,
                free_bytes,
                total_used,
                file_allocated: file_alloc,
                ghost_bytes,
                meta_file_bytes: 0,
                total_files: acquired.tree.root().file_count,
                total_dirs: acquired.tree.root().dir_count,
                scanned_at: current_epoch_ms(overrides),
                scan_duration_ms: 0,
                ghost_breakdown: GhostBreakdown::from_ghost_and_vss(ghost_bytes, None),
                system_highlights: Vec::new(),
            };
            let diff = match store.diff_snapshot_with_tree(
                &base_id,
                &live_summary,
                &acquired.tree,
                &PruneOptions::default(),
                &diff_opts,
            ) {
                Ok(d) => d,
                Err(err) => {
                    return CliExecutionResult::err(
                        autopilot_exit_codes::INTERNAL_ERROR,
                        format!("对比基准快照 {base_id} 与当前树失败: {err}"),
                    );
                }
            };
            (
                diff,
                acquired.tree_source,
                acquired.observed_at_ms,
                acquired.is_pruned_snapshot,
                Some(acquired.tree),
            )
        };

    let env = resolve_env_context(overrides);
    let blacklist = ProtectedBlacklist::from_env(&env);
    let sync_roots = overrides
        .onedrive_sync_roots
        .clone()
        .unwrap_or_else(discover_onedrive_sync_roots);
    let mut guard = PathGuard::from_user_context(&user_context);
    for root in &sync_roots {
        if root.is_active_cloud_sync_root {
            guard = guard.with_onedrive_root(&root.canonical_path);
        }
    }
    let ignored_paths = load_ignored_paths(&data_dir);
    let (rule_engine, rule_err) =
        load_compiled_rule_engine_with_status(&data_dir, args.rules_dir.as_deref(), &env);
    let inv = load_software_inventory(overrides, Some(&user_context.user_sid), &env);
    let sw_index = SoftwareAttributionIndex::build(&inv);
    let (cls_report, cls_map) = match target_tree_opt.as_ref() {
        Some(t) => classify_tree_full(t, rule_engine.as_ref(), &inv),
        None => (None, HashMap::new()),
    };
    let rule_status = build_rule_engine_status(
        rule_engine.as_ref(),
        cls_report.as_ref(),
        rule_err,
        args.redact_paths,
        &env,
    );

    let include_rules = section_enabled(args.detail, &args.include, IncludeSection::Rules);
    let include_attr = section_enabled(args.detail, &args.include, IncludeSection::Attribution);
    let include_full_explain = args.detail == DetailLevel::Full;

    // Paginate first (`summary.nodes` is already sorted by `AbsDeltaDesc`) so heavy policy &
    // software-attribution enrichment runs only on the returned page (`<= limit`).
    let (page_nodes, page) = slice_page(summary.nodes, args.offset, args.limit, |n| {
        n.delta_bytes.unsigned_abs()
    });

    let items: Vec<DiffItemDto> = page_nodes
        .into_iter()
        .map(|n| {
            let raw_path = n.full_path.as_deref().unwrap_or("<unknown>");
            let mut modified_time_ms = None;
            let mut evidence = None;
            let mut policy = None;

            if let Some(ref t) = target_tree_opt {
                if let Some(nid) = t.find_by_path(raw_path) {
                    if let Some(node) = t.get(nid) {
                        if !is_pruned_snapshot && node.modified_time_ms > 0 {
                            modified_time_ms = Some(node.modified_time_ms);
                        }
                        let cls = cls_map.get(&nid);
                        if include_rules || include_attr {
                            let rule_match = if include_rules {
                                cls.map(|c| {
                                    build_rule_evidence(
                                        c,
                                        include_full_explain,
                                        args.redact_paths,
                                        &env,
                                        Some(&user_context.user_profile),
                                    )
                                })
                            } else {
                                None
                            };
                            let software_attribution = if include_attr {
                                find_software_attribution(
                                    t,
                                    nid,
                                    &sw_index,
                                    args.redact_paths,
                                    &env,
                                    Some(&user_context.user_profile),
                                )
                            } else {
                                None
                            };
                            if rule_match.is_some() || software_attribution.is_some() {
                                evidence = Some(NodeEvidenceDto {
                                    rule_match,
                                    software_attribution,
                                    profile: None,
                                    direct_children: None,
                                    direct_children_total: None,
                                    age_buckets: None,
                                    older_than: None,
                                    activity_anchors: None,
                                });
                            }
                        }
                        policy = Some(build_node_policy(
                            raw_path,
                            node,
                            is_pruned_snapshot,
                            cls,
                            &blacklist,
                            &guard,
                            &sync_roots,
                            &ignored_paths,
                            &user_context,
                            None,
                            false,
                        ));
                    }
                }
            }

            DiffItemDto {
                path: maybe_redact(
                    raw_path,
                    args.redact_paths,
                    &env,
                    Some(&user_context.user_profile),
                ),
                is_dir: n.is_dir,
                kind: format!("{:?}", n.kind).to_ascii_lowercase(),
                before_bytes: n.before_bytes,
                after_bytes: n.after_bytes,
                delta_bytes: n.delta_bytes,
                modified_time_ms,
                evidence,
                policy,
            }
        })
        .collect();

    let redacted_target_source = maybe_redact_tree_source(
        &target_source,
        args.redact_paths,
        &env,
        Some(&user_context.user_profile),
    );
    let source_kind = if target_source.starts_with("snapshot:") {
        "snapshot"
    } else if target_source.starts_with("walk_dir:") {
        "walk_dir"
    } else {
        target_source.as_str()
    };
    let source = SourceInfoDto {
        kind: source_kind.to_string(),
        detail: redacted_target_source.clone(),
        observed_at_ms: target_observed_at_ms,
        is_pruned_snapshot,
        unavailable_fields: if is_pruned_snapshot {
            SNAPSHOT_UNAVAILABLE_FIELDS
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        } else {
            Vec::new()
        },
    };
    let base_created = find_snap_created(&summary.base_snapshot_id);

    let report = DiffReportDto {
        schema_version: CLI_READONLY_SCHEMA_VERSION,
        volume: canonical_vol,
        base_snapshot_id: summary.base_snapshot_id,
        base_snapshot_created_at_ms: base_created,
        target_source: redacted_target_source,
        target_observed_at_ms,
        source,
        privacy: PrivacyInfoDto {
            read_only: true,
            paths_redacted: args.redact_paths,
            file_contents_read: false,
        },
        rule_engine: rule_status,
        read_only: true,
        paths_redacted: args.redact_paths,
        min_delta_bytes,
        delta_total_used: summary.delta_total_used,
        delta_file_allocated: summary.delta_file_allocated,
        page,
        items,
    };

    emit_formatted(
        &report,
        args.format,
        args.compact_json,
        || format_diff_markdown(&report),
        || format_diff_table(&report),
        args.output.as_deref(),
    )
}

// ============================================================================
// 8. `diskpulse-cli quarantine list`
// ============================================================================

pub fn execute_quarantine_list(
    args: &QuarantineListArgs,
    overrides: &CliRuntimeOverrides,
) -> CliExecutionResult {
    let data_dir = match resolve_cli_data_dir(args.data_dir.as_deref()) {
        Ok(d) => d,
        Err(res) => return res,
    };
    let user_context = match resolve_user_context(overrides) {
        Ok(u) => u,
        Err(res) => return res,
    };
    let store = match QuarantineStore::open_in_data_dir(&data_dir) {
        Ok(s) => s,
        Err(err) => {
            return CliExecutionResult::err(
                autopilot_exit_codes::INTERNAL_ERROR,
                format!("打开隔离区台账失败: {err}"),
            );
        }
    };

    let status_filter = match args.status {
        QuarantineStatusFilter::Active => Some(QuarantineItemStatus::Active),
        QuarantineStatusFilter::Restored => Some(QuarantineItemStatus::Restored),
        QuarantineStatusFilter::Purged => Some(QuarantineItemStatus::Purged),
        QuarantineStatusFilter::All => None,
    };
    let vol_opt = match args.volume.as_deref() {
        Some(v) => match normalize_volume(v) {
            Ok(norm) => Some(norm),
            Err(err) => {
                return CliExecutionResult::err(
                    autopilot_exit_codes::INVALID_ARGS,
                    format!("无效卷参数 '{v}': {err}"),
                );
            }
        },
        None => None,
    };
    let filter = QuarantineFilter {
        status: status_filter,
        orig_volume: vol_opt.clone(),
        limit: None,
        ..QuarantineFilter::default()
    };

    let summary = match store.summary(Some(current_epoch_ms(overrides))) {
        Ok(s) => s,
        Err(err) => {
            return CliExecutionResult::err(
                autopilot_exit_codes::INTERNAL_ERROR,
                format!("读取隔离区汇总失败: {err}"),
            );
        }
    };
    let raw_items = match store.list(&filter) {
        Ok(list) => list,
        Err(err) => {
            return CliExecutionResult::err(
                autopilot_exit_codes::INTERNAL_ERROR,
                format!("读取隔离区列表失败: {err}"),
            );
        }
    };

    let env = resolve_env_context(overrides);
    let mut orphaned_quarantine_dirs = match discover_orphaned_quarantine_dirs(
        &store,
        vol_opt.as_deref(),
        &user_context,
        overrides,
    ) {
        Ok(list) => list,
        Err(err) => {
            return CliExecutionResult::err(
                autopilot_exit_codes::INTERNAL_ERROR,
                format!("读取隔离区台账核对磁盘孤儿目录失败: {err}"),
            );
        }
    };
    let orphaned_dir_count = orphaned_quarantine_dirs.len();
    let orphaned_total_bytes: u64 = orphaned_quarantine_dirs
        .iter()
        .map(|o| o.allocated_bytes)
        .sum();
    if args.redact_paths {
        for o in &mut orphaned_quarantine_dirs {
            o.path = maybe_redact(&o.path, true, &env, Some(&user_context.user_profile));
            o.quarantine_root = maybe_redact(
                &o.quarantine_root,
                true,
                &env,
                Some(&user_context.user_profile),
            );
        }
    }
    let mut warnings = Vec::new();
    if orphaned_dir_count > 0 {
        warnings.push(format!(
            "磁盘隔离目录中发现 {} 个无台账孤儿目录（共 {}），台账与磁盘实况存在差异；可运行 `diskpulse-cli quarantine gc --all --json` 预演并按需回收。",
            orphaned_dir_count,
            format_bytes_human(orphaned_total_bytes)
        ));
    }

    let all_items: Vec<QuarantineListItemDto> = raw_items
        .into_iter()
        .map(|it| QuarantineListItemDto {
            id: it.id,
            orig_path: maybe_redact(
                &it.orig_path,
                args.redact_paths,
                &env,
                Some(&user_context.user_profile),
            ),
            staged_path: maybe_redact(
                &it.staged_path,
                args.redact_paths,
                &env,
                Some(&user_context.user_profile),
            ),
            location_mode: it.location_mode.as_str().to_string(),
            reclaims_source_immediately: it.location_mode.reclaims_source_volume_immediately(),
            size_bytes: it.size_bytes,
            moved_at: it.moved_at,
            expire_at: it.expire_at,
            status: format!("{:?}", it.status).to_ascii_lowercase(),
        })
        .collect();
    let (items, page) = slice_page(all_items, args.offset, args.limit, |i| i.size_bytes);

    let report = QuarantineListReportDto {
        schema_version: CLI_READONLY_SCHEMA_VERSION,
        privacy: PrivacyInfoDto {
            read_only: true,
            paths_redacted: args.redact_paths,
            file_contents_read: false,
        },
        read_only: true,
        paths_redacted: args.redact_paths,
        summary,
        page,
        items,
        orphaned_dir_count,
        orphaned_total_bytes,
        orphaned_quarantine_dirs,
        warnings,
    };

    emit_formatted(
        &report,
        args.format,
        args.compact_json,
        || format_quarantine_markdown(&report),
        || format_quarantine_table(&report),
        None,
    )
}

// ============================================================================
// Human-friendly Markdown & Table formatters
// ============================================================================

fn entry_display_policy_tag(entry: &TreeEntryDto) -> String {
    if let Some(ref sc) = entry.policy.structural_container {
        return format!("container:{}", sc.kind);
    }
    if entry.policy.delete_policy == "forbidden" {
        return entry
            .policy
            .protection_kind
            .clone()
            .unwrap_or_else(|| "forbidden".to_string());
    }
    entry
        .evidence
        .rule_match
        .as_ref()
        .map(|r| r.risk_hint.clone())
        .unwrap_or_else(|| "unknown".to_string())
}

fn format_summary_markdown(r: &SummaryReportDto) -> String {
    let mut out = format!("# DiskPulse 卷汇总 ({})\n\n", r.volume);
    out.push_str(&format!(
        "- 数据来源：`{}` | 文件实占：{}（逻辑 {} | {} 文件 / {} 目录）\n- 扫描质量：错误跳过 {} | 硬链接去重 {} | 云占位符 {} 文件\n",
        r.tree_source,
        format_bytes_human(r.file_allocated_bytes),
        format_bytes_human(r.scan_quality.total_logical_bytes),
        r.total_files,
        r.total_dirs,
        r.scan_quality.walk_errors,
        format_bytes_human(r.scan_quality.hardlink_deduped_bytes),
        r.scan_quality.cloud_placeholder_files,
    ));
    if let (Some(cap), Some(used), Some(free)) = (r.total_capacity, r.total_used, r.free_bytes) {
        out.push_str(&format!(
            "- 卷容量：总 {} | 已用 {} | 可用 {} | 幽灵差额 {}\n",
            format_bytes_human(cap),
            format_bytes_human(used),
            format_bytes_human(free),
            format_bytes_human(r.ghost_bytes.unwrap_or(0)),
        ));
    }
    out.push_str("\n## Top 目录\n\n| 体积 | 策略/提示 | 路径 |\n| ---: | :--- | :--- |\n");
    for d in &r.top_directories {
        out.push_str(&format!(
            "| {} | {} | `{}` |\n",
            format_bytes_human(d.facts.allocated_bytes),
            entry_display_policy_tag(d),
            d.path.replace('`', "'")
        ));
    }
    out
}

fn format_summary_table(r: &SummaryReportDto) -> String {
    let mut out = format!(
        "DiskPulse 汇总 ({}) [source={}, files={}, dirs={}, allocated={}, walk_errors={}]\n",
        r.volume,
        r.tree_source,
        r.total_files,
        r.total_dirs,
        format_bytes_human(r.file_allocated_bytes),
        r.scan_quality.walk_errors,
    );
    for d in &r.top_directories {
        out.push_str(&format!(
            "  {:>10}  [{:<18}]  {}\n",
            format_bytes_human(d.facts.allocated_bytes),
            entry_display_policy_tag(d),
            d.path
        ));
    }
    out
}

fn format_tree_markdown(r: &TreeReportDto) -> String {
    let mut out = format!("# DiskPulse 目录树 ({})\n\n", r.root_path);
    out.push_str(
        "| 体积 | 策略/提示 | 深度 | 规则/归属 | 路径 |\n| ---: | :--- | ---: | :--- | :--- |\n",
    );
    for e in &r.entries {
        let tag = e
            .evidence
            .rule_match
            .as_ref()
            .map(|rm| rm.name.as_str())
            .or_else(|| {
                e.evidence
                    .software_attribution
                    .as_ref()
                    .map(|a| a.display_name.as_str())
            })
            .unwrap_or("-");
        out.push_str(&format!(
            "| {} | {} | {} | {} | `{}` |\n",
            format_bytes_human(e.facts.allocated_bytes),
            entry_display_policy_tag(e),
            e.depth,
            tag.replace('|', "/"),
            e.path.replace('`', "'")
        ));
    }
    out
}

fn format_tree_table(r: &TreeReportDto) -> String {
    let mut out = format!(
        "DiskPulse 目录树 {} (depth={}, matched={}, returned={}, truncated={})\n",
        r.root_path, r.max_depth, r.page.total_matched, r.page.returned, r.page.truncated
    );
    for e in &r.entries {
        out.push_str(&format!(
            "  {:>10}  [{:<18}]  d={}  {}\n",
            format_bytes_human(e.facts.allocated_bytes),
            entry_display_policy_tag(e),
            e.depth,
            e.path
        ));
    }
    out
}

fn format_hotspots_markdown(r: &HotspotsReportDto) -> String {
    let mut out = format!("# DiskPulse 热点目录穿透 ({})\n\n", r.root_path);
    out.push_str("| 体积 | 策略/提示 | 规则/归属 | 路径 |\n| ---: | :--- | :--- | :--- |\n");
    for e in &r.entries {
        let tag = e
            .evidence
            .rule_match
            .as_ref()
            .map(|rm| rm.name.as_str())
            .or_else(|| {
                e.evidence
                    .software_attribution
                    .as_ref()
                    .map(|a| a.display_name.as_str())
            })
            .unwrap_or("-");
        out.push_str(&format!(
            "| {} | {} | {} | `{}` |\n",
            format_bytes_human(e.facts.allocated_bytes),
            entry_display_policy_tag(e),
            tag.replace('|', "/"),
            e.path.replace('`', "'")
        ));
    }
    out
}

fn format_hotspots_table(r: &HotspotsReportDto) -> String {
    let mut out = format!(
        "DiskPulse 热点目录 {} (min={} | matched={}, returned={}, truncated={})\n",
        r.root_path,
        format_bytes_human(r.min_size_bytes),
        r.page.total_matched,
        r.page.returned,
        r.page.truncated
    );
    for e in &r.entries {
        let extra = e
            .evidence
            .older_than
            .as_ref()
            .map(|o| {
                format!(
                    " [older: {} / {} files]",
                    format_bytes_human(o.allocated_bytes),
                    o.file_count
                )
            })
            .unwrap_or_default();
        out.push_str(&format!(
            "  {:>10}  [{:<18}]  {}{}\n",
            format_bytes_human(e.facts.allocated_bytes),
            entry_display_policy_tag(e),
            e.path,
            extra
        ));
    }
    for w in &r.warnings {
        out.push_str(&format!("  [warn] {w}\n"));
    }
    out
}

fn format_inspect_markdown(r: &InspectReportDto) -> String {
    let mut out = format!(
        "# DiskPulse 深度取证报告 (requested={}, found={})\n\n",
        r.total_requested, r.found_count
    );
    for item in &r.items {
        let label = item.path.as_deref().unwrap_or(&item.requested_path);
        out.push_str(&format!(
            "## `{}` ({})\n\n",
            label.replace('`', "'"),
            item.status
        ));
        if let Some(ref err) = item.error {
            out.push_str(&format!("- 错误：{err}\n\n"));
            continue;
        }
        if let Some(ref f) = item.facts {
            out.push_str(&format!(
                "- 实占：{}（逻辑 {}） | 文件 {} / 目录 {}\n",
                format_bytes_human(f.allocated_bytes),
                format_bytes_human(f.logical_bytes),
                f.file_count,
                f.dir_count,
            ));
        }
        if let Some(ref p) = item.policy {
            out.push_str(&format!(
                "- 护栏：delete=`{}` | junction=`{}` | 提权=`{}` | 占用探测=`{}`\n",
                p.delete_policy,
                p.junction_policy,
                p.requires_elevation,
                p.locks
                    .as_ref()
                    .map(|l| l.status.as_str())
                    .unwrap_or("not_requested"),
            ));
            if let Some(ref sc) = p.structural_container {
                out.push_str(&format!(
                    "- 结构容器：`{}`（外壳受保护，建议下钻内部子目录）\n",
                    sc.kind
                ));
            }
        }
        if let Some(ref ev) = item.evidence {
            if let Some(ref rm) = ev.rule_match {
                out.push_str(&format!(
                    "- 规则参考：{}（risk_hint=`{}`）\n",
                    rm.name, rm.risk_hint
                ));
                for cmd in &rm.command_examples {
                    out.push_str(&format!("- 建议原生命令：`{}`\n", cmd.replace('`', "'")));
                }
            }
            if let Some(ref sw) = ev.software_attribution {
                out.push_str(&format!(
                    "- 软件归属：{} [{} | {}]\n",
                    sw.display_name, sw.confidence, sw.source_kind
                ));
            }
            if let Some(ref older) = ev.older_than {
                out.push_str(&format!(
                    "- 超期统计：{}（{} 个文件）\n",
                    format_bytes_human(older.allocated_bytes),
                    older.file_count
                ));
            }
            if let Some(ref ab) = ev.age_buckets {
                let parts: Vec<String> = ab
                    .buckets
                    .iter()
                    .map(|b| {
                        format!(
                            "{}: {} ({}f)",
                            b.label,
                            format_bytes_human(b.allocated_bytes),
                            b.file_count
                        )
                    })
                    .collect();
                out.push_str(&format!("- 年龄分桶：{}\n", parts.join(" | ")));
            }
            if let Some(ref aa) = ev.activity_anchors {
                if aa.has_active_anchors {
                    out.push_str(&format!(
                        "- ⚠️ 活跃锚点：运行中进程 {} | 绑定服务 {} | 环境变量引用 {}\n",
                        aa.running_processes.len(),
                        aa.bound_services.len(),
                        aa.env_refs.len()
                    ));
                    for p in &aa.running_processes {
                        out.push_str(&format!(
                            "  - 进程 `{}` (PID {}): `{}`\n",
                            p.name,
                            p.pid,
                            p.executable_path.replace('`', "'")
                        ));
                    }
                    for s in &aa.bound_services {
                        out.push_str(&format!(
                            "  - 服务 `{}` [{} / {}]: `{}`\n",
                            s.service_name,
                            s.start_type,
                            s.matched_via,
                            s.image_path.replace('`', "'")
                        ));
                    }
                    for e in &aa.env_refs {
                        out.push_str(&format!(
                            "  - 环境变量 `{}` [{}]: `{}`\n",
                            e.var_name,
                            e.match_kind,
                            e.value.replace('`', "'")
                        ));
                    }
                } else {
                    out.push_str("- 活跃锚点：无运行中进程、绑定服务或环境变量引用\n");
                }
            }
            if let Some(ref prof) = ev.profile {
                if !prof.extensions_top.is_empty() {
                    let exts: Vec<String> = prof
                        .extensions_top
                        .iter()
                        .map(|e| format!("{} ({:.1}%)", e.extension, e.share_pct))
                        .collect();
                    out.push_str(&format!(
                        "- Top 扩展名：{}（其余 {}）\n",
                        exts.join(", "),
                        format_bytes_human(prof.other_extensions_bytes)
                    ));
                }
            }
        }
        out.push('\n');
    }
    out
}

fn format_inspect_table(r: &InspectReportDto) -> String {
    let mut out = format!(
        "DiskPulse Inspect (requested={}, found={}, source={})\n",
        r.total_requested, r.found_count, r.tree_source
    );
    for item in &r.items {
        let label = item.path.as_deref().unwrap_or(&item.requested_path);
        if let (Some(f), Some(p)) = (&item.facts, &item.policy) {
            let anchor_note = item
                .evidence
                .as_ref()
                .and_then(|ev| ev.activity_anchors.as_ref())
                .map(|aa| {
                    format!(
                        " | anchors(proc={},svc={},env={})",
                        aa.running_processes.len(),
                        aa.bound_services.len(),
                        aa.env_refs.len()
                    )
                })
                .unwrap_or_default();
            out.push_str(&format!(
                "  [{}] {} | alloc={} logical={} | delete={} junction={} elev={}{}\n",
                item.status,
                label,
                format_bytes_human(f.allocated_bytes),
                format_bytes_human(f.logical_bytes),
                p.delete_policy,
                p.junction_policy,
                p.requires_elevation,
                anchor_note,
            ));
        } else {
            out.push_str(&format!(
                "  [{}] {} ({})\n",
                item.status,
                label,
                item.error.as_deref().unwrap_or("-")
            ));
        }
    }
    out
}

fn format_large_files_markdown(r: &LargeFilesReportDto) -> String {
    let mut out = format!(
        "# DiskPulse 大文件 Top {} ({})\n\n",
        r.items.len(),
        r.volume
    );
    out.push_str("| 实占 | 逻辑 | 扩展名 | 路径 |\n| ---: | ---: | :--- | :--- |\n");
    for it in &r.items {
        out.push_str(&format!(
            "| {} | {} | {} | `{}` |\n",
            format_bytes_human(it.facts.allocated_bytes),
            format_bytes_human(it.facts.logical_bytes),
            it.extension,
            it.path.replace('`', "'")
        ));
    }
    out
}

fn format_large_files_table(r: &LargeFilesReportDto) -> String {
    let mut out = format!(
        "DiskPulse 大文件 ({}, matched={}, returned={}, total={})\n",
        r.volume,
        r.page.total_matched,
        r.page.returned,
        format_bytes_human(r.total_matched_bytes)
    );
    for it in &r.items {
        out.push_str(&format!(
            "  {:>10}  {:<10}  {}\n",
            format_bytes_human(it.facts.allocated_bytes),
            it.extension,
            it.path
        ));
    }
    out
}

fn format_software_markdown(r: &SoftwareReportDto) -> String {
    let mut out = format!("# DiskPulse 软件占用聚合 ({})\n\n", r.volume);
    out.push_str(
        "| 总占用 | 本体 | 规则缓存 | 专用瘦身 | 搬家 | 其他归属 | 软件 |\n| ---: | ---: | ---: | ---: | ---: | ---: | :--- |\n",
    );
    for it in &r.items {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} |\n",
            format_bytes_human(it.total_bytes),
            format_bytes_human(it.install_body_bytes),
            format_bytes_human(it.rule_safe_cache_bytes),
            format_bytes_human(it.rule_command_bytes),
            format_bytes_human(it.rule_migrate_bytes),
            format_bytes_human(it.other_attributed_bytes),
            it.display_name.replace('|', "/")
        ));
    }
    if let Some(ref sd) = r.scoop_diagnostics {
        out.push_str(&format!(
            "\n## Scoop 包管理器诊断 (已安装 {} | 孤儿 persist {} | 失败残包 {})\n",
            sd.installed_apps_count,
            sd.orphan_persist_dirs.len(),
            sd.failed_installs.len()
        ));
        if !sd.helper_deps.is_empty() {
            out.push_str(&format!("- 解包/辅助依赖：{}\n", sd.helper_deps.join(", ")));
        }
        for o in &sd.orphan_persist_dirs {
            out.push_str(&format!(
                "- 孤儿 persist `{}` ({}): `{}`\n",
                o.app_name,
                format_bytes_human(o.allocated_bytes),
                o.path.replace('`', "'")
            ));
        }
        for f in &sd.failed_installs {
            out.push_str(&format!(
                "- 安装失败残包 `{}` ({}): `{}` ({})\n",
                f.app_name,
                format_bytes_human(f.allocated_bytes),
                f.path.replace('`', "'"),
                f.reason
            ));
        }
    }
    out
}

fn format_software_table(r: &SoftwareReportDto) -> String {
    let mut out = format!(
        "DiskPulse 软件占用 ({}, total={}, returned={})\n",
        r.volume, r.page.total_matched, r.page.returned
    );
    for it in &r.items {
        out.push_str(&format!(
            "  {:>10}  [{:<10}]  (cache {:>9}, paths={})  {}\n",
            format_bytes_human(it.total_bytes),
            it.install_kind,
            format_bytes_human(it.rule_safe_cache_bytes),
            it.paths_total,
            it.display_name
        ));
    }
    if let Some(ref sd) = r.scoop_diagnostics {
        out.push_str(&format!(
            "  [Scoop] apps={}, orphan_persist={}, failed_installs={}, helper_deps=[{}]\n",
            sd.installed_apps_count,
            sd.orphan_persist_dirs.len(),
            sd.failed_installs.len(),
            sd.helper_deps.join(", ")
        ));
    }
    out
}

fn format_snapshots_markdown(r: &SnapshotsReportDto) -> String {
    let mut out = "# DiskPulse 快照列表\n\n| ID | 卷 | 已用 | 文件实占 | 钉选 | 标签 |\n| :--- | :--- | ---: | ---: | :--- | :--- |\n".to_string();
    for s in &r.items {
        out.push_str(&format!(
            "| `{}` | {} | {} | {} | {} | {} |\n",
            s.id,
            s.volume,
            format_bytes_human(s.total_used),
            format_bytes_human(s.file_allocated),
            if s.is_pinned { "是" } else { "否" },
            if s.label.is_empty() {
                "-"
            } else {
                s.label.as_str()
            }
        ));
    }
    out
}

fn format_snapshots_table(r: &SnapshotsReportDto) -> String {
    let mut out = format!(
        "DiskPulse 快照列表 (total={}, returned={})\n",
        r.page.total_matched, r.page.returned
    );
    for s in &r.items {
        out.push_str(&format!(
            "  {}  {}  used={:>10}  pin={}  {}\n",
            s.id,
            s.volume,
            format_bytes_human(s.total_used),
            s.is_pinned,
            if s.label.is_empty() {
                "-"
            } else {
                s.label.as_str()
            }
        ));
    }
    out
}

fn format_snapshot_create_markdown(r: &SnapshotCreateReportDto) -> String {
    let mut out = format!("# DiskPulse 快照已创建 ({})\n\n", r.volume);
    out.push_str(&format!(
        "- 快照 ID：`{}`\n- 标签：{}\n- 触发类型：`{}` | 钉选保护：`{}`\n- 数据来源：`{}`\n- 卷已用：{} | 文件实占：{} | 幽灵差额：{}\n- 节点统计：共存储 {}（目录 {} + 大文件 {}，剪枝小文件 {}，阈值 {}）\n- 落库耗时：{} ms\n",
        r.snapshot.id,
        if r.snapshot.label.is_empty() { "-" } else { r.snapshot.label.as_str() },
        r.snapshot.trigger_type,
        if r.snapshot.is_pinned { "是" } else { "否" },
        r.tree_source,
        format_bytes_human(r.snapshot.total_used),
        format_bytes_human(r.snapshot.file_allocated),
        format_bytes_human(r.snapshot.ghost_bytes),
        r.stored_node_count,
        r.stored_dir_count,
        r.stored_file_count,
        r.pruned_file_count,
        format_bytes_human(r.min_file_bytes),
        r.duration_ms,
    ));
    if let Some(ref ret) = r.retention {
        out.push_str(&format!(
            "- 滚动保留清理：删除 {} 份旧未钉选快照，跳过 {} 份钉选快照\n",
            ret.deleted_snapshot_ids.len(),
            ret.skipped_pinned_count
        ));
    }
    if !r.warnings.is_empty() {
        out.push_str("\n## 提示\n\n");
        for w in &r.warnings {
            out.push_str(&format!("- {w}\n"));
        }
    }
    out
}

fn format_snapshot_create_table(r: &SnapshotCreateReportDto) -> String {
    let mut out = format!(
        "DiskPulse 快照已创建 [{}] id={} source={}\n",
        r.volume, r.snapshot.id, r.tree_source
    );
    out.push_str(&format!(
        "  label={} | trigger={} | pinned={}\n",
        if r.snapshot.label.is_empty() {
            "-"
        } else {
            r.snapshot.label.as_str()
        },
        r.snapshot.trigger_type,
        r.snapshot.is_pinned,
    ));
    out.push_str(&format!(
        "  used={} | file_allocated={} | ghost={}\n",
        format_bytes_human(r.snapshot.total_used),
        format_bytes_human(r.snapshot.file_allocated),
        format_bytes_human(r.snapshot.ghost_bytes),
    ));
    out.push_str(&format!(
        "  nodes={} (dirs={}, files={}, pruned_files={}, min_file={}) | {} ms\n",
        r.stored_node_count,
        r.stored_dir_count,
        r.stored_file_count,
        r.pruned_file_count,
        format_bytes_human(r.min_file_bytes),
        r.duration_ms,
    ));
    if let Some(ref ret) = r.retention {
        out.push_str(&format!(
            "  retention: deleted={} skipped_pinned={}\n",
            ret.deleted_snapshot_ids.len(),
            ret.skipped_pinned_count
        ));
    }
    for w in &r.warnings {
        out.push_str(&format!("  [warn] {w}\n"));
    }
    out
}

fn format_diff_markdown(r: &DiffReportDto) -> String {
    let mut out = format!(
        "# DiskPulse 空间 Diff ({}: {} -> {})\n\n| 变化 | 类型 | 现占 | 路径 |\n| ---: | :--- | ---: | :--- |\n",
        r.volume, r.base_snapshot_id, r.target_source
    );
    for it in &r.items {
        let sign = if it.delta_bytes >= 0 { "+" } else { "-" };
        out.push_str(&format!(
            "| {}{} | {} | {} | `{}` |\n",
            sign,
            format_bytes_human(it.delta_bytes.unsigned_abs()),
            it.kind,
            format_bytes_human(it.after_bytes),
            it.path.replace('`', "'")
        ));
    }
    out
}

fn format_diff_table(r: &DiffReportDto) -> String {
    let mut out = format!(
        "DiskPulse Diff ({}: {} -> {}, matched={}, returned={})\n",
        r.volume, r.base_snapshot_id, r.target_source, r.page.total_matched, r.page.returned
    );
    for it in &r.items {
        let sign = if it.delta_bytes >= 0 { "+" } else { "-" };
        out.push_str(&format!(
            "  {:>11}  [{:<7}]  {}\n",
            format!(
                "{}{}",
                sign,
                format_bytes_human(it.delta_bytes.unsigned_abs())
            ),
            it.kind,
            it.path
        ));
    }
    out
}

fn format_quarantine_markdown(r: &QuarantineListReportDto) -> String {
    let mut out = format!(
        "# DiskPulse 诚实隔离区台账\n\n- 跨盘实释：{} 项（{}）\n- 同盘暂存（未释放源卷）：{} 项（{}）\n\n| ID | 模式 | 体积 | 原路径 |\n| :--- | :--- | ---: | :--- |\n",
        r.summary.cross_drive_active_count,
        format_bytes_human(r.summary.cross_drive_reclaimed_bytes),
        r.summary.same_drive_active_count,
        format_bytes_human(r.summary.same_drive_staged_bytes),
    );
    for it in &r.items {
        out.push_str(&format!(
            "| `{}` | {} | {} | `{}` |\n",
            it.id,
            it.location_mode,
            format_bytes_human(it.size_bytes),
            it.orig_path.replace('`', "'")
        ));
    }
    if !r.orphaned_quarantine_dirs.is_empty() {
        out.push_str(&format!(
            "\n## 无台账孤儿隔离目录 ({} 项，共 {})\n\n| 目录名 | 卷 | 体积 | 台账状态 | 路径 |\n| :--- | :--- | ---: | :--- | :--- |\n",
            r.orphaned_dir_count,
            format_bytes_human(r.orphaned_total_bytes),
        ));
        for o in &r.orphaned_quarantine_dirs {
            out.push_str(&format!(
                "| `{}` | {} | {} | {} | `{}` |\n",
                o.dir_name,
                o.volume,
                format_bytes_human(o.allocated_bytes),
                o.ledger_status,
                o.path.replace('`', "'")
            ));
        }
    }
    out
}

fn format_quarantine_table(r: &QuarantineListReportDto) -> String {
    let mut out = format!(
        "DiskPulse 隔离区 (cross_drive={} [{}], same_drive_staged={} [{}], matched={}, orphaned_dirs={} [{}])\n",
        r.summary.cross_drive_active_count,
        format_bytes_human(r.summary.cross_drive_reclaimed_bytes),
        r.summary.same_drive_active_count,
        format_bytes_human(r.summary.same_drive_staged_bytes),
        r.page.total_matched,
        r.orphaned_dir_count,
        format_bytes_human(r.orphaned_total_bytes),
    );
    for it in &r.items {
        out.push_str(&format!(
            "  {}  [{:<11}]  {:>10}  {}\n",
            it.id,
            it.location_mode,
            format_bytes_human(it.size_bytes),
            it.orig_path
        ));
    }
    for o in &r.orphaned_quarantine_dirs {
        out.push_str(&format!(
            "  [ORPHAN] {}  [{:<19}]  {:>10}  {}\n",
            o.dir_name,
            o.ledger_status,
            format_bytes_human(o.allocated_bytes),
            o.path
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_protocol::UserContext;

    #[test]
    fn build_node_policy_allows_wof_leaf_candidate_and_blocks_dir_reparse() {
        let env = EnvContext::new();
        let blacklist = ProtectedBlacklist::from_env(&env);
        let user_ctx = UserContext {
            username: Some("Alice".to_string()),
            user_sid: "S-1-5-21-1000".to_string(),
            user_profile: r"C:\Users\Alice".to_string(),
            local_app_data: r"C:\Users\Alice\AppData\Local".to_string(),
            user_env_overrides: std::collections::BTreeMap::new(),
        };
        let guard = PathGuard::from_user_context(&user_ctx);

        // 1. WOF-compressed leaf file MUST remain a quarantine candidate with unchecked WOF verify
        let wof_leaf = TreeNode {
            name: "model.bin".to_string(),
            parent: None,
            first_child: None,
            next_sibling: None,
            allocated_bytes: 1024,
            logical_bytes: 4096,
            own_allocated_bytes: 1024,
            file_count: 1,
            dir_count: 0,
            is_dir: false,
            is_meta: false,
            is_reparse_point: true,
            reparse_tag: Some(IO_REPARSE_TAG_WOF),
            is_cloud_placeholder: false,
            is_compressed_or_sparse: true,
            file_attributes: 0x0400,
            frn: Some(42),
            hard_link_count: 1,
            is_hardlink_duplicate: false,
            modified_time_ms: 1_700_000_000_000,
        };
        let leaf_pol = build_node_policy(
            r"C:\Users\Alice\Downloads\model.bin",
            &wof_leaf,
            false,
            None,
            &blacklist,
            &guard,
            &[],
            &[],
            &user_ctx,
            None,
            true,
        );
        let q_cap = &leaf_pol.cli_capabilities.as_ref().unwrap().quarantine;
        assert_eq!(q_cap.status, "candidate");
        assert!(q_cap
            .unchecked
            .iter()
            .any(|u| u == "wof_provider_verification"));

        // 2. Directory reparse point MUST remain denied even if tagged WOF
        let mut dir_reparse = wof_leaf.clone();
        dir_reparse.is_dir = true;
        let dir_pol = build_node_policy(
            r"C:\Users\Alice\Downloads\link_dir",
            &dir_reparse,
            false,
            None,
            &blacklist,
            &guard,
            &[],
            &[],
            &user_ctx,
            None,
            true,
        );
        let dir_q_cap = &dir_pol.cli_capabilities.as_ref().unwrap().quarantine;
        assert_eq!(dir_q_cap.status, "denied");
        assert!(dir_q_cap.reason_codes.iter().any(|r| r == "reparse_point"));
    }
}
