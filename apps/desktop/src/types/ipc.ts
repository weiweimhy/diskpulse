/**
 * Shared TypeScript IPC & Domain Contracts for DiskPulse Desktop.
 *
 * Serialization Invariants (Spec 03 §五.1):
 * - All 64-bit `path_hash` and `parent_hash` values are strictly serialized as
 *   16-character lowercase hex strings (`PathHashHex`), never JS `number`.
 * - Byte counts and Unix epoch millisecond timestamps are safe JS `number`s (< 2^53 - 1).
 */

/** 16-character lowercase hexadecimal representation of a 64-bit `xxh3_64` path hash. */
export type PathHashHex = string;

export const ROOT_PARENT_HASH_HEX: PathHashHex = "0000000000000000";

export type ThemeMode = "dark" | "light";

export type DataDirMode = "portable" | "local_app_data";

export interface DataDirResolution {
  root: string;
  mode: DataDirMode;
  portable_candidate: string;
  fallback_reason?: string | null;
}

export type BackendKind = "on_demand_helper" | "windows_service";

export type HelperConnectionState =
  | "stopped"
  | "starting"
  | "connected"
  | "releasing"
  | "unavailable";

export interface HelperStatus {
  backend_kind: BackendKind;
  state: HelperConnectionState;
  helper_pid?: number | null;
  is_elevated: boolean;
  pipe_name?: string | null;
  uptime_ms?: number | null;
  idle_timeout_ms: number;
  remaining_idle_ms?: number | null;
  last_error?: string | null;
}

export interface VolumeDriveInfo {
  volume: string;
  label?: string | null;
  filesystem?: string | null;
  drive_type: string;
  total_capacity: number;
  free_bytes: number;
  total_used: number;
  is_ntfs: boolean;
  is_system_drive: boolean;
}

export type ScanMode = "mft_raw" | "walk_fallback";

export interface GhostBreakdown {
  vss_bytes: number;
  vss_available: boolean;
  unaccounted_meta_bytes: number;
}

export type SystemHighlightKind =
  | "hiberfil"
  | "pagefile"
  | "swapfile"
  | "driver_store"
  | "windows_search_index"
  | "virtual_disk_vhdx"
  | "ntfs_meta"
  | "other";

export interface SystemHighlight {
  kind: SystemHighlightKind;
  name: string;
  path: string;
  allocated_bytes: number;
  logical_bytes: number;
  compactable_hole_bytes?: number | null;
  included_in_file_allocated: boolean;
  note?: string | null;
}

export interface VolumeSummary {
  volume: string;
  label?: string | null;
  filesystem?: string | null;
  scan_mode: ScanMode;
  total_capacity: number;
  free_bytes: number;
  total_used: number;
  file_allocated: number;
  ghost_bytes: number;
  meta_file_bytes: number;
  total_files: number;
  total_dirs: number;
  scanned_at: number;
  scan_duration_ms: number;
  ghost_breakdown: GhostBreakdown;
  system_highlights: SystemHighlight[];
}

export interface TreeStats {
  file_allocated: number;
  total_logical_bytes: number;
  meta_file_bytes: number;
  total_files: number;
  total_dirs: number;
  total_nodes: number;
  hardlink_duplicate_entries: number;
  hardlink_deduped_bytes: number;
  cloud_placeholder_files: number;
  cloud_placeholder_logical_bytes: number;
  reparse_point_nodes: number;
  skipped_reparse_dirs: number;
  orphan_nodes: number;
  cycles_broken: number;
  walk_errors: number;
}

export type SnapshotTrigger = "manual" | "auto_scan" | "scheduled";

export interface SnapshotMeta {
  id: string;
  volume: string;
  created_at: number;
  trigger_type: SnapshotTrigger;
  label: string;
  total_used: number;
  file_allocated: number;
  ghost_bytes: number;
  is_pinned: boolean;
}

export type HashCollisionKind =
  | "true_hash_collision"
  | "duplicate_normalized_path";

export type CollisionResolution = "kept_existing" | "replaced_with_incoming";

export interface HashCollisionWarningDto {
  path_hash: PathHashHex;
  kind: HashCollisionKind;
  existing_path: string;
  colliding_path: string;
  existing_is_dir: boolean;
  colliding_is_dir: boolean;
  resolution: CollisionResolution;
}

export interface SaveSnapshotReportDto {
  meta: SnapshotMeta;
  stored_node_count: number;
  stored_dir_count: number;
  stored_file_count: number;
  pruned_file_count: number;
  collisions: HashCollisionWarningDto[];
  duration_ms: number;
}

export type DiffKind = "added" | "removed" | "grown" | "shrunk" | "unchanged";

/** Global 5-state semantic risk levels aligned with DESIGN.md. */
export type RiskState = "safe" | "command" | "migrate" | "forbidden" | "unknown";

export type RuleCategory =
  | "ai"
  | "dev"
  | "office"
  | "social"
  | "entertainment"
  | "browser"
  | "system"
  | "orphan";

// ---------------------------------------------------------------------------
// E1.4 / E1.5 Installed Software Positive Attribution & Aggregation Contracts
// ---------------------------------------------------------------------------

export type SoftwareInstallKind = "win32" | "appx" | "system" | "rule_only";

export type AttributionConfidence =
  | "publisher_container"
  | "strong_name"
  | "exact_path";

export type SoftwareSortBy =
  | "total_desc"
  | "reclaimable_desc"
  | "safe_cache_desc"
  | "estimated_reclaim_desc"
  | "migrate_desc"
  | "name_asc";

export type SoftwareEntryRole =
  | "install_body"
  | "cache_safe"
  | "command_target"
  | "data_migrate"
  | "protected"
  | "attributed_data";

export interface SoftwareAttributionDto {
  software_id: string;
  display_name: string;
  publisher?: string | null;
  source_kind: SoftwareInstallKind;
  confidence: AttributionConfidence;
  reason: string;
}

export interface SoftwareCategorySummaryDto {
  category: RuleCategory;
  label: string;
  software_count: number;
  total_bytes: number;
  safe_bytes: number;
  command_bytes: number;
  migrate_bytes: number;
}

export interface SoftwareUsageEntryDto {
  path_hash: PathHashHex;
  name: string;
  full_path: string;
  is_dir: boolean;
  allocated_bytes: number;
  effective_bytes: number;
  role: SoftwareEntryRole;
  risk_state: RiskState;
  identity: string;
  origin_kind: string;
  action_labels: string[];
  is_nested_under_sibling: boolean;
  is_ignored?: boolean;
}

export type RecipeKind =
  | "software_safe_cache"
  | "dormant_project_artifacts"
  | "docker_wsl_slim"
  | "wof_in_place_compress"
  | "wof_batch_undo"
  | "onedrive_dehydrate"
  | "known_folder_redirect"
  | "config_aware_relocate"
  | "im_cold_media_archive"
  | "version_family_quarantine"
  | "msix_native_move"
  | "uninstall_residue_reclaim"
  | "duplicate_quarantine"
  | "custom_playbook"
  | "autopilot_scheduled_run";

export type EstimateConfidence = "low" | "medium" | "high";

export interface EstimatedReclaimRange {
  min_bytes: number;
  max_bytes: number;
  confidence: EstimateConfidence;
  basis: string;
}

export type SoftwarePlanHintKind =
  | "safe_cache"
  | "docker_wsl_slim"
  | "command_slim"
  | "manual_guide_only"
  | "inspect_only"
  | "native_relocate"
  | "cloud_dehydrate"
  | "cold_media_archive"
  | "old_version_cleanup"
  | "uninstall_residue_review";

export interface SoftwarePlanHintDto {
  hint_kind: SoftwarePlanHintKind;
  recipe_kind?: RecipeKind | null;
  is_executable: boolean;
  requires_confirmation: boolean;
  target_bytes: number;
  target_entry_count: number;
  headline: string;
  action_label: string;
  detail: string;
  adapter_id?: string | null;
  conflict_count?: number | null;
}

export interface SoftwareUsageGroupDto {
  software_id: string;
  display_name: string;
  publisher?: string | null;
  category: RuleCategory;
  is_installed: boolean;
  install_kind: SoftwareInstallKind;
  total_bytes: number;
  ignored_bytes?: number;
  install_bytes: number;
  safe_bytes: number;
  command_bytes: number;
  migrate_bytes: number;
  forbidden_bytes: number;
  unknown_bytes: number;
  estimated_reclaim?: EstimatedReclaimRange | null;
  recommended_plan_hint?: SoftwarePlanHintDto | null;
  entry_count: number;
  entries: SoftwareUsageEntryDto[];
}

export interface SoftwareAggregationParams {
  volume: string;
  category?: RuleCategory | null;
  query?: string | null;
  sort_by?: SoftwareSortBy | null;
  include_system?: boolean | null;
  min_total_bytes?: number | null;
}

export interface SoftwareAggregationResponse {
  volume: string;
  total_software_count: number;
  aggregated_total_bytes: number;
  total_safe_bytes: number;
  total_command_bytes: number;
  total_migrate_bytes: number;
  unattributed_bytes: number;
  category_summaries: SoftwareCategorySummaryDto[];
  items: SoftwareUsageGroupDto[];
}

export interface ClassificationCountsDto {
  safe: number;
  command: number;
  migrate: number;
  forbidden: number;
  yaml_match_count: number;
  fingerprint_match_count: number;
  orphan_match_count: number;
}

export interface ScanVolumeParams {
  volume: string;
  prefer_mft: boolean;
  auto_save_snapshot: boolean;
  snapshot_label?: string | null;
  apply_auto_baseline?: boolean | null;
  task_id?: string | null;
  use_sentinel_live_snapshot?: boolean | null;
}

export interface ScanSessionDto {
  summary: VolumeSummary;
  tree_stats: TreeStats;
  fallback_reason?: string | null;
  saved_snapshot?: SaveSnapshotReportDto | null;
  pruned_auto_snapshot_count?: number;
  classification_counts: ClassificationCountsDto;
  helper_status: HelperStatus;
}

export interface TrendPointDto {
  snapshot_id?: string | null;
  label: string;
  timestamp_ms: number;
  total_used: number;
  file_allocated: number;
  ghost_bytes: number;
  is_live: boolean;
}

export interface HomeDeltaDto {
  base_snapshot_id: string;
  base_label: string;
  base_created_at: number;
  delta_total_used: number;
  delta_file_allocated: number;
  delta_ghost_bytes: number;
}

export interface HomeGrowthItemDto {
  path_hash: PathHashHex;
  name: string;
  full_path: string;
  is_dir: boolean;
  allocated_bytes: number;
  delta_bytes: number;
  risk_state: RiskState;
  identity: string;
  explain_summary?: string | null;
}

export interface HomeQuickWinDto {
  path_hash: PathHashHex;
  name: string;
  full_path: string;
  allocated_bytes: number;
  risk_state: RiskState;
  category: RuleCategory;
  explain_summary: string;
  explain_impact: string;
  action_labels: string[];
  origin_kind: string;
}

export interface SnapshotPreviewDirDto {
  path_hash: PathHashHex;
  name: string;
  full_path: string;
  allocated_bytes: number;
  file_count: number;
  is_dir: boolean;
}

export interface RecycleBinSummaryDto {
  volume: string;
  size_bytes: number;
  item_count: number;
}

export interface StaleDownloadsHintDto {
  downloads_path: string;
  file_count: number;
  total_bytes: number;
  min_age_days: number;
}

export interface SessionReclaimStats {
  baselineFreeBytes: number;
  reclaimedBytes: number;
  stagedPendingBytes: number;
  actionsCount: number;
}

export interface VolumeRailMeta {
  scannedAtMs?: number | null;
  hasSnapshot?: boolean;
  reclaimableBytes?: number | null;
}

export type DesktopNotificationSeverity = "info" | "warning" | "error";

export interface DesktopNotificationRequest {
  title: string;
  body: string;
  severity?: DesktopNotificationSeverity;
  duration_ms?: number | null;
  force_when_focused?: boolean;
  dedup_key?: string | null;
}

export interface HomeOverviewDto {
  volume: string;
  drive_info?: VolumeDriveInfo | null;
  summary?: VolumeSummary | null;
  tree_stats?: TreeStats | null;
  fallback_reason?: string | null;
  snapshots: SnapshotMeta[];
  active_base_snapshot_id?: string | null;
  trend_points: TrendPointDto[];
  delta_vs_base?: HomeDeltaDto | null;
  top_growth: HomeGrowthItemDto[];
  quick_wins: HomeQuickWinDto[];
  unknown_heavyweights_count: number;
  unknown_heavyweights_bytes: number;
  reclaimable_estimate_bytes: number;
  is_snapshot_preview?: boolean;
  preview_snapshot?: SnapshotMeta | null;
  preview_top_dirs?: SnapshotPreviewDirDto[];
  ignored_count_on_volume?: number;
  recycle_bin?: RecycleBinSummaryDto | null;
  stale_downloads_hint?: StaleDownloadsHintDto | null;
}

export type IpcErrorCode =
  | "elevation_cancelled"
  | "helper_not_found"
  | "helper_start_timeout"
  | "auth_rejected"
  | "protocol_version_mismatch"
  | "invalid_request"
  | "scan_failed"
  | "pipe_broken"
  | "unsupported_command"
  | "operation_cancelled"
  | "invalid_target_path"
  | "internal_error"
  | "snapshot_pinned"
  | "snapshot_not_found"
  | "snapshot_already_exists"
  | "not_scanned"
  | "no_baseline_snapshot"
  | "node_not_found"
  | "ignored_paths_limit_reached"
  | "user_rule_not_found"
  | "builtin_rule_protected";

export type ExplorerMode = "stock" | "diff";

/** Frontend Explorer view mode extending backend `ExplorerMode` with per-software aggregation, large files Top N, dormant project build artifacts & duplicate file discovery (Spec 04 §6.4 / Spec 05 §7.1 / Spec 08 §4 & §7.2 / Spec 10 §5 & §9.2). */
export type ExplorerViewMode =
  | ExplorerMode
  | "software"
  | "large_files"
  | "dormant"
  | "duplicates";

export type LargeFileExtensionGroup =
  | "all"
  | "virtual_disk"
  | "ai_model"
  | "archive_installer"
  | "media"
  | "logs_dump";

export type LargeFileSortBy =
  | "size_desc"
  | "mtime_desc"
  | "mtime_asc"
  | "name_asc";

export interface LargeFilesParams {
  volume: string;
  min_bytes?: number | null;
  extension_group?: LargeFileExtensionGroup | null;
  extensions?: string[] | null;
  query?: string | null;
  limit?: number | null;
  sort_by?: LargeFileSortBy | null;
}

export interface LargeFileItemDto {
  path_hash: PathHashHex;
  name: string;
  full_path: string;
  parent_path: string;
  extension: string;
  allocated_bytes: number;
  logical_bytes: number;
  modified_time_ms: number;
  risk_state: RiskState;
  identity?: string | null;
  attributed_software?: SoftwareAttributionDto | null;
  is_ignored?: boolean;
  is_compressed_or_sparse: boolean;
  compactable_hole_bytes?: number | null;
}

export interface LargeFilesResponse {
  volume: string;
  min_bytes: number;
  total_matched_count: number;
  total_matched_bytes: number;
  items: LargeFileItemDto[];
}

export interface IgnoredPathEntryDto {
  normalized_path: string;
  display_path: string;
  volume: string;
  note?: string | null;
  created_at_ms: number;
}

export type DataDirOpenTarget =
  | "data_dir"
  | "user_rules_dir"
  | "builtin_rules_dir";

export type RuleRiskLevel = "safe" | "command" | "migrate" | "forbidden";

export interface UserRuleItemDto {
  rule_id: string;
  name: string;
  category: RuleCategory;
  risk_level: RuleRiskLevel;
  paths: string[];
  explain_summary: string;
  explain_impact: string;
  file_name: string;
  file_path: string;
  is_multi_rule_file: boolean;
  raw_yaml: string;
}

export interface UserRuleListDto {
  rules_dir: string;
  data_dir: string;
  builtin_rule_count: number;
  user_rule_count: number;
  items: UserRuleItemDto[];
  parse_warnings: string[];
}

export interface UserRuleMutationResultDto {
  deleted_rule_id: string;
  file_path: string;
  file_removed: boolean;
  remaining_rules_in_file: number;
  builtin_rule_count: number;
  user_rule_count: number;
}

export type ExplorerRiskFilter =
  | "all"
  | "safe"
  | "command"
  | "migrate"
  | "forbidden"
  | "unknown"
  | "changed";

export interface BreadcrumbItemDto {
  path_hash: PathHashHex;
  name: string;
  full_path: string;
}

export interface SubtreeGovernanceSummaryDto {
  safe_bytes: number;
  safe_count: number;
  command_bytes: number;
  command_count: number;
  migrate_bytes: number;
  migrate_count: number;
}

export interface ContainerHighlightItemDto {
  path_hash: PathHashHex;
  name: string;
  full_path: string;
  relative_path: string;
  allocated_bytes: number;
  risk_state: RiskState;
  identity?: string | null;
  is_dir: boolean;
  is_container?: boolean;
}

export interface ExplorerRowDto {
  path_hash: PathHashHex;
  parent_hash: PathHashHex;
  name: string;
  full_path: string;
  is_dir: boolean;
  has_children: boolean;
  allocated_bytes: number;
  logical_bytes: number;
  file_count: number;
  dir_count: number;
  before_bytes?: number | null;
  delta_bytes?: number | null;
  diff_kind?: DiffKind | null;
  risk_state: RiskState;
  identity?: string | null;
  category?: RuleCategory | null;
  explain_summary?: string | null;
  explain_impact?: string | null;
  action_labels: string[];
  origin_kind?: string | null;
  attributed_software?: SoftwareAttributionDto | null;
  is_container?: boolean;
  subtree_summary?: SubtreeGovernanceSummaryDto | null;
  is_reparse_point: boolean;
  is_cloud_placeholder: boolean;
  is_meta: boolean;
  is_ignored?: boolean;
}

export interface ExplorerChildrenParams {
  volume: string;
  mode: ExplorerMode;
  parent_path_hash?: PathHashHex | null;
  base_snapshot_id?: string | null;
  target_snapshot_id?: string | null;
  risk_filter?: ExplorerRiskFilter | null;
  query?: string | null;
  noise_threshold_bytes?: number | null;
  offset?: number | null;
  limit?: number | null;
}

export interface ExplorerChildrenResponse {
  volume: string;
  mode: ExplorerMode;
  parent_path_hash: PathHashHex;
  parent_path: string;
  breadcrumbs: BreadcrumbItemDto[];
  total_children: number;
  parent_metric_bytes: number;
  base_snapshot_id?: string | null;
  target_snapshot_id?: string | null;
  items: ExplorerRowDto[];
}

export interface TreemapTileDto {
  path_hash?: PathHashHex | null;
  name: string;
  full_path: string;
  is_dir: boolean;
  is_other_bucket: boolean;
  other_count: number;
  metric_bytes: number;
  allocated_bytes: number;
  delta_bytes?: number | null;
  diff_kind?: DiffKind | null;
  risk_state: RiskState;
  identity?: string | null;
  is_container?: boolean;
  subtree_summary?: SubtreeGovernanceSummaryDto | null;
}

export interface TreemapTilesParams {
  volume: string;
  mode: ExplorerMode;
  root_path_hash?: PathHashHex | null;
  base_snapshot_id?: string | null;
  target_snapshot_id?: string | null;
  max_tiles?: number | null;
  risk_filter?: ExplorerRiskFilter | null;
  noise_threshold_bytes?: number | null;
}

export interface TreemapResponse {
  volume: string;
  mode: ExplorerMode;
  root_path_hash: PathHashHex;
  root_path: string;
  breadcrumbs: BreadcrumbItemDto[];
  total_metric_bytes: number;
  base_snapshot_id?: string | null;
  target_snapshot_id?: string | null;
  tiles: TreemapTileDto[];
}

export interface SearchExplorerNodesParams {
  volume: string;
  mode: ExplorerMode;
  query: string;
  risk_filter?: ExplorerRiskFilter | null;
  base_snapshot_id?: string | null;
  target_snapshot_id?: string | null;
  offset?: number | null;
  limit?: number | null;
}

export interface SearchNodesResponse {
  volume: string;
  mode: ExplorerMode;
  query: string;
  total_matched: number;
  offset?: number;
  limit?: number;
  has_more?: boolean;
  capped_at?: number | null;
  items: ExplorerRowDto[];
}

export type SignatureStatus =
  | "verified"
  | "signed_untrusted"
  | "unsigned"
  | "error";

export interface AuthenticodeInfo {
  target_path: string;
  status: SignatureStatus;
  signer?: string | null;
  issuer?: string | null;
  is_catalog_signed: boolean;
  trust_error_code?: number | null;
}

export interface ExtensionShareDto {
  extension: string;
  bytes: number;
  file_count: number;
  share_bps: number;
  label: string;
}

export interface DirectoryProfileDto {
  path_hash: PathHashHex;
  path: string;
  allocated_bytes: number;
  logical_bytes: number;
  file_count: number;
  dir_count: number;
  depth2_subdirs: string[];
  extensions_top: ExtensionShareDto[];
  other_extensions_bytes: number;
  latest_modified_ms: number;
  last_modified_days_ago?: number | null;
  associated_executable?: string | null;
  authenticode?: AuthenticodeInfo | null;
  signer_summary: string;
  file_contents_read: boolean;
}

export interface NodeProfileParams {
  volume: string;
  path_hash: PathHashHex;
  probe_authenticode?: boolean | null;
}

export interface ExplorerLaunchIntent {
  mode: ExplorerViewMode;
  riskFilter?: ExplorerRiskFilter;
  categoryFilter?: RuleCategory | null;
  extensionGroup?: LargeFileExtensionGroup;
  query?: string;
  scopePath?: string | null;
  baseSnapshotId?: string | null;
  rootPathHash?: PathHashHex | null;
  nonce: number;
}

export interface CommandErrorPayload {
  code: IpcErrorCode | string;
  message: string;
  detail?: string | null;
}

export type DefaultScanMode = "mft_preferred" | "walk_fallback";

export interface WindowBoundsConfig {
  width: number;
  height: number;
  x?: number | null;
  y?: number | null;
  maximized: boolean;
}

export interface UserPreferencesDto {
  default_clean_mode?: BatchCleanMode | null;
  effective_default_clean_mode: BatchCleanMode;
  has_cross_drive_quarantine_target: boolean;
  default_quarantine_policy: QuarantineModePolicy;
  default_migrate_drive?: string | null;
  auto_snapshot_enabled: boolean;
  auto_snapshot_interval_hours: number;
  auto_snapshot_max_unpinned_per_volume: number;
  default_scan_mode?: DefaultScanMode;
  auto_scan_on_startup?: boolean;
  desktop_notifications_enabled?: boolean;
  notify_only_when_background?: boolean;
  remember_window_bounds?: boolean;
  window_bounds?: WindowBoundsConfig | null;
  sentinel_poll_interval_secs?: number;
  minimize_to_tray_on_close?: boolean;
  surge_alert_toast_enabled?: boolean;
  surge_10m_threshold_mb?: number;
  surge_1h_threshold_mb?: number;
  update_auto_check_enabled?: boolean;
  update_include_prerelease?: boolean;
  update_skipped_version?: string | null;
}

export interface UpdateUserPreferencesRequest {
  volume?: string | null;
  default_clean_mode?: BatchCleanMode | null;
  default_quarantine_policy?: QuarantineModePolicy;
  default_migrate_drive?: string | null;
  auto_snapshot_enabled?: boolean;
  auto_snapshot_interval_hours?: number;
  auto_snapshot_max_unpinned_per_volume?: number;
  default_scan_mode?: DefaultScanMode;
  auto_scan_on_startup?: boolean;
  desktop_notifications_enabled?: boolean;
  notify_only_when_background?: boolean;
  remember_window_bounds?: boolean;
  window_bounds?: WindowBoundsConfig | null;
  sentinel_poll_interval_secs?: number;
  minimize_to_tray_on_close?: boolean;
  surge_alert_toast_enabled?: boolean;
  surge_10m_threshold_mb?: number;
  surge_1h_threshold_mb?: number;
  update_auto_check_enabled?: boolean;
  update_include_prerelease?: boolean;
  update_skipped_version?: string | null;
}

export type SettingsSectionId =
  | "general"
  | "sentinel"
  | "autopilot"
  | "preferences"
  | "ignored"
  | "rules"
  | "playbooks";

export interface AppBootstrapDto {
  app_version: string;
  data_dir: DataDirResolution;
  db_path: string;
  config_path: string;
  user_rules_dir: string;
  is_ui_elevated: boolean;
  user_profile: string;
  builtin_rule_count: number;
  user_rule_count: number;
  volumes: VolumeDriveInfo[];
  helper_status: HelperStatus;
  default_volume: string;
  theme: ThemeMode;
  preferences: UserPreferencesDto;
  ignored_path_count: number;
  sentinel_status?: SentinelServiceStatusDto | null;
}

export type NavTabId = "home" | "explorer" | "governance" | "settings";

// ---------------------------------------------------------------------------
// P3.5 Unified Inspector Drawer & Batch 🟢 Dry-run Safe Clean Contracts
// ---------------------------------------------------------------------------

export type RemediationActionKind =
  | "quarantine"
  | "command"
  | "migrate"
  | "native_move"
  | "env_redirect";

export type QuarantineLocationMode = "cross_drive" | "same_drive";

export type QuarantineModePolicy =
  | "auto"
  | "force_cross_drive"
  | "force_same_drive";

export type EnvMigrationMode =
  | "redirect_only"
  | "copy_and_keep_source"
  | "move_to_target";

export interface LockingProcessDto {
  pid: number;
  /** 64-bit FILETIME 100ns decimal string preventing JS precision loss & PID reuse (Spec 05 §6.1 #7). */
  process_start_time_100ns?: string;
  app_name: string;
  service_short_name?: string | null;
  app_type: string;
  restartable: boolean;
  executable_path?: string | null;
  /** Authoritatively computed by backend `ProcessCloseGuard`; defaults fail-closed to false when omitted. */
  can_graceful_close?: boolean;
  close_block_reason?: string | null;
}

export type GracefulCloseOutcome =
  | "exited"
  | "still_running"
  | "no_closable_window"
  | "blocked";

export interface GracefulCloseProcessParams {
  pid: number;
  process_start_time_100ns: string;
  target_path: string;
  wait_timeout_ms?: number | null;
}

export interface GracefulCloseResultDto {
  outcome: GracefulCloseOutcome | string;
  pid: number;
  app_name: string;
  message: string;
  remaining_locking_processes: LockingProcessDto[];
}

export interface GracefulCloseTargetInput {
  pid: number;
  process_start_time_100ns: string;
}

export interface GracefulCloseBatchParams {
  targets: GracefulCloseTargetInput[];
  target_path: string;
  wait_timeout_ms?: number | null;
}

export interface GracefulCloseBatchItemDto {
  pid: number;
  app_name: string;
  outcome: GracefulCloseOutcome | string;
  message: string;
}

export interface GracefulCloseBatchResultDto {
  exited_count: number;
  still_running_count: number;
  no_window_count: number;
  blocked_count: number;
  results: GracefulCloseBatchItemDto[];
  remaining_locking_processes: LockingProcessDto[];
  summary: string;
}

export interface TargetDriveOptionDto {
  volume: string;
  label?: string | null;
  free_bytes: number;
  total_capacity: number;
  is_ntfs: boolean;
}

export interface RemediationActionOptionDto {
  action_id: string;
  kind: RemediationActionKind;
  label: string;
  requires_elevation: boolean;
  template_id?: string | null;
  template_params: Record<string, string>;
  guide?: string | null;
  default_target_path?: string | null;
  env_var?: string | null;
  default_subdir?: string | null;
}

export interface CompanionEnvRedirectDto {
  env_var: string;
  label: string;
  default_target_path: string;
  current_value?: string | null;
  already_redirected: boolean;
}

export interface DriverPackageInfoDto {
  published_name: string;
  original_name: string;
  provider_name: string;
  class_name: string;
  class_guid: string;
  extension_id?: string | null;
  driver_date?: string | null;
  driver_version: string;
  in_use: boolean;
  bound_devices: string[];
  is_superseded: boolean;
  newer_published_name?: string | null;
  newer_driver_version?: string | null;
  size_bytes?: number | null;
}

export interface DriverStoreDiscoveryReportDto {
  total_third_party_count: number;
  superseded_count: number;
  unused_count: number;
  superseded_total_bytes?: number;
  unused_total_bytes?: number;
  candidates: DriverPackageInfoDto[];
  recommended_oem_infs: string[];
  warnings: string[];
}

export type JunctionSuitability = "recommended" | "caution" | "forbidden";

export type MigrationAdvisoryScenario =
  | "rule_migrate"
  | "install_body"
  | "attributed_software_data"
  | "store_app_protected"
  | "cloud_sync_protected"
  | "wsl_protected"
  | "unknown_data";

export interface MigrationAdvisoryDto {
  scenario: MigrationAdvisoryScenario;
  headline: string;
  native_setting_tip?: string | null;
  junction_suitability: JunctionSuitability;
  junction_tip: string;
}

export interface RemediationInspectionDto {
  volume: string;
  path_hash: PathHashHex;
  name: string;
  full_path: string;
  is_dir: boolean;
  allocated_bytes: number;
  logical_bytes: number;
  file_count: number;
  dir_count: number;
  delta_bytes?: number | null;
  risk_state: RiskState;
  identity: string;
  category?: RuleCategory | null;
  origin_kind?: string | null;
  attributed_software?: SoftwareAttributionDto | null;
  is_container?: boolean;
  subtree_summary?: SubtreeGovernanceSummaryDto | null;
  container_highlights?: ContainerHighlightItemDto[];
  rule_id?: string | null;
  explain_summary: string;
  explain_impact: string;
  migration_advisory?: MigrationAdvisoryDto | null;
  is_protected_delete: boolean;
  delete_block_reason?: string | null;
  is_protected_junction: boolean;
  junction_block_reason?: string | null;
  is_reparse_point: boolean;
  is_cloud_placeholder: boolean;
  actions: RemediationActionOptionDto[];
  companion_env_redirect?: CompanionEnvRedirectDto | null;
  available_target_drives: TargetDriveOptionDto[];
  default_quarantine_policy: QuarantineModePolicy;
  driver_candidates?: DriverStoreDiscoveryReportDto | null;
}

export interface InspectRemediationParams {
  volume: string;
  path_hash?: PathHashHex | null;
  full_path?: string | null;
  quarantine_policy?: QuarantineModePolicy | null;
}

export interface CompanionEnvRedirectInput {
  env_var: string;
  target_path: string;
}

export interface RemediationActionRequest {
  volume: string;
  full_path: string;
  action_kind: RemediationActionKind;
  template_id?: string | null;
  template_params: Record<string, string>;
  guide?: string | null;
  target_path?: string | null;
  env_var?: string | null;
  env_migration_mode?: EnvMigrationMode | null;
  clean_mode?: BatchCleanMode | null;
  quarantine_policy?: QuarantineModePolicy | null;
  apply_companion_env_redirect: boolean;
  companion_env_redirect?: CompanionEnvRedirectInput | null;
  confirm_dism_reset_base?: boolean;
  accepted_confirmation_keys?: string[];
  task_id?: string | null;
}

/** Tauri streaming progress event name for scan/migrate/quarantine/delete/compact (Spec 05 §5.2). */
export const OPERATION_PROGRESS_EVENT = "operation-progress";

export type OperationKind =
  | "scan_volume"
  | "junction_migrate"
  | "quarantine_move"
  | "direct_delete"
  | "compact_vhdx"
  | "command_exec"
  | "software_plan"
  | "wof_compress"
  | "wof_batch_undo"
  | "onedrive_dehydrate"
  | "known_folder_redirect"
  | "config_aware_relocate"
  | "im_cold_media_archive"
  | "version_family_quarantine"
  | "msix_native_move"
  | "uninstall_residue_reclaim"
  | "duplicate_quarantine"
  | "custom_playbook"
  | "autopilot_scheduled_run"
  | "discover_duplicates";

export interface OperationProgressEventDto {
  task_id: string;
  operation_kind: OperationKind | string;
  target_label: string;
  phase: string;
  phase_label: string;
  files_done: number;
  files_total?: number | null;
  bytes_done: number;
  bytes_total?: number | null;
  /** `0..=100`, or `null`/`undefined` for indeterminate phases (render pulse progress bar). */
  percent?: number | null;
  /** When `false`, Cancel button must be disabled with an atomic-step hint. */
  cancellable: boolean;
  current_item?: string | null;
  elapsed_ms: number;
}

export interface ActionDryRunPlanDto {
  can_execute: boolean;
  blocked_code?: string | null;
  blocked_reason?: string | null;
  action_kind: RemediationActionKind;
  clean_mode?: BatchCleanMode | null;
  requires_elevation: boolean;
  locking_processes: LockingProcessDto[];
  preview_commands: string[];
  reversibility: string;
  honest_space_label: string;
  immediate_reclaim_bytes: number;
  staged_pending_bytes: number;
  quarantine_location_mode?: QuarantineLocationMode | null;
  quarantine_destination?: string | null;
  retention_days?: number | null;
  warnings: string[];
  companion_env_preview?: string | null;
}

export interface ExecutionStepLogDto {
  label: string;
  status: "ok" | "warn" | "failed" | string;
  detail?: string | null;
}

export interface ActionExecutionResultDto {
  success: boolean;
  action_kind: RemediationActionKind;
  clean_mode?: BatchCleanMode | null;
  summary: string;
  steps: ExecutionStepLogDto[];
  immediate_reclaim_bytes: number;
  staged_pending_bytes: number;
  observed_volume_free_delta?: MeasuredDelta | null;
  quarantine_location_mode?: QuarantineLocationMode | null;
  quarantine_item_id?: string | null;
  junction_entry_id?: string | null;
  companion_env_applied: boolean;
  companion_env_summary?: string | null;
  warnings: string[];
  helper_status: HelperStatus;
}

export interface BatchCleanTargetInput {
  path_hash: PathHashHex;
  full_path: string;
  identity?: string | null;
  risk_state: RiskState;
  allocated_bytes: number;
}

export type BatchCleanMode = "direct_delete" | "quarantine";

export interface BatchCleanProgressEvent {
  volume: string;
  clean_mode: BatchCleanMode;
  current_index: number;
  total_items: number;
  current_identity: string;
  current_path: string;
  phase: "scanning" | "copying" | "deleting" | "done" | "skipped" | "failed" | string;
  current_item_files_done: number;
  current_item_bytes_done: number;
  completed_bytes: number;
  completed_items: number;
}

export interface BatchSafeCleanRequest {
  volume: string;
  items: BatchCleanTargetInput[];
  clean_mode?: BatchCleanMode;
  quarantine_policy?: QuarantineModePolicy | null;
}

export interface QuarantineVolumeCandidateSnapshot {
  drive: string;
  quarantine_root: string;
  available_bytes: number;
}

export interface QuarantineVolumeSnapshot {
  source_volume: string;
  same_drive_root: string;
  free_space_margin_percent: number;
  cross_drive_candidates: QuarantineVolumeCandidateSnapshot[];
}

export interface BatchCleanPlanItemDto {
  path_hash: PathHashHex;
  full_path: string;
  identity: string;
  status: "ready" | "locked" | "blocked" | string;
  size_bytes: number;
  immediate_reclaim_bytes: number;
  staged_pending_bytes: number;
  location_mode?: QuarantineLocationMode | null;
  staged_destination?: string | null;
  reason?: string | null;
  locking_processes: LockingProcessDto[];
  requires_elevation?: boolean;
  children_only?: boolean;
  blocked_by_cross_drive_budget?: boolean;
}

export interface BatchSafeCleanPlanDto {
  volume: string;
  clean_mode?: BatchCleanMode;
  quarantine_policy: QuarantineModePolicy;
  effective_location_mode:
    | "direct_delete"
    | "cross_drive"
    | "same_drive"
    | "mixed"
    | "none"
    | string;
  quarantine_root?: string | null;
  retention_days: number;
  total_items: number;
  ready_count: number;
  blocked_count: number;
  total_size_bytes: number;
  total_immediate_reclaim_bytes: number;
  total_staged_pending_bytes: number;
  requires_elevation?: boolean;
  volume_snapshot?: QuarantineVolumeSnapshot | null;
  items: BatchCleanPlanItemDto[];
}

export interface BatchCleanItemResultDto {
  path_hash: PathHashHex;
  full_path: string;
  identity: string;
  status: "ok" | "blocked" | "failed" | string;
  location_mode?: QuarantineLocationMode | null;
  immediate_reclaim_bytes: number;
  staged_pending_bytes: number;
  quarantine_item_id?: string | null;
  error_code?: string | null;
  error_message?: string | null;
  locking_processes: LockingProcessDto[];
}

export interface BatchSafeCleanResultDto {
  volume: string;
  clean_mode?: BatchCleanMode;
  succeeded_count: number;
  blocked_count: number;
  failed_count: number;
  total_immediate_reclaim_bytes: number;
  total_staged_pending_bytes: number;
  items: BatchCleanItemResultDto[];
}

/** Launch descriptor to open InspectorDrawer directly in unified ActionPlan mode (E4.5c). */
export interface InspectorPlanLaunchRef {
  recipe_kind: RecipeKind;
  volume: string;
  software_id?: string | null;
  target_path?: string | null;
  title?: string | null;
  options?: Record<string, unknown>;
}

/** Light target descriptor passed from Home / Explorer / Treemap to open the unified drawer. */
export interface InspectorTargetRef {
  volume: string;
  path_hash?: PathHashHex | null;
  full_path: string;
  display_name?: string | null;
  delta_bytes?: number | null;
  allocated_bytes?: number | null;
  is_dir?: boolean;
  /** Optional ActionPlan launch payload for unified plan execution in InspectorDrawer (E4.5c). */
  plan_launch?: InspectorPlanLaunchRef | null;
}

// ---------------------------------------------------------------------------
// P3.6 Governance & Safety Net Contracts (Quarantine / Junction / Env / WOF / Audit)
// ---------------------------------------------------------------------------

export type GovernanceTabId = "env" | "junction" | "quarantine" | "wof" | "audit";

export type GovernanceAuditSubView = "logs" | "autopilot";

export type NativeRelocationSubView = "config" | "known_folders" | "im_archive";

export type QuarantineItemStatus = "active" | "restored" | "purged";

export type QuarantineBatchPurgeMode = "expired" | "all_active" | "selected";

export interface QuarantineSummaryDto {
  active_count: number;
  cross_drive_active_count: number;
  cross_drive_reclaimed_bytes: number;
  same_drive_active_count: number;
  same_drive_staged_bytes: number;
  expired_reminder_count: number;
  expired_reminder_bytes: number;
  restored_count: number;
  purged_count: number;
  total_purged_bytes: number;
}

export interface QuarantineItemRawDto {
  id: string;
  orig_path: string;
  staged_path: string;
  location_mode: QuarantineLocationMode;
  size_bytes: number;
  moved_at: number;
  expire_at: number;
  status: QuarantineItemStatus;
}

export interface ExpiredQuarantineReminderDto {
  checked_at_ms: number;
  total_expired_count: number;
  total_expired_bytes: number;
  same_drive_reclaimable_bytes: number;
  cross_drive_quarantine_bytes: number;
  items: QuarantineItemRawDto[];
}

export interface QuarantineItemDto {
  id: string;
  name: string;
  orig_path: string;
  orig_volume: string;
  staged_path: string;
  location_mode: QuarantineLocationMode;
  size_bytes: number;
  immediate_reclaim_bytes: number;
  staged_pending_bytes: number;
  moved_at: number;
  expire_at: number;
  status: QuarantineItemStatus;
  is_expired: boolean;
  remaining_days: number;
}

export interface ListQuarantineItemsParams {
  status?: QuarantineItemStatus | null;
  location_mode?: QuarantineLocationMode | null;
  orig_volume?: string | null;
  expired_only?: boolean | null;
  limit?: number | null;
}

export interface QuarantineListDto {
  summary: QuarantineSummaryDto;
  expired_reminder: ExpiredQuarantineReminderDto;
  items: QuarantineItemDto[];
  checked_at_ms: number;
}

export interface QuarantineRestoreReportDto {
  item: QuarantineItemDto;
  restored_at_ms: number;
  audit_log_id: number;
}

export interface BatchQuarantineRestoreReportDto {
  restored: QuarantineRestoreReportDto[];
  failed: PurgeFailureDto[];
}

export interface PurgeItemReportDto {
  item: QuarantineItemDto;
  purged_at_ms: number;
  source_volume_reclaimed_bytes: number;
  quarantine_volume_freed_bytes: number;
  already_missing_on_disk: boolean;
  audit_log_id: number;
}

export interface PurgeFailureDto {
  id: string;
  orig_path: string;
  error_code: string;
  message: string;
}

export interface BatchPurgeReportDto {
  mode: QuarantineBatchPurgeMode;
  checked_at_ms: number;
  purged: PurgeItemReportDto[];
  failed: PurgeFailureDto[];
  total_source_volume_reclaimed_bytes: number;
  total_quarantine_volume_freed_bytes: number;
}

export type JunctionState =
  | "preflight"
  | "copying"
  | "verified"
  | "swapped"
  | "active"
  | "rolling_back"
  | "restored";

export type RecoveryStrategy = "auto" | "resume" | "rollback";

export interface JunctionLedgerSummaryDto {
  active_count: number;
  active_total_bytes: number;
  interrupted_count: number;
  restored_count: number;
}

export interface JunctionLedgerEntryRawDto {
  id: string;
  source_path: string;
  target_path: string;
  size_bytes: number;
  state: JunctionState;
  sha256_root?: string | null;
  created_at: number;
  updated_at: number;
}

export interface JunctionDiskSnapshotDto {
  source_exists: boolean;
  source_is_junction: boolean;
  source_junction_target?: string | null;
  backup_exists: boolean;
  target_exists: boolean;
  staging_exists: boolean;
}

export interface InterruptedJunctionTaskDto {
  entry: JunctionLedgerEntryRawDto;
  disk_state: JunctionDiskSnapshotDto;
  can_resume: boolean;
  can_rollback: boolean;
  recommended_action: RecoveryStrategy;
  reason: string;
}

export interface JunctionEntryDto {
  id: string;
  name: string;
  source_path: string;
  target_path: string;
  size_bytes: number;
  state: JunctionState;
  sha256_root?: string | null;
  created_at: number;
  updated_at: number;
  health_status: "healthy" | "broken" | "interrupted" | "restored" | string;
  health_detail?: string | null;
}

export interface ListJunctionEntriesParams {
  state_filter?: JunctionState | null;
  interrupted_only?: boolean | null;
  source_volume?: string | null;
  limit?: number | null;
}

export interface JunctionListDto {
  summary: JunctionLedgerSummaryDto;
  interrupted_tasks: InterruptedJunctionTaskDto[];
  items: JunctionEntryDto[];
}

export interface JunctionRecoveryResultDto {
  outcome: "resumed" | "rolled_back" | string;
  entry: JunctionEntryDto;
  summary: string;
  audit_log_id: number;
  sha256_root?: string | null;
  reclaimed_source_volume_bytes: number;
}

export interface JunctionRestoreReportDto {
  entry: JunctionEntryDto;
  file_count: number;
  dir_count: number;
  logical_bytes: number;
  sha256_root: string;
  was_cross_volume: boolean;
  restored_at_ms: number;
  audit_log_id: number;
}

export type EnvRedirectStatus =
  | "redirected"
  | "custom_system_drive"
  | "default_system_drive";

export type ConfigRelocateMechanism =
  | "env_only"
  | "config_file_only"
  | "env_and_config_file";

export type ConfigRelocateAvailability = "ready" | "downgraded_to_guide";

export type ConfigConflictKind =
  | "config_overrides_env"
  | "env_overrides_config"
  | "secondary_env_var_set"
  | "symlink_snapshot_tree"
  | "cargo_bin_path_impact"
  | "cross_volume_hardlink_degradation";

export interface ConfigConflictDto {
  kind: ConfigConflictKind;
  source_label: string;
  current_value?: string | null;
  auto_resolvable: boolean;
  message: string;
}

export interface RunningProcessInfoDto {
  pid: number;
  exe_name: string;
}

export interface ConfigAdapterProbeItemDto {
  adapter: string;
  adapter_id: string;
  display_name: string;
  rule_id: string;
  default_subdir: string;
  mechanism: ConfigRelocateMechanism;
  availability: ConfigRelocateAvailability;
  downgrade_reason?: string | null;
  manual_guide: string;
  primary_env_var?: string | null;
  current_env_value?: string | null;
  config_file_path?: string | null;
  config_file_exists: boolean;
  current_config_value?: string | null;
  detected_source_dir?: string | null;
  source_exists: boolean;
  effective_current_path?: string | null;
  suggested_target_path?: string | null;
  is_on_system_drive: boolean;
  default_migration_mode: EnvMigrationMode;
  required_confirmation_key?: string | null;
  running_processes: RunningProcessInfoDto[];
  conflicts: ConfigConflictDto[];
  advisories: string[];
  has_hub_symlinks: boolean;
  hub_symlink_count: number;
  is_tool_installed: boolean;
  installed_signal?: string | null;
  scanned_allocated_bytes?: number | null;
  scanned_file_count?: number | null;
}

export interface ProbeConfigRelocationsRequest {
  volume?: string | null;
  preferred_target_drive?: string | null;
}

export interface ConfigRelocationProbeReportDto {
  system_drive: string;
  available_target_drives: TargetDriveOptionDto[];
  selected_target_drive?: string | null;
  adapters: ConfigAdapterProbeItemDto[];
  ready_count: number;
  downgraded_count: number;
  conflict_count: number;
}

export interface EnvRedirectItemDto {
  rule_id: string;
  tool_name: string;
  category: RuleCategory;
  env_var: string;
  label: string;
  default_subdir: string;
  default_source_path?: string | null;
  default_source_exists: boolean;
  current_value?: string | null;
  effective_path: string;
  suggested_target_path?: string | null;
  status: EnvRedirectStatus;
  explain_summary: string;
  is_tool_installed: boolean;
  installed_signal?: string | null;
  config_adapter_id?: string | null;
  config_availability?: ConfigRelocateAvailability | null;
  config_file_path?: string | null;
  config_conflicts?: ConfigConflictDto[];
  config_advisories?: string[];
}

export interface EnvRedirectListDto {
  items: EnvRedirectItemDto[];
  redirected_count: number;
  total_count: number;
  conflict_count?: number;
  available_target_drives: TargetDriveOptionDto[];
  selected_target_drive?: string | null;
}

export interface ApplyEnvRedirectParams {
  env_var: string;
  target_dir: string;
  source_dir?: string | null;
  migration_mode?: EnvMigrationMode | null;
}

export interface EnvRedirectApplyResultDto {
  env_var: string;
  target_dir: string;
  previous_value?: string | null;
  migration_mode: EnvMigrationMode;
  migrated_files: number;
  migrated_bytes: number;
  sha256_root?: string | null;
  reclaimed_bytes: number;
  source_removed: boolean;
  broadcast_delivered: boolean;
  broadcast_warning?: string | null;
  warnings: string[];
}

export interface EnvRedirectRevertResultDto {
  env_var: string;
  deleted_value: boolean;
  restored_value?: string | null;
  broadcast_delivered: boolean;
  broadcast_warning?: string | null;
}

export interface BatchEnvRedirectItemInput {
  env_var: string;
  target_dir: string;
  source_dir?: string | null;
}

export interface BatchEnvRedirectItemResultDto {
  env_var: string;
  target_dir: string;
  success: boolean;
  effective_migration_mode: EnvMigrationMode;
  migrated_files: number;
  migrated_bytes: number;
  reclaimed_bytes: number;
  source_removed: boolean;
  error_code?: string | null;
  error_message?: string | null;
  warnings: string[];
}

export interface BatchEnvRedirectResultDto {
  succeeded_count: number;
  failed_count: number;
  total_migrated_bytes: number;
  total_reclaimed_bytes: number;
  broadcast_delivered: boolean;
  broadcast_warning?: string | null;
  results: BatchEnvRedirectItemResultDto[];
}

export interface AuditLogSummaryDto {
  total_entries: number;
  success_count: number;
  failure_count: number;
  total_reclaimed_bytes: number;
}

/** Canonical action types persisted in `audit_logs.action_type` (P3.1, E4.4d, E5.1a, E6.1a). */
export type AuditActionType =
  | "guard_blocked"
  | "lock_check_blocked"
  | "quarantine_move"
  | "quarantine_restore"
  | "quarantine_purge"
  | "direct_delete"
  | "junction_migrate"
  | "junction_rollback"
  | "junction_restore"
  | "command_exec"
  | "env_redirect"
  | "graceful_process_close"
  | "wof_compress"
  | "wof_undo"
  | "onedrive_dehydrate"
  | "known_folder_redirect"
  | "config_relocate"
  | "im_cold_archive"
  | "im_cold_restore"
  | "version_family_quarantine"
  | "msix_native_move"
  | "relocation_rollback"
  | "uninstall_launch"
  | "uninstall_residue_reclaim"
  | "duplicate_quarantine"
  | "autopilot_run"
  | "playbook_execute"
  | "ai_recipe_recommend";

export interface AuditLogEntryDto {
  id: number;
  created_at: number;
  action_type: AuditActionType | string;
  target: string;
  detail: string;
  reclaimed: number;
  success: boolean;
}

export interface ListAuditLogsParams {
  action_type?: AuditActionType | string | null;
  success?: boolean | null;
  target_contains?: string | null;
  limit?: number | null;
  offset?: number | null;
}

export interface AuditLogListDto {
  summary: AuditLogSummaryDto;
  total_count: number;
  filtered_count?: number;
  has_more?: boolean;
  items: AuditLogEntryDto[];
}

export interface GovernanceOverviewDto {
  quarantine_summary: QuarantineSummaryDto;
  junction_summary: JunctionLedgerSummaryDto;
  interrupted_junction_count: number;
  env_redirected_count: number;
  env_total_count: number;
  audit_summary: AuditLogSummaryDto;
  available_target_drives: TargetDriveOptionDto[];
  recommended_cross_drive_root?: string | null;
  same_drive_staging_root: string;
  checked_at_ms: number;
}

// ---------------------------------------------------------------------------
// E3.6 Software Uninstall Linkage, On-Demand Icons & Multi-Format Report Export
// ---------------------------------------------------------------------------

export type ExportReportKind =
  | "explorer_tree"
  | "snapshot_diff"
  | "large_files"
  | "software_usage"
  | "audit_logs";

export type ExportReportFormat = "csv" | "markdown" | "json";

export interface ExportReportRequest {
  kind: ExportReportKind;
  format: ExportReportFormat;
  /** Defaults to true: replaces user profile prefix with %USERPROFILE%. */
  redact_user_profile?: boolean;
  volume?: string | null;
  root_path_hash?: PathHashHex | null;
  base_snapshot_id?: string | null;
  target_snapshot_id?: string | null;
  risk_filter?: ExplorerRiskFilter | null;
  query?: string | null;
  min_bytes?: number | null;
  extension_group?: LargeFileExtensionGroup | null;
  large_file_sort_by?: LargeFileSortBy | null;
  software_category?: RuleCategory | null;
  software_sort_by?: SoftwareSortBy | null;
  include_system_software?: boolean | null;
  audit_action_type?: string | null;
  audit_success?: boolean | null;
}

export interface ExportReportResultDto {
  file_path: string;
  kind: ExportReportKind;
  format: ExportReportFormat;
  row_count: number;
  bytes_written: number;
  redacted: boolean;
}

// ---------------------------------------------------------------------------
// P5.3 V1.5 Windows Sentinel Service & USN Change Journal Telemetry Contracts
// ---------------------------------------------------------------------------

export type UsnJournalState =
  | "tracking"
  | "catching_up"
  | "baseline_scanning"
  | "journal_inactive"
  | "non_ntfs_unsupported"
  | "error";

export type SurgeWindowKind = "ten_minutes" | "one_hour";

export interface SurgeContributor {
  frn: number;
  path: string;
  delta_bytes: number;
}

export interface UsnSurgeAlert {
  alert_id: string;
  volume: string;
  window_kind: SurgeWindowKind;
  detected_at_ms: number;
  net_delta_bytes: number;
  threshold_bytes: number;
  volume_free_bytes: number;
  top_contributors: SurgeContributor[];
  acknowledged: boolean;
}

export interface UsnVolumeTelemetry {
  volume: string;
  journal_status: UsnJournalState;
  journal_id?: number | null;
  next_usn?: number | null;
  live_summary?: VolumeSummary | null;
  window_10m_net_bytes: number;
  window_10m_gross_bytes: number;
  window_10m_events: number;
  window_1h_net_bytes: number;
  window_1h_gross_bytes: number;
  window_1h_events: number;
  top_10m_dirs: SurgeContributor[];
  top_1h_dirs: SurgeContributor[];
  last_event_at_ms?: number | null;
  error_detail?: string | null;
}

export interface UsnTelemetrySnapshot {
  volumes: UsnVolumeTelemetry[];
  alerts: UsnSurgeAlert[];
  service_memory_working_set_bytes: number;
  service_uptime_ms: number;
  collected_at_ms: number;
}

export interface SentinelServiceStatusDto {
  service_name: string;
  installed: boolean;
  running: boolean;
  pid?: number | null;
  start_type?: string | null;
  binary_path?: string | null;
  service_account?: string | null;
  state_label: string;
  service_exe_available: boolean;
  service_exe_path?: string | null;
  backend_kind: BackendKind;
  pipe_connected: boolean;
  watched_volumes: string[];
  service_memory_working_set_bytes?: number | null;
  service_uptime_ms?: number | null;
  last_error?: string | null;
}

export type PlanReversibility =
  | "reversible"
  | "partially_reversible"
  | "irreversible";

export type PlanLifecycleState = "previewed" | "executing" | "terminal";

export interface PlanConfirmation {
  key: string;
  label: string;
  required_by_step_ids: string[];
}

export type PlanStepKind =
  | "quarantine_target"
  | "direct_delete_target"
  | "command_template"
  | "stop_wsl"
  | "verify_lock_free"
  | "wof_compress"
  | "wof_decompress"
  | "health_check"
  | "settle_and_audit"
  | "dehydrate_cloud_files"
  | "redirect_known_folder"
  | "patch_tool_config"
  | "migrate_data_verified"
  | "archive_cold_media"
  | "privileged_junction_migrate"
  | "move_msix_package"
  | "reclaim_uninstall_residue"
  | "quarantine_duplicates_verified";

export interface PlanStep {
  step_id: string;
  label: string;
  kind: PlanStepKind;
  required: boolean;
  default_enabled: boolean;
  critical: boolean;
  depends_on: string[];
  reversible: boolean;
  requires_elevation: boolean;
  confirmation_key?: string | null;
  params_preview: Record<string, string>;
}

export interface ActionPlan {
  plan_id: string;
  recipe_kind: RecipeKind;
  volume: string;
  scan_generation: number;
  title: string;
  created_at_ms: number;
  expires_at_ms: number;
  requires_elevation: boolean;
  reversibility: PlanReversibility;
  interrupted_entities: string[];
  warnings: string[];
  confirmations: PlanConfirmation[];
  estimated_reclaim?: EstimatedReclaimRange | null;
  steps: PlanStep[];
  plan_fingerprint: string;
}

export interface MeasuredDelta {
  bytes: number | null;
  source: string;
  confidence: EstimateConfidence;
  note?: string | null;
}

export interface AttributedSpaceDelta {
  target_physical_delta: MeasuredDelta;
  source_volume_free_delta: MeasuredDelta;
  dest_volume_free_delta?: MeasuredDelta | null;
  cross_volume_moved_bytes: number;
  same_volume_staged_bytes: number;
  pending_async_bytes: number;
  internal_reclaimed_bytes?: number | null;
}

export type StepStatus =
  | "succeeded"
  | "failed"
  | "skipped"
  | "cancelled"
  | "partial";

export interface StepReceipt {
  step_id: string;
  status: StepStatus;
  summary: string;
  error_code?: string | null;
  detail?: string | null;
}

export type PlanOverallStatus =
  | "succeeded"
  | "partial"
  | "failed"
  | "cancelled";

export interface PlanReceipt {
  plan_id: string;
  recipe_kind: RecipeKind;
  overall_status: PlanOverallStatus;
  steps: StepReceipt[];
  space_delta: AttributedSpaceDelta;
}

export interface PreviewSoftwarePlanRequest {
  recipe_kind: RecipeKind;
  volume: string;
  software_id?: string | null;
  clean_mode?: BatchCleanMode | null;
  quarantine_policy?: QuarantineModePolicy | null;
  target_path?: string | null;
  options?: Record<string, unknown>;
}

export interface ExecuteSoftwarePlanRequest {
  plan_id: string;
  selected_optional_step_ids?: string[];
  accepted_confirmation_keys?: string[];
  task_id?: string | null;
}

// ---------------------------------------------------------------------------
// E4.2 / E4.5b Dormant Project Build-Artifact Discovery Contracts (Spec 08 §4)
// ---------------------------------------------------------------------------

export type ProjectEcosystem =
  | "cargo"
  | "node"
  | "dotnet"
  | "gradle"
  | "python";

export type ArtifactConfidence = "low" | "medium" | "high";

export type ActivityTimeSource =
  | "regular_files"
  | "directory_fallback"
  | "unavailable";

export type ActivityDegradeReason =
  | "missing_file_mtime"
  | "directory_time_fallback_only"
  | "unavailable_activity_time"
  | "missing_file_identity"
  | "future_timestamp_anomaly"
  | "partial_scan_inaccessible"
  | "usn_coverage_insufficient";

export type DormantUsnCoverage =
  | "tracking"
  | "insufficient"
  | "not_watched"
  | "non_ntfs"
  | "unavailable";

export type DormantActivityStatus =
  | "running"
  | "recently_active_usn"
  | "unknown"
  | "dormant";

export type DormantLockCheckStatus =
  | "clear"
  | "locked"
  | "incomplete_truncated"
  | "permission_denied"
  | "failed";

export interface DormantLockCheckDto {
  status: DormantLockCheckStatus;
  /** Strictly true ONLY when status === "clear" and truncated === false. */
  is_confirmed_unlocked: boolean;
  scanned_file_count: number;
  max_files_limit: number;
  max_depth_limit: number;
  truncated: boolean;
  processes: LockingProcessDto[];
  note?: string | null;
  error_code?: string | null;
}

export interface ArtifactHardlinkInfo {
  has_shared_hardlinks: boolean;
  shared_hardlink_file_count: number;
  deduped_duplicate_count: number;
  primary_shared_allocated_bytes: number;
  missing_identity_file_count: number;
}

export interface ProjectActivity {
  last_activity_ms: number | null;
  days_since_activity: number | null;
  time_source: ActivityTimeSource;
  latest_file_mtime_ms: number | null;
  latest_dir_mtime_ms: number | null;
  valid_file_count: number;
  missing_mtime_file_count: number;
  future_mtime_file_count: number;
  missing_identity_file_count: number;
  confidence: ArtifactConfidence;
  degrade_reasons: ActivityDegradeReason[];
}

export interface ArtifactEvidence {
  matched_markers: string[];
  has_lockfile: boolean | null;
  folded_nested_count: number;
  folded_nested_ecosystems: ProjectEcosystem[];
}

export interface DormantArtifactItemDto {
  path_hash: PathHashHex;
  artifact_path: string;
  project_root_path: string;
  artifact_name: string;
  project_name: string;
  ecosystem: ProjectEcosystem;
  ecosystem_label: string;
  allocated_bytes: number;
  logical_bytes: number;
  file_count: number;
  dir_count: number;
  detection_confidence: ArtifactConfidence;
  activity: ProjectActivity;
  activity_status: DormantActivityStatus;
  default_selected: boolean;
  /** Always true in V1.6 (dual-mode honest quarantine only; never direct-delete). */
  quarantine_only: boolean;
  requires_elevation: boolean;
  usn_recent_write: boolean;
  usn_recent_write_window?: string | null;
  usn_recent_write_path?: string | null;
  usn_recent_write_delta_bytes?: number | null;
  last_usn_event_at_ms?: number | null;
  lock_check: DormantLockCheckDto;
  hardlinks: ArtifactHardlinkInfo;
  evidence: ArtifactEvidence;
  warnings: string[];
}

export interface DiscoverDormantProjectsRequest {
  volume: string;
  min_dormant_days?: number | null;
  min_bytes?: number | null;
  ecosystems?: ProjectEcosystem[] | null;
  include_unknown_activity?: boolean | null;
}

export interface DormantProjectsReportDto {
  volume: string;
  scan_generation: number;
  now_unix_ms: number;
  min_dormant_days: number;
  min_bytes: number;
  walk_errors: number;
  usn_coverage: DormantUsnCoverage;
  usn_note?: string | null;
  items: DormantArtifactItemDto[];
  total_allocated_bytes: number;
  default_selected_allocated_bytes: number;
  folded_nested_total: number;
  skipped_active_count: number;
  skipped_below_min_bytes_count: number;
  skipped_ecosystem_count: number;
  skipped_unknown_activity_count: number;
  skipped_ignored_count: number;
  running_count: number;
  recently_active_usn_count: number;
  incomplete_lock_check_count: number;
  shared_hardlink_count: number;
  warnings: string[];
}

// ---------------------------------------------------------------------------
// E4.3 Docker / WSL Normal-Privilege Probe Contracts (Spec 08 §5.2 & §7.1)
// ---------------------------------------------------------------------------

export type DockerProbeStatus =
  | "ready"
  | "not_installed"
  | "blocked_remote"
  | "daemon_unavailable"
  | "error";

export type DockerDfCategory =
  | "images"
  | "containers"
  | "local_volumes"
  | "build_cache"
  | "other";

export interface DockerDfItem {
  category: DockerDfCategory;
  type_label: string;
  total_count: number;
  active_count: number;
  size_raw: string;
  size_bytes?: number | null;
  reclaimable_raw: string;
  reclaimable_bytes?: number | null;
  reclaimable_percent?: number | null;
  read_only: boolean;
}

export interface DockerRunningContainer {
  id: string;
  name: string;
  image: string;
  state: string;
  status: string;
}

export interface DockerProbeReport {
  status: DockerProbeStatus;
  can_prune: boolean;
  block_reason_code?: string | null;
  block_reason?: string | null;
  docker_host_env?: string | null;
  docker_context_env?: string | null;
  context_name?: string | null;
  context_endpoint?: string | null;
  daemon_id?: string | null;
  daemon_name?: string | null;
  operating_system?: string | null;
  df_items: DockerDfItem[];
  build_cache_size_bytes?: number | null;
  build_cache_reclaimable_bytes?: number | null;
  images_size_bytes?: number | null;
  images_reclaimable_bytes?: number | null;
  local_volumes_size_bytes?: number | null;
  local_volumes_reclaimable_bytes?: number | null;
  running_containers_verified: boolean;
  running_containers: DockerRunningContainer[];
  warnings: string[];
}

export type WslProbeStatus =
  | "ready"
  | "no_distributions"
  | "not_installed"
  | "unavailable";

export type WslDistroState =
  | "running"
  | "stopped"
  | "installing"
  | "converting"
  | "uninstalling"
  | "other";

export interface WslDistroProbeInfo {
  name: string;
  state: WslDistroState;
  state_raw: string;
  version: number;
  is_default: boolean;
  is_docker_desktop: boolean;
  registry_guid?: string | null;
  base_path?: string | null;
  vhdx_path?: string | null;
  vhdx_physical_bytes?: number | null;
  vhdx_logical_bytes?: number | null;
}

export interface WslProbeReport {
  status: WslProbeStatus;
  distros: WslDistroProbeInfo[];
  running_distros: string[];
  warnings: string[];
}

export interface VhdxDiskProbeInfo {
  path: string;
  volume?: string | null;
  label: string;
  owner_kind: "wsl_distro" | "docker_desktop" | string;
  distro_name?: string | null;
  is_docker_desktop: boolean;
  physical_bytes: number;
  logical_bytes: number;
}

export interface DockerWslProbeReport {
  probed_at_ms: number;
  docker: DockerProbeReport;
  wsl: WslProbeReport;
  vhdx_disks: VhdxDiskProbeInfo[];
  warnings: string[];
}

// ---------------------------------------------------------------------------
// E4.4 WOF Compression Estimator & SQLite Undo Ledger Contracts (Spec 08 §6)
// ---------------------------------------------------------------------------

export type WofAlgorithm = "xpress4k" | "xpress8k" | "xpress16k" | "lzx";

export type WofEstimateUnavailableReason =
  | "no_eligible_files"
  | "all_candidates_too_large"
  | "permission_denied"
  | "insufficient_temp_space"
  | "temp_dir_unavailable"
  | "sampling_failed";

export interface WofExclusionCounts {
  blacklist_dirs: number;
  anti_cheat_dirs: number;
  reparse_points: number;
  too_small: number;
  ntfs_compressed: number;
  sparse_files: number;
  encrypted_files: number;
  system_files: number;
  offline_files: number;
  cloud_placeholders: number;
  already_wof: number;
  hardlinks: number;
  already_compressed_ext: number;
  database_or_random_write_ext: number;
  virtual_disk_or_ai_weight_ext: number;
  ai_weight_bin_files: number;
  unreadable_entries: number;
  unreadable_files: number;
}

export interface WofSamplingEnvironment {
  temp_volume: string;
  temp_dir_on_same_volume: boolean;
  target_cluster_size_bytes: number;
  temp_cluster_size_bytes: number;
  cluster_size_mismatch: boolean;
  wof_probe_on_target_volume: boolean;
}

export interface EstimateWofCompressionRequest {
  target_path: string;
  algorithm?: WofAlgorithm;
  task_id?: string | null;
}

export interface WofCompressionEstimateDto {
  target_path: string;
  canonical_path: string;
  volume: string;
  filesystem: string;
  algorithm: WofAlgorithm;
  min_file_logical_bytes: number;
  estimated_reclaim?: EstimatedReclaimRange | null;
  unavailable_reason?: WofEstimateUnavailableReason | null;
  unavailable_message?: string | null;
  saving_ratio?: number | null;
  expected_saved_bytes?: number | null;
  worth_compressing: boolean;
  total_files_scanned: number;
  eligible_files: number;
  eligible_logical_bytes: number;
  eligible_physical_bytes: number;
  oversized_candidates: number;
  oversized_candidate_bytes: number;
  sampled_files: number;
  sampled_logical_bytes: number;
  sample_before_physical_bytes: number;
  sample_after_physical_bytes: number;
  exclusions: WofExclusionCounts;
  sampling_env?: WofSamplingEnvironment | null;
  warnings: string[];
}

export type WofBatchStatus =
  | "running"
  | "completed"
  | "partial"
  | "interrupted"
  | "cancelled"
  | "undone"
  | "partial_undone";

export interface WofLedgerSummary {
  total_batches: number;
  active_undoable_batches: number;
  interrupted_batches: number;
  undone_batches: number;
  total_compressed_files: number;
  total_saved_bytes: number;
}

export interface WofBatchItemDto {
  batch_id: string;
  volume: string;
  volume_serial: number;
  root_path: string;
  algorithm: WofAlgorithm;
  created_at_ms: number;
  updated_at_ms: number;
  status: WofBatchStatus;
  total_candidates: number;
  files_compressed: number;
  files_skipped: number;
  files_failed: number;
  before_physical_bytes: number;
  after_physical_bytes: number;
  saved_bytes: number;
  undone_at_ms?: number | null;
  undoable_files: number;
  undone_files: number;
  undo_skipped_changed_files: number;
  undo_failed_files: number;
  undo_required_space_bytes: number;
  can_undo: boolean;
}

export interface ListWofBatchesRequest {
  volume?: string | null;
  status?: WofBatchStatus | null;
  limit?: number | null;
  offset?: number | null;
}

export interface WofBatchListDto {
  summary: WofLedgerSummary;
  total_count: number;
  filtered_count: number;
  has_more: boolean;
  recovered_interrupted_count: number;
  items: WofBatchItemDto[];
}

export interface UndoWofBatchRequest {
  batch_id: string;
  task_id?: string | null;
}

export interface UndoWofBatchResultDto {
  batch: WofBatchItemDto;
  already_undone: boolean;
  cancelled: boolean;
  decompressed_count: number;
  skipped_changed_count: number;
  failed_count: number;
  remaining_undoable_count: number;
  physical_bytes_before: number;
  physical_bytes_after: number;
  audit_log_id?: number | null;
  warnings: string[];
}

// ---------------------------------------------------------------------------
// V1.7 (E5.1a) Native Relocation & IM Cold Media Archive Ledger DTOs (Spec 09 §3.2)
// ---------------------------------------------------------------------------

export type RelocationKind = "known_folder" | "config_relocate" | "msix_move";

export type RelocationStatus =
  | "running"
  | "active"
  | "partial"
  | "interrupted"
  | "rolled_back"
  | "failed";

export interface RelocationRecordDto {
  record_id: string;
  relocation_kind: RelocationKind;
  adapter_id: string;
  display_name: string;
  source_path: string;
  target_path: string;
  moved_bytes: number;
  file_count: number;
  status: RelocationStatus;
  reversible: boolean;
  before_state_json: string;
  after_state_json?: string | null;
  config_backup_path?: string | null;
  note?: string | null;
  created_at_ms: number;
  updated_at_ms: number;
  rolled_back_at_ms?: number | null;
  can_rollback?: boolean;
}

export interface RelocationLedgerSummary {
  total_records: number;
  active_records: number;
  partial_records: number;
  interrupted_records: number;
  rolled_back_records: number;
  failed_records: number;
  total_moved_bytes: number;
}

export interface ListRelocationRecordsRequest {
  relocation_kind?: RelocationKind | null;
  adapter_id?: string | null;
  status?: RelocationStatus | null;
  limit?: number | null;
  offset?: number | null;
}

export interface RelocationRecordListDto {
  summary: RelocationLedgerSummary;
  total_count?: number;
  filtered_count?: number;
  has_more: boolean;
  recovered_interrupted_count: number;
  items: RelocationRecordDto[];
}

export interface RollbackRelocationRequest {
  record_id: string;
  move_data_back?: boolean | null;
  force_overwrite_modified?: boolean;
  task_id?: string | null;
}

export interface RollbackRelocationReportDto {
  record_id: string;
  relocation_kind: RelocationKind;
  previous_path: string;
  restored_from_path: string;
  moved_data_back: boolean;
  restored_files: number;
  restored_bytes: number;
  skipped_conflict_files: string[];
  remaining_at_redirected_files: string[];
  shell_notified: boolean;
  restored_config_files?: string[];
  removed_created_config_files?: string[];
  restored_env_vars?: string[];
  deleted_env_vars?: string[];
  broadcast_delivered?: boolean | null;
  warnings: string[];
  record: RelocationRecordDto;
}

export type ImArchiveAppKind =
  | "wechat_v3"
  | "wechat_v4"
  | "ntqq"
  | "qq_legacy";

export type ImArchiveBatchStatus =
  | "running"
  | "completed"
  | "partial"
  | "interrupted"
  | "cancelled"
  | "restored"
  | "partial_restored";

export type ImArchiveMediaCategory = "video" | "file" | "image";

export type ImArchiveEntryStatus =
  | "archived"
  | "failed"
  | "restored"
  | "restore_skipped_conflict"
  | "restore_failed";

export interface ImArchiveEntryDto {
  batch_id: string;
  rel_path: string;
  media_category: ImArchiveMediaCategory;
  orig_full_path: string;
  archive_full_path: string;
  file_size: number;
  physical_bytes: number;
  mtime_ms: number;
  sha256: string;
  status: ImArchiveEntryStatus;
  error_note?: string | null;
}

export interface ImArchiveBatchDto {
  batch_id: string;
  app_kind: ImArchiveAppKind;
  account_label: string;
  source_root: string;
  archive_root: string;
  min_age_days: number;
  status: ImArchiveBatchStatus;
  total_files: number;
  archived_files: number;
  restored_files: number;
  failed_files: number;
  archived_bytes: number;
  manifest_path: string;
  created_at_ms: number;
  updated_at_ms: number;
  restorable_files?: number;
  restorable_bytes?: number;
  restore_skipped_conflict_files?: number;
  restore_failed_files?: number;
  can_restore?: boolean;
  entries?: ImArchiveEntryDto[] | null;
}

export interface ImArchiveLedgerSummary {
  total_batches: number;
  restorable_batches: number;
  interrupted_batches: number;
  restored_batches: number;
  total_archived_files: number;
  total_restored_files: number;
  total_archived_bytes: number;
}

export interface ListImArchiveBatchesRequest {
  app_kind?: ImArchiveAppKind | null;
  status?: ImArchiveBatchStatus | null;
  batch_id?: string | null;
  include_entries?: boolean | null;
  limit?: number | null;
  offset?: number | null;
}

export interface ImArchiveBatchListDto {
  summary: ImArchiveLedgerSummary;
  total_count: number;
  filtered_count: number;
  has_more: boolean;
  recovered_interrupted_count: number;
  items: ImArchiveBatchDto[];
}

export interface DiscoverImColdMediaRequest {
  volume?: string | null;
  app_kind?: ImArchiveAppKind | null;
  min_age_days?: number | null;
  min_file_bytes?: number | null;
  categories?: ImArchiveMediaCategory[] | null;
  preferred_target_drive?: string | null;
  max_files_per_account?: number | null;
}

export interface ImColdMediaCandidateFileDto {
  rel_path: string;
  full_path: string;
  media_category: ImArchiveMediaCategory;
  month_ym?: string | null;
  file_size: number;
  physical_bytes: number;
  mtime_ms: number;
}

export interface ImColdMediaMonthBucketDto {
  month_ym: string;
  media_category: ImArchiveMediaCategory;
  file_count: number;
  total_logical_bytes: number;
  total_physical_bytes: number;
}

export interface ImColdMediaAccountDto {
  app_kind: ImArchiveAppKind;
  app_display_name: string;
  account_label: string;
  account_hash8: string;
  source_root: string;
  source_volume: string;
  probe_source?: string | null;
  min_age_days: number;
  min_file_bytes: number;
  total_candidate_files: number;
  total_logical_bytes: number;
  total_physical_bytes: number;
  skipped_forbidden_count: number;
  skipped_reparse_count: number;
  skipped_too_recent_count: number;
  skipped_too_small_count: number;
  skipped_category_count: number;
  month_buckets: ImColdMediaMonthBucketDto[];
  sample_files: ImColdMediaCandidateFileDto[];
  files_truncated: boolean;
  running_processes: RunningProcessInfoDto[];
  warnings: string[];
}

export interface ImColdMediaDiscoveryReportDto {
  min_age_days: number;
  min_file_bytes: number;
  categories: ImArchiveMediaCategory[];
  age_preset_days: number[];
  available_target_drives: TargetDriveOptionDto[];
  selected_target_drive?: string | null;
  total_accounts: number;
  total_candidate_files: number;
  total_logical_bytes: number;
  total_physical_bytes: number;
  transparency_notice: string;
  accounts: ImColdMediaAccountDto[];
  warnings: string[];
}

export interface RestoreImArchiveBatchRequest {
  batch_id: string;
  rel_paths?: string[] | null;
  remove_archive_copy_after_verify?: boolean;
  task_id?: string | null;
}

export interface RestoreImArchiveBatchReportDto {
  batch: ImArchiveBatchDto;
  targeted_files: number;
  restored_files: number;
  skipped_conflict_files: number;
  failed_files: number;
  restored_bytes: number;
  removed_archive_copies: number;
  commit_chunks_written: number;
  cancelled: boolean;
  warnings: string[];
}

// ---------------------------------------------------------------------------
// V1.7 E5.5a: VersionFamilyAdapter & AttributedData Drill-Down DTOs
// ---------------------------------------------------------------------------

export type VersionFamilyKind =
  | "jetbrains"
  | "electron_squirrel"
  | "im_browser"
  | "sdk_runtime";

export type VersionConfidence = "low" | "medium" | "high";

export type VersionProtectionSignal =
  | "highest_version"
  | "running_process"
  | "installed_inventory"
  | "shortcut_target"
  | "toolbox_history"
  | "visual_elements_manifest"
  | "rustup_settings"
  | "path_environment"
  | "recent_activity"
  | "rolling_channel";

export type VersionEntryDisposition = "protected_active" | "old_candidate";

export interface DiscoverVersionFamiliesRequest {
  volume: string;
  family_kinds?: VersionFamilyKind[] | null;
  min_bytes?: number | null;
  jetbrains_recent_protect_days?: number | null;
  sdk_recent_protect_days?: number | null;
}

export interface VersionMemberDto {
  path_hash: string;
  path: string;
  dir_name: string;
  version_label: string;
  allocated_bytes: number;
  logical_bytes: number;
  file_count: number;
  dir_count: number;
  latest_modified_ms: number;
  days_since_modified?: number | null;
  disposition: VersionEntryDisposition;
  protection_signals: VersionProtectionSignal[];
  protection_reasons: string[];
  default_selected: boolean;
  quarantine_only: boolean;
  requires_elevation: boolean;
  is_ignored: boolean;
}

export interface VersionFamilyDto {
  family_id: string;
  family_kind: VersionFamilyKind;
  family_kind_label: string;
  display_name: string;
  product_key: string;
  container_paths: string[];
  confidence: VersionConfidence;
  total_version_count: number;
  protected_version_count: number;
  reclaimable_version_count: number;
  total_allocated_bytes: number;
  reclaimable_allocated_bytes: number;
  default_selected_allocated_bytes: number;
  requires_elevation: boolean;
  members: VersionMemberDto[];
  warnings: string[];
}

export interface VersionFamilyDiscoveryReportDto {
  volume: string;
  scan_generation: number;
  now_unix_ms: number;
  families: VersionFamilyDto[];
  total_reclaimable_bytes: number;
  default_selected_bytes: number;
  skipped_single_version_families: number;
  skipped_below_min_bytes_count: number;
  skipped_protected_families: number;
  skipped_ignored_count: number;
  warnings: string[];
}

export type SoftwareAdapterKind =
  | "version_family"
  | "im_cold_media_archive"
  | "config_aware_relocate"
  | "onedrive_dehydrate"
  | "wof_in_place_compress";

export type AdapterCapabilityStatus = "available" | "degraded" | "blocked";

export interface InspectSoftwareAttributedDataRequest {
  volume: string;
  software_id: string;
  max_subdirs?: number | null;
}

export interface AttributedExtensionShareDto {
  extension: string;
  bytes: number;
  file_count: number;
  share_bps: number;
  label: string;
}

export interface AttributedSubdirAdapterMatchDto {
  adapter_kind: SoftwareAdapterKind;
  adapter_id: string;
  recipe_kind: RecipeKind;
  label: string;
  detail: string;
  can_launch_plan: boolean;
  plan_options: Record<string, unknown>;
  blocked_reason?: string | null;
}

export interface AttributedSubdirCandidateDto {
  path_hash: string;
  full_path: string;
  parent_attributed_root: string;
  relative_path: string;
  name: string;
  depth_from_root: number;
  allocated_bytes: number;
  logical_bytes: number;
  file_count: number;
  dir_count: number;
  extensions_top: AttributedExtensionShareDto[];
  latest_modified_ms: number;
  last_modified_days_ago?: number | null;
  is_reparse_point: boolean;
  reparse_tag?: number | null;
  reparse_tag_label?: string | null;
  risk_state: RiskState;
  matched_adapter?: AttributedSubdirAdapterMatchDto | null;
}

export interface SoftwareAdapterCapabilityDto {
  adapter_kind: SoftwareAdapterKind;
  adapter_id: string;
  title: string;
  recipe_kind: RecipeKind;
  status: AdapterCapabilityStatus;
  is_executable: boolean;
  candidate_bytes: number;
  candidate_count: number;
  reason: string;
  matched_paths: string[];
}

export interface SoftwareAdapterMetadataDto {
  software_id: string;
  display_name: string;
  capabilities: SoftwareAdapterCapabilityDto[];
  executable_adapter_count: number;
  summary: string;
}

export interface SoftwareAttributedDataInspectionDto {
  volume: string;
  scan_generation: number;
  software_id: string;
  display_name: string;
  publisher?: string | null;
  category: RuleCategory;
  total_attributed_bytes: number;
  attributed_root_count: number;
  attributed_roots: string[];
  subdirs: AttributedSubdirCandidateDto[];
  adapter_metadata: SoftwareAdapterMetadataDto;
  warnings: string[];
}

export type MsixCapabilityStatus =
  | "ready_elevated_same_user"
  | "requires_same_user_elevation"
  | "blocked_cross_account_or_service"
  | "blocked_by_unpackaged_identity";

export type MsixSignatureKind =
  | "none"
  | "developer"
  | "enterprise"
  | "store"
  | "system"
  | "unknown";

export interface ProbeMsixRelocationRequest {
  volume?: string | null;
  probe_with_elevation?: boolean;
}

export interface MsixPackageVolumeInfo {
  name: string;
  mount_point: string;
  volume_letter: string;
  package_store_path: string;
  is_system_volume: boolean;
  is_offline: boolean;
  supports_hard_links: boolean;
  is_registered_package_volume: boolean;
  is_ntfs_local_fixed: boolean;
  total_bytes?: number | null;
  free_bytes?: number | null;
}

export interface MsixMovablePackageInfo {
  package_full_name: string;
  package_name: string;
  package_family_name: string;
  display_name: string;
  publisher_display_name?: string | null;
  install_location?: string | null;
  current_volume?: string | null;
  current_volume_name?: string | null;
  signature_kind: MsixSignatureKind;
  estimated_bytes: number;
  is_on_system_volume: boolean;
}

export interface MsixRelocationProbeDto {
  capability_status: MsixCapabilityStatus;
  capability_reason: string;
  can_execute_native_move: boolean;
  fallback_settings_uri: string;
  fallback_guidance: string;
  backend_kind: BackendKind;
  helper_connected: boolean;
  helper_same_user_elevated: boolean;
  volumes: MsixPackageVolumeInfo[];
  movable_packages: MsixMovablePackageInfo[];
  filtered_out_count: number;
  hresult_code?: number | null;
  warnings: string[];
}

// ---------------------------------------------------------------------------
// V1.7 E5.2a & E5.2b: OneDrive Dehydration & Known Folder Redirection DTOs
// ---------------------------------------------------------------------------

export type OneDriveAccountKind = "personal" | "business" | "unknown";

export interface OneDriveSyncRootInfoDto {
  path: string;
  canonical_path: string;
  account_kind: OneDriveAccountKind;
  label: string;
  source: string;
  is_active_cloud_sync_root: boolean;
  sync_root_file_id?: number | null;
  provider_name?: string | null;
}

export interface OneDriveCandidateFileDto {
  path: string;
  parent_dir: string;
  sync_root_path: string;
  own_allocated_bytes: number;
  logical_bytes: number;
  modified_time_ms: number;
  age_days?: number | null;
  is_pinned: boolean;
  default_selected: boolean;
}

export interface OneDriveCandidateFolderGroupDto {
  folder_path: string;
  sync_root_path: string;
  file_count: number;
  allocated_bytes: number;
  default_selected_file_count: number;
  default_selected_bytes: number;
  pinned_file_count: number;
  pinned_bytes: number;
  oldest_mtime_ms?: number | null;
  newest_mtime_ms?: number | null;
  files: OneDriveCandidateFileDto[];
}

export interface DiscoverOneDriveCandidatesRequest {
  volume: string;
  min_file_bytes?: number | null;
  min_age_days?: number | null;
  include_pinned?: boolean | null;
}

export interface OneDriveCandidatesReportDto {
  volume: string;
  scan_generation: number;
  now_unix_ms: number;
  min_file_bytes: number;
  min_age_days: number;
  include_pinned: boolean;
  sync_roots: OneDriveSyncRootInfoDto[];
  active_roots_on_volume: number;
  folder_groups: OneDriveCandidateFolderGroupDto[];
  total_candidate_files: number;
  total_candidate_bytes: number;
  default_selected_files: number;
  default_selected_bytes: number;
  pinned_files: number;
  pinned_bytes: number;
  skipped_ignored_files: number;
  skipped_below_min_bytes: number;
  skipped_cloud_placeholder: number;
  skipped_risky_extension: number;
  skipped_encrypted_or_system: number;
  skipped_reparse_surrogate: number;
  skipped_not_in_active_sync_root: number;
  skipped_hardlink_duplicate: number;
  warnings: string[];
}

export type KnownFolderId =
  | "downloads"
  | "documents"
  | "desktop"
  | "pictures"
  | "videos"
  | "music";

export type KnownFolderRedirectMode = "move_existing_data" | "redirect_only";

export interface KnownFolderRedirectionCapsDto {
  raw_bits: number;
  redirectable: boolean;
  deny_policy_redirected: boolean;
  deny_policy: boolean;
  deny_permissions: boolean;
  deny_other: boolean;
}

export interface ProbeKnownFoldersRequest {
  volume?: string | null;
}

export interface KnownFolderProbeItemDto {
  folder_id: KnownFolderId;
  adapter_id: string;
  display_name: string;
  current_path?: string | null;
  current_volume?: string | null;
  is_on_system_drive: boolean;
  exists_on_disk: boolean;
  capabilities: KnownFolderRedirectionCapsDto;
  managed_by_onedrive: boolean;
  can_redirect: boolean;
  block_code?: string | null;
  block_reason?: string | null;
  requires_app_compat_confirmation: boolean;
  is_top_recommended: boolean;
  nested_known_subfolders: KnownFolderId[];
  scanned_allocated_bytes?: number | null;
  scanned_file_count?: number | null;
}

export interface KnownFoldersProbeReportDto {
  system_drive: string;
  folders: KnownFolderProbeItemDto[];
  onedrive_kfm_blocked_count: number;
  policy_denied_count: number;
  redirectable_count: number;
}

// ---------------------------------------------------------------------------
// V1.8 Space Autopilot & Uninstall Residue SQLite Ledger DTOs (E6.1a, Spec 10 §3.2)
// ---------------------------------------------------------------------------

export type UninstallInstallKind = "win32" | "appx";

export type UninstallLaunchMethod = "ms_settings" | "validated_uninstaller";

export type UninstallSessionStatus =
  | "waiting_uninstall"
  | "still_installed"
  | "residue_ready"
  | "reclaimed"
  | "no_residue"
  | "dismissed";

export interface UninstallSessionRecordDto {
  session_id: string;
  software_id: string;
  display_name: string;
  publisher?: string | null;
  install_kind: UninstallInstallKind;
  registry_key?: string | null;
  package_family_name?: string | null;
  launch_method: UninstallLaunchMethod;
  status: UninstallSessionStatus;
  before_paths_json: string;
  before_total_bytes: number;
  residue_json?: string | null;
  reclaimed_bytes: number;
  created_at_ms: number;
  updated_at_ms: number;
}

export type UninstallerRejectCode =
  | "not_win32"
  | "confirmation_required"
  | "empty_or_too_long"
  | "control_char_or_metachar"
  | "unc_path_forbidden"
  | "env_var_injection_forbidden"
  | "forbidden_host_executable"
  | "silent_switch_forbidden"
  | "invalid_msi_exec_syntax"
  | "invalid_executable_path"
  | "outside_allowed_app_roots"
  | "blacklist_blocked"
  | "reparse_point_forbidden"
  | "executable_not_found_on_disk"
  | "invalid_arguments";

export interface UninstallerRejectionDto {
  code: UninstallerRejectCode;
  reason: string;
}

export interface BeginUninstallWatchRequest {
  volume?: string | null;
  software_id: string;
  launch_method?: UninstallLaunchMethod | null;
  confirm_launch_official_uninstaller?: boolean;
}

export interface BeginUninstallWatchResponseDto {
  session: UninstallSessionRecordDto;
  launch_method: UninstallLaunchMethod;
  launched_target: string;
  downgraded_from_validated: boolean;
  downgrade_reason?: UninstallerRejectionDto | null;
  before_paths: string[];
  before_total_bytes: number;
  audit_log_id: number;
}

export interface ScanUninstallResidueRequest {
  session_id: string;
}

export type ResidueScanStatus =
  | "still_installed"
  | "residue_ready"
  | "no_residue";

export type ResidueConfidence = "protected" | "medium" | "high";

export type ResidueContainerKind =
  | "install_location"
  | "local_app_data"
  | "roaming_app_data"
  | "local_low_app_data"
  | "program_data"
  | "program_files"
  | "personal_library"
  | "appx_packages"
  | "other";

export type UninstallResidueDisposition =
  | "quarantine_only"
  | "protected_read_only"
  | "blocked";

export interface UninstallVerificationResultDto {
  is_uninstalled: boolean;
  still_present_match?: { kind: string; value?: string } | null;
  checked_uninstall_count: number;
  checked_appx_count: number;
  reason: string;
}

export interface SharedVendorProtectionDto {
  path: string;
  conflicting_software_ids: string[];
  conflicting_display_names: string[];
  reason: string;
}

export interface BlockedResiduePathDto {
  path: string;
  reason: string;
}

export interface ReviewedUninstallResidueCandidateDto {
  path: string;
  normalized_path: string;
  volume?: string | null;
  container: ResidueContainerKind;
  confidence: ResidueConfidence;
  disposition: UninstallResidueDisposition;
  selectable: boolean;
  default_selected: boolean;
  requires_manual_review: boolean;
  manual_review_reason?: string | null;
  read_only_guidance?: string | null;
  size_bytes: number;
  file_count: number;
  is_empty_dir: boolean;
  has_executables: boolean;
  executable_count: number;
  has_personal_documents: boolean;
  personal_doc_extensions: string[];
  stats_truncated: boolean;
  is_locked: boolean;
  lock_check_truncated: boolean;
  locking_processes: LockingProcessDto[];
  requires_elevation: boolean;
  quarantine_only: boolean;
  reason: string;
}

export interface ScanUninstallResidueResponseDto {
  session: UninstallSessionRecordDto;
  status: ResidueScanStatus;
  verification: UninstallVerificationResultDto;
  candidates: ReviewedUninstallResidueCandidateDto[];
  protected_shared_paths: SharedVendorProtectionDto[];
  blocked_paths: BlockedResiduePathDto[];
  removed_by_uninstaller_paths: string[];
  total_selectable_bytes: number;
  default_selected_bytes: number;
  summary: string;
}

export interface ListUninstallSessionsRequest {
  status?: UninstallSessionStatus | null;
  active_only?: boolean;
  limit?: number | null;
  offset?: number | null;
}

export interface UninstallSessionListDto {
  items: UninstallSessionRecordDto[];
  total_count: number;
  active_count: number;
}

export interface DismissUninstallSessionRequest {
  session_id: string;
}

// ---------------------------------------------------------------------------
// V1.8 E6.3b: Duplicate File Discovery & Quarantine-Only Reclamation DTOs
// ---------------------------------------------------------------------------

export type DuplicateDispositionMode = "quarantine_only";

export type DuplicateRetentionPolicy =
  | "keep_oldest"
  | "keep_newest"
  | "keep_shortest_path"
  | "keep_outside_downloads"
  | "manual";

export interface DiscoverDuplicateFilesRequest {
  volume: string;
  scope_path?: string | null;
  min_file_bytes?: number | null;
  max_groups?: number | null;
  retention_policy?: DuplicateRetentionPolicy | null;
  task_id?: string | null;
}

export interface DuplicateFileEntryDto {
  node_id: number;
  path: string;
  normalized_path: string;
  parent_dir: string;
  file_name: string;
  logical_bytes: number;
  own_allocated_bytes: number;
  modified_time_ms: number;
  frn?: number | null;
  volume_serial?: number | null;
  hard_link_count: number;
  is_primary: boolean;
  selected_for_quarantine: boolean;
  retention_reason?: string | null;
}

export interface DuplicateGroupDto {
  group_id: string;
  sha256: string;
  partial_hash_xxh3: number;
  logical_bytes: number;
  total_physical_bytes: number;
  wasted_physical_bytes: number;
  selected_reclaimable_bytes: number;
  retention_policy: DuplicateRetentionPolicy;
  primary_path: string;
  disposition_mode: DuplicateDispositionMode;
  members: DuplicateFileEntryDto[];
}

export interface DuplicateDiscoveryStatsDto {
  total_files_scanned: number;
  skipped_below_min_size: number;
  already_hardlinked_skipped: number;
  skipped_cloud_or_reparse: number;
  skipped_excluded: number;
  stage1_candidate_files: number;
  stage1_size_buckets: number;
  stage2_candidate_files: number;
  stage2_partial_groups: number;
  stage3_full_hashed_files: number;
  total_bytes_hashed: number;
  skipped_inaccessible: number;
  skipped_mutated: number;
}

export interface DuplicateDiscoveryReportDto {
  discovery_id: string;
  volume: string;
  scan_generation: number;
  scope_path: string;
  effective_min_file_bytes: number;
  effective_max_groups: number;
  retention_policy: DuplicateRetentionPolicy;
  disposition_mode: DuplicateDispositionMode;
  hardlink_merge_allowed: boolean;
  total_groups_found: number;
  truncated_groups_count: number;
  total_wasted_physical_bytes: number;
  returned_wasted_physical_bytes: number;
  selected_reclaimable_bytes: number;
  stats: DuplicateDiscoveryStatsDto;
  groups: DuplicateGroupDto[];
}

export type UsnAdvisoryActionTaken =
  | "snoozed"
  | "applied"
  | "dismissed"
  | "muted";

export type UsnAdvisorySnoozePreset = "6h" | "24h" | "7d";

export type UsnAdvisoryActionKind =
  | "recipe"
  | "inspect_directory"
  | "read_only_guidance";

export type UsnAdvisoryFollowUpAction =
  | "preview_recipe"
  | "inspect_in_explorer"
  | "read_only_guidance";

export type UsnAdvisoryPriority = "normal" | "high";

export type UsnAdvisoryEscalationReason =
  | "delta_surge_exceeded"
  | "low_volume_free_space"
  | "delta_and_low_free_space";

export type UsnAdvisoryMatchSource =
  | "safe_rule"
  | "docker_wsl"
  | "one_drive_sync_root"
  | "known_folder"
  | "config_relocate_adapter"
  | "im_cold_media"
  | "system_blacklist"
  | "unknown_directory";

export type UsnAdvisoryJumpTargetKind =
  | "inspector_recipe_preflight"
  | "explorer_directory_inspect"
  | "read_only_guidance";

export interface UsnAdvisoryCooldownDto {
  cooldown_key: string;
  volume: string;
  path_prefix: string;
  suggested_recipe_kind: string;
  action_taken: UsnAdvisoryActionTaken;
  cooldown_until_ms: number;
  baseline_delta_bytes: number;
  updated_at_ms: number;
  is_muted?: boolean;
}

export interface UsnAdvisoryCooldownItemDto {
  cooldown_key: string;
  volume: string;
  path_prefix: string;
  suggested_recipe_kind: string;
  action_taken: UsnAdvisoryActionTaken;
  cooldown_until_ms: number;
  baseline_delta_bytes: number;
  updated_at_ms: number;
  is_muted: boolean;
}

export interface UsnGovernanceAdvisoryDto {
  advisory_id: string;
  cooldown_key: string;
  alert_id: string;
  volume: string;
  window_kind: SurgeWindowKind;
  detected_at_ms: number;
  volume_free_bytes: number;
  contributor_path: string;
  matched_prefix: string;
  delta_bytes: number;
  action_kind: UsnAdvisoryActionKind;
  suggested_recipe_kind?: RecipeKind | null;
  cooldown_recipe_key: string;
  follow_up_actions: UsnAdvisoryFollowUpAction[];
  match_source: UsnAdvisoryMatchSource;
  priority: UsnAdvisoryPriority;
  is_escalated: boolean;
  escalation_reason?: UsnAdvisoryEscalationReason | null;
  title: string;
  summary: string;
  safety_note: string;
  read_only_advisory: boolean;
  rule_id?: string | null;
  rule_name?: string | null;
  rule_category?: RuleCategory | null;
  software_id?: string | null;
  software_name?: string | null;
  config_adapter_id?: string | null;
  known_folder_id?: KnownFolderId | null;
  im_app_kind?: ImArchiveAppKind | null;
  onedrive_sync_root?: string | null;
}

export interface UsnAdvisorySuppressionCountsDto {
  suppressed_by_self_mutation: number;
  suppressed_by_cooldown: number;
  suppressed_by_mute: number;
  escalated_over_cooldown: number;
  skipped_non_positive_delta: number;
}

export interface ListUsnGovernanceAdvisoriesRequest {
  volume?: string | null;
  include_cooldowns?: boolean;
}

export interface UsnGovernanceAdvisoryListDto {
  evaluated_at_ms: number;
  sentinel_connected: boolean;
  telemetry_error?: string | null;
  active_alert_count: number;
  advisories: UsnGovernanceAdvisoryDto[];
  suppression_counts: UsnAdvisorySuppressionCountsDto;
  active_cooldown_count: number;
  muted_path_count: number;
  muted_paths: UsnAdvisoryCooldownItemDto[];
  active_cooldowns: UsnAdvisoryCooldownItemDto[];
  read_only_advisory_only: boolean;
}

export interface SnoozeUsnAdvisoryRequest {
  volume: string;
  path_prefix: string;
  suggested_recipe_kind: string;
  preset?: UsnAdvisorySnoozePreset | null;
  action_taken?: UsnAdvisoryActionTaken | null;
  baseline_delta_bytes?: number;
}

export interface MuteUsnAdvisoryPathRequest {
  volume: string;
  path_prefix: string;
  suggested_recipe_kind?: string | null;
  baseline_delta_bytes?: number;
}

export interface UnmuteUsnAdvisoryPathRequest {
  cooldown_key?: string | null;
  volume?: string | null;
  path_prefix?: string | null;
  suggested_recipe_kind?: string | null;
}

export interface UnmuteUsnAdvisoryPathResponseDto {
  removed: boolean;
  cooldown_key: string;
}

export interface SurgeAdvisoryNotificationSummaryDto {
  advisory_id: string;
  cooldown_key: string;
  alert_id: string;
  volume: string;
  contributor_path: string;
  matched_prefix: string;
  delta_bytes: number;
  action_kind: UsnAdvisoryActionKind;
  suggested_recipe_kind?: RecipeKind | null;
  cooldown_recipe_key: string;
  follow_up_actions: UsnAdvisoryFollowUpAction[];
  jump_target: UsnAdvisoryJumpTargetKind;
  priority: UsnAdvisoryPriority;
  is_escalated: boolean;
  escalation_reason?: UsnAdvisoryEscalationReason | null;
  action_label: string;
  title: string;
  summary: string;
  read_only_advisory: boolean;
}

export interface SentinelSurgeCheckEventDto {
  checked_at_ms: number;
  active_alert_count: number;
  advisory_summaries: SurgeAdvisoryNotificationSummaryDto[];
}

export type AutopilotScheduleKind =
  | "safe_cache"
  | "dormant_high_conf"
  | "onedrive_dehydrate"
  | "playbook_preflight";

export type AutopilotScheduleMode = "preflight_only" | "auto_execute";

export interface AutopilotScheduleRecordDto {
  schedule_id: string;
  name: string;
  volume: string;
  schedule_kind: AutopilotScheduleKind;
  playbook_id?: string | null;
  mode: AutopilotScheduleMode;
  enabled: boolean;
  interval_hours: number;
  max_reclaim_bytes: number;
  max_items: number;
  config_json: string;
  policy_fingerprint: string;
  os_task_registered: boolean;
  last_run_at_ms?: number | null;
  next_run_at_ms?: number | null;
  created_at_ms: number;
  updated_at_ms: number;
}

export type AutopilotRunTriggerSource =
  | "desktop_scheduler"
  | "cli_headless"
  | "manual_test";

export type AutopilotRunMode = "dry_run" | "auto_execute";

export type AutopilotRunStatus =
  | "running"
  | "succeeded"
  | "partial"
  | "blocked"
  | "failed"
  | "skipped_cooldown"
  | "interrupted";

export interface AutopilotRunRecordDto {
  run_id: string;
  schedule_id?: string | null;
  trigger_source: AutopilotRunTriggerSource;
  mode: AutopilotRunMode;
  status: AutopilotRunStatus;
  candidates_found: number;
  items_processed: number;
  reclaimed_bytes: number;
  cross_volume_moved_bytes: number;
  same_volume_staged_bytes: number;
  pending_async_bytes: number;
  summary: string;
  report_json?: string | null;
  started_at_ms: number;
  finished_at_ms?: number | null;
}

export interface AutopilotLedgerSummaryDto {
  total_schedules: number;
  enabled_schedules: number;
  total_runs: number;
  succeeded_runs: number;
  partial_runs: number;
  blocked_runs: number;
  failed_runs: number;
  interrupted_runs: number;
  total_reclaimed_bytes: number;
}

// ---------------------------------------------------------------------------
// V1.8 E6.5b: Controlled Autopilot Schedules, Runs & Opt-in OS Task Scheduler
// ---------------------------------------------------------------------------

export interface AutopilotScheduleConfigDto {
  categories?: string[];
  quarantine_volume?: string | null;
  ecosystems?: string[];
  min_dormant_days?: number | null;
  min_age_days?: number | null;
  min_file_bytes?: number | null;
  include_pinned?: boolean;
}

export interface AutopilotScheduleItemDto extends AutopilotScheduleRecordDto {
  config: AutopilotScheduleConfigDto;
  os_task_path: string;
  cli_dry_run_command: string;
  cli_apply_command?: string | null;
}

export interface ListAutopilotSchedulesRequest {
  volume?: string | null;
  enabled_only?: boolean;
}

export interface AutopilotScheduleListDto {
  schedules: AutopilotScheduleItemDto[];
  summary: AutopilotLedgerSummaryDto;
  cli_available: boolean;
  cli_exe_path?: string | null;
  task_scheduler_supported: boolean;
  preflight_cli_example: string;
}

export interface SaveAutopilotScheduleRequest {
  schedule_id?: string | null;
  name: string;
  volume: string;
  schedule_kind: AutopilotScheduleKind;
  playbook_id?: string | null;
  mode?: AutopilotScheduleMode;
  confirm_autopilot_auto_execute?: boolean;
  enabled?: boolean;
  interval_hours?: number;
  max_reclaim_bytes?: number;
  max_items?: number;
  config?: AutopilotScheduleConfigDto;
}

export interface DeleteAutopilotScheduleResponseDto {
  schedule_id: string;
  deleted: boolean;
  os_task_removed: boolean;
}

export interface RunAutopilotScheduleNowRequest {
  schedule_id: string;
  requested_mode?: AutopilotRunMode | null;
  confirm_policy_hash?: string | null;
}

export interface AutopilotApprovedItemDto {
  candidate_id: string;
  path: string;
  canonical_path: string;
  size_bytes: number;
  kind: string;
}

export interface AutopilotSkippedItemDto {
  candidate_id: string;
  path: string;
  size_bytes: number;
  reason: Record<string, unknown>;
}

export interface AutopilotEvaluationReportDto {
  schedule_id: string;
  schedule_kind: AutopilotScheduleKind;
  volume: string;
  policy_fingerprint: string;
  requested_mode: AutopilotRunMode;
  effective_mode: AutopilotRunMode;
  status: AutopilotRunStatus;
  downgraded_to_preflight: boolean;
  block_reason?: Record<string, unknown> | null;
  quarantine_target_volume?: string | null;
  required_quarantine_free_bytes: number;
  available_quarantine_free_bytes?: number | null;
  candidates_evaluated: number;
  approved_candidates: AutopilotApprovedItemDto[];
  skipped_candidates: AutopilotSkippedItemDto[];
  total_approved_bytes: number;
  circuit_breaker_hit: boolean;
  summary: string;
}

export interface AutopilotRunExecutionDto {
  run: AutopilotRunRecordDto;
  evaluation: AutopilotEvaluationReportDto;
  executed_items: number;
  failed_items: number;
  warnings: string[];
}

export interface ListAutopilotRunsRequest {
  schedule_id?: string | null;
  trigger_source?: AutopilotRunTriggerSource | null;
  mode?: AutopilotRunMode | null;
  status?: AutopilotRunStatus | null;
  limit?: number | null;
  offset?: number | null;
}

export interface AutopilotRunListDto {
  items: AutopilotRunRecordDto[];
  summary: AutopilotLedgerSummaryDto;
  total_count: number;
  has_more: boolean;
}

export interface SyncAutopilotOsTaskRequest {
  schedule_id: string;
  register: boolean;
}

export interface SyncAutopilotOsTaskResponseDto {
  schedule: AutopilotScheduleItemDto;
  os_task_path: string;
  registered: boolean;
  command_preview: string;
  run_level: string;
}

export interface AutopilotScheduledRunEventDto {
  checked_at_ms: number;
  executed_count: number;
  runs: AutopilotRunRecordDto[];
}

// ---------------------------------------------------------------------------
// V1.8 E6.6b: Custom YAML Playbooks
// ---------------------------------------------------------------------------

export type PlaybookRecipeKind =
  | "software_safe_cache"
  | "dormant_project_artifacts"
  | "docker_wsl_slim"
  | "wof_in_place_compress"
  | "onedrive_dehydrate"
  | "im_cold_media_archive"
  | "version_family_quarantine"
  | "duplicate_quarantine";

export interface UserPlaybookStepDto {
  step_id: string;
  recipe_kind: PlaybookRecipeKind;
  enabled_by_default?: boolean;
  params?: Record<string, unknown>;
}

export interface UserPlaybookDefinitionDto {
  schema_version: number;
  id: string;
  name: string;
  description?: string;
  target_volume?: string | null;
  steps: UserPlaybookStepDto[];
}

export interface UserPlaybookEntryDto {
  id: string;
  name: string;
  description: string;
  target_volume?: string | null;
  step_count: number;
  file_name: string;
  file_path: string;
  raw_yaml: string;
  redacted_export_yaml: string;
  definition: UserPlaybookDefinitionDto;
}

export interface PlaybookParseWarningDto {
  file_name: string;
  reason: string;
}

export interface UserPlaybookListDto {
  playbooks_dir: string;
  playbooks: UserPlaybookEntryDto[];
  parse_warnings: PlaybookParseWarningDto[];
  allowed_recipes: string[];
}

export interface SaveUserPlaybookRequest {
  definition?: UserPlaybookDefinitionDto | null;
  raw_yaml?: string | null;
  overwrite?: boolean | null;
}

export interface DeleteUserPlaybookResultDto {
  deleted_id: string;
  file_name: string;
  file_path: string;
}

export interface PreviewUserPlaybookRequest {
  playbook_id: string;
  volume?: string | null;
  quarantine_policy?: QuarantineModePolicy | null;
}

// ---------------------------------------------------------------------------
// V2.0 Self-Update (GitHub Releases) DTOs
// ---------------------------------------------------------------------------

export type AppUpdateAssetKind = "portable_zip" | "checksums" | "other";

export interface AppUpdateAssetSummaryDto {
  name: string;
  size_bytes: number;
  download_url: string;
  kind: AppUpdateAssetKind;
}

export type AppUpdateCheckStatus =
  | "up_to_date"
  | "update_available"
  | "skipped"
  | "error";

export interface AppUpdateCheckRequest {
  force?: boolean;
  include_prerelease?: boolean | null;
}

export interface AppUpdateCheckResultDto {
  status: AppUpdateCheckStatus;
  current_version: string;
  latest_version?: string | null;
  release_tag?: string | null;
  release_name?: string | null;
  release_url?: string | null;
  published_at?: string | null;
  prerelease: boolean;
  release_notes?: string | null;
  assets: AppUpdateAssetSummaryDto[];
  checked_at: number;
  from_cache: boolean;
  skipped_version?: string | null;
  error_message?: string | null;
  repo_url: string;
}

export type AppInstallKind = "portable" | "dev" | "read_only" | "unsupported";

export type AppUpdateDownloadPhase =
  | "idle"
  | "downloading"
  | "verifying"
  | "ready"
  | "installing"
  | "error"
  | "cancelled";

export interface AppUpdateDownloadStateDto {
  revision: number;
  phase: AppUpdateDownloadPhase;
  install_kind: AppInstallKind;
  can_auto_install: boolean;
  unsupported_reason?: string | null;
  target_version?: string | null;
  release_tag?: string | null;
  asset_name?: string | null;
  downloaded_bytes: number;
  total_bytes?: number | null;
  bytes_per_second: number;
  sha256_expected?: string | null;
  sha256_actual?: string | null;
  verified: boolean;
  downloaded_file_path?: string | null;
  error_message?: string | null;
  updated_at: number;
}

export interface AppUpdateInstallRequest {
  confirmed_active_tasks?: boolean;
}

export interface AppUpdateInstallResultDto {
  started: boolean;
  should_exit: boolean;
  helper_pid?: number | null;
  error?: string | null;
}
