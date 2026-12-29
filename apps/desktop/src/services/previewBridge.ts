import { formatBytes } from "./format";
import type {
  ActionDryRunPlanDto,
  ActionExecutionResultDto,
  ActionPlan,
  AppBootstrapDto,
  ApplyEnvRedirectParams,
  AuditLogEntryDto,
  AuditLogListDto,
  BatchCleanMode,
  BatchCleanProgressEvent,
  BatchEnvRedirectItemInput,
  BatchEnvRedirectItemResultDto,
  BatchEnvRedirectResultDto,
  BatchPurgeReportDto,
  BatchQuarantineRestoreReportDto,
  BatchSafeCleanPlanDto,
  BatchSafeCleanRequest,
  BatchSafeCleanResultDto,
  BreadcrumbItemDto,
  DataDirOpenTarget,
  DefaultScanMode,
  DirectoryProfileDto,
  DiscoverDormantProjectsRequest,
  DiscoverImColdMediaRequest,
  DiscoverVersionFamiliesRequest,
  DockerWslProbeReport,
  DormantArtifactItemDto,
  DormantProjectsReportDto,
  EnvMigrationMode,
  ConfigRelocationProbeReportDto,
  EnvRedirectApplyResultDto,
  EnvRedirectItemDto,
  EnvRedirectListDto,
  EnvRedirectRevertResultDto,
  ImArchiveBatchDto,
  ImArchiveBatchListDto,
  ImArchiveEntryDto,
  ImArchiveLedgerSummary,
  ImArchiveMediaCategory,
  ImColdMediaDiscoveryReportDto,
  InspectSoftwareAttributedDataRequest,
  KnownFolderId,
  KnownFolderRedirectMode,
  ListImArchiveBatchesRequest,
  ListRelocationRecordsRequest,
  ProbeConfigRelocationsRequest,
  RelocationLedgerSummary,
  RelocationRecordDto,
  RelocationRecordListDto,
  RestoreImArchiveBatchReportDto,
  RestoreImArchiveBatchRequest,
  RollbackRelocationReportDto,
  RollbackRelocationRequest,
  SoftwareAttributedDataInspectionDto,
  VersionFamilyDiscoveryReportDto,
  EstimateWofCompressionRequest,
  ExecuteSoftwarePlanRequest,
  ExplorerChildrenParams,
  ExplorerChildrenResponse,
  ExplorerRiskFilter,
  ExplorerRowDto,
  GovernanceOverviewDto,
  HelperStatus,
  HomeOverviewDto,
  IgnoredPathEntryDto,
  InspectRemediationParams,
  InterruptedJunctionTaskDto,
  JunctionEntryDto,
  JunctionListDto,
  JunctionRecoveryResultDto,
  JunctionRestoreReportDto,
  LargeFileExtensionGroup,
  LargeFileItemDto,
  LargeFilesParams,
  LargeFilesResponse,
  ListAuditLogsParams,
  ListJunctionEntriesParams,
  ListQuarantineItemsParams,
  ListWofBatchesRequest,
  NodeProfileParams,
  OperationProgressEventDto,
  PathHashHex,
  PlanLifecycleState,
  PlanReceipt,
  PlanStep,
  PreviewSoftwarePlanRequest,
  ProjectEcosystem,
  PurgeFailureDto,
  PurgeItemReportDto,
  QuarantineBatchPurgeMode,
  QuarantineItemDto,
  QuarantineListDto,
  QuarantineLocationMode,
  QuarantineModePolicy,
  QuarantineRestoreReportDto,
  RecoveryStrategy,
  RemediationActionOptionDto,
  RemediationActionRequest,
  RemediationInspectionDto,
  RuleCategory,
  SaveSnapshotReportDto,
  ScanSessionDto,
  ScanVolumeParams,
  SearchExplorerNodesParams,
  SearchNodesResponse,
  SentinelServiceStatusDto,
  SnapshotMeta,
  SnapshotPreviewDirDto,
  SoftwareAggregationParams,
  SoftwareAggregationResponse,
  SoftwareAttributionDto,
  SoftwareCategorySummaryDto,
  SoftwareSortBy,
  SoftwareUsageGroupDto,
  StepReceipt,
  ThemeMode,
  TreemapResponse,
  TreemapTileDto,
  TreemapTilesParams,
  UndoWofBatchRequest,
  UndoWofBatchResultDto,
  UpdateUserPreferencesRequest,
  UserPreferencesDto,
  UserRuleItemDto,
  UserRuleListDto,
  UserRuleMutationResultDto,
  UsnSurgeAlert,
  UsnTelemetrySnapshot,
  VolumeDriveInfo,
  WindowBoundsConfig,
  WofAlgorithm,
  WofBatchItemDto,
  WofBatchListDto,
  WofCompressionEstimateDto,
  WofLedgerSummary,
  MsixRelocationProbeDto,
  ProbeMsixRelocationRequest,
  DiscoverOneDriveCandidatesRequest,
  OneDriveCandidatesReportDto,
  ProbeKnownFoldersRequest,
  KnownFoldersProbeReportDto,
  BeginUninstallWatchRequest,
  BeginUninstallWatchResponseDto,
  ScanUninstallResidueRequest,
  ScanUninstallResidueResponseDto,
  ReviewedUninstallResidueCandidateDto,
  ListUninstallSessionsRequest,
  UninstallSessionListDto,
  DismissUninstallSessionRequest,
  UninstallSessionRecordDto,
  DiscoverDuplicateFilesRequest,
  DuplicateDiscoveryReportDto,
  DuplicateGroupDto,
  DuplicateRetentionPolicy,
  ListUsnGovernanceAdvisoriesRequest,
  UsnGovernanceAdvisoryListDto,
  UsnGovernanceAdvisoryDto,
  SnoozeUsnAdvisoryRequest,
  MuteUsnAdvisoryPathRequest,
  UnmuteUsnAdvisoryPathRequest,
  UnmuteUsnAdvisoryPathResponseDto,
  UsnAdvisoryCooldownItemDto,
  ListAutopilotSchedulesRequest,
  AutopilotScheduleListDto,
  SaveAutopilotScheduleRequest,
  AutopilotScheduleItemDto,
  DeleteAutopilotScheduleResponseDto,
  RunAutopilotScheduleNowRequest,
  AutopilotRunExecutionDto,
  ListAutopilotRunsRequest,
  AutopilotRunListDto,
  SyncAutopilotOsTaskRequest,
  SyncAutopilotOsTaskResponseDto,
  AutopilotRunRecordDto,
  UserPlaybookListDto,
  SaveUserPlaybookRequest,
  UserPlaybookEntryDto,
  DeleteUserPlaybookResultDto,
  PreviewUserPlaybookRequest,
  UserPlaybookDefinitionDto,
} from "../types/ipc";
import { DesktopCommandError, type DesktopBridge } from "./bridge";
import { deriveRecommendedPlanHint } from "./softwarePlanHints";
import { RULE_CATEGORY_LABELS, RULE_CATEGORY_ORDER } from "./format";
import {
  isPathIgnoredBySet,
  isPureDriveRoot,
  normalizeIgnorePathKey,
} from "./rowActions";

const MIB = 1024 * 1024;
const GIB = 1024 * 1024 * 1024;
const DAY_MS = 24 * 60 * 60 * 1000;
const PREVIEW_NOW = Date.UTC(2026, 11, 7, 14, 20, 0);

const PREVIEW_VOLUMES: VolumeDriveInfo[] = [
  {
    volume: "C:",
    label: "Windows",
    filesystem: "NTFS",
    drive_type: "fixed",
    total_capacity: 512 * GIB,
    free_bytes: 164 * GIB,
    total_used: 348 * GIB,
    is_ntfs: true,
    is_system_drive: true,
  },
  {
    volume: "D:",
    label: "Workspace",
    filesystem: "NTFS",
    drive_type: "fixed",
    total_capacity: 1024 * GIB,
    free_bytes: 612 * GIB,
    total_used: 412 * GIB,
    is_ntfs: true,
    is_system_drive: false,
  },
];

const DEFAULT_PREVIEW_LARGE_MIN_BYTES = 104_857_600;

const PREVIEW_LARGE_FILE_GROUP_EXTS: Record<
  Exclude<LargeFileExtensionGroup, "all">,
  readonly string[]
> = {
  virtual_disk: [".vhdx", ".vhd", ".vmdk", ".vdi", ".qcow2"],
  ai_model: [".gguf", ".safetensors", ".ckpt", ".pt", ".pth", ".bin", ".onnx"],
  archive_installer: [
    ".iso",
    ".zip",
    ".7z",
    ".rar",
    ".tar",
    ".gz",
    ".exe",
    ".msi",
    ".msix",
    ".appx",
  ],
  media: [".mp4", ".mkv", ".mov", ".avi", ".wmv", ".flv", ".psd", ".prproj", ".aep"],
  logs_dump: [".dmp", ".log", ".etl", ".evtx"],
};

const PREVIEW_LARGE_FILES: Record<string, LargeFileItemDto[]> = {
  "C:": [
    {
      path_hash: "9100000000000001",
      name: "ext4.vhdx",
      full_path:
        "C:\\Users\\Developer\\AppData\\Local\\Packages\\CanonicalGroupLimited.Ubuntu\\LocalState\\ext4.vhdx",
      parent_path:
        "C:\\Users\\Developer\\AppData\\Local\\Packages\\CanonicalGroupLimited.Ubuntu\\LocalState",
      extension: ".vhdx",
      allocated_bytes: 34 * GIB,
      logical_bytes: 49 * GIB,
      modified_time_ms: PREVIEW_NOW - 2 * 3600 * 1000,
      risk_state: "command",
      identity: "WSL2 Ubuntu 虚拟磁盘",
      attributed_software: {
        software_id: "wsl-ubuntu",
        display_name: "Ubuntu (WSL2)",
        publisher: "Canonical Group Limited",
        source_kind: "appx",
        confidence: "exact_path",
        reason: "匹配已安装的 Ubuntu Appx 数据目录",
      },
      is_ignored: false,
      is_compressed_or_sparse: true,
      compactable_hole_bytes: 15 * GIB,
    },
    {
      path_hash: "9100000000000002",
      name: "qwen2.5-32b-instruct-q4_k_m.gguf",
      full_path:
        "C:\\Users\\Developer\\.ollama\\models\\blobs\\qwen2.5-32b-instruct-q4_k_m.gguf",
      parent_path: "C:\\Users\\Developer\\.ollama\\models\\blobs",
      extension: ".gguf",
      allocated_bytes: Math.round(19.2 * GIB),
      logical_bytes: Math.round(19.2 * GIB),
      modified_time_ms: PREVIEW_NOW - 18 * 3600 * 1000,
      risk_state: "migrate",
      identity: "Ollama 本地大模型权重",
      attributed_software: {
        software_id: "ollama",
        display_name: "Ollama",
        publisher: "Ollama Inc.",
        source_kind: "win32",
        confidence: "exact_path",
        reason: "命中 Ollama 模型目录规则",
      },
      is_ignored: false,
      is_compressed_or_sparse: false,
      compactable_hole_bytes: null,
    },
    {
      path_hash: "9100000000000003",
      name: "hiberfil.sys",
      full_path: "C:\\hiberfil.sys",
      parent_path: "C:\\",
      extension: ".sys",
      allocated_bytes: 16 * GIB,
      logical_bytes: 16 * GIB,
      modified_time_ms: PREVIEW_NOW - 30 * 60 * 1000,
      risk_state: "command",
      identity: "Windows 休眠镜像文件",
      attributed_software: null,
      is_ignored: false,
      is_compressed_or_sparse: false,
      compactable_hole_bytes: null,
    },
    {
      path_hash: "9100000000000004",
      name: "ubuntu-24.04.1-desktop-amd64.iso",
      full_path: "C:\\Users\\Developer\\Downloads\\ubuntu-24.04.1-desktop-amd64.iso",
      parent_path: "C:\\Users\\Developer\\Downloads",
      extension: ".iso",
      allocated_bytes: Math.round(5.8 * GIB),
      logical_bytes: Math.round(5.8 * GIB),
      modified_time_ms: PREVIEW_NOW - 5 * DAY_MS,
      risk_state: "unknown",
      identity: null,
      attributed_software: null,
      is_ignored: false,
      is_compressed_or_sparse: false,
      compactable_hole_bytes: null,
    },
    {
      path_hash: "9100000000000005",
      name: "product_demo_4k_raw.mp4",
      full_path: "C:\\Users\\Developer\\Videos\\Captures\\product_demo_4k_raw.mp4",
      parent_path: "C:\\Users\\Developer\\Videos\\Captures",
      extension: ".mp4",
      allocated_bytes: Math.round(3.4 * GIB),
      logical_bytes: Math.round(3.4 * GIB),
      modified_time_ms: PREVIEW_NOW - 2 * DAY_MS,
      risk_state: "unknown",
      identity: null,
      attributed_software: null,
      is_ignored: false,
      is_compressed_or_sparse: false,
      compactable_hole_bytes: null,
    },
    {
      path_hash: "9100000000000006",
      name: "cuda_12.6.0_windows_installer.exe",
      full_path: "C:\\Users\\Developer\\Downloads\\cuda_12.6.0_windows_installer.exe",
      parent_path: "C:\\Users\\Developer\\Downloads",
      extension: ".exe",
      allocated_bytes: Math.round(3.1 * GIB),
      logical_bytes: Math.round(3.1 * GIB),
      modified_time_ms: PREVIEW_NOW - 9 * DAY_MS,
      risk_state: "unknown",
      identity: null,
      attributed_software: null,
      is_ignored: false,
      is_compressed_or_sparse: false,
      compactable_hole_bytes: null,
    },
    {
      path_hash: "9100000000000007",
      name: "MEMORY.DMP",
      full_path: "C:\\Users\\Developer\\AppData\\Local\\CrashDumps\\MEMORY.DMP",
      parent_path: "C:\\Users\\Developer\\AppData\\Local\\CrashDumps",
      extension: ".dmp",
      allocated_bytes: Math.round(1.4 * GIB),
      logical_bytes: Math.round(1.4 * GIB),
      modified_time_ms: PREVIEW_NOW - 4 * DAY_MS,
      risk_state: "safe",
      identity: "系统/应用崩溃转储日志",
      attributed_software: null,
      is_ignored: false,
      is_compressed_or_sparse: false,
      compactable_hole_bytes: null,
    },
    {
      path_hash: "9100000000000008",
      name: "ntoskrnl_symbol_bundle.zip",
      full_path: "C:\\Windows\\System32\\ntoskrnl_symbol_bundle.zip",
      parent_path: "C:\\Windows\\System32",
      extension: ".zip",
      allocated_bytes: Math.round(0.62 * GIB),
      logical_bytes: Math.round(0.62 * GIB),
      modified_time_ms: PREVIEW_NOW - 14 * DAY_MS,
      risk_state: "forbidden",
      identity: "受保护系统文件",
      attributed_software: null,
      is_ignored: false,
      is_compressed_or_sparse: false,
      compactable_hole_bytes: null,
    },
  ],
  "D:": [
    {
      path_hash: "9200000000000001",
      name: "ext4.vhdx",
      full_path: "D:\\WSL\\docker-desktop-data\\data\\ext4.vhdx",
      parent_path: "D:\\WSL\\docker-desktop-data\\data",
      extension: ".vhdx",
      allocated_bytes: 38 * GIB,
      logical_bytes: 52 * GIB,
      modified_time_ms: PREVIEW_NOW - 4 * 3600 * 1000,
      risk_state: "command",
      identity: "Docker Desktop WSL2 虚拟磁盘",
      attributed_software: null,
      is_ignored: false,
      is_compressed_or_sparse: true,
      compactable_hole_bytes: 14 * GIB,
    },
  ],
};

const DEFAULT_PREVIEW_BOOTSTRAP: AppBootstrapDto = {
  app_version: "2.0.0",
  data_dir: {
    root: "C:\\DiskPulse\\data",
    mode: "portable",
    portable_candidate: "C:\\DiskPulse\\data",
    fallback_reason: null,
  },
  db_path: "C:\\DiskPulse\\data\\diskpulse.db",
  config_path: "C:\\DiskPulse\\data\\config.json",
  user_rules_dir: "C:\\DiskPulse\\data\\rules",
  is_ui_elevated: false,
  user_profile: "C:\\Users\\Developer",
  builtin_rule_count: 224,
  user_rule_count: 0,
  volumes: PREVIEW_VOLUMES,
  helper_status: {
    backend_kind: "on_demand_helper",
    state: "stopped",
    helper_pid: null,
    is_elevated: false,
    pipe_name: null,
    uptime_ms: null,
    idle_timeout_ms: 300_000,
    remaining_idle_ms: null,
    last_error: null,
  },
  default_volume: "C:",
  theme: "dark",
  preferences: {
    default_clean_mode: null,
    effective_default_clean_mode: "quarantine",
    has_cross_drive_quarantine_target: true,
    default_quarantine_policy: "auto",
    default_migrate_drive: null,
    auto_snapshot_enabled: true,
    auto_snapshot_interval_hours: 24,
    auto_snapshot_max_unpinned_per_volume: 15,
    default_scan_mode: "mft_preferred",
    auto_scan_on_startup: false,
    desktop_notifications_enabled: true,
    notify_only_when_background: true,
    remember_window_bounds: true,
    window_bounds: null,
    sentinel_poll_interval_secs: 15,
    minimize_to_tray_on_close: false,
    surge_alert_toast_enabled: true,
    surge_10m_threshold_mb: 2048,
    surge_1h_threshold_mb: 5120,
  },
  ignored_path_count: 0,
  sentinel_status: null,
};

function buildInitialPreviewSnapshots(): SnapshotMeta[] {
  return [
    {
      id: "snap-c-20261206",
      volume: "C:",
      created_at: PREVIEW_NOW - DAY_MS,
      trigger_type: "auto_scan",
      label: "昨日自动快照",
      total_used: 341 * GIB,
      file_allocated: 326 * GIB,
      ghost_bytes: 15 * GIB,
      is_pinned: false,
    },
    {
      id: "snap-c-20261204",
      volume: "C:",
      created_at: PREVIEW_NOW - 3 * DAY_MS,
      trigger_type: "manual",
      label: "装本地大模型前基线",
      total_used: 314 * GIB,
      file_allocated: 300 * GIB,
      ghost_bytes: 14 * GIB,
      is_pinned: true,
    },
    {
      id: "snap-c-20261201",
      volume: "C:",
      created_at: PREVIEW_NOW - 6 * DAY_MS,
      trigger_type: "scheduled",
      label: "周初常规快照",
      total_used: 306 * GIB,
      file_allocated: 293 * GIB,
      ghost_bytes: 13 * GIB,
      is_pinned: false,
    },
    {
      id: "snap-d-20261205",
      volume: "D:",
      created_at: PREVIEW_NOW - 2 * DAY_MS,
      trigger_type: "manual",
      label: "D 盘工作区基线",
      total_used: 398 * GIB,
      file_allocated: 394 * GIB,
      ghost_bytes: 4 * GIB,
      is_pinned: true,
    },
  ];
}

function makePreviewSummary(volume: string, preferMft: boolean): HomeOverviewDto["summary"] {
  if (volume === "D:") {
    const fileAllocated = 407 * GIB;
    const ghostBytes = 5 * GIB;
    return {
      volume: "D:",
      label: "Workspace",
      filesystem: "NTFS",
      scan_mode: preferMft ? "mft_raw" : "walk_fallback",
      total_capacity: 1024 * GIB,
      free_bytes: 612 * GIB,
      total_used: fileAllocated + ghostBytes,
      file_allocated: fileAllocated,
      ghost_bytes: ghostBytes,
      meta_file_bytes: Math.round(1.1 * GIB),
      total_files: 418_920,
      total_dirs: 39_110,
      scanned_at: PREVIEW_NOW,
      scan_duration_ms: preferMft ? 980 : 3420,
      ghost_breakdown: {
        vss_bytes: preferMft ? 2 * GIB : 0,
        vss_available: preferMft,
        unaccounted_meta_bytes: preferMft ? 3 * GIB : 5 * GIB,
      },
      system_highlights: [
        {
          kind: "virtual_disk_vhdx",
          name: "docker_data.vhdx",
          path: "D:\\WSL\\docker-desktop-data\\data\\ext4.vhdx",
          allocated_bytes: 38 * GIB,
          logical_bytes: 52 * GIB,
          compactable_hole_bytes: 14 * GIB,
          included_in_file_allocated: true,
          note: "WSL2 稀疏虚拟盘，存在可压缩空洞",
        },
      ],
    };
  }

  const fileAllocated = 332 * GIB;
  const ghostBytes = 16 * GIB;
  return {
    volume: "C:",
    label: "Windows",
    filesystem: "NTFS",
    scan_mode: preferMft ? "mft_raw" : "walk_fallback",
    total_capacity: 512 * GIB,
    free_bytes: 164 * GIB,
    total_used: fileAllocated + ghostBytes,
    file_allocated: fileAllocated,
    ghost_bytes: ghostBytes,
    meta_file_bytes: Math.round(2.4 * GIB),
    total_files: 842_190,
    total_dirs: 68_420,
    scanned_at: PREVIEW_NOW,
    scan_duration_ms: preferMft ? 1680 : 5840,
    ghost_breakdown: {
      vss_bytes: preferMft ? 11 * GIB : 0,
      vss_available: preferMft,
      unaccounted_meta_bytes: preferMft ? 5 * GIB : 16 * GIB,
    },
    system_highlights: [
      {
        kind: "hiberfil",
        name: "hiberfil.sys",
        path: "C:\\hiberfil.sys",
        allocated_bytes: 16 * GIB,
        logical_bytes: 16 * GIB,
        compactable_hole_bytes: null,
        included_in_file_allocated: true,
        note: "休眠与快速启动镜像，已计入文件实占",
      },
      {
        kind: "pagefile",
        name: "pagefile.sys",
        path: "C:\\pagefile.sys",
        allocated_bytes: 12 * GIB,
        logical_bytes: 12 * GIB,
        compactable_hole_bytes: null,
        included_in_file_allocated: true,
        note: "Windows 虚拟内存分页文件，已计入文件实占",
      },
      {
        kind: "virtual_disk_vhdx",
        name: "ext4.vhdx (WSL2 Ubuntu)",
        path: "C:\\Users\\Developer\\AppData\\Local\\Packages\\CanonicalGroupLimited.Ubuntu\\LocalState\\ext4.vhdx",
        allocated_bytes: 34 * GIB,
        logical_bytes: 49 * GIB,
        compactable_hole_bytes: 15 * GIB,
        included_in_file_allocated: true,
        note: "WSL2 稀疏虚拟盘，可用 virtdisk.dll 原生压缩释放空洞",
      },
      {
        kind: "driver_store",
        name: "DriverStore\\FileRepository",
        path: "C:\\Windows\\System32\\DriverStore\\FileRepository",
        allocated_bytes: Math.round(6.1 * GIB),
        logical_bytes: Math.round(6.1 * GIB),
        compactable_hole_bytes: null,
        included_in_file_allocated: true,
        note: "历史多版本驱动仓库，仅限 pnputil 安全清理",
      },
    ],
  };
}

interface PreviewExplorerNode {
  path_hash: PathHashHex;
  parent_hash: PathHashHex;
  volume: string;
  name: string;
  full_path: string;
  is_dir: boolean;
  allocated_bytes: number;
  logical_bytes: number;
  file_count: number;
  dir_count: number;
  delta_bytes: number;
  risk_state: ExplorerRowDto["risk_state"];
  identity: string | null;
  category: ExplorerRowDto["category"];
  explain_summary: string | null;
  explain_impact: string | null;
  action_labels: string[];
  origin_kind: string | null;
  attributed_software?: SoftwareAttributionDto | null;
  is_container?: boolean;
  is_reparse_point?: boolean;
  is_cloud_placeholder?: boolean;
  is_meta?: boolean;
  profile_exts?: DirectoryProfileDto["extensions_top"];
  profile_subdirs?: string[];
  profile_signer?: string;
  profile_exe?: string | null;
  profile_days_ago?: number;
}

const PREVIEW_EXPLORER_NODES: PreviewExplorerNode[] = [
  // C:\ Root
  {
    path_hash: "1000000000000001",
    parent_hash: "0000000000000000",
    volume: "C:",
    name: "C:\\",
    full_path: "C:\\",
    is_dir: true,
    allocated_bytes: 332 * GIB,
    logical_bytes: 350 * GIB,
    file_count: 842_190,
    dir_count: 68_420,
    delta_bytes: 27 * GIB,
    risk_state: "unknown",
    identity: null,
    category: null,
    explain_summary: null,
    explain_impact: null,
    action_labels: [],
    origin_kind: null,
  },
  // C:\ direct children
  {
    path_hash: "1000000000000010",
    parent_hash: "1000000000000001",
    volume: "C:",
    name: "Users",
    full_path: "C:\\Users",
    is_dir: true,
    allocated_bytes: 164 * GIB,
    logical_bytes: 180 * GIB,
    file_count: 392_410,
    dir_count: 34_100,
    delta_bytes: Math.round(25.4 * GIB),
    risk_state: "unknown",
    identity: "用户目录容器（内含软件数据与缓存）",
    category: null,
    explain_summary:
      "Windows 用户数据总目录：不可整目录删除或搬家，但内部包含大量软件缓存、模型数据与个人文件，请展开或从下方重点子目录进入治理。",
    explain_impact:
      "外壳由安全护栏保护以防误删整个用户空间；请下钻到具体软件或个人子目录后再执行清理或无损搬家。",
    action_labels: [],
    origin_kind: "structural_container",
    is_container: true,
    profile_subdirs: ["Developer", "Developer\\AppData", "Developer\\.ollama"],
    profile_exts: [
      { extension: ".vhdx", bytes: 34 * GIB, file_count: 2, share_bps: 3900, label: ".vhdx (39%)" },
      { extension: ".gguf", bytes: 28 * GIB, file_count: 6, share_bps: 3200, label: ".gguf (32%)" },
      { extension: ".whl", bytes: 11 * GIB, file_count: 1420, share_bps: 1300, label: ".whl (13%)" },
    ],
    profile_signer: "no_executable",
    profile_days_ago: 0,
  },
  {
    path_hash: "1000000000000020",
    parent_hash: "1000000000000001",
    volume: "C:",
    name: "Windows",
    full_path: "C:\\Windows",
    is_dir: true,
    allocated_bytes: 62 * GIB,
    logical_bytes: 68 * GIB,
    file_count: 286_900,
    dir_count: 24_800,
    delta_bytes: Math.round(1.6 * GIB),
    risk_state: "forbidden",
    identity: "Windows 操作系统核心目录",
    category: "system",
    explain_summary: "位于引擎硬编码系统核心黑名单中，禁止删除或创建 Junction。",
    explain_impact: "仅允许对其中的 DriverStore / WinSxS 通过官方受控命令瘦身。",
    action_labels: [],
    origin_kind: "system_blacklist",
    profile_subdirs: ["WinSxS", "System32", "System32\\DriverStore"],
    profile_exts: [
      { extension: ".dll", bytes: 29 * GIB, file_count: 82_100, share_bps: 4800, label: ".dll (48%)" },
      { extension: ".sys", bytes: 9 * GIB, file_count: 4_820, share_bps: 1600, label: ".sys (16%)" },
      { extension: ".exe", bytes: 7 * GIB, file_count: 3_110, share_bps: 1200, label: ".exe (12%)" },
    ],
    profile_signer: "Microsoft Windows",
    profile_exe: "C:\\Windows\\explorer.exe",
    profile_days_ago: 1,
  },
  {
    path_hash: "1000000000000030",
    parent_hash: "1000000000000001",
    volume: "C:",
    name: "Program Files",
    full_path: "C:\\Program Files",
    is_dir: true,
    allocated_bytes: 48 * GIB,
    logical_bytes: 48 * GIB,
    file_count: 112_040,
    dir_count: 6_520,
    delta_bytes: 0,
    risk_state: "unknown",
    identity: "软件安装容器（按应用卸载或清理）",
    category: null,
    explain_summary:
      "桌面软件安装目录容器：外壳不可整体删除，可展开定位占用最大的应用，并通过系统「应用和功能」卸载或清理内部缓存。",
    explain_impact:
      "直接删除已安装程序目录可能残留注册表项；请优先通过应用卸载程序移除，或展开检查缓存目录。",
    action_labels: [],
    origin_kind: "structural_container",
    is_container: true,
  },
  {
    path_hash: "1000000000000040",
    parent_hash: "1000000000000001",
    volume: "C:",
    name: "ProgramData",
    full_path: "C:\\ProgramData",
    is_dir: true,
    allocated_bytes: 24 * GIB,
    logical_bytes: 24 * GIB,
    file_count: 44_300,
    dir_count: 2_890,
    delta_bytes: Math.round(0.9 * GIB),
    risk_state: "unknown",
    identity: "软件共享数据容器（内含缓存与安装包）",
    category: null,
    explain_summary:
      "所有用户共享的程序数据与安装缓存容器：外壳不可整体删除，可展开治理内部具体软件缓存（如 Package Cache、更新/日志缓存等）。",
    explain_impact:
      "请仅针对已识别缓存或确认不再使用的软件子目录执行隔离清理或搬家。",
    action_labels: [],
    origin_kind: "structural_container",
    is_container: true,
  },
  {
    path_hash: "1000000000000050",
    parent_hash: "1000000000000001",
    volume: "C:",
    name: "hiberfil.sys",
    full_path: "C:\\hiberfil.sys",
    is_dir: false,
    allocated_bytes: 16 * GIB,
    logical_bytes: 16 * GIB,
    file_count: 1,
    dir_count: 0,
    delta_bytes: 0,
    risk_state: "command",
    identity: "Windows 休眠镜像文件",
    category: "system",
    explain_summary: "用于休眠和快速启动，台式机可通过 powercfg -h off 安全释放。",
    explain_impact: "关闭后立释 16 GB，随时可通过 powercfg -h on 恢复。",
    action_labels: ["powercfg -h off 关闭休眠"],
    origin_kind: "yaml_rule",
  },
  {
    path_hash: "1000000000000060",
    parent_hash: "1000000000000001",
    volume: "C:",
    name: "pagefile.sys",
    full_path: "C:\\pagefile.sys",
    is_dir: false,
    allocated_bytes: 12 * GIB,
    logical_bytes: 12 * GIB,
    file_count: 1,
    dir_count: 0,
    delta_bytes: 0,
    risk_state: "forbidden",
    identity: "Windows 虚拟内存分页文件",
    category: "system",
    explain_summary: "系统核心虚拟内存交换区，严禁直接删除。",
    explain_impact: "请在系统高级性能设置中调整容量或位置。",
    action_labels: [],
    origin_kind: "yaml_rule",
  },
  {
    path_hash: "1000000000000070",
    parent_hash: "1000000000000001",
    volume: "C:",
    name: "GamesCache",
    full_path: "C:\\GamesCache",
    is_dir: true,
    allocated_bytes: 6 * GIB,
    logical_bytes: 6 * GIB,
    file_count: 6_538,
    dir_count: 110,
    delta_bytes: 0,
    risk_state: "unknown",
    identity: null,
    category: null,
    explain_summary: null,
    explain_impact: null,
    action_labels: [],
    origin_kind: null,
  },
  // C:\Windows children
  {
    path_hash: "1000000000000021",
    parent_hash: "1000000000000020",
    volume: "C:",
    name: "System32",
    full_path: "C:\\Windows\\System32",
    is_dir: true,
    allocated_bytes: 28 * GIB,
    logical_bytes: 28 * GIB,
    file_count: 98_420,
    dir_count: 5_210,
    delta_bytes: Math.round(1.6 * GIB),
    risk_state: "forbidden",
    identity: "Windows System32 核心系统目录",
    category: "system",
    explain_summary: "操作系统关键二进制目录，硬编码禁止删除或 Junction。",
    explain_impact: "修改可能导致系统无法启动。",
    action_labels: [],
    origin_kind: "system_blacklist",
  },
  {
    path_hash: "1000000000000022",
    parent_hash: "1000000000000021",
    volume: "C:",
    name: "DriverStore\\FileRepository",
    full_path: "C:\\Windows\\System32\\DriverStore\\FileRepository",
    is_dir: true,
    allocated_bytes: Math.round(6.1 * GIB),
    logical_bytes: Math.round(6.1 * GIB),
    file_count: 18_420,
    dir_count: 940,
    delta_bytes: Math.round(1.6 * GIB),
    risk_state: "command",
    identity: "Windows 旧版硬件驱动仓库",
    category: "system",
    explain_summary: "累积的多版本显卡及硬件驱动包，严禁直接删目录。",
    explain_impact: "仅限经由 pnputil 安全清理未绑定的旧版驱动包。",
    action_labels: ["pnputil 清理过期驱动"],
    origin_kind: "yaml_rule",
  },
  // C:\Users children
  {
    path_hash: "1000000000000011",
    parent_hash: "1000000000000010",
    volume: "C:",
    name: "Developer",
    full_path: "C:\\Users\\Developer",
    is_dir: true,
    allocated_bytes: 160 * GIB,
    logical_bytes: 176 * GIB,
    file_count: 388_120,
    dir_count: 33_800,
    delta_bytes: Math.round(25.4 * GIB),
    risk_state: "unknown",
    identity: "用户主目录（展开治理子项）",
    category: null,
    explain_summary:
      "当前账号主目录：外壳受保护以防整目录误删，但内部的 AppData、.cache、下载文件夹及各类开发/AI 工具目录均可按子项清理或无损搬家。",
    explain_impact:
      "禁止整目录删除或建 Junction，请进入子目录（如 AppData、Downloads 或具体软件目录）分别处置。",
    action_labels: [],
    origin_kind: "structural_container",
    is_container: true,
  },
  // C:\Users\Developer children
  {
    path_hash: "1000000000000111",
    parent_hash: "1000000000000011",
    volume: "C:",
    name: "AppData",
    full_path: "C:\\Users\\Developer\\AppData",
    is_dir: true,
    allocated_bytes: 112 * GIB,
    logical_bytes: 128 * GIB,
    file_count: 312_040,
    dir_count: 28_400,
    delta_bytes: Math.round(11.2 * GIB),
    risk_state: "unknown",
    identity: "应用数据容器（缓存与软件配置）",
    category: null,
    explain_summary:
      "软件缓存、配置与运行数据集中地：容器外壳不可整体删除，但内部具体软件目录（缓存可直清、大体积数据可无损搬家）是 C 盘瘦身的核心区域。",
    explain_impact:
      "请展开查看具体软件目录；其中的 Packages 与 WSL/OneDrive 子目录仍受系统护栏单独保护。",
    action_labels: [],
    origin_kind: "structural_container",
    is_container: true,
  },
  {
    path_hash: "8f3a12c09d4e5510",
    parent_hash: "1000000000000011",
    volume: "C:",
    name: ".ollama\\models",
    full_path: "C:\\Users\\Developer\\.ollama\\models",
    is_dir: true,
    allocated_bytes: Math.round(28.4 * GIB),
    logical_bytes: Math.round(28.4 * GIB),
    file_count: 42,
    dir_count: 8,
    delta_bytes: Math.round(14.2 * GIB),
    risk_state: "migrate",
    identity: "Ollama 本地模型权重",
    category: "ai",
    explain_summary: "存放大型 GGUF / Blob 模型权重，不建议直接删除。",
    explain_impact: "推荐配置 OLLAMA_MODELS 环境变量引流并平移至 D 盘，模型立即可用。",
    action_labels: ["配置 OLLAMA_MODELS 引流", "事务性无损搬家"],
    origin_kind: "yaml_rule",
    profile_subdirs: ["blobs", "manifests\\registry.ollama.ai"],
    profile_exts: [
      { extension: "(no ext)", bytes: Math.round(28.2 * GIB), file_count: 18, share_bps: 9930, label: "(no ext) (99%)" },
      { extension: ".json", bytes: Math.round(0.2 * GIB), file_count: 24, share_bps: 70, label: ".json (1%)" },
    ],
    profile_signer: "Ollama Inc.",
    profile_exe: "C:\\Users\\Developer\\AppData\\Local\\Programs\\Ollama\\ollama.exe",
    profile_days_ago: 1,
  },
  {
    path_hash: "1000000000000113",
    parent_hash: "1000000000000011",
    volume: "C:",
    name: "Documents",
    full_path: "C:\\Users\\Developer\\Documents",
    is_dir: true,
    allocated_bytes: Math.round(19.6 * GIB),
    logical_bytes: Math.round(19.6 * GIB),
    file_count: 14_200,
    dir_count: 820,
    delta_bytes: 0,
    risk_state: "unknown",
    identity: "个人文件夹（可进入清理或原生迁移）",
    category: null,
    explain_summary:
      "Windows 个人库目录外壳：外壳防整文件夹误删，但可直接展开清理内部大文件，或在系统属性 →「位置」中原生迁移整个库到其他盘。",
    explain_impact:
      "清理内部不需要的安装包/媒体文件可立即释放空间；不建议对个人库根目录直接创建 Junction。",
    action_labels: [],
    origin_kind: "structural_container",
    is_container: true,
  },
  // C:\Users\Developer\AppData children
  {
    path_hash: "1000000000001111",
    parent_hash: "1000000000000111",
    volume: "C:",
    name: "Local",
    full_path: "C:\\Users\\Developer\\AppData\\Local",
    is_dir: true,
    allocated_bytes: 82 * GIB,
    logical_bytes: 97 * GIB,
    file_count: 224_110,
    dir_count: 21_400,
    delta_bytes: Math.round(13.0 * GIB),
    risk_state: "unknown",
    identity: "应用数据容器（缓存与软件配置）",
    category: null,
    explain_summary:
      "软件缓存、配置与运行数据集中地：容器外壳不可整体删除，但内部具体软件目录（缓存可直清、大体积数据可无损搬家）是 C 盘瘦身的核心区域。",
    explain_impact:
      "请展开查看具体软件目录；其中的 Packages 与 WSL/OneDrive 子目录仍受系统护栏单独保护。",
    action_labels: [],
    origin_kind: "structural_container",
    is_container: true,
  },
  {
    path_hash: "1000000000001112",
    parent_hash: "1000000000000111",
    volume: "C:",
    name: "Roaming",
    full_path: "C:\\Users\\Developer\\AppData\\Roaming",
    is_dir: true,
    allocated_bytes: 30 * GIB,
    logical_bytes: 31 * GIB,
    file_count: 87_930,
    dir_count: 7_000,
    delta_bytes: Math.round(-1.8 * GIB),
    risk_state: "unknown",
    identity: "应用数据容器（缓存与软件配置）",
    category: null,
    explain_summary:
      "软件缓存、配置与运行数据集中地：容器外壳不可整体删除，但内部具体软件目录（缓存可直清、大体积数据可无损搬家）是 C 盘瘦身的核心区域。",
    explain_impact:
      "请展开查看具体软件目录；其中的 Packages 与 WSL/OneDrive 子目录仍受系统护栏单独保护。",
    action_labels: [],
    origin_kind: "structural_container",
    is_container: true,
  },
  // C:\Users\Developer\AppData\Local children
  {
    path_hash: "91cd44a0b82e1099",
    parent_hash: "1000000000001111",
    volume: "C:",
    name: "CanonicalGroupLimited.Ubuntu\\LocalState\\ext4.vhdx",
    full_path:
      "C:\\Users\\Developer\\AppData\\Local\\Packages\\CanonicalGroupLimited.Ubuntu\\LocalState\\ext4.vhdx",
    is_dir: false,
    allocated_bytes: 34 * GIB,
    logical_bytes: 49 * GIB,
    file_count: 1,
    dir_count: 0,
    delta_bytes: Math.round(5.4 * GIB),
    risk_state: "command",
    identity: "WSL2 Ubuntu 虚拟磁盘",
    category: "dev",
    explain_summary: "WSL2 ext4.vhdx 删内部文件后不会自动缩容，存在约 15 GB 可压缩空洞。严禁建 Junction。",
    explain_impact: "先关闭 WSL 再调用全版本内置 virtdisk.dll 无损压缩，或使用 wsl --manage 迁移。",
    action_labels: ["virtdisk.dll 原生压缩", "wsl --manage 原生迁移"],
    origin_kind: "yaml_rule",
  },
  {
    path_hash: "4b120e8891a2c304",
    parent_hash: "1000000000001111",
    volume: "C:",
    name: "uv\\cache",
    full_path: "C:\\Users\\Developer\\AppData\\Local\\uv\\cache",
    is_dir: true,
    allocated_bytes: Math.round(11.6 * GIB),
    logical_bytes: Math.round(11.6 * GIB),
    file_count: 48_920,
    dir_count: 3_410,
    delta_bytes: Math.round(6.8 * GIB),
    risk_state: "safe",
    identity: "Python uv / uvx 包缓存",
    category: "ai",
    explain_summary: "uv 包管理器下载缓存与 wheel 解压副本，可安全清理或设置 UV_CACHE_DIR。",
    explain_impact: "不影响现有虚拟环境运行，下次安装新包按需重新下载。",
    action_labels: ["移入隔离区", "设置 UV_CACHE_DIR 源头引流"],
    origin_kind: "yaml_rule",
    profile_subdirs: ["archive-v0", "wheels-v3", "simple-v14"],
    profile_exts: [
      { extension: ".whl", bytes: Math.round(6.9 * GIB), file_count: 1_820, share_bps: 5950, label: ".whl (60%)" },
      { extension: ".pyc", bytes: Math.round(2.8 * GIB), file_count: 24_100, share_bps: 2410, label: ".pyc (24%)" },
      { extension: ".so", bytes: Math.round(1.9 * GIB), file_count: 980, share_bps: 1640, label: ".so (16%)" },
    ],
    profile_signer: "Astral Software Inc.",
    profile_exe: "C:\\Users\\Developer\\.local\\bin\\uv.exe",
    profile_days_ago: 0,
  },
  {
    path_hash: "6a8800ff1290cafe",
    parent_hash: "1000000000001111",
    volume: "C:",
    name: "open-agent-sandbox\\blobs",
    full_path: "C:\\Users\\Developer\\AppData\\Local\\open-agent-sandbox\\blobs",
    is_dir: true,
    allocated_bytes: Math.round(5.8 * GIB),
    logical_bytes: Math.round(5.8 * GIB),
    file_count: 1_428,
    dir_count: 46,
    delta_bytes: Math.round(0.8 * GIB),
    risk_state: "unknown",
    identity: null,
    category: null,
    explain_summary: null,
    explain_impact: null,
    action_labels: [],
    origin_kind: null,
    attributed_software: {
      software_id: "win32:open-agent-sandbox",
      display_name: "Open Agent Sandbox",
      publisher: "Open Agent Labs",
      source_kind: "win32",
      confidence: "strong_name",
      reason: "在标准应用容器精确匹配已安装程序 'Open Agent Sandbox'（目录名：open-agent-sandbox）",
    },
    profile_subdirs: ["snapshots", "chunks\\sha256", "logs"],
    profile_exts: [
      { extension: ".tar.zst", bytes: Math.round(3.6 * GIB), file_count: 214, share_bps: 6200, label: ".tar.zst (62%)" },
      { extension: ".log", bytes: Math.round(1.4 * GIB), file_count: 890, share_bps: 2400, label: ".log (24%)" },
      { extension: ".sqlite", bytes: Math.round(0.8 * GIB), file_count: 18, share_bps: 1400, label: ".sqlite (14%)" },
    ],
    profile_signer: "unsigned",
    profile_exe: "C:\\Users\\Developer\\AppData\\Local\\open-agent-sandbox\\sandbox-cli.exe",
    profile_days_ago: 2,
  },
  {
    path_hash: "5c7711aa22bb3344",
    parent_hash: "1000000000001111",
    volume: "C:",
    name: "Adobe\\Common\\Media Cache Files",
    full_path: "C:\\Users\\Developer\\AppData\\Local\\Adobe\\Common\\Media Cache Files",
    is_dir: true,
    allocated_bytes: Math.round(6.4 * GIB),
    logical_bytes: Math.round(6.4 * GIB),
    file_count: 3_120,
    dir_count: 18,
    delta_bytes: 0,
    risk_state: "safe",
    identity: "疑似已卸载软件残留 (Adobe Premiere)",
    category: "orphan",
    explain_summary: "卸载表未发现 Adobe Premiere，目录已 118 天未修改。",
    explain_impact: "纯媒体缓存 (.cfa / .pek)，移入隔离区观察后可释放。",
    action_labels: ["移入隔离区观察"],
    origin_kind: "orphan_leftover",
  },
  // C:\Users\Developer\AppData\Roaming children
  {
    path_hash: "7d9922bb33cc4455",
    parent_hash: "1000000000001112",
    volume: "C:",
    name: "Cursor\\Cache",
    full_path: "C:\\Users\\Developer\\AppData\\Roaming\\Cursor\\Cache",
    is_dir: true,
    allocated_bytes: Math.round(8.9 * GIB),
    logical_bytes: Math.round(8.9 * GIB),
    file_count: 29_420,
    dir_count: 420,
    delta_bytes: Math.round(-1.8 * GIB),
    risk_state: "safe",
    identity: "Cursor Electron 渲染与代码缓存",
    category: "ai",
    explain_summary: "命中 Electron 通用缓存指纹，避开 User/settings.json 与登录态。",
    explain_impact: "清理后自动重建，不影响扩展和历史对话。",
    action_labels: ["移入隔离区"],
    origin_kind: "structural_fingerprint",
  },
  // D:\ Root & children
  {
    path_hash: "2000000000000001",
    parent_hash: "0000000000000000",
    volume: "D:",
    name: "D:\\",
    full_path: "D:\\",
    is_dir: true,
    allocated_bytes: 407 * GIB,
    logical_bytes: 421 * GIB,
    file_count: 418_920,
    dir_count: 39_110,
    delta_bytes: 14 * GIB,
    risk_state: "unknown",
    identity: null,
    category: null,
    explain_summary: null,
    explain_impact: null,
    action_labels: [],
    origin_kind: null,
  },
  {
    path_hash: "2000000000000010",
    parent_hash: "2000000000000001",
    volume: "D:",
    name: "WSL",
    full_path: "D:\\WSL",
    is_dir: true,
    allocated_bytes: 38 * GIB,
    logical_bytes: 52 * GIB,
    file_count: 14,
    dir_count: 6,
    delta_bytes: 14 * GIB,
    risk_state: "command",
    identity: "Docker Desktop WSL2 虚拟磁盘目录",
    category: "dev",
    explain_summary: "包含 docker_data.vhdx（约 14 GB 可压缩空洞）。",
    explain_impact: "建议使用 virtdisk.dll 原生无损压缩。",
    action_labels: ["virtdisk.dll 原生压缩"],
    origin_kind: "yaml_rule",
  },
  {
    path_hash: "2000000000000020",
    parent_hash: "2000000000000001",
    volume: "D:",
    name: "WorkSpace",
    full_path: "D:\\WorkSpace",
    is_dir: true,
    allocated_bytes: 186 * GIB,
    logical_bytes: 186 * GIB,
    file_count: 312_000,
    dir_count: 28_000,
    delta_bytes: 0,
    risk_state: "unknown",
    identity: null,
    category: null,
    explain_summary: null,
    explain_impact: null,
    action_labels: [],
    origin_kind: null,
  },
];

function computePreviewSubtreeSummary(
  parentHash: PathHashHex,
  volNodes: PreviewExplorerNode[],
) {
  const byParent = new Map<PathHashHex, PreviewExplorerNode[]>();
  for (const n of volNodes) {
    const arr = byParent.get(n.parent_hash) ?? [];
    arr.push(n);
    byParent.set(n.parent_hash, arr);
  }
  const summary = {
    safe_bytes: 0,
    safe_count: 0,
    command_bytes: 0,
    command_count: 0,
    migrate_bytes: 0,
    migrate_count: 0,
  };
  const stack = [...(byParent.get(parentHash) ?? [])];
  while (stack.length > 0) {
    const cur = stack.pop()!;
    if (cur.risk_state === "safe") {
      summary.safe_bytes += cur.allocated_bytes;
      summary.safe_count += 1;
      continue;
    }
    if (cur.risk_state === "command") {
      summary.command_bytes += cur.allocated_bytes;
      summary.command_count += 1;
      continue;
    }
    if (cur.risk_state === "migrate") {
      summary.migrate_bytes += cur.allocated_bytes;
      summary.migrate_count += 1;
      continue;
    }
    if (cur.is_dir) {
      stack.push(...(byParent.get(cur.path_hash) ?? []));
    }
  }
  return summary.safe_count + summary.command_count + summary.migrate_count > 0
    ? summary
    : null;
}

function collectPreviewContainerHighlights(
  containerNode: PreviewExplorerNode,
  volNodes: PreviewExplorerNode[],
) {
  const byParent = new Map<PathHashHex, PreviewExplorerNode[]>();
  for (const n of volNodes) {
    const arr = byParent.get(n.parent_hash) ?? [];
    arr.push(n);
    byParent.set(n.parent_hash, arr);
  }
  const classified: PreviewExplorerNode[] = [];
  const stack = [...(byParent.get(containerNode.path_hash) ?? [])];
  while (stack.length > 0) {
    const cur = stack.pop()!;
    if (
      cur.risk_state === "safe" ||
      cur.risk_state === "command" ||
      cur.risk_state === "migrate"
    ) {
      classified.push(cur);
      continue;
    }
    if (cur.is_dir) {
      stack.push(...(byParent.get(cur.path_hash) ?? []));
    }
  }
  classified.sort((a, b) => b.allocated_bytes - a.allocated_bytes);
  const picked: PreviewExplorerNode[] = classified.slice(0, 6);
  const seen = new Set(picked.map((p) => p.path_hash));
  if (picked.length < 6) {
    const direct = (byParent.get(containerNode.path_hash) ?? [])
      .filter((c) => c.is_dir && !c.is_meta && !seen.has(c.path_hash))
      .sort((a, b) => b.allocated_bytes - a.allocated_bytes);
    for (const d of direct) {
      if (picked.length >= 6) break;
      picked.push(d);
    }
  }
  const basePrefix = `${containerNode.full_path.replace(/\\+$/, "")}\\`;
  return picked.map((item) => ({
    path_hash: item.path_hash,
    name: item.name,
    full_path: item.full_path,
    relative_path: item.full_path
      .toLowerCase()
      .startsWith(basePrefix.toLowerCase())
      ? item.full_path.slice(basePrefix.length)
      : item.full_path,
    allocated_bytes: item.allocated_bytes,
    risk_state: item.risk_state,
    identity: item.identity,
    is_dir: item.is_dir,
    is_container: Boolean(item.is_container),
  }));
}

function previewNodeToRow(
  node: PreviewExplorerNode,
  hasChildren: boolean,
  includeDelta: boolean,
): ExplorerRowDto {
  const diffKind =
    node.delta_bytes > 0
      ? "grown"
      : node.delta_bytes < 0
        ? "shrunk"
        : "unchanged";
  const volNodes = PREVIEW_EXPLORER_NODES.filter(
    (n) => n.volume === node.volume,
  );
  const subtreeSummary = node.is_dir
    ? computePreviewSubtreeSummary(node.path_hash, volNodes)
    : null;
  return {
    path_hash: node.path_hash,
    parent_hash: node.parent_hash,
    name: node.name,
    full_path: node.full_path,
    is_dir: node.is_dir,
    has_children: hasChildren,
    allocated_bytes: node.allocated_bytes,
    logical_bytes: node.logical_bytes,
    file_count: node.file_count,
    dir_count: node.dir_count,
    before_bytes: includeDelta
      ? Math.max(0, node.allocated_bytes - node.delta_bytes)
      : null,
    delta_bytes: includeDelta ? node.delta_bytes : null,
    diff_kind: includeDelta ? diffKind : null,
    risk_state: node.risk_state,
    identity: node.identity,
    category: node.category,
    explain_summary: node.explain_summary,
    explain_impact: node.explain_impact,
    action_labels: node.action_labels,
    origin_kind: node.origin_kind,
    attributed_software: node.attributed_software ?? null,
    is_container: Boolean(node.is_container),
    subtree_summary: subtreeSummary,
    is_reparse_point: Boolean(node.is_reparse_point),
    is_cloud_placeholder: Boolean(node.is_cloud_placeholder),
    is_meta: Boolean(node.is_meta),
  };
}

function previewSubtreeMatchesRisk(
  node: PreviewExplorerNode,
  allVolNodes: PreviewExplorerNode[],
  filter: ExplorerRiskFilter,
): boolean {
  if (filter === "all") return true;
  if (filter === "changed") return node.delta_bytes > 0;
  if (filter === "unknown") {
    return !node.is_container && node.risk_state === "unknown";
  }
  if (!node.is_container && node.risk_state === filter) return true;
  if (!node.is_dir) return false;
  const children = allVolNodes.filter((n) => n.parent_hash === node.path_hash);
  return children.some((c) => previewSubtreeMatchesRisk(c, allVolNodes, filter));
}

function buildPreviewBreadcrumbs(
  node: PreviewExplorerNode,
  byHash: Map<string, PreviewExplorerNode>,
): BreadcrumbItemDto[] {
  const chain: BreadcrumbItemDto[] = [];
  let cur: PreviewExplorerNode | undefined = node;
  let guard = 0;
  while (cur && guard < 32) {
    guard += 1;
    chain.push({
      path_hash: cur.path_hash,
      name: cur.name,
      full_path: cur.full_path,
    });
    if (cur.parent_hash === "0000000000000000") break;
    cur = byHash.get(cur.parent_hash);
  }
  return chain.reverse();
}

const PREVIEW_THEME_STORAGE_KEY = "diskpulse.preview.theme";

function readPersistedPreviewTheme(): ThemeMode {
  if (typeof window === "undefined") {
    return "dark";
  }
  try {
    const saved = window.localStorage.getItem(PREVIEW_THEME_STORAGE_KEY);
    if (saved === "light" || saved === "dark") {
      return saved;
    }
  } catch {
    // Ignore storage access errors in restricted environments
  }
  return "dark";
}

function writePersistedPreviewTheme(nextTheme: ThemeMode): void {
  if (typeof window === "undefined") {
    return;
  }
  try {
    window.localStorage.setItem(PREVIEW_THEME_STORAGE_KEY, nextTheme);
  } catch {
    // Ignore storage quota/access errors
  }
}

function collectPreviewUnknownHeavyweights(vol: string): PreviewExplorerNode[] {
  const parentSet = new Set(
    PREVIEW_EXPLORER_NODES.filter((c) => c.volume === vol).map(
      (c) => c.parent_hash,
    ),
  );
  const structuralRoots = new Set([
    "c:\\program files",
    "c:\\program files (x86)",
    "c:\\programdata",
    "c:\\users",
  ]);
  const seen = new Set<string>();
  const collected: PreviewExplorerNode[] = [];
  for (const n of PREVIEW_EXPLORER_NODES) {
    if (
      n.volume === vol &&
      n.is_dir &&
      n.risk_state === "unknown" &&
      n.allocated_bytes >= 500 * 1024 * 1024 &&
      !parentSet.has(n.path_hash) &&
      !structuralRoots.has(n.full_path.toLowerCase()) &&
      !seen.has(n.path_hash)
    ) {
      seen.add(n.path_hash);
      collected.push(n);
    }
  }
  return collected;
}

export function createPreviewBridge(): DesktopBridge {
  let theme: ThemeMode = readPersistedPreviewTheme();
  let helperStatus: HelperStatus = { ...DEFAULT_PREVIEW_BOOTSTRAP.helper_status };
  let snapshots: SnapshotMeta[] = buildInitialPreviewSnapshots();
  let snapSeq = 1;
  const previewPrefs: {
    default_clean_mode: BatchCleanMode | null;
    default_quarantine_policy: QuarantineModePolicy;
    default_migrate_drive: string | null;
    auto_snapshot_enabled: boolean;
    auto_snapshot_interval_hours: number;
    auto_snapshot_max_unpinned_per_volume: number;
    default_scan_mode: DefaultScanMode;
    auto_scan_on_startup: boolean;
    desktop_notifications_enabled: boolean;
    notify_only_when_background: boolean;
    remember_window_bounds: boolean;
    window_bounds: WindowBoundsConfig | null;
    sentinel_poll_interval_secs: number;
    minimize_to_tray_on_close: boolean;
    surge_alert_toast_enabled: boolean;
    surge_10m_threshold_mb: number;
    surge_1h_threshold_mb: number;
  } = {
    default_clean_mode: null,
    default_quarantine_policy: "auto",
    default_migrate_drive: null,
    auto_snapshot_enabled: true,
    auto_snapshot_interval_hours: 24,
    auto_snapshot_max_unpinned_per_volume: 15,
    default_scan_mode: "mft_preferred",
    auto_scan_on_startup: false,
    desktop_notifications_enabled: true,
    notify_only_when_background: true,
    remember_window_bounds: true,
    window_bounds: null,
    sentinel_poll_interval_secs: 15,
    minimize_to_tray_on_close: false,
    surge_alert_toast_enabled: true,
    surge_10m_threshold_mb: 2048,
    surge_1h_threshold_mb: 5120,
  };
  let previewSentinelInstalled = false;
  let previewSentinelRunning = false;
  let previewWatchedVolumes: string[] = ["C:"];
  const previewSentinelAlerts: UsnSurgeAlert[] = [
    {
      alert_id: "preview-surge-c-10m",
      volume: "C:",
      window_kind: "ten_minutes",
      detected_at_ms: PREVIEW_NOW - 180_000,
      net_delta_bytes: Math.round(2.6 * GIB),
      threshold_bytes: 2 * GIB,
      volume_free_bytes: 164 * GIB,
      top_contributors: [
        {
          frn: 1001,
          path: "C:\\Users\\Developer\\Downloads",
          delta_bytes: Math.round(1.9 * GIB),
        },
        {
          frn: 1002,
          path: "C:\\Users\\Developer\\AppData\\Local\\Temp",
          delta_bytes: Math.round(0.7 * GIB),
        },
      ],
      acknowledged: false,
    },
  ];
  const previewUsnCooldowns = new Map<string, UsnAdvisoryCooldownItemDto>();
  const makePreviewUsnKey = (
    volume: string,
    pathPrefix: string,
    recipeKey: string,
  ): string =>
    `${volume.trim().slice(0, 2).toUpperCase()}|${pathPrefix.trim().replace(/[\\/]+$/, "").toLowerCase()}|${recipeKey.trim().toLowerCase()}`;
  const buildPreviewSentinelStatus = (): SentinelServiceStatusDto => ({
    service_name: "DiskPulseService",
    installed: previewSentinelInstalled,
    running: previewSentinelRunning,
    pid: previewSentinelRunning ? 4812 : null,
    start_type: previewSentinelInstalled ? "auto_start" : null,
    binary_path: previewSentinelInstalled
      ? '"C:\\DiskPulse\\DiskPulseSvc.exe" --service'
      : null,
    service_account: previewSentinelInstalled ? "LocalSystem" : null,
    state_label: previewSentinelRunning
      ? "running"
      : previewSentinelInstalled
        ? "stopped"
        : "not_installed",
    service_exe_available: true,
    service_exe_path: "C:\\DiskPulse\\DiskPulseSvc.exe",
    backend_kind: previewSentinelRunning ? "windows_service" : "on_demand_helper",
    pipe_connected: previewSentinelRunning,
    watched_volumes: previewSentinelRunning ? [...previewWatchedVolumes] : [],
    service_memory_working_set_bytes: previewSentinelRunning
      ? 18 * 1024 * 1024
      : null,
    service_uptime_ms: previewSentinelRunning ? 1_240_000 : null,
    last_error: null,
  });
  const resolvePreviewPreferences = (volume: string): UserPreferencesDto => {
    const canonical = volume.toUpperCase().replace(/\\+$/, "");
    const hasCrossDrive = PREVIEW_VOLUMES.some(
      (v) =>
        v.drive_type.toLowerCase() === "fixed" &&
        v.volume.toUpperCase() !== canonical &&
        v.free_bytes > 0,
    );
    const effectiveCleanMode: BatchCleanMode =
      previewPrefs.default_clean_mode ??
      (hasCrossDrive ? "quarantine" : "direct_delete");
    return {
      default_clean_mode: previewPrefs.default_clean_mode,
      effective_default_clean_mode: effectiveCleanMode,
      has_cross_drive_quarantine_target: hasCrossDrive,
      default_quarantine_policy: previewPrefs.default_quarantine_policy,
      default_migrate_drive: previewPrefs.default_migrate_drive,
      auto_snapshot_enabled: previewPrefs.auto_snapshot_enabled,
      auto_snapshot_interval_hours: previewPrefs.auto_snapshot_interval_hours,
      auto_snapshot_max_unpinned_per_volume:
        previewPrefs.auto_snapshot_max_unpinned_per_volume,
      default_scan_mode: previewPrefs.default_scan_mode,
      auto_scan_on_startup: previewPrefs.auto_scan_on_startup,
      desktop_notifications_enabled: previewPrefs.desktop_notifications_enabled,
      notify_only_when_background: previewPrefs.notify_only_when_background,
      remember_window_bounds: previewPrefs.remember_window_bounds,
      window_bounds: previewPrefs.window_bounds,
      sentinel_poll_interval_secs: previewPrefs.sentinel_poll_interval_secs,
      minimize_to_tray_on_close: previewPrefs.minimize_to_tray_on_close,
      surge_alert_toast_enabled: previewPrefs.surge_alert_toast_enabled,
      surge_10m_threshold_mb: previewPrefs.surge_10m_threshold_mb,
      surge_1h_threshold_mb: previewPrefs.surge_1h_threshold_mb,
    };
  };
  const previewBatchProgressListeners = new Set<
    (event: BatchCleanProgressEvent) => void
  >();
  const previewOperationProgressListeners = new Set<
    (event: OperationProgressEventDto) => void
  >();
  const previewActiveTasks = new Set<string>();
  const previewCancelledTasks = new Set<string>();
  const emitPreviewOperationProgress = (event: OperationProgressEventDto) => {
    for (const listener of previewOperationProgressListeners) {
      listener(event);
    }
  };

  const scannedSummaries = new Map<string, NonNullable<HomeOverviewDto["summary"]>>([
    ["C:", makePreviewSummary("C:", true)!],
  ]);
  const fallbackReasons = new Map<string, string | null>([["C:", null]]);

  // Stateful preview ledgers for P3.6 Governance & Safety Net
  let auditSeq = 100;
  let previewAuditLogs: AuditLogEntryDto[] = [
    {
      id: 95,
      created_at: PREVIEW_NOW - 2 * 60 * 60 * 1000,
      action_type: "quarantine_move",
      target: "C:\\Users\\Developer\\AppData\\Local\\npm-cache",
      detail: "跨盘移入 D:\\.DiskPulseQuarantine，C: 立即实释 2.3 GB（7 天观察期）",
      reclaimed: Math.round(2.3 * GIB),
      success: true,
    },
    {
      id: 96,
      created_at: PREVIEW_NOW - 90 * 60 * 1000,
      action_type: "known_folder_redirect",
      target: "C:\\Users\\Developer\\Videos",
      detail: "已知文件夹原生重定向至 D:\\UserData\\Videos（跨盘转移 6.2 GB，已通知 Shell）",
      reclaimed: Math.round(6.2 * GIB),
      success: true,
    },
    {
      id: 97,
      created_at: PREVIEW_NOW - 60 * 60 * 1000,
      action_type: "config_relocate",
      target: "C:\\Users\\Developer\\AppData\\Local\\npm-cache",
      detail: "已备份 .npmrc 并同步改写 cache=D:\\DevCache\\npm-cache（config_backup=config_backups/reloc-prev-cfg-npm/.npmrc.bak）",
      reclaimed: Math.round(1.9 * GIB),
      success: true,
    },
    {
      id: 98,
      created_at: PREVIEW_NOW - 35 * 60 * 1000,
      action_type: "im_cold_archive",
      target: "C:\\Users\\Developer\\Documents\\WeChat Files\\wxid_***9a2f",
      detail: "微信 3.x 冷媒体跨盘归档 3 个文件至 D:\\DiskPulseArchive（跨盘转移 2.8 GB）",
      reclaimed: Math.round(2.8 * GIB),
      success: true,
    },
    {
      id: 94,
      created_at: PREVIEW_NOW - 8 * 60 * 60 * 1000,
      action_type: "quarantine_move",
      target: "C:\\Users\\Developer\\AppData\\Roaming\\Cursor\\Cache",
      detail: "单盘原子暂存至 C:\\ProgramData\\DiskPulse\\Quarantine（暂存待清空，C: 实释 0 B）",
      reclaimed: 0,
      success: true,
    },
    {
      id: 93,
      created_at: PREVIEW_NOW - 2 * DAY_MS,
      action_type: "junction_migrate",
      target: "C:\\Users\\Developer\\.ollama\\models",
      detail: "目录联接搬家至 D:\\AIModels\\ollama（SHA-256 校验通过）",
      reclaimed: Math.round(28.4 * GIB),
      success: true,
    },
    {
      id: 92,
      created_at: PREVIEW_NOW - 3 * DAY_MS,
      action_type: "env_redirect",
      target: "HF_HOME",
      detail: "写入 HKCU\\Environment\\HF_HOME = D:\\AIModels\\huggingface 并广播 WM_SETTINGCHANGE",
      reclaimed: 0,
      success: true,
    },
    {
      id: 91,
      created_at: PREVIEW_NOW - 5 * DAY_MS,
      action_type: "guard_blocked",
      target: "C:\\Windows\\WinSxS",
      detail: "系统核心受保护黑名单拦截：禁止直接删除或创建 Junction",
      reclaimed: 0,
      success: false,
    },
  ];

  let previewQuarantineItems: QuarantineItemDto[] = [
    {
      id: "q-prev-cross-1",
      name: "npm-cache",
      orig_path: "C:\\Users\\Developer\\AppData\\Local\\npm-cache",
      orig_volume: "C:",
      staged_path: "D:\\.DiskPulseQuarantine\\q-prev-cross-1\\npm-cache",
      location_mode: "cross_drive",
      size_bytes: Math.round(2.3 * GIB),
      immediate_reclaim_bytes: Math.round(2.3 * GIB),
      staged_pending_bytes: 0,
      moved_at: PREVIEW_NOW - 2 * 60 * 60 * 1000,
      expire_at: PREVIEW_NOW + 7 * DAY_MS - 2 * 60 * 60 * 1000,
      status: "active",
      is_expired: false,
      remaining_days: 7,
    },
    {
      id: "q-prev-same-1",
      name: "Cursor\\Cache",
      orig_path: "C:\\Users\\Developer\\AppData\\Roaming\\Cursor\\Cache",
      orig_volume: "C:",
      staged_path: "C:\\ProgramData\\DiskPulse\\Quarantine\\q-prev-same-1\\Cache",
      location_mode: "same_drive",
      size_bytes: Math.round(4.6 * GIB),
      immediate_reclaim_bytes: 0,
      staged_pending_bytes: Math.round(4.6 * GIB),
      moved_at: PREVIEW_NOW - 8 * 60 * 60 * 1000,
      expire_at: PREVIEW_NOW + 6 * DAY_MS,
      status: "active",
      is_expired: false,
      remaining_days: 6,
    },
    {
      id: "q-prev-expired-1",
      name: "Media Cache Files",
      orig_path: "C:\\Users\\Developer\\AppData\\Local\\Adobe\\Common\\Media Cache Files",
      orig_volume: "C:",
      staged_path: "C:\\ProgramData\\DiskPulse\\Quarantine\\q-prev-expired-1\\Media Cache Files",
      location_mode: "same_drive",
      size_bytes: Math.round(3.2 * GIB),
      immediate_reclaim_bytes: 0,
      staged_pending_bytes: Math.round(3.2 * GIB),
      moved_at: PREVIEW_NOW - 9 * DAY_MS,
      expire_at: PREVIEW_NOW - 2 * DAY_MS,
      status: "active",
      is_expired: true,
      remaining_days: 0,
    },
  ];

  let previewJunctions: JunctionEntryDto[] = [
    {
      id: "j-prev-active-1",
      name: "models",
      source_path: "C:\\Users\\Developer\\.ollama\\models",
      target_path: "D:\\AIModels\\ollama",
      size_bytes: Math.round(28.4 * GIB),
      state: "active",
      sha256_root: "a94f81c2e70d3b6591a0c4e8f21b3d7a5e6c9012f48b7a6c5d4e3f2a1b0c9d8e",
      created_at: PREVIEW_NOW - 2 * DAY_MS,
      updated_at: PREVIEW_NOW - 2 * DAY_MS,
      health_status: "healthy",
      health_detail: null,
    },
    {
      id: "j-prev-int-1",
      name: "huggingface\\hub",
      source_path: "C:\\Users\\Developer\\.cache\\huggingface\\hub",
      target_path: "D:\\AIModels\\huggingface\\hub",
      size_bytes: Math.round(14.8 * GIB),
      state: "verified",
      sha256_root: "f01e23a4b5c6d7e890123456789abcdef0123456789abcdef0123456789abcde",
      created_at: PREVIEW_NOW - 30 * 60 * 1000,
      updated_at: PREVIEW_NOW - 28 * 60 * 1000,
      health_status: "interrupted",
      health_detail: "事务在 verified 阶段中断，等待续跑或安全回滚",
    },
    {
      id: "j-prev-priv-1",
      name: "PyCharm 2025.3",
      source_path: "C:\\Program Files\\JetBrains\\PyCharm 2025.3",
      target_path: "D:\\AppRelocate\\PyCharm 2025.3",
      size_bytes: Math.round(3.1 * GIB),
      state: "active",
      sha256_root: "7c2d91e4f80b6a5d4e3c2b1a0987654321fedcba0123456789abcdef01234567",
      created_at: PREVIEW_NOW - 4 * DAY_MS,
      updated_at: PREVIEW_NOW - 4 * DAY_MS,
      health_status: "healthy",
      health_detail: null,
    },
  ];

  const previewEnvValues = new Map<string, string>([
    ["HF_HOME", "D:\\AIModels\\huggingface"],
    ["CARGO_HOME", "D:\\DevCache\\cargo"],
  ]);

  const previewEnvCatalog: Array<{
    rule_id: string;
    tool_name: string;
    category: RuleCategory;
    env_var: string;
    label: string;
    default_subdir: string;
    default_source_path: string;
    explain_summary: string;
    default_source_exists: boolean;
    is_tool_installed: boolean;
    installed_signal: string | null;
  }> = [
    {
      rule_id: "ai-uv-cache",
      tool_name: "Python uv / uvx 包缓存",
      category: "ai",
      env_var: "UV_CACHE_DIR",
      label: "配置 UV_CACHE_DIR 引流至其他盘",
      default_subdir: "DevCache\\uv",
      default_source_path: "C:\\Users\\Developer\\AppData\\Local\\uv\\cache",
      explain_summary: "AI 编程与 MCP 工具通过 uv/uvx 下载的 Python wheel 缓存。",
      default_source_exists: true,
      is_tool_installed: true,
      installed_signal: "检测到本地默认数据目录",
    },
    {
      rule_id: "ai-ollama-models",
      tool_name: "Ollama 本地模型权重",
      category: "ai",
      env_var: "OLLAMA_MODELS",
      label: "配置 OLLAMA_MODELS 引流至其他盘",
      default_subdir: "AIModels\\ollama",
      default_source_path: "C:\\Users\\Developer\\.ollama\\models",
      explain_summary: "本地大语言模型 GGUF/Blob 权重，建议直接存于非系统盘。",
      default_source_exists: true,
      is_tool_installed: true,
      installed_signal: "检测到命令 ollama.exe",
    },
    {
      rule_id: "ai-huggingface-hub",
      tool_name: "Hugging Face Hub 缓存",
      category: "ai",
      env_var: "HF_HOME",
      label: "配置 HF_HOME 引流至其他盘",
      default_subdir: "AIModels\\huggingface",
      default_source_path: "C:\\Users\\Developer\\.cache\\huggingface",
      explain_summary: "Transformers / Diffusers 模型权重与分词器缓存目录。",
      default_source_exists: false,
      is_tool_installed: true,
      installed_signal: "已配置用户环境变量",
    },
    {
      rule_id: "dev-pip-cache",
      tool_name: "Python pip 下载缓存",
      category: "dev",
      env_var: "PIP_CACHE_DIR",
      label: "配置 PIP_CACHE_DIR 引流至其他盘",
      default_subdir: "DevCache\\pip",
      default_source_path: "C:\\Users\\Developer\\AppData\\Local\\pip\\cache",
      explain_summary: "pip wheel 与 HTTP 下载缓存。",
      default_source_exists: true,
      is_tool_installed: true,
      installed_signal: "检测到命令 pip.exe",
    },
    {
      rule_id: "dev-npm-cache",
      tool_name: "Node.js npm 包缓存",
      category: "dev",
      env_var: "NPM_CONFIG_CACHE",
      label: "配置 NPM_CONFIG_CACHE 引流至其他盘",
      default_subdir: "DevCache\\npm",
      default_source_path: "C:\\Users\\Developer\\AppData\\Local\\npm-cache",
      explain_summary: "npm 安装时保留的包压缩缓存。",
      default_source_exists: true,
      is_tool_installed: true,
      installed_signal: "已安装应用：Node.js",
    },
    {
      rule_id: "dev-playwright",
      tool_name: "Playwright 浏览器内核",
      category: "dev",
      env_var: "PLAYWRIGHT_BROWSERS_PATH",
      label: "配置 PLAYWRIGHT_BROWSERS_PATH 引流至其他盘",
      default_subdir: "DevCache\\ms-playwright",
      default_source_path: "C:\\Users\\Developer\\AppData\\Local\\ms-playwright",
      explain_summary: "自动化测试多版本 Chromium / Firefox / WebKit 二进制内核。",
      default_source_exists: false,
      is_tool_installed: false,
      installed_signal: null,
    },
  ];

  const appendPreviewAudit = (
    actionType: string,
    target: string,
    detail: string,
    reclaimed: number,
    success = true,
  ): number => {
    auditSeq += 1;
    previewAuditLogs = [
      {
        id: auditSeq,
        created_at: Date.now(),
        action_type: actionType,
        target,
        detail,
        reclaimed,
        success,
      },
      ...previewAuditLogs,
    ];
    return auditSeq;
  };

  const computePreviewQuarantineSummary = () => {
    let activeCount = 0;
    let crossCount = 0;
    let crossBytes = 0;
    let sameCount = 0;
    let sameBytes = 0;
    let expCount = 0;
    let expBytes = 0;
    let restoredCount = 0;
    let purgedCount = 0;
    let purgedBytes = 0;

    for (const it of previewQuarantineItems) {
      if (it.status === "active") {
        activeCount += 1;
        if (it.location_mode === "cross_drive") {
          crossCount += 1;
          crossBytes += it.size_bytes;
        } else {
          sameCount += 1;
          sameBytes += it.size_bytes;
        }
        if (it.is_expired) {
          expCount += 1;
          expBytes += it.size_bytes;
        }
      } else if (it.status === "restored") {
        restoredCount += 1;
      } else if (it.status === "purged") {
        purgedCount += 1;
        purgedBytes += it.size_bytes;
      }
    }
    return {
      active_count: activeCount,
      cross_drive_active_count: crossCount,
      cross_drive_reclaimed_bytes: crossBytes,
      same_drive_active_count: sameCount,
      same_drive_staged_bytes: sameBytes,
      expired_reminder_count: expCount,
      expired_reminder_bytes: expBytes,
      restored_count: restoredCount,
      purged_count: purgedCount,
      total_purged_bytes: purgedBytes,
    };
  };

  const computePreviewJunctionSummary = () => {
    let activeCount = 0;
    let activeBytes = 0;
    let interruptedCount = 0;
    let restoredCount = 0;
    for (const j of previewJunctions) {
      if (j.state === "active") {
        activeCount += 1;
        activeBytes += j.size_bytes;
      } else if (j.state === "restored") {
        restoredCount += 1;
      } else {
        interruptedCount += 1;
      }
    }
    return {
      active_count: activeCount,
      active_total_bytes: activeBytes,
      interrupted_count: interruptedCount,
      restored_count: restoredCount,
    };
  };

  const computePreviewAuditSummary = () => {
    let successCount = 0;
    let failureCount = 0;
    let totalReclaimed = 0;
    for (const a of previewAuditLogs) {
      if (a.success) {
        successCount += 1;
        totalReclaimed += a.reclaimed;
      } else {
        failureCount += 1;
      }
    }
    return {
      total_entries: previewAuditLogs.length,
      success_count: successCount,
      failure_count: failureCount,
      total_reclaimed_bytes: totalReclaimed,
    };
  };

  const buildPreviewEnvList = (preferredDrive?: string | null): EnvRedirectListDto => {
    const targetDrives = PREVIEW_VOLUMES.filter(
      (v) => !v.is_system_drive && v.drive_type === "fixed",
    ).map((v) => ({
      volume: v.volume,
      label: v.label,
      free_bytes: v.free_bytes,
      total_capacity: v.total_capacity,
      is_ntfs: v.is_ntfs,
    }));
    const selectedDrive =
      (preferredDrive &&
      targetDrives.some(
        (d) => d.volume.toUpperCase() === preferredDrive.toUpperCase(),
      )
        ? preferredDrive.toUpperCase()
        : targetDrives[0]?.volume) ?? null;

    let redirectedCount = 0;
    const itemsWithOrder = previewEnvCatalog.map((entry, idx) => {
      const cur = previewEnvValues.get(entry.env_var) ?? null;
      const isNonSystem = Boolean(cur && !cur.toUpperCase().startsWith("C:"));
      if (isNonSystem) redirectedCount += 1;
      const isInstalled = Boolean(cur) || entry.is_tool_installed;
      const installedSignal = cur ? "已配置用户环境变量" : entry.installed_signal;
      const item: EnvRedirectItemDto = {
        rule_id: entry.rule_id,
        tool_name: entry.tool_name,
        category: entry.category,
        env_var: entry.env_var,
        label: entry.label,
        default_subdir: entry.default_subdir,
        default_source_path: entry.default_source_path,
        default_source_exists: entry.default_source_exists,
        current_value: cur,
        effective_path: cur ?? entry.default_source_path,
        suggested_target_path: selectedDrive
          ? `${selectedDrive}\\${entry.default_subdir}`
          : null,
        status: cur
          ? isNonSystem
            ? "redirected"
            : "custom_system_drive"
          : "default_system_drive",
        explain_summary: entry.explain_summary,
        is_tool_installed: isInstalled,
        installed_signal: installedSignal,
      };
      return { item, idx };
    });

    itemsWithOrder.sort((a, b) => {
      if (a.item.is_tool_installed !== b.item.is_tool_installed) {
        return a.item.is_tool_installed ? -1 : 1;
      }
      const aRedirected = a.item.status === "redirected";
      const bRedirected = b.item.status === "redirected";
      if (aRedirected !== bRedirected) {
        return aRedirected ? 1 : -1;
      }
      return a.idx - b.idx;
    });

    const items = itemsWithOrder.map((w) => w.item);

    return {
      items,
      redirected_count: redirectedCount,
      total_count: items.length,
      available_target_drives: targetDrives,
      selected_target_drive: selectedDrive,
    };
  };

  const previewIgnoredPaths: IgnoredPathEntryDto[] = [];
  const previewUserRules: UserRuleItemDto[] = [];
  const getPreviewIgnoredKeySet = () =>
    new Set(previewIgnoredPaths.map((e) => e.normalized_path));
  const isPreviewPathIgnored = (fullPath: string): boolean =>
    isPathIgnoredBySet(fullPath, getPreviewIgnoredKeySet());
  const normalizePreviewPath = (raw: string): string =>
    raw.trim().replace(/\//g, "\\").replace(/\\+$/, "").toLowerCase();
  const findPreviewIgnoredDescendants = (fullPath: string): string[] => {
    const norm = normalizePreviewPath(fullPath);
    if (!norm) return [];
    return previewIgnoredPaths
      .filter((entry) => {
        const ig = entry.normalized_path;
        return ig.length > norm.length && ig.startsWith(norm) && ig[norm.length] === "\\";
      })
      .map((entry) => entry.display_path);
  };
  let previewPlanSeq = 1;
  const previewScanGeneration = new Map<string, number>([
    ["C:", 1],
    ["D:", 1],
  ]);
  const previewQuarantinedDormantPaths = new Set<string>();
  let previewWofBatchSeq = 4;
  const previewWofBatches: WofBatchItemDto[] = [
    {
      batch_id: "wof-preview-003",
      volume: "C:",
      volume_serial: 0x4a82_91c3,
      root_path: "C:\\Program Files\\JetBrains\\RustRover",
      algorithm: "xpress8k",
      created_at_ms: PREVIEW_NOW - 2 * DAY_MS,
      updated_at_ms: PREVIEW_NOW - 2 * DAY_MS,
      status: "completed",
      total_candidates: 4_820,
      files_compressed: 4_120,
      files_skipped: 700,
      files_failed: 0,
      before_physical_bytes: Math.round(3.6 * GIB),
      after_physical_bytes: Math.round(2.1 * GIB),
      saved_bytes: Math.round(1.5 * GIB),
      undone_at_ms: null,
      undoable_files: 4_120,
      undone_files: 0,
      undo_skipped_changed_files: 0,
      undo_failed_files: 0,
      undo_required_space_bytes: Math.round(1.5 * GIB) + 64 * MIB,
      can_undo: true,
    },
    {
      batch_id: "wof-preview-002",
      volume: "C:",
      volume_serial: 0x4a82_91c3,
      root_path: "C:\\Users\\Alice\\AppData\\Local\\Programs\\cursor",
      algorithm: "xpress16k",
      created_at_ms: PREVIEW_NOW - 5 * DAY_MS,
      updated_at_ms: PREVIEW_NOW - 5 * DAY_MS,
      status: "interrupted",
      total_candidates: 3_200,
      files_compressed: 1_536,
      files_skipped: 120,
      files_failed: 0,
      before_physical_bytes: Math.round(1.2 * GIB),
      after_physical_bytes: Math.round(0.75 * GIB),
      saved_bytes: Math.round(0.45 * GIB),
      undone_at_ms: null,
      undoable_files: 1_536,
      undone_files: 0,
      undo_skipped_changed_files: 0,
      undo_failed_files: 0,
      undo_required_space_bytes: Math.round(0.45 * GIB) + 64 * MIB,
      can_undo: true,
    },
    {
      batch_id: "wof-preview-001",
      volume: "D:",
      volume_serial: 0x7b31_2209,
      root_path: "D:\\Games\\CyberToolSDK",
      algorithm: "lzx",
      created_at_ms: PREVIEW_NOW - 12 * DAY_MS,
      updated_at_ms: PREVIEW_NOW - 10 * DAY_MS,
      status: "undone",
      total_candidates: 2_100,
      files_compressed: 1_800,
      files_skipped: 300,
      files_failed: 0,
      before_physical_bytes: Math.round(2.4 * GIB),
      after_physical_bytes: Math.round(1.5 * GIB),
      saved_bytes: Math.round(0.9 * GIB),
      undone_at_ms: PREVIEW_NOW - 10 * DAY_MS,
      undoable_files: 0,
      undone_files: 1_788,
      undo_skipped_changed_files: 12,
      undo_failed_files: 0,
      undo_required_space_bytes: 0,
      can_undo: false,
    },
  ];
  const computePreviewWofSummary = (): WofLedgerSummary => ({
    total_batches: previewWofBatches.length,
    active_undoable_batches: previewWofBatches.filter((b) => b.can_undo).length,
    interrupted_batches: previewWofBatches.filter(
      (b) => b.status === "interrupted",
    ).length,
    undone_batches: previewWofBatches.filter((b) => b.status === "undone")
      .length,
    total_compressed_files: previewWofBatches.reduce(
      (acc, b) => acc + b.files_compressed,
      0,
    ),
    total_saved_bytes: previewWofBatches.reduce(
      (acc, b) => acc + (b.status === "undone" ? 0 : b.saved_bytes),
      0,
    ),
  });
  const previewActionPlans = new Map<
    string,
    {
      plan: ActionPlan;
      state: PlanLifecycleState;
      cleanMode: BatchCleanMode;
      quarantinePolicy: QuarantineModePolicy;
      targets: Map<string, { fullPath: string; identity: string; bytes: number }>;
      wofMeta?: { rootPath: string; volume: string; algorithm: WofAlgorithm };
      wofUndoBatchId?: string;
      v17Meta?: Record<string, unknown>;
    }
  >();

  let previewRelocationSeq = 1;
  let previewUninstallSeq = 1;
  let previewDuplicateSeq = 1;
  let previewAutopilotSeq = 2;
  const previewUserPlaybooks: UserPlaybookEntryDto[] = [];
  let previewPlaybooksInitialized = false;
  const previewDuplicateReports = new Map<string, DuplicateDiscoveryReportDto>();
  const previewAutopilotSchedules: AutopilotScheduleItemDto[] = [
    {
      schedule_id: "sched-prev-daily-cache",
      name: "每日安全缓存预检",
      volume: "C:",
      schedule_kind: "safe_cache",
      playbook_id: null,
      mode: "preflight_only",
      enabled: true,
      interval_hours: 24,
      max_reclaim_bytes: 5 * GIB,
      max_items: 50,
      config: { categories: ["dev", "browser"] },
      config_json: JSON.stringify({ categories: ["browser", "dev"] }),
      policy_fingerprint:
        "8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b",
      os_task_registered: false,
      os_task_path: "\\DiskPulse\\Schedule-sched-prev-daily-cache",
      last_run_at_ms: PREVIEW_NOW - 12 * 3_600_000,
      next_run_at_ms: PREVIEW_NOW + 12 * 3_600_000,
      created_at_ms: PREVIEW_NOW - 3 * DAY_MS,
      updated_at_ms: PREVIEW_NOW - 12 * 3_600_000,
      cli_dry_run_command:
        "diskpulse-cli.exe schedule run --id sched-prev-daily-cache --dry-run --json",
      cli_apply_command: null,
    },
  ];
  const previewAutopilotRuns: AutopilotRunRecordDto[] = [
    {
      run_id: "aprun-prev-001",
      schedule_id: "sched-prev-daily-cache",
      trigger_source: "desktop_scheduler",
      mode: "dry_run",
      status: "succeeded",
      candidates_found: 4,
      items_processed: 4,
      reclaimed_bytes: 0,
      cross_volume_moved_bytes: 0,
      same_volume_staged_bytes: 0,
      pending_async_bytes: 0,
      summary: "策略「每日安全缓存预检」[只读预检/succeeded]：发现 4 项安全缓存（零磁盘变更）",
      report_json: null,
      started_at_ms: PREVIEW_NOW - 12 * 3_600_000,
      finished_at_ms: PREVIEW_NOW - 12 * 3_600_000 + 280,
    },
  ];
  const computePreviewAutopilotSummary = () => ({
    total_schedules: previewAutopilotSchedules.length,
    enabled_schedules: previewAutopilotSchedules.filter((s) => s.enabled).length,
    total_runs: previewAutopilotRuns.length,
    succeeded_runs: previewAutopilotRuns.filter((r) => r.status === "succeeded").length,
    partial_runs: previewAutopilotRuns.filter((r) => r.status === "partial").length,
    blocked_runs: previewAutopilotRuns.filter((r) => r.status === "blocked").length,
    failed_runs: previewAutopilotRuns.filter((r) => r.status === "failed").length,
    interrupted_runs: previewAutopilotRuns.filter((r) => r.status === "interrupted").length,
    total_reclaimed_bytes: previewAutopilotRuns.reduce((acc, r) => acc + r.reclaimed_bytes, 0),
  });
  const previewUninstallSessions = new Map<
    string,
    {
      record: UninstallSessionRecordDto;
      candidates: ReviewedUninstallResidueCandidateDto[];
      protectedSharedPaths: Array<{
        path: string;
        conflicting_software_ids: string[];
        conflicting_display_names: string[];
        reason: string;
      }>;
    }
  >();
  let previewRelocationRecords: RelocationRecordDto[] = [
    {
      record_id: "reloc-prev-kf-videos",
      relocation_kind: "known_folder",
      adapter_id: "kf:videos",
      display_name: "视频 (Videos)",
      source_path: "C:\\Users\\Developer\\Videos",
      target_path: "D:\\UserData\\Videos",
      moved_bytes: Math.round(6.2 * GIB),
      file_count: 84,
      status: "active",
      reversible: true,
      before_state_json: JSON.stringify({
        folder_id: "videos",
        previous_path: "C:\\Users\\Developer\\Videos",
      }),
      after_state_json: JSON.stringify({
        folder_id: "videos",
        current_path: "D:\\UserData\\Videos",
      }),
      config_backup_path: null,
      note: "已通过 IKnownFolderManager::Redirect 完成迁移并通知 Shell 命名空间。",
      created_at_ms: PREVIEW_NOW - 90 * 60 * 1000,
      updated_at_ms: PREVIEW_NOW - 90 * 60 * 1000,
      rolled_back_at_ms: null,
      can_rollback: true,
    },
    {
      record_id: "reloc-prev-cfg-npm",
      relocation_kind: "config_relocate",
      adapter_id: "cfg:npm",
      display_name: "npm 全局包缓存",
      source_path: "C:\\Users\\Developer\\AppData\\Local\\npm-cache",
      target_path: "D:\\DevCache\\npm-cache",
      moved_bytes: Math.round(1.9 * GIB),
      file_count: 4820,
      status: "active",
      reversible: true,
      before_state_json: JSON.stringify({
        env_var: "NPM_CONFIG_CACHE",
        previous_env_value: null,
        config_file_path: "C:\\Users\\Developer\\.npmrc",
      }),
      after_state_json: JSON.stringify({
        env_var: "NPM_CONFIG_CACHE",
        target_path: "D:\\DevCache\\npm-cache",
      }),
      config_backup_path: "config_backups/reloc-prev-cfg-npm/.npmrc.bak",
      note: "已同步备份 .npmrc 并改写 cache=，保留原文件注释。",
      created_at_ms: PREVIEW_NOW - 60 * 60 * 1000,
      updated_at_ms: PREVIEW_NOW - 60 * 60 * 1000,
      rolled_back_at_ms: null,
      can_rollback: true,
    },
  ];

  const computePreviewRelocationSummary = (): RelocationLedgerSummary => ({
    total_records: previewRelocationRecords.length,
    active_records: previewRelocationRecords.filter((r) => r.status === "active").length,
    partial_records: previewRelocationRecords.filter((r) => r.status === "partial").length,
    interrupted_records: previewRelocationRecords.filter((r) => r.status === "interrupted").length,
    rolled_back_records: previewRelocationRecords.filter((r) => r.status === "rolled_back").length,
    failed_records: previewRelocationRecords.filter((r) => r.status === "failed").length,
    total_moved_bytes: previewRelocationRecords.reduce(
      (acc, r) => acc + (r.status === "rolled_back" ? 0 : r.moved_bytes),
      0,
    ),
  });

  let previewImBatchSeq = 2;
  const previewImEntriesByBatch = new Map<string, ImArchiveEntryDto[]>([
    [
      "imarc-prev-wechat-001",
      [
        {
          batch_id: "imarc-prev-wechat-001",
          rel_path: "FileStorage\\Video\\2025-09\\demo_release.mp4",
          media_category: "video",
          orig_full_path:
            "C:\\Users\\Developer\\Documents\\WeChat Files\\wxid_***9a2f\\FileStorage\\Video\\2025-09\\demo_release.mp4",
          archive_full_path:
            "D:\\DiskPulseArchive\\wechat_v3\\a8f29c01\\imarc-prev-wechat-001\\FileStorage\\Video\\2025-09\\demo_release.mp4",
          file_size: Math.round(1.4 * GIB),
          physical_bytes: Math.round(1.4 * GIB),
          mtime_ms: PREVIEW_NOW - 140 * DAY_MS,
          sha256: "e1b8a4c9f230456789abcdef0123456789abcdef0123456789abcdef01234567",
          status: "archived",
          error_note: null,
        },
        {
          batch_id: "imarc-prev-wechat-001",
          rel_path: "FileStorage\\File\\2025-10\\architecture_v2.pdf",
          media_category: "file",
          orig_full_path:
            "C:\\Users\\Developer\\Documents\\WeChat Files\\wxid_***9a2f\\FileStorage\\File\\2025-10\\architecture_v2.pdf",
          archive_full_path:
            "D:\\DiskPulseArchive\\wechat_v3\\a8f29c01\\imarc-prev-wechat-001\\FileStorage\\File\\2025-10\\architecture_v2.pdf",
          file_size: Math.round(420 * MIB),
          physical_bytes: Math.round(420 * MIB),
          mtime_ms: PREVIEW_NOW - 115 * DAY_MS,
          sha256: "b4d7c1e09876543210fedcba9876543210fedcba9876543210fedcba98765432",
          status: "archived",
          error_note: null,
        },
        {
          batch_id: "imarc-prev-wechat-001",
          rel_path: "FileStorage\\Video\\2025-08\\standup_recording.mp4",
          media_category: "video",
          orig_full_path:
            "C:\\Users\\Developer\\Documents\\WeChat Files\\wxid_***9a2f\\FileStorage\\Video\\2025-08\\standup_recording.mp4",
          archive_full_path:
            "D:\\DiskPulseArchive\\wechat_v3\\a8f29c01\\imarc-prev-wechat-001\\FileStorage\\Video\\2025-08\\standup_recording.mp4",
          file_size: Math.round(980 * MIB),
          physical_bytes: Math.round(980 * MIB),
          mtime_ms: PREVIEW_NOW - 165 * DAY_MS,
          sha256: "9a3f7d2e112233445566778899aabbccddeeff00112233445566778899aabbcc",
          status: "archived",
          error_note: null,
        },
      ],
    ],
  ]);

  let previewImArchiveBatches: ImArchiveBatchDto[] = [
    {
      batch_id: "imarc-prev-wechat-001",
      app_kind: "wechat_v3",
      account_label: "wxid_***9a2f",
      source_root: "C:\\Users\\Developer\\Documents\\WeChat Files\\wxid_***9a2f",
      archive_root:
        "D:\\DiskPulseArchive\\wechat_v3\\a8f29c01\\imarc-prev-wechat-001",
      min_age_days: 90,
      status: "completed",
      total_files: 3,
      archived_files: 3,
      restored_files: 0,
      failed_files: 0,
      archived_bytes: Math.round(1.4 * GIB + 420 * MIB + 980 * MIB),
      manifest_path:
        "D:\\DiskPulseArchive\\wechat_v3\\a8f29c01\\imarc-prev-wechat-001\\manifest.json",
      created_at_ms: PREVIEW_NOW - 35 * 60 * 1000,
      updated_at_ms: PREVIEW_NOW - 35 * 60 * 1000,
      restorable_files: 3,
      restorable_bytes: Math.round(1.4 * GIB + 420 * MIB + 980 * MIB),
      restore_skipped_conflict_files: 0,
      restore_failed_files: 0,
      can_restore: true,
    },
  ];

  const computePreviewImSummary = (): ImArchiveLedgerSummary => ({
    total_batches: previewImArchiveBatches.length,
    restorable_batches: previewImArchiveBatches.filter((b) => b.can_restore).length,
    interrupted_batches: previewImArchiveBatches.filter(
      (b) => b.status === "interrupted",
    ).length,
    restored_batches: previewImArchiveBatches.filter(
      (b) => b.status === "restored",
    ).length,
    total_archived_files: previewImArchiveBatches.reduce(
      (acc, b) => acc + b.archived_files,
      0,
    ),
    total_restored_files: previewImArchiveBatches.reduce(
      (acc, b) => acc + b.restored_files,
      0,
    ),
    total_archived_bytes: previewImArchiveBatches.reduce(
      (acc, b) => acc + b.archived_bytes,
      0,
    ),
  });

  const SHARED_HARDLINK_WARNING =
    "含硬链接共享文件（如 pnpm store），仅在全部引用移除后才彻底释放物理块。";

  interface PreviewDormantSeed {
    volume: string;
    item: DormantArtifactItemDto;
  }

  const buildPreviewDormantSeeds = (): PreviewDormantSeed[] => {
    const now = PREVIEW_NOW;
    return [
      {
        volume: "C:",
        item: {
          path_hash: "d45b000000000001",
          artifact_path: "C:\\Workspace\\rust-telemetry-cli\\target",
          project_root_path: "C:\\Workspace\\rust-telemetry-cli",
          artifact_name: "target",
          project_name: "rust-telemetry-cli",
          ecosystem: "cargo",
          ecosystem_label: "Cargo (Rust)",
          allocated_bytes: Math.round(4.6 * GIB),
          logical_bytes: Math.round(4.6 * GIB),
          file_count: 14_820,
          dir_count: 860,
          detection_confidence: "high",
          activity: {
            last_activity_ms: now - 95 * DAY_MS,
            days_since_activity: 95,
            time_source: "regular_files",
            latest_file_mtime_ms: now - 95 * DAY_MS,
            latest_dir_mtime_ms: now - 90 * DAY_MS,
            valid_file_count: 412,
            missing_mtime_file_count: 0,
            future_mtime_file_count: 0,
            missing_identity_file_count: 0,
            confidence: "high",
            degrade_reasons: [],
          },
          activity_status: "dormant",
          default_selected: true,
          quarantine_only: true,
          requires_elevation: false,
          usn_recent_write: false,
          usn_recent_write_window: null,
          usn_recent_write_path: null,
          usn_recent_write_delta_bytes: null,
          last_usn_event_at_ms: null,
          lock_check: {
            status: "clear",
            is_confirmed_unlocked: true,
            scanned_file_count: 3_120,
            max_files_limit: 4096,
            max_depth_limit: 16,
            truncated: false,
            processes: [],
            note: null,
            error_code: null,
          },
          hardlinks: {
            has_shared_hardlinks: false,
            shared_hardlink_file_count: 0,
            deduped_duplicate_count: 0,
            primary_shared_allocated_bytes: 0,
            missing_identity_file_count: 0,
          },
          evidence: {
            matched_markers: ["Cargo.toml", "target/debug", "target/CACHEDIR.TAG"],
            has_lockfile: null,
            folded_nested_count: 1,
            folded_nested_ecosystems: ["node"],
          },
          warnings: [],
        },
      },
      {
        volume: "C:",
        item: {
          path_hash: "d45b000000000002",
          artifact_path: "C:\\Workspace\\web-console-v2\\node_modules",
          project_root_path: "C:\\Workspace\\web-console-v2",
          artifact_name: "node_modules",
          project_name: "web-console-v2",
          ecosystem: "node",
          ecosystem_label: "Node.js",
          allocated_bytes: Math.round(2.1 * GIB),
          logical_bytes: Math.round(2.1 * GIB),
          file_count: 42_600,
          dir_count: 5_140,
          detection_confidence: "high",
          activity: {
            last_activity_ms: now - 72 * DAY_MS,
            days_since_activity: 72,
            time_source: "regular_files",
            latest_file_mtime_ms: now - 72 * DAY_MS,
            latest_dir_mtime_ms: now - 70 * DAY_MS,
            valid_file_count: 680,
            missing_mtime_file_count: 0,
            future_mtime_file_count: 0,
            missing_identity_file_count: 0,
            confidence: "high",
            degrade_reasons: [],
          },
          activity_status: "dormant",
          default_selected: false,
          quarantine_only: true,
          requires_elevation: false,
          usn_recent_write: false,
          usn_recent_write_window: null,
          usn_recent_write_path: null,
          usn_recent_write_delta_bytes: null,
          last_usn_event_at_ms: null,
          lock_check: {
            status: "incomplete_truncated",
            is_confirmed_unlocked: false,
            scanned_file_count: 4096,
            max_files_limit: 4096,
            max_depth_limit: 16,
            truncated: true,
            processes: [],
            note: "占用检查未完整完成：目录文件数达到 4096 / 深度 16 截断上限，请执行前手动确认关闭相关 IDE/构建进程。",
            error_code: null,
          },
          hardlinks: {
            has_shared_hardlinks: true,
            shared_hardlink_file_count: 18_420,
            deduped_duplicate_count: 4_110,
            primary_shared_allocated_bytes: Math.round(1.3 * GIB),
            missing_identity_file_count: 0,
          },
          evidence: {
            matched_markers: ["package.json", "pnpm-lock.yaml"],
            has_lockfile: true,
            folded_nested_count: 3,
            folded_nested_ecosystems: ["node"],
          },
          warnings: [
            SHARED_HARDLINK_WARNING,
            "占用检查未完整完成（触发 4096 文件 / 深度 16 上限截断），已取消默认勾选。",
          ],
        },
      },
      {
        volume: "C:",
        item: {
          path_hash: "d45b000000000003",
          artifact_path: "C:\\Workspace\\legacy-widget\\node_modules",
          project_root_path: "C:\\Workspace\\legacy-widget",
          artifact_name: "node_modules",
          project_name: "legacy-widget",
          ecosystem: "node",
          ecosystem_label: "Node.js",
          allocated_bytes: Math.round(840 * MIB),
          logical_bytes: Math.round(840 * MIB),
          file_count: 11_200,
          dir_count: 1_240,
          detection_confidence: "medium",
          activity: {
            last_activity_ms: now - 120 * DAY_MS,
            days_since_activity: 120,
            time_source: "regular_files",
            latest_file_mtime_ms: now - 120 * DAY_MS,
            latest_dir_mtime_ms: now - 120 * DAY_MS,
            valid_file_count: 95,
            missing_mtime_file_count: 0,
            future_mtime_file_count: 0,
            missing_identity_file_count: 0,
            confidence: "high",
            degrade_reasons: [],
          },
          activity_status: "dormant",
          default_selected: false,
          quarantine_only: true,
          requires_elevation: false,
          usn_recent_write: false,
          usn_recent_write_window: null,
          usn_recent_write_path: null,
          usn_recent_write_delta_bytes: null,
          last_usn_event_at_ms: null,
          lock_check: {
            status: "clear",
            is_confirmed_unlocked: true,
            scanned_file_count: 1_900,
            max_files_limit: 4096,
            max_depth_limit: 16,
            truncated: false,
            processes: [],
            note: null,
            error_code: null,
          },
          hardlinks: {
            has_shared_hardlinks: false,
            shared_hardlink_file_count: 0,
            deduped_duplicate_count: 0,
            primary_shared_allocated_bytes: 0,
            missing_identity_file_count: 0,
          },
          evidence: {
            matched_markers: ["package.json"],
            has_lockfile: false,
            folded_nested_count: 0,
            folded_nested_ecosystems: [],
          },
          warnings: [
            "项目根目录缺少锁文件（package-lock.json / pnpm-lock.yaml / yarn.lock），可能含本地修改或重装版本漂移，默认未勾选。",
          ],
        },
      },
      {
        volume: "C:",
        item: {
          path_hash: "d45b000000000004",
          artifact_path: "C:\\Workspace\\erp-sync-tool\\bin",
          project_root_path: "C:\\Workspace\\erp-sync-tool",
          artifact_name: "bin",
          project_name: "erp-sync-tool",
          ecosystem: "dotnet",
          ecosystem_label: ".NET",
          allocated_bytes: Math.round(620 * MIB),
          logical_bytes: Math.round(620 * MIB),
          file_count: 1_140,
          dir_count: 68,
          detection_confidence: "high",
          activity: {
            last_activity_ms: now - 54 * DAY_MS,
            days_since_activity: 54,
            time_source: "regular_files",
            latest_file_mtime_ms: now - 54 * DAY_MS,
            latest_dir_mtime_ms: now - 54 * DAY_MS,
            valid_file_count: 184,
            missing_mtime_file_count: 0,
            future_mtime_file_count: 0,
            missing_identity_file_count: 0,
            confidence: "high",
            degrade_reasons: [],
          },
          activity_status: "dormant",
          default_selected: true,
          quarantine_only: true,
          requires_elevation: false,
          usn_recent_write: false,
          usn_recent_write_window: null,
          usn_recent_write_path: null,
          usn_recent_write_delta_bytes: null,
          last_usn_event_at_ms: null,
          lock_check: {
            status: "clear",
            is_confirmed_unlocked: true,
            scanned_file_count: 1_140,
            max_files_limit: 4096,
            max_depth_limit: 16,
            truncated: false,
            processes: [],
            note: null,
            error_code: null,
          },
          hardlinks: {
            has_shared_hardlinks: false,
            shared_hardlink_file_count: 0,
            deduped_duplicate_count: 0,
            primary_shared_allocated_bytes: 0,
            missing_identity_file_count: 0,
          },
          evidence: {
            matched_markers: ["ErpSyncTool.csproj"],
            has_lockfile: null,
            folded_nested_count: 0,
            folded_nested_ecosystems: [],
          },
          warnings: [],
        },
      },
      {
        volume: "C:",
        item: {
          path_hash: "d45b000000000005",
          artifact_path: "C:\\Workspace\\android-helper\\build",
          project_root_path: "C:\\Workspace\\android-helper",
          artifact_name: "build",
          project_name: "android-helper",
          ecosystem: "gradle",
          ecosystem_label: "Gradle",
          allocated_bytes: Math.round(1.4 * GIB),
          logical_bytes: Math.round(1.4 * GIB),
          file_count: 3_620,
          dir_count: 290,
          detection_confidence: "medium",
          activity: {
            last_activity_ms: now - 48 * DAY_MS,
            days_since_activity: 48,
            time_source: "regular_files",
            latest_file_mtime_ms: now - 48 * DAY_MS,
            latest_dir_mtime_ms: now - 48 * DAY_MS,
            valid_file_count: 230,
            missing_mtime_file_count: 0,
            future_mtime_file_count: 0,
            missing_identity_file_count: 0,
            confidence: "high",
            degrade_reasons: [],
          },
          activity_status: "running",
          default_selected: false,
          quarantine_only: true,
          requires_elevation: false,
          usn_recent_write: false,
          usn_recent_write_window: null,
          usn_recent_write_path: null,
          usn_recent_write_delta_bytes: null,
          last_usn_event_at_ms: null,
          lock_check: {
            status: "locked",
            is_confirmed_unlocked: false,
            scanned_file_count: 3_620,
            max_files_limit: 4096,
            max_depth_limit: 16,
            truncated: false,
            processes: [
              {
                pid: 18420,
                process_start_time_100ns: "133800000000000000",
                app_name: "Gradle Daemon (java.exe)",
                app_type: "console",
                restartable: true,
                executable_path: "C:\\Program Files\\Java\\jdk-21\\bin\\java.exe",
                can_graceful_close: true,
                close_block_reason: null,
              },
            ],
            note: "检测到 1 个进程正在占用该构建目录。",
            error_code: null,
          },
          hardlinks: {
            has_shared_hardlinks: false,
            shared_hardlink_file_count: 0,
            deduped_duplicate_count: 0,
            primary_shared_allocated_bytes: 0,
            missing_identity_file_count: 0,
          },
          evidence: {
            matched_markers: ["build.gradle.kts", "build/intermediates", "build/classes"],
            has_lockfile: null,
            folded_nested_count: 0,
            folded_nested_ecosystems: [],
          },
          warnings: [
            "Gradle build/ 目录可能包含自定义发布资产，请核对后再隔离。",
            "检测到进程 Gradle Daemon (java.exe) 正在占用，已标记为「运行中」并取消默认勾选。",
          ],
        },
      },
      {
        volume: "C:",
        item: {
          path_hash: "d45b000000000006",
          artifact_path: "C:\\Workspace\\ml-eval-scripts\\.venv",
          project_root_path: "C:\\Workspace\\ml-eval-scripts",
          artifact_name: ".venv",
          project_name: "ml-eval-scripts",
          ecosystem: "python",
          ecosystem_label: "Python",
          allocated_bytes: Math.round(1.8 * GIB),
          logical_bytes: Math.round(1.8 * GIB),
          file_count: 19_200,
          dir_count: 1_540,
          detection_confidence: "medium",
          activity: {
            last_activity_ms: now - 160 * DAY_MS,
            days_since_activity: 160,
            time_source: "regular_files",
            latest_file_mtime_ms: now - 160 * DAY_MS,
            latest_dir_mtime_ms: now - 160 * DAY_MS,
            valid_file_count: 64,
            missing_mtime_file_count: 2,
            future_mtime_file_count: 0,
            missing_identity_file_count: 0,
            confidence: "low",
            degrade_reasons: ["missing_file_mtime"],
          },
          activity_status: "dormant",
          default_selected: false,
          quarantine_only: true,
          requires_elevation: false,
          usn_recent_write: false,
          usn_recent_write_window: null,
          usn_recent_write_path: null,
          usn_recent_write_delta_bytes: null,
          last_usn_event_at_ms: null,
          lock_check: {
            status: "clear",
            is_confirmed_unlocked: true,
            scanned_file_count: 2_450,
            max_files_limit: 4096,
            max_depth_limit: 16,
            truncated: false,
            processes: [],
            note: null,
            error_code: null,
          },
          hardlinks: {
            has_shared_hardlinks: false,
            shared_hardlink_file_count: 0,
            deduped_duplicate_count: 0,
            primary_shared_allocated_bytes: 0,
            missing_identity_file_count: 0,
          },
          evidence: {
            matched_markers: ["pyproject.toml", ".venv/pyvenv.cfg"],
            has_lockfile: null,
            folded_nested_count: 0,
            folded_nested_ecosystems: [],
          },
          warnings: [
            "Python 虚拟环境默认不勾选，请确认可通过 pyproject.toml 重建。",
            "部分常规文件缺少有效修改时间（时间读取失败），已降级并取消默认勾选。",
          ],
        },
      },
      {
        volume: "D:",
        item: {
          path_hash: "d45b000000000007",
          artifact_path: "D:\\Archive\\old-rust-demo\\target",
          project_root_path: "D:\\Archive\\old-rust-demo",
          artifact_name: "target",
          project_name: "old-rust-demo",
          ecosystem: "cargo",
          ecosystem_label: "Cargo (Rust)",
          allocated_bytes: Math.round(3.2 * GIB),
          logical_bytes: Math.round(3.2 * GIB),
          file_count: 9_400,
          dir_count: 520,
          detection_confidence: "high",
          activity: {
            last_activity_ms: now - 210 * DAY_MS,
            days_since_activity: 210,
            time_source: "regular_files",
            latest_file_mtime_ms: now - 210 * DAY_MS,
            latest_dir_mtime_ms: now - 210 * DAY_MS,
            valid_file_count: 140,
            missing_mtime_file_count: 0,
            future_mtime_file_count: 0,
            missing_identity_file_count: 0,
            confidence: "high",
            degrade_reasons: [],
          },
          activity_status: "dormant",
          default_selected: true,
          quarantine_only: true,
          requires_elevation: false,
          usn_recent_write: false,
          usn_recent_write_window: null,
          usn_recent_write_path: null,
          usn_recent_write_delta_bytes: null,
          last_usn_event_at_ms: null,
          lock_check: {
            status: "clear",
            is_confirmed_unlocked: true,
            scanned_file_count: 2_100,
            max_files_limit: 4096,
            max_depth_limit: 16,
            truncated: false,
            processes: [],
            note: null,
            error_code: null,
          },
          hardlinks: {
            has_shared_hardlinks: false,
            shared_hardlink_file_count: 0,
            deduped_duplicate_count: 0,
            primary_shared_allocated_bytes: 0,
            missing_identity_file_count: 0,
          },
          evidence: {
            matched_markers: ["Cargo.toml", "target/release"],
            has_lockfile: null,
            folded_nested_count: 0,
            folded_nested_ecosystems: [],
          },
          warnings: [],
        },
      },
    ];
  };

  return {
    async getAppBootstrap(): Promise<AppBootstrapDto> {
      return {
        ...DEFAULT_PREVIEW_BOOTSTRAP,
        user_rule_count: previewUserRules.length,
        helper_status: previewSentinelRunning
          ? {
              backend_kind: "windows_service",
              state: "connected",
              helper_pid: 4812,
              is_elevated: true,
              pipe_name: "\\\\.\\pipe\\DiskPulse.Service.v1",
              uptime_ms: 1_240_000,
              idle_timeout_ms: 0,
              remaining_idle_ms: null,
              last_error: null,
            }
          : { ...helperStatus },
        theme,
        preferences: resolvePreviewPreferences(DEFAULT_PREVIEW_BOOTSTRAP.default_volume),
        ignored_path_count: previewIgnoredPaths.length,
        sentinel_status: buildPreviewSentinelStatus(),
      };
    },
    async setTheme(nextTheme: ThemeMode): Promise<void> {
      theme = nextTheme;
      writePersistedPreviewTheme(nextTheme);
    },
    async getUserPreferences(volume?: string | null): Promise<UserPreferencesDto> {
      return resolvePreviewPreferences(volume ?? DEFAULT_PREVIEW_BOOTSTRAP.default_volume);
    },
    async updateUserPreferences(
      request: UpdateUserPreferencesRequest,
    ): Promise<UserPreferencesDto> {
      if ("default_clean_mode" in request) {
        previewPrefs.default_clean_mode = request.default_clean_mode ?? null;
      }
      if (request.default_quarantine_policy !== undefined) {
        previewPrefs.default_quarantine_policy = request.default_quarantine_policy;
      }
      if ("default_migrate_drive" in request) {
        const raw = request.default_migrate_drive?.trim() ?? "";
        previewPrefs.default_migrate_drive = raw
          ? raw.toUpperCase().replace(/\\+$/, "")
          : null;
      }
      if (request.auto_snapshot_enabled !== undefined) {
        previewPrefs.auto_snapshot_enabled = request.auto_snapshot_enabled;
      }
      if (request.auto_snapshot_interval_hours !== undefined) {
        previewPrefs.auto_snapshot_interval_hours = Math.min(
          720,
          Math.max(1, Math.round(request.auto_snapshot_interval_hours)),
        );
      }
      if (request.auto_snapshot_max_unpinned_per_volume !== undefined) {
        previewPrefs.auto_snapshot_max_unpinned_per_volume = Math.min(
          100,
          Math.max(3, Math.round(request.auto_snapshot_max_unpinned_per_volume)),
        );
      }
      if (request.default_scan_mode !== undefined) {
        previewPrefs.default_scan_mode = request.default_scan_mode;
      }
      if (request.auto_scan_on_startup !== undefined) {
        previewPrefs.auto_scan_on_startup = request.auto_scan_on_startup;
      }
      if (request.desktop_notifications_enabled !== undefined) {
        previewPrefs.desktop_notifications_enabled =
          request.desktop_notifications_enabled;
      }
      if (request.notify_only_when_background !== undefined) {
        previewPrefs.notify_only_when_background =
          request.notify_only_when_background;
      }
      if (request.remember_window_bounds !== undefined) {
        previewPrefs.remember_window_bounds = request.remember_window_bounds;
      }
      if ("window_bounds" in request) {
        previewPrefs.window_bounds = request.window_bounds ?? null;
      }
      if (request.sentinel_poll_interval_secs !== undefined) {
        previewPrefs.sentinel_poll_interval_secs = Math.min(
          300,
          Math.max(5, Math.round(request.sentinel_poll_interval_secs)),
        );
      }
      if (request.minimize_to_tray_on_close !== undefined) {
        previewPrefs.minimize_to_tray_on_close =
          request.minimize_to_tray_on_close;
      }
      if (request.surge_alert_toast_enabled !== undefined) {
        previewPrefs.surge_alert_toast_enabled =
          request.surge_alert_toast_enabled;
      }
      if (request.surge_10m_threshold_mb !== undefined) {
        previewPrefs.surge_10m_threshold_mb = Math.min(
          102400,
          Math.max(256, Math.round(request.surge_10m_threshold_mb)),
        );
      }
      if (request.surge_1h_threshold_mb !== undefined) {
        previewPrefs.surge_1h_threshold_mb = Math.min(
          512000,
          Math.max(512, Math.round(request.surge_1h_threshold_mb)),
        );
      }
      return resolvePreviewPreferences(
        request.volume ?? DEFAULT_PREVIEW_BOOTSTRAP.default_volume,
      );
    },
    async listVolumes(): Promise<VolumeDriveInfo[]> {
      return [...PREVIEW_VOLUMES];
    },
    async getHelperStatus(): Promise<HelperStatus> {
      return { ...helperStatus };
    },
    async releaseHelper(): Promise<HelperStatus> {
      helperStatus = {
        ...DEFAULT_PREVIEW_BOOTSTRAP.helper_status,
        state: "stopped",
      };
      return { ...helperStatus };
    },
    async scanVolume(params: ScanVolumeParams): Promise<ScanSessionDto> {
      const vol = params.volume.toUpperCase().replace(/\\+$/, "");
      const taskId = params.task_id ?? `preview-scan-${Date.now()}`;
      previewActiveTasks.add(taskId);
      try {
        emitPreviewOperationProgress({
          task_id: taskId,
          operation_kind: "scan_volume",
          target_label: `${vol}\\`,
          phase: params.prefer_mft ? "reading_mft" : "walking_fs",
          phase_label: params.prefer_mft
            ? `正在读取 ${vol} NTFS $MFT`
            : `正在遍历 ${vol} 目录树`,
          files_done: 320_000,
          files_total: 640_000,
          bytes_done: 160 * GIB,
          bytes_total: 320 * GIB,
          percent: 50,
          cancellable: true,
          current_item: `${vol}\\`,
          elapsed_ms: 120,
        });
        const previewDelayMs =
          typeof window !== "undefined"
            ? Math.min(
                30_000,
                Math.max(
                  0,
                  Number(
                    new URLSearchParams(window.location.search).get(
                      "previewScanDelayMs",
                    ) ?? "0",
                  ) || 0,
                ),
              )
            : 0;
        if (previewDelayMs > 0) {
          await new Promise<void>((resolve) => {
            window.setTimeout(resolve, previewDelayMs);
          });
        }
        if (previewCancelledTasks.has(taskId)) {
          previewCancelledTasks.delete(taskId);
          emitPreviewOperationProgress({
            task_id: taskId,
            operation_kind: "scan_volume",
            target_label: `${vol}\\`,
            phase: "cancelled",
            phase_label: `${vol} 扫描已取消`,
            files_done: 0,
            bytes_done: 0,
            percent: null,
            cancellable: false,
            elapsed_ms: 140,
          });
          throw new DesktopCommandError({
            code: "operation_cancelled",
            message: "卷扫描已取消",
          });
        }
      } finally {
        previewActiveTasks.delete(taskId);
      }
      const summary = makePreviewSummary(vol, params.prefer_mft)!;
      const reason = params.prefer_mft
        ? null
        : "用户选择普通权限降级扫描（免 UAC，VSS 配额不可读取）";
      scannedSummaries.set(vol, summary);
      fallbackReasons.set(vol, reason);

      if (params.prefer_mft) {
        helperStatus =
          previewSentinelRunning || params.use_sentinel_live_snapshot
            ? {
                backend_kind: "windows_service",
                state: "connected",
                helper_pid: 4812,
                is_elevated: true,
                pipe_name: "\\\\.\\pipe\\DiskPulse.Service.v1",
                uptime_ms: 1_240_000,
                idle_timeout_ms: 0,
                remaining_idle_ms: null,
                last_error: null,
              }
            : {
                backend_kind: "on_demand_helper",
                state: "connected",
                helper_pid: 18420,
                is_elevated: true,
                pipe_name:
                  "\\\\.\\pipe\\DiskPulse.Helper.8800.preview0000000000000000000000000",
                uptime_ms: 1_200,
                idle_timeout_ms: 300_000,
                remaining_idle_ms: 298_800,
                last_error: null,
              };
      }

      let savedSnapshot: SaveSnapshotReportDto | null = null;
      let prunedAutoSnapshotCount = 0;
      const nowMs = Date.now();
      const volSnapsBefore = snapshots
        .filter((s) => s.volume === vol)
        .sort((a, b) => b.created_at - a.created_at);
      const latestBefore = volSnapsBefore[0];
      const shouldAutoBaseline =
        !params.auto_save_snapshot &&
        Boolean(params.apply_auto_baseline) &&
        previewPrefs.auto_snapshot_enabled &&
        (!latestBefore ||
          nowMs - latestBefore.created_at >=
            previewPrefs.auto_snapshot_interval_hours * 3_600_000);

      if (params.auto_save_snapshot || shouldAutoBaseline) {
        const volTag = (vol[0] ?? "c").toLowerCase();
        const isFirst = volSnapsBefore.length === 0;
        const defaultLabel = params.auto_save_snapshot
          ? `自动扫描 (${vol})`
          : isFirst
            ? `首次自动基线 (预览)`
            : `自动基线 (预览)`;
        const meta: SnapshotMeta = {
          id: `snap-${volTag}-auto-${snapSeq++}`,
          volume: vol,
          created_at: nowMs,
          trigger_type: "auto_scan",
          label: params.snapshot_label?.trim() || defaultLabel,
          total_used: summary.total_used,
          file_allocated: summary.file_allocated,
          ghost_bytes: summary.ghost_bytes,
          is_pinned: false,
        };
        snapshots = [meta, ...snapshots];
        if (previewPrefs.auto_snapshot_enabled) {
          let unpinnedSeen = 0;
          const keepCap = previewPrefs.auto_snapshot_max_unpinned_per_volume;
          const nextSnaps: SnapshotMeta[] = [];
          for (const snap of snapshots) {
            if (snap.volume !== vol || snap.is_pinned) {
              nextSnaps.push(snap);
              continue;
            }
            unpinnedSeen += 1;
            if (unpinnedSeen <= keepCap) {
              nextSnaps.push(snap);
            } else {
              prunedAutoSnapshotCount += 1;
            }
          }
          snapshots = nextSnaps;
        }
        savedSnapshot = {
          meta,
          stored_node_count: 42_180,
          stored_dir_count: 38_920,
          stored_file_count: 3_260,
          pruned_file_count: 800_010,
          collisions: [],
          duration_ms: 190,
        };
      }

      return {
        summary,
        tree_stats: {
          file_allocated: summary.file_allocated,
          total_logical_bytes: summary.file_allocated + 18 * GIB,
          meta_file_bytes: summary.meta_file_bytes,
          total_files: summary.total_files,
          total_dirs: summary.total_dirs,
          total_nodes: summary.total_files + summary.total_dirs,
          hardlink_duplicate_entries: 18_420,
          hardlink_deduped_bytes: Math.round(7.2 * GIB),
          cloud_placeholder_files: 620,
          cloud_placeholder_logical_bytes: Math.round(4.8 * GIB),
          reparse_point_nodes: 38,
          skipped_reparse_dirs: 12,
          orphan_nodes: 0,
          cycles_broken: 0,
          walk_errors: params.prefer_mft ? 0 : 14,
        },
        fallback_reason: reason,
        saved_snapshot: savedSnapshot,
        pruned_auto_snapshot_count: prunedAutoSnapshotCount,
        classification_counts: {
          safe: 4,
          command: 3,
          migrate: 2,
          forbidden: 2,
          yaml_match_count: 9,
          fingerprint_match_count: 1,
          orphan_match_count: 1,
        },
        helper_status: { ...helperStatus },
      };
    },
    async getHomeOverview(
      volume: string,
      baseSnapshotId?: string | null,
    ): Promise<HomeOverviewDto> {
      const vol = volume.toUpperCase().replace(/\\+$/, "");
      const driveInfo = PREVIEW_VOLUMES.find((v) => v.volume === vol) ?? null;
      const summary = scannedSummaries.get(vol) ?? null;
      const volSnaps = snapshots
        .filter((s) => s.volume === vol)
        .sort((a, b) => b.created_at - a.created_at);

      const baseSnap =
        (baseSnapshotId
          ? volSnaps.find((s) => s.id === baseSnapshotId)
          : null) ??
        (volSnaps.length >= 2 && summary ? volSnaps[1] : volSnaps[0] ?? null);

      const trendPoints: HomeOverviewDto["trend_points"] = [...volSnaps]
        .reverse()
        .map((s) => ({
          snapshot_id: s.id,
          label: s.label,
          timestamp_ms: s.created_at,
          total_used: s.total_used,
          file_allocated: s.file_allocated,
          ghost_bytes: s.ghost_bytes,
          is_live: false,
        }));
      if (summary) {
        trendPoints.push({
          snapshot_id: null,
          label: "当前实时",
          timestamp_ms: summary.scanned_at,
          total_used: summary.total_used,
          file_allocated: summary.file_allocated,
          ghost_bytes: summary.ghost_bytes,
          is_live: true,
        });
      }

      const isSnapshotPreview = !summary && volSnaps.length > 0;
      const previewSnapshot = isSnapshotPreview ? volSnaps[0] : null;
      const previewTopDirs: SnapshotPreviewDirDto[] = isSnapshotPreview
        ? PREVIEW_EXPLORER_NODES.filter(
            (n) =>
              n.volume === vol &&
              n.parent_hash !== "0000000000000000" &&
              PREVIEW_EXPLORER_NODES.some(
                (r) =>
                  r.path_hash === n.parent_hash &&
                  r.parent_hash === "0000000000000000",
              ),
          )
            .sort((a, b) => b.allocated_bytes - a.allocated_bytes)
            .slice(0, 12)
            .map((n) => ({
              path_hash: n.path_hash,
              name: n.name,
              full_path: n.full_path,
              allocated_bytes: n.allocated_bytes,
              file_count: n.file_count,
              is_dir: n.is_dir,
            }))
        : [];

      const deltaVsBase =
        baseSnap && summary
          ? {
              base_snapshot_id: baseSnap.id,
              base_label: baseSnap.label,
              base_created_at: baseSnap.created_at,
              delta_total_used: summary.total_used - baseSnap.total_used,
              delta_file_allocated:
                summary.file_allocated - baseSnap.file_allocated,
              delta_ghost_bytes: summary.ghost_bytes - baseSnap.ghost_bytes,
            }
          : baseSnap && previewSnapshot && previewSnapshot.id !== baseSnap.id
            ? {
                base_snapshot_id: baseSnap.id,
                base_label: baseSnap.label,
                base_created_at: baseSnap.created_at,
                delta_total_used:
                  previewSnapshot.total_used - baseSnap.total_used,
                delta_file_allocated:
                  previewSnapshot.file_allocated - baseSnap.file_allocated,
                delta_ghost_bytes:
                  previewSnapshot.ghost_bytes - baseSnap.ghost_bytes,
              }
            : null;

      const isC = vol === "C:";
      const ignoredCountOnVol = previewIgnoredPaths.filter(
        (e) => e.volume.toUpperCase() === vol,
      ).length;
      const previewUnknowns = summary
        ? collectPreviewUnknownHeavyweights(vol).filter(
            (n) => !isPreviewPathIgnored(n.full_path),
          )
        : [];
      const previewUnknownBytes = previewUnknowns.reduce(
        (acc, n) => acc + n.allocated_bytes,
        0,
      );
      const rawTopGrowth =
        summary && isC && baseSnap
          ? [
              {
                path_hash: "8f3a12c09d4e5510",
                name: "models",
                full_path: "C:\\Users\\Developer\\.ollama\\models",
                is_dir: true,
                allocated_bytes: Math.round(28.4 * GIB),
                delta_bytes: Math.round(14.2 * GIB),
                risk_state: "migrate" as const,
                identity: "Ollama 本地模型权重",
                explain_summary: "建议配置 OLLAMA_MODELS 引流至非系统盘",
              },
              {
                path_hash: "4b120e8891a2c304",
                name: "cache",
                full_path: "C:\\Users\\Developer\\AppData\\Local\\uv\\cache",
                is_dir: true,
                allocated_bytes: Math.round(11.6 * GIB),
                delta_bytes: Math.round(6.8 * GIB),
                risk_state: "safe" as const,
                identity: "Python uv / uvx 包缓存",
                explain_summary:
                  "纯下载与构建缓存，可安全隔离清理或设置 UV_CACHE_DIR",
              },
              {
                path_hash: "91cd44a0b82e1099",
                name: "ext4.vhdx",
                full_path:
                  "C:\\Users\\Developer\\AppData\\Local\\Packages\\CanonicalGroupLimited.Ubuntu\\LocalState\\ext4.vhdx",
                is_dir: false,
                allocated_bytes: 34 * GIB,
                delta_bytes: Math.round(5.4 * GIB),
                risk_state: "command" as const,
                identity: "WSL2 Ubuntu 虚拟磁盘",
                explain_summary:
                  "支持通过 virtdisk.dll 原生压缩释放空洞或 wsl --manage 迁移",
              },
            ]
          : [];
      const topGrowth = rawTopGrowth.filter(
        (g) => !isPreviewPathIgnored(g.full_path),
      );
      const rawQuickWins =
        summary && isC
          ? [
              {
                path_hash: "4b120e8891a2c304",
                name: "Python uv / uvx 包缓存",
                full_path: "C:\\Users\\Developer\\AppData\\Local\\uv\\cache",
                allocated_bytes: Math.round(11.6 * GIB),
                risk_state: "safe" as const,
                category: "ai" as const,
                explain_summary: "uv 包管理器下载缓存，删后按需自动重新拉取。",
                explain_impact: "不影响现有虚拟环境运行。",
                action_labels: ["移入隔离区", "设置 UV_CACHE_DIR 源头引流"],
                origin_kind: "yaml_rule",
              },
              {
                path_hash: "91cd44a0b82e1099",
                name: "WSL2 虚拟磁盘空洞压缩",
                full_path:
                  "C:\\Users\\Developer\\AppData\\Local\\Packages\\CanonicalGroupLimited.Ubuntu\\LocalState\\ext4.vhdx",
                allocated_bytes: 34 * GIB,
                risk_state: "command" as const,
                category: "dev" as const,
                explain_summary: "WSL2 ext4.vhdx 删除内部文件后不会自动缩容。",
                explain_impact: "需先关闭 WSL 实例再通过 virtdisk.dll 压缩。",
                action_labels: ["virtdisk.dll 原生压缩", "wsl --manage 原生迁移"],
                origin_kind: "yaml_rule",
              },
              {
                path_hash: "8f3a12c09d4e5510",
                name: "Ollama 本地模型权重",
                full_path: "C:\\Users\\Developer\\.ollama\\models",
                allocated_bytes: Math.round(28.4 * GIB),
                risk_state: "migrate" as const,
                category: "ai" as const,
                explain_summary: "大型 GGUF/Blob 权重文件，严禁误当缓存删除。",
                explain_impact: "通过 OLLAMA_MODELS 环境变量与目录平移释放 C 盘。",
                action_labels: ["环境变量引流", "事务性搬家"],
                origin_kind: "yaml_rule",
              },
            ]
          : [];
      const quickWins = rawQuickWins.filter(
        (q) => !isPreviewPathIgnored(q.full_path),
      );
      const ignoredQuickWinBytes = rawQuickWins
        .filter((q) => isPreviewPathIgnored(q.full_path))
        .reduce((acc, q) => acc + q.allocated_bytes, 0);
      const baseReclaimable = summary && isC ? Math.round(107.1 * GIB) : 0;
      const reclaimableEstimate = Math.max(
        0,
        baseReclaimable - ignoredQuickWinBytes,
      );
      return {
        volume: vol,
        drive_info: driveInfo,
        summary,
        tree_stats: summary
          ? {
              file_allocated: summary.file_allocated,
              total_logical_bytes: summary.file_allocated + 18 * GIB,
              meta_file_bytes: summary.meta_file_bytes,
              total_files: summary.total_files,
              total_dirs: summary.total_dirs,
              total_nodes: summary.total_files + summary.total_dirs,
              hardlink_duplicate_entries: 18_420,
              hardlink_deduped_bytes: Math.round(7.2 * GIB),
              cloud_placeholder_files: 620,
              cloud_placeholder_logical_bytes: Math.round(4.8 * GIB),
              reparse_point_nodes: 38,
              skipped_reparse_dirs: 12,
              orphan_nodes: 0,
              cycles_broken: 0,
              walk_errors: summary.scan_mode === "walk_fallback" ? 14 : 0,
            }
          : null,
        fallback_reason: fallbackReasons.get(vol) ?? null,
        snapshots: volSnaps,
        active_base_snapshot_id: baseSnap?.id ?? null,
        trend_points: trendPoints,
        delta_vs_base: deltaVsBase,
        top_growth: topGrowth,
        quick_wins: quickWins,
        unknown_heavyweights_count: previewUnknowns.length,
        unknown_heavyweights_bytes: previewUnknownBytes,
        reclaimable_estimate_bytes: reclaimableEstimate,
        is_snapshot_preview: isSnapshotPreview,
        preview_snapshot: previewSnapshot,
        preview_top_dirs: previewTopDirs,
        ignored_count_on_volume: ignoredCountOnVol,
        recycle_bin: isC
          ? {
              volume: vol,
              size_bytes: Math.round(1.85 * GIB),
              item_count: 24,
            }
          : null,
        stale_downloads_hint:
          summary && isC
            ? {
                downloads_path: "C:\\Users\\Developer\\Downloads",
                file_count: 4,
                total_bytes: Math.round(3.6 * GIB),
                min_age_days: 30,
              }
            : null,
      };
    },
    async listSnapshots(volume?: string | null): Promise<SnapshotMeta[]> {
      if (!volume) {
        return [...snapshots];
      }
      const vol = volume.toUpperCase().replace(/\\+$/, "");
      return snapshots.filter((s) => s.volume === vol);
    },
    async createSnapshot(
      volume: string,
      label: string,
      isPinned: boolean,
    ): Promise<SaveSnapshotReportDto> {
      const vol = volume.toUpperCase().replace(/\\+$/, "");
      const summary = scannedSummaries.get(vol);
      if (!summary) {
        throw new DesktopCommandError({
          code: "not_scanned",
          message: `卷 ${vol} 尚未扫描，请先执行扫描后再创建快照`,
        });
      }
      const volTag = (vol[0] ?? "c").toLowerCase();
      const meta: SnapshotMeta = {
        id: `snap-${volTag}-manual-${snapSeq++}`,
        volume: vol,
        created_at: Date.now(),
        trigger_type: "manual",
        label: label.trim() || `手动快照 (${vol})`,
        total_used: summary.total_used,
        file_allocated: summary.file_allocated,
        ghost_bytes: summary.ghost_bytes,
        is_pinned: isPinned,
      };
      snapshots = [meta, ...snapshots];
      return {
        meta,
        stored_node_count: 42_180,
        stored_dir_count: 38_920,
        stored_file_count: 3_260,
        pruned_file_count: 800_010,
        collisions: [],
        duration_ms: 165,
      };
    },
    async renameSnapshot(id: string, label: string): Promise<SnapshotMeta> {
      const trimmed = label.trim();
      if (!trimmed) {
        throw new DesktopCommandError({
          code: "invalid_request",
          message: "快照标签不能为空",
        });
      }
      const existing = snapshots.find((s) => s.id === id);
      if (!existing) {
        throw new DesktopCommandError({
          code: "snapshot_not_found",
          message: `未找到快照 ${id}`,
        });
      }
      const updated: SnapshotMeta = { ...existing, label: trimmed };
      snapshots = snapshots.map((s) => (s.id === id ? updated : s));
      return updated;
    },
    async setSnapshotPinned(
      id: string,
      isPinned: boolean,
    ): Promise<SnapshotMeta> {
      const existing = snapshots.find((s) => s.id === id);
      if (!existing) {
        throw new DesktopCommandError({
          code: "snapshot_not_found",
          message: `未找到快照 ${id}`,
        });
      }
      const updated: SnapshotMeta = { ...existing, is_pinned: isPinned };
      snapshots = snapshots.map((s) => (s.id === id ? updated : s));
      return updated;
    },
    async deleteSnapshot(
      id: string,
      forceIfPinned = false,
    ): Promise<boolean> {
      const target = snapshots.find((s) => s.id === id);
      if (!target) {
        return false;
      }
      if (target.is_pinned && !forceIfPinned) {
        throw new DesktopCommandError({
          code: "snapshot_pinned",
          message: "该快照已钉选保护，请先取消钉选后再删除",
        });
      }
      snapshots = snapshots.filter((s) => s.id !== id);
      return true;
    },
    async getExplorerChildren(
      params: ExplorerChildrenParams,
    ): Promise<ExplorerChildrenResponse> {
      const vol = params.volume.toUpperCase().replace(/\\+$/, "");
      const summary = scannedSummaries.get(vol);
      const volSnaps = snapshots
        .filter((s) => s.volume === vol)
        .sort((a, b) => b.created_at - a.created_at);

      if (params.mode === "stock" && !summary) {
        throw new DesktopCommandError({
          code: "not_scanned",
          message: `卷 ${vol} 尚未扫描，请先执行 MFT 秒扫或普通权限降级扫描`,
        });
      }
      if (params.mode === "diff" && volSnaps.length === 0) {
        throw new DesktopCommandError({
          code: "no_baseline_snapshot",
          message: `卷 ${vol} 暂无历史基准快照，请先拍摄至少一份快照后再启用 Diff 对比`,
        });
      }

      const volNodes = PREVIEW_EXPLORER_NODES.filter((n) => n.volume === vol);
      const byHash = new Map(volNodes.map((n) => [n.path_hash, n]));
      const rootNode = volNodes.find(
        (n) => n.parent_hash === "0000000000000000",
      );
      if (!rootNode) {
        throw new DesktopCommandError({
          code: "not_scanned",
          message: `卷 ${vol} 暂无目录数据`,
        });
      }

      const parentNode =
        params.parent_path_hash &&
        params.parent_path_hash !== "0000000000000000"
          ? byHash.get(params.parent_path_hash)
          : rootNode;
      if (!parentNode) {
        throw new DesktopCommandError({
          code: "node_not_found",
          message: "未在预览目录树中找到目标父目录",
        });
      }

      const filter = params.risk_filter ?? "all";
      const queryLower = params.query?.trim().toLowerCase() ?? "";
      const activeBaseId =
        params.base_snapshot_id ??
        (volSnaps.length >= 2 ? volSnaps[1]?.id : volSnaps[0]?.id) ??
        null;
      const includeDelta = params.mode === "diff" || Boolean(activeBaseId);

      // Dynamically scale preview delta_bytes according to selected baseline & target snapshots
      // so switching Diff baselines visibly recalculates deltas instead of freezing at +27.9 GB.
      const defaultBaseSnap =
        (volSnaps.length >= 2 ? volSnaps[1] : volSnaps[0]) ?? null;
      const selectedBaseSnap =
        (activeBaseId
          ? volSnaps.find((s) => s.id === activeBaseId)
          : null) ?? defaultBaseSnap;
      const selectedTargetSnap = params.target_snapshot_id
        ? volSnaps.find((s) => s.id === params.target_snapshot_id) ?? null
        : null;
      const liveTotalUsed = summary?.total_used ?? volSnaps[0]?.total_used ?? 0;
      const defaultDiffSpan = defaultBaseSnap
        ? liveTotalUsed - defaultBaseSnap.total_used
        : 0;
      const selectedDiffSpan = selectedBaseSnap
        ? (selectedTargetSnap ? selectedTargetSnap.total_used : liveTotalUsed) -
          selectedBaseSnap.total_used
        : defaultDiffSpan;
      const diffScale =
        defaultDiffSpan !== 0 ? selectedDiffSpan / defaultDiffSpan : 1;
      const scaleNodeDelta = (node: PreviewExplorerNode): PreviewExplorerNode => {
        if (Math.abs(diffScale - 1) < 1e-6 || node.delta_bytes === 0) {
          return node;
        }
        return {
          ...node,
          delta_bytes: Math.round(node.delta_bytes * diffScale),
        };
      };

      const scaledParent = scaleNodeDelta(parentNode);
      let children = volNodes
        .filter((n) => n.parent_hash === parentNode.path_hash)
        .map(scaleNodeDelta);
      if (params.mode === "diff") {
        children = children.filter((n) => n.delta_bytes !== 0);
      }
      children = children.filter((n) =>
        previewSubtreeMatchesRisk(n, volNodes, filter),
      );
      if (queryLower) {
        children = children.filter(
          (n) =>
            n.name.toLowerCase().includes(queryLower) ||
            n.full_path.toLowerCase().includes(queryLower) ||
            (n.identity?.toLowerCase().includes(queryLower) ?? false),
        );
      }

      const rows = children
        .map((n) => {
          const hasKids = volNodes.some(
            (c) =>
              c.parent_hash === n.path_hash &&
              (params.mode !== "diff" || scaleNodeDelta(c).delta_bytes !== 0),
          );
          return previewNodeToRow(n, hasKids, includeDelta);
        })
        .sort((a, b) =>
          params.mode === "diff"
            ? (b.delta_bytes ?? 0) - (a.delta_bytes ?? 0)
            : b.allocated_bytes - a.allocated_bytes,
        );

      const offset = params.offset ?? 0;
      const limit = params.limit ?? 200;

      return {
        volume: vol,
        mode: params.mode,
        parent_path_hash: parentNode.path_hash,
        parent_path: parentNode.full_path,
        breadcrumbs: buildPreviewBreadcrumbs(parentNode, byHash),
        total_children: rows.length,
        parent_metric_bytes:
          params.mode === "diff"
            ? Math.max(Math.abs(scaledParent.delta_bytes), 1)
            : parentNode.allocated_bytes,
        base_snapshot_id: activeBaseId,
        target_snapshot_id: params.target_snapshot_id ?? null,
        items: rows.slice(offset, offset + limit),
      };
    },
    async getTreemapTiles(params: TreemapTilesParams): Promise<TreemapResponse> {
      const childrenResp = await this.getExplorerChildren({
        volume: params.volume,
        mode: params.mode,
        parent_path_hash: params.root_path_hash ?? null,
        base_snapshot_id: params.base_snapshot_id ?? null,
        target_snapshot_id: params.target_snapshot_id ?? null,
        risk_filter: params.risk_filter ?? "all",
        offset: 0,
        limit: 500,
      });

      const maxTiles = Math.max(4, Math.min(64, params.max_tiles ?? 24));
      let scored =
        params.mode === "stock"
          ? childrenResp.items
              .filter((r) => r.allocated_bytes > 0)
              .map((r) => ({ metric: r.allocated_bytes, row: r }))
          : childrenResp.items
              .filter((r) => (r.delta_bytes ?? 0) > 0)
              .map((r) => ({ metric: r.delta_bytes ?? 0, row: r }));

      if (params.mode === "diff" && scored.length === 0) {
        scored = childrenResp.items
          .filter((r) => Math.abs(r.delta_bytes ?? 0) > 0)
          .map((r) => ({ metric: Math.abs(r.delta_bytes ?? 0), row: r }));
      }

      scored.sort((a, b) => b.metric - a.metric);
      const totalMetric = scored.reduce((acc, s) => acc + s.metric, 0);

      const tiles: TreemapTileDto[] = [];
      if (scored.length <= maxTiles) {
        for (const entry of scored) {
          tiles.push({
            path_hash: entry.row.path_hash,
            name: entry.row.name,
            full_path: entry.row.full_path,
            is_dir: entry.row.is_dir,
            is_other_bucket: false,
            other_count: 0,
            metric_bytes: entry.metric,
            allocated_bytes: entry.row.allocated_bytes,
            delta_bytes: entry.row.delta_bytes ?? null,
            diff_kind: entry.row.diff_kind ?? null,
            risk_state: entry.row.risk_state,
            identity: entry.row.identity ?? null,
            is_container: Boolean(entry.row.is_container),
            subtree_summary: entry.row.subtree_summary ?? null,
          });
        }
      } else {
        const directCount = maxTiles - 1;
        let tailMetric = 0;
        let tailAlloc = 0;
        let tailDelta = 0;
        const tailCount = scored.length - directCount;
        scored.forEach((entry, idx) => {
          if (idx < directCount) {
            tiles.push({
              path_hash: entry.row.path_hash,
              name: entry.row.name,
              full_path: entry.row.full_path,
              is_dir: entry.row.is_dir,
              is_other_bucket: false,
              other_count: 0,
              metric_bytes: entry.metric,
              allocated_bytes: entry.row.allocated_bytes,
              delta_bytes: entry.row.delta_bytes ?? null,
              diff_kind: entry.row.diff_kind ?? null,
              risk_state: entry.row.risk_state,
              identity: entry.row.identity ?? null,
              is_container: Boolean(entry.row.is_container),
              subtree_summary: entry.row.subtree_summary ?? null,
            });
          } else {
            tailMetric += entry.metric;
            tailAlloc += entry.row.allocated_bytes;
            tailDelta += entry.row.delta_bytes ?? 0;
          }
        });
        tiles.push({
          path_hash: null,
          name: `其他 (${tailCount} 项)`,
          full_path: childrenResp.parent_path,
          is_dir: false,
          is_other_bucket: true,
          other_count: tailCount,
          metric_bytes: tailMetric,
          allocated_bytes: tailAlloc,
          delta_bytes: params.mode === "diff" ? tailDelta : null,
          diff_kind: null,
          risk_state: "unknown",
          identity: `尾部归并 ${tailCount} 个较小项目`,
        });
      }

      return {
        volume: childrenResp.volume,
        mode: childrenResp.mode,
        root_path_hash: childrenResp.parent_path_hash,
        root_path: childrenResp.parent_path,
        breadcrumbs: childrenResp.breadcrumbs,
        total_metric_bytes: totalMetric,
        base_snapshot_id: childrenResp.base_snapshot_id ?? null,
        target_snapshot_id: childrenResp.target_snapshot_id ?? null,
        tiles,
      };
    },
    async searchExplorerNodes(
      params: SearchExplorerNodesParams,
    ): Promise<SearchNodesResponse> {
      const vol = params.volume.toUpperCase().replace(/\\+$/, "");
      if (params.mode === "stock" && !scannedSummaries.get(vol)) {
        throw new DesktopCommandError({
          code: "not_scanned",
          message: `卷 ${vol} 尚未扫描，请先执行扫描后再检索路径`,
        });
      }
      const q = params.query.trim().toLowerCase();
      const filter = params.risk_filter ?? "all";
      const offset = Math.max(0, params.offset ?? 0);
      const limit = Math.max(1, Math.min(500, params.limit ?? 100));
      const MAX_SEARCH_WINDOW = 2_000;
      if (offset >= MAX_SEARCH_WINDOW) {
        return {
          volume: vol,
          mode: params.mode,
          query: params.query.trim(),
          total_matched: 0,
          offset,
          limit,
          has_more: false,
          capped_at: MAX_SEARCH_WINDOW,
          items: [],
        };
      }
      const volNodes = PREVIEW_EXPLORER_NODES.filter(
        (n) => n.volume === vol && n.parent_hash !== "0000000000000000",
      );

      let matched = volNodes.filter((n) => {
        if (params.mode === "diff" && n.delta_bytes === 0) return false;
        if (
          q &&
          !n.name.toLowerCase().includes(q) &&
          !n.full_path.toLowerCase().includes(q) &&
          !(n.identity?.toLowerCase().includes(q) ?? false)
        ) {
          return false;
        }
        if (filter === "all") return true;
        if (filter === "changed") return n.delta_bytes > 0;
        if (n.is_container) return false;
        return n.risk_state === filter;
      });

      // Deduplicate nested descendants that share the exact same actionable risk state
      // with an ancestor, matching backend `has_same_risk_strict_ancestor` semantics.
      if (filter === "safe" || filter === "command" || filter === "migrate") {
        const nodeByHash = new Map(volNodes.map((n) => [n.path_hash, n]));
        matched = matched.filter((n) => {
          let curParent = n.parent_hash;
          let guard = 0;
          while (curParent && curParent !== "0000000000000000" && guard < 64) {
            guard += 1;
            const anc = nodeByHash.get(curParent);
            if (!anc) break;
            if (!anc.is_container && anc.risk_state === filter) {
              return false;
            }
            curParent = anc.parent_hash;
          }
          return true;
        });
      }

      matched = matched.sort((a, b) =>
        params.mode === "diff"
          ? b.delta_bytes - a.delta_bytes
          : b.allocated_bytes - a.allocated_bytes,
      );

      const effectiveCap = Math.min(matched.length, MAX_SEARCH_WINDOW);
      const end = Math.min(offset + limit, effectiveCap);
      const start = Math.min(offset, end);
      const items = matched.slice(start, end).map((n) => {
        const hasKids = volNodes.some((c) => c.parent_hash === n.path_hash);
        return previewNodeToRow(n, hasKids, true);
      });

      return {
        volume: vol,
        mode: params.mode,
        query: params.query.trim(),
        total_matched: matched.length,
        offset,
        limit,
        has_more: end < effectiveCap,
        capped_at: matched.length > MAX_SEARCH_WINDOW ? MAX_SEARCH_WINDOW : null,
        items,
      };
    },
    async getNodeProfile(
      params: NodeProfileParams,
    ): Promise<DirectoryProfileDto> {
      const vol = params.volume.toUpperCase().replace(/\\+$/, "");
      if (params.path_hash === "3c1122aa44bb5501") {
        return {
          path_hash: params.path_hash,
          path: "C:\\Users\\Developer\\Documents\\WeChat Files",
          allocated_bytes: 24 * GIB,
          logical_bytes: 24 * GIB,
          file_count: 1280,
          dir_count: 32,
          depth2_subdirs: [
            "wxid_dev\\FileStorage",
            "wxid_dev\\Msg",
            "All Users\\config",
          ],
          extensions_top: [
            {
              extension: ".dat",
              bytes: Math.round(11.5 * GIB),
              file_count: 740,
              share_bps: 4800,
              label: ".dat (48%)",
            },
            {
              extension: ".mp4",
              bytes: Math.round(7.4 * GIB),
              file_count: 185,
              share_bps: 3100,
              label: ".mp4 (31%)",
            },
            {
              extension: ".db",
              bytes: Math.round(3.1 * GIB),
              file_count: 42,
              share_bps: 1300,
              label: ".db (13%)",
            },
          ],
          other_extensions_bytes: Math.round(2.0 * GIB),
          latest_modified_ms: PREVIEW_NOW - DAY_MS,
          last_modified_days_ago: 1,
          associated_executable: null,
          authenticode: null,
          signer_summary: "no_executable",
          file_contents_read: false,
        };
      }
      if (params.path_hash === "3c1122aa44bb5502") {
        return {
          path_hash: params.path_hash,
          path: "C:\\Users\\Developer\\Documents\\WeChat Files\\wxid_dev\\FileStorage\\Cache",
          allocated_bytes: 3 * GIB,
          logical_bytes: 3 * GIB,
          file_count: 6420,
          dir_count: 48,
          depth2_subdirs: ["2026-11", "2026-12"],
          extensions_top: [
            {
              extension: ".dat",
              bytes: Math.round(2.3 * GIB),
              file_count: 4910,
              share_bps: 7700,
              label: ".dat (77%)",
            },
            {
              extension: ".jpg",
              bytes: Math.round(0.5 * GIB),
              file_count: 1180,
              share_bps: 1700,
              label: ".jpg (17%)",
            },
          ],
          other_extensions_bytes: Math.round(0.2 * GIB),
          latest_modified_ms: PREVIEW_NOW - DAY_MS,
          last_modified_days_ago: 1,
          associated_executable: null,
          authenticode: null,
          signer_summary: "no_executable",
          file_contents_read: false,
        };
      }
      const node = PREVIEW_EXPLORER_NODES.find(
        (n) => n.volume === vol && n.path_hash === params.path_hash,
      );
      if (!node || !node.is_dir) {
        throw new DesktopCommandError({
          code: "node_not_found",
          message: "未找到对应目录节点（仅目录支持本地结构画像）",
        });
      }
      const exts = node.profile_exts ?? [
        {
          extension: ".dat",
          bytes: Math.round(node.allocated_bytes * 0.65),
          file_count: Math.max(1, Math.round(node.file_count * 0.4)),
          share_bps: 6500,
          label: ".dat (65%)",
        },
        {
          extension: ".log",
          bytes: Math.round(node.allocated_bytes * 0.25),
          file_count: Math.max(1, Math.round(node.file_count * 0.35)),
          share_bps: 2500,
          label: ".log (25%)",
        },
      ];
      const topSum = exts.reduce((acc, e) => acc + e.bytes, 0);
      const signer = node.profile_signer ?? "no_executable";
      return {
        path_hash: node.path_hash,
        path: node.full_path,
        allocated_bytes: node.allocated_bytes,
        logical_bytes: node.logical_bytes,
        file_count: node.file_count,
        dir_count: node.dir_count,
        depth2_subdirs: node.profile_subdirs ?? [],
        extensions_top: exts,
        other_extensions_bytes: Math.max(0, node.allocated_bytes - topSum),
        latest_modified_ms:
          PREVIEW_NOW - (node.profile_days_ago ?? 3) * DAY_MS,
        last_modified_days_ago: node.profile_days_ago ?? 3,
        associated_executable: node.profile_exe ?? null,
        authenticode:
          params.probe_authenticode !== false && node.profile_exe
            ? {
                target_path: node.profile_exe,
                status: signer === "unsigned" ? "unsigned" : "verified",
                signer: signer === "unsigned" ? null : signer,
                issuer:
                  signer === "unsigned"
                    ? null
                    : "DigiCert Trusted G4 Code Signing RSA4096",
                is_catalog_signed: false,
                trust_error_code: null,
              }
            : null,
        signer_summary:
          params.probe_authenticode === false && node.profile_exe
            ? "not_probed"
            : signer,
        file_contents_read: false,
      };
    },
    async inspectRemediationTarget(
      params: InspectRemediationParams,
    ): Promise<RemediationInspectionDto> {
      const vol = params.volume.toUpperCase().replace(/\\+$/, "");
      const norm = (s: string) => s.replace(/\//g, "\\").replace(/\\+$/, "").toLowerCase();
      const node =
        PREVIEW_EXPLORER_NODES.find(
          (n) =>
            n.volume === vol &&
            ((params.path_hash && n.path_hash === params.path_hash) ||
              (params.full_path && norm(n.full_path) === norm(params.full_path))),
        ) ?? null;

      const fullPath = node?.full_path ?? params.full_path ?? `${vol}\\`;
      const lower = fullPath.toLowerCase();
      const isWechatCacheFallback =
        !node && lower.includes("wechat files") && lower.endsWith("\\filestorage\\cache");
      const isWechatFilesFallback =
        !node && lower.endsWith("\\documents\\wechat files");
      const isRecycleBinFallback = !node && lower.endsWith("\\$recycle.bin");
      const isForbidden =
        node?.risk_state === "forbidden" ||
        lower.includes("\\windows\\system32") ||
        lower === "c:\\windows";
      const isProtectedJunction =
        isForbidden || lower.includes("\\packages\\") || lower.includes("ext4.vhdx");

      const actions: RemediationActionOptionDto[] = [];
      let companionEnv: RemediationInspectionDto["companion_env_redirect"] = null;

      if (isRecycleBinFallback) {
        actions.push({
          action_id: "preview-cmd-empty-recycle-bin",
          kind: "command",
          label: "清空 Windows 系统回收站",
          requires_elevation: false,
          template_id: "empty_recycle_bin",
          template_params: {},
          guide: null,
          default_target_path: null,
          env_var: null,
          default_subdir: null,
        });
      } else if (isWechatCacheFallback) {
        actions.push({
          action_id: "preview-q-wechat-cache",
          kind: "quarantine",
          label: "移入隔离区清理（7 天可原位恢复）",
          requires_elevation: false,
          template_id: null,
          template_params: {},
          guide: null,
          default_target_path: null,
          env_var: null,
          default_subdir: null,
        });
      } else if (isWechatFilesFallback) {
        actions.push(
          {
            action_id: "preview-native-wechat",
            kind: "native_move",
            label: "微信内置存储迁移指引",
            requires_elevation: false,
            template_id: null,
            template_params: {},
            guide: "打开微信 → 设置 → 文件管理 → 更改文件默认保存位置至 D 盘，微信会自动安全迁移聊天记录与附件。",
            default_target_path: "D:\\WeChat Files",
            env_var: null,
            default_subdir: "WeChat Files",
          },
          {
            action_id: "preview-mig-wechat",
            kind: "migrate",
            label: "无损搬家（NTFS Junction）",
            requires_elevation: false,
            template_id: null,
            template_params: {},
            guide: null,
            default_target_path: "D:\\AppDataLink\\WeChat Files",
            env_var: null,
            default_subdir: "AppDataLink\\WeChat Files",
          },
        );
      } else if (lower.includes("\\uv\\cache")) {
        actions.push(
          {
            action_id: "preview-cmd-uv",
            kind: "command",
            label: "使用官方命令精准裁剪旧缓存 (uv cache prune)",
            requires_elevation: false,
            template_id: "uv_cache_prune",
            template_params: {},
            guide: null,
            default_target_path: null,
            env_var: null,
            default_subdir: null,
          },
          {
            action_id: "preview-q-uv",
            kind: "quarantine",
            label: "移入隔离区清理（7 天可原位恢复）",
            requires_elevation: false,
            template_id: null,
            template_params: {},
            guide: null,
            default_target_path: null,
            env_var: null,
            default_subdir: null,
          },
        );
        companionEnv = {
          env_var: "UV_CACHE_DIR",
          label: "配置 UV_CACHE_DIR 引流至 D:\\DevCache\\uv",
          default_target_path: "D:\\DevCache\\uv",
          current_value: null,
          already_redirected: false,
        };
      } else if (lower.includes(".ollama")) {
        actions.push(
          {
            action_id: "preview-env-ollama",
            kind: "env_redirect",
            label: "配置 OLLAMA_MODELS 环境变量引流至 D:\\AIModels\\Ollama",
            requires_elevation: false,
            template_id: null,
            template_params: {},
            guide: null,
            default_target_path: "D:\\AIModels\\Ollama",
            env_var: "OLLAMA_MODELS",
            default_subdir: "AIModels\\Ollama",
          },
          {
            action_id: "preview-mig-ollama",
            kind: "migrate",
            label: "无损搬家（NTFS Junction）",
            requires_elevation: false,
            template_id: null,
            template_params: {},
            guide: null,
            default_target_path: "D:\\AIModels\\Ollama",
            env_var: null,
            default_subdir: "AIModels\\Ollama",
          },
        );
        companionEnv = {
          env_var: "OLLAMA_MODELS",
          label: "配置 OLLAMA_MODELS 引流至 D:\\AIModels\\Ollama",
          default_target_path: "D:\\AIModels\\Ollama",
          current_value: null,
          already_redirected: false,
        };
      } else if (lower.includes("ext4.vhdx")) {
        actions.push(
          {
            action_id: "preview-cmd-vhdx",
            kind: "command",
            label: "原生 virtdisk.dll 无损压缩 VHDX 空洞（全版本通用）",
            requires_elevation: true,
            template_id: "compact_vhdx",
            template_params: { vhdx_path: fullPath },
            guide: null,
            default_target_path: null,
            env_var: null,
            default_subdir: null,
          },
          {
            action_id: "preview-native-wsl",
            kind: "native_move",
            label: "WSL2 官方原生迁移（wsl --manage --move）",
            requires_elevation: false,
            template_id: "wsl_manage_move",
            template_params: { distro: "Ubuntu", target_dir: "D:\\WSL\\Ubuntu" },
            guide: null,
            default_target_path: "D:\\WSL\\Ubuntu",
            env_var: null,
            default_subdir: null,
          },
        );
      } else if (lower.includes("hiberfil.sys")) {
        actions.push({
          action_id: "preview-cmd-hiber",
          kind: "command",
          label: "使用 powercfg 关闭休眠并回收空间",
          requires_elevation: true,
          template_id: "powercfg_hibernate_off",
          template_params: {},
          guide: null,
          default_target_path: null,
          env_var: null,
          default_subdir: null,
        });
      } else if (lower.includes("driverstore")) {
        actions.push({
          action_id: "preview-cmd-pnp",
          kind: "command",
          label: "使用 pnputil 安全清理过期旧驱动包",
          requires_elevation: true,
          template_id: "pnputil_delete_old_drivers",
          template_params: { oem_inf_names: "oem42.inf,oem51.inf" },
          guide: null,
          default_target_path: null,
          env_var: null,
          default_subdir: null,
        });
      } else if (!isForbidden && !node?.is_container) {
        actions.push({
          action_id: "preview-q-default",
          kind: "quarantine",
          label:
            node?.risk_state === "unknown"
              ? "保守移入隔离区观察（7 天可原位恢复）"
              : "移入隔离区清理（7 天可原位恢复）",
          requires_elevation: false,
          template_id: null,
          template_params: {},
          guide: null,
          default_target_path: null,
          env_var: null,
          default_subdir: null,
        });
        if (
          (node?.is_dir ?? true) &&
          !node?.is_reparse_point &&
          !node?.is_cloud_placeholder
        ) {
          const leafName =
            node?.name ?? fullPath.split("\\").pop() ?? "MovedDir";
          actions.push({
            action_id: "preview-migrate-default",
            kind: "migrate",
            label: "无损搬家到其他盘（事务性 Junction）",
            requires_elevation: false,
            template_id: null,
            template_params: {},
            guide: null,
            default_target_path: `D:\\AppDataLink\\${leafName}`,
            env_var: null,
            default_subdir: `AppDataLink\\${leafName}`,
          });
        }
      }

      const targetDrives = PREVIEW_VOLUMES.filter((v) => v.volume !== vol).map((v) => ({
        volume: v.volume,
        label: v.label,
        free_bytes: v.free_bytes,
        total_capacity: v.total_capacity,
        is_ntfs: v.is_ntfs,
      }));

      let driverCandidates: RemediationInspectionDto["driver_candidates"] = null;
      if (lower.includes("driverstore")) {
        driverCandidates = {
          total_third_party_count: 56,
          superseded_count: 2,
          unused_count: 3,
          recommended_oem_infs: ["oem42.inf", "oem51.inf"],
          warnings: [],
          candidates: [
            {
              published_name: "oem42.inf",
              original_name: "nvhda.inf",
              provider_name: "NVIDIA Corporation",
              class_name: "MEDIA",
              class_guid: "{4d36e96c-e325-11ce-bfc1-08002be10318}",
              driver_date: "01/20/2026",
              driver_version: "1.4.5.7",
              in_use: false,
              bound_devices: [],
              is_superseded: true,
              newer_published_name: "oem53.inf",
              newer_driver_version: "1.4.5.7 (07/22/2026)",
            },
            {
              published_name: "oem51.inf",
              original_name: "e2fn.inf",
              provider_name: "Intel",
              class_name: "Net",
              class_guid: "{4d36e972-e325-11ce-bfc1-08002be10318}",
              driver_date: "05/30/2022",
              driver_version: "2.1.1.14",
              in_use: false,
              bound_devices: [],
              is_superseded: true,
              newer_published_name: "oem26.inf",
              newer_driver_version: "2.1.4.2 (10/03/2023)",
            },
            {
              published_name: "oem37.inf",
              original_name: "prnms009.inf",
              provider_name: "Microsoft",
              class_name: "Printer",
              class_guid: "{4d36e979-e325-11ce-bfc1-08002be10318}",
              driver_date: "06/21/2006",
              driver_version: "10.0.26100.1882",
              in_use: false,
              bound_devices: [],
              is_superseded: false,
              newer_published_name: null,
              newer_driver_version: null,
            },
          ],
        };
      }

      const volNodes = PREVIEW_EXPLORER_NODES.filter((n) => n.volume === vol);
      const isContainer = Boolean(node?.is_container);
      const subtreeSummary =
        node && node.is_dir
          ? computePreviewSubtreeSummary(node.path_hash, volNodes)
          : null;
      const containerHighlights =
        node && isContainer
          ? collectPreviewContainerHighlights(node, volNodes)
          : [];

      const fallbackAllocated = isRecycleBinFallback
        ? Math.round(1.85 * GIB)
        : isWechatCacheFallback
          ? 3 * GIB
          : isWechatFilesFallback
            ? 24 * GIB
            : 4 * GIB;
      const fallbackRisk = isRecycleBinFallback
        ? "command"
        : isWechatCacheFallback
          ? "safe"
          : isWechatFilesFallback
            ? "migrate"
            : isForbidden
              ? "forbidden"
              : "unknown";
      const fallbackIdentity = isRecycleBinFallback
        ? "Windows 系统回收站"
        : isWechatCacheFallback
          ? "微信本地图片缓存与临时文件"
          : isWechatFilesFallback
            ? "微信个人聊天数据与文件主目录"
            : node?.name ?? fullPath;
      const fallbackCategory = isRecycleBinFallback
        ? "system"
        : isWechatCacheFallback || isWechatFilesFallback
          ? "social"
          : null;
      const fallbackSummary = isRecycleBinFallback
        ? "存放已删除但尚未彻底清空的历史文件与目录，通过系统回收站安全接口清空即可立即释放空间。"
        : isWechatCacheFallback
          ? "微信聊天过程中自动缓存的缩略图、网页预览与临时文件，清理后不影响聊天记录与已下载文档。"
          : isWechatFilesFallback
            ? "微信聊天记录、收发文件与图片主数据目录，严禁直接清理，请优先使用微信内置路径迁移或事务性无损搬家。"
            : "尚未匹配离线规则，请先查看下方本地目录成分，确认用途后再决定保守隔离或目录联接搬家。";
      const fallbackImpact = isRecycleBinFallback
        ? "清空后回收站内文件将永久删除，无法再从桌面回收站还原。"
        : isWechatCacheFallback
          ? "仅移入 7 天可恢复隔离区，微信重新浏览历史图片时将按需重新拉取缩略图。"
          : isWechatFilesFallback
            ? "需先退出微信再迁移，迁移后系统盘立即释放空间且历史聊天记录完整保留。"
            : "未知目录禁止批量直清，可确认后保守移入隔离区观察，或执行事务性目录联接搬家。";

      const resolvedRisk = node?.risk_state ?? fallbackRisk;
      const lowerFullPath = fullPath.toLowerCase();
      const previewAdvisory = isContainer
        ? null
        : lowerFullPath.includes("\\appdata\\local\\packages\\") ||
            lowerFullPath.includes("\\windowsapps")
          ? {
              scenario: "store_app_protected" as const,
              headline:
                "商店应用受沙箱保护（不可删、不可建软链接），可尝试系统原生「移动」",
              native_setting_tip:
                "打开 Windows「设置 → 应用 → 已安装的应用」，找到对应微软商店应用点击右侧「… → 移动」即可无损迁移至其他盘。",
              junction_suitability: "forbidden" as const,
              junction_tip:
                "UWP / MSIX 商店应用强依赖严格 ACL 与沙箱容器，引擎层严禁直接删除或创建 NTFS Junction。",
            }
          : resolvedRisk === "migrate"
            ? {
                scenario: "rule_migrate" as const,
                headline:
                  "不建议直接删除：优先按「原生设置 / 环境变量」迁移，无内置入口时再用软链接兜底",
                native_setting_tip:
                  actions.find((a) => a.guide)?.guide ??
                  "优先通过软件自身设置或环境变量修改数据保存目录，无副作用。",
                junction_suitability: actions.some((a) => a.kind === "migrate")
                  ? ("recommended" as const)
                  : ("forbidden" as const),
                junction_tip: actions.some((a) => a.kind === "migrate")
                  ? "彻底退出相关进程后可切换至下方「无损搬家（NTFS Junction）」兜底，带 SHA-256 校验且随时可一键迁回。"
                  : "该目录存在运行期强锁定或同步绑定风险，未提供 NTFS Junction 搬家。",
              }
            : resolvedRisk === "unknown" && (node?.is_dir ?? true)
              ? lowerFullPath.includes("\\program files\\")
                ? {
                    scenario: "install_body" as const,
                    headline:
                      "疑似程序安装本体：不建议删除，也不推荐直接建软链接",
                    native_setting_tip:
                      "若想释放 C 盘空间，首选通过 Windows「设置 → 应用 → 已安装的应用」卸载并重新安装到其他盘。",
                    junction_suitability: "caution" as const,
                    junction_tip:
                      "对程序本体建 NTFS Junction 可能导致自动更新失败或校验异常；请充分评估后再自行决定。",
                  }
                : {
                    scenario: node?.attributed_software
                      ? ("attributed_software_data" as const)
                      : ("unknown_data" as const),
                    headline: node?.attributed_software
                      ? `属于已安装软件「${node.attributed_software.display_name}」的数据目录：切勿盲删，可优先查设置改盘或无损搬家`
                      : "未识别目录：请先确认用途，再决定清理、在软件设置改盘还是无损搬家",
                    native_setting_tip:
                      "先检查该软件设置中是否支持修改存储/下载目录，或复制脱敏诊断摘要 / 调用 diskpulse-cli inspect 交给外部 AI Agent 分析。",
                    junction_suitability: node?.attributed_software
                      ? ("recommended" as const)
                      : ("caution" as const),
                    junction_tip:
                      "若软件不支持改路径，彻底退出后可使用下方「无损搬家（NTFS Junction）」，带 SHA-256 校验且可一键迁回。",
                  }
              : null;

      return {
        volume: vol,
        path_hash: node?.path_hash ?? params.path_hash ?? "0000000000000001",
        name: node?.name ?? fullPath.split("\\").pop() ?? fullPath,
        full_path: fullPath,
        is_dir: node?.is_dir ?? true,
        allocated_bytes: node?.allocated_bytes ?? fallbackAllocated,
        logical_bytes: node?.logical_bytes ?? fallbackAllocated,
        file_count: node?.file_count ?? (isWechatCacheFallback ? 6420 : 1280),
        dir_count: node?.dir_count ?? (isWechatCacheFallback ? 48 : 32),
        delta_bytes: node?.delta_bytes ?? null,
        risk_state: resolvedRisk,
        identity: node?.identity ?? fallbackIdentity,
        category: node?.category ?? fallbackCategory,
        origin_kind:
          node?.origin_kind ??
          (isRecycleBinFallback
            ? "system_recycle_bin"
            : isWechatCacheFallback || isWechatFilesFallback
              ? "yaml_rule"
              : null),
        attributed_software: node?.attributed_software ?? null,
        is_container: isContainer,
        subtree_summary: subtreeSummary,
        container_highlights: containerHighlights,
        rule_id: isRecycleBinFallback
          ? "win-recycle-bin"
          : isWechatCacheFallback
            ? "im-wechat-cache"
            : isWechatFilesFallback
              ? "im-wechat-files"
              : null,
        explain_summary: node?.explain_summary ?? fallbackSummary,
        explain_impact: node?.explain_impact ?? fallbackImpact,
        migration_advisory: previewAdvisory,
        is_protected_delete: isForbidden || isContainer,
        delete_block_reason:
          isForbidden || isContainer
            ? isContainer
              ? "容器目录外壳受保护不可整目录删除，请展开后治理内部具体子目录。"
              : "该路径位于引擎层硬编码系统核心保护黑名单中，严禁直接删除或隔离。"
          : null,
        is_protected_junction: isProtectedJunction,
        junction_block_reason: isProtectedJunction
          ? "该路径位于 Junction 禁止黑名单中（系统目录/Packages/WSL 严禁建 Junction）。"
          : null,
        is_reparse_point: node?.is_reparse_point ?? false,
        is_cloud_placeholder: node?.is_cloud_placeholder ?? false,
        actions,
        companion_env_redirect: companionEnv,
        available_target_drives: targetDrives,
        default_quarantine_policy: params.quarantine_policy ?? "auto",
        driver_candidates: driverCandidates,
      };
    },
    async previewRemediationAction(
      request: RemediationActionRequest,
    ): Promise<ActionDryRunPlanDto> {
      const vol = request.volume.toUpperCase().replace(/\\+$/, "");
      const lower = request.full_path.toLowerCase();
      const node = PREVIEW_EXPLORER_NODES.find(
        (n) => n.full_path.toLowerCase() === lower,
      );
      const isWechatFiles = lower.endsWith("\\documents\\wechat files");
      const isWechatCache =
        lower.includes("wechat files") && lower.endsWith("\\filestorage\\cache");
      const sizeBytes =
        node?.allocated_bytes ??
        (isWechatFiles ? 24 * GIB : isWechatCache ? 3 * GIB : 4 * GIB);
      const policy: QuarantineModePolicy = request.quarantine_policy ?? "auto";
      const companionPreview =
        request.apply_companion_env_redirect && request.companion_env_redirect
          ? `顺手防复发：HKCU\\Environment\\${request.companion_env_redirect.env_var} = ${request.companion_env_redirect.target_path} + WM_SETTINGCHANGE 广播`
          : null;

      if (request.action_kind === "quarantine") {
        const cleanMode: BatchCleanMode = request.clean_mode ?? "quarantine";
        const isLockedPreview = lower.includes("cursor");
        if (cleanMode === "direct_delete") {
          const isSafeTarget =
            node?.risk_state === "safe" || isWechatCache || (!node && !isWechatFiles);
          if (!isSafeTarget) {
            return {
              can_execute: false,
              blocked_code: "direct_delete_not_allowed",
              blocked_reason:
                "后端未将该路径确认为 🟢 可直清，已按安全优先原则拦截直接彻底清理；请改用移入隔离区观察。",
              action_kind: "quarantine",
              clean_mode: "direct_delete",
              requires_elevation: false,
              locking_processes: [],
              preview_commands: [`DirectDelete(${request.full_path})`],
              reversibility:
                "安全护栏已拦截直接删除：非 🟢 可安全清理项请改用「移入隔离区」观察。",
              honest_space_label: "安全护栏拦截（不支持直接删除）",
              immediate_reclaim_bytes: 0,
              staged_pending_bytes: 0,
              quarantine_location_mode: null,
              quarantine_destination: null,
              retention_days: null,
              warnings: [],
              companion_env_preview: companionPreview,
            };
          }
          return {
            can_execute: !isLockedPreview,
            blocked_code: isLockedPreview ? "locked_by_processes" : null,
            blocked_reason: isLockedPreview
              ? "Restart Manager 检测到 Cursor.exe (PID 14820) 正在占用缓存文件，请先关闭后重试。"
              : null,
            action_kind: "quarantine",
            clean_mode: "direct_delete",
            requires_elevation: false,
            locking_processes: isLockedPreview
              ? [
                  {
                    pid: 14820,
                    process_start_time_100ns: "134012345678901234",
                    app_name: "Cursor.exe",
                    service_short_name: null,
                    app_type: "main_window",
                    restartable: true,
                    executable_path:
                      "C:\\Users\\Developer\\AppData\\Local\\Programs\\cursor\\Cursor.exe",
                    can_graceful_close: true,
                    close_block_reason: null,
                  },
                ]
              : [],
            preview_commands: [
              `1. [Preflight] 核验黑名单 + RestartManager 占用: ${request.full_path}`,
              `2. [Direct Delete] 跳过隔离区复制，直接彻底删除可重建缓存`,
              `3. [Reclaim & Audit] 立即实释 ${vol} ${(sizeBytes / GIB).toFixed(1)} GB，并写入不可变 audit_logs 台账`,
            ],
            reversibility:
              "不可恢复：直接永久删除且不进隔离区；如需 7 天恢复缓冲请切回「移入隔离区」。",
            honest_space_label: `直接实释 ${vol} ${(sizeBytes / GIB).toFixed(1)} GB（不经隔离区）`,
            immediate_reclaim_bytes: sizeBytes,
            staged_pending_bytes: 0,
            quarantine_location_mode: null,
            quarantine_destination: null,
            retention_days: null,
            warnings: [],
            companion_env_preview: companionPreview,
          };
        }
        const mode: QuarantineLocationMode =
          policy === "force_same_drive" ? "same_drive" : "cross_drive";
        const dest =
          mode === "cross_drive"
            ? "D:\\.DiskPulseQuarantine"
            : `${vol}\\ProgramData\\DiskPulse\\Quarantine`;
        return {
          can_execute: !isLockedPreview,
          blocked_code: isLockedPreview ? "locked_by_processes" : null,
          blocked_reason: isLockedPreview
            ? "Restart Manager 检测到 Cursor.exe (PID 14820) 正在占用缓存文件，请先关闭后重试。"
            : null,
          action_kind: "quarantine",
          clean_mode: "quarantine",
          requires_elevation: false,
          locking_processes: isLockedPreview
            ? [
                {
                  pid: 14820,
                  process_start_time_100ns: "134012345678901234",
                  app_name: "Cursor.exe",
                  service_short_name: null,
                  app_type: "main_window",
                  restartable: true,
                  executable_path:
                    "C:\\Users\\Developer\\AppData\\Local\\Programs\\cursor\\Cursor.exe",
                  can_graceful_close: true,
                  close_block_reason: null,
                },
              ]
            : [],
          preview_commands:
            mode === "cross_drive"
              ? [
                  `1. [Preflight] 核验黑名单 + RestartManager 占用: ${request.full_path}`,
                  `2. [Cross-Drive] 校验复制到跨盘隔离区: ${dest}`,
                  `3. [Reclaim] 移除原件，立即实释 ${vol} 空间（保留 7 天，到期仅提醒不静默删除）`,
                ]
              : [
                  `1. [Preflight] 核验黑名单 + RestartManager 占用: ${request.full_path}`,
                  `2. [Same-Drive] 毫秒级原子移入同盘隔离区: ${dest}`,
                  `3. [Honest Staging] 当前 ${vol} 实释 0 B，标为同盘暂存待手动清空`,
                ],
          reversibility:
            "高可逆：保留 7 天观察期，可从「治理与安全网 → 隔离区」一键还原。",
          honest_space_label:
            mode === "cross_drive"
              ? `实释 ${vol} ${(sizeBytes / GIB).toFixed(1)} GB（跨盘隔离立即生效）`
              : `同盘暂存 ${(sizeBytes / GIB).toFixed(1)} GB（清空隔离区后实释 ${vol}）`,
          immediate_reclaim_bytes: mode === "cross_drive" ? sizeBytes : 0,
          staged_pending_bytes: mode === "same_drive" ? sizeBytes : 0,
          quarantine_location_mode: mode,
          quarantine_destination: dest,
          retention_days: 7,
          warnings: [],
          companion_env_preview: companionPreview,
        };
      }

      if (request.action_kind === "migrate") {
        const target = request.target_path?.trim() || "D:\\AIModels\\Ollama";
        return {
          can_execute: true,
          blocked_code: null,
          blocked_reason: null,
          action_kind: "migrate",
          requires_elevation: false,
          locking_processes: [],
          preview_commands: [
            `1/5 [preflight] 黑名单 + RestartManager + 校验目标盘剩余空间 > 1.1x`,
            `2/5 [copying] 流式复制 ${request.full_path} -> ${target}.diskpulse_staging`,
            `3/5 [verified] 核对文件数、字节数与独立 SHA-256 校验树`,
            `4/5 [swapped] 原子放置 ${target}，源改名备份并在原位创建 NTFS Junction`,
            `5/5 [active] 经 Junction 复读验证 -> 删除备份 -> 写入搬家记录与审计日志`,
          ],
          reversibility:
            "原路径保留自动跳转，写入搬家记录并支持随时一键迁回，中断会自动回滚。",
          honest_space_label: `实释 ${vol} ${(sizeBytes / GIB).toFixed(1)} GB（搬家至 D:）`,
          immediate_reclaim_bytes: sizeBytes,
          staged_pending_bytes: 0,
          quarantine_location_mode: null,
          quarantine_destination: target,
          retention_days: null,
          warnings: [],
          companion_env_preview: companionPreview,
        };
      }

      if (request.action_kind === "native_move") {
        const target =
          request.target_path?.trim() ||
          (isWechatFiles ? "D:\\WeChat Files" : "D:\\AppData");
        return {
          can_execute: true,
          blocked_code: null,
          blocked_reason: null,
          action_kind: "native_move",
          requires_elevation: false,
          locking_processes: [],
          preview_commands: isWechatFiles
            ? [
                "1. [官方内置迁移] 打开微信客户端 -> 设置 -> 文件管理 -> 点击「更改」",
                `2. [目标路径] 选择非系统盘目录（建议 ${target}），由微信官方原生迁移并自动更新注册表指向`,
                "3. [核验] 迁移完成后重启微信核对历史聊天记录与文件，无需创建 NTFS Junction",
              ]
            : [
                `1. [官方内置迁移] 在软件自身设置中将数据目录更改至 ${target}`,
                "2. [核验] 由软件官方完成迁移，原路径释放系统盘空间",
              ],
          reversibility:
            "优先使用软件官方内置迁移通道，零 Junction 兼容风险，随时可在软件设置中再次更改。",
          honest_space_label: `由软件原生迁移至非系统盘，预计实释 ${vol} ${(sizeBytes / GIB).toFixed(1)} GB`,
          immediate_reclaim_bytes: sizeBytes,
          staged_pending_bytes: 0,
          quarantine_location_mode: null,
          quarantine_destination: target,
          retention_days: null,
          warnings: isWechatFiles
            ? ["官方内置迁移过程需由微信自身执行，DiskPulse 仅提供指引与目录打开辅助。"]
            : [],
          companion_env_preview: null,
        };
      }

      if (request.action_kind === "env_redirect") {
        const envVar = request.env_var || "UV_CACHE_DIR";
        const target = request.target_path || "D:\\DevCache\\uv";
        const envMode = request.env_migration_mode ?? "redirect_only";
        const sourceBytes = node?.allocated_bytes ?? 0;
        const srcVol = request.full_path.slice(0, 2).toUpperCase();
        const dstVol = target.slice(0, 2).toUpperCase();
        const crossDrive = Boolean(srcVol && dstVol && srcVol !== dstVol);
        const expectedReclaim =
          envMode === "move_to_target" && crossDrive ? sourceBytes : 0;

        const previewCommands =
          envMode === "move_to_target"
            ? [
                `1. [Migrate] 进程占用检查 + 将旧目录内容移动（SHA-256 校验）至 ${target}（待迁移 ${formatBytes(sourceBytes)}）`,
                `2. [HKCU\\Environment] 设置 ${envVar} = ${target}（普通权限直写，免 UAC）`,
                `3. [Broadcast] 发送 WM_SETTINGCHANGE("Environment") 广播通知新开终端`,
                `4. [Cleanup] 复核 SHA-256 一致后自动删除旧目录 ${request.full_path}`,
              ]
            : envMode === "copy_and_keep_source"
              ? [
                  `1. [Copy] SHA-256 校验复制旧目录内容至 ${target}（待复制 ${formatBytes(sourceBytes)}，保留原目录）`,
                  `2. [HKCU\\Environment] 设置 ${envVar} = ${target}（普通权限直写，免 UAC）`,
                  `3. [Broadcast] 发送 WM_SETTINGCHANGE("Environment") 广播通知新开终端`,
                ]
              : [
                  `1. [HKCU\\Environment] 设置 ${envVar} = ${target}（普通权限直写，免 UAC）`,
                  `2. [Broadcast] 发送 WM_SETTINGCHANGE("Environment") 广播通知新开终端`,
                ];

        const honestSpaceLabel =
          envMode === "move_to_target"
            ? expectedReclaim > 0
              ? `移动后实释 ${vol} ${formatBytes(expectedReclaim)}（自动删除旧目录）`
              : sourceBytes > 0
                ? `同盘移动并删除旧目录（${vol} 净释放 0 B）`
                : "迁移并自动删除空旧目录"
            : envMode === "copy_and_keep_source"
              ? "校验复制至新目录并保留旧目录（本次不删旧数据）"
              : "从源头拦截后续回涨（本次不删旧数据）";

        return {
          can_execute: true,
          blocked_code: null,
          blocked_reason: null,
          action_kind: "env_redirect",
          requires_elevation: false,
          locking_processes: [],
          preview_commands: previewCommands,
          reversibility:
            envMode === "move_to_target"
              ? "安全迁移保障：先完成目标复制与 SHA-256 双端校验并写入环境变量，复核无新增写入后才删除旧目录；已打开的终端需重启以继承新变量。"
              : "完全可逆：随时可恢复原环境变量值。",
          honest_space_label: honestSpaceLabel,
          immediate_reclaim_bytes: expectedReclaim,
          staged_pending_bytes: 0,
          quarantine_location_mode: null,
          quarantine_destination: target,
          retention_days: null,
          warnings: [],
          companion_env_preview: null,
        };
      }

      const tid = request.template_id ?? "uv_cache_prune";
      const elevated =
        tid === "compact_vhdx" ||
        tid === "powercfg_hibernate_off" ||
        tid === "pnputil_delete_old_drivers" ||
        tid === "dism_start_component_cleanup" ||
        tid === "vssadmin_resize_shadowstorage";
      const pnpInfs = (request.template_params.oem_inf_names ?? "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const pnpMissing = tid === "pnputil_delete_old_drivers" && pnpInfs.length === 0;
      const cmdPreview =
        tid === "compact_vhdx"
          ? [
              "1. wsl.exe --shutdown",
              `2. virtdisk.dll::OpenVirtualDisk + CompactVirtualDisk("${request.full_path}") [Home/Pro 通用]`,
            ]
          : tid === "wsl_manage_move"
            ? [
                "1. wsl.exe --shutdown",
                `2. wsl.exe --manage ${request.template_params.distro ?? "Ubuntu"} --move ${request.target_path ?? "D:\\WSL\\Ubuntu"}`,
              ]
            : tid === "powercfg_hibernate_off"
              ? ["powercfg.exe /hibernate off"]
              : tid === "empty_recycle_bin"
                ? ["调用系统安全接口 SHEmptyRecycleBin 清空回收站（免 UAC 执行）"]
                : tid === "pnputil_delete_old_drivers"
                  ? pnpMissing
                    ? ["pnputil.exe /delete-driver <请勾选上方第三方旧驱动 oemN.inf>"]
                    : pnpInfs.map((inf) => `pnputil.exe /delete-driver ${inf}`)
                  : ["uv cache prune"];

      return {
        can_execute: !pnpMissing,
        blocked_code: pnpMissing ? "invalid_command_parameter" : null,
        blocked_reason: pnpMissing
          ? "请在上方勾选要清理的历史旧驱动包（oemN.inf）；若列表为空则说明当前无未绑定的历史旧驱动，无需清理。"
          : null,
        action_kind: request.action_kind,
        requires_elevation: elevated,
        locking_processes: [],
        preview_commands: cmdPreview,
        reversibility:
          tid === "compact_vhdx"
            ? "无损压缩虚拟盘空洞，不删任何容器与镜像。"
            : tid === "empty_recycle_bin"
              ? "清空后回收站内文件将无法再恢复。"
              : "官方受控接口，无 Shell 拼接。",
        honest_space_label: pnpMissing
          ? "等待选择目标参数"
          : tid === "compact_vhdx"
            ? "无损回收 VHDX 稀疏空洞（按实测压缩前后差值结算）"
            : tid === "empty_recycle_bin"
              ? "实释 C: 1.85 GB（清空系统回收站）"
              : "按官方接口精准释放",
        immediate_reclaim_bytes:
          tid === "empty_recycle_bin" ? Math.round(1.85 * GIB) : 0,
        staged_pending_bytes: 0,
        quarantine_location_mode: null,
        quarantine_destination: null,
        retention_days: null,
        warnings: elevated
          ? ["该官方接口需要管理员权限，执行时将按需通过 UAC 拉起特权 Helper。"]
          : [],
        companion_env_preview: companionPreview,
      };
    },
    async executeRemediationAction(
      request: RemediationActionRequest,
    ): Promise<ActionExecutionResultDto> {
      const plan = await this.previewRemediationAction(request);
      if (!plan.can_execute) {
        throw new DesktopCommandError({
          code: plan.blocked_code ?? "invalid_request",
          message: plan.blocked_reason ?? "预检未通过，无法执行",
        });
      }
      const isDismResetBase =
        (request.action_kind === "command" ||
          request.action_kind === "native_move") &&
        request.template_id === "dism_start_component_cleanup" &&
        (request.template_params.reset_base ?? "").trim().toLowerCase() ===
          "true";
      if (isDismResetBase) {
        const confirmed =
          request.confirm_dism_reset_base === true ||
          (request.confirm_dism_reset_base !== false &&
            (request.accepted_confirmation_keys ?? []).some(
              (k) => k.trim() === "confirm_dism_reset_base",
            ));
        if (!confirmed) {
          throw new DesktopCommandError({
            code: "confirmation_required",
            message:
              "启用 DISM /ResetBase 为不可逆系统级操作（执行后将永久无法卸载已安装的 Windows 更新），必须显式二次确认（confirm_dism_reset_base = true）后方可执行。",
          });
        }
      }
      const appliedComp = Boolean(
        request.apply_companion_env_redirect && request.companion_env_redirect,
      );
      return {
        success: true,
        action_kind: request.action_kind,
        clean_mode: plan.clean_mode ?? null,
        summary:
          plan.clean_mode === "direct_delete"
            ? `已直接彻底清理（未进隔离区）：${plan.honest_space_label}`
            : plan.quarantine_location_mode === "same_drive"
              ? "已原子暂存至同盘隔离区（清空后正式释放空间）"
              : `治理完成：${plan.honest_space_label}`,
        steps: [
          ...plan.preview_commands.map((line) => ({
            label: line,
            status: "ok" as const,
            detail: null,
          })),
          ...(appliedComp && request.companion_env_redirect
            ? [
                {
                  label: `顺手防复发已生效：${request.companion_env_redirect.env_var} = ${request.companion_env_redirect.target_path}`,
                  status: "ok" as const,
                  detail: null,
                },
              ]
            : []),
        ],
        immediate_reclaim_bytes: plan.immediate_reclaim_bytes,
        staged_pending_bytes: plan.staged_pending_bytes,
        quarantine_location_mode: plan.quarantine_location_mode ?? null,
        quarantine_item_id:
          request.action_kind === "quarantine" &&
          plan.clean_mode !== "direct_delete"
            ? `q-preview-${Date.now()}`
            : null,
        junction_entry_id:
          request.action_kind === "migrate" ? `j-preview-${Date.now()}` : null,
        companion_env_applied: appliedComp,
        companion_env_summary:
          appliedComp && request.companion_env_redirect
            ? `${request.companion_env_redirect.env_var}=${request.companion_env_redirect.target_path}`
            : null,
        warnings: plan.warnings,
        helper_status: { ...helperStatus },
      };
    },
    async previewBatchSafeClean(
      request: BatchSafeCleanRequest,
    ): Promise<BatchSafeCleanPlanDto> {
      const vol = request.volume.toUpperCase().replace(/\\+$/, "");
      const cleanMode: BatchCleanMode = request.clean_mode ?? "direct_delete";
      const policy: QuarantineModePolicy = request.quarantine_policy ?? "auto";
      const mode: QuarantineLocationMode =
        policy === "force_same_drive" ? "same_drive" : "cross_drive";
      const root =
        mode === "cross_drive"
          ? "D:\\.DiskPulseQuarantine"
          : `${vol}\\ProgramData\\DiskPulse\\Quarantine`;

      let readyCount = 0;
      let blockedCount = 0;
      let totalSize = 0;
      let totalReclaim = 0;
      let totalStaged = 0;

      const items = request.items.map((item) => {
        const identity = item.identity ?? item.full_path;
        if (item.risk_state !== "safe") {
          blockedCount += 1;
          return {
            path_hash: item.path_hash,
            full_path: item.full_path,
            identity,
            status: "blocked",
            size_bytes: item.allocated_bytes,
            immediate_reclaim_bytes: 0,
            staged_pending_bytes: 0,
            location_mode: null,
            staged_destination: null,
            reason: "仅允许批量清理 🟢 可直清（safe）风险项",
            locking_processes: [],
          };
        }
        readyCount += 1;
        totalSize += item.allocated_bytes;
        if (cleanMode === "direct_delete") {
          totalReclaim += item.allocated_bytes;
          return {
            path_hash: item.path_hash,
            full_path: item.full_path,
            identity,
            status: "ready",
            size_bytes: item.allocated_bytes,
            immediate_reclaim_bytes: item.allocated_bytes,
            staged_pending_bytes: 0,
            location_mode: null,
            staged_destination: null,
            reason: null,
            locking_processes: [],
          };
        }
        const imm = mode === "cross_drive" ? item.allocated_bytes : 0;
        const stg = mode === "same_drive" ? item.allocated_bytes : 0;
        totalReclaim += imm;
        totalStaged += stg;
        return {
          path_hash: item.path_hash,
          full_path: item.full_path,
          identity,
          status: "ready",
          size_bytes: item.allocated_bytes,
          immediate_reclaim_bytes: imm,
          staged_pending_bytes: stg,
          location_mode: mode,
          staged_destination: root,
          reason: null,
          locking_processes: [],
        };
      });

      return {
        volume: vol,
        clean_mode: cleanMode,
        quarantine_policy: policy,
        effective_location_mode:
          readyCount > 0
            ? cleanMode === "direct_delete"
              ? "direct_delete"
              : mode
            : "none",
        quarantine_root:
          cleanMode === "quarantine" && readyCount > 0 ? root : null,
        retention_days: 7,
        total_items: items.length,
        ready_count: readyCount,
        blocked_count: blockedCount,
        total_size_bytes: totalSize,
        total_immediate_reclaim_bytes: totalReclaim,
        total_staged_pending_bytes: totalStaged,
        volume_snapshot: {
          source_volume: vol,
          same_drive_root: `${vol}\\ProgramData\\DiskPulse\\Quarantine`,
          free_space_margin_percent: 10,
          cross_drive_candidates:
            vol === "D:"
              ? []
              : [
                  {
                    drive: "D:",
                    quarantine_root: "D:\\.DiskPulseQuarantine",
                    available_bytes: 180 * 1024 * 1024 * 1024,
                  },
                ],
        },
        items,
      };
    },
    async executeBatchSafeClean(
      request: BatchSafeCleanRequest,
    ): Promise<BatchSafeCleanResultDto> {
      const plan = await this.previewBatchSafeClean(request);
      const cleanMode: BatchCleanMode = request.clean_mode ?? "direct_delete";
      let succeededCount = 0;
      let blockedCount = 0;
      let completedBytes = 0;
      const items = plan.items.map((it, idx) => {
        const emitProgress = (evt: BatchCleanProgressEvent) => {
          for (const listener of previewBatchProgressListeners) {
            listener(evt);
          }
        };
        if (it.status !== "ready") {
          blockedCount += 1;
          emitProgress({
            volume: plan.volume,
            clean_mode: cleanMode,
            current_index: idx + 1,
            total_items: plan.items.length,
            current_identity: it.identity,
            current_path: it.full_path,
            phase: "skipped",
            current_item_files_done: 0,
            current_item_bytes_done: 0,
            completed_bytes: completedBytes,
            completed_items: idx + 1,
          });
          return {
            path_hash: it.path_hash,
            full_path: it.full_path,
            identity: it.identity,
            status: "blocked",
            location_mode: null,
            immediate_reclaim_bytes: 0,
            staged_pending_bytes: 0,
            quarantine_item_id: null,
            error_code: "batch_safe_only_violation",
            error_message: it.reason ?? "已跳过",
            locking_processes: it.locking_processes,
          };
        }
        succeededCount += 1;
        completedBytes += Math.max(
          it.immediate_reclaim_bytes,
          it.staged_pending_bytes,
        );
        emitProgress({
          volume: plan.volume,
          clean_mode: cleanMode,
          current_index: idx + 1,
          total_items: plan.items.length,
          current_identity: it.identity,
          current_path: it.full_path,
          phase: "done",
          current_item_files_done: 120,
          current_item_bytes_done: it.size_bytes,
          completed_bytes: completedBytes,
          completed_items: idx + 1,
        });
        return {
          path_hash: it.path_hash,
          full_path: it.full_path,
          identity: it.identity,
          status: "ok",
          location_mode: cleanMode === "direct_delete" ? null : (it.location_mode ?? null),
          immediate_reclaim_bytes: it.immediate_reclaim_bytes,
          staged_pending_bytes: it.staged_pending_bytes,
          quarantine_item_id:
            cleanMode === "direct_delete" ? null : `q-batch-${it.path_hash}`,
          error_code: null,
          error_message: null,
          locking_processes: [],
        };
      });
      return {
        volume: plan.volume,
        clean_mode: cleanMode,
        succeeded_count: succeededCount,
        blocked_count: blockedCount,
        failed_count: 0,
        total_immediate_reclaim_bytes: plan.total_immediate_reclaim_bytes,
        total_staged_pending_bytes: plan.total_staged_pending_bytes,
        items,
      };
    },
    async subscribeBatchCleanProgress(
      handler: (event: BatchCleanProgressEvent) => void,
    ): Promise<() => void> {
      previewBatchProgressListeners.add(handler);
      return () => {
        previewBatchProgressListeners.delete(handler);
      };
    },
    async subscribeOperationProgress(
      handler: (event: OperationProgressEventDto) => void,
    ): Promise<() => void> {
      previewOperationProgressListeners.add(handler);
      return () => {
        previewOperationProgressListeners.delete(handler);
      };
    },
    async pickFolder(
      _title?: string | null,
      initialDir?: string | null,
    ): Promise<string | null> {
      const trimmed = (initialDir ?? "").trim();
      if (trimmed.startsWith("\\\\")) {
        throw new DesktopCommandError({
          code: "invalid_target_path",
          message: "不支持网络共享路径，请选择本地磁盘文件夹",
        });
      }
      return trimmed || "D:\\DiskPulseData";
    },
    async cancelOperation(taskId: string): Promise<boolean> {
      if (!previewActiveTasks.has(taskId)) {
        return false;
      }
      previewCancelledTasks.add(taskId);
      return true;
    },
    async discoverDormantProjects(
      request: DiscoverDormantProjectsRequest,
    ): Promise<DormantProjectsReportDto> {
      const vol = request.volume.trim().toUpperCase().replace(/\\+$/, "");
      if (!scannedSummaries.get(vol)) {
        throw new DesktopCommandError({
          code: "not_scanned",
          message: `卷 ${vol} 尚未在当前会话扫描，请先执行扫描后再检索休眠项目`,
        });
      }
      const minDays = request.min_dormant_days ?? 30;
      const minBytes = request.min_bytes ?? MIB;
      const includeUnknown = request.include_unknown_activity ?? true;
      const ecoFilter =
        request.ecosystems && request.ecosystems.length > 0
          ? new Set<ProjectEcosystem>(request.ecosystems)
          : null;

      const seeds = buildPreviewDormantSeeds().filter((s) => s.volume === vol);
      const items: DormantArtifactItemDto[] = [];
      let skippedActive = 0;
      let skippedBelowMin = 0;
      let skippedEco = 0;
      let skippedUnknown = 0;
      let skippedIgnored = 0;

      for (const seed of seeds) {
        const it = structuredClone(seed.item);
        const normKey = normalizeIgnorePathKey(it.artifact_path);
        if (previewQuarantinedDormantPaths.has(normKey)) {
          continue;
        }
        if (
          isPreviewPathIgnored(it.artifact_path) ||
          findPreviewIgnoredDescendants(it.artifact_path).length > 0
        ) {
          skippedIgnored += 1;
          continue;
        }
        if (it.allocated_bytes < minBytes) {
          skippedBelowMin += 1;
          continue;
        }
        if (ecoFilter && !ecoFilter.has(it.ecosystem)) {
          skippedEco += 1;
          continue;
        }
        if (it.activity.days_since_activity === null) {
          if (!includeUnknown) {
            skippedUnknown += 1;
            continue;
          }
        } else if (it.activity.days_since_activity < minDays) {
          skippedActive += 1;
          continue;
        }
        items.push(it);
      }

      items.sort((a, b) => b.allocated_bytes - a.allocated_bytes);

      const totalAllocated = items.reduce((s, x) => s + x.allocated_bytes, 0);
      const defaultSelectedAllocated = items
        .filter((x) => x.default_selected)
        .reduce((s, x) => s + x.allocated_bytes, 0);
      const foldedNestedTotal = items.reduce(
        (s, x) => s + x.evidence.folded_nested_count,
        0,
      );
      const runningCount = items.filter(
        (x) => x.activity_status === "running",
      ).length;
      const recentUsnCount = items.filter(
        (x) => x.activity_status === "recently_active_usn",
      ).length;
      const incompleteLockCount = items.filter(
        (x) =>
          x.lock_check.status === "incomplete_truncated" ||
          x.lock_check.status === "permission_denied" ||
          x.lock_check.status === "failed",
      ).length;
      const sharedHardlinkCount = items.filter(
        (x) => x.hardlinks.has_shared_hardlinks,
      ).length;

      return {
        volume: vol,
        scan_generation: previewScanGeneration.get(vol) ?? 1,
        now_unix_ms: PREVIEW_NOW,
        min_dormant_days: minDays,
        min_bytes: minBytes,
        walk_errors: 0,
        usn_coverage: previewSentinelRunning ? "tracking" : "unavailable",
        usn_note: previewSentinelRunning
          ? null
          : "当前为按需 Helper 模式（未启用常驻哨兵），活跃度基于已扫描卷文件修改时间与 Restart Manager 占用检查判定。",
        items,
        total_allocated_bytes: totalAllocated,
        default_selected_allocated_bytes: defaultSelectedAllocated,
        folded_nested_total: foldedNestedTotal,
        skipped_active_count: skippedActive,
        skipped_below_min_bytes_count: skippedBelowMin,
        skipped_ecosystem_count: skippedEco,
        skipped_unknown_activity_count: skippedUnknown,
        skipped_ignored_count: skippedIgnored,
        running_count: runningCount,
        recently_active_usn_count: recentUsnCount,
        incomplete_lock_check_count: incompleteLockCount,
        shared_hardlink_count: sharedHardlinkCount,
        warnings: [],
      };
    },
    async probeDockerWsl(): Promise<DockerWslProbeReport> {
      return {
        probed_at_ms: Date.now(),
        docker: {
          status: "ready",
          can_prune: true,
          block_reason_code: null,
          block_reason: null,
          docker_host_env: null,
          docker_context_env: null,
          context_name: "desktop-linux",
          context_endpoint: "npipe:////./pipe/dockerDesktopLinuxEngine",
          daemon_id: "preview-daemon-9f8e7d6c5b4a",
          daemon_name: "docker-desktop",
          operating_system: "Docker Desktop",
          df_items: [
            {
              category: "images",
              type_label: "Images",
              total_count: 14,
              active_count: 4,
              size_raw: "18.4GB",
              size_bytes: Math.round(18.4 * GIB),
              reclaimable_raw: "6.2GB (33%)",
              reclaimable_bytes: Math.round(6.2 * GIB),
              reclaimable_percent: 33,
              read_only: false,
            },
            {
              category: "local_volumes",
              type_label: "Local Volumes",
              total_count: 6,
              active_count: 2,
              size_raw: "8.5GB",
              size_bytes: Math.round(8.5 * GIB),
              reclaimable_raw: "2.1GB (24%)",
              reclaimable_bytes: Math.round(2.1 * GIB),
              reclaimable_percent: 24,
              read_only: true,
            },
            {
              category: "build_cache",
              type_label: "Build Cache",
              total_count: 88,
              active_count: 0,
              size_raw: "14.2GB",
              size_bytes: Math.round(14.2 * GIB),
              reclaimable_raw: "14.2GB (100%)",
              reclaimable_bytes: Math.round(14.2 * GIB),
              reclaimable_percent: 100,
              read_only: false,
            },
          ],
          build_cache_size_bytes: Math.round(14.2 * GIB),
          build_cache_reclaimable_bytes: Math.round(14.2 * GIB),
          images_size_bytes: Math.round(18.4 * GIB),
          images_reclaimable_bytes: Math.round(6.2 * GIB),
          local_volumes_size_bytes: Math.round(8.5 * GIB),
          local_volumes_reclaimable_bytes: Math.round(2.1 * GIB),
          running_containers_verified: true,
          running_containers: [
            {
              id: "c1a2b3c4d5e6",
              name: "postgres-dev",
              image: "postgres:16-alpine",
              state: "running",
              status: "Up 3 hours",
            },
          ],
          warnings: [],
        },
        wsl: {
          status: "ready",
          distros: [
            {
              name: "Ubuntu-24.04",
              state: "running",
              state_raw: "Running",
              version: 2,
              is_default: true,
              is_docker_desktop: false,
              registry_guid: "{11111111-2222-3333-4444-555555555555}",
              base_path:
                "C:\\Users\\Alice\\AppData\\Local\\Packages\\CanonicalGroupLimited.Ubuntu24.04LTS\\LocalState",
              vhdx_path:
                "C:\\Users\\Alice\\AppData\\Local\\Packages\\CanonicalGroupLimited.Ubuntu24.04LTS\\LocalState\\ext4.vhdx",
              vhdx_physical_bytes: Math.round(18.5 * GIB),
              vhdx_logical_bytes: Math.round(42.0 * GIB),
            },
          ],
          running_distros: ["Ubuntu-24.04"],
          warnings: [],
        },
        vhdx_disks: [
          {
            path: "C:\\Users\\Alice\\AppData\\Local\\Docker\\wsl\\disk\\docker_data.vhdx",
            volume: "C:",
            label: "Docker Desktop 虚拟盘 (docker_data.vhdx)",
            owner_kind: "docker_desktop",
            distro_name: null,
            is_docker_desktop: true,
            physical_bytes: Math.round(34.6 * GIB),
            logical_bytes: Math.round(64.0 * GIB),
          },
          {
            path: "C:\\Users\\Alice\\AppData\\Local\\Packages\\CanonicalGroupLimited.Ubuntu24.04LTS\\LocalState\\ext4.vhdx",
            volume: "C:",
            label: "WSL Ubuntu-24.04 (ext4.vhdx)",
            owner_kind: "wsl_distro",
            distro_name: "Ubuntu-24.04",
            is_docker_desktop: false,
            physical_bytes: Math.round(18.5 * GIB),
            logical_bytes: Math.round(42.0 * GIB),
          },
        ],
        warnings: [],
      };
    },
    async estimateWofCompression(
      request: EstimateWofCompressionRequest,
    ): Promise<WofCompressionEstimateDto> {
      const target = request.target_path.trim();
      const algo: WofAlgorithm = request.algorithm ?? "xpress8k";
      const ratioMap: Record<WofAlgorithm, number> = {
        xpress4k: 0.24,
        xpress8k: 0.34,
        xpress16k: 0.39,
        lzx: 0.46,
      };
      const ratio = ratioMap[algo];
      const volMatch = /^([A-Za-z]:)/.exec(target);
      const vol = volMatch?.[1]?.toUpperCase() ?? "C:";
      const eligiblePhysical = Math.round(2.4 * GIB);
      const minBytes = Math.round(eligiblePhysical * Math.min(0.75, ratio * 0.8));
      const maxBytes = Math.round(eligiblePhysical * Math.min(0.75, ratio * 1.05));
      const expected = Math.round(eligiblePhysical * ratio);
      return {
        target_path: target,
        canonical_path: target,
        volume: vol,
        filesystem: "NTFS",
        algorithm: algo,
        min_file_logical_bytes: 4096,
        estimated_reclaim: {
          min_bytes: minBytes,
          max_bytes: maxBytes,
          confidence: "medium",
          basis: "sampled_wof",
        },
        unavailable_reason: null,
        unavailable_message: null,
        saving_ratio: ratio,
        expected_saved_bytes: expected,
        worth_compressing: expected >= 100 * MIB && ratio >= 0.05,
        total_files_scanned: 3_420,
        eligible_files: 2_890,
        eligible_logical_bytes: Math.round(2.45 * GIB),
        eligible_physical_bytes: eligiblePhysical,
        oversized_candidates: 2,
        oversized_candidate_bytes: 180 * MIB,
        sampled_files: 64,
        sampled_logical_bytes: 48 * MIB,
        sample_before_physical_bytes: 48 * MIB,
        sample_after_physical_bytes: Math.round(48 * MIB * (1 - ratio)),
        exclusions: {
          blacklist_dirs: 0,
          anti_cheat_dirs: 0,
          reparse_points: 0,
          too_small: 240,
          ntfs_compressed: 0,
          sparse_files: 0,
          encrypted_files: 0,
          system_files: 0,
          offline_files: 0,
          cloud_placeholders: 0,
          already_wof: 18,
          hardlinks: 12,
          already_compressed_ext: 180,
          database_or_random_write_ext: 64,
          virtual_disk_or_ai_weight_ext: 0,
          ai_weight_bin_files: 0,
          unreadable_entries: 0,
          unreadable_files: 16,
        },
        sampling_env: {
          temp_volume: vol,
          temp_dir_on_same_volume: true,
          target_cluster_size_bytes: 4096,
          temp_cluster_size_bytes: 4096,
          cluster_size_mismatch: false,
          wof_probe_on_target_volume: true,
        },
        warnings: [],
      };
    },
    async listWofBatches(
      request?: ListWofBatchesRequest,
    ): Promise<WofBatchListDto> {
      const volFilter = request?.volume?.trim().toUpperCase() || null;
      const statusFilter = request?.status ?? null;
      const limit = Math.max(1, Math.min(200, request?.limit ?? 50));
      const offset = Math.max(0, request?.offset ?? 0);
      const filtered = previewWofBatches.filter((b) => {
        if (volFilter && b.volume.toUpperCase() !== volFilter) return false;
        if (statusFilter && b.status !== statusFilter) return false;
        return true;
      });
      const page = filtered.slice(offset, offset + limit);
      return {
        summary: computePreviewWofSummary(),
        total_count: previewWofBatches.length,
        filtered_count: filtered.length,
        has_more: offset + page.length < filtered.length,
        recovered_interrupted_count: 0,
        items: structuredClone(page),
      };
    },
    async undoWofBatch(
      request: UndoWofBatchRequest,
    ): Promise<UndoWofBatchResultDto> {
      const idx = previewWofBatches.findIndex(
        (b) => b.batch_id === request.batch_id.trim(),
      );
      if (idx < 0) {
        throw new DesktopCommandError({
          code: "wof_batch_not_found",
          message: `未找到 WOF 压缩批次 ${request.batch_id}`,
        });
      }
      const batch = previewWofBatches[idx]!;
      if (!batch.can_undo || batch.undoable_files === 0) {
        return {
          batch: structuredClone(batch),
          already_undone: true,
          cancelled: false,
          decompressed_count: 0,
          skipped_changed_count: 0,
          failed_count: 0,
          remaining_undoable_count: 0,
          physical_bytes_before: batch.after_physical_bytes,
          physical_bytes_after: batch.after_physical_bytes,
          audit_log_id: null,
          warnings: [],
        };
      }
      const skippedChanged = Math.min(3, Math.floor(batch.undoable_files / 100));
      const decompressed = Math.max(0, batch.undoable_files - skippedChanged);
      const now = Date.now();
      const updated: WofBatchItemDto = {
        ...batch,
        status: "undone",
        updated_at_ms: now,
        undone_at_ms: now,
        undoable_files: 0,
        undone_files: batch.undone_files + decompressed,
        undo_skipped_changed_files:
          batch.undo_skipped_changed_files + skippedChanged,
        undo_required_space_bytes: 0,
        can_undo: false,
      };
      previewWofBatches[idx] = updated;
      return {
        batch: structuredClone(updated),
        already_undone: false,
        cancelled: false,
        decompressed_count: decompressed,
        skipped_changed_count: skippedChanged,
        failed_count: 0,
        remaining_undoable_count: 0,
        physical_bytes_before: batch.after_physical_bytes,
        physical_bytes_after: batch.before_physical_bytes,
        audit_log_id: 9001,
        warnings:
          skippedChanged > 0
            ? [
                `检测到 ${skippedChanged} 个文件在压缩后被应用更新替换，已按 FRN 身份校验安全跳过。`,
              ]
            : [],
      };
    },
    async previewSoftwarePlan(
      request: PreviewSoftwarePlanRequest,
    ): Promise<ActionPlan> {
      const vol = request.volume.trim().toUpperCase().replace(/\\+$/, "");
      if (request.recipe_kind === "docker_wsl_slim") {
        const probe = await this.probeDockerWsl!();
        const createdAt = Date.now();
        const seq = previewPlanSeq++;
        const planId = `00000000-0000-4000-8000-${String(seq).padStart(12, "0")}`;
        const scanGen = previewScanGeneration.get(vol) ?? 1;
        const shutdownAll =
          Boolean(request.options?.shutdown_wsl_all) ||
          probe.vhdx_disks.some((d) => d.is_docker_desktop);
        const untilHours =
          typeof request.options?.until_hours === "number"
            ? request.options.until_hours
            : undefined;
        const keepStorageMb =
          typeof request.options?.keep_storage_mb === "number"
            ? request.options.keep_storage_mb
            : undefined;
        const all = Boolean(request.options?.all);
        const steps: PlanStep[] = [
          {
            step_id: "docker-builder-prune",
            label: "清理 Docker BuildKit 构建缓存（用户态）",
            kind: "command_template",
            required: false,
            default_enabled: true,
            critical: false,
            depends_on: [],
            reversible: false,
            requires_elevation: false,
            confirmation_key: null,
            params_preview: {
              context: probe.docker.context_name ?? "desktop-linux",
              daemon_id: probe.docker.daemon_id ?? "preview-daemon",
              all: String(all),
              ...(untilHours != null ? { until_hours: String(untilHours) } : {}),
              ...(keepStorageMb != null
                ? { keep_storage_mb: String(keepStorageMb) }
                : {}),
            },
          },
          {
            step_id: "docker-image-prune-dangling",
            label: "清理悬空 Docker 镜像（仅未打标签镜像，用户态）",
            kind: "command_template",
            required: false,
            default_enabled: false,
            critical: false,
            depends_on: [],
            reversible: false,
            requires_elevation: false,
            confirmation_key: null,
            params_preview: {
              context: probe.docker.context_name ?? "desktop-linux",
              daemon_id: probe.docker.daemon_id ?? "preview-daemon",
            },
          },
          {
            step_id: "stop-wsl",
            label: shutdownAll
              ? "关闭全部 WSL2 实例（wsl --shutdown）并复验虚拟盘无占用"
              : "停止目标 WSL 发行版（Ubuntu-24.04）并复验虚拟盘无占用",
            kind: "stop_wsl",
            required: true,
            default_enabled: true,
            critical: true,
            depends_on: [],
            reversible: true,
            requires_elevation: false,
            confirmation_key: shutdownAll ? "confirm_wsl_shutdown" : null,
            params_preview: {
              mode: shutdownAll ? "shutdown_all" : "terminate_distros",
              vhdx_count: String(probe.vhdx_disks.length),
            },
          },
          ...probe.vhdx_disks.map((disk, idx) => ({
            step_id: `compact-vhdx-${idx}`,
            label: `压缩虚拟盘：${disk.label}（需管理员权限）`,
            kind: "command_template" as const,
            required: false,
            default_enabled: true,
            critical: true,
            depends_on: ["stop-wsl"],
            reversible: true,
            requires_elevation: true,
            confirmation_key: null,
            params_preview: {
              vhdx_path: disk.path,
              shutdown_wsl_first: "false",
              allow_diskpart_fallback: String(
                request.options?.allow_diskpart_fallback !== false,
              ),
            },
          })),
          {
            step_id: "health-check",
            label: "轻量状态复检（只读探测，不伪造已恢复）",
            kind: "health_check",
            required: false,
            default_enabled: true,
            critical: false,
            depends_on: [],
            reversible: true,
            requires_elevation: false,
            confirmation_key: null,
            params_preview: {},
          },
          {
            step_id: "settle-and-audit",
            label: "结算空间变化并写入审计日志",
            kind: "settle_and_audit",
            required: true,
            default_enabled: true,
            critical: false,
            depends_on: [],
            reversible: true,
            requires_elevation: false,
            confirmation_key: null,
            params_preview: {},
          },
        ];
        const plan: ActionPlan = {
          plan_id: planId,
          recipe_kind: "docker_wsl_slim",
          volume: vol,
          scan_generation: scanGen,
          title: "Docker / WSL 深度瘦身计划",
          created_at_ms: createdAt,
          expires_at_ms: createdAt + 15 * 60 * 1000,
          requires_elevation: true,
          reversibility: "partially_reversible",
          interrupted_entities: [
            "WSL: Ubuntu-24.04",
            "Docker 容器: postgres-dev (postgres:16-alpine)",
          ],
          warnings: [
            "Docker Local Volumes 仅作只读展示，本计划绝不自动清理任何数据卷。",
          ],
          confirmations: shutdownAll
            ? [
                {
                  key: "confirm_wsl_shutdown",
                  label:
                    "确认执行全局 wsl --shutdown（将中断所有运行中的 WSL2 发行版与 Docker Desktop）",
                  required_by_step_ids: ["stop-wsl"],
                },
              ]
            : [],
          estimated_reclaim: null,
          steps,
          plan_fingerprint: `preview-sha256-${planId}-${scanGen}`,
        };
        previewActionPlans.set(planId, {
          plan,
          state: "previewed",
          cleanMode: "quarantine",
          quarantinePolicy: "auto",
          targets: new Map(),
        });
        return structuredClone(plan);
      }

      if (request.recipe_kind === "wof_in_place_compress") {
        const targetPath = request.target_path?.trim();
        if (!targetPath) {
          throw new DesktopCommandError({
            code: "invalid_request",
            message: "缺少目标目录路径 target_path",
          });
        }
        const algoRaw = request.options?.algorithm;
        const algorithm: WofAlgorithm =
          algoRaw === "xpress4k" ||
          algoRaw === "xpress8k" ||
          algoRaw === "xpress16k" ||
          algoRaw === "lzx"
            ? algoRaw
            : "xpress8k";
        const est = await this.estimateWofCompression!({
          target_path: targetPath,
          algorithm,
        });
        const createdAt = Date.now();
        const seq = previewPlanSeq++;
        const planId = `00000000-0000-4000-8000-${String(seq).padStart(12, "0")}`;
        const scanGen = previewScanGeneration.get(vol) ?? 1;
        const needsElev =
          targetPath.toLowerCase().startsWith("c:\\program files") ||
          targetPath.toLowerCase().startsWith("c:\\programdata");
        const plan: ActionPlan = {
          plan_id: planId,
          recipe_kind: "wof_in_place_compress",
          volume: est.volume,
          scan_generation: scanGen,
          title: `WOF 原地透明压缩（${algorithm}）`,
          created_at_ms: createdAt,
          expires_at_ms: createdAt + 15 * 60 * 1000,
          requires_elevation: needsElev,
          reversibility: "reversible",
          interrupted_entities: [],
          warnings: est.worth_compressing
            ? []
            : [
                "抽样预计节省比例 < 5% 或预计节省空间 < 100 MiB，通常不建议对此目录执行 WOF 压缩",
              ],
          confirmations: [],
          estimated_reclaim: est.estimated_reclaim ?? null,
          steps: [
            {
              step_id: "wof-compress",
              label: `执行 WOF 原地透明压缩（${algorithm}，约 ${est.eligible_files} 个候选文件）`,
              kind: "wof_compress",
              required: true,
              default_enabled: true,
              critical: true,
              depends_on: [],
              reversible: true,
              requires_elevation: needsElev,
              confirmation_key: null,
              params_preview: {
                target_path: est.canonical_path,
                algorithm,
                eligible_files: String(est.eligible_files),
                eligible_physical_bytes: String(est.eligible_physical_bytes),
              },
            },
            {
              step_id: "settle-and-audit",
              label: "结算台账与不可变审计日志",
              kind: "settle_and_audit",
              required: true,
              default_enabled: true,
              critical: false,
              depends_on: [],
              reversible: false,
              requires_elevation: false,
              confirmation_key: null,
              params_preview: {},
            },
          ],
          plan_fingerprint: `preview-sha256-${planId}-${scanGen}`,
        };
        previewActionPlans.set(planId, {
          plan,
          state: "previewed",
          cleanMode: "quarantine",
          quarantinePolicy: "auto",
          targets: new Map(),
          wofMeta: { rootPath: est.canonical_path, volume: est.volume, algorithm },
        });
        return structuredClone(plan);
      }

      if (request.recipe_kind === "wof_batch_undo") {
        const batchId = String(
          request.options?.batch_id ?? request.target_path ?? "",
        ).trim();
        const found = previewWofBatches.find((b) => b.batch_id === batchId);
        if (!found) {
          throw new DesktopCommandError({
            code: "wof_batch_not_found",
            message: `未找到 WOF 压缩批次 ${batchId}`,
          });
        }
        const createdAt = Date.now();
        const seq = previewPlanSeq++;
        const planId = `00000000-0000-4000-8000-${String(seq).padStart(12, "0")}`;
        const scanGen = previewScanGeneration.get(found.volume) ?? 1;
        const plan: ActionPlan = {
          plan_id: planId,
          recipe_kind: "wof_batch_undo",
          volume: found.volume,
          scan_generation: scanGen,
          title: `撤销 WOF 压缩批次 ${found.batch_id}`,
          created_at_ms: createdAt,
          expires_at_ms: createdAt + 15 * 60 * 1000,
          requires_elevation: false,
          reversibility: "reversible",
          interrupted_entities: [],
          warnings:
            found.undoable_files === 0
              ? ["该批次已无可撤销的压缩文件，执行将作为幂等空操作安全返回"]
              : [],
          confirmations: [],
          estimated_reclaim: null,
          steps: [
            {
              step_id: "wof-decompress",
              label: `仅撤销本次 WOF 压缩（${found.undoable_files} 个待还原文件）`,
              kind: "wof_decompress",
              required: true,
              default_enabled: true,
              critical: true,
              depends_on: [],
              reversible: false,
              requires_elevation: false,
              confirmation_key: null,
              params_preview: {
                batch_id: found.batch_id,
                root_path: found.root_path,
                undoable_files: String(found.undoable_files),
              },
            },
            {
              step_id: "settle-and-audit",
              label: "结算台账与不可变审计日志",
              kind: "settle_and_audit",
              required: true,
              default_enabled: true,
              critical: false,
              depends_on: [],
              reversible: false,
              requires_elevation: false,
              confirmation_key: null,
              params_preview: {},
            },
          ],
          plan_fingerprint: `preview-sha256-${planId}-${scanGen}`,
        };
        previewActionPlans.set(planId, {
          plan,
          state: "previewed",
          cleanMode: "quarantine",
          quarantinePolicy: "auto",
          targets: new Map(),
          wofUndoBatchId: found.batch_id,
        });
        return structuredClone(plan);
      }

      if (request.recipe_kind === "dormant_project_artifacts") {
        const optCleanMode =
          typeof request.options?.clean_mode === "string"
            ? request.options.clean_mode.toLowerCase()
            : null;
        if (
          request.clean_mode === "direct_delete" ||
          optCleanMode === "direct_delete"
        ) {
          throw new DesktopCommandError({
            code: "direct_delete_not_allowed",
            message:
              "休眠项目构建产物在 V1.6 仅支持移入双模式诚实隔离区，禁止直接彻底清理（如需永久释放请在隔离区手动确认清空）。",
          });
        }
        const quarantinePolicy: QuarantineModePolicy =
          request.quarantine_policy ?? "auto";
        const rawArtifactPaths = Array.isArray(request.options?.artifact_paths)
          ? (request.options?.artifact_paths as unknown[]).filter(
              (p): p is string => typeof p === "string" && p.trim().length > 0,
            )
          : null;
        const minDormantDays =
          typeof request.options?.min_dormant_days === "number"
            ? request.options.min_dormant_days
            : undefined;
        const minBytes =
          typeof request.options?.min_bytes === "number"
            ? request.options.min_bytes
            : undefined;
        const ecosystems = Array.isArray(request.options?.ecosystems)
          ? (request.options?.ecosystems as ProjectEcosystem[])
          : undefined;
        const includeUnknown =
          typeof request.options?.include_unknown_activity === "boolean"
            ? request.options.include_unknown_activity
            : undefined;

        const report = await this.discoverDormantProjects!({
          volume: vol,
          min_dormant_days: minDormantDays,
          min_bytes: minBytes,
          ecosystems,
          include_unknown_activity: includeUnknown,
        });

        let selectedItems = report.items;
        const explicitPathsProvided = rawArtifactPaths !== null;
        if (rawArtifactPaths !== null) {
          const byNorm = new Map(
            report.items.map((it) => [normalizeIgnorePathKey(it.artifact_path), it]),
          );
          const chosen: DormantArtifactItemDto[] = [];
          const seen = new Set<string>();
          for (const raw of rawArtifactPaths) {
            const trimmed = raw.trim();
            const driveMatch = /^([a-zA-Z]:)\\/.exec(trimmed);
            if (!driveMatch) {
              throw new DesktopCommandError({
                code: "invalid_request",
                message: `目标路径格式非法，必须为本地盘符绝对路径：${trimmed}`,
              });
            }
            const targetVol = driveMatch[1]!.toUpperCase();
            if (targetVol !== vol) {
              throw new DesktopCommandError({
                code: "cross_volume_not_allowed",
                message: `目标路径位于 ${targetVol}，不属于当前计划卷 ${vol}，休眠项目隔离计划必须按卷独立生成。`,
              });
            }
            const norm = normalizeIgnorePathKey(trimmed);
            if (seen.has(norm)) continue;
            seen.add(norm);
            const matched = byNorm.get(norm);
            if (!matched) {
              throw new DesktopCommandError({
                code: "dormant_artifact_not_eligible",
                message: `路径「${trimmed}」未命中当前卷 ${vol} 的有效休眠产物候选。`,
              });
            }
            chosen.push(matched);
          }
          selectedItems = chosen;
        }

        const warnings: string[] = [...report.warnings];
        const steps: PlanStep[] = [];
        const targets = new Map<
          string,
          { fullPath: string; identity: string; bytes: number }
        >();
        const interrupted = new Set<string>();
        let defaultEnabledCount = 0;
        let defaultMinReclaim = 0;
        let defaultMaxReclaim = 0;
        let anySharedHardlinks = false;
        let anyIncompleteLock = false;
        let anyRunningOrRecent = false;

        for (const item of selectedItems) {
          const identity = `${item.project_name}/${item.artifact_name}`;
          for (const proc of item.lock_check.processes) {
            if (proc.app_name.trim()) interrupted.add(proc.app_name);
          }
          if (
            item.lock_check.status === "incomplete_truncated" ||
            item.lock_check.status === "permission_denied" ||
            item.lock_check.status === "failed"
          ) {
            anyIncompleteLock = true;
          }
          if (
            item.activity_status === "running" ||
            item.activity_status === "recently_active_usn"
          ) {
            anyRunningOrRecent = true;
          }
          if (item.hardlinks.has_shared_hardlinks) {
            anySharedHardlinks = true;
          }
          const defaultEnabled = explicitPathsProvided
            ? item.activity_status !== "running" &&
              item.activity_status !== "recently_active_usn"
            : item.default_selected;
          const stepId = `dormant-${String(steps.length + 1).padStart(3, "0")}`;
          const paramsPreview: Record<string, string> = {
            path: item.artifact_path,
            project_root: item.project_root_path,
            project_name: item.project_name,
            artifact_name: item.artifact_name,
            identity,
            ecosystem: item.ecosystem,
            bytes: String(item.allocated_bytes),
            clean_mode: "quarantine",
            quarantine_only: "true",
            activity_status: item.activity_status,
            lock_check_status: item.lock_check.status,
            lock_check_truncated: String(item.lock_check.truncated),
            is_confirmed_unlocked: String(item.lock_check.is_confirmed_unlocked),
            has_shared_hardlinks: String(item.hardlinks.has_shared_hardlinks),
          };
          if (item.hardlinks.primary_shared_allocated_bytes > 0) {
            paramsPreview.primary_shared_allocated_bytes = String(
              item.hardlinks.primary_shared_allocated_bytes,
            );
          }
          if (defaultEnabled) {
            defaultEnabledCount += 1;
            defaultMinReclaim += Math.max(
              0,
              item.allocated_bytes - item.hardlinks.primary_shared_allocated_bytes,
            );
            defaultMaxReclaim += item.allocated_bytes;
          }
          steps.push({
            step_id: stepId,
            label: `移入隔离区 ${identity}`,
            kind: "quarantine_target",
            required: false,
            default_enabled: defaultEnabled,
            critical: false,
            depends_on: [],
            reversible: true,
            requires_elevation: item.requires_elevation,
            confirmation_key: null,
            params_preview: paramsPreview,
          });
          targets.set(stepId, {
            fullPath: item.artifact_path,
            identity,
            bytes: item.allocated_bytes,
          });
        }

        const isSameDriveOnly = quarantinePolicy === "force_same_drive";
        if (steps.length === 0) {
          warnings.push(`卷 ${vol} 当前无可纳入计划的休眠项目构建产物。`);
        }
        if (isSameDriveOnly && steps.length > 0) {
          warnings.push(
            `当前隔离策略将采用同盘暂存，${vol} 不会立即释放可用空间，需在隔离区手动清空后才彻底释放。`,
          );
        }
        if (anySharedHardlinks) {
          warnings.push(SHARED_HARDLINK_WARNING);
        }
        if (anyIncompleteLock) {
          warnings.push(
            "部分候选目录的 Restart Manager 占用检查未完整完成，请执行前手动确认已关闭相关 IDE/构建进程。",
          );
        }
        if (anyRunningOrRecent) {
          warnings.push(
            "计划中包含「运行中」或「刚刚活跃（USN）」的项目，已保持默认未勾选，请谨慎确认。",
          );
        }

        steps.push({
          step_id: "settle-and-audit",
          label: "结算空间变化并写入审计日志",
          kind: "settle_and_audit",
          required: true,
          default_enabled: true,
          critical: false,
          depends_on: [],
          reversible: true,
          requires_elevation: false,
          confirmation_key: null,
          params_preview: {},
        });

        const createdAt = Date.now();
        const seq = previewPlanSeq++;
        const planId = `00000000-0000-4000-8000-${String(seq).padStart(12, "0")}`;
        const scanGen = previewScanGeneration.get(vol) ?? 1;
        const plan: ActionPlan = {
          plan_id: planId,
          recipe_kind: "dormant_project_artifacts",
          volume: vol,
          scan_generation: scanGen,
          title: `${vol} 休眠项目构建产物隔离计划`,
          created_at_ms: createdAt,
          expires_at_ms: createdAt + 15 * 60 * 1000,
          requires_elevation: steps.some((s) => s.requires_elevation),
          reversibility: "reversible",
          interrupted_entities: [...interrupted],
          warnings,
          confirmations: [],
          estimated_reclaim:
            defaultEnabledCount === 0
              ? null
              : isSameDriveOnly
                ? {
                    min_bytes: 0,
                    max_bytes: 0,
                    confidence: "high",
                    basis: "same_drive_quarantine_staged",
                  }
                : {
                    min_bytes: defaultMinReclaim,
                    max_bytes: defaultMaxReclaim,
                    confidence: anySharedHardlinks ? "low" : "medium",
                    basis: "dormant_quarantine_cross_drive",
                  },
          steps,
          plan_fingerprint: `preview-sha256-${planId}-${scanGen}`,
        };
        previewActionPlans.set(planId, {
          plan,
          state: "previewed",
          cleanMode: "quarantine",
          quarantinePolicy,
          targets,
        });
        return structuredClone(plan);
      }

      if (request.recipe_kind === "onedrive_dehydrate") {
        const minAgeDays =
          typeof request.options?.min_age_days === "number"
            ? request.options.min_age_days
            : 14;
        const includePinned = Boolean(request.options?.include_pinned);
        const cand = await this.discoverOneDriveDehydrateCandidates!({
          volume: vol,
          min_age_days: minAgeDays,
          include_pinned: includePinned,
        });
        const createdAt = Date.now();
        const seq = previewPlanSeq++;
        const planId = `00000000-0000-4000-8000-${String(seq).padStart(12, "0")}`;
        const scanGen = previewScanGeneration.get(vol) ?? 1;
        const dehydrateBytes = includePinned
          ? cand.total_candidate_bytes
          : cand.default_selected_bytes;
        const plan: ActionPlan = {
          plan_id: planId,
          recipe_kind: "onedrive_dehydrate",
          volume: vol,
          scan_generation: scanGen,
          title: "OneDrive 官方脱水计划（仅联机保留）",
          created_at_ms: createdAt,
          expires_at_ms: createdAt + 15 * 60 * 1000,
          requires_elevation: false,
          reversibility: "reversible",
          interrupted_entities: [],
          warnings: [
            "仅在普通权限下调用 Windows Cloud Filter 官方接口，逐文件校验 CF_PLACEHOLDER_STATE_IN_SYNC，绝不删除云端文件。",
          ],
          confirmations: includePinned
            ? [
                {
                  key: "confirm_unpin_onedrive_files",
                  label:
                    "确认取消固定“始终保留在此设备上”的文件并释放本地缓存（双击文件可随时从云端自动拉回）",
                  required_by_step_ids: ["dehydrate-onedrive"],
                },
              ]
            : [],
          estimated_reclaim:
            dehydrateBytes > 0
              ? {
                  min_bytes: Math.round(dehydrateBytes * 0.7),
                  max_bytes: dehydrateBytes,
                  confidence: "medium",
                  basis: "onedrive_in_sync_hydrated_files",
                }
              : null,
          steps: [
            {
              step_id: "dehydrate-onedrive",
              label: `调用 Cloud Filter 官方脱水（${cand.folder_groups.length} 个目录组，≥${minAgeDays} 天未修改）`,
              kind: "dehydrate_cloud_files",
              required: true,
              default_enabled: true,
              critical: true,
              depends_on: [],
              reversible: true,
              requires_elevation: false,
              confirmation_key: includePinned
                ? "confirm_unpin_onedrive_files"
                : null,
              params_preview: {
                min_age_days: String(minAgeDays),
                include_pinned: String(includePinned),
                candidate_files: String(cand.total_candidate_files),
              },
            },
            {
              step_id: "settle-and-audit",
              label: "结算物理实降与待异步脱水字节并写入审计日志",
              kind: "settle_and_audit",
              required: true,
              default_enabled: true,
              critical: false,
              depends_on: [],
              reversible: true,
              requires_elevation: false,
              confirmation_key: null,
              params_preview: {},
            },
          ],
          plan_fingerprint: `preview-sha256-${planId}-${scanGen}`,
        };
        previewActionPlans.set(planId, {
          plan,
          state: "previewed",
          cleanMode: "quarantine",
          quarantinePolicy: "auto",
          targets: new Map(),
          v17Meta: { dehydrateBytes, includePinned, minAgeDays },
        });
        return structuredClone(plan);
      }

      if (request.recipe_kind === "known_folder_redirect") {
        const folderId = (
          typeof request.options?.folder_id === "string"
            ? request.options.folder_id
            : "downloads"
        ) as KnownFolderId;
        const mode = (
          request.options?.mode === "redirect_only"
            ? "redirect_only"
            : "move_existing_data"
        ) as KnownFolderRedirectMode;
        const kfProbe = await this.probeKnownFolders!({ volume: vol });
        const folder =
          kfProbe.folders.find((f) => f.folder_id === folderId) ??
          kfProbe.folders[0]!;
        if (folder.managed_by_onedrive) {
          throw new DesktopCommandError({
            code: "known_folder_managed_by_onedrive",
            message:
              folder.block_reason ??
              "该已知文件夹正由 OneDrive 备份托管，禁止强制重定向，请改用 OneDrive 官方脱水。",
          });
        }
        const targetDir =
          typeof request.options?.target_path === "string" &&
          request.options.target_path.trim().length > 0
            ? request.options.target_path.trim()
            : request.target_path?.trim() ||
              `D:\\UserData\\${folder.folder_id[0]!.toUpperCase()}${folder.folder_id.slice(1)}`;
        const bytes =
          mode === "move_existing_data"
            ? (folder.scanned_allocated_bytes ?? Math.round(4 * GIB))
            : 0;
        const needsCompatConfirm = folder.requires_app_compat_confirmation;
        const createdAt = Date.now();
        const seq = previewPlanSeq++;
        const planId = `00000000-0000-4000-8000-${String(seq).padStart(12, "0")}`;
        const scanGen = previewScanGeneration.get(vol) ?? 1;
        const plan: ActionPlan = {
          plan_id: planId,
          recipe_kind: "known_folder_redirect",
          volume: vol,
          scan_generation: scanGen,
          title: `已知文件夹原生迁移 · ${folder.display_name}`,
          created_at_ms: createdAt,
          expires_at_ms: createdAt + 15 * 60 * 1000,
          requires_elevation: false,
          reversibility: "reversible",
          interrupted_entities: [],
          warnings: [
            mode === "redirect_only"
              ? "当前为仅改道模式：仅切换 Windows User Shell Folders 指向，不动旧文件（源盘立即释放 0 B）。"
              : "跨盘迁移将把旧数据移至目标盘（非全机净释放），完成后支持在治理页一键回滚。",
          ],
          confirmations: needsCompatConfirm
            ? [
                {
                  key: "confirm_known_folder_app_compat",
                  label: `确认迁移「${folder.display_name}」（部分旧版第三方软件可能硬编码原路径，迁移后支持一键回滚）`,
                  required_by_step_ids: ["redirect-known-folder"],
                },
              ]
            : [],
          estimated_reclaim:
            bytes > 0
              ? {
                  min_bytes: bytes,
                  max_bytes: bytes,
                  confidence: "high",
                  basis: "known_folder_cross_volume_move",
                }
              : null,
          steps: [
            ...(mode === "move_existing_data"
              ? [
                  {
                    step_id: "migrate-known-folder-data",
                    label: `流式复制并 SHA-256 校验旧数据至 ${targetDir}`,
                    kind: "migrate_data_verified" as const,
                    required: true,
                    default_enabled: true,
                    critical: true,
                    depends_on: [],
                    reversible: true,
                    requires_elevation: false,
                    confirmation_key: null,
                    params_preview: {
                      source_path: folder.current_path ?? "",
                      target_path: targetDir,
                    },
                  },
                ]
              : []),
            {
              step_id: "redirect-known-folder",
              label: `调用 IKnownFolderManager::Redirect 原子切换至 ${targetDir}`,
              kind: "redirect_known_folder",
              required: true,
              default_enabled: true,
              critical: true,
              depends_on:
                mode === "move_existing_data"
                  ? ["migrate-known-folder-data"]
                  : [],
              reversible: true,
              requires_elevation: false,
              confirmation_key: needsCompatConfirm
                ? "confirm_known_folder_app_compat"
                : null,
              params_preview: {
                folder_id: folder.folder_id,
                source_path: folder.current_path ?? "",
                target_path: targetDir,
                mode,
              },
            },
            {
              step_id: "settle-and-audit",
              label: "写入 relocation_records 台账与不可变审计日志",
              kind: "settle_and_audit",
              required: true,
              default_enabled: true,
              critical: false,
              depends_on: [],
              reversible: true,
              requires_elevation: false,
              confirmation_key: null,
              params_preview: {},
            },
          ],
          plan_fingerprint: `preview-sha256-${planId}-${scanGen}`,
        };
        previewActionPlans.set(planId, {
          plan,
          state: "previewed",
          cleanMode: "quarantine",
          quarantinePolicy: "auto",
          targets: new Map(),
          v17Meta: {
            folderId: folder.folder_id,
            adapterId: folder.adapter_id,
            displayName: folder.display_name,
            sourcePath: folder.current_path ?? `C:\\Users\\Developer\\${folder.folder_id}`,
            targetPath: targetDir,
            mode,
            bytes,
            fileCount: folder.scanned_file_count ?? 120,
          },
        });
        return structuredClone(plan);
      }

      if (request.recipe_kind === "config_aware_relocate") {
        const cfgProbe = await this.probeConfigRelocations!({ volume: vol });
        const adapterKey = String(request.options?.adapter_id ?? "").trim().toLowerCase();
        const adapter =
          cfgProbe.adapters.find(
            (a) =>
              a.adapter_id.toLowerCase() === adapterKey ||
              a.adapter.toLowerCase() === adapterKey,
          ) ?? cfgProbe.adapters[0]!;
        const migrationMode = (
          typeof request.options?.migration_mode === "string"
            ? request.options.migration_mode
            : adapter.default_migration_mode
        ) as EnvMigrationMode;
        const targetDir =
          typeof request.options?.target_path === "string" &&
          request.options.target_path.trim().length > 0
            ? request.options.target_path.trim()
            : request.target_path?.trim() ||
              adapter.suggested_target_path ||
              `D:\\${adapter.default_subdir}`;
        const bytes =
          migrationMode === "move_to_target"
            ? (adapter.scanned_allocated_bytes ?? Math.round(2.1 * GIB))
            : 0;
        const backupRel = `config_backups/reloc-preview-${adapter.adapter}/${adapter.config_file_path ? adapter.config_file_path.split("\\").pop() : "env"}.bak`;
        const createdAt = Date.now();
        const seq = previewPlanSeq++;
        const planId = `00000000-0000-4000-8000-${String(seq).padStart(12, "0")}`;
        const scanGen = previewScanGeneration.get(vol) ?? 1;
        const plan: ActionPlan = {
          plan_id: planId,
          recipe_kind: "config_aware_relocate",
          volume: vol,
          scan_generation: scanGen,
          title: `配置感知迁移改道 · ${adapter.display_name}`,
          created_at_ms: createdAt,
          expires_at_ms: createdAt + 15 * 60 * 1000,
          requires_elevation: false,
          reversibility: "reversible",
          interrupted_entities: adapter.running_processes.map((p) => p.exe_name),
          warnings: [
            ...adapter.conflicts.map((c) => c.message),
            ...adapter.advisories,
          ],
          confirmations: adapter.required_confirmation_key
            ? [
                {
                  key: adapter.required_confirmation_key,
                  label:
                    "确认已核查 PATH 等环境变量依赖影响并允许写入新配置（支持治理页一键回滚）",
                  required_by_step_ids: ["patch-tool-config"],
                },
              ]
            : [],
          estimated_reclaim:
            bytes > 0
              ? {
                  min_bytes: bytes,
                  max_bytes: bytes,
                  confidence: "high",
                  basis: "config_relocate_cross_volume_move",
                }
              : null,
          steps: [
            ...(migrationMode !== "redirect_only"
              ? [
                  {
                    step_id: "migrate-tool-data",
                    label:
                      migrationMode === "move_to_target"
                        ? `复制、SHA-256 校验并迁移旧数据至 ${targetDir}`
                        : `复制并校验旧数据至 ${targetDir}（保留源目录观察）`,
                    kind: "migrate_data_verified" as const,
                    required: true,
                    default_enabled: true,
                    critical: true,
                    depends_on: [],
                    reversible: true,
                    requires_elevation: false,
                    confirmation_key: null,
                    params_preview: {
                      source_path: adapter.effective_current_path ?? "",
                      target_path: targetDir,
                      migration_mode: migrationMode,
                    },
                  },
                ]
              : []),
            {
              step_id: "patch-tool-config",
              label: `备份原配置并原子改写 ${adapter.display_name} 指向 ${targetDir}`,
              kind: "patch_tool_config",
              required: true,
              default_enabled: true,
              critical: true,
              depends_on:
                migrationMode !== "redirect_only" ? ["migrate-tool-data"] : [],
              reversible: true,
              requires_elevation: false,
              confirmation_key: adapter.required_confirmation_key ?? null,
              params_preview: {
                adapter_id: adapter.adapter_id,
                target_path: targetDir,
                migration_mode: migrationMode,
                config_backup_path: backupRel,
              },
            },
            {
              step_id: "settle-and-audit",
              label: "写入 relocation_records 台账与不可变审计日志",
              kind: "settle_and_audit",
              required: true,
              default_enabled: true,
              critical: false,
              depends_on: [],
              reversible: true,
              requires_elevation: false,
              confirmation_key: null,
              params_preview: {},
            },
          ],
          plan_fingerprint: `preview-sha256-${planId}-${scanGen}`,
        };
        previewActionPlans.set(planId, {
          plan,
          state: "previewed",
          cleanMode: "quarantine",
          quarantinePolicy: "auto",
          targets: new Map(),
          v17Meta: {
            adapterId: adapter.adapter_id,
            displayName: adapter.display_name,
            sourcePath:
              adapter.effective_current_path ??
              adapter.detected_source_dir ??
              "",
            targetPath: targetDir,
            migrationMode,
            bytes,
            fileCount: adapter.scanned_file_count ?? 320,
            backupRel,
            envVar: adapter.primary_env_var ?? null,
          },
        });
        return structuredClone(plan);
      }

      if (request.recipe_kind === "im_cold_media_archive") {
        const minAgeDays =
          typeof request.options?.min_age_days === "number"
            ? request.options.min_age_days
            : 90;
        const categories = Array.isArray(request.options?.categories)
          ? (request.options.categories as ImArchiveMediaCategory[])
          : (["video", "file"] as ImArchiveMediaCategory[]);
        const imProbe = await this.discoverImColdMedia!({
          volume: vol,
          min_age_days: minAgeDays,
          categories,
        });
        const acc = imProbe.accounts[0];
        const targetDrive =
          typeof request.options?.target_drive === "string" &&
          request.options.target_drive.trim().length > 0
            ? request.options.target_drive.trim().toUpperCase()
            : imProbe.selected_target_drive ?? "D:";
        const archiveBytes = acc?.total_physical_bytes ?? Math.round(2.4 * GIB);
        const createdAt = Date.now();
        const seq = previewPlanSeq++;
        const planId = `00000000-0000-4000-8000-${String(seq).padStart(12, "0")}`;
        const scanGen = previewScanGeneration.get(vol) ?? 1;
        const plan: ActionPlan = {
          plan_id: planId,
          recipe_kind: "im_cold_media_archive",
          volume: vol,
          scan_generation: scanGen,
          title: `微信 / QQ 冷媒体跨盘归档计划（>${minAgeDays} 天）`,
          created_at_ms: createdAt,
          expires_at_ms: createdAt + 15 * 60 * 1000,
          requires_elevation: false,
          reversibility: "reversible",
          interrupted_entities: acc?.running_processes.map((p) => p.exe_name) ?? [],
          warnings: [
            imProbe.transparency_notice,
            "仅限媒体白名单子树（Video / File / Image），引擎层硬禁止触碰任何聊天数据库（Msg*.db / db_storage / nt_db）。",
          ],
          confirmations: [
            {
              key: "confirm_im_cold_archive",
              label: `确认将所选旧媒体跨盘归档至 ${targetDrive}\\DiskPulseArchive（未恢复前聊天窗口暂不可直接播放，随时支持一键精确恢复）`,
              required_by_step_ids: ["archive-im-cold-media"],
            },
          ],
          estimated_reclaim:
            archiveBytes > 0
              ? {
                  min_bytes: archiveBytes,
                  max_bytes: archiveBytes,
                  confidence: "high",
                  basis: "im_cold_media_cross_volume_archive",
                }
              : null,
          steps: [
            {
              step_id: "archive-im-cold-media",
              label: `逐文件 SHA-256 校验归档至 ${targetDrive}\\DiskPulseArchive 并落盘 manifest.json`,
              kind: "archive_cold_media",
              required: true,
              default_enabled: true,
              critical: true,
              depends_on: [],
              reversible: true,
              requires_elevation: false,
              confirmation_key: "confirm_im_cold_archive",
              params_preview: {
                target_drive: targetDrive,
                min_age_days: String(minAgeDays),
                categories: categories.join(","),
                account_label: acc?.account_label ?? "wxid_***9a2f",
              },
            },
            {
              step_id: "settle-and-audit",
              label: "写入 im_archive_batches 索引与不可变审计日志",
              kind: "settle_and_audit",
              required: true,
              default_enabled: true,
              critical: false,
              depends_on: [],
              reversible: true,
              requires_elevation: false,
              confirmation_key: null,
              params_preview: {},
            },
          ],
          plan_fingerprint: `preview-sha256-${planId}-${scanGen}`,
        };
        previewActionPlans.set(planId, {
          plan,
          state: "previewed",
          cleanMode: "quarantine",
          quarantinePolicy: "auto",
          targets: new Map(),
          v17Meta: {
            targetDrive,
            minAgeDays,
            archiveBytes,
            accountLabel: acc?.account_label ?? "wxid_***9a2f",
            appKind: acc?.app_kind ?? "wechat_v3",
            sourceRoot:
              acc?.source_root ??
              "C:\\Users\\Developer\\Documents\\WeChat Files\\wxid_***9a2f",
          },
        });
        return structuredClone(plan);
      }

      if (request.recipe_kind === "version_family_quarantine") {
        const vfProbe = await this.discoverVersionFamilies!({ volume: vol });
        const candidates = vfProbe.families.flatMap((f) =>
          f.members.filter((m) => m.disposition === "old_candidate"),
        );
        const totalBytes = candidates.reduce(
          (acc, m) => acc + m.allocated_bytes,
          0,
        );
        const createdAt = Date.now();
        const seq = previewPlanSeq++;
        const planId = `00000000-0000-4000-8000-${String(seq).padStart(12, "0")}`;
        const scanGen = previewScanGeneration.get(vol) ?? 1;
        const plan: ActionPlan = {
          plan_id: planId,
          recipe_kind: "version_family_quarantine",
          volume: vol,
          scan_generation: scanGen,
          title: "多版本软件旧版本隔离清理计划",
          created_at_ms: createdAt,
          expires_at_ms: createdAt + 15 * 60 * 1000,
          requires_elevation: candidates.some((c) => c.requires_elevation),
          reversibility: "reversible",
          interrupted_entities: [],
          warnings: [
            "所有活跃信号命中版本与最高语义版本已锁定 ProtectedActive 绝不触碰；旧版本仅走双模式诚实隔离区。",
          ],
          confirmations: [],
          estimated_reclaim:
            totalBytes > 0
              ? {
                  min_bytes: totalBytes,
                  max_bytes: totalBytes,
                  confidence: "high",
                  basis: "version_family_quarantine_cross_drive",
                }
              : null,
          steps: [
            ...candidates.map((m, idx) => ({
              step_id: `vf-old-${idx + 1}`,
              label: `移入隔离区旧版本 ${m.dir_name}（${m.version_label}）`,
              kind: "quarantine_target" as const,
              required: false,
              default_enabled: m.default_selected,
              critical: false,
              depends_on: [],
              reversible: true,
              requires_elevation: m.requires_elevation,
              confirmation_key: null,
              params_preview: {
                path: m.path,
                version_label: m.version_label,
                bytes: String(m.allocated_bytes),
              },
            })),
            {
              step_id: "settle-and-audit",
              label: "结算空间变化并写入审计日志",
              kind: "settle_and_audit",
              required: true,
              default_enabled: true,
              critical: false,
              depends_on: [],
              reversible: true,
              requires_elevation: false,
              confirmation_key: null,
              params_preview: {},
            },
          ],
          plan_fingerprint: `preview-sha256-${planId}-${scanGen}`,
        };
        previewActionPlans.set(planId, {
          plan,
          state: "previewed",
          cleanMode: "quarantine",
          quarantinePolicy: request.quarantine_policy ?? "auto",
          targets: new Map(
            candidates.map((m, idx) => [
              `vf-old-${idx + 1}`,
              { fullPath: m.path, identity: m.dir_name, bytes: m.allocated_bytes },
            ]),
          ),
          v17Meta: { totalBytes },
        });
        return structuredClone(plan);
      }

      if (request.recipe_kind === "msix_native_move") {
        const msixProbe = await this.probeMsixRelocation!({ volume: vol });
        const pkg = msixProbe.movable_packages[0] ?? null;
        const createdAt = Date.now();
        const seq = previewPlanSeq++;
        const planId = `00000000-0000-4000-8000-${String(seq).padStart(12, "0")}`;
        const scanGen = previewScanGeneration.get(vol) ?? 1;
        const targetVol =
          typeof request.options?.target_volume === "string"
            ? request.options.target_volume.toUpperCase()
            : "D:";
        const gateAReady = msixProbe.can_execute_native_move && Boolean(pkg);
        const plan: ActionPlan = {
          plan_id: planId,
          recipe_kind: "msix_native_move",
          volume: vol,
          scan_generation: scanGen,
          title: gateAReady
            ? `MSIX 应用原生移动 · ${pkg!.display_name}`
            : "MSIX 应用原生迁移可行性评估（Gate B 降级指引）",
          created_at_ms: createdAt,
          expires_at_ms: createdAt + 15 * 60 * 1000,
          requires_elevation: gateAReady,
          reversibility: "reversible",
          interrupted_entities: [],
          warnings: [msixProbe.fallback_guidance],
          confirmations: gateAReady
            ? [
                {
                  key: "confirm_msix_volume_move",
                  label: `确认将 ${pkg!.display_name} 原生移动至 ${targetVol}（需先关闭目标应用）`,
                  required_by_step_ids: ["move-msix-package"],
                },
              ]
            : [],
          estimated_reclaim:
            gateAReady && pkg
              ? {
                  min_bytes: pkg.estimated_bytes,
                  max_bytes: pkg.estimated_bytes,
                  confidence: "medium",
                  basis: "msix_native_package_move",
                }
              : null,
          steps: [
            ...(gateAReady && pkg
              ? [
                  {
                    step_id: "move-msix-package",
                    label: `调用 PackageManager.MovePackageToVolumeAsync 移动至 ${targetVol}`,
                    kind: "move_msix_package" as const,
                    required: true,
                    default_enabled: true,
                    critical: true,
                    depends_on: [],
                    reversible: true,
                    requires_elevation: true,
                    confirmation_key: "confirm_msix_volume_move",
                    params_preview: {
                      package_full_name: pkg.package_full_name,
                      target_volume: targetVol,
                    },
                  },
                ]
              : []),
            {
              step_id: "settle-and-audit",
              label: gateAReady
                ? "写入 relocation_records 台账与审计日志"
                : "记录 Gate B 降级评估结果（请通过系统设置执行移动）",
              kind: "settle_and_audit",
              required: true,
              default_enabled: true,
              critical: false,
              depends_on: [],
              reversible: true,
              requires_elevation: false,
              confirmation_key: null,
              params_preview: {},
            },
          ],
          plan_fingerprint: `preview-sha256-${planId}-${scanGen}`,
        };
        previewActionPlans.set(planId, {
          plan,
          state: "previewed",
          cleanMode: "quarantine",
          quarantinePolicy: "auto",
          targets: new Map(),
          v17Meta: {
            gateAReady,
            targetVol,
            packageName: pkg?.display_name ?? "Store App",
            bytes: pkg?.estimated_bytes ?? 0,
          },
        });
        return structuredClone(plan);
      }

      if (request.recipe_kind === "uninstall_residue_reclaim") {
        const optCleanMode =
          typeof request.options?.clean_mode === "string"
            ? request.options.clean_mode.toLowerCase()
            : "";
        if (
          request.clean_mode === "direct_delete" ||
          optCleanMode === "direct_delete"
        ) {
          throw new DesktopCommandError({
            code: "direct_delete_not_allowed",
            message:
              "官方卸载残留回收强制仅走双模式诚实隔离区（保留 7 天一键原位恢复），严禁直接永久删除。",
          });
        }
        const sessionId =
          typeof request.options?.session_id === "string"
            ? request.options.session_id.trim()
            : "";
        if (!sessionId) {
          throw new DesktopCommandError({
            code: "invalid_request",
            message: "生成卸载残留回收计划必须提供 options.session_id",
          });
        }
        const sessEntry = previewUninstallSessions.get(sessionId);
        if (!sessEntry) {
          throw new DesktopCommandError({
            code: "uninstall_session_not_found",
            message: `未找到卸载会话 '${sessionId}'`,
          });
        }
        if (
          sessEntry.record.status === "waiting_uninstall" ||
          sessEntry.record.status === "still_installed"
        ) {
          throw new DesktopCommandError({
            code: "uninstall_not_confirmed",
            message: `软件 '${sessEntry.record.display_name}' 尚未完成卸载确认，请先扫描残留。`,
          });
        }
        if (sessEntry.record.status !== "residue_ready") {
          throw new DesktopCommandError({
            code: "invalid_uninstall_session_state",
            message: `卸载会话 '${sessionId}' 当前状态为 '${sessEntry.record.status}'，不可生成回收计划。`,
          });
        }
        const quarantinePolicy: QuarantineModePolicy =
          request.quarantine_policy ?? "auto";
        const isSameDrive = quarantinePolicy === "force_same_drive";
        const rawSelectedPaths = Array.isArray(request.options?.selected_paths)
          ? (request.options.selected_paths as unknown[]).filter(
              (p): p is string => typeof p === "string" && p.trim().length > 0,
            )
          : null;
        const selectedPathSet = rawSelectedPaths
          ? new Set(rawSelectedPaths.map((p) => p.trim().toLowerCase()))
          : null;
        const actionable = sessEntry.candidates.filter((c) => {
          if (!c.selectable || c.disposition !== "quarantine_only") return false;
          if (!selectedPathSet) return true;
          return selectedPathSet.has(c.path.trim().toLowerCase());
        });
        const steps: PlanStep[] = [];
        const targets = new Map<
          string,
          { fullPath: string; identity: string; bytes: number }
        >();
        let defaultBytes = 0;
        let hasPersonalOrManual = false;
        actionable.forEach((cand, idx) => {
          const stepId = `uninstall-residue-${String(idx + 1).padStart(3, "0")}`;
          const leaf = cand.path.split("\\").pop() ?? cand.path;
          const identity = `${sessEntry.record.display_name} · ${leaf}`;
          const defaultEnabled = selectedPathSet
            ? !cand.is_locked
            : cand.default_selected &&
              !cand.is_locked &&
              !cand.lock_check_truncated;
          if (defaultEnabled) {
            defaultBytes += cand.size_bytes;
          }
          if (cand.requires_manual_review || cand.has_personal_documents) {
            hasPersonalOrManual = true;
          }
          steps.push({
            step_id: stepId,
            label: `隔离残留 ${leaf}`,
            kind: "reclaim_uninstall_residue",
            required: false,
            default_enabled: defaultEnabled,
            critical: false,
            depends_on: [],
            reversible: true,
            requires_elevation: cand.requires_elevation,
            confirmation_key: null,
            params_preview: {
              session_id: sessionId,
              software_id: sessEntry.record.software_id,
              display_name: sessEntry.record.display_name,
              path: cand.path,
              volume: cand.volume ?? vol,
              identity,
              bytes: String(cand.size_bytes),
              confidence: cand.confidence,
              container: cand.container,
              clean_mode: "quarantine",
              quarantine_only: "true",
              requires_manual_review: String(cand.requires_manual_review),
              has_personal_documents: String(cand.has_personal_documents),
              has_executables: String(cand.has_executables),
              is_locked: String(cand.is_locked),
              lock_check_truncated: String(cand.lock_check_truncated),
              requires_elevation: String(cand.requires_elevation),
            },
          });
          targets.set(stepId, {
            fullPath: cand.path,
            identity,
            bytes: cand.size_bytes,
          });
        });
        steps.push({
          step_id: "settle-and-audit",
          label: "更新卸载会话台账、对账目录树并写入审计日志",
          kind: "settle_and_audit",
          required: true,
          default_enabled: true,
          critical: false,
          depends_on: [],
          reversible: true,
          requires_elevation: false,
          confirmation_key: null,
          params_preview: {},
        });
        const planWarnings: string[] = [];
        if (sessEntry.protectedSharedPaths.length > 0) {
          planWarnings.push(
            `已自动保护 ${sessEntry.protectedSharedPaths.length} 个同厂商共享目录（如 ${sessEntry.protectedSharedPaths[0]!.path}），绝不会误删其他在装软件依赖。`,
          );
        }
        if (hasPersonalOrManual) {
          planWarnings.push(
            "部分配置或用户数据目录已默认取消勾选（需人工复核），请确认无需保留后再手动勾选。",
          );
        }
        if (isSameDrive) {
          planWarnings.push(
            "当前隔离策略将采用同盘暂存，源卷不会立即释放可用空间。",
          );
        }
        const planId = `preview-plan-${++previewPlanSeq}`;
        const now = Date.now();
        const plan: ActionPlan = {
          plan_id: planId,
          recipe_kind: "uninstall_residue_reclaim",
          volume: vol,
          scan_generation: 1,
          title: `卸载残留隔离回收 · ${sessEntry.record.display_name}（${actionable.length} 项）`,
          created_at_ms: now,
          expires_at_ms: now + 15 * 60 * 1000,
          requires_elevation: actionable.some((c) => c.requires_elevation),
          reversibility: "reversible",
          interrupted_entities: [],
          warnings: planWarnings,
          confirmations: [],
          estimated_reclaim:
            defaultBytes > 0
              ? {
                  min_bytes: isSameDrive ? 0 : defaultBytes,
                  max_bytes: isSameDrive ? 0 : defaultBytes,
                  confidence: "high",
                  basis: isSameDrive
                    ? "same_drive_quarantine_staged"
                    : "cross_drive_uninstall_residue_quarantine",
                }
              : null,
          steps,
          plan_fingerprint: `preview-fp-uninst-${planId}`,
        };
        previewActionPlans.set(planId, {
          plan,
          state: "previewed",
          cleanMode: "quarantine",
          quarantinePolicy,
          targets,
          v17Meta: { sessionId },
        });
        return structuredClone(plan);
      }

      if (request.recipe_kind === "duplicate_quarantine") {
        const optCleanMode =
          typeof request.options?.clean_mode === "string"
            ? request.options.clean_mode.toLowerCase()
            : "";
        if (
          request.clean_mode === "direct_delete" ||
          optCleanMode === "direct_delete"
        ) {
          throw new DesktopCommandError({
            code: "direct_delete_not_allowed",
            message:
              "重复文件清理强制仅走双模式诚实隔离区（保留 7 天一键原位恢复），严禁直接永久删除。",
          });
        }
        const optHardlink =
          request.options?.hardlink_merge === true ||
          request.options?.merge_hardlinks === true ||
          (typeof request.options?.disposition_mode === "string" &&
            request.options.disposition_mode.toLowerCase() !== "quarantine_only");
        if (optHardlink) {
          throw new DesktopCommandError({
            code: "hardlink_merge_not_allowed",
            message:
              "DiskPulse 默认且明确不支持自动硬链接合并重复文件，所有重复副本仅通过双模式诚实隔离区可逆回收。",
          });
        }
        const discId =
          typeof request.options?.discovery_id === "string"
            ? request.options.discovery_id.trim()
            : "";
        let report = discId ? previewDuplicateReports.get(discId) : undefined;
        if (!report && !discId) {
          for (const candidate of previewDuplicateReports.values()) {
            if (candidate.volume.toUpperCase() === vol.toUpperCase()) {
              report = candidate;
            }
          }
        }
        if (!report) {
          throw new DesktopCommandError({
            code: discId
              ? "duplicate_discovery_not_found"
              : "duplicate_discovery_required",
            message: `卷 ${vol} 尚未执行重复文件发现，请先运行重复文件扫描`,
          });
        }
        const rawSelected = Array.isArray(request.options?.selected_paths)
          ? (request.options.selected_paths as unknown[]).filter(
              (p): p is string => typeof p === "string" && p.trim().length > 0,
            )
          : report.groups.flatMap((g) =>
              g.members
                .filter((m) => m.selected_for_quarantine && !m.is_primary)
                .map((m) => m.path),
            );
        if (rawSelected.length === 0) {
          throw new DesktopCommandError({
            code: "duplicate_selection_empty",
            message: "duplicate_selection_empty: no duplicate files selected for quarantine",
          });
        }
        const selectedNorms = new Set(rawSelected.map((p) => p.toLowerCase()));
        const steps: PlanStep[] = [];
        const targets = new Map<
          string,
          { fullPath: string; identity: string; bytes: number }
        >();
        let defaultBytes = 0;
        let groupCount = 0;
        for (const group of report.groups) {
          const picked = group.members.filter((m) =>
            selectedNorms.has(m.path.toLowerCase()),
          );
          if (picked.length === 0) {
            continue;
          }
          const remaining = group.members.filter(
            (m) => !selectedNorms.has(m.path.toLowerCase()),
          );
          if (remaining.length === 0) {
            throw new DesktopCommandError({
              code: "duplicate_group_no_primary_retained",
              message: `duplicate_group_no_primary_retained: duplicate group '${group.group_id}' must retain at least 1 primary copy`,
            });
          }
          groupCount += 1;
          const primary =
            remaining.find((m) => m.is_primary) ?? remaining[0]!;
          for (const target of picked) {
            const stepId = `dup-quarantine-${String(steps.length + 1).padStart(3, "0")}`;
            const identity = `重复文件 · ${target.file_name}`;
            defaultBytes += target.own_allocated_bytes;
            steps.push({
              step_id: stepId,
              label: `验活主本并隔离副本 ${target.file_name}`,
              kind: "quarantine_duplicates_verified",
              required: false,
              default_enabled: true,
              critical: false,
              depends_on: [],
              reversible: true,
              requires_elevation: false,
              confirmation_key: null,
              params_preview: {
                discovery_id: report.discovery_id,
                group_id: group.group_id,
                sha256: group.sha256,
                path: target.path,
                primary_path: primary.path,
                bytes: String(target.own_allocated_bytes),
                clean_mode: "quarantine",
                quarantine_only: "true",
                hardlink_merge_allowed: "false",
              },
            });
            targets.set(stepId, {
              fullPath: target.path,
              identity,
              bytes: target.own_allocated_bytes,
            });
          }
        }
        steps.push({
          step_id: "settle-and-audit",
          label: "对账目录树并写入重复文件隔离审计日志",
          kind: "settle_and_audit",
          required: true,
          default_enabled: true,
          critical: false,
          depends_on: [],
          reversible: true,
          requires_elevation: false,
          confirmation_key: null,
          params_preview: {},
        });
        const quarantinePolicy: QuarantineModePolicy =
          request.quarantine_policy ?? "auto";
        const isSameDrive = quarantinePolicy === "force_same_drive";
        const dupWarnings: string[] = [];
        if (report.stats.already_hardlinked_skipped > 0) {
          dupWarnings.push(
            `发现阶段已自动排除 ${report.stats.already_hardlinked_skipped} 项同 FRN 硬链接共享文件，绝不会误报或误删。`,
          );
        }
        if (isSameDrive) {
          dupWarnings.push(
            "当前隔离策略将采用同盘暂存，源卷不会立即释放可用空间。",
          );
        }
        const planId = `preview-plan-${++previewPlanSeq}`;
        const now = Date.now();
        const plan: ActionPlan = {
          plan_id: planId,
          recipe_kind: "duplicate_quarantine",
          volume: vol,
          scan_generation: 1,
          title: `重复文件安全隔离 · ${groupCount} 组保留主本 / ${targets.size} 份副本`,
          created_at_ms: now,
          expires_at_ms: now + 15 * 60 * 1000,
          requires_elevation: false,
          reversibility: "reversible",
          interrupted_entities: [],
          warnings: dupWarnings,
          confirmations: [],
          estimated_reclaim:
            defaultBytes > 0
              ? {
                  min_bytes: isSameDrive ? 0 : defaultBytes,
                  max_bytes: isSameDrive ? 0 : defaultBytes,
                  confidence: "high",
                  basis: isSameDrive
                    ? "same_drive_quarantine_staged"
                    : "cross_drive_duplicate_quarantine",
                }
              : null,
          steps,
          plan_fingerprint: `preview-fp-dup-${planId}`,
        };
        previewActionPlans.set(planId, {
          plan,
          state: "previewed",
          cleanMode: "quarantine",
          quarantinePolicy,
          targets,
          v17Meta: { discoveryId: report.discovery_id },
        });
        return structuredClone(plan);
      }

      if (request.recipe_kind === "custom_playbook") {
        const playbookId =
          typeof request.options?.playbook_id === "string"
            ? request.options.playbook_id.trim()
            : "";
        if (!playbookId) {
          throw new DesktopCommandError({
            code: "invalid_request",
            message: "执行 CustomPlaybook 预检时必须提供 options.playbook_id",
          });
        }
        return this.previewUserPlaybook!({
          playbook_id: playbookId,
          volume: vol,
          quarantine_policy: request.quarantine_policy ?? null,
        });
      }

      if (request.recipe_kind === "autopilot_scheduled_run") {
        throw new DesktopCommandError({
          code: "unsupported_recipe",
          message: `配方 '${request.recipe_kind}' 请通过受控定时治理调度器或 CLI 执行`,
        });
      }

      if (request.recipe_kind !== "software_safe_cache") {
        throw new DesktopCommandError({
          code: "unsupported_recipe",
          message: `配方 '${request.recipe_kind}' 将在后续阶段接入执行引擎`,
        });
      }
      const softwareId = (request.software_id ?? "").trim();
      if (!softwareId) {
        throw new DesktopCommandError({
          code: "invalid_request",
          message: "缺少软件标识 software_id",
        });
      }
      const agg = await this.getSoftwareAggregation({
        volume: vol,
        include_system: true,
        min_total_bytes: 0,
      });
      const group = agg.items.find((g) => g.software_id === softwareId);
      if (!group) {
        throw new DesktopCommandError({
          code: "software_not_found",
          message: `在卷 ${vol} 中未找到软件 '${softwareId}'`,
        });
      }
      const cleanMode: BatchCleanMode = request.clean_mode ?? "quarantine";
      const quarantinePolicy: QuarantineModePolicy =
        request.quarantine_policy ?? "auto";
      const warnings: string[] = [];
      const steps: PlanStep[] = [];
      const targets = new Map<
        string,
        { fullPath: string; identity: string; bytes: number }
      >();
      const targetStepIds: string[] = [];
      let totalBytes = 0;

      for (const entry of group.entries) {
        if (
          entry.role !== "cache_safe" ||
          entry.is_ignored ||
          entry.is_nested_under_sibling ||
          entry.effective_bytes <= 0
        ) {
          continue;
        }
        if (isPreviewPathIgnored(entry.full_path)) {
          warnings.push(`已跳过「${entry.identity}」：目标路径位于忽略列表中。`);
          continue;
        }
        const desc = findPreviewIgnoredDescendants(entry.full_path);
        if (desc.length > 0) {
          warnings.push(
            `已跳过「${entry.identity}」：其子路径「${desc[0]}」位于忽略列表中，为防误删暂不纳入自动清理。`,
          );
          continue;
        }
        const stepId = `safe-cache-${String(targetStepIds.length + 1).padStart(3, "0")}`;
        steps.push({
          step_id: stepId,
          label:
            cleanMode === "direct_delete"
              ? `直接彻底清理 ${entry.identity}`
              : `移入隔离区 ${entry.identity}`,
          kind:
            cleanMode === "direct_delete"
              ? "direct_delete_target"
              : "quarantine_target",
          required: false,
          default_enabled: true,
          critical: false,
          depends_on: [],
          reversible: cleanMode === "quarantine",
          requires_elevation: false,
          confirmation_key:
            cleanMode === "direct_delete"
              ? "confirm_direct_delete_safe_cache"
              : null,
          params_preview: {
            path: entry.full_path,
            identity: entry.identity,
            bytes: String(entry.effective_bytes),
            clean_mode: cleanMode,
          },
        });
        targets.set(stepId, {
          fullPath: entry.full_path,
          identity: entry.identity,
          bytes: entry.effective_bytes,
        });
        targetStepIds.push(stepId);
        totalBytes += entry.effective_bytes;
      }

      if (targetStepIds.length === 0) {
        warnings.push(`「${group.display_name}」在 ${vol} 当前无可纳入计划的安全缓存。`);
      }

      steps.push({
        step_id: "settle-and-audit",
        label: "结算空间变化并写入审计日志",
        kind: "settle_and_audit",
        required: true,
        default_enabled: true,
        critical: false,
        depends_on: [],
        reversible: true,
        requires_elevation: false,
        confirmation_key: null,
        params_preview: {},
      });

      const isSameDrive =
        cleanMode === "quarantine" && quarantinePolicy === "force_same_drive";
      const createdAt = Date.now();
      const seq = previewPlanSeq++;
      const planId = `00000000-0000-4000-8000-${String(seq).padStart(12, "0")}`;
      const scanGen = previewScanGeneration.get(vol) ?? 1;
      const plan: ActionPlan = {
        plan_id: planId,
        recipe_kind: "software_safe_cache",
        volume: vol,
        scan_generation: scanGen,
        title: `${group.display_name} · 安全缓存清理计划`,
        created_at_ms: createdAt,
        expires_at_ms: createdAt + 15 * 60 * 1000,
        requires_elevation: false,
        reversibility: cleanMode === "direct_delete" ? "irreversible" : "reversible",
        interrupted_entities: [],
        warnings,
        confirmations:
          cleanMode === "direct_delete" && targetStepIds.length > 0
            ? [
                {
                  key: "confirm_direct_delete_safe_cache",
                  label: "确认直接彻底删除所选安全缓存（跳过隔离区，不可恢复）",
                  required_by_step_ids: [...targetStepIds],
                },
              ]
            : [],
        estimated_reclaim:
          targetStepIds.length === 0
            ? null
            : isSameDrive
              ? {
                  min_bytes: 0,
                  max_bytes: 0,
                  confidence: "high",
                  basis: "same_drive_quarantine_staged",
                }
              : {
                  min_bytes: totalBytes,
                  max_bytes: totalBytes,
                  confidence: "medium",
                  basis: "safe_cache_sum",
                },
        steps,
        plan_fingerprint: `preview-sha256-${planId}-${scanGen}`,
      };
      previewActionPlans.set(planId, {
        plan,
        state: "previewed",
        cleanMode,
        quarantinePolicy,
        targets,
      });
      return structuredClone(plan);
    },
    async executeSoftwarePlan(
      request: ExecuteSoftwarePlanRequest,
    ): Promise<PlanReceipt> {
      const planId = request.plan_id.trim();
      const cached = previewActionPlans.get(planId);
      if (!cached) {
        throw new DesktopCommandError({
          code: "plan_not_found",
          message: "未找到对应的执行计划，请重新预检后再试",
        });
      }
      if (cached.state === "executing") {
        throw new DesktopCommandError({
          code: "plan_already_executing",
          message: "该执行计划正在运行中，禁止并发重复执行",
        });
      }
      if (cached.state === "terminal") {
        throw new DesktopCommandError({
          code: "plan_already_executed",
          message: "该执行计划已结束且不可重放，请重新预检生成新计划",
        });
      }
      if (Date.now() > cached.plan.expires_at_ms) {
        cached.state = "terminal";
        throw new DesktopCommandError({
          code: "plan_expired",
          message: "执行计划已超过有效期，请重新预检后再执行",
        });
      }
      const stepById = new Map(cached.plan.steps.map((s) => [s.step_id, s]));
      const selected = new Set<string>();
      for (const s of cached.plan.steps) {
        if (s.required || s.kind === "settle_and_audit") {
          selected.add(s.step_id);
        }
      }
      for (const sid of request.selected_optional_step_ids ?? []) {
        if (!stepById.has(sid)) {
          throw new DesktopCommandError({
            code: "invalid_request",
            message: `所选步骤 ID '${sid}' 不存在于当前执行计划中`,
          });
        }
        selected.add(sid);
      }
      const queue = [...selected];
      while (queue.length > 0) {
        const cur = queue.pop()!;
        for (const dep of stepById.get(cur)?.depends_on ?? []) {
          if (!selected.has(dep)) {
            selected.add(dep);
            queue.push(dep);
          }
        }
      }
      const accepted = new Set(request.accepted_confirmation_keys ?? []);
      const missing: string[] = [];
      for (const sid of selected) {
        const key = stepById.get(sid)?.confirmation_key;
        if (key && !accepted.has(key)) missing.push(key);
      }
      if (missing.length > 0) {
        throw new DesktopCommandError({
          code: "confirmation_required",
          message: "执行前缺少必要确认项，请勾选确认后重试",
          detail: missing.join(", "),
        });
      }

      cached.state = "executing";
      const taskId = request.task_id ?? `preview-plan-${planId}`;
      previewActiveTasks.add(taskId);
      try {
        if (cached.plan.recipe_kind === "docker_wsl_slim") {
          const receipts: StepReceipt[] = [];
          let internalReclaimed: number | null = null;
          let targetPhysicalReclaimed = 0;
          for (const step of cached.plan.steps) {
            if (step.kind === "settle_and_audit" || !selected.has(step.step_id)) {
              continue;
            }
            if (step.step_id === "docker-builder-prune") {
              internalReclaimed = (internalReclaimed ?? 0) + Math.round(9.4 * GIB);
              receipts.push({
                step_id: step.step_id,
                status: "succeeded",
                summary: "Docker BuildKit 构建缓存清理完成（引擎回报约 9.4 GB）",
              });
            } else if (step.step_id === "docker-image-prune-dangling") {
              internalReclaimed = (internalReclaimed ?? 0) + Math.round(2.1 * GIB);
              receipts.push({
                step_id: step.step_id,
                status: "succeeded",
                summary: "Docker 悬空镜像清理完成（引擎回报约 2.1 GB）",
              });
            } else if (step.step_id === "stop-wsl") {
              receipts.push({
                step_id: step.step_id,
                status: "succeeded",
                summary: "WSL2 停机与虚拟盘无占用复验通过",
              });
            } else if (step.step_id.startsWith("compact-vhdx-")) {
              targetPhysicalReclaimed += Math.round(6.8 * GIB);
              receipts.push({
                step_id: step.step_id,
                status: "succeeded",
                summary: `${step.label} 完成（virtdisk.dll 物理缩小约 6.8 GB）`,
              });
            } else {
              receipts.push({
                step_id: step.step_id,
                status: "succeeded",
                summary: "只读复检完成：请在需要时手动重启 Docker Desktop 与 WSL 发行版",
              });
            }
          }
          receipts.push({
            step_id: "settle-and-audit",
            status: "succeeded",
            summary: "已完成结算并写入预览审计日志",
          });
          return {
            plan_id: planId,
            recipe_kind: "docker_wsl_slim",
            overall_status: "succeeded",
            steps: receipts,
            space_delta: {
              target_physical_delta: {
                bytes:
                  targetPhysicalReclaimed > 0 ? -targetPhysicalReclaimed : null,
                source: "target_physical_probe",
                confidence: targetPhysicalReclaimed > 0 ? "high" : "low",
                note:
                  targetPhysicalReclaimed > 0
                    ? "虚拟盘物理分配量实测变化"
                    : "仅执行 Docker 内部清理未压缩虚拟盘，宿主机物理变化无法直接测量",
              },
              source_volume_free_delta: {
                bytes: targetPhysicalReclaimed > 0 ? targetPhysicalReclaimed : null,
                source: "volume_free_space",
                confidence: "low",
                note: "预览模式模拟源卷可用空间对照变化",
              },
              dest_volume_free_delta: null,
              cross_volume_moved_bytes: 0,
              same_volume_staged_bytes: 0,
              pending_async_bytes: 0,
              internal_reclaimed_bytes: internalReclaimed,
            },
          };
        }

        if (cached.plan.recipe_kind === "wof_in_place_compress" && cached.wofMeta) {
          const batchId = `wof-preview-${String(previewWofBatchSeq++).padStart(3, "0")}`;
          const savedBytes = Math.round(0.82 * GIB);
          const beforeBytes = Math.round(2.4 * GIB);
          const afterBytes = beforeBytes - savedBytes;
          const now = Date.now();
          previewWofBatches.unshift({
            batch_id: batchId,
            volume: cached.wofMeta.volume,
            volume_serial: 0x4a82_91c3,
            root_path: cached.wofMeta.rootPath,
            algorithm: cached.wofMeta.algorithm,
            created_at_ms: now,
            updated_at_ms: now,
            status: "completed",
            total_candidates: 2_890,
            files_compressed: 2_760,
            files_skipped: 130,
            files_failed: 0,
            before_physical_bytes: beforeBytes,
            after_physical_bytes: afterBytes,
            saved_bytes: savedBytes,
            undone_at_ms: null,
            undoable_files: 2_760,
            undone_files: 0,
            undo_skipped_changed_files: 0,
            undo_failed_files: 0,
            undo_required_space_bytes: savedBytes + 64 * MIB,
            can_undo: true,
          });
          return {
            plan_id: planId,
            recipe_kind: "wof_in_place_compress",
            overall_status: "succeeded",
            steps: [
              {
                step_id: "wof-compress",
                status: "succeeded",
                summary: `WOF 批次 ${batchId}：压缩 2,760 个文件，跳过 130 个，失败 0 个`,
              },
              {
                step_id: "settle-and-audit",
                status: "succeeded",
                summary: "已写入 WOF SQLite 台账与不可变审计日志",
              },
            ],
            space_delta: {
              target_physical_delta: {
                bytes: -savedBytes,
                source: "wof_batch_ledger",
                confidence: "high",
                note: `已在治理页记录批次 ${batchId}，支持一键撤销本次压缩`,
              },
              source_volume_free_delta: {
                bytes: savedBytes,
                source: "volume_free_space",
                confidence: "low",
              },
              dest_volume_free_delta: null,
              cross_volume_moved_bytes: 0,
              same_volume_staged_bytes: 0,
              pending_async_bytes: 0,
              internal_reclaimed_bytes: null,
            },
          };
        }

        if (cached.plan.recipe_kind === "wof_batch_undo" && cached.wofUndoBatchId) {
          const undoRes = await this.undoWofBatch!({
            batch_id: cached.wofUndoBatchId,
            task_id: taskId,
          });
          const expansion = Math.max(
            0,
            undoRes.physical_bytes_after - undoRes.physical_bytes_before,
          );
          return {
            plan_id: planId,
            recipe_kind: "wof_batch_undo",
            overall_status: "succeeded",
            steps: [
              {
                step_id: "wof-decompress",
                status: "succeeded",
                summary: `已还原 ${undoRes.decompressed_count} 个文件，安全跳过变更文件 ${undoRes.skipped_changed_count} 个`,
              },
              {
                step_id: "settle-and-audit",
                status: "succeeded",
                summary: "已更新 WOF 台账与不可变审计日志",
              },
            ],
            space_delta: {
              target_physical_delta: {
                bytes: expansion,
                source: "wof_batch_ledger",
                confidence: "high",
              },
              source_volume_free_delta: {
                bytes: -expansion,
                source: "volume_free_space",
                confidence: "low",
              },
              dest_volume_free_delta: null,
              cross_volume_moved_bytes: 0,
              same_volume_staged_bytes: 0,
              pending_async_bytes: 0,
              internal_reclaimed_bytes: null,
            },
          };
        }

        if (cached.plan.recipe_kind === "onedrive_dehydrate") {
          const totalBytes = Number(cached.v17Meta?.dehydrateBytes ?? Math.round(3.6 * GIB));
          const syncFreed = Math.round(totalBytes * 0.72);
          const pendingAsync = Math.max(0, totalBytes - syncFreed);
          appendPreviewAudit(
            "onedrive_dehydrate",
            "C:\\Users\\Developer\\OneDrive",
            `OneDrive 官方脱水完成：同步实降 ${formatBytes(syncFreed)}，待后台异步脱水 ${formatBytes(pendingAsync)}`,
            syncFreed,
          );
          return {
            plan_id: planId,
            recipe_kind: "onedrive_dehydrate",
            overall_status: "succeeded",
            steps: [
              {
                step_id: "dehydrate-onedrive",
                status: "succeeded",
                summary: `已完成 Cloud Filter 脱水（同步实降 ${formatBytes(syncFreed)}，待异步 ${formatBytes(pendingAsync)}）`,
              },
              {
                step_id: "settle-and-audit",
                status: "succeeded",
                summary: "已写入不可变审计日志（onedrive_dehydrate）",
              },
            ],
            space_delta: {
              target_physical_delta: {
                bytes: -syncFreed,
                source: "cfapi_dehydrate",
                confidence: "high",
                note: "同步脱水实降本地物理簇占用，云端文件完整保留",
              },
              source_volume_free_delta: {
                bytes: syncFreed,
                source: "volume_free_space",
                confidence: "low",
              },
              dest_volume_free_delta: null,
              cross_volume_moved_bytes: 0,
              same_volume_staged_bytes: 0,
              pending_async_bytes: pendingAsync,
              internal_reclaimed_bytes: null,
            },
          };
        }

        if (cached.plan.recipe_kind === "known_folder_redirect") {
          const meta = cached.v17Meta ?? {};
          const movedBytes = Number(meta.bytes ?? 0);
          const srcPath = String(meta.sourcePath ?? "C:\\Users\\Developer\\Downloads");
          const dstPath = String(meta.targetPath ?? "D:\\UserData\\Downloads");
          const recordId = `reloc-prev-kf-${String(previewRelocationSeq++).padStart(3, "0")}`;
          const now = Date.now();
          previewRelocationRecords.unshift({
            record_id: recordId,
            relocation_kind: "known_folder",
            adapter_id: String(meta.adapterId ?? "kf:downloads"),
            display_name: String(meta.displayName ?? "下载 (Downloads)"),
            source_path: srcPath,
            target_path: dstPath,
            moved_bytes: movedBytes,
            file_count: Number(meta.fileCount ?? 142),
            status: "active",
            reversible: true,
            before_state_json: JSON.stringify({
              folder_id: meta.folderId ?? "downloads",
              previous_path: srcPath,
            }),
            after_state_json: JSON.stringify({
              folder_id: meta.folderId ?? "downloads",
              current_path: dstPath,
            }),
            config_backup_path: null,
            note: "已通过 IKnownFolderManager::Redirect 完成迁移并通知 Shell。",
            created_at_ms: now,
            updated_at_ms: now,
            rolled_back_at_ms: null,
            can_rollback: true,
          });
          appendPreviewAudit(
            "known_folder_redirect",
            srcPath,
            `已知文件夹原生重定向至 ${dstPath}（跨盘转移 ${formatBytes(movedBytes)}）`,
            movedBytes,
          );
          return {
            plan_id: planId,
            recipe_kind: "known_folder_redirect",
            overall_status: "succeeded",
            steps: cached.plan.steps.map((s) => ({
              step_id: s.step_id,
              status: "succeeded",
              summary:
                s.kind === "redirect_known_folder"
                  ? `已切换 User Shell Folders 至 ${dstPath} 并发送 SHChangeNotify`
                  : s.kind === "migrate_data_verified"
                    ? `已完成 SHA-256 校验迁移（${formatBytes(movedBytes)}）`
                    : `已写入迁移台账 ${recordId}`,
            })),
            space_delta: {
              target_physical_delta: {
                bytes: movedBytes > 0 ? -movedBytes : 0,
                source: "known_folder_redirect",
                confidence: "high",
                note:
                  movedBytes > 0
                    ? "源盘实释来自跨盘迁移（目标盘同步增加对应占用，非全机净释放）"
                    : "仅改道模式，未迁移旧数据",
              },
              source_volume_free_delta: {
                bytes: movedBytes,
                source: "volume_free_space",
                confidence: "low",
              },
              dest_volume_free_delta:
                movedBytes > 0
                  ? {
                      bytes: -movedBytes,
                      source: "volume_free_space",
                      confidence: "low",
                    }
                  : null,
              cross_volume_moved_bytes: movedBytes,
              same_volume_staged_bytes: 0,
              pending_async_bytes: 0,
              internal_reclaimed_bytes: null,
            },
          };
        }

        if (cached.plan.recipe_kind === "config_aware_relocate") {
          const meta = cached.v17Meta ?? {};
          const movedBytes = Number(meta.bytes ?? 0);
          const srcPath = String(meta.sourcePath ?? "");
          const dstPath = String(meta.targetPath ?? "");
          const backupRel = String(meta.backupRel ?? "config_backups/preview.bak");
          const envVar = typeof meta.envVar === "string" ? meta.envVar : null;
          if (envVar && dstPath) {
            previewEnvValues.set(envVar, dstPath);
          }
          const recordId = `reloc-prev-cfg-${String(previewRelocationSeq++).padStart(3, "0")}`;
          const now = Date.now();
          previewRelocationRecords.unshift({
            record_id: recordId,
            relocation_kind: "config_relocate",
            adapter_id: String(meta.adapterId ?? "cfg:npm"),
            display_name: String(meta.displayName ?? "工具配置改道"),
            source_path: srcPath,
            target_path: dstPath,
            moved_bytes: movedBytes,
            file_count: Number(meta.fileCount ?? 320),
            status: "active",
            reversible: true,
            before_state_json: JSON.stringify({
              env_var: envVar,
              source_path: srcPath,
            }),
            after_state_json: JSON.stringify({
              env_var: envVar,
              target_path: dstPath,
            }),
            config_backup_path: backupRel,
            note: "已完成配置备份与原子替换，支持一键回滚。",
            created_at_ms: now,
            updated_at_ms: now,
            rolled_back_at_ms: null,
            can_rollback: true,
          });
          appendPreviewAudit(
            "config_relocate",
            srcPath || dstPath,
            `配置感知迁移至 ${dstPath}（config_backup=${backupRel}）`,
            movedBytes,
          );
          return {
            plan_id: planId,
            recipe_kind: "config_aware_relocate",
            overall_status: "succeeded",
            steps: cached.plan.steps.map((s) => ({
              step_id: s.step_id,
              status: "succeeded",
              summary:
                s.kind === "patch_tool_config"
                  ? `已备份原配置并原子改写指向 ${dstPath}`
                  : s.kind === "migrate_data_verified"
                    ? `已完成 SHA-256 数据校验复制（${formatBytes(movedBytes)}）`
                    : `已写入迁移台账 ${recordId}`,
              detail:
                s.kind === "patch_tool_config"
                  ? `config_backup=${backupRel}`
                  : undefined,
            })),
            space_delta: {
              target_physical_delta: {
                bytes: movedBytes > 0 ? -movedBytes : 0,
                source: "config_relocate",
                confidence: "high",
              },
              source_volume_free_delta: {
                bytes: movedBytes,
                source: "volume_free_space",
                confidence: "low",
              },
              dest_volume_free_delta:
                movedBytes > 0
                  ? {
                      bytes: -movedBytes,
                      source: "volume_free_space",
                      confidence: "low",
                    }
                  : null,
              cross_volume_moved_bytes: movedBytes,
              same_volume_staged_bytes: 0,
              pending_async_bytes: 0,
              internal_reclaimed_bytes: null,
            },
          };
        }

        if (cached.plan.recipe_kind === "im_cold_media_archive") {
          const meta = cached.v17Meta ?? {};
          const archiveBytes = Number(meta.archiveBytes ?? Math.round(2.4 * GIB));
          const targetDrive = String(meta.targetDrive ?? "D:");
          const batchId = `imarc-prev-wechat-${String(previewImBatchSeq++).padStart(3, "0")}`;
          const now = Date.now();
          const sourceRoot = String(
            meta.sourceRoot ??
              "C:\\Users\\Developer\\Documents\\WeChat Files\\wxid_***9a2f",
          );
          const archiveRoot = `${targetDrive}\\DiskPulseArchive\\wechat_v3\\a8f29c01\\${batchId}`;
          previewImEntriesByBatch.set(batchId, [
            {
              batch_id: batchId,
              rel_path: "FileStorage\\Video\\2025-07\\cold_clip.mp4",
              media_category: "video",
              orig_full_path: `${sourceRoot}\\FileStorage\\Video\\2025-07\\cold_clip.mp4`,
              archive_full_path: `${archiveRoot}\\FileStorage\\Video\\2025-07\\cold_clip.mp4`,
              file_size: archiveBytes,
              physical_bytes: archiveBytes,
              mtime_ms: now - 150 * DAY_MS,
              sha256:
                "c3f1a2b4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f80",
              status: "archived",
              error_note: null,
            },
          ]);
          previewImArchiveBatches.unshift({
            batch_id: batchId,
            app_kind: (meta.appKind as ImArchiveBatchDto["app_kind"]) ?? "wechat_v3",
            account_label: String(meta.accountLabel ?? "wxid_***9a2f"),
            source_root: sourceRoot,
            archive_root: archiveRoot,
            min_age_days: Number(meta.minAgeDays ?? 90),
            status: "completed",
            total_files: 1,
            archived_files: 1,
            restored_files: 0,
            failed_files: 0,
            archived_bytes: archiveBytes,
            manifest_path: `${archiveRoot}\\manifest.json`,
            created_at_ms: now,
            updated_at_ms: now,
            restorable_files: 1,
            restorable_bytes: archiveBytes,
            restore_skipped_conflict_files: 0,
            restore_failed_files: 0,
            can_restore: true,
          });
          appendPreviewAudit(
            "im_cold_archive",
            sourceRoot,
            `微信/QQ 冷媒体跨盘归档批次 ${batchId}（跨盘转移 ${formatBytes(archiveBytes)}）`,
            archiveBytes,
          );
          return {
            plan_id: planId,
            recipe_kind: "im_cold_media_archive",
            overall_status: "succeeded",
            steps: [
              {
                step_id: "archive-im-cold-media",
                status: "succeeded",
                summary: `已归档至 ${archiveRoot} 并生成 manifest.json`,
              },
              {
                step_id: "settle-and-audit",
                status: "succeeded",
                summary: `已写入批次台账 ${batchId} 与审计日志`,
              },
            ],
            space_delta: {
              target_physical_delta: {
                bytes: -archiveBytes,
                source: "im_cold_archive",
                confidence: "high",
                note: "跨盘归档已释放源盘，可在治理页按批次或单文件一键精确恢复",
              },
              source_volume_free_delta: {
                bytes: archiveBytes,
                source: "volume_free_space",
                confidence: "low",
              },
              dest_volume_free_delta: {
                bytes: -archiveBytes,
                source: "volume_free_space",
                confidence: "low",
              },
              cross_volume_moved_bytes: archiveBytes,
              same_volume_staged_bytes: 0,
              pending_async_bytes: 0,
              internal_reclaimed_bytes: null,
            },
          };
        }

        if (cached.plan.recipe_kind === "version_family_quarantine") {
          const isSameDrive = cached.quarantinePolicy === "force_same_drive";
          const receipts: StepReceipt[] = [];
          let moved = 0;
          for (const step of cached.plan.steps) {
            if (step.kind === "settle_and_audit" || !selected.has(step.step_id)) {
              continue;
            }
            const t = cached.targets.get(step.step_id);
            const b = t?.bytes ?? 0;
            moved += b;
            receipts.push({
              step_id: step.step_id,
              status: "succeeded",
              summary: isSameDrive
                ? `已同盘暂存旧版本 ${t?.identity ?? step.label}（暂存待清空）`
                : `已跨盘隔离旧版本 ${t?.identity ?? step.label}（实释 ${formatBytes(b)}）`,
            });
          }
          receipts.push({
            step_id: "settle-and-audit",
            status: "succeeded",
            summary: "已写入不可变审计日志（version_family_quarantine）",
          });
          appendPreviewAudit(
            "version_family_quarantine",
            "JetBrains / Electron 旧版本",
            `已隔离旧版本目录（${isSameDrive ? "同盘暂存" : `跨盘实释 ${formatBytes(moved)}`}）`,
            isSameDrive ? 0 : moved,
          );
          return {
            plan_id: planId,
            recipe_kind: "version_family_quarantine",
            overall_status: "succeeded",
            steps: receipts,
            space_delta: {
              target_physical_delta: {
                bytes: isSameDrive ? 0 : -moved,
                source: "quarantine_ledger",
                confidence: "high",
              },
              source_volume_free_delta: {
                bytes: isSameDrive ? 0 : moved,
                source: "volume_free_space",
                confidence: "low",
              },
              dest_volume_free_delta:
                !isSameDrive && moved > 0
                  ? {
                      bytes: -moved,
                      source: "volume_free_space",
                      confidence: "low",
                    }
                  : null,
              cross_volume_moved_bytes: isSameDrive ? 0 : moved,
              same_volume_staged_bytes: isSameDrive ? moved : 0,
              pending_async_bytes: 0,
              internal_reclaimed_bytes: null,
            },
          };
        }

        if (cached.plan.recipe_kind === "uninstall_residue_reclaim") {
          const isSameDrive = cached.quarantinePolicy === "force_same_drive";
          const sessionId =
            typeof cached.v17Meta?.sessionId === "string"
              ? cached.v17Meta.sessionId
              : "";
          const receipts: StepReceipt[] = [];
          let moved = 0;
          for (const step of cached.plan.steps) {
            if (step.kind === "settle_and_audit" || !selected.has(step.step_id)) {
              continue;
            }
            const t = cached.targets.get(step.step_id);
            const b = t?.bytes ?? 0;
            moved += b;
            receipts.push({
              step_id: step.step_id,
              status: "succeeded",
              summary: isSameDrive
                ? `已暂存卸载残留 ${t?.identity ?? step.label}（同盘暂存待清空）`
                : `已跨盘隔离卸载残留 ${t?.identity ?? step.label}（实释 ${formatBytes(b)}）`,
            });
          }
          const sessEntry = previewUninstallSessions.get(sessionId);
          if (sessEntry) {
            sessEntry.record.status = "reclaimed";
            sessEntry.record.reclaimed_bytes = isSameDrive ? 0 : moved;
            sessEntry.record.updated_at_ms = Date.now();
          }
          receipts.push({
            step_id: "settle-and-audit",
            status: "succeeded",
            summary: "已更新卸载会话台账并写入不可变审计日志（uninstall_residue_reclaim）",
          });
          appendPreviewAudit(
            "uninstall_residue_reclaim",
            sessEntry?.record.software_id ?? sessionId,
            `已隔离卸载残留（${isSameDrive ? "同盘暂存" : `跨盘实释 ${formatBytes(moved)}`}）`,
            isSameDrive ? 0 : moved,
          );
          return {
            plan_id: planId,
            recipe_kind: "uninstall_residue_reclaim",
            overall_status: "succeeded",
            steps: receipts,
            space_delta: {
              target_physical_delta: {
                bytes: isSameDrive ? 0 : -moved,
                source: "target_physical_probe",
                confidence: "high",
              },
              source_volume_free_delta: {
                bytes: isSameDrive ? 0 : moved,
                source: "volume_free_space",
                confidence: "low",
              },
              dest_volume_free_delta:
                !isSameDrive && moved > 0
                  ? {
                      bytes: -moved,
                      source: "volume_free_space",
                      confidence: "low",
                    }
                  : null,
              cross_volume_moved_bytes: isSameDrive ? 0 : moved,
              same_volume_staged_bytes: isSameDrive ? moved : 0,
              pending_async_bytes: 0,
              internal_reclaimed_bytes: null,
            },
          };
        }

        if (cached.plan.recipe_kind === "duplicate_quarantine") {
          const isSameDrive = cached.quarantinePolicy === "force_same_drive";
          const receipts: StepReceipt[] = [];
          let moved = 0;
          for (const step of cached.plan.steps) {
            if (step.kind === "settle_and_audit" || !selected.has(step.step_id)) {
              continue;
            }
            const t = cached.targets.get(step.step_id);
            const b = t?.bytes ?? 0;
            moved += b;
            receipts.push({
              step_id: step.step_id,
              status: "succeeded",
              summary: isSameDrive
                ? `已暂存重复副本 ${t?.identity ?? step.label}（主本已验活保留，同盘暂存待清空）`
                : `已跨盘隔离重复副本 ${t?.identity ?? step.label}（主本已验活保留，转移 ${formatBytes(b)}）`,
            });
          }
          receipts.push({
            step_id: "settle-and-audit",
            status: "succeeded",
            summary: "已完成对账并写入不可变审计日志（duplicate_quarantine）",
          });
          appendPreviewAudit(
            "duplicate_quarantine",
            String(cached.v17Meta?.discoveryId ?? cached.plan.volume),
            `已隔离重复文件副本（${isSameDrive ? "同盘暂存" : `跨盘转移 ${formatBytes(moved)}`}）`,
            isSameDrive ? 0 : moved,
          );
          return {
            plan_id: planId,
            recipe_kind: "duplicate_quarantine",
            overall_status: "succeeded",
            steps: receipts,
            space_delta: {
              target_physical_delta: {
                bytes: isSameDrive ? 0 : -moved,
                source: "target_physical_probe",
                confidence: "high",
              },
              source_volume_free_delta: {
                bytes: isSameDrive ? 0 : moved,
                source: "volume_free_space",
                confidence: "low",
              },
              dest_volume_free_delta:
                !isSameDrive && moved > 0
                  ? {
                      bytes: -moved,
                      source: "volume_free_space",
                      confidence: "low",
                    }
                  : null,
              cross_volume_moved_bytes: isSameDrive ? 0 : moved,
              same_volume_staged_bytes: isSameDrive ? moved : 0,
              pending_async_bytes: 0,
              internal_reclaimed_bytes: null,
            },
          };
        }

        if (cached.plan.recipe_kind === "custom_playbook") {
          const isSameDrive = cached.quarantinePolicy === "force_same_drive";
          const receipts: StepReceipt[] = [];
          let moved = 0;
          for (const step of cached.plan.steps) {
            if (step.kind === "settle_and_audit" || !selected.has(step.step_id)) {
              continue;
            }
            const t = cached.targets.get(step.step_id);
            const b = t?.bytes ?? 0;
            moved += b;
            receipts.push({
              step_id: step.step_id,
              status: "succeeded",
              summary: isSameDrive
                ? `已暂存剧本目标 ${t?.identity ?? step.label}（同盘暂存待清空）`
                : `已执行剧本步骤 ${t?.identity ?? step.label}（释放 ${formatBytes(b)}）`,
            });
          }
          receipts.push({
            step_id: "settle-and-audit",
            status: "succeeded",
            summary:
              "已结算自定义剧本空间变化并写入不可变审计日志（playbook_execute）",
          });
          appendPreviewAudit(
            "playbook_execute",
            String(cached.v17Meta?.playbookId ?? cached.plan.title),
            `已执行自定义剧本（${isSameDrive ? "同盘暂存" : `释放 ${formatBytes(moved)}`}）`,
            isSameDrive ? 0 : moved,
          );
          return {
            plan_id: planId,
            recipe_kind: "custom_playbook",
            overall_status: "succeeded",
            steps: receipts,
            space_delta: {
              target_physical_delta: {
                bytes: isSameDrive ? 0 : -moved,
                source: "target_physical_probe",
                confidence: "high",
              },
              source_volume_free_delta: {
                bytes: isSameDrive ? 0 : moved,
                source: "volume_free_space",
                confidence: "low",
              },
              dest_volume_free_delta:
                !isSameDrive && moved > 0
                  ? {
                      bytes: -moved,
                      source: "volume_free_space",
                      confidence: "low",
                    }
                  : null,
              cross_volume_moved_bytes: isSameDrive ? 0 : moved,
              same_volume_staged_bytes: isSameDrive ? moved : 0,
              pending_async_bytes: 0,
              internal_reclaimed_bytes: null,
            },
          };
        }

        if (cached.plan.recipe_kind === "msix_native_move") {
          const gateAReady = Boolean(cached.v17Meta?.gateAReady);
          const movedBytes = gateAReady ? Number(cached.v17Meta?.bytes ?? 0) : 0;
          appendPreviewAudit(
            "msix_native_move",
            String(cached.v17Meta?.packageName ?? "MSIX Store App"),
            gateAReady
              ? `MSIX 应用原生移动完成（跨盘转移 ${formatBytes(movedBytes)}）`
              : "Gate B 无包身份降级：已引导用户通过 ms-settings:appsfeatures 移动",
            movedBytes,
          );
          return {
            plan_id: planId,
            recipe_kind: "msix_native_move",
            overall_status: "succeeded",
            steps: cached.plan.steps.map((s) => ({
              step_id: s.step_id,
              status: "succeeded",
              summary: gateAReady
                ? "已完成 MSIX 包卷移动并写入迁移台账"
                : "已确认 Gate B 降级指引（未做破坏性操作）",
            })),
            space_delta: {
              target_physical_delta: {
                bytes: movedBytes > 0 ? -movedBytes : null,
                source: "msix_package_move",
                confidence: gateAReady ? "medium" : "low",
                note: gateAReady
                  ? "MSIX 应用包跨盘转移"
                  : "Gate B 仅指引降级态不输出假释放数",
              },
              source_volume_free_delta: {
                bytes: movedBytes > 0 ? movedBytes : null,
                source: "volume_free_space",
                confidence: "low",
              },
              dest_volume_free_delta:
                movedBytes > 0
                  ? {
                      bytes: -movedBytes,
                      source: "volume_free_space",
                      confidence: "low",
                    }
                  : null,
              cross_volume_moved_bytes: movedBytes,
              same_volume_staged_bytes: 0,
              pending_async_bytes: 0,
              internal_reclaimed_bytes: null,
            },
          };
        }

        const receipts: StepReceipt[] = [];
        let immediateReclaim = 0;
        let crossMoved = 0;
        let sameStaged = 0;
        let cancelled = false;
        const isSameDrive =
          cached.cleanMode === "quarantine" &&
          cached.quarantinePolicy === "force_same_drive";

        for (const step of cached.plan.steps) {
          if (step.kind === "settle_and_audit" || !selected.has(step.step_id)) {
            continue;
          }
          if (cancelled || previewCancelledTasks.has(taskId)) {
            cancelled = true;
            receipts.push({
              step_id: step.step_id,
              status: "skipped",
              summary: "任务已取消，已跳过此步骤",
              error_code: "skipped_cancelled",
            });
            continue;
          }
          const t = cached.targets.get(step.step_id);
          if (!t) continue;
          if (
            isPreviewPathIgnored(t.fullPath) ||
            findPreviewIgnoredDescendants(t.fullPath).length > 0
          ) {
            receipts.push({
              step_id: step.step_id,
              status: "failed",
              summary: `已拦截「${t.identity}」：目标或子路径位于忽略列表中`,
              error_code: "target_ignored_subtree",
            });
            continue;
          }
          if (cached.cleanMode === "direct_delete") {
            immediateReclaim += t.bytes;
          } else if (isSameDrive) {
            sameStaged += t.bytes;
          } else {
            immediateReclaim += t.bytes;
            crossMoved += t.bytes;
          }
          if (cached.plan.recipe_kind === "dormant_project_artifacts") {
            previewQuarantinedDormantPaths.add(
              normalizeIgnorePathKey(t.fullPath),
            );
          }
          receipts.push({
            step_id: step.step_id,
            status: "succeeded",
            summary: `${step.label} 完成（${formatBytes(t.bytes)}）`,
          });
        }
        if (
          cached.plan.recipe_kind === "dormant_project_artifacts" &&
          receipts.some((r) => r.status === "succeeded")
        ) {
          const volKey = cached.plan.volume;
          previewScanGeneration.set(
            volKey,
            (previewScanGeneration.get(volKey) ?? 1) + 1,
          );
        }
        receipts.push({
          step_id: "settle-and-audit",
          status: "succeeded",
          summary: "已完成结算并写入预览审计日志",
        });
        const anyFailed = receipts.some((r) => r.status === "failed");
        const anyOk = receipts.some(
          (r) => r.step_id !== "settle-and-audit" && r.status === "succeeded",
        );
        return {
          plan_id: planId,
          recipe_kind: cached.plan.recipe_kind,
          overall_status: cancelled
            ? "cancelled"
            : anyFailed
              ? anyOk
                ? "partial"
                : "failed"
              : "succeeded",
          steps: receipts,
          space_delta: {
            target_physical_delta: {
              bytes: immediateReclaim === 0 ? 0 : -immediateReclaim,
              source: "target_physical_probe",
              confidence: "high",
            },
            source_volume_free_delta: {
              bytes: immediateReclaim,
              source: "volume_free_space",
              confidence: "low",
              note: "预览模式模拟源卷可用空间对照变化",
            },
            dest_volume_free_delta:
              crossMoved > 0
                ? {
                    bytes: -crossMoved,
                    source: "volume_free_space",
                    confidence: "low",
                  }
                : null,
            cross_volume_moved_bytes: crossMoved,
            same_volume_staged_bytes: sameStaged,
            pending_async_bytes: 0,
            internal_reclaimed_bytes: null,
          },
        };
      } finally {
        previewActiveTasks.delete(taskId);
        previewCancelledTasks.delete(taskId);
        cached.state = "terminal";
      }
    },
    async getGovernanceOverview(volume?: string | null): Promise<GovernanceOverviewDto> {
      const vol = (volume ?? "C:").toUpperCase().replace(/\\+$/, "");
      const envList = buildPreviewEnvList(null);
      const jSum = computePreviewJunctionSummary();
      return {
        quarantine_summary: computePreviewQuarantineSummary(),
        junction_summary: jSum,
        interrupted_junction_count: jSum.interrupted_count,
        env_redirected_count: envList.redirected_count,
        env_total_count: envList.total_count,
        audit_summary: computePreviewAuditSummary(),
        available_target_drives: envList.available_target_drives,
        recommended_cross_drive_root: envList.available_target_drives[0]
          ? `${envList.available_target_drives[0].volume}\\.DiskPulseQuarantine`
          : null,
        same_drive_staging_root: `${vol}\\ProgramData\\DiskPulse\\Quarantine`,
        checked_at_ms: PREVIEW_NOW,
      };
    },
    async listQuarantineItems(
      params?: ListQuarantineItemsParams,
    ): Promise<QuarantineListDto> {
      const filtered = previewQuarantineItems.filter((it) => {
        if (params?.status && it.status !== params.status) return false;
        if (params?.location_mode && it.location_mode !== params.location_mode)
          return false;
        if (params?.expired_only && !(it.status === "active" && it.is_expired))
          return false;
        return true;
      });
      const expiredItems = previewQuarantineItems.filter(
        (it) => it.status === "active" && it.is_expired,
      );
      return {
        summary: computePreviewQuarantineSummary(),
        expired_reminder: {
          checked_at_ms: PREVIEW_NOW,
          total_expired_count: expiredItems.length,
          total_expired_bytes: expiredItems.reduce((s, i) => s + i.size_bytes, 0),
          same_drive_reclaimable_bytes: expiredItems
            .filter((i) => i.location_mode === "same_drive")
            .reduce((s, i) => s + i.size_bytes, 0),
          cross_drive_quarantine_bytes: expiredItems
            .filter((i) => i.location_mode === "cross_drive")
            .reduce((s, i) => s + i.size_bytes, 0),
          items: expiredItems.map((i) => ({
            id: i.id,
            orig_path: i.orig_path,
            staged_path: i.staged_path,
            location_mode: i.location_mode,
            size_bytes: i.size_bytes,
            moved_at: i.moved_at,
            expire_at: i.expire_at,
            status: i.status,
          })),
        },
        items: filtered,
        checked_at_ms: PREVIEW_NOW,
      };
    },
    async restoreQuarantineItem(id: string): Promise<QuarantineRestoreReportDto> {
      const idx = previewQuarantineItems.findIndex((i) => i.id === id);
      if (idx < 0) {
        throw new DesktopCommandError({
          code: "quarantine_item_not_found",
          message: `未找到隔离项 ${id}`,
        });
      }
      const cur = previewQuarantineItems[idx]!;
      const updated: QuarantineItemDto = {
        ...cur,
        status: "restored",
        is_expired: false,
        staged_pending_bytes: 0,
      };
      previewQuarantineItems = previewQuarantineItems.map((i) =>
        i.id === id ? updated : i,
      );
      const auditId = appendPreviewAudit(
        "quarantine_restore",
        cur.orig_path,
        `已从隔离区原位恢复「${cur.name}」`,
        0,
      );
      return {
        item: updated,
        restored_at_ms: Date.now(),
        audit_log_id: auditId,
      };
    },
    async restoreQuarantineBatch(
      ids: string[],
    ): Promise<BatchQuarantineRestoreReportDto> {
      const restored: QuarantineRestoreReportDto[] = [];
      const failed: PurgeFailureDto[] = [];
      for (const id of Array.from(new Set(ids))) {
        try {
          const rep = await this.restoreQuarantineItem(id);
          restored.push(rep);
        } catch (err: unknown) {
          const msg = err instanceof Error ? err.message : String(err);
          failed.push({
            id,
            orig_path: "",
            error_code: "restore_failed",
            message: msg,
          });
        }
      }
      return { restored, failed };
    },
    async purgeQuarantineItem(
      id: string,
      confirmed: boolean,
    ): Promise<PurgeItemReportDto> {
      if (!confirmed) {
        throw new DesktopCommandError({
          code: "purge_confirmation_required",
          message: "彻底清空隔离项必须经过用户显式确认",
        });
      }
      const cur = previewQuarantineItems.find((i) => i.id === id);
      if (!cur) {
        throw new DesktopCommandError({
          code: "quarantine_item_not_found",
          message: `未找到隔离项 ${id}`,
        });
      }
      const sourceReclaimed =
        cur.location_mode === "same_drive" ? cur.size_bytes : 0;
      const updated: QuarantineItemDto = {
        ...cur,
        status: "purged",
        is_expired: false,
        staged_pending_bytes: 0,
      };
      previewQuarantineItems = previewQuarantineItems.map((i) =>
        i.id === id ? updated : i,
      );
      const auditId = appendPreviewAudit(
        "quarantine_purge",
        cur.orig_path,
        cur.location_mode === "same_drive"
          ? `已手动清空同盘暂存项「${cur.name}」，原盘立即释放空间`
          : `已手动清空跨盘隔离项「${cur.name}」（原盘已在移入时实释，不重复计入）`,
        sourceReclaimed,
      );
      return {
        item: updated,
        purged_at_ms: Date.now(),
        source_volume_reclaimed_bytes: sourceReclaimed,
        quarantine_volume_freed_bytes: cur.size_bytes,
        already_missing_on_disk: false,
        audit_log_id: auditId,
      };
    },
    async purgeQuarantineBatch(
      mode: QuarantineBatchPurgeMode,
      confirmed: boolean,
    ): Promise<BatchPurgeReportDto> {
      if (!confirmed) {
        throw new DesktopCommandError({
          code: "purge_confirmation_required",
          message: "彻底清空隔离区必须经过用户显式确认",
        });
      }
      const targets = previewQuarantineItems.filter((i) =>
        mode === "expired"
          ? i.status === "active" && i.is_expired
          : i.status === "active",
      );
      const purged: PurgeItemReportDto[] = [];
      let totalSource = 0;
      let totalQuarantine = 0;
      for (const t of targets) {
        const rep = await this.purgeQuarantineItem(t.id, true);
        purged.push(rep);
        totalSource += rep.source_volume_reclaimed_bytes;
        totalQuarantine += rep.quarantine_volume_freed_bytes;
      }
      return {
        mode,
        checked_at_ms: Date.now(),
        purged,
        failed: [],
        total_source_volume_reclaimed_bytes: totalSource,
        total_quarantine_volume_freed_bytes: totalQuarantine,
      };
    },
    async purgeQuarantineSelected(
      ids: string[],
      confirmed: boolean,
    ): Promise<BatchPurgeReportDto> {
      if (!confirmed) {
        throw new DesktopCommandError({
          code: "purge_confirmation_required",
          message: "彻底清空隔离区必须经过用户显式确认",
        });
      }
      const purged: PurgeItemReportDto[] = [];
      const failed: PurgeFailureDto[] = [];
      let totalSource = 0;
      let totalQuarantine = 0;
      for (const id of Array.from(new Set(ids))) {
        try {
          const rep = await this.purgeQuarantineItem(id, true);
          purged.push(rep);
          totalSource += rep.source_volume_reclaimed_bytes;
          totalQuarantine += rep.quarantine_volume_freed_bytes;
        } catch (err: unknown) {
          const msg = err instanceof Error ? err.message : String(err);
          failed.push({
            id,
            orig_path: "",
            error_code: "purge_failed",
            message: msg,
          });
        }
      }
      return {
        mode: "selected",
        checked_at_ms: Date.now(),
        purged,
        failed,
        total_source_volume_reclaimed_bytes: totalSource,
        total_quarantine_volume_freed_bytes: totalQuarantine,
      };
    },
    async listJunctionEntries(
      params?: ListJunctionEntriesParams,
    ): Promise<JunctionListDto> {
      const items = previewJunctions.filter((j) => {
        if (params?.state_filter && j.state !== params.state_filter) return false;
        if (params?.interrupted_only && (j.state === "active" || j.state === "restored"))
          return false;
        return true;
      });
      const interruptedTasks: InterruptedJunctionTaskDto[] = previewJunctions
        .filter((j) => j.state !== "active" && j.state !== "restored")
        .map((j) => ({
          entry: {
            id: j.id,
            source_path: j.source_path,
            target_path: j.target_path,
            size_bytes: j.size_bytes,
            state: j.state,
            sha256_root: j.sha256_root,
            created_at: j.created_at,
            updated_at: j.updated_at,
          },
          disk_state: {
            source_exists: true,
            source_is_junction: false,
            source_junction_target: null,
            backup_exists: false,
            target_exists: false,
            staging_exists: true,
          },
          can_resume: true,
          can_rollback: true,
          recommended_action: "resume",
          reason: "SHA-256 校验已完成且暂存目录完整，可直接续跑完成切换或安全回滚清理暂存。",
        }));
      return {
        summary: computePreviewJunctionSummary(),
        interrupted_tasks: interruptedTasks,
        items,
      };
    },
    async recoverInterruptedJunction(
      id: string,
      strategy: RecoveryStrategy,
    ): Promise<JunctionRecoveryResultDto> {
      const cur = previewJunctions.find((j) => j.id === id);
      if (!cur) {
        throw new DesktopCommandError({
          code: "junction_ledger_not_found",
          message: `未找到搬家台账 ${id}`,
        });
      }
      const isResume = strategy === "resume" || strategy === "auto";
      const updated: JunctionEntryDto = isResume
        ? {
            ...cur,
            state: "active",
            health_status: "healthy",
            health_detail: null,
            updated_at: Date.now(),
          }
        : {
            ...cur,
            state: "restored",
            health_status: "restored",
            health_detail: null,
            updated_at: Date.now(),
          };
      previewJunctions = previewJunctions.map((j) =>
        j.id === id ? updated : j,
      );
      const auditId = appendPreviewAudit(
        isResume ? "junction_migrate" : "junction_rollback",
        cur.source_path,
        isResume
          ? `中断事务续跑完成：${cur.source_path} → ${cur.target_path}`
          : `中断事务已安全回滚并清理临时暂存目录`,
        isResume ? cur.size_bytes : 0,
      );
      return {
        outcome: isResume ? "resumed" : "rolled_back",
        entry: updated,
        summary: isResume
          ? "已续跑完成无损搬家（SHA-256 校验通过）"
          : "已从中断状态安全回滚至原目录并清理临时残留",
        audit_log_id: auditId,
        sha256_root: isResume ? (cur.sha256_root ?? null) : null,
        reclaimed_source_volume_bytes: isResume ? cur.size_bytes : 0,
      };
    },
    async restoreJunctionEntry(id: string): Promise<JunctionRestoreReportDto> {
      const cur = previewJunctions.find((j) => j.id === id);
      if (!cur) {
        throw new DesktopCommandError({
          code: "junction_ledger_not_found",
          message: `未找到搬家台账 ${id}`,
        });
      }
      const updated: JunctionEntryDto = {
        ...cur,
        state: "restored",
        health_status: "restored",
        health_detail: null,
        updated_at: Date.now(),
      };
      previewJunctions = previewJunctions.map((j) =>
        j.id === id ? updated : j,
      );
      const auditId = appendPreviewAudit(
        "junction_restore",
        cur.source_path,
        `一键迁回完成：${cur.target_path} → ${cur.source_path}（SHA-256 校验通过，已移除 Junction）`,
        0,
      );
      return {
        entry: updated,
        file_count: 148,
        dir_count: 16,
        logical_bytes: cur.size_bytes,
        sha256_root:
          cur.sha256_root ??
          "a94f81c2e70d3b6591a0c4e8f21b3d7a5e6c9012f48b7a6c5d4e3f2a1b0c9d8e",
        was_cross_volume: true,
        restored_at_ms: Date.now(),
        audit_log_id: auditId,
      };
    },
    async listEnvRedirects(
      preferredTargetDrive?: string | null,
    ): Promise<EnvRedirectListDto> {
      return buildPreviewEnvList(preferredTargetDrive);
    },
    async applyEnvRedirect(
      params: ApplyEnvRedirectParams,
    ): Promise<EnvRedirectApplyResultDto> {
      const prev = previewEnvValues.get(params.env_var) ?? null;
      previewEnvValues.set(params.env_var, params.target_dir);
      appendPreviewAudit(
        "env_redirect",
        params.env_var,
        `写入 HKCU\\Environment\\${params.env_var} = ${params.target_dir} 并广播 WM_SETTINGCHANGE`,
        0,
      );
      return {
        env_var: params.env_var,
        target_dir: params.target_dir,
        previous_value: prev,
        migration_mode: params.migration_mode ?? "redirect_only",
        migrated_files: 0,
        migrated_bytes: 0,
        sha256_root: null,
        reclaimed_bytes: 0,
        source_removed: false,
        broadcast_delivered: true,
        broadcast_warning: null,
        warnings: [],
      };
    },
    async applyEnvRedirectsBatch(
      items: BatchEnvRedirectItemInput[],
      migrationMode: EnvMigrationMode,
    ): Promise<BatchEnvRedirectResultDto> {
      const results: BatchEnvRedirectItemResultDto[] = [];
      let succeeded = 0;
      let failed = 0;
      let totalMigrated = 0;
      let totalReclaimed = 0;
      for (const it of items) {
        try {
          const rep = await this.applyEnvRedirect({
            env_var: it.env_var,
            target_dir: it.target_dir,
            source_dir: it.source_dir ?? null,
            migration_mode: migrationMode,
          });
          succeeded += 1;
          totalMigrated += rep.migrated_bytes;
          totalReclaimed += rep.reclaimed_bytes;
          results.push({
            env_var: rep.env_var,
            target_dir: rep.target_dir,
            success: true,
            effective_migration_mode: rep.migration_mode,
            migrated_files: rep.migrated_files,
            migrated_bytes: rep.migrated_bytes,
            reclaimed_bytes: rep.reclaimed_bytes,
            source_removed: rep.source_removed,
            error_code: null,
            error_message: null,
            warnings: rep.warnings,
          });
        } catch (err: unknown) {
          failed += 1;
          const msg = err instanceof Error ? err.message : String(err);
          results.push({
            env_var: it.env_var,
            target_dir: it.target_dir,
            success: false,
            effective_migration_mode: migrationMode,
            migrated_files: 0,
            migrated_bytes: 0,
            reclaimed_bytes: 0,
            source_removed: false,
            error_code: "env_redirect_failed",
            error_message: msg,
            warnings: [],
          });
        }
      }
      return {
        succeeded_count: succeeded,
        failed_count: failed,
        total_migrated_bytes: totalMigrated,
        total_reclaimed_bytes: totalReclaimed,
        broadcast_delivered: succeeded > 0,
        broadcast_warning: null,
        results,
      };
    },
    async revertEnvRedirect(envVar: string): Promise<EnvRedirectRevertResultDto> {
      const existed = previewEnvValues.delete(envVar);
      appendPreviewAudit(
        "env_redirect",
        envVar,
        `已移除 HKCU\\Environment\\${envVar} 自定义配置并广播 WM_SETTINGCHANGE`,
        0,
      );
      return {
        env_var: envVar,
        deleted_value: existed,
        restored_value: null,
        broadcast_delivered: true,
        broadcast_warning: null,
      };
    },
    async listAuditLogs(params?: ListAuditLogsParams): Promise<AuditLogListDto> {
      const q = params?.target_contains?.trim().toLowerCase() ?? "";
      const filtered = previewAuditLogs.filter((l) => {
        if (
          params?.action_type &&
          params.action_type !== "all" &&
          l.action_type !== params.action_type
        ) {
          return false;
        }
        if (typeof params?.success === "boolean" && l.success !== params.success) {
          return false;
        }
        if (q && !l.target.toLowerCase().includes(q) && !l.detail.toLowerCase().includes(q)) {
          return false;
        }
        return true;
      });
      const offset = Math.max(0, params?.offset ?? 0);
      const limit = Math.max(1, params?.limit ?? 100);
      const pageItems = filtered.slice(offset, offset + limit);
      return {
        summary: computePreviewAuditSummary(),
        total_count: previewAuditLogs.length,
        filtered_count: filtered.length,
        has_more: offset + pageItems.length < filtered.length,
        items: pageItems,
      };
    },
    async getSoftwareAggregation(
      params: SoftwareAggregationParams,
    ): Promise<SoftwareAggregationResponse> {
      const vol = params.volume.toUpperCase().replace(/\\+$/, "");
      const summary = scannedSummaries.get(vol);
      if (!summary) {
        throw new DesktopCommandError({
          code: "not_scanned",
          message: `卷 ${vol} 尚未在当前会话扫描，请先执行扫描后再按软件聚合占用`,
        });
      }

      const rawGroups: SoftwareUsageGroupDto[] =
        vol === "C:"
          ? [
              {
                software_id: "win32:wsl2",
                display_name: "WSL2 (Windows Subsystem for Linux)",
                publisher: "Microsoft",
                category: "dev",
                is_installed: true,
                install_kind: "win32",
                total_bytes: 34 * GIB,
                install_bytes: 0,
                safe_bytes: 0,
                command_bytes: 34 * GIB,
                migrate_bytes: 0,
                forbidden_bytes: 0,
                unknown_bytes: 0,
                entry_count: 1,
                entries: [
                  {
                    path_hash: "91cd44a0b82e1099",
                    name: "ext4.vhdx",
                    full_path:
                      "C:\\Users\\Developer\\AppData\\Local\\Packages\\CanonicalGroupLimited.Ubuntu\\LocalState\\ext4.vhdx",
                    is_dir: false,
                    allocated_bytes: 34 * GIB,
                    effective_bytes: 34 * GIB,
                    role: "command_target",
                    risk_state: "command",
                    identity: "WSL2 Ubuntu 虚拟磁盘",
                    origin_kind: "yaml_rule",
                    action_labels: ["virtdisk.dll 原生压缩", "wsl --manage 原生迁移"],
                    is_nested_under_sibling: false,
                  },
                ],
              },
              {
                software_id: "win32:ollama",
                display_name: "Ollama",
                publisher: "Ollama",
                category: "ai",
                is_installed: true,
                install_kind: "win32",
                total_bytes: Math.round(28.4 * GIB),
                install_bytes: 0,
                safe_bytes: 0,
                command_bytes: 0,
                migrate_bytes: Math.round(28.4 * GIB),
                forbidden_bytes: 0,
                unknown_bytes: 0,
                entry_count: 1,
                entries: [
                  {
                    path_hash: "8f3a12c09d4e5510",
                    name: "models",
                    full_path: "C:\\Users\\Developer\\.ollama\\models",
                    is_dir: true,
                    allocated_bytes: Math.round(28.4 * GIB),
                    effective_bytes: Math.round(28.4 * GIB),
                    role: "data_migrate",
                    risk_state: "migrate",
                    identity: "Ollama 本地模型权重",
                    origin_kind: "yaml_rule",
                    action_labels: ["配置 OLLAMA_MODELS 引流", "事务性无损搬家"],
                    is_nested_under_sibling: false,
                  },
                ],
              },
              {
                software_id: "win32:wechat",
                display_name: "微信",
                publisher: "Tencent",
                category: "social",
                is_installed: true,
                install_kind: "win32",
                total_bytes: 24 * GIB,
                install_bytes: 0,
                safe_bytes: 3 * GIB,
                command_bytes: 0,
                migrate_bytes: 21 * GIB,
                forbidden_bytes: 0,
                unknown_bytes: 0,
                entry_count: 2,
                entries: [
                  {
                    path_hash: "3c1122aa44bb5501",
                    name: "WeChat Files",
                    full_path: "C:\\Users\\Developer\\Documents\\WeChat Files",
                    is_dir: true,
                    allocated_bytes: 24 * GIB,
                    effective_bytes: 21 * GIB,
                    role: "data_migrate",
                    risk_state: "migrate",
                    identity: "微信个人聊天数据与文件主目录",
                    origin_kind: "yaml_rule",
                    action_labels: ["微信内置存储迁移指引", "事务性无损搬家"],
                    is_nested_under_sibling: false,
                  },
                  {
                    path_hash: "3c1122aa44bb5502",
                    name: "Cache",
                    full_path:
                      "C:\\Users\\Developer\\Documents\\WeChat Files\\wxid_dev\\FileStorage\\Cache",
                    is_dir: true,
                    allocated_bytes: 3 * GIB,
                    effective_bytes: 3 * GIB,
                    role: "cache_safe",
                    risk_state: "safe",
                    identity: "微信本地图片缓存与临时文件",
                    origin_kind: "yaml_rule",
                    action_labels: ["移入隔离区"],
                    is_nested_under_sibling: true,
                  },
                ],
              },
              {
                software_id: "rule:windows-core",
                display_name: "Windows 核心系统组件",
                publisher: "Microsoft",
                category: "system",
                is_installed: true,
                install_kind: "system",
                total_bytes: 18 * GIB,
                install_bytes: 0,
                safe_bytes: 0,
                command_bytes: 0,
                migrate_bytes: 0,
                forbidden_bytes: 18 * GIB,
                unknown_bytes: 0,
                entry_count: 1,
                entries: [
                  {
                    path_hash: "1000000000000101",
                    name: "WinSxS",
                    full_path: "C:\\Windows\\WinSxS",
                    is_dir: true,
                    allocated_bytes: 18 * GIB,
                    effective_bytes: 18 * GIB,
                    role: "protected",
                    risk_state: "forbidden",
                    identity: "Windows WinSxS 组件存储",
                    origin_kind: "yaml_rule",
                    action_labels: [],
                    is_nested_under_sibling: false,
                  },
                ],
              },
              {
                software_id: "rule:uv",
                display_name: "uv (Python)",
                publisher: "Astral",
                category: "ai",
                is_installed: true,
                install_kind: "rule_only",
                total_bytes: Math.round(11.6 * GIB),
                install_bytes: 0,
                safe_bytes: Math.round(11.6 * GIB),
                command_bytes: 0,
                migrate_bytes: 0,
                forbidden_bytes: 0,
                unknown_bytes: 0,
                entry_count: 1,
                entries: [
                  {
                    path_hash: "4b120e8891a2c304",
                    name: "uv\\cache",
                    full_path: "C:\\Users\\Developer\\AppData\\Local\\uv\\cache",
                    is_dir: true,
                    allocated_bytes: Math.round(11.6 * GIB),
                    effective_bytes: Math.round(11.6 * GIB),
                    role: "cache_safe",
                    risk_state: "safe",
                    identity: "Python uv / uvx 包缓存",
                    origin_kind: "yaml_rule",
                    action_labels: ["移入隔离区", "设置 UV_CACHE_DIR 源头引流"],
                    is_nested_under_sibling: false,
                  },
                ],
              },
              {
                software_id: "win32:cursor",
                display_name: "Cursor",
                publisher: "Anysphere",
                category: "ai",
                is_installed: true,
                install_kind: "win32",
                total_bytes: Math.round(1.2 * GIB) + Math.round(8.9 * GIB),
                install_bytes: Math.round(1.2 * GIB),
                safe_bytes: Math.round(8.9 * GIB),
                command_bytes: 0,
                migrate_bytes: 0,
                forbidden_bytes: 0,
                unknown_bytes: 0,
                entry_count: 2,
                entries: [
                  {
                    path_hash: "7d9922bb33cc4455",
                    name: "Cursor\\Cache",
                    full_path: "C:\\Users\\Developer\\AppData\\Roaming\\Cursor\\Cache",
                    is_dir: true,
                    allocated_bytes: Math.round(8.9 * GIB),
                    effective_bytes: Math.round(8.9 * GIB),
                    role: "cache_safe",
                    risk_state: "safe",
                    identity: "Cursor Electron 渲染与代码缓存",
                    origin_kind: "structural_fingerprint",
                    action_labels: ["移入隔离区"],
                    is_nested_under_sibling: false,
                  },
                  {
                    path_hash: "7d9922bb33cc4456",
                    name: "Cursor",
                    full_path: "C:\\Users\\Developer\\AppData\\Local\\Programs\\cursor",
                    is_dir: true,
                    allocated_bytes: Math.round(1.2 * GIB),
                    effective_bytes: Math.round(1.2 * GIB),
                    role: "install_body",
                    risk_state: "unknown",
                    identity: "Cursor 安装目录",
                    origin_kind: "installed_software",
                    action_labels: [],
                    is_nested_under_sibling: false,
                  },
                ],
              },
              {
                software_id: "orphan:adobe-premiere",
                display_name: "疑似已卸载软件残留 (Adobe Premiere)",
                publisher: null,
                category: "orphan",
                is_installed: false,
                install_kind: "rule_only",
                total_bytes: Math.round(6.4 * GIB),
                install_bytes: 0,
                safe_bytes: Math.round(6.4 * GIB),
                command_bytes: 0,
                migrate_bytes: 0,
                forbidden_bytes: 0,
                unknown_bytes: 0,
                entry_count: 1,
                entries: [
                  {
                    path_hash: "5c7711aa22bb3344",
                    name: "Media Cache Files",
                    full_path:
                      "C:\\Users\\Developer\\AppData\\Local\\Adobe\\Common\\Media Cache Files",
                    is_dir: true,
                    allocated_bytes: Math.round(6.4 * GIB),
                    effective_bytes: Math.round(6.4 * GIB),
                    role: "cache_safe",
                    risk_state: "safe",
                    identity: "疑似已卸载软件残留 (Adobe Premiere)",
                    origin_kind: "orphan_leftover",
                    action_labels: ["移入隔离区观察"],
                    is_nested_under_sibling: false,
                  },
                ],
              },
              {
                software_id: "win32:open-agent-sandbox",
                display_name: "Open Agent Sandbox",
                publisher: "Open Agent Labs",
                category: "dev",
                is_installed: true,
                install_kind: "win32",
                total_bytes: Math.round(5.8 * GIB),
                install_bytes: 0,
                safe_bytes: 0,
                command_bytes: 0,
                migrate_bytes: 0,
                forbidden_bytes: 0,
                unknown_bytes: Math.round(5.8 * GIB),
                entry_count: 1,
                entries: [
                  {
                    path_hash: "6a8800ff1290cafe",
                    name: "open-agent-sandbox\\blobs",
                    full_path:
                      "C:\\Users\\Developer\\AppData\\Local\\open-agent-sandbox\\blobs",
                    is_dir: true,
                    allocated_bytes: Math.round(5.8 * GIB),
                    effective_bytes: Math.round(5.8 * GIB),
                    role: "attributed_data",
                    risk_state: "unknown",
                    identity: "Open Agent Sandbox 关联数据目录",
                    origin_kind: "installed_software",
                    action_labels: [],
                    is_nested_under_sibling: false,
                  },
                ],
              },
            ]
          : [
              {
                software_id: "win32:docker-desktop",
                display_name: "Docker Desktop",
                publisher: "Docker Inc.",
                category: "dev",
                is_installed: true,
                install_kind: "win32",
                total_bytes: 38 * GIB,
                install_bytes: 0,
                safe_bytes: 0,
                command_bytes: 38 * GIB,
                migrate_bytes: 0,
                forbidden_bytes: 0,
                unknown_bytes: 0,
                entry_count: 1,
                entries: [
                  {
                    path_hash: "2000000000000010",
                    name: "WSL",
                    full_path: "D:\\WSL",
                    is_dir: true,
                    allocated_bytes: 38 * GIB,
                    effective_bytes: 38 * GIB,
                    role: "command_target",
                    risk_state: "command",
                    identity: "Docker Desktop WSL2 虚拟磁盘目录",
                    origin_kind: "yaml_rule",
                    action_labels: ["virtdisk.dll 原生压缩"],
                    is_nested_under_sibling: false,
                  },
                ],
              },
            ];

      const normalizedGroups: SoftwareUsageGroupDto[] = rawGroups.map((g) => {
        let ignoredBytes = g.ignored_bytes ?? 0;
        let installBytes = 0;
        let safeBytes = 0;
        let commandBytes = 0;
        let migrateBytes = 0;
        let forbiddenBytes = 0;
        let unknownBytes = 0;

        const entries = g.entries.map((entry) => {
          const isIgnored =
            Boolean(entry.is_ignored) || isPreviewPathIgnored(entry.full_path);
          if (isIgnored) {
            ignoredBytes += entry.effective_bytes;
          } else {
            switch (entry.role) {
              case "install_body":
                installBytes += entry.effective_bytes;
                break;
              case "cache_safe":
                safeBytes += entry.effective_bytes;
                break;
              case "command_target":
                commandBytes += entry.effective_bytes;
                break;
              case "data_migrate":
                migrateBytes += entry.effective_bytes;
                break;
              case "protected":
                forbiddenBytes += entry.effective_bytes;
                break;
              case "attributed_data":
                unknownBytes += entry.effective_bytes;
                break;
            }
          }
          return { ...entry, is_ignored: isIgnored };
        });

        const totalBytes =
          installBytes +
          safeBytes +
          commandBytes +
          migrateBytes +
          forbiddenBytes +
          unknownBytes;

        const nextGroup: SoftwareUsageGroupDto = {
          ...g,
          total_bytes: totalBytes,
          ignored_bytes: ignoredBytes,
          install_bytes: installBytes,
          safe_bytes: safeBytes,
          command_bytes: commandBytes,
          migrate_bytes: migrateBytes,
          forbidden_bytes: forbiddenBytes,
          unknown_bytes: unknownBytes,
          estimated_reclaim: g.estimated_reclaim ?? null,
          entries,
        };
        nextGroup.recommended_plan_hint = deriveRecommendedPlanHint(nextGroup);
        return nextGroup;
      });

      const includeSystem = params.include_system ?? true;
      const minTotal = params.min_total_bytes ?? 1_048_576;
      const queryLower = params.query?.trim().toLowerCase() ?? "";
      const sortBy: SoftwareSortBy = params.sort_by ?? "total_desc";

      const eligible = normalizedGroups.filter((g) => {
        if (!includeSystem && g.category === "system") return false;
        if (g.total_bytes < minTotal) return false;
        if (queryLower) {
          const hit =
            g.display_name.toLowerCase().includes(queryLower) ||
            (g.publisher?.toLowerCase().includes(queryLower) ?? false) ||
            g.entries.some(
              (e) =>
                e.full_path.toLowerCase().includes(queryLower) ||
                e.identity.toLowerCase().includes(queryLower),
            );
          if (!hit) return false;
        }
        return true;
      });

      const summaryMap = new Map<RuleCategory, SoftwareCategorySummaryDto>(
        RULE_CATEGORY_ORDER.map((cat) => [
          cat,
          {
            category: cat,
            label: RULE_CATEGORY_LABELS[cat],
            software_count: 0,
            total_bytes: 0,
            safe_bytes: 0,
            command_bytes: 0,
            migrate_bytes: 0,
          },
        ]),
      );
      for (const g of eligible) {
        const s = summaryMap.get(g.category);
        if (s) {
          s.software_count += 1;
          s.total_bytes += g.total_bytes;
          s.safe_bytes += g.safe_bytes;
          s.command_bytes += g.command_bytes;
          s.migrate_bytes += g.migrate_bytes;
        }
      }
      const categorySummaries = RULE_CATEGORY_ORDER.map(
        (cat) => summaryMap.get(cat)!,
      );

      const items = (
        params.category
          ? eligible.filter((g) => g.category === params.category)
          : [...eligible]
      ).sort((a, b) => {
        if (sortBy === "reclaimable_desc") {
          const d =
            b.safe_bytes + b.command_bytes - (a.safe_bytes + a.command_bytes);
          if (d !== 0) return d;
        } else if (sortBy === "safe_cache_desc") {
          const d = b.safe_bytes - a.safe_bytes;
          if (d !== 0) return d;
        } else if (sortBy === "estimated_reclaim_desc") {
          const aMin = a.estimated_reclaim?.min_bytes ?? null;
          const bMin = b.estimated_reclaim?.min_bytes ?? null;
          if (aMin === null && bMin !== null) return 1;
          if (aMin !== null && bMin === null) return -1;
          if (aMin !== null && bMin !== null && bMin !== aMin) return bMin - aMin;
        } else if (sortBy === "migrate_desc") {
          const d = b.migrate_bytes - a.migrate_bytes;
          if (d !== 0) return d;
        } else if (sortBy === "name_asc") {
          const d = a.display_name
            .toLowerCase()
            .localeCompare(b.display_name.toLowerCase());
          if (d !== 0) return d;
        } else {
          const d = b.total_bytes - a.total_bytes;
          if (d !== 0) return d;
        }
        return b.total_bytes - a.total_bytes;
      });

      const aggregatedTotal = items.reduce((acc, g) => acc + g.total_bytes, 0);
      const totalSafe = items.reduce((acc, g) => acc + g.safe_bytes, 0);
      const totalCommand = items.reduce((acc, g) => acc + g.command_bytes, 0);
      const totalMigrate = items.reduce((acc, g) => acc + g.migrate_bytes, 0);

      return {
        volume: vol,
        total_software_count: items.length,
        aggregated_total_bytes: aggregatedTotal,
        total_safe_bytes: totalSafe,
        total_command_bytes: totalCommand,
        total_migrate_bytes: totalMigrate,
        unattributed_bytes: Math.max(0, summary.file_allocated - aggregatedTotal),
        category_summaries: categorySummaries,
        items,
      };
    },
    async listIgnoredPaths(): Promise<IgnoredPathEntryDto[]> {
      return [...previewIgnoredPaths].sort(
        (a, b) =>
          b.created_at_ms - a.created_at_ms ||
          a.normalized_path.localeCompare(b.normalized_path),
      );
    },
    async addIgnoredPath(
      path: string,
      note?: string | null,
    ): Promise<IgnoredPathEntryDto> {
      const trimmed = path.trim();
      if (!trimmed || isPureDriveRoot(trimmed)) {
        throw new DesktopCommandError({
          code: "invalid_request",
          message: "不支持忽略空路径或整个磁盘根目录",
        });
      }
      const norm = normalizeIgnorePathKey(trimmed);
      const vol = `${norm[0]?.toUpperCase() ?? "C"}:`;
      const display = trimmed.replace(/\//g, "\\").replace(/\\+$/, "");
      const entry: IgnoredPathEntryDto = {
        normalized_path: norm,
        display_path: display,
        volume: vol,
        note: note?.trim() ? note.trim() : null,
        created_at_ms: Date.now(),
      };
      const idx = previewIgnoredPaths.findIndex((e) => e.normalized_path === norm);
      if (idx >= 0) {
        previewIgnoredPaths[idx] = entry;
      } else {
        previewIgnoredPaths.push(entry);
      }
      return entry;
    },
    async removeIgnoredPath(path: string): Promise<boolean> {
      const norm = normalizeIgnorePathKey(path);
      const idx = previewIgnoredPaths.findIndex((e) => e.normalized_path === norm);
      if (idx < 0) return false;
      previewIgnoredPaths.splice(idx, 1);
      return true;
    },
    async listUserRules(): Promise<UserRuleListDto> {
      return {
        rules_dir: DEFAULT_PREVIEW_BOOTSTRAP.user_rules_dir,
        data_dir: DEFAULT_PREVIEW_BOOTSTRAP.data_dir.root,
        builtin_rule_count: DEFAULT_PREVIEW_BOOTSTRAP.builtin_rule_count,
        user_rule_count: previewUserRules.length,
        items: previewUserRules.map((item) => ({ ...item })),
        parse_warnings: [],
      };
    },
    async deleteUserRule(ruleId: string): Promise<UserRuleMutationResultDto> {
      const idx = previewUserRules.findIndex((r) => r.rule_id === ruleId);
      if (idx < 0) {
        throw new DesktopCommandError({
          code: "user_rule_not_found",
          message: `未在个人规则目录中找到规则 '${ruleId}'`,
        });
      }
      const removed = previewUserRules.splice(idx, 1)[0];
      if (!removed) {
        throw new DesktopCommandError({
          code: "user_rule_not_found",
          message: `未在个人规则目录中找到规则 '${ruleId}'`,
        });
      }
      return {
        deleted_rule_id: removed.rule_id,
        file_path: removed.file_path,
        file_removed: true,
        remaining_rules_in_file: 0,
        builtin_rule_count: DEFAULT_PREVIEW_BOOTSTRAP.builtin_rule_count,
        user_rule_count: previewUserRules.length,
      };
    },
    async openDataDir(_target: DataDirOpenTarget): Promise<void> {
      // Browser preview no-op
    },
    async getLargeFiles(params: LargeFilesParams): Promise<LargeFilesResponse> {
      const vol = params.volume.toUpperCase().replace(/\\+$/, "");
      if (!scannedSummaries.get(vol)) {
        throw new DesktopCommandError({
          code: "not_scanned",
          message: `卷 ${vol} 尚未在当前会话扫描，请先执行扫描后再查看全盘大文件 Top N`,
        });
      }
      const minBytes = params.min_bytes ?? DEFAULT_PREVIEW_LARGE_MIN_BYTES;
      const limit = Math.max(1, Math.min(500, params.limit ?? 100));
      const group = params.extension_group ?? "all";
      const customExts = (params.extensions ?? [])
        .map((e) => e.trim().replace(/^\.+/, "").toLowerCase())
        .filter(Boolean)
        .map((e) => `.${e}`);
      const q = (params.query ?? "").trim().toLowerCase();

      const matched = (PREVIEW_LARGE_FILES[vol] ?? []).filter((item) => {
        if (item.allocated_bytes < minBytes) return false;
        if (group !== "all") {
          const allowed = PREVIEW_LARGE_FILE_GROUP_EXTS[group];
          if (!allowed.includes(item.extension.toLowerCase())) return false;
        }
        if (
          customExts.length > 0 &&
          !customExts.includes(item.extension.toLowerCase())
        ) {
          return false;
        }
        if (q) {
          const hay = [
            item.name,
            item.full_path,
            item.identity ?? "",
            item.attributed_software?.display_name ?? "",
          ]
            .join(" ")
            .toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });

      const sortBy = params.sort_by ?? "size_desc";
      matched.sort((a, b) => {
        if (sortBy === "mtime_desc") {
          return (
            b.modified_time_ms - a.modified_time_ms ||
            b.allocated_bytes - a.allocated_bytes ||
            a.full_path.toLowerCase().localeCompare(b.full_path.toLowerCase())
          );
        }
        if (sortBy === "mtime_asc") {
          const aMissing = a.modified_time_ms <= 0 ? 1 : 0;
          const bMissing = b.modified_time_ms <= 0 ? 1 : 0;
          return (
            aMissing - bMissing ||
            a.modified_time_ms - b.modified_time_ms ||
            b.allocated_bytes - a.allocated_bytes ||
            a.full_path.toLowerCase().localeCompare(b.full_path.toLowerCase())
          );
        }
        if (sortBy === "name_asc") {
          return (
            a.name.toLowerCase().localeCompare(b.name.toLowerCase()) ||
            b.allocated_bytes - a.allocated_bytes ||
            a.full_path.toLowerCase().localeCompare(b.full_path.toLowerCase())
          );
        }
        return (
          b.allocated_bytes - a.allocated_bytes ||
          a.full_path.toLowerCase().localeCompare(b.full_path.toLowerCase())
        );
      });

      const totalMatchedBytes = matched.reduce(
        (sum, item) => sum + item.allocated_bytes,
        0,
      );

      return {
        volume: vol,
        min_bytes: minBytes,
        total_matched_count: matched.length,
        total_matched_bytes: totalMatchedBytes,
        items: matched.slice(0, limit).map((item) => ({
          ...item,
          is_ignored: isPreviewPathIgnored(item.full_path),
        })),
      };
    },
    async openInExplorer(path: string): Promise<void> {
      if (!path.trim()) {
        throw new DesktopCommandError({
          code: "invalid_request",
          message: "请提供需要打开的本地路径",
        });
      }
    },
    async gracefulCloseLockingProcess(params) {
      if (params.pid <= 4) {
        return {
          outcome: "blocked",
          pid: params.pid,
          app_name: `PID ${params.pid}`,
          message: "Windows 内核/系统保留进程受保护，不可由工具关闭",
          remaining_locking_processes: [],
        };
      }
      return {
        outcome: "exited",
        pid: params.pid,
        app_name: "Cursor.exe",
        message: `已向 Cursor.exe (PID ${params.pid}) 发送正常关闭请求，进程已安全退出（预览模拟）。`,
        remaining_locking_processes: [],
      };
    },
    async gracefulCloseLockingProcessesBatch(params) {
      let exited_count = 0;
      let blocked_count = 0;
      const results = params.targets.map((t) => {
        if (t.pid <= 4) {
          blocked_count += 1;
          return {
            pid: t.pid,
            app_name: `PID ${t.pid}`,
            outcome: "blocked" as const,
            message: "Windows 内核/系统保留进程受保护，不可由工具关闭",
          };
        }
        exited_count += 1;
        return {
          pid: t.pid,
          app_name: `App-${t.pid}.exe`,
          outcome: "exited" as const,
          message: `已向 App-${t.pid}.exe (PID ${t.pid}) 发送正常关闭请求，进程已安全退出（预览模拟）。`,
        };
      });
      return {
        exited_count,
        still_running_count: 0,
        no_window_count: 0,
        blocked_count,
        results,
        remaining_locking_processes: [],
        summary: `批量温和关闭完成：已安全退出 ${exited_count} 个${blocked_count > 0 ? `，安全策略拦截 ${blocked_count} 个` : ""}；目标路径已解除全部进程占用（预览模拟）。`,
      };
    },
    async sendDesktopNotification(_request) {
      return Boolean(previewPrefs.desktop_notifications_enabled);
    },
    async openWindowsAppsSettings() {
      // Browser preview no-op (real Tauri backend invokes ShellExecuteW("ms-settings:appsfeatures")).
    },
    async getSoftwareIcons(_volume, softwareIds) {
      // Tiny valid 1×1 PNG Data URL for preview mode demonstration on the first installed ID.
      const samplePng =
        "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
      const out: Record<string, string> = {};
      for (const id of softwareIds.slice(0, 40)) {
        if (id.startsWith("win32:")) {
          out[id] = samplePng;
        }
      }
      return out;
    },
    async exportReport(request) {
      const ext =
        request.format === "csv"
          ? "csv"
          : request.format === "markdown"
            ? "md"
            : "json";
      const volTag = request.volume
        ? `-${request.volume.replace(/[^A-Za-z]/g, "").toUpperCase()}`
        : "";
      const slug = request.kind.replace(/_/g, "-");
      const redacted = request.redact_user_profile ?? true;
      return {
        file_path: `C:\\Users\\Developer\\Desktop\\DiskPulse${volTag}-${slug}-20261212.${ext}`,
        kind: request.kind,
        format: request.format,
        row_count: request.kind === "audit_logs" ? previewAuditLogs.length : 12,
        bytes_written: 4096,
        redacted,
      };
    },
    async getSentinelStatus(): Promise<SentinelServiceStatusDto> {
      return buildPreviewSentinelStatus();
    },
    async installSentinelService(
      watchedVolumes: string[],
    ): Promise<SentinelServiceStatusDto> {
      previewSentinelInstalled = true;
      previewSentinelRunning = true;
      previewWatchedVolumes =
        watchedVolumes.length > 0 ? [...watchedVolumes] : ["C:"];
      return buildPreviewSentinelStatus();
    },
    async uninstallSentinelService(
      _purgeConfig: boolean,
    ): Promise<SentinelServiceStatusDto> {
      previewSentinelInstalled = false;
      previewSentinelRunning = false;
      previewWatchedVolumes = [];
      return buildPreviewSentinelStatus();
    },
    async getUsnTelemetry(
      volume?: string | null,
    ): Promise<UsnTelemetrySnapshot> {
      const targetVols = volume
        ? previewWatchedVolumes.filter(
            (v) => v.toUpperCase() === volume.toUpperCase(),
          )
        : previewWatchedVolumes;
      return {
        volumes: (targetVols.length > 0 ? targetVols : ["C:"]).map((vol) => ({
          volume: vol,
          journal_status: "tracking",
          journal_id: 13370001,
          next_usn: 8_421_000,
          live_summary: makePreviewSummary(vol, true),
          window_10m_net_bytes: vol === "C:" ? Math.round(1.2 * GIB) : 120 * 1024 * 1024,
          window_10m_gross_bytes: vol === "C:" ? Math.round(1.5 * GIB) : 140 * 1024 * 1024,
          window_10m_events: vol === "C:" ? 342 : 41,
          window_1h_net_bytes: vol === "C:" ? Math.round(2.8 * GIB) : 420 * 1024 * 1024,
          window_1h_gross_bytes: vol === "C:" ? Math.round(3.6 * GIB) : 500 * 1024 * 1024,
          window_1h_events: vol === "C:" ? 1280 : 190,
          top_10m_dirs: [
            {
              frn: 1001,
              path: `${vol}\\Users\\Developer\\Downloads`,
              delta_bytes: Math.round(0.9 * GIB),
            },
          ],
          top_1h_dirs: [
            {
              frn: 1002,
              path: `${vol}\\Users\\Developer\\.ollama\\models`,
              delta_bytes: Math.round(2.1 * GIB),
            },
          ],
          last_event_at_ms: PREVIEW_NOW - 12_000,
          error_detail: null,
        })),
        alerts: previewSentinelAlerts.map((a) => ({ ...a })),
        service_memory_working_set_bytes: 18 * 1024 * 1024,
        service_uptime_ms: 1_240_000,
        collected_at_ms: PREVIEW_NOW,
      };
    },
    async acknowledgeUsnAlerts(alertIds: string[]): Promise<void> {
      const idSet = new Set(alertIds);
      for (const a of previewSentinelAlerts) {
        if (idSet.has(a.alert_id)) {
          a.acknowledged = true;
        }
      }
    },
    async updateSentinelWatchConfig(
      watchedVolumes: string[],
      surge10mMb: number,
      surge1hMb: number,
    ): Promise<void> {
      previewWatchedVolumes =
        watchedVolumes.length > 0 ? [...watchedVolumes] : ["C:"];
      previewPrefs.surge_10m_threshold_mb = surge10mMb;
      previewPrefs.surge_1h_threshold_mb = surge1hMb;
    },
    async listUsnGovernanceAdvisories(
      request?: ListUsnGovernanceAdvisoriesRequest | null,
    ): Promise<UsnGovernanceAdvisoryListDto> {
      const now = Date.now();
      const volFilter = request?.volume?.trim()
        ? request.volume.trim().slice(0, 2).toUpperCase()
        : null;
      const includeCooldowns = request?.include_cooldowns ?? true;
      const mutedPaths: UsnAdvisoryCooldownItemDto[] = [];
      const activeCooldowns: UsnAdvisoryCooldownItemDto[] = [];
      for (const row of previewUsnCooldowns.values()) {
        if (volFilter && row.volume.toUpperCase() !== volFilter) continue;
        if (row.is_muted) {
          mutedPaths.push({ ...row });
        } else if (now < row.cooldown_until_ms) {
          activeCooldowns.push({ ...row });
        }
      }
      const activeAlerts = previewSentinelAlerts.filter(
        (a) =>
          !a.acknowledged &&
          (!volFilter || a.volume.toUpperCase() === volFilter),
      );
      let suppressedByCooldown = 0;
      let suppressedByMute = 0;
      const advisories: UsnGovernanceAdvisoryDto[] = [];
      for (const alert of activeAlerts) {
        for (const c of alert.top_contributors) {
          if (c.delta_bytes <= 0) continue;
          const isTemp = c.path.toLowerCase().includes("\\temp");
          const recipeKind = isTemp
            ? ("software_safe_cache" as const)
            : ("known_folder_redirect" as const);
          const recipeKey = recipeKind;
          const key = makePreviewUsnKey(alert.volume, c.path, recipeKey);
          const wildKey = makePreviewUsnKey(alert.volume, c.path, "*");
          const exactRow = previewUsnCooldowns.get(key);
          const wildRow = previewUsnCooldowns.get(wildKey);
          if (exactRow?.is_muted || wildRow?.is_muted) {
            suppressedByMute += 1;
            continue;
          }
          if (exactRow && now < exactRow.cooldown_until_ms) {
            suppressedByCooldown += 1;
            continue;
          }
          advisories.push({
            advisory_id: `${alert.alert_id}:${key}`,
            cooldown_key: key,
            alert_id: alert.alert_id,
            volume: alert.volume,
            window_kind: alert.window_kind,
            detected_at_ms: alert.detected_at_ms,
            volume_free_bytes: alert.volume_free_bytes,
            contributor_path: c.path,
            matched_prefix: c.path,
            delta_bytes: c.delta_bytes,
            action_kind: "recipe",
            suggested_recipe_kind: recipeKind,
            cooldown_recipe_key: recipeKey,
            follow_up_actions: ["preview_recipe", "inspect_in_explorer"],
            match_source: isTemp ? "safe_rule" : "known_folder",
            priority: "normal",
            is_escalated: false,
            escalation_reason: null,
            title: isTemp
              ? "临时缓存目录快速增长"
              : "系统盘「下载」目录快速增长",
            summary: isTemp
              ? "建议打开抽屉预检安全缓存清理，可逆隔离不自动删。"
              : "建议通过已知文件夹原生迁移至数据盘，源头释放系统盘。",
            safety_note: "USN 暴涨仅提供只读治理建议，绝不自动静默删除文件。",
            read_only_advisory: true,
            known_folder_id: isTemp ? null : "downloads",
          });
        }
      }
      return {
        evaluated_at_ms: now,
        sentinel_connected: true,
        telemetry_error: null,
        active_alert_count: activeAlerts.length,
        advisories,
        suppression_counts: {
          suppressed_by_self_mutation: 0,
          suppressed_by_cooldown: suppressedByCooldown,
          suppressed_by_mute: suppressedByMute,
          escalated_over_cooldown: 0,
          skipped_non_positive_delta: 0,
        },
        active_cooldown_count: activeCooldowns.length,
        muted_path_count: mutedPaths.length,
        muted_paths: includeCooldowns ? mutedPaths : [],
        active_cooldowns: includeCooldowns ? activeCooldowns : [],
        read_only_advisory_only: true,
      };
    },
    async snoozeUsnAdvisory(
      request: SnoozeUsnAdvisoryRequest,
    ): Promise<UsnAdvisoryCooldownItemDto> {
      if (request.action_taken === "muted") {
        throw new DesktopCommandError({
          code: "invalid_request",
          message: "永久静音路径请调用 mute_usn_advisory_path",
        });
      }
      const now = Date.now();
      const action = request.action_taken ?? "snoozed";
      const presetMs =
        request.preset === "6h"
          ? 6 * 60 * 60 * 1000
          : request.preset === "7d"
            ? 7 * DAY_MS
            : DAY_MS;
      const durationMs = action === "snoozed" ? presetMs : DAY_MS;
      const vol = request.volume.trim().slice(0, 2).toUpperCase();
      const key = makePreviewUsnKey(
        vol,
        request.path_prefix,
        request.suggested_recipe_kind,
      );
      const item: UsnAdvisoryCooldownItemDto = {
        cooldown_key: key,
        volume: vol,
        path_prefix: request.path_prefix.trim().replace(/[\\/]+$/, ""),
        suggested_recipe_kind: request.suggested_recipe_kind.trim(),
        action_taken: action,
        cooldown_until_ms: now + durationMs,
        baseline_delta_bytes: request.baseline_delta_bytes ?? 0,
        updated_at_ms: now,
        is_muted: false,
      };
      previewUsnCooldowns.set(key, item);
      return { ...item };
    },
    async muteUsnAdvisoryPath(
      request: MuteUsnAdvisoryPathRequest,
    ): Promise<UsnAdvisoryCooldownItemDto> {
      const now = Date.now();
      const vol = request.volume.trim().slice(0, 2).toUpperCase();
      const recipeKey = request.suggested_recipe_kind?.trim() || "*";
      const key = makePreviewUsnKey(vol, request.path_prefix, recipeKey);
      const item: UsnAdvisoryCooldownItemDto = {
        cooldown_key: key,
        volume: vol,
        path_prefix: request.path_prefix.trim().replace(/[\\/]+$/, ""),
        suggested_recipe_kind: recipeKey,
        action_taken: "muted",
        cooldown_until_ms: Number.MAX_SAFE_INTEGER,
        baseline_delta_bytes: request.baseline_delta_bytes ?? 0,
        updated_at_ms: now,
        is_muted: true,
      };
      previewUsnCooldowns.set(key, item);
      return { ...item };
    },
    async unmuteUsnAdvisoryPath(
      request: UnmuteUsnAdvisoryPathRequest,
    ): Promise<UnmuteUsnAdvisoryPathResponseDto> {
      let key = request.cooldown_key?.trim() || "";
      if (!key) {
        if (!request.volume?.trim() || !request.path_prefix?.trim()) {
          throw new DesktopCommandError({
            code: "invalid_request",
            message: "请提供 cooldown_key，或同时提供 volume 与 path_prefix",
          });
        }
        key = makePreviewUsnKey(
          request.volume,
          request.path_prefix,
          request.suggested_recipe_kind?.trim() || "*",
        );
      }
      const removed = previewUsnCooldowns.delete(key);
      return { removed, cooldown_key: key };
    },
    async discoverOneDriveDehydrateCandidates(
      request: DiscoverOneDriveCandidatesRequest,
    ): Promise<OneDriveCandidatesReportDto> {
      const minAge = request.min_age_days ?? 14;
      const includePinned = Boolean(request.include_pinned);
      const pinnedBytes = Math.round(1.1 * GIB);
      const unpinnedBytes = Math.round(3.6 * GIB);
      const totalBytes = unpinnedBytes + pinnedBytes;
      return {
        volume: request.volume,
        scan_generation: 1,
        now_unix_ms: Date.now(),
        min_file_bytes: request.min_file_bytes ?? 1024 * 1024,
        min_age_days: minAge,
        include_pinned: includePinned,
        sync_roots: [
          {
            path: "C:\\Users\\Developer\\OneDrive",
            canonical_path: "C:\\Users\\Developer\\OneDrive",
            account_kind: "personal",
            label: "OneDrive - Personal",
            source: "hkcu_onedrive_accounts",
            is_active_cloud_sync_root: true,
            sync_root_file_id: 1024,
            provider_name: "OneDrive",
          },
        ],
        active_roots_on_volume: 1,
        folder_groups: [
          {
            folder_path: "C:\\Users\\Developer\\OneDrive\\Documents\\Archive",
            sync_root_path: "C:\\Users\\Developer\\OneDrive",
            file_count: 18,
            allocated_bytes: unpinnedBytes,
            default_selected_file_count: 18,
            default_selected_bytes: unpinnedBytes,
            pinned_file_count: 0,
            pinned_bytes: 0,
            oldest_mtime_ms: PREVIEW_NOW - 120 * DAY_MS,
            newest_mtime_ms: PREVIEW_NOW - 28 * DAY_MS,
            files: [],
          },
          {
            folder_path: "C:\\Users\\Developer\\OneDrive\\Desktop\\PinnedAssets",
            sync_root_path: "C:\\Users\\Developer\\OneDrive",
            file_count: 4,
            allocated_bytes: pinnedBytes,
            default_selected_file_count: includePinned ? 4 : 0,
            default_selected_bytes: includePinned ? pinnedBytes : 0,
            pinned_file_count: 4,
            pinned_bytes: pinnedBytes,
            oldest_mtime_ms: PREVIEW_NOW - 90 * DAY_MS,
            newest_mtime_ms: PREVIEW_NOW - 20 * DAY_MS,
            files: [],
          },
        ],
        total_candidate_files: 22,
        total_candidate_bytes: totalBytes,
        default_selected_files: includePinned ? 22 : 18,
        default_selected_bytes: includePinned ? totalBytes : unpinnedBytes,
        pinned_files: 4,
        pinned_bytes: pinnedBytes,
        skipped_ignored_files: 0,
        skipped_below_min_bytes: 46,
        skipped_cloud_placeholder: 112,
        skipped_risky_extension: 1,
        skipped_encrypted_or_system: 0,
        skipped_reparse_surrogate: 0,
        skipped_not_in_active_sync_root: 0,
        skipped_hardlink_duplicate: 0,
        warnings: [],
      };
    },
    async probeKnownFolders(
      _request?: ProbeKnownFoldersRequest,
    ): Promise<KnownFoldersProbeReportDto> {
      const redirectedByAdapter = new Map(
        previewRelocationRecords
          .filter(
            (r) => r.relocation_kind === "known_folder" && r.status === "active",
          )
          .map((r) => [r.adapter_id, r.target_path]),
      );
      const downloadsPath =
        redirectedByAdapter.get("kf:downloads") ??
        "C:\\Users\\Developer\\Downloads";
      const videosPath =
        redirectedByAdapter.get("kf:videos") ?? "C:\\Users\\Developer\\Videos";
      const downloadsOnSystem = downloadsPath.toUpperCase().startsWith("C:");
      const videosOnSystem = videosPath.toUpperCase().startsWith("C:");
      return {
        system_drive: "C:",
        folders: [
          {
            folder_id: "downloads",
            adapter_id: "kf:downloads",
            display_name: "下载 (Downloads)",
            current_path: downloadsPath,
            current_volume: downloadsPath.slice(0, 2).toUpperCase(),
            is_on_system_drive: downloadsOnSystem,
            exists_on_disk: true,
            capabilities: {
              raw_bits: 1,
              redirectable: true,
              deny_policy_redirected: false,
              deny_policy: false,
              deny_permissions: false,
              deny_other: false,
            },
            managed_by_onedrive: false,
            can_redirect: true,
            block_code: null,
            block_reason: null,
            requires_app_compat_confirmation: false,
            is_top_recommended: true,
            nested_known_subfolders: [],
            scanned_allocated_bytes: downloadsOnSystem
              ? Math.round(4.2 * GIB)
              : 0,
            scanned_file_count: downloadsOnSystem ? 142 : 0,
          },
          {
            folder_id: "documents",
            adapter_id: "kf:documents",
            display_name: "文档 (Documents)",
            current_path: "C:\\Users\\Developer\\OneDrive\\Documents",
            current_volume: "C:",
            is_on_system_drive: true,
            exists_on_disk: true,
            capabilities: {
              raw_bits: 1,
              redirectable: true,
              deny_policy_redirected: false,
              deny_policy: false,
              deny_permissions: false,
              deny_other: false,
            },
            managed_by_onedrive: true,
            can_redirect: false,
            block_code: "known_folder_managed_by_onedrive",
            block_reason:
              "该文件夹正由 OneDrive 备份托管：请优先使用 OneDrive 官方脱水，或先在 OneDrive 设置中停止同步备份后再迁移。",
            requires_app_compat_confirmation: true,
            is_top_recommended: false,
            nested_known_subfolders: [],
            scanned_allocated_bytes: Math.round(3.1 * GIB),
            scanned_file_count: 320,
          },
          {
            folder_id: "desktop",
            adapter_id: "kf:desktop",
            display_name: "桌面 (Desktop)",
            current_path: "C:\\Users\\Developer\\Desktop",
            current_volume: "C:",
            is_on_system_drive: true,
            exists_on_disk: true,
            capabilities: {
              raw_bits: 1,
              redirectable: true,
              deny_policy_redirected: false,
              deny_policy: false,
              deny_permissions: false,
              deny_other: false,
            },
            managed_by_onedrive: false,
            can_redirect: true,
            block_code: null,
            block_reason: null,
            requires_app_compat_confirmation: true,
            is_top_recommended: false,
            nested_known_subfolders: [],
            scanned_allocated_bytes: Math.round(1.4 * GIB),
            scanned_file_count: 58,
          },
          {
            folder_id: "pictures",
            adapter_id: "kf:pictures",
            display_name: "图片 (Pictures)",
            current_path: "C:\\Users\\Developer\\Pictures",
            current_volume: "C:",
            is_on_system_drive: true,
            exists_on_disk: true,
            capabilities: {
              raw_bits: 1,
              redirectable: true,
              deny_policy_redirected: false,
              deny_policy: false,
              deny_permissions: false,
              deny_other: false,
            },
            managed_by_onedrive: false,
            can_redirect: true,
            block_code: null,
            block_reason: null,
            requires_app_compat_confirmation: false,
            is_top_recommended: false,
            nested_known_subfolders: [],
            scanned_allocated_bytes: Math.round(2.3 * GIB),
            scanned_file_count: 410,
          },
          {
            folder_id: "videos",
            adapter_id: "kf:videos",
            display_name: "视频 (Videos)",
            current_path: videosPath,
            current_volume: videosPath.slice(0, 2).toUpperCase(),
            is_on_system_drive: videosOnSystem,
            exists_on_disk: true,
            capabilities: {
              raw_bits: 1,
              redirectable: true,
              deny_policy_redirected: false,
              deny_policy: false,
              deny_permissions: false,
              deny_other: false,
            },
            managed_by_onedrive: false,
            can_redirect: true,
            block_code: null,
            block_reason: null,
            requires_app_compat_confirmation: false,
            is_top_recommended: false,
            nested_known_subfolders: [],
            scanned_allocated_bytes: videosOnSystem
              ? Math.round(6.2 * GIB)
              : 0,
            scanned_file_count: videosOnSystem ? 84 : 0,
          },
          {
            folder_id: "music",
            adapter_id: "kf:music",
            display_name: "音乐 (Music)",
            current_path: "C:\\Users\\Developer\\Music",
            current_volume: "C:",
            is_on_system_drive: true,
            exists_on_disk: true,
            capabilities: {
              raw_bits: 1,
              redirectable: true,
              deny_policy_redirected: false,
              deny_policy: false,
              deny_permissions: false,
              deny_other: false,
            },
            managed_by_onedrive: false,
            can_redirect: true,
            block_code: null,
            block_reason: null,
            requires_app_compat_confirmation: false,
            is_top_recommended: false,
            nested_known_subfolders: [],
            scanned_allocated_bytes: Math.round(480 * MIB),
            scanned_file_count: 64,
          },
        ],
        onedrive_kfm_blocked_count: 1,
        policy_denied_count: 0,
        redirectable_count: 5,
      };
    },
    async probeConfigRelocations(
      request?: ProbeConfigRelocationsRequest,
    ): Promise<ConfigRelocationProbeReportDto> {
      const targetDrives = PREVIEW_VOLUMES.filter(
        (v) => !v.is_system_drive && v.drive_type === "fixed",
      ).map((v) => ({
        volume: v.volume,
        label: v.label,
        free_bytes: v.free_bytes,
        total_capacity: v.total_capacity,
        is_ntfs: v.is_ntfs,
      }));
      const selectedDrive =
        request?.preferred_target_drive?.toUpperCase() ??
        targetDrives[0]?.volume ??
        null;
      return {
        system_drive: "C:",
        available_target_drives: targetDrives,
        selected_target_drive: selectedDrive,
        adapters: [
          {
            adapter: "ollama",
            adapter_id: "cfg:ollama",
            display_name: "Ollama 本地大模型库",
            rule_id: "ai-ollama-models",
            default_subdir: "AIModels\\Ollama",
            mechanism: "env_only",
            availability: "ready",
            downgrade_reason: null,
            manual_guide:
              "退出系统托盘 Ollama 后设置 OLLAMA_MODELS 指向数据盘目录并平移原 models 目录。",
            primary_env_var: "OLLAMA_MODELS",
            current_env_value: previewEnvValues.get("OLLAMA_MODELS") ?? null,
            config_file_path: null,
            config_file_exists: false,
            current_config_value: null,
            detected_source_dir: "C:\\Users\\Developer\\.ollama\\models",
            source_exists: true,
            effective_current_path:
              previewEnvValues.get("OLLAMA_MODELS") ??
              "C:\\Users\\Developer\\.ollama\\models",
            suggested_target_path: selectedDrive
              ? `${selectedDrive}\\AIModels\\Ollama`
              : null,
            is_on_system_drive: !previewEnvValues.get("OLLAMA_MODELS"),
            default_migration_mode: "move_to_target",
            required_confirmation_key: null,
            running_processes: [],
            conflicts: [],
            advisories: [
              "请完全退出并重启系统托盘中的 Ollama 服务以加载新的 OLLAMA_MODELS 路径。",
            ],
            has_hub_symlinks: false,
            hub_symlink_count: 0,
            is_tool_installed: true,
            installed_signal: "检测到本地默认数据目录",
            scanned_allocated_bytes: Math.round(14.6 * GIB),
            scanned_file_count: 42,
          },
          {
            adapter: "npm",
            adapter_id: "cfg:npm",
            display_name: "npm 全局包缓存",
            rule_id: "dev-npm-cache",
            default_subdir: "DevCache\\npm-cache",
            mechanism: "env_and_config_file",
            availability: "ready",
            downgrade_reason: null,
            manual_guide:
              "同步更新 %USERPROFILE%\\.npmrc 中 cache= 并设置 NPM_CONFIG_CACHE。",
            primary_env_var: "NPM_CONFIG_CACHE",
            current_env_value: previewEnvValues.get("NPM_CONFIG_CACHE") ?? null,
            config_file_path: "C:\\Users\\Developer\\.npmrc",
            config_file_exists: true,
            current_config_value: "C:\\Users\\Developer\\AppData\\Local\\npm-cache",
            detected_source_dir: "C:\\Users\\Developer\\AppData\\Local\\npm-cache",
            source_exists: true,
            effective_current_path: "C:\\Users\\Developer\\AppData\\Local\\npm-cache",
            suggested_target_path: selectedDrive
              ? `${selectedDrive}\\DevCache\\npm-cache`
              : null,
            is_on_system_drive: true,
            default_migration_mode: "move_to_target",
            required_confirmation_key: null,
            running_processes: [],
            conflicts: [
              {
                kind: "config_overrides_env",
                source_label: ".npmrc (cache=)",
                current_value: "C:\\Users\\Developer\\AppData\\Local\\npm-cache",
                auto_resolvable: true,
                message:
                  ".npmrc 中的 cache= 优先级高于 NPM_CONFIG_CACHE，将自动备份并同步改写。",
              },
            ],
            advisories: ["新开的终端或重启对应应用后即可自动写入新目标路径。"],
            has_hub_symlinks: false,
            hub_symlink_count: 0,
            is_tool_installed: true,
            installed_signal: "已检测到工具配置文件路径项",
            scanned_allocated_bytes: Math.round(1.9 * GIB),
            scanned_file_count: 4820,
          },
        ],
        ready_count: 2,
        downgraded_count: 0,
        conflict_count: 1,
      };
    },
    async listRelocationRecords(
      request?: ListRelocationRecordsRequest,
    ): Promise<RelocationRecordListDto> {
      const filtered = previewRelocationRecords.filter((r) => {
        if (request?.relocation_kind && r.relocation_kind !== request.relocation_kind) {
          return false;
        }
        if (request?.adapter_id && r.adapter_id !== request.adapter_id) {
          return false;
        }
        if (request?.status && r.status !== request.status) {
          return false;
        }
        return true;
      });
      const offset = Math.max(0, request?.offset ?? 0);
      const limit = Math.max(1, request?.limit ?? 50);
      const page = filtered.slice(offset, offset + limit);
      return {
        items: structuredClone(page),
        summary: computePreviewRelocationSummary(),
        total_count: previewRelocationRecords.length,
        filtered_count: filtered.length,
        has_more: offset + page.length < filtered.length,
        recovered_interrupted_count: 0,
      };
    },
    async rollbackRelocation(
      request: RollbackRelocationRequest,
    ): Promise<RollbackRelocationReportDto> {
      const idx = previewRelocationRecords.findIndex(
        (r) => r.record_id === request.record_id,
      );
      if (idx === -1) {
        throw new DesktopCommandError({
          code: "relocation_record_not_found",
          message: `未找到迁移记录 '${request.record_id}'`,
        });
      }
      const cur = previewRelocationRecords[idx]!;
      const now = Date.now();
      const updated: RelocationRecordDto = {
        ...cur,
        status: "rolled_back",
        can_rollback: false,
        updated_at_ms: now,
        rolled_back_at_ms: now,
      };
      previewRelocationRecords[idx] = updated;
      const moveBack = Boolean(request.move_data_back);
      appendPreviewAudit(
        "relocation_rollback",
        cur.source_path,
        `已回滚原生迁移记录 ${cur.record_id}（${cur.display_name}）`,
        0,
      );
      return {
        record_id: cur.record_id,
        relocation_kind: cur.relocation_kind,
        previous_path: cur.source_path,
        restored_from_path: cur.target_path,
        moved_data_back: moveBack,
        restored_files: moveBack ? cur.file_count : 0,
        restored_bytes: moveBack ? cur.moved_bytes : 0,
        skipped_conflict_files: [],
        remaining_at_redirected_files: [],
        shell_notified: cur.relocation_kind === "known_folder",
        restored_config_files:
          cur.relocation_kind === "config_relocate" && cur.config_backup_path
            ? [cur.config_backup_path]
            : [],
        removed_created_config_files: [],
        restored_env_vars:
          cur.relocation_kind === "config_relocate" ? ["NPM_CONFIG_CACHE"] : [],
        deleted_env_vars: [],
        broadcast_delivered: cur.relocation_kind === "config_relocate",
        warnings: [],
        record: structuredClone(updated),
      };
    },
    async discoverImColdMedia(
      request?: DiscoverImColdMediaRequest,
    ): Promise<ImColdMediaDiscoveryReportDto> {
      const minAge = request?.min_age_days ?? 90;
      const categories = request?.categories ?? ["video", "file"];
      const videoBytes = Math.round(1.9 * GIB);
      const fileBytes = Math.round(620 * MIB);
      const totalBytes =
        (categories.includes("video") ? videoBytes : 0) +
        (categories.includes("file") ? fileBytes : 0);
      const totalFiles =
        (categories.includes("video") ? 28 : 0) +
        (categories.includes("file") ? 64 : 0);
      return {
        min_age_days: minAge,
        min_file_bytes: request?.min_file_bytes ?? 1024 * 1024,
        categories,
        age_preset_days: [30, 60, 90, 180, 365],
        available_target_drives: [
          {
            volume: "D:",
            label: "Data",
            free_bytes: Math.round(420 * GIB),
            total_capacity: Math.round(1024 * GIB),
            is_ntfs: true,
          },
        ],
        selected_target_drive: request?.preferred_target_drive ?? "D:",
        total_accounts: 1,
        total_candidate_files: totalFiles,
        total_logical_bytes: totalBytes,
        total_physical_bytes: totalBytes,
        transparency_notice:
          "归档后旧视频/文件将移至目标盘 DiskPulseArchive 目录，可直接在资源管理器查看或一键精确原位恢复；未恢复前在微信/QQ 聊天窗口内将无法直接点击播放。",
        accounts: [
          {
            app_kind: "wechat_v3",
            app_display_name: "微信 3.x",
            account_label: "wxid_***9a2f",
            account_hash8: "a8f29c01",
            source_root:
              "C:\\Users\\Developer\\Documents\\WeChat Files\\wxid_***9a2f",
            source_volume: "C:",
            probe_source: "hkcu_wechat_filesavepath",
            min_age_days: minAge,
            min_file_bytes: request?.min_file_bytes ?? 1024 * 1024,
            total_candidate_files: totalFiles,
            total_logical_bytes: totalBytes,
            total_physical_bytes: totalBytes,
            skipped_forbidden_count: 14,
            skipped_reparse_count: 0,
            skipped_too_recent_count: 52,
            skipped_too_small_count: 118,
            skipped_category_count: categories.includes("image") ? 0 : 96,
            month_buckets: [
              ...(categories.includes("video")
                ? [
                    {
                      month_ym: "2025-09",
                      media_category: "video" as const,
                      file_count: 28,
                      total_logical_bytes: videoBytes,
                      total_physical_bytes: videoBytes,
                    },
                  ]
                : []),
              ...(categories.includes("file")
                ? [
                    {
                      month_ym: "2025-10",
                      media_category: "file" as const,
                      file_count: 64,
                      total_logical_bytes: fileBytes,
                      total_physical_bytes: fileBytes,
                    },
                  ]
                : []),
            ],
            sample_files: [],
            files_truncated: false,
            running_processes: [],
            warnings: [],
          },
        ],
        warnings: [],
      };
    },
    async listImArchiveBatches(
      request?: ListImArchiveBatchesRequest,
    ): Promise<ImArchiveBatchListDto> {
      const filtered = previewImArchiveBatches.filter((b) => {
        if (request?.app_kind && b.app_kind !== request.app_kind) return false;
        if (request?.status && b.status !== request.status) return false;
        if (request?.batch_id && b.batch_id !== request.batch_id) return false;
        return true;
      });
      const offset = Math.max(0, request?.offset ?? 0);
      const limit = Math.max(1, request?.limit ?? 50);
      const page = filtered.slice(offset, offset + limit).map((b) => ({
        ...b,
        entries: request?.include_entries
          ? structuredClone(previewImEntriesByBatch.get(b.batch_id) ?? [])
          : null,
      }));
      return {
        summary: computePreviewImSummary(),
        total_count: previewImArchiveBatches.length,
        filtered_count: filtered.length,
        has_more: offset + page.length < filtered.length,
        recovered_interrupted_count: 0,
        items: structuredClone(page),
      };
    },
    async restoreImArchiveBatch(
      request: RestoreImArchiveBatchRequest,
    ): Promise<RestoreImArchiveBatchReportDto> {
      const idx = previewImArchiveBatches.findIndex(
        (b) => b.batch_id === request.batch_id,
      );
      if (idx === -1) {
        throw new DesktopCommandError({
          code: "im_archive_batch_not_found",
          message: `未找到对应的微信/QQ 冷媒体归档批次（${request.batch_id}）。`,
        });
      }
      const cur = previewImArchiveBatches[idx]!;
      const entries = previewImEntriesByBatch.get(cur.batch_id) ?? [];
      const wanted =
        request.rel_paths && request.rel_paths.length > 0
          ? new Set(request.rel_paths)
          : null;
      let restoredCount = 0;
      let restoredBytes = 0;
      for (const entry of entries) {
        if (entry.status !== "archived") continue;
        if (wanted && !wanted.has(entry.rel_path)) continue;
        entry.status = "restored";
        restoredCount += 1;
        restoredBytes += entry.physical_bytes;
      }
      const remaining = entries.filter((e) => e.status === "archived");
      const totalRestored = entries.filter((e) => e.status === "restored").length;
      const updated: ImArchiveBatchDto = {
        ...cur,
        restored_files: totalRestored,
        restorable_files: remaining.length,
        restorable_bytes: remaining.reduce((acc, e) => acc + e.physical_bytes, 0),
        status: remaining.length === 0 ? "restored" : "partial_restored",
        can_restore: remaining.length > 0,
        updated_at_ms: Date.now(),
        entries: structuredClone(entries),
      };
      previewImArchiveBatches[idx] = updated;
      appendPreviewAudit(
        "im_cold_restore",
        cur.source_root,
        `微信/QQ 冷媒体批次 ${cur.batch_id} 已精确原位恢复 ${restoredCount} 个文件（${formatBytes(restoredBytes)}）`,
        0,
      );
      return {
        batch: structuredClone(updated),
        targeted_files: restoredCount,
        restored_files: restoredCount,
        skipped_conflict_files: 0,
        failed_files: 0,
        restored_bytes: restoredBytes,
        removed_archive_copies: request.remove_archive_copy_after_verify
          ? restoredCount
          : 0,
        commit_chunks_written: restoredCount > 0 ? 1 : 0,
        cancelled: false,
        warnings: [],
      };
    },
    async discoverVersionFamilies(
      request: DiscoverVersionFamiliesRequest,
    ): Promise<VersionFamilyDiscoveryReportDto> {
      const oldBytes = Math.round(2.6 * GIB);
      const activeBytes = Math.round(3.1 * GIB);
      return {
        volume: request.volume,
        scan_generation: 1,
        now_unix_ms: Date.now(),
        families: [
          {
            family_id: "jetbrains:pycharm",
            family_kind: "jetbrains",
            family_kind_label: "JetBrains 历史版本",
            display_name: "JetBrains PyCharm",
            product_key: "pycharm",
            container_paths: ["C:\\Users\\Developer\\AppData\\Local\\JetBrains"],
            confidence: "high",
            total_version_count: 2,
            protected_version_count: 1,
            reclaimable_version_count: 1,
            total_allocated_bytes: activeBytes + oldBytes,
            reclaimable_allocated_bytes: oldBytes,
            default_selected_allocated_bytes: oldBytes,
            requires_elevation: false,
            members: [
              {
                path_hash: "vf-pycharm-2025",
                path: "C:\\Users\\Developer\\AppData\\Local\\JetBrains\\PyCharm2025.3",
                dir_name: "PyCharm2025.3",
                version_label: "2025.3",
                allocated_bytes: activeBytes,
                logical_bytes: activeBytes,
                file_count: 4200,
                dir_count: 310,
                latest_modified_ms: PREVIEW_NOW - DAY_MS,
                days_since_modified: 1,
                disposition: "protected_active",
                protection_signals: ["highest_version", "recent_activity"],
                protection_reasons: ["最高版本且近 30 天内活跃，已锁定保护"],
                default_selected: false,
                quarantine_only: true,
                requires_elevation: false,
                is_ignored: false,
              },
              {
                path_hash: "vf-pycharm-2024",
                path: "C:\\Users\\Developer\\AppData\\Local\\JetBrains\\PyCharm2024.3",
                dir_name: "PyCharm2024.3",
                version_label: "2024.3",
                allocated_bytes: oldBytes,
                logical_bytes: oldBytes,
                file_count: 3900,
                dir_count: 280,
                latest_modified_ms: PREVIEW_NOW - 140 * DAY_MS,
                days_since_modified: 140,
                disposition: "old_candidate",
                protection_signals: [],
                protection_reasons: [],
                default_selected: true,
                quarantine_only: true,
                requires_elevation: false,
                is_ignored: false,
              },
            ],
            warnings: [],
          },
        ],
        total_reclaimable_bytes: oldBytes,
        default_selected_bytes: oldBytes,
        skipped_single_version_families: 0,
        skipped_below_min_bytes_count: 0,
        skipped_protected_families: 0,
        skipped_ignored_count: 0,
        warnings: [],
      };
    },
    async inspectSoftwareAttributedData(
      request: InspectSoftwareAttributedDataRequest,
    ): Promise<SoftwareAttributedDataInspectionDto> {
      return {
        volume: request.volume,
        scan_generation: 1,
        software_id: request.software_id,
        display_name: request.software_id,
        publisher: null,
        category: "dev",
        total_attributed_bytes: 0,
        attributed_root_count: 0,
        attributed_roots: [],
        subdirs: [],
        adapter_metadata: {
          software_id: request.software_id,
          display_name: request.software_id,
          capabilities: [],
          executable_adapter_count: 0,
          summary:
            "当前预览模式无已挂载的专用 V1.7 适配器；真实桌面端将展示 Top 20 未知子目录画像与受控能力卡。",
        },
        warnings: [],
      };
    },
    async probeMsixRelocation(
      _request?: ProbeMsixRelocationRequest,
    ): Promise<MsixRelocationProbeDto> {
      return {
        capability_status: "blocked_by_unpackaged_identity",
        capability_reason:
          "当前预览模式演示无包身份便携程序的 Gate B 诚实降级指引。",
        can_execute_native_move: false,
        fallback_settings_uri: "ms-settings:appsfeatures",
        fallback_guidance:
          "Windows 限制无包身份便携程序直接移动应用商店包；已保留可移动应用列表与目标盘余量，请点击打开系统「应用和功能」(ms-settings:appsfeatures) 执行原生「移动」。",
        backend_kind: "on_demand_helper",
        helper_connected: false,
        helper_same_user_elevated: false,
        volumes: [
          {
            name: "\\\\?\\Volume{preview-c}",
            mount_point: "C:\\",
            volume_letter: "C:",
            package_store_path: "C:\\Program Files\\WindowsApps",
            is_system_volume: true,
            is_offline: false,
            supports_hard_links: true,
            is_registered_package_volume: true,
            is_ntfs_local_fixed: true,
            total_bytes: 512 * 1024 * 1024 * 1024,
            free_bytes: 48 * 1024 * 1024 * 1024,
          },
          {
            name: "",
            mount_point: "D:\\",
            volume_letter: "D:",
            package_store_path: "",
            is_system_volume: false,
            is_offline: false,
            supports_hard_links: true,
            is_registered_package_volume: false,
            is_ntfs_local_fixed: true,
            total_bytes: 1024 * 1024 * 1024 * 1024,
            free_bytes: 420 * 1024 * 1024 * 1024,
          },
        ],
        movable_packages: [],
        filtered_out_count: 0,
        hresult_code: null,
        warnings: [],
      };
    },
    async beginUninstallWatch(
      request: BeginUninstallWatchRequest,
    ): Promise<BeginUninstallWatchResponseDto> {
      const swId = request.software_id.trim();
      if (!swId) {
        throw new DesktopCommandError({
          code: "invalid_request",
          message: "缺少软件标识 software_id",
        });
      }
      if (swId.startsWith("rule:") || swId.startsWith("sys:")) {
        throw new DesktopCommandError({
          code: "uninstall_ineligible",
          message: "系统组件或仅规则项禁止发起官方卸载追踪",
        });
      }
      const vol = request.volume?.trim() || "C:";
      const now = Date.now();
      const sessionId = `uninst-preview-${++previewUninstallSeq}`;
      const isAppx = swId.startsWith("appx:");
      const preferred = request.launch_method ?? "ms_settings";
      const downgraded =
        preferred === "validated_uninstaller" &&
        (!request.confirm_launch_official_uninstaller || isAppx);
      const launchMethod = downgraded ? "ms_settings" : preferred;
      const beforePaths = [
        `C:\\Users\\Developer\\AppData\\Local\\${swId.replace(/^[^:]+:/, "")}`,
      ];
      const beforeTotalBytes = Math.round(320 * MIB);
      const record: UninstallSessionRecordDto = {
        session_id: sessionId,
        software_id: swId,
        display_name: swId.replace(/^[^:]+:/, ""),
        publisher: "Demo Publisher",
        install_kind: isAppx ? "appx" : "win32",
        registry_key: isAppx ? null : swId.replace(/^win32:/, ""),
        package_family_name: isAppx ? swId.replace(/^appx:/, "") : null,
        launch_method: launchMethod,
        status: "waiting_uninstall",
        before_paths_json: JSON.stringify(
          beforePaths.map((path) => ({
            path,
            is_install_dir: false,
            bytes: beforeTotalBytes,
            role: "cache_safe",
          })),
        ),
        before_total_bytes: beforeTotalBytes,
        residue_json: null,
        reclaimed_bytes: 0,
        created_at_ms: now,
        updated_at_ms: now,
      };
      previewUninstallSessions.set(sessionId, {
        record,
        candidates: [],
        protectedSharedPaths: [],
      });
      appendPreviewAudit(
        "uninstall_launch",
        swId,
        `发起官方卸载追踪（${vol} · ${launchMethod}）`,
        0,
      );
      return {
        session: structuredClone(record),
        launch_method: launchMethod,
        launched_target:
          launchMethod === "ms_settings"
            ? "ms-settings:appsfeatures"
            : `C:\\Program Files\\${record.display_name}\\uninstall.exe`,
        downgraded_from_validated: downgraded,
        downgrade_reason: downgraded
          ? {
              code: isAppx ? "not_win32" : "confirmation_required",
              reason: isAppx
                ? "Appx/MSIX 应用已自动降级至 ms-settings:appsfeatures"
                : "未显式确认本地卸载器，已自动降级至 ms-settings:appsfeatures",
            }
          : null,
        before_paths: beforePaths,
        before_total_bytes: beforeTotalBytes,
        audit_log_id: previewAuditLogs[0]?.id ?? 1,
      };
    },
    async scanUninstallResidue(
      request: ScanUninstallResidueRequest,
    ): Promise<ScanUninstallResidueResponseDto> {
      const entry = previewUninstallSessions.get(request.session_id.trim());
      if (!entry) {
        throw new DesktopCommandError({
          code: "uninstall_session_not_found",
          message: `未找到卸载会话 '${request.session_id}'`,
        });
      }
      if (
        entry.record.status === "reclaimed" ||
        entry.record.status === "no_residue" ||
        entry.record.status === "dismissed"
      ) {
        throw new DesktopCommandError({
          code: "invalid_uninstall_session_state",
          message: `卸载会话 '${request.session_id}' 已结束（${entry.record.status}）`,
        });
      }
      const cachePath = `C:\\Users\\Developer\\AppData\\Local\\${entry.record.display_name}`;
      const roamingPath = `C:\\Users\\Developer\\AppData\\Roaming\\${entry.record.display_name}`;
      const sharedVendorPath = `C:\\Users\\Developer\\AppData\\Local\\${entry.record.publisher ?? "Demo Publisher"}`;
      const cand: ReviewedUninstallResidueCandidateDto = {
        path: cachePath,
        normalized_path: cachePath.toLowerCase(),
        volume: "C:",
        container: "local_app_data",
        confidence: "high",
        disposition: "quarantine_only",
        selectable: true,
        default_selected: true,
        requires_manual_review: false,
        manual_review_reason: null,
        read_only_guidance: null,
        size_bytes: Math.round(320 * MIB),
        file_count: 142,
        is_empty_dir: false,
        has_executables: false,
        executable_count: 0,
        has_personal_documents: false,
        personal_doc_extensions: [],
        stats_truncated: false,
        is_locked: false,
        lock_check_truncated: false,
        locking_processes: [],
        requires_elevation: false,
        quarantine_only: true,
        reason: "AppData\\Local 下无在装归属的应用缓存残留，建议移入隔离区观察。",
      };
      const roamingCand: ReviewedUninstallResidueCandidateDto = {
        path: roamingPath,
        normalized_path: roamingPath.toLowerCase(),
        volume: "C:",
        container: "roaming_app_data",
        confidence: "medium",
        disposition: "quarantine_only",
        selectable: true,
        default_selected: false,
        requires_manual_review: true,
        manual_review_reason: "包含用户配置或偏好数据，默认不勾选，请确认无需复用后再纳入隔离。",
        read_only_guidance: null,
        size_bytes: Math.round(48 * MIB),
        file_count: 26,
        is_empty_dir: false,
        has_executables: false,
        executable_count: 0,
        has_personal_documents: false,
        personal_doc_extensions: [],
        stats_truncated: false,
        is_locked: false,
        lock_check_truncated: false,
        locking_processes: [],
        requires_elevation: false,
        quarantine_only: true,
        reason: "AppData\\Roaming 配置残留（中置信，需人工复核后可选隔离）。",
      };
      const protectedShared = [
        {
          path: sharedVendorPath,
          conflicting_software_ids: ["win32:sibling-tool"],
          conflicting_display_names: ["同厂商仍在装工具"],
          reason: "该父目录仍被同厂商在装软件使用，已自动剥离保护，严禁纳入回收计划。",
        },
      ];
      entry.candidates = [cand, roamingCand];
      entry.protectedSharedPaths = protectedShared;
      entry.record.status = "residue_ready";
      entry.record.updated_at_ms = Date.now();
      entry.record.residue_json = JSON.stringify({
        scanned_at_ms: entry.record.updated_at_ms,
        status: "residue_ready",
        candidates: entry.candidates,
        protected_shared_paths: protectedShared,
        blocked_paths: [],
      });
      return {
        session: structuredClone(entry.record),
        status: "residue_ready",
        verification: {
          is_uninstalled: true,
          still_present_match: null,
          checked_uninstall_count: 48,
          checked_appx_count: 24,
          reason: `确认 '${entry.record.display_name}' 已完成卸载。`,
        },
        candidates: structuredClone(entry.candidates),
        protected_shared_paths: structuredClone(protectedShared),
        blocked_paths: [],
        removed_by_uninstaller_paths: [],
        total_selectable_bytes: cand.size_bytes + roamingCand.size_bytes,
        default_selected_bytes: cand.size_bytes,
        summary: `已确认 '${entry.record.display_name}' 完成卸载，发现 2 项可隔离残留（默认勾选 1 项高置信缓存），并自动保护 1 项共享厂商目录。`,
      };
    },
    async listUninstallSessions(
      request?: ListUninstallSessionsRequest,
    ): Promise<UninstallSessionListDto> {
      const all = [...previewUninstallSessions.values()]
        .map((e) => structuredClone(e.record))
        .sort((a, b) => b.updated_at_ms - a.updated_at_ms);
      const activeCount = all.filter(
        (s) =>
          s.status === "waiting_uninstall" ||
          s.status === "still_installed" ||
          s.status === "residue_ready",
      ).length;
      let filtered = all;
      if (request?.status) {
        filtered = filtered.filter((s) => s.status === request.status);
      } else if (request?.active_only) {
        filtered = filtered.filter(
          (s) =>
            s.status === "waiting_uninstall" ||
            s.status === "still_installed" ||
            s.status === "residue_ready",
        );
      }
      const offset = request?.offset ?? 0;
      const sliced =
        request?.limit != null
          ? filtered.slice(offset, offset + request.limit)
          : filtered.slice(offset);
      return {
        items: sliced,
        total_count: filtered.length,
        active_count: activeCount,
      };
    },
    async dismissUninstallSession(
      request: DismissUninstallSessionRequest,
    ): Promise<UninstallSessionRecordDto> {
      const entry = previewUninstallSessions.get(request.session_id.trim());
      if (!entry) {
        throw new DesktopCommandError({
          code: "uninstall_session_not_found",
          message: `未找到卸载会话 '${request.session_id}'`,
        });
      }
      entry.record.status = "dismissed";
      entry.record.updated_at_ms = Date.now();
      return structuredClone(entry.record);
    },
    async discoverDuplicateFiles(
      request: DiscoverDuplicateFilesRequest,
    ): Promise<DuplicateDiscoveryReportDto> {
      const vol = request.volume.trim().toUpperCase().endsWith(":")
        ? request.volume.trim().toUpperCase()
        : `${request.volume.trim().toUpperCase()}:`;
      const policy: DuplicateRetentionPolicy =
        request.retention_policy ?? "keep_oldest";
      const minBytes = Math.min(
        Math.max(request.min_file_bytes ?? 1024 * 1024, 64 * 1024),
        10 * 1024 * 1024 * 1024,
      );
      const maxGroups = Math.min(Math.max(request.max_groups ?? 500, 1), 10_000);
      const scopePath = request.scope_path?.trim() || `${vol}\\`;
      const scopeNorm = scopePath.toLowerCase().replace(/\\+$/, "");
      const discoveryId = `preview-dupdisc-${previewDuplicateSeq++}`;
      const now = Date.now();
      const preselect = policy !== "manual";

      const pickPrimary = (
        members: DuplicateGroupDto["members"],
      ): { primaryIdx: number; reason: string } => {
        if (policy === "keep_newest") {
          let best = 0;
          for (let i = 1; i < members.length; i++) {
            if (members[i]!.modified_time_ms > members[best]!.modified_time_ms) {
              best = i;
            }
          }
          return { primaryIdx: best, reason: "保留主本（最新修改时间）" };
        }
        if (policy === "keep_shortest_path") {
          let best = 0;
          for (let i = 1; i < members.length; i++) {
            if (members[i]!.path.length < members[best]!.path.length) {
              best = i;
            }
          }
          return { primaryIdx: best, reason: "保留主本（路径最短 / 层级最浅）" };
        }
        if (policy === "keep_outside_downloads") {
          const idx = members.findIndex(
            (m) =>
              !m.normalized_path.includes("\\downloads\\") &&
              !m.normalized_path.includes("\\temp\\"),
          );
          return {
            primaryIdx: idx >= 0 ? idx : 0,
            reason: "保留主本（优先结构化目录 / 非下载目录）",
          };
        }
        let best = 0;
        for (let i = 1; i < members.length; i++) {
          if (members[i]!.modified_time_ms < members[best]!.modified_time_ms) {
            best = i;
          }
        }
        return {
          primaryIdx: best,
          reason:
            policy === "manual"
              ? "手动模式建议主本（默认不勾选副本）"
              : "保留主本（最早修改时间）",
        };
      };

      const buildGroup = (
        sha: string,
        partial: number,
        sizeBytes: number,
        rawMembers: Array<{
          node_id: number;
          path: string;
          file_name: string;
          ageDays: number;
          frn: number;
        }>,
      ): DuplicateGroupDto | null => {
        if (sizeBytes < minBytes) return null;
        const inScope = rawMembers.filter((m) =>
          m.path.toLowerCase().startsWith(scopeNorm),
        );
        if (inScope.length < 2) return null;
        const baseMembers: DuplicateGroupDto["members"] = inScope.map((m) => ({
          node_id: m.node_id,
          path: m.path,
          normalized_path: m.path.toLowerCase(),
          parent_dir: m.path.slice(0, m.path.lastIndexOf("\\")),
          file_name: m.file_name,
          logical_bytes: sizeBytes,
          own_allocated_bytes: sizeBytes,
          modified_time_ms: now - m.ageDays * 86_400_000,
          frn: m.frn,
          volume_serial: 123456,
          hard_link_count: 1,
          is_primary: false,
          selected_for_quarantine: false,
          retention_reason: null,
        }));
        const { primaryIdx, reason } = pickPrimary(baseMembers);
        let selectedBytes = 0;
        baseMembers.forEach((m, idx) => {
          if (idx === primaryIdx) {
            m.is_primary = true;
            m.selected_for_quarantine = false;
            m.retention_reason = reason;
          } else {
            m.is_primary = false;
            m.selected_for_quarantine = preselect;
            if (preselect) selectedBytes += m.own_allocated_bytes;
          }
        });
        const totalPhysical = baseMembers.reduce(
          (s, m) => s + m.own_allocated_bytes,
          0,
        );
        const wastedPhysical =
          totalPhysical - baseMembers[primaryIdx]!.own_allocated_bytes;
        return {
          group_id: `dup_${sha.slice(0, 16)}`,
          sha256: sha,
          partial_hash_xxh3: partial,
          logical_bytes: sizeBytes,
          total_physical_bytes: totalPhysical,
          wasted_physical_bytes: wastedPhysical,
          selected_reclaimable_bytes: selectedBytes,
          retention_policy: policy,
          primary_path: baseMembers[primaryIdx]!.path,
          disposition_mode: "quarantine_only",
          members: baseMembers,
        };
      };

      const g1 = buildGroup(
        "c1a2b3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff00",
        1029384756,
        148 * 1024 * 1024,
        [
          {
            node_id: 9001,
            path: `${vol}\\Users\\Developer\\Videos\\demo-capture.mp4`,
            file_name: "demo-capture.mp4",
            ageDays: 20,
            frn: 100_001,
          },
          {
            node_id: 9002,
            path: `${vol}\\Users\\Developer\\Downloads\\demo-capture (1).mp4`,
            file_name: "demo-capture (1).mp4",
            ageDays: 5,
            frn: 100_002,
          },
        ],
      );
      const g2 = buildGroup(
        "9f8e7d6c5b4a3928171605142332415069788796a5b4c3d2e1f0011223344556",
        2048912345,
        64 * 1024 * 1024,
        [
          {
            node_id: 9003,
            path: `${vol}\\Users\\Developer\\Downloads\\installer-backup\\sdk-bundle.zip`,
            file_name: "sdk-bundle.zip",
            ageDays: 45,
            frn: 100_003,
          },
          {
            node_id: 9004,
            path: `${vol}\\Users\\Developer\\Archives\\sdk-bundle.zip`,
            file_name: "sdk-bundle.zip",
            ageDays: 10,
            frn: 100_004,
          },
          {
            node_id: 9005,
            path: `${vol}\\Users\\Developer\\Downloads\\sdk-bundle-copy.zip`,
            file_name: "sdk-bundle-copy.zip",
            ageDays: 2,
            frn: 100_005,
          },
        ],
      );

      const groups = [g1, g2]
        .filter((g): g is DuplicateGroupDto => g !== null)
        .slice(0, maxGroups);
      const totalWasted = groups.reduce((s, g) => s + g.wasted_physical_bytes, 0);
      const selectedTotal = groups.reduce(
        (s, g) => s + g.selected_reclaimable_bytes,
        0,
      );
      const totalHashed = groups.reduce((s, g) => s + g.total_physical_bytes, 0);

      const report: DuplicateDiscoveryReportDto = {
        discovery_id: discoveryId,
        volume: vol,
        scan_generation: 1,
        scope_path: scopePath,
        effective_min_file_bytes: minBytes,
        effective_max_groups: maxGroups,
        retention_policy: policy,
        disposition_mode: "quarantine_only",
        hardlink_merge_allowed: false,
        total_groups_found: groups.length,
        truncated_groups_count: 0,
        total_wasted_physical_bytes: totalWasted,
        returned_wasted_physical_bytes: totalWasted,
        selected_reclaimable_bytes: selectedTotal,
        stats: {
          total_files_scanned: 4200,
          skipped_below_min_size: 3890,
          already_hardlinked_skipped: 14,
          skipped_cloud_or_reparse: 22,
          skipped_excluded: 260,
          stage1_candidate_files: 14,
          stage1_size_buckets: 5,
          stage2_candidate_files: 5,
          stage2_partial_groups: groups.length,
          stage3_full_hashed_files: groups.reduce(
            (s, g) => s + g.members.length,
            0,
          ),
          total_bytes_hashed: totalHashed,
          skipped_inaccessible: 1,
          skipped_mutated: 0,
        },
        groups,
      };
      previewDuplicateReports.set(discoveryId, report);
      return structuredClone(report);
    },
    async listAutopilotSchedules(
      request?: ListAutopilotSchedulesRequest | null,
    ): Promise<AutopilotScheduleListDto> {
      const volFilter = request?.volume?.trim().toUpperCase() || null;
      const filtered = previewAutopilotSchedules.filter((s) => {
        if (volFilter && s.volume.toUpperCase() !== volFilter) return false;
        if (request?.enabled_only && !s.enabled) return false;
        return true;
      });
      return {
        schedules: structuredClone(filtered),
        summary: computePreviewAutopilotSummary(),
        cli_available: true,
        cli_exe_path: "D:\\Tools\\DiskPulse\\diskpulse-cli.exe",
        task_scheduler_supported: true,
        preflight_cli_example:
          "diskpulse-cli.exe preflight --volume C: --profile all --format markdown --redact-paths",
      };
    },
    async saveAutopilotSchedule(
      request: SaveAutopilotScheduleRequest,
    ): Promise<AutopilotScheduleItemDto> {
      const mode = request.mode ?? "preflight_only";
      if (request.schedule_kind === "playbook_preflight" && mode === "auto_execute") {
        throw new DesktopCommandError({
          code: "autopilot_auto_execute_not_allowed",
          message: "playbook_preflight 仅支持只读预检，禁止 auto_execute",
        });
      }
      if (mode === "auto_execute" && !request.confirm_autopilot_auto_execute) {
        throw new DesktopCommandError({
          code: "autopilot_confirmation_required",
          message: "开启自动执行需要显式确认 confirm_autopilot_auto_execute",
        });
      }
      const id =
        request.schedule_id?.trim() || `sched-preview-${previewAutopilotSeq++}`;
      const now = Date.now();
      const existingIdx = previewAutopilotSchedules.findIndex(
        (s) => s.schedule_id === id,
      );
      const prev = existingIdx >= 0 ? previewAutopilotSchedules[existingIdx] : null;
      const interval = Math.min(Math.max(request.interval_hours ?? 24, 6), 720);
      const maxBytes = Math.min(
        Math.max(request.max_reclaim_bytes ?? 5 * GIB, 256 * MIB),
        50 * GIB,
      );
      const maxItems = Math.min(Math.max(request.max_items ?? 50, 1), 500);
      const cfg = request.config ?? {};
      const configJson = JSON.stringify(cfg);
      const fp = `${id}_${mode}_${interval}_${maxBytes}_${maxItems}`
        .split("")
        .reduce((acc, ch) => (acc * 31 + ch.charCodeAt(0)) >>> 0, 7)
        .toString(16)
        .padStart(64, "a")
        .slice(0, 64);
      const vol = request.volume.trim().toUpperCase().replace(/\\+$/, "");
      const enabled = Boolean(request.enabled);
      const item: AutopilotScheduleItemDto = {
        schedule_id: id,
        name: request.name.trim(),
        volume: vol,
        schedule_kind: request.schedule_kind,
        playbook_id: request.playbook_id ?? null,
        mode,
        enabled,
        interval_hours: interval,
        max_reclaim_bytes: maxBytes,
        max_items: maxItems,
        config: cfg,
        config_json: configJson,
        policy_fingerprint: fp,
        os_task_registered: enabled ? (prev?.os_task_registered ?? false) : false,
        os_task_path: `\\DiskPulse\\Schedule-${id}`,
        last_run_at_ms: prev?.last_run_at_ms ?? null,
        next_run_at_ms: enabled ? now + interval * 3_600_000 : null,
        created_at_ms: prev?.created_at_ms ?? now,
        updated_at_ms: now,
        cli_dry_run_command: `diskpulse-cli.exe schedule run --id ${id} --dry-run --json`,
        cli_apply_command:
          mode === "auto_execute"
            ? `diskpulse-cli.exe schedule run --id ${id} --apply --confirm-policy-hash ${fp} --json`
            : null,
      };
      if (existingIdx >= 0) {
        previewAutopilotSchedules[existingIdx] = item;
      } else {
        previewAutopilotSchedules.unshift(item);
      }
      return structuredClone(item);
    },
    async deleteAutopilotSchedule(
      scheduleId: string,
    ): Promise<DeleteAutopilotScheduleResponseDto> {
      const idx = previewAutopilotSchedules.findIndex(
        (s) => s.schedule_id === scheduleId,
      );
      if (idx < 0) {
        return {
          schedule_id: scheduleId,
          deleted: false,
          os_task_removed: false,
        };
      }
      const [removed] = previewAutopilotSchedules.splice(idx, 1);
      return {
        schedule_id: scheduleId,
        deleted: true,
        os_task_removed: removed?.os_task_registered ?? false,
      };
    },
    async runAutopilotScheduleNow(
      request: RunAutopilotScheduleNowRequest,
    ): Promise<AutopilotRunExecutionDto> {
      const sched = previewAutopilotSchedules.find(
        (s) => s.schedule_id === request.schedule_id,
      );
      if (!sched) {
        throw new DesktopCommandError({
          code: "autopilot_schedule_not_found",
          message: `未找到定时策略 '${request.schedule_id}'`,
        });
      }
      const reqMode = request.requested_mode ?? "dry_run";
      if (reqMode === "auto_execute") {
        if (sched.mode !== "auto_execute") {
          throw new DesktopCommandError({
            code: "autopilot_auto_execute_not_allowed",
            message: "策略为仅预检模式，拒绝自动执行",
          });
        }
        if (request.confirm_policy_hash !== sched.policy_fingerprint) {
          throw new DesktopCommandError({
            code: "schedule_fingerprint_mismatch",
            message: "策略指纹不匹配",
          });
        }
      }
      const now = Date.now();
      const run: AutopilotRunRecordDto = {
        run_id: `aprun-preview-${previewAutopilotSeq++}`,
        schedule_id: sched.schedule_id,
        trigger_source: "manual_test",
        mode: reqMode,
        status: "succeeded",
        candidates_found: 2,
        items_processed: reqMode === "auto_execute" ? 2 : 2,
        reclaimed_bytes: reqMode === "auto_execute" ? 320 * MIB : 0,
        cross_volume_moved_bytes: reqMode === "auto_execute" ? 320 * MIB : 0,
        same_volume_staged_bytes: 0,
        pending_async_bytes: 0,
        summary: `策略「${sched.name}」[${reqMode === "auto_execute" ? "受控自动执行" : "只读预检"}]完成`,
        report_json: null,
        started_at_ms: now,
        finished_at_ms: now + 120,
      };
      previewAutopilotRuns.unshift(run);
      sched.last_run_at_ms = now;
      return {
        run: structuredClone(run),
        evaluation: {
          schedule_id: sched.schedule_id,
          schedule_kind: sched.schedule_kind,
          volume: sched.volume,
          policy_fingerprint: sched.policy_fingerprint,
          requested_mode: reqMode,
          effective_mode: reqMode,
          status: "succeeded",
          downgraded_to_preflight: false,
          block_reason: null,
          quarantine_target_volume: "D:",
          required_quarantine_free_bytes: 2 * GIB + 384 * MIB,
          available_quarantine_free_bytes: 180 * GIB,
          candidates_evaluated: 2,
          approved_candidates: [],
          skipped_candidates: [],
          total_approved_bytes: 320 * MIB,
          circuit_breaker_hit: false,
          summary: run.summary,
        },
        executed_items: reqMode === "auto_execute" ? 2 : 0,
        failed_items: 0,
        warnings: [],
      };
    },
    async listAutopilotRuns(
      request?: ListAutopilotRunsRequest | null,
    ): Promise<AutopilotRunListDto> {
      const filtered = previewAutopilotRuns.filter((r) => {
        if (request?.schedule_id && r.schedule_id !== request.schedule_id)
          return false;
        if (
          request?.trigger_source &&
          r.trigger_source !== request.trigger_source
        )
          return false;
        if (request?.mode && r.mode !== request.mode) return false;
        if (request?.status && r.status !== request.status) return false;
        return true;
      });
      const offset = request?.offset ?? 0;
      const limit = request?.limit ?? 50;
      const page = filtered.slice(offset, offset + limit);
      return {
        items: structuredClone(page),
        summary: computePreviewAutopilotSummary(),
        total_count: filtered.length,
        has_more: offset + page.length < filtered.length,
      };
    },
    async syncAutopilotOsTask(
      request: SyncAutopilotOsTaskRequest,
    ): Promise<SyncAutopilotOsTaskResponseDto> {
      const sched = previewAutopilotSchedules.find(
        (s) => s.schedule_id === request.schedule_id,
      );
      if (!sched) {
        throw new DesktopCommandError({
          code: "autopilot_schedule_not_found",
          message: `未找到定时策略 '${request.schedule_id}'`,
        });
      }
      sched.os_task_registered = request.register;
      sched.updated_at_ms = Date.now();
      return {
        schedule: structuredClone(sched),
        os_task_path: sched.os_task_path,
        registered: request.register,
        command_preview:
          sched.cli_apply_command ?? sched.cli_dry_run_command,
        run_level: "TASK_RUNLEVEL_LUA",
      };
    },
    async listUserPlaybooks(): Promise<UserPlaybookListDto> {
      const defaultDef: UserPlaybookDefinitionDto = {
        schema_version: 1,
        id: "weekly-dev-relief",
        name: "每周开发环境减负剧本",
        description: "隔离 60 天休眠构建产物并清理安全开发缓存",
        target_volume: "C:",
        steps: [
          {
            step_id: "safe-dev-cache",
            recipe_kind: "software_safe_cache",
            enabled_by_default: true,
            params: { categories: ["dev", "ai"], clean_mode: "quarantine" },
          },
          {
            step_id: "dormant-builds",
            recipe_kind: "dormant_project_artifacts",
            enabled_by_default: true,
            params: { ecosystems: ["cargo", "node"], min_dormant_days: 60 },
          },
        ],
      };
      const rawYaml = `schema_version: 1\nid: weekly-dev-relief\nname: 每周开发环境减负剧本\ntarget_volume: C:\nsteps:\n  - step_id: safe-dev-cache\n    recipe_kind: software_safe_cache\n    enabled_by_default: true\n`;
      if (!previewPlaybooksInitialized) {
        previewPlaybooksInitialized = true;
        previewUserPlaybooks.push({
          id: defaultDef.id,
          name: defaultDef.name,
          description: defaultDef.description ?? "",
          target_volume: defaultDef.target_volume ?? "C:",
          step_count: defaultDef.steps.length,
          file_name: `${defaultDef.id}.yaml`,
          file_path: `D:\\DiskPulse\\data\\playbooks\\${defaultDef.id}.yaml`,
          raw_yaml: rawYaml,
          redacted_export_yaml: rawYaml,
          definition: defaultDef,
        });
      }
      return {
        playbooks_dir: "D:\\DiskPulse\\data\\playbooks",
        playbooks: structuredClone(previewUserPlaybooks),
        parse_warnings: [],
        allowed_recipes: [
          "software_safe_cache",
          "dormant_project_artifacts",
          "docker_wsl_slim",
          "wof_in_place_compress",
          "onedrive_dehydrate",
          "im_cold_media_archive",
          "version_family_quarantine",
          "duplicate_quarantine",
        ],
      };
    },
    async saveUserPlaybook(
      request: SaveUserPlaybookRequest,
    ): Promise<UserPlaybookEntryDto> {
      const def: UserPlaybookDefinitionDto = request.definition ?? {
        schema_version: 1,
        id: "imported-playbook",
        name: "导入剧本",
        description: "",
        target_volume: "C:",
        steps: [
          {
            step_id: "step-1",
            recipe_kind: "software_safe_cache",
            enabled_by_default: true,
            params: {},
          },
        ],
      };
      const rawYaml =
        request.raw_yaml ??
        `schema_version: ${def.schema_version}\nid: ${def.id}\nname: ${def.name}\n`;
      const entry: UserPlaybookEntryDto = {
        id: def.id,
        name: def.name,
        description: def.description ?? "",
        target_volume: def.target_volume ?? null,
        step_count: def.steps.length,
        file_name: `${def.id}.yaml`,
        file_path: `D:\\DiskPulse\\data\\playbooks\\${def.id}.yaml`,
        raw_yaml: rawYaml,
        redacted_export_yaml: rawYaml,
        definition: structuredClone(def),
      };
      const existingIdx = previewUserPlaybooks.findIndex((p) => p.id === def.id);
      if (existingIdx >= 0) {
        if (request.overwrite === false) {
          throw new DesktopCommandError({
            code: "playbook_already_exists",
            message: `剧本 '${def.id}' 已存在`,
          });
        }
        previewUserPlaybooks[existingIdx] = entry;
      } else {
        previewUserPlaybooks.push(entry);
      }
      return structuredClone(entry);
    },
    async deleteUserPlaybook(
      playbookId: string,
    ): Promise<DeleteUserPlaybookResultDto> {
      const idx = previewUserPlaybooks.findIndex((p) => p.id === playbookId);
      if (idx < 0) {
        throw new DesktopCommandError({
          code: "playbook_not_found",
          message: `未找到剧本 '${playbookId}'`,
        });
      }
      const [removed] = previewUserPlaybooks.splice(idx, 1);
      if (!removed) {
        throw new DesktopCommandError({
          code: "playbook_not_found",
          message: `未找到剧本 '${playbookId}'`,
        });
      }
      return {
        deleted_id: removed.id,
        file_name: removed.file_name,
        file_path: removed.file_path,
      };
    },
    async previewUserPlaybook(
      request: PreviewUserPlaybookRequest,
    ): Promise<ActionPlan> {
      const pb = previewUserPlaybooks.find((p) => p.id === request.playbook_id);
      if (!pb) {
        throw new DesktopCommandError({
          code: "playbook_not_found",
          message: `未找到剧本 '${request.playbook_id}'`,
        });
      }
      const vol = request.volume ?? pb.target_volume ?? "C:";
      const quarantinePolicy: QuarantineModePolicy =
        request.quarantine_policy ?? "auto";
      const now = Date.now();
      const planId = `plan-playbook-${pb.id}-${++previewPlanSeq}`;
      const stepId = `pb-${pb.definition.steps[0]?.step_id ?? "step-1"}-safe-cache-001`;
      const estBytes = Math.round(2.4 * GIB);
      const plan: ActionPlan = {
        plan_id: planId,
        recipe_kind: "custom_playbook",
        volume: vol,
        scan_generation: 1,
        title: `自定义剧本：${pb.name}`,
        created_at_ms: now,
        expires_at_ms: now + 15 * 60 * 1000,
        requires_elevation: false,
        reversibility: "reversible",
        interrupted_entities: [],
        warnings: [],
        confirmations: [],
        estimated_reclaim: {
          min_bytes: estBytes,
          max_bytes: estBytes,
          confidence: "medium",
          basis: "custom_playbook_steps_sum",
        },
        steps: [
          {
            step_id: stepId,
            label: "移入隔离区 npm 缓存",
            kind: "quarantine_target",
            required: false,
            default_enabled: pb.definition.steps[0]?.enabled_by_default ?? true,
            critical: false,
            depends_on: [],
            reversible: true,
            requires_elevation: false,
            confirmation_key: null,
            params_preview: {
              playbook_id: pb.id,
              playbook_step_id: pb.definition.steps[0]?.step_id ?? "step-1",
              playbook_recipe:
                pb.definition.steps[0]?.recipe_kind ?? "software_safe_cache",
              path: `${vol}\\Users\\Developer\\AppData\\Local\\npm-cache`,
              bytes: String(estBytes),
            },
          },
          {
            step_id: "settle-and-audit",
            label: "结算自定义剧本空间变化并写入不可变审计日志",
            kind: "settle_and_audit",
            required: true,
            default_enabled: true,
            critical: false,
            depends_on: [],
            reversible: true,
            requires_elevation: false,
            confirmation_key: null,
            params_preview: {},
          },
        ],
        plan_fingerprint: `preview-playbook-sha256-${planId}`,
      };
      previewActionPlans.set(planId, {
        plan,
        state: "previewed",
        cleanMode: "quarantine",
        quarantinePolicy,
        targets: new Map([
          [
            stepId,
            {
              fullPath: `${vol}\\Users\\Developer\\AppData\\Local\\npm-cache`,
              identity: "npm 缓存",
              bytes: estBytes,
            },
          ],
        ]),
        v17Meta: { playbookId: pb.id },
      });
      return structuredClone(plan);
    },
    async subscribeSentinelEvents(): Promise<() => void> {
      return () => {};
    },
    async checkAppUpdates() {
      return {
        status: "up_to_date" as const,
        current_version: "2.0.0",
        latest_version: "2.0.0",
        release_tag: "v2.0.0",
        release_name: "DiskPulse v2.0.0",
        release_url: "https://github.com/weiweimhy/diskpulse/releases",
        published_at: new Date().toISOString(),
        prerelease: false,
        release_notes: "预览模式：当前已是最新版本。",
        assets: [],
        checked_at: Date.now(),
        from_cache: false,
        skipped_version: null,
        error_message: null,
        repo_url: "https://github.com/weiweimhy/diskpulse/releases",
      };
    },
    async getAppUpdateStatus() {
      return null;
    },
    async getAppUpdateDownloadState() {
      return {
        revision: 0,
        phase: "idle" as const,
        install_kind: "dev" as const,
        can_auto_install: false,
        unsupported_reason: "浏览器预览模式不支持应用内原地替换，请使用打包后的便携版。",
        target_version: null,
        release_tag: null,
        asset_name: null,
        downloaded_bytes: 0,
        total_bytes: null,
        bytes_per_second: 0,
        sha256_expected: null,
        sha256_actual: null,
        verified: false,
        downloaded_file_path: null,
        error_message: null,
        updated_at: Date.now(),
      };
    },
    async downloadAppUpdate() {
      return {
        revision: 1,
        phase: "error" as const,
        install_kind: "dev" as const,
        can_auto_install: false,
        unsupported_reason: "浏览器预览模式不支持下载更新包。",
        target_version: null,
        release_tag: null,
        asset_name: null,
        downloaded_bytes: 0,
        total_bytes: null,
        bytes_per_second: 0,
        sha256_expected: null,
        sha256_actual: null,
        verified: false,
        downloaded_file_path: null,
        error_message: "浏览器预览模式不支持应用内下载更新。",
        updated_at: Date.now(),
      };
    },
    async cancelAppUpdateDownload() {
      return {
        revision: 1,
        phase: "cancelled" as const,
        install_kind: "dev" as const,
        can_auto_install: false,
        unsupported_reason: "浏览器预览模式不支持应用内下载更新。",
        target_version: null,
        release_tag: null,
        asset_name: null,
        downloaded_bytes: 0,
        total_bytes: null,
        bytes_per_second: 0,
        sha256_expected: null,
        sha256_actual: null,
        verified: false,
        downloaded_file_path: null,
        error_message: null,
        updated_at: Date.now(),
      };
    },
    async installAppUpdate() {
      return {
        started: false,
        should_exit: false,
        helper_pid: null,
        error: "浏览器预览模式不支持安装更新。",
      };
    },
    async openExternalUrl(url: string) {
      if (typeof window !== "undefined") {
        window.open(url, "_blank", "noopener,noreferrer");
      }
    },
    async subscribeUpdateDownloadProgress(): Promise<() => void> {
      return () => {};
    },
  };
}
