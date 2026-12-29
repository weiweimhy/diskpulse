import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { OPERATION_PROGRESS_EVENT } from "../types/ipc";
import type {
  ActionDryRunPlanDto,
  ActionExecutionResultDto,
  ActionPlan,
  AppBootstrapDto,
  ApplyEnvRedirectParams,
  AuditLogListDto,
  BatchCleanProgressEvent,
  BatchEnvRedirectItemInput,
  BatchEnvRedirectResultDto,
  BatchPurgeReportDto,
  BatchQuarantineRestoreReportDto,
  BatchSafeCleanPlanDto,
  BatchSafeCleanRequest,
  BatchSafeCleanResultDto,
  CommandErrorPayload,
  DataDirOpenTarget,
  DesktopNotificationRequest,
  DirectoryProfileDto,
  DiscoverDormantProjectsRequest,
  DiscoverImColdMediaRequest,
  DiscoverVersionFamiliesRequest,
  DockerWslProbeReport,
  DormantProjectsReportDto,
  EnvMigrationMode,
  ConfigRelocationProbeReportDto,
  EnvRedirectApplyResultDto,
  EnvRedirectListDto,
  EnvRedirectRevertResultDto,
  ImArchiveBatchListDto,
  ImColdMediaDiscoveryReportDto,
  InspectSoftwareAttributedDataRequest,
  ListImArchiveBatchesRequest,
  ListRelocationRecordsRequest,
  ProbeConfigRelocationsRequest,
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
  ExportReportRequest,
  ExportReportResultDto,
  GovernanceOverviewDto,
  GracefulCloseBatchParams,
  GracefulCloseBatchResultDto,
  GracefulCloseProcessParams,
  GracefulCloseResultDto,
  HelperStatus,
  HomeOverviewDto,
  IgnoredPathEntryDto,
  InspectRemediationParams,
  JunctionListDto,
  JunctionRecoveryResultDto,
  JunctionRestoreReportDto,
  LargeFilesParams,
  LargeFilesResponse,
  ListAuditLogsParams,
  ListJunctionEntriesParams,
  ListQuarantineItemsParams,
  ListWofBatchesRequest,
  NodeProfileParams,
  OperationProgressEventDto,
  PlanReceipt,
  PreviewSoftwarePlanRequest,
  PurgeItemReportDto,
  QuarantineBatchPurgeMode,
  QuarantineListDto,
  QuarantineRestoreReportDto,
  RecoveryStrategy,
  RemediationActionRequest,
  RemediationInspectionDto,
  SaveSnapshotReportDto,
  ScanSessionDto,
  ScanVolumeParams,
  SearchExplorerNodesParams,
  SearchNodesResponse,
  SentinelServiceStatusDto,
  SnapshotMeta,
  SoftwareAggregationParams,
  SoftwareAggregationResponse,
  ThemeMode,
  TreemapResponse,
  TreemapTilesParams,
  UndoWofBatchRequest,
  UndoWofBatchResultDto,
  UpdateUserPreferencesRequest,
  UserPreferencesDto,
  UserRuleListDto,
  UserRuleMutationResultDto,
  UsnTelemetrySnapshot,
  VolumeDriveInfo,
  WofBatchListDto,
  WofCompressionEstimateDto,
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
  ListUninstallSessionsRequest,
  UninstallSessionListDto,
  DismissUninstallSessionRequest,
  UninstallSessionRecordDto,
  DiscoverDuplicateFilesRequest,
  DuplicateDiscoveryReportDto,
  ListUsnGovernanceAdvisoriesRequest,
  UsnGovernanceAdvisoryListDto,
  SnoozeUsnAdvisoryRequest,
  MuteUsnAdvisoryPathRequest,
  UnmuteUsnAdvisoryPathRequest,
  UnmuteUsnAdvisoryPathResponseDto,
  UsnAdvisoryCooldownItemDto,
  SentinelSurgeCheckEventDto,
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
  AutopilotScheduledRunEventDto,
  UserPlaybookListDto,
  SaveUserPlaybookRequest,
  UserPlaybookEntryDto,
  DeleteUserPlaybookResultDto,
  PreviewUserPlaybookRequest,
  AppUpdateCheckRequest,
  AppUpdateCheckResultDto,
  AppUpdateDownloadStateDto,
  AppUpdateInstallRequest,
  AppUpdateInstallResultDto,
} from "../types/ipc";

/**
 * Typed error raised by Tauri or preview bridge calls with a machine-readable `code`.
 */
export class DesktopCommandError extends Error {
  readonly code: string;
  readonly detail?: string | null;

  constructor(payload: CommandErrorPayload) {
    super(payload.message);
    this.name = "DesktopCommandError";
    this.code = payload.code;
    this.detail = payload.detail ?? null;
  }
}

export function normalizeCommandError(err: unknown): DesktopCommandError {
  if (err instanceof DesktopCommandError) {
    return err;
  }
  if (typeof err === "object" && err !== null) {
    const record = err as Record<string, unknown>;
    if (typeof record.code === "string" && typeof record.message === "string") {
      return new DesktopCommandError({
        code: record.code,
        message: record.message,
        detail: typeof record.detail === "string" ? record.detail : null,
      });
    }
  }
  if (err instanceof Error) {
    return new DesktopCommandError({
      code: "internal_error",
      message: err.message,
    });
  }
  return new DesktopCommandError({
    code: "internal_error",
    message: String(err ?? "未知错误"),
  });
}

export interface DesktopBridge {
  getAppBootstrap(): Promise<AppBootstrapDto>;
  setTheme(theme: ThemeMode): Promise<void>;
  getUserPreferences(volume?: string | null): Promise<UserPreferencesDto>;
  updateUserPreferences(
    request: UpdateUserPreferencesRequest,
  ): Promise<UserPreferencesDto>;
  listVolumes(): Promise<VolumeDriveInfo[]>;
  getHelperStatus(): Promise<HelperStatus>;
  releaseHelper(): Promise<HelperStatus>;
  scanVolume(params: ScanVolumeParams): Promise<ScanSessionDto>;
  getHomeOverview(
    volume: string,
    baseSnapshotId?: string | null,
  ): Promise<HomeOverviewDto>;
  listSnapshots(volume?: string | null): Promise<SnapshotMeta[]>;
  createSnapshot(
    volume: string,
    label: string,
    isPinned: boolean,
  ): Promise<SaveSnapshotReportDto>;
  renameSnapshot(id: string, label: string): Promise<SnapshotMeta>;
  setSnapshotPinned(id: string, isPinned: boolean): Promise<SnapshotMeta>;
  deleteSnapshot(id: string, forceIfPinned?: boolean): Promise<boolean>;
  getExplorerChildren(
    params: ExplorerChildrenParams,
  ): Promise<ExplorerChildrenResponse>;
  getTreemapTiles(params: TreemapTilesParams): Promise<TreemapResponse>;
  searchExplorerNodes(
    params: SearchExplorerNodesParams,
  ): Promise<SearchNodesResponse>;
  getNodeProfile(params: NodeProfileParams): Promise<DirectoryProfileDto>;
  getLargeFiles?(params: LargeFilesParams): Promise<LargeFilesResponse>;
  getSoftwareAggregation(
    params: SoftwareAggregationParams,
  ): Promise<SoftwareAggregationResponse>;
  discoverDormantProjects?(
    request: DiscoverDormantProjectsRequest,
  ): Promise<DormantProjectsReportDto>;
  probeDockerWsl?(): Promise<DockerWslProbeReport>;
  estimateWofCompression?(
    request: EstimateWofCompressionRequest,
  ): Promise<WofCompressionEstimateDto>;
  listWofBatches?(request?: ListWofBatchesRequest): Promise<WofBatchListDto>;
  undoWofBatch?(request: UndoWofBatchRequest): Promise<UndoWofBatchResultDto>;
  inspectRemediationTarget(
    params: InspectRemediationParams,
  ): Promise<RemediationInspectionDto>;
  previewRemediationAction(
    request: RemediationActionRequest,
  ): Promise<ActionDryRunPlanDto>;
  executeRemediationAction(
    request: RemediationActionRequest,
  ): Promise<ActionExecutionResultDto>;
  previewBatchSafeClean(
    request: BatchSafeCleanRequest,
  ): Promise<BatchSafeCleanPlanDto>;
  executeBatchSafeClean(
    request: BatchSafeCleanRequest,
  ): Promise<BatchSafeCleanResultDto>;
  previewSoftwarePlan?(
    request: PreviewSoftwarePlanRequest,
  ): Promise<ActionPlan>;
  executeSoftwarePlan?(
    request: ExecuteSoftwarePlanRequest,
  ): Promise<PlanReceipt>;
  subscribeBatchCleanProgress?(
    handler: (event: BatchCleanProgressEvent) => void,
  ): Promise<() => void>;
  subscribeOperationProgress?(
    handler: (event: OperationProgressEventDto) => void,
  ): Promise<() => void>;
  pickFolder?(
    title?: string | null,
    initialDir?: string | null,
  ): Promise<string | null>;
  cancelOperation?(taskId: string): Promise<boolean>;
  getGovernanceOverview(volume?: string | null): Promise<GovernanceOverviewDto>;
  listQuarantineItems(
    params?: ListQuarantineItemsParams,
  ): Promise<QuarantineListDto>;
  restoreQuarantineItem(id: string): Promise<QuarantineRestoreReportDto>;
  restoreQuarantineBatch?(
    ids: string[],
  ): Promise<BatchQuarantineRestoreReportDto>;
  purgeQuarantineItem(
    id: string,
    confirmed: boolean,
    confirmedBy?: string | null,
  ): Promise<PurgeItemReportDto>;
  purgeQuarantineBatch(
    mode: QuarantineBatchPurgeMode,
    confirmed: boolean,
    confirmedBy?: string | null,
  ): Promise<BatchPurgeReportDto>;
  purgeQuarantineSelected?(
    ids: string[],
    confirmed: boolean,
    confirmedBy?: string | null,
  ): Promise<BatchPurgeReportDto>;
  listJunctionEntries(
    params?: ListJunctionEntriesParams,
  ): Promise<JunctionListDto>;
  recoverInterruptedJunction(
    id: string,
    strategy: RecoveryStrategy,
  ): Promise<JunctionRecoveryResultDto>;
  restoreJunctionEntry(id: string): Promise<JunctionRestoreReportDto>;
  listEnvRedirects(
    preferredTargetDrive?: string | null,
  ): Promise<EnvRedirectListDto>;
  applyEnvRedirect(
    params: ApplyEnvRedirectParams,
  ): Promise<EnvRedirectApplyResultDto>;
  applyEnvRedirectsBatch?(
    items: BatchEnvRedirectItemInput[],
    migrationMode: EnvMigrationMode,
  ): Promise<BatchEnvRedirectResultDto>;
  revertEnvRedirect(envVar: string): Promise<EnvRedirectRevertResultDto>;
  discoverOneDriveDehydrateCandidates?(
    request: DiscoverOneDriveCandidatesRequest,
  ): Promise<OneDriveCandidatesReportDto>;
  probeKnownFolders?(
    request?: ProbeKnownFoldersRequest,
  ): Promise<KnownFoldersProbeReportDto>;
  probeConfigRelocations?(
    request?: ProbeConfigRelocationsRequest,
  ): Promise<ConfigRelocationProbeReportDto>;
  listRelocationRecords?(
    request?: ListRelocationRecordsRequest,
  ): Promise<RelocationRecordListDto>;
  rollbackRelocation?(
    request: RollbackRelocationRequest,
  ): Promise<RollbackRelocationReportDto>;
  discoverImColdMedia?(
    request?: DiscoverImColdMediaRequest,
  ): Promise<ImColdMediaDiscoveryReportDto>;
  listImArchiveBatches?(
    request?: ListImArchiveBatchesRequest,
  ): Promise<ImArchiveBatchListDto>;
  restoreImArchiveBatch?(
    request: RestoreImArchiveBatchRequest,
  ): Promise<RestoreImArchiveBatchReportDto>;
  discoverVersionFamilies?(
    request: DiscoverVersionFamiliesRequest,
  ): Promise<VersionFamilyDiscoveryReportDto>;
  inspectSoftwareAttributedData?(
    request: InspectSoftwareAttributedDataRequest,
  ): Promise<SoftwareAttributedDataInspectionDto>;
  probeMsixRelocation?(
    request?: ProbeMsixRelocationRequest,
  ): Promise<MsixRelocationProbeDto>;
  beginUninstallWatch?(
    request: BeginUninstallWatchRequest,
  ): Promise<BeginUninstallWatchResponseDto>;
  scanUninstallResidue?(
    request: ScanUninstallResidueRequest,
  ): Promise<ScanUninstallResidueResponseDto>;
  listUninstallSessions?(
    request?: ListUninstallSessionsRequest,
  ): Promise<UninstallSessionListDto>;
  dismissUninstallSession?(
    request: DismissUninstallSessionRequest,
  ): Promise<UninstallSessionRecordDto>;
  discoverDuplicateFiles?(
    request: DiscoverDuplicateFilesRequest,
  ): Promise<DuplicateDiscoveryReportDto>;
  listAuditLogs(params?: ListAuditLogsParams): Promise<AuditLogListDto>;
  openInExplorer(path: string): Promise<void>;
  listIgnoredPaths?(): Promise<IgnoredPathEntryDto[]>;
  addIgnoredPath?(
    path: string,
    note?: string | null,
  ): Promise<IgnoredPathEntryDto>;
  removeIgnoredPath?(path: string): Promise<boolean>;
  listUserRules?(): Promise<UserRuleListDto>;
  deleteUserRule?(ruleId: string): Promise<UserRuleMutationResultDto>;
  openDataDir?(target: DataDirOpenTarget): Promise<void>;
  gracefulCloseLockingProcess?(
    params: GracefulCloseProcessParams,
  ): Promise<GracefulCloseResultDto>;
  gracefulCloseLockingProcessesBatch?(
    params: GracefulCloseBatchParams,
  ): Promise<GracefulCloseBatchResultDto>;
  sendDesktopNotification?(
    request: DesktopNotificationRequest,
  ): Promise<boolean>;
  openWindowsAppsSettings?(): Promise<void>;
  getSoftwareIcons?(
    volume: string,
    softwareIds: string[],
  ): Promise<Record<string, string>>;
  exportReport?(
    request: ExportReportRequest,
  ): Promise<ExportReportResultDto | null>;
  getSentinelStatus?(): Promise<SentinelServiceStatusDto>;
  installSentinelService?(
    watchedVolumes: string[],
  ): Promise<SentinelServiceStatusDto>;
  uninstallSentinelService?(
    purgeConfig: boolean,
  ): Promise<SentinelServiceStatusDto>;
  getUsnTelemetry?(volume?: string | null): Promise<UsnTelemetrySnapshot>;
  acknowledgeUsnAlerts?(alertIds: string[]): Promise<void>;
  updateSentinelWatchConfig?(
    watchedVolumes: string[],
    surge10mMb: number,
    surge1hMb: number,
  ): Promise<void>;
  listUsnGovernanceAdvisories?(
    request?: ListUsnGovernanceAdvisoriesRequest | null,
  ): Promise<UsnGovernanceAdvisoryListDto>;
  snoozeUsnAdvisory?(
    request: SnoozeUsnAdvisoryRequest,
  ): Promise<UsnAdvisoryCooldownItemDto>;
  muteUsnAdvisoryPath?(
    request: MuteUsnAdvisoryPathRequest,
  ): Promise<UsnAdvisoryCooldownItemDto>;
  unmuteUsnAdvisoryPath?(
    request: UnmuteUsnAdvisoryPathRequest,
  ): Promise<UnmuteUsnAdvisoryPathResponseDto>;
  listAutopilotSchedules?(
    request?: ListAutopilotSchedulesRequest | null,
  ): Promise<AutopilotScheduleListDto>;
  saveAutopilotSchedule?(
    request: SaveAutopilotScheduleRequest,
  ): Promise<AutopilotScheduleItemDto>;
  deleteAutopilotSchedule?(
    scheduleId: string,
  ): Promise<DeleteAutopilotScheduleResponseDto>;
  runAutopilotScheduleNow?(
    request: RunAutopilotScheduleNowRequest,
  ): Promise<AutopilotRunExecutionDto>;
  listAutopilotRuns?(
    request?: ListAutopilotRunsRequest | null,
  ): Promise<AutopilotRunListDto>;
  syncAutopilotOsTask?(
    request: SyncAutopilotOsTaskRequest,
  ): Promise<SyncAutopilotOsTaskResponseDto>;
  listUserPlaybooks?(): Promise<UserPlaybookListDto>;
  saveUserPlaybook?(
    request: SaveUserPlaybookRequest,
  ): Promise<UserPlaybookEntryDto>;
  deleteUserPlaybook?(playbookId: string): Promise<DeleteUserPlaybookResultDto>;
  previewUserPlaybook?(
    request: PreviewUserPlaybookRequest,
  ): Promise<ActionPlan>;
  subscribeSentinelEvents?(handlers: {
    onSurgeCheck?: (payload?: SentinelSurgeCheckEventDto) => void;
    onScheduledSnapshotCreated?: () => void;
    onAutopilotScheduleRun?: (payload?: AutopilotScheduledRunEventDto) => void;
  }): Promise<() => void>;
  checkAppUpdates?(
    request?: AppUpdateCheckRequest,
  ): Promise<AppUpdateCheckResultDto>;
  getAppUpdateStatus?(): Promise<AppUpdateCheckResultDto | null>;
  getAppUpdateDownloadState?(): Promise<AppUpdateDownloadStateDto>;
  downloadAppUpdate?(): Promise<AppUpdateDownloadStateDto>;
  cancelAppUpdateDownload?(): Promise<AppUpdateDownloadStateDto>;
  installAppUpdate?(
    request?: AppUpdateInstallRequest,
  ): Promise<AppUpdateInstallResultDto>;
  openExternalUrl?(url: string): Promise<void>;
  subscribeUpdateDownloadProgress?(
    handler: (state: AppUpdateDownloadStateDto) => void,
  ): Promise<() => void>;
}

/**
 * Detects whether the frontend is running inside a real Tauri v2 WebView runtime.
 */
export function isTauriRuntime(): boolean {
  if (typeof window === "undefined") {
    return false;
  }
  const win = window as unknown as Record<string, unknown>;
  return "__TAURI_INTERNALS__" in win;
}

async function invokeChecked<T>(
  cmd: string,
  args?: Record<string, unknown>,
): Promise<T> {
  try {
    return await invoke<T>(cmd, args);
  } catch (err) {
    throw normalizeCommandError(err);
  }
}

function createTauriBridge(): DesktopBridge {
  return {
    getAppBootstrap(): Promise<AppBootstrapDto> {
      return invokeChecked<AppBootstrapDto>("get_app_bootstrap");
    },
    setTheme(theme: ThemeMode): Promise<void> {
      return invokeChecked<void>("set_theme", { theme });
    },
    getUserPreferences(volume?: string | null): Promise<UserPreferencesDto> {
      return invokeChecked<UserPreferencesDto>("get_user_preferences", {
        volume: volume ?? null,
      });
    },
    updateUserPreferences(
      request: UpdateUserPreferencesRequest,
    ): Promise<UserPreferencesDto> {
      return invokeChecked<UserPreferencesDto>("update_user_preferences", {
        request,
      });
    },
    listVolumes(): Promise<VolumeDriveInfo[]> {
      return invokeChecked<VolumeDriveInfo[]>("list_volumes");
    },
    getHelperStatus(): Promise<HelperStatus> {
      return invokeChecked<HelperStatus>("get_helper_status");
    },
    releaseHelper(): Promise<HelperStatus> {
      return invokeChecked<HelperStatus>("release_helper");
    },
    scanVolume(params: ScanVolumeParams): Promise<ScanSessionDto> {
      return invokeChecked<ScanSessionDto>("scan_volume", {
        volume: params.volume,
        prefer_mft: params.prefer_mft,
        auto_save_snapshot: params.auto_save_snapshot,
        snapshot_label: params.snapshot_label ?? null,
        apply_auto_baseline: params.apply_auto_baseline ?? null,
        task_id: params.task_id ?? null,
        use_sentinel_live_snapshot: params.use_sentinel_live_snapshot ?? null,
      });
    },
    getHomeOverview(
      volume: string,
      baseSnapshotId?: string | null,
    ): Promise<HomeOverviewDto> {
      return invokeChecked<HomeOverviewDto>("get_home_overview", {
        volume,
        base_snapshot_id: baseSnapshotId ?? null,
      });
    },
    listSnapshots(volume?: string | null): Promise<SnapshotMeta[]> {
      return invokeChecked<SnapshotMeta[]>("list_snapshots", {
        volume: volume ?? null,
      });
    },
    createSnapshot(
      volume: string,
      label: string,
      isPinned: boolean,
    ): Promise<SaveSnapshotReportDto> {
      return invokeChecked<SaveSnapshotReportDto>("create_snapshot", {
        volume,
        label,
        is_pinned: isPinned,
      });
    },
    renameSnapshot(id: string, label: string): Promise<SnapshotMeta> {
      return invokeChecked<SnapshotMeta>("rename_snapshot", { id, label });
    },
    setSnapshotPinned(id: string, isPinned: boolean): Promise<SnapshotMeta> {
      return invokeChecked<SnapshotMeta>("set_snapshot_pinned", {
        id,
        is_pinned: isPinned,
      });
    },
    deleteSnapshot(id: string, forceIfPinned = false): Promise<boolean> {
      return invokeChecked<boolean>("delete_snapshot", {
        id,
        force_if_pinned: forceIfPinned,
      });
    },
    getExplorerChildren(
      params: ExplorerChildrenParams,
    ): Promise<ExplorerChildrenResponse> {
      return invokeChecked<ExplorerChildrenResponse>("get_explorer_children", {
        volume: params.volume,
        mode: params.mode,
        parent_path_hash: params.parent_path_hash ?? null,
        base_snapshot_id: params.base_snapshot_id ?? null,
        target_snapshot_id: params.target_snapshot_id ?? null,
        risk_filter: params.risk_filter ?? null,
        query: params.query ?? null,
        noise_threshold_bytes: params.noise_threshold_bytes ?? null,
        offset: params.offset ?? null,
        limit: params.limit ?? null,
      });
    },
    getTreemapTiles(params: TreemapTilesParams): Promise<TreemapResponse> {
      return invokeChecked<TreemapResponse>("get_treemap_tiles", {
        volume: params.volume,
        mode: params.mode,
        root_path_hash: params.root_path_hash ?? null,
        base_snapshot_id: params.base_snapshot_id ?? null,
        target_snapshot_id: params.target_snapshot_id ?? null,
        max_tiles: params.max_tiles ?? null,
        risk_filter: params.risk_filter ?? null,
        noise_threshold_bytes: params.noise_threshold_bytes ?? null,
      });
    },
    searchExplorerNodes(
      params: SearchExplorerNodesParams,
    ): Promise<SearchNodesResponse> {
      return invokeChecked<SearchNodesResponse>("search_explorer_nodes", {
        volume: params.volume,
        mode: params.mode,
        query: params.query,
        risk_filter: params.risk_filter ?? null,
        base_snapshot_id: params.base_snapshot_id ?? null,
        target_snapshot_id: params.target_snapshot_id ?? null,
        offset: params.offset ?? null,
        limit: params.limit ?? null,
      });
    },
    getNodeProfile(params: NodeProfileParams): Promise<DirectoryProfileDto> {
      return invokeChecked<DirectoryProfileDto>("get_node_profile", {
        volume: params.volume,
        path_hash: params.path_hash,
        probe_authenticode: params.probe_authenticode ?? true,
      });
    },
    getLargeFiles(params: LargeFilesParams): Promise<LargeFilesResponse> {
      return invokeChecked<LargeFilesResponse>("get_large_files", {
        volume: params.volume,
        min_bytes: params.min_bytes ?? null,
        extension_group: params.extension_group ?? null,
        extensions: params.extensions ?? null,
        query: params.query ?? null,
        limit: params.limit ?? null,
        sort_by: params.sort_by ?? null,
      });
    },
    getSoftwareAggregation(
      params: SoftwareAggregationParams,
    ): Promise<SoftwareAggregationResponse> {
      return invokeChecked<SoftwareAggregationResponse>(
        "get_software_aggregation",
        {
          volume: params.volume,
          category: params.category ?? null,
          query: params.query ?? null,
          sort_by: params.sort_by ?? null,
          include_system:
            typeof params.include_system === "boolean"
              ? params.include_system
              : null,
          min_total_bytes: params.min_total_bytes ?? null,
        },
      );
    },
    discoverDormantProjects(
      request: DiscoverDormantProjectsRequest,
    ): Promise<DormantProjectsReportDto> {
      return invokeChecked<DormantProjectsReportDto>(
        "discover_dormant_projects",
        {
          request,
        },
      );
    },
    probeDockerWsl(): Promise<DockerWslProbeReport> {
      return invokeChecked<DockerWslProbeReport>("probe_docker_wsl");
    },
    estimateWofCompression(
      request: EstimateWofCompressionRequest,
    ): Promise<WofCompressionEstimateDto> {
      return invokeChecked<WofCompressionEstimateDto>(
        "estimate_wof_compression",
        {
          request,
        },
      );
    },
    listWofBatches(
      request?: ListWofBatchesRequest,
    ): Promise<WofBatchListDto> {
      return invokeChecked<WofBatchListDto>("list_wof_batches", {
        request: request ?? null,
      });
    },
    undoWofBatch(request: UndoWofBatchRequest): Promise<UndoWofBatchResultDto> {
      return invokeChecked<UndoWofBatchResultDto>("undo_wof_batch", {
        request,
      });
    },
    inspectRemediationTarget(
      params: InspectRemediationParams,
    ): Promise<RemediationInspectionDto> {
      return invokeChecked<RemediationInspectionDto>(
        "inspect_remediation_target",
        {
          volume: params.volume,
          path_hash: params.path_hash ?? null,
          full_path: params.full_path ?? null,
          quarantine_policy: params.quarantine_policy ?? null,
        },
      );
    },
    previewRemediationAction(
      request: RemediationActionRequest,
    ): Promise<ActionDryRunPlanDto> {
      return invokeChecked<ActionDryRunPlanDto>("preview_remediation_action", {
        request,
      });
    },
    executeRemediationAction(
      request: RemediationActionRequest,
    ): Promise<ActionExecutionResultDto> {
      return invokeChecked<ActionExecutionResultDto>(
        "execute_remediation_action",
        { request },
      );
    },
    previewBatchSafeClean(
      request: BatchSafeCleanRequest,
    ): Promise<BatchSafeCleanPlanDto> {
      return invokeChecked<BatchSafeCleanPlanDto>("preview_batch_safe_clean", {
        request,
      });
    },
    executeBatchSafeClean(
      request: BatchSafeCleanRequest,
    ): Promise<BatchSafeCleanResultDto> {
      return invokeChecked<BatchSafeCleanResultDto>("execute_batch_safe_clean", {
        request,
      });
    },
    previewSoftwarePlan(
      request: PreviewSoftwarePlanRequest,
    ): Promise<ActionPlan> {
      return invokeChecked<ActionPlan>("preview_software_plan", {
        request,
      });
    },
    executeSoftwarePlan(
      request: ExecuteSoftwarePlanRequest,
    ): Promise<PlanReceipt> {
      return invokeChecked<PlanReceipt>("execute_software_plan", {
        request,
      });
    },
    subscribeBatchCleanProgress(
      handler: (event: BatchCleanProgressEvent) => void,
    ): Promise<() => void> {
      return listen<BatchCleanProgressEvent>(
        "batch-safe-clean-progress",
        (event) => handler(event.payload),
      );
    },
    getGovernanceOverview(
      volume?: string | null,
    ): Promise<GovernanceOverviewDto> {
      return invokeChecked<GovernanceOverviewDto>("get_governance_overview", {
        volume: volume ?? null,
      });
    },
    listQuarantineItems(
      params?: ListQuarantineItemsParams,
    ): Promise<QuarantineListDto> {
      return invokeChecked<QuarantineListDto>("list_quarantine_items", {
        status: params?.status ?? null,
        location_mode: params?.location_mode ?? null,
        orig_volume: params?.orig_volume ?? null,
        expired_only: params?.expired_only ?? false,
        limit: params?.limit ?? null,
      });
    },
    restoreQuarantineItem(id: string): Promise<QuarantineRestoreReportDto> {
      return invokeChecked<QuarantineRestoreReportDto>(
        "restore_quarantine_item",
        { id },
      );
    },
    restoreQuarantineBatch(
      ids: string[],
    ): Promise<BatchQuarantineRestoreReportDto> {
      return invokeChecked<BatchQuarantineRestoreReportDto>(
        "restore_quarantine_batch",
        { ids },
      );
    },
    purgeQuarantineItem(
      id: string,
      confirmed: boolean,
      confirmedBy?: string | null,
    ): Promise<PurgeItemReportDto> {
      return invokeChecked<PurgeItemReportDto>("purge_quarantine_item", {
        id,
        confirmed,
        confirmed_by: confirmedBy ?? null,
      });
    },
    purgeQuarantineBatch(
      mode: QuarantineBatchPurgeMode,
      confirmed: boolean,
      confirmedBy?: string | null,
    ): Promise<BatchPurgeReportDto> {
      return invokeChecked<BatchPurgeReportDto>("purge_quarantine_batch", {
        mode,
        confirmed,
        confirmed_by: confirmedBy ?? null,
      });
    },
    purgeQuarantineSelected(
      ids: string[],
      confirmed: boolean,
      confirmedBy?: string | null,
    ): Promise<BatchPurgeReportDto> {
      return invokeChecked<BatchPurgeReportDto>("purge_quarantine_selected", {
        ids,
        confirmed,
        confirmed_by: confirmedBy ?? null,
      });
    },
    listJunctionEntries(
      params?: ListJunctionEntriesParams,
    ): Promise<JunctionListDto> {
      return invokeChecked<JunctionListDto>("list_junction_entries", {
        state_filter: params?.state_filter ?? null,
        interrupted_only: params?.interrupted_only ?? false,
        source_volume: params?.source_volume ?? null,
        limit: params?.limit ?? null,
      });
    },
    recoverInterruptedJunction(
      id: string,
      strategy: RecoveryStrategy,
    ): Promise<JunctionRecoveryResultDto> {
      return invokeChecked<JunctionRecoveryResultDto>(
        "recover_interrupted_junction",
        { id, strategy },
      );
    },
    restoreJunctionEntry(id: string): Promise<JunctionRestoreReportDto> {
      return invokeChecked<JunctionRestoreReportDto>("restore_junction_entry", {
        id,
      });
    },
    listEnvRedirects(
      preferredTargetDrive?: string | null,
    ): Promise<EnvRedirectListDto> {
      return invokeChecked<EnvRedirectListDto>("list_env_redirects", {
        preferred_target_drive: preferredTargetDrive ?? null,
      });
    },
    applyEnvRedirect(
      params: ApplyEnvRedirectParams,
    ): Promise<EnvRedirectApplyResultDto> {
      return invokeChecked<EnvRedirectApplyResultDto>("apply_env_redirect", {
        env_var: params.env_var,
        target_dir: params.target_dir,
        source_dir: params.source_dir ?? null,
        migration_mode: params.migration_mode ?? null,
      });
    },
    applyEnvRedirectsBatch(
      items: BatchEnvRedirectItemInput[],
      migrationMode: EnvMigrationMode,
    ): Promise<BatchEnvRedirectResultDto> {
      return invokeChecked<BatchEnvRedirectResultDto>(
        "apply_env_redirects_batch",
        {
          items,
          migration_mode: migrationMode,
        },
      );
    },
    revertEnvRedirect(envVar: string): Promise<EnvRedirectRevertResultDto> {
      return invokeChecked<EnvRedirectRevertResultDto>("revert_env_redirect", {
        env_var: envVar,
      });
    },
    discoverOneDriveDehydrateCandidates(
      request: DiscoverOneDriveCandidatesRequest,
    ): Promise<OneDriveCandidatesReportDto> {
      return invokeChecked<OneDriveCandidatesReportDto>(
        "discover_onedrive_dehydrate_candidates",
        { request },
      );
    },
    probeKnownFolders(
      request?: ProbeKnownFoldersRequest,
    ): Promise<KnownFoldersProbeReportDto> {
      return invokeChecked<KnownFoldersProbeReportDto>("probe_known_folders", {
        request: request ?? null,
      });
    },
    probeConfigRelocations(
      request?: ProbeConfigRelocationsRequest,
    ): Promise<ConfigRelocationProbeReportDto> {
      return invokeChecked<ConfigRelocationProbeReportDto>(
        "probe_config_relocations",
        {
          request: request ?? null,
        },
      );
    },
    listRelocationRecords(
      request?: ListRelocationRecordsRequest,
    ): Promise<RelocationRecordListDto> {
      return invokeChecked<RelocationRecordListDto>("list_relocation_records", {
        request: request ?? null,
      });
    },
    rollbackRelocation(
      request: RollbackRelocationRequest,
    ): Promise<RollbackRelocationReportDto> {
      return invokeChecked<RollbackRelocationReportDto>("rollback_relocation", {
        request,
      });
    },
    discoverImColdMedia(
      request?: DiscoverImColdMediaRequest,
    ): Promise<ImColdMediaDiscoveryReportDto> {
      return invokeChecked<ImColdMediaDiscoveryReportDto>(
        "discover_im_cold_media",
        {
          request: request ?? null,
        },
      );
    },
    listImArchiveBatches(
      request?: ListImArchiveBatchesRequest,
    ): Promise<ImArchiveBatchListDto> {
      return invokeChecked<ImArchiveBatchListDto>("list_im_archive_batches", {
        request: request ?? null,
      });
    },
    restoreImArchiveBatch(
      request: RestoreImArchiveBatchRequest,
    ): Promise<RestoreImArchiveBatchReportDto> {
      return invokeChecked<RestoreImArchiveBatchReportDto>(
        "restore_im_archive_batch",
        {
          request,
        },
      );
    },
    discoverVersionFamilies(
      request: DiscoverVersionFamiliesRequest,
    ): Promise<VersionFamilyDiscoveryReportDto> {
      return invokeChecked<VersionFamilyDiscoveryReportDto>(
        "discover_version_families",
        {
          request,
        },
      );
    },
    inspectSoftwareAttributedData(
      request: InspectSoftwareAttributedDataRequest,
    ): Promise<SoftwareAttributedDataInspectionDto> {
      return invokeChecked<SoftwareAttributedDataInspectionDto>(
        "inspect_software_attributed_data",
        {
          request,
        },
      );
    },
    probeMsixRelocation(
      request?: ProbeMsixRelocationRequest,
    ): Promise<MsixRelocationProbeDto> {
      return invokeChecked<MsixRelocationProbeDto>("probe_msix_relocation", {
        request: request
          ? {
              volume: request.volume ?? null,
              probe_with_elevation: request.probe_with_elevation ?? false,
            }
          : null,
      });
    },
    beginUninstallWatch(
      request: BeginUninstallWatchRequest,
    ): Promise<BeginUninstallWatchResponseDto> {
      return invokeChecked<BeginUninstallWatchResponseDto>(
        "begin_uninstall_watch",
        {
          request: {
            volume: request.volume ?? null,
            software_id: request.software_id,
            launch_method: request.launch_method ?? null,
            confirm_launch_official_uninstaller:
              request.confirm_launch_official_uninstaller ?? false,
          },
        },
      );
    },
    scanUninstallResidue(
      request: ScanUninstallResidueRequest,
    ): Promise<ScanUninstallResidueResponseDto> {
      return invokeChecked<ScanUninstallResidueResponseDto>(
        "scan_uninstall_residue",
        { request },
      );
    },
    listUninstallSessions(
      request?: ListUninstallSessionsRequest,
    ): Promise<UninstallSessionListDto> {
      return invokeChecked<UninstallSessionListDto>("list_uninstall_sessions", {
        request: request
          ? {
              status: request.status ?? null,
              active_only: request.active_only ?? false,
              limit: request.limit ?? null,
              offset: request.offset ?? null,
            }
          : null,
      });
    },
    dismissUninstallSession(
      request: DismissUninstallSessionRequest,
    ): Promise<UninstallSessionRecordDto> {
      return invokeChecked<UninstallSessionRecordDto>(
        "dismiss_uninstall_session",
        { request },
      );
    },
    discoverDuplicateFiles(
      request: DiscoverDuplicateFilesRequest,
    ): Promise<DuplicateDiscoveryReportDto> {
      return invokeChecked<DuplicateDiscoveryReportDto>(
        "discover_duplicate_files",
        {
          request: {
            volume: request.volume,
            scope_path: request.scope_path ?? null,
            min_file_bytes: request.min_file_bytes ?? null,
            max_groups: request.max_groups ?? null,
            retention_policy: request.retention_policy ?? null,
            task_id: request.task_id ?? null,
          },
        },
      );
    },
    listAuditLogs(params?: ListAuditLogsParams): Promise<AuditLogListDto> {
      return invokeChecked<AuditLogListDto>("list_audit_logs", {
        action_type: params?.action_type ?? null,
        success:
          typeof params?.success === "boolean" ? params.success : null,
        target_contains: params?.target_contains ?? null,
        limit: params?.limit ?? null,
        offset: params?.offset ?? null,
      });
    },
    openInExplorer(path: string): Promise<void> {
      return invokeChecked<void>("open_in_explorer", { path });
    },
    listIgnoredPaths(): Promise<IgnoredPathEntryDto[]> {
      return invokeChecked<IgnoredPathEntryDto[]>("list_ignored_paths");
    },
    addIgnoredPath(
      path: string,
      note?: string | null,
    ): Promise<IgnoredPathEntryDto> {
      return invokeChecked<IgnoredPathEntryDto>("add_ignored_path", {
        path,
        note: note ?? null,
      });
    },
    removeIgnoredPath(path: string): Promise<boolean> {
      return invokeChecked<boolean>("remove_ignored_path", { path });
    },
    listUserRules(): Promise<UserRuleListDto> {
      return invokeChecked<UserRuleListDto>("list_user_rules");
    },
    deleteUserRule(ruleId: string): Promise<UserRuleMutationResultDto> {
      return invokeChecked<UserRuleMutationResultDto>("delete_user_rule", {
        rule_id: ruleId,
      });
    },
    openDataDir(target: DataDirOpenTarget): Promise<void> {
      return invokeChecked<void>("open_data_dir", { target });
    },
    gracefulCloseLockingProcess(
      params: GracefulCloseProcessParams,
    ): Promise<GracefulCloseResultDto> {
      return invokeChecked<GracefulCloseResultDto>(
        "graceful_close_locking_process",
        {
          pid: params.pid,
          process_start_time_100ns: params.process_start_time_100ns,
          target_path: params.target_path,
          wait_timeout_ms: params.wait_timeout_ms ?? null,
        },
      );
    },
    gracefulCloseLockingProcessesBatch(
      params: GracefulCloseBatchParams,
    ): Promise<GracefulCloseBatchResultDto> {
      return invokeChecked<GracefulCloseBatchResultDto>(
        "graceful_close_locking_processes_batch",
        {
          targets: params.targets,
          target_path: params.target_path,
          wait_timeout_ms: params.wait_timeout_ms ?? null,
        },
      );
    },
    sendDesktopNotification(
      request: DesktopNotificationRequest,
    ): Promise<boolean> {
      return invokeChecked<boolean>("send_desktop_notification", {
        request: {
          title: request.title,
          body: request.body,
          severity: request.severity ?? "info",
          duration_ms: request.duration_ms ?? null,
          force_when_focused: request.force_when_focused ?? false,
          dedup_key: request.dedup_key ?? null,
        },
      });
    },
    openWindowsAppsSettings(): Promise<void> {
      return invokeChecked<void>("open_windows_apps_settings");
    },
    getSoftwareIcons(
      volume: string,
      softwareIds: string[],
    ): Promise<Record<string, string>> {
      return invokeChecked<Record<string, string>>("get_software_icons", {
        volume,
        software_ids: softwareIds,
      });
    },
    exportReport(
      request: ExportReportRequest,
    ): Promise<ExportReportResultDto | null> {
      return invokeChecked<ExportReportResultDto | null>("export_report", {
        request,
      });
    },
    pickFolder(
      title?: string | null,
      initialDir?: string | null,
    ): Promise<string | null> {
      return invokeChecked<string | null>("pick_folder", {
        title: title ?? null,
        initial_dir: initialDir ?? null,
      });
    },
    cancelOperation(taskId: string): Promise<boolean> {
      return invokeChecked<boolean>("cancel_operation", {
        task_id: taskId,
      });
    },
    subscribeOperationProgress(
      handler: (event: OperationProgressEventDto) => void,
    ): Promise<() => void> {
      return listen<OperationProgressEventDto>(
        OPERATION_PROGRESS_EVENT,
        (event) => {
          handler(event.payload);
        },
      );
    },
    getSentinelStatus(): Promise<SentinelServiceStatusDto> {
      return invokeChecked<SentinelServiceStatusDto>("get_sentinel_status");
    },
    installSentinelService(
      watchedVolumes: string[],
    ): Promise<SentinelServiceStatusDto> {
      return invokeChecked<SentinelServiceStatusDto>("install_sentinel_service", {
        watched_volumes: watchedVolumes,
      });
    },
    uninstallSentinelService(
      purgeConfig: boolean,
    ): Promise<SentinelServiceStatusDto> {
      return invokeChecked<SentinelServiceStatusDto>(
        "uninstall_sentinel_service",
        {
          purge_config: purgeConfig,
        },
      );
    },
    getUsnTelemetry(volume?: string | null): Promise<UsnTelemetrySnapshot> {
      return invokeChecked<UsnTelemetrySnapshot>("get_usn_telemetry", {
        volume: volume ?? null,
      });
    },
    acknowledgeUsnAlerts(alertIds: string[]): Promise<void> {
      return invokeChecked<void>("acknowledge_usn_alerts", {
        alert_ids: alertIds,
      });
    },
    updateSentinelWatchConfig(
      watchedVolumes: string[],
      surge10mMb: number,
      surge1hMb: number,
    ): Promise<void> {
      return invokeChecked<void>("update_sentinel_watch_config", {
        watched_volumes: watchedVolumes,
        surge_10m_mb: surge10mMb,
        surge_1h_mb: surge1hMb,
      });
    },
    listUsnGovernanceAdvisories(
      request?: ListUsnGovernanceAdvisoriesRequest | null,
    ): Promise<UsnGovernanceAdvisoryListDto> {
      return invokeChecked<UsnGovernanceAdvisoryListDto>(
        "list_usn_governance_advisories",
        {
          request: request ?? null,
        },
      );
    },
    snoozeUsnAdvisory(
      request: SnoozeUsnAdvisoryRequest,
    ): Promise<UsnAdvisoryCooldownItemDto> {
      return invokeChecked<UsnAdvisoryCooldownItemDto>("snooze_usn_advisory", {
        request,
      });
    },
    muteUsnAdvisoryPath(
      request: MuteUsnAdvisoryPathRequest,
    ): Promise<UsnAdvisoryCooldownItemDto> {
      return invokeChecked<UsnAdvisoryCooldownItemDto>(
        "mute_usn_advisory_path",
        {
          request,
        },
      );
    },
    unmuteUsnAdvisoryPath(
      request: UnmuteUsnAdvisoryPathRequest,
    ): Promise<UnmuteUsnAdvisoryPathResponseDto> {
      return invokeChecked<UnmuteUsnAdvisoryPathResponseDto>(
        "unmute_usn_advisory_path",
        {
          request,
        },
      );
    },
    listAutopilotSchedules(
      request?: ListAutopilotSchedulesRequest | null,
    ): Promise<AutopilotScheduleListDto> {
      return invokeChecked<AutopilotScheduleListDto>("list_autopilot_schedules", {
        request: request ?? null,
      });
    },
    saveAutopilotSchedule(
      request: SaveAutopilotScheduleRequest,
    ): Promise<AutopilotScheduleItemDto> {
      return invokeChecked<AutopilotScheduleItemDto>("save_autopilot_schedule", {
        request,
      });
    },
    deleteAutopilotSchedule(
      scheduleId: string,
    ): Promise<DeleteAutopilotScheduleResponseDto> {
      return invokeChecked<DeleteAutopilotScheduleResponseDto>(
        "delete_autopilot_schedule",
        {
          schedule_id: scheduleId,
        },
      );
    },
    runAutopilotScheduleNow(
      request: RunAutopilotScheduleNowRequest,
    ): Promise<AutopilotRunExecutionDto> {
      return invokeChecked<AutopilotRunExecutionDto>(
        "run_autopilot_schedule_now",
        {
          request,
        },
      );
    },
    listAutopilotRuns(
      request?: ListAutopilotRunsRequest | null,
    ): Promise<AutopilotRunListDto> {
      return invokeChecked<AutopilotRunListDto>("list_autopilot_runs", {
        request: request ?? null,
      });
    },
    syncAutopilotOsTask(
      request: SyncAutopilotOsTaskRequest,
    ): Promise<SyncAutopilotOsTaskResponseDto> {
      return invokeChecked<SyncAutopilotOsTaskResponseDto>(
        "sync_autopilot_os_task",
        {
          request,
        },
      );
    },
    listUserPlaybooks(): Promise<UserPlaybookListDto> {
      return invokeChecked<UserPlaybookListDto>("list_user_playbooks");
    },
    saveUserPlaybook(
      request: SaveUserPlaybookRequest,
    ): Promise<UserPlaybookEntryDto> {
      return invokeChecked<UserPlaybookEntryDto>("save_user_playbook", {
        request,
      });
    },
    deleteUserPlaybook(
      playbookId: string,
    ): Promise<DeleteUserPlaybookResultDto> {
      return invokeChecked<DeleteUserPlaybookResultDto>(
        "delete_user_playbook",
        {
          playbook_id: playbookId,
        },
      );
    },
    previewUserPlaybook(
      request: PreviewUserPlaybookRequest,
    ): Promise<ActionPlan> {
      return invokeChecked<ActionPlan>("preview_user_playbook", {
        request,
      });
    },
    async subscribeSentinelEvents(handlers: {
      onSurgeCheck?: (payload?: SentinelSurgeCheckEventDto) => void;
      onScheduledSnapshotCreated?: () => void;
      onAutopilotScheduleRun?: (payload?: AutopilotScheduledRunEventDto) => void;
    }): Promise<() => void> {
      const unlistenCheck = await listen<SentinelSurgeCheckEventDto | undefined>(
        "sentinel-surge-check",
        (event) => {
          handlers.onSurgeCheck?.(event.payload);
        },
      );
      let unlistenSnap: (() => void) | null = null;
      let unlistenAutopilot: (() => void) | null = null;
      try {
        unlistenSnap = await listen("sentinel-snapshot-created", () => {
          handlers.onScheduledSnapshotCreated?.();
        });
        unlistenAutopilot = await listen<
          AutopilotScheduledRunEventDto | undefined
        >("autopilot-schedule-run", (event) => {
          handlers.onAutopilotScheduleRun?.(event.payload);
        });
      } catch (err) {
        // P2-05: Release prior listeners if registering a subsequent one fails so no leak occurs.
        unlistenCheck();
        unlistenSnap?.();
        throw err;
      }
      return () => {
        unlistenCheck();
        unlistenSnap?.();
        unlistenAutopilot?.();
      };
    },
    checkAppUpdates(
      request?: AppUpdateCheckRequest,
    ): Promise<AppUpdateCheckResultDto> {
      return invokeChecked<AppUpdateCheckResultDto>("check_app_updates", {
        request: request ?? { force: false },
      });
    },
    getAppUpdateStatus(): Promise<AppUpdateCheckResultDto | null> {
      return invokeChecked<AppUpdateCheckResultDto | null>(
        "get_app_update_status",
      );
    },
    getAppUpdateDownloadState(): Promise<AppUpdateDownloadStateDto> {
      return invokeChecked<AppUpdateDownloadStateDto>(
        "get_app_update_download_state",
      );
    },
    downloadAppUpdate(): Promise<AppUpdateDownloadStateDto> {
      return invokeChecked<AppUpdateDownloadStateDto>("download_app_update");
    },
    cancelAppUpdateDownload(): Promise<AppUpdateDownloadStateDto> {
      return invokeChecked<AppUpdateDownloadStateDto>(
        "cancel_app_update_download",
      );
    },
    installAppUpdate(
      request?: AppUpdateInstallRequest,
    ): Promise<AppUpdateInstallResultDto> {
      return invokeChecked<AppUpdateInstallResultDto>("install_app_update", {
        request: request ?? { confirmed_active_tasks: false },
      });
    },
    openExternalUrl(url: string): Promise<void> {
      return invokeChecked<void>("open_external_url", { url });
    },
    async subscribeUpdateDownloadProgress(
      handler: (state: AppUpdateDownloadStateDto) => void,
    ): Promise<() => void> {
      const unlisten = await listen<AppUpdateDownloadStateDto>(
        "diskpulse://update-download-progress",
        (event) => {
          if (event.payload) {
            handler(event.payload);
          }
        },
      );
      return () => {
        unlisten();
      };
    },
  };
}

let activeBridgeOverride: DesktopBridge | null = null;
let cachedPreviewBridgeProxy: DesktopBridge | null = null;
let cachedPreviewBridgePromise: Promise<DesktopBridge> | null = null;
const tauriBridge = createTauriBridge();

function createUnavailableProdBridge(): DesktopBridge {
  return new Proxy({} as DesktopBridge, {
    get(_target, prop) {
      return () =>
        Promise.reject(
          new DesktopCommandError({
            code: "runtime_unavailable",
            message: `未检测到 Tauri 桌面运行时（调用 ${String(prop)} 失败），请通过 diskpulse.exe 启动应用。`,
          }),
        );
    },
  });
}

function createDevPreviewBridgeProxy(): DesktopBridge {
  return new Proxy({} as DesktopBridge, {
    get(_target, prop: keyof DesktopBridge) {
      return async (...args: unknown[]) => {
        if (!cachedPreviewBridgePromise) {
          cachedPreviewBridgePromise = import("./previewBridge").then((mod) =>
            mod.createPreviewBridge(),
          );
        }
        const real = await cachedPreviewBridgePromise;
        const fn = real[prop] as (...fnArgs: unknown[]) => unknown;
        return fn.apply(real, args);
      };
    },
  });
}

const unavailableProdBridge = createUnavailableProdBridge();

/**
 * Returns the active bridge (test override > Tauri IPC > dev-only lazy browser preview proxy).
 * Production builds tree-shake `previewBridge.ts` completely and fail closed if Tauri IPC is absent.
 */
export function getDesktopBridge(): DesktopBridge {
  if (activeBridgeOverride) {
    return activeBridgeOverride;
  }
  if (isTauriRuntime()) {
    return tauriBridge;
  }
  if (import.meta.env.PROD) {
    return unavailableProdBridge;
  }
  if (!cachedPreviewBridgeProxy) {
    cachedPreviewBridgeProxy = createDevPreviewBridgeProxy();
  }
  return cachedPreviewBridgeProxy;
}

/**
 * Overrides the bridge implementation (intended for Vitest unit/component tests).
 */
export function setDesktopBridgeForTests(bridge: DesktopBridge | null): void {
  activeBridgeOverride = bridge;
}
