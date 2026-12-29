import {
  AlertTriangle,
  Archive,
  ArrowRight,
  CheckCircle2,
  Clock,
  FolderOutput,
  FolderSymlink,
  Globe,
  HardDrive,
  History,
  Info,
  Leaf,
  Loader2,
  Lock,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AutopilotRunsSubView } from "../components/AutopilotRunsSubView";
import { ExportReportPopover } from "../components/ExportReportPopover";
import {
  ConfigAdaptersStrip,
  ImColdArchiveSubView,
  KnownFoldersAndRelocationLedgerView,
} from "../components/NativeRelocationSubViews";
import { RowQuickActions } from "../components/RowQuickActions";
import { WofLedgerTab } from "../components/WofLedgerTab";
import { getDesktopBridge, normalizeCommandError } from "../services/bridge";
import {
  formatBytes,
  formatCount,
  formatRuleCategoryLabel,
  formatTimestamp,
} from "../services/format";
import type {
  AuditLogListDto,
  AutopilotRunListDto,
  AutopilotRunMode,
  AutopilotRunStatus,
  AutopilotRunTriggerSource,
  BatchEnvRedirectItemInput,
  ConfigRelocationProbeReportDto,
  EnvMigrationMode,
  EnvRedirectItemDto,
  EnvRedirectListDto,
  ExportReportFormat,
  ExportReportRequest,
  ExportReportResultDto,
  GovernanceAuditSubView,
  GovernanceOverviewDto,
  GovernanceTabId,
  ImArchiveAppKind,
  ImArchiveBatchDto,
  ImArchiveBatchListDto,
  ImArchiveBatchStatus,
  ImColdMediaDiscoveryReportDto,
  InspectorPlanLaunchRef,
  InterruptedJunctionTaskDto,
  JunctionEntryDto,
  JunctionListDto,
  JunctionState,
  KnownFoldersProbeReportDto,
  NativeRelocationSubView,
  QuarantineItemDto,
  QuarantineItemStatus,
  QuarantineListDto,
  QuarantineLocationMode,
  QuarantineModePolicy,
  RecoveryStrategy,
  RelocationKind,
  RelocationRecordDto,
  RelocationRecordListDto,
  RelocationStatus,
  RestoreImArchiveBatchReportDto,
  RollbackRelocationReportDto,
  UndoWofBatchResultDto,
  VolumeDriveInfo,
  WofBatchItemDto,
  WofBatchListDto,
  WofBatchStatus,
} from "../types/ipc";

export interface GovernanceReclaimSummary {
  /** Real source-volume bytes newly freed by purging same-drive staged quarantine items, keyed by uppercase drive (e.g. "C:"). */
  purgedSameDriveByVolume: Record<
    string,
    { reclaimedBytes: number; actionsCount: number }
  >;
}

export interface GovernancePageProps {
  selectedVolume: string;
  volumes?: VolumeDriveInfo[];
  quarantinePolicy: QuarantineModePolicy;
  onChangeQuarantinePolicy: (policy: QuarantineModePolicy) => void;
  initialTab?: GovernanceTabId;
  onTabChange?: (tab: GovernanceTabId) => void;
  initialEnvSubView?: NativeRelocationSubView;
  onEnvSubViewChange?: (subView: NativeRelocationSubView) => void;
  initialAuditSubView?: GovernanceAuditSubView;
  onAuditSubViewChange?: (subView: GovernanceAuditSubView) => void;
  refreshSignal?: number;
  onGovernanceMutated?: (
    restoredPaths?: string[],
    reclaimSummary?: GovernanceReclaimSummary,
  ) => void;
  onOpenPlanLaunch?: (launch: InspectorPlanLaunchRef) => void;
  onOpenInExplorer?: (fullPath: string) => void;
  onCopyPath?: (fullPath: string) => void;
}

const AUDIT_PAGE_SIZE = 100;
const AUTOPILOT_RUNS_PAGE_SIZE = 20;
const WOF_PAGE_SIZE = 20;
const RELOC_PAGE_SIZE = 20;
const IM_ARCHIVE_PAGE_SIZE = 20;

export function isPrivilegedJunctionPath(
  sourcePath: string | null | undefined,
  targetPath?: string | null,
): boolean {
  const check = (raw: string | null | undefined): boolean => {
    if (!raw) return false;
    const normalized = raw.trim().replace(/\//g, "\\").toLowerCase();
    return (
      /^[a-z]:\\program files(\s*\(x86\))?\\/.test(normalized) ||
      /^[a-z]:\\programdata\\/.test(normalized)
    );
  };
  return check(sourcePath) || check(targetPath);
}

function extractDrivePrefix(rawPath: string | null | undefined): string {
  if (!rawPath) return "";
  const m = rawPath.trim().match(/^([A-Za-z]:)/);
  return m?.[1] ? m[1].toUpperCase() : "";
}

type PurgeConfirmState =
  | { kind: "single"; item: QuarantineItemDto }
  | { kind: "batch"; mode: "expired" | "all_active" }
  | { kind: "selected"; items: QuarantineItemDto[]; scopeLabel?: string };

const AUDIT_ACTION_LABELS: Record<string, string> = {
  direct_delete: "直接清理",
  quarantine_move: "移入隔离区",
  quarantine_restore: "隔离区恢复",
  quarantine_purge: "清空隔离区",
  junction_migrate: "无损搬家到其他盘",
  junction_rollback: "无损搬家回滚",
  junction_restore: "无损搬家迁回",
  command_exec: "受控命令执行",
  env_redirect: "默认存储改道",
  guard_blocked: "黑名单拦截",
  lock_check_blocked: "占用锁拦截",
  graceful_process_close: "温和关闭占用进程",
  wof_compress: "WOF 原地透明压缩",
  wof_undo: "WOF 压缩撤销",
  onedrive_dehydrate: "OneDrive 官方脱水",
  known_folder_redirect: "已知文件夹迁移",
  config_relocate: "配置感知迁移改道",
  im_cold_archive: "微信/QQ 冷媒体归档",
  im_cold_restore: "微信/QQ 冷媒体恢复",
  version_family_quarantine: "旧版本隔离清理",
  msix_native_move: "MSIX 应用原生移动",
  relocation_rollback: "原生迁移一键回滚",
  uninstall_launch: "发起官方卸载",
  uninstall_residue_reclaim: "卸载残留隔离回收",
  duplicate_quarantine: "重复文件隔离回收",
  autopilot_run: "受控定时 / CLI 自治执行",
  playbook_execute: "自定义剧本执行",
  ai_recipe_recommend: "AI 受控方案推荐",
};

const JUNCTION_STATE_LABELS: Record<JunctionState, string> = {
  preflight: "预检中",
  copying: "复制中",
  verified: "校验完成",
  swapped: "已切换待复读",
  active: "生效中",
  rolling_back: "回滚中",
  restored: "已迁回原盘",
};

export function GovernancePage({
  selectedVolume,
  volumes = [],
  quarantinePolicy,
  onChangeQuarantinePolicy,
  initialTab = "quarantine",
  onTabChange,
  initialEnvSubView = "config",
  onEnvSubViewChange,
  initialAuditSubView = "logs",
  onAuditSubViewChange,
  refreshSignal = 0,
  onGovernanceMutated,
  onOpenPlanLaunch,
  onOpenInExplorer,
  onCopyPath,
}: GovernancePageProps) {
  const [activeTab, setActiveTabState] = useState<GovernanceTabId>(initialTab);
  useEffect(() => {
    setActiveTabState(initialTab);
  }, [initialTab]);
  const selectTab = useCallback(
    (nextTab: GovernanceTabId) => {
      setActiveTabState(nextTab);
      onTabChange?.(nextTab);
    },
    [onTabChange],
  );
  const [envSubView, setEnvSubViewState] =
    useState<NativeRelocationSubView>(initialEnvSubView);
  useEffect(() => {
    setEnvSubViewState(initialEnvSubView);
  }, [initialEnvSubView]);
  const selectEnvSubView = useCallback(
    (nextSub: NativeRelocationSubView) => {
      setEnvSubViewState(nextSub);
      onEnvSubViewChange?.(nextSub);
    },
    [onEnvSubViewChange],
  );
  const [auditSubView, setAuditSubViewState] =
    useState<GovernanceAuditSubView>(initialAuditSubView);
  useEffect(() => {
    setAuditSubViewState(initialAuditSubView);
  }, [initialAuditSubView]);
  const selectAuditSubView = useCallback(
    (nextSub: GovernanceAuditSubView) => {
      setAuditSubViewState(nextSub);
      onAuditSubViewChange?.(nextSub);
    },
    [onAuditSubViewChange],
  );
  const [overview, setOverview] = useState<GovernanceOverviewDto | null>(null);
  const [envList, setEnvList] = useState<EnvRedirectListDto | null>(null);
  const [configProbe, setConfigProbe] =
    useState<ConfigRelocationProbeReportDto | null>(null);
  const [knownFoldersProbe, setKnownFoldersProbe] =
    useState<KnownFoldersProbeReportDto | null>(null);
  const [relocationList, setRelocationList] =
    useState<RelocationRecordListDto | null>(null);
  const [imDiscovery, setImDiscovery] =
    useState<ImColdMediaDiscoveryReportDto | null>(null);
  const [imBatchList, setImBatchList] = useState<ImArchiveBatchListDto | null>(
    null,
  );
  const [junctionList, setJunctionList] = useState<JunctionListDto | null>(null);
  const [quarantineList, setQuarantineList] = useState<QuarantineListDto | null>(
    null,
  );
  const [auditList, setAuditList] = useState<AuditLogListDto | null>(null);
  const [autopilotRunsList, setAutopilotRunsList] =
    useState<AutopilotRunListDto | null>(null);
  const [wofList, setWofList] = useState<WofBatchListDto | null>(null);

  const [loading, setLoading] = useState(true);
  const [loadingMoreAudit, setLoadingMoreAudit] = useState(false);
  const [loadingAutopilotRuns, setLoadingAutopilotRuns] = useState(false);
  const [loadingMoreAutopilotRuns, setLoadingMoreAutopilotRuns] =
    useState(false);
  const [loadingMoreWof, setLoadingMoreWof] = useState(false);
  const [loadingMoreReloc, setLoadingMoreReloc] = useState(false);
  const [loadingMoreIm, setLoadingMoreIm] = useState(false);
  const [relocKindFilter, setRelocKindFilter] = useState<
    "all" | RelocationKind
  >("all");
  const [relocStatusFilter, setRelocStatusFilter] = useState<
    "all" | RelocationStatus
  >("all");
  const [imAppFilter, setImAppFilter] = useState<"all" | ImArchiveAppKind>(
    "all",
  );
  const [imStatusFilter, setImStatusFilter] = useState<
    "all" | ImArchiveBatchStatus
  >("all");
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{
    tone: "ok" | "warn" | "danger";
    title: string;
    detail?: string;
  } | null>(null);

  // Filters & E3.3 batch states
  const [preferredEnvDrive, setPreferredEnvDrive] = useState<string | null>(
    null,
  );
  const [envMigrationMode, setEnvMigrationMode] = useState<
    "redirect_only" | "move_to_target"
  >("redirect_only");
  const [envInstalledOnly, setEnvInstalledOnly] = useState(false);
  const [envBatchConfirm, setEnvBatchConfirm] = useState<{
    items: EnvRedirectItemDto[];
    selectedVars: Set<string>;
  } | null>(null);
  const [envBatchModalError, setEnvBatchModalError] = useState<string | null>(
    null,
  );

  const [junctionFilter, setJunctionFilter] = useState<
    "all" | "active" | "interrupted" | "restored"
  >("all");
  const [junctionSourceDriveFilter, setJunctionSourceDriveFilter] =
    useState<string>("all");
  const [qStatusFilter, setQStatusFilter] = useState<
    "active" | "all" | "restored" | "purged"
  >("active");
  const [qModeFilter, setQModeFilter] = useState<
    "all" | QuarantineLocationMode
  >("all");
  const [qSourceDriveFilter, setQSourceDriveFilter] = useState<string>("all");
  const [selectedQuarantineIds, setSelectedQuarantineIds] = useState<
    Set<string>
  >(() => new Set());
  const selectAllQRef = useRef<HTMLInputElement | null>(null);

  const [auditActionFilter, setAuditActionFilter] = useState<string>("all");
  const [auditSuccessFilter, setAuditSuccessFilter] = useState<
    "all" | "success" | "failed"
  >("all");
  const [auditQuery, setAuditQuery] = useState("");
  const [committedAuditQuery, setCommittedAuditQuery] = useState("");
  const [autopilotTriggerFilter, setAutopilotTriggerFilter] = useState<
    "all" | AutopilotRunTriggerSource
  >("all");
  const [autopilotModeFilter, setAutopilotModeFilter] = useState<
    "all" | AutopilotRunMode
  >("all");
  const [autopilotStatusFilter, setAutopilotStatusFilter] = useState<
    "all" | AutopilotRunStatus
  >("all");

  const [wofStatusFilter, setWofStatusFilter] = useState<"all" | WofBatchStatus>(
    "all",
  );
  const [wofVolumeFilter, setWofVolumeFilter] = useState<string>("all");

  // Explicit confirmation modals (DESIGN.md §4: transparent Dry-run/confirmation before disk writes)
  const [purgeConfirm, setPurgeConfirm] = useState<PurgeConfirmState | null>(
    null,
  );
  const [purgeModalError, setPurgeModalError] = useState<string | null>(null);
  const [purgePreviewList, setPurgePreviewList] = useState<
    QuarantineListDto | null
  >(null);
  const [loadingPurgePreview, setLoadingPurgePreview] = useState(false);
  const [junctionRestoreConfirm, setJunctionRestoreConfirm] =
    useState<JunctionEntryDto | null>(null);
  const [junctionRestoreModalError, setJunctionRestoreModalError] = useState<
    string | null
  >(null);

  const loadReqIdRef = useRef(0);
  const envReqIdRef = useRef(0);
  const junctionReqIdRef = useRef(0);
  const quarantineReqIdRef = useRef(0);
  const auditReqIdRef = useRef(0);
  const autopilotRunsReqIdRef = useRef(0);
  const wofReqIdRef = useRef(0);
  const relocReqIdRef = useRef(0);
  const imBatchReqIdRef = useRef(0);
  const lastEnvFilterKeyRef = useRef<string | null>(null);
  const lastJunctionFilterKeyRef = useRef<string | null>(null);
  const lastQuarantineFilterKeyRef = useRef<string | null>(null);
  const lastAuditFilterKeyRef = useRef<string | null>(null);
  const lastAutopilotRunsFilterKeyRef = useRef<string | null>(null);
  const lastWofFilterKeyRef = useRef<string | null>(null);
  const lastRelocFilterKeyRef = useRef<string | null>(null);
  const lastImFilterKeyRef = useRef<string | null>(null);
  const purgePreviewReqIdRef = useRef(0);

  // Debounce audit target filter input (250ms) to avoid flooding IPC on every keystroke.
  useEffect(() => {
    const trimmed = auditQuery.trim();
    if (trimmed === committedAuditQuery) return;
    const timer = window.setTimeout(() => {
      setCommittedAuditQuery(trimmed);
    }, 250);
    return () => window.clearTimeout(timer);
  }, [auditQuery, committedAuditQuery]);

  // Load the EXACT unfiltered quarantine items + aggregate totals that will be permanently deleted
  // by a batch purge (never compute batch deletion preview from the currently filtered table view
  // or a truncated 200-row page!).
  useEffect(() => {
    setPurgeModalError(null);
    const reqId = ++purgePreviewReqIdRef.current;
    if (!purgeConfirm || purgeConfirm.kind !== "batch") {
      setPurgePreviewList(null);
      setLoadingPurgePreview(false);
      return;
    }

    setPurgePreviewList(null);
    setLoadingPurgePreview(true);
    void getDesktopBridge()
      .listQuarantineItems({
        status: "active",
        location_mode: null,
        expired_only: purgeConfirm.mode === "expired",
        limit: 1000,
      })
      .then((res) => {
        if (purgePreviewReqIdRef.current !== reqId) return;
        setPurgePreviewList(res);
      })
      .catch((err: unknown) => {
        if (purgePreviewReqIdRef.current !== reqId) return;
        const norm = normalizeCommandError(err);
        setFeedback({
          tone: "danger",
          title: "获取待清空完整清单失败",
          detail: norm.message,
        });
        setPurgeConfirm(null);
      })
      .finally(() => {
        if (purgePreviewReqIdRef.current === reqId) {
          setLoadingPurgePreview(false);
        }
      });
  }, [purgeConfirm]);

  useEffect(() => {
    setJunctionRestoreModalError(null);
  }, [junctionRestoreConfirm]);

  const envFilterKey = String(preferredEnvDrive ?? "");
  const junctionFilterKey = junctionFilter;
  const quarantineFilterKey = `${qStatusFilter}|${qModeFilter}`;
  const auditFilterKey = `${auditActionFilter}|${auditSuccessFilter}|${committedAuditQuery}`;
  const autopilotRunsFilterKey = `${autopilotTriggerFilter}|${autopilotModeFilter}|${autopilotStatusFilter}`;
  const wofFilterKey = `${wofStatusFilter}|${wofVolumeFilter}`;
  const relocFilterKey = `${relocKindFilter}|${relocStatusFilter}`;
  const imFilterKey = `${imAppFilter}|${imStatusFilter}`;

  const loadEnvOnly = useCallback(async () => {
    const reqId = ++envReqIdRef.current;
    try {
      const bridge = getDesktopBridge();
      const [envRes, cfgRes] = await Promise.all([
        bridge.listEnvRedirects(preferredEnvDrive),
        typeof bridge.probeConfigRelocations === "function"
          ? bridge
              .probeConfigRelocations({
                volume: selectedVolume,
                preferred_target_drive: preferredEnvDrive,
              })
              .catch(() => null)
          : Promise.resolve(null),
      ]);
      if (envReqIdRef.current !== reqId) return;
      setEnvList(envRes);
      setConfigProbe(cfgRes);
    } catch (err: unknown) {
      if (envReqIdRef.current !== reqId) return;
      const norm = normalizeCommandError(err);
      setFeedback({ tone: "danger", title: "加载环境变量引流列表失败", detail: norm.message });
    }
  }, [preferredEnvDrive, selectedVolume]);

  const loadKnownFoldersOnly = useCallback(async () => {
    const bridge = getDesktopBridge();
    if (typeof bridge.probeKnownFolders !== "function") return;
    try {
      const res = await bridge.probeKnownFolders({ volume: selectedVolume });
      setKnownFoldersProbe(res);
    } catch (err: unknown) {
      const norm = normalizeCommandError(err);
      setFeedback({
        tone: "danger",
        title: "探测已知文件夹失败",
        detail: norm.message,
      });
    }
  }, [selectedVolume]);

  const loadRelocationOnly = useCallback(async () => {
    const bridge = getDesktopBridge();
    if (typeof bridge.listRelocationRecords !== "function") {
      setRelocationList(null);
      return;
    }
    const reqId = ++relocReqIdRef.current;
    setLoadingMoreReloc(false);
    try {
      const res = await bridge.listRelocationRecords({
        relocation_kind: relocKindFilter === "all" ? null : relocKindFilter,
        status: relocStatusFilter === "all" ? null : relocStatusFilter,
        limit: RELOC_PAGE_SIZE,
        offset: 0,
      });
      if (relocReqIdRef.current !== reqId) return;
      setRelocationList(res);
    } catch (err: unknown) {
      if (relocReqIdRef.current !== reqId) return;
      const norm = normalizeCommandError(err);
      setFeedback({
        tone: "danger",
        title: "加载原生迁移台账失败",
        detail: norm.message,
      });
    }
  }, [relocKindFilter, relocStatusFilter]);

  const handleLoadMoreReloc = useCallback(async () => {
    const bridge = getDesktopBridge();
    if (
      loadingMoreReloc ||
      !relocationList?.has_more ||
      typeof bridge.listRelocationRecords !== "function"
    ) {
      return;
    }
    const reqId = ++relocReqIdRef.current;
    setLoadingMoreReloc(true);
    try {
      const res = await bridge.listRelocationRecords({
        relocation_kind: relocKindFilter === "all" ? null : relocKindFilter,
        status: relocStatusFilter === "all" ? null : relocStatusFilter,
        limit: RELOC_PAGE_SIZE,
        offset: relocationList.items.length,
      });
      if (relocReqIdRef.current !== reqId) return;
      setRelocationList((prev) => {
        if (!prev) return res;
        const seen = new Set(prev.items.map((it) => it.record_id));
        const merged = [...prev.items];
        for (const row of res.items) {
          if (!seen.has(row.record_id)) {
            seen.add(row.record_id);
            merged.push(row);
          }
        }
        return { ...res, items: merged };
      });
    } catch (err: unknown) {
      if (relocReqIdRef.current !== reqId) return;
      const norm = normalizeCommandError(err);
      setFeedback({
        tone: "danger",
        title: "加载更多迁移记录失败",
        detail: norm.message,
      });
    } finally {
      if (relocReqIdRef.current === reqId) {
        setLoadingMoreReloc(false);
      }
    }
  }, [loadingMoreReloc, relocKindFilter, relocStatusFilter, relocationList]);

  const loadImDiscoveryOnly = useCallback(async () => {
    const bridge = getDesktopBridge();
    if (typeof bridge.discoverImColdMedia !== "function") return;
    try {
      const res = await bridge.discoverImColdMedia({ volume: selectedVolume });
      setImDiscovery(res);
    } catch (err: unknown) {
      const norm = normalizeCommandError(err);
      setFeedback({
        tone: "danger",
        title: "扫描微信/QQ 冷媒体账号失败",
        detail: norm.message,
      });
    }
  }, [selectedVolume]);

  const loadImBatchesOnly = useCallback(async () => {
    const bridge = getDesktopBridge();
    if (typeof bridge.listImArchiveBatches !== "function") {
      setImBatchList(null);
      return;
    }
    const reqId = ++imBatchReqIdRef.current;
    setLoadingMoreIm(false);
    try {
      const res = await bridge.listImArchiveBatches({
        app_kind: imAppFilter === "all" ? null : imAppFilter,
        status: imStatusFilter === "all" ? null : imStatusFilter,
        limit: IM_ARCHIVE_PAGE_SIZE,
        offset: 0,
      });
      if (imBatchReqIdRef.current !== reqId) return;
      setImBatchList(res);
    } catch (err: unknown) {
      if (imBatchReqIdRef.current !== reqId) return;
      const norm = normalizeCommandError(err);
      setFeedback({
        tone: "danger",
        title: "加载微信/QQ 冷归档批次失败",
        detail: norm.message,
      });
    }
  }, [imAppFilter, imStatusFilter]);

  const handleLoadMoreIm = useCallback(async () => {
    const bridge = getDesktopBridge();
    if (
      loadingMoreIm ||
      !imBatchList?.has_more ||
      typeof bridge.listImArchiveBatches !== "function"
    ) {
      return;
    }
    const reqId = ++imBatchReqIdRef.current;
    setLoadingMoreIm(true);
    try {
      const res = await bridge.listImArchiveBatches({
        app_kind: imAppFilter === "all" ? null : imAppFilter,
        status: imStatusFilter === "all" ? null : imStatusFilter,
        limit: IM_ARCHIVE_PAGE_SIZE,
        offset: imBatchList.items.length,
      });
      if (imBatchReqIdRef.current !== reqId) return;
      setImBatchList((prev) => {
        if (!prev) return res;
        const seen = new Set(prev.items.map((it) => it.batch_id));
        const merged = [...prev.items];
        for (const row of res.items) {
          if (!seen.has(row.batch_id)) {
            seen.add(row.batch_id);
            merged.push(row);
          }
        }
        return { ...res, items: merged };
      });
    } catch (err: unknown) {
      if (imBatchReqIdRef.current !== reqId) return;
      const norm = normalizeCommandError(err);
      setFeedback({
        tone: "danger",
        title: "加载更多归档批次失败",
        detail: norm.message,
      });
    } finally {
      if (imBatchReqIdRef.current === reqId) {
        setLoadingMoreIm(false);
      }
    }
  }, [imAppFilter, imBatchList, imStatusFilter, loadingMoreIm]);

  const loadJunctionsOnly = useCallback(async () => {
    const reqId = ++junctionReqIdRef.current;
    const jStateParam: JunctionState | null =
      junctionFilter === "active"
        ? "active"
        : junctionFilter === "restored"
          ? "restored"
          : null;
    const jInterruptedOnly = junctionFilter === "interrupted";
    try {
      const jRes = await getDesktopBridge().listJunctionEntries({
        state_filter: jStateParam,
        interrupted_only: jInterruptedOnly,
      });
      if (junctionReqIdRef.current !== reqId) return;
      setJunctionList(jRes);
    } catch (err: unknown) {
      if (junctionReqIdRef.current !== reqId) return;
      const norm = normalizeCommandError(err);
      setFeedback({ tone: "danger", title: "加载搬家台账失败", detail: norm.message });
    }
  }, [junctionFilter]);

  const loadQuarantineOnly = useCallback(async () => {
    const reqId = ++quarantineReqIdRef.current;
    const qStatusParam: QuarantineItemStatus | null =
      qStatusFilter === "all" ? null : qStatusFilter;
    const qModeParam: QuarantineLocationMode | null =
      qModeFilter === "all" ? null : qModeFilter;
    try {
      const qRes = await getDesktopBridge().listQuarantineItems({
        status: qStatusParam,
        location_mode: qModeParam,
      });
      if (quarantineReqIdRef.current !== reqId) return;
      setQuarantineList(qRes);
    } catch (err: unknown) {
      if (quarantineReqIdRef.current !== reqId) return;
      const norm = normalizeCommandError(err);
      setFeedback({ tone: "danger", title: "加载隔离区列表失败", detail: norm.message });
    }
  }, [qModeFilter, qStatusFilter]);

  const loadAuditOnly = useCallback(async () => {
    const reqId = ++auditReqIdRef.current;
    const auditSuccessParam =
      auditSuccessFilter === "all" ? null : auditSuccessFilter === "success";
    setLoadingMoreAudit(false);
    try {
      const aRes = await getDesktopBridge().listAuditLogs({
        action_type: auditActionFilter === "all" ? null : auditActionFilter,
        success: auditSuccessParam,
        target_contains: committedAuditQuery || null,
        limit: AUDIT_PAGE_SIZE,
        offset: 0,
      });
      if (auditReqIdRef.current !== reqId) return;
      setAuditList(aRes);
    } catch (err: unknown) {
      if (auditReqIdRef.current !== reqId) return;
      const norm = normalizeCommandError(err);
      setFeedback({ tone: "danger", title: "加载审计日志失败", detail: norm.message });
    }
  }, [auditActionFilter, auditSuccessFilter, committedAuditQuery]);

  const handleLoadMoreAudit = useCallback(async () => {
    if (loadingMoreAudit || !auditList?.has_more) return;
    const reqId = ++auditReqIdRef.current;
    const auditSuccessParam =
      auditSuccessFilter === "all" ? null : auditSuccessFilter === "success";
    const nextOffset = auditList.items.length;
    setLoadingMoreAudit(true);
    try {
      const aRes = await getDesktopBridge().listAuditLogs({
        action_type: auditActionFilter === "all" ? null : auditActionFilter,
        success: auditSuccessParam,
        target_contains: committedAuditQuery || null,
        limit: AUDIT_PAGE_SIZE,
        offset: nextOffset,
      });
      if (auditReqIdRef.current !== reqId) return;
      setAuditList((prev) => {
        if (!prev) return aRes;
        const seen = new Set(prev.items.map((it) => it.id));
        const merged = [...prev.items];
        for (const row of aRes.items) {
          if (!seen.has(row.id)) {
            seen.add(row.id);
            merged.push(row);
          }
        }
        return {
          ...aRes,
          items: merged,
        };
      });
    } catch (err: unknown) {
      if (auditReqIdRef.current !== reqId) return;
      const norm = normalizeCommandError(err);
      setFeedback({
        tone: "danger",
        title: "加载更多审计日志失败",
        detail: norm.message,
      });
    } finally {
      if (auditReqIdRef.current === reqId) {
        setLoadingMoreAudit(false);
      }
    }
  }, [
    auditActionFilter,
    auditList,
    auditSuccessFilter,
    committedAuditQuery,
    loadingMoreAudit,
  ]);

  const loadAutopilotRunsOnly = useCallback(async () => {
    const bridge = getDesktopBridge();
    if (typeof bridge.listAutopilotRuns !== "function") {
      setAutopilotRunsList(null);
      return;
    }
    const reqId = ++autopilotRunsReqIdRef.current;
    setLoadingAutopilotRuns(true);
    setLoadingMoreAutopilotRuns(false);
    try {
      const res = await bridge.listAutopilotRuns({
        trigger_source:
          autopilotTriggerFilter === "all" ? null : autopilotTriggerFilter,
        mode: autopilotModeFilter === "all" ? null : autopilotModeFilter,
        status: autopilotStatusFilter === "all" ? null : autopilotStatusFilter,
        limit: AUTOPILOT_RUNS_PAGE_SIZE,
        offset: 0,
      });
      if (autopilotRunsReqIdRef.current !== reqId) return;
      setAutopilotRunsList(res);
    } catch (err: unknown) {
      if (autopilotRunsReqIdRef.current !== reqId) return;
      const norm = normalizeCommandError(err);
      setFeedback({
        tone: "danger",
        title: "加载自治执行记录失败",
        detail: norm.message,
      });
    } finally {
      if (autopilotRunsReqIdRef.current === reqId) {
        setLoadingAutopilotRuns(false);
      }
    }
  }, [autopilotModeFilter, autopilotStatusFilter, autopilotTriggerFilter]);

  const handleLoadMoreAutopilotRuns = useCallback(async () => {
    const bridge = getDesktopBridge();
    if (
      loadingMoreAutopilotRuns ||
      !autopilotRunsList?.has_more ||
      typeof bridge.listAutopilotRuns !== "function"
    ) {
      return;
    }
    const reqId = ++autopilotRunsReqIdRef.current;
    setLoadingMoreAutopilotRuns(true);
    try {
      const res = await bridge.listAutopilotRuns({
        trigger_source:
          autopilotTriggerFilter === "all" ? null : autopilotTriggerFilter,
        mode: autopilotModeFilter === "all" ? null : autopilotModeFilter,
        status: autopilotStatusFilter === "all" ? null : autopilotStatusFilter,
        limit: AUTOPILOT_RUNS_PAGE_SIZE,
        offset: autopilotRunsList.items.length,
      });
      if (autopilotRunsReqIdRef.current !== reqId) return;
      setAutopilotRunsList((prev) => {
        if (!prev) return res;
        const seen = new Set(prev.items.map((it) => it.run_id));
        const merged = [...prev.items];
        for (const row of res.items) {
          if (!seen.has(row.run_id)) {
            seen.add(row.run_id);
            merged.push(row);
          }
        }
        return { ...res, items: merged };
      });
    } catch (err: unknown) {
      if (autopilotRunsReqIdRef.current !== reqId) return;
      const norm = normalizeCommandError(err);
      setFeedback({
        tone: "danger",
        title: "加载更多自治执行记录失败",
        detail: norm.message,
      });
    } finally {
      if (autopilotRunsReqIdRef.current === reqId) {
        setLoadingMoreAutopilotRuns(false);
      }
    }
  }, [
    autopilotModeFilter,
    autopilotRunsList,
    autopilotStatusFilter,
    autopilotTriggerFilter,
    loadingMoreAutopilotRuns,
  ]);

  const loadWofOnly = useCallback(async () => {
    const bridge = getDesktopBridge();
    if (typeof bridge.listWofBatches !== "function") {
      setWofList(null);
      return;
    }
    const reqId = ++wofReqIdRef.current;
    setLoadingMoreWof(false);
    try {
      const wRes = await bridge.listWofBatches({
        status: wofStatusFilter === "all" ? null : wofStatusFilter,
        volume: wofVolumeFilter === "all" ? null : wofVolumeFilter,
        limit: WOF_PAGE_SIZE,
        offset: 0,
      });
      if (wofReqIdRef.current !== reqId) return;
      setWofList(wRes);
    } catch (err: unknown) {
      if (wofReqIdRef.current !== reqId) return;
      const norm = normalizeCommandError(err);
      setFeedback({
        tone: "danger",
        title: "加载 WOF 压缩记录失败",
        detail: norm.message,
      });
    }
  }, [wofStatusFilter, wofVolumeFilter]);

  const handleLoadMoreWof = useCallback(async () => {
    const bridge = getDesktopBridge();
    if (
      loadingMoreWof ||
      !wofList?.has_more ||
      typeof bridge.listWofBatches !== "function"
    ) {
      return;
    }
    const reqId = ++wofReqIdRef.current;
    const nextOffset = wofList.items.length;
    setLoadingMoreWof(true);
    try {
      const wRes = await bridge.listWofBatches({
        status: wofStatusFilter === "all" ? null : wofStatusFilter,
        volume: wofVolumeFilter === "all" ? null : wofVolumeFilter,
        limit: WOF_PAGE_SIZE,
        offset: nextOffset,
      });
      if (wofReqIdRef.current !== reqId) return;
      setWofList((prev) => {
        if (!prev) return wRes;
        const seen = new Set(prev.items.map((it) => it.batch_id));
        const merged = [...prev.items];
        for (const row of wRes.items) {
          if (!seen.has(row.batch_id)) {
            seen.add(row.batch_id);
            merged.push(row);
          }
        }
        return {
          ...wRes,
          items: merged,
        };
      });
    } catch (err: unknown) {
      if (wofReqIdRef.current !== reqId) return;
      const norm = normalizeCommandError(err);
      setFeedback({
        tone: "danger",
        title: "加载更多 WOF 压缩记录失败",
        detail: norm.message,
      });
    } finally {
      if (wofReqIdRef.current === reqId) {
        setLoadingMoreWof(false);
      }
    }
  }, [loadingMoreWof, wofList, wofStatusFilter, wofVolumeFilter]);

  const handleWofUndoCompleted = useCallback(
    (batch: WofBatchItemDto, result: UndoWofBatchResultDto) => {
      if (result.already_undone) {
        setFeedback({
          tone: "ok",
          title: `WOF 批次 ${batch.batch_id} 已完成撤销（幂等返回）`,
          detail: "该批次没有剩余待还原文件。",
        });
      } else {
        const parts = [`已还原 ${formatCount(result.decompressed_count)} 个文件`];
        if (result.skipped_changed_count > 0) {
          parts.push(
            `已安全跳过 ${formatCount(result.skipped_changed_count)} 个升级/变更文件`,
          );
        }
        if (result.failed_count > 0) {
          parts.push(`失败 ${formatCount(result.failed_count)} 个`);
        }
        if (result.cancelled) {
          parts.push(
            `已安全取消（剩余 ${formatCount(result.remaining_undoable_count)} 个待还原）`,
          );
        }
        setFeedback({
          tone:
            result.failed_count > 0 || result.cancelled ? "warn" : "ok",
          title: result.cancelled
            ? `WOF 批次 ${batch.batch_id} 撤销已安全取消`
            : `已撤销 WOF 压缩批次 ${batch.batch_id}`,
          detail: `${parts.join("，")}。${result.warnings.length > 0 ? ` ${result.warnings.join(" ")}` : ""}`,
        });
      }
      void loadWofOnly();
      void loadAuditOnly();
      onGovernanceMutated?.([batch.root_path]);
    },
    [loadAuditOnly, loadWofOnly, onGovernanceMutated],
  );

  const handleWofUndoFailed = useCallback(
    (batch: WofBatchItemDto, message: string) => {
      setFeedback({
        tone: "danger",
        title: `撤销 WOF 批次 ${batch.batch_id} 失败`,
        detail: message,
      });
    },
    [],
  );

  const handleRelocationRollbackCompleted = useCallback(
    (record: RelocationRecordDto, report: RollbackRelocationReportDto) => {
      const parts: string[] = [];
      if (report.moved_data_back && report.restored_files > 0) {
        parts.push(
          `已回迁 ${formatCount(report.restored_files)} 个文件（${formatBytes(report.restored_bytes)}）`,
        );
      }
      if ((report.restored_config_files?.length ?? 0) > 0) {
        parts.push(`已还原 ${report.restored_config_files!.length} 份配置文件备份`);
      }
      if ((report.restored_env_vars?.length ?? 0) > 0) {
        parts.push(`已恢复环境变量 ${report.restored_env_vars!.join(", ")}`);
      }
      if (report.skipped_conflict_files.length > 0) {
        parts.push(
          `已安全跳过 ${report.skipped_conflict_files.length} 个同名冲突文件`,
        );
      }
      if (report.warnings.length > 0) {
        parts.push(report.warnings.join(" "));
      }
      setFeedback({
        tone:
          report.skipped_conflict_files.length > 0 ||
          report.warnings.length > 0
            ? "warn"
            : "ok",
        title: `已回滚原生迁移「${record.display_name}」`,
        detail:
          parts.join("；") ||
          `已恢复原路径 ${report.previous_path} 并记录审计日志。`,
      });
      void loadRelocationOnly();
      void loadKnownFoldersOnly();
      void loadEnvOnly();
      void loadAuditOnly();
      onGovernanceMutated?.([report.previous_path]);
    },
    [
      loadAuditOnly,
      loadEnvOnly,
      loadKnownFoldersOnly,
      loadRelocationOnly,
      onGovernanceMutated,
    ],
  );

  const handleRelocationRollbackFailed = useCallback(
    (record: RelocationRecordDto, message: string) => {
      setFeedback({
        tone: "danger",
        title: `回滚原生迁移「${record.display_name}」失败`,
        detail: message,
      });
    },
    [],
  );

  const handleImRestoreCompleted = useCallback(
    (batch: ImArchiveBatchDto, report: RestoreImArchiveBatchReportDto) => {
      const parts = [
        `已精确原位恢复 ${formatCount(report.restored_files)} 个文件（${formatBytes(report.restored_bytes)}）`,
      ];
      if (report.skipped_conflict_files > 0) {
        parts.push(
          `已安全跳过 ${formatCount(report.skipped_conflict_files)} 个同名冲突文件`,
        );
      }
      if (report.failed_files > 0) {
        parts.push(`失败 ${formatCount(report.failed_files)} 个`);
      }
      if (report.removed_archive_copies > 0) {
        parts.push(
          `已清理 ${formatCount(report.removed_archive_copies)} 个归档副本`,
        );
      }
      if (report.warnings.length > 0) {
        parts.push(report.warnings.join(" "));
      }
      setFeedback({
        tone:
          report.failed_files > 0 || report.skipped_conflict_files > 0
            ? "warn"
            : "ok",
        title: `微信/QQ 归档批次 ${batch.batch_id} 精确恢复完成`,
        detail: parts.join("；"),
      });
      void loadImBatchesOnly();
      void loadImDiscoveryOnly();
      void loadAuditOnly();
      onGovernanceMutated?.([batch.source_root]);
    },
    [
      loadAuditOnly,
      loadImBatchesOnly,
      loadImDiscoveryOnly,
      onGovernanceMutated,
    ],
  );

  const handleImRestoreFailed = useCallback(
    (batch: ImArchiveBatchDto, message: string) => {
      setFeedback({
        tone: "danger",
        title: `恢复归档批次 ${batch.batch_id} 失败`,
        detail: message,
      });
    },
    [],
  );

  const loadAll = useCallback(async () => {
    const reqId = ++loadReqIdRef.current;
    const envReq = ++envReqIdRef.current;
    const jReq = ++junctionReqIdRef.current;
    const qReq = ++quarantineReqIdRef.current;
    const aReq = ++auditReqIdRef.current;
    const apReq = ++autopilotRunsReqIdRef.current;
    const wReq = ++wofReqIdRef.current;
    const rReq = ++relocReqIdRef.current;
    const imReq = ++imBatchReqIdRef.current;
    lastEnvFilterKeyRef.current = envFilterKey;
    lastJunctionFilterKeyRef.current = junctionFilterKey;
    lastQuarantineFilterKeyRef.current = quarantineFilterKey;
    lastAuditFilterKeyRef.current = auditFilterKey;
    lastAutopilotRunsFilterKeyRef.current = autopilotRunsFilterKey;
    lastWofFilterKeyRef.current = wofFilterKey;
    lastRelocFilterKeyRef.current = relocFilterKey;
    lastImFilterKeyRef.current = imFilterKey;
    setLoading(true);
    try {
      const bridge = getDesktopBridge();
      const qStatusParam: QuarantineItemStatus | null =
        qStatusFilter === "all" ? null : qStatusFilter;
      const qModeParam: QuarantineLocationMode | null =
        qModeFilter === "all" ? null : qModeFilter;

      const jStateParam: JunctionState | null =
        junctionFilter === "active"
          ? "active"
          : junctionFilter === "restored"
            ? "restored"
            : null;
      const jInterruptedOnly = junctionFilter === "interrupted";

      const auditSuccessParam =
        auditSuccessFilter === "all"
          ? null
          : auditSuccessFilter === "success";

      const [
        ov,
        envRes,
        jRes,
        qRes,
        aRes,
        wRes,
        cfgRes,
        kfRes,
        relocRes,
        imDiscRes,
        imBatchRes,
        apRunsRes,
      ] = await Promise.all([
        bridge.getGovernanceOverview(selectedVolume),
        bridge.listEnvRedirects(preferredEnvDrive),
        bridge.listJunctionEntries({
          state_filter: jStateParam,
          interrupted_only: jInterruptedOnly,
        }),
        bridge.listQuarantineItems({
          status: qStatusParam,
          location_mode: qModeParam,
        }),
        bridge.listAuditLogs({
          action_type: auditActionFilter === "all" ? null : auditActionFilter,
          success: auditSuccessParam,
          target_contains: committedAuditQuery || null,
          limit: AUDIT_PAGE_SIZE,
          offset: 0,
        }),
        typeof bridge.listWofBatches === "function"
          ? bridge
              .listWofBatches({
                status: wofStatusFilter === "all" ? null : wofStatusFilter,
                volume: wofVolumeFilter === "all" ? null : wofVolumeFilter,
                limit: WOF_PAGE_SIZE,
                offset: 0,
              })
              .catch(() => null)
          : Promise.resolve(null),
        typeof bridge.probeConfigRelocations === "function"
          ? bridge
              .probeConfigRelocations({
                volume: selectedVolume,
                preferred_target_drive: preferredEnvDrive,
              })
              .catch(() => null)
          : Promise.resolve(null),
        typeof bridge.probeKnownFolders === "function"
          ? bridge
              .probeKnownFolders({ volume: selectedVolume })
              .catch(() => null)
          : Promise.resolve(null),
        typeof bridge.listRelocationRecords === "function"
          ? bridge
              .listRelocationRecords({
                relocation_kind:
                  relocKindFilter === "all" ? null : relocKindFilter,
                status: relocStatusFilter === "all" ? null : relocStatusFilter,
                limit: RELOC_PAGE_SIZE,
                offset: 0,
              })
              .catch(() => null)
          : Promise.resolve(null),
        typeof bridge.discoverImColdMedia === "function"
          ? bridge
              .discoverImColdMedia({ volume: selectedVolume })
              .catch(() => null)
          : Promise.resolve(null),
        typeof bridge.listImArchiveBatches === "function"
          ? bridge
              .listImArchiveBatches({
                app_kind: imAppFilter === "all" ? null : imAppFilter,
                status: imStatusFilter === "all" ? null : imStatusFilter,
                limit: IM_ARCHIVE_PAGE_SIZE,
                offset: 0,
              })
              .catch(() => null)
          : Promise.resolve(null),
        typeof bridge.listAutopilotRuns === "function"
          ? bridge
              .listAutopilotRuns({
                trigger_source:
                  autopilotTriggerFilter === "all"
                    ? null
                    : autopilotTriggerFilter,
                mode: autopilotModeFilter === "all" ? null : autopilotModeFilter,
                status:
                  autopilotStatusFilter === "all"
                    ? null
                    : autopilotStatusFilter,
                limit: AUTOPILOT_RUNS_PAGE_SIZE,
                offset: 0,
              })
              .catch(() => null)
          : Promise.resolve(null),
      ]);

      if (loadReqIdRef.current !== reqId) return;
      setOverview(ov);
      if (envReqIdRef.current === envReq) {
        setEnvList(envRes);
        setConfigProbe(cfgRes);
      }
      if (junctionReqIdRef.current === jReq) setJunctionList(jRes);
      if (quarantineReqIdRef.current === qReq) setQuarantineList(qRes);
      if (auditReqIdRef.current === aReq) setAuditList(aRes);
      if (autopilotRunsReqIdRef.current === apReq) setAutopilotRunsList(apRunsRes);
      if (wofReqIdRef.current === wReq) setWofList(wRes);
      setKnownFoldersProbe(kfRes);
      if (relocReqIdRef.current === rReq) setRelocationList(relocRes);
      setImDiscovery(imDiscRes);
      if (imBatchReqIdRef.current === imReq) setImBatchList(imBatchRes);
    } catch (err: unknown) {
      if (loadReqIdRef.current !== reqId) return;
      const norm = normalizeCommandError(err);
      setFeedback({
        tone: "danger",
        title: "加载治理台账失败",
        detail: norm.message,
      });
    } finally {
      if (loadReqIdRef.current === reqId) {
        setLoading(false);
      }
    }
  }, [
    auditActionFilter,
    auditFilterKey,
    auditSuccessFilter,
    autopilotModeFilter,
    autopilotRunsFilterKey,
    autopilotStatusFilter,
    autopilotTriggerFilter,
    committedAuditQuery,
    envFilterKey,
    imAppFilter,
    imFilterKey,
    imStatusFilter,
    junctionFilter,
    junctionFilterKey,
    preferredEnvDrive,
    qModeFilter,
    qStatusFilter,
    quarantineFilterKey,
    relocFilterKey,
    relocKindFilter,
    relocStatusFilter,
    selectedVolume,
    wofFilterKey,
    wofStatusFilter,
    wofVolumeFilter,
  ]);

  // Full refresh only when active volume or external mutation signal changes (initial mount included).
  // `loadAll()` records all 4 current filter keys so React 19 <StrictMode> double-mounts never
  // fire duplicate granular filter IPCs.
  const loadAllRef = useRef(loadAll);
  loadAllRef.current = loadAll;
  useEffect(() => {
    setFeedback(null);
    setPurgeConfirm(null);
    setPurgeModalError(null);
    setJunctionRestoreConfirm(null);
    setJunctionRestoreModalError(null);
    setEnvBatchConfirm(null);
    setEnvBatchModalError(null);
    setSelectedQuarantineIds(new Set());
    void loadAllRef.current();
  }, [selectedVolume, refreshSignal]);

  // Granular per-tab filter refreshes: deduplicated by last-requested filter key snapshot
  // (idempotent under React 19 <StrictMode> double-invocation).
  useEffect(() => {
    if (lastEnvFilterKeyRef.current === envFilterKey) {
      return;
    }
    lastEnvFilterKeyRef.current = envFilterKey;
    void loadEnvOnly();
  }, [envFilterKey, loadEnvOnly]);

  useEffect(() => {
    if (lastJunctionFilterKeyRef.current === junctionFilterKey) {
      return;
    }
    lastJunctionFilterKeyRef.current = junctionFilterKey;
    void loadJunctionsOnly();
  }, [junctionFilterKey, loadJunctionsOnly]);

  useEffect(() => {
    if (lastQuarantineFilterKeyRef.current === quarantineFilterKey) {
      return;
    }
    lastQuarantineFilterKeyRef.current = quarantineFilterKey;
    void loadQuarantineOnly();
  }, [loadQuarantineOnly, quarantineFilterKey]);

  useEffect(() => {
    if (lastAuditFilterKeyRef.current === auditFilterKey) {
      return;
    }
    lastAuditFilterKeyRef.current = auditFilterKey;
    void loadAuditOnly();
  }, [auditFilterKey, loadAuditOnly]);

  useEffect(() => {
    if (lastAutopilotRunsFilterKeyRef.current === autopilotRunsFilterKey) {
      return;
    }
    lastAutopilotRunsFilterKeyRef.current = autopilotRunsFilterKey;
    void loadAutopilotRunsOnly();
  }, [autopilotRunsFilterKey, loadAutopilotRunsOnly]);

  useEffect(() => {
    if (lastWofFilterKeyRef.current === wofFilterKey) {
      return;
    }
    lastWofFilterKeyRef.current = wofFilterKey;
    void loadWofOnly();
  }, [wofFilterKey, loadWofOnly]);

  useEffect(() => {
    if (lastRelocFilterKeyRef.current === relocFilterKey) {
      return;
    }
    lastRelocFilterKeyRef.current = relocFilterKey;
    void loadRelocationOnly();
  }, [relocFilterKey, loadRelocationOnly]);

  useEffect(() => {
    if (lastImFilterKeyRef.current === imFilterKey) {
      return;
    }
    lastImFilterKeyRef.current = imFilterKey;
    void loadImBatchesOnly();
  }, [imFilterKey, loadImBatchesOnly]);

  // Clear quarantine row checkboxes whenever filter scope changes.
  useEffect(() => {
    setSelectedQuarantineIds(new Set());
  }, [qStatusFilter, qModeFilter, qSourceDriveFilter]);

  // Esc closes confirmation modals when not actively executing
  useEffect(() => {
    if (!purgeConfirm && !junctionRestoreConfirm && !envBatchConfirm) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !busyKey) {
        setPurgeConfirm(null);
        setJunctionRestoreConfirm(null);
        setEnvBatchConfirm(null);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [busyKey, envBatchConfirm, junctionRestoreConfirm, purgeConfirm]);

  const handleOpenPath = useCallback(
    (fullPath: string) => {
      if (onOpenInExplorer) {
        onOpenInExplorer(fullPath);
        return;
      }
      const bridge = getDesktopBridge();
      if (typeof bridge.openInExplorer !== "function") return;
      void bridge.openInExplorer(fullPath).catch((err: unknown) => {
        const norm = normalizeCommandError(err);
        setFeedback({
          tone: "danger",
          title: "打开文件夹失败",
          detail: norm.message,
        });
      });
    },
    [onOpenInExplorer],
  );

  const handleCopyPath = useCallback(
    (fullPath: string) => {
      if (onCopyPath) {
        onCopyPath(fullPath);
        return;
      }
      if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
        void navigator.clipboard
          .writeText(fullPath)
          .then(() => {
            setFeedback({
              tone: "ok",
              title: "已复制路径到剪贴板",
              detail: fullPath,
            });
          })
          .catch(() => {
            setFeedback({
              tone: "warn",
              title: "复制路径失败",
              detail: "请检查剪贴板权限或手动复制。",
            });
          });
      }
    },
    [onCopyPath],
  );

  const handleApplyEnv = useCallback(
    async (item: EnvRedirectItemDto) => {
      if (!item.suggested_target_path) return;
      setBusyKey(`env:${item.env_var}`);
      setFeedback(null);
      try {
        const payload =
          envMigrationMode === "move_to_target"
            ? {
                env_var: item.env_var,
                target_dir: item.suggested_target_path,
                source_dir: item.current_value || item.default_source_path || null,
                migration_mode: "move_to_target" as EnvMigrationMode,
              }
            : {
                env_var: item.env_var,
                target_dir: item.suggested_target_path,
                migration_mode: "redirect_only" as EnvMigrationMode,
              };
        const res = await getDesktopBridge().applyEnvRedirect(payload);
        const migratedSummary =
          res.migrated_files > 0
            ? `已迁移 ${formatCount(res.migrated_files)} 个文件（${formatBytes(res.migrated_bytes)}）${res.reclaimed_bytes > 0 ? `，原盘实释 ${formatBytes(res.reclaimed_bytes)}` : ""}；`
            : "";
        const warningSuffix =
          res.warnings.length > 0 ? `（提示：${res.warnings[0]}）` : "";
        setFeedback({
          tone: "ok",
          title: `已将 ${res.env_var} 引流至 ${res.target_dir}`,
          detail: `${migratedSummary}${
            res.broadcast_delivered
              ? "已写入 HKCU\\Environment 并广播 WM_SETTINGCHANGE，新打开的终端与进程立即生效。"
              : `已写入 HKCU\\Environment（广播提示：${res.broadcast_warning ?? "请重启终端生效"}）。`
          }${warningSuffix}`,
        });
        onGovernanceMutated?.();
        try {
          await loadAll();
        } catch {
          // Mutation already succeeded; keep the confirmed success banner intact.
        }
      } catch (err: unknown) {
        const norm = normalizeCommandError(err);
        setFeedback({
          tone: "danger",
          title: `配置 ${item.env_var} 失败`,
          detail: norm.message,
        });
      } finally {
        setBusyKey(null);
      }
    },
    [envMigrationMode, loadAll, onGovernanceMutated],
  );

  const handleConfirmEnvBatch = useCallback(async () => {
    if (!envBatchConfirm) return;
    const chosen = envBatchConfirm.items.filter(
      (it) =>
        envBatchConfirm.selectedVars.has(it.env_var) &&
        Boolean(it.suggested_target_path),
    );
    if (chosen.length === 0) return;

    setBusyKey("env:batch");
    setEnvBatchModalError(null);
    setFeedback(null);
    try {
      const bridge = getDesktopBridge();
      const payloadItems: BatchEnvRedirectItemInput[] = chosen.map((it) => ({
        env_var: it.env_var,
        target_dir: it.suggested_target_path!,
        source_dir:
          envMigrationMode === "move_to_target"
            ? (it.current_value || it.default_source_path || null)
            : null,
      }));
      let succeededCount = 0;
      let failedCount = 0;
      let totalMigratedBytes = 0;
      let totalReclaimedBytes = 0;
      let broadcastDelivered = false;
      let broadcastWarning: string | null = null;
      let firstError: string | null = null;

      if (typeof bridge.applyEnvRedirectsBatch === "function") {
        const res = await bridge.applyEnvRedirectsBatch(
          payloadItems,
          envMigrationMode,
        );
        succeededCount = res.succeeded_count;
        failedCount = res.failed_count;
        totalMigratedBytes = res.total_migrated_bytes;
        totalReclaimedBytes = res.total_reclaimed_bytes;
        broadcastDelivered = res.broadcast_delivered;
        broadcastWarning = res.broadcast_warning ?? null;
        const firstFail = res.results.find((r) => !r.success);
        firstError = firstFail
          ? `${firstFail.env_var}: ${firstFail.error_message ?? firstFail.error_code ?? "失败"}`
          : null;
      } else {
        for (const item of payloadItems) {
          try {
            const rep = await bridge.applyEnvRedirect({
              env_var: item.env_var,
              target_dir: item.target_dir,
              source_dir: item.source_dir,
              migration_mode: envMigrationMode,
            });
            succeededCount += 1;
            totalMigratedBytes += rep.migrated_bytes;
            totalReclaimedBytes += rep.reclaimed_bytes;
            broadcastDelivered = broadcastDelivered || rep.broadcast_delivered;
          } catch (err: unknown) {
            failedCount += 1;
            if (!firstError) {
              firstError = `${item.env_var}: ${normalizeCommandError(err).message}`;
            }
          }
        }
      }

      setEnvBatchConfirm(null);
      setEnvBatchModalError(null);
      const migratePart =
        totalMigratedBytes > 0
          ? `迁移数据 ${formatBytes(totalMigratedBytes)}（原盘实释 ${formatBytes(totalReclaimedBytes)}）；`
          : "";
      const broadcastPart =
        succeededCount > 0
          ? broadcastDelivered
            ? "已统一发送 1 次 WM_SETTINGCHANGE 广播。"
            : `广播提示：${broadcastWarning ?? "请重启终端生效"}。`
          : "";
      const failPart =
        failedCount > 0
          ? ` 另有 ${failedCount} 项失败${firstError ? `（如 ${firstError}）` : ""}。`
          : "";
      setFeedback({
        tone:
          succeededCount === 0
            ? "danger"
            : failedCount > 0
              ? "warn"
              : "ok",
        title: `批量引流完成：成功 ${succeededCount} 项${failedCount > 0 ? `，失败 ${failedCount} 项` : ""}`,
        detail: `${migratePart}${broadcastPart}${failPart}`.trim() || undefined,
      });
      if (succeededCount > 0) {
        onGovernanceMutated?.();
      }
      try {
        await loadAll();
      } catch {
        // Keep confirmation feedback intact.
      }
    } catch (err: unknown) {
      const norm = normalizeCommandError(err);
      const errMsg = norm.detail
        ? `${norm.message}（${norm.detail}）`
        : norm.message;
      setEnvBatchModalError(errMsg);
      setFeedback({
        tone: "danger",
        title: "一键批量引流失败",
        detail: errMsg,
      });
    } finally {
      setBusyKey(null);
    }
  }, [envBatchConfirm, envMigrationMode, loadAll, onGovernanceMutated]);

  const handleRevertEnv = useCallback(
    async (item: EnvRedirectItemDto) => {
      setBusyKey(`env:${item.env_var}`);
      setFeedback(null);
      try {
        const res = await getDesktopBridge().revertEnvRedirect(item.env_var);
        setFeedback({
          tone: "ok",
          title: `已恢复 ${res.env_var} 默认配置`,
          detail: res.deleted_value
            ? "已移除 HKCU\\Environment 中的自定义覆盖项并广播 WM_SETTINGCHANGE。"
            : "HKCU\\Environment 中已无自定义覆盖项。",
        });
        onGovernanceMutated?.();
        try {
          await loadAll();
        } catch {
          // Mutation already succeeded; keep the confirmed success banner intact.
        }
      } catch (err: unknown) {
        const norm = normalizeCommandError(err);
        setFeedback({
          tone: "danger",
          title: `恢复 ${item.env_var} 默认配置失败`,
          detail: norm.message,
        });
      } finally {
        setBusyKey(null);
      }
    },
    [loadAll, onGovernanceMutated],
  );

  const handleRecoverInterrupted = useCallback(
    async (task: InterruptedJunctionTaskDto, strategy: RecoveryStrategy) => {
      setBusyKey(`jrec:${task.entry.id}`);
      setFeedback(null);
      try {
        const res = await getDesktopBridge().recoverInterruptedJunction(
          task.entry.id,
          strategy,
        );
        setFeedback({
          tone: "ok",
          title:
            res.outcome === "resumed"
              ? `已续跑完成「${res.entry.name}」无损搬家`
              : `已安全回滚「${res.entry.name}」至原目录`,
          detail: `${res.summary}（审计日志 #${res.audit_log_id}）`,
        });
        onGovernanceMutated?.(
          res.outcome === "rolled_back" ? [res.entry.source_path] : undefined,
        );
        try {
          await loadAll();
        } catch {
          // Recovery already succeeded; preserve confirmation feedback.
        }
      } catch (err: unknown) {
        const norm = normalizeCommandError(err);
        const privilegedHint =
          norm.code === "elevation_cancelled"
            ? "您取消了管理员提权确认（UAC），未修改磁盘上的搬家状态，可重试恢复。"
            : norm.code === "unsupported_command"
              ? "当前运行的提权助手或哨兵服务版本较旧，不支持白名单提权搬家 RPC（junction_privileged_v1），请重启应用或升级配套助手。"
              : norm.message;
        setFeedback({
          tone: norm.code === "elevation_cancelled" ? "warn" : "danger",
          title: `中断事务恢复失败（${task.entry.id}）`,
          detail: privilegedHint,
        });
      } finally {
        setBusyKey(null);
      }
    },
    [loadAll, onGovernanceMutated],
  );

  const handleConfirmJunctionRestore = useCallback(async () => {
    if (!junctionRestoreConfirm) return;
    const entry = junctionRestoreConfirm;
    setBusyKey(`jrest:${entry.id}`);
    setJunctionRestoreModalError(null);
    setFeedback(null);
    try {
      const res = await getDesktopBridge().restoreJunctionEntry(entry.id);
      setJunctionRestoreConfirm(null);
      setJunctionRestoreModalError(null);
      setFeedback({
        tone: "ok",
        title: `已将「${res.entry.name}」一键无损迁回原盘`,
        detail: `SHA-256 校验通过（${formatCount(res.file_count)} 个文件，根摘要 ${res.sha256_root.slice(0, 12)}…，审计日志 #${res.audit_log_id}），已移除 NTFS Junction 并恢复真实目录。`,
      });
      onGovernanceMutated?.([res.entry.source_path]);
      try {
        await loadAll();
      } catch {
        // Restore already succeeded; preserve confirmation feedback.
      }
    } catch (err: unknown) {
      const norm = normalizeCommandError(err);
      const errMsg =
        norm.code === "elevation_cancelled"
          ? "您取消了管理员提权确认（UAC），原 Junction 与目标盘数据均保持不变。"
          : norm.code === "unsupported_command"
            ? "当前运行的提权助手或哨兵服务不支持白名单提权搬家 RPC（junction_privileged_v1），请重启应用或升级配套助手。"
            : norm.detail
              ? `${norm.message}（${norm.detail}）`
              : norm.message;
      // REV-R1-056: Surface error visibly inside the open confirmation modal.
      setJunctionRestoreModalError(errMsg);
      setFeedback({
        tone: norm.code === "elevation_cancelled" ? "warn" : "danger",
        title: `一键迁回「${entry.name}」失败`,
        detail: errMsg,
      });
    } finally {
      setBusyKey(null);
    }
  }, [junctionRestoreConfirm, loadAll, onGovernanceMutated]);

  const handleRestoreQuarantine = useCallback(
    async (item: QuarantineItemDto) => {
      setBusyKey(`qrest:${item.id}`);
      setFeedback(null);
      try {
        const res = await getDesktopBridge().restoreQuarantineItem(item.id);
        setFeedback({
          tone: "ok",
          title: `已原位恢复「${res.item.name}」`,
          detail: `文件已安全放回 ${res.item.orig_path}（审计日志 #${res.audit_log_id}）。`,
        });
        onGovernanceMutated?.([res.item.orig_path]);
        try {
          await loadAll();
        } catch {
          // Restore already succeeded; preserve confirmation feedback.
        }
      } catch (err: unknown) {
        const norm = normalizeCommandError(err);
        setFeedback({
          tone: "danger",
          title: `原位恢复「${item.name}」失败`,
          detail: norm.message,
        });
      } finally {
        setBusyKey(null);
      }
    },
    [loadAll, onGovernanceMutated],
  );

  const handleRestoreQuarantineSelected = useCallback(async () => {
    const targetIds = Array.from(selectedQuarantineIds);
    if (targetIds.length === 0) return;
    setBusyKey("qrest:batch");
    setFeedback(null);
    try {
      const bridge = getDesktopBridge();
      let restoredPaths: string[] = [];
      let restoredCount = 0;
      let failedCount = 0;
      let firstFailMsg: string | null = null;

      if (typeof bridge.restoreQuarantineBatch === "function") {
        const res = await bridge.restoreQuarantineBatch(targetIds);
        restoredCount = res.restored.length;
        failedCount = res.failed.length;
        restoredPaths = res.restored.map((r) => r.item.orig_path);
        if (res.failed.length > 0) {
          firstFailMsg = `${res.failed[0]!.orig_path || res.failed[0]!.id}: ${res.failed[0]!.message}`;
        }
      } else {
        for (const id of targetIds) {
          try {
            const rep = await bridge.restoreQuarantineItem(id);
            restoredCount += 1;
            restoredPaths.push(rep.item.orig_path);
          } catch (err: unknown) {
            failedCount += 1;
            if (!firstFailMsg) {
              firstFailMsg = normalizeCommandError(err).message;
            }
          }
        }
      }

      setSelectedQuarantineIds(new Set());
      const failSuffix =
        failedCount > 0
          ? `；另有 ${failedCount} 项因目标碰撞或占用未能恢复${firstFailMsg ? `（如 ${firstFailMsg}）` : ""}`
          : "";
      setFeedback({
        tone:
          restoredCount === 0
            ? "danger"
            : failedCount > 0
              ? "warn"
              : "ok",
        title: `批量恢复完成：已原位恢复 ${restoredCount} 项${failedCount > 0 ? `，失败 ${failedCount} 项` : ""}`,
        detail: `文件已放回原路径${failSuffix}。`,
      });
      if (restoredPaths.length > 0) {
        onGovernanceMutated?.(restoredPaths);
      }
      try {
        await loadAll();
      } catch {
        // Restore already succeeded; preserve feedback.
      }
    } catch (err: unknown) {
      const norm = normalizeCommandError(err);
      setFeedback({
        tone: "danger",
        title: "批量恢复隔离项失败",
        detail: norm.message,
      });
    } finally {
      setBusyKey(null);
    }
  }, [loadAll, onGovernanceMutated, selectedQuarantineIds]);

  const handleConfirmPurge = useCallback(async () => {
    if (!purgeConfirm) return;
    setBusyKey("qpurge");
    setPurgeModalError(null);
    setFeedback(null);
    try {
      const bridge = getDesktopBridge();
      const purgedSameDriveByVolume: Record<
        string,
        { reclaimedBytes: number; actionsCount: number }
      > = {};
      const recordSameDrivePurge = (
        origVolume: string,
        sourceReclaimedBytes: number,
      ) => {
        if (sourceReclaimedBytes <= 0) return;
        const volKey = origVolume.trim().toUpperCase().replace(/\\+$/, "");
        if (!volKey) return;
        const prev = purgedSameDriveByVolume[volKey] ?? {
          reclaimedBytes: 0,
          actionsCount: 0,
        };
        purgedSameDriveByVolume[volKey] = {
          reclaimedBytes: prev.reclaimedBytes + sourceReclaimedBytes,
          actionsCount: prev.actionsCount + 1,
        };
      };

      if (purgeConfirm.kind === "single") {
        const res = await bridge.purgeQuarantineItem(
          purgeConfirm.item.id,
          true,
          "desktop_governance_ui",
        );
        recordSameDrivePurge(
          res.item.orig_volume,
          res.source_volume_reclaimed_bytes,
        );
        setPurgeConfirm(null);
        setPurgeModalError(null);
        setSelectedQuarantineIds((prev) => {
          if (!prev.has(res.item.id)) return prev;
          const next = new Set(prev);
          next.delete(res.item.id);
          return next;
        });
        setFeedback({
          tone: "ok",
          title: `已彻底清空「${res.item.name}」`,
          detail:
            res.source_volume_reclaimed_bytes > 0
              ? `同盘暂存已彻底删除，原盘新增真实释放 ${formatBytes(res.source_volume_reclaimed_bytes)}（审计日志 #${res.audit_log_id}）。`
              : `跨盘隔离副本已清理，隔离盘腾出 ${formatBytes(res.quarantine_volume_freed_bytes)}（原盘空间已在移入时实释，不重复计入，审计日志 #${res.audit_log_id}）。`,
        });
      } else if (purgeConfirm.kind === "selected") {
        const ids = purgeConfirm.items.map((it) => it.id);
        let purgedCount = 0;
        let failedCount = 0;
        let totalSource = 0;
        let totalQuarantine = 0;
        if (typeof bridge.purgeQuarantineSelected === "function") {
          const res = await bridge.purgeQuarantineSelected(
            ids,
            true,
            "desktop_governance_ui",
          );
          purgedCount = res.purged.length;
          failedCount = res.failed.length;
          totalSource = res.total_source_volume_reclaimed_bytes;
          totalQuarantine = res.total_quarantine_volume_freed_bytes;
          for (const rep of res.purged) {
            recordSameDrivePurge(
              rep.item.orig_volume,
              rep.source_volume_reclaimed_bytes,
            );
          }
        } else {
          for (const id of ids) {
            try {
              const rep = await bridge.purgeQuarantineItem(
                id,
                true,
                "desktop_governance_ui",
              );
              purgedCount += 1;
              totalSource += rep.source_volume_reclaimed_bytes;
              totalQuarantine += rep.quarantine_volume_freed_bytes;
              recordSameDrivePurge(
                rep.item.orig_volume,
                rep.source_volume_reclaimed_bytes,
              );
            } catch {
              failedCount += 1;
            }
          }
        }
        setPurgeConfirm(null);
        setPurgeModalError(null);
        setSelectedQuarantineIds(new Set());
        const failSuffix =
          failedCount > 0 ? `；另有 ${failedCount} 项因占用或权限跳过` : "";
        setFeedback({
          tone:
            purgedCount === 0
              ? "danger"
              : failedCount > 0
                ? "warn"
                : "ok",
          title: `已手动清空 ${purgedCount} 个所选隔离项`,
          detail: `原盘新增真实释放 ${formatBytes(totalSource)}，跨盘/隔离介质累计腾出 ${formatBytes(totalQuarantine)}${failSuffix}。`,
        });
      } else {
        const res = await bridge.purgeQuarantineBatch(
          purgeConfirm.mode,
          true,
          "desktop_governance_ui",
        );
        for (const rep of res.purged) {
          recordSameDrivePurge(
            rep.item.orig_volume,
            rep.source_volume_reclaimed_bytes,
          );
        }
        setPurgeConfirm(null);
        setPurgeModalError(null);
        setSelectedQuarantineIds(new Set());
        const failSuffix =
          res.failed.length > 0 ? `；另有 ${res.failed.length} 项因占用或权限跳过` : "";
        setFeedback({
          tone: res.failed.length > 0 ? "warn" : "ok",
          title: `已手动清空 ${res.purged.length} 个隔离项`,
          detail: `原盘新增真实释放 ${formatBytes(res.total_source_volume_reclaimed_bytes)}，跨盘/隔离介质累计腾出 ${formatBytes(res.total_quarantine_volume_freed_bytes)}${failSuffix}。`,
        });
      }
      const hasSameDriveReclaim =
        Object.keys(purgedSameDriveByVolume).length > 0;
      onGovernanceMutated?.(
        undefined,
        hasSameDriveReclaim ? { purgedSameDriveByVolume } : undefined,
      );
      try {
        await loadAll();
      } catch {
        // Purge already succeeded; preserve confirmation feedback.
      }
    } catch (err: unknown) {
      const norm = normalizeCommandError(err);
      const errMsg = norm.detail
        ? `${norm.message}（${norm.detail}）`
        : norm.message;
      // REV-R1-056: Surface error visibly inside the open confirmation modal.
      setPurgeModalError(errMsg);
      setFeedback({
        tone: "danger",
        title: "手动清空隔离区失败",
        detail: errMsg,
      });
    } finally {
      setBusyKey(null);
    }
  }, [loadAll, onGovernanceMutated, purgeConfirm]);

  const purgeConfirmSummary = useMemo(() => {
    if (!purgeConfirm) return null;
    if (purgeConfirm.kind === "single") {
      const it = purgeConfirm.item;
      return {
        title: `确认彻底清空「${it.name}」？`,
        count: 1,
        sourceReclaimBytes:
          it.location_mode === "same_drive" ? it.size_bytes : 0,
        quarantineFreedBytes: it.size_bytes,
        items: [it],
        loading: false,
      };
    }

    if (purgeConfirm.kind === "selected") {
      const items = purgeConfirm.items;
      const sourceReclaimBytes = items
        .filter((i) => i.location_mode === "same_drive")
        .reduce((s, i) => s + i.size_bytes, 0);
      const quarantineFreedBytes = items.reduce(
        (s, i) => s + i.size_bytes,
        0,
      );
      return {
        title: purgeConfirm.scopeLabel
          ? `确认彻底清空${purgeConfirm.scopeLabel}的 ${items.length} 个活跃隔离项？`
          : `确认彻底清空已选的 ${items.length} 个活跃隔离项？`,
        count: items.length,
        sourceReclaimBytes,
        quarantineFreedBytes,
        items,
        loading: false,
      };
    }

    const targetItems = purgePreviewList?.items ?? [];
    const totalCount =
      purgeConfirm.mode === "expired"
        ? Math.max(
            targetItems.length,
            purgePreviewList?.expired_reminder.total_expired_count ?? 0,
          )
        : Math.max(
            targetItems.length,
            purgePreviewList?.summary.active_count ?? 0,
          );
    const itemsSameDriveBytes = targetItems
      .filter((i) => i.location_mode === "same_drive")
      .reduce((s, i) => s + i.size_bytes, 0);
    const itemsTotalBytes = targetItems.reduce(
      (s, i) => s + i.size_bytes,
      0,
    );
    const sourceReclaimBytes =
      purgeConfirm.mode === "expired" && purgePreviewList
        ? Math.max(
            itemsSameDriveBytes,
            purgePreviewList.expired_reminder.same_drive_reclaimable_bytes,
          )
        : purgeConfirm.mode === "all_active" && purgePreviewList
          ? Math.max(
              itemsSameDriveBytes,
              purgePreviewList.summary.same_drive_staged_bytes,
            )
          : itemsSameDriveBytes;
    const quarantineFreedBytes =
      purgeConfirm.mode === "expired" && purgePreviewList
        ? Math.max(
            itemsTotalBytes,
            purgePreviewList.expired_reminder.total_expired_bytes,
          )
        : purgeConfirm.mode === "all_active" && purgePreviewList
          ? Math.max(
              itemsTotalBytes,
              purgePreviewList.summary.same_drive_staged_bytes +
                purgePreviewList.summary.cross_drive_reclaimed_bytes,
            )
          : itemsTotalBytes;
    return {
      title: loadingPurgePreview
        ? "正在核对完整清空清单…"
        : purgeConfirm.mode === "expired"
          ? `确认彻底清空 ${totalCount} 个已满 7 天到期项？`
          : `确认彻底清空全部 ${totalCount} 个活跃隔离项（跨全部筛选范围）？`,
      count: totalCount,
      sourceReclaimBytes,
      quarantineFreedBytes,
      items: targetItems,
      loading: loadingPurgePreview,
    };
  }, [loadingPurgePreview, purgeConfirm, purgePreviewList]);

  const qSummary = quarantineList?.summary ?? overview?.quarantine_summary;
  const jSummary = junctionList?.summary ?? overview?.junction_summary;
  const aSummary = auditList?.summary ?? overview?.audit_summary;
  const interruptedCount =
    junctionList?.interrupted_tasks.length ??
    overview?.interrupted_junction_count ??
    0;
  const expiredCount = qSummary?.expired_reminder_count ?? 0;

  const junctionSourceDrives = useMemo(() => {
    const set = new Set<string>();
    for (const v of volumes) {
      const d = extractDrivePrefix(v.volume);
      if (d) set.add(d);
    }
    for (const j of junctionList?.items ?? []) {
      const d = extractDrivePrefix(j.source_path);
      if (d) set.add(d);
    }
    return Array.from(set).sort();
  }, [junctionList?.items, volumes]);

  const filteredJunctionItems = useMemo(() => {
    const items = junctionList?.items ?? [];
    if (junctionSourceDriveFilter === "all") return items;
    const target = junctionSourceDriveFilter.toUpperCase();
    return items.filter(
      (j) => extractDrivePrefix(j.source_path) === target,
    );
  }, [junctionList?.items, junctionSourceDriveFilter]);

  const quarantineSourceDrives = useMemo(() => {
    const set = new Set<string>();
    for (const v of volumes) {
      const d = extractDrivePrefix(v.volume);
      if (d) set.add(d);
    }
    for (const q of quarantineList?.items ?? []) {
      const d =
        extractDrivePrefix(q.orig_volume) || extractDrivePrefix(q.orig_path);
      if (d) set.add(d);
    }
    return Array.from(set).sort();
  }, [quarantineList?.items, volumes]);

  const filteredQuarantineItems = useMemo(() => {
    const items = quarantineList?.items ?? [];
    if (qSourceDriveFilter === "all") return items;
    const target = qSourceDriveFilter.toUpperCase();
    return items.filter((q) => {
      const drive =
        extractDrivePrefix(q.orig_volume) || extractDrivePrefix(q.orig_path);
      return drive === target;
    });
  }, [qSourceDriveFilter, quarantineList?.items]);

  const activeFilteredQuarantineItems = useMemo(
    () => filteredQuarantineItems.filter((q) => q.status === "active"),
    [filteredQuarantineItems],
  );

  // Prune stale quarantine selections whenever active items change.
  useEffect(() => {
    setSelectedQuarantineIds((prev) => {
      if (prev.size === 0) return prev;
      const validIds = new Set(activeFilteredQuarantineItems.map((q) => q.id));
      let changed = false;
      const next = new Set<string>();
      for (const id of prev) {
        if (validIds.has(id)) {
          next.add(id);
        } else {
          changed = true;
        }
      }
      return changed ? next : prev;
    });
  }, [activeFilteredQuarantineItems]);

  const selectedActiveQuarantineItems = useMemo(
    () =>
      activeFilteredQuarantineItems.filter((q) =>
        selectedQuarantineIds.has(q.id),
      ),
    [activeFilteredQuarantineItems, selectedQuarantineIds],
  );

  const allActiveQuarantineSelected =
    activeFilteredQuarantineItems.length > 0 &&
    selectedActiveQuarantineItems.length ===
      activeFilteredQuarantineItems.length;
  const someActiveQuarantineSelected =
    selectedActiveQuarantineItems.length > 0 && !allActiveQuarantineSelected;

  useEffect(() => {
    if (selectAllQRef.current) {
      selectAllQRef.current.indeterminate = someActiveQuarantineSelected;
    }
  }, [someActiveQuarantineSelected]);

  const isQuarantineNarrowed =
    qModeFilter !== "all" || qSourceDriveFilter !== "all";

  const activeEnvTargetDrive = (
    preferredEnvDrive ??
    envList?.selected_target_drive ??
    ""
  ).toUpperCase();

  const installedEnvCount = useMemo(
    () => (envList?.items ?? []).filter((it) => it.is_tool_installed).length,
    [envList?.items],
  );

  const visibleEnvItems = useMemo(() => {
    const items = envList?.items ?? [];
    if (!envInstalledOnly) return items;
    return items.filter((it) => it.is_tool_installed);
  }, [envInstalledOnly, envList?.items]);

  const batchEnvCandidates = useMemo(
    () =>
      visibleEnvItems.filter(
        (it) =>
          it.status !== "redirected" && Boolean(it.suggested_target_path),
      ),
    [visibleEnvItems],
  );

  const handleOpenEnvBatchConfirm = useCallback(() => {
    if (batchEnvCandidates.length === 0) return;
    setEnvBatchModalError(null);
    const defaultSelected = new Set(
      batchEnvCandidates
        .filter((it) => it.is_tool_installed)
        .map((it) => it.env_var),
    );
    setEnvBatchConfirm({
      items: batchEnvCandidates,
      selectedVars: defaultSelected,
    });
  }, [batchEnvCandidates]);

  const auditFilteredCount =
    auditList?.filtered_count ?? auditList?.items.length ?? 0;
  const auditHasMore = Boolean(auditList?.has_more);
  const wofSummary = wofList?.summary ?? null;
  const wofInterruptedCount = wofSummary?.interrupted_batches ?? 0;
  const relocSummary = relocationList?.summary ?? null;
  const imSummary = imBatchList?.summary ?? null;
  const relocActiveCount = relocSummary?.active_records ?? 0;
  const imRestorableCount = imSummary?.restorable_batches ?? 0;
  const relocOrImInterruptedCount =
    (relocSummary?.interrupted_records ?? 0) +
    (imSummary?.interrupted_batches ?? 0);

  return (
    <section
      aria-label="安全箱与记录"
      className="workbench-pane governance-workbench"
      data-testid="governance-page"
    >
      {/* Fixed Compact Header & Unified KPI Tab Strip */}
      <div className="gov-fixed-header">
        <div className="gov-header-top">
          <div className="gov-header-title-row">
            <h1 className="explorer-heading">安全箱与记录</h1>
            <span
              className="meta-chip gov-global-scope-badge"
              data-testid="gov-global-scope-badge"
              title="隔离保护、目录搬家、迁移改道与操作记录覆盖本机所有磁盘"
            >
              <Globe size={11} aria-hidden="true" />
              <span>涵盖全部磁盘</span>
            </span>
          </div>
          <div className="row-actions">
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => void loadAll()}
              disabled={loading || Boolean(busyKey)}
              data-testid="btn-gov-refresh"
            >
              <RefreshCw
                size={13}
                className={loading ? "spin" : undefined}
                aria-hidden="true"
              />
              <span>刷新</span>
            </button>
          </div>
        </div>

        {/* Unified 5-Tile KPI Navigation (replaces duplicate KPI + Tab strip) */}
        <div
          className="gov-kpi-grid"
          role="tablist"
          aria-label="安全箱与记录分类"
        >
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "quarantine"}
            className={`gov-kpi-tile gov-kpi-btn ${activeTab === "quarantine" ? "is-active" : ""}`}
            onClick={() => selectTab("quarantine")}
            data-testid="kpi-quarantine"
            title="已移入保护隔离区的文件，可随时一键还原或手动清空"
          >
            <div className="gov-kpi-label-row">
              <ShieldCheck size={13} aria-hidden="true" />
              <span className="gov-kpi-label">保护隔离区</span>
              {expiredCount > 0 && (
                <span className="gov-tab-count mono is-warn">{expiredCount}</span>
              )}
            </div>
            <div className="gov-kpi-value mono">
              {qSummary?.active_count ?? 0} 项可恢复
            </div>
            <div className="gov-kpi-sub mono">
              <span className="tone-green">
                跨盘已省 {formatBytes(qSummary?.cross_drive_reclaimed_bytes ?? 0)}
              </span>
              <span> · </span>
              <span className="tone-amber">
                同盘暂存 {formatBytes(qSummary?.same_drive_staged_bytes ?? 0)}
              </span>
            </div>
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "junction"}
            className={`gov-kpi-tile gov-kpi-btn ${activeTab === "junction" ? "is-active" : ""}`}
            onClick={() => selectTab("junction")}
            data-testid="kpi-junction"
            title="跨盘搬家后保留原路径访问的目录记录，支持一键迁回"
          >
            <div className="gov-kpi-label-row">
              <FolderSymlink size={13} aria-hidden="true" />
              <span className="gov-kpi-label">目录搬家记录</span>
            </div>
            <div className="gov-kpi-value mono">
              {jSummary?.active_count ?? 0} 项生效
              {interruptedCount > 0 ? (
                <span className="gov-kpi-alert"> · {interruptedCount} 中断</span>
              ) : null}
            </div>
            <div className="gov-kpi-sub mono">
              已搬出 {formatBytes(jSummary?.active_total_bytes ?? 0)} · 已迁回{" "}
              {jSummary?.restored_count ?? 0} 项
            </div>
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "env"}
            className={`gov-kpi-tile gov-kpi-btn ${activeTab === "env" ? "is-active" : ""}`}
            onClick={() => selectTab("env")}
            data-testid="kpi-env"
            title="修改常用目录与工具默认保存位置，以及微信/QQ 历史媒体归档"
          >
            <div className="gov-kpi-label-row">
              <Leaf size={13} aria-hidden="true" />
              <span className="gov-kpi-label">迁移与默认位置</span>
              {relocOrImInterruptedCount > 0 && (
                <span className="gov-tab-count mono is-warn">
                  {relocOrImInterruptedCount}
                </span>
              )}
            </div>
            <div className="gov-kpi-value mono">
              {envList?.redirected_count ?? overview?.env_redirected_count ?? 0}{" "}
              / {envList?.total_count ?? overview?.env_total_count ?? 0} 已改道
              {relocActiveCount > 0 ? ` · ${relocActiveCount} 迁移` : ""}
            </div>
            <div className="gov-kpi-sub mono">
              默认路径 · 常用目录 · 微信/QQ 归档
              {imRestorableCount > 0 ? ` (${imRestorableCount})` : ""}
            </div>
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "wof"}
            className={`gov-kpi-tile gov-kpi-btn ${activeTab === "wof" ? "is-active" : ""}`}
            onClick={() => selectTab("wof")}
            data-testid="kpi-wof"
            title="系统内置无损压缩记录，可随时一键还原"
          >
            <div className="gov-kpi-label-row">
              <HardDrive size={13} aria-hidden="true" />
              <span className="gov-kpi-label">系统压缩记录</span>
            </div>
            <div className="gov-kpi-value mono">
              {wofSummary?.active_undoable_batches ?? 0} 批可还原
              {wofInterruptedCount > 0 ? (
                <span className="gov-kpi-alert">
                  {" "}
                  · {wofInterruptedCount} 中断
                </span>
              ) : null}
            </div>
            <div className="gov-kpi-sub mono">
              <span className="tone-green">
                累计实省 {formatBytes(wofSummary?.total_saved_bytes ?? 0)}
              </span>
              <span>
                {" "}
                · {formatCount(wofSummary?.total_compressed_files ?? 0)} 文件
              </span>
            </div>
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "audit"}
            className={`gov-kpi-tile gov-kpi-btn ${activeTab === "audit" ? "is-active" : ""}`}
            onClick={() => selectTab("audit")}
            data-testid="kpi-audit"
            title="只增不改的操作历史与自动任务执行记录"
          >
            <div className="gov-kpi-label-row">
              <History size={13} aria-hidden="true" />
              <span className="gov-kpi-label">操作记录</span>
            </div>
            <div className="gov-kpi-value mono tone-green">
              累计释放 {formatBytes(aSummary?.total_reclaimed_bytes ?? 0)}
            </div>
            <div className="gov-kpi-sub mono">
              共 {aSummary?.total_entries ?? 0} 条 · 成功{" "}
              {aSummary?.success_count ?? 0} · 失败{" "}
              {aSummary?.failure_count ?? 0}
            </div>
          </button>
        </div>

        {/* Cross-tab Alert Banners for Interrupted Junctions or Expired Quarantine */}
        {interruptedCount > 0 && activeTab !== "junction" && (
          <div
            className="callout danger callout-compact"
            role="status"
            data-testid="gov-alert-interrupted"
          >
            <AlertTriangle size={14} aria-hidden="true" />
            <div className="gov-alert-body">
              <strong>
                发现 {interruptedCount} 项中断的无损搬家任务待恢复
              </strong>
              <span>保留原路径自动跳转（NTFS Junction）事务已落盘，可安全续跑或无损回滚原目录。</span>
            </div>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => selectTab("junction")}
            >
              <span>前往恢复</span>
              <ArrowRight size={12} aria-hidden="true" />
            </button>
          </div>
        )}

        {expiredCount > 0 && activeTab !== "quarantine" && (
          <div
            className="callout warn callout-compact"
            role="status"
            data-testid="gov-alert-expired"
          >
            <Clock size={14} aria-hidden="true" />
            <div className="gov-alert-body">
              <strong>
                隔离区有 {expiredCount} 项已满 7 天观察期（
                {formatBytes(qSummary?.expired_reminder_bytes ?? 0)}）
              </strong>
              <span>永不后台静默自动删文件，请人工复核后按需清空。</span>
            </div>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => selectTab("quarantine")}
            >
              <span>前往复核</span>
              <ArrowRight size={12} aria-hidden="true" />
            </button>
          </div>
        )}

        {wofInterruptedCount > 0 && activeTab !== "wof" && (
          <div
            className="callout warn callout-compact"
            role="status"
            data-testid="gov-alert-wof-interrupted"
          >
            <AlertTriangle size={14} aria-hidden="true" />
            <div className="gov-alert-body">
              <strong>
                发现 {wofInterruptedCount} 项已中断的 WOF 透明压缩批次
              </strong>
              <span>
                此前已完成提交的小批文件仍保留身份台账，可安全一键撤销还原。
              </span>
            </div>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => selectTab("wof")}
            >
              <span>前往查看</span>
              <ArrowRight size={12} aria-hidden="true" />
            </button>
          </div>
        )}

        {relocOrImInterruptedCount > 0 && activeTab !== "env" && (
          <div
            className="callout warn callout-compact"
            role="status"
            data-testid="gov-alert-relocation-interrupted"
          >
            <AlertTriangle size={14} aria-hidden="true" />
            <div className="gov-alert-body">
              <strong>
                发现 {relocOrImInterruptedCount} 项已中断的原生迁移或冷归档记录
              </strong>
              <span>
                已提交记录保留完整回滚与恢复索引，请前往「原生迁移与改道」核对处理。
              </span>
            </div>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                selectTab("env");
                selectEnvSubView(
                  (imSummary?.interrupted_batches ?? 0) > 0
                    ? "im_archive"
                    : "known_folders",
                );
              }}
            >
              <span>前往查看</span>
              <ArrowRight size={12} aria-hidden="true" />
            </button>
          </div>
        )}

        {/* Inline Action Feedback Callout */}
        {feedback && (
          <div
            className={`callout callout-compact ${
              feedback.tone === "ok"
                ? "info"
                : feedback.tone === "warn"
                  ? "warn"
                  : "danger"
            }`}
            role="status"
            data-testid="gov-feedback"
          >
            {feedback.tone === "ok" ? (
              <CheckCircle2 size={14} aria-hidden="true" />
            ) : feedback.tone === "warn" ? (
              <AlertTriangle size={14} aria-hidden="true" />
            ) : (
              <ShieldAlert size={14} aria-hidden="true" />
            )}
            <div className="gov-alert-body">
              <strong>{feedback.title}</strong>
              {feedback.detail && <span>{feedback.detail}</span>}
            </div>
            <button
              type="button"
              className="btn btn-icon btn-sm"
              aria-label="关闭提示"
              onClick={() => setFeedback(null)}
            >
              <X size={13} aria-hidden="true" />
            </button>
          </div>
        )}
      </div>

      {/* Main Governance Panel Surface (switched directly by the unified KPI cards above) */}
      <div className="gov-surface">
        {/* ================= TAB 1: Native Relocation & Source Redirector (3 Sub-Views) ================= */}
        {activeTab === "env" && (
          <div className="gov-tab-panel" data-testid="gov-panel-env">
            <div
              className="gov-relocation-subbar"
              data-testid="gov-relocation-subtabs"
            >
              <div
                className="seg-ctrl"
                role="tablist"
                aria-label="原生迁移与改道子视图"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={envSubView === "config"}
                  className={`seg-btn ${envSubView === "config" ? "active" : ""}`}
                  onClick={() => selectEnvSubView("config")}
                  data-testid="relocation-subtab-config"
                >
                  <SlidersHorizontal size={12} aria-hidden="true" />
                  <span>配置与源头改道</span>
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={envSubView === "known_folders"}
                  className={`seg-btn ${envSubView === "known_folders" ? "active" : ""}`}
                  onClick={() => selectEnvSubView("known_folders")}
                  data-testid="relocation-subtab-known-folders"
                >
                  <FolderOutput size={12} aria-hidden="true" />
                  <span>
                    已知文件夹与迁移台账
                    {relocActiveCount > 0 ? ` (${relocActiveCount})` : ""}
                  </span>
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={envSubView === "im_archive"}
                  className={`seg-btn ${envSubView === "im_archive" ? "active" : ""}`}
                  onClick={() => selectEnvSubView("im_archive")}
                  data-testid="relocation-subtab-im-archive"
                >
                  <Archive size={12} aria-hidden="true" />
                  <span>
                    微信 QQ 冷归档索引
                    {imRestorableCount > 0 ? ` (${imRestorableCount})` : ""}
                  </span>
                </button>
              </div>
              <span className="gov-cell-sub">
                全链路均在真实用户普通权限执行 · 保留软件完整性 · 支持一键回滚与精确恢复
              </span>
            </div>

            {envSubView === "known_folders" ? (
              <KnownFoldersAndRelocationLedgerView
                selectedVolume={selectedVolume}
                knownFoldersProbe={knownFoldersProbe}
                relocationList={relocationList}
                loading={loading}
                loadingMore={loadingMoreReloc}
                kindFilter={relocKindFilter}
                statusFilter={relocStatusFilter}
                onChangeKindFilter={setRelocKindFilter}
                onChangeStatusFilter={setRelocStatusFilter}
                onLoadMore={() => void handleLoadMoreReloc()}
                onRefreshProbe={() => void loadKnownFoldersOnly()}
                onOpenPlanLaunch={onOpenPlanLaunch}
                onRollbackCompleted={handleRelocationRollbackCompleted}
                onRollbackFailed={handleRelocationRollbackFailed}
                onOpenInExplorer={handleOpenPath}
                onCopyPath={handleCopyPath}
              />
            ) : envSubView === "im_archive" ? (
              <ImColdArchiveSubView
                selectedVolume={selectedVolume}
                imDiscovery={imDiscovery}
                imBatchList={imBatchList}
                loading={loading}
                loadingMore={loadingMoreIm}
                appFilter={imAppFilter}
                statusFilter={imStatusFilter}
                onChangeAppFilter={setImAppFilter}
                onChangeStatusFilter={setImStatusFilter}
                onLoadMore={() => void handleLoadMoreIm()}
                onRefreshDiscovery={() => void loadImDiscoveryOnly()}
                onOpenPlanLaunch={onOpenPlanLaunch}
                onRestoreCompleted={handleImRestoreCompleted}
                onRestoreFailed={handleImRestoreFailed}
                onOpenInExplorer={handleOpenPath}
                onCopyPath={handleCopyPath}
              />
            ) : (
              <>
            <ConfigAdaptersStrip
              selectedVolume={selectedVolume}
              configProbe={configProbe}
              onOpenPlanLaunch={onOpenPlanLaunch}
            />

            <div className="gov-panel-toolbar">
              <p className="card-subtitle">
                通过当前用户注册表 <code className="mono">HKCU\Environment</code>
                （普通权限免 UAC）将 AI 模型与开发包缓存引流至非系统盘，并广播{" "}
                <code className="mono">WM_SETTINGCHANGE</code> 通知新开终端生效。
                {(envList?.conflict_count ?? 0) > 0 ? (
                  <>
                    {" "}
                    <span
                      className="status-pill status-warn"
                      data-testid="env-conflict-summary-pill"
                      title="检测到工具配置文件优先级高于环境变量或存在路径影响，建议核对后再改道"
                    >
                      发现 {envList?.conflict_count} 项配置冲突
                    </span>
                  </>
                ) : null}
              </p>

              <div className="row-actions gov-env-controls">
                <label className="picker-group">
                  <span className="picker-label">执行策略</span>
                  <select
                    aria-label="源头引流迁移策略"
                    className="select-input compact-select"
                    value={envMigrationMode}
                    onChange={(e) =>
                      setEnvMigrationMode(
                        e.target.value as "redirect_only" | "move_to_target",
                      )
                    }
                    data-testid="env-migration-mode-select"
                  >
                    <option value="redirect_only">仅改道（不搬旧数据）</option>
                    <option value="move_to_target">迁移旧数据并改道</option>
                  </select>
                </label>

                {envList && envList.available_target_drives.length > 0 && (
                  <label className="picker-group">
                    <span className="picker-label">目标盘符</span>
                    <select
                      aria-label="源头引流目标盘符"
                      className="select-input compact-select mono"
                      value={
                        preferredEnvDrive ?? envList.selected_target_drive ?? ""
                      }
                      onChange={(e) =>
                        setPreferredEnvDrive(e.target.value || null)
                      }
                      data-testid="env-target-drive-select"
                    >
                      {envList.available_target_drives.map((d) => (
                        <option key={d.volume} value={d.volume}>
                          {d.volume}（余 {formatBytes(d.free_bytes)}）
                        </option>
                      ))}
                    </select>
                  </label>
                )}

                <label className="gov-filter-check">
                  <input
                    type="checkbox"
                    checked={envInstalledOnly}
                    onChange={(e) => setEnvInstalledOnly(e.target.checked)}
                    data-testid="env-installed-only-toggle"
                  />
                  <span>仅看本机已安装 ({installedEnvCount})</span>
                </label>

                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  disabled={
                    Boolean(busyKey) || batchEnvCandidates.length === 0
                  }
                  onClick={handleOpenEnvBatchConfirm}
                  data-testid="btn-env-batch-apply"
                >
                  <Leaf size={12} aria-hidden="true" />
                  <span>一键批量引流 ({batchEnvCandidates.length})</span>
                </button>
              </div>
            </div>

            {envList && envList.available_target_drives.length === 0 && (
              <div className="callout warn">
                <Info size={15} aria-hidden="true" />
                <div>
                  当前未检测到除系统盘外的本地固定磁盘，单盘环境下无法一键引流至其他盘符。
                </div>
              </div>
            )}

            <div className="gov-table-wrap">
              <table className="gov-table" data-testid="env-redirect-table">
                <colgroup>
                  <col style={{ width: "28%" }} />
                  <col style={{ width: "14%" }} />
                  <col style={{ width: "29%" }} />
                  <col style={{ width: "13%" }} />
                  <col style={{ width: "16%" }} />
                </colgroup>
                <thead>
                  <tr>
                    <th>工具 / 规则</th>
                    <th>环境变量</th>
                    <th>当前生效路径</th>
                    <th>状态</th>
                    <th className="col-right">操作</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleEnvItems.map((item) => {
                    const isBusy =
                      busyKey === `env:${item.env_var}` ||
                      busyKey === "env:batch";
                    const isRedirected = item.status === "redirected";
                    const effectiveDrive = extractDrivePrefix(
                      item.effective_path,
                    );
                    const canRetarget =
                      isRedirected &&
                      Boolean(activeEnvTargetDrive) &&
                      Boolean(item.suggested_target_path) &&
                      effectiveDrive !== activeEnvTargetDrive;
                    return (
                      <tr
                        key={item.env_var}
                        className={
                          item.is_tool_installed
                            ? undefined
                            : "env-row-uninstalled"
                        }
                        data-testid={`env-row-${item.env_var}`}
                      >
                        <td>
                          <div className="gov-title-row">
                            <span className="gov-cell-title truncate">
                              {item.tool_name}
                            </span>
                            <span
                              className="tiny-tag category-tag"
                              data-testid={`env-category-${item.env_var}`}
                            >
                              {formatRuleCategoryLabel(item.category)}
                            </span>
                            {item.is_tool_installed ? (
                              <span
                                className="meta-chip env-installed-badge"
                                title={
                                  item.installed_signal ?? "本机已检测到该工具"
                                }
                                data-testid={`env-installed-badge-${item.env_var}`}
                              >
                                本机已安装
                              </span>
                            ) : (
                              <span
                                className="tiny-tag env-uninstalled-tag"
                                data-testid={`env-uninstalled-tag-${item.env_var}`}
                              >
                                未检测到安装
                              </span>
                            )}
                          </div>
                          {item.is_tool_installed && item.installed_signal && (
                            <div
                              className="env-signal-hint truncate"
                              title={item.installed_signal}
                              data-testid={`env-installed-signal-${item.env_var}`}
                            >
                              依据：{item.installed_signal}
                            </div>
                          )}
                          <div
                            className="gov-cell-sub truncate"
                            title={item.explain_summary}
                          >
                            {item.explain_summary}
                          </div>
                        </td>
                        <td className="mono gov-env-var">{item.env_var}</td>
                        <td>
                          <div
                            className="mono gov-path-cell truncate"
                            title={item.effective_path}
                          >
                            {item.effective_path}
                          </div>
                          {!isRedirected && item.suggested_target_path && (
                            <div
                              className="mono gov-cell-sub truncate"
                              title={`建议引流至 ${item.suggested_target_path}`}
                            >
                              建议 → {item.suggested_target_path}
                            </div>
                          )}
                          {canRetarget && item.suggested_target_path && (
                            <div
                              className="mono gov-cell-sub truncate"
                              title={`可改道至 ${item.suggested_target_path}`}
                            >
                              改道 → {item.suggested_target_path}
                            </div>
                          )}
                        </td>
                        <td>
                          {isRedirected ? (
                            <span className="status-pill status-ok">
                              已引流至非系统盘
                            </span>
                          ) : item.status === "custom_system_drive" ? (
                            <span className="status-pill status-warn">
                              自定义但仍在系统盘
                            </span>
                          ) : (
                            <span className="status-pill status-migrate">
                              仍在系统盘默认路径
                            </span>
                          )}
                          {(item.config_conflicts?.length ?? 0) > 0 && (
                            <div
                              className="gov-status-stack"
                              style={{ marginTop: 4 }}
                            >
                              <span
                                className="status-pill status-warn"
                                data-testid={`env-conflict-badge-${item.env_var}`}
                                title={item.config_conflicts
                                  ?.map((c) => c.message)
                                  .join("\n")}
                              >
                                配置冲突 ({item.config_conflicts?.length})
                              </span>
                              <span
                                className="gov-cell-sub truncate"
                                title={item.config_conflicts?.[0]?.message}
                              >
                                {item.config_conflicts?.[0]?.message}
                              </span>
                            </div>
                          )}
                          {item.config_availability === "downgraded_to_guide" && (
                            <div style={{ marginTop: 4 }}>
                              <span
                                className="tiny-tag"
                                data-testid={`env-downgraded-badge-${item.env_var}`}
                                title="配置文件结构异常或版本变化，自动改写已降级为人工指引"
                              >
                                仅人工指引
                              </span>
                            </div>
                          )}
                        </td>
                        <td className="col-right">
                          {item.status === "custom_system_drive" ? (
                            <div className="row-actions row-actions-end">
                              <button
                                type="button"
                                className="btn btn-sm btn-primary"
                                disabled={
                                  Boolean(busyKey) || !item.suggested_target_path
                                }
                                onClick={() => void handleApplyEnv(item)}
                                data-testid={`btn-env-apply-${item.env_var}`}
                              >
                                {isBusy ? (
                                  <Loader2
                                    size={12}
                                    className="spin"
                                    aria-hidden="true"
                                  />
                                ) : (
                                  <Leaf size={12} aria-hidden="true" />
                                )}
                                <span>
                                  一键引流至{" "}
                                  {activeEnvTargetDrive || "目标盘"}
                                </span>
                              </button>
                              <button
                                type="button"
                                className="btn btn-sm"
                                disabled={Boolean(busyKey)}
                                onClick={() => void handleRevertEnv(item)}
                                data-testid={`btn-env-revert-${item.env_var}`}
                              >
                                {isBusy ? (
                                  <Loader2
                                    size={12}
                                    className="spin"
                                    aria-hidden="true"
                                  />
                                ) : (
                                  <RotateCcw size={12} aria-hidden="true" />
                                )}
                                <span>恢复默认</span>
                              </button>
                            </div>
                          ) : canRetarget ? (
                            <div className="row-actions row-actions-end">
                              <button
                                type="button"
                                className="btn btn-sm btn-primary"
                                disabled={Boolean(busyKey)}
                                onClick={() => void handleApplyEnv(item)}
                                data-testid={`btn-env-retarget-${item.env_var}`}
                              >
                                {isBusy ? (
                                  <Loader2
                                    size={12}
                                    className="spin"
                                    aria-hidden="true"
                                  />
                                ) : (
                                  <Leaf size={12} aria-hidden="true" />
                                )}
                                <span>改道至 {activeEnvTargetDrive}</span>
                              </button>
                              <button
                                type="button"
                                className="btn btn-sm"
                                disabled={Boolean(busyKey)}
                                onClick={() => void handleRevertEnv(item)}
                                data-testid={`btn-env-revert-${item.env_var}`}
                              >
                                {isBusy ? (
                                  <Loader2
                                    size={12}
                                    className="spin"
                                    aria-hidden="true"
                                  />
                                ) : (
                                  <RotateCcw size={12} aria-hidden="true" />
                                )}
                                <span>恢复默认</span>
                              </button>
                            </div>
                          ) : item.current_value ? (
                            <button
                              type="button"
                              className="btn btn-sm"
                              disabled={Boolean(busyKey)}
                              onClick={() => void handleRevertEnv(item)}
                              data-testid={`btn-env-revert-${item.env_var}`}
                            >
                              {isBusy ? (
                                <Loader2
                                  size={12}
                                  className="spin"
                                  aria-hidden="true"
                                />
                              ) : (
                                <RotateCcw size={12} aria-hidden="true" />
                              )}
                              <span>恢复默认</span>
                            </button>
                          ) : (
                            <button
                              type="button"
                              className="btn btn-sm btn-primary"
                              disabled={
                                Boolean(busyKey) || !item.suggested_target_path
                              }
                              onClick={() => void handleApplyEnv(item)}
                              data-testid={`btn-env-apply-${item.env_var}`}
                            >
                              {isBusy ? (
                                <Loader2
                                  size={12}
                                  className="spin"
                                  aria-hidden="true"
                                />
                              ) : (
                                <Leaf size={12} aria-hidden="true" />
                              )}
                              <span>
                                一键引流至{" "}
                                {activeEnvTargetDrive || "目标盘"}
                              </span>
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              {!loading && visibleEnvItems.length === 0 && (
                <div className="empty-state">
                  {envInstalledOnly
                    ? "当前未检测到已安装的可引流工具，取消勾选「仅看本机已安装」可查看完整规则列表。"
                    : "当前规则库未定义可体检的环境变量引流项。"}
                </div>
              )}
            </div>
              </>
            )}
          </div>
        )}

        {/* ================= TAB 2: 6-Step Transactional Junction Ledger ================= */}
        {activeTab === "junction" && (
          <div className="gov-tab-panel" data-testid="gov-panel-junction">
            {/* Interrupted Transactions Recovery Banner */}
            {junctionList && junctionList.interrupted_tasks.length > 0 && (
              <div
                className="gov-interrupted-box"
                role="region"
                aria-label="中断事务恢复队列"
                data-testid="interrupted-junction-panel"
              >
                <div className="gov-interrupted-head">
                  <AlertTriangle size={16} aria-hidden="true" />
                  <strong>
                    检测到 {junctionList.interrupted_tasks.length} 项未完成的无损搬家事务（6 步 NTFS Junction 状态机）
                  </strong>
                </div>
                <p className="gov-interrupted-desc">
                  所有中间状态已落盘 SQLite，您可按磁盘现状选择「继续完成」或「安全回滚至原目录」（回滚将移除半成品链接与暂存目录，不丢失原数据）。
                </p>

                <div className="gov-interrupted-list">
                  {junctionList.interrupted_tasks.map((task) => {
                    const isBusy = busyKey === `jrec:${task.entry.id}`;
                    const isPrivTask = isPrivilegedJunctionPath(
                      task.entry.source_path,
                      task.entry.target_path,
                    );
                    return (
                      <div
                        key={task.entry.id}
                        className="gov-interrupted-row"
                        data-testid={`interrupted-task-${task.entry.id}`}
                      >
                        <div className="gov-interrupted-main">
                          <div className="gov-interrupted-title">
                            <span className="status-pill status-warn">
                              中断于 {task.entry.state}
                            </span>
                            {isPrivTask && (
                              <span
                                className="meta-chip gov-privileged-chip"
                                data-testid={`junction-privileged-badge-${task.entry.id}`}
                                title="受系统 ACL 保护目录，将自动经白名单提权助手 RPC (ExecuteJunctionAction) 执行安全恢复"
                              >
                                <ShieldCheck size={11} aria-hidden="true" />
                                <span>白名单提权恢复</span>
                              </span>
                            )}
                            <span className="mono">{task.entry.source_path}</span>
                            <ArrowRight size={12} aria-hidden="true" />
                            <span className="mono">{task.entry.target_path}</span>
                          </div>
                          <div className="gov-cell-sub">{task.reason}</div>
                          <div className="gov-disk-chips mono">
                            <span>
                              原位:{task.disk_state.source_exists ? "存在" : "无"}
                              {task.disk_state.source_is_junction ? "(Junction)" : ""}
                            </span>
                            <span>
                              备份:{task.disk_state.backup_exists ? "存在" : "无"}
                            </span>
                            <span>
                              暂存:{task.disk_state.staging_exists ? "完整" : "无"}
                            </span>
                            <span>
                              目标:{task.disk_state.target_exists ? "存在" : "无"}
                            </span>
                          </div>
                        </div>
                        <div className="row-actions">
                          {task.can_resume && (
                            <button
                              type="button"
                              className="btn btn-sm btn-primary"
                              disabled={Boolean(busyKey)}
                              onClick={() =>
                                void handleRecoverInterrupted(task, "resume")
                              }
                              data-testid={`btn-j-resume-${task.entry.id}`}
                            >
                              {isBusy ? (
                                <Loader2
                                  size={12}
                                  className="spin"
                                  aria-hidden="true"
                                />
                              ) : (
                                <CheckCircle2 size={12} aria-hidden="true" />
                              )}
                              <span>继续完成 (Resume)</span>
                            </button>
                          )}
                          {task.can_rollback && (
                            <button
                              type="button"
                              className="btn btn-sm"
                              disabled={Boolean(busyKey)}
                              onClick={() =>
                                void handleRecoverInterrupted(task, "rollback")
                              }
                              data-testid={`btn-j-rollback-${task.entry.id}`}
                            >
                              <RotateCcw size={12} aria-hidden="true" />
                              <span>安全回滚 (Rollback)</span>
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            <div className="gov-panel-toolbar">
              <p className="card-subtitle">
                NTFS Junction 跨盘映射管理与一键迁回：每项均经 6 步状态机 + SHA-256 校验树落盘（严格排除 C:\Windows、WindowsApps、OneDrive 与 WSL 目录）。
              </p>

              <div className="row-actions">
                <label className="picker-group">
                  <span className="picker-label">按源盘筛选</span>
                  <select
                    aria-label="按源盘筛选无损搬家记录"
                    className="select-input compact-select-sm mono"
                    value={junctionSourceDriveFilter}
                    onChange={(e) =>
                      setJunctionSourceDriveFilter(e.target.value)
                    }
                    data-testid="junction-source-drive-filter"
                  >
                    <option value="all">全部磁盘</option>
                    {junctionSourceDrives.map((drive) => (
                      <option key={drive} value={drive}>
                        {drive}
                      </option>
                    ))}
                  </select>
                </label>

                <div className="seg-ctrl" role="group" aria-label="搬家记录状态筛选">
                  {(
                    [
                      ["all", "全部"],
                      ["active", "生效中"],
                      ["interrupted", "中断待恢复"],
                      ["restored", "已迁回"],
                    ] as const
                  ).map(([val, label]) => (
                    <button
                      key={val}
                      type="button"
                      className={`seg-btn ${junctionFilter === val ? "active" : ""}`}
                      onClick={() => setJunctionFilter(val)}
                      data-testid={`j-filter-${val}`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            <div className="gov-table-wrap">
              {filteredJunctionItems.length > 0 ? (
                <table className="gov-table" data-testid="junction-ledger-table">
                  <colgroup>
                    <col style={{ width: "15%" }} />
                    <col style={{ width: "24%" }} />
                    <col style={{ width: "23%" }} />
                    <col style={{ width: "10%" }} />
                    <col style={{ width: "14%" }} />
                    <col style={{ width: "14%" }} />
                  </colgroup>
                  <thead>
                    <tr>
                      <th>目录名称</th>
                      <th>原位入口（自动跳转）</th>
                      <th>目标物理位置</th>
                      <th className="col-right">体积</th>
                      <th>状态与校验</th>
                      <th className="col-right">操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredJunctionItems.map((j) => {
                      const isPrivEntry = isPrivilegedJunctionPath(
                        j.source_path,
                        j.target_path,
                      );
                      return (
                      <tr key={j.id} data-testid={`junction-row-${j.id}`}>
                        <td>
                          <div className="gov-title-row">
                            <span className="gov-cell-title">{j.name}</span>
                            {isPrivEntry && (
                              <span
                                className="tiny-tag gov-privileged-tag"
                                data-testid={`junction-privileged-badge-${j.id}`}
                                title="受系统 ACL 保护目录：恢复与一键迁回将自动经白名单提权助手 RPC (ExecuteJunctionAction) 安全执行"
                              >
                                白名单提权
                              </span>
                            )}
                          </div>
                          <div className="gov-cell-sub mono">
                            {formatTimestamp(j.updated_at)}
                          </div>
                        </td>
                        <td>
                          <div className="gov-path-line">
                            <span
                              className="mono gov-path-cell truncate"
                              title={j.source_path}
                            >
                              {j.source_path}
                            </span>
                            <RowQuickActions
                              fullPath={j.source_path}
                              displayName={`${j.name} 原位入口`}
                              onOpenInExplorer={handleOpenPath}
                              onCopyPath={handleCopyPath}
                            />
                          </div>
                        </td>
                        <td>
                          <div className="gov-path-line">
                            <span
                              className="mono gov-path-cell gov-target-path truncate"
                              title={j.target_path}
                            >
                              {j.target_path}
                            </span>
                            <RowQuickActions
                              fullPath={j.target_path}
                              displayName={`${j.name} 目标物理位置`}
                              onOpenInExplorer={handleOpenPath}
                              onCopyPath={handleCopyPath}
                            />
                          </div>
                        </td>
                        <td className="col-right mono gov-size-cell">
                          {formatBytes(j.size_bytes)}
                        </td>
                        <td>
                          <div className="gov-status-stack">
                            {j.health_status === "healthy" ? (
                              <span className="status-pill status-ok">
                                健康生效
                              </span>
                            ) : j.health_status === "broken" ? (
                              <span
                                className="status-pill status-danger"
                                title={j.health_detail ?? undefined}
                              >
                                链接异常
                              </span>
                            ) : j.health_status === "interrupted" ? (
                              <span className="status-pill status-warn">
                                {JUNCTION_STATE_LABELS[j.state] ?? j.state}
                              </span>
                            ) : (
                              <span className="status-pill status-muted">
                                已迁回原盘
                              </span>
                            )}
                            {j.sha256_root && (
                              <span
                                className="mono gov-cell-sub"
                                title={`SHA-256 校验树根摘要: ${j.sha256_root}`}
                              >
                                SHA256:{j.sha256_root.slice(0, 8)}
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="col-right">
                          {j.state === "active" ? (
                            <button
                              type="button"
                              className="btn btn-sm"
                              disabled={Boolean(busyKey)}
                              onClick={() => setJunctionRestoreConfirm(j)}
                              data-testid={`btn-j-restore-${j.id}`}
                            >
                              <RotateCcw size={12} aria-hidden="true" />
                              <span>一键迁回原盘</span>
                            </button>
                          ) : (
                            <span className="gov-cell-sub">
                              {j.state === "restored" ? "已完成迁回" : "见上方恢复栏"}
                            </span>
                          )}
                        </td>
                      </tr>
                      );
                    })}
                  </tbody>
                </table>
              ) : (
                <div className="empty-state">
                  暂无符合条件的无损搬家记录。
                </div>
              )}
            </div>
          </div>
        )}

        {/* ================= TAB 3: Honest Dual-Mode Quarantine & Audit Logs ================= */}
        {activeTab === "quarantine" && (
          <div className="gov-tab-panel" data-testid="gov-panel-quarantine">
            {/* Honest Dual-Mode Policy Bar synced with global App.tsx quarantinePolicy */}
            <div className="q-mode-bar" data-testid="quarantine-policy-bar">
              <div className="q-mode-info">
                <div className="gov-cell-title">
                  隔离区落盘策略（诚实双态空间口径 · 全局同步）
                </div>
                <div className="gov-cell-sub">
                  {quarantinePolicy === "force_same_drive" ? (
                    <>
                      当前：<strong>单盘原子暂存</strong>（
                      <code className="mono">
                        {overview?.same_drive_staging_root ??
                          `${selectedVolume}\\ProgramData\\DiskPulse\\Quarantine`}
                      </code>
                      ）— 毫秒级移入，<strong>不释放源盘空间</strong>，总账诚实标为「同盘暂存待清空」，手动清空后正式释放。
                    </>
                  ) : quarantinePolicy === "force_cross_drive" ? (
                    <>
                      当前：<strong>强制跨盘隔离</strong>（
                      <code className="mono">
                        {overview?.recommended_cross_drive_root ??
                          "D:\\.DiskPulseQuarantine"}
                      </code>
                      ）— 移入即<strong>立刻真实释放源盘空间</strong>，保留 7 天观察期；若无充足非系统盘空间将明确报错而不悄悄降级。
                    </>
                  ) : (
                    <>
                      当前：<strong>自动优先跨盘</strong>（优先{" "}
                      <code className="mono">
                        {overview?.recommended_cross_drive_root ??
                          "D:\\.DiskPulseQuarantine"}
                      </code>{" "}
                      立刻实释；单盘或空间不足时自动降级为诚实同盘暂存，绝不虚报释放体积）。
                    </>
                  )}
                </div>
              </div>

              <div
                className="seg-ctrl"
                role="group"
                aria-label="全局隔离区落盘策略"
              >
                {(
                  [
                    ["auto", "自动优先跨盘"],
                    ["force_cross_drive", "强制跨盘实释"],
                    ["force_same_drive", "单盘原子暂存"],
                  ] as const
                ).map(([pol, label]) => (
                  <button
                    key={pol}
                    type="button"
                    className={`seg-btn ${quarantinePolicy === pol ? "active" : ""}`}
                    onClick={() => onChangeQuarantinePolicy(pol)}
                    data-testid={`policy-btn-${pol}`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            {/* 7-Day Expiry Reminder Banner (Read-Only Reminder, NEVER Auto-Deletes) */}
            {quarantineList &&
              quarantineList.expired_reminder.total_expired_count > 0 && (
                <div
                  className="callout warn"
                  role="region"
                  aria-label="7天观察期到期提醒"
                  data-testid="quarantine-expired-reminder"
                >
                  <Clock size={16} aria-hidden="true" />
                  <div className="gov-alert-body">
                    <strong>
                      满 7 天观察期到期提醒：共{" "}
                      {quarantineList.expired_reminder.total_expired_count} 项（
                      {formatBytes(
                        quarantineList.expired_reminder.total_expired_bytes,
                      )}
                      ）等待人工复核
                    </strong>
                    <span>
                      DiskPulse 绝不在后台静默自动删除文件。若确认系统运行正常，可手动清空：
                      其中同盘暂存清空后将<strong>新增实释原盘{" "}
                      {formatBytes(
                        quarantineList.expired_reminder
                          .same_drive_reclaimable_bytes,
                      )}</strong>
                      ，跨盘副本清理将腾出隔离盘{" "}
                      {formatBytes(
                        quarantineList.expired_reminder
                          .cross_drive_quarantine_bytes,
                      )}
                      。
                    </span>
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm btn-danger"
                    disabled={Boolean(busyKey)}
                    onClick={() =>
                      setPurgeConfirm({ kind: "batch", mode: "expired" })
                    }
                    data-testid="btn-purge-expired"
                  >
                    <Trash2 size={12} aria-hidden="true" />
                    <span>手动清空到期项</span>
                  </button>
                </div>
              )}

            {/* Quarantine Filters + Multi-Select Batch Actions & Explicit Batch Purge */}
            <div className="gov-panel-toolbar">
              <div className="row-actions">
                <div className="seg-ctrl" role="group" aria-label="隔离项状态筛选">
                  {(
                    [
                      ["active", "观察中"],
                      ["all", "全部"],
                      ["restored", "已恢复"],
                      ["purged", "已清空"],
                    ] as const
                  ).map(([st, label]) => (
                    <button
                      key={st}
                      type="button"
                      className={`seg-btn ${qStatusFilter === st ? "active" : ""}`}
                      onClick={() => setQStatusFilter(st)}
                      data-testid={`q-status-${st}`}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                <div className="seg-ctrl" role="group" aria-label="隔离模式筛选">
                  {(
                    [
                      ["all", "全部模式"],
                      ["cross_drive", "跨盘已实释"],
                      ["same_drive", "同盘暂存"],
                    ] as const
                  ).map(([m, label]) => (
                    <button
                      key={m}
                      type="button"
                      className={`seg-btn ${qModeFilter === m ? "active" : ""}`}
                      onClick={() => setQModeFilter(m)}
                      data-testid={`q-mode-${m}`}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                <label className="picker-group">
                  <span className="picker-label">按源盘筛选</span>
                  <select
                    aria-label="按源盘筛选隔离区记录"
                    className="select-input compact-select-sm mono"
                    value={qSourceDriveFilter}
                    onChange={(e) => setQSourceDriveFilter(e.target.value)}
                    data-testid="quarantine-source-drive-filter"
                  >
                    <option value="all">全部磁盘</option>
                    {quarantineSourceDrives.map((drive) => (
                      <option key={drive} value={drive}>
                        {drive}
                      </option>
                    ))}
                  </select>
                </label>
              </div>

              <div className="row-actions">
                {selectedActiveQuarantineItems.length > 0 && (
                  <>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={Boolean(busyKey)}
                      onClick={() => void handleRestoreQuarantineSelected()}
                      data-testid="btn-q-restore-selected"
                    >
                      {busyKey === "qrest:batch" ? (
                        <Loader2 size={12} className="spin" aria-hidden="true" />
                      ) : (
                        <RotateCcw size={12} aria-hidden="true" />
                      )}
                      <span>
                        批量恢复已选 ({selectedActiveQuarantineItems.length})
                      </span>
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm btn-danger"
                      disabled={Boolean(busyKey)}
                      onClick={() =>
                        setPurgeConfirm({
                          kind: "selected",
                          items: selectedActiveQuarantineItems,
                        })
                      }
                      data-testid="btn-q-purge-selected"
                    >
                      <Trash2 size={12} aria-hidden="true" />
                      <span>
                        彻底清空已选 ({selectedActiveQuarantineItems.length})
                      </span>
                    </button>
                  </>
                )}

                {isQuarantineNarrowed &&
                  activeFilteredQuarantineItems.length > 0 &&
                  activeFilteredQuarantineItems.length <
                    (qSummary?.active_count ?? 0) && (
                    <button
                      type="button"
                      className="btn btn-sm btn-danger"
                      disabled={Boolean(busyKey)}
                      onClick={() =>
                        setPurgeConfirm({
                          kind: "selected",
                          items: activeFilteredQuarantineItems,
                          scopeLabel: "当前筛选",
                        })
                      }
                      data-testid="btn-purge-filtered"
                    >
                      <Trash2 size={12} aria-hidden="true" />
                      <span>
                        清空当前筛选 ({activeFilteredQuarantineItems.length})
                      </span>
                    </button>
                  )}

                {(qSummary?.active_count ?? 0) > 0 && (
                  <button
                    type="button"
                    className="btn btn-sm btn-danger"
                    disabled={Boolean(busyKey)}
                    onClick={() =>
                      setPurgeConfirm({ kind: "batch", mode: "all_active" })
                    }
                    data-testid="btn-purge-all-active"
                  >
                    <Trash2 size={12} aria-hidden="true" />
                    <span>彻底清空全部观察项 ({qSummary?.active_count ?? 0})</span>
                  </button>
                )}
              </div>
            </div>

            {/* Quarantine Items Table */}
            <div className="gov-table-wrap">
              {filteredQuarantineItems.length > 0 ? (
                <table className="gov-table" data-testid="quarantine-table">
                  <colgroup>
                    <col style={{ width: "36px" }} />
                    <col style={{ width: "15%" }} />
                    <col style={{ width: "31%" }} />
                    <col style={{ width: "18%" }} />
                    <col style={{ width: "16%" }} />
                    <col style={{ width: "17%" }} />
                  </colgroup>
                  <thead>
                    <tr>
                      <th className="gov-check-col">
                        <input
                          ref={selectAllQRef}
                          type="checkbox"
                          aria-label="全选当前列表活跃隔离项"
                          checked={allActiveQuarantineSelected}
                          disabled={
                            activeFilteredQuarantineItems.length === 0 ||
                            Boolean(busyKey)
                          }
                          onChange={(e) => {
                            if (e.target.checked) {
                              setSelectedQuarantineIds(
                                new Set(
                                  activeFilteredQuarantineItems.map((it) => it.id),
                                ),
                              );
                            } else {
                              setSelectedQuarantineIds(new Set());
                            }
                          }}
                          data-testid="q-select-all"
                        />
                      </th>
                      <th>隔离项</th>
                      <th>原始路径 / 暂存位置</th>
                      <th>体积与诚实口径</th>
                      <th>观察期与状态</th>
                      <th className="col-right">操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredQuarantineItems.map((q) => {
                      const isCross = q.location_mode === "cross_drive";
                      const isActive = q.status === "active";
                      const isRestoring =
                        busyKey === `qrest:${q.id}` ||
                        (busyKey === "qrest:batch" &&
                          selectedQuarantineIds.has(q.id));
                      return (
                        <tr key={q.id} data-testid={`quarantine-row-${q.id}`}>
                          <td className="gov-check-col">
                            {isActive ? (
                              <input
                                type="checkbox"
                                aria-label={`选择隔离项 ${q.name}`}
                                checked={selectedQuarantineIds.has(q.id)}
                                disabled={Boolean(busyKey)}
                                onChange={(e) => {
                                  const checked = e.target.checked;
                                  setSelectedQuarantineIds((prev) => {
                                    const next = new Set(prev);
                                    if (checked) {
                                      next.add(q.id);
                                    } else {
                                      next.delete(q.id);
                                    }
                                    return next;
                                  });
                                }}
                                data-testid={`q-select-${q.id}`}
                              />
                            ) : (
                              <span className="gov-cell-sub">—</span>
                            )}
                          </td>
                          <td>
                            <div className="gov-cell-title">{q.name}</div>
                            <div className="gov-cell-sub mono">
                              {formatTimestamp(q.moved_at)}
                            </div>
                          </td>
                          <td>
                            <div className="gov-path-line">
                              <span
                                className="mono gov-path-cell truncate"
                                title={q.orig_path}
                              >
                                {q.orig_path}
                              </span>
                              <RowQuickActions
                                fullPath={q.orig_path}
                                displayName={`${q.name} 原始路径`}
                                onOpenInExplorer={handleOpenPath}
                                onCopyPath={handleCopyPath}
                              />
                            </div>
                            <div className="gov-path-line">
                              <span
                                className="mono gov-cell-sub truncate"
                                title={`暂存路径: ${q.staged_path}`}
                              >
                                → {q.staged_path}
                              </span>
                              <RowQuickActions
                                fullPath={q.staged_path}
                                displayName={`${q.name} 暂存路径`}
                                onOpenInExplorer={handleOpenPath}
                                onCopyPath={handleCopyPath}
                              />
                            </div>
                          </td>
                          <td>
                            <div
                              className={`mono gov-size-cell ${isCross ? "tone-green" : "tone-amber"}`}
                            >
                              {formatBytes(q.size_bytes)}
                            </div>
                            <div className="gov-cell-sub">
                              {isCross
                                ? `跨盘隔离 · ${q.orig_volume || "原盘"} 已立即实释`
                                : `同盘暂存 · 清空后释放 ${q.orig_volume || "原盘"}`}
                            </div>
                          </td>
                          <td>
                            {isActive ? (
                              q.is_expired ? (
                                <span className="status-pill status-warn">
                                  已满 7 天 · 待手动确认
                                </span>
                              ) : (
                                <span className="status-pill status-muted">
                                  剩余 {q.remaining_days} 天（到期提醒）
                                </span>
                              )
                            ) : q.status === "restored" ? (
                              <span className="status-pill status-ok">
                                已原位恢复
                              </span>
                            ) : (
                              <span className="status-pill status-muted">
                                已手动清空
                              </span>
                            )}
                          </td>
                          <td className="col-right">
                            {isActive ? (
                              <div className="row-actions row-actions-end">
                                <button
                                  type="button"
                                  className="btn btn-sm"
                                  disabled={Boolean(busyKey)}
                                  onClick={() => void handleRestoreQuarantine(q)}
                                  data-testid={`btn-q-restore-${q.id}`}
                                >
                                  {isRestoring ? (
                                    <Loader2
                                      size={12}
                                      className="spin"
                                      aria-hidden="true"
                                    />
                                  ) : (
                                    <RotateCcw size={12} aria-hidden="true" />
                                  )}
                                  <span>一键恢复</span>
                                </button>
                                <button
                                  type="button"
                                  className="btn btn-sm btn-danger"
                                  disabled={Boolean(busyKey)}
                                  onClick={() =>
                                    setPurgeConfirm({ kind: "single", item: q })
                                  }
                                  data-testid={`btn-q-purge-${q.id}`}
                                >
                                  <Trash2 size={12} aria-hidden="true" />
                                  <span>彻底清空</span>
                                </button>
                              </div>
                            ) : (
                              <span className="gov-cell-sub">—</span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              ) : (
                <div className="empty-state" data-testid="quarantine-empty">
                  当前筛选条件下隔离区为空。
                </div>
              )}
            </div>
          </div>
        )}

        {/* ================= TAB 4: WOF Compression Ledger & Idempotent Undo (E4.5c) ================= */}
        {activeTab === "wof" && (
          <WofLedgerTab
            wofList={wofList}
            volumes={volumes}
            loading={loading}
            loadingMore={loadingMoreWof}
            statusFilter={wofStatusFilter}
            volumeFilter={wofVolumeFilter}
            onChangeStatusFilter={setWofStatusFilter}
            onChangeVolumeFilter={setWofVolumeFilter}
            onLoadMore={() => void handleLoadMoreWof()}
            onUndoCompleted={handleWofUndoCompleted}
            onUndoFailed={handleWofUndoFailed}
            onOpenInExplorer={handleOpenPath}
            onCopyPath={handleCopyPath}
          />
        )}

        {/* ================= TAB 5: Independent Immutable Audit Logs + V1.8 Autopilot Runs Sub-View ================= */}
        {activeTab === "audit" && (
          <div className="gov-tab-panel" data-testid="gov-panel-audit">
            <div
              className="gov-relocation-subbar"
              data-testid="audit-subview-bar"
            >
              <div
                className="seg-ctrl"
                role="tablist"
                aria-label="审计与自治记录子视图"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={auditSubView === "logs"}
                  className={`seg-btn ${auditSubView === "logs" ? "active" : ""}`}
                  onClick={() => selectAuditSubView("logs")}
                  data-testid="audit-subtab-logs"
                >
                  <History size={12} aria-hidden="true" />
                  <span>不可变审计日志</span>
                  <span className="tab-pill mono">{auditFilteredCount}</span>
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={auditSubView === "autopilot"}
                  className={`seg-btn ${auditSubView === "autopilot" ? "active" : ""}`}
                  onClick={() => selectAuditSubView("autopilot")}
                  data-testid="audit-subtab-autopilot"
                >
                  <Terminal size={12} aria-hidden="true" />
                  <span>自治执行记录</span>
                  <span className="tab-pill mono">
                    {autopilotRunsList?.summary.total_runs ??
                      autopilotRunsList?.total_count ??
                      0}
                  </span>
                </button>
              </div>
              <span className="detail-muted">
                {auditSubView === "logs"
                  ? "含 V1.8 卸载追踪、重复隔离、自治执行与自定义剧本审计事件"
                  : "记录桌面定时调度、无头 CLI 与手动测试执行回执（四口径诚实隔离统计）"}
              </span>
            </div>

            {auditSubView === "autopilot" ? (
              <AutopilotRunsSubView
                runsList={autopilotRunsList}
                loading={loadingAutopilotRuns || loading}
                loadingMore={loadingMoreAutopilotRuns}
                triggerFilter={autopilotTriggerFilter}
                modeFilter={autopilotModeFilter}
                statusFilter={autopilotStatusFilter}
                onChangeTriggerFilter={setAutopilotTriggerFilter}
                onChangeModeFilter={setAutopilotModeFilter}
                onChangeStatusFilter={setAutopilotStatusFilter}
                onRefresh={() => void loadAutopilotRunsOnly()}
                onLoadMore={() => void handleLoadMoreAutopilotRuns()}
              />
            ) : (
              <div
                className="gov-audit-section gov-audit-standalone"
                data-testid="audit-log-section"
              >
              <div className="gov-audit-header">
                <div className="gov-audit-title-group">
                  <History size={15} aria-hidden="true" />
                  <h2 className="gov-section-title">不可变操作审计日志</h2>
                  <span className="status-pill status-muted">
                    <Lock size={11} aria-hidden="true" />
                    <span>SQLite 触发器仅追加防篡改</span>
                  </span>
                  <span
                    className="gov-cell-sub mono"
                    data-testid="audit-count-summary"
                  >
                    已加载 {auditList?.items.length ?? 0} / {auditFilteredCount} 条
                  </span>
                </div>
                <div className="gov-audit-filters">
                  <select
                    aria-label="按动作类型筛选审计日志"
                    className="select-input compact-select"
                    value={auditActionFilter}
                    onChange={(e) => setAuditActionFilter(e.target.value)}
                    data-testid="audit-action-filter"
                  >
                    <option value="all">全部动作类型</option>
                    {Object.entries(AUDIT_ACTION_LABELS).map(([k, label]) => (
                      <option key={k} value={k}>
                        {label}
                      </option>
                    ))}
                  </select>

                  <select
                    aria-label="按执行结果筛选审计日志"
                    className="select-input compact-select-sm"
                    value={auditSuccessFilter}
                    onChange={(e) =>
                      setAuditSuccessFilter(
                        e.target.value as "all" | "success" | "failed",
                      )
                    }
                    data-testid="audit-success-filter"
                  >
                    <option value="all">全部结果</option>
                    <option value="success">仅成功</option>
                    <option value="failed">仅拦截/失败</option>
                  </select>

                  <div className="search-input-wrap gov-audit-search">
                    <Search
                      size={13}
                      className="search-icon"
                      aria-hidden="true"
                    />
                    <input
                      type="search"
                      className="text-input search-input"
                      placeholder="检索目标路径或变量名…"
                      value={auditQuery}
                      onChange={(e) => setAuditQuery(e.target.value)}
                      aria-label="检索审计日志目标路径"
                      data-testid="audit-search-input"
                    />
                    {auditQuery && (
                      <button
                        type="button"
                        className="btn btn-icon search-clear-btn"
                        aria-label="清空检索"
                        onClick={() => setAuditQuery("")}
                      >
                        <X size={12} aria-hidden="true" />
                      </button>
                    )}
                  </div>

                  <ExportReportPopover
                    disabled={(auditFilteredCount ?? 0) === 0}
                    disabledTitle="当前筛选条件下暂无可导出的审计日志"
                    buildRequest={(
                      format: ExportReportFormat,
                      redactUserProfile: boolean,
                    ): ExportReportRequest => ({
                      kind: "audit_logs",
                      format,
                      redact_user_profile: redactUserProfile,
                      audit_action_type:
                        auditActionFilter === "all" ? null : auditActionFilter,
                      audit_success:
                        auditSuccessFilter === "all"
                          ? null
                          : auditSuccessFilter === "success",
                      query: auditQuery.trim() || null,
                    })}
                    onSuccess={(result: ExportReportResultDto) => {
                      setFeedback({
                        tone: "ok",
                        title: `已导出 ${result.row_count} 条审计日志`,
                        detail: `文件已保存至 ${result.file_path}（${formatBytes(result.bytes_written)}${result.redacted ? " · 已脱敏 %USERPROFILE%" : " · 未脱敏"}）。`,
                      });
                    }}
                    onError={(message: string) => {
                      setFeedback({
                        tone: "danger",
                        title: "导出审计日志失败",
                        detail: message,
                      });
                    }}
                    testIdPrefix="audit-export-report"
                  />
                </div>
              </div>

              {(auditList?.items.length ?? 0) > 0 ? (
                <>
                  <div className="gov-audit-list" data-testid="audit-log-list">
                    {auditList!.items.map((log) => (
                      <div
                        key={log.id}
                        className={`gov-audit-row ${log.success ? "is-ok" : "is-fail"}`}
                        data-testid={`audit-row-${log.id}`}
                      >
                        <span className="mono gov-audit-time">
                          {formatTimestamp(log.created_at)}
                        </span>
                        <span
                          className={`status-pill ${log.success ? "status-ok" : "status-danger"}`}
                        >
                          {AUDIT_ACTION_LABELS[log.action_type] ??
                            log.action_type}
                        </span>
                        <span
                          className="mono gov-audit-target truncate"
                          title={log.target}
                        >
                          {log.target}
                        </span>
                        <span className="gov-audit-detail" title={log.detail}>
                          {log.detail}
                        </span>
                        <span className="mono gov-audit-reclaimed">
                          {log.reclaimed > 0
                            ? `实释 ${formatBytes(log.reclaimed)}`
                            : log.success
                              ? "0 B"
                              : "已拦截"}
                        </span>
                      </div>
                    ))}
                  </div>

                  {auditHasMore && (
                    <div className="gov-audit-footer">
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={loadingMoreAudit || loading}
                        onClick={() => void handleLoadMoreAudit()}
                        data-testid="btn-audit-load-more"
                      >
                        {loadingMoreAudit && (
                          <Loader2
                            size={12}
                            className="spin"
                            aria-hidden="true"
                          />
                        )}
                        <span>
                          {loadingMoreAudit
                            ? "正在加载更多…"
                            : `加载更多（已加载 ${auditList!.items.length} / ${auditFilteredCount} 条）`}
                        </span>
                      </button>
                    </div>
                  )}
                </>
              ) : (
                <div className="empty-state">
                  暂无符合筛选条件的审计日志记录。
                </div>
              )}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Explicit Confirmation Modal: Batch HKCU\Environment Redirect (E3.3) */}
      {envBatchConfirm && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="确认一键批量环境变量引流"
          data-testid="env-batch-confirm-modal"
          onClick={(e) => {
            if (e.target === e.currentTarget && !busyKey) {
              setEnvBatchConfirm(null);
            }
          }}
        >
          <div className="modal-box">
            <div className="modal-head">
              <div className="modal-title-group">
                <Leaf size={16} color="var(--accent)" aria-hidden="true" />
                <span className="modal-title">
                  确认批量引流至 {activeEnvTargetDrive || "目标盘"}（
                  {envMigrationMode === "move_to_target"
                    ? "迁移旧数据并改道"
                    : "仅改道"}
                  ）
                </span>
              </div>
              <button
                type="button"
                className="btn btn-icon btn-sm"
                aria-label="关闭批量引流确认弹窗"
                disabled={Boolean(busyKey)}
                onClick={() => setEnvBatchConfirm(null)}
              >
                <X size={14} aria-hidden="true" />
              </button>
            </div>

            <div className="modal-body">
              {envBatchModalError && (
                <div
                  className="callout danger"
                  role="alert"
                  data-testid="env-batch-modal-error"
                >
                  <ShieldAlert size={16} aria-hidden="true" />
                  <div>
                    <strong>批量引流失败：</strong>
                    <span>{envBatchModalError}</span>
                  </div>
                </div>
              )}

              <div className="callout info">
                <Info size={16} aria-hidden="true" />
                <div>
                  {envMigrationMode === "move_to_target" ? (
                    <span>
                      <strong>迁移旧数据并改道：</strong>
                      已存在的旧目录将先校验复制并迁移至目标盘、释放原盘后再写入{" "}
                      <code className="mono">HKCU\Environment</code>
                      （无旧目录的条目自动平滑退化为仅写入环境变量），全部完成后统一发送 1 次{" "}
                      <code className="mono">WM_SETTINGCHANGE</code> 广播。
                    </span>
                  ) : (
                    <span>
                      <strong>仅改道（免管理员权限）：</strong>
                      仅写入 <code className="mono">HKCU\Environment</code>{" "}
                      并统一发送 1 次 <code className="mono">WM_SETTINGCHANGE</code>{" "}
                      广播，不搬动旧数据。
                    </span>
                  )}
                </div>
              </div>

              {envBatchConfirm.selectedVars.size === 0 && (
                <div className="callout warn" data-testid="env-batch-uninstalled-hint">
                  <AlertTriangle size={15} aria-hidden="true" />
                  <div>
                    当前候选默认仅勾选「本机已安装」工具。如需为未安装工具提前配置改道，请在下方逐项勾选或点击「全选」。
                  </div>
                </div>
              )}

              <div className="gov-batch-select-bar">
                <span className="gov-cell-sub mono">
                  已选 {envBatchConfirm.selectedVars.size} /{" "}
                  {envBatchConfirm.items.length} 项
                </span>
                <div className="row-actions">
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={Boolean(busyKey)}
                    onClick={() =>
                      setEnvBatchConfirm((prev) =>
                        prev
                          ? {
                              ...prev,
                              selectedVars: new Set(
                                prev.items.map((it) => it.env_var),
                              ),
                            }
                          : prev,
                      )
                    }
                    data-testid="btn-env-batch-select-all"
                  >
                    全选
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={Boolean(busyKey)}
                    onClick={() =>
                      setEnvBatchConfirm((prev) =>
                        prev
                          ? {
                              ...prev,
                              selectedVars: new Set(
                                prev.items
                                  .filter((it) => it.is_tool_installed)
                                  .map((it) => it.env_var),
                              ),
                            }
                          : prev,
                      )
                    }
                    data-testid="btn-env-batch-select-installed"
                  >
                    仅选已安装
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={Boolean(busyKey)}
                    onClick={() =>
                      setEnvBatchConfirm((prev) =>
                        prev ? { ...prev, selectedVars: new Set() } : prev,
                      )
                    }
                    data-testid="btn-env-batch-select-none"
                  >
                    全不选
                  </button>
                </div>
              </div>

              <div className="gov-modal-path-list">
                {envBatchConfirm.items.map((it) => {
                  const checked = envBatchConfirm.selectedVars.has(it.env_var);
                  return (
                    <label
                      key={it.env_var}
                      className="gov-modal-path-item gov-modal-check-item"
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        disabled={Boolean(busyKey)}
                        onChange={(e) => {
                          const nextChecked = e.target.checked;
                          setEnvBatchConfirm((prev) => {
                            if (!prev) return prev;
                            const next = new Set(prev.selectedVars);
                            if (nextChecked) {
                              next.add(it.env_var);
                            } else {
                              next.delete(it.env_var);
                            }
                            return { ...prev, selectedVars: next };
                          });
                        }}
                        data-testid={`env-batch-check-${it.env_var}`}
                      />
                      <div className="gov-modal-check-content">
                        <div className="gov-title-row">
                          <span className="gov-cell-title">{it.tool_name}</span>
                          <code className="mono gov-env-var">{it.env_var}</code>
                          {it.is_tool_installed ? (
                            <span className="meta-chip env-installed-badge">
                              本机已安装
                            </span>
                          ) : (
                            <span className="tiny-tag env-uninstalled-tag">
                              未检测到安装
                            </span>
                          )}
                        </div>
                        <div className="mono gov-modal-fullpath">
                          {it.effective_path} → {it.suggested_target_path}
                        </div>
                      </div>
                    </label>
                  );
                })}
              </div>
            </div>

            <div className="modal-foot">
              <button
                type="button"
                className="btn btn-sm"
                disabled={Boolean(busyKey)}
                onClick={() => setEnvBatchConfirm(null)}
                data-testid="btn-env-batch-cancel"
              >
                取消
              </button>
              <button
                type="button"
                className="btn btn-sm btn-primary"
                disabled={
                  Boolean(busyKey) || envBatchConfirm.selectedVars.size === 0
                }
                onClick={() => void handleConfirmEnvBatch()}
                data-testid="btn-env-batch-confirm"
              >
                {busyKey === "env:batch" ? (
                  <Loader2 size={13} className="spin" aria-hidden="true" />
                ) : (
                  <Leaf size={13} aria-hidden="true" />
                )}
                <span>
                  确认批量引流 ({envBatchConfirm.selectedVars.size} 项)
                </span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Explicit Confirmation Modal: Manual Quarantine Purge */}
      {purgeConfirm && purgeConfirmSummary && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="确认手动彻底清空隔离区"
          data-testid="purge-confirm-modal"
          onClick={(e) => {
            if (e.target === e.currentTarget && !busyKey) setPurgeConfirm(null);
          }}
        >
          <div className="modal-box">
            <div className="modal-head">
              <div className="modal-title-group">
                <Trash2 size={16} color="var(--red)" aria-hidden="true" />
                <span className="modal-title">{purgeConfirmSummary.title}</span>
              </div>
              <button
                type="button"
                className="btn btn-icon btn-sm"
                aria-label="关闭确认弹窗"
                disabled={Boolean(busyKey)}
                onClick={() => setPurgeConfirm(null)}
              >
                <X size={14} aria-hidden="true" />
              </button>
            </div>

            <div className="modal-body">
              {purgeModalError && (
                <div
                  className="callout danger"
                  role="alert"
                  data-testid="purge-modal-error"
                >
                  <ShieldAlert size={16} aria-hidden="true" />
                  <div>
                    <strong>手动清空隔离区失败：</strong>
                    <span>{purgeModalError}</span>
                  </div>
                </div>
              )}

              <div className="callout danger">
                <ShieldAlert size={16} aria-hidden="true" />
                <div>
                  <strong>此操作不可撤销：</strong>
                  彻底清空后将永久删除以下隔离副本，无法再从隔离区一键恢复。
                </div>
              </div>

              <div className="batch-honest-summary is-reclaim">
                <div className="batch-summary-metrics">
                  <span>
                    本次原盘新增真实释放：{" "}
                    <strong className="mono tone-green">
                      {formatBytes(purgeConfirmSummary.sourceReclaimBytes)}
                    </strong>
                  </span>
                  <span>
                    隔离介质释放总计：{" "}
                    <strong className="mono">
                      {formatBytes(purgeConfirmSummary.quarantineFreedBytes)}
                    </strong>
                  </span>
                </div>
                <div className="batch-summary-note">
                  诚实口径说明：仅「同盘暂存」项清空会计入原盘新增实释；「跨盘隔离」项已在移入时实释原盘，此处仅释放隔离盘占位、绝不重复计入审计总账。
                </div>
              </div>

              <div className="gov-modal-path-list">
                {purgeConfirmSummary.items.map((it) => (
                  <div key={it.id} className="gov-modal-path-item">
                    <div className="gov-cell-title">
                      {it.name}{" "}
                      <span className="mono gov-cell-sub">
                        ({formatBytes(it.size_bytes)} ·{" "}
                        {it.location_mode === "cross_drive"
                          ? "跨盘副本"
                          : "同盘暂存"}
                        )
                      </span>
                    </div>
                    <div className="mono gov-modal-fullpath">
                      {it.staged_path}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="modal-foot">
              <button
                type="button"
                className="btn btn-sm"
                disabled={Boolean(busyKey)}
                onClick={() => setPurgeConfirm(null)}
                data-testid="btn-purge-cancel"
              >
                取消
              </button>
              <button
                type="button"
                className="btn btn-sm btn-danger"
                disabled={
                  Boolean(busyKey) ||
                  purgeConfirmSummary.loading ||
                  purgeConfirmSummary.count === 0
                }
                onClick={() => void handleConfirmPurge()}
                data-testid="btn-purge-confirm"
              >
                {busyKey === "qpurge" || purgeConfirmSummary.loading ? (
                  <Loader2 size={13} className="spin" aria-hidden="true" />
                ) : (
                  <Trash2 size={13} aria-hidden="true" />
                )}
                <span>
                  {purgeConfirmSummary.loading
                    ? "正在核对清单…"
                    : `确认永久清空 (${purgeConfirmSummary.count} 项)`}
                </span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Explicit Confirmation Modal: Junction One-Click Migrate-Back */}
      {junctionRestoreConfirm && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="确认无损搬家一键迁回"
          data-testid="junction-restore-modal"
          onClick={(e) => {
            if (e.target === e.currentTarget && !busyKey) {
              setJunctionRestoreConfirm(null);
            }
          }}
        >
          <div className="modal-box">
            <div className="modal-head">
              <div className="modal-title-group">
                <HardDrive size={16} color="var(--accent)" aria-hidden="true" />
                <span className="modal-title">
                  确认将「{junctionRestoreConfirm.name}」一键无损迁回原盘？
                </span>
              </div>
              <button
                type="button"
                className="btn btn-icon btn-sm"
                aria-label="关闭迁回确认弹窗"
                disabled={Boolean(busyKey)}
                onClick={() => setJunctionRestoreConfirm(null)}
              >
                <X size={14} aria-hidden="true" />
              </button>
            </div>

            <div className="modal-body">
              {junctionRestoreModalError && (
                <div
                  className="callout danger"
                  role="alert"
                  data-testid="junction-restore-modal-error"
                >
                  <ShieldAlert size={16} aria-hidden="true" />
                  <div>
                    <strong>
                      一键迁回「{junctionRestoreConfirm.name}」失败：
                    </strong>
                    <span>{junctionRestoreModalError}</span>
                  </div>
                </div>
              )}

              <div className="gov-modal-path-list">
                <div className="gov-modal-path-item">
                  <div className="gov-cell-sub">迁出目标位置（当前数据所在）</div>
                  <div className="mono gov-modal-fullpath">
                    {junctionRestoreConfirm.target_path}
                  </div>
                </div>
                <div className="gov-modal-path-item">
                  <div className="gov-cell-sub">迁回原位路径（移除 Junction 恢复真实目录）</div>
                  <div className="mono gov-modal-fullpath">
                    {junctionRestoreConfirm.source_path}
                  </div>
                </div>
              </div>

              <div className="callout info">
                <ShieldCheck size={16} aria-hidden="true" />
                <div>
                  执行前引擎将自动对原位入口与目标目录双端运行{" "}
                  <strong>Restart Manager 进程占用检测</strong>、校验原盘剩余空间（需{" "}
                  <code className="mono">&gt; 1.1×</code>{" "}
                  {formatBytes(junctionRestoreConfirm.size_bytes)}），并在{" "}
                  <strong>SHA-256 校验树 100% 一致</strong>
                  后才清理目标盘副本。
                </div>
              </div>

              {isPrivilegedJunctionPath(
                junctionRestoreConfirm.source_path,
                junctionRestoreConfirm.target_path,
              ) && (
                <div
                  className="callout warn"
                  data-testid="junction-privileged-restore-note"
                >
                  <ShieldCheck size={16} aria-hidden="true" />
                  <div>
                    <strong>通过白名单提权助手执行迁回：</strong>
                    该目录位于受系统 ACL 保护的应用位置，系统将自动经{" "}
                    <code className="mono">ExecuteJunctionAction</code>{" "}
                    （按需提权 Helper 或常驻哨兵）执行迁回；服务端仍独立校验 OS-SID 白名单，绝不放宽系统黑名单。
                  </div>
                </div>
              )}
            </div>

            <div className="modal-foot">
              <button
                type="button"
                className="btn btn-sm"
                disabled={Boolean(busyKey)}
                onClick={() => setJunctionRestoreConfirm(null)}
                data-testid="btn-j-restore-cancel"
              >
                取消
              </button>
              <button
                type="button"
                className="btn btn-sm btn-primary"
                disabled={Boolean(busyKey)}
                onClick={() => void handleConfirmJunctionRestore()}
                data-testid="btn-j-restore-confirm"
              >
                {busyKey === `jrest:${junctionRestoreConfirm.id}` ? (
                  <Loader2 size={13} className="spin" aria-hidden="true" />
                ) : (
                  <RotateCcw size={13} aria-hidden="true" />
                )}
                <span>开始 SHA-256 校验迁回</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
