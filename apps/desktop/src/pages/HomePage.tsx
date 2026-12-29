import {
  Activity,
  AlertTriangle,
  Archive,
  ArrowRight,
  BookOpen,
  Camera,
  CheckCircle2,
  CheckSquare,
  ChevronDown,
  ChevronRight,
  CloudOff,
  EyeOff,
  File as FileIcon,
  FileArchive,
  Folder,
  FolderArchive,
  FolderOutput,
  HardDrive,
  History,
  Info,
  Layers,
  Lock,
  Package,
  Play,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  TrendingUp,
  Wrench,
  X,
  Zap,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState, type MouseEvent as ReactMouseEvent } from "react";
import { ActionFeedbackToast } from "../components/ActionFeedbackToast";
import { BatchCleanBar } from "../components/BatchCleanBar";
import {
  ContextActionMenu,
  type ContextMenuTarget,
} from "../components/ContextActionMenu";
import { LedgerCard } from "../components/LedgerCard";
import { RiskBadge } from "../components/RiskBadge";
import { RowQuickActions } from "../components/RowQuickActions";
import { SnapshotTimeline } from "../components/SnapshotTimeline";
import { UsnAdvisoriesPanel } from "../components/UsnAdvisoriesPanel";
import { useRowActionController } from "../hooks/useRowActionController";
import {
  formatBytes,
  formatCount,
  formatShortDate,
  formatSignedDelta,
  formatTimestamp,
  ratioPercent,
} from "../services/format";
import { isPathIgnoredBySet } from "../services/rowActions";
import type {
  AppBootstrapDto,
  BatchCleanMode,
  BatchCleanTargetInput,
  HomeOverviewDto,
  InspectorPlanLaunchRef,
  InspectorTargetRef,
  LargeFileExtensionGroup,
  NativeRelocationSubView,
  PathHashHex,
  QuarantineModePolicy,
  RiskState,
  SentinelServiceStatusDto,
  SessionReclaimStats,
  SystemHighlight,
  TrendPointDto,
  UsnAdvisorySnoozePreset,
  UsnGovernanceAdvisoryDto,
  UsnGovernanceAdvisoryListDto,
  UsnJournalState,
  UsnTelemetrySnapshot,
  VolumeDriveInfo,
} from "../types/ipc";

function formatUsnStateLabel(state: UsnJournalState): string {
  switch (state) {
    case "tracking":
      return "USN 实时追踪";
    case "catching_up":
      return "USN 追平中";
    case "baseline_scanning":
      return "基线构建中";
    case "journal_inactive":
      return "未开启 USN 日志";
    case "non_ntfs_unsupported":
      return "非 NTFS 卷";
    case "error":
      return "追踪异常";
  }
}

export interface ScanErrorBanner {
  code: string;
  message: string;
  detail?: string | null;
}

export type SlimmingTabId =
  | "recommended"
  | "safe"
  | "command"
  | "migrate"
  | "growth"
  | "unknown";

interface SlimmingItem {
  key: string;
  pathHash: PathHashHex | null;
  name: string;
  fullPath: string;
  allocatedBytes: number;
  deltaBytes: number | null;
  riskState: RiskState;
  explainSummary: string;
  actionLabel: string;
  isDir: boolean;
  source: "quick_win" | "system_highlight" | "vss" | "recycle_bin" | "growth";
}

const ACTIONABLE_SYSTEM_KINDS = new Set<SystemHighlight["kind"]>([
  "hiberfil",
  "virtual_disk_vhdx",
  "driver_store",
  "windows_search_index",
]);

const VSS_ALERT_THRESHOLD_BYTES = 10 * 1024 * 1024 * 1024; // 10 GiB
const RECYCLE_BIN_SURFACE_THRESHOLD_BYTES = 50 * 1024 * 1024; // 50 MiB (Spec 06 §6.3)
const LEDGER_COMPACT_ENTER_SCROLL_TOP = 40;
const LEDGER_COMPACT_EXIT_SCROLL_TOP = 16;

function defaultActionLabel(risk: RiskState): string {
  switch (risk) {
    case "safe":
      return "清理";
    case "command":
      return "瘦身";
    case "migrate":
      return "搬家";
    case "forbidden":
      return "查看";
    case "unknown":
      return "鉴定";
  }
}

function compactActionLabel(rawLabel: string | undefined, risk: RiskState): string {
  if (!rawLabel) return defaultActionLabel(risk);
  if (rawLabel.includes("virtdisk") || rawLabel.includes("虚拟盘")) return "原生压缩";
  if (rawLabel.includes("重建")) return "重建索引";
  if (rawLabel.includes("环境变量") || rawLabel.includes("引流")) return "源头引流";
  if (rawLabel.includes("搬家") || rawLabel.includes("Junction")) return "无损搬家";
  if (rawLabel.includes("隔离区")) return "隔离清理";
  if (rawLabel.includes("收缩") || rawLabel.includes("配额")) return "收缩配额";
  if (rawLabel.length > 6) return defaultActionLabel(risk);
  return rawLabel;
}

export interface HomePageProps {
  bootstrap: AppBootstrapDto;
  selectedVolume: string;
  activeDrive?: VolumeDriveInfo | null;
  overview: HomeOverviewDto | null;
  loadingOverview: boolean;
  scanning: boolean;
  scanError: ScanErrorBanner | null;
  onDismissScanError: () => void;
  onScanMft: () => void;
  onScanFallback: () => void;
  onOpenExplorerDiff: () => void;
  onOpenExplorerStock?: () => void;
  onOpenExplorerUnknown?: () => void;
  onOpenExplorerSoftware?: () => void;
  onOpenExplorerDormant?: () => void;
  onOpenDockerWslSlim?: () => void;
  onOpenGovernanceRelocation?: (subView?: NativeRelocationSubView) => void;
  onOpenNativeRelocationPlan?: (launch: InspectorPlanLaunchRef) => void;
  onOpenExplorerLargeFiles?: (opts: {
    extensionGroup: LargeFileExtensionGroup;
    query?: string;
  }) => void;
  sessionStats?: SessionReclaimStats | null;
  snapshotCreateOpen: boolean;
  onToggleSnapshotCreateOpen: (open: boolean) => void;
  snapshotBusy: boolean;
  snapshotError: string | null;
  onSelectBaseSnapshot: (id: string) => void;
  onCreateSnapshot: (label: string, isPinned: boolean) => Promise<void>;
  onRenameSnapshot: (id: string, label: string) => Promise<void>;
  onTogglePinSnapshot: (id: string, nextPinned: boolean) => Promise<void>;
  onDeleteSnapshot: (id: string) => Promise<void>;
  selectedPathHash?: PathHashHex | null;
  remediatedPaths?: Set<string>;
  batchSelectedItems?: BatchCleanTargetInput[];
  batchSelectedHashes?: Set<PathHashHex>;
  batchCleanMode?: BatchCleanMode;
  quarantinePolicy?: QuarantineModePolicy;
  onInspectTarget?: (target: InspectorTargetRef) => void;
  onToggleBatchItem?: (item: BatchCleanTargetInput) => void;
  onBatchSelectItems?: (items: BatchCleanTargetInput[]) => void;
  onBatchDeselectHashes?: (hashes: PathHashHex[]) => void;
  onClearBatchSelection?: () => void;
  onOpenBatchDryRun?: () => void;
  ignoredPathKeys?: ReadonlySet<string>;
  ignoredPathsTotalCount?: number;
  onOpenIgnoredManager?: () => void;
  onOpenInExplorer?: (fullPath: string) => void;
  onCopyPath?: (fullPath: string) => void;
  onOpenContextMenu?: (
    e: ReactMouseEvent<HTMLElement>,
    target: Omit<ContextMenuTarget, "x" | "y">,
  ) => void;
  sentinelStatus?: SentinelServiceStatusDto | null;
  usnTelemetry?: UsnTelemetrySnapshot | null;
  onAcknowledgeUsnAlert?: (alertId: string) => void;
  onOpenSentinelSettings?: () => void;
  usnAdvisories?: UsnGovernanceAdvisoryListDto | null;
  usnAdvisoryBusyKey?: string | null;
  onPreviewUsnAdvisory?: (advisory: UsnGovernanceAdvisoryDto) => void;
  onInspectUsnAdvisory?: (advisory: UsnGovernanceAdvisoryDto) => void;
  onSnoozeUsnAdvisory?: (
    advisory: UsnGovernanceAdvisoryDto,
    preset: UsnAdvisorySnoozePreset,
  ) => void;
  onMuteUsnAdvisoryPath?: (advisory: UsnGovernanceAdvisoryDto) => void;
  onOpenAutopilotSettings?: () => void;
  onOpenPlaybooksSettings?: () => void;
}

export function HomePage({
  bootstrap,
  selectedVolume,
  activeDrive,
  overview,
  loadingOverview,
  scanning,
  scanError,
  onDismissScanError,
  onScanMft,
  onScanFallback,
  onOpenExplorerDiff,
  onOpenExplorerStock,
  onOpenExplorerUnknown,
  onOpenExplorerSoftware,
  onOpenExplorerDormant,
  onOpenDockerWslSlim,
  onOpenGovernanceRelocation,
  onOpenNativeRelocationPlan,
  onOpenExplorerLargeFiles,
  sessionStats = null,
  snapshotCreateOpen,
  onToggleSnapshotCreateOpen,
  snapshotBusy,
  snapshotError,
  onSelectBaseSnapshot,
  onCreateSnapshot,
  onRenameSnapshot,
  onTogglePinSnapshot,
  onDeleteSnapshot,
  selectedPathHash = null,
  remediatedPaths,
  batchSelectedItems = [],
  batchSelectedHashes,
  batchCleanMode = "direct_delete",
  quarantinePolicy = "auto",
  onInspectTarget,
  onToggleBatchItem,
  onBatchSelectItems,
  onBatchDeselectHashes,
  onClearBatchSelection,
  onOpenBatchDryRun,
  ignoredPathKeys: externalIgnoredPathKeys,
  ignoredPathsTotalCount = 0,
  onOpenIgnoredManager,
  onOpenInExplorer: externalOpenInExplorer,
  onCopyPath: externalCopyPath,
  onOpenContextMenu: externalOpenContextMenu,
  sentinelStatus = null,
  usnTelemetry = null,
  onAcknowledgeUsnAlert,
  onOpenSentinelSettings,
  usnAdvisories = null,
  usnAdvisoryBusyKey = null,
  onPreviewUsnAdvisory,
  onInspectUsnAdvisory,
  onSnoozeUsnAdvisory,
  onMuteUsnAdvisoryPath,
  onOpenAutopilotSettings,
  onOpenPlaybooksSettings,
}: HomePageProps) {
  const localRowActions = useRowActionController();
  const useLocalRowActions = !externalOpenContextMenu;
  const effectiveIgnoredKeys =
    externalIgnoredPathKeys ?? localRowActions.ignoredPathKeys;
  const effectiveOpenInExplorer =
    externalOpenInExplorer ?? localRowActions.handleOpenInExplorer;
  const effectiveCopyPath =
    externalCopyPath ?? localRowActions.handleCopyPath;
  const effectiveOpenContextMenu =
    externalOpenContextMenu ?? localRowActions.openContextMenu;

  const [activeFilter, setActiveFilter] = useState<SlimmingTabId>("recommended");
  const [ledgerCompact, setLedgerCompact] = useState(false);
  const [snapshotDrawerOpen, setSnapshotDrawerOpen] = useState(false);
  const [toolsMenuOpen, setToolsMenuOpen] = useState(false);
  const [previewReadOnlyNotice, setPreviewReadOnlyNotice] = useState<string | null>(
    null,
  );
  const snapshotOverlayRef = useRef<HTMLDivElement | null>(null);
  const toolsMenuRef = useRef<HTMLDivElement | null>(null);

  // Reset compact state when switching volume or list category tab.
  useEffect(() => {
    setLedgerCompact(false);
  }, [activeFilter, selectedVolume]);

  const handleListScroll = (e: React.UIEvent<HTMLDivElement>) => {
    const top = e.currentTarget.scrollTop;
    setLedgerCompact((prev) => {
      if (!prev && top > LEDGER_COMPACT_ENTER_SCROLL_TOP) return true;
      if (prev && top < LEDGER_COMPACT_EXIT_SCROLL_TOP) return false;
      return prev;
    });
  };

  const previewSnapshot =
    !overview?.summary && overview?.is_snapshot_preview
      ? (overview.preview_snapshot ?? null)
      : null;
  const isSnapshotPreview = Boolean(previewSnapshot);
  const previewTopDirs = useMemo(
    () => (isSnapshotPreview ? (overview?.preview_top_dirs ?? []) : []),
    [isSnapshotPreview, overview?.preview_top_dirs],
  );
  const maxPreviewDirBytes = useMemo(
    () => Math.max(1, ...previewTopDirs.map((d) => d.allocated_bytes)),
    [previewTopDirs],
  );

  // Clear read-only notice when switching volume or finishing a live scan.
  useEffect(() => {
    setPreviewReadOnlyNotice(null);
  }, [overview?.summary, selectedVolume]);

  const handlePreviewItemClick = (itemLabel: string) => {
    setPreviewReadOnlyNotice(
      `当前为历史快照只读视图，请先执行扫描确认最新文件状态后再治理（${itemLabel}）。`,
    );
  };

  // Opening quick-snapshot from TopBar reveals the snapshot popover immediately.
  useEffect(() => {
    if (snapshotCreateOpen) {
      setSnapshotDrawerOpen(true);
    }
  }, [snapshotCreateOpen]);

  useEffect(() => {
    if (!snapshotDrawerOpen) return;
    const onPointerDown = (e: MouseEvent) => {
      if (
        snapshotOverlayRef.current &&
        !snapshotOverlayRef.current.contains(e.target as Node)
      ) {
        setSnapshotDrawerOpen(false);
        if (snapshotCreateOpen) onToggleSnapshotCreateOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        setSnapshotDrawerOpen(false);
        if (snapshotCreateOpen) onToggleSnapshotCreateOpen(false);
      }
    };
    window.addEventListener("mousedown", onPointerDown);
    window.addEventListener("keydown", onKeyDown, true);
    return () => {
      window.removeEventListener("mousedown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown, true);
    };
  }, [onToggleSnapshotCreateOpen, snapshotCreateOpen, snapshotDrawerOpen]);

  useEffect(() => {
    setToolsMenuOpen(false);
  }, [overview?.summary, selectedVolume]);

  useEffect(() => {
    if (!toolsMenuOpen) return;
    const onPointerDown = (e: MouseEvent) => {
      if (
        toolsMenuRef.current &&
        !toolsMenuRef.current.contains(e.target as Node)
      ) {
        setToolsMenuOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        setToolsMenuOpen(false);
      }
    };
    window.addEventListener("mousedown", onPointerDown);
    window.addEventListener("keydown", onKeyDown, true);
    return () => {
      window.removeEventListener("mousedown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown, true);
    };
  }, [toolsMenuOpen]);

  const isElevationCancelled = scanError?.code === "elevation_cancelled";
  const isPathRemediated = (fullPath: string) =>
    Boolean(remediatedPaths?.has(fullPath.toLowerCase()));
  const unackedSurgeAlerts = useMemo(
    () => (usnTelemetry?.alerts ?? []).filter((a) => !a.acknowledged),
    [usnTelemetry],
  );
  const activeVolumeTelemetry = useMemo(
    () =>
      usnTelemetry?.volumes.find(
        (v) => v.volume.toUpperCase() === selectedVolume.toUpperCase(),
      ) ?? null,
    [selectedVolume, usnTelemetry],
  );

  // Build unified actionable slimming items: quick_wins + actionable system highlights (vhdx, hiberfil, etc.) + oversized VSS.
  const {
    recommendedItems,
    safeItems,
    commandItems,
    migrateItems,
    growthItems,
    safeTotalBytes,
    commandTotalBytes,
    commandLedgerBytes,
    migrateTotalBytes,
    growthTotalBytes,
  } = useMemo(() => {
    const seenPaths = new Set<string>();
    const combined: SlimmingItem[] = [];

    for (const q of overview?.quick_wins ?? []) {
      if (isPathIgnoredBySet(q.full_path, effectiveIgnoredKeys)) continue;
      const lower = q.full_path.toLowerCase();
      seenPaths.add(lower);
      combined.push({
        key: `qw:${q.path_hash}`,
        pathHash: q.path_hash,
        name: q.name,
        fullPath: q.full_path,
        allocatedBytes: q.allocated_bytes,
        deltaBytes: null,
        riskState: q.risk_state,
        explainSummary: q.explain_summary,
        actionLabel: compactActionLabel(q.action_labels[0], q.risk_state),
        isDir: true,
        source: "quick_win",
      });
    }

    for (const hl of overview?.summary?.system_highlights ?? []) {
      if (!ACTIONABLE_SYSTEM_KINDS.has(hl.kind)) continue;
      if (isPathIgnoredBySet(hl.path, effectiveIgnoredKeys)) continue;
      const lower = hl.path.toLowerCase();
      if (seenPaths.has(lower)) continue;
      seenPaths.add(lower);
      const holeText =
        hl.compactable_hole_bytes && hl.compactable_hole_bytes > 0
          ? `可压缩空洞约 ${formatBytes(hl.compactable_hole_bytes)}`
          : hl.note ?? "可通过官方受控命令安全瘦身";
      combined.push({
        key: `hl:${hl.kind}:${hl.path}`,
        pathHash: null,
        name: hl.name,
        fullPath: hl.path,
        allocatedBytes: hl.allocated_bytes,
        deltaBytes: null,
        riskState: "command",
        explainSummary: holeText,
        actionLabel:
          hl.kind === "virtual_disk_vhdx"
            ? "压缩虚拟盘"
            : hl.kind === "windows_search_index"
              ? "重建索引"
              : "专用瘦身",
        isDir: hl.kind === "driver_store",
        source: "system_highlight",
      });
    }

    // Only surface VSS into the primary slimming list when it is noticeably bloated (>= 10 GB).
    const vssBytes = overview?.summary?.ghost_breakdown.vss_bytes ?? 0;
    if (
      overview?.summary?.ghost_breakdown.vss_available &&
      vssBytes >= VSS_ALERT_THRESHOLD_BYTES
    ) {
      const vssPath = `${overview.summary.volume}\\System Volume Information`;
      if (
        !seenPaths.has(vssPath.toLowerCase()) &&
        !isPathIgnoredBySet(vssPath, effectiveIgnoredKeys)
      ) {
        seenPaths.add(vssPath.toLowerCase());
        combined.push({
          key: `vss:${overview.summary.volume}`,
          pathHash: null,
          name: "VSS 卷影副本 / 系统还原",
          fullPath: vssPath,
          allocatedBytes: vssBytes,
          deltaBytes: null,
          riskState: "command",
          explainSummary: "卷影配额较大，可通过 vssadmin 收缩历史还原点上限",
          actionLabel: "收缩配额",
          isDir: true,
          source: "vss",
        });
      }
    }

    // Spec 06 §6.3: Surface per-volume Recycle Bin when >= 50 MiB and not ignored.
    // Merge in-place if $Recycle.Bin already exists in quick_wins to strictly prevent duplicates,
    // and keep it as a controlled Command entry (never 🟢 auto batch clean).
    const rb = overview?.recycle_bin;
    if (
      overview?.summary &&
      rb &&
      rb.size_bytes >= RECYCLE_BIN_SURFACE_THRESHOLD_BYTES
    ) {
      const rbPath = `${overview.volume}\\$Recycle.Bin`;
      if (!isPathIgnoredBySet(rbPath, effectiveIgnoredKeys)) {
        const rbLower = rbPath.toLowerCase();
        const rbName = `Windows 回收站（${formatCount(rb.item_count)} 项 · ${formatBytes(rb.size_bytes)}）`;
        const rbExplain = `系统回收站内共 ${formatCount(rb.item_count)} 个已删除项，仅通过官方 API 安全清空，绝不触碰容器目录本体`;
        const existingIdx = combined.findIndex(
          (item) => item.fullPath.toLowerCase() === rbLower,
        );
        const existingItem =
          existingIdx >= 0 ? combined[existingIdx] : undefined;
        if (existingItem) {
          combined[existingIdx] = {
            ...existingItem,
            name: rbName,
            allocatedBytes: Math.max(
              existingItem.allocatedBytes,
              rb.size_bytes,
            ),
            explainSummary: rbExplain,
            actionLabel: "清空回收站",
            source: "recycle_bin",
          };
        } else {
          seenPaths.add(rbLower);
          combined.push({
            key: `rb:${overview.volume}`,
            pathHash: null,
            name: rbName,
            fullPath: rbPath,
            allocatedBytes: rb.size_bytes,
            deltaBytes: null,
            riskState: "command",
            explainSummary: rbExplain,
            actionLabel: "清空回收站",
            isDir: true,
            source: "recycle_bin",
          });
        }
      }
    }

    combined.sort((a, b) => b.allocatedBytes - a.allocatedBytes);

    const safe = combined.filter((i) => i.riskState === "safe");
    const command = combined.filter((i) => i.riskState === "command");
    const migrate = combined.filter((i) => i.riskState === "migrate");

    // Anti-double-count: exclude Recycle Bin from listed command bytes rolled into
    // `reclaimable_estimate_bytes` (Spec 06 §6.3).
    const commandBytesForLedger = command
      .filter((i) => i.source !== "recycle_bin")
      .reduce((s, x) => s + x.allocatedBytes, 0);

    const growth: SlimmingItem[] = (overview?.top_growth ?? [])
      .filter((g) => !isPathIgnoredBySet(g.full_path, effectiveIgnoredKeys))
      .map((g) => ({
        key: `gr:${g.path_hash}`,
        pathHash: g.path_hash,
        name: g.identity,
        fullPath: g.full_path,
        allocatedBytes: g.allocated_bytes,
        deltaBytes: g.delta_bytes,
        riskState: g.risk_state,
        explainSummary: g.explain_summary ?? "对比基准快照检测到显著正增量",
        actionLabel: defaultActionLabel(g.risk_state),
        isDir: g.is_dir,
        source: "growth",
      }));

    return {
      recommendedItems: combined,
      safeItems: safe,
      commandItems: command,
      migrateItems: migrate,
      growthItems: growth,
      safeTotalBytes: safe.reduce((s, x) => s + x.allocatedBytes, 0),
      commandTotalBytes: command.reduce((s, x) => s + x.allocatedBytes, 0),
      commandLedgerBytes: commandBytesForLedger,
      migrateTotalBytes: migrate.reduce((s, x) => s + x.allocatedBytes, 0),
      growthTotalBytes: growth.reduce(
        (s, x) => s + Math.max(0, x.deltaBytes ?? 0),
        0,
      ),
    };
  }, [effectiveIgnoredKeys, overview]);

  const visibleItems: SlimmingItem[] = useMemo(() => {
    switch (activeFilter) {
      case "safe":
        return safeItems;
      case "command":
        return commandItems;
      case "migrate":
        return migrateItems;
      case "growth":
        return growthItems;
      case "unknown":
        return [];
      case "recommended":
      default:
        return recommendedItems;
    }
  }, [
    activeFilter,
    commandItems,
    growthItems,
    migrateItems,
    recommendedItems,
    safeItems,
  ]);

  const maxRowBytes = useMemo(() => {
    if (activeFilter === "growth") {
      return Math.max(
        1,
        ...visibleItems.map((it) => Math.abs(it.deltaBytes ?? it.allocatedBytes)),
      );
    }
    return Math.max(1, ...visibleItems.map((it) => it.allocatedBytes));
  }, [activeFilter, visibleItems]);

  const selectableSafeInView = useMemo(
    () =>
      visibleItems.filter(
        (it) =>
          it.riskState === "safe" &&
          it.pathHash !== null &&
          !isPathRemediated(it.fullPath) &&
          !isPathIgnoredBySet(it.fullPath, effectiveIgnoredKeys),
      ),
    [effectiveIgnoredKeys, remediatedPaths, visibleItems],
  );

  const selectableSafeTargets = useMemo<BatchCleanTargetInput[]>(
    () =>
      selectableSafeInView.map((it) => ({
        path_hash: it.pathHash!,
        full_path: it.fullPath,
        identity: it.name,
        risk_state: it.riskState,
        allocated_bytes: it.allocatedBytes,
      })),
    [selectableSafeInView],
  );

  const selectedSafeInViewCount = useMemo(
    () =>
      selectableSafeInView.reduce(
        (count, it) =>
          count + (it.pathHash && batchSelectedHashes?.has(it.pathHash) ? 1 : 0),
        0,
      ),
    [batchSelectedHashes, selectableSafeInView],
  );

  const allSafeSelected =
    selectableSafeInView.length > 0 &&
    selectedSafeInViewCount === selectableSafeInView.length;

  const someSafeSelected =
    selectedSafeInViewCount > 0 && !allSafeSelected;

  const canBatchSelectSafe = Boolean(onToggleBatchItem || onBatchSelectItems);

  const handleToggleSelectAllSafe = () => {
    if (!canBatchSelectSafe || selectableSafeTargets.length === 0) return;
    if (allSafeSelected) {
      if (onBatchDeselectHashes) {
        onBatchDeselectHashes(selectableSafeTargets.map((it) => it.path_hash));
      } else {
        onClearBatchSelection?.();
      }
      return;
    }
    if (onBatchSelectItems) {
      onBatchSelectItems(selectableSafeTargets);
      return;
    }
    for (const target of selectableSafeTargets) {
      if (!batchSelectedHashes?.has(target.path_hash)) {
        onToggleBatchItem?.(target);
      }
    }
  };

  const handleQuickBatchCleanSafe = () => {
    if (!onOpenBatchDryRun) return;
    if (batchSelectedItems.length === 0 && selectableSafeTargets.length > 0) {
      if (onBatchSelectItems) {
        onBatchSelectItems(selectableSafeTargets);
      } else if (onToggleBatchItem) {
        for (const target of selectableSafeTargets) {
          if (!batchSelectedHashes?.has(target.path_hash)) {
            onToggleBatchItem(target);
          }
        }
      }
    }
    onOpenBatchDryRun();
  };

  const handleRowKeyDown = (
    e: React.KeyboardEvent<HTMLDivElement>,
    onInspect?: () => void,
  ) => {
    if (e.target !== e.currentTarget) return;
    if (e.key === "Enter" || e.key === " ") {
      if (onInspect) {
        e.preventDefault();
        onInspect();
      }
      return;
    }
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const siblings = Array.from(
        e.currentTarget.parentElement?.querySelectorAll<HTMLElement>(
          ".slimming-row",
        ) ?? [],
      );
      const idx = siblings.indexOf(e.currentTarget);
      if (idx === -1) return;
      const nextIdx =
        e.key === "ArrowDown"
          ? Math.min(siblings.length - 1, idx + 1)
          : Math.max(0, idx - 1);
      siblings[nextIdx]?.focus();
    }
  };

  const activeBaseSnap = overview?.snapshots.find(
    (s) => s.id === overview.active_base_snapshot_id,
  );
  const unknownCount = overview?.unknown_heavyweights_count ?? 0;

  const dockerWslGoalCandidate = useMemo(() => {
    if (!overview?.summary) return null;
    const vhdx = overview.summary.system_highlights.find(
      (h) => h.kind === "virtual_disk_vhdx",
    );
    if (vhdx) {
      return {
        fullPath: vhdx.path,
        pathHash: null as PathHashHex | null,
        displayName: vhdx.name,
        allocatedBytes: vhdx.allocated_bytes,
        isDir: false,
      };
    }
    const qw = overview.quick_wins.find((q) => {
      const hay = `${q.name} ${q.full_path}`.toLowerCase();
      return hay.includes("docker") || hay.includes("wsl") || hay.includes(".vhdx");
    });
    if (qw) {
      return {
        fullPath: qw.full_path,
        pathHash: qw.path_hash,
        displayName: qw.name,
        allocatedBytes: qw.allocated_bytes,
        isDir: true,
      };
    }
    return null;
  }, [overview]);

  const handleGoalDockerWslClick = () => {
    if (onOpenDockerWslSlim) {
      onOpenDockerWslSlim();
      return;
    }
    if (dockerWslGoalCandidate && overview && onInspectTarget) {
      onInspectTarget({
        volume: overview.volume,
        path_hash: dockerWslGoalCandidate.pathHash ?? undefined,
        full_path: dockerWslGoalCandidate.fullPath,
        display_name: dockerWslGoalCandidate.displayName,
        allocated_bytes: dockerWslGoalCandidate.allocatedBytes,
        is_dir: dockerWslGoalCandidate.isDir,
      });
      return;
    }
    setActiveFilter("command");
  };

  const snapshotCount = overview?.snapshots.length ?? 0;
  const snapshotTriggerLabel = activeBaseSnap
    ? snapshotCount > 1
      ? `历史对比 (${snapshotCount})`
      : "历史对比"
    : `历史记录 (${snapshotCount})`;
  const snapshotTriggerTitle = activeBaseSnap
    ? `当前对比基线：${activeBaseSnap.label} · 点击切换历史记录或保存新快照`
    : "查看历史记录、保存新快照或查看近 7 天占用趋势";

  const snapshotTriggerButton = (
    <div className="popover-anchor" ref={snapshotOverlayRef}>
      <button
        type="button"
        className={`btn btn-sm ${snapshotDrawerOpen ? "btn-active" : ""}`}
        onClick={() => setSnapshotDrawerOpen((v) => !v)}
        aria-expanded={snapshotDrawerOpen}
        data-testid="btn-toggle-snapshot-popover"
        title={snapshotTriggerTitle}
      >
        <History size={12} aria-hidden="true" />
        <span>{snapshotTriggerLabel}</span>
      </button>

      {snapshotDrawerOpen && (
        <div
          className="snapshot-popover"
          role="dialog"
          aria-label="历史对比与近 7 天趋势"
          data-testid="snapshot-popover"
        >
          <div className="snapshot-popover-close-row">
            <span className="snapshot-popover-kicker">
              历史对比与 7 天趋势 · {overview?.volume ?? selectedVolume}
            </span>
            <button
              type="button"
              className="icon-btn"
              aria-label="关闭快照面板"
              onClick={() => {
                setSnapshotDrawerOpen(false);
                if (snapshotCreateOpen) onToggleSnapshotCreateOpen(false);
              }}
            >
              <X size={13} aria-hidden="true" />
            </button>
          </div>
          <SnapshotTimeline
            volume={overview?.volume ?? selectedVolume}
            snapshots={overview?.snapshots ?? []}
            activeBaseSnapshotId={overview?.active_base_snapshot_id ?? null}
            trendPoints={overview?.trend_points ?? []}
            canCreateSnapshot={Boolean(overview?.summary)}
            createOpen={snapshotCreateOpen}
            onToggleCreateOpen={onToggleSnapshotCreateOpen}
            busy={snapshotBusy}
            errorMessage={snapshotError}
            onSelectBaseSnapshot={onSelectBaseSnapshot}
            onCreateSnapshot={onCreateSnapshot}
            onRenameSnapshot={onRenameSnapshot}
            onTogglePinSnapshot={onTogglePinSnapshot}
            onDeleteSnapshot={onDeleteSnapshot}
          />
        </div>
      )}
    </div>
  );

  return (
    <section
      aria-label="瘦身工作台"
      className="workbench-pane"
      data-testid="home-workbench"
    >
      {/* Cold-start Read-Only Snapshot Preview Banner (Spec 05 §4.2) */}
      {isSnapshotPreview && previewSnapshot && (
        <div
          className="callout info-banner callout-compact snapshot-preview-banner"
          role="status"
          data-testid="snapshot-preview-banner"
        >
          <History size={15} aria-hidden="true" />
          <div className="callout-body">
            <div className="snapshot-preview-banner-text">
              <strong>
                上次扫描快照预览（拍摄于{" "}
                {formatTimestamp(previewSnapshot.created_at)} · 只读）
              </strong>
              <span className="snapshot-preview-banner-sub">
                基线「{previewSnapshot.label}」· 历史快照不可直接执行删除、搬家或批量清理
              </span>
            </div>
            <div className="action-row">
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={onScanMft}
                disabled={scanning}
                title="读取 NTFS $MFT 底层索引与 VSS 配额（按需提权）"
                data-testid="btn-preview-scan-now"
              >
                <Zap size={12} aria-hidden="true" />
                <span>立即极速扫描获取最新数据</span>
              </button>
              <button
                type="button"
                className="btn btn-sm"
                onClick={onScanFallback}
                disabled={scanning}
                title="无需 UAC 提权，系统受限目录与卷影配额暂不可见"
                data-testid="btn-preview-scan-fallback"
              >
                <span>普通模式扫描（免管理员权限）</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Compact inline system / elevation alerts (only visible when triggered) */}
      {(bootstrap.is_ui_elevated ||
        bootstrap.data_dir.fallback_reason ||
        isElevationCancelled ||
        (scanError && !isElevationCancelled) ||
        unackedSurgeAlerts.length > 0 ||
        (usnAdvisories?.advisories.length ?? 0) > 0 ||
        (usnAdvisories?.muted_path_count ?? 0) > 0 ||
        (usnAdvisories?.suppression_counts.suppressed_by_cooldown ?? 0) > 0) && (
        <div className="workbench-alerts">
          {unackedSurgeAlerts.map((alert) => {
            const windowText =
              alert.window_kind === "ten_minutes" ? "10 分钟内" : "1 小时内";
            const topDirText = alert.top_contributors
              .slice(0, 3)
              .map((c) => `${c.path} (${formatSignedDelta(c.delta_bytes)})`)
              .join(" · ");
            return (
              <div
                key={alert.alert_id}
                className="callout warn callout-compact usn-surge-banner"
                role="alert"
                data-testid="home-usn-surge-banner"
              >
                <TrendingUp size={14} aria-hidden="true" />
                <div className="callout-body">
                  <div>
                    <strong>
                      磁盘空间异常暴涨预警（{alert.volume}\ · {windowText}净增{" "}
                      <span className="mono">
                        {formatSignedDelta(alert.net_delta_bytes)}
                      </span>
                      ）：
                    </strong>
                    <span>
                      当前剩余{" "}
                      <span className="mono">
                        {formatBytes(alert.volume_free_bytes)}
                      </span>
                      {topDirText ? ` · 主要写入：${topDirText}` : ""}
                    </span>
                  </div>
                  <div className="action-row">
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      onClick={onOpenExplorerDiff}
                      data-testid={`btn-surge-view-diff-${alert.alert_id}`}
                    >
                      <span>查看增长对比</span>
                      <ArrowRight size={12} aria-hidden="true" />
                    </button>
                    {onAcknowledgeUsnAlert && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => onAcknowledgeUsnAlert(alert.alert_id)}
                        data-testid={`btn-surge-ack-${alert.alert_id}`}
                      >
                        <span>知道了</span>
                      </button>
                    )}
                  </div>
                </div>
              </div>
            );
          })}

          {usnAdvisories && (
            <UsnAdvisoriesPanel
              advisoryList={usnAdvisories}
              busyKey={usnAdvisoryBusyKey}
              onPreviewRecipe={onPreviewUsnAdvisory}
              onInspectInExplorer={onInspectUsnAdvisory}
              onSnooze={onSnoozeUsnAdvisory}
              onMutePath={onMuteUsnAdvisoryPath}
              onOpenMutedSettings={
                onOpenAutopilotSettings ?? onOpenSentinelSettings
              }
            />
          )}
          {bootstrap.is_ui_elevated && (
            <div className="callout danger callout-compact" role="alert">
              <AlertTriangle size={14} aria-hidden="true" />
              <div>
                主界面当前以管理员权限运行；建议普通权限启动，由按需 Helper 承担特权操作。
              </div>
            </div>
          )}

          {bootstrap.data_dir.fallback_reason && (
            <div
              className="callout warn callout-compact"
              data-testid="data-dir-fallback-callout"
            >
              <Info size={14} aria-hidden="true" />
              <div>
                便携目录{" "}
                <span className="mono">
                  {bootstrap.data_dir.portable_candidate}
                </span>{" "}
                不可写，已回退至{" "}
                <span className="mono">{bootstrap.data_dir.root}</span>（
                {bootstrap.data_dir.fallback_reason}）。
              </div>
            </div>
          )}

          {isElevationCancelled && (
            <div
              className="callout warn callout-compact"
              role="alert"
              data-testid="uac-cancelled-callout"
            >
              <ShieldAlert size={14} aria-hidden="true" />
              <div className="callout-body">
                <div>
                  <strong>已取消管理员提权（UAC）：</strong>
                  无法读取底层 <span className="mono">NTFS $MFT</span> 索引与卷影配额（VSS），可重试极速扫描或改用普通模式扫描。
                </div>
                <div className="action-row">
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={onScanMft}
                    disabled={scanning}
                    title="读取 NTFS $MFT 底层索引与 VSS 配额（按需提权）"
                    data-testid="btn-retry-uac-scan"
                  >
                    <Zap size={12} aria-hidden="true" />
                    <span>重试极速扫描</span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={onScanFallback}
                    disabled={scanning}
                    title="无需 UAC 提权，系统受限目录与卷影配额暂不可见"
                    data-testid="btn-fallback-scan"
                  >
                    <HardDrive size={12} aria-hidden="true" />
                    <span>普通模式扫描（免管理员权限）</span>
                  </button>
                  <button
                    type="button"
                    className="icon-btn"
                    aria-label="关闭提权提示"
                    onClick={onDismissScanError}
                  >
                    <X size={13} aria-hidden="true" />
                  </button>
                </div>
              </div>
            </div>
          )}

          {scanError && !isElevationCancelled && (
            <div
              className={`callout ${
                scanError.code === "operation_cancelled" ? "warn" : "danger"
              } callout-compact`}
              role="alert"
              data-testid="scan-error-callout"
            >
              <AlertTriangle size={14} aria-hidden="true" />
              <div className="callout-body">
                <div>
                  <strong>
                    {scanError.code === "operation_cancelled"
                      ? "已取消扫描："
                      : `扫描未完成（${scanError.code}）：`}
                  </strong>
                  <span>{scanError.message}</span>
                  {scanError.detail && (
                    <span className="mono"> · {scanError.detail}</span>
                  )}
                </div>
                <button
                  type="button"
                  className="icon-btn"
                  aria-label="关闭错误提示"
                  onClick={onDismissScanError}
                >
                  <X size={13} aria-hidden="true" />
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {loadingOverview && !overview ? (
        <div className="workbench-loading" aria-busy="true">
          <div className="workbench-empty-card">
            <div className="card-title">
              正在载入 {selectedVolume}\ 空间工作台…
            </div>
            <p className="card-subtitle">
              正在读取本地快照与内存扫描状态。
            </p>
          </div>
        </div>
      ) : (
        <>
          {/* Fixed Top Compact Space Health Strip */}
          {(() => {
            const listedActionableBytes =
              safeTotalBytes + commandLedgerBytes + migrateTotalBytes;
            const backendReclaimable = overview?.reclaimable_estimate_bytes ?? 0;
            const displayReclaimable = Math.max(
              backendReclaimable,
              listedActionableBytes,
            );
            const extraUnlistedBytes = Math.max(
              0,
              backendReclaimable - listedActionableBytes,
            );
            return (
              <LedgerCard
                volume={overview?.volume ?? selectedVolume}
                driveInfo={overview?.drive_info ?? activeDrive}
                summary={overview?.summary ?? null}
                previewSnapshot={previewSnapshot}
                treeStats={overview?.tree_stats ?? null}
                fallbackReason={overview?.fallback_reason ?? null}
                deltaVsBase={overview?.delta_vs_base ?? null}
                reclaimableEstimateBytes={displayReclaimable}
                reclaimableBreakdown={{
                  safeBytes: safeTotalBytes,
                  commandBytes: commandLedgerBytes,
                  migrateBytes: migrateTotalBytes,
                  extraUnlistedBytes,
                }}
                scanning={scanning}
                compact={ledgerCompact}
                onScanMft={onScanMft}
                onOpenExplorerDiff={onOpenExplorerDiff}
                onInspectTarget={onInspectTarget}
                extraActions={snapshotTriggerButton}
              />
            );
          })()}

          {/* V1.5 USN Rolling-Window Net Growth Rate Card (only when Sentinel Service is active) */}
          {(sentinelStatus?.running ||
            bootstrap.helper_status.backend_kind === "windows_service") &&
            activeVolumeTelemetry && (
              <div
                className="usn-rate-strip"
                role="region"
                aria-label="哨兵实时写入速率"
                data-testid="home-usn-rate-strip"
              >
                <div className="usn-rate-status">
                  <Activity size={13} aria-hidden="true" />
                  <span className="usn-rate-badge">
                    {formatUsnStateLabel(activeVolumeTelemetry.journal_status)}
                  </span>
                  {usnTelemetry && (
                    <span className="usn-rate-mem mono">
                      哨兵内存{" "}
                      {formatBytes(
                        usnTelemetry.service_memory_working_set_bytes,
                      )}
                    </span>
                  )}
                </div>
                <div className="usn-rate-metrics">
                  <div className="usn-rate-metric">
                    <span className="usn-rate-k">近 10 分钟净增</span>
                    <strong className="usn-rate-v mono">
                      {formatSignedDelta(
                        activeVolumeTelemetry.window_10m_net_bytes,
                      )}
                    </strong>
                    <span className="usn-rate-sub mono">
                      写入 {formatBytes(activeVolumeTelemetry.window_10m_gross_bytes)} ·{" "}
                      {formatCount(activeVolumeTelemetry.window_10m_events)} 事件
                    </span>
                  </div>
                  <div className="usn-rate-metric">
                    <span className="usn-rate-k">近 1 小时净增</span>
                    <strong className="usn-rate-v mono">
                      {formatSignedDelta(
                        activeVolumeTelemetry.window_1h_net_bytes,
                      )}
                    </strong>
                    <span className="usn-rate-sub mono">
                      写入 {formatBytes(activeVolumeTelemetry.window_1h_gross_bytes)} ·{" "}
                      {formatCount(activeVolumeTelemetry.window_1h_events)} 事件
                    </span>
                  </div>
                </div>
                <div className="usn-rate-actions">
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={onOpenExplorerDiff}
                    data-testid="btn-usn-rate-diff"
                  >
                    <span>增长对比</span>
                  </button>
                  {onOpenSentinelSettings && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={onOpenSentinelSettings}
                      data-testid="btn-usn-rate-settings"
                    >
                      <span>哨兵设置</span>
                    </button>
                  )}
                </div>
              </div>
            )}

          {/* Main Viewport-Locked Slimming Workspace (Only List Scrolls Internally) */}
          <div className="slimming-workspace">
            {isSnapshotPreview && previewSnapshot ? (
              <div
                className="snapshot-preview-workspace"
                data-testid="home-snapshot-preview"
              >
                {previewReadOnlyNotice && (
                  <div
                    className="callout warn callout-compact snapshot-preview-readonly-notice"
                    role="alert"
                    data-testid="snapshot-preview-readonly-notice"
                  >
                    <Lock size={14} aria-hidden="true" />
                    <div className="callout-body">
                      <span>{previewReadOnlyNotice}</span>
                      <div className="action-row">
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          onClick={onScanMft}
                          disabled={scanning}
                        >
                          <Zap size={12} aria-hidden="true" />
                          <span>立即扫描</span>
                        </button>
                        <button
                          type="button"
                          className="icon-btn"
                          aria-label="关闭只读提示"
                          onClick={() => setPreviewReadOnlyNotice(null)}
                        >
                          <X size={13} aria-hidden="true" />
                        </button>
                      </div>
                    </div>
                  </div>
                )}

                <div
                  className="snapshot-preview-scroll"
                  onScroll={handleListScroll}
                >
                  {/* Inline historical usage trend strip */}
                  {(overview?.trend_points.length ?? 0) > 0 && (
                    <SnapshotPreviewTrendStrip
                      points={overview?.trend_points ?? []}
                    />
                  )}

                  {/* Dual-snapshot growth highlights (when >= 2 snapshots exist) */}
                  {growthItems.length > 0 && (
                    <div
                      className="snapshot-preview-section"
                      data-testid="snapshot-preview-growth-section"
                    >
                      <div className="snapshot-preview-section-head">
                        <div className="snapshot-preview-section-title">
                          <TrendingUp size={13} aria-hidden="true" />
                          <span>
                            历史双快照显著增长（较「
                            {overview?.delta_vs_base?.base_label ?? "上一基线"}」）
                          </span>
                        </div>
                        <span className="meta-chip">只读 · 不可处置</span>
                      </div>
                      <div className="snapshot-preview-list">
                        {growthItems.map((item) => (
                          <div
                            key={item.key}
                            className="snapshot-preview-row"
                            role="button"
                            tabIndex={0}
                            data-testid="snapshot-preview-growth-row"
                            onClick={() => handlePreviewItemClick(item.name)}
                            onKeyDown={(e) => {
                              if (e.key === "Enter" || e.key === " ") {
                                e.preventDefault();
                                handlePreviewItemClick(item.name);
                              }
                            }}
                          >
                            <div className="snapshot-preview-row-main">
                              <div className="snapshot-preview-row-title">
                                <span className="truncate">{item.name}</span>
                                <RiskBadge state={item.riskState} />
                              </div>
                              <div
                                className="snapshot-preview-row-path mono truncate"
                                title={item.fullPath}
                              >
                                {item.fullPath}
                              </div>
                            </div>
                            <div className="snapshot-preview-row-metrics mono">
                              {item.deltaBytes !== null && (
                                <span className="delta-inline-up">
                                  {formatSignedDelta(item.deltaBytes)}
                                </span>
                              )}
                              <span className="snapshot-preview-sub">
                                快照占 {formatBytes(item.allocatedBytes)}
                              </span>
                            </div>
                            <button
                              type="button"
                              className="btn btn-sm snapshot-preview-readonly-btn"
                              disabled
                              aria-disabled="true"
                              title="历史快照只读视图下禁止直接删除或搬家，请先执行扫描"
                            >
                              <Lock size={11} aria-hidden="true" />
                              <span>只读</span>
                            </button>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Read-only Top-12 root directories from latest persisted snapshot */}
                  <div
                    className="snapshot-preview-section"
                    data-testid="snapshot-preview-dirs-section"
                  >
                    <div className="snapshot-preview-section-head">
                      <div className="snapshot-preview-section-title">
                        <Folder size={13} aria-hidden="true" />
                        <span>
                          上次快照一级大目录概览（Top {previewTopDirs.length} · 只读）
                        </span>
                      </div>
                      <span className="snapshot-preview-hint">
                        点击条目可查看只读安全提示；扫描完成后开放治理与批量清理
                      </span>
                    </div>

                    {previewTopDirs.length === 0 ? (
                      <div className="empty-inline">
                        <Info size={13} aria-hidden="true" />
                        <span>
                          该历史快照暂无一级目录索引明细，请点击上方按钮执行实时扫描。
                        </span>
                      </div>
                    ) : (
                      <div className="snapshot-preview-list">
                        {previewTopDirs.map((dir) => {
                          const barPct = Math.min(
                            100,
                            Math.max(
                              3,
                              ratioPercent(dir.allocated_bytes, maxPreviewDirBytes),
                            ),
                          );
                          return (
                            <div
                              key={dir.path_hash}
                              className="snapshot-preview-row"
                              role="button"
                              tabIndex={0}
                              data-testid="snapshot-preview-dir-row"
                              onClick={() => handlePreviewItemClick(dir.full_path)}
                              onKeyDown={(e) => {
                                if (e.key === "Enter" || e.key === " ") {
                                  e.preventDefault();
                                  handlePreviewItemClick(dir.full_path);
                                }
                              }}
                            >
                              <div className="snapshot-preview-row-main">
                                <div className="snapshot-preview-row-title">
                                  {dir.is_dir ? (
                                    <Folder
                                      size={13}
                                      aria-hidden="true"
                                      className="snapshot-preview-icon"
                                    />
                                  ) : (
                                    <FileIcon
                                      size={13}
                                      aria-hidden="true"
                                      className="snapshot-preview-icon"
                                    />
                                  )}
                                  <span className="truncate" title={dir.name}>
                                    {dir.name}
                                  </span>
                                  {dir.is_dir && (
                                    <span className="snapshot-preview-count mono">
                                      {formatCount(dir.file_count)} 文件
                                    </span>
                                  )}
                                </div>
                                <div
                                  className="snapshot-preview-row-path mono truncate"
                                  title={dir.full_path}
                                >
                                  {dir.full_path}
                                </div>
                              </div>

                              <div className="snapshot-preview-row-size">
                                <span className="slimming-size-val mono">
                                  {formatBytes(dir.allocated_bytes)}
                                </span>
                                <div className="mini-bar" aria-hidden="true">
                                  <div
                                    className="mini-bar-fill fill-preview"
                                    style={{ width: `${barPct.toFixed(1)}%` }}
                                  />
                                </div>
                              </div>

                              <button
                                type="button"
                                className="btn btn-sm snapshot-preview-readonly-btn"
                                disabled
                                aria-disabled="true"
                                title="历史快照只读视图下禁止直接删除或搬家，请先执行扫描"
                              >
                                <Lock size={11} aria-hidden="true" />
                                <span>只读</span>
                              </button>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </div>
                </div>
              </div>
            ) : (
              <>
            {/* Spec 06 §6.1: Honest Session Reclaim Victory Bar & Free Space Before/After Comparison */}
            {sessionStats &&
              (sessionStats.reclaimedBytes > 0 ||
                sessionStats.stagedPendingBytes > 0) &&
              (() => {
                const beforeFree = Math.max(0, sessionStats.baselineFreeBytes);
                const liveFree =
                  overview?.summary?.free_bytes ?? activeDrive?.free_bytes ?? null;
                const afterFree =
                  liveFree !== null && liveFree >= beforeFree
                    ? liveFree
                    : beforeFree + sessionStats.reclaimedBytes;
                const isEstimated = liveFree === null || liveFree < beforeFree;
                const capacity = Math.max(
                  1,
                  overview?.summary?.total_capacity ??
                    activeDrive?.total_capacity ??
                    afterFree,
                );
                const beforePct = Math.min(100, ratioPercent(beforeFree, capacity));
                const gainPct = Math.min(
                  Math.max(0, 100 - beforePct),
                  ratioPercent(Math.max(0, afterFree - beforeFree), capacity),
                );
                return (
                  <div
                    className={`session-victory-bar ${sessionStats.reclaimedBytes > 0 ? "has-reclaimed" : "is-staged-only"}`}
                    role="status"
                    data-testid="home-session-victory-bar"
                  >
                    <div className="session-victory-main">
                      <CheckCircle2
                        size={14}
                        aria-hidden="true"
                        className="session-victory-icon"
                      />
                      {sessionStats.reclaimedBytes > 0 ? (
                        <span className="session-victory-headline">
                          本次会话已真实释放{" "}
                          <strong className="mono">
                            {formatBytes(sessionStats.reclaimedBytes)}
                          </strong>
                          （完成 {sessionStats.actionsCount} 项治理）
                        </span>
                      ) : (
                        <span className="session-victory-headline">
                          本次会话完成 {sessionStats.actionsCount} 项治理 · 尚未真实释放当前盘空间
                        </span>
                      )}
                      {sessionStats.stagedPendingBytes > 0 && (
                        <span
                          className="session-victory-staged mono"
                          data-testid="home-victory-staged-note"
                          title="同盘暂存隔离区仅移动目录位置，在治理页手动清空前不会释放当前盘可用空间"
                        >
                          另同盘暂存 {formatBytes(sessionStats.stagedPendingBytes)} 待清空
                        </span>
                      )}
                    </div>
                    {sessionStats.reclaimedBytes > 0 && (
                      <div
                        className="session-victory-compare"
                        data-testid="home-victory-compare-bar"
                      >
                        <span className="session-victory-compare-text mono">
                          剩余空间 {formatBytes(beforeFree)} → {formatBytes(afterFree)}
                          {isEstimated ? "（估算）" : ""}
                        </span>
                        <div
                          className="victory-mini-track"
                          aria-hidden="true"
                          title={`清理前剩余 ${formatBytes(beforeFree)} → 当前剩余 ${formatBytes(afterFree)}`}
                        >
                          <div
                            className="victory-mini-before"
                            style={{ width: `${beforePct.toFixed(2)}%` }}
                          />
                          <div
                            className="victory-mini-gain"
                            style={{ width: `${gainPct.toFixed(2)}%` }}
                          />
                        </div>
                      </div>
                    )}
                  </div>
                );
              })()}

            {/* Fixed Category Filter Tabs + Compact Quick Actions */}
            <div className="slimming-toolbar">
              <div
                className="slimming-tabs"
                role="tablist"
                aria-label="瘦身行动分类"
                data-testid="slimming-category-tabs"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeFilter === "recommended"}
                  className={`slimming-tab ${activeFilter === "recommended" ? "active" : ""}`}
                  onClick={() => setActiveFilter("recommended")}
                  data-testid="tab-slimming-recommended"
                >
                  <Sparkles size={13} aria-hidden="true" />
                  <span>推荐瘦身</span>
                  <span className="tab-pill mono">{recommendedItems.length}</span>
                </button>

                <button
                  type="button"
                  role="tab"
                  aria-selected={activeFilter === "safe"}
                  className={`slimming-tab tone-safe ${activeFilter === "safe" ? "active" : ""}`}
                  onClick={() => setActiveFilter("safe")}
                  data-testid="tab-slimming-safe"
                >
                  <CheckCircle2 size={13} aria-hidden="true" />
                  <span>可直清</span>
                  {safeTotalBytes > 0 && (
                    <span className="tab-pill mono">
                      {formatBytes(safeTotalBytes)}
                    </span>
                  )}
                </button>

                <button
                  type="button"
                  role="tab"
                  aria-selected={activeFilter === "command"}
                  className={`slimming-tab tone-command ${activeFilter === "command" ? "active" : ""}`}
                  onClick={() => setActiveFilter("command")}
                  data-testid="tab-slimming-command"
                >
                  <Wrench size={13} aria-hidden="true" />
                  <span>专用瘦身</span>
                  {commandTotalBytes > 0 && (
                    <span className="tab-pill mono">
                      {formatBytes(commandTotalBytes)}
                    </span>
                  )}
                </button>

                <button
                  type="button"
                  role="tab"
                  aria-selected={activeFilter === "migrate"}
                  className={`slimming-tab tone-migrate ${activeFilter === "migrate" ? "active" : ""}`}
                  onClick={() => setActiveFilter("migrate")}
                  data-testid="tab-slimming-migrate"
                >
                  <FolderOutput size={13} aria-hidden="true" />
                  <span>建议搬家</span>
                  {migrateTotalBytes > 0 && (
                    <span className="tab-pill mono">
                      {formatBytes(migrateTotalBytes)}
                    </span>
                  )}
                </button>

                {(growthItems.length > 0 || activeFilter === "growth") && (
                  <button
                    type="button"
                    role="tab"
                    aria-selected={activeFilter === "growth"}
                    className={`slimming-tab tone-growth ${activeFilter === "growth" ? "active" : ""}`}
                    onClick={() => setActiveFilter("growth")}
                    data-testid="tab-slimming-growth"
                  >
                    <TrendingUp size={13} aria-hidden="true" />
                    <span>近期暴涨</span>
                    {growthTotalBytes > 0 && (
                      <span className="tab-pill mono">
                        +{formatBytes(growthTotalBytes)}
                      </span>
                    )}
                  </button>
                )}

                {(unknownCount > 0 || activeFilter === "unknown") && (
                  <button
                    type="button"
                    role="tab"
                    aria-selected={activeFilter === "unknown"}
                    className={`slimming-tab tone-unknown ${activeFilter === "unknown" ? "active" : ""}`}
                    onClick={() => setActiveFilter("unknown")}
                    data-testid="tab-slimming-unknown"
                  >
                    <Sparkles size={13} aria-hidden="true" />
                    <span>陌生大户</span>
                    {unknownCount > 0 && (
                      <span className="tab-pill mono">{unknownCount}</span>
                    )}
                  </button>
                )}
              </div>

              <div className="slimming-toolbar-right">
                {(() => {
                  const ignoredOnVol = overview?.ignored_count_on_volume ?? 0;
                  const ignoredDisplayCount =
                    ignoredOnVol > 0 ? ignoredOnVol : ignoredPathsTotalCount;
                  if (ignoredDisplayCount <= 0 || !onOpenIgnoredManager) {
                    return null;
                  }
                  return (
                    <button
                      type="button"
                      className="btn btn-sm ignored-hint-btn"
                      onClick={onOpenIgnoredManager}
                      data-testid="btn-home-manage-ignored"
                      title={
                        ignoredOnVol > 0
                          ? `当前卷已忽略 ${ignoredOnVol} 项（已自动从可治理估算与工作台推荐扣除），点击查看或恢复`
                          : `全局已忽略 ${ignoredPathsTotalCount} 项，点击查看或恢复`
                      }
                    >
                      <EyeOff size={12} aria-hidden="true" />
                      <span className="mono">
                        已忽略 {ignoredDisplayCount} 项 · 恢复
                      </span>
                    </button>
                  );
                })()}

                {overview?.summary && (
                  <div className="home-tools-anchor" ref={toolsMenuRef}>
                    <button
                      type="button"
                      className={`btn btn-sm home-tools-trigger ${toolsMenuOpen ? "btn-active" : ""}`}
                      aria-haspopup="menu"
                      aria-expanded={toolsMenuOpen}
                      onClick={() => setToolsMenuOpen((v) => !v)}
                      data-testid="btn-home-tools-menu"
                      title="展开深度定位、原生迁移与自定义剧本等专项工具"
                    >
                      <SlidersHorizontal size={12} aria-hidden="true" />
                      <span>专项工具</span>
                      <ChevronDown
                        size={12}
                        aria-hidden="true"
                        className={`home-tools-chevron ${toolsMenuOpen ? "is-open" : ""}`}
                      />
                    </button>

                    {toolsMenuOpen && (
                      <div
                        className="home-tools-popover"
                        role="menu"
                        aria-label="专项治理工具"
                        data-testid="home-tools-popover"
                      >
                        <div className="home-tools-group">
                          <div className="home-tools-group-label">深度定位</div>

                          <button
                            type="button"
                            role="menuitem"
                            className="home-tools-item"
                            onClick={() => {
                              setToolsMenuOpen(false);
                              onOpenExplorerSoftware?.();
                            }}
                            disabled={!onOpenExplorerSoftware}
                            data-testid="btn-goal-large-software"
                          >
                            <span className="home-tools-item-icon tone-accent">
                              <Package size={13} aria-hidden="true" />
                            </span>
                            <span className="home-tools-item-copy">
                              <span className="home-tools-item-title">
                                按软件处理
                              </span>
                              <span className="home-tools-item-sub">
                                按软件聚合占用 · 卸载残留追踪
                              </span>
                            </span>
                          </button>

                          <button
                            type="button"
                            role="menuitem"
                            className="home-tools-item"
                            onClick={() => {
                              setToolsMenuOpen(false);
                              onOpenExplorerDormant?.();
                            }}
                            disabled={!onOpenExplorerDormant}
                            data-testid="btn-goal-dormant-projects"
                          >
                            <span className="home-tools-item-icon tone-command">
                              <FolderArchive size={13} aria-hidden="true" />
                            </span>
                            <span className="home-tools-item-copy">
                              <span className="home-tools-item-title">
                                闲置项目清理
                              </span>
                              <span className="home-tools-item-sub">
                                清理 {overview.volume}\ 长期未动构建缓存 · 仅进隔离区
                              </span>
                            </span>
                          </button>

                          <button
                            type="button"
                            role="menuitem"
                            className="home-tools-item"
                            onClick={() => {
                              setToolsMenuOpen(false);
                              handleGoalDockerWslClick();
                            }}
                            data-testid="btn-goal-docker-wsl"
                          >
                            <span className="home-tools-item-icon tone-migrate">
                              <Layers size={13} aria-hidden="true" />
                            </span>
                            <span className="home-tools-item-copy">
                              <span className="home-tools-item-title">
                                Docker / WSL 瘦身
                              </span>
                              <span className="home-tools-item-sub mono">
                                {dockerWslGoalCandidate
                                  ? `发现 ${formatBytes(dockerWslGoalCandidate.allocatedBytes)} 虚拟盘/缓存`
                                  : "压缩虚拟盘与构建缓存"}
                              </span>
                            </span>
                          </button>
                        </div>

                        {(onOpenGovernanceRelocation ||
                          onOpenNativeRelocationPlan) && (
                          <div className="home-tools-group">
                            <div className="home-tools-group-label">
                              搬家与默认位置
                            </div>

                            <button
                              type="button"
                              role="menuitem"
                              className="home-tools-item"
                              onClick={() => {
                                setToolsMenuOpen(false);
                                if (onOpenNativeRelocationPlan) {
                                  onOpenNativeRelocationPlan({
                                    recipe_kind: "onedrive_dehydrate",
                                    volume: overview.volume,
                                    title: "OneDrive 官方脱水计划（仅联机保留）",
                                  });
                                } else {
                                  onOpenGovernanceRelocation?.("known_folders");
                                }
                              }}
                              data-testid="btn-home-v17-onedrive"
                            >
                              <span className="home-tools-item-icon">
                                <CloudOff size={13} aria-hidden="true" />
                              </span>
                              <span className="home-tools-item-copy">
                                <span className="home-tools-item-title">
                                  OneDrive 释放本地占用
                                </span>
                                <span className="home-tools-item-sub">
                                  仅云端保留 · 不删文件
                                </span>
                              </span>
                            </button>

                            <button
                              type="button"
                              role="menuitem"
                              className="home-tools-item"
                              onClick={() => {
                                setToolsMenuOpen(false);
                                if (onOpenNativeRelocationPlan) {
                                  onOpenNativeRelocationPlan({
                                    recipe_kind: "known_folder_redirect",
                                    volume: overview.volume,
                                    title:
                                      "已知文件夹原生迁移（Downloads / Documents 等）",
                                    options: { folder_id: "downloads" },
                                  });
                                } else {
                                  onOpenGovernanceRelocation?.("known_folders");
                                }
                              }}
                              data-testid="btn-home-v17-known-folder"
                            >
                              <span className="home-tools-item-icon">
                                <FolderOutput size={13} aria-hidden="true" />
                              </span>
                              <span className="home-tools-item-copy">
                                <span className="home-tools-item-title">
                                  转移下载 / 文档目录
                                </span>
                                <span className="home-tools-item-sub">
                                  修改系统默认位置 · 可随时还原
                                </span>
                              </span>
                            </button>

                            <button
                              type="button"
                              role="menuitem"
                              className="home-tools-item"
                              onClick={() => {
                                setToolsMenuOpen(false);
                                if (onOpenGovernanceRelocation) {
                                  onOpenGovernanceRelocation("config");
                                } else {
                                  onOpenNativeRelocationPlan?.({
                                    recipe_kind: "config_aware_relocate",
                                    volume: overview.volume,
                                    title: "AI 模型 / 工具链配置感知迁移",
                                  });
                                }
                              }}
                              data-testid="btn-home-v17-config-relocate"
                            >
                              <span className="home-tools-item-icon">
                                <SlidersHorizontal size={13} aria-hidden="true" />
                              </span>
                              <span className="home-tools-item-copy">
                                <span className="home-tools-item-title">
                                  开发工具与模型改道
                                </span>
                                <span className="home-tools-item-sub">
                                  Ollama / HF / npm / pip / Conda
                                </span>
                              </span>
                            </button>

                            <button
                              type="button"
                              role="menuitem"
                              className="home-tools-item"
                              onClick={() => {
                                setToolsMenuOpen(false);
                                if (onOpenNativeRelocationPlan) {
                                  onOpenNativeRelocationPlan({
                                    recipe_kind: "im_cold_media_archive",
                                    volume: overview.volume,
                                    title: "微信 / QQ 冷媒体跨盘归档计划",
                                  });
                                } else {
                                  onOpenGovernanceRelocation?.("im_archive");
                                }
                              }}
                              data-testid="btn-home-v17-im-archive"
                            >
                              <span className="home-tools-item-icon">
                                <Archive size={13} aria-hidden="true" />
                              </span>
                              <span className="home-tools-item-copy">
                                <span className="home-tools-item-title">
                                  微信 / QQ 历史文件归档
                                </span>
                                <span className="home-tools-item-sub">
                                  挪走旧图片与视频 · 支持恢复
                                </span>
                              </span>
                            </button>

                            {onOpenGovernanceRelocation && (
                              <button
                                type="button"
                                role="menuitem"
                                className="home-tools-item home-tools-item-link"
                                onClick={() => {
                                  setToolsMenuOpen(false);
                                  onOpenGovernanceRelocation("config");
                                }}
                                data-testid="btn-goal-native-relocation"
                              >
                                <span className="home-tools-item-copy">
                                  <span className="home-tools-item-title">
                                    查看全部迁移与默认位置
                                  </span>
                                </span>
                                <ArrowRight size={12} aria-hidden="true" />
                              </button>
                            )}
                          </div>
                        )}

                        {onOpenPlaybooksSettings && (
                          <div className="home-tools-group">
                            <div className="home-tools-group-label">自动化</div>

                            <button
                              type="button"
                              role="menuitem"
                              className="home-tools-item"
                              onClick={() => {
                                setToolsMenuOpen(false);
                                onOpenPlaybooksSettings();
                              }}
                              data-testid="btn-home-v18-playbooks"
                            >
                              <span className="home-tools-item-icon">
                                <BookOpen size={13} aria-hidden="true" />
                              </span>
                              <span className="home-tools-item-copy">
                                <span className="home-tools-item-title">
                                  自定义治理剧本
                                </span>
                                <span className="home-tools-item-sub">
                                  管理与预检 YAML 剧本（零 Shell）
                                </span>
                              </span>
                            </button>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )}

                {selectableSafeInView.length > 0 && canBatchSelectSafe && (
                  <button
                    type="button"
                    className={`btn btn-sm ${allSafeSelected ? "btn-active" : ""}`}
                    aria-pressed={allSafeSelected}
                    onClick={handleToggleSelectAllSafe}
                    data-testid="btn-select-all-safe"
                  >
                    <CheckSquare size={12} aria-hidden="true" />
                    <span
                      className="btn-stable-label"
                      data-reserve-label={`全选可直清 (${selectableSafeInView.length})`}
                    >
                      <span>
                        {allSafeSelected
                          ? "取消全选"
                          : `全选可直清 (${selectableSafeInView.length})`}
                      </span>
                    </span>
                  </button>
                )}

                {selectableSafeInView.length > 0 &&
                  canBatchSelectSafe &&
                  onOpenBatchDryRun && (
                    <button
                      type="button"
                      className="btn btn-sm btn-green"
                      onClick={handleQuickBatchCleanSafe}
                      title="先安全预检（Dry-run），清单内确认后一步开始清理"
                      data-testid="btn-home-quick-batch-clean"
                    >
                      <Play size={12} aria-hidden="true" />
                      <span>
                        {batchSelectedItems.length > 0
                          ? `清理已选 (${batchSelectedItems.length})`
                          : `清理全部可直清 (${selectableSafeInView.length})`}
                      </span>
                    </button>
                  )}
              </div>
            </div>

            {/* Sticky Table Header (hidden in unknown summary view) */}
            {activeFilter !== "unknown" && visibleItems.length > 0 && (
              <div className="slimming-table-head">
                <span className="slimming-col-chk">
                  {selectableSafeInView.length > 0 && canBatchSelectSafe && (
                    <input
                      type="checkbox"
                      className="row-chk"
                      checked={allSafeSelected}
                      ref={(el) => {
                        if (el) {
                          el.indeterminate = someSafeSelected;
                        }
                      }}
                      aria-label={
                        allSafeSelected
                          ? "取消全选当前视图可直清项"
                          : `全选当前视图可直清项 (${selectableSafeInView.length})`
                      }
                      title={
                        allSafeSelected
                          ? "取消全选当前视图可直清项"
                          : `全选当前视图可直清项 (${selectableSafeInView.length})`
                      }
                      data-testid="chk-home-select-all-safe"
                      onChange={handleToggleSelectAllSafe}
                    />
                  )}
                </span>
                <span>可治理项目与路径</span>
                <span>分类</span>
                <span className="col-right">
                  {activeFilter === "growth" ? "区间增量 / 现占" : "占用体积"}
                </span>
                <span className="col-right">操作</span>
              </div>
            )}

            {/* Independently Scrollable List Area */}
            <div
              className="slimming-list-scroll"
              onScroll={handleListScroll}
              data-testid={
                activeFilter === "growth"
                  ? "top-growth-list"
                  : "quick-wins-list"
              }
            >
              {/* Contextual single-line native relocation cue shown only in the Migrate tab */}
              {overview?.summary &&
                activeFilter === "migrate" &&
                (onOpenGovernanceRelocation || onOpenNativeRelocationPlan) && (
                  <div
                    className="stale-downloads-banner migrate-relocation-banner"
                    data-testid="home-migrate-relocation-hint"
                  >
                    <div className="stale-downloads-main">
                      <FolderOutput
                        size={14}
                        aria-hidden="true"
                        className="migrate-relocation-icon"
                      />
                      <span>
                        保留软件、从源头释放系统盘：支持 OneDrive 脱水、已知文件夹、模型/工具链改道与微信/QQ 冷归档
                      </span>
                    </div>
                    {onOpenGovernanceRelocation && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        data-testid="btn-migrate-open-relocation"
                        onClick={() => onOpenGovernanceRelocation("config")}
                      >
                        <span>原生迁移工作台</span>
                        <ArrowRight size={12} aria-hidden="true" />
                      </button>
                    )}
                  </div>
                )}

              {/* Spec 06 §6.3: Gentle read-only stale Downloads installers/archives recommendation */}
              {overview?.summary &&
                overview.stale_downloads_hint &&
                activeFilter === "recommended" &&
                !isPathIgnoredBySet(
                  overview.stale_downloads_hint.downloads_path,
                  effectiveIgnoredKeys,
                ) && (
                  <div
                    className="stale-downloads-banner"
                    data-testid="home-stale-downloads-card"
                  >
                    <div className="stale-downloads-main">
                      <FileArchive
                        size={14}
                        aria-hidden="true"
                        className="stale-downloads-icon"
                      />
                      <span>
                        下载目录发现{" "}
                        <strong className="mono">
                          {overview.stale_downloads_hint.file_count}
                        </strong>{" "}
                        个超过 {overview.stale_downloads_hint.min_age_days}{" "}
                        天的旧安装包/镜像（共{" "}
                        <strong className="mono">
                          {formatBytes(overview.stale_downloads_hint.total_bytes)}
                        </strong>
                        ）
                      </span>
                    </div>
                    {onOpenExplorerLargeFiles && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        data-testid="btn-open-stale-downloads"
                        onClick={() =>
                          onOpenExplorerLargeFiles({
                            extensionGroup: "archive_installer",
                            query: "Downloads",
                          })
                        }
                      >
                        <span>前往大文件视图逐项复核</span>
                        <ArrowRight size={12} aria-hidden="true" />
                      </button>
                    )}
                  </div>
                )}

              {!overview?.summary ? (
                <div className="slimming-empty" data-testid="home-unscanned-empty">
                  <HardDrive size={26} aria-hidden="true" className="empty-icon" />
                  <div className="empty-title">
                    尚未扫描 {selectedVolume}\ 卷空间
                  </div>
                  <p className="empty-desc">
                    {isElevationCancelled
                      ? "可在上方提示条重试极速扫描，或直接改用普通模式扫描（免管理员权限）。"
                      : "执行极速扫描（读取 NTFS $MFT 索引）在数秒内定位可直清缓存、可压缩虚拟盘与可搬家大户。"}
                  </p>
                  {!isElevationCancelled && (
                    <>
                      <div className="action-row">
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          onClick={onScanMft}
                          disabled={scanning}
                          title="读取 NTFS $MFT 底层索引与 VSS 配额（按需提权）"
                          data-testid="home-empty-scan-mft"
                        >
                          <Zap size={13} aria-hidden="true" />
                          <span>立即极速扫描</span>
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={onScanFallback}
                          disabled={scanning}
                          title="无需 UAC 提权，系统受限目录与卷影配额暂不可见"
                          data-testid="home-empty-scan-fallback"
                        >
                          <span>普通模式扫描（免管理员权限）</span>
                        </button>
                      </div>
                      <div
                        className="uac-trust-card"
                        data-testid="home-uac-trust-card"
                      >
                        <div className="uac-trust-title">
                          <ShieldCheck size={13} aria-hidden="true" />
                          <span>权限透明与安全说明</span>
                        </div>
                        <ul className="uac-trust-list">
                          <li>主界面永远以普通用户权限运行，不改系统注册表自启；</li>
                          <li>
                            点击「极速扫描」仅会弹出一次 Windows 安全确认（UAC），用于只读 NTFS 索引实现 1–3 秒扫盘；
                          </li>
                          <li>
                            如暂不授权，也可点「普通模式扫描（免管理员权限）」直接体验。
                          </li>
                        </ul>
                      </div>
                    </>
                  )}
                </div>
              ) : activeFilter === "unknown" ? (
                <div className="slimming-empty">
                  <Sparkles
                    size={26}
                    aria-hidden="true"
                    color="var(--purple)"
                  />
                  {unknownCount > 0 ? (
                    <>
                      <div className="empty-title">
                        发现 {unknownCount} 个未命中离线规则的陌生大户（共{" "}
                        <span className="mono">
                          {formatBytes(overview.unknown_heavyweights_bytes)}
                        </span>
                        ）
                      </div>
                      <p className="empty-desc">
                        可在「空间探索」查看本地目录成分与签名，或使用外部 AI Agent 调用{" "}
                        <code className="mono">diskpulse-cli inspect</code> /{" "}
                        <code className="mono">diskpulse-cli tree</code> 进行深度排查。
                      </p>
                      <div className="action-row">
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={onOpenExplorerUnknown ?? onOpenExplorerDiff}
                        >
                          <span>在空间探索中逐项查看</span>
                          <ArrowRight size={12} aria-hidden="true" />
                        </button>
                      </div>
                    </>
                  ) : (
                    <>
                      <div className="empty-title">
                        当前卷暂无未识别的高体积陌生大户
                      </div>
                      <p className="empty-desc">
                        高占用目录均已命中离线规则库，或可前往「空间探索」按目录树自由浏览。
                      </p>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={onOpenExplorerStock ?? onOpenExplorerDiff}
                      >
                        <span>打开空间探索</span>
                        <ArrowRight size={12} aria-hidden="true" />
                      </button>
                    </>
                  )}
                </div>
              ) : visibleItems.length === 0 ? (
                <div className="slimming-empty">
                  <CheckCircle2
                    size={24}
                    aria-hidden="true"
                    color="var(--green)"
                  />
                  <div className="empty-title">
                    {activeFilter === "growth"
                      ? "较当前基准快照暂无超过 1 MB 的暴涨目录"
                      : "当前分类下暂无高体积待瘦身项"}
                  </div>
                  <p className="empty-desc">
                    {activeFilter === "growth"
                      ? "保存历史基准快照后，下次扫描将自动揪出期间体积暴涨的元凶。"
                      : "你可以切换其他分类，或进入「空间探索」按目录树查看全部大文件。"}
                  </p>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={
                      activeFilter === "growth"
                        ? onOpenExplorerDiff
                        : (onOpenExplorerStock ?? onOpenExplorerDiff)
                    }
                  >
                    <span>
                      {activeFilter === "growth"
                        ? "前往快照 Diff 视图"
                        : "打开全盘目录树"}
                    </span>
                    <ArrowRight size={12} aria-hidden="true" />
                  </button>
                </div>
              ) : (
                <div className="slimming-rows">
                  {visibleItems.map((item) => {
                    const isSelected =
                      item.pathHash !== null &&
                      selectedPathHash === item.pathHash;
                    const done = isPathRemediated(item.fullPath);
                    const isIgnored = isPathIgnoredBySet(
                      item.fullPath,
                      effectiveIgnoredKeys,
                    );
                    const canBatch =
                      Boolean(onToggleBatchItem) &&
                      item.riskState === "safe" &&
                      item.pathHash !== null &&
                      !done &&
                      !isIgnored;
                    const isChecked = Boolean(
                      item.pathHash && batchSelectedHashes?.has(item.pathHash),
                    );
                    const barMetric =
                      activeFilter === "growth"
                        ? Math.abs(item.deltaBytes ?? item.allocatedBytes)
                        : item.allocatedBytes;
                    const barPct = Math.min(
                      100,
                      Math.max(3, ratioPercent(barMetric, maxRowBytes)),
                    );

                    const inspectItem = onInspectTarget
                      ? () =>
                          onInspectTarget({
                            volume: overview.volume,
                            path_hash: item.pathHash ?? undefined,
                            full_path: item.fullPath,
                            display_name: item.name,
                            delta_bytes: item.deltaBytes,
                            allocated_bytes: item.allocatedBytes,
                            is_dir: item.isDir,
                          })
                      : undefined;

                    return (
                      <div
                        key={item.key}
                        className={`slimming-row ${isSelected ? "selected" : ""} ${done ? "is-done" : ""} ${isIgnored ? "is-ignored" : ""}`}
                        data-testid={
                          activeFilter === "growth"
                            ? "top-growth-row"
                            : item.source === "quick_win"
                              ? "quick-win-row"
                              : "system-slim-row"
                        }
                        role={inspectItem ? "button" : undefined}
                        tabIndex={inspectItem ? 0 : undefined}
                        onClick={inspectItem}
                        onKeyDown={(e) => handleRowKeyDown(e, inspectItem)}
                        onContextMenu={(e) =>
                          effectiveOpenContextMenu(e, {
                            fullPath: item.fullPath,
                            displayName: item.name,
                            isIgnored,
                            canInspect: Boolean(inspectItem),
                            onInspect: inspectItem,
                          })
                        }
                      >
                        <div className="slimming-col-chk">
                          {canBatch && item.pathHash ? (
                            <input
                              type="checkbox"
                              className="row-chk"
                              checked={isChecked}
                              aria-label={`勾选批量清理 ${item.name}`}
                              data-testid={`batch-chk-${item.pathHash}`}
                              onClick={(e) => e.stopPropagation()}
                              onChange={() =>
                                onToggleBatchItem!({
                                  path_hash: item.pathHash!,
                                  full_path: item.fullPath,
                                  identity: item.name,
                                  risk_state: item.riskState,
                                  allocated_bytes: item.allocatedBytes,
                                })
                              }
                            />
                          ) : (
                            <span
                              className="row-chk-spacer"
                              aria-hidden="true"
                            />
                          )}
                        </div>

                        <div className="slimming-col-main">
                          <div className="slimming-row-title">
                            <span className="truncate" title={item.name}>
                              {item.name}
                            </span>
                            {/* Spec 06 §6.2: Strictly <= 2 high-weight badges per row (RiskBadge + at most 1 status badge) */}
                            {isIgnored ? (
                              <span
                                className="meta-chip ignored-tag"
                                data-testid={`home-ignored-badge-${item.pathHash ?? item.key}`}
                              >
                                已忽略
                              </span>
                            ) : done ? (
                              <span className="meta-chip base-tag">已治理</span>
                            ) : activeFilter === "growth" &&
                              item.deltaBytes !== null &&
                              item.deltaBytes > 0 ? (
                              <span className="meta-chip growth-tag">Δ 暴涨</span>
                            ) : null}
                          </div>
                          <div className="slimming-row-meta">
                            <span
                              className="slimming-row-path mono truncate"
                              title={item.fullPath}
                            >
                              {item.fullPath}
                            </span>
                            {item.explainSummary && (
                              <span
                                className="slimming-row-desc truncate"
                                title={item.explainSummary}
                              >
                                · {item.explainSummary}
                              </span>
                            )}
                          </div>
                        </div>

                        <div className="slimming-col-risk">
                          <RiskBadge state={item.riskState} />
                        </div>

                        <div className="slimming-col-size">
                          <div className="slimming-size-top">
                            {activeFilter === "growth" &&
                            item.deltaBytes !== null ? (
                              <span className="delta-inline-up mono">
                                {formatSignedDelta(item.deltaBytes)}
                              </span>
                            ) : (
                              <span className="slimming-size-val mono">
                                {formatBytes(item.allocatedBytes)}
                              </span>
                            )}
                          </div>
                          <div className="slimming-size-bar-row">
                            <div className="mini-bar" aria-hidden="true">
                              <div
                                className={`mini-bar-fill ${
                                  activeFilter === "growth"
                                    ? "fill-forbidden"
                                    : `fill-${item.riskState}`
                                }`}
                                style={{ width: `${barPct.toFixed(1)}%` }}
                              />
                            </div>
                            {activeFilter === "growth" ? (
                              <span className="slimming-size-sub mono">
                                现 {formatBytes(item.allocatedBytes)}
                              </span>
                            ) : item.riskState === "command" ? (
                              <span
                                className="slimming-size-sub"
                                title="此数值为当前文件或目录总占用，专用瘦身仅清理碎片、空洞或过期项，实际可省空间通常小于当前体积"
                              >
                                现占·部分可省
                              </span>
                            ) : null}
                          </div>
                        </div>

                        <div className="slimming-col-action">
                          <RowQuickActions
                            fullPath={item.fullPath}
                            displayName={item.name}
                            onOpenInExplorer={effectiveOpenInExplorer}
                            onCopyPath={effectiveCopyPath}
                          />
                          <button
                            type="button"
                            className="btn btn-sm slimming-action-btn"
                            title={item.actionLabel}
                            onClick={(e) => {
                              e.stopPropagation();
                              inspectItem?.();
                            }}
                          >
                            <span className="truncate">
                              {done ? "查看" : item.actionLabel}
                            </span>
                            <ChevronRight size={12} aria-hidden="true" />
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Docked Bottom Batch Clean Bar (only mounts when >= 1 🟢 item checked) */}
            {onClearBatchSelection && onOpenBatchDryRun && (
              <BatchCleanBar
                selectedItems={batchSelectedItems}
                cleanMode={batchCleanMode}
                quarantinePolicy={quarantinePolicy}
                onClearSelection={onClearBatchSelection}
                onOpenDryRunModal={onOpenBatchDryRun}
              />
            )}
            </>
            )}
          </div>
        </>
      )}

      {useLocalRowActions && (
        <>
          <ContextActionMenu
            target={localRowActions.contextMenuTarget}
            onClose={localRowActions.closeContextMenu}
            onOpenInExplorer={localRowActions.handleOpenInExplorer}
            onCopyPath={localRowActions.handleCopyPath}
            onToggleIgnore={localRowActions.handleToggleIgnorePath}
          />
          <ActionFeedbackToast
            notice={localRowActions.feedbackNotice}
            onDismiss={localRowActions.dismissFeedbackNotice}
          />
        </>
      )}
    </section>
  );
}

function SnapshotPreviewTrendStrip({ points }: { points: TrendPointDto[] }) {
  const width = 460;
  const height = 64;
  const padX = 12;
  const padY = 10;

  const minUsed = Math.min(...points.map((p) => p.total_used));
  const maxUsed = Math.max(...points.map((p) => p.total_used));
  const span = Math.max(1, maxUsed - minUsed);

  const coords = points.map((pt, idx) => {
    const x =
      points.length === 1
        ? width / 2
        : padX + (idx / (points.length - 1)) * (width - padX * 2);
    const ratio = (pt.total_used - minUsed) / span;
    const y = height - padY - ratio * (height - padY * 2);
    return { x, y, pt };
  });

  const linePath = coords
    .map((c, idx) => `${idx === 0 ? "M" : "L"} ${c.x.toFixed(1)} ${c.y.toFixed(1)}`)
    .join(" ");

  const first = points[0];
  const latest = points[points.length - 1];

  return (
    <div
      className="snapshot-preview-trend"
      data-testid="snapshot-preview-trend"
    >
      <div className="snapshot-preview-section-head">
        <div className="snapshot-preview-section-title">
          <Camera size={13} aria-hidden="true" />
          <span>历史快照占用趋势（{points.length} 份记录）</span>
        </div>
        {first && latest && (
          <span className="snapshot-preview-hint mono">
            {formatShortDate(first.timestamp_ms)} {formatBytes(first.total_used)}
            {points.length > 1
              ? ` → ${formatShortDate(latest.timestamp_ms)} ${formatBytes(latest.total_used)}`
              : ""}
          </span>
        )}
      </div>
      <svg
        className="snapshot-preview-trend-svg"
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label={`历史快照占用趋势，共 ${points.length} 个点`}
      >
        {coords.length > 1 && (
          <path
            d={linePath}
            fill="none"
            stroke="var(--accent)"
            strokeWidth="2"
            strokeLinejoin="round"
            strokeLinecap="round"
          />
        )}
        {coords.map((c, idx) => (
          <circle
            key={c.pt.snapshot_id ?? `pt-${idx}`}
            cx={c.x}
            cy={c.y}
            r={idx === coords.length - 1 ? 3.5 : 2.5}
            fill={idx === coords.length - 1 ? "var(--accent)" : "var(--text-2)"}
          >
            <title>
              {`${c.pt.label} · ${formatTimestamp(c.pt.timestamp_ms)} · ${formatBytes(c.pt.total_used)}`}
            </title>
          </circle>
        ))}
      </svg>
    </div>
  );
}
