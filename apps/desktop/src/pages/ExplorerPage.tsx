import {
  AlertTriangle,
  Camera,
  CheckCircle2,
  CheckSquare,
  ChevronDown,
  ChevronRight,
  FolderOutput,
  FolderTree,
  HardDrive,
  HelpCircle,
  Layers,
  List,
  Play,
  RefreshCw,
  Search,
  ShieldAlert,
  TrendingUp,
  Wrench,
  X,
  Zap,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState, type MouseEvent as ReactMouseEvent } from "react";
import { ActionFeedbackToast } from "../components/ActionFeedbackToast";
import { BatchCleanBar } from "../components/BatchCleanBar";
import {
  ContextActionMenu,
  type ContextMenuTarget,
} from "../components/ContextActionMenu";
import {
  DORMANT_DAY_PRESETS,
  DORMANT_ECOSYSTEM_OPTIONS,
  DormantProjectsView,
} from "../components/DormantProjectsView";
import {
  DUPLICATE_MIN_SIZE_PRESETS,
  DUPLICATE_RETENTION_POLICY_OPTIONS,
  DuplicatesView,
} from "../components/DuplicatesView";
import { ExportReportPopover } from "../components/ExportReportPopover";
import { LargeFilesView } from "../components/LargeFilesView";
import {
  NestedTreeTable,
  type ExpandedDirState,
  type NodeProfileState,
  type SortDirection,
  type TreeSortKey,
} from "../components/NestedTreeTable";
import {
  SoftwareUsageView,
  type SoftwarePlanLaunchParams,
} from "../components/SoftwareUsageView";
import { TreemapCanvas } from "../components/TreemapCanvas";
import { useRowActionController } from "../hooks/useRowActionController";
import { getDesktopBridge, normalizeCommandError } from "../services/bridge";
import {
  formatBytes,
  formatRuleCategoryLabel,
  formatTimestamp,
  RULE_CATEGORY_ORDER,
} from "../services/format";
import { isPathIgnoredBySet } from "../services/rowActions";
import type {
  BatchCleanMode,
  BatchCleanTargetInput,
  BreadcrumbItemDto,
  DormantProjectsReportDto,
  DuplicateDiscoveryReportDto,
  DuplicateRetentionPolicy,
  ExplorerChildrenResponse,
  ExplorerLaunchIntent,
  ExplorerMode,
  ExplorerRiskFilter,
  ExplorerRowDto,
  ExplorerViewMode,
  ExportReportFormat,
  ExportReportRequest,
  ExportReportResultDto,
  HomeOverviewDto,
  InspectorPlanLaunchRef,
  InspectorTargetRef,
  LargeFileExtensionGroup,
  LargeFileSortBy,
  LargeFilesResponse,
  OperationProgressEventDto,
  PathHashHex,
  PlanReceipt,
  ProjectEcosystem,
  QuarantineModePolicy,
  RuleCategory,
  SearchNodesResponse,
  SoftwareAggregationResponse,
  SoftwareSortBy,
  ThemeMode,
  TreemapResponse,
  TreemapTileDto,
} from "../types/ipc";

const DEFAULT_NOISE_THRESHOLD_BYTES = 1024 * 1024; // 1 MiB
const DEFAULT_LARGE_FILE_MIN_BYTES = 100 * 1024 * 1024; // 100 MiB
const DEFAULT_LARGE_FILE_LIMIT = 100;
const PAGE_LIMIT = 200;
const FLAT_PAGE_SIZE = 100;

interface LargeFileExtGroupChipDef {
  id: LargeFileExtensionGroup;
  label: string;
  hint: string;
}

const LARGE_FILE_EXT_CHIPS: LargeFileExtGroupChipDef[] = [
  { id: "all", label: "全部大文件", hint: "显示满足体积门槛的所有大文件" },
  {
    id: "virtual_disk",
    label: "虚拟盘",
    hint: ".vhdx / .vhd / .vmdk / .vdi / .qcow2",
  },
  {
    id: "ai_model",
    label: "AI 模型",
    hint: ".gguf / .safetensors / .ckpt / .pt / .pth / .bin / .onnx",
  },
  {
    id: "archive_installer",
    label: "压缩包与安装包",
    hint: ".iso / .zip / .7z / .rar / .tar / .gz / .exe / .msi / .msix / .appx",
  },
  {
    id: "media",
    label: "视频与素材",
    hint: ".mp4 / .mkv / .mov / .avi / .wmv / .flv / .psd / .prproj / .aep",
  },
  {
    id: "logs_dump",
    label: "日志与转储",
    hint: ".dmp / .log / .etl / .evtx",
  },
];

const LARGE_FILE_SIZE_OPTIONS: Array<{ bytes: number; label: string }> = [
  { bytes: 50 * 1024 * 1024, label: "≥ 50 MB" },
  { bytes: 100 * 1024 * 1024, label: "≥ 100 MB" },
  { bytes: 500 * 1024 * 1024, label: "≥ 500 MB" },
  { bytes: 1024 * 1024 * 1024, label: "≥ 1 GB" },
];

const FLAT_ACTIONABLE_RISK_FILTERS: ReadonlySet<ExplorerRiskFilter> = new Set([
  "safe",
  "command",
  "migrate",
]);

interface FlatRiskBannerMeta {
  label: string;
  columnTitle: string;
  toneClass: string;
  colorToken: string;
}

const FLAT_RISK_META: Record<"safe" | "command" | "migrate", FlatRiskBannerMeta> = {
  safe: {
    label: "可直清",
    columnTitle: "可直清目标与完整路径",
    toneClass: "tone-safe",
    colorToken: "var(--green)",
  },
  command: {
    label: "专用瘦身",
    columnTitle: "专用瘦身目标与完整路径",
    toneClass: "tone-command",
    colorToken: "var(--amber)",
  },
  migrate: {
    label: "建议搬家",
    columnTitle: "建议搬家目标与完整路径",
    toneClass: "tone-migrate",
    colorToken: "var(--orange)",
  },
};

interface RiskChipDef {
  id: ExplorerRiskFilter;
  label: string;
}

const RISK_CHIPS: RiskChipDef[] = [
  { id: "all", label: "全部目录" },
  { id: "safe", label: "可直清" },
  { id: "command", label: "专用瘦身" },
  { id: "migrate", label: "建议搬家" },
  { id: "forbidden", label: "核心禁删" },
  { id: "unknown", label: "未识别" },
  { id: "changed", label: "仅看正增量" },
];

function renderChipIcon(id: ExplorerRiskFilter) {
  const size = 12;
  switch (id) {
    case "all":
      return <Layers size={size} aria-hidden="true" />;
    case "safe":
      return <CheckCircle2 size={size} aria-hidden="true" />;
    case "command":
      return <Wrench size={size} aria-hidden="true" />;
    case "migrate":
      return <FolderOutput size={size} aria-hidden="true" />;
    case "forbidden":
      return <ShieldAlert size={size} aria-hidden="true" />;
    case "unknown":
      return <HelpCircle size={size} aria-hidden="true" />;
    case "changed":
      return <TrendingUp size={size} aria-hidden="true" />;
  }
}

export interface ExplorerPageProps {
  selectedVolume: string;
  overview: HomeOverviewDto | null;
  theme: ThemeMode;
  scanning: boolean;
  scanRevision: number;
  launchIntent: ExplorerLaunchIntent | null;
  onScanMft: () => void;
  onScanFallback: () => void;
  onQuickSnapshot: () => void;
  activeInspectedPathHash?: PathHashHex | null;
  remediatedPaths?: Set<string>;
  batchSelectedItems?: BatchCleanTargetInput[];
  batchSelectedHashes?: Set<PathHashHex>;
  batchCleanMode?: BatchCleanMode;
  quarantinePolicy?: QuarantineModePolicy;
  onInspectTarget?: (target: InspectorTargetRef) => void;
  onOpenSoftwarePlan?: (params: SoftwarePlanLaunchParams) => void;
  onOpenPlanLaunch?: (launch: InspectorPlanLaunchRef) => void;
  uninstallSessionsRefreshNonce?: number;
  onSoftwarePlanCompleted?: (receipt: PlanReceipt) => void;
  onToggleBatchItem?: (item: BatchCleanTargetInput) => void;
  onBatchSelectItems?: (items: BatchCleanTargetInput[]) => void;
  onBatchDeselectHashes?: (hashes: PathHashHex[]) => void;
  onClearBatchSelection?: () => void;
  onOpenBatchDryRun?: () => void;
  hasBlockingModalOpen?: boolean;
  onNotice?: (tone: "info" | "danger", message: string) => void;
  ignoredPathKeys?: ReadonlySet<string>;
  onOpenInExplorer?: (fullPath: string) => void;
  onCopyPath?: (fullPath: string) => void;
  onOpenContextMenu?: (
    e: ReactMouseEvent<HTMLElement>,
    target: Omit<ContextMenuTarget, "x" | "y">,
  ) => void;
}

export function ExplorerPage({
  selectedVolume,
  overview,
  theme,
  scanning,
  scanRevision,
  launchIntent,
  onScanMft,
  onScanFallback,
  onQuickSnapshot,
  activeInspectedPathHash,
  remediatedPaths,
  batchSelectedItems = [],
  batchSelectedHashes,
  batchCleanMode = "direct_delete",
  quarantinePolicy = "auto",
  onInspectTarget,
  onOpenSoftwarePlan,
  onOpenPlanLaunch,
  uninstallSessionsRefreshNonce = 0,
  onSoftwarePlanCompleted,
  onToggleBatchItem,
  onBatchSelectItems,
  onBatchDeselectHashes,
  onClearBatchSelection,
  onOpenBatchDryRun,
  hasBlockingModalOpen = false,
  onNotice,
  ignoredPathKeys: externalIgnoredPathKeys,
  onOpenInExplorer: externalOpenInExplorer,
  onCopyPath: externalCopyPath,
  onOpenContextMenu: externalOpenContextMenu,
}: ExplorerPageProps) {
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

  const snapshots = useMemo(() => overview?.snapshots ?? [], [overview?.snapshots]);
  const hasLiveScan = Boolean(
    overview?.summary &&
      overview.volume.toUpperCase() === selectedVolume.toUpperCase(),
  );

  const [viewMode, setViewMode] = useState<ExplorerViewMode>("stock");
  const [moreViewsOpen, setMoreViewsOpen] = useState(false);
  const moreViewsRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!moreViewsOpen) return;
    const onPointerDown = (e: MouseEvent) => {
      if (
        moreViewsRef.current &&
        !moreViewsRef.current.contains(e.target as Node)
      ) {
        setMoreViewsOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        setMoreViewsOpen(false);
      }
    };
    window.addEventListener("mousedown", onPointerDown);
    window.addEventListener("keydown", onKeyDown, true);
    return () => {
      window.removeEventListener("mousedown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown, true);
    };
  }, [moreViewsOpen]);
  const mode: ExplorerMode = viewMode === "diff" ? "diff" : "stock";
  const isSoftwareMode = viewMode === "software";
  const isLargeFilesMode = viewMode === "large_files";
  const isDormantMode = viewMode === "dormant";
  const isDuplicatesMode = viewMode === "duplicates";
  const isTreeOrDiffMode =
    !isSoftwareMode &&
    !isLargeFilesMode &&
    !isDormantMode &&
    !isDuplicatesMode;
  const [dormantMinDays, setDormantMinDays] = useState<number>(30);
  const [dormantEcosystems, setDormantEcosystems] = useState<ProjectEcosystem[]>(
    [],
  );
  const [dormantIncludeUnknown, setDormantIncludeUnknown] =
    useState<boolean>(true);
  const [duplicateMinBytes, setDuplicateMinBytes] = useState<number>(
    1024 * 1024,
  );
  const [duplicatePolicy, setDuplicatePolicy] =
    useState<DuplicateRetentionPolicy>("keep_oldest");
  const [duplicateScopeInput, setDuplicateScopeInput] = useState<string>("");
  const [duplicateCommittedScope, setDuplicateCommittedScope] =
    useState<string>("");
  const [duplicateData, setDuplicateData] =
    useState<DuplicateDiscoveryReportDto | null>(null);
  const [loadingDuplicates, setLoadingDuplicates] = useState(false);
  const [cancellingDuplicates, setCancellingDuplicates] = useState(false);
  const [duplicateProgress, setDuplicateProgress] =
    useState<OperationProgressEventDto | null>(null);
  const [duplicateRunNonce, setDuplicateRunNonce] = useState(0);
  const [riskFilter, setRiskFilter] = useState<ExplorerRiskFilter>("all");
  const [preferTreeOnRiskFilter, setPreferTreeOnRiskFilter] = useState(false);
  const [softwareCategory, setSoftwareCategory] = useState<RuleCategory | null>(
    null,
  );
  const [softwareSortBy, setSoftwareSortBy] =
    useState<SoftwareSortBy>("total_desc");
  const [includeSystemSoftware, setIncludeSystemSoftware] = useState(true);
  const [largeFileMinBytes, setLargeFileMinBytes] = useState<number>(
    DEFAULT_LARGE_FILE_MIN_BYTES,
  );
  const [largeFileExtGroup, setLargeFileExtGroup] =
    useState<LargeFileExtensionGroup>("all");
  const [largeFileLimit, setLargeFileLimit] = useState<number>(
    DEFAULT_LARGE_FILE_LIMIT,
  );
  const [largeFileSortBy, setLargeFileSortBy] =
    useState<LargeFileSortBy>("size_desc");
  const [loadingMoreFlat, setLoadingMoreFlat] = useState(false);
  const [baseSnapshotId, setBaseSnapshotId] = useState<string | null>(null);
  const [targetSnapshotId, setTargetSnapshotId] = useState<string | null>(null);
  const [noiseThresholdBytes, setNoiseThresholdBytes] = useState<number>(
    DEFAULT_NOISE_THRESHOLD_BYTES,
  );
  const [rootPathHash, setRootPathHash] = useState<PathHashHex | null>(null);

  const [searchInput, setSearchInput] = useState("");
  const [committedQuery, setCommittedQuery] = useState("");
  const [treemapCollapsed, setTreemapCollapsed] = useState(false);
  const [treemapHeight, setTreemapHeight] = useState(172);
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  // Ctrl+F focuses the Explorer path search box smoothly like a native desktop app,
  // while strictly yielding when any blocking modal dialog is currently open (Spec 06 §3.1).
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "f") {
        if (
          hasBlockingModalOpen ||
          (typeof document !== "undefined" &&
            document.querySelector('[aria-modal="true"]') !== null)
        ) {
          return;
        }
        e.preventDefault();
        searchInputRef.current?.focus();
        searchInputRef.current?.select();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [hasBlockingModalOpen]);

  const handleStartTreemapResize = useCallback(
    (e: React.MouseEvent<HTMLDivElement>) => {
      e.preventDefault();
      const startY = e.clientY;
      const startH = treemapHeight;
      const onMove = (ev: MouseEvent) => {
        const next = Math.max(96, Math.min(340, startH + (ev.clientY - startY)));
        setTreemapHeight(next);
      };
      const onUp = () => {
        window.removeEventListener("mousemove", onMove);
        window.removeEventListener("mouseup", onUp);
      };
      window.addEventListener("mousemove", onMove);
      window.addEventListener("mouseup", onUp);
    },
    [treemapHeight],
  );

  const [sortKey, setSortKey] = useState<TreeSortKey>("primary");
  const [sortDir, setSortDir] = useState<SortDirection>("desc");

  const [rootData, setRootData] = useState<ExplorerChildrenResponse | null>(null);
  const [treemapData, setTreemapData] = useState<TreemapResponse | null>(null);
  const [searchData, setSearchData] = useState<SearchNodesResponse | null>(null);
  const [softwareData, setSoftwareData] =
    useState<SoftwareAggregationResponse | null>(null);
  const [largeFilesData, setLargeFilesData] =
    useState<LargeFilesResponse | null>(null);
  const [dormantData, setDormantData] =
    useState<DormantProjectsReportDto | null>(null);
  const [loadingRoot, setLoadingRoot] = useState(false);
  const [loadingTreemap, setLoadingTreemap] = useState(false);
  const [loadingSoftware, setLoadingSoftware] = useState(false);
  const [loadingLargeFiles, setLoadingLargeFiles] = useState(false);
  const [loadingDormant, setLoadingDormant] = useState(false);
  const [errorState, setErrorState] = useState<{
    code: string;
    message: string;
  } | null>(null);
  const [loadMoreError, setLoadMoreError] = useState<string | null>(null);
  const [syncedVolume, setSyncedVolume] = useState<string>(selectedVolume);

  const [expandedDirs, setExpandedDirs] = useState<
    Record<PathHashHex, ExpandedDirState>
  >({});
  const expandedDirsRef = useRef<Record<PathHashHex, ExpandedDirState>>({});
  useEffect(() => {
    expandedDirsRef.current = expandedDirs;
  }, [expandedDirs]);
  const [selectedPathHash, setSelectedPathHash] = useState<PathHashHex | null>(
    null,
  );
  const [detailOpen, setDetailOpen] = useState(false);
  const [profileByHash, setProfileByHash] = useState<
    Record<PathHashHex, NodeProfileState>
  >({});
  const [reloadTick, setReloadTick] = useState(0);

  const reqIdRef = useRef(0);
  const profileReqByHashRef = useRef<Map<PathHashHex, number>>(new Map());
  const expandReqByHashRef = useRef<Map<PathHashHex, number>>(new Map());
  const loadingMoreReqByHashRef = useRef<Map<PathHashHex, number>>(new Map());
  const loadMoreSeqRef = useRef(0);
  const flatLoadMoreSeqRef = useRef(0);
  const appliedIntentNonceRef = useRef<number | null>(null);
  const loadedTreeKeyRef = useRef<string | null>(null);
  const loadedSnapshotKeyRef = useRef<string | null>(null);

  // Apply explicit launch intents coming from HomePage CTA buttons.
  useEffect(() => {
    if (!launchIntent) return;
    if (appliedIntentNonceRef.current === launchIntent.nonce) return;
    appliedIntentNonceRef.current = launchIntent.nonce;
    setViewMode(launchIntent.mode);
    const nextRisk =
      launchIntent.mode === "stock" && launchIntent.riskFilter === "changed"
        ? "all"
        : (launchIntent.riskFilter ?? "all");
    setRiskFilter(nextRisk);
    setPreferTreeOnRiskFilter(false);
    if (launchIntent.categoryFilter !== undefined) {
      setSoftwareCategory(launchIntent.categoryFilter);
    } else if (launchIntent.mode === "software") {
      setSoftwareCategory(null);
    }
    if (launchIntent.extensionGroup !== undefined) {
      setLargeFileExtGroup(launchIntent.extensionGroup);
    }
    if (launchIntent.scopePath !== undefined) {
      const nextScope = launchIntent.scopePath ?? "";
      setDuplicateScopeInput(nextScope);
      setDuplicateCommittedScope(nextScope);
    }
    if (launchIntent.baseSnapshotId !== undefined) {
      setBaseSnapshotId(launchIntent.baseSnapshotId);
    }
    setRootPathHash(launchIntent.rootPathHash ?? null);
    const intentQuery = launchIntent.query ?? "";
    setSearchInput(intentQuery);
    setCommittedQuery(intentQuery);
    setExpandedDirs({});
    setSelectedPathHash(null);
    setDetailOpen(false);
  }, [launchIntent]);

  const treemapReqIdRef = useRef(0);
  const softwareReqIdRef = useRef(0);
  const largeFilesReqIdRef = useRef(0);
  const dormantReqIdRef = useRef(0);
  const duplicateReqIdRef = useRef(0);
  const duplicateTaskIdRef = useRef<string | null>(null);

  // Reset per-volume navigation & caches when switching the single active volume.
  // REV-R1-057: Clear previous volume's tree/treemap/search immediately and update
  // `syncedVolume` only after reset state is queued so primary/treemap effects never
  // fire cross-volume requests mixing new `selectedVolume` with old `rootPathHash` or query.
  useEffect(() => {
    reqIdRef.current += 1;
    treemapReqIdRef.current += 1;
    softwareReqIdRef.current += 1;
    largeFilesReqIdRef.current += 1;
    dormantReqIdRef.current += 1;
    duplicateReqIdRef.current += 1;
    duplicateTaskIdRef.current = null;
    profileReqByHashRef.current.clear();
    expandReqByHashRef.current.clear();
    loadingMoreReqByHashRef.current.clear();
    setRootData(null);
    setTreemapData(null);
    setSearchData(null);
    setSoftwareData(null);
    setLargeFilesData(null);
    setDormantData(null);
    setDuplicateData(null);
    setLoadingDuplicates(false);
    setCancellingDuplicates(false);
    setDuplicateProgress(null);
    setDuplicateScopeInput("");
    setDuplicateCommittedScope("");
    setErrorState(null);
    setLoadMoreError(null);
    setRootPathHash(null);
    setPreferTreeOnRiskFilter(false);
    setSoftwareCategory(null);
    setExpandedDirs({});
    loadedTreeKeyRef.current = null;
    loadedSnapshotKeyRef.current = null;
    setSelectedPathHash(null);
    setDetailOpen(false);
    setProfileByHash({});
    setSearchInput("");
    setCommittedQuery("");
    setLoadingMoreFlat(false);
    flatLoadMoreSeqRef.current += 1;
    setTargetSnapshotId(null);
    setBaseSnapshotId(
      overview?.volume === selectedVolume
        ? (overview.active_base_snapshot_id ?? null)
        : null,
    );
    setSyncedVolume(selectedVolume);
  }, [selectedVolume]);

  // Keep baseline snapshot ID synchronized with available snapshots for the current volume.
  useEffect(() => {
    if (overview && overview.volume !== selectedVolume) {
      return;
    }
    if (snapshots.length === 0) {
      setBaseSnapshotId(null);
      setTargetSnapshotId(null);
      return;
    }
    setBaseSnapshotId((prev) => {
      if (prev && snapshots.some((s) => s.id === prev)) {
        return prev;
      }
      return overview?.active_base_snapshot_id ?? snapshots[0]?.id ?? null;
    });
    setTargetSnapshotId((prev) => {
      if (prev && snapshots.some((s) => s.id === prev)) {
        return prev;
      }
      return null;
    });
  }, [overview, selectedVolume, snapshots]);

  // Debounce path search typing smoothly (180ms).
  useEffect(() => {
    const trimmed = searchInput.trim();
    if (trimmed === committedQuery) return;
    const timer = window.setTimeout(() => {
      setCommittedQuery(trimmed);
    }, 180);
    return () => window.clearTimeout(timer);
  }, [committedQuery, searchInput]);

  const effectiveBaseSnapshotId = useMemo(() => {
    if (overview && overview.volume !== selectedVolume) {
      return null;
    }
    if (baseSnapshotId && snapshots.some((s) => s.id === baseSnapshotId)) {
      return baseSnapshotId;
    }
    return overview?.active_base_snapshot_id ?? snapshots[0]?.id ?? null;
  }, [baseSnapshotId, overview, selectedVolume, snapshots]);

  // Never allow Diff target snapshot to equal the active base snapshot (would silently diff S1 vs S1
  // while the filtered <select> visually falls back to the first option "当前实时扫描").
  const effectiveTargetSnapshotId =
    targetSnapshotId && targetSnapshotId !== effectiveBaseSnapshotId
      ? targetSnapshotId
      : null;

  useEffect(() => {
    if (
      targetSnapshotId &&
      effectiveBaseSnapshotId &&
      targetSnapshotId === effectiveBaseSnapshotId
    ) {
      setTargetSnapshotId(null);
    }
  }, [effectiveBaseSnapshotId, targetSnapshotId]);

  const isSearchMode = committedQuery.length > 0;
  const isActionableRiskFilter = FLAT_ACTIONABLE_RISK_FILTERS.has(riskFilter);
  const isFlatRiskMode =
    !isSearchMode && isActionableRiskFilter && !preferTreeOnRiskFilter;
  const isFlatListMode = isSearchMode || isFlatRiskMode;

  // Primary data loader: fetches flat matched targets when searching or viewing an actionable
  // risk tab (可直清 / 专用瘦身 / 建议搬家), or lazy nested tree children otherwise.
  // Decoupled from `treemapCollapsed` so collapsing/expanding Treemap never re-fetches children
  // or resets expanded tree directories.
  // Also preserves `expandedDirs` across temporary searches / flat risk views so returning to
  // the directory tree restores the user's expanded hierarchy cleanly.
  useEffect(() => {
    // REV-R1-057: Wait until volume-switch reset has committed before fetching.
    if (syncedVolume !== selectedVolume || !isTreeOrDiffMode) {
      return;
    }

    const reqId = ++reqIdRef.current;
    const bridge = getDesktopBridge();

    setErrorState(null);
    setLoadMoreError(null);

    if (isFlatListMode) {
      // Clear stale flat results before switching query/risk/mode so switching e.g. 可直清 -> 专用瘦身
      // never flashes rows from the previous risk tab while the new flat query is in flight.
      setSearchData(null);
      setLoadingMoreFlat(false);
      flatLoadMoreSeqRef.current += 1;
      // Keep `expandedDirs` intact while viewing flat results so returning to tree restores
      // the user's previously expanded directory hierarchy cleanly.
      setLoadingRoot(true);
      bridge
        .searchExplorerNodes({
          volume: selectedVolume,
          mode,
          query: isSearchMode ? committedQuery : "",
          risk_filter: riskFilter,
          base_snapshot_id: effectiveBaseSnapshotId,
          target_snapshot_id: mode === "diff" ? effectiveTargetSnapshotId : null,
          offset: 0,
          limit: FLAT_PAGE_SIZE,
        })
        .then((res) => {
          if (reqIdRef.current !== reqId) return;
          setSearchData(res);
          setErrorState(null);
        })
        .catch((err: unknown) => {
          if (reqIdRef.current !== reqId) return;
          const norm = normalizeCommandError(err);
          setSearchData(null);
          setErrorState({ code: norm.code, message: norm.message });
        })
        .finally(() => {
          if (reqIdRef.current === reqId) {
            setLoadingRoot(false);
          }
        });
      return;
    }

    setSearchData(null);

    const treeContextKey = [
      selectedVolume,
      mode,
      riskFilter,
      rootPathHash ?? "",
      scanRevision,
      reloadTick,
    ].join("|");
    const snapshotKey = [
      effectiveBaseSnapshotId ?? "",
      mode === "diff" ? (effectiveTargetSnapshotId ?? "") : "",
      mode === "diff" ? noiseThresholdBytes : "",
    ].join("|");

    // Returning from search without changing tree context or Diff parameters: restore the
    // existing tree & expanded directories immediately without collapsing or re-fetching.
    if (
      loadedTreeKeyRef.current === treeContextKey &&
      loadedSnapshotKeyRef.current === snapshotKey &&
      rootData !== null
    ) {
      setLoadingRoot(false);
      return;
    }

    const sameTreeContext = loadedTreeKeyRef.current === treeContextKey;
    const prevExpandedHashes = sameTreeContext
      ? Object.keys(expandedDirsRef.current)
      : [];

    expandReqByHashRef.current.clear();
    loadingMoreReqByHashRef.current.clear();
    if (!sameTreeContext) {
      setExpandedDirs({});
    }

    setLoadingRoot(true);

    bridge
      .getExplorerChildren({
        volume: selectedVolume,
        mode,
        parent_path_hash: rootPathHash,
        base_snapshot_id: effectiveBaseSnapshotId,
        target_snapshot_id: mode === "diff" ? effectiveTargetSnapshotId : null,
        risk_filter: riskFilter,
        query: null,
        noise_threshold_bytes: mode === "diff" ? noiseThresholdBytes : null,
        offset: 0,
        limit: PAGE_LIMIT,
      })
      .then((childrenResp) => {
        if (reqIdRef.current !== reqId) return;
        loadedTreeKeyRef.current = treeContextKey;
        loadedSnapshotKeyRef.current = snapshotKey;
        setRootData(childrenResp);
        setErrorState(null);

        // When only Diff snapshot baseline/target or noise threshold changed, refresh already
        // expanded directories in place so the tree doesn't abruptly collapse back to root.
        if (sameTreeContext && prevExpandedHashes.length > 0) {
          for (const parentHash of prevExpandedHashes) {
            const expReqId = (expandReqByHashRef.current.get(parentHash) ?? 0) + 1;
            expandReqByHashRef.current.set(parentHash, expReqId);
            void bridge
              .getExplorerChildren({
                volume: selectedVolume,
                mode,
                parent_path_hash: parentHash,
                base_snapshot_id: effectiveBaseSnapshotId,
                target_snapshot_id: mode === "diff" ? effectiveTargetSnapshotId : null,
                risk_filter: riskFilter,
                query: null,
                noise_threshold_bytes: mode === "diff" ? noiseThresholdBytes : null,
                offset: 0,
                limit: PAGE_LIMIT,
              })
              .then((subResp) => {
                if (
                  reqIdRef.current !== reqId ||
                  expandReqByHashRef.current.get(parentHash) !== expReqId
                ) {
                  return;
                }
                setExpandedDirs((prev) => ({
                  ...prev,
                  [parentHash]: {
                    items: subResp.items,
                    totalChildren: subResp.total_children,
                    loading: false,
                    error: null,
                  },
                }));
              })
              .catch(() => {
                if (
                  reqIdRef.current !== reqId ||
                  expandReqByHashRef.current.get(parentHash) !== expReqId
                ) {
                  return;
                }
                // Drop expanded branch cleanly if the directory has no Diff changes in the new pair.
                setExpandedDirs((prev) => {
                  const next = { ...prev };
                  delete next[parentHash];
                  return next;
                });
              });
          }
        }
      })
      .catch((err: unknown) => {
        if (reqIdRef.current !== reqId) return;
        const norm = normalizeCommandError(err);
        // If a drilled-down directory does not exist in Diff mode, automatically reset to root.
        if (norm.code === "node_not_found" && rootPathHash !== null) {
          setRootPathHash(null);
          return;
        }
        loadedTreeKeyRef.current = null;
        loadedSnapshotKeyRef.current = null;
        setRootData(null);
        setTreemapData(null);
        setErrorState({ code: norm.code, message: norm.message });
      })
      .finally(() => {
        if (reqIdRef.current === reqId) {
          setLoadingRoot(false);
        }
      });
  }, [
    committedQuery,
    effectiveBaseSnapshotId,
    effectiveTargetSnapshotId,
    isFlatListMode,
    isFlatRiskMode,
    isSearchMode,
    isTreeOrDiffMode,
    mode,
    noiseThresholdBytes,
    reloadTick,
    riskFilter,
    rootPathHash,
    scanRevision,
    selectedVolume,
    syncedVolume,
  ]);

  // Independent Treemap loader: only fetches when Treemap is expanded and not in flat/software/large-files mode.
  useEffect(() => {
    // REV-R1-057: Wait until volume-switch reset has committed before fetching.
    if (syncedVolume !== selectedVolume || !isTreeOrDiffMode) {
      return;
    }

    const tmReqId = ++treemapReqIdRef.current;
    if (isFlatListMode || treemapCollapsed) {
      setLoadingTreemap(false);
      return;
    }

    setLoadingTreemap(true);
    getDesktopBridge()
      .getTreemapTiles({
        volume: selectedVolume,
        mode,
        root_path_hash: rootPathHash,
        base_snapshot_id: effectiveBaseSnapshotId,
        target_snapshot_id: mode === "diff" ? effectiveTargetSnapshotId : null,
        max_tiles: 24,
        risk_filter: riskFilter,
        noise_threshold_bytes: mode === "diff" ? noiseThresholdBytes : null,
      })
      .then((tmResp) => {
        if (treemapReqIdRef.current !== tmReqId) return;
        setTreemapData(tmResp);
      })
      .catch(() => {
        if (treemapReqIdRef.current !== tmReqId) return;
        setTreemapData(null);
      })
      .finally(() => {
        if (treemapReqIdRef.current === tmReqId) {
          setLoadingTreemap(false);
        }
      });
  }, [
    effectiveBaseSnapshotId,
    effectiveTargetSnapshotId,
    isFlatListMode,
    isTreeOrDiffMode,
    mode,
    noiseThresholdBytes,
    reloadTick,
    riskFilter,
    rootPathHash,
    scanRevision,
    selectedVolume,
    syncedVolume,
    treemapCollapsed,
  ]);

  // Independent Software Aggregation loader (E1.6): fetches deduplicated per-software usage
  // only while `viewMode === "software"` (normal privilege, zero UAC).
  useEffect(() => {
    if (syncedVolume !== selectedVolume || !isSoftwareMode) {
      return;
    }

    const swReqId = ++softwareReqIdRef.current;
    setLoadingSoftware(true);
    setErrorState(null);
    setLoadMoreError(null);

    getDesktopBridge()
      .getSoftwareAggregation({
        volume: selectedVolume,
        category: softwareCategory,
        query: committedQuery.length > 0 ? committedQuery : null,
        sort_by: softwareSortBy,
        include_system: includeSystemSoftware,
        min_total_bytes: DEFAULT_NOISE_THRESHOLD_BYTES,
      })
      .then((resp) => {
        if (softwareReqIdRef.current !== swReqId) return;
        setSoftwareData(resp);
        setErrorState(null);
      })
      .catch((err: unknown) => {
        if (softwareReqIdRef.current !== swReqId) return;
        const norm = normalizeCommandError(err);
        setSoftwareData(null);
        setErrorState({ code: norm.code, message: norm.message });
      })
      .finally(() => {
        if (softwareReqIdRef.current === swReqId) {
          setLoadingSoftware(false);
        }
      });
  }, [
    committedQuery,
    includeSystemSoftware,
    isSoftwareMode,
    reloadTick,
    scanRevision,
    selectedVolume,
    softwareCategory,
    softwareSortBy,
    syncedVolume,
  ]);

  // Independent Large Files Top N loader (E2.3): fetches single-pass min-heap Top N large files
  // only while `viewMode === "large_files"` (normal privilege, zero UAC).
  useEffect(() => {
    if (syncedVolume !== selectedVolume || !isLargeFilesMode) {
      return;
    }

    const bridge = getDesktopBridge();
    if (typeof bridge.getLargeFiles !== "function") {
      setLargeFilesData(null);
      setLoadingLargeFiles(false);
      return;
    }

    const lfReqId = ++largeFilesReqIdRef.current;
    setLoadingLargeFiles(true);
    setErrorState(null);
    setLoadMoreError(null);

    bridge
      .getLargeFiles({
        volume: selectedVolume,
        min_bytes: largeFileMinBytes,
        extension_group: largeFileExtGroup,
        extensions: null,
        query: committedQuery.length > 0 ? committedQuery : null,
        limit: largeFileLimit,
        sort_by: largeFileSortBy,
      })
      .then((resp) => {
        if (largeFilesReqIdRef.current !== lfReqId) return;
        setLargeFilesData(resp);
        setErrorState(null);
      })
      .catch((err: unknown) => {
        if (largeFilesReqIdRef.current !== lfReqId) return;
        const norm = normalizeCommandError(err);
        setLargeFilesData(null);
        setErrorState({ code: norm.code, message: norm.message });
      })
      .finally(() => {
        if (largeFilesReqIdRef.current === lfReqId) {
          setLoadingLargeFiles(false);
        }
      });
  }, [
    committedQuery,
    isLargeFilesMode,
    largeFileExtGroup,
    largeFileLimit,
    largeFileMinBytes,
    largeFileSortBy,
    reloadTick,
    scanRevision,
    selectedVolume,
    syncedVolume,
  ]);

  // Independent Dormant Project Build-Artifacts loader (E4.5b / Spec 08 §4 & §7.2):
  // runs strictly over the already-scanned in-memory tree of `selectedVolume` (zero secondary scan, zero UAC).
  const dormantEcosystemsKey = useMemo(
    () => dormantEcosystems.join(","),
    [dormantEcosystems],
  );
  useEffect(() => {
    if (syncedVolume !== selectedVolume || !isDormantMode) {
      return;
    }

    const bridge = getDesktopBridge();
    if (typeof bridge.discoverDormantProjects !== "function") {
      setDormantData(null);
      setLoadingDormant(false);
      return;
    }

    const dmReqId = ++dormantReqIdRef.current;
    setLoadingDormant(true);
    setErrorState(null);
    setLoadMoreError(null);

    bridge
      .discoverDormantProjects({
        volume: selectedVolume,
        min_dormant_days: dormantMinDays,
        ecosystems: dormantEcosystems.length > 0 ? dormantEcosystems : null,
        include_unknown_activity: dormantIncludeUnknown,
      })
      .then((resp) => {
        if (dormantReqIdRef.current !== dmReqId) return;
        setDormantData(resp);
        setErrorState(null);
      })
      .catch((err: unknown) => {
        if (dormantReqIdRef.current !== dmReqId) return;
        const norm = normalizeCommandError(err);
        setDormantData(null);
        setErrorState({ code: norm.code, message: norm.message });
      })
      .finally(() => {
        if (dormantReqIdRef.current === dmReqId) {
          setLoadingDormant(false);
        }
      });
  }, [
    dormantEcosystems,
    dormantEcosystemsKey,
    dormantIncludeUnknown,
    dormantMinDays,
    isDormantMode,
    reloadTick,
    scanRevision,
    selectedVolume,
    syncedVolume,
  ]);

  // Independent Duplicate Files Discovery loader (E6.7a / Spec 10 §5 & §9.2):
  // three-stage pipeline (0ms size bucket + hardlink dedup -> xxh3 -> SHA-256) with streaming progress & cancel.
  useEffect(() => {
    if (syncedVolume !== selectedVolume || !isDuplicatesMode) {
      return;
    }

    const bridge = getDesktopBridge();
    if (typeof bridge.discoverDuplicateFiles !== "function") {
      setDuplicateData(null);
      setLoadingDuplicates(false);
      return;
    }

    const dupReqId = ++duplicateReqIdRef.current;
    const taskId = `dup-discover-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
    duplicateTaskIdRef.current = taskId;
    setLoadingDuplicates(true);
    setCancellingDuplicates(false);
    setDuplicateProgress(null);
    setErrorState(null);
    setLoadMoreError(null);

    let unlisten: (() => void) | null = null;
    let disposed = false;

    const run = async () => {
      try {
        if (typeof bridge.subscribeOperationProgress === "function") {
          unlisten = await bridge.subscribeOperationProgress((evt) => {
            if (!disposed && evt.task_id === taskId) {
              setDuplicateProgress(evt);
            }
          });
        }
        const trimmedScope = duplicateCommittedScope.trim();
        const resp = await bridge.discoverDuplicateFiles!({
          volume: selectedVolume,
          scope_path: trimmedScope.length > 0 ? trimmedScope : null,
          min_file_bytes: duplicateMinBytes,
          retention_policy: duplicatePolicy,
          task_id: taskId,
        });
        if (duplicateReqIdRef.current !== dupReqId) return;
        setDuplicateData(resp);
        setErrorState(null);
      } catch (err: unknown) {
        if (duplicateReqIdRef.current !== dupReqId) return;
        const norm = normalizeCommandError(err);
        if (norm.code === "operation_cancelled" || norm.code === "cancelled") {
          setErrorState(null);
        } else {
          setDuplicateData(null);
          setErrorState({ code: norm.code, message: norm.message });
        }
      } finally {
        unlisten?.();
        if (duplicateReqIdRef.current === dupReqId) {
          duplicateTaskIdRef.current = null;
          setLoadingDuplicates(false);
          setCancellingDuplicates(false);
          setDuplicateProgress(null);
        }
      }
    };

    void run();
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [
    duplicateCommittedScope,
    duplicateMinBytes,
    duplicatePolicy,
    duplicateRunNonce,
    isDuplicatesMode,
    reloadTick,
    scanRevision,
    selectedVolume,
    syncedVolume,
  ]);

  const handleCancelDuplicateDiscovery = useCallback(async () => {
    const taskId = duplicateTaskIdRef.current;
    const bridge = getDesktopBridge();
    if (!taskId || typeof bridge.cancelOperation !== "function") return;
    setCancellingDuplicates(true);
    try {
      await bridge.cancelOperation(taskId);
    } catch {
      // Ignore cancel race if task already finished.
    }
  }, []);

  const handlePickDuplicateScopeFolder = useCallback(async () => {
    const bridge = getDesktopBridge();
    if (typeof bridge.pickFolder !== "function") return;
    try {
      const picked = await bridge.pickFolder(
        `选择 ${selectedVolume}\\ 下要扫描重复文件的目录`,
        duplicateScopeInput.trim() || `${selectedVolume}\\`,
      );
      if (picked && picked.trim().length > 0) {
        const clean = picked.trim();
        setDuplicateScopeInput(clean);
        setDuplicateCommittedScope(clean);
      }
    } catch {
      // User dismissed picker or picker unavailable.
    }
  }, [duplicateScopeInput, selectedVolume]);

  const handleResetDuplicateFilters = useCallback(() => {
    setDuplicateMinBytes(1024 * 1024);
    setDuplicatePolicy("keep_oldest");
    setDuplicateScopeInput("");
    setDuplicateCommittedScope("");
    setSearchInput("");
    setCommittedQuery("");
  }, []);

  const handleRequestProfile = useCallback(
    (row: ExplorerRowDto, probeAuthenticode: boolean) => {
      if (!row.is_dir) return;
      const reqId = (profileReqByHashRef.current.get(row.path_hash) ?? 0) + 1;
      profileReqByHashRef.current.set(row.path_hash, reqId);
      setProfileByHash((prev) => ({
        ...prev,
        [row.path_hash]: {
          loading: true,
          data: prev[row.path_hash]?.data ?? null,
          error: null,
        },
      }));
      void getDesktopBridge()
        .getNodeProfile({
          volume: selectedVolume,
          path_hash: row.path_hash,
          probe_authenticode: probeAuthenticode,
        })
        .then((profile) => {
          if (profileReqByHashRef.current.get(row.path_hash) !== reqId) return;
          setProfileByHash((prev) => ({
            ...prev,
            [row.path_hash]: { loading: false, data: profile, error: null },
          }));
        })
        .catch((err: unknown) => {
          if (profileReqByHashRef.current.get(row.path_hash) !== reqId) return;
          const norm = normalizeCommandError(err);
          setProfileByHash((prev) => ({
            ...prev,
            [row.path_hash]: {
              loading: false,
              data: null,
              error: norm.message,
            },
          }));
        });
    },
    [selectedVolume],
  );

  const handleToggleExpand = useCallback(
    (row: ExplorerRowDto) => {
      if (!row.is_dir || !row.has_children) return;
      const shouldFetch = !expandedDirs[row.path_hash];
      const epoch = reqIdRef.current;
      const expandReqId =
        (expandReqByHashRef.current.get(row.path_hash) ?? 0) + 1;
      expandReqByHashRef.current.set(row.path_hash, expandReqId);
      loadingMoreReqByHashRef.current.delete(row.path_hash);

      setExpandedDirs((prev) => {
        if (prev[row.path_hash]) {
          const next = { ...prev };
          delete next[row.path_hash];
          return next;
        }
        return {
          ...prev,
          [row.path_hash]: {
            items: [],
            totalChildren: 0,
            loading: true,
            error: null,
          },
        };
      });

      // Only fetch if we are expanding (not collapsing), and discard stale responses if
      // mode/filter/volume/root changed OR the same directory was collapsed/re-expanded.
      if (shouldFetch) {
        void getDesktopBridge()
          .getExplorerChildren({
            volume: selectedVolume,
            mode,
            parent_path_hash: row.path_hash,
            base_snapshot_id: effectiveBaseSnapshotId,
            target_snapshot_id: mode === "diff" ? effectiveTargetSnapshotId : null,
            risk_filter: riskFilter,
            query: null,
            noise_threshold_bytes: mode === "diff" ? noiseThresholdBytes : null,
            offset: 0,
            limit: PAGE_LIMIT,
          })
          .then((resp) => {
            if (
              reqIdRef.current !== epoch ||
              expandReqByHashRef.current.get(row.path_hash) !== expandReqId
            ) {
              return;
            }
            setExpandedDirs((prev) => {
              if (!prev[row.path_hash]) return prev;
              return {
                ...prev,
                [row.path_hash]: {
                  items: resp.items,
                  totalChildren: resp.total_children,
                  loading: false,
                  error: null,
                },
              };
            });
          })
          .catch((err: unknown) => {
            if (
              reqIdRef.current !== epoch ||
              expandReqByHashRef.current.get(row.path_hash) !== expandReqId
            ) {
              return;
            }
            const norm = normalizeCommandError(err);
            setExpandedDirs((prev) => {
              if (!prev[row.path_hash]) return prev;
              return {
                ...prev,
                [row.path_hash]: {
                  items: [],
                  totalChildren: 0,
                  loading: false,
                  error: norm.message,
                },
              };
            });
          });
      }
    },
    [
      effectiveBaseSnapshotId,
      expandedDirs,
      mode,
      noiseThresholdBytes,
      riskFilter,
      selectedVolume,
      effectiveTargetSnapshotId,
    ],
  );

  const handleLoadMore = useCallback(
    (parentHash: PathHashHex) => {
      if (syncedVolume !== selectedVolume) return;
      if (loadingMoreReqByHashRef.current.has(parentHash)) return;
      const loadToken = ++loadMoreSeqRef.current;
      loadingMoreReqByHashRef.current.set(parentHash, loadToken);
      const epoch = reqIdRef.current;
      const isRootParent = rootData?.parent_path_hash === parentHash;
      const expandEpoch = isRootParent
        ? null
        : (expandReqByHashRef.current.get(parentHash) ?? 0);
      const currentOffset = isRootParent
        ? (rootData?.items.length ?? 0)
        : (expandedDirs[parentHash]?.items.length ?? 0);
      setLoadMoreError(null);

      void getDesktopBridge()
        .getExplorerChildren({
          volume: selectedVolume,
          mode,
          parent_path_hash: parentHash,
          base_snapshot_id: effectiveBaseSnapshotId,
          target_snapshot_id: mode === "diff" ? effectiveTargetSnapshotId : null,
          risk_filter: riskFilter,
          query: null,
          noise_threshold_bytes: mode === "diff" ? noiseThresholdBytes : null,
          offset: currentOffset,
          limit: PAGE_LIMIT,
        })
        .then((resp) => {
          if (
            reqIdRef.current !== epoch ||
            loadingMoreReqByHashRef.current.get(parentHash) !== loadToken
          ) {
            return;
          }
          if (
            !isRootParent &&
            expandReqByHashRef.current.get(parentHash) !== expandEpoch
          ) {
            return;
          }
          const appendUnique = (
            existing: ExplorerRowDto[],
            incoming: ExplorerRowDto[],
          ): ExplorerRowDto[] => {
            const seen = new Set(existing.map((it) => it.path_hash));
            const uniqueIncoming = incoming.filter((it) => {
              if (seen.has(it.path_hash)) return false;
              seen.add(it.path_hash);
              return true;
            });
            return uniqueIncoming.length > 0
              ? [...existing, ...uniqueIncoming]
              : existing;
          };
          if (isRootParent) {
            setRootData((prev) =>
              prev && prev.parent_path_hash === parentHash
                ? {
                    ...prev,
                    items: appendUnique(prev.items, resp.items),
                    total_children: resp.total_children,
                  }
                : prev,
            );
          } else {
            setExpandedDirs((prev) => {
              const cur = prev[parentHash];
              if (!cur) return prev;
              return {
                ...prev,
                [parentHash]: {
                  ...cur,
                  items: appendUnique(cur.items, resp.items),
                  totalChildren: resp.total_children,
                },
              };
            });
          }
        })
        .catch((err: unknown) => {
          if (
            reqIdRef.current !== epoch ||
            loadingMoreReqByHashRef.current.get(parentHash) !== loadToken
          ) {
            return;
          }
          if (
            !isRootParent &&
            expandReqByHashRef.current.get(parentHash) !== expandEpoch
          ) {
            return;
          }
          const norm = normalizeCommandError(err);
          setLoadMoreError(norm.message || "加载更多目录节点失败");
        })
        .finally(() => {
          if (loadingMoreReqByHashRef.current.get(parentHash) === loadToken) {
            loadingMoreReqByHashRef.current.delete(parentHash);
          }
        });
    },
    [
      effectiveBaseSnapshotId,
      expandedDirs,
      mode,
      noiseThresholdBytes,
      riskFilter,
      rootData,
      selectedVolume,
      syncedVolume,
      effectiveTargetSnapshotId,
    ],
  );

  const handleSelectRow = useCallback(
    (row: ExplorerRowDto, toggleDetail = true) => {
      if (onInspectTarget) {
        setSelectedPathHash(row.path_hash);
        if (toggleDetail) {
          onInspectTarget({
            volume: selectedVolume,
            path_hash: row.path_hash,
            full_path: row.full_path,
            display_name: row.identity ?? row.name,
            delta_bytes: row.delta_bytes ?? null,
            allocated_bytes: row.allocated_bytes,
            is_dir: row.is_dir,
          });
        }
        return;
      }

      const same = selectedPathHash === row.path_hash;
      setSelectedPathHash(row.path_hash);
      const nextDetailOpen = toggleDetail ? !(same && detailOpen) : detailOpen;
      setDetailOpen(nextDetailOpen);
      if (
        nextDetailOpen &&
        row.is_dir &&
        hasLiveScan &&
        !profileByHash[row.path_hash]?.data &&
        !profileByHash[row.path_hash]?.loading
      ) {
        handleRequestProfile(row, true);
      }
    },
    [
      detailOpen,
      handleRequestProfile,
      hasLiveScan,
      onInspectTarget,
      profileByHash,
      selectedPathHash,
      selectedVolume,
    ],
  );

  const handleSelectTreemapTile = useCallback(
    (tile: TreemapTileDto) => {
      if (!tile.path_hash) return;
      const hash = tile.path_hash;
      setSelectedPathHash(hash);

      if (onInspectTarget) {
        onInspectTarget({
          volume: selectedVolume,
          path_hash: hash,
          full_path: tile.full_path,
          display_name: tile.identity ?? tile.name,
          delta_bytes: tile.delta_bytes ?? null,
          allocated_bytes: tile.allocated_bytes,
          is_dir: tile.is_dir,
        });
        return;
      }

      setDetailOpen(true);

      const matchingRow = rootData?.items.find((r) => r.path_hash === hash);
      if (
        matchingRow &&
        matchingRow.is_dir &&
        hasLiveScan &&
        !profileByHash[hash]?.data &&
        !profileByHash[hash]?.loading
      ) {
        handleRequestProfile(matchingRow, true);
      }
    },
    [
      handleRequestProfile,
      hasLiveScan,
      onInspectTarget,
      profileByHash,
      rootData,
      selectedVolume,
    ],
  );

  const handleDrillDown = useCallback((pathHash: PathHashHex) => {
    setRootPathHash(pathHash);
    setSelectedPathHash(null);
    setDetailOpen(false);
  }, []);

  const handleDrillDownFromRow = useCallback(
    (row: ExplorerRowDto) => {
      if (isSearchMode) {
        setSearchInput("");
        setCommittedQuery("");
      }
      if (isFlatRiskMode) {
        // Drilling into a specific matched target inspects its full contents rather than an empty filtered subtree.
        setRiskFilter("all");
        setPreferTreeOnRiskFilter(false);
      }
      handleDrillDown(row.path_hash);
    },
    [handleDrillDown, isFlatRiskMode, isSearchMode],
  );

  const handleSelectRiskFilter = useCallback((next: ExplorerRiskFilter) => {
    setRiskFilter(next);
    setPreferTreeOnRiskFilter(false);
  }, []);

  const handleChangeSort = useCallback(
    (nextKey: TreeSortKey) => {
      if (sortKey === nextKey) {
        setSortDir((prev) => (prev === "desc" ? "asc" : "desc"));
      } else {
        setSortKey(nextKey);
        setSortDir(nextKey === "name" ? "asc" : "desc");
      }
    },
    [sortKey],
  );

  const handleSwitchMode = useCallback((nextMode: ExplorerViewMode) => {
    setViewMode(nextMode);
    setSearchInput("");
    setCommittedQuery("");
    if (nextMode === "stock") {
      setRiskFilter((prev) => (prev === "changed" ? "all" : prev));
    }
    setSelectedPathHash(null);
    setDetailOpen(false);
    setSortKey("primary");
    setSortDir("desc");
  }, []);

  const handleResetSoftwareFilters = useCallback(() => {
    setSoftwareCategory(null);
    setSearchInput("");
    setCommittedQuery("");
    setIncludeSystemSoftware(true);
    setSoftwareSortBy("total_desc");
  }, []);

  const handleResetLargeFileFilters = useCallback(() => {
    setLargeFileExtGroup("all");
    setLargeFileMinBytes(DEFAULT_LARGE_FILE_MIN_BYTES);
    setLargeFileLimit(DEFAULT_LARGE_FILE_LIMIT);
    setLargeFileSortBy("size_desc");
    setSearchInput("");
    setCommittedQuery("");
  }, []);

  const handleToggleDormantEcosystem = useCallback((eco: ProjectEcosystem) => {
    setDormantEcosystems((prev) =>
      prev.includes(eco) ? prev.filter((e) => e !== eco) : [...prev, eco],
    );
  }, []);

  const handleResetDormantFilters = useCallback(() => {
    setDormantMinDays(30);
    setDormantEcosystems([]);
    setDormantIncludeUnknown(true);
    setSearchInput("");
    setCommittedQuery("");
  }, []);

  const safeRootData =
    rootData && rootData.volume.toUpperCase() === selectedVolume.toUpperCase()
      ? rootData
      : null;
  const safeTreemapData =
    treemapData &&
    treemapData.volume.toUpperCase() === selectedVolume.toUpperCase()
      ? treemapData
      : null;
  const safeSearchData =
    searchData &&
    searchData.volume.toUpperCase() === selectedVolume.toUpperCase()
      ? searchData
      : null;
  const safeSoftwareData =
    softwareData &&
    softwareData.volume.toUpperCase() === selectedVolume.toUpperCase()
      ? softwareData
      : null;
  const safeLargeFilesData =
    largeFilesData &&
    largeFilesData.volume.toUpperCase() === selectedVolume.toUpperCase()
      ? largeFilesData
      : null;
  const safeDormantData =
    dormantData &&
    dormantData.volume.toUpperCase() === selectedVolume.toUpperCase()
      ? dormantData
      : null;
  const safeDuplicateData =
    duplicateData &&
    duplicateData.volume.toUpperCase() === selectedVolume.toUpperCase()
      ? duplicateData
      : null;

  const softwareSummaryByCategory = useMemo(() => {
    const map = new Map<RuleCategory, { count: number; totalBytes: number; safeBytes: number; migrateBytes: number }>();
    for (const s of safeSoftwareData?.category_summaries ?? []) {
      map.set(s.category, {
        count: s.software_count,
        totalBytes: s.total_bytes,
        safeBytes: s.safe_bytes,
        migrateBytes: s.migrate_bytes,
      });
    }
    return map;
  }, [safeSoftwareData]);

  const totalEligibleSoftwareCount = useMemo(() => {
    const summaries = safeSoftwareData?.category_summaries ?? [];
    if (summaries.length === 0) {
      return safeSoftwareData?.total_software_count ?? 0;
    }
    return summaries.reduce((acc, s) => acc + s.software_count, 0);
  }, [safeSoftwareData]);

  const breadcrumbs: BreadcrumbItemDto[] = useMemo(() => {
    if (safeRootData && safeRootData.breadcrumbs.length > 0) {
      return safeRootData.breadcrumbs;
    }
    if (safeTreemapData && safeTreemapData.breadcrumbs.length > 0) {
      return safeTreemapData.breadcrumbs;
    }
    return [
      {
        path_hash: "0000000000000000",
        name: `${selectedVolume}\\`,
        full_path: `${selectedVolume}\\`,
      },
    ];
  }, [safeRootData, safeTreemapData, selectedVolume]);

  const activeItems = isFlatListMode
    ? (safeSearchData?.items ?? [])
    : (safeRootData?.items ?? []);
  const activeTotal = isFlatListMode
    ? (safeSearchData?.total_matched ?? 0)
    : (safeRootData?.total_children ?? 0);
  const flatHasMore = Boolean(isFlatListMode && safeSearchData?.has_more);
  const flatCappedAt = isFlatListMode ? (safeSearchData?.capped_at ?? null) : null;

  const visibleRiskChips = useMemo(
    () =>
      viewMode === "stock"
        ? RISK_CHIPS.filter((chip) => chip.id !== "changed")
        : RISK_CHIPS,
    [viewMode],
  );

  const effectiveShowNotice = onNotice ?? localRowActions.showFeedbackNotice;

  const buildExplorerExportRequest = useCallback(
    (
      format: ExportReportFormat,
      redactUserProfile: boolean,
    ): ExportReportRequest => {
      if (viewMode === "software") {
        return {
          kind: "software_usage",
          format,
          redact_user_profile: redactUserProfile,
          volume: selectedVolume,
          query: committedQuery.length > 0 ? committedQuery : null,
          min_bytes: DEFAULT_NOISE_THRESHOLD_BYTES,
          software_category: softwareCategory,
          software_sort_by: softwareSortBy,
          include_system_software: includeSystemSoftware,
        };
      }
      if (viewMode === "large_files") {
        return {
          kind: "large_files",
          format,
          redact_user_profile: redactUserProfile,
          volume: selectedVolume,
          query: committedQuery.length > 0 ? committedQuery : null,
          min_bytes: largeFileMinBytes,
          extension_group: largeFileExtGroup,
          large_file_sort_by: largeFileSortBy,
        };
      }
      if (viewMode === "diff") {
        return {
          kind: "snapshot_diff",
          format,
          redact_user_profile: redactUserProfile,
          volume: selectedVolume,
          root_path_hash: isFlatListMode ? null : rootPathHash,
          base_snapshot_id: effectiveBaseSnapshotId,
          target_snapshot_id: effectiveTargetSnapshotId,
          risk_filter: riskFilter,
          query: committedQuery.length > 0 ? committedQuery : null,
        };
      }
      return {
        kind: "explorer_tree",
        format,
        redact_user_profile: redactUserProfile,
        volume: selectedVolume,
        root_path_hash: isFlatListMode ? null : rootPathHash,
        base_snapshot_id: effectiveBaseSnapshotId,
        risk_filter: riskFilter,
        query: committedQuery.length > 0 ? committedQuery : null,
      };
    },
    [
      committedQuery,
      effectiveBaseSnapshotId,
      effectiveTargetSnapshotId,
      includeSystemSoftware,
      isFlatListMode,
      largeFileExtGroup,
      largeFileMinBytes,
      largeFileSortBy,
      riskFilter,
      rootPathHash,
      selectedVolume,
      softwareCategory,
      softwareSortBy,
      viewMode,
    ],
  );

  const handleExplorerExportSuccess = useCallback(
    (result: ExportReportResultDto) => {
      effectiveShowNotice(
        "info",
        `已导出 ${result.row_count} 条诊断记录至 ${result.file_path}（${formatBytes(result.bytes_written)}${result.redacted ? " · 已脱敏 %USERPROFILE%" : " · 原始路径"}）`,
      );
    },
    [effectiveShowNotice],
  );

  const handleExplorerExportError = useCallback(
    (message: string) => {
      effectiveShowNotice("danger", `导出诊断报告失败：${message}`);
    },
    [effectiveShowNotice],
  );

  const canExportCurrentView =
    !errorState &&
    !isDormantMode &&
    !isDuplicatesMode &&
    (hasLiveScan ||
      (viewMode === "diff" &&
        Boolean(effectiveBaseSnapshotId) &&
        Boolean(effectiveTargetSnapshotId)));

  const handleLoadMoreFlat = useCallback(() => {
    if (
      syncedVolume !== selectedVolume ||
      !isFlatListMode ||
      !safeSearchData ||
      !safeSearchData.has_more ||
      loadingMoreFlat
    ) {
      return;
    }
    const epoch = reqIdRef.current;
    const seq = ++flatLoadMoreSeqRef.current;
    const nextOffset = safeSearchData.items.length;
    setLoadingMoreFlat(true);
    setLoadMoreError(null);

    void getDesktopBridge()
      .searchExplorerNodes({
        volume: selectedVolume,
        mode,
        query: isSearchMode ? committedQuery : "",
        risk_filter: riskFilter,
        base_snapshot_id: effectiveBaseSnapshotId,
        target_snapshot_id: mode === "diff" ? effectiveTargetSnapshotId : null,
        offset: nextOffset,
        limit: FLAT_PAGE_SIZE,
      })
      .then((resp) => {
        if (
          reqIdRef.current !== epoch ||
          flatLoadMoreSeqRef.current !== seq
        ) {
          return;
        }
        setSearchData((prev) => {
          if (!prev) return resp;
          const seen = new Set(prev.items.map((it) => it.path_hash));
          const uniqueIncoming = resp.items.filter((it) => {
            if (seen.has(it.path_hash)) return false;
            seen.add(it.path_hash);
            return true;
          });
          return {
            ...resp,
            items:
              uniqueIncoming.length > 0
                ? [...prev.items, ...uniqueIncoming]
                : prev.items,
          };
        });
      })
      .catch((err: unknown) => {
        if (
          reqIdRef.current !== epoch ||
          flatLoadMoreSeqRef.current !== seq
        ) {
          return;
        }
        const norm = normalizeCommandError(err);
        setLoadMoreError(norm.message || "加载更多搜索结果失败");
      })
      .finally(() => {
        if (flatLoadMoreSeqRef.current === seq) {
          setLoadingMoreFlat(false);
        }
      });
  }, [
    committedQuery,
    effectiveBaseSnapshotId,
    effectiveTargetSnapshotId,
    isFlatListMode,
    isSearchMode,
    loadingMoreFlat,
    mode,
    riskFilter,
    safeSearchData,
    selectedVolume,
    syncedVolume,
  ]);

  const handleReturnFromFlatToTree = useCallback(
    (targetHash?: PathHashHex) => {
      if (isSearchMode) {
        setSearchInput("");
        setCommittedQuery("");
      }
      if (isFlatRiskMode) {
        setPreferTreeOnRiskFilter(true);
      }
      if (targetHash !== undefined) {
        handleDrillDown(targetHash);
      }
    },
    [handleDrillDown, isFlatRiskMode, isSearchMode],
  );

  const visibleSelectableSafeItems = useMemo<BatchCleanTargetInput[]>(() => {
    if (!onToggleBatchItem && !onBatchSelectItems) return [];
    const out: BatchCleanTargetInput[] = [];
    const seen = new Set<PathHashHex>();
    const collect = (rows: ExplorerRowDto[]) => {
      for (const row of rows) {
        if (seen.has(row.path_hash)) continue;
        seen.add(row.path_hash);
        const isContainerRow = Boolean(
          row.is_container || row.origin_kind === "structural_container",
        );
        if (
          !isContainerRow &&
          row.risk_state === "safe" &&
          !remediatedPaths?.has(row.full_path.toLowerCase()) &&
          !row.is_ignored &&
          !isPathIgnoredBySet(row.full_path, effectiveIgnoredKeys)
        ) {
          out.push({
            path_hash: row.path_hash,
            full_path: row.full_path,
            identity: row.identity ?? row.name,
            risk_state: row.risk_state,
            allocated_bytes: row.allocated_bytes,
          });
        }
        if (!isFlatListMode) {
          const exp = expandedDirs[row.path_hash];
          if (exp && !exp.loading && exp.items.length > 0) {
            collect(exp.items);
          }
        }
      }
    };
    collect(activeItems);
    return out;
  }, [
    activeItems,
    effectiveIgnoredKeys,
    expandedDirs,
    isFlatListMode,
    onBatchSelectItems,
    onToggleBatchItem,
    remediatedPaths,
  ]);

  const selectedVisibleSafeCount = useMemo(() => {
    if (!batchSelectedHashes || visibleSelectableSafeItems.length === 0) return 0;
    let count = 0;
    for (const item of visibleSelectableSafeItems) {
      if (batchSelectedHashes.has(item.path_hash)) count += 1;
    }
    return count;
  }, [batchSelectedHashes, visibleSelectableSafeItems]);

  const allVisibleSafeSelected =
    visibleSelectableSafeItems.length > 0 &&
    selectedVisibleSafeCount === visibleSelectableSafeItems.length;

  const handleToggleSelectAllSafe = useCallback(
    (items: BatchCleanTargetInput[], nextChecked: boolean) => {
      if (items.length === 0) return;
      if (nextChecked) {
        if (onBatchSelectItems) {
          onBatchSelectItems(items);
          return;
        }
        if (!onToggleBatchItem) return;
        for (const item of items) {
          if (!batchSelectedHashes?.has(item.path_hash)) {
            onToggleBatchItem(item);
          }
        }
      } else {
        if (onBatchDeselectHashes) {
          onBatchDeselectHashes(items.map((it) => it.path_hash));
          return;
        }
        if (!onToggleBatchItem) return;
        for (const item of items) {
          if (batchSelectedHashes?.has(item.path_hash)) {
            onToggleBatchItem(item);
          }
        }
      }
    },
    [
      batchSelectedHashes,
      onBatchDeselectHashes,
      onBatchSelectItems,
      onToggleBatchItem,
    ],
  );

  const handleQuickBatchCleanSafe = useCallback(() => {
    if (!onOpenBatchDryRun) return;
    if (batchSelectedItems.length === 0 && visibleSelectableSafeItems.length > 0) {
      handleToggleSelectAllSafe(visibleSelectableSafeItems, true);
    }
    onOpenBatchDryRun();
  }, [
    batchSelectedItems.length,
    handleToggleSelectAllSafe,
    onOpenBatchDryRun,
    visibleSelectableSafeItems,
  ]);

  const flatRiskMeta =
    riskFilter === "safe" ||
    riskFilter === "command" ||
    riskFilter === "migrate"
      ? FLAT_RISK_META[riskFilter]
      : null;

  const flatMatchedTotalBytes = useMemo(() => {
    if (!isFlatRiskMode) return 0;
    return activeItems.reduce(
      (sum, row) =>
        sum +
        (mode === "diff"
          ? Math.max(0, row.delta_bytes ?? 0)
          : row.allocated_bytes),
      0,
    );
  }, [activeItems, isFlatRiskMode, mode]);

  return (
    <section aria-label="空间探索" className="workbench-pane explorer-workbench">
      {/* Fixed Compact Toolbar (never scrolls out of view) */}
      <div className="explorer-fixed-toolbar">
        <div className="explorer-header-row">
          <div className="explorer-title-left">
            <div
              className="seg-ctrl"
              role="group"
              aria-label="探索模式切换"
              data-testid="explorer-mode-switch"
            >
              <button
                type="button"
                className={`seg-btn ${viewMode === "stock" ? "active" : ""}`}
                aria-pressed={viewMode === "stock"}
                onClick={() => handleSwitchMode("stock")}
                data-testid="btn-mode-stock"
                title="按文件夹层级与空间分布图查看当前磁盘占用"
              >
                文件夹
              </button>
              <button
                type="button"
                className={`seg-btn ${viewMode === "software" ? "active" : ""}`}
                aria-pressed={viewMode === "software"}
                onClick={() => handleSwitchMode("software")}
                data-testid="btn-mode-software"
                title="按已安装软件聚合空间占用，支持清理缓存或追踪卸载残留"
              >
                按软件
              </button>
              <button
                type="button"
                className={`seg-btn ${viewMode === "large_files" ? "active" : ""}`}
                aria-pressed={viewMode === "large_files"}
                onClick={() => handleSwitchMode("large_files")}
                data-testid="btn-mode-large-files"
                title="快速找出占空间最大的单个文件（视频、安装包、压缩包、模型等）"
              >
                大文件
              </button>
              <button
                type="button"
                className={`seg-btn ${viewMode === "duplicates" ? "active" : ""}`}
                aria-pressed={viewMode === "duplicates"}
                onClick={() => handleSwitchMode("duplicates")}
                data-testid="btn-mode-duplicates"
                title="找出内容完全相同的重复文件，每组自动保留一份主本"
              >
                重复文件
              </button>
            </div>

            <div className="explorer-more-views" ref={moreViewsRef}>
              <button
                type="button"
                className={`btn btn-sm explorer-more-trigger ${
                  viewMode === "diff" || viewMode === "dormant" ? "btn-active" : ""
                }`}
                aria-haspopup="menu"
                aria-expanded={moreViewsOpen}
                onClick={() => setMoreViewsOpen((open) => !open)}
                data-testid="explorer-more-views-trigger"
                title="切换增长对比、休眠项目等高级视角"
              >
                <span>
                  {viewMode === "diff"
                    ? "增长对比"
                    : viewMode === "dormant"
                      ? "休眠项目"
                      : "更多视角"}
                </span>
                <ChevronDown
                  size={12}
                  aria-hidden="true"
                  className={`home-tools-chevron ${moreViewsOpen ? "is-open" : ""}`}
                />
              </button>

              {moreViewsOpen && (
                <div
                  className="explorer-more-popover"
                  role="menu"
                  aria-label="更多探索视角"
                  data-testid="explorer-more-views-menu"
                >
                  <button
                    type="button"
                    role="menuitemradio"
                    aria-checked={viewMode === "diff"}
                    className={`explorer-more-item ${viewMode === "diff" ? "active" : ""}`}
                    onClick={() => {
                      setMoreViewsOpen(false);
                      handleSwitchMode("diff");
                    }}
                    data-testid="btn-mode-diff"
                  >
                    <span className="explorer-more-item-title">增长对比</span>
                    <span className="explorer-more-item-desc">
                      对比历史记录，查出最近变大的文件夹
                    </span>
                  </button>
                  <button
                    type="button"
                    role="menuitemradio"
                    aria-checked={viewMode === "dormant"}
                    className={`explorer-more-item ${viewMode === "dormant" ? "active" : ""}`}
                    onClick={() => {
                      setMoreViewsOpen(false);
                      handleSwitchMode("dormant");
                    }}
                    data-testid="btn-mode-dormant"
                  >
                    <span className="explorer-more-item-title">休眠项目</span>
                    <span className="explorer-more-item-desc">
                      找出长期未动代码项目的构建缓存（仅进隔离区）
                    </span>
                  </button>
                </div>
              )}
            </div>
          </div>

          <div className="explorer-controls-right">
            <div className="search-input-wrap explorer-search-compact">
              <Search size={13} aria-hidden="true" className="search-icon" />
              <input
                ref={searchInputRef}
                type="search"
                className="text-input search-input"
                placeholder={
                  isSoftwareMode
                    ? "检索软件、发行商或路径 (Ctrl+F)"
                    : isLargeFilesMode
                      ? "检索大文件名、扩展名或路径 (Ctrl+F)"
                      : isDormantMode
                        ? "检索休眠项目名、产物目录或路径 (Ctrl+F)"
                        : isDuplicatesMode
                          ? "检索重复文件名、路径或 SHA-256 (Ctrl+F)"
                          : "检索路径或身份（Ctrl+F）…"
                }
                aria-label={
                  isSoftwareMode
                    ? "检索软件名、发行商或路径"
                    : isLargeFilesMode
                      ? "检索大文件名、扩展名或路径"
                      : isDormantMode
                        ? "检索休眠项目名、产物目录或路径"
                        : isDuplicatesMode
                          ? "检索重复文件名、路径或 SHA-256"
                          : "检索路径或语义身份"
                }
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    setCommittedQuery(searchInput.trim());
                  } else if (e.key === "Escape") {
                    e.stopPropagation();
                    e.preventDefault();
                    setSearchInput("");
                    setCommittedQuery("");
                  }
                }}
                data-testid="explorer-search-input"
              />
              {searchInput && (
                <button
                  type="button"
                  className="icon-btn search-clear-btn"
                  aria-label="清空路径检索"
                  onClick={() => {
                    setSearchInput("");
                    setCommittedQuery("");
                  }}
                >
                  <X size={12} aria-hidden="true" />
                </button>
              )}
            </div>

            {isSoftwareMode && (
              <>
                <select
                  aria-label="软件占用排序方式"
                  className="volume-select compact-select-sm software-sort-select"
                  value={softwareSortBy}
                  onChange={(e) =>
                    setSoftwareSortBy(e.target.value as SoftwareSortBy)
                  }
                  data-testid="select-software-sort"
                >
                  <option value="total_desc">有效占用降序</option>
                  <option value="safe_cache_desc">安全缓存降序</option>
                  <option value="estimated_reclaim_desc">预计收益降序</option>
                  <option value="migrate_desc">建议搬家降序</option>
                  <option value="name_asc">名称 A–Z</option>
                </select>

                <label
                  className="software-sys-toggle"
                  title="关闭后隐藏系统与驱动类组件，聚焦第三方已安装软件"
                >
                  <input
                    type="checkbox"
                    checked={includeSystemSoftware}
                    onChange={(e) => setIncludeSystemSoftware(e.target.checked)}
                    data-testid="toggle-include-system"
                  />
                  <span>含系统</span>
                </label>
              </>
            )}

            {isLargeFilesMode && (
              <>
                <select
                  aria-label="大文件排序方式"
                  className="volume-select compact-select-sm"
                  value={largeFileSortBy}
                  onChange={(e) =>
                    setLargeFileSortBy(e.target.value as LargeFileSortBy)
                  }
                  data-testid="large-files-sort-select"
                >
                  <option value="size_desc">物理实占降序</option>
                  <option value="mtime_desc">最新修改优先</option>
                  <option value="mtime_asc">最久未动优先</option>
                  <option value="name_asc">文件名 A–Z</option>
                </select>

                <select
                  aria-label="大文件体积门槛"
                  className="volume-select compact-select-sm"
                  value={String(largeFileMinBytes)}
                  onChange={(e) => setLargeFileMinBytes(Number(e.target.value))}
                  data-testid="select-large-file-min-bytes"
                >
                  {LARGE_FILE_SIZE_OPTIONS.map((opt) => (
                    <option key={opt.bytes} value={String(opt.bytes)}>
                      {opt.label}
                    </option>
                  ))}
                </select>

                <select
                  aria-label="大文件展示数量上限"
                  className="volume-select compact-select-sm"
                  value={String(largeFileLimit)}
                  onChange={(e) => setLargeFileLimit(Number(e.target.value))}
                  data-testid="select-large-file-limit"
                >
                  <option value="100">Top 100</option>
                  <option value="200">Top 200</option>
                  <option value="500">Top 500</option>
                </select>
              </>
            )}

            <ExportReportPopover
              disabled={!canExportCurrentView}
              disabledTitle={
                isDormantMode
                  ? "休眠项目视图暂不支持报告导出，可切换目录树或按软件查看导出"
                  : isDuplicatesMode
                    ? "重复文件视图暂不支持报告导出，可切换目录树或按软件查看导出"
                    : "请先扫描当前卷或选择两份历史快照后再导出诊断报告"
              }
              buildRequest={buildExplorerExportRequest}
              onSuccess={handleExplorerExportSuccess}
              onError={handleExplorerExportError}
              testIdPrefix="explorer-export-report"
            />

            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setReloadTick((n) => n + 1)}
              disabled={
                isSoftwareMode
                  ? loadingSoftware
                  : isLargeFilesMode
                    ? loadingLargeFiles
                    : isDormantMode
                      ? loadingDormant
                      : isDuplicatesMode
                        ? loadingDuplicates
                        : loadingRoot
              }
              title="刷新当前视图"
            >
              <RefreshCw
                size={12}
                className={
                  (isSoftwareMode
                    ? loadingSoftware
                    : isLargeFilesMode
                      ? loadingLargeFiles
                      : isDormantMode
                        ? loadingDormant
                        : isDuplicatesMode
                          ? loadingDuplicates
                          : loadingRoot)
                    ? "spin"
                    : undefined
                }
                aria-hidden="true"
              />
              <span>刷新</span>
            </button>
          </div>
        </div>

        <div className="explorer-filter-row">
          {isSoftwareMode ? (
            /* 8-domain neutral scenario filter chips (Spec 04 §6.4.3 — no 6th risk color) */
            <div
              className="filter-chips software-cat-chips"
              role="group"
              aria-label="8 大场景域筛选"
              data-testid="software-category-filters"
            >
              <button
                type="button"
                className={`filter-chip ${softwareCategory === null ? "active" : ""}`}
                aria-pressed={softwareCategory === null}
                onClick={() => setSoftwareCategory(null)}
                data-testid="software-cat-all"
              >
                <Layers size={12} aria-hidden="true" />
                <span>全部软件</span>
                {safeSoftwareData && (
                  <span className="chip-count mono">
                    {totalEligibleSoftwareCount}
                  </span>
                )}
              </button>
              {RULE_CATEGORY_ORDER.map((cat) => {
                const active = softwareCategory === cat;
                const meta = softwareSummaryByCategory.get(cat);
                const count = meta?.count ?? 0;
                const title = meta
                  ? `${formatRuleCategoryLabel(cat)}：${count} 款软件 · 总计 ${formatBytes(meta.totalBytes)}`
                  : formatRuleCategoryLabel(cat);
                return (
                  <button
                    key={cat}
                    type="button"
                    className={`filter-chip ${active ? "active" : ""} ${
                      safeSoftwareData && count === 0 ? "is-empty-cat" : ""
                    }`}
                    aria-pressed={active}
                    onClick={() => setSoftwareCategory(cat)}
                    data-testid={`software-cat-${cat}`}
                    title={title}
                  >
                    <span>{formatRuleCategoryLabel(cat)}</span>
                    {safeSoftwareData && (
                      <span className="chip-count mono">{count}</span>
                    )}
                  </button>
                );
              })}
            </div>
          ) : isLargeFilesMode ? (
            /* High-frequency large file extension group chips (Spec 05 §7.1) */
            <div
              className="filter-chips"
              role="group"
              aria-label="高频扩展名类型筛选"
              data-testid="large-file-extension-filters"
            >
              {LARGE_FILE_EXT_CHIPS.map((chip) => {
                const active = largeFileExtGroup === chip.id;
                return (
                  <button
                    key={chip.id}
                    type="button"
                    className={`filter-chip ${active ? "active" : ""}`}
                    aria-pressed={active}
                    onClick={() => setLargeFileExtGroup(chip.id)}
                    data-testid={`large-ext-${chip.id}`}
                    title={chip.hint}
                  >
                    <span>{chip.label}</span>
                  </button>
                );
              })}
            </div>
          ) : isDormantMode ? (
            /* E4.5b Dormant projects filters: days preset slider + 5 ecosystem chips + unknown toggle */
            <div
              className="dormant-filter-bar"
              data-testid="dormant-filter-bar"
            >
              <div className="dormant-days-control">
                <label
                  htmlFor="dormant-days-slider"
                  className="dormant-days-label"
                >
                  休眠阈值：
                </label>
                <input
                  id="dormant-days-slider"
                  type="range"
                  className="dormant-days-slider"
                  min={0}
                  max={DORMANT_DAY_PRESETS.length - 1}
                  step={1}
                  value={Math.max(
                    0,
                    DORMANT_DAY_PRESETS.indexOf(dormantMinDays),
                  )}
                  aria-label="休眠天数阈值滑块"
                  aria-valuetext={`${dormantMinDays} 天`}
                  onChange={(e) => {
                    const idx = Number(e.target.value);
                    const preset = DORMANT_DAY_PRESETS[idx];
                    if (typeof preset === "number") {
                      setDormantMinDays(preset);
                    }
                  }}
                  data-testid="dormant-days-slider"
                />
                <span
                  className="meta-chip mono dormant-days-value"
                  data-testid="dormant-days-value"
                >
                  ≥ {dormantMinDays} 天未改
                </span>
              </div>

              <div
                className="filter-chips"
                role="group"
                aria-label="项目生态筛选"
                data-testid="dormant-ecosystem-filters"
              >
                <button
                  type="button"
                  className={`filter-chip ${dormantEcosystems.length === 0 ? "active" : ""}`}
                  aria-pressed={dormantEcosystems.length === 0}
                  onClick={() => setDormantEcosystems([])}
                  data-testid="dormant-eco-all"
                >
                  <span>全部生态</span>
                </button>
                {DORMANT_ECOSYSTEM_OPTIONS.map((eco) => {
                  const active = dormantEcosystems.includes(eco.id);
                  return (
                    <button
                      key={eco.id}
                      type="button"
                      className={`filter-chip ${active ? "active" : ""}`}
                      aria-pressed={active}
                      onClick={() => handleToggleDormantEcosystem(eco.id)}
                      data-testid={`dormant-eco-${eco.id}`}
                      title={`${eco.label}（${eco.artifactHint}）`}
                    >
                      <span>{eco.label}</span>
                    </button>
                  );
                })}
              </div>

              <label
                className="software-sys-toggle"
                title="开启后展示修改时间缺失或异常的候选（始终以低置信标注且不默认勾选）"
              >
                <input
                  type="checkbox"
                  checked={dormantIncludeUnknown}
                  onChange={(e) => setDormantIncludeUnknown(e.target.checked)}
                  data-testid="toggle-dormant-include-unknown"
                />
                <span>含未知活跃度</span>
              </label>
            </div>
          ) : isDuplicatesMode ? (
            /* V1.8 E6.7a Duplicate file discovery filters: scope, min-size slider & 5 retention policies */
            <div
              className="duplicates-filter-bar"
              data-testid="duplicates-filter-bar"
            >
              <div className="duplicates-scope-control">
                <label
                  htmlFor="duplicates-scope-input"
                  className="dormant-days-label"
                >
                  扫描范围：
                </label>
                <input
                  id="duplicates-scope-input"
                  type="text"
                  className="text-input mono duplicates-scope-input"
                  value={duplicateScopeInput}
                  onChange={(e) => setDuplicateScopeInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      setDuplicateCommittedScope(duplicateScopeInput.trim());
                    }
                  }}
                  placeholder={`全卷 ${selectedVolume}\\（可填子目录如 ${selectedVolume}\\Users\\Downloads）`}
                  aria-label="重复文件扫描子目录范围"
                  disabled={loadingDuplicates}
                  data-testid="input-duplicates-scope"
                />
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={loadingDuplicates}
                  onClick={() => void handlePickDuplicateScopeFolder()}
                  data-testid="btn-pick-duplicates-scope"
                  title="通过系统文件夹选择框限定扫描子目录"
                >
                  <span>选目录</span>
                </button>
                {duplicateScopeInput.trim() !== duplicateCommittedScope.trim() && (
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    disabled={loadingDuplicates}
                    onClick={() =>
                      setDuplicateCommittedScope(duplicateScopeInput.trim())
                    }
                    data-testid="btn-apply-duplicates-scope"
                  >
                    <span>应用范围</span>
                  </button>
                )}
                {duplicateCommittedScope.trim().length > 0 && (
                  <button
                    type="button"
                    className="btn btn-sm btn-ghost"
                    disabled={loadingDuplicates}
                    onClick={() => {
                      setDuplicateScopeInput("");
                      setDuplicateCommittedScope("");
                    }}
                    data-testid="btn-reset-duplicates-scope"
                  >
                    <span>全卷</span>
                  </button>
                )}
              </div>

              <div className="dormant-days-control">
                <label
                  htmlFor="duplicates-min-size-slider"
                  className="dormant-days-label"
                >
                  最小体积：
                </label>
                <input
                  id="duplicates-min-size-slider"
                  type="range"
                  className="dormant-days-slider"
                  min={0}
                  max={DUPLICATE_MIN_SIZE_PRESETS.length - 1}
                  step={1}
                  value={Math.max(
                    0,
                    DUPLICATE_MIN_SIZE_PRESETS.findIndex(
                      (p) => p.bytes === duplicateMinBytes,
                    ),
                  )}
                  aria-label="重复文件最小体积滑块"
                  aria-valuetext={
                    DUPLICATE_MIN_SIZE_PRESETS.find(
                      (p) => p.bytes === duplicateMinBytes,
                    )?.label ?? formatBytes(duplicateMinBytes)
                  }
                  disabled={loadingDuplicates}
                  onChange={(e) => {
                    const preset =
                      DUPLICATE_MIN_SIZE_PRESETS[Number(e.target.value)];
                    if (preset) {
                      setDuplicateMinBytes(preset.bytes);
                    }
                  }}
                  data-testid="duplicates-min-size-slider"
                />
                <span
                  className="meta-chip mono dormant-days-value"
                  data-testid="duplicates-min-size-value"
                >
                  ≥{" "}
                  {DUPLICATE_MIN_SIZE_PRESETS.find(
                    (p) => p.bytes === duplicateMinBytes,
                  )?.label ?? formatBytes(duplicateMinBytes)}
                </span>
              </div>

              <label className="picker-group">
                <span className="picker-label">保留策略：</span>
                <select
                  aria-label="重复文件主本保留策略"
                  className="volume-select compact-select"
                  value={duplicatePolicy}
                  disabled={loadingDuplicates}
                  onChange={(e) =>
                    setDuplicatePolicy(
                      e.target.value as DuplicateRetentionPolicy,
                    )
                  }
                  data-testid="select-duplicates-retention-policy"
                >
                  {DUPLICATE_RETENTION_POLICY_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value} title={opt.desc}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </label>
            </div>
          ) : (
            <>
              {/* 5-state semantic risk filter chips */}
              <div
                className="filter-chips"
                role="group"
                aria-label="风险与增量筛选"
                data-testid="explorer-risk-filters"
              >
                {visibleRiskChips.map((chip) => {
                  const active = riskFilter === chip.id;
                  return (
                    <button
                      key={chip.id}
                      type="button"
                      className={`filter-chip chip-${chip.id} ${active ? "active" : ""}`}
                      aria-pressed={active}
                      onClick={() => handleSelectRiskFilter(chip.id)}
                      data-testid={`filter-chip-${chip.id}`}
                    >
                      {renderChipIcon(chip.id)}
                      <span>{chip.label}</span>
                    </button>
                  );
                })}
              </div>

              {mode === "diff" && (
                <div className="diff-pickers" data-testid="diff-snapshot-pickers">
                  <label className="picker-group">
                    <span className="picker-label">基准:</span>
                    <select
                      aria-label="基准快照"
                      className="volume-select compact-select"
                      value={effectiveBaseSnapshotId ?? ""}
                      onChange={(e) => {
                        const nextBase = e.target.value || null;
                        setBaseSnapshotId(nextBase);
                        if (nextBase && nextBase === targetSnapshotId) {
                          setTargetSnapshotId(null);
                        }
                        setRootPathHash(null);
                      }}
                      disabled={snapshots.length === 0}
                      data-testid="select-base-snapshot"
                    >
                      {snapshots.length === 0 ? (
                        <option value="">暂无历史快照</option>
                      ) : (
                        snapshots.map((snap) => (
                          <option key={snap.id} value={snap.id}>
                            {snap.label} ({formatTimestamp(snap.created_at)})
                          </option>
                        ))
                      )}
                    </select>
                  </label>

                  <span className="picker-arrow" aria-hidden="true">
                    →
                  </span>

                  <label className="picker-group">
                    <span className="picker-label">目标:</span>
                    <select
                      aria-label="对比目标"
                      className="volume-select compact-select"
                      value={effectiveTargetSnapshotId ?? "__live__"}
                      onChange={(e) => {
                        const val = e.target.value;
                        setTargetSnapshotId(val === "__live__" ? null : val);
                        setRootPathHash(null);
                      }}
                      data-testid="select-target-snapshot"
                    >
                      <option value="__live__">
                        当前实时扫描{hasLiveScan ? "" : "（未扫描）"}
                      </option>
                      {snapshots
                        .filter((s) => s.id !== effectiveBaseSnapshotId)
                        .map((snap) => (
                          <option key={snap.id} value={snap.id}>
                            快照：{snap.label}
                          </option>
                        ))}
                    </select>
                  </label>

                  <label className="picker-group">
                    <span className="picker-label">过滤:</span>
                    <select
                      aria-label="Diff 噪声阈值"
                      className="volume-select compact-select-sm"
                      value={String(noiseThresholdBytes)}
                      onChange={(e) =>
                        setNoiseThresholdBytes(Number(e.target.value))
                      }
                    >
                      <option value={String(1024 * 1024)}>≥ 1 MB</option>
                      <option value={String(10 * 1024 * 1024)}>≥ 10 MB</option>
                      <option value="0">全部变动</option>
                    </select>
                  </label>
                </div>
              )}
            </>
          )}
        </div>
      </div>

      {errorState && (
        <div
          className={`callout callout-compact explorer-inline-callout ${
            errorState.code === "not_scanned" ||
            errorState.code === "no_baseline_snapshot"
              ? "warn"
              : "danger"
          }`}
          role="alert"
          data-testid="explorer-error-callout"
        >
          <AlertTriangle size={15} aria-hidden="true" />
          <div className="callout-body">
            <div>
              <strong>
                {errorState.code === "not_scanned"
                  ? `${selectedVolume} 尚未在当前会话扫描：`
                  : errorState.code === "no_baseline_snapshot"
                    ? `${selectedVolume} 缺少对比基准快照：`
                    : `探索视图加载受阻（${errorState.code}）：`}
              </strong>
              <span>{errorState.message}</span>
            </div>
            <div className="action-row">
              {errorState.code === "not_scanned" && (
                <>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={onScanMft}
                    disabled={scanning}
                    title="读取 NTFS $MFT 底层索引与 VSS 配额（按需提权）"
                  >
                    <Zap size={12} aria-hidden="true" />
                    <span>极速扫描</span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={onScanFallback}
                    disabled={scanning}
                    title="无需 UAC 提权，系统受限目录与卷影配额暂不可见"
                  >
                    <HardDrive size={12} aria-hidden="true" />
                    <span>普通模式扫描（免管理员权限）</span>
                  </button>
                </>
              )}
              {errorState.code === "no_baseline_snapshot" && (
                <>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={onQuickSnapshot}
                    disabled={!hasLiveScan}
                  >
                    <Camera size={12} aria-hidden="true" />
                    <span>前往拍快照</span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => handleSwitchMode("stock")}
                  >
                    <span>切回存量视图</span>
                  </button>
                </>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Pagination load-more error callout */}
      {loadMoreError && !errorState && (
        <div
          className="callout danger callout-compact explorer-inline-callout"
          role="alert"
          data-testid="explorer-load-more-error"
        >
          <AlertTriangle size={14} aria-hidden="true" />
          <div className="callout-body">
            <span>加载更多节点失败：{loadMoreError}</span>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setLoadMoreError(null)}
            >
              关闭
            </button>
          </div>
        </div>
      )}

      {/* Preserved lightweight path breadcrumb bar in flat search / flat risk views (Spec 06 §3.2) */}
      {isTreeOrDiffMode && isFlatListMode && !errorState && (
        <div
          className="flat-breadcrumb-strip"
          data-testid="flat-explorer-breadcrumbs"
        >
          <nav className="breadcrumb-bar" aria-label="返回目录树路径面包屑">
            {breadcrumbs.map((seg, idx) => {
              const isLast = idx === breadcrumbs.length - 1;
              return (
                <span key={seg.path_hash} className="breadcrumb-seg">
                  {idx > 0 && (
                    <ChevronRight
                      size={11}
                      aria-hidden="true"
                      className="breadcrumb-sep"
                    />
                  )}
                  <button
                    type="button"
                    className={`breadcrumb-btn mono ${isLast ? "current" : ""}`}
                    title={seg.full_path}
                    onClick={() => handleReturnFromFlatToTree(seg.path_hash)}
                  >
                    {seg.name}
                  </button>
                </span>
              );
            })}
          </nav>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => handleReturnFromFlatToTree()}
            data-testid="btn-flat-return-to-tree"
          >
            <FolderTree size={12} aria-hidden="true" />
            <span>返回目录树</span>
          </button>
        </div>
      )}

      {/* Search result summary banner (tree modes only) */}
      {isTreeOrDiffMode && isSearchMode && !errorState && (
        <div
          className="callout callout-compact search-summary-bar explorer-inline-callout"
          data-testid="search-summary-banner"
        >
          <Search size={13} aria-hidden="true" color="var(--accent)" />
          <div className="callout-body">
            <div>
              关键词 <span className="mono">“{committedQuery}”</span> 共匹配{" "}
              <strong className="mono">{safeSearchData?.total_matched ?? 0}</strong>{" "}
              项（展示前 {activeItems.length} 项，按
              {mode === "diff" ? "净增 Δ" : "物理实占"}降序）。
            </div>
            <div className="action-row">
              {visibleSelectableSafeItems.length > 0 &&
                (onToggleBatchItem || onBatchSelectItems) && (
                  <button
                    type="button"
                    className={`btn btn-sm ${allVisibleSafeSelected ? "btn-active" : ""}`}
                    aria-pressed={allVisibleSafeSelected}
                    onClick={() =>
                      handleToggleSelectAllSafe(
                        visibleSelectableSafeItems,
                        !allVisibleSafeSelected,
                      )
                    }
                    data-testid="btn-explorer-select-all-safe"
                  >
                    <CheckSquare size={12} aria-hidden="true" />
                    <span
                      className="btn-stable-label"
                      data-reserve-label={`全选可直清 (${visibleSelectableSafeItems.length})`}
                    >
                      <span>
                        {allVisibleSafeSelected
                          ? "取消全选"
                          : `全选可直清 (${visibleSelectableSafeItems.length})`}
                      </span>
                    </span>
                  </button>
                )}
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  setSearchInput("");
                  setCommittedQuery("");
                }}
              >
                返回目录树
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Flat actionable risk-filter summary banner (可直清 / 专用瘦身 / 建议搬家) */}
      {isTreeOrDiffMode && isFlatRiskMode && flatRiskMeta && !errorState && (
        <div
          className={`callout callout-compact risk-flat-summary-bar ${flatRiskMeta.toneClass} explorer-inline-callout`}
          data-testid="risk-flat-summary-banner"
        >
          {renderChipIcon(riskFilter)}
          <div className="callout-body">
            <div>
              已自动展开全卷 <strong>{flatRiskMeta.label}</strong> 目标：共{" "}
              <strong className="mono">{activeTotal}</strong> 项
              {activeItems.length > 0 && (
                <>
                  （{mode === "diff" ? "合计净增 " : "合计 "}
                  <strong className="mono">
                    {formatBytes(flatMatchedTotalBytes)}
                  </strong>
                  {activeTotal > activeItems.length
                    ? `，当前展示前 ${activeItems.length} 项`
                    : ""}
                  ）
                </>
              )}
              {riskFilter === "safe" && visibleSelectableSafeItems.length > 0 && (
                <span
                  className="risk-flat-hint"
                  title="先安全预检（Dry-run），逐项确认后再执行"
                >
                  {" "}
                  · 支持勾选或一键全选后批量安全清理
                </span>
              )}
            </div>
            <div className="action-row">
              {riskFilter === "safe" &&
                visibleSelectableSafeItems.length > 0 &&
                (onToggleBatchItem || onBatchSelectItems) && (
                  <button
                    type="button"
                    className={`btn btn-sm ${allVisibleSafeSelected ? "btn-active" : ""}`}
                    aria-pressed={allVisibleSafeSelected}
                    onClick={() =>
                      handleToggleSelectAllSafe(
                        visibleSelectableSafeItems,
                        !allVisibleSafeSelected,
                      )
                    }
                    data-testid="btn-explorer-select-all-safe"
                  >
                    <CheckSquare size={12} aria-hidden="true" />
                    <span
                      className="btn-stable-label"
                      data-reserve-label={`全选可直清 (${visibleSelectableSafeItems.length})`}
                    >
                      <span>
                        {allVisibleSafeSelected
                          ? "取消全选"
                          : `全选可直清 (${visibleSelectableSafeItems.length})`}
                      </span>
                    </span>
                  </button>
                )}
              {riskFilter === "safe" &&
                visibleSelectableSafeItems.length > 0 &&
                onOpenBatchDryRun &&
                (onToggleBatchItem || onBatchSelectItems) && (
                  <button
                    type="button"
                    className="btn btn-sm btn-green"
                    onClick={handleQuickBatchCleanSafe}
                    title="先安全预检（Dry-run），逐项确认后再执行"
                    data-testid="btn-explorer-quick-batch-clean"
                  >
                    <Play size={12} aria-hidden="true" />
                    <span>
                      {batchSelectedItems.length > 0
                        ? `批量安全清理 (${batchSelectedItems.length})`
                        : `全选并批量安全清理 (${visibleSelectableSafeItems.length})`}
                    </span>
                  </button>
                )}
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setPreferTreeOnRiskFilter(true)}
                data-testid="btn-explorer-switch-to-tree"
                title="切换为按父目录层级的 Treemap 与嵌套目录树视图"
              >
                <FolderTree size={12} aria-hidden="true" />
                <span>按目录树查看</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Compact switch-back banner when user manually chose tree view on an actionable risk tab */}
      {isTreeOrDiffMode &&
        !isSearchMode &&
        isActionableRiskFilter &&
        preferTreeOnRiskFilter &&
        flatRiskMeta &&
        !errorState && (
          <div
            className="callout callout-compact risk-tree-return-bar explorer-inline-callout"
            data-testid="risk-tree-return-banner"
          >
            <FolderTree size={13} aria-hidden="true" color="var(--text-2)" />
            <div className="callout-body">
              <div>
                当前按目录树层级筛选 <strong>{flatRiskMeta.label}</strong>{" "}
                分支；切换为平铺清单可直接查看并批量操作全部命中目标。
              </div>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setPreferTreeOnRiskFilter(false)}
                data-testid="btn-explorer-switch-to-flat"
              >
                <List size={12} aria-hidden="true" />
                <span>切回平铺展开清单</span>
              </button>
            </div>
          </div>
        )}

      {/* Collapsible & Resizable High-DPI Canvas Squarified Treemap (tree modes only) */}
      {isTreeOrDiffMode && !isFlatListMode && !errorState && (
        <>
          <TreemapCanvas
            data={safeTreemapData}
            mode={mode}
            theme={theme}
            collapsed={treemapCollapsed}
            loading={loadingTreemap || syncedVolume !== selectedVolume}
            selectedPathHash={selectedPathHash}
            breadcrumbs={breadcrumbs}
            height={treemapHeight}
            onToggleCollapsed={() => setTreemapCollapsed((c) => !c)}
            onSelectTile={handleSelectTreemapTile}
            onDrillDown={handleDrillDown}
            onNavigateBreadcrumb={handleDrillDown}
          />
          {!treemapCollapsed && (
            <div
              className="split-resizer"
              role="separator"
              aria-orientation="horizontal"
              aria-label="拖拽调整 Treemap 高度"
              title="上下拖拽调整热力图高度"
              onMouseDown={handleStartTreemapResize}
            />
          )}
        </>
      )}

      {/* Main Content Host: Per-Software Aggregation, Large Files Top N, OR Nested Tree Table */}
      {!errorState && isSoftwareMode && (
        <div className="explorer-tree-host">
          <SoftwareUsageView
            volume={selectedVolume}
            data={safeSoftwareData}
            loading={loadingSoftware || syncedVolume !== selectedVolume}
            selectedCategory={softwareCategory}
            query={committedQuery}
            includeSystem={includeSystemSoftware}
            activeInspectedPathHash={activeInspectedPathHash}
            remediatedPaths={remediatedPaths}
            ignoredPathKeys={effectiveIgnoredKeys}
            batchSelectedHashes={batchSelectedHashes}
            globalBatchSelectedCount={batchSelectedItems.length}
            cleanMode={batchCleanMode}
            quarantinePolicy={quarantinePolicy}
            onResetFilters={handleResetSoftwareFilters}
            onInspectTarget={onInspectTarget}
            onOpenSoftwarePlan={onOpenSoftwarePlan}
            onOpenPlanLaunch={onOpenPlanLaunch}
            uninstallSessionsRefreshNonce={uninstallSessionsRefreshNonce}
            onSoftwarePlanCompleted={(receipt) => {
              setReloadTick((n) => n + 1);
              onSoftwarePlanCompleted?.(receipt);
            }}
            onToggleBatchItem={onToggleBatchItem}
            onOpenInExplorer={effectiveOpenInExplorer}
            onCopyPath={effectiveCopyPath}
            onNotice={effectiveShowNotice}
            onRowContextMenu={effectiveOpenContextMenu}
          />
        </div>
      )}

      {!errorState && isLargeFilesMode && (
        <div className="explorer-tree-host">
          <LargeFilesView
            volume={selectedVolume}
            data={safeLargeFilesData}
            loading={loadingLargeFiles || syncedVolume !== selectedVolume}
            minBytes={largeFileMinBytes}
            extensionGroup={largeFileExtGroup}
            query={committedQuery}
            sortBy={largeFileSortBy}
            onChangeSortBy={setLargeFileSortBy}
            activeInspectedPathHash={activeInspectedPathHash}
            remediatedPaths={remediatedPaths}
            ignoredPathKeys={effectiveIgnoredKeys}
            onResetFilters={handleResetLargeFileFilters}
            onInspectTarget={onInspectTarget}
            onOpenInExplorer={effectiveOpenInExplorer}
            onCopyPath={effectiveCopyPath}
            onRowContextMenu={effectiveOpenContextMenu}
          />
        </div>
      )}

      {!errorState && isDormantMode && (
        <div className="explorer-tree-host">
          <DormantProjectsView
            volume={selectedVolume}
            data={safeDormantData}
            loading={loadingDormant || syncedVolume !== selectedVolume}
            minDormantDays={dormantMinDays}
            selectedEcosystems={dormantEcosystems}
            includeUnknownActivity={dormantIncludeUnknown}
            query={committedQuery}
            quarantinePolicy={quarantinePolicy}
            ignoredPathKeys={effectiveIgnoredKeys}
            onResetFilters={handleResetDormantFilters}
            onPlanCompleted={(receipt) => {
              setReloadTick((n) => n + 1);
              onSoftwarePlanCompleted?.(receipt);
            }}
            onOpenInExplorer={effectiveOpenInExplorer}
            onCopyPath={effectiveCopyPath}
            onRowContextMenu={effectiveOpenContextMenu}
          />
        </div>
      )}

      {!errorState && isDuplicatesMode && (
        <div className="explorer-tree-host">
          <DuplicatesView
            volume={selectedVolume}
            data={safeDuplicateData}
            loading={loadingDuplicates || syncedVolume !== selectedVolume}
            cancelling={cancellingDuplicates}
            progress={duplicateProgress}
            scopePath={duplicateCommittedScope || `${selectedVolume}\\`}
            minFileBytes={duplicateMinBytes}
            retentionPolicy={duplicatePolicy}
            query={committedQuery}
            quarantinePolicy={quarantinePolicy}
            ignoredPathKeys={effectiveIgnoredKeys}
            onRunDiscovery={() => setDuplicateRunNonce((n) => n + 1)}
            onCancelDiscovery={() => void handleCancelDuplicateDiscovery()}
            onResetFilters={handleResetDuplicateFilters}
            onOpenPlanLaunch={onOpenPlanLaunch}
            onOpenInExplorer={effectiveOpenInExplorer}
            onCopyPath={effectiveCopyPath}
            onRowContextMenu={effectiveOpenContextMenu}
            onNotice={effectiveShowNotice}
          />
        </div>
      )}

      {!errorState && isTreeOrDiffMode && (
        <div className="explorer-tree-host">
          <NestedTreeTable
            mode={mode}
            isSearchMode={isSearchMode}
            isFlatList={isFlatListMode}
            flatColumnTitle={
              isSearchMode
                ? "匹配路径与目录"
                : (flatRiskMeta?.columnTitle ?? "匹配路径与目录")
            }
            rootItems={activeItems}
            rootTotalChildren={activeTotal}
            rootParentHash={safeRootData?.parent_path_hash ?? "0000000000000000"}
            parentMetricBytes={
              isFlatListMode ? 0 : (safeRootData?.parent_metric_bytes ?? 0)
            }
            loadingRoot={loadingRoot || syncedVolume !== selectedVolume}
            expandedDirs={expandedDirs}
            selectedPathHash={activeInspectedPathHash ?? selectedPathHash}
            detailOpen={detailOpen}
            sortKey={sortKey}
            sortDir={sortDir}
            profileByHash={profileByHash}
            onChangeSort={handleChangeSort}
            onToggleExpand={handleToggleExpand}
            onLoadMore={handleLoadMore}
            onSelectRow={handleSelectRow}
            onCloseDetail={() => setDetailOpen(false)}
            onDrillDownDir={handleDrillDownFromRow}
            onRequestProfile={handleRequestProfile}
            batchSelectedHashes={batchSelectedHashes}
            remediatedPaths={remediatedPaths}
            ignoredPathKeys={effectiveIgnoredKeys}
            onToggleBatchItem={onToggleBatchItem}
            onToggleSelectAllSafe={handleToggleSelectAllSafe}
            onOpenInExplorer={effectiveOpenInExplorer}
            onCopyPath={effectiveCopyPath}
            onRowContextMenu={effectiveOpenContextMenu}
            useUnifiedDrawer={Boolean(onInspectTarget)}
            flatHasMore={flatHasMore}
            flatLoadingMore={loadingMoreFlat}
            flatCappedAt={flatCappedAt}
            onLoadMoreFlat={handleLoadMoreFlat}
          />
        </div>
      )}

      {/* Docked Bottom Batch Clean Bar */}
      {!isDormantMode &&
        !isDuplicatesMode &&
        onClearBatchSelection &&
        onOpenBatchDryRun && (
        <BatchCleanBar
          selectedItems={batchSelectedItems}
          cleanMode={batchCleanMode}
          quarantinePolicy={quarantinePolicy}
          onClearSelection={onClearBatchSelection}
          onOpenDryRunModal={onOpenBatchDryRun}
        />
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
