import {
  AlertTriangle,
  Archive,
  ChevronDown,
  ChevronRight,
  CloudOff,
  Code2,
  Cpu,
  ExternalLink,
  FileText,
  FolderOutput,
  FolderSearch,
  Gamepad2,
  Ghost,
  Globe,
  History,
  Info,
  Loader2,
  MessageSquare,
  Package,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Sparkles,
  Wrench,
  X,
} from "lucide-react";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
  type MouseEvent as ReactMouseEvent,
} from "react";
import { getDesktopBridge, normalizeCommandError } from "../services/bridge";
import {
  formatBytes,
  formatRuleCategoryLabel,
  ratioPercent,
} from "../services/format";
import { isPathIgnoredBySet } from "../services/rowActions";
import {
  formatEstimatedReclaim,
  partitionSoftwareEntries,
  resolveFallbackConclusion,
  resolveSoftwarePlanHint,
  type SoftwareEntrySectionId,
} from "../services/softwarePlanHints";
import type {
  BatchCleanMode,
  BatchCleanTargetInput,
  BeginUninstallWatchResponseDto,
  InspectorPlanLaunchRef,
  InspectorTargetRef,
  PathHashHex,
  PlanReceipt,
  QuarantineModePolicy,
  RecipeKind,
  RiskState,
  RuleCategory,
  ScanUninstallResidueResponseDto,
  SoftwareAggregationResponse,
  SoftwareEntryRole,
  SoftwareInstallKind,
  SoftwarePlanHintDto,
  SoftwareUsageEntryDto,
  SoftwareUsageGroupDto,
  UninstallSessionRecordDto,
  UninstallSessionStatus,
} from "../types/ipc";
import type { ContextMenuTarget } from "./ContextActionMenu";
import { RiskBadge } from "./RiskBadge";
import { RowQuickActions } from "./RowQuickActions";
import { SoftwareAttributedDrilldownPanel } from "./SoftwareAttributedDrilldownPanel";
import { SoftwareSafeCachePlanModal } from "./SoftwareSafeCachePlanModal";
import { UninstallWatchModal } from "./UninstallWatchModal";

export interface SoftwarePlanLaunchParams {
  recipe_kind: RecipeKind;
  volume: string;
  software_id: string;
  group: SoftwareUsageGroupDto;
  target_path?: string | null;
  title?: string | null;
  options?: Record<string, unknown>;
}

export interface SoftwareUsageViewProps {
  volume: string;
  data: SoftwareAggregationResponse | null;
  loading: boolean;
  selectedCategory: RuleCategory | null;
  query: string;
  includeSystem: boolean;
  activeInspectedPathHash?: PathHashHex | null;
  remediatedPaths?: Set<string>;
  ignoredPathKeys?: ReadonlySet<string>;
  batchSelectedHashes?: Set<PathHashHex>;
  globalBatchSelectedCount?: number;
  cleanMode?: BatchCleanMode;
  quarantinePolicy?: QuarantineModePolicy;
  onResetFilters: () => void;
  onInspectTarget?: (target: InspectorTargetRef) => void;
  onOpenSoftwarePlan?: (params: SoftwarePlanLaunchParams) => void;
  onOpenPlanLaunch?: (launch: InspectorPlanLaunchRef) => void;
  uninstallSessionsRefreshNonce?: number;
  onSoftwarePlanCompleted?: (
    receipt: PlanReceipt,
    group: SoftwareUsageGroupDto,
  ) => void;
  onToggleBatchItem?: (item: BatchCleanTargetInput) => void;
  onOpenInExplorer?: (fullPath: string) => void;
  onCopyPath?: (fullPath: string) => void;
  onNotice?: (tone: "info" | "danger", message: string) => void;
  onRowContextMenu?: (
    e: ReactMouseEvent<HTMLElement>,
    target: Omit<ContextMenuTarget, "x" | "y">,
  ) => void;
}

const MAX_ICON_BATCH_SIZE = 40;

const SECTION_TEST_ID_PREFIX: Record<SoftwareEntrySectionId, string> = {
  priority_executable: "software-section-priority",
  needs_confirmation: "software-section-confirm",
  protected_or_guide: "software-section-protected",
};

function renderCategorySemanticIcon(category: RuleCategory) {
  const size = 15;
  switch (category) {
    case "ai":
      return <Sparkles size={size} aria-hidden="true" />;
    case "dev":
      return <Code2 size={size} aria-hidden="true" />;
    case "office":
      return <FileText size={size} aria-hidden="true" />;
    case "social":
      return <MessageSquare size={size} aria-hidden="true" />;
    case "entertainment":
      return <Gamepad2 size={size} aria-hidden="true" />;
    case "browser":
      return <Globe size={size} aria-hidden="true" />;
    case "system":
      return <Cpu size={size} aria-hidden="true" />;
    case "orphan":
      return <Ghost size={size} aria-hidden="true" />;
  }
}

function renderHintIcon(hint: SoftwarePlanHintDto | null) {
  const size = 12;
  if (!hint) {
    return <ShieldOff size={size} aria-hidden="true" />;
  }
  switch (hint.hint_kind) {
    case "safe_cache":
      return <ShieldCheck size={size} aria-hidden="true" />;
    case "docker_wsl_slim":
    case "command_slim":
      return <Wrench size={size} aria-hidden="true" />;
    case "old_version_cleanup":
    case "uninstall_residue_review":
      return <History size={size} aria-hidden="true" />;
    case "cloud_dehydrate":
      return <CloudOff size={size} aria-hidden="true" />;
    case "cold_media_archive":
      return <Archive size={size} aria-hidden="true" />;
    case "manual_guide_only":
    case "native_relocate":
      return <FolderOutput size={size} aria-hidden="true" />;
    case "inspect_only":
      return <Info size={size} aria-hidden="true" />;
  }
}

function hintToneClass(hint: SoftwarePlanHintDto | null): string {
  if (!hint) return "hint-tone-muted";
  switch (hint.hint_kind) {
    case "safe_cache":
      return "hint-tone-safe";
    case "docker_wsl_slim":
    case "command_slim":
    case "old_version_cleanup":
    case "uninstall_residue_review":
      return "hint-tone-command";
    case "manual_guide_only":
    case "native_relocate":
    case "cloud_dehydrate":
    case "cold_media_archive":
      return "hint-tone-migrate";
    case "inspect_only":
      return "hint-tone-unknown";
  }
}

function primaryActionButtonClass(hint: SoftwarePlanHintDto): string {
  switch (hint.hint_kind) {
    case "safe_cache":
      return "btn btn-sm btn-green software-primary-action-btn";
    case "docker_wsl_slim":
      return "btn btn-sm software-primary-action-btn tone-command";
    case "command_slim":
    case "old_version_cleanup":
    case "uninstall_residue_review":
      return "btn btn-sm software-primary-action-btn tone-command-soft";
    case "manual_guide_only":
    case "native_relocate":
    case "cloud_dehydrate":
    case "cold_media_archive":
      return "btn btn-sm software-primary-action-btn tone-migrate";
    case "inspect_only":
      return "btn btn-sm software-primary-action-btn tone-unknown";
  }
}

function formatUninstallSessionStatus(status: UninstallSessionStatus): {
  label: string;
  toneClass: string;
} {
  switch (status) {
    case "waiting_uninstall":
      return { label: "待确认卸载", toneClass: "is-waiting" };
    case "still_installed":
      return { label: "仍在已安装列表（已阻断）", toneClass: "is-still-installed" };
    case "residue_ready":
      return { label: "发现可隔离残留", toneClass: "is-residue-ready" };
    case "reclaimed":
      return { label: "残留已回收", toneClass: "is-done" };
    case "no_residue":
      return { label: "无残留", toneClass: "is-done" };
    case "dismissed":
      return { label: "已忽略", toneClass: "is-done" };
  }
}

function formatInstallKindBadge(
  isInstalled: boolean,
  installKind: SoftwareInstallKind,
  category: RuleCategory,
): string {
  if (category === "orphan") {
    return "疑似残留";
  }
  if (installKind === "system") {
    return "系统组件";
  }
  if (installKind === "appx") {
    return isInstalled ? "Store 已安装" : "Store 应用";
  }
  if (isInstalled && installKind === "win32") {
    return "本机已安装";
  }
  return "规则命中";
}

function formatEntryRoleLabel(role: SoftwareEntryRole): string {
  switch (role) {
    case "install_body":
      return "安装本体";
    case "cache_safe":
      return "可直清缓存";
    case "command_target":
      return "专用瘦身";
    case "data_migrate":
      return "建议搬家";
    case "protected":
      return "受保护目录";
    case "attributed_data":
      return "归属数据";
  }
}

function defaultEntryActionLabel(
  entry: SoftwareUsageEntryDto,
  done: boolean,
): string {
  if (done) return "查看";
  const raw = entry.action_labels[0];
  if (raw) {
    if (raw.includes("virtdisk") || raw.includes("虚拟盘")) return "原生压缩";
    if (raw.includes("重建")) return "重建索引";
    if (raw.includes("环境变量") || raw.includes("引流")) return "源头引流";
    if (raw.includes("搬家") || raw.includes("Junction")) return "无损搬家";
    if (raw.includes("隔离区")) return "隔离清理";
    if (raw.length <= 6) return raw;
  }
  switch (entry.risk_state) {
    case "safe":
      return "清理";
    case "command":
      return "瘦身";
    case "migrate":
      return "搬家";
    case "forbidden":
      return "查看";
    case "unknown":
      if (entry.role === "install_body") return "迁移建议";
      if (entry.role === "attributed_data") return "建议/搬家";
      return "鉴定";
  }
}

function roleToneClass(role: SoftwareEntryRole, risk: RiskState): string {
  switch (role) {
    case "install_body":
      return "role-install";
    case "cache_safe":
      return "role-safe";
    case "command_target":
      return "role-command";
    case "data_migrate":
      return "role-migrate";
    case "protected":
      return "role-forbidden";
    case "attributed_data":
      return risk === "unknown" ? "role-unknown" : `role-${risk}`;
  }
}

interface CompositionSegment {
  key: string;
  className: string;
  bytes: number;
  label: string;
}

function buildCompositionSegments(
  group: SoftwareUsageGroupDto,
): CompositionSegment[] {
  const candidates: CompositionSegment[] = [
    {
      key: "install",
      className: "seg-sw-install",
      bytes: group.install_bytes,
      label: "安装本体",
    },
    {
      key: "safe",
      className: "seg-sw-safe",
      bytes: group.safe_bytes,
      label: "安全缓存",
    },
    {
      key: "command",
      className: "seg-sw-command",
      bytes: group.command_bytes,
      label: "专用瘦身",
    },
    {
      key: "migrate",
      className: "seg-sw-migrate",
      bytes: group.migrate_bytes,
      label: "建议搬家",
    },
    {
      key: "forbidden",
      className: "seg-sw-forbidden",
      bytes: group.forbidden_bytes,
      label: "受保护",
    },
    {
      key: "unknown",
      className: "seg-sw-unknown",
      bytes: group.unknown_bytes,
      label: "关联数据",
    },
  ];
  return candidates.filter((seg) => seg.bytes > 0);
}

export function SoftwareUsageView({
  volume,
  data,
  loading,
  selectedCategory,
  query,
  includeSystem,
  activeInspectedPathHash,
  remediatedPaths,
  ignoredPathKeys,
  batchSelectedHashes,
  globalBatchSelectedCount,
  cleanMode = "quarantine",
  quarantinePolicy = "auto",
  onResetFilters,
  onInspectTarget,
  onOpenSoftwarePlan,
  onOpenPlanLaunch,
  uninstallSessionsRefreshNonce = 0,
  onSoftwarePlanCompleted,
  onToggleBatchItem,
  onOpenInExplorer,
  onCopyPath,
  onNotice,
  onRowContextMenu,
}: SoftwareUsageViewProps) {
  const [expandedIds, setExpandedIds] = useState<Set<string>>(() => new Set());
  const [drilldownOpenIds, setDrilldownOpenIds] = useState<Set<string>>(
    () => new Set(),
  );
  const [iconById, setIconById] = useState<Record<string, string>>({});
  const [failedIconIds, setFailedIconIds] = useState<Set<string>>(
    () => new Set(),
  );
  const [uninstallModalGroup, setUninstallModalGroup] =
    useState<SoftwareUsageGroupDto | null>(null);
  const [activeUninstallSessions, setActiveUninstallSessions] = useState<
    UninstallSessionRecordDto[]
  >([]);
  const [scanningSessionId, setScanningSessionId] = useState<string | null>(
    null,
  );
  const [dismissingSessionId, setDismissingSessionId] = useState<string | null>(
    null,
  );
  const [scanResultBySessionId, setScanResultBySessionId] = useState<
    Record<string, ScanUninstallResidueResponseDto>
  >({});
  const [safeCachePlanGroup, setSafeCachePlanGroup] =
    useState<SoftwareUsageGroupDto | null>(null);
  const requestedIconIdsRef = useRef<Set<string>>(new Set());

  // Reset expanded state, drilldown, modal & icon caches when switching volumes so stale IDs never linger across drives.
  useEffect(() => {
    setExpandedIds(new Set());
    setDrilldownOpenIds(new Set());
    setIconById({});
    setFailedIconIds(new Set());
    setUninstallModalGroup(null);
    setSafeCachePlanGroup(null);
    requestedIconIdsRef.current = new Set();
  }, [volume]);

  const refreshActiveUninstallSessions = useCallback(async () => {
    const bridge = getDesktopBridge();
    if (typeof bridge.listUninstallSessions !== "function") {
      setActiveUninstallSessions([]);
      return;
    }
    try {
      const res = await bridge.listUninstallSessions({
        active_only: true,
        limit: 10,
      });
      setActiveUninstallSessions(res.items ?? []);
    } catch {
      // Non-blocking: never break SoftwareUsageView if session store query fails.
    }
  }, []);

  useEffect(() => {
    void refreshActiveUninstallSessions();
  }, [refreshActiveUninstallSessions, uninstallSessionsRefreshNonce, volume]);

  const items = useMemo(() => data?.items ?? [], [data?.items]);
  const maxGroupBytes = useMemo(
    () => Math.max(1, ...items.map((g) => g.total_bytes)),
    [items],
  );
  const totalIgnoredBytes = useMemo(
    () => items.reduce((sum, g) => sum + (g.ignored_bytes ?? 0), 0),
    [items],
  );
  const effectiveGlobalBatchCount =
    globalBatchSelectedCount ?? batchSelectedHashes?.size ?? 0;

  // Layer B: lazily request up to 40 safe local PNG icons per batch for visible installed software.
  useEffect(() => {
    const bridge = getDesktopBridge();
    if (typeof bridge.getSoftwareIcons !== "function" || items.length === 0) {
      return;
    }

    const toFetch: string[] = [];
    for (const g of items) {
      if (!g.is_installed || g.install_kind === "rule_only") continue;
      if (requestedIconIdsRef.current.has(g.software_id)) continue;
      toFetch.push(g.software_id);
      if (toFetch.length >= MAX_ICON_BATCH_SIZE) break;
    }
    if (toFetch.length === 0) {
      return;
    }

    for (const id of toFetch) {
      requestedIconIdsRef.current.add(id);
    }

    let cancelled = false;
    void bridge
      .getSoftwareIcons(volume, toFetch)
      .then((resolved) => {
        if (cancelled || !resolved) return;
        const entries = Object.entries(resolved).filter(
          ([, url]) =>
            typeof url === "string" && url.startsWith("data:image/png;base64,"),
        );
        if (entries.length === 0) return;
        setIconById((prev) => {
          const next = { ...prev };
          for (const [id, url] of entries) {
            next[id] = url;
          }
          return next;
        });
      })
      .catch(() => {
        // Silently keep Layer A semantic domain icons when local icon extraction is unavailable.
      });

    return () => {
      cancelled = true;
    };
  }, [items, volume]);

  const handleOpenUninstallModal = useCallback(
    (group: SoftwareUsageGroupDto) => {
      setUninstallModalGroup(group);
    },
    [],
  );

  const handleUninstallSessionStarted = useCallback(
    (res: BeginUninstallWatchResponseDto) => {
      setActiveUninstallSessions((prev) => {
        const filtered = prev.filter(
          (s) => s.session_id !== res.session.session_id,
        );
        return [res.session, ...filtered];
      });
      setScanResultBySessionId((prev) => {
        if (!(res.session.session_id in prev)) return prev;
        const next = { ...prev };
        delete next[res.session.session_id];
        return next;
      });
    },
    [],
  );

  const handleOpenResiduePlanDrawer = useCallback(
    (
      session: UninstallSessionRecordDto,
      scanResult?: ScanUninstallResidueResponseDto | null,
    ) => {
      const options: Record<string, unknown> = {
        session_id: session.session_id,
        display_name: session.display_name,
        protected_shared_count: scanResult?.protected_shared_paths.length ?? 0,
      };
      if (scanResult && scanResult.protected_shared_paths.length > 0) {
        options.protected_shared_paths = scanResult.protected_shared_paths.map(
          (p) => ({
            path: p.path,
            conflicting_display_names: p.conflicting_display_names,
            reason: p.reason,
          }),
        );
      }
      if (scanResult?.verification?.reason) {
        options.verification_reason = scanResult.verification.reason;
      }

      const planLaunch: InspectorPlanLaunchRef = {
        recipe_kind: "uninstall_residue_reclaim",
        volume,
        software_id: session.software_id,
        target_path: null,
        title: `${session.display_name} · 卸载残留隔离回收`,
        options,
      };

      if (onOpenPlanLaunch) {
        onOpenPlanLaunch(planLaunch);
        return;
      }
      const matchedGroup = items.find(
        (g) => g.software_id === session.software_id,
      );
      if (onOpenSoftwarePlan && matchedGroup) {
        onOpenSoftwarePlan({
          recipe_kind: "uninstall_residue_reclaim",
          volume,
          software_id: session.software_id,
          group: matchedGroup,
          title: planLaunch.title,
          options,
        });
        return;
      }
      onNotice?.("info", "已就绪卸载残留隔离计划，请在右侧处置抽屉中查看");
    },
    [items, onNotice, onOpenPlanLaunch, onOpenSoftwarePlan, volume],
  );

  const handleScanUninstallResidue = useCallback(
    async (session: UninstallSessionRecordDto) => {
      const bridge = getDesktopBridge();
      if (typeof bridge.scanUninstallResidue !== "function") {
        onNotice?.("danger", "当前运行环境不支持扫描卸载残留");
        return;
      }
      setScanningSessionId(session.session_id);
      try {
        const res = await bridge.scanUninstallResidue({
          session_id: session.session_id,
        });
        setScanResultBySessionId((prev) => ({
          ...prev,
          [session.session_id]: res,
        }));
        if (res.status === "no_residue") {
          setActiveUninstallSessions((prev) =>
            prev.filter((s) => s.session_id !== session.session_id),
          );
          onNotice?.(
            "info",
            res.summary || `已确认“${session.display_name}”卸载干净，未发现需清理残留`,
          );
        } else {
          setActiveUninstallSessions((prev) =>
            prev.map((s) =>
              s.session_id === session.session_id ? res.session : s,
            ),
          );
          if (res.status === "still_installed") {
            onNotice?.(
              "danger",
              res.verification.reason ||
                `检测到“${session.display_name}”仍在系统已安装列表中，已阻断残留清理`,
            );
          } else {
            onNotice?.("info", res.summary);
            handleOpenResiduePlanDrawer(res.session, res);
          }
        }
      } catch (err: unknown) {
        const norm = normalizeCommandError(err);
        onNotice?.("danger", norm.message || "扫描卸载残留失败");
      } finally {
        setScanningSessionId((cur) =>
          cur === session.session_id ? null : cur,
        );
      }
    },
    [handleOpenResiduePlanDrawer, onNotice],
  );

  const handleDismissUninstallSession = useCallback(
    async (session: UninstallSessionRecordDto) => {
      const bridge = getDesktopBridge();
      if (typeof bridge.dismissUninstallSession !== "function") return;
      setDismissingSessionId(session.session_id);
      try {
        await bridge.dismissUninstallSession({
          session_id: session.session_id,
        });
        setActiveUninstallSessions((prev) =>
          prev.filter((s) => s.session_id !== session.session_id),
        );
        setScanResultBySessionId((prev) => {
          if (!(session.session_id in prev)) return prev;
          const next = { ...prev };
          delete next[session.session_id];
          return next;
        });
        onNotice?.(
          "info",
          `已归档“${session.display_name}”卸载残留追踪会话`,
        );
      } catch (err: unknown) {
        const norm = normalizeCommandError(err);
        onNotice?.("danger", norm.message || "忽略卸载追踪会话失败");
      } finally {
        setDismissingSessionId((cur) =>
          cur === session.session_id ? null : cur,
        );
      }
    },
    [onNotice],
  );

  const toggleGroup = (softwareId: string) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(softwareId)) {
        next.delete(softwareId);
      } else {
        next.add(softwareId);
      }
      return next;
    });
  };

  const toggleDrilldown = useCallback((softwareId: string) => {
    setDrilldownOpenIds((prev) => {
      const next = new Set(prev);
      if (next.has(softwareId)) {
        next.delete(softwareId);
      } else {
        next.add(softwareId);
      }
      return next;
    });
  }, []);

  const ensureGroupExpanded = useCallback((softwareId: string) => {
    setExpandedIds((prev) => {
      if (prev.has(softwareId)) return prev;
      const next = new Set(prev);
      next.add(softwareId);
      return next;
    });
  }, []);

  const handleGroupKeyDown = (
    e: KeyboardEvent<HTMLDivElement>,
    softwareId: string,
  ) => {
    if (e.target !== e.currentTarget) return;
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      toggleGroup(softwareId);
    }
  };

  const inspectEntry = useCallback(
    (entry: SoftwareUsageEntryDto) => {
      if (!onInspectTarget) return;
      onInspectTarget({
        volume,
        path_hash: entry.path_hash,
        full_path: entry.full_path,
        display_name: entry.identity || entry.name,
        delta_bytes: null,
        allocated_bytes: entry.allocated_bytes,
        is_dir: entry.is_dir,
      });
    },
    [onInspectTarget, volume],
  );

  const handleEntryKeyDown = (
    e: KeyboardEvent<HTMLDivElement>,
    entry: SoftwareUsageEntryDto,
  ) => {
    if (e.target !== e.currentTarget) return;
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      inspectEntry(entry);
    }
  };

  const handleOpenSafeCacheOnlyPreflight = useCallback(
    (group: SoftwareUsageGroupDto) => {
      // Strictly isolated per-software preflight: NEVER touches global batchSelectedHashes.
      setSafeCachePlanGroup(group);
    },
    [],
  );

  const handlePrimaryRecommendationAction = useCallback(
    (group: SoftwareUsageGroupDto, hint: SoftwarePlanHintDto) => {
      if (hint.hint_kind === "safe_cache") {
        handleOpenSafeCacheOnlyPreflight(group);
        return;
      }

      if (hint.hint_kind === "docker_wsl_slim") {
        if (onOpenSoftwarePlan) {
          onOpenSoftwarePlan({
            recipe_kind: "docker_wsl_slim",
            volume,
            software_id: group.software_id,
            group,
          });
          return;
        }
        ensureGroupExpanded(group.software_id);
        const topCmd = group.entries.find(
          (e) =>
            !e.is_ignored &&
            !isPathIgnoredBySet(e.full_path, ignoredPathKeys) &&
            e.role === "command_target",
        );
        if (topCmd && onInspectTarget) {
          inspectEntry(topCmd);
        }
        return;
      }

      if (hint.hint_kind === "command_slim") {
        ensureGroupExpanded(group.software_id);
        const topCmd = group.entries.find(
          (e) =>
            !e.is_ignored &&
            !isPathIgnoredBySet(e.full_path, ignoredPathKeys) &&
            e.role === "command_target",
        );
        if (topCmd && onInspectTarget) {
          inspectEntry(topCmd);
        }
        return;
      }

      if (
        hint.is_executable &&
        hint.recipe_kind &&
        (hint.hint_kind === "native_relocate" ||
          hint.hint_kind === "cloud_dehydrate" ||
          hint.hint_kind === "cold_media_archive" ||
          hint.hint_kind === "old_version_cleanup")
      ) {
        if (onOpenSoftwarePlan) {
          const options: Record<string, unknown> | undefined = hint.adapter_id
            ? { adapter_id: hint.adapter_id }
            : undefined;
          const primaryMigrateEntry = group.entries.find(
            (e) =>
              !e.is_ignored &&
              !isPathIgnoredBySet(e.full_path, ignoredPathKeys) &&
              (e.role === "data_migrate" || e.role === "attributed_data"),
          );
          onOpenSoftwarePlan({
            recipe_kind: hint.recipe_kind,
            volume,
            software_id: group.software_id,
            group,
            target_path:
              hint.recipe_kind === "onedrive_dehydrate"
                ? (primaryMigrateEntry?.full_path ?? null)
                : null,
            options,
          });
          return;
        }
      }

      if (
        hint.hint_kind === "manual_guide_only" ||
        hint.hint_kind === "native_relocate" ||
        hint.hint_kind === "cloud_dehydrate" ||
        hint.hint_kind === "cold_media_archive"
      ) {
        ensureGroupExpanded(group.software_id);
        const topMigrate = group.entries.find(
          (e) =>
            !e.is_ignored &&
            !isPathIgnoredBySet(e.full_path, ignoredPathKeys) &&
            e.role === "data_migrate",
        );
        if (topMigrate && onInspectTarget) {
          inspectEntry(topMigrate);
        }
        return;
      }

      if (hint.hint_kind === "uninstall_residue_review") {
        const matchedSession = activeUninstallSessions.find(
          (s) => s.software_id === group.software_id,
        );
        if (matchedSession) {
          if (matchedSession.status === "residue_ready") {
            handleOpenResiduePlanDrawer(
              matchedSession,
              scanResultBySessionId[matchedSession.session_id],
            );
          } else {
            void handleScanUninstallResidue(matchedSession);
          }
          return;
        }
        ensureGroupExpanded(group.software_id);
        return;
      }

      // `inspect_only`: expand the software group so user inspects attributed directories cleanly.
      ensureGroupExpanded(group.software_id);
    },
    [
      activeUninstallSessions,
      ensureGroupExpanded,
      handleOpenResiduePlanDrawer,
      handleOpenSafeCacheOnlyPreflight,
      handleScanUninstallResidue,
      ignoredPathKeys,
      inspectEntry,
      onInspectTarget,
      onOpenSoftwarePlan,
      scanResultBySessionId,
      volume,
    ],
  );

  const hasActiveFilter =
    selectedCategory !== null || query.trim().length > 0 || !includeSystem;

  return (
    <div
      className="software-view"
      data-testid="software-aggregation-view"
      aria-label="按软件聚合占用视图"
    >
      {/* Fixed Summary Metrics Strip (Four-Caliber Separation & Anti-Double-Count) */}
      {data && (
        <div
          className="software-summary-strip"
          data-testid="software-summary-strip"
        >
          <div className="software-summary-metrics">
            <span className="software-metric-item">
              <span className="software-metric-label">软件数</span>
              <strong className="mono" data-testid="software-total-count">
                {data.total_software_count}
              </strong>
            </span>
            <span className="software-metric-sep" aria-hidden="true" />
            <span
              className="software-metric-item"
              title="已归属软件的有效物理占用总计（已自动扣除被忽略路径与同软件嵌套子目录，绝不代表可直接释放体积）"
            >
              <span className="software-metric-label">有效占用</span>
              <strong className="mono" data-testid="software-aggregated-bytes">
                {formatBytes(data.aggregated_total_bytes)}
              </strong>
            </span>
            <span className="software-metric-sep" aria-hidden="true" />
            <span className="software-metric-item tone-safe">
              <span className="software-metric-label">安全缓存</span>
              <strong className="mono" data-testid="software-safe-bytes">
                {formatBytes(data.total_safe_bytes)}
              </strong>
            </span>
            <span className="software-metric-sep" aria-hidden="true" />
            <span className="software-metric-item tone-command">
              <span className="software-metric-label">专用瘦身</span>
              <strong className="mono" data-testid="software-command-bytes">
                {formatBytes(data.total_command_bytes)}
              </strong>
            </span>
            <span className="software-metric-sep" aria-hidden="true" />
            <span className="software-metric-item tone-migrate">
              <span className="software-metric-label">建议搬家</span>
              <strong className="mono" data-testid="software-migrate-bytes">
                {formatBytes(data.total_migrate_bytes)}
              </strong>
            </span>
            {totalIgnoredBytes > 0 && (
              <>
                <span className="software-metric-sep" aria-hidden="true" />
                <span
                  className="software-metric-item tone-muted"
                  title="已从有效占用及自动计划中扣除的忽略路径占用体积"
                >
                  <span className="software-metric-label">已忽略</span>
                  <strong className="mono" data-testid="software-ignored-bytes">
                    {formatBytes(totalIgnoredBytes)}
                  </strong>
                </span>
              </>
            )}
            <span className="software-metric-sep" aria-hidden="true" />
            <span
              className="software-metric-item tone-muted"
              title="当前扫描卷可见文件实占中未归属到上述软件列表的部分（含被筛选隐藏项与未归属文件）"
            >
              <span className="software-metric-label">其余未归属</span>
              <strong className="mono" data-testid="software-unattributed-bytes">
                {formatBytes(data.unattributed_bytes)}
              </strong>
            </span>
          </div>

          <span
            className="software-dedup-note"
            title="同软件嵌套目录已自动去重，且有效占用、安全缓存、专用瘦身、建议搬家与预计收益严格分列不混加"
          >
            <Info size={12} aria-hidden="true" />
            <span>四口径分列不混加 · 嵌套目录已去重</span>
          </span>
        </div>
      )}

      {/* V1.8 E6.7a Active Uninstall Watch & Pending Residue Review Banner */}
      {activeUninstallSessions.length > 0 && (
        <div
          className="uninstall-watch-banner"
          role="region"
          aria-label="待核查卸载残留追踪横幅"
          data-testid="uninstall-watch-banner"
        >
          <div className="uninstall-watch-banner-head">
            <div className="uninstall-watch-banner-title">
              <History size={13} aria-hidden="true" color="var(--amber)" />
              <span>
                官方卸载追踪中（
                <strong className="mono">{activeUninstallSessions.length}</strong>{" "}
                个待核查会话）
              </span>
            </div>
            <span className="uninstall-watch-banner-note">
              强制复验卸载完成并保护共享厂商目录 · 残留仅走 7 天可恢复隔离区
            </span>
          </div>

          <div className="uninstall-watch-session-list">
            {activeUninstallSessions.map((session) => {
              const statusMeta = formatUninstallSessionStatus(session.status);
              const scanRes = scanResultBySessionId[session.session_id];
              const isScanning = scanningSessionId === session.session_id;
              const isDismissing = dismissingSessionId === session.session_id;
              const selectableCount =
                scanRes?.candidates.filter((c) => c.selectable).length ?? 0;

              return (
                <div
                  key={session.session_id}
                  className={`uninstall-watch-session-item ${statusMeta.toneClass}`}
                  data-testid={`uninstall-session-row-${session.session_id}`}
                >
                  <div className="uninstall-watch-session-main">
                    <div className="uninstall-watch-session-top">
                      <strong className="uninstall-watch-session-name">
                        {session.display_name}
                      </strong>
                      <span
                        className={`meta-chip uninstall-status-chip ${statusMeta.toneClass}`}
                        data-testid={`uninstall-session-status-${session.session_id}`}
                      >
                        {statusMeta.label}
                      </span>
                      <span className="meta-chip mono">
                        卸载前 {formatBytes(session.before_total_bytes)}
                      </span>
                      {session.launch_method === "validated_uninstaller" && (
                        <span className="meta-chip is-quiet">本地卸载向导</span>
                      )}
                    </div>

                    {scanRes?.status === "still_installed" && (
                      <div
                        className="uninstall-session-feedback is-blocked"
                        role="alert"
                        data-testid={`uninstall-still-installed-${session.session_id}`}
                      >
                        <ShieldAlert size={12} aria-hidden="true" />
                        <span>
                          {scanRes.verification.reason ||
                            "检测到该软件仍在系统已安装列表中，已阻断残留清理。请确认官方卸载向导已退出后重试。"}
                        </span>
                      </div>
                    )}

                    {scanRes?.status === "residue_ready" && (
                      <div
                        className="uninstall-session-feedback is-ready"
                        data-testid={`uninstall-residue-summary-${session.session_id}`}
                      >
                        <ShieldCheck size={12} aria-hidden="true" />
                        <span>
                          发现 <strong className="mono">{selectableCount}</strong>{" "}
                          项可隔离残留（默认推荐{" "}
                          <strong className="mono">
                            {formatBytes(scanRes.default_selected_bytes)}
                          </strong>
                          ，总计{" "}
                          <strong className="mono">
                            {formatBytes(scanRes.total_selectable_bytes)}
                          </strong>
                          ）
                          {scanRes.protected_shared_paths.length > 0 && (
                            <>
                              {" "}
                              · 已自动保护{" "}
                              <strong className="mono">
                                {scanRes.protected_shared_paths.length}
                              </strong>{" "}
                              项同厂商共享目录
                            </>
                          )}
                        </span>
                      </div>
                    )}

                    {!scanRes && session.status === "still_installed" && (
                      <div className="uninstall-session-feedback is-blocked">
                        <AlertTriangle size={12} aria-hidden="true" />
                        <span>
                          上次核查时软件仍未完成卸载，请在完成官方卸载后再重新扫描残留。
                        </span>
                      </div>
                    )}
                  </div>

                  <div className="uninstall-watch-session-actions">
                    {session.status === "residue_ready" ? (
                      <>
                        <button
                          type="button"
                          className="btn btn-sm btn-primary"
                          disabled={isScanning || isDismissing}
                          onClick={() =>
                            handleOpenResiduePlanDrawer(session, scanRes)
                          }
                          data-testid={`btn-open-residue-drawer-${session.session_id}`}
                        >
                          <ShieldCheck size={12} aria-hidden="true" />
                          <span>审查并隔离残留</span>
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={isScanning || isDismissing}
                          onClick={() => void handleScanUninstallResidue(session)}
                          data-testid={`btn-scan-uninstall-residue-${session.session_id}`}
                        >
                          {isScanning ? (
                            <Loader2 size={12} className="spin" aria-hidden="true" />
                          ) : (
                            <Search size={12} aria-hidden="true" />
                          )}
                          <span>重新扫描</span>
                        </button>
                      </>
                    ) : (
                      <button
                        type="button"
                        className="btn btn-sm btn-primary"
                        disabled={isScanning || isDismissing}
                        onClick={() => void handleScanUninstallResidue(session)}
                        data-testid={`btn-scan-uninstall-residue-${session.session_id}`}
                      >
                        {isScanning ? (
                          <Loader2 size={12} className="spin" aria-hidden="true" />
                        ) : (
                          <Search size={12} aria-hidden="true" />
                        )}
                        <span>已完成卸载，扫描残留</span>
                      </button>
                    )}

                    <button
                      type="button"
                      className="btn btn-sm btn-ghost"
                      disabled={isScanning || isDismissing}
                      title="忽略并归档此卸载追踪会话"
                      onClick={() => void handleDismissUninstallSession(session)}
                      data-testid={`btn-dismiss-uninstall-session-${session.session_id}`}
                    >
                      <X size={12} aria-hidden="true" />
                      <span>忽略</span>
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Independently Scrollable Software Workbench Table with Sticky Four-Caliber Header */}
      <div className="software-table-wrap">
        <div
          className="software-table-head"
          data-testid="software-table-head"
          role="row"
        >
          <span aria-hidden="true" />
          <span role="columnheader">软件与推荐结论</span>
          <span
            role="columnheader"
            className="col-right"
            title="扣除已忽略项后的当前有效物理占用（不代表可释放）"
          >
            有效占用
          </span>
          <span
            role="columnheader"
            className="col-right"
            title="命中 🟢 可直清缓存的候选体积（与专用瘦身独立分列，绝不混加）"
          >
            安全缓存
          </span>
          <span
            role="columnheader"
            className="col-right"
            title="命中 🟡 专用瘦身命令/虚拟盘的候选体积（与安全缓存独立分列，绝不混加）"
          >
            专用瘦身
          </span>
          <span
            role="columnheader"
            className="col-right"
            title="命中 🟠 建议搬家/引流的候选体积"
          >
            建议搬家
          </span>
          <span
            role="columnheader"
            className="col-right"
            title="经预检或抽样测量后的预计收益区间；未测量时诚实显示「待测量」，绝不用总占用或缓存兜底"
          >
            预计收益
          </span>
          <span role="columnheader" className="col-right">
            推荐处置
          </span>
        </div>

        <div className="software-table-body">
          {loading && !data ? (
            <div className="software-empty-state" aria-busy="true">
              <Loader2 size={20} className="spin" aria-hidden="true" />
              <div className="empty-title">
                正在按软件聚合 {volume}\ 占用数据…
              </div>
              <p className="empty-desc">
                正在合并本机已安装程序、8 大场景域规则命中与正向归属目录。
              </p>
            </div>
          ) : items.length === 0 ? (
            <div className="software-empty-state" data-testid="software-empty-state">
              <Package size={24} aria-hidden="true" className="empty-icon" />
              <div className="empty-title">
                {hasActiveFilter
                  ? "当前筛选条件下暂无匹配的软件占用记录"
                  : `当前卷 ${volume}\\ 暂无超过 1 MB 的已归属软件占用`}
              </div>
              <p className="empty-desc">
                {hasActiveFilter
                  ? "可清空关键词、切换其他场景域，或重新勾选「含系统组件」。"
                  : "可切换至「存量视图」按目录树自由浏览大文件与未知大户。"}
              </p>
              {hasActiveFilter && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={onResetFilters}
                  data-testid="btn-reset-software-filters"
                >
                  <RotateCcw size={12} aria-hidden="true" />
                  <span>重置筛选</span>
                </button>
              )}
            </div>
          ) : (
            items.map((group) => {
              const isExpanded = expandedIds.has(group.software_id);
              const segments = buildCompositionSegments(group);
              const barScalePct = Math.max(
                4,
                ratioPercent(group.total_bytes, maxGroupBytes),
              );
              const barTooltip = segments
                .map((s) => `${s.label} ${formatBytes(s.bytes)}`)
                .join(" · ");
              const canSystemUninstall =
                group.is_installed && group.install_kind !== "system";
              const iconDataUrl =
                !failedIconIds.has(group.software_id)
                  ? iconById[group.software_id]
                  : undefined;
              const categoryLabel = formatRuleCategoryLabel(group.category);
              const hint = resolveSoftwarePlanHint(group);
              const conclusionText =
                hint?.headline ??
                resolveFallbackConclusion(group, canSystemUninstall);
              const conclusionTooltip = hint?.detail ?? conclusionText;
              const estimate = formatEstimatedReclaim(group.estimated_reclaim);
              const ignoredBytes = group.ignored_bytes ?? 0;

              const sections = isExpanded
                ? partitionSoftwareEntries(group.entries, ignoredPathKeys)
                : [];
              const activeSafeEntries = group.entries.filter((e) => {
                const isDone = Boolean(
                  remediatedPaths?.has(e.full_path.toLowerCase()),
                );
                const isIgn =
                  Boolean(e.is_ignored) ||
                  isPathIgnoredBySet(e.full_path, ignoredPathKeys);
                return e.role === "cache_safe" && !isIgn && !isDone;
              });
              const canPreflightSafeCacheOnly = activeSafeEntries.length > 0;
              const hasAttributedData =
                group.unknown_bytes > 0 ||
                group.entries.some((e) => e.role === "attributed_data");
              const isDrilldownOpen = drilldownOpenIds.has(group.software_id);

              return (
                <div
                  key={group.software_id}
                  className={`software-group-block ${isExpanded ? "is-expanded" : ""}`}
                  data-testid="software-group-block"
                >
                  <div
                    className={`software-group-row ${isExpanded ? "expanded" : ""}`}
                    role="button"
                    tabIndex={0}
                    aria-expanded={isExpanded}
                    onClick={() => toggleGroup(group.software_id)}
                    onKeyDown={(e) => handleGroupKeyDown(e, group.software_id)}
                    data-testid={`software-group-row-${group.software_id}`}
                  >
                    <div className="software-col-twist">
                      {isExpanded ? (
                        <ChevronDown size={14} aria-hidden="true" />
                      ) : (
                        <ChevronRight size={14} aria-hidden="true" />
                      )}
                    </div>

                    {/* Col 1: Software identity + deterministic recommendation conclusion + micro composition bar */}
                    <div className="software-col-name">
                      <span
                        className={`software-icon-badge sw-domain-${group.category} ${iconDataUrl ? "has-extracted" : ""}`}
                        title={categoryLabel}
                        data-testid={`software-icon-${group.software_id}`}
                        data-icon-layer={iconDataUrl ? "extracted" : "domain"}
                      >
                        {iconDataUrl ? (
                          <img
                            src={iconDataUrl}
                            alt=""
                            className="software-app-icon-img"
                            width={20}
                            height={20}
                            onError={() => {
                              setFailedIconIds((prev) => {
                                if (prev.has(group.software_id)) return prev;
                                const next = new Set(prev);
                                next.add(group.software_id);
                                return next;
                              });
                            }}
                          />
                        ) : (
                          renderCategorySemanticIcon(group.category)
                        )}
                      </span>
                      <div className="software-name-text">
                        <div className="software-name-top">
                          <span
                            className="software-display-name truncate"
                            title={group.display_name}
                          >
                            {group.display_name}
                          </span>
                          <span className="meta-chip software-install-badge">
                            {formatInstallKindBadge(
                              group.is_installed,
                              group.install_kind,
                              group.category,
                            )}
                          </span>
                          <span className="software-entry-count-inline mono">
                            {group.entry_count} 项
                          </span>
                        </div>
                        <div
                          className={`software-recommendation-line ${hintToneClass(hint)}`}
                          title={conclusionTooltip}
                          data-testid={`software-recommendation-${group.software_id}`}
                        >
                          {renderHintIcon(hint)}
                          <span className="truncate">{conclusionText}</span>
                          {hint?.conflict_count != null &&
                            hint.conflict_count > 0 && (
                              <span
                                className="meta-chip dormant-chip-warn"
                                data-testid={`software-conflict-badge-${group.software_id}`}
                              >
                                {hint.conflict_count} 项冲突
                              </span>
                            )}
                        </div>
                        <div className="software-name-foot" title={barTooltip || (group.publisher ?? categoryLabel)}>
                          <span className="software-name-sub truncate">
                            {group.publisher ?? categoryLabel}
                          </span>
                          {segments.length > 0 && (
                            <div
                              className="software-comp-track software-comp-micro"
                              role="img"
                              aria-label={`${group.display_name} 占用构成：${barTooltip}`}
                            >
                              <div
                                className="software-comp-bar"
                                style={{ width: `${barScalePct.toFixed(1)}%` }}
                              >
                                {segments.map((seg) => (
                                  <div
                                    key={seg.key}
                                    className={`software-comp-seg ${seg.className}`}
                                    style={{
                                      width: `${ratioPercent(seg.bytes, group.total_bytes).toFixed(2)}%`,
                                    }}
                                  />
                                ))}
                              </div>
                            </div>
                          )}
                        </div>
                      </div>
                    </div>

                    {/* Col 2: Effective Occupied Bytes (+ ignored deduction note) */}
                    <div
                      className="software-col-num mono software-total-val"
                      data-testid={`software-col-total-${group.software_id}`}
                      title={
                        ignoredBytes > 0
                          ? `有效占用 ${formatBytes(group.total_bytes)} + 已忽略 ${formatBytes(ignoredBytes)} = 原始占用 ${formatBytes(group.total_bytes + ignoredBytes)}`
                          : `当前有效物理占用 ${formatBytes(group.total_bytes)}（不直接等同可释放体积）`
                      }
                    >
                      <div className="software-metric-stack">
                        <span>{formatBytes(group.total_bytes)}</span>
                        {ignoredBytes > 0 && (
                          <span
                            className="software-sub-metric"
                            data-testid={`software-ignored-note-${group.software_id}`}
                          >
                            已忽略 {formatBytes(ignoredBytes)}
                          </span>
                        )}
                      </div>
                    </div>

                    {/* Col 3: Actionable Safe Cache Bytes (never mixed with command_bytes) */}
                    <div
                      className="software-col-num mono"
                      data-testid={`software-col-safe-${group.software_id}`}
                    >
                      {group.safe_bytes > 0 ? (
                        <span className="val-safe">
                          {formatBytes(group.safe_bytes)}
                        </span>
                      ) : (
                        <span className="val-zero">—</span>
                      )}
                    </div>

                    {/* Col 4: Actionable Command Slim Bytes (never mixed with safe_bytes) */}
                    <div
                      className="software-col-num mono"
                      data-testid={`software-col-command-${group.software_id}`}
                    >
                      {group.command_bytes > 0 ? (
                        <span className="val-command">
                          {formatBytes(group.command_bytes)}
                        </span>
                      ) : (
                        <span className="val-zero">—</span>
                      )}
                    </div>

                    {/* Col 5: Actionable Migrate Bytes */}
                    <div
                      className="software-col-num mono"
                      data-testid={`software-col-migrate-${group.software_id}`}
                    >
                      {group.migrate_bytes > 0 ? (
                        <span className="val-migrate">
                          {formatBytes(group.migrate_bytes)}
                        </span>
                      ) : (
                        <span className="val-zero">—</span>
                      )}
                    </div>

                    {/* Col 6: Estimated Reclaim Range (never falls back to total_bytes or safe_bytes) */}
                    <div
                      className="software-col-num mono"
                      data-testid={`software-col-estimate-${group.software_id}`}
                      title={estimate.tooltip}
                    >
                      {estimate.isMeasured ? (
                        <div className="software-metric-stack">
                          <span className="val-estimate">{estimate.text}</span>
                          {estimate.confidenceLabel && (
                            <span className="software-sub-metric">
                              {estimate.confidenceLabel}
                            </span>
                          )}
                        </div>
                      ) : (
                        <span className="val-unmeasured">{estimate.text}</span>
                      )}
                    </div>

                    {/* Col 7: Primary Recommendation Action + Secondary System Uninstall */}
                    <div className="software-col-actions">
                      {hint && (
                        <button
                          type="button"
                          className={primaryActionButtonClass(hint)}
                          title={hint.detail}
                          data-testid={`btn-software-primary-action-${group.software_id}`}
                          data-role-tier="primary"
                          data-hint-kind={hint.hint_kind}
                          onClick={(e) => {
                            e.stopPropagation();
                            handlePrimaryRecommendationAction(group, hint);
                          }}
                        >
                          {renderHintIcon(hint)}
                          <span>{hint.action_label}</span>
                        </button>
                      )}
                      {canSystemUninstall && (
                        <button
                          type="button"
                          className="btn btn-sm btn-ghost software-uninstall-secondary-btn"
                          title={`次级入口：打开官方卸载并追踪“${group.display_name}”卸载后残留（默认跳转 Windows 应用设置页，残留仅走隔离区）`}
                          data-testid={`btn-software-uninstall-${group.software_id}`}
                          data-role-tier="secondary"
                          onClick={(e) => {
                            e.stopPropagation();
                            handleOpenUninstallModal(group);
                          }}
                        >
                          <ExternalLink size={11} aria-hidden="true" />
                          <span>卸载并追踪</span>
                        </button>
                      )}
                    </div>
                  </div>

                  {isExpanded && (
                    <div
                      className="software-entries-panel"
                      data-testid={`software-entries-${group.software_id}`}
                    >
                      {/* Isolated per-software safe cache preflight entry, AttributedData drilldown & ignored deduction note */}
                      {(canPreflightSafeCacheOnly ||
                        hasAttributedData ||
                        ignoredBytes > 0) && (
                        <div
                          className="software-panel-toolbar"
                          data-testid={`software-panel-toolbar-${group.software_id}`}
                        >
                          <div className="software-panel-toolbar-left">
                            {canPreflightSafeCacheOnly && (
                              <button
                                type="button"
                                className="btn btn-sm btn-green"
                                onClick={() =>
                                  handleOpenSafeCacheOnlyPreflight(group)
                                }
                                data-testid={`btn-software-safe-cache-only-${group.software_id}`}
                                title="仅针对当前软件的未忽略安全缓存生成独立预检计划，绝不夹带全局批量勾选"
                              >
                                <ShieldCheck size={12} aria-hidden="true" />
                                <span>仅预检本软件安全缓存</span>
                              </button>
                            )}
                            {hasAttributedData && (
                              <button
                                type="button"
                                className={`btn btn-sm ${isDrilldownOpen ? "btn-primary" : ""}`}
                                onClick={() =>
                                  toggleDrilldown(group.software_id)
                                }
                                aria-expanded={isDrilldownOpen}
                                data-testid={`btn-software-drilldown-${group.software_id}`}
                                title="只读展开 Top 20 未知归属子目录画像并匹配 V1.7 可执行适配器与能力元数据卡"
                              >
                                <FolderSearch size={12} aria-hidden="true" />
                                <span>
                                  {isDrilldownOpen
                                    ? "收起未知目录下钻"
                                    : "下钻分析未知目录"}
                                </span>
                              </button>
                            )}
                            {canPreflightSafeCacheOnly && (
                              <span className="software-panel-scope-hint">
                                独立预检本软件 {activeSafeEntries.length} 项安全缓存
                                {effectiveGlobalBatchCount > 0
                                  ? `（与全局已勾 ${effectiveGlobalBatchCount} 项严格隔离）`
                                  : "（不夹带全局批选）"}
                              </span>
                            )}
                          </div>
                          {ignoredBytes > 0 && (
                            <span className="software-panel-ignored-hint mono">
                              已扣除忽略路径 {formatBytes(ignoredBytes)}
                            </span>
                          )}
                        </div>
                      )}

                      {hasAttributedData && isDrilldownOpen && (
                        <SoftwareAttributedDrilldownPanel
                          volume={volume}
                          group={group}
                          onInspectTarget={onInspectTarget}
                          onLaunchPlan={
                            onOpenSoftwarePlan
                              ? (launch) =>
                                  onOpenSoftwarePlan({
                                    recipe_kind: launch.recipe_kind,
                                    volume,
                                    software_id: group.software_id,
                                    group,
                                    target_path: launch.target_path,
                                    title: launch.title,
                                    options: launch.options,
                                  })
                              : undefined
                          }
                        />
                      )}

                      {/* Three-section grouped breakdown (Spec 08 §7.2) */}
                      {sections.map((section) => (
                        <div
                          key={section.id}
                          className={`software-entry-section section-tone-${section.tone}`}
                          data-testid={`${SECTION_TEST_ID_PREFIX[section.id]}-${group.software_id}`}
                        >
                          <div className="software-entry-section-head">
                            <div className="software-entry-section-title-group">
                              <span
                                className={`software-section-dot dot-${section.tone}`}
                                aria-hidden="true"
                              />
                              <span className="software-entry-section-title">
                                {section.title}
                              </span>
                              <span className="meta-chip mono">
                                {section.entries.length} 项
                              </span>
                              <span className="software-entry-section-sub">
                                {section.subtitle}
                              </span>
                            </div>
                            <div className="software-entry-section-total mono">
                              {section.subtotalBytes > 0
                                ? formatBytes(section.subtotalBytes)
                                : section.ignoredBytes > 0
                                  ? `已忽略 ${formatBytes(section.ignoredBytes)}`
                                  : "0 B"}
                            </div>
                          </div>

                          <div className="software-entry-section-list">
                            {section.entries.map((entry) => {
                              const done = Boolean(
                                remediatedPaths?.has(
                                  entry.full_path.toLowerCase(),
                                ),
                              );
                              const isIgnored =
                                Boolean(entry.is_ignored) ||
                                isPathIgnoredBySet(
                                  entry.full_path,
                                  ignoredPathKeys,
                                );
                              const canBatch =
                                Boolean(onToggleBatchItem) &&
                                entry.role === "cache_safe" &&
                                entry.risk_state === "safe" &&
                                !done &&
                                !isIgnored;
                              const isChecked = Boolean(
                                batchSelectedHashes?.has(entry.path_hash),
                              );
                              const isSelected =
                                activeInspectedPathHash === entry.path_hash;
                              const actionLabel = defaultEntryActionLabel(
                                entry,
                                done,
                              );
                              const hasDeductedChildren =
                                !entry.is_nested_under_sibling &&
                                entry.effective_bytes < entry.allocated_bytes;

                              return (
                                <div
                                  key={`${group.software_id}:${entry.path_hash}`}
                                  className={`software-entry-row ${isSelected ? "selected" : ""} ${done ? "is-done" : ""} ${isIgnored ? "is-ignored" : ""}`}
                                  role={onInspectTarget ? "button" : undefined}
                                  tabIndex={onInspectTarget ? 0 : undefined}
                                  onClick={() => inspectEntry(entry)}
                                  onKeyDown={(e) =>
                                    handleEntryKeyDown(e, entry)
                                  }
                                  onContextMenu={(e) => {
                                    if (!onRowContextMenu) return;
                                    onRowContextMenu(e, {
                                      fullPath: entry.full_path,
                                      displayName: entry.identity || entry.name,
                                      isIgnored,
                                      canInspect: Boolean(onInspectTarget),
                                      onInspect: onInspectTarget
                                        ? () => inspectEntry(entry)
                                        : undefined,
                                    });
                                  }}
                                  data-testid="software-entry-row"
                                >
                                  <div className="software-entry-chk">
                                    {canBatch ? (
                                      <input
                                        type="checkbox"
                                        className="row-chk"
                                        checked={isChecked}
                                        aria-label={`勾选批量清理 ${entry.identity || entry.name}`}
                                        data-testid={`software-batch-chk-${entry.path_hash}`}
                                        onClick={(e) => e.stopPropagation()}
                                        onChange={() =>
                                          onToggleBatchItem?.({
                                            path_hash: entry.path_hash,
                                            full_path: entry.full_path,
                                            identity:
                                              entry.identity || entry.name,
                                            risk_state: entry.risk_state,
                                            allocated_bytes:
                                              entry.allocated_bytes,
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

                                  <div className="software-entry-main">
                                    <div className="software-entry-title-row">
                                      <span
                                        className={`meta-chip software-role-pill ${roleToneClass(entry.role, entry.risk_state)}`}
                                      >
                                        {formatEntryRoleLabel(entry.role)}
                                      </span>
                                      <span
                                        className="software-entry-identity truncate"
                                        title={entry.identity || entry.name}
                                      >
                                        {entry.identity || entry.name}
                                      </span>
                                      {entry.is_nested_under_sibling && (
                                        <span
                                          className="meta-chip software-nested-note"
                                          data-testid={`nested-sibling-hint-${entry.path_hash}`}
                                          title="该子目录位于同一软件已统计的上级目录内，已从上级净计中扣除，总计不会重复相加"
                                        >
                                          已含于上级目录，总计不重复计入
                                        </span>
                                      )}
                                      {isIgnored && (
                                        <span
                                          className="meta-chip ignored-tag"
                                          data-testid={`ignored-badge-${entry.path_hash}`}
                                        >
                                          已忽略
                                        </span>
                                      )}
                                      {done && (
                                        <span className="meta-chip base-tag">
                                          已治理
                                        </span>
                                      )}
                                    </div>
                                    <div
                                      className="software-entry-path mono truncate"
                                      title={entry.full_path}
                                    >
                                      {entry.full_path}
                                    </div>
                                  </div>

                                  <div className="software-entry-risk">
                                    {entry.role === "install_body" &&
                                    entry.risk_state === "unknown" ? (
                                      <span
                                        className="risk-badge risk-install-body"
                                        data-testid="software-install-body-badge"
                                        title="已识别的软件安装目录，如需释放请通过 Windows 系统设置或官方卸载程序卸载，请勿直接删除"
                                      >
                                        系统卸载
                                      </span>
                                    ) : (
                                      <RiskBadge state={entry.risk_state} />
                                    )}
                                  </div>

                                  <div className="software-entry-size mono">
                                    <span>
                                      {formatBytes(entry.allocated_bytes)}
                                    </span>
                                    {hasDeductedChildren && (
                                      <span
                                        className="software-entry-effective"
                                        title={`已扣除同组子目录体积，当前行净计入软件总计 ${formatBytes(entry.effective_bytes)}`}
                                      >
                                        净计 {formatBytes(entry.effective_bytes)}
                                      </span>
                                    )}
                                  </div>

                                  <div className="software-entry-action">
                                    {onOpenInExplorer && onCopyPath && (
                                      <RowQuickActions
                                        fullPath={entry.full_path}
                                        displayName={
                                          entry.identity || entry.name
                                        }
                                        onOpenInExplorer={onOpenInExplorer}
                                        onCopyPath={onCopyPath}
                                      />
                                    )}
                                    {entry.role === "install_body" &&
                                      canSystemUninstall && (
                                        <button
                                          type="button"
                                          className="btn btn-sm software-entry-uninstall-btn"
                                          title={`启动官方卸载并追踪“${group.display_name}”残留`}
                                          data-testid={`btn-entry-software-uninstall-${entry.path_hash}`}
                                          onClick={(e) => {
                                            e.stopPropagation();
                                            handleOpenUninstallModal(group);
                                          }}
                                        >
                                          <ExternalLink
                                            size={11}
                                            aria-hidden="true"
                                          />
                                          <span>卸载并追踪</span>
                                        </button>
                                      )}
                                    <button
                                      type="button"
                                      className="btn btn-sm slimming-action-btn"
                                      title={`打开处置抽屉：${entry.identity || entry.name}`}
                                      data-testid={`btn-inspect-software-entry-${entry.path_hash}`}
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        inspectEntry(entry);
                                      }}
                                    >
                                      <span className="truncate">
                                        {actionLabel}
                                      </span>
                                      <ChevronRight
                                        size={12}
                                        aria-hidden="true"
                                      />
                                    </button>
                                  </div>
                                </div>
                              );
                            })}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      </div>

      {/* Isolated Per-Software Safe Cache Preflight Modal (NEVER mixes global batch selection) */}
      <SoftwareSafeCachePlanModal
        open={safeCachePlanGroup !== null}
        volume={volume}
        group={safeCachePlanGroup}
        initialCleanMode={cleanMode}
        initialQuarantinePolicy={quarantinePolicy}
        globalBatchSelectedCount={effectiveGlobalBatchCount}
        onClose={() => setSafeCachePlanGroup(null)}
        onCompleted={onSoftwarePlanCompleted}
      />

      {/* V1.8 E6.7a Official Uninstall Watch Modal */}
      <UninstallWatchModal
        open={uninstallModalGroup !== null}
        volume={volume}
        group={uninstallModalGroup}
        onClose={() => setUninstallModalGroup(null)}
        onSessionStarted={handleUninstallSessionStarted}
        onNotice={onNotice}
      />
    </div>
  );
}
