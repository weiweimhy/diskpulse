import {
  AlertTriangle,
  Archive,
  ArrowLeft,
  ArrowUpRight,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  FolderOpen,
  HardDrive,
  Info,
  Layers,
  Loader2,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Square,
  Terminal,
  Trash2,
  X,
  Zap,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { getDesktopBridge, normalizeCommandError } from "../services/bridge";
import {
  formatBytes,
  formatCount,
  formatRuleCategoryLabel,
  formatSignedDelta,
  formatTimestamp,
} from "../services/format";
import {
  notifyLongTaskIfEligible,
  truncatePathForNotification,
} from "../services/notifications";
import type {
  ActionDryRunPlanDto,
  ActionExecutionResultDto,
  BatchCleanMode,
  DirectoryProfileDto,
  EnvMigrationMode,
  GovernanceTabId,
  HelperStatus,
  InspectorPlanLaunchRef,
  InspectorTargetRef,
  JunctionSuitability,
  LockingProcessDto,
  OperationProgressEventDto,
  PathHashHex,
  PlanReceipt,
  QuarantineModePolicy,
  RemediationActionOptionDto,
  RemediationActionRequest,
  RemediationInspectionDto,
} from "../types/ipc";
import {
  ActionPlanExecutionPanel,
  formatVolumeFreeDeltaText,
  validateDockerExpertParams,
} from "./ActionPlanExecutionPanel";
import { RiskBadge } from "./RiskBadge";

const ORIGIN_LABELS: Record<string, string> = {
  yaml_rule: "内置清理规则",
  structural_fingerprint: "目录结构特征",
  orphan_leftover: "已卸载软件残留检测",
  installed_software: "已安装软件识别",
  structural_container: "系统/应用容器保护",
  system_blacklist: "系统核心保护边界",
  system_recycle_bin: "系统回收站接口",
  large_file_vhdx: "大型虚拟磁盘镜像",
  ntfs_meta: "NTFS 文件系统元文件",
};

function formatOriginLabel(originKind: string | null | undefined): string {
  if (!originKind) return "本地规则匹配";
  return ORIGIN_LABELS[originKind] ?? "本地规则匹配";
}

const PARTIAL_RECLAIM_COMMAND_TEMPLATES = new Set<string>([
  "windows_search_rebuild",
  "compact_vhdx",
  "dism_start_component_cleanup",
  "pnputil_delete_old_drivers",
  "vssadmin_resize_shadowstorage",
  "pnpm_store_prune",
  "docker_builder_prune",
]);

const JUNCTION_SUITABILITY_META: Record<
  JunctionSuitability,
  { label: string; className: string }
> = {
  recommended: { label: "目录联接可行", className: "is-recommended" },
  caution: { label: "目录联接需谨慎", className: "is-caution" },
  forbidden: { label: "禁建目录联接", className: "is-forbidden" },
};

function formatGovernanceCtaLabel(tab: GovernanceTabId): string {
  switch (tab) {
    case "quarantine":
      return "查看隔离区";
    case "junction":
      return "查看搬家记录";
    case "env":
      return "查看改道记录";
    case "wof":
      return "查看 WOF 压缩记录";
    case "audit":
      return "查看审计日志";
  }
}

const NON_PERSONAL_USER_DIRS_RE =
  /^(?:public|default|default user|all users)$/i;

function escapeRegExpLiteral(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function redactWindowsUserProfilePath(
  rawPath: string,
  userProfile?: string | null,
): string {
  const normalized = rawPath.replace(/\//g, "\\");
  const cleanProfile = userProfile
    ?.trim()
    .replace(/\//g, "\\")
    .replace(/\\+$/, "");
  if (cleanProfile) {
    const normLower = normalized.toLowerCase();
    const profLower = cleanProfile.toLowerCase();
    if (
      normLower === profLower ||
      (normLower.startsWith(profLower) &&
        normalized.charAt(cleanProfile.length) === "\\")
    ) {
      return `%USERPROFILE%${normalized.slice(cleanProfile.length)}`;
    }
  }
  const driveRedacted = normalized.replace(
    /^([A-Za-z]:\\Users\\)(?!Public(?:\\|$)|Default(?:\\|$)|Default User(?:\\|$)|All Users(?:\\|$))[^\\]+/i,
    "%USERPROFILE%",
  );
  if (driveRedacted !== normalized) {
    return driveRedacted;
  }
  return normalized.replace(
    /^(\\\\[^\\]+\\[^\\]+\\Users\\)(?!Public(?:\\|$)|Default(?:\\|$)|Default User(?:\\|$)|All Users(?:\\|$))[^\\]+/i,
    "%USERPROFILE%",
  );
}

function redactEmbeddedUserPathsInText(
  text: string,
  userProfile?: string | null,
): string {
  let out = text;
  const cleanProfile = userProfile
    ?.trim()
    .replace(/\//g, "\\")
    .replace(/\\+$/, "");
  if (cleanProfile) {
    const pattern = cleanProfile
      .split("\\")
      .map(escapeRegExpLiteral)
      .join("[\\\\/]");
    const profileRe = new RegExp(
      `${pattern}(?=$|[\\\\/\\s"'\\)\\]\\},;:])`,
      "gi",
    );
    out = out.replace(profileRe, "%USERPROFILE%");
  }
  out = out.replace(
    /(?:[A-Za-z]:[\\/]|\\\\[^\\/\s"'()[\]{},;:]+[\\/][^\\/\s"'()[\]{},;:]+[\\/])users[\\/]([^\\/\r\n"'()[\]{},;:]+)/gi,
    (match, username: string) => {
      const trimmedUser = username.trim();
      if (
        !trimmedUser ||
        trimmedUser.startsWith("%") ||
        NON_PERSONAL_USER_DIRS_RE.test(trimmedUser)
      ) {
        return match;
      }
      return "%USERPROFILE%";
    },
  );
  return out;
}

function redactDepth2Subdirs(
  fullPath: string,
  subdirs: string[],
  userProfile?: string | null,
): string[] {
  const baseTrimmed = fullPath.trim().replace(/\//g, "\\").replace(/\\+$/, "");
  const baseAlreadyInsideProfile = redactWindowsUserProfilePath(
    baseTrimmed,
    userProfile,
  ).startsWith("%USERPROFILE%");
  return subdirs.map((sub) => {
    if (!baseAlreadyInsideProfile) {
      const candidate = `${baseTrimmed}\\${sub}`;
      const redacted = redactWindowsUserProfilePath(candidate, userProfile);
      if (redacted.startsWith("%USERPROFILE%")) {
        return redacted;
      }
    }
    return redactEmbeddedUserPathsInText(sub, userProfile);
  });
}

function buildRedactedDiagnosticSummary(
  inspection: RemediationInspectionDto,
  profile: DirectoryProfileDto | null,
  userProfile?: string | null,
): string {
  const redactedPath = redactWindowsUserProfilePath(
    inspection.full_path,
    userProfile,
  );
  const lines: string[] = [
    "# DiskPulse 脱敏目录诊断摘要（未读取文件内容）",
    `- 脱敏路径: \`${redactedPath}\``,
    `- 占用体积: ${formatBytes(inspection.allocated_bytes)}`,
    `- 当前风险态: ${inspection.risk_state}`,
  ];
  if (inspection.attributed_software) {
    lines.push(
      `- 归属软件: ${inspection.attributed_software.display_name}${inspection.attributed_software.publisher ? ` (${inspection.attributed_software.publisher})` : ""}`,
    );
  }
  if (profile) {
    lines.push(
      `- 文件/子目录数: ${profile.file_count} 文件 / ${profile.dir_count} 目录`,
    );
    if (profile.extensions_top.length > 0) {
      lines.push(
        `- Top 扩展名: ${profile.extensions_top
          .slice(0, 3)
          .map((e) => e.label || `${e.extension} (${(e.share_bps / 100).toFixed(1)}%)`)
          .join(", ")}`,
      );
    }
    if (profile.depth2_subdirs.length > 0) {
      const redactedSubdirs = redactDepth2Subdirs(
        inspection.full_path,
        profile.depth2_subdirs.slice(0, 10),
        userProfile,
      );
      lines.push(`- 深度≤2子目录: ${redactedSubdirs.join(", ")}`);
    }
    if (profile.signer_summary) {
      lines.push(
        `- 签名信息: ${redactEmbeddedUserPathsInText(profile.signer_summary, userProfile)}`,
      );
    }
  }
  lines.push(
    `- 推荐外部 Agent 命令: \`diskpulse-cli inspect --path "${redactedPath}" --redact-paths --format json\``,
  );
  return lines.join("\n");
}

function buildConciseSummaryText(
  inspection: RemediationInspectionDto,
): string {
  const summary = inspection.explain_summary?.trim() ?? "";
  const impact = inspection.explain_impact?.trim() ?? "";
  if (inspection.risk_state === "unknown" && !inspection.is_container) {
    if (
      summary.includes("尚未命中") ||
      summary.includes("尚未匹配") ||
      !summary
    ) {
      return "尚未匹配已知清理规则，默认禁止直接删除。请先查看目录成分，或复制脱敏诊断摘要 / 调用 diskpulse-cli inspect 交由外部 AI Agent 分析。";
    }
  }
  if (summary && impact && summary !== impact && !summary.includes(impact)) {
    return `${summary} ${impact}`;
  }
  return summary || impact;
}

function normalizeUserTargetPathInput(raw: string): string {
  const trimmed = raw.trim();
  if (
    trimmed.length >= 2 &&
    trimmed.startsWith('"') &&
    trimmed.endsWith('"')
  ) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

function formatExecErrorHeading(code: string): string {
  switch (code) {
    case "elevation_cancelled":
      return "已取消 UAC 提权：";
    case "operation_cancelled":
      return "已安全取消：";
    case "file_locked":
      return "文件正被占用：";
    case "protected_path":
    case "junction_forbidden":
      return "白名单/安全黑名单已拦截：";
    case "permission_denied":
      return "权限不足或 ACL 拒绝：";
    case "unsupported_command":
      return "当前提权助手/服务版本不支持白名单提权搬家：";
    case "command_execution_failed":
    case "internal_error":
      return "执行未完成：";
    default:
      return `执行未完成 (${code})：`;
  }
}

/**
 * Determines whether a completed remediation action substantively removed or replaced
 * the target source path itself (and therefore should lock the path as "已治理" until
 * the next volume scan or restore).
 *
 * Actions that keep the original directory on disk—such as `env_redirect` in
 * `redirect_only` / `copy_and_keep_source` mode, `quarantine` with `children_only`,
 * or in-place maintenance `command`s—must NOT permanently lock sibling action tabs.
 */
export function didActionRemoveOrReplaceSource(
  result: ActionExecutionResultDto,
  request?: RemediationActionRequest | null,
): boolean {
  if (!result.success) return false;
  switch (result.action_kind) {
    case "migrate":
    case "native_move":
      return true;
    case "quarantine":
      return !result.summary.includes("源目录本体已保留");
    case "env_redirect":
      if (request?.env_migration_mode !== "move_to_target") {
        return false;
      }
      return !result.warnings.some(
        (w) =>
          w.includes("保留") ||
          w.includes("未完全成功") ||
          w.includes("暂不计入释放空间"),
      );
    case "command":
      return false;
  }
}

/**
 * Selects the default data migration strategy for `env_redirect` actions inside the Inspector
 * Drawer: for real, non-protected directories that are not hardlink-sensitive `command` caches
 * (such as 🟠 `migrate` model/SDK/env folders and 🟢 `safe` caches), automatically move (cut)
 * existing contents to the new folder and remove the old folder after SHA-256 verification.
 */
export function getDefaultEnvMigrationMode(
  inspection: RemediationInspectionDto | null,
): EnvMigrationMode {
  if (!inspection) return "redirect_only";
  if (
    inspection.is_dir &&
    !inspection.is_reparse_point &&
    !inspection.is_protected_delete &&
    inspection.risk_state !== "command"
  ) {
    return "move_to_target";
  }
  return "redirect_only";
}

export function resolveGovernanceTabForResult(
  result: ActionExecutionResultDto,
): GovernanceTabId {
  if (result.quarantine_item_id != null) return "quarantine";
  if (result.junction_entry_id != null) return "junction";
  if (result.action_kind === "env_redirect" || result.companion_env_applied) {
    return "env";
  }
  return "audit";
}

export interface InspectorDrawerProps {
  target: InspectorTargetRef | null;
  /** Active Windows `%USERPROFILE%` path from bootstrap for custom-profile redaction. */
  userProfile?: string | null;
  /** Global default clean mode used to initialize local session state for each target. */
  cleanMode?: BatchCleanMode;
  /** Explicitly persists the current clean mode as global default (ONLY on user click). */
  onPromoteCleanModeDefault?: (mode: BatchCleanMode) => void;
  /** Deprecated alias kept for standalone tests; invoked ONLY when promoting global default. */
  onChangeCleanMode?: (mode: BatchCleanMode) => void;
  hasCrossDriveQuarantineTarget?: boolean;
  /** Global default quarantine policy used to initialize local session state for each target. */
  quarantinePolicy: QuarantineModePolicy;
  /** Explicitly persists the current quarantine policy as global default (ONLY on user click). */
  onPromoteQuarantinePolicyDefault?: (policy: QuarantineModePolicy) => void;
  /** Deprecated alias kept for standalone tests; invoked ONLY when promoting global default. */
  onChangeQuarantinePolicy?: (policy: QuarantineModePolicy) => void;
  isRemediated?: boolean;
  hasBlockingModalOpen?: boolean;
  onClose: () => void;
  onActionCompleted?: (
    target: InspectorTargetRef,
    result: ActionExecutionResultDto,
    request?: RemediationActionRequest,
  ) => void;
  onActionFailed?: (
    target: InspectorTargetRef,
    error: { code: string; message: string; detail?: string | null },
  ) => void;
  onHelperStatusChanged?: (status: HelperStatus) => void;
  onInspectTarget?: (target: InspectorTargetRef) => void;
  onDrillDownContainer?: (target: {
    volume: string;
    pathHash: PathHashHex;
    fullPath: string;
  }) => void;
  onNavigateToGovernance?: (tab: GovernanceTabId) => void;
  onPlanCompleted?: (receipt: PlanReceipt) => void;
  rulesRevision?: number;
  scanRevision?: number;
  scanning?: boolean;
  onRescanVolume?: () => void;
}

export function InspectorDrawer({
  target,
  userProfile,
  cleanMode: globalDefaultCleanMode,
  onPromoteCleanModeDefault,
  onChangeCleanMode,
  hasCrossDriveQuarantineTarget = false,
  quarantinePolicy: globalDefaultQuarantinePolicy,
  onPromoteQuarantinePolicyDefault,
  onChangeQuarantinePolicy,
  isRemediated = false,
  hasBlockingModalOpen = false,
  onClose,
  onActionCompleted,
  onActionFailed,
  onHelperStatusChanged,
  onInspectTarget,
  onDrillDownContainer,
  onNavigateToGovernance,
  onPlanCompleted,
  rulesRevision = 0,
  scanRevision = 0,
  scanning = false,
  onRescanVolume,
}: InspectorDrawerProps) {
  const defaultCleanMode: BatchCleanMode =
    globalDefaultCleanMode ?? "direct_delete";
  const [inspection, setInspection] = useState<RemediationInspectionDto | null>(
    null,
  );
  const [loadingInspect, setLoadingInspect] = useState(false);
  const [inspectError, setInspectError] = useState<string | null>(null);

  const [profile, setProfile] = useState<DirectoryProfileDto | null>(null);
  const [loadingProfile, setLoadingProfile] = useState(false);
  const [profileError, setProfileError] = useState<string | null>(null);
  const [profileDetailsExpanded, setProfileDetailsExpanded] = useState(false);
  const [techDetailsExpanded, setTechDetailsExpanded] = useState(false);
  const [commandPreviewExpanded, setCommandPreviewExpanded] = useState(false);
  const [copiedDiagnosticSummary, setCopiedDiagnosticSummary] = useState(false);
  const [copyDiagnosticError, setCopyDiagnosticError] = useState<string | null>(
    null,
  );
  const [execLogExpanded, setExecLogExpanded] = useState(false);

  const [selectedActionIdx, setSelectedActionIdx] = useState(0);
  const [localCleanMode, setLocalCleanMode] =
    useState<BatchCleanMode>(defaultCleanMode);
  const [localQuarantinePolicy, setLocalQuarantinePolicy] =
    useState<QuarantineModePolicy>(globalDefaultQuarantinePolicy);
  const resolvedCleanMode: BatchCleanMode = localCleanMode;

  const handleSelectCleanMode = useCallback((next: BatchCleanMode) => {
    setLocalCleanMode(next);
  }, []);

  const handleSelectQuarantinePolicy = useCallback(
    (next: QuarantineModePolicy) => {
      setLocalQuarantinePolicy(next);
    },
    [],
  );

  const handlePromoteCleanMode = useCallback(() => {
    (onPromoteCleanModeDefault ?? onChangeCleanMode)?.(localCleanMode);
  }, [localCleanMode, onChangeCleanMode, onPromoteCleanModeDefault]);

  const handlePromoteQuarantinePolicy = useCallback(() => {
    (onPromoteQuarantinePolicyDefault ?? onChangeQuarantinePolicy)?.(
      localQuarantinePolicy,
    );
  }, [
    localQuarantinePolicy,
    onChangeQuarantinePolicy,
    onPromoteQuarantinePolicyDefault,
  ]);
  const [targetPathInput, setTargetPathInput] = useState("");
  const [envMigrationMode, setEnvMigrationMode] =
    useState<EnvMigrationMode>("redirect_only");
  const [paramOverrides, setParamOverrides] = useState<Record<string, string>>(
    {},
  );
  const [applyCompanionEnv, setApplyCompanionEnv] = useState(true);
  const [showAdvancedUnusedDrivers, setShowAdvancedUnusedDrivers] =
    useState(false);
  // E4.5c: Unified ActionPlan mode + DISM /ResetBase & Docker expert parameters
  const [inlinePlanLaunch, setInlinePlanLaunch] =
    useState<InspectorPlanLaunchRef | null>(null);
  const [planBusy, setPlanBusy] = useState(false);
  const [dismExpertExpanded, setDismExpertExpanded] = useState(false);
  const [confirmDismResetBase, setConfirmDismResetBase] = useState(false);
  const [dockerExpertExpanded, setDockerExpertExpanded] = useState(false);

  const [dryRunPlan, setDryRunPlan] = useState<ActionDryRunPlanDto | null>(null);
  const [loadingDryRun, setLoadingDryRun] = useState(false);
  const [dryRunError, setDryRunError] = useState<string | null>(null);
  const [dryRunTick, setDryRunTick] = useState(0);

  const [executing, setExecuting] = useState(false);
  const [activeTaskId, setActiveTaskId] = useState<string | null>(null);
  const [opProgress, setOpProgress] =
    useState<OperationProgressEventDto | null>(null);
  const [cancellingOp, setCancellingOp] = useState(false);
  const [pickingFolder, setPickingFolder] = useState(false);
  const [pickFolderError, setPickFolderError] = useState<string | null>(null);
  const [openingFolder, setOpeningFolder] = useState(false);
  const [openFolderError, setOpenFolderError] = useState<string | null>(null);
  const [copiedPath, setCopiedPath] = useState(false);
  const [confirmCloseProcKey, setConfirmCloseProcKey] = useState<string | null>(
    null,
  );
  const [closingProcKey, setClosingProcKey] = useState<string | null>(null);
  const [confirmCloseAllOpen, setConfirmCloseAllOpen] = useState(false);
  const [closingAllProcs, setClosingAllProcs] = useState(false);
  const [closeProcFeedback, setCloseProcFeedback] = useState<{
    tone: "ok" | "warn" | "danger";
    message: string;
  } | null>(null);
  const [execResult, setExecResult] = useState<ActionExecutionResultDto | null>(
    null,
  );
  const [lastExecutedReq, setLastExecutedReq] =
    useState<RemediationActionRequest | null>(null);
  const [execError, setExecError] = useState<{
    code: string;
    message: string;
    detail?: string | null;
  } | null>(null);

  const inspectReqIdRef = useRef(0);
  const dryRunReqIdRef = useRef(0);
  const profileReqIdRef = useRef(0);
  const execReqIdRef = useRef(0);
  const activeTargetKeyRef = useRef<string | null>(null);
  const prevScanRevisionRef = useRef(scanRevision);
  const scrollBodyRef = useRef<HTMLDivElement | null>(null);

  const currentTargetKey = target ? `${target.volume}|${target.full_path}` : null;
  useEffect(() => {
    activeTargetKeyRef.current = currentTargetKey;
  }, [currentTargetKey]);

  useEffect(() => {
    const el = scrollBodyRef.current;
    if (!el || typeof el.scrollTo !== "function") return;
    if (execResult) {
      el.scrollTo({ top: 0, behavior: "smooth" });
    } else if (execError) {
      el.scrollTo({ top: el.scrollHeight, behavior: "smooth" });
    }
  }, [execError, execResult]);

  useEffect(() => {
    setLocalCleanMode(defaultCleanMode);
  }, [defaultCleanMode]);

  useEffect(() => {
    setLocalQuarantinePolicy(globalDefaultQuarantinePolicy);
  }, [globalDefaultQuarantinePolicy]);

  // Global Escape key closes drawer cleanly (unless executing or a blocking modal is open).
  useEffect(() => {
    if (!target || hasBlockingModalOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.defaultPrevented) return;
      if (e.key === "Escape" && !executing && !planBusy) {
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [executing, hasBlockingModalOpen, onClose, planBusy, target]);

  // Load Step 1 inspection metadata whenever target changes.
  const targetPlanLaunchKey = target?.plan_launch
    ? JSON.stringify(target.plan_launch)
    : "";
  useEffect(() => {
    setInlinePlanLaunch(null);
    setPlanBusy(false);
    setDismExpertExpanded(false);
    setConfirmDismResetBase(false);
    setDockerExpertExpanded(false);
    setCopiedDiagnosticSummary(false);
    setCopyDiagnosticError(null);
    if (!target) {
      inspectReqIdRef.current += 1;
      profileReqIdRef.current += 1;
      dryRunReqIdRef.current += 1;
      setInspection(null);
      setProfile(null);
      setLoadingProfile(false);
      setProfileDetailsExpanded(false);
      setTechDetailsExpanded(false);
      setCommandPreviewExpanded(false);
      setCopiedDiagnosticSummary(false);
      setExecLogExpanded(false);
      setDryRunPlan(null);
      setExecResult(null);
      setLastExecutedReq(null);
      setExecError(null);
      setOpenFolderError(null);
      setPickFolderError(null);
      setCopiedPath(false);
      setConfirmCloseProcKey(null);
      setClosingProcKey(null);
      setConfirmCloseAllOpen(false);
      setClosingAllProcs(false);
      setCloseProcFeedback(null);
      setShowAdvancedUnusedDrivers(false);
      return;
    }

    // Standalone ActionPlan launch (e.g. Docker / WSL slimming from HomePage or SoftwareUsageView)
    if (target.plan_launch) {
      inspectReqIdRef.current += 1;
      dryRunReqIdRef.current += 1;
      profileReqIdRef.current += 1;
      setLoadingInspect(false);
      setInspectError(null);
      setInspection(null);
      setDryRunPlan(null);
      setExecResult(null);
      setExecError(null);
      return;
    }

    setLocalCleanMode(defaultCleanMode);
    setLocalQuarantinePolicy(globalDefaultQuarantinePolicy);
    setProfileDetailsExpanded(false);
    setTechDetailsExpanded(false);
    setCommandPreviewExpanded(false);
    setShowAdvancedUnusedDrivers(false);
    setCopiedDiagnosticSummary(false);
    setExecLogExpanded(false);
    setOpenFolderError(null);
    setPickFolderError(null);
    setCopiedPath(false);
    setConfirmCloseProcKey(null);
    setClosingProcKey(null);
    setConfirmCloseAllOpen(false);
    setClosingAllProcs(false);
    setCloseProcFeedback(null);
    const reqId = ++inspectReqIdRef.current;
    dryRunReqIdRef.current += 1;
    profileReqIdRef.current += 1;
    setLoadingInspect(true);
    setInspectError(null);
    setInspection(null);
    setSelectedActionIdx(0);
    setDryRunPlan(null);
    setLoadingDryRun(false);
    setDryRunError(null);
    setExecResult(null);
    setLastExecutedReq(null);
    setExecError(null);
    setProfile(null);
    setLoadingProfile(false);
    setProfileError(null);

    void getDesktopBridge()
      .inspectRemediationTarget({
        volume: target.volume,
        path_hash: target.path_hash ?? null,
        full_path: target.full_path,
        quarantine_policy: globalDefaultQuarantinePolicy,
      })
      .then((data) => {
        if (inspectReqIdRef.current !== reqId) return;
        const enriched: RemediationInspectionDto = {
          ...data,
          delta_bytes:
            data.delta_bytes !== undefined && data.delta_bytes !== null
              ? data.delta_bytes
              : (target.delta_bytes ?? null),
          allocated_bytes:
            data.allocated_bytes > 0
              ? data.allocated_bytes
              : (target.allocated_bytes ?? 0),
        };
        setInspection(enriched);
        setApplyCompanionEnv(
          Boolean(
            enriched.companion_env_redirect &&
              !enriched.companion_env_redirect.already_redirected,
          ),
        );
        const firstAct = enriched.actions[0];
        if (firstAct) {
          setTargetPathInput(firstAct.default_target_path ?? "");
          setParamOverrides({ ...firstAct.template_params });
          setEnvMigrationMode(getDefaultEnvMigrationMode(enriched));
        } else {
          setTargetPathInput("");
          setParamOverrides({});
        }
      })
      .catch((err: unknown) => {
        if (inspectReqIdRef.current !== reqId) return;
        const norm = normalizeCommandError(err);
        setInspectError(norm.message);
        setInspection(null);
      })
      .finally(() => {
        if (inspectReqIdRef.current === reqId) {
          setLoadingInspect(false);
        }
      });
  }, [
    target?.volume,
    target?.path_hash,
    target?.full_path,
    targetPlanLaunchKey,
    rulesRevision,
  ]);

  // Silently refresh inspection size & driver candidates when a background rescan finishes,
  // without wiping the visible execution log card (`execResult`).
  useEffect(() => {
    if (prevScanRevisionRef.current === scanRevision) {
      return;
    }
    prevScanRevisionRef.current = scanRevision;
    if (!target || executing || target.plan_launch) {
      return;
    }
    const execKey = `${target.volume}|${target.full_path}`;
    const refreshReqId = ++inspectReqIdRef.current;
    void getDesktopBridge()
      .inspectRemediationTarget({
        volume: target.volume,
        path_hash: target.path_hash ?? null,
        full_path: target.full_path,
        quarantine_policy: localQuarantinePolicy,
      })
      .then((refreshed) => {
        if (
          inspectReqIdRef.current !== refreshReqId ||
          activeTargetKeyRef.current !== execKey
        ) {
          return;
        }
        setInspection((prev) => ({
          ...refreshed,
          delta_bytes:
            refreshed.delta_bytes !== undefined &&
            refreshed.delta_bytes !== null
              ? refreshed.delta_bytes
              : (prev?.delta_bytes ?? target.delta_bytes ?? null),
        }));
      })
      .catch((err: unknown) => {
        // Only surface error if the drawer still has no loaded inspection; otherwise keep
        // existing visible inspection intact after a non-fatal post-scan refresh miss.
        if (
          inspectReqIdRef.current !== refreshReqId ||
          activeTargetKeyRef.current !== execKey
        ) {
          return;
        }
        setInspection((prev) => {
          if (prev === null) {
            setInspectError(normalizeCommandError(err).message);
          }
          return prev;
        });
      })
      .finally(() => {
        // R2-011: Always release `loadingInspect` when this refresh supersedes an in-flight
        // initial inspection so the drawer can never freeze on the loading skeleton.
        if (inspectReqIdRef.current === refreshReqId) {
          setLoadingInspect(false);
        }
      });
  }, [
    executing,
    localQuarantinePolicy,
    scanRevision,
    target,
  ]);

  // Fetch Layer 2 offline directory profile (strictly file_contents_read = false) for directories.
  const loadDirectoryProfile = useCallback(
    (vol: string, pathHash: string) => {
      const reqId = ++profileReqIdRef.current;
      setLoadingProfile(true);
      setProfileError(null);
      void getDesktopBridge()
        .getNodeProfile({
          volume: vol,
          path_hash: pathHash,
          probe_authenticode: true,
        })
        .then((p) => {
          if (profileReqIdRef.current !== reqId) return;
          setProfile(p);
        })
        .catch((err: unknown) => {
          if (profileReqIdRef.current !== reqId) return;
          const norm = normalizeCommandError(err);
          setProfileError(norm.message);
          setProfile(null);
        })
        .finally(() => {
          if (profileReqIdRef.current === reqId) {
            setLoadingProfile(false);
          }
        });
    },
    [],
  );

  useEffect(() => {
    if (!inspection || !inspection.is_dir || !inspection.path_hash) {
      return;
    }
    loadDirectoryProfile(inspection.volume, inspection.path_hash);
  }, [
    inspection?.volume,
    inspection?.path_hash,
    inspection?.is_dir,
    loadDirectoryProfile,
  ]);

  const activeAction: RemediationActionOptionDto | null = useMemo(() => {
    if (!inspection || inspection.actions.length === 0) return null;
    return inspection.actions[selectedActionIdx] ?? inspection.actions[0] ?? null;
  }, [inspection, selectedActionIdx]);

  const handleSelectActionTab = useCallback(
    (idx: number) => {
      if (!inspection) return;
      const next = inspection.actions[idx];
      if (!next) return;
      setSelectedActionIdx(idx);
      setTargetPathInput(next.default_target_path ?? "");
      setParamOverrides({ ...next.template_params });
      setEnvMigrationMode(getDefaultEnvMigrationMode(inspection));
      setCommandPreviewExpanded(false);
      setConfirmCloseProcKey(null);
      setConfirmCloseAllOpen(false);
      setDryRunPlan(null);
      setDryRunError(null);
      setExecResult(null);
      setLastExecutedReq(null);
      setExecError(null);
      setExecLogExpanded(false);
      setPickFolderError(null);
      setDismExpertExpanded(false);
      setConfirmDismResetBase(false);
      setDockerExpertExpanded(false);
    },
    [inspection],
  );

  // REV-R1-058: When migrating via Junction, keep companion HKCU\Environment redirect
  // target path synchronized with the user's chosen migration target path/drive.
  const effectiveCompanionTargetPath = useMemo(() => {
    const comp = inspection?.companion_env_redirect;
    if (!comp) return "";
    if (activeAction?.kind === "migrate") {
      const trimmed = normalizeUserTargetPathInput(targetPathInput);
      if (trimmed) {
        return trimmed;
      }
    }
    return comp.default_target_path;
  }, [activeAction?.kind, inspection?.companion_env_redirect, targetPathInput]);

  const buildCurrentActionRequest =
    useCallback((): RemediationActionRequest | null => {
      if (!target || !inspection || !activeAction) return null;
      if (
        inspection.volume !== target.volume ||
        inspection.full_path !== target.full_path
      ) {
        return null;
      }
      const comp = inspection.companion_env_redirect;
      const shouldApplyComp = Boolean(
        applyCompanionEnv &&
          comp &&
          !comp.already_redirected &&
          activeAction.kind !== "env_redirect",
      );
      const trimmedTargetPath = normalizeUserTargetPathInput(targetPathInput);
      // REV-R1-065: For wsl_manage_move, clearing targetPathInput must also drop any
      // prefilled paramOverrides.target_dir so backend validates empty target instead of
      // silently reusing the stale default path.
      const effectiveTemplateParams: Record<string, string> = {
        ...paramOverrides,
      };
      if (activeAction.template_id === "docker_builder_prune") {
        if (!(effectiveTemplateParams.until_hours ?? "").trim()) {
          delete effectiveTemplateParams.until_hours;
        }
        if (!(effectiveTemplateParams.keep_storage_mb ?? "").trim()) {
          delete effectiveTemplateParams.keep_storage_mb;
        }
      }
      if (activeAction.template_id === "wsl_manage_move") {
        if (trimmedTargetPath) {
          effectiveTemplateParams.target_dir = trimmedTargetPath;
        } else {
          delete effectiveTemplateParams.target_dir;
        }
      }
      return {
        volume: inspection.volume,
        full_path: inspection.full_path,
        action_kind: activeAction.kind,
        template_id: activeAction.template_id ?? null,
        template_params: effectiveTemplateParams,
        guide: activeAction.guide ?? null,
        target_path:
          activeAction.kind === "migrate" ||
          activeAction.kind === "env_redirect" ||
          activeAction.template_id === "wsl_manage_move"
            ? trimmedTargetPath || null
            : trimmedTargetPath || activeAction.default_target_path || null,
        env_var: activeAction.env_var ?? null,
        env_migration_mode:
          activeAction.kind === "env_redirect" ? envMigrationMode : null,
        clean_mode:
          activeAction.kind === "quarantine"
            ? inspection.risk_state === "safe"
              ? resolvedCleanMode
              : "quarantine"
            : null,
        quarantine_policy: localQuarantinePolicy,
        apply_companion_env_redirect: shouldApplyComp,
        companion_env_redirect: shouldApplyComp && comp
          ? {
              env_var: comp.env_var,
              target_path: effectiveCompanionTargetPath,
            }
          : null,
      };
    }, [
      activeAction,
      applyCompanionEnv,
      effectiveCompanionTargetPath,
      envMigrationMode,
      inspection,
      localQuarantinePolicy,
      paramOverrides,
      resolvedCleanMode,
      target,
      targetPathInput,
    ]);

  const handleConfirmGracefulClose = useCallback(
    async (proc: LockingProcessDto, procKey: string) => {
      if (!inspection || !proc.process_start_time_100ns) return;
      const bridge = getDesktopBridge();
      if (typeof bridge.gracefulCloseLockingProcess !== "function") {
        setCloseProcFeedback({
          tone: "danger",
          message: "当前运行桥接不支持温和关闭进程操作，请手动退出该程序。",
        });
        return;
      }
      const reqTargetKey = `${inspection.volume}|${inspection.full_path}`;
      setClosingProcKey(procKey);
      setCloseProcFeedback(null);
      try {
        const res = await bridge.gracefulCloseLockingProcess({
          pid: proc.pid,
          process_start_time_100ns: proc.process_start_time_100ns,
          target_path: inspection.full_path,
          wait_timeout_ms: 3000,
        });
        if (activeTargetKeyRef.current !== reqTargetKey) return;
        setConfirmCloseProcKey(null);
        const tone: "ok" | "warn" | "danger" =
          res.outcome === "exited"
            ? "ok"
            : res.outcome === "blocked"
              ? "danger"
              : "warn";
        setCloseProcFeedback({ tone, message: res.message });
        // Always trigger Step 2 Dry-run recheck so unblocked actions become immediately executable.
        setDryRunTick((n) => n + 1);
      } catch (err: unknown) {
        if (activeTargetKeyRef.current !== reqTargetKey) return;
        const norm = normalizeCommandError(err);
        setCloseProcFeedback({
          tone: "danger",
          message: `发送关闭请求失败：${norm.message}`,
        });
      } finally {
        if (activeTargetKeyRef.current === reqTargetKey) {
          setClosingProcKey((cur) => (cur === procKey ? null : cur));
        }
      }
    },
    [inspection],
  );

  const handleConfirmGracefulCloseAll = useCallback(
    async (closableProcs: LockingProcessDto[]) => {
      if (!inspection || closableProcs.length === 0) return;
      const bridge = getDesktopBridge();
      if (typeof bridge.gracefulCloseLockingProcessesBatch !== "function") {
        setCloseProcFeedback({
          tone: "danger",
          message: "当前运行桥接不支持批量温和关闭进程操作，请逐个或手动退出对应程序。",
        });
        return;
      }
      const targets = closableProcs
        .filter((p) => Boolean(p.process_start_time_100ns))
        .slice(0, 16)
        .map((p) => ({
          pid: p.pid,
          process_start_time_100ns: p.process_start_time_100ns!,
        }));
      if (targets.length === 0) return;
      const reqTargetKey = `${inspection.volume}|${inspection.full_path}`;
      setClosingAllProcs(true);
      setCloseProcFeedback(null);
      try {
        const res = await bridge.gracefulCloseLockingProcessesBatch({
          targets,
          target_path: inspection.full_path,
          wait_timeout_ms: 3000,
        });
        if (activeTargetKeyRef.current !== reqTargetKey) return;
        setConfirmCloseAllOpen(false);
        const tone: "ok" | "warn" | "danger" =
          res.remaining_locking_processes.length === 0 ||
          (res.exited_count > 0 &&
            res.still_running_count === 0 &&
            res.no_window_count === 0 &&
            res.blocked_count === 0)
            ? "ok"
            : res.exited_count === 0 &&
                res.still_running_count === 0 &&
                res.no_window_count === 0 &&
                res.blocked_count > 0
              ? "danger"
              : "warn";
        setCloseProcFeedback({ tone, message: res.summary });
        setDryRunTick((n) => n + 1);
      } catch (err: unknown) {
        if (activeTargetKeyRef.current !== reqTargetKey) return;
        const norm = normalizeCommandError(err);
        setCloseProcFeedback({
          tone: "danger",
          message: `批量发送关闭请求失败：${norm.message}`,
        });
      } finally {
        if (activeTargetKeyRef.current === reqTargetKey) {
          setClosingAllProcs(false);
        }
      }
    },
    [inspection],
  );

  // Run Step 2 Dry-run preview whenever selected action or structured parameters change.
  // Once the action has succeeded (or the path is already marked remediated), do NOT re-run
  // preflight against the post-move disk state—otherwise a post-execution refresh would flag
  // the newly populated target folder as "already exists" or the new Junction as already moved.
  useEffect(() => {
    if (execResult?.success || isRemediated) {
      dryRunReqIdRef.current += 1;
      setLoadingDryRun(false);
      setDryRunError(null);
      return;
    }

    const req = buildCurrentActionRequest();
    if (!req) {
      setDryRunPlan(null);
      setDryRunError(null);
      return;
    }

    const reqId = ++dryRunReqIdRef.current;
    setLoadingDryRun(true);
    setDryRunError(null);

    const timer = window.setTimeout(() => {
      void getDesktopBridge()
        .previewRemediationAction(req)
        .then((plan) => {
          if (dryRunReqIdRef.current !== reqId) return;
          setDryRunPlan(plan);
        })
        .catch((err: unknown) => {
          if (dryRunReqIdRef.current !== reqId) return;
          const norm = normalizeCommandError(err);
          setDryRunPlan(null);
          setDryRunError(norm.message);
        })
        .finally(() => {
          if (dryRunReqIdRef.current === reqId) {
            setLoadingDryRun(false);
          }
        });
    }, 60);

    return () => window.clearTimeout(timer);
  }, [buildCurrentActionRequest, dryRunTick, execResult?.success, isRemediated]);

  const handleExecuteAction = useCallback(async () => {
    const req = buildCurrentActionRequest();
    if (!req || !target) return;
    const execTarget = target;
    const execKey = `${execTarget.volume}|${execTarget.full_path}`;
    const execId = ++execReqIdRef.current;
    const startedAt = Date.now();
    const taskId = `action-${startedAt}-${execId}`;
    // Cancel any in-flight debounced dry-run so it cannot overwrite Step 2 mid/post-execution.
    dryRunReqIdRef.current += 1;
    setLoadingDryRun(false);
    setExecuting(true);
    setActiveTaskId(taskId);
    setOpProgress(null);
    setCancellingOp(false);
    setExecError(null);
    setExecResult(null);
    setLastExecutedReq(null);
    setExecLogExpanded(false);
    let unlisten: (() => void) | null = null;
    try {
      const bridge = getDesktopBridge();
      if (typeof bridge.subscribeOperationProgress === "function") {
        unlisten = await bridge.subscribeOperationProgress((evt) => {
          if (evt.task_id === taskId && execReqIdRef.current === execId) {
            setOpProgress(evt);
          }
        });
      }
      const dismResetBaseConfirmed =
        req.template_id === "dism_start_component_cleanup" &&
        (req.template_params.reset_base ?? "").toLowerCase() === "true"
          ? confirmDismResetBase
          : undefined;
      const res = await bridge.executeRemediationAction({
        ...req,
        ...(dismResetBaseConfirmed !== undefined
          ? { confirm_dism_reset_base: dismResetBaseConfirmed }
          : {}),
        ...(dismResetBaseConfirmed
          ? { accepted_confirmation_keys: ["confirm_dism_reset_base"] }
          : {}),
        task_id: taskId,
      });
      const elapsedMs = Date.now() - startedAt;
      const actionTitle =
        req.action_kind === "migrate"
          ? "无损搬家完成"
          : req.template_id === "compact_vhdx"
            ? "虚拟盘压缩完成"
            : req.action_kind === "quarantine"
              ? "空间清理完成"
              : "空间处置完成";
      const shortPath = truncatePathForNotification(execTarget.full_path);
      notifyLongTaskIfEligible({
        elapsedMs,
        title: actionTitle,
        body:
          res.immediate_reclaim_bytes > 0
            ? `${shortPath} 已真实释放 ${formatBytes(res.immediate_reclaim_bytes)}`
            : `${shortPath} · ${res.summary}`,
        severity: res.success ? "info" : "warning",
      });
      onHelperStatusChanged?.(res.helper_status);
      onActionCompleted?.(execTarget, res, req);
      if (activeTargetKeyRef.current === execKey) {
        if (res.success) {
          dryRunReqIdRef.current += 1;
          setLoadingDryRun(false);
          setDryRunError(null);
        }
        setLastExecutedReq(req);
        setExecResult(res);

        // REV-R1-055 & post-command refresh: When a non-removing action (e.g. env_redirect
        // in redirect_only mode or in-place official command like pnputil) succeeds, silently
        // refresh inspection metadata in place so `companion_env_redirect.already_redirected`,
        // remaining `driver_candidates`, and target size stay up to date.
        if (
          res.success &&
          !didActionRemoveOrReplaceSource(res, req) &&
          (req.action_kind === "env_redirect" || req.action_kind === "command")
        ) {
          const refreshReqId = ++inspectReqIdRef.current;
          void getDesktopBridge()
            .inspectRemediationTarget({
              volume: execTarget.volume,
              path_hash: execTarget.path_hash ?? null,
              full_path: execTarget.full_path,
              quarantine_policy: localQuarantinePolicy,
            })
            .then((refreshed) => {
              if (
                inspectReqIdRef.current !== refreshReqId ||
                activeTargetKeyRef.current !== execKey
              ) {
                return;
              }
              setInspection((prev) => ({
                ...refreshed,
                delta_bytes:
                  refreshed.delta_bytes !== undefined &&
                  refreshed.delta_bytes !== null
                    ? refreshed.delta_bytes
                    : (prev?.delta_bytes ?? execTarget.delta_bytes ?? null),
                allocated_bytes:
                  refreshed.allocated_bytes > 0
                    ? refreshed.allocated_bytes
                    : (prev?.allocated_bytes ?? execTarget.allocated_bytes ?? 0),
              }));
              setApplyCompanionEnv(
                Boolean(
                  refreshed.companion_env_redirect &&
                    !refreshed.companion_env_redirect.already_redirected,
                ),
              );
              if (req.template_id === "pnputil_delete_old_drivers") {
                setParamOverrides((prev) => ({
                  ...prev,
                  oem_inf_names:
                    refreshed.driver_candidates?.recommended_oem_infs.join(",") ??
                    "",
                }));
              }
            })
            .catch(() => {
              // Non-fatal metadata refresh miss after successful in-place action
            });
        }
      }
    } catch (err: unknown) {
      const norm = normalizeCommandError(err);
      const elapsedMs = Date.now() - startedAt;
      if (norm.code !== "operation_cancelled") {
        const failTitle =
          req.action_kind === "migrate"
            ? "无损搬家失败"
            : req.template_id === "compact_vhdx"
              ? "虚拟盘压缩失败"
              : "空间处置失败";
        notifyLongTaskIfEligible({
          elapsedMs,
          title: failTitle,
          body: `${truncatePathForNotification(execTarget.full_path)}：${norm.message}`,
          severity: "error",
        });
      }
      const errPayload = {
        code: norm.code,
        message: norm.message,
        detail: norm.detail,
      };
      if (activeTargetKeyRef.current === execKey) {
        setExecError(errPayload);
      } else {
        // REV-R1-065: Surface background execution failure to parent banner instead
        // of silently dropping the error when the user switched target mid-flight.
        onActionFailed?.(execTarget, errPayload);
      }
    } finally {
      unlisten?.();
      // Always release the executing lock for the latest run even if the user switched target
      // or navigated away while the action was in-flight (prevents permanent drawer lockout).
      if (execReqIdRef.current === execId) {
        setExecuting(false);
        setActiveTaskId(null);
        setCancellingOp(false);
      }
    }
  }, [
    buildCurrentActionRequest,
    confirmDismResetBase,
    localQuarantinePolicy,
    onActionCompleted,
    onActionFailed,
    onHelperStatusChanged,
    target,
  ]);

  const handleCancelOperation = useCallback(async () => {
    if (!activeTaskId || cancellingOp) return;
    setCancellingOp(true);
    try {
      const bridge = getDesktopBridge();
      if (typeof bridge.cancelOperation === "function") {
        await bridge.cancelOperation(activeTaskId);
      }
    } catch {
      setCancellingOp(false);
    }
  }, [activeTaskId, cancellingOp]);

  const handlePickTargetFolder = useCallback(async () => {
    if (!inspection || !activeAction) return;
    setPickingFolder(true);
    setPickFolderError(null);
    try {
      const bridge = getDesktopBridge();
      if (typeof bridge.pickFolder !== "function") {
        throw new Error("当前运行环境未提供原生文件夹选择能力");
      }
      const title =
        activeAction.kind === "migrate"
          ? "选择无损搬家目标文件夹（仅限本地磁盘）"
          : activeAction.kind === "env_redirect"
            ? "选择环境变量重定向目标文件夹（仅限本地磁盘）"
            : "选择目标文件夹（仅限本地磁盘）";
      const initial = normalizeUserTargetPathInput(targetPathInput) || null;
      const picked = await bridge.pickFolder(title, initial);
      if (picked) {
        setTargetPathInput(picked);
        if (execResult?.success && !isRemediated) {
          setExecResult(null);
          setLastExecutedReq(null);
        }
      }
    } catch (err: unknown) {
      const norm = normalizeCommandError(err);
      setPickFolderError(norm.message);
    } finally {
      setPickingFolder(false);
    }
  }, [activeAction, execResult?.success, inspection, isRemediated, targetPathInput]);

  const handleCopyDiagnosticSummary = useCallback(async () => {
    if (!inspection) return;
    const summary = buildRedactedDiagnosticSummary(
      inspection,
      profile,
      userProfile,
    );
    setCopyDiagnosticError(null);
    try {
      if (
        typeof navigator === "undefined" ||
        typeof navigator.clipboard?.writeText !== "function"
      ) {
        throw new Error("当前运行环境不支持剪贴板写入");
      }
      await navigator.clipboard.writeText(summary);
      setCopiedDiagnosticSummary(true);
      window.setTimeout(() => setCopiedDiagnosticSummary(false), 1800);
    } catch (err: unknown) {
      setCopiedDiagnosticSummary(false);
      const norm = normalizeCommandError(err);
      setCopyDiagnosticError(`复制失败：${norm.message}`);
    }
  }, [inspection, profile, userProfile]);

  const handleOpenFolder = useCallback(async (rawPath: string) => {
    const clean = rawPath.trim();
    if (!clean) return;
    setOpeningFolder(true);
    setOpenFolderError(null);
    try {
      const bridge = getDesktopBridge();
      if (typeof bridge.openInExplorer !== "function") {
        throw new Error("当前运行环境未提供打开文件夹能力");
      }
      await bridge.openInExplorer(clean);
    } catch (err: unknown) {
      const norm = normalizeCommandError(err);
      setOpenFolderError(norm.message);
    } finally {
      setOpeningFolder(false);
    }
  }, []);

  const handleCopyPath = useCallback(async (rawPath: string) => {
    const clean = rawPath.trim();
    if (!clean) return;
    try {
      if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(clean);
      }
      setCopiedPath(true);
      window.setTimeout(() => setCopiedPath(false), 1500);
    } catch {
      // Non-fatal clipboard write miss
    }
  }, []);

  if (!target) {
    return null;
  }

  const isNothingToClean = dryRunPlan?.blocked_code === "nothing_to_clean";
  const isLocked = Boolean(
    dryRunPlan &&
      !dryRunPlan.can_execute &&
      dryRunPlan.locking_processes.length > 0,
  );
  const isManualGuideOnly =
    dryRunPlan?.blocked_code === "manual_guide_only" ||
    (activeAction?.kind === "native_move" &&
      !activeAction.template_id &&
      Boolean(activeAction.guide));
  const recommendedAltAction =
    isNothingToClean && inspection && inspection.actions.length > 1
      ? (inspection.actions
          .map((act, idx) => ({ act, idx }))
          .find(
            ({ act, idx }) =>
              idx !== selectedActionIdx &&
              act.kind !== "native_move" &&
              !act.guide,
          ) ?? null)
      : null;
  const isContainerDir = Boolean(
    inspection?.is_container ||
      inspection?.origin_kind === "structural_container",
  );
  const isForbiddenLocked =
    !isContainerDir &&
    inspection?.risk_state === "forbidden" &&
    inspection.actions.length === 0;
  const dismResetBaseEnabled =
    activeAction?.template_id === "dism_start_component_cleanup" &&
    (paramOverrides.reset_base ?? "").toLowerCase() === "true";
  const dockerCmdValidation =
    activeAction?.template_id === "docker_builder_prune"
      ? validateDockerExpertParams(
          paramOverrides.until_hours ?? "",
          paramOverrides.keep_storage_mb ?? "",
        )
      : { error: null };
  const canSubmit =
    Boolean(dryRunPlan?.can_execute) &&
    !loadingDryRun &&
    !executing &&
    !isLocked &&
    !isManualGuideOnly &&
    !isRemediated &&
    !execResult?.success &&
    (!dismResetBaseEnabled || confirmDismResetBase) &&
    !dockerCmdValidation.error;
  const activePlanLaunch: InspectorPlanLaunchRef | null =
    inlinePlanLaunch ?? target.plan_launch ?? null;
  const isTargetDockerWslCandidate = Boolean(
    inspection &&
      (inspection.origin_kind === "large_file_vhdx" ||
        inspection.full_path.toLowerCase().endsWith(".vhdx") ||
        inspection.actions.some(
          (a) =>
            a.template_id === "compact_vhdx" ||
            a.template_id === "docker_builder_prune" ||
            a.template_id === "docker_system_prune",
        )),
  );
  const isTargetWofEligible = Boolean(
    inspection &&
      inspection.is_dir &&
      !inspection.is_protected_delete &&
      !isContainerDir &&
      !isForbiddenLocked &&
      !inspection.is_reparse_point &&
      !inspection.is_cloud_placeholder &&
      !isRemediated,
  );
  const junctionNeedsElevation = Boolean(
    activeAction?.kind === "migrate" &&
      (activeAction.requires_elevation || dryRunPlan?.requires_elevation),
  );

  const isSafeQuarantineAction =
    inspection?.risk_state === "safe" && activeAction?.kind === "quarantine";
  const effectiveCleanMode: BatchCleanMode = isSafeQuarantineAction
    ? resolvedCleanMode
    : "quarantine";
  const isDirectDeleteActive =
    isSafeQuarantineAction && effectiveCleanMode === "direct_delete";

  const formatActionDisplayLabel = (
    act: RemediationActionOptionDto,
  ): string => {
    if (
      inspection?.risk_state === "safe" &&
      act.kind === "quarantine" &&
      resolvedCleanMode === "direct_delete"
    ) {
      const childrenOnlyHint = act.label.includes("仅清空内部子项")
        ? "（仅清空子项）"
        : "";
      return `直接彻底清理${childrenOnlyHint}`;
    }
    if (act.kind === "migrate") {
      if (inspection?.migration_advisory?.junction_suitability === "caution") {
        return "目录联接搬家（谨慎）";
      }
      const hasNativeOrEnv = Boolean(
        inspection?.actions.some(
          (a) => a.kind === "native_move" || a.kind === "env_redirect",
        ),
      );
      return hasNativeOrEnv
        ? "兜底 · 目录联接（Junction）"
        : "目录联接搬家（Junction）";
    }
    if (
      (act.kind === "native_move" || act.kind === "env_redirect") &&
      inspection?.actions.some((a) => a.kind === "migrate")
    ) {
      return `首选 · ${act.label}`;
    }
    return act.label;
  };

  const formatActionTooltip = (
    act: RemediationActionOptionDto,
  ): string | undefined => {
    if (act.kind === "migrate") {
      return "原路径保留目录联接（NTFS Junction）自动跳转，迁后支持一键迁回";
    }
    if (act.kind === "env_redirect") {
      return "修改当前用户环境变量，今后新数据直接写入目标盘";
    }
    return undefined;
  };

  const isSameDriveQuarantine =
    dryRunPlan?.action_kind === "quarantine" &&
    dryRunPlan.clean_mode !== "direct_delete" &&
    dryRunPlan.quarantine_location_mode === "same_drive";

  const normalizedTargetPathInput = normalizeUserTargetPathInput(targetPathInput);
  const matchedDrivePrefix =
    normalizedTargetPathInput.match(/^([A-Za-z]:)/)?.[1]?.toUpperCase() ?? "";
  const hasKnownTargetDrive = Boolean(
    matchedDrivePrefix &&
      inspection?.available_target_drives.some(
        (d) => d.volume.toUpperCase() === matchedDrivePrefix,
      ),
  );
  const selectedDriveValue = hasKnownTargetDrive
    ? matchedDrivePrefix
    : "__custom__";
  const crossDriveQuarantineHint = inspection?.available_target_drives[0]?.volume
    ? `${inspection.available_target_drives[0].volume}\\.DiskPulseQuarantine`
    : "非系统盘\\.DiskPulseQuarantine";
  const showRemediatedPill =
    isRemediated ||
    Boolean(
      execResult?.success &&
        didActionRemoveOrReplaceSource(execResult, lastExecutedReq),
    );
  const suppressPostExecutionDryRunAlerts = Boolean(
    execResult?.success || isRemediated,
  );
  const isResultView = Boolean(inspection && execResult);
  const canContinueAfterResult = Boolean(
    isResultView &&
      inspection &&
      execResult &&
      (!execResult.success ||
        (!showRemediatedPill &&
          (inspection.actions.length > 1 ||
            activeAction?.kind === "env_redirect" ||
            (activeAction?.template_id === "pnputil_delete_old_drivers" &&
              Boolean(
                inspection.driver_candidates &&
                  inspection.driver_candidates.candidates.length > 0,
              ))))),
  );

  const handleContinueOtherActions = () => {
    if (!inspection) return;
    if (execResult?.success && inspection.actions.length > 1) {
      const nextIdx = (selectedActionIdx + 1) % inspection.actions.length;
      handleSelectActionTab(nextIdx);
      return;
    }
    setExecResult(null);
    setLastExecutedReq(null);
    setExecError(null);
    setExecLogExpanded(false);
    setDryRunTick((n) => n + 1);
  };

  const formatExecuteButtonLabel = (act: RemediationActionOptionDto): string => {
    if (isDirectDeleteActive) {
      return "永久清理（不可恢复）";
    }
    if (act.kind === "quarantine") {
      return "移入隔离区";
    }
    if (act.kind === "migrate") {
      return selectedDriveValue !== "__custom__"
        ? `迁移到 ${selectedDriveValue}`
        : "迁移到目标盘";
    }
    if (act.kind === "env_redirect") {
      return "应用改道设置";
    }
    switch (act.template_id) {
      case "compact_vhdx":
        return "压缩虚拟盘";
      case "pnputil_delete_old_drivers":
        return "清理所选驱动";
      case "empty_recycle_bin":
        return "清空系统回收站";
      case "wsl_manage_move":
        return selectedDriveValue !== "__custom__"
          ? `迁移 WSL 到 ${selectedDriveValue}`
          : "迁移 WSL 发行版";
      default:
        return act.label;
    }
  };

  const displayAllocatedBytes = inspection
    ? inspection.allocated_bytes
    : (target.allocated_bytes ?? null);
  const displayDeltaBytes = inspection
    ? inspection.delta_bytes
    : (target.delta_bytes ?? null);

  const renderDirectoryProfileRow = () => {
    if (!inspection?.is_dir) return null;
    return (
      <div
        className="drawer-profile-strip"
        data-testid="directory-profile-panel"
      >
        {loadingProfile ? (
          <div className="empty-inline">
            <Loader2 size={12} className="spin" aria-hidden="true" />
            <span>正在分析目录成分…</span>
          </div>
        ) : profile ? (
          <div className="profile-content">
            <div
              className="collapsible-summary-row"
              data-testid="profile-summary-line"
            >
              <span className="drawer-inline-label">目录成分</span>
              <span className="collapsible-summary-text mono truncate">
                {profile.extensions_top.length > 0
                  ? profile.extensions_top[0]!.label.includes("%")
                    ? profile.extensions_top[0]!.label
                    : `${profile.extensions_top[0]!.label} (${(profile.extensions_top[0]!.share_bps / 100).toFixed(0)}%)`
                  : "暂无扩展名分布"}
                {" · "}
                {formatCount(inspection.file_count)} 文件
                {" · "}
                {profile.last_modified_days_ago != null
                  ? `${profile.last_modified_days_ago} 天前活跃`
                  : formatTimestamp(profile.latest_modified_ms)}
              </span>
              <span
                className="meta-chip privacy-chip"
                data-testid="profile-privacy-badge"
                title={
                  profile.file_contents_read
                    ? "本次扫描已读取元数据"
                    : "纯本地元数据统计 · 零文件内容读取"
                }
              >
                <ShieldCheck
                  size={11}
                  aria-hidden="true"
                  color="var(--green)"
                />
                <span>
                  {profile.file_contents_read ? "元数据" : "零文件内容读取"}
                </span>
              </span>
              <button
                type="button"
                className="btn-link-inline collapsible-toggle-btn"
                aria-expanded={profileDetailsExpanded}
                onClick={() => setProfileDetailsExpanded((prev) => !prev)}
                data-testid="btn-toggle-profile-details"
              >
                {profileDetailsExpanded ? (
                  <ChevronDown size={12} aria-hidden="true" />
                ) : (
                  <ChevronRight size={12} aria-hidden="true" />
                )}
                <span>{profileDetailsExpanded ? "收起" : "明细"}</span>
              </button>
            </div>

            {profileDetailsExpanded && (
              <div
                className="profile-expanded-body"
                data-testid="profile-details-expanded"
              >
                <div className="profile-exts">
                  {profile.extensions_top.length > 0 ? (
                    profile.extensions_top.map((ext) => (
                      <div key={ext.extension} className="ext-row">
                        <span className="mono ext-label">{ext.label}</span>
                        <div className="mini-bar ext-bar">
                          <div
                            className="mini-bar-fill fill-accent"
                            style={{
                              width: `${Math.min(100, ext.share_bps / 100).toFixed(1)}%`,
                            }}
                          />
                        </div>
                        <span className="mono ext-bytes">
                          {formatBytes(ext.bytes)}
                        </span>
                      </div>
                    ))
                  ) : (
                    <span className="detail-muted">暂无可统计扩展名分布。</span>
                  )}
                </div>
                <div className="profile-meta mono">
                  <span>逻辑：{formatBytes(inspection.logical_bytes)}</span>
                  <span>{formatCount(inspection.dir_count)} 子目录</span>
                  <span>签名：{profile.signer_summary}</span>
                  <span>
                    读文件内容：{profile.file_contents_read ? "是" : "否"}
                  </span>
                </div>
              </div>
            )}
          </div>
        ) : profileError ? (
          <div className="detail-muted">
            目录成分分析暂不可用：{profileError}
          </div>
        ) : null}
      </div>
    );
  };

  const renderExternalDiagnosticSection = () => {
    if (
      !inspection ||
      !inspection.is_dir ||
      isContainerDir ||
      inspection.risk_state !== "unknown"
    ) {
      return null;
    }
    return (
      <div className="drawer-ai-block" data-testid="drawer-external-diagnostic-card">
        <div className="drawer-ai-preview-row">
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => void handleCopyDiagnosticSummary()}
            data-testid="btn-copy-diagnostic-summary"
          >
            <Copy size={12} aria-hidden="true" />
            <span>
              {copiedDiagnosticSummary
                ? "已复制脱敏诊断摘要"
                : "复制脱敏诊断摘要"}
            </span>
          </button>
          <span className="detail-muted">
            含 %USERPROFILE% 脱敏路径、扩展名与{" "}
            <code className="mono">diskpulse-cli inspect</code> 命令，可直接贴给外部 AI Agent
          </span>
        </div>
        {copyDiagnosticError && (
          <div
            className="detail-muted is-danger"
            role="alert"
            data-testid="diagnostic-copy-error"
          >
            {copyDiagnosticError}
          </div>
        )}
      </div>
    );
  };

  const renderTechDetailsDisclosure = () => {
    if (!inspection) return null;
    const hasDetails = Boolean(
      inspection.category ||
        inspection.origin_kind ||
        inspection.rule_id ||
        inspection.attributed_software ||
        inspection.is_dir,
    );
    if (!hasDetails) return null;
    return (
      <div className="drawer-disclosure-block">
        <button
          type="button"
          className="drawer-disclosure-row"
          aria-expanded={techDetailsExpanded}
          onClick={() => setTechDetailsExpanded((prev) => !prev)}
          data-testid="btn-toggle-tech-details"
        >
          <span className="drawer-disclosure-label">
            识别依据与技术详情
            {inspection.category
              ? ` · ${formatRuleCategoryLabel(inspection.category)}`
              : ""}
          </span>
          <span className="drawer-disclosure-action">
            {techDetailsExpanded ? (
              <ChevronDown size={12} aria-hidden="true" />
            ) : (
              <ChevronRight size={12} aria-hidden="true" />
            )}
            <span>{techDetailsExpanded ? "收起" : "展开"}</span>
          </span>
        </button>

        {techDetailsExpanded && (
          <div
            className="drawer-tech-details-body"
            data-testid="drawer-tech-details-expanded"
          >
            <div className="drawer-tech-badges">
              {inspection.category && (
                <span className="meta-chip" data-testid="drawer-category-chip">
                  {formatRuleCategoryLabel(inspection.category)}
                </span>
              )}
              {inspection.origin_kind && (
                <span className="meta-chip" data-testid="drawer-origin-chip">
                  {formatOriginLabel(inspection.origin_kind)}
                </span>
              )}
              {inspection.rule_id && (
                <span className="meta-chip mono">{inspection.rule_id}</span>
              )}
            </div>
            {inspection.attributed_software && (
              <div
                className="drawer-tech-line"
                data-testid="drawer-attributed-software"
              >
                <span className="drawer-attr-label">已安装软件归属：</span>
                <strong>{inspection.attributed_software.display_name}</strong>
                {inspection.attributed_software.publisher && (
                  <span>（{inspection.attributed_software.publisher}）</span>
                )}
                <span> · 依据：{inspection.attributed_software.reason}</span>
              </div>
            )}
            <div className="drawer-tech-metrics mono">
              <span>逻辑体积：{formatBytes(inspection.logical_bytes)}</span>
              {inspection.is_dir && (
                <span>
                  {formatCount(inspection.file_count)} 文件 /{" "}
                  {formatCount(inspection.dir_count)} 目录
                </span>
              )}
            </div>
          </div>
        )}
      </div>
    );
  };

  return (
    <>
      <div
        className="drawer-overlay-backdrop"
        aria-hidden="true"
        data-testid="drawer-overlay-backdrop"
        onClick={() => {
          if (!executing && !planBusy) {
            onClose();
          }
        }}
      />
      <aside
        className="inspector-drawer"
        aria-label="右侧统一处置抽屉"
        data-testid="inspector-drawer"
      >
        {/* Header: Risk + Size + Identity + Path + Quick Actions */}
        <div className="drawer-head">
          <div className="drawer-head-main">
            <div className="drawer-head-top">
              <div className="drawer-badge-row">
                {inspection && (
                  <RiskBadge
                    state={inspection.risk_state}
                    isContainer={isContainerDir}
                  />
                )}
                {!inspection && activePlanLaunch && (
                  <span className="meta-chip pinned">统一执行计划</span>
                )}
                {displayAllocatedBytes !== null &&
                  (displayAllocatedBytes > 0 || inspection != null) && (
                    <span
                      className="drawer-header-size mono"
                      data-testid="drawer-header-size"
                      title={
                        inspection?.risk_state === "command"
                          ? "当前文件或目录总占用（专用瘦身仅清理碎片、空洞或过期项，并非全部可省）"
                          : "当前物理占用体积"
                      }
                    >
                      {formatBytes(displayAllocatedBytes)}
                      {inspection?.risk_state === "command" && (
                        <span className="drawer-header-size-note">部分可省</span>
                      )}
                      {displayDeltaBytes != null && displayDeltaBytes !== 0 && (
                        <span
                          className={
                            displayDeltaBytes > 0
                              ? "delta-inline-up"
                              : "delta-inline-down"
                          }
                        >
                          {" "}
                          ({formatSignedDelta(displayDeltaBytes)})
                        </span>
                      )}
                    </span>
                  )}
                {!isResultView && showRemediatedPill && (
                  <span
                    className="meta-chip base-tag"
                    data-testid="drawer-remediated-pill"
                  >
                    已完成治理
                  </span>
                )}
              </div>
              <button
                type="button"
                className="icon-btn"
                aria-label="关闭处置抽屉"
                onClick={onClose}
                disabled={executing || planBusy}
                data-testid="btn-close-drawer"
              >
                <X size={15} aria-hidden="true" />
              </button>
            </div>

            <h2 className="drawer-title">
              {activePlanLaunch?.title ??
                inspection?.identity ??
                target.display_name ??
                target.full_path}
            </h2>
            {inspection?.attributed_software &&
              inspection.attributed_software.display_name !==
                inspection.identity && (
                <div className="drawer-subtitle">
                  归属软件：{inspection.attributed_software.display_name}
                </div>
              )}

            {(inspection?.full_path || target.full_path) && (
              <div className="drawer-path-row">
                <div
                  className="drawer-path path-break"
                  data-testid="drawer-full-path"
                >
                  {inspection?.full_path ?? target.full_path}
                </div>
                <div className="drawer-path-actions">
                  <button
                    type="button"
                    className="btn btn-sm drawer-open-folder-btn"
                    onClick={() =>
                      void handleOpenFolder(
                        inspection?.full_path ?? target.full_path,
                      )
                    }
                    disabled={openingFolder}
                    title={
                      inspection?.is_dir === false
                        ? "在 Windows 文件资源管理器中定位该文件"
                        : "在 Windows 文件资源管理器中打开此文件夹"
                    }
                    data-testid="btn-open-folder"
                  >
                    <FolderOpen size={12} aria-hidden="true" />
                    <span>打开</span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm drawer-open-folder-btn"
                    onClick={() =>
                      void handleCopyPath(
                        inspection?.full_path ?? target.full_path,
                      )
                    }
                    title="复制完整路径到剪贴板"
                    data-testid="btn-copy-drawer-path"
                  >
                    <Copy size={12} aria-hidden="true" />
                    <span>{copiedPath ? "已复制" : "复制"}</span>
                  </button>
                </div>
              </div>
            )}
            {openFolderError && (
              <div
                className="drawer-open-folder-error"
                role="alert"
                data-testid="drawer-open-folder-error"
              >
                <AlertTriangle size={12} aria-hidden="true" />
                <span>{openFolderError}</span>
              </div>
            )}
          </div>
        </div>

        {activePlanLaunch ? (
          <ActionPlanExecutionPanel
            launch={activePlanLaunch}
            quarantinePolicy={localQuarantinePolicy}
            onBackToTarget={
              inlinePlanLaunch ? () => setInlinePlanLaunch(null) : undefined
            }
            onSwitchPlanLaunch={setInlinePlanLaunch}
            onClose={onClose}
            onPlanCompleted={onPlanCompleted}
            onNavigateToGovernance={onNavigateToGovernance}
            onBusyChange={setPlanBusy}
          />
        ) : (
        <>
        <div
          className="drawer-scroll-body"
          ref={scrollBodyRef}
          data-testid="drawer-scroll-body"
        >
          {loadingInspect && !inspection ? (
            <div className="drawer-section" aria-busy="true">
              <div className="empty-inline">
                <Loader2 size={14} className="spin" aria-hidden="true" />
                <span>正在评估规则语义与安全边界…</span>
              </div>
            </div>
          ) : inspectError ? (
            <div className="callout danger" role="alert">
              <AlertTriangle size={15} aria-hidden="true" />
              <span>加载处置信息失败：{inspectError}</span>
            </div>
          ) : inspection && isResultView && execResult ? (
            /* Dedicated Post-Execution Result View (replaces preflight form) */
            <section
              className="drawer-result-view"
              aria-label="操作执行结果"
              data-testid="drawer-exec-result"
            >
              <div
                className={`exec-result-card${execResult.success ? "" : " is-failed"}`}
              >
                <div className="exec-result-head">
                  {!execResult.success ? (
                    <AlertTriangle
                      size={16}
                      aria-hidden="true"
                      color="var(--red)"
                    />
                  ) : execResult.steps.length > 0 &&
                    execResult.steps.every((s) => s.status !== "ok") ? (
                    <AlertTriangle
                      size={16}
                      aria-hidden="true"
                      color="var(--yellow)"
                    />
                  ) : (
                    <CheckCircle2
                      size={16}
                      aria-hidden="true"
                      color="var(--green)"
                    />
                  )}
                  <div className="exec-result-title-group">
                    <strong>{execResult.summary}</strong>
                  </div>
                </div>

                {execResult.immediate_reclaim_bytes > 0 ? (
                  <div className="exec-reclaim-pill mono">
                    释放空间：约{" "}
                    {formatBytes(execResult.immediate_reclaim_bytes)}
                  </div>
                ) : execResult.staged_pending_bytes > 0 ? (
                  <div className="exec-staged-pill mono">
                    同盘暂存 {formatBytes(execResult.staged_pending_bytes)} ·
                    当前实释 0 B（清空隔离区后释放）
                  </div>
                ) : null}

                {execResult.observed_volume_free_delta && (
                  <div
                    className="detail-muted mono"
                    data-testid="drawer-exec-observed-delta"
                  >
                    源卷净余量变化（对照）：
                    {formatVolumeFreeDeltaText(
                      execResult.observed_volume_free_delta,
                    )}
                    {execResult.observed_volume_free_delta.note
                      ? ` · ${execResult.observed_volume_free_delta.note}`
                      : ""}
                  </div>
                )}

                {execResult.companion_env_applied &&
                  execResult.companion_env_summary && (
                    <div
                      className="exec-env-summary mono"
                      data-testid="drawer-exec-companion-env"
                    >
                      <CheckCircle2 size={12} aria-hidden="true" />
                      <span>{execResult.companion_env_summary}</span>
                    </div>
                  )}

                {execResult.warnings && execResult.warnings.length > 0 && (
                  <div
                    className="drawer-warnings"
                    data-testid="drawer-exec-warnings"
                  >
                    {execResult.warnings.map((w, idx) => (
                      <div
                        key={`${idx}-${w}`}
                        className="drawer-warning-line"
                      >
                        <AlertTriangle size={12} aria-hidden="true" />
                        <span>{w}</span>
                      </div>
                    ))}
                  </div>
                )}

                {(scanning ||
                  onRescanVolume ||
                  (execResult.success && Boolean(onNavigateToGovernance)) ||
                  (execResult.success &&
                    Boolean(
                      lastExecutedReq?.target_path &&
                        (execResult.action_kind === "migrate" ||
                          execResult.action_kind === "env_redirect" ||
                          lastExecutedReq.template_id === "wsl_manage_move"),
                    ))) && (
                  <div className="exec-result-footer">
                    {execResult.success && onNavigateToGovernance && (
                      <button
                        type="button"
                        className="btn btn-sm btn-primary"
                        onClick={() =>
                          onNavigateToGovernance(
                            resolveGovernanceTabForResult(execResult),
                          )
                        }
                        data-testid="btn-drawer-open-governance"
                      >
                        <ArrowUpRight size={12} aria-hidden="true" />
                        <span>
                          {formatGovernanceCtaLabel(
                            resolveGovernanceTabForResult(execResult),
                          )}
                        </span>
                      </button>
                    )}
                    {execResult.success &&
                      lastExecutedReq?.target_path &&
                      (execResult.action_kind === "migrate" ||
                        execResult.action_kind === "env_redirect" ||
                        lastExecutedReq.template_id === "wsl_manage_move") && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() =>
                            void handleOpenFolder(
                              lastExecutedReq.target_path ?? "",
                            )
                          }
                          disabled={openingFolder}
                          data-testid="btn-open-new-folder"
                        >
                          <FolderOpen size={12} aria-hidden="true" />
                          <span>打开新文件夹</span>
                        </button>
                      )}
                    {scanning ? (
                      <span
                        className="exec-rescan-status"
                        data-testid="drawer-rescanning-status"
                      >
                        <Loader2
                          size={12}
                          className="spin"
                          aria-hidden="true"
                        />
                        <span>正在自动重扫当前卷，刷新最新占用…</span>
                      </span>
                    ) : onRescanVolume ? (
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={onRescanVolume}
                        data-testid="btn-drawer-rescan"
                      >
                        <RefreshCw size={12} aria-hidden="true" />
                        <span>重新扫描核对</span>
                      </button>
                    ) : null}
                  </div>
                )}
              </div>

              {execResult.steps.length > 0 &&
                (() => {
                  const hasNonOk =
                    !execResult.success ||
                    execResult.steps.some((s) => s.status !== "ok");
                  const showLog = hasNonOk || execLogExpanded;
                  return (
                    <div className="drawer-disclosure-block">
                      {!hasNonOk && (
                        <button
                          type="button"
                          className="drawer-disclosure-row"
                          aria-expanded={execLogExpanded}
                          onClick={() => setExecLogExpanded((prev) => !prev)}
                          data-testid="btn-toggle-exec-log"
                        >
                          <span className="drawer-disclosure-label">
                            执行明细 · 共 {execResult.steps.length} 步
                          </span>
                          <span className="drawer-disclosure-action">
                            {execLogExpanded ? (
                              <ChevronDown size={12} aria-hidden="true" />
                            ) : (
                              <ChevronRight size={12} aria-hidden="true" />
                            )}
                            <span>{execLogExpanded ? "收起" : "查看"}</span>
                          </span>
                        </button>
                      )}
                      {showLog && (
                        <div
                          className="progress-log"
                          data-testid="drawer-exec-log"
                        >
                          {execResult.steps.map((s, idx) => (
                            <div
                              key={`${idx}-${s.label}`}
                              className={
                                s.status === "ok"
                                  ? "log-ok"
                                  : s.status === "warn"
                                    ? "log-warn"
                                    : "log-fail"
                              }
                            >
                              {s.label}
                              {s.detail ? ` (${s.detail})` : ""}
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  );
                })()}
            </section>
          ) : inspection ? (
            <>
              {/* Structural Container Navigation View */}
              {isContainerDir ? (
                <section
                  className="drawer-section container-nav-card"
                  aria-label="容器目录内部治理导航"
                  data-testid="drawer-container-nav"
                >
                  <div className="info-box" role="note">
                    <Info size={14} aria-hidden="true" />
                    <div>
                      <strong>外壳受保护，不可整目录删除或建 Junction：</strong>
                      <span>请进入内部子目录分别清理、搬家或查看文件。</span>
                    </div>
                  </div>

                  {inspection.subtree_summary && (
                    <>
                      <div className="drawer-section-meta-line">
                        <span>内部已识别分类占用（按各自方式处理）</span>
                      </div>
                      <div
                        className="container-summary-grid mono"
                        data-testid="drawer-container-summary"
                      >
                        <div className="container-summary-pill safe">
                          <span className="container-summary-label">
                            可直清
                          </span>
                          <strong>
                            {formatBytes(inspection.subtree_summary.safe_bytes)}
                          </strong>
                          <span className="container-summary-count">
                            {inspection.subtree_summary.safe_count} 项
                          </span>
                        </div>
                        <div className="container-summary-pill command">
                          <span className="container-summary-label">
                            专用瘦身
                          </span>
                          <strong>
                            {formatBytes(
                              inspection.subtree_summary.command_bytes,
                            )}
                          </strong>
                          <span className="container-summary-count">
                            {inspection.subtree_summary.command_count} 项
                          </span>
                        </div>
                        <div className="container-summary-pill migrate">
                          <span className="container-summary-label">
                            建议搬家
                          </span>
                          <strong>
                            {formatBytes(
                              inspection.subtree_summary.migrate_bytes,
                            )}
                          </strong>
                          <span className="container-summary-count">
                            {inspection.subtree_summary.migrate_count} 项
                          </span>
                        </div>
                      </div>
                    </>
                  )}

                  {inspection.container_highlights &&
                    inspection.container_highlights.length > 0 && (
                      <div className="container-highlight-block">
                        <div className="container-highlight-head">
                          <span>内部重点子目录（点击进入处置）</span>
                        </div>
                        <div
                          className="container-highlight-list"
                          data-testid="drawer-container-highlights"
                        >
                          {inspection.container_highlights.map((item) => (
                            <button
                              key={item.path_hash}
                              type="button"
                              className="container-highlight-item"
                              onClick={() =>
                                onInspectTarget?.({
                                  volume: inspection.volume,
                                  path_hash: item.path_hash,
                                  full_path: item.full_path,
                                  display_name: item.identity ?? item.name,
                                })
                              }
                              title={item.full_path}
                            >
                              <div className="container-highlight-main">
                                <span className="container-highlight-name truncate">
                                  {item.identity ?? item.name}
                                </span>
                                <span className="container-highlight-rel mono truncate">
                                  {item.relative_path}
                                </span>
                              </div>
                              <div className="container-highlight-right">
                                <RiskBadge
                                  state={item.risk_state}
                                  isContainer={Boolean(item.is_container)}
                                  showTitle={false}
                                />
                                <span className="mono container-highlight-size">
                                  {formatBytes(item.allocated_bytes)}
                                </span>
                                <ChevronRight
                                  size={13}
                                  aria-hidden="true"
                                  className="muted-cell"
                                />
                              </div>
                            </button>
                          ))}
                        </div>
                      </div>
                    )}

                  {onDrillDownContainer && (
                    <div className="container-drill-actions">
                      <button
                        type="button"
                        className="btn btn-primary"
                        onClick={() =>
                          onDrillDownContainer({
                            volume: inspection.volume,
                            pathHash: inspection.path_hash,
                            fullPath: inspection.full_path,
                          })
                        }
                        data-testid="btn-drawer-drill-container"
                      >
                        <FolderOpen size={14} aria-hidden="true" />
                        <span>在空间探索中展开此目录</span>
                      </button>
                    </div>
                  )}

                  {renderDirectoryProfileRow()}
                  {renderTechDetailsDisclosure()}
                </section>
              ) : isForbiddenLocked ? (
                /* Hardcoded Forbidden System Directory: Single clear red guard + collapsible details */
                <section
                  className="drawer-section"
                  aria-label="系统核心保护说明"
                >
                  <div
                    className="warn-box"
                    role="alert"
                    data-testid="drawer-forbidden-guard"
                  >
                    <ShieldAlert size={15} aria-hidden="true" />
                    <div>
                      <strong>
                        系统核心目录，禁止删除、隔离或建立 Junction
                      </strong>
                      <div className="drawer-guard-reason">
                        {inspection.delete_block_reason ??
                          inspection.explain_summary}
                      </div>
                    </div>
                  </div>
                  {inspection.migration_advisory && (
                    <div
                      className={`drawer-advisory-callout tone-${inspection.migration_advisory.junction_suitability}`}
                      data-testid="drawer-migration-advisory"
                    >
                      <div className="detail-panel-head">
                        <span className="detail-panel-title">
                          <HardDrive size={13} aria-hidden="true" />
                          <span>{inspection.migration_advisory.headline}</span>
                        </span>
                        <span
                          className={`meta-chip advisory-badge ${
                            JUNCTION_SUITABILITY_META[
                              inspection.migration_advisory.junction_suitability
                            ].className
                          }`}
                          data-testid="drawer-advisory-suitability"
                        >
                          {
                            JUNCTION_SUITABILITY_META[
                              inspection.migration_advisory.junction_suitability
                            ].label
                          }
                        </span>
                      </div>
                      {inspection.migration_advisory.native_setting_tip && (
                        <div className="advisory-step-item">
                          {inspection.migration_advisory.native_setting_tip}
                        </div>
                      )}
                    </div>
                  )}
                  {renderDirectoryProfileRow()}
                  {renderTechDetailsDisclosure()}
                </section>
              ) : (
                <>
                  {/* Section 1: What is this & Impact (flat borderless prose + profile/AI for unknown) */}
                  <section
                    className="drawer-section"
                    aria-label="用途与风险说明"
                    data-testid="drawer-summary-section"
                  >
                    {inspection.risk_state === "forbidden" &&
                      inspection.actions.length > 0 && (
                        <div className="warn-box" role="note">
                          <ShieldAlert size={14} aria-hidden="true" />
                          <div>
                            <strong>系统受保护目录：</strong>
                            <span>
                              禁止直接删除或建 Junction，仅允许下方官方维护接口。
                            </span>
                          </div>
                        </div>
                      )}

                    <p className="drawer-summary-prose">
                      {buildConciseSummaryText(inspection)}
                    </p>

                    {inspection.risk_state === "unknown" && (
                      <>
                        {renderDirectoryProfileRow()}
                        {renderExternalDiagnosticSection()}
                      </>
                    )}

                    {/* High-signal special protection / caution advisories stay prominent */}
                    {inspection.migration_advisory &&
                      (inspection.migration_advisory.scenario ===
                        "store_app_protected" ||
                        inspection.migration_advisory.scenario ===
                          "cloud_sync_protected" ||
                        inspection.migration_advisory.scenario ===
                          "wsl_protected" ||
                        inspection.migration_advisory.scenario ===
                          "install_body" ||
                        inspection.migration_advisory.scenario ===
                          "attributed_software_data" ||
                        inspection.migration_advisory.junction_suitability !==
                          "recommended") && (
                        <div
                          className={`drawer-advisory-callout tone-${inspection.migration_advisory.junction_suitability}`}
                          data-testid="drawer-migration-advisory"
                        >
                          <div className="detail-panel-head">
                            <span className="detail-panel-title">
                              <HardDrive size={13} aria-hidden="true" />
                              <span>
                                {inspection.migration_advisory.headline}
                              </span>
                            </span>
                            <span
                              className={`meta-chip advisory-badge ${
                                JUNCTION_SUITABILITY_META[
                                  inspection.migration_advisory
                                    .junction_suitability
                                ].className
                              }`}
                              data-testid="drawer-advisory-suitability"
                            >
                              {
                                JUNCTION_SUITABILITY_META[
                                  inspection.migration_advisory
                                    .junction_suitability
                                ].label
                              }
                            </span>
                          </div>
                          {inspection.migration_advisory.native_setting_tip &&
                            !(
                              activeAction?.kind === "native_move" &&
                              Boolean(activeAction.guide)
                            ) && (
                              <div className="advisory-step-item">
                                <strong>建议方式：</strong>
                                <span>
                                  {
                                    inspection.migration_advisory
                                      .native_setting_tip
                                  }
                                </span>
                              </div>
                            )}
                          {(activeAction?.kind === "migrate" ||
                            inspection.migration_advisory
                              .junction_suitability === "forbidden" ||
                            inspection.migration_advisory.scenario ===
                              "install_body") && (
                            <div className="advisory-step-item">
                              <strong>目录联接风险：</strong>
                              <span>
                                {inspection.migration_advisory.junction_tip}
                              </span>
                            </div>
                          )}
                        </div>
                      )}

                    {inspection.risk_state !== "unknown" &&
                      renderDirectoryProfileRow()}
                  </section>

                  {/* V1.6 Unified ActionPlan Quick Switch (Docker/WSL Slim or WOF In-Place Compression) */}
                  {(isTargetDockerWslCandidate || isTargetWofEligible) &&
                    !executing && (
                      <div
                        className="drawer-plan-launcher-strip"
                        data-testid="drawer-plan-launcher-strip"
                      >
                        {isTargetDockerWslCandidate && (
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() =>
                              setInlinePlanLaunch({
                                recipe_kind: "docker_wsl_slim",
                                volume: inspection.volume,
                                target_path: inspection.full_path
                                  .toLowerCase()
                                  .endsWith(".vhdx")
                                  ? inspection.full_path
                                  : null,
                                title: "Docker / WSL 深度瘦身计划",
                              })
                            }
                            data-testid="btn-drawer-launch-docker-wsl-plan"
                          >
                            <Layers size={12} aria-hidden="true" />
                            <span>打开 Docker / WSL 深度瘦身计划</span>
                          </button>
                        )}
                        {isTargetWofEligible && (
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() =>
                              setInlinePlanLaunch({
                                recipe_kind: "wof_in_place_compress",
                                volume: inspection.volume,
                                target_path: inspection.full_path,
                                title: `WOF 原地透明压缩 · ${inspection.name}`,
                              })
                            }
                            data-testid="btn-drawer-launch-wof-plan"
                          >
                            <HardDrive size={12} aria-hidden="true" />
                            <span>WOF 原地透明压缩（可撤销）</span>
                          </button>
                        )}
                      </div>
                    )}

                  {/* Section 2: Action Selection, Parameters, Consequence & Preflight */}
                  {activeAction && (
                    <section
                      className="drawer-section"
                      aria-label="处置方案与执行前检查"
                      data-testid="drawer-action-section"
                    >
                      {inspection.actions.length > 1 && (
                        <div
                          className="action-tabs"
                          role="tablist"
                          aria-label="可选受控处置方案"
                        >
                          {inspection.actions.map((act, idx) => (
                            <button
                              key={act.action_id}
                              type="button"
                              role="tab"
                              aria-selected={idx === selectedActionIdx}
                              className={`action-tab ${
                                idx === selectedActionIdx ? "active" : ""
                              }`}
                              onClick={() => handleSelectActionTab(idx)}
                              disabled={executing}
                              title={formatActionTooltip(act)}
                              data-testid={`action-tab-${idx}`}
                            >
                              {formatActionDisplayLabel(act)}
                            </button>
                          ))}
                        </div>
                      )}

                      {/* Manual Native Guide Card (P0: always visible, never hidden in collapsed command box) */}
                      {activeAction.kind === "native_move" &&
                        isManualGuideOnly && (
                          <div
                            className="drawer-manual-guide-card"
                            data-testid="drawer-manual-guide-card"
                          >
                            <div className="detail-panel-head">
                              <span className="detail-panel-title">
                                <Info size={13} aria-hidden="true" />
                                <span>官方原生操作指引（需在软件内操作）</span>
                              </span>
                              <span className="meta-chip">手动操作</span>
                            </div>
                            <p className="drawer-manual-guide-text">
                              {activeAction.guide ??
                                dryRunPlan?.preview_commands[0] ??
                                "请按软件官方设置完成内置迁移，避免直接移动系统目录。"}
                            </p>
                          </div>
                        )}

                      {/* Quarantine Clean Mode & Policy Controls */}
                      {activeAction.kind === "quarantine" &&
                        !isNothingToClean && (
                          <div className="param-stack">
                            {isSafeQuarantineAction && (
                              <div className="param-row">
                                <span className="param-label">清理方式：</span>
                                <div
                                  className="batch-mode-switch"
                                  role="radiogroup"
                                  aria-label="单条清理执行方式"
                                  data-testid="drawer-clean-mode-switch"
                                >
                                  <button
                                    type="button"
                                    role="radio"
                                    aria-checked={isDirectDeleteActive}
                                    className={`batch-mode-option ${isDirectDeleteActive ? "is-active" : ""}`}
                                    onClick={() =>
                                      handleSelectCleanMode("direct_delete")
                                    }
                                    disabled={executing}
                                    data-testid="drawer-clean-mode-direct"
                                  >
                                    <Zap size={12} aria-hidden="true" />
                                    <span className="batch-mode-label">
                                      直接彻底清理
                                    </span>
                                    <span className="batch-mode-tag">
                                      {hasCrossDriveQuarantineTarget
                                        ? "不经隔离区"
                                        : "推荐 · 不经隔离区"}
                                    </span>
                                  </button>
                                  <button
                                    type="button"
                                    role="radio"
                                    aria-checked={!isDirectDeleteActive}
                                    className={`batch-mode-option ${!isDirectDeleteActive ? "is-active" : ""}`}
                                    onClick={() =>
                                      handleSelectCleanMode("quarantine")
                                    }
                                    disabled={executing}
                                    data-testid="drawer-clean-mode-quarantine"
                                  >
                                    <Archive size={12} aria-hidden="true" />
                                    <span className="batch-mode-label">
                                      移入隔离区
                                    </span>
                                    <span className="batch-mode-tag">
                                      {hasCrossDriveQuarantineTarget
                                        ? "推荐 · 7 天可恢复"
                                        : "7 天可恢复"}
                                    </span>
                                  </button>
                                </div>
                                {localCleanMode !== defaultCleanMode && (
                                  <div
                                    className="pref-scope-hint"
                                    data-testid="drawer-clean-mode-scope-hint"
                                  >
                                    <span>当前切换仅本次生效</span>
                                    {(onPromoteCleanModeDefault ||
                                      onChangeCleanMode) && (
                                      <button
                                        type="button"
                                        className="btn-link-inline"
                                        onClick={handlePromoteCleanMode}
                                        disabled={executing}
                                        data-testid="btn-promote-clean-mode-default"
                                      >
                                        设为全局默认
                                      </button>
                                    )}
                                  </div>
                                )}
                              </div>
                            )}

                            {!isDirectDeleteActive && (
                              <div className="param-row">
                                <label
                                  className="param-label"
                                  htmlFor="drawer-q-policy"
                                >
                                  隔离区位置：
                                </label>
                                <select
                                  id="drawer-q-policy"
                                  className="volume-select compact-select"
                                  value={localQuarantinePolicy}
                                  onChange={(e) =>
                                    handleSelectQuarantinePolicy(
                                      e.target.value as QuarantineModePolicy,
                                    )
                                  }
                                  disabled={executing}
                                  data-testid="select-quarantine-policy"
                                >
                                  <option value="auto">
                                    自动（优先跨盘实释，单盘暂存）
                                  </option>
                                  <option value="force_cross_drive">
                                    强制跨盘隔离（{crossDriveQuarantineHint} ·
                                    立即实释）
                                  </option>
                                  <option value="force_same_drive">
                                    强制同盘暂存（清空隔离区后才实释）
                                  </option>
                                </select>
                                {localQuarantinePolicy !==
                                  globalDefaultQuarantinePolicy && (
                                  <div
                                    className="pref-scope-hint"
                                    data-testid="drawer-quarantine-policy-scope-hint"
                                  >
                                    <span>当前切换仅本次生效</span>
                                    {(onPromoteQuarantinePolicyDefault ||
                                      onChangeQuarantinePolicy) && (
                                      <button
                                        type="button"
                                        className="btn-link-inline"
                                        onClick={handlePromoteQuarantinePolicy}
                                        disabled={executing}
                                        data-testid="btn-promote-quarantine-policy-default"
                                      >
                                        设为全局默认
                                      </button>
                                    )}
                                  </div>
                                )}
                              </div>
                            )}
                          </div>
                        )}

                      {/* Target Drive / Path / Env Mode / WSL Distro Controls */}
                      {(activeAction.kind === "migrate" ||
                        activeAction.kind === "env_redirect" ||
                        activeAction.template_id === "wsl_manage_move") &&
                        (() => {
                          const needsMigrationSpaceMargin =
                            inspection.allocated_bytes > 0 &&
                            (activeAction.kind === "migrate" ||
                              activeAction.template_id === "wsl_manage_move" ||
                              (activeAction.kind === "env_redirect" &&
                                envMigrationMode !== "redirect_only"));
                          const requiredMarginBytes = Math.ceil(
                            inspection.allocated_bytes * 1.1,
                          );
                          const switchTargetDrive = (nextDrive: string) => {
                            if (!nextDrive || nextDrive === "__custom__")
                              return;
                            const rest = normalizedTargetPathInput.replace(
                              /^[A-Za-z]:\\?/,
                              "",
                            );
                            setTargetPathInput(
                              `${nextDrive}\\${rest || activeAction.default_subdir || inspection.name}`,
                            );
                            setPickFolderError(null);
                            if (execResult?.success && !showRemediatedPill) {
                              setExecResult(null);
                              setLastExecutedReq(null);
                            }
                          };
                          return (
                            <div className="param-stack">
                              {activeAction.kind === "migrate" && (
                                <div className="detail-muted">
                                  原路径保留自动跳转（目录联接 Junction），可从「治理与安全网」随时迁回。
                                </div>
                              )}
                              {junctionNeedsElevation && (
                                <div
                                  className={`callout callout-compact ${
                                    dryRunPlan?.can_execute === false
                                      ? "danger"
                                      : "info"
                                  }`}
                                  role="note"
                                  data-testid="drawer-junction-elevation-honest-note"
                                >
                                  {dryRunPlan?.can_execute === false ? (
                                    <ShieldAlert size={14} aria-hidden="true" />
                                  ) : (
                                    <ShieldCheck size={14} aria-hidden="true" />
                                  )}
                                  <div className="callout-body">
                                    <div className="drawer-priv-junction-head">
                                      <span
                                        className={`meta-chip ${
                                          dryRunPlan?.can_execute === false
                                            ? "dormant-chip-warn"
                                            : "pinned"
                                        }`}
                                        data-testid="drawer-privileged-junction-badge"
                                      >
                                        {dryRunPlan?.can_execute === false
                                          ? "白名单提权已拦截"
                                          : "通过白名单提权助手执行"}
                                      </span>
                                    </div>
                                    {dryRunPlan?.can_execute === false ? (
                                      <span>
                                        该受保护路径未通过服务端白名单或权限门禁，已安全拒绝提权搬家（
                                        {dryRunPlan.warnings[0] ??
                                          "请检查路径是否位于允许的应用目录白名单、排除反作弊/系统组件且当前后端支持白名单提权能力"}
                                        ）。
                                      </span>
                                    ) : (
                                      <span>
                                        源路径或目标路径受系统 ACL 保护，执行时将通过 V1.7 白名单提权通道（按需 UAC 助手或常驻哨兵服务，服务端独立校验 OS-SID 白名单）完成 6 步 SHA-256 校验搬家并保留当前用户读写权限，随时可从「治理与安全网」一键迁回。
                                      </span>
                                    )}
                                  </div>
                                </div>
                              )}
                              {inspection.available_target_drives.length >
                                0 && (
                                <div className="param-row">
                                  <span className="param-label">
                                    目标数据盘：
                                  </span>
                                  <div
                                    className="target-drive-pills"
                                    role="group"
                                    aria-label="目标盘符余量快捷切换"
                                    data-testid="target-drive-pills"
                                  >
                                    {inspection.available_target_drives.map(
                                      (d) => {
                                        const isSelected =
                                          selectedDriveValue.toUpperCase() ===
                                          d.volume.toUpperCase();
                                        const isLowSpace =
                                          needsMigrationSpaceMargin &&
                                          d.free_bytes <= requiredMarginBytes;
                                        const tooltip = isLowSpace
                                          ? `目标盘 ${d.volume} 剩余 ${formatBytes(d.free_bytes)}，低于搬家安全余量门槛（需 > ${formatBytes(requiredMarginBytes)}，即源目录 1.1 倍）`
                                          : `切换到 ${d.volume}${d.label ? ` (${d.label})` : ""}（剩余 ${formatBytes(d.free_bytes)}）`;
                                        return (
                                          <button
                                            key={d.volume}
                                            type="button"
                                            className={`target-drive-pill ${isSelected ? "is-active" : ""} ${isLowSpace ? "is-low-space" : ""}`}
                                            onClick={() =>
                                              switchTargetDrive(d.volume)
                                            }
                                            disabled={
                                              executing || showRemediatedPill
                                            }
                                            title={tooltip}
                                            data-testid={`target-drive-pill-${d.volume}`}
                                          >
                                            <HardDrive
                                              size={11}
                                              aria-hidden="true"
                                            />
                                            <span className="mono">
                                              {d.volume}
                                            </span>
                                            <span className="target-drive-pill-free mono">
                                              剩 {formatBytes(d.free_bytes)}
                                            </span>
                                            {isLowSpace && (
                                              <span
                                                className="target-drive-pill-warn"
                                                data-testid={`target-drive-pill-warn-${d.volume}`}
                                              >
                                                <AlertTriangle
                                                  size={10}
                                                  aria-hidden="true"
                                                />
                                                <span>余量不足</span>
                                              </span>
                                            )}
                                          </button>
                                        );
                                      },
                                    )}
                                  </div>
                                </div>
                              )}

                              <div className="param-row">
                                <label
                                  className="param-label"
                                  htmlFor="drawer-target-path"
                                >
                                  目标路径：
                                </label>
                                <div className="target-path-input-group">
                                  <input
                                    id="drawer-target-path"
                                    type="text"
                                    className="text-input mono"
                                    value={targetPathInput}
                                    onChange={(e) => {
                                      setTargetPathInput(e.target.value);
                                      setPickFolderError(null);
                                      if (
                                        execResult?.success &&
                                        !showRemediatedPill
                                      ) {
                                        setExecResult(null);
                                        setLastExecutedReq(null);
                                      }
                                    }}
                                    placeholder="例如 D:\\AIModels\\Ollama（支持空文件夹）"
                                    disabled={executing || showRemediatedPill}
                                    data-testid="input-target-path"
                                  />
                                  <button
                                    type="button"
                                    className="btn btn-sm target-path-browse-btn"
                                    onClick={() =>
                                      void handlePickTargetFolder()
                                    }
                                    disabled={
                                      executing ||
                                      pickingFolder ||
                                      showRemediatedPill
                                    }
                                    title="打开 Windows 原生文件夹选择弹窗（仅支持本地磁盘）"
                                    data-testid="btn-pick-target-folder"
                                  >
                                    <FolderOpen size={12} aria-hidden="true" />
                                    <span>
                                      {pickingFolder ? "选择中…" : "浏览…"}
                                    </span>
                                  </button>
                                </div>
                              </div>
                              {pickFolderError && (
                                <div
                                  className="drawer-warning-line"
                                  role="alert"
                                  data-testid="target-folder-picker-error"
                                >
                                  <AlertTriangle
                                    size={12}
                                    aria-hidden="true"
                                  />
                                  <span>{pickFolderError}</span>
                                </div>
                              )}

                              {activeAction.kind === "env_redirect" && (
                                <>
                                  <div className="param-row">
                                    <label
                                      className="param-label"
                                      htmlFor="drawer-env-mode"
                                    >
                                      旧数据处理：
                                    </label>
                                    <select
                                      id="drawer-env-mode"
                                      className="volume-select compact-select"
                                      value={envMigrationMode}
                                      onChange={(e) => {
                                        setEnvMigrationMode(
                                          e.target.value as EnvMigrationMode,
                                        );
                                        if (
                                          execResult?.success &&
                                          !showRemediatedPill
                                        ) {
                                          setExecResult(null);
                                          setLastExecutedReq(null);
                                        }
                                      }}
                                      disabled={executing || showRemediatedPill}
                                      data-testid="select-env-migration-mode"
                                    >
                                      <option value="move_to_target">
                                        移动并改道（校验后删旧目录，跨盘才实释）
                                      </option>
                                      <option value="copy_and_keep_source">
                                        复制并改道（保留旧目录，本次不释放空间）
                                      </option>
                                      <option value="redirect_only">
                                        仅改道（旧数据不动，仅影响后续写入）
                                      </option>
                                    </select>
                                  </div>
                                  {activeAction.env_var && (
                                    <div className="detail-muted mono">
                                      变量 {activeAction.env_var} ={" "}
                                      {normalizedTargetPathInput ||
                                        activeAction.default_target_path ||
                                        "待指定"}{" "}
                                      · 已开终端需重启生效
                                    </div>
                                  )}
                                </>
                              )}

                              {activeAction.template_id ===
                                "wsl_manage_move" && (
                                <div className="param-row">
                                  <label
                                    className="param-label"
                                    htmlFor="drawer-wsl-distro"
                                  >
                                    WSL 发行版名称：
                                  </label>
                                  <input
                                    id="drawer-wsl-distro"
                                    type="text"
                                    className="text-input mono"
                                    value={paramOverrides.distro ?? ""}
                                    onChange={(e) =>
                                      setParamOverrides((prev) => ({
                                        ...prev,
                                        distro: e.target.value,
                                      }))
                                    }
                                    placeholder="例如 Ubuntu / docker-desktop-data"
                                    disabled={executing}
                                    data-testid="input-wsl-distro"
                                  />
                                </div>
                              )}
                            </div>
                          );
                        })()}

                      {activeAction.template_id ===
                        "dism_start_component_cleanup" && (
                        <div
                          className="drawer-disclosure-block plan-expert-block"
                          data-testid="dism-expert-params-section"
                        >
                          <button
                            type="button"
                            className="drawer-disclosure-row"
                            aria-expanded={dismExpertExpanded}
                            onClick={() =>
                              setDismExpertExpanded((prev) => !prev)
                            }
                            disabled={executing}
                            data-testid="btn-toggle-dism-expert"
                          >
                            <span className="drawer-disclosure-label">
                              <SlidersHorizontal size={12} aria-hidden="true" />
                              <span>
                                专家参数（DISM 组件清理
                                {dismResetBaseEnabled ? " · 已启用 /ResetBase" : ""}
                                ）
                              </span>
                            </span>
                            <span className="drawer-disclosure-action">
                              {dismExpertExpanded ? (
                                <ChevronDown size={12} aria-hidden="true" />
                              ) : (
                                <ChevronRight size={12} aria-hidden="true" />
                              )}
                              <span>{dismExpertExpanded ? "收起" : "展开"}</span>
                            </span>
                          </button>

                          {dismExpertExpanded && (
                            <div className="plan-expert-body">
                              <label className="check-row">
                                <input
                                  type="checkbox"
                                  checked={dismResetBaseEnabled}
                                  disabled={executing}
                                  onChange={(e) => {
                                    const nextChecked = e.target.checked;
                                    setParamOverrides((prev) => ({
                                      ...prev,
                                      reset_base: nextChecked ? "true" : "false",
                                    }));
                                    if (!nextChecked) {
                                      setConfirmDismResetBase(false);
                                    }
                                    if (
                                      execResult?.success &&
                                      lastExecutedReq?.action_kind === "command"
                                    ) {
                                      setExecResult(null);
                                    }
                                  }}
                                  data-testid="chk-dism-reset-base"
                                />
                                <span>
                                  启用 <code className="mono">/ResetBase</code>{" "}
                                  深度清理（默认关闭，回收更多旧更新基线）
                                </span>
                              </label>
                            </div>
                          )}

                          {dismResetBaseEnabled && (
                            <div
                              className="callout danger callout-compact software-plan-confirm-box"
                              data-testid="dism-reset-base-confirm-box"
                            >
                              <AlertTriangle size={14} aria-hidden="true" />
                              <div className="callout-body">
                                <label className="software-plan-confirm-check">
                                  <input
                                    type="checkbox"
                                    checked={confirmDismResetBase}
                                    disabled={executing}
                                    onChange={(e) =>
                                      setConfirmDismResetBase(e.target.checked)
                                    }
                                    data-testid="chk-confirm-dism-reset-base"
                                  />
                                  <span>
                                    确认启用 <code className="mono">/ResetBase</code>
                                    （<code className="mono">confirm_dism_reset_base</code>
                                    ）：执行后所有已安装的 Windows 更新将无法再卸载回退。
                                  </span>
                                </label>
                              </div>
                            </div>
                          )}
                        </div>
                      )}

                      {activeAction.template_id === "docker_builder_prune" && (
                        <div
                          className="drawer-disclosure-block plan-expert-block"
                          data-testid="docker-prune-expert-section"
                        >
                          <button
                            type="button"
                            className="drawer-disclosure-row"
                            aria-expanded={dockerExpertExpanded}
                            onClick={() =>
                              setDockerExpertExpanded((prev) => !prev)
                            }
                            disabled={executing}
                            data-testid="btn-toggle-docker-prune-expert"
                          >
                            <span className="drawer-disclosure-label">
                              <SlidersHorizontal size={12} aria-hidden="true" />
                              <span>专家参数（Docker 构建缓存保留策略）</span>
                            </span>
                            <span className="drawer-disclosure-action">
                              {dockerExpertExpanded ? (
                                <ChevronDown size={12} aria-hidden="true" />
                              ) : (
                                <ChevronRight size={12} aria-hidden="true" />
                              )}
                              <span>
                                {dockerExpertExpanded ? "收起" : "展开"}
                              </span>
                            </span>
                          </button>

                          {dockerExpertExpanded && (
                            <div className="plan-expert-body">
                              <div className="plan-expert-grid">
                                <label className="param-row">
                                  <span className="param-label">
                                    保留时长 until_hours（1–87600 小时）：
                                  </span>
                                  <input
                                    type="text"
                                    inputMode="numeric"
                                    className="text-input mono"
                                    value={paramOverrides.until_hours ?? ""}
                                    onChange={(e) => {
                                      setParamOverrides((prev) => ({
                                        ...prev,
                                        until_hours: e.target.value,
                                      }));
                                      if (
                                        execResult?.success &&
                                        lastExecutedReq?.action_kind === "command"
                                      ) {
                                        setExecResult(null);
                                      }
                                    }}
                                    placeholder="留空不限，例如 168"
                                    disabled={executing}
                                    data-testid="input-cmd-docker-until-hours"
                                  />
                                </label>
                                <label className="param-row">
                                  <span className="param-label">
                                    保留容量 keep_storage_mb（128–10485760 MB）：
                                  </span>
                                  <input
                                    type="text"
                                    inputMode="numeric"
                                    className="text-input mono"
                                    value={paramOverrides.keep_storage_mb ?? ""}
                                    onChange={(e) => {
                                      setParamOverrides((prev) => ({
                                        ...prev,
                                        keep_storage_mb: e.target.value,
                                      }));
                                      if (
                                        execResult?.success &&
                                        lastExecutedReq?.action_kind === "command"
                                      ) {
                                        setExecResult(null);
                                      }
                                    }}
                                    placeholder="留空不限，例如 4096"
                                    disabled={executing}
                                    data-testid="input-cmd-docker-keep-storage-mb"
                                  />
                                </label>
                              </div>
                              <label className="check-row">
                                <input
                                  type="checkbox"
                                  checked={
                                    (paramOverrides.all ?? "").toLowerCase() ===
                                    "true"
                                  }
                                  disabled={executing}
                                  onChange={(e) => {
                                    setParamOverrides((prev) => ({
                                      ...prev,
                                      all: e.target.checked ? "true" : "false",
                                    }));
                                    if (
                                      execResult?.success &&
                                      lastExecutedReq?.action_kind === "command"
                                    ) {
                                      setExecResult(null);
                                    }
                                  }}
                                  data-testid="chk-cmd-docker-all"
                                />
                                <span>
                                  清理全部未使用构建层（
                                  <code className="mono">--all</code>）
                                </span>
                              </label>
                              {dockerCmdValidation.error && (
                                <div
                                  className="drawer-warning-line"
                                  role="alert"
                                  data-testid="cmd-docker-expert-validation-error"
                                >
                                  <AlertTriangle size={12} aria-hidden="true" />
                                  <span>{dockerCmdValidation.error}</span>
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      )}

                      {activeAction.template_id ===
                        "vssadmin_resize_shadowstorage" && (
                        <div className="param-row">
                          <label
                            className="param-label"
                            htmlFor="drawer-vss-pct"
                          >
                            VSS 配额上限 (%)：
                          </label>
                          <input
                            id="drawer-vss-pct"
                            type="number"
                            min={1}
                            max={100}
                            className="text-input mono"
                            value={paramOverrides.max_size_percent ?? "5"}
                            onChange={(e) => {
                              setParamOverrides((prev) => ({
                                ...prev,
                                max_size_percent: e.target.value,
                              }));
                              if (
                                execResult?.success &&
                                lastExecutedReq?.action_kind === "command"
                              ) {
                                setExecResult(null);
                              }
                            }}
                            disabled={executing}
                          />
                        </div>
                      )}

                      {/* DriverStore Picker (P0: superseded first, unused & manual INF cleanly gated under Advanced) */}
                      {activeAction.template_id ===
                        "pnputil_delete_old_drivers" &&
                        (() => {
                          const discovery =
                            inspection.driver_candidates ?? null;
                          const selectedList = (
                            paramOverrides.oem_inf_names ?? ""
                          )
                            .split(",")
                            .map((s) => s.trim().toLowerCase())
                            .filter(Boolean);
                          const selectedSet = new Set(selectedList);
                          const supersededCandidates = discovery
                            ? discovery.candidates.filter(
                                (c) => c.is_superseded,
                              )
                            : [];
                          const unusedCandidates = discovery
                            ? discovery.candidates.filter(
                                (c) => !c.is_superseded,
                              )
                            : [];
                          const hasSuperseded =
                            supersededCandidates.length > 0;
                          const unusedTotalBytes =
                            discovery?.unused_total_bytes ?? 0;
                          const supersededTotalBytes =
                            discovery?.superseded_total_bytes ?? 0;

                          const setSelectedInfs = (next: string[]) => {
                            const unique = Array.from(
                              new Set(
                                next
                                  .map((s) => s.trim().toLowerCase())
                                  .filter(Boolean),
                              ),
                            );
                            setParamOverrides((prev) => ({
                              ...prev,
                              oem_inf_names: unique.join(","),
                            }));
                            if (
                              execResult?.success &&
                              lastExecutedReq?.action_kind === "command"
                            ) {
                              setExecResult(null);
                            }
                          };
                          const toggleInf = (infName: string) => {
                            const low = infName.toLowerCase();
                            if (selectedSet.has(low)) {
                              setSelectedInfs(
                                selectedList.filter((item) => item !== low),
                              );
                            } else {
                              setSelectedInfs([...selectedList, low]);
                            }
                          };
                          const renderDriverRow = (
                            cand: NonNullable<
                              RemediationInspectionDto["driver_candidates"]
                            >["candidates"][number],
                          ) => {
                            const checked = selectedSet.has(
                              cand.published_name.toLowerCase(),
                            );
                            return (
                              <label
                                key={cand.published_name}
                                className={`driver-picker-row ${
                                  checked ? "is-checked" : ""
                                }`}
                              >
                                <input
                                  type="checkbox"
                                  checked={checked}
                                  onChange={() =>
                                    toggleInf(cand.published_name)
                                  }
                                  disabled={executing}
                                />
                                <div className="driver-picker-body">
                                  <div className="driver-picker-top">
                                    <span className="mono driver-picker-inf">
                                      {cand.published_name}
                                    </span>
                                    <span
                                      className={`meta-chip ${
                                        cand.is_superseded ? "pinned" : ""
                                      }`}
                                    >
                                      {cand.is_superseded
                                        ? "已替代旧版"
                                        : "未绑定设备"}
                                    </span>
                                    {cand.original_name && (
                                      <span className="mono driver-picker-orig">
                                        {cand.original_name}
                                      </span>
                                    )}
                                    {cand.size_bytes != null && (
                                      <span
                                        className="mono detail-muted"
                                        style={{ marginLeft: "auto" }}
                                      >
                                        {formatBytes(cand.size_bytes)}
                                      </span>
                                    )}
                                  </div>
                                  <div className="driver-picker-meta">
                                    <span>
                                      {cand.provider_name || "未知厂商"}
                                      {cand.class_name
                                        ? ` · ${cand.class_name}`
                                        : ""}
                                      {cand.driver_version
                                        ? ` · v${cand.driver_version}`
                                        : ""}
                                    </span>
                                    {cand.newer_published_name && (
                                      <span className="driver-picker-newer">
                                        已有新版 {cand.newer_published_name}
                                      </span>
                                    )}
                                  </div>
                                </div>
                              </label>
                            );
                          };

                          return (
                            <div
                              className="driver-picker-box"
                              data-testid="driver-store-picker"
                            >
                              {discovery && (
                                <>
                                  <div className="driver-picker-head">
                                    <span className="param-label">
                                      {hasSuperseded
                                        ? `发现 ${supersededCandidates.length} 个已替代旧版驱动${
                                            supersededTotalBytes > 0
                                              ? `（约 ${formatBytes(supersededTotalBytes)}）`
                                              : ""
                                          }`
                                        : "未检测到已替代的历史旧版驱动"}
                                    </span>
                                    {hasSuperseded && (
                                      <div className="driver-picker-actions">
                                        {discovery.recommended_oem_infs
                                          .length > 0 && (
                                          <button
                                            type="button"
                                            className="btn btn-sm"
                                            onClick={() =>
                                              setSelectedInfs(
                                                discovery.recommended_oem_infs,
                                              )
                                            }
                                            disabled={executing}
                                            data-testid="btn-driver-select-superseded"
                                          >
                                            仅选已替代旧版
                                          </button>
                                        )}
                                        <button
                                          type="button"
                                          className="btn btn-sm"
                                          onClick={() => setSelectedInfs([])}
                                          disabled={executing}
                                          data-testid="btn-driver-clear"
                                        >
                                          清空
                                        </button>
                                      </div>
                                    )}
                                  </div>

                                  {!hasSuperseded && (
                                    <div
                                      className="driver-picker-empty"
                                      data-testid={
                                        discovery.candidates.length === 0
                                          ? "driver-store-empty"
                                          : "driver-store-clean-summary"
                                      }
                                    >
                                      <CheckCircle2
                                        size={14}
                                        aria-hidden="true"
                                      />
                                      <span>
                                        当前无需清理：未发现可安全淘汰的旧版驱动（正在使用的驱动受系统保护）。
                                      </span>
                                    </div>
                                  )}

                                  {hasSuperseded && (
                                    <div
                                      className="driver-picker-list"
                                      role="group"
                                      aria-label="可清理已替代旧驱动列表"
                                    >
                                      {supersededCandidates.map(
                                        renderDriverRow,
                                      )}
                                    </div>
                                  )}

                                  {(unusedCandidates.length > 0 ||
                                    hasSuperseded) && (
                                    <button
                                      type="button"
                                      className="drawer-disclosure-row"
                                      aria-expanded={showAdvancedUnusedDrivers}
                                      onClick={() =>
                                        setShowAdvancedUnusedDrivers(
                                          (prev) => !prev,
                                        )
                                      }
                                      data-testid="btn-driver-toggle-advanced"
                                    >
                                      <span className="drawer-disclosure-label">
                                        {unusedCandidates.length > 0
                                          ? `高级：未绑定直连硬件驱动 (${unusedCandidates.length} 个${
                                              unusedTotalBytes > 0
                                                ? ` · ${formatBytes(unusedTotalBytes)}`
                                                : ""
                                            }) 与手动输入`
                                          : "高级：手动指定 oemN.inf"}
                                      </span>
                                      <span className="drawer-disclosure-action">
                                        {showAdvancedUnusedDrivers ? (
                                          <ChevronDown
                                            size={12}
                                            aria-hidden="true"
                                          />
                                        ) : (
                                          <ChevronRight
                                            size={12}
                                            aria-hidden="true"
                                          />
                                        )}
                                        <span>
                                          {showAdvancedUnusedDrivers
                                            ? "收起"
                                            : "展开"}
                                        </span>
                                      </span>
                                    </button>
                                  )}

                                  {showAdvancedUnusedDrivers && (
                                    <div className="driver-advanced-box">
                                      {unusedCandidates.length > 0 && (
                                        <>
                                          <div
                                            className="drawer-warning-line"
                                            data-testid="driver-store-unused-hint"
                                          >
                                            <AlertTriangle
                                              size={12}
                                              aria-hidden="true"
                                            />
                                            <span>
                                              以下驱动仅表示暂无直连 PnP
                                              硬件，打印机、虚拟设备或软件服务仍可能引用（通常不建议删除，执行时会自动安全跳过）。
                                            </span>
                                          </div>
                                          <div className="driver-picker-actions">
                                            <button
                                              type="button"
                                              className="btn btn-sm"
                                              onClick={() =>
                                                setSelectedInfs(
                                                  Array.from(
                                                    new Set([
                                                      ...selectedList,
                                                      ...unusedCandidates.map(
                                                        (c) =>
                                                          c.published_name.toLowerCase(),
                                                      ),
                                                    ]),
                                                  ).slice(0, 64),
                                                )
                                              }
                                              disabled={executing}
                                              data-testid="btn-driver-select-all"
                                            >
                                              全选未绑定
                                            </button>
                                            {!hasSuperseded && (
                                              <button
                                                type="button"
                                                className="btn btn-sm"
                                                onClick={() =>
                                                  setSelectedInfs([])
                                                }
                                                disabled={executing}
                                                data-testid="btn-driver-clear"
                                              >
                                                清空
                                              </button>
                                            )}
                                          </div>
                                          <div
                                            className="driver-picker-list"
                                            role="group"
                                            aria-label="未绑定直连硬件的驱动列表"
                                          >
                                            {unusedCandidates.map(
                                              renderDriverRow,
                                            )}
                                          </div>
                                        </>
                                      )}

                                      <div className="param-row">
                                        <label
                                          className="param-label"
                                          htmlFor="drawer-pnp-infs"
                                        >
                                          已选第三方旧驱动 (oemN.inf，支持手动微调)：
                                        </label>
                                        <input
                                          id="drawer-pnp-infs"
                                          type="text"
                                          className="text-input mono"
                                          value={
                                            paramOverrides.oem_inf_names ?? ""
                                          }
                                          onChange={(e) => {
                                            setParamOverrides((prev) => ({
                                              ...prev,
                                              oem_inf_names: e.target.value,
                                            }));
                                            if (
                                              execResult?.success &&
                                              lastExecutedReq?.action_kind ===
                                                "command"
                                            ) {
                                              setExecResult(null);
                                            }
                                          }}
                                          placeholder="逗号分隔，如 oem42.inf,oem51.inf"
                                          disabled={executing}
                                        />
                                      </div>
                                    </div>
                                  )}

                                  {discovery.warnings.length > 0 && (
                                    <div className="drawer-warnings">
                                      {discovery.warnings.map((w) => (
                                        <div
                                          key={w}
                                          className="drawer-warning-line"
                                        >
                                          <AlertTriangle
                                            size={12}
                                            aria-hidden="true"
                                          />
                                          <span>{w}</span>
                                        </div>
                                      ))}
                                    </div>
                                  )}
                                </>
                              )}

                              {!discovery && (
                                <div className="param-row">
                                  <label
                                    className="param-label"
                                    htmlFor="drawer-pnp-infs"
                                  >
                                    已选第三方旧驱动 (oemN.inf)：
                                  </label>
                                  <input
                                    id="drawer-pnp-infs"
                                    type="text"
                                    className="text-input mono"
                                    value={paramOverrides.oem_inf_names ?? ""}
                                    onChange={(e) => {
                                      setParamOverrides((prev) => ({
                                        ...prev,
                                        oem_inf_names: e.target.value,
                                      }));
                                      if (
                                        execResult?.success &&
                                        lastExecutedReq?.action_kind ===
                                          "command"
                                      ) {
                                        setExecResult(null);
                                      }
                                    }}
                                    placeholder="逗号分隔，如 oem42.inf,oem51.inf"
                                    disabled={executing}
                                  />
                                </div>
                              )}
                            </div>
                          );
                        })()}

                      {/* Honest Space Impact + Non-Truncated Reversibility Conclusion */}
                      {!isManualGuideOnly && dryRunPlan && (
                        <div className="drawer-outcome-strip">
                          <span
                            className={`mono step-honest-tag ${
                              isSameDriveQuarantine ||
                              (activeAction.kind === "command" &&
                                Boolean(
                                  activeAction.template_id &&
                                    PARTIAL_RECLAIM_COMMAND_TEMPLATES.has(
                                      activeAction.template_id,
                                    ),
                                ))
                                ? "tag-amber"
                                : dryRunPlan.can_execute
                                  ? "tag-green"
                                  : "tag-red"
                            }`}
                            data-testid="drawer-honest-space-label"
                          >
                            {dryRunPlan.honest_space_label}
                          </span>
                          {dryRunPlan.reversibility && (
                            <p
                              className="drawer-reversibility-line"
                              data-testid="drawer-reversibility-line"
                            >
                              {dryRunPlan.reversibility}
                            </p>
                          )}
                        </div>
                      )}

                      {/* Process Lock Banner (always expanded; concise process identity + safe close) */}
                      {!suppressPostExecutionDryRunAlerts &&
                        isLocked &&
                        dryRunPlan &&
                        (() => {
                          const gracefulClosableProcs =
                            dryRunPlan.locking_processes.filter(
                              (p) =>
                                p.can_graceful_close === true &&
                                Boolean(p.process_start_time_100ns),
                            );
                          return (
                            <div
                              className="proc-box"
                              role="alert"
                              data-testid="drawer-lock-warning"
                            >
                              <div className="proc-box-text">
                                <strong data-testid="drawer-lock-heading">
                                  {isNothingToClean
                                    ? `目录内全部子项正被 ${dryRunPlan.locking_processes.length} 个程序占用（已自动跳过，源目录完整）`
                                    : `${dryRunPlan.locking_processes.length} 个程序正在使用此目录，暂时无法执行`}
                                </strong>
                                <div className="proc-box-sub">
                                  请先保存工作，关闭下方程序后重新检查
                                </div>
                                <ul className="proc-list mono">
                                  {dryRunPlan.locking_processes.map((proc) => {
                                    const procKey = `${proc.pid}-${proc.process_start_time_100ns ?? proc.app_name}`;
                                    const canGraceful =
                                      proc.can_graceful_close === true &&
                                      Boolean(proc.process_start_time_100ns);
                                    const isConfirming =
                                      confirmCloseProcKey === procKey;
                                    const isClosing =
                                      closingProcKey === procKey;

                                    return (
                                      <li
                                        key={procKey}
                                        className="proc-list-item"
                                        data-testid={`lock-proc-item-${proc.pid}`}
                                      >
                                        <div className="proc-list-item-row">
                                          <span
                                            className="proc-list-item-label"
                                            title={
                                              proc.executable_path ?? undefined
                                            }
                                          >
                                            {proc.service_short_name
                                              ? `${proc.service_short_name} · `
                                              : ""}
                                            {proc.app_name} (PID {proc.pid})
                                          </span>

                                          {canGraceful ? (
                                            !isConfirming && (
                                              <button
                                                type="button"
                                                className="btn btn-sm proc-close-btn"
                                                onClick={() => {
                                                  setConfirmCloseProcKey(
                                                    procKey,
                                                  );
                                                  setConfirmCloseAllOpen(false);
                                                  setCloseProcFeedback(null);
                                                }}
                                                disabled={
                                                  executing ||
                                                  closingProcKey !== null ||
                                                  closingAllProcs
                                                }
                                                data-testid={`btn-graceful-close-${proc.pid}`}
                                              >
                                                <span>温和关闭</span>
                                              </button>
                                            )
                                          ) : (
                                            <span
                                              className="proc-block-reason"
                                              data-testid={`lock-proc-blocked-${proc.pid}`}
                                              title={
                                                proc.close_block_reason ??
                                                "受保护进程不可由工具关闭"
                                              }
                                            >
                                              {proc.close_block_reason ??
                                                "受保护进程，请手动退出"}
                                            </span>
                                          )}
                                        </div>

                                        {canGraceful && isConfirming && (
                                          <div
                                            className="proc-confirm-box"
                                            data-testid={`confirm-graceful-close-${proc.pid}`}
                                          >
                                            <p className="proc-confirm-text">
                                              即将向{" "}
                                              <strong>{proc.app_name}</strong>{" "}
                                              (PID {proc.pid})
                                              发送正常关闭请求，不会强制结束进程，如有未保存内容请先保存。确认继续？
                                            </p>
                                            <div className="proc-confirm-actions">
                                              <button
                                                type="button"
                                                className="btn btn-sm btn-primary"
                                                onClick={() =>
                                                  void handleConfirmGracefulClose(
                                                    proc,
                                                    procKey,
                                                  )
                                                }
                                                disabled={isClosing}
                                                data-testid={`btn-confirm-graceful-close-${proc.pid}`}
                                              >
                                                {isClosing ? (
                                                  <Loader2
                                                    size={12}
                                                    className="spin"
                                                    aria-hidden="true"
                                                  />
                                                ) : null}
                                                <span>
                                                  {isClosing
                                                    ? "正在关闭并重检…"
                                                    : "确认关闭并重检"}
                                                </span>
                                              </button>
                                              <button
                                                type="button"
                                                className="btn btn-sm"
                                                onClick={() =>
                                                  setConfirmCloseProcKey(null)
                                                }
                                                disabled={isClosing}
                                                data-testid={`btn-cancel-graceful-close-${proc.pid}`}
                                              >
                                                取消
                                              </button>
                                            </div>
                                          </div>
                                        )}
                                      </li>
                                    );
                                  })}
                                </ul>

                                {gracefulClosableProcs.length >= 2 &&
                                  confirmCloseAllOpen && (
                                    <div
                                      className="proc-confirm-box proc-confirm-all-box"
                                      data-testid="confirm-graceful-close-all"
                                    >
                                      <p className="proc-confirm-text">
                                        即将依次向以下{" "}
                                        <strong>
                                          {gracefulClosableProcs.length}
                                        </strong>{" "}
                                        个程序发送正常关闭请求并重新检查（绝不强制结束进程，如有未保存内容请先保存）：
                                      </p>
                                      <ul className="proc-confirm-target-list mono">
                                        {gracefulClosableProcs.map((p) => (
                                          <li
                                            key={`${p.pid}-${p.process_start_time_100ns}`}
                                          >
                                            {p.app_name} (PID {p.pid})
                                          </li>
                                        ))}
                                      </ul>
                                      <div className="proc-confirm-actions">
                                        <button
                                          type="button"
                                          className="btn btn-sm btn-primary"
                                          onClick={() =>
                                            void handleConfirmGracefulCloseAll(
                                              gracefulClosableProcs,
                                            )
                                          }
                                          disabled={closingAllProcs}
                                          data-testid="btn-confirm-graceful-close-all"
                                        >
                                          {closingAllProcs ? (
                                            <Loader2
                                              size={12}
                                              className="spin"
                                              aria-hidden="true"
                                            />
                                          ) : null}
                                          <span>
                                            {closingAllProcs
                                              ? "正在批量关闭并重检…"
                                              : "确认全部关闭并重检"}
                                          </span>
                                        </button>
                                        <button
                                          type="button"
                                          className="btn btn-sm"
                                          onClick={() =>
                                            setConfirmCloseAllOpen(false)
                                          }
                                          disabled={closingAllProcs}
                                          data-testid="btn-cancel-graceful-close-all"
                                        >
                                          取消
                                        </button>
                                      </div>
                                    </div>
                                  )}

                                {closeProcFeedback && (
                                  <div
                                    className={`proc-close-feedback is-${closeProcFeedback.tone}`}
                                    role="status"
                                    data-testid="graceful-close-feedback"
                                  >
                                    {closeProcFeedback.message}
                                  </div>
                                )}
                              </div>
                              <div className="proc-box-actions">
                                {gracefulClosableProcs.length >= 2 &&
                                  !confirmCloseAllOpen && (
                                    <button
                                      type="button"
                                      className="btn btn-primary btn-sm"
                                      onClick={() => {
                                        setConfirmCloseAllOpen(true);
                                        setConfirmCloseProcKey(null);
                                        setCloseProcFeedback(null);
                                      }}
                                      disabled={
                                        executing ||
                                        closingProcKey !== null ||
                                        closingAllProcs
                                      }
                                      data-testid="btn-graceful-close-all"
                                    >
                                      <span>
                                        全部温和关闭并重检 (
                                        {gracefulClosableProcs.length})
                                      </span>
                                    </button>
                                  )}
                                {recommendedAltAction && (
                                  <button
                                    type="button"
                                    className="btn btn-primary btn-sm"
                                    onClick={() =>
                                      handleSelectActionTab(
                                        recommendedAltAction.idx,
                                      )
                                    }
                                    disabled={executing}
                                    data-testid="btn-switch-recommended-action"
                                  >
                                    <span>
                                      切换至：{recommendedAltAction.act.label}
                                    </span>
                                  </button>
                                )}
                                <button
                                  type="button"
                                  className="btn btn-sm"
                                  onClick={() => setDryRunTick((n) => n + 1)}
                                  disabled={loadingDryRun || closingAllProcs}
                                  data-testid="btn-recheck-locks"
                                >
                                  <RefreshCw
                                    size={12}
                                    className={
                                      loadingDryRun ? "spin" : undefined
                                    }
                                    aria-hidden="true"
                                  />
                                  <span>重新检查</span>
                                </button>
                              </div>
                            </div>
                          );
                        })()}

                      {/* Nothing-to-clean Banner */}
                      {!suppressPostExecutionDryRunAlerts &&
                        !isLocked &&
                        isNothingToClean &&
                        dryRunPlan && (
                          <div
                            className="proc-box"
                            role="alert"
                            data-testid="drawer-dryrun-blocked"
                          >
                            <div className="proc-box-text">
                              <strong>
                                {dryRunPlan.blocked_reason ??
                                  "目录内暂无可清理的未占用子项（活跃占用或受保护项已自动跳过，源目录本体保持完整）。"}
                              </strong>
                            </div>
                            <div className="proc-box-actions">
                              {recommendedAltAction && (
                                <button
                                  type="button"
                                  className="btn btn-primary btn-sm"
                                  onClick={() =>
                                    handleSelectActionTab(
                                      recommendedAltAction.idx,
                                    )
                                  }
                                  disabled={executing}
                                  data-testid="btn-switch-recommended-action"
                                >
                                  <span>
                                    切换至：{recommendedAltAction.act.label}
                                  </span>
                                </button>
                              )}
                              <button
                                type="button"
                                className="btn btn-sm"
                                onClick={() => setDryRunTick((n) => n + 1)}
                                disabled={loadingDryRun}
                                data-testid="btn-recheck-locks"
                              >
                                <RefreshCw
                                  size={12}
                                  className={loadingDryRun ? "spin" : undefined}
                                  aria-hidden="true"
                                />
                                <span>重新检查</span>
                              </button>
                            </div>
                          </div>
                        )}

                      {/* Other Dry-run Guardrail / Validation Blockers */}
                      {!suppressPostExecutionDryRunAlerts &&
                        !isLocked &&
                        !isNothingToClean &&
                        !isManualGuideOnly &&
                        !(
                          activeAction.template_id ===
                            "pnputil_delete_old_drivers" &&
                          !(paramOverrides.oem_inf_names ?? "").trim()
                        ) &&
                        dryRunPlan &&
                        !dryRunPlan.can_execute &&
                        dryRunPlan.blocked_reason && (
                          <div
                            className="warn-box"
                            role="alert"
                            data-testid="drawer-dryrun-blocked"
                          >
                            <AlertTriangle size={14} aria-hidden="true" />
                            <span>{dryRunPlan.blocked_reason}</span>
                          </div>
                        )}

                      {!suppressPostExecutionDryRunAlerts && dryRunError && (
                        <div className="warn-box" role="alert">
                          <AlertTriangle size={14} aria-hidden="true" />
                          <span>执行前预检失败：{dryRunError}</span>
                        </div>
                      )}

                      {/* Always-expanded Dry-run Warnings */}
                      {dryRunPlan && dryRunPlan.warnings.length > 0 && (
                        <div className="drawer-warnings">
                          {dryRunPlan.warnings.map((w) => (
                            <div key={w} className="drawer-warning-line">
                              <AlertTriangle size={12} aria-hidden="true" />
                              <span>{w}</span>
                            </div>
                          ))}
                        </div>
                      )}

                      {isRemediated && (
                        <div
                          className="reversibility-box"
                          data-testid="drawer-already-remediated-note"
                        >
                          <CheckCircle2
                            size={13}
                            aria-hidden="true"
                            color="var(--green)"
                          />
                          <div>
                            <strong>已在本轮完成处置：</strong>
                            <span>
                              该目标已搬家或清理，重扫当前卷后将刷新磁盘占用；如需还原或迁回，请前往「治理与安全网」。
                            </span>
                          </div>
                        </div>
                      )}

                      {/* Execution Error (kept prominent in workbench so user can fix & retry) */}
                      {execError && (
                        <div
                          className={`callout ${
                            execError.code === "elevation_cancelled" ||
                            execError.code === "operation_cancelled"
                              ? "warn"
                              : "danger"
                          }`}
                          role="alert"
                          data-testid="drawer-exec-error"
                        >
                          <AlertTriangle size={14} aria-hidden="true" />
                          <div>
                            <strong>
                              {formatExecErrorHeading(execError.code)}
                            </strong>
                            <span>{execError.message}</span>
                            {execError.detail && (
                              <details className="drawer-error-details">
                                <summary>技术详情：</summary>
                                <div className="detail-muted mono path-break">
                                  {execError.detail}
                                </div>
                              </details>
                            )}
                          </div>
                        </div>
                      )}

                      {/* Collapsible Execution Plan (lightweight row; hidden on manual guide & empty pnputil) */}
                      {!isManualGuideOnly &&
                        !(isRemediated && !dryRunPlan) &&
                        !(
                          isNothingToClean &&
                          dryRunPlan &&
                          dryRunPlan.preview_commands.length === 0
                        ) &&
                        !(
                          activeAction.template_id ===
                            "pnputil_delete_old_drivers" &&
                          !(paramOverrides.oem_inf_names ?? "").trim()
                        ) && (
                          <div className="drawer-disclosure-block">
                            {loadingDryRun && !dryRunPlan ? (
                              <div className="detail-muted">
                                正在检查权限、占用与安全边界…
                              </div>
                            ) : dryRunPlan ? (
                              (() => {
                                const totalSteps =
                                  dryRunPlan.preview_commands.length +
                                  (dryRunPlan.companion_env_preview ? 1 : 0);
                                return (
                                  <div data-testid="command-preview-summary">
                                    <button
                                      type="button"
                                      className="drawer-disclosure-row"
                                      aria-expanded={commandPreviewExpanded}
                                      onClick={() =>
                                        setCommandPreviewExpanded(
                                          (prev) => !prev,
                                        )
                                      }
                                      data-testid="btn-toggle-command-preview"
                                    >
                                      <span className="drawer-disclosure-label">
                                        <Terminal
                                          size={12}
                                          aria-hidden="true"
                                        />
                                        <span>执行计划 · 共 {totalSteps} 步</span>
                                        <span
                                          className={`meta-chip ${
                                            dryRunPlan.requires_elevation
                                              ? "pinned"
                                              : "is-quiet"
                                          }`}
                                          data-testid="drawer-elevation-tag"
                                        >
                                          {dryRunPlan.requires_elevation
                                            ? activeAction.kind === "migrate"
                                              ? "通过白名单提权助手执行"
                                              : "需 UAC 提权"
                                            : "免 UAC"}
                                        </span>
                                      </span>
                                      <span className="drawer-disclosure-action">
                                        {commandPreviewExpanded ? (
                                          <ChevronDown
                                            size={12}
                                            aria-hidden="true"
                                          />
                                        ) : (
                                          <ChevronRight
                                            size={12}
                                            aria-hidden="true"
                                          />
                                        )}
                                        <span>
                                          {commandPreviewExpanded
                                            ? "收起"
                                            : "查看"}
                                        </span>
                                      </span>
                                    </button>

                                    {commandPreviewExpanded && (
                                      <div className="command-preview-expanded">
                                        <pre
                                          className="code-preview"
                                          data-testid="drawer-code-preview"
                                        >
                                          {dryRunPlan.preview_commands.join(
                                            "\n",
                                          )}
                                          {dryRunPlan.companion_env_preview
                                            ? `\n+ ${dryRunPlan.companion_env_preview}`
                                            : ""}
                                        </pre>

                                        {dryRunPlan.quarantine_destination && (
                                          <div className="mono detail-sub-path path-break">
                                            目标位置：
                                            {dryRunPlan.quarantine_destination}
                                          </div>
                                        )}
                                      </div>
                                    )}
                                  </div>
                                );
                              })()
                            ) : null}
                          </div>
                        )}
                    </section>
                  )}

                  {/* Section 3: Collapsible Attribution & Technical Evidence */}
                  {renderTechDetailsDisclosure()}
                </>
              )}
            </>
          ) : null}
        </div>

        {/* Sticky Footer: Result View Actions OR Pre-Execution Final CTA / Confirm / Streaming Progress */}
        {inspection && isResultView && execResult ? (
          <footer
            className="drawer-sticky-footer"
            aria-label="执行完成操作"
            data-testid="drawer-sticky-footer"
          >
            <div className="drawer-result-footer-actions">
              {canContinueAfterResult && (
                <button
                  type="button"
                  className="btn"
                  onClick={handleContinueOtherActions}
                  data-testid="btn-result-continue-actions"
                >
                  <ArrowLeft size={13} aria-hidden="true" />
                  <span>
                    {!execResult.success
                      ? "返回修改或重试"
                      : inspection.actions.length > 1
                        ? "继续其他方案"
                        : "返回继续清理"}
                  </span>
                </button>
              )}
              <button
                type="button"
                className="btn btn-primary drawer-exec-btn"
                onClick={onClose}
                data-testid="btn-result-done"
              >
                <CheckCircle2 size={14} aria-hidden="true" />
                <span>完成</span>
              </button>
            </div>
          </footer>
        ) : (
          inspection &&
          !isContainerDir &&
          !isForbiddenLocked &&
          activeAction &&
          !isManualGuideOnly && (
            <footer
              className="drawer-sticky-footer"
              aria-label="执行操作"
              data-testid="drawer-sticky-footer"
            >
              {inspection.companion_env_redirect &&
                !inspection.companion_env_redirect.already_redirected &&
                activeAction.kind !== "env_redirect" && (
                  <label
                    className="check-row"
                    data-testid="companion-env-toggle"
                  >
                    <input
                      type="checkbox"
                      checked={applyCompanionEnv}
                      onChange={(e) => setApplyCompanionEnv(e.target.checked)}
                      disabled={executing}
                    />
                    <span>
                      同时将后续缓存改到目标盘：
                      <code
                        className="mono"
                        data-testid="companion-env-target-code"
                      >
                        {inspection.companion_env_redirect.env_var}=
                        {effectiveCompanionTargetPath}
                      </code>
                    </span>
                  </label>
                )}

              {executing && (
                <div
                  className="operation-progress-card"
                  role="status"
                  aria-live="polite"
                  data-testid="drawer-operation-progress"
                >
                  <div className="operation-progress-head">
                    <span className="operation-progress-phase">
                      <Loader2 size={13} className="spin" aria-hidden="true" />
                      <span>{opProgress?.phase_label || "正在准备执行…"}</span>
                    </span>
                    <span className="operation-progress-pct mono">
                      {typeof opProgress?.percent === "number"
                        ? `${Math.min(100, Math.max(0, opProgress.percent))}%`
                        : "进行中"}
                    </span>
                  </div>

                  <div className="operation-progress-track">
                    {typeof opProgress?.percent === "number" ? (
                      <div
                        className="operation-progress-fill"
                        style={{
                          width: `${Math.min(100, Math.max(0, opProgress.percent))}%`,
                        }}
                        data-testid="drawer-progress-determinate"
                      />
                    ) : (
                      <div
                        className="operation-progress-fill is-indeterminate"
                        data-testid="drawer-progress-indeterminate"
                      />
                    )}
                  </div>

                  {opProgress && (
                    <div className="operation-progress-meta mono">
                      <span>
                        文件：{formatCount(opProgress.files_done)}
                        {typeof opProgress.files_total === "number"
                          ? ` / ${formatCount(opProgress.files_total)}`
                          : ""}
                      </span>
                      <span>
                        体积：{formatBytes(opProgress.bytes_done)}
                        {typeof opProgress.bytes_total === "number" &&
                        opProgress.bytes_total > 0
                          ? ` / ${formatBytes(opProgress.bytes_total)}`
                          : ""}
                      </span>
                      <span>
                        耗时：{(opProgress.elapsed_ms / 1000).toFixed(1)}s
                      </span>
                    </div>
                  )}

                  {opProgress?.current_item && (
                    <div
                      className="operation-progress-item mono truncate"
                      title={opProgress.current_item}
                    >
                      当前：{opProgress.current_item}
                    </div>
                  )}

                  <div className="operation-progress-actions">
                    {opProgress !== null && !opProgress.cancellable ? (
                      <span
                        className="operation-atomic-hint"
                        data-testid="drawer-atomic-lock-hint"
                      >
                        <AlertTriangle size={12} aria-hidden="true" />
                        <span>正在完成最终切换，暂时不能取消…</span>
                      </span>
                    ) : (
                      <span className="detail-muted">
                        {cancellingOp
                          ? "正在安全取消并回滚半成品，源目录保持完好…"
                          : "支持安全取消并自动清理半成品"}
                      </span>
                    )}
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => void handleCancelOperation()}
                      disabled={
                        cancellingOp ||
                        !activeTaskId ||
                        (opProgress !== null && !opProgress.cancellable)
                      }
                      data-testid="btn-cancel-operation"
                    >
                      <Square size={11} aria-hidden="true" />
                      <span>{cancellingOp ? "正在取消…" : "安全取消"}</span>
                    </button>
                  </div>
                </div>
              )}

              {isDirectDeleteActive && !executing ? (
                (() => {
                  const hasDryRunEstimate = Boolean(
                    dryRunPlan && dryRunPlan.immediate_reclaim_bytes > 0,
                  );
                  const confirmBytes = hasDryRunEstimate
                    ? dryRunPlan!.immediate_reclaim_bytes
                    : inspection.allocated_bytes;
                  const childrenOnlyScope = Boolean(
                    dryRunPlan?.preview_commands.some((cmd) =>
                      cmd.includes("仅清空"),
                    ),
                  );
                  return (
                    <div
                      className="drawer-direct-delete-footer"
                      data-testid="drawer-direct-delete-footer"
                    >
                      <div className="drawer-direct-delete-note">
                        <AlertTriangle size={12} aria-hidden="true" />
                        <span>
                          跳过隔离区永久删除，不可恢复
                          {childrenOnlyScope
                            ? " · 仅清理内部子项（保留目录本体）"
                            : ""}
                        </span>
                      </div>
                      <div className="drawer-direct-delete-actions">
                        <button
                          type="button"
                          className="btn btn-danger btn-danger-solid drawer-exec-btn"
                          onClick={() => void handleExecuteAction()}
                          disabled={!canSubmit}
                          title={formatActionTooltip(activeAction)}
                          data-testid="btn-execute-action"
                        >
                          <Trash2 size={13} aria-hidden="true" />
                          <span>
                            {hasDryRunEstimate
                              ? `永久清理 ${formatBytes(confirmBytes)}（不可恢复）`
                              : "永久清理（不可恢复）"}
                          </span>
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => handleSelectCleanMode("quarantine")}
                          disabled={executing}
                          title="切换为可恢复的 7 天隔离区模式"
                          data-testid="btn-switch-to-quarantine-instead"
                        >
                          <Archive size={12} aria-hidden="true" />
                          <span>改用 7 天隔离区</span>
                        </button>
                      </div>
                    </div>
                  );
                })()
              ) : (
                <button
                  type="button"
                  className="btn btn-primary drawer-exec-btn"
                  onClick={() => void handleExecuteAction()}
                  disabled={!canSubmit}
                  title={formatActionTooltip(activeAction)}
                  data-testid="btn-execute-action"
                >
                  {executing ? (
                    <>
                      <Loader2 size={14} className="spin" aria-hidden="true" />
                      <span>正在安全执行…</span>
                    </>
                  ) : (
                    <>
                      <Play size={13} aria-hidden="true" />
                      <span>{formatExecuteButtonLabel(activeAction)}</span>
                    </>
                  )}
                </button>
              )}
            </footer>
          )
        )}
        </>
        )}
      </aside>
    </>
  );
}
