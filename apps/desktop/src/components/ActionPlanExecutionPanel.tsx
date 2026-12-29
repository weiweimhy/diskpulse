import {
  AlertTriangle,
  ArrowLeft,
  ArrowUpRight,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Cpu,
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
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { getDesktopBridge, normalizeCommandError } from "../services/bridge";
import { formatBytes, formatCount } from "../services/format";
import { formatEstimatedReclaim } from "../services/softwarePlanHints";
import type {
  ActionPlan,
  ConfigAdapterProbeItemDto,
  ConfigRelocationProbeReportDto,
  DockerWslProbeReport,
  EnvMigrationMode,
  GovernanceTabId,
  ImArchiveMediaCategory,
  ImColdMediaDiscoveryReportDto,
  InspectorPlanLaunchRef,
  KnownFolderId,
  KnownFolderRedirectMode,
  KnownFoldersProbeReportDto,
  MeasuredDelta,
  MsixRelocationProbeDto,
  OneDriveCandidatesReportDto,
  OperationProgressEventDto,
  PlanOverallStatus,
  PlanReceipt,
  PlanReversibility,
  PlanStep,
  PlanStepKind,
  QuarantineModePolicy,
  RecipeKind,
  StepStatus,
  VersionFamilyDiscoveryReportDto,
  WofAlgorithm,
  WofCompressionEstimateDto,
} from "../types/ipc";
import {
  ConfigRelocatePlanContext,
  ImColdMediaPlanContext,
  KnownFolderPlanContext,
  MsixPlanContext,
  OneDrivePlanContext,
  VersionFamilyPlanContext,
} from "./V17PlanContextCards";
import {
  AutopilotScheduledRunPlanContext,
  CustomPlaybookPlanContext,
  DuplicateQuarantinePlanContext,
  UninstallResiduePlanContext,
} from "./V18PlanContextCards";

export const DOCKER_UNTIL_HOURS_MIN = 1;
export const DOCKER_UNTIL_HOURS_MAX = 87_600;
export const DOCKER_KEEP_STORAGE_MB_MIN = 128;
export const DOCKER_KEEP_STORAGE_MB_MAX = 10_485_760;

export const WOF_ALGORITHM_OPTIONS: ReadonlyArray<{
  value: WofAlgorithm;
  label: string;
  desc: string;
}> = [
  { value: "xpress4k", label: "XPRESS4K（性能优先）", desc: "解压最快，压缩率偏低，适合频繁读取目录" },
  { value: "xpress8k", label: "XPRESS8K（均衡默认）", desc: "读写延迟与压缩率均衡，推荐大多数应用目录" },
  { value: "xpress16k", label: "XPRESS16K（偏高压缩）", desc: "压缩率更高，适合大型文档与静态依赖" },
  { value: "lzx", label: "LZX（最高压缩 · 冷数据）", desc: "最高压缩率、CPU 开销最高，仅建议冷静态资源" },
];

/**
 * Computes the authoritative step execution closure from required steps + selected optional steps
 * + transitive `depends_on` prerequisites (mirrors backend `actions.rs` closure rules).
 */
export function computeStepExecutionClosure(
  steps: readonly PlanStep[],
  selectedOptionalIds: ReadonlySet<string>,
): Set<string> {
  const byId = new Map(steps.map((s) => [s.step_id, s]));
  const active = new Set<string>();
  for (const s of steps) {
    if (s.required || s.kind === "settle_and_audit") {
      active.add(s.step_id);
    } else if (selectedOptionalIds.has(s.step_id)) {
      active.add(s.step_id);
    }
  }
  const queue = Array.from(active);
  while (queue.length > 0) {
    const cur = queue.pop()!;
    const step = byId.get(cur);
    if (!step) continue;
    for (const dep of step.depends_on) {
      if (byId.has(dep) && !active.has(dep)) {
        active.add(dep);
        queue.push(dep);
      }
    }
  }
  return active;
}

/**
 * Toggles an optional step while keeping dependency links consistent in both directions:
 * - Enabling step B automatically enables all transitive optional prerequisites A in `depends_on`.
 * - Disabling step A automatically disables all optional dependents B that transitively depend on A.
 */
export function toggleOptionalStepWithDependencies(
  steps: readonly PlanStep[],
  currentOptionalSelected: ReadonlySet<string>,
  targetStepId: string,
): Set<string> {
  const byId = new Map(steps.map((s) => [s.step_id, s]));
  const target = byId.get(targetStepId);
  if (!target || target.required || target.kind === "settle_and_audit") {
    return new Set(currentOptionalSelected);
  }

  const next = new Set(currentOptionalSelected);
  if (!next.has(targetStepId)) {
    // Enable target + all optional transitive prerequisites.
    const stack = [targetStepId];
    while (stack.length > 0) {
      const cur = stack.pop()!;
      const st = byId.get(cur);
      if (!st) continue;
      if (!st.required && st.kind !== "settle_and_audit") {
        next.add(cur);
      }
      for (const dep of st.depends_on) {
        if (byId.has(dep) && !next.has(dep)) {
          stack.push(dep);
        }
      }
    }
  } else {
    // Disable target + all optional steps transitively depending on it.
    const dependentsMap = new Map<string, string[]>();
    for (const s of steps) {
      for (const dep of s.depends_on) {
        const list = dependentsMap.get(dep) ?? [];
        list.push(s.step_id);
        dependentsMap.set(dep, list);
      }
    }
    const stack = [targetStepId];
    while (stack.length > 0) {
      const cur = stack.pop()!;
      next.delete(cur);
      for (const childId of dependentsMap.get(cur) ?? []) {
        if (next.has(childId)) {
          stack.push(childId);
        }
      }
    }
  }
  return next;
}

export interface DockerExpertValidationResult {
  untilHours?: number;
  keepStorageMb?: number;
  error: string | null;
}

export function validateDockerExpertParams(
  untilHoursRaw: string,
  keepStorageMbRaw: string,
): DockerExpertValidationResult {
  const trimmedUntil = untilHoursRaw.trim();
  const trimmedKeep = keepStorageMbRaw.trim();
  let untilHours: number | undefined;
  let keepStorageMb: number | undefined;

  if (trimmedUntil.length > 0) {
    if (!/^\d+$/.test(trimmedUntil)) {
      return { error: "Docker 保留时长 until_hours 必须为正整数（单位：小时）" };
    }
    const parsed = Number(trimmedUntil);
    if (
      !Number.isSafeInteger(parsed) ||
      parsed < DOCKER_UNTIL_HOURS_MIN ||
      parsed > DOCKER_UNTIL_HOURS_MAX
    ) {
      return {
        error: `Docker 保留时长 until_hours 超出允许范围（${DOCKER_UNTIL_HOURS_MIN}–${DOCKER_UNTIL_HOURS_MAX} 小时）`,
      };
    }
    untilHours = parsed;
  }

  if (trimmedKeep.length > 0) {
    if (!/^\d+$/.test(trimmedKeep)) {
      return { error: "Docker 保留容量 keep_storage_mb 必须为正整数（单位：MB）" };
    }
    const parsed = Number(trimmedKeep);
    if (
      !Number.isSafeInteger(parsed) ||
      parsed < DOCKER_KEEP_STORAGE_MB_MIN ||
      parsed > DOCKER_KEEP_STORAGE_MB_MAX
    ) {
      return {
        error: `Docker 保留容量 keep_storage_mb 超出允许范围（${DOCKER_KEEP_STORAGE_MB_MIN}–${DOCKER_KEEP_STORAGE_MB_MAX} MB）`,
      };
    }
    keepStorageMb = parsed;
  }

  return { untilHours, keepStorageMb, error: null };
}

export function formatMeasuredDeltaText(
  delta: MeasuredDelta | null | undefined,
): string {
  if (!delta || delta.bytes === null || delta.bytes === undefined) {
    return "无法测量";
  }
  if (delta.bytes === 0) {
    return "0 B";
  }
  if (delta.bytes < 0) {
    return `减少 ${formatBytes(Math.abs(delta.bytes))}`;
  }
  return `增加 ${formatBytes(delta.bytes)}`;
}

export function formatVolumeFreeDeltaText(
  delta: MeasuredDelta | null | undefined,
): string {
  if (!delta || delta.bytes === null || delta.bytes === undefined) {
    return "无法测量";
  }
  if (delta.bytes === 0) {
    return "0 B";
  }
  if (delta.bytes > 0) {
    return `+${formatBytes(delta.bytes)} 可用`;
  }
  return `-${formatBytes(Math.abs(delta.bytes))} 可用`;
}

export function formatDestVolumeAddedUsageText(
  delta: MeasuredDelta | null | undefined,
): string {
  if (!delta || delta.bytes === null || delta.bytes === undefined) {
    return "无法测量";
  }
  if (delta.bytes === 0) {
    return "0 B";
  }
  if (delta.bytes < 0) {
    return `新增占用 ${formatBytes(Math.abs(delta.bytes))}`;
  }
  return `净释放 ${formatBytes(delta.bytes)}`;
}

/**
 * Extracts the config backup relative path emitted by `ConfigAwareRelocate` receipts
 * (`config_backup=<rel_path>` inside `StepReceipt.detail` or `params_preview.config_backup_path`).
 */
export function extractConfigBackupPath(
  receipt: PlanReceipt,
  plan?: ActionPlan | null,
): string | null {
  for (const st of receipt.steps) {
    if (!st.detail) continue;
    const match = st.detail.match(/config_backup=([^\s;,|]+)/);
    if (match?.[1]) {
      return match[1].trim();
    }
  }
  for (const st of plan?.steps ?? []) {
    const val =
      st.params_preview.config_backup_path ?? st.params_preview.config_backup;
    if (val && val.trim().length > 0) {
      return val.trim();
    }
  }
  return null;
}

function formatStepKindBadge(kind: PlanStepKind): string | null {
  switch (kind) {
    case "privileged_junction_migrate":
      return "白名单提权搬家";
    case "dehydrate_cloud_files":
      return "OneDrive 官方脱水";
    case "redirect_known_folder":
      return "KnownFolder 原生改道";
    case "patch_tool_config":
      return "配置备份与改写";
    case "archive_cold_media":
      return "冷媒体跨盘归档";
    case "move_msix_package":
      return "MSIX 包卷移动";
    case "reclaim_uninstall_residue":
      return "卸载残留隔离回收";
    case "quarantine_duplicates_verified":
      return "主本验活重复隔离";
    default:
      return null;
  }
}

function matchConfigAdapterForLaunch(
  probe: ConfigRelocationProbeReportDto | null,
  launch: InspectorPlanLaunchRef,
): ConfigAdapterProbeItemDto | null {
  if (!probe || probe.adapters.length === 0) return null;
  const optAdapterId =
    typeof launch.options?.adapter_id === "string"
      ? launch.options.adapter_id.trim().toLowerCase()
      : null;
  if (optAdapterId) {
    const byId = probe.adapters.find(
      (a) =>
        a.adapter_id.toLowerCase() === optAdapterId ||
        a.adapter.toLowerCase() === optAdapterId,
    );
    if (byId) return byId;
  }
  const swId = (launch.software_id ?? "")
    .trim()
    .toLowerCase()
    .replace(/^(rule|win32|appx):/, "");
  if (swId) {
    const bySw = probe.adapters.find(
      (a) =>
        a.adapter_id.toLowerCase().includes(swId) ||
        a.rule_id.toLowerCase().includes(swId) ||
        swId.includes(a.adapter.toLowerCase()),
    );
    if (bySw) return bySw;
  }
  return (
    probe.adapters.find((a) => a.conflicts.length > 0) ??
    probe.adapters[0] ??
    null
  );
}

function formatReversibilityLabel(rev: PlanReversibility): string {
  switch (rev) {
    case "reversible":
      return "可撤销 / 可恢复";
    case "partially_reversible":
      return "部分可逆";
    case "irreversible":
      return "不可逆";
  }
}

function formatRecipeBadgeLabel(kind: RecipeKind): string {
  switch (kind) {
    case "docker_wsl_slim":
      return "Docker / WSL 深度瘦身计划";
    case "wof_in_place_compress":
      return "WOF 应用原地透明压缩计划";
    case "wof_batch_undo":
      return "WOF 压缩批次撤销计划";
    case "software_safe_cache":
      return "单软件安全缓存清理计划";
    case "dormant_project_artifacts":
      return "休眠项目构建产物隔离计划";
    case "onedrive_dehydrate":
      return "OneDrive 官方脱水计划";
    case "known_folder_redirect":
      return "已知文件夹原生迁移计划";
    case "config_aware_relocate":
      return "配置感知迁移改道计划";
    case "im_cold_media_archive":
      return "微信 / QQ 冷媒体跨盘归档计划";
    case "version_family_quarantine":
      return "软件旧版本隔离清理计划";
    case "msix_native_move":
      return "MSIX 应用原生移动计划";
    case "uninstall_residue_reclaim":
      return "卸载残留隔离回收计划";
    case "duplicate_quarantine":
      return "重复文件隔离回收计划";
    case "custom_playbook":
      return "自定义治理剧本计划";
    case "autopilot_scheduled_run":
      return "受控定时自治治理计划";
  }
}

function formatStepStatusLabel(status: StepStatus): string {
  switch (status) {
    case "succeeded":
      return "已完成";
    case "partial":
      return "部分完成";
    case "skipped":
      return "已跳过";
    case "cancelled":
      return "已取消";
    case "failed":
      return "失败";
  }
}

function formatOverallStatusHeading(
  status: PlanOverallStatus,
  title: string,
): string {
  switch (status) {
    case "succeeded":
      return `${title}已执行完成`;
    case "partial":
      return `${title}部分完成（请核对下方步骤回执）`;
    case "cancelled":
      return `${title}已安全取消并完成结算`;
    case "failed":
      return `${title}未完成（已按失败即停策略中止）`;
  }
}

function resolveGovernanceTabForRecipe(kind: RecipeKind): GovernanceTabId {
  switch (kind) {
    case "wof_in_place_compress":
    case "wof_batch_undo":
      return "wof";
    case "dormant_project_artifacts":
    case "software_safe_cache":
    case "version_family_quarantine":
    case "uninstall_residue_reclaim":
    case "duplicate_quarantine":
      return "quarantine";
    case "known_folder_redirect":
    case "config_aware_relocate":
    case "im_cold_media_archive":
    case "msix_native_move":
      return "env";
    case "docker_wsl_slim":
    case "onedrive_dehydrate":
    case "custom_playbook":
    case "autopilot_scheduled_run":
      return "audit";
  }
}

function formatGovernanceJumpLabel(tab: GovernanceTabId): string {
  switch (tab) {
    case "wof":
      return "查看 WOF 压缩记录";
    case "quarantine":
      return "查看隔离区";
    case "junction":
      return "查看搬家记录";
    case "env":
      return "查看改道记录";
    case "audit":
      return "查看审计日志";
  }
}

export interface ActionPlanExecutionPanelProps {
  launch: InspectorPlanLaunchRef;
  quarantinePolicy?: QuarantineModePolicy;
  onBackToTarget?: () => void;
  onSwitchPlanLaunch?: (next: InspectorPlanLaunchRef) => void;
  onClose: () => void;
  onPlanCompleted?: (receipt: PlanReceipt) => void;
  onNavigateToGovernance?: (tab: GovernanceTabId) => void;
  onBusyChange?: (busy: boolean) => void;
}

export function ActionPlanExecutionPanel({
  launch,
  quarantinePolicy,
  onBackToTarget,
  onSwitchPlanLaunch,
  onClose,
  onPlanCompleted,
  onNavigateToGovernance,
  onBusyChange,
}: ActionPlanExecutionPanelProps) {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [plan, setPlan] = useState<ActionPlan | null>(null);
  const [dockerProbe, setDockerProbe] = useState<DockerWslProbeReport | null>(
    null,
  );
  const [wofEstimate, setWofEstimate] =
    useState<WofCompressionEstimateDto | null>(null);

  // V1.7 live probes
  const [oneDriveProbe, setOneDriveProbe] =
    useState<OneDriveCandidatesReportDto | null>(null);
  const [knownFoldersProbe, setKnownFoldersProbe] =
    useState<KnownFoldersProbeReportDto | null>(null);
  const [configProbe, setConfigProbe] =
    useState<ConfigRelocationProbeReportDto | null>(null);
  const [imProbe, setImProbe] =
    useState<ImColdMediaDiscoveryReportDto | null>(null);
  const [versionFamilyProbe, setVersionFamilyProbe] =
    useState<VersionFamilyDiscoveryReportDto | null>(null);
  const [msixProbe, setMsixProbe] = useState<MsixRelocationProbeDto | null>(
    null,
  );
  const [probingMsixElevated, setProbingMsixElevated] = useState(false);

  // V1.7 interactive parameter states
  const [oneDriveMinAgeDays, setOneDriveMinAgeDays] = useState<number>(() =>
    typeof launch.options?.min_age_days === "number"
      ? launch.options.min_age_days
      : 14,
  );
  const [oneDriveIncludePinned, setOneDriveIncludePinned] = useState<boolean>(
    Boolean(launch.options?.include_pinned),
  );

  const [kfFolderId, setKfFolderId] = useState<KnownFolderId>(() => {
    const raw = launch.options?.folder_id;
    if (
      raw === "downloads" ||
      raw === "documents" ||
      raw === "desktop" ||
      raw === "pictures" ||
      raw === "videos" ||
      raw === "music"
    ) {
      return raw;
    }
    return "downloads";
  });
  const [kfMode, setKfMode] = useState<KnownFolderRedirectMode>(() =>
    launch.options?.mode === "redirect_only"
      ? "redirect_only"
      : "move_existing_data",
  );
  const [kfTargetPath, setKfTargetPath] = useState<string>(
    () => launch.target_path ?? "",
  );
  const [appliedKfOptions, setAppliedKfOptions] = useState<{
    folderId: KnownFolderId;
    mode: KnownFolderRedirectMode;
    targetPath: string;
  }>(() => ({
    folderId:
      launch.options?.folder_id === "documents" ||
      launch.options?.folder_id === "desktop" ||
      launch.options?.folder_id === "pictures" ||
      launch.options?.folder_id === "videos" ||
      launch.options?.folder_id === "music"
        ? launch.options.folder_id
        : "downloads",
    mode:
      launch.options?.mode === "redirect_only"
        ? "redirect_only"
        : "move_existing_data",
    targetPath: launch.target_path ?? "",
  }));

  const [cfgMode, setCfgMode] = useState<EnvMigrationMode>(() => {
    const raw = launch.options?.mode ?? launch.options?.migration_mode;
    if (
      raw === "redirect_only" ||
      raw === "copy_and_keep_source" ||
      raw === "move_to_target"
    ) {
      return raw;
    }
    return "move_to_target";
  });
  const [cfgTargetPath, setCfgTargetPath] = useState<string>(
    () => launch.target_path ?? "",
  );
  const [cfgResolveConflicts, setCfgResolveConflicts] = useState<boolean>(
    launch.options?.resolve_conflicts !== false,
  );
  const [appliedCfgOptions, setAppliedCfgOptions] = useState<{
    mode: EnvMigrationMode;
    targetPath: string;
    resolveConflicts: boolean;
  }>(() => ({
    mode:
      launch.options?.mode === "redirect_only" ||
      launch.options?.mode === "copy_and_keep_source"
        ? launch.options.mode
        : "move_to_target",
    targetPath: launch.target_path ?? "",
    resolveConflicts: launch.options?.resolve_conflicts !== false,
  }));

  const [imMinAgeDays, setImMinAgeDays] = useState<number>(() =>
    typeof launch.options?.min_age_days === "number"
      ? launch.options.min_age_days
      : 90,
  );
  const [imCategories, setImCategories] = useState<ImArchiveMediaCategory[]>(
    () => {
      if (Array.isArray(launch.options?.categories)) {
        const valid = launch.options.categories.filter(
          (c): c is ImArchiveMediaCategory =>
            c === "video" || c === "file" || c === "image",
        );
        if (valid.length > 0) return valid;
      }
      return ["video", "file"];
    },
  );
  const [imMonths, setImMonths] = useState<string[]>(() =>
    Array.isArray(launch.options?.months)
      ? launch.options.months.filter((m): m is string => typeof m === "string")
      : [],
  );
  const [imTargetDrive, setImTargetDrive] = useState<string>(() =>
    typeof launch.options?.target_drive === "string"
      ? launch.options.target_drive
      : "",
  );
  const [appliedImOptions, setAppliedImOptions] = useState<{
    minAgeDays: number;
    categories: ImArchiveMediaCategory[];
    months: string[];
    targetDrive: string;
  }>(() => ({
    minAgeDays:
      typeof launch.options?.min_age_days === "number"
        ? launch.options.min_age_days
        : 90,
    categories: ["video", "file"],
    months: [],
    targetDrive:
      typeof launch.options?.target_drive === "string"
        ? launch.options.target_drive
        : "",
  }));

  const [msixPackageFullName, setMsixPackageFullName] = useState<string>(() =>
    typeof launch.options?.package_full_name === "string"
      ? launch.options.package_full_name
      : "",
  );
  const [msixTargetVolume, setMsixTargetVolume] = useState<string>(() =>
    typeof launch.options?.target_volume === "string"
      ? launch.options.target_volume
      : "",
  );
  const [msixProbeElevatedFlag, setMsixProbeElevatedFlag] = useState<boolean>(
    Boolean(launch.options?.probe_with_elevation),
  );
  const [appliedMsixOptions, setAppliedMsixOptions] = useState<{
    packageFullName: string;
    targetVolume: string;
  }>(() => ({
    packageFullName:
      typeof launch.options?.package_full_name === "string"
        ? launch.options.package_full_name
        : "",
    targetVolume:
      typeof launch.options?.target_volume === "string"
        ? launch.options.target_volume
        : "",
  }));

  // Step selection & confirmations
  const [selectedOptionalIds, setSelectedOptionalIds] = useState<Set<string>>(
    () => new Set(),
  );
  const [acceptedConfirmKeys, setAcceptedConfirmKeys] = useState<Set<string>>(
    () => new Set(),
  );

  // Collapsible expert parameters state
  const [expertExpanded, setExpertExpanded] = useState(false);
  const [dockerUntilHours, setDockerUntilHours] = useState<string>(() =>
    launch.options?.until_hours != null ? String(launch.options.until_hours) : "",
  );
  const [dockerKeepStorageMb, setDockerKeepStorageMb] = useState<string>(() =>
    launch.options?.keep_storage_mb != null
      ? String(launch.options.keep_storage_mb)
      : "",
  );
  const [dockerPruneAll, setDockerPruneAll] = useState<boolean>(
    Boolean(launch.options?.all),
  );
  const [wslShutdownAll, setWslShutdownAll] = useState<boolean>(
    Boolean(launch.options?.shutdown_wsl_all),
  );
  const [allowDiskpartFallback, setAllowDiskpartFallback] = useState<boolean>(
    launch.options?.allow_diskpart_fallback !== false,
  );
  const [wofAlgorithm, setWofAlgorithm] = useState<WofAlgorithm>(() => {
    const raw = launch.options?.algorithm;
    if (
      raw === "xpress4k" ||
      raw === "xpress8k" ||
      raw === "xpress16k" ||
      raw === "lzx"
    ) {
      return raw;
    }
    return "xpress8k";
  });

  // Applied expert options trigger re-preview cleanly
  const [previewTick, setPreviewTick] = useState(0);
  const [appliedDockerOptions, setAppliedDockerOptions] = useState<{
    untilHours?: number;
    keepStorageMb?: number;
    all: boolean;
    shutdownWslAll: boolean;
    allowDiskpartFallback: boolean;
  }>(() => ({
    untilHours:
      typeof launch.options?.until_hours === "number"
        ? launch.options.until_hours
        : undefined,
    keepStorageMb:
      typeof launch.options?.keep_storage_mb === "number"
        ? launch.options.keep_storage_mb
        : undefined,
    all: Boolean(launch.options?.all),
    shutdownWslAll: Boolean(launch.options?.shutdown_wsl_all),
    allowDiskpartFallback: launch.options?.allow_diskpart_fallback !== false,
  }));

  // Execution state
  const [executing, setExecuting] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [progress, setProgress] = useState<OperationProgressEventDto | null>(
    null,
  );
  const [receipt, setReceipt] = useState<PlanReceipt | null>(null);

  const reqSeqRef = useRef(0);
  const activeTaskIdRef = useRef<string | null>(null);

  useEffect(() => {
    onBusyChange?.(executing);
  }, [executing, onBusyChange]);

  const dockerValidation = useMemo(
    () => validateDockerExpertParams(dockerUntilHours, dockerKeepStorageMb),
    [dockerKeepStorageMb, dockerUntilHours],
  );

  const dockerParamsDirty = useMemo(() => {
    if (launch.recipe_kind !== "docker_wsl_slim") return false;
    return (
      dockerValidation.untilHours !== appliedDockerOptions.untilHours ||
      dockerValidation.keepStorageMb !== appliedDockerOptions.keepStorageMb ||
      dockerPruneAll !== appliedDockerOptions.all ||
      wslShutdownAll !== appliedDockerOptions.shutdownWslAll ||
      allowDiskpartFallback !== appliedDockerOptions.allowDiskpartFallback
    );
  }, [
    allowDiskpartFallback,
    appliedDockerOptions,
    dockerPruneAll,
    dockerValidation.keepStorageMb,
    dockerValidation.untilHours,
    launch.recipe_kind,
    wslShutdownAll,
  ]);

  const kfParamsDirty = useMemo(() => {
    if (launch.recipe_kind !== "known_folder_redirect") return false;
    return (
      kfFolderId !== appliedKfOptions.folderId ||
      kfMode !== appliedKfOptions.mode ||
      kfTargetPath.trim() !== appliedKfOptions.targetPath.trim()
    );
  }, [appliedKfOptions, kfFolderId, kfMode, kfTargetPath, launch.recipe_kind]);

  const cfgParamsDirty = useMemo(() => {
    if (launch.recipe_kind !== "config_aware_relocate") return false;
    return (
      cfgMode !== appliedCfgOptions.mode ||
      cfgTargetPath.trim() !== appliedCfgOptions.targetPath.trim() ||
      cfgResolveConflicts !== appliedCfgOptions.resolveConflicts
    );
  }, [
    appliedCfgOptions,
    cfgMode,
    cfgResolveConflicts,
    cfgTargetPath,
    launch.recipe_kind,
  ]);

  const imParamsDirty = useMemo(() => {
    if (launch.recipe_kind !== "im_cold_media_archive") return false;
    return (
      imMinAgeDays !== appliedImOptions.minAgeDays ||
      imCategories.join(",") !== appliedImOptions.categories.join(",") ||
      imMonths.join(",") !== appliedImOptions.months.join(",") ||
      imTargetDrive !== appliedImOptions.targetDrive
    );
  }, [
    appliedImOptions,
    imCategories,
    imMinAgeDays,
    imMonths,
    imTargetDrive,
    launch.recipe_kind,
  ]);

  const msixParamsDirty = useMemo(() => {
    if (launch.recipe_kind !== "msix_native_move") return false;
    return (
      msixPackageFullName !== appliedMsixOptions.packageFullName ||
      msixTargetVolume !== appliedMsixOptions.targetVolume
    );
  }, [
    appliedMsixOptions,
    launch.recipe_kind,
    msixPackageFullName,
    msixTargetVolume,
  ]);

  const anyExpertParamsDirty =
    dockerParamsDirty ||
    kfParamsDirty ||
    cfgParamsDirty ||
    imParamsDirty ||
    msixParamsDirty;

  const matchedConfigAdapter = useMemo(
    () => matchConfigAdapterForLaunch(configProbe, launch),
    [configProbe, launch],
  );

  const selectedKnownFolder = useMemo(() => {
    if (!knownFoldersProbe) return null;
    return (
      knownFoldersProbe.folders.find((f) => f.folder_id === kfFolderId) ??
      knownFoldersProbe.folders[0] ??
      null
    );
  }, [kfFolderId, knownFoldersProbe]);

  const launchKey = useMemo(
    () =>
      JSON.stringify({
        recipe_kind: launch.recipe_kind,
        volume: launch.volume,
        software_id: launch.software_id ?? null,
        target_path: launch.target_path ?? null,
      }),
    [launch.recipe_kind, launch.software_id, launch.target_path, launch.volume],
  );

  // Reset state if launch target identity changes
  useEffect(() => {
    setReceipt(null);
    setError(null);
    setExecuting(false);
    setCancelling(false);
    setProgress(null);
    setMsixProbeElevatedFlag(Boolean(launch.options?.probe_with_elevation));
    activeTaskIdRef.current = null;
  }, [launch.options?.probe_with_elevation, launchKey]);

  // Fetch probe/estimate + immutable ActionPlan preview
  useEffect(() => {
    if (receipt) return;
    const bridge = getDesktopBridge();
    if (typeof bridge.previewSoftwarePlan !== "function") {
      setPlan(null);
      setLoading(false);
      setError("当前运行桥接不支持统一执行计划预检");
      return;
    }

    const seq = ++reqSeqRef.current;
    setLoading(true);
    setError(null);
    setAcceptedConfirmKeys(new Set());

    const runPreview = async () => {
      try {
        // Optional context probe before building plan
        if (
          launch.recipe_kind === "docker_wsl_slim" &&
          typeof bridge.probeDockerWsl === "function"
        ) {
          try {
            const probe = await bridge.probeDockerWsl();
            if (reqSeqRef.current !== seq) return;
            setDockerProbe(probe);
          } catch {
            if (reqSeqRef.current !== seq) return;
            setDockerProbe(null);
          }
        } else {
          setDockerProbe(null);
        }

        if (
          launch.recipe_kind === "wof_in_place_compress" &&
          launch.target_path &&
          typeof bridge.estimateWofCompression === "function"
        ) {
          try {
            const est = await bridge.estimateWofCompression({
              target_path: launch.target_path,
              algorithm: wofAlgorithm,
            });
            if (reqSeqRef.current !== seq) return;
            setWofEstimate(est);
          } catch {
            if (reqSeqRef.current !== seq) return;
            setWofEstimate(null);
          }
        } else {
          setWofEstimate(null);
        }

        // V1.7 Probes
        let localKfProbe: KnownFoldersProbeReportDto | null = null;
        let localCfgProbe: ConfigRelocationProbeReportDto | null = null;
        let localImProbe: ImColdMediaDiscoveryReportDto | null = null;
        let localMsixProbe: MsixRelocationProbeDto | null = null;

        if (
          launch.recipe_kind === "onedrive_dehydrate" &&
          typeof bridge.discoverOneDriveDehydrateCandidates === "function"
        ) {
          try {
            const od = await bridge.discoverOneDriveDehydrateCandidates({
              volume: launch.volume,
              min_age_days: oneDriveMinAgeDays,
              include_pinned: oneDriveIncludePinned,
            });
            if (reqSeqRef.current !== seq) return;
            setOneDriveProbe(od);
          } catch {
            if (reqSeqRef.current !== seq) return;
            setOneDriveProbe(null);
          }
        } else {
          setOneDriveProbe(null);
        }

        if (
          launch.recipe_kind === "known_folder_redirect" &&
          typeof bridge.probeKnownFolders === "function"
        ) {
          try {
            localKfProbe = await bridge.probeKnownFolders({
              volume: launch.volume,
            });
            if (reqSeqRef.current !== seq) return;
            setKnownFoldersProbe(localKfProbe);
          } catch {
            if (reqSeqRef.current !== seq) return;
            setKnownFoldersProbe(null);
          }
        } else {
          setKnownFoldersProbe(null);
        }

        if (
          launch.recipe_kind === "config_aware_relocate" &&
          typeof bridge.probeConfigRelocations === "function"
        ) {
          try {
            localCfgProbe = await bridge.probeConfigRelocations({
              volume: launch.volume,
            });
            if (reqSeqRef.current !== seq) return;
            setConfigProbe(localCfgProbe);
          } catch {
            if (reqSeqRef.current !== seq) return;
            setConfigProbe(null);
          }
        } else {
          setConfigProbe(null);
        }

        if (
          launch.recipe_kind === "im_cold_media_archive" &&
          typeof bridge.discoverImColdMedia === "function"
        ) {
          try {
            localImProbe = await bridge.discoverImColdMedia({
              volume: launch.volume,
              min_age_days: appliedImOptions.minAgeDays,
              categories: appliedImOptions.categories,
            });
            if (reqSeqRef.current !== seq) return;
            setImProbe(localImProbe);
            if (
              !imTargetDrive &&
              localImProbe.selected_target_drive
            ) {
              setImTargetDrive(localImProbe.selected_target_drive);
              setAppliedImOptions((prev) =>
                prev.targetDrive
                  ? prev
                  : {
                      ...prev,
                      targetDrive: localImProbe?.selected_target_drive ?? "",
                    },
              );
            }
          } catch {
            if (reqSeqRef.current !== seq) return;
            setImProbe(null);
          }
        } else {
          setImProbe(null);
        }

        if (
          launch.recipe_kind === "version_family_quarantine" &&
          typeof bridge.discoverVersionFamilies === "function"
        ) {
          try {
            const vf = await bridge.discoverVersionFamilies({
              volume: launch.volume,
            });
            if (reqSeqRef.current !== seq) return;
            setVersionFamilyProbe(vf);
          } catch {
            if (reqSeqRef.current !== seq) return;
            setVersionFamilyProbe(null);
          }
        } else {
          setVersionFamilyProbe(null);
        }

        if (
          launch.recipe_kind === "msix_native_move" &&
          typeof bridge.probeMsixRelocation === "function"
        ) {
          try {
            localMsixProbe = await bridge.probeMsixRelocation({
              volume: launch.volume,
              probe_with_elevation: msixProbeElevatedFlag,
            });
            if (reqSeqRef.current !== seq) return;
            setMsixProbe(localMsixProbe);
          } catch {
            if (reqSeqRef.current !== seq) return;
            setMsixProbe(null);
          } finally {
            if (reqSeqRef.current === seq) {
              setProbingMsixElevated(false);
            }
          }
        } else {
          setMsixProbe(null);
        }

        const options: Record<string, unknown> = { ...(launch.options ?? {}) };
        let effectiveTargetPath: string | null = launch.target_path ?? null;

        if (launch.recipe_kind === "docker_wsl_slim") {
          if (appliedDockerOptions.untilHours !== undefined) {
            options.until_hours = appliedDockerOptions.untilHours;
          } else {
            delete options.until_hours;
          }
          if (appliedDockerOptions.keepStorageMb !== undefined) {
            options.keep_storage_mb = appliedDockerOptions.keepStorageMb;
          } else {
            delete options.keep_storage_mb;
          }
          options.all = appliedDockerOptions.all;
          options.shutdown_wsl_all = appliedDockerOptions.shutdownWslAll;
          options.allow_diskpart_fallback =
            appliedDockerOptions.allowDiskpartFallback;
        } else if (launch.recipe_kind === "wof_in_place_compress") {
          options.algorithm = wofAlgorithm;
        } else if (launch.recipe_kind === "onedrive_dehydrate") {
          options.min_age_days = oneDriveMinAgeDays;
          options.include_pinned = oneDriveIncludePinned;
        } else if (launch.recipe_kind === "known_folder_redirect") {
          const folder = localKfProbe?.folders.find(
            (f) => f.folder_id === appliedKfOptions.folderId,
          );
          if (
            folder &&
            (folder.managed_by_onedrive ||
              folder.block_code === "known_folder_managed_by_onedrive" ||
              !folder.can_redirect)
          ) {
            setPlan(null);
            return;
          }
          options.folder_id = appliedKfOptions.folderId;
          options.mode = appliedKfOptions.mode;
          if (appliedKfOptions.targetPath.trim()) {
            effectiveTargetPath = appliedKfOptions.targetPath.trim();
          }
          if (!effectiveTargetPath) {
            const folderCap =
              appliedKfOptions.folderId.charAt(0).toUpperCase() +
              appliedKfOptions.folderId.slice(1);
            effectiveTargetPath = `D:\\UserData\\${folderCap}`;
            setKfTargetPath(effectiveTargetPath);
            setAppliedKfOptions((prev) =>
              prev.targetPath.trim()
                ? prev
                : { ...prev, targetPath: effectiveTargetPath ?? "" },
            );
          }
        } else if (launch.recipe_kind === "config_aware_relocate") {
          const matched = matchConfigAdapterForLaunch(localCfgProbe, launch);
          if (matched?.availability === "downgraded_to_guide") {
            setPlan(null);
            return;
          }
          if (matched && !options.adapter_id) {
            options.adapter_id = matched.adapter_id;
          }
          options.mode = appliedCfgOptions.mode;
          options.resolve_conflicts = appliedCfgOptions.resolveConflicts;
          if (appliedCfgOptions.targetPath.trim()) {
            effectiveTargetPath = appliedCfgOptions.targetPath.trim();
          } else if (matched?.suggested_target_path) {
            effectiveTargetPath = matched.suggested_target_path;
            if (!cfgTargetPath.trim()) {
              setCfgTargetPath(matched.suggested_target_path);
              setAppliedCfgOptions((prev) =>
                prev.targetPath.trim()
                  ? prev
                  : {
                      ...prev,
                      targetPath: matched.suggested_target_path ?? "",
                    },
              );
            }
          }
        } else if (launch.recipe_kind === "im_cold_media_archive") {
          options.min_age_days = appliedImOptions.minAgeDays;
          options.categories = appliedImOptions.categories;
          if (appliedImOptions.months.length > 0) {
            options.months = appliedImOptions.months;
          } else {
            delete options.months;
          }
          if (appliedImOptions.targetDrive) {
            options.target_drive = appliedImOptions.targetDrive;
          }
        } else if (launch.recipe_kind === "msix_native_move") {
          if (
            localMsixProbe &&
            (localMsixProbe.capability_status !== "ready_elevated_same_user" ||
              !localMsixProbe.can_execute_native_move)
          ) {
            setPlan(null);
            return;
          }
          const resolvedPkg =
            appliedMsixOptions.packageFullName ||
            localMsixProbe?.movable_packages[0]?.package_full_name ||
            "";
          const nonSysVol = localMsixProbe?.volumes.find(
            (v) =>
              v.is_ntfs_local_fixed && !v.is_offline && !v.is_system_volume,
          );
          const resolvedVol =
            appliedMsixOptions.targetVolume ||
            nonSysVol?.volume_letter ||
            "";
          if (!resolvedPkg || !resolvedVol) {
            setPlan(null);
            return;
          }
          if (!msixPackageFullName) setMsixPackageFullName(resolvedPkg);
          if (!msixTargetVolume) setMsixTargetVolume(resolvedVol);
          if (
            !appliedMsixOptions.packageFullName ||
            !appliedMsixOptions.targetVolume
          ) {
            setAppliedMsixOptions({
              packageFullName: resolvedPkg,
              targetVolume: resolvedVol,
            });
          }
          options.package_full_name = resolvedPkg;
          options.target_volume = resolvedVol;
          options.probe_with_elevation = msixProbeElevatedFlag;
        }

        const previewPayload: Parameters<
          NonNullable<typeof bridge.previewSoftwarePlan>
        >[0] = {
          recipe_kind: launch.recipe_kind,
          volume: launch.volume,
          software_id: launch.software_id ?? null,
          target_path: effectiveTargetPath,
          options,
        };
        if (
          launch.recipe_kind === "uninstall_residue_reclaim" ||
          launch.recipe_kind === "duplicate_quarantine" ||
          launch.recipe_kind === "custom_playbook"
        ) {
          const optPolicy = options.quarantine_policy;
          const resolvedPolicy: QuarantineModePolicy | undefined =
            optPolicy === "auto" ||
            optPolicy === "force_cross_drive" ||
            optPolicy === "force_same_drive"
              ? optPolicy
              : quarantinePolicy;
          if (resolvedPolicy) {
            previewPayload.quarantine_policy = resolvedPolicy;
          }
        }

        const nextPlan = await bridge.previewSoftwarePlan!(previewPayload);
        if (reqSeqRef.current !== seq) return;
        setPlan(nextPlan);

        const defaultOptional = new Set<string>();
        for (const step of nextPlan.steps) {
          if (
            !step.required &&
            step.kind !== "settle_and_audit" &&
            step.default_enabled
          ) {
            defaultOptional.add(step.step_id);
          }
        }
        setSelectedOptionalIds(defaultOptional);
      } catch (err: unknown) {
        if (reqSeqRef.current !== seq) return;
        const norm = normalizeCommandError(err);
        setPlan(null);
        setError(norm.message || "生成执行计划失败");
      } finally {
        if (reqSeqRef.current === seq) {
          setLoading(false);
        }
      }
    };

    void runPreview();
  }, [
    appliedCfgOptions,
    appliedDockerOptions,
    appliedImOptions,
    appliedKfOptions,
    appliedMsixOptions,
    launch.options,
    launch.recipe_kind,
    launch.software_id,
    launch.target_path,
    launch.volume,
    launchKey,
    msixProbeElevatedFlag,
    oneDriveIncludePinned,
    oneDriveMinAgeDays,
    previewTick,
    quarantinePolicy,
    receipt,
    wofAlgorithm,
  ]);

  const effectiveSelectedIds = useMemo(() => {
    if (!plan) return new Set<string>();
    return computeStepExecutionClosure(plan.steps, selectedOptionalIds);
  }, [plan, selectedOptionalIds]);

  const stepLabelById = useMemo(() => {
    const map = new Map<string, string>();
    for (const s of plan?.steps ?? []) {
      map.set(s.step_id, s.label);
    }
    return map;
  }, [plan]);

  const activeConfirmations = useMemo(() => {
    if (!plan) return [];
    return plan.confirmations.filter((c) =>
      c.required_by_step_ids.some((id) => effectiveSelectedIds.has(id)),
    );
  }, [effectiveSelectedIds, plan]);

  const executableNonSettlementCount = useMemo(() => {
    if (!plan) return 0;
    return plan.steps.filter(
      (s) => s.kind !== "settle_and_audit" && effectiveSelectedIds.has(s.step_id),
    ).length;
  }, [effectiveSelectedIds, plan]);

  const hasCriticalSteps = useMemo(
    () => Boolean(plan?.steps.some((s) => s.critical)),
    [plan],
  );

  const allConfirmationsAccepted = useMemo(
    () => activeConfirmations.every((c) => acceptedConfirmKeys.has(c.key)),
    [acceptedConfirmKeys, activeConfirmations],
  );

  const canExecute =
    Boolean(plan) &&
    !loading &&
    !executing &&
    !receipt &&
    !anyExpertParamsDirty &&
    !dockerValidation.error &&
    executableNonSettlementCount > 0 &&
    allConfirmationsAccepted;

  const handleToggleOptionalStep = useCallback(
    (stepId: string) => {
      if (!plan) return;
      setSelectedOptionalIds((prev) =>
        toggleOptionalStepWithDependencies(plan.steps, prev, stepId),
      );
    },
    [plan],
  );

  const handleToggleConfirm = useCallback((key: string) => {
    setAcceptedConfirmKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) {
        next.delete(key);
      } else {
        next.add(key);
      }
      return next;
    });
  }, []);

  const handleApplyDockerExpertParams = useCallback(() => {
    if (dockerValidation.error) return;
    setAppliedDockerOptions({
      untilHours: dockerValidation.untilHours,
      keepStorageMb: dockerValidation.keepStorageMb,
      all: dockerPruneAll,
      shutdownWslAll: wslShutdownAll,
      allowDiskpartFallback,
    });
    setPreviewTick((n) => n + 1);
  }, [
    allowDiskpartFallback,
    dockerPruneAll,
    dockerValidation.error,
    dockerValidation.keepStorageMb,
    dockerValidation.untilHours,
    wslShutdownAll,
  ]);

  const handleExecute = useCallback(async () => {
    if (!plan || !canExecute) return;
    const bridge = getDesktopBridge();
    if (typeof bridge.executeSoftwarePlan !== "function") {
      setError("当前运行桥接不支持执行计划");
      return;
    }

    const taskId = `drawer-plan-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
    activeTaskIdRef.current = taskId;
    setExecuting(true);
    setCancelling(false);
    setProgress(null);
    setError(null);

    let unlisten: (() => void) | null = null;
    try {
      if (typeof bridge.subscribeOperationProgress === "function") {
        unlisten = await bridge.subscribeOperationProgress((evt) => {
          if (evt.task_id === taskId) {
            setProgress(evt);
          }
        });
      }

      const selectedOptionalList = plan.steps
        .filter(
          (s) =>
            !s.required &&
            s.kind !== "settle_and_audit" &&
            effectiveSelectedIds.has(s.step_id),
        )
        .map((s) => s.step_id);

      const acceptedKeys = activeConfirmations
        .filter((c) => acceptedConfirmKeys.has(c.key))
        .map((c) => c.key);

      const nextReceipt = await bridge.executeSoftwarePlan({
        plan_id: plan.plan_id,
        selected_optional_step_ids: selectedOptionalList,
        accepted_confirmation_keys: acceptedKeys,
        task_id: taskId,
      });

      setReceipt(nextReceipt);
      onPlanCompleted?.(nextReceipt);
    } catch (err: unknown) {
      const norm = normalizeCommandError(err);
      setError(norm.message || "执行计划失败");
    } finally {
      unlisten?.();
      activeTaskIdRef.current = null;
      setExecuting(false);
      setCancelling(false);
      setProgress(null);
    }
  }, [
    acceptedConfirmKeys,
    activeConfirmations,
    canExecute,
    effectiveSelectedIds,
    onPlanCompleted,
    plan,
  ]);

  const handleCancel = useCallback(async () => {
    const taskId = activeTaskIdRef.current;
    const bridge = getDesktopBridge();
    if (!taskId || typeof bridge.cancelOperation !== "function") return;
    setCancelling(true);
    try {
      await bridge.cancelOperation(taskId);
    } catch {
      // Backend settles completed steps on cooperative cancellation.
    }
  }, []);

  const handleApplyKfParams = useCallback(() => {
    setAppliedKfOptions({
      folderId: kfFolderId,
      mode: kfMode,
      targetPath: kfTargetPath.trim(),
    });
    setPreviewTick((n) => n + 1);
  }, [kfFolderId, kfMode, kfTargetPath]);

  const handleApplyCfgParams = useCallback(() => {
    setAppliedCfgOptions({
      mode: cfgMode,
      targetPath: cfgTargetPath.trim(),
      resolveConflicts: cfgResolveConflicts,
    });
    setPreviewTick((n) => n + 1);
  }, [cfgMode, cfgResolveConflicts, cfgTargetPath]);

  const handleApplyImParams = useCallback(() => {
    setAppliedImOptions({
      minAgeDays: imMinAgeDays,
      categories: [...imCategories],
      months: [...imMonths],
      targetDrive: imTargetDrive,
    });
    setPreviewTick((n) => n + 1);
  }, [imCategories, imMinAgeDays, imMonths, imTargetDrive]);

  const handleApplyMsixParams = useCallback(() => {
    setAppliedMsixOptions({
      packageFullName: msixPackageFullName,
      targetVolume: msixTargetVolume,
    });
    setPreviewTick((n) => n + 1);
  }, [msixPackageFullName, msixTargetVolume]);

  const handleProbeMsixElevated = useCallback(() => {
    setProbingMsixElevated(true);
    setMsixProbeElevatedFlag(true);
    setPreviewTick((n) => n + 1);
  }, []);

  const handleOpenWindowsAppsSettings = useCallback(() => {
    const bridge = getDesktopBridge();
    if (typeof bridge.openWindowsAppsSettings === "function") {
      void bridge.openWindowsAppsSettings();
    }
  }, []);

  const configBackupPath = useMemo(
    () => (receipt ? extractConfigBackupPath(receipt, plan) : null),
    [plan, receipt],
  );

  const estimateMeta = formatEstimatedReclaim(plan?.estimated_reclaim);
  const govTab = resolveGovernanceTabForRecipe(launch.recipe_kind);
  const showExpertSection =
    launch.recipe_kind === "docker_wsl_slim" ||
    launch.recipe_kind === "wof_in_place_compress";

  return (
    <>
      <div
        className="drawer-scroll-body"
        data-testid="drawer-action-plan-panel"
      >
        {/* Top Mode & Back Strip */}
        <div className="plan-panel-banner">
          <div className="plan-panel-banner-left">
            <Layers size={13} aria-hidden="true" color="var(--accent)" />
            <span className="plan-panel-recipe-badge">
              {formatRecipeBadgeLabel(launch.recipe_kind)}
            </span>
          </div>
          {onBackToTarget && !executing && (
            <button
              type="button"
              className="btn-link-inline"
              onClick={onBackToTarget}
              data-testid="btn-plan-back-to-target"
            >
              <ArrowLeft size={11} aria-hidden="true" />
              <span>返回常规处置</span>
            </button>
          )}
        </div>

        {/* V1.7 6-Recipe Context & Interactive Controls */}
        {!receipt && launch.recipe_kind === "onedrive_dehydrate" && (
          <OneDrivePlanContext
            probe={oneDriveProbe}
            minAgeDays={oneDriveMinAgeDays}
            includePinned={oneDriveIncludePinned}
            executing={executing}
            onChangeMinAgeDays={(days) => setOneDriveMinAgeDays(days)}
            onChangeIncludePinned={(next) => setOneDriveIncludePinned(next)}
          />
        )}

        {!receipt && launch.recipe_kind === "known_folder_redirect" && (
          <KnownFolderPlanContext
            volume={launch.volume}
            probe={knownFoldersProbe}
            selectedFolderId={kfFolderId}
            selectedFolder={selectedKnownFolder}
            mode={kfMode}
            targetPath={kfTargetPath}
            dirty={kfParamsDirty}
            executing={executing}
            loading={loading}
            onChangeFolderId={(id) => {
              setKfFolderId(id);
              const folderCap = id.charAt(0).toUpperCase() + id.slice(1);
              const nextDefaultPath = `D:\\UserData\\${folderCap}`;
              setKfTargetPath(nextDefaultPath);
              setAppliedKfOptions((prev) => ({
                ...prev,
                folderId: id,
                targetPath: nextDefaultPath,
              }));
            }}
            onChangeMode={setKfMode}
            onChangeTargetPath={setKfTargetPath}
            onApplyRepreview={handleApplyKfParams}
            onSwitchToOneDriveDehydrate={onSwitchPlanLaunch}
          />
        )}

        {!receipt && launch.recipe_kind === "config_aware_relocate" && (
          <ConfigRelocatePlanContext
            probe={configProbe}
            adapter={matchedConfigAdapter}
            mode={cfgMode}
            targetPath={cfgTargetPath}
            resolveConflicts={cfgResolveConflicts}
            dirty={cfgParamsDirty}
            executing={executing}
            loading={loading}
            onChangeMode={setCfgMode}
            onChangeTargetPath={setCfgTargetPath}
            onChangeResolveConflicts={setCfgResolveConflicts}
            onApplyRepreview={handleApplyCfgParams}
          />
        )}

        {!receipt && launch.recipe_kind === "im_cold_media_archive" && (
          <ImColdMediaPlanContext
            probe={imProbe}
            minAgeDays={imMinAgeDays}
            selectedCategories={imCategories}
            selectedMonths={imMonths}
            targetDrive={imTargetDrive}
            dirty={imParamsDirty}
            executing={executing}
            loading={loading}
            onChangeMinAgeDays={setImMinAgeDays}
            onToggleCategory={(cat) => {
              setImCategories((prev) => {
                if (prev.includes(cat)) {
                  return prev.length > 1
                    ? prev.filter((c) => c !== cat)
                    : prev;
                }
                return [...prev, cat];
              });
            }}
            onToggleMonth={(ym) => {
              setImMonths((prev) =>
                prev.includes(ym)
                  ? prev.filter((m) => m !== ym)
                  : [...prev, ym].sort(),
              );
            }}
            onChangeTargetDrive={setImTargetDrive}
            onApplyRepreview={handleApplyImParams}
          />
        )}

        {!receipt && launch.recipe_kind === "version_family_quarantine" && (
          <VersionFamilyPlanContext probe={versionFamilyProbe} />
        )}

        {!receipt && launch.recipe_kind === "msix_native_move" && (
          <MsixPlanContext
            probe={msixProbe}
            selectedPackageFullName={msixPackageFullName}
            selectedTargetVolume={msixTargetVolume}
            probingElevated={probingMsixElevated}
            dirty={msixParamsDirty}
            executing={executing}
            loading={loading}
            onChangePackage={setMsixPackageFullName}
            onChangeTargetVolume={setMsixTargetVolume}
            onProbeWithElevation={handleProbeMsixElevated}
            onApplyRepreview={handleApplyMsixParams}
            onOpenWindowsAppsSettings={handleOpenWindowsAppsSettings}
          />
        )}

        {/* V1.8 E6.7a 4-Recipe Context Cards (Uninstall Residue / Duplicate Quarantine / Custom Playbook / Autopilot) */}
        {!receipt && launch.recipe_kind === "uninstall_residue_reclaim" && (
          <UninstallResiduePlanContext launch={launch} plan={plan} />
        )}

        {!receipt && launch.recipe_kind === "duplicate_quarantine" && (
          <DuplicateQuarantinePlanContext launch={launch} plan={plan} />
        )}

        {!receipt && launch.recipe_kind === "custom_playbook" && (
          <CustomPlaybookPlanContext launch={launch} plan={plan} />
        )}

        {!receipt && launch.recipe_kind === "autopilot_scheduled_run" && (
          <AutopilotScheduledRunPlanContext launch={launch} plan={plan} />
        )}

        {/* Docker / WSL Live Probe Read-Only Context */}
        {!receipt &&
          launch.recipe_kind === "docker_wsl_slim" &&
          dockerProbe && (
            <div
              className="plan-context-card"
              data-testid="plan-docker-probe-card"
            >
              <div className="detail-panel-head">
                <span className="detail-panel-title">
                  <Cpu size={13} aria-hidden="true" />
                  <span>用户态 Docker / WSL 实时探测</span>
                </span>
                <span className="meta-chip is-quiet">普通权限探测</span>
              </div>
              <div className="plan-context-lines">
                {dockerProbe.docker.status === "ready" ? (
                  <div className="plan-context-line mono">
                    <span>
                      Docker 上下文：{dockerProbe.docker.context_name ?? "default"}
                    </span>
                    {dockerProbe.docker.daemon_id && (
                      <span>
                        {" "}
                        · Daemon ID 冻结：
                        {dockerProbe.docker.daemon_id.slice(0, 12)}
                      </span>
                    )}
                  </div>
                ) : dockerProbe.docker.status === "blocked_remote" ? (
                  <div
                    className="drawer-warning-line"
                    data-testid="plan-docker-remote-blocked"
                  >
                    <ShieldAlert size={12} aria-hidden="true" />
                    <span>
                      {dockerProbe.docker.block_reason ??
                        "已拦截非本地白名单 Docker 端点，仅允许本机命名管道。"}
                    </span>
                  </div>
                ) : (
                  <div className="detail-muted">
                    Docker 状态：{dockerProbe.docker.status}
                  </div>
                )}

                {dockerProbe.docker.local_volumes_size_bytes != null &&
                  dockerProbe.docker.local_volumes_size_bytes > 0 && (
                    <div
                      className="plan-context-line"
                      data-testid="plan-docker-volumes-readonly"
                    >
                      <Info size={11} aria-hidden="true" />
                      <span>
                        Docker Local Volumes（只读展示，绝不自动清理）：
                        <strong className="mono">
                          {formatBytes(dockerProbe.docker.local_volumes_size_bytes)}
                        </strong>
                      </span>
                    </div>
                  )}

                <div className="plan-context-line mono">
                  <span>
                    已探测虚拟盘：{dockerProbe.vhdx_disks.length} 个 · 运行中 WSL 发行版：
                    {dockerProbe.wsl.running_distros.length} 个
                  </span>
                </div>
              </div>
            </div>
          )}

        {/* WOF Stratified Sampling Context */}
        {!receipt &&
          launch.recipe_kind === "wof_in_place_compress" &&
          wofEstimate && (
            <div
              className="plan-context-card"
              data-testid="plan-wof-estimate-card"
            >
              <div className="detail-panel-head">
                <span className="detail-panel-title">
                  <HardDrive size={13} aria-hidden="true" />
                  <span>WOF 分层抽样评估（零改动原目录）</span>
                </span>
                <span className="meta-chip mono">
                  {wofEstimate.filesystem} · {wofEstimate.algorithm.toUpperCase()}
                </span>
              </div>
              <div className="plan-context-lines">
                <div className="plan-context-line mono">
                  <span>
                    符合条件：{formatCount(wofEstimate.eligible_files)} /{" "}
                    {formatCount(wofEstimate.total_files_scanned)} 文件（物理占{" "}
                    {formatBytes(wofEstimate.eligible_physical_bytes)}）
                  </span>
                </div>
                {wofEstimate.saving_ratio != null ? (
                  <div className="plan-context-line">
                    <span>
                      样本物理节省率：
                      <strong className="mono">
                        {(wofEstimate.saving_ratio * 100).toFixed(1)}%
                      </strong>
                      {wofEstimate.expected_saved_bytes != null && (
                        <>
                          {" "}
                          · 预计节省约{" "}
                          <strong className="mono">
                            {formatBytes(wofEstimate.expected_saved_bytes)}
                          </strong>
                        </>
                      )}
                    </span>
                  </div>
                ) : (
                  <div
                    className="drawer-warning-line"
                    data-testid="plan-wof-estimate-unmeasured"
                  >
                    <Info size={12} aria-hidden="true" />
                    <span>
                      {wofEstimate.unavailable_message ??
                        "无法抽样估算（例如候选文件全部超过 64 MiB 或权限受限），绝不拿目录总占用充数。"}
                    </span>
                  </div>
                )}
                <div className="detail-muted">
                  已硬排除：小文件（&lt; {formatBytes(wofEstimate.min_file_logical_bytes)}）
                  {wofEstimate.exclusions.too_small} · 已压缩/媒体{" "}
                  {wofEstimate.exclusions.already_compressed_ext} · 数据库/日志{" "}
                  {wofEstimate.exclusions.database_or_random_write_ext} · 已有 WOF{" "}
                  {wofEstimate.exclusions.already_wof} · 硬链接{" "}
                  {wofEstimate.exclusions.hardlinks}
                </div>
              </div>
            </div>
          )}

        {/* Collapsible Expert Parameters Section (Docker retention / WOF algorithm) */}
        {!receipt && showExpertSection && (
          <div
            className="drawer-disclosure-block plan-expert-block"
            data-testid="plan-expert-params-section"
          >
            <button
              type="button"
              className="drawer-disclosure-row"
              aria-expanded={expertExpanded}
              onClick={() => setExpertExpanded((prev) => !prev)}
              disabled={executing}
              data-testid="btn-toggle-plan-expert-params"
            >
              <span className="drawer-disclosure-label">
                <SlidersHorizontal size={12} aria-hidden="true" />
                <span>
                  {launch.recipe_kind === "docker_wsl_slim"
                    ? "专家参数（Docker 保留策略 / WSL 停机方式）"
                    : `专家参数（WOF 压缩算法：${wofAlgorithm.toUpperCase()}）`}
                </span>
              </span>
              <span className="drawer-disclosure-action">
                {expertExpanded ? (
                  <ChevronDown size={12} aria-hidden="true" />
                ) : (
                  <ChevronRight size={12} aria-hidden="true" />
                )}
                <span>{expertExpanded ? "收起" : "展开"}</span>
              </span>
            </button>

            {expertExpanded && launch.recipe_kind === "docker_wsl_slim" && (
              <div
                className="plan-expert-body"
                data-testid="plan-expert-docker-body"
              >
                <div className="plan-expert-grid">
                  <label className="param-row">
                    <span className="param-label">
                      保留近期缓存时长（until_hours，1–87600 小时，留空不限）：
                    </span>
                    <input
                      type="text"
                      inputMode="numeric"
                      className="text-input mono"
                      value={dockerUntilHours}
                      onChange={(e) => setDockerUntilHours(e.target.value)}
                      placeholder="例如 168（保留最近 7 天）"
                      disabled={executing}
                      data-testid="input-plan-docker-until-hours"
                    />
                  </label>
                  <label className="param-row">
                    <span className="param-label">
                      保留缓存容量（keep_storage_mb，128–10485760 MB，留空不限）：
                    </span>
                    <input
                      type="text"
                      inputMode="numeric"
                      className="text-input mono"
                      value={dockerKeepStorageMb}
                      onChange={(e) => setDockerKeepStorageMb(e.target.value)}
                      placeholder="例如 4096（保留 4 GB）"
                      disabled={executing}
                      data-testid="input-plan-docker-keep-storage-mb"
                    />
                  </label>
                </div>

                <label className="check-row">
                  <input
                    type="checkbox"
                    checked={dockerPruneAll}
                    onChange={(e) => setDockerPruneAll(e.target.checked)}
                    disabled={executing}
                    data-testid="chk-plan-docker-all"
                  />
                  <span>
                    清理全部未使用构建层（<code className="mono">--all</code>）
                  </span>
                </label>

                <label className="check-row">
                  <input
                    type="checkbox"
                    checked={wslShutdownAll}
                    onChange={(e) => setWslShutdownAll(e.target.checked)}
                    disabled={executing}
                    data-testid="chk-plan-wsl-shutdown-all"
                  />
                  <span>
                    强制全局停止全部 WSL2 实例（
                    <code className="mono">wsl --shutdown</code>，需勾选二次确认）
                  </span>
                </label>

                <label className="check-row">
                  <input
                    type="checkbox"
                    checked={allowDiskpartFallback}
                    onChange={(e) => setAllowDiskpartFallback(e.target.checked)}
                    disabled={executing}
                    data-testid="chk-plan-allow-diskpart"
                  />
                  <span>
                    允许 <code className="mono">diskpart</code> 兜底压缩（默认优先原生{" "}
                    <code className="mono">virtdisk.dll</code>）
                  </span>
                </label>

                {dockerValidation.error && (
                  <div
                    className="drawer-warning-line"
                    role="alert"
                    data-testid="plan-expert-validation-error"
                  >
                    <AlertTriangle size={12} aria-hidden="true" />
                    <span>{dockerValidation.error}</span>
                  </div>
                )}

                <div className="plan-expert-actions">
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={
                      executing ||
                      loading ||
                      Boolean(dockerValidation.error) ||
                      !dockerParamsDirty
                    }
                    onClick={handleApplyDockerExpertParams}
                    data-testid="btn-plan-repreview"
                  >
                    <RefreshCw size={12} aria-hidden="true" />
                    <span>应用参数并重新预检</span>
                  </button>
                  {dockerParamsDirty && !dockerValidation.error && (
                    <span className="detail-muted">
                      参数已修改，请重新预检以刷新计划指纹
                    </span>
                  )}
                </div>
              </div>
            )}

            {expertExpanded &&
              launch.recipe_kind === "wof_in_place_compress" && (
                <div
                  className="plan-expert-body"
                  data-testid="plan-expert-wof-body"
                >
                  <label className="param-row">
                    <span className="param-label">WOF 透明压缩算法：</span>
                    <select
                      aria-label="WOF 透明压缩算法"
                      className="volume-select compact-select"
                      value={wofAlgorithm}
                      onChange={(e) =>
                        setWofAlgorithm(e.target.value as WofAlgorithm)
                      }
                      disabled={executing || loading}
                      data-testid="select-plan-wof-algorithm"
                    >
                      {WOF_ALGORITHM_OPTIONS.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </label>
                  <div className="detail-muted">
                    {
                      WOF_ALGORITHM_OPTIONS.find(
                        (o) => o.value === wofAlgorithm,
                      )?.desc
                    }
                  </div>
                </div>
              )}
          </div>
        )}

        {/* Loading State */}
        {loading && (
          <div
            className="software-plan-loading"
            aria-busy="true"
            data-testid="drawer-plan-loading"
          >
            <Loader2 size={15} className="spin" aria-hidden="true" />
            <span>正在生成不可变执行计划与安全预检…</span>
          </div>
        )}

        {/* Error Banner */}
        {error && (
          <div
            className="callout danger callout-compact"
            role="alert"
            data-testid="drawer-plan-error"
          >
            <AlertTriangle size={14} aria-hidden="true" />
            <div className="callout-body">{error}</div>
          </div>
        )}

        {/* Active Plan Preview */}
        {!loading && plan && !receipt && (
          <div className="plan-preview-stack" data-testid="drawer-plan-preview">
            {/* Summary Metrics */}
            <div className="plan-metrics-grid">
              <div className="software-plan-metric-card">
                <span className="software-plan-metric-label">预计收益区间</span>
                <strong
                  className={`mono ${estimateMeta.isMeasured ? "tone-safe-text" : ""}`}
                  data-testid="drawer-plan-estimated-reclaim"
                >
                  {estimateMeta.text}
                </strong>
                <span className="software-plan-metric-sub">
                  {estimateMeta.confidenceLabel ?? "无法估算时不以总占用充数"}
                </span>
              </div>
              <div className="software-plan-metric-card">
                <span className="software-plan-metric-label">可逆性与权限</span>
                <strong>{formatReversibilityLabel(plan.reversibility)}</strong>
                <span className="software-plan-metric-sub">
                  {plan.requires_elevation ? "含需按需提权步骤" : "全程普通权限执行"}
                </span>
              </div>
            </div>

            {/* Interrupted Entities (never collapsed) */}
            {plan.interrupted_entities.length > 0 && (
              <div
                className="callout warn callout-compact"
                role="status"
                data-testid="drawer-plan-interrupted-entities"
              >
                <AlertTriangle size={14} aria-hidden="true" />
                <div className="callout-body">
                  <strong>执行将中断以下运行中实体：</strong>
                  <div className="plan-entity-chips mono">
                    {plan.interrupted_entities.map((ent) => (
                      <span key={ent} className="meta-chip dormant-chip-warn">
                        {ent}
                      </span>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {/* Fail-fast Guarantee Notice (never collapsed when critical steps exist) */}
            {hasCriticalSteps && (
              <div
                className="callout info callout-compact"
                role="note"
                data-testid="drawer-plan-fail-fast-notice"
              >
                <ShieldCheck size={14} aria-hidden="true" />
                <div className="callout-body">
                  <strong>失败即停机制：</strong>
                  <span>
                    任意标注「关键」的步骤失败或取消时，立即中止后续普通步骤（标为已跳过），仅必跑结算与审计日志继续完成收口。
                  </span>
                </div>
              </div>
            )}

            {/* Plan Warnings (never collapsed) */}
            {plan.warnings.length > 0 && (
              <div
                className="callout warn callout-compact"
                role="status"
                data-testid="drawer-plan-warnings"
              >
                <AlertTriangle size={14} aria-hidden="true" />
                <div className="callout-body">
                  {plan.warnings.map((w, idx) => (
                    <div key={idx}>{w}</div>
                  ))}
                </div>
              </div>
            )}

            {/* Ordered Steps with Required/Optional & Dependency Coupling */}
            <div className="software-plan-steps" data-testid="drawer-plan-steps">
              {plan.steps.map((step, idx) => {
                const isMandatory =
                  step.required || step.kind === "settle_and_audit";
                const checked = effectiveSelectedIds.has(step.step_id);
                const depLabels = step.depends_on
                  .map((depId) => stepLabelById.get(depId) ?? depId)
                  .join("、");
                const targetPreview =
                  step.params_preview.target_path ??
                  step.params_preview.vhdx_path ??
                  step.params_preview.archive_root ??
                  step.params_preview.config_file ??
                  step.params_preview.package_full_name ??
                  step.params_preview.path ??
                  null;
                const kindBadge = formatStepKindBadge(step.kind);

                return (
                  <label
                    key={step.step_id}
                    className={`software-plan-step-row ${isMandatory ? "is-required" : ""}`}
                    data-testid={`drawer-plan-step-${step.step_id}`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={isMandatory || executing}
                      onChange={() => handleToggleOptionalStep(step.step_id)}
                      data-testid={`drawer-plan-step-chk-${step.step_id}`}
                    />
                    <div className="software-plan-step-main">
                      <div className="software-plan-step-title">
                        <span className="mono detail-muted">{idx + 1}.</span>
                        <span>{step.label}</span>
                        {step.kind === "settle_and_audit" ? (
                          <span className="meta-chip">必跑结算</span>
                        ) : step.required ? (
                          <span className="meta-chip">必选</span>
                        ) : (
                          <span className="meta-chip is-quiet">可选</span>
                        )}
                        {kindBadge && (
                          <span
                            className={`meta-chip ${
                              step.kind === "privileged_junction_migrate"
                                ? "pinned"
                                : "is-quiet"
                            }`}
                            data-testid={`plan-step-kind-${step.step_id}`}
                          >
                            {kindBadge}
                          </span>
                        )}
                        {step.critical && (
                          <span
                            className="meta-chip dormant-chip-warn"
                            data-testid={`plan-step-critical-${step.step_id}`}
                          >
                            关键 · 失败即停
                          </span>
                        )}
                        {step.requires_elevation &&
                          step.kind !== "privileged_junction_migrate" && (
                            <span className="meta-chip pinned">需管理员权限</span>
                          )}
                      </div>

                      {depLabels && (
                        <div
                          className="plan-step-dep-line"
                          data-testid={`plan-step-deps-${step.step_id}`}
                        >
                          前置依赖：{depLabels}
                        </div>
                      )}

                      {targetPreview && (
                        <div
                          className="software-plan-step-path mono path-break"
                          title={targetPreview}
                        >
                          {targetPreview}
                        </div>
                      )}

                      {step.kind === "quarantine_duplicates_verified" &&
                        step.params_preview.primary_path && (
                          <div
                            className="plan-step-v18-meta mono path-break"
                            data-testid={`plan-step-primary-${step.step_id}`}
                          >
                            保留主本：{step.params_preview.primary_path}
                            {step.params_preview.sha256
                              ? ` · SHA-256 ${step.params_preview.sha256.slice(0, 10)}…`
                              : ""}
                          </div>
                        )}

                      {step.kind === "reclaim_uninstall_residue" && (
                        <div
                          className="plan-step-v18-chips"
                          data-testid={`plan-step-residue-meta-${step.step_id}`}
                        >
                          {step.params_preview.confidence && (
                            <span className="meta-chip is-quiet">
                              {step.params_preview.confidence === "high"
                                ? "高置信缓存"
                                : "中置信配置"}
                            </span>
                          )}
                          {step.params_preview.requires_manual_review ===
                            "true" && (
                            <span className="meta-chip dormant-chip-warn">
                              需人工复核
                            </span>
                          )}
                          {step.params_preview.has_personal_documents ===
                            "true" && (
                            <span className="meta-chip dormant-chip-warn">
                              含个人文档
                            </span>
                          )}
                          {step.params_preview.has_executables === "true" && (
                            <span className="meta-chip is-quiet">含可执行文件</span>
                          )}
                          {step.params_preview.bytes &&
                            Number(step.params_preview.bytes) > 0 && (
                              <span className="meta-chip mono">
                                {formatBytes(Number(step.params_preview.bytes))}
                              </span>
                            )}
                        </div>
                      )}

                      {launch.recipe_kind === "custom_playbook" &&
                        step.params_preview.playbook_step_id && (
                          <div className="plan-step-v18-meta mono">
                            剧本段：{step.params_preview.playbook_step_id}
                            {step.params_preview.playbook_recipe
                              ? ` (${step.params_preview.playbook_recipe})`
                              : ""}
                          </div>
                        )}
                    </div>
                  </label>
                );
              })}
            </div>

            {/* Mandatory Secondary Confirmations */}
            {activeConfirmations.length > 0 && (
              <div
                className="callout danger callout-compact software-plan-confirm-box"
                data-testid="drawer-plan-confirmations"
              >
                <AlertTriangle size={14} aria-hidden="true" />
                <div className="callout-body">
                  {activeConfirmations.map((conf) => (
                    <label
                      key={conf.key}
                      className="software-plan-confirm-check"
                    >
                      <input
                        type="checkbox"
                        checked={acceptedConfirmKeys.has(conf.key)}
                        disabled={executing}
                        onChange={() => handleToggleConfirm(conf.key)}
                        data-testid={`drawer-plan-confirm-${conf.key}`}
                      />
                      <span>{conf.label}</span>
                    </label>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}

        {/* Nullable Strongly-Attributed PlanReceipt */}
        {receipt && (
          <div
            className="software-plan-receipt"
            data-testid="drawer-plan-receipt"
          >
            <div
              className={`callout callout-compact ${
                receipt.overall_status === "succeeded"
                  ? "info"
                  : receipt.overall_status === "failed"
                    ? "danger"
                    : "warn"
              }`}
            >
              <CheckCircle2
                size={15}
                color={
                  receipt.overall_status === "succeeded"
                    ? "var(--green)"
                    : receipt.overall_status === "failed"
                      ? "var(--red)"
                      : "var(--amber)"
                }
                aria-hidden="true"
              />
              <div className="callout-body">
                <strong>
                  {formatOverallStatusHeading(
                    receipt.overall_status,
                    plan?.title ?? formatRecipeBadgeLabel(receipt.recipe_kind),
                  )}
                </strong>
              </div>
            </div>

            {/* Four-metric strictly separated AttributedSpaceDelta */}
            <div className="plan-receipt-grid">
              <div className="software-plan-metric-card">
                <span className="software-plan-metric-label">
                  目标物理变化（观测）
                </span>
                <strong
                  className="mono"
                  data-testid="drawer-receipt-target-delta"
                >
                  {formatMeasuredDeltaText(
                    receipt.space_delta.target_physical_delta,
                  )}
                </strong>
                {receipt.space_delta.target_physical_delta.note && (
                  <span className="software-plan-metric-sub">
                    {receipt.space_delta.target_physical_delta.note}
                  </span>
                )}
              </div>

              <div className="software-plan-metric-card">
                <span className="software-plan-metric-label">
                  源卷净余量变化（对照）
                </span>
                <strong
                  className="mono"
                  data-testid="drawer-receipt-source-volume-delta"
                >
                  {formatVolumeFreeDeltaText(
                    receipt.space_delta.source_volume_free_delta,
                  )}
                </strong>
                <span className="software-plan-metric-sub">
                  仅作参考对照，受后台系统写入影响
                </span>
              </div>

              {receipt.space_delta.cross_volume_moved_bytes > 0 && (
                <div className="software-plan-metric-card">
                  <span className="software-plan-metric-label">
                    本盘实释（跨盘转移）
                  </span>
                  <strong
                    className="mono"
                    data-testid="drawer-receipt-cross-volume-moved"
                  >
                    {formatBytes(receipt.space_delta.cross_volume_moved_bytes)}
                  </strong>
                  <span className="software-plan-metric-sub">
                    数据已跨盘迁至目标卷，仅释放源盘空间，绝非全机净释放
                  </span>
                </div>
              )}

              {receipt.space_delta.dest_volume_free_delta && (
                <div className="software-plan-metric-card">
                  <span className="software-plan-metric-label">
                    目标盘新增占用（对照）
                  </span>
                  <strong
                    className="mono"
                    data-testid="drawer-receipt-dest-volume-delta"
                  >
                    {formatDestVolumeAddedUsageText(
                      receipt.space_delta.dest_volume_free_delta,
                    )}
                  </strong>
                  <span className="software-plan-metric-sub">
                    目的卷可用变化：
                    {formatVolumeFreeDeltaText(
                      receipt.space_delta.dest_volume_free_delta,
                    )}
                  </span>
                </div>
              )}

              {receipt.space_delta.internal_reclaimed_bytes != null && (
                <div className="software-plan-metric-card">
                  <span className="software-plan-metric-label">
                    引擎内部申报回收
                  </span>
                  <strong
                    className="mono"
                    data-testid="drawer-receipt-internal-reclaimed"
                  >
                    {formatBytes(receipt.space_delta.internal_reclaimed_bytes)}
                  </strong>
                  <span className="software-plan-metric-sub">
                    Docker / 引擎内部回报（需压缩虚拟盘方释放宿主机）
                  </span>
                </div>
              )}

              {receipt.space_delta.same_volume_staged_bytes > 0 && (
                <div className="software-plan-metric-card">
                  <span className="software-plan-metric-label">
                    同盘暂存待清空
                  </span>
                  <strong
                    className="mono"
                    data-testid="drawer-receipt-same-volume-staged"
                  >
                    {formatBytes(receipt.space_delta.same_volume_staged_bytes)}
                  </strong>
                  <span className="software-plan-metric-sub">
                    未计入已释放，需在隔离区手动清空
                  </span>
                </div>
              )}

              {receipt.space_delta.pending_async_bytes > 0 && (
                <div className="software-plan-metric-card">
                  <span className="software-plan-metric-label">
                    {receipt.recipe_kind === "onedrive_dehydrate"
                      ? "待异步脱水"
                      : "待异步回收量"}
                  </span>
                  <strong
                    className="mono"
                    data-testid="drawer-receipt-pending-async"
                  >
                    {formatBytes(receipt.space_delta.pending_async_bytes)}
                  </strong>
                  <span className="software-plan-metric-sub">
                    {receipt.recipe_kind === "onedrive_dehydrate"
                      ? "已标记仅联机保留，待 OneDrive 后台完成释放（暂未计入已实释）"
                      : "等待系统后台异步回收（暂未计入已实释）"}
                  </span>
                </div>
              )}

              {configBackupPath && (
                <div className="software-plan-metric-card">
                  <span className="software-plan-metric-label">
                    配置备份位置
                  </span>
                  <strong
                    className="mono path-break"
                    data-testid="drawer-receipt-config-backup"
                  >
                    {configBackupPath}
                  </strong>
                  <span className="software-plan-metric-sub">
                    已保留改道前 SHA-256 备份，支持在治理台账一键回滚
                  </span>
                </div>
              )}
            </div>

            {(receipt.recipe_kind === "uninstall_residue_reclaim" ||
              receipt.recipe_kind === "duplicate_quarantine" ||
              receipt.recipe_kind === "custom_playbook" ||
              receipt.recipe_kind === "autopilot_scheduled_run") && (
              <div
                className="callout info callout-compact"
                role="note"
                data-testid="drawer-receipt-v18-honesty-note"
              >
                <ShieldCheck size={13} aria-hidden="true" color="var(--green)" />
                <div className="callout-body">
                  {receipt.recipe_kind === "uninstall_residue_reclaim" && (
                    <span>
                      <strong>诚实口径说明：</strong>
                      上方数值仅反映本次隔离卸载残留的实测变化，不包含系统官方卸载本体已释放体积；所有残留均保留 7 天观察期，可在治理页隔离区一键原位恢复。
                    </span>
                  )}
                  {receipt.recipe_kind === "duplicate_quarantine" && (
                    <span>
                      <strong>主本保护与隔离回执：</strong>
                      每组重复文件均已逐组验活并保留 ≥ 1 份主本（未计入可释放量），被隔离副本均可在治理页隔离区 7 天内一键原位恢复，未使用硬链接合并。
                    </span>
                  )}
                  {(receipt.recipe_kind === "custom_playbook" ||
                    receipt.recipe_kind === "autopilot_scheduled_run") && (
                    <span>
                      <strong>受控审计口径：</strong>
                      全部步骤已按封闭受控原语完成结算与不可变审计落盘，跨盘转移与同盘暂存严格分列，绝不将同盘暂存计为源卷已释放。
                    </span>
                  )}
                </div>
              </div>
            )}

            {/* Per-Step Execution Receipts */}
            <div
              className="software-plan-steps"
              data-testid="drawer-receipt-steps"
            >
              {receipt.steps.map((st) => (
                <div
                  key={st.step_id}
                  className="software-plan-step-row is-receipt"
                  data-testid={`drawer-receipt-step-${st.step_id}`}
                >
                  <span className={`meta-chip step-status-${st.status}`}>
                    {formatStepStatusLabel(st.status)}
                  </span>
                  <div className="software-plan-step-main">
                    <div className="software-plan-step-title">{st.summary}</div>
                    {st.error_code && (
                      <div className="detail-muted mono">
                        错误码：{st.error_code}
                      </div>
                    )}
                    {st.detail && (
                      <div className="software-plan-step-path path-break">
                        {st.detail}
                      </div>
                    )}
                  </div>
                </div>
              ))}
            </div>

            {onNavigateToGovernance && (
              <div className="plan-receipt-gov-cta">
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => onNavigateToGovernance(govTab)}
                  data-testid="btn-plan-receipt-goto-gov"
                >
                  <span>{formatGovernanceJumpLabel(govTab)}</span>
                  <ArrowUpRight size={12} aria-hidden="true" />
                </button>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Sticky Footer */}
      <footer
        className="drawer-sticky-footer"
        aria-label="执行计划操作栏"
        data-testid="drawer-sticky-footer"
      >
        {executing && (
          <div
            className="operation-progress-card"
            role="status"
            aria-live="polite"
            data-testid="drawer-plan-progress"
          >
            <div className="operation-progress-head">
              <span className="operation-progress-phase">
                <Loader2 size={13} className="spin" aria-hidden="true" />
                <span>{progress?.phase_label || "正在按步骤执行计划…"}</span>
              </span>
              <span className="operation-progress-pct mono">
                {typeof progress?.percent === "number"
                  ? `${Math.min(100, Math.max(0, progress.percent))}%`
                  : "进行中"}
              </span>
            </div>
            <div className="operation-progress-track">
              {typeof progress?.percent === "number" ? (
                <div
                  className="operation-progress-fill"
                  style={{
                    width: `${Math.min(100, Math.max(0, progress.percent))}%`,
                  }}
                />
              ) : (
                <div className="operation-progress-fill is-indeterminate" />
              )}
            </div>
            <div className="operation-progress-actions">
              <span className="detail-muted">
                {cancelling
                  ? "正在安全取消并结算已完成步骤…"
                  : "支持安全取消，已完成小批将保留台账"}
              </span>
              <button
                type="button"
                className="btn btn-sm"
                disabled={
                  cancelling || (progress !== null && !progress.cancellable)
                }
                onClick={() => void handleCancel()}
                data-testid="btn-drawer-plan-cancel"
              >
                <Square size={11} aria-hidden="true" />
                <span>{cancelling ? "正在取消…" : "安全取消"}</span>
              </button>
            </div>
          </div>
        )}

        {receipt ? (
          <div className="drawer-result-footer-actions">
            {receipt.overall_status !== "succeeded" && (
              <button
                type="button"
                className="btn"
                onClick={() => {
                  setReceipt(null);
                  setPreviewTick((n) => n + 1);
                }}
                data-testid="btn-drawer-plan-repreview"
              >
                <RefreshCw size={13} aria-hidden="true" />
                <span>重新预检</span>
              </button>
            )}
            <button
              type="button"
              className="btn btn-primary drawer-exec-btn"
              onClick={onClose}
              data-testid="btn-drawer-plan-done"
            >
              <CheckCircle2 size={14} aria-hidden="true" />
              <span>完成</span>
            </button>
          </div>
        ) : (
          !executing && (
            <button
              type="button"
              className="btn btn-primary drawer-exec-btn"
              disabled={!canExecute}
              onClick={() => void handleExecute()}
              data-testid="btn-drawer-plan-execute"
            >
              <Play size={13} aria-hidden="true" />
              <span>
                执行计划（已选 {executableNonSettlementCount} 步）
              </span>
            </button>
          )
        )}
      </footer>
    </>
  );
}
