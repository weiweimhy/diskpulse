import type {
  EstimatedReclaimRange,
  SoftwareEntryRole,
  SoftwarePlanHintDto,
  SoftwareUsageEntryDto,
  SoftwareUsageGroupDto,
} from "../types/ipc";
import { formatBytes } from "./format";
import { isPathIgnoredBySet } from "./rowActions";

function compactAlnum(raw: string): string {
  return raw.toLowerCase().replace(/[^a-z0-9]/g, "");
}

function isDockerOrWslGroup(softwareId: string, displayName: string): boolean {
  const idLower = softwareId.toLowerCase();
  if (
    idLower === "rule:docker-desktop" ||
    idLower === "rule:wsl2" ||
    idLower.includes("docker-desktop") ||
    idLower.includes("dockerdesktop") ||
    idLower.includes("windowssubsystemforlinux") ||
    idLower === "win32:wsl2" ||
    idLower === "win32:docker-desktop"
  ) {
    return true;
  }
  const dn = compactAlnum(displayName);
  return (
    dn === "wsl" ||
    dn.startsWith("wsl2") ||
    dn.includes("dockerdesktop") ||
    dn.includes("windowssubsystemforlinux")
  );
}

function resolveConfigAdapterIdForGroup(
  group: SoftwareUsageGroupDto,
): string | null {
  const idLower = group.software_id.trim().toLowerCase();
  const stripped = idLower
    .replace(/^rule:/, "")
    .replace(/^win32:/, "")
    .replace(/^appx:/, "");
  const dn = compactAlnum(group.display_name);
  const pathsLower = group.entries
    .filter((e) => !e.is_ignored && e.role === "data_migrate" && e.effective_bytes > 0)
    .map((e) => e.full_path.replace(/\//g, "\\").toLowerCase());

  if (stripped === "ollama" || idLower.includes("ollama") || dn === "ollama") {
    return "cfg:ollama";
  }
  if (
    stripped === "huggingface" ||
    idLower.includes("huggingface") ||
    dn.includes("huggingface")
  ) {
    return "cfg:huggingface";
  }
  if (
    stripped === "modelscope" ||
    idLower.includes("modelscope") ||
    dn.includes("modelscope")
  ) {
    return "cfg:modelscope";
  }
  if (stripped === "pytorch" || idLower.includes("pytorch") || dn.includes("pytorch")) {
    return pathsLower.some((p) => p.includes("triton") || p.includes("inductor"))
      ? "cfg:triton"
      : "cfg:torch";
  }
  if (stripped === "uv" || idLower === "win32:astraluv" || dn === "uvpython") {
    return pathsLower.some((p) => p.includes("\\uv\\python") || p.endsWith("\\python"))
      ? "cfg:uv_python"
      : "cfg:uv";
  }
  if (stripped === "pnpm" || dn === "pnpm") return "cfg:pnpm";
  if (
    stripped === "nodejs-npm" ||
    stripped === "nodejs" ||
    dn === "nodejsnpm" ||
    dn === "nodejs"
  ) {
    return "cfg:npm";
  }
  if (stripped === "python-pip" || dn === "pythonpip") return "cfg:pip";
  if (
    stripped === "conda" ||
    stripped.includes("miniconda") ||
    stripped.includes("anaconda") ||
    dn.includes("conda")
  ) {
    return pathsLower.some((p) => p.includes("\\envs"))
      ? "cfg:conda_envs"
      : "cfg:conda_pkgs";
  }
  if (stripped === "maven" || idLower.includes("maven") || dn.includes("maven")) {
    return "cfg:maven";
  }
  if (
    stripped === "golang" ||
    stripped === "goprogramminglanguage" ||
    dn === "go" ||
    dn === "golang" ||
    dn === "goprogramminglanguage"
  ) {
    return "cfg:go";
  }
  if (stripped === "gradle" || dn === "gradle") return "cfg:gradle";
  if (
    stripped === "rust-cargo" ||
    stripped === "rustup" ||
    stripped === "cargo" ||
    dn.includes("rustcargo")
  ) {
    return "cfg:cargo";
  }
  if (stripped === "lmstudio" || idLower.includes("lmstudio") || dn.includes("lmstudio")) {
    return "cfg:lm_studio";
  }
  if (stripped === "jan" || stripped === "janai" || dn === "jan") {
    return "cfg:jan";
  }
  return null;
}

function isOneDriveGroup(group: SoftwareUsageGroupDto): boolean {
  const idLower = group.software_id.trim().toLowerCase();
  const dn = compactAlnum(group.display_name);
  if (idLower.includes("onedrive") || dn.includes("onedrive")) {
    return true;
  }
  return group.entries.some((e) => {
    if (e.is_ignored) return false;
    const p = e.full_path.replace(/\//g, "\\").toLowerCase();
    return p.includes("\\onedrive\\") || p.endsWith("\\onedrive");
  });
}

function isImColdMediaGroup(group: SoftwareUsageGroupDto): boolean {
  const idLower = group.software_id.trim().toLowerCase();
  const dn = compactAlnum(group.display_name);
  if (
    idLower.includes("wechat") ||
    idLower.includes("weixin") ||
    idLower === "rule:qq" ||
    idLower.includes("ntqq") ||
    idLower.includes("tencent-qq") ||
    dn.includes("wechat") ||
    dn.includes("weixin") ||
    dn.includes("微信") ||
    dn === "qq" ||
    dn === "ntqq" ||
    dn.includes("tencentqq")
  ) {
    return true;
  }
  return group.entries.some((e) => {
    if (e.is_ignored) return false;
    const p = e.full_path.replace(/\//g, "\\").toLowerCase();
    return (
      p.includes("\\wechat files") ||
      p.includes("\\xwechat_files") ||
      p.includes("\\tencent files")
    );
  });
}

function isMultiVersionFamilyGroup(group: SoftwareUsageGroupDto): boolean {
  const idLower = group.software_id.trim().toLowerCase();
  const dn = compactAlnum(group.display_name);
  if (
    idLower.includes("jetbrains") ||
    idLower.includes("intellij") ||
    idLower.includes("pycharm") ||
    idLower.includes("webstorm") ||
    idLower.includes("rider") ||
    idLower.includes("goland") ||
    idLower.includes("clion") ||
    idLower.includes("rustup") ||
    idLower.includes("android-sdk") ||
    idLower.includes("nvm") ||
    idLower.includes("pyenv") ||
    dn.includes("jetbrains") ||
    dn.includes("intellij") ||
    dn.includes("pycharm") ||
    dn.includes("webstorm") ||
    dn.includes("androidsdk") ||
    dn.includes("rustup")
  ) {
    return true;
  }
  // Check if entries contain Electron/Squirrel or JetBrains versioned subdirs
  return group.entries.some((e) => {
    if (e.is_ignored) return false;
    const p = e.full_path.replace(/\//g, "\\").toLowerCase();
    return (
      p.includes("\\jetbrains\\") ||
      p.includes("\\.rustup\\toolchains") ||
      p.includes("\\android\\sdk") ||
      /\\app-\d+\.\d+/.test(p)
    );
  });
}

function deriveV17SpecializedHint(
  group: SoftwareUsageGroupDto,
  countActive: (role: SoftwareEntryRole) => number,
): SoftwarePlanHintDto | null {
  if (isOneDriveGroup(group)) {
    const candidateBytes =
      group.migrate_bytes + group.forbidden_bytes + group.unknown_bytes;
    if (candidateBytes > 0) {
      const count = Math.max(
        1,
        countActive("data_migrate") +
          countActive("protected") +
          countActive("attributed_data"),
      );
      return {
        hint_kind: "cloud_dehydrate",
        recipe_kind: "onedrive_dehydrate",
        is_executable: true,
        requires_confirmation: false,
        target_bytes: candidateBytes,
        target_entry_count: count,
        headline: "支持 OneDrive 官方脱水，安全释放已同步本地文件",
        action_label: "官方脱水释放",
        detail:
          "调用 Windows Cloud Filter 官方接口仅释放已同步占位（CF_PLACEHOLDER_STATE_IN_SYNC），默认保护固定文件，绝不删除云端数据。",
      };
    }
  }

  if (isImColdMediaGroup(group)) {
    const candidateBytes = group.migrate_bytes + group.unknown_bytes;
    if (candidateBytes > 0) {
      const count = Math.max(
        1,
        countActive("data_migrate") + countActive("attributed_data"),
      );
      return {
        hint_kind: "cold_media_archive",
        recipe_kind: "im_cold_media_archive",
        is_executable: true,
        requires_confirmation: true,
        target_bytes: candidateBytes,
        target_entry_count: count,
        headline: "支持微信 / QQ 冷媒体跨盘归档（保留聊天数据库与精确恢复索引）",
        action_label: "冷媒体归档",
        detail:
          "严格白名单归档旧视频/文件至数据盘并写入 SHA-256 恢复索引，严禁触碰任何聊天数据库，支持整批或单文件原位恢复。",
      };
    }
  }

  if (group.migrate_bytes > 0) {
    const count = Math.max(1, countActive("data_migrate"));
    const adapterId = resolveConfigAdapterIdForGroup(group);
    if (adapterId) {
      return {
        hint_kind: "native_relocate",
        recipe_kind: "config_aware_relocate",
        is_executable: true,
        requires_confirmation: true,
        target_bytes: group.migrate_bytes,
        target_entry_count: count,
        headline: `支持配置感知迁移，改道并迁移 ${count} 项数据目录至数据盘`,
        action_label: "配置感知迁移",
        detail: `已匹配 V1.7 适配器 ${adapterId}：同步协调环境变量与配置文件，全程保留 SHA-256 备份支持一键回滚。`,
        adapter_id: adapterId,
      };
    }
  }

  if (
    isMultiVersionFamilyGroup(group) &&
    (group.unknown_bytes > 0 || group.install_bytes > 0 || group.migrate_bytes > 0)
  ) {
    const candidateBytes =
      group.unknown_bytes > 0
        ? group.unknown_bytes
        : group.migrate_bytes > 0
          ? group.migrate_bytes
          : group.install_bytes;
    const count = Math.max(
      1,
      countActive("attributed_data") ||
        countActive("data_migrate") ||
        countActive("install_body"),
    );
    return {
      hint_kind: "old_version_cleanup",
      recipe_kind: "version_family_quarantine",
      is_executable: true,
      requires_confirmation: true,
      target_bytes: candidateBytes,
      target_entry_count: count,
      headline: "支持多版本家族旧版本隔离清理（自动保护活跃与最高版本）",
      action_label: "清理旧版本",
      detail:
        "基于已扫描目录树与进程/安装记录保护活跃版本，仅将历史旧版本移入双模式诚实隔离区，永不直删。",
    };
  }

  if (
    group.install_kind === "appx" &&
    group.is_installed &&
    group.category !== "system" &&
    (group.install_bytes > 0 || group.forbidden_bytes > 0)
  ) {
    const candidateBytes = group.install_bytes + group.forbidden_bytes;
    const count = Math.max(
      1,
      countActive("install_body") + countActive("protected"),
    );
    return {
      hint_kind: "native_relocate",
      recipe_kind: "msix_native_move",
      is_executable: true,
      requires_confirmation: true,
      target_bytes: candidateBytes,
      target_entry_count: count,
      headline: "支持 MSIX / Store 应用原生包卷移动评估与双门禁迁移",
      action_label: "MSIX 迁移评估",
      detail:
        "先零 UAC 探测当前便携形态可行性：同账号提权就绪时支持 PackageManager 原生迁移并可迁回，受系统限制时诚实指引跳转应用设置页。",
    };
  }

  return null;
}

/**
 * Deterministic frontend mirror of Rust `software::derive_recommended_plan_hint`
 * (Spec 08 §3.4 & §7.2, extended in Spec 09 §3.1 & §10.2 for V1.7 executable recipes).
 * Used by previewBridge and as a fallback only when `group.recommended_plan_hint === undefined`.
 */
export function deriveRecommendedPlanHint(
  group: SoftwareUsageGroupDto,
): SoftwarePlanHintDto | null {
  if (group.total_bytes <= 0) {
    return null;
  }

  const countActive = (role: SoftwareEntryRole): number =>
    group.entries.filter(
      (e) => !e.is_ignored && e.role === role && e.effective_bytes > 0,
    ).length;

  if (group.safe_bytes > 0) {
    const count = Math.max(1, countActive("cache_safe"));
    return {
      hint_kind: "safe_cache",
      recipe_kind: "software_safe_cache",
      is_executable: true,
      requires_confirmation: false,
      target_bytes: group.safe_bytes,
      target_entry_count: count,
      headline: `可优先预检清理 ${count} 项安全缓存`,
      action_label: "预检安全缓存",
      detail:
        "仅涵盖当前未忽略的安全缓存目录，将在执行前预览隔离或清理计划，不触碰软件本体与个人数据。",
    };
  }

  if (group.command_bytes > 0) {
    const count = Math.max(1, countActive("command_target"));
    if (isDockerOrWslGroup(group.software_id, group.display_name)) {
      return {
        hint_kind: "docker_wsl_slim",
        recipe_kind: "docker_wsl_slim",
        is_executable: true,
        requires_confirmation: true,
        target_bytes: group.command_bytes,
        target_entry_count: count,
        headline: "可进入 Docker / WSL 深度瘦身向导",
        action_label: "生成瘦身计划",
        detail:
          "支持在用户态清理构建缓存与悬空镜像，并在停机复验后压缩虚拟盘（需显式确认，不默认清理数据卷）。",
      };
    }
    return {
      hint_kind: "command_slim",
      recipe_kind: null,
      is_executable: false,
      requires_confirmation: true,
      target_bytes: group.command_bytes,
      target_entry_count: count,
      headline: `含 ${count} 项专用瘦身目标，建议展开抽屉按项处理`,
      action_label: "查看瘦身项",
      detail:
        "当前目录需使用专用清理或维护命令处理，请展开明细并在处置抽屉确认具体参数后执行。",
    };
  }

  const v17Hint = deriveV17SpecializedHint(group, countActive);
  if (v17Hint) {
    return v17Hint;
  }

  if (group.migrate_bytes > 0) {
    const count = Math.max(1, countActive("data_migrate"));
    return {
      hint_kind: "manual_guide_only",
      recipe_kind: null,
      is_executable: false,
      requires_confirmation: true,
      target_bytes: group.migrate_bytes,
      target_entry_count: count,
      headline: `含 ${count} 项可迁移数据目录，建议按指引迁移至其他盘`,
      action_label: "查看迁移指引",
      detail:
        "数据目录不可直接删除；请展开明细优先查看软件原生迁移设置、环境变量改道或安全搬家选项。",
    };
  }

  if (group.unknown_bytes > 0) {
    const count = Math.max(1, countActive("attributed_data"));
    return {
      hint_kind: "inspect_only",
      recipe_kind: null,
      is_executable: false,
      requires_confirmation: false,
      target_bytes: group.unknown_bytes,
      target_entry_count: count,
      headline: `含 ${count} 项未细分的关联数据目录，建议先查看明细`,
      action_label: "查看明细",
      detail:
        "已归属到该软件但尚未细分内部可清理项，请展开目录或按需使用脱敏 AI 鉴定后再决定。",
    };
  }

  return null;
}

/**
 * Resolves the recommendation hint for a software group.
 * - Respects explicit `null` from the backend (e.g. protected system core with no action),
 *   UNLESS the group is an executable V1.7 specialized target (OneDrive / third-party MSIX)
 *   whose backend hint was omitted as `null` only because `safe/command/migrate` were 0.
 * - Preserves explicit backend downgrades (e.g. `manual_guide_only` with `adapter_id` set).
 * - Upgrades generic `manual_guide_only` (without `adapter_id`) or `inspect_only` into V1.7
 *   executable recommendations (`cloud_dehydrate` / `cold_media_archive` / `old_version_cleanup`
 *   / `native_relocate`) per Spec 09 §10.2.
 */
export function resolveSoftwarePlanHint(
  group: SoftwareUsageGroupDto,
): SoftwarePlanHintDto | null {
  const countActive = (role: SoftwareEntryRole): number =>
    group.entries.filter(
      (e) => !e.is_ignored && e.role === role && e.effective_bytes > 0,
    ).length;

  if (group.recommended_plan_hint === undefined) {
    return deriveRecommendedPlanHint(group);
  }
  const backendHint = group.recommended_plan_hint;
  if (backendHint === null) {
    if (group.category === "system") {
      return null;
    }
    if (
      isOneDriveGroup(group) ||
      (group.install_kind === "appx" && group.is_installed)
    ) {
      return deriveV17SpecializedHint(group, countActive);
    }
    return null;
  }

  // Keep already-executable hints and explicit backend config-adapter downgrades untouched.
  if (
    backendHint.is_executable ||
    (backendHint.hint_kind === "manual_guide_only" &&
      Boolean(backendHint.adapter_id))
  ) {
    return backendHint;
  }

  if (
    backendHint.hint_kind === "manual_guide_only" ||
    backendHint.hint_kind === "inspect_only"
  ) {
    const upgraded = deriveV17SpecializedHint(group, countActive);
    if (upgraded) {
      return upgraded;
    }
  }

  return backendHint;
}

export function resolveFallbackConclusion(
  group: SoftwareUsageGroupDto,
  canSystemUninstall: boolean,
): string {
  if (group.forbidden_bytes > 0 && group.install_bytes === 0) {
    return "受保护系统或应用容器，禁止直接清理";
  }
  if (canSystemUninstall) {
    return "当前仅含安装本体，如需释放请通过系统卸载";
  }
  return "当前无自动清理项，可展开核对占用构成";
}

export type SoftwareEntrySectionId =
  | "priority_executable"
  | "needs_confirmation"
  | "protected_or_guide";

export interface SoftwareEntrySection {
  id: SoftwareEntrySectionId;
  title: string;
  subtitle: string;
  tone: "safe" | "command" | "protected";
  entries: SoftwareUsageEntryDto[];
  subtotalBytes: number;
  ignoredBytes: number;
}

/**
 * Partitions expanded software entries into the 3 Spec 08 §7.2 sections:
 * 1. 可优先执行 (non-ignored `cache_safe`)
 * 2. 需确认计划 (non-ignored `command_target` / `data_migrate`)
 * 3. 受保护或仅指引 (`protected` / `install_body` / `attributed_data` / ignored items)
 */
export function partitionSoftwareEntries(
  entries: SoftwareUsageEntryDto[],
  ignoredPathKeys?: ReadonlySet<string>,
): SoftwareEntrySection[] {
  const priority: SoftwareUsageEntryDto[] = [];
  const confirm: SoftwareUsageEntryDto[] = [];
  const protectedOrGuide: SoftwareUsageEntryDto[] = [];

  let priorityBytes = 0;
  let confirmBytes = 0;
  let protectedActiveBytes = 0;
  let protectedIgnoredBytes = 0;

  for (const entry of entries) {
    const isIgnored =
      Boolean(entry.is_ignored) ||
      isPathIgnoredBySet(entry.full_path, ignoredPathKeys);

    if (isIgnored) {
      protectedOrGuide.push(entry);
      protectedIgnoredBytes += entry.effective_bytes;
      continue;
    }

    if (entry.role === "cache_safe") {
      priority.push(entry);
      priorityBytes += entry.effective_bytes;
    } else if (
      entry.role === "command_target" ||
      entry.role === "data_migrate"
    ) {
      confirm.push(entry);
      confirmBytes += entry.effective_bytes;
    } else {
      protectedOrGuide.push(entry);
      protectedActiveBytes += entry.effective_bytes;
    }
  }

  const sections: SoftwareEntrySection[] = [];
  if (priority.length > 0) {
    sections.push({
      id: "priority_executable",
      title: "可优先执行",
      subtitle: "安全缓存与临时文件，可仅针对本软件独立预检清理（不触碰本体与个人数据）",
      tone: "safe",
      entries: priority,
      subtotalBytes: priorityBytes,
      ignoredBytes: 0,
    });
  }
  if (confirm.length > 0) {
    sections.push({
      id: "needs_confirmation",
      title: "需确认计划",
      subtitle: "专用瘦身命令、虚拟盘压缩或无损搬家项，需核对参数与影响后确认执行",
      tone: "command",
      entries: confirm,
      subtotalBytes: confirmBytes,
      ignoredBytes: 0,
    });
  }
  if (protectedOrGuide.length > 0) {
    sections.push({
      id: "protected_or_guide",
      title: "受保护或仅指引",
      subtitle: "安装本体、受保护容器、待鉴定关联目录或已忽略路径（不可自动删除）",
      tone: "protected",
      entries: protectedOrGuide,
      subtotalBytes: protectedActiveBytes,
      ignoredBytes: protectedIgnoredBytes,
    });
  }
  return sections;
}

export interface FormattedEstimatedReclaim {
  text: string;
  confidenceLabel: string | null;
  isMeasured: boolean;
  tooltip: string;
}

export function formatEstimatedReclaim(
  range?: EstimatedReclaimRange | null,
): FormattedEstimatedReclaim {
  if (!range) {
    return {
      text: "待测量",
      confidenceLabel: null,
      isMeasured: false,
      tooltip:
        "尚未抽样或预检测量预计收益；严禁直接拿总占用或安全缓存体积充当预计收益",
    };
  }

  const confidenceLabel =
    range.confidence === "high"
      ? "高置信"
      : range.confidence === "medium"
        ? "中置信"
        : "低置信";

  const minLabel = formatBytes(range.min_bytes);
  const maxLabel = formatBytes(range.max_bytes);
  const text =
    range.min_bytes === range.max_bytes ? minLabel : `${minLabel}–${maxLabel}`;

  return {
    text,
    confidenceLabel,
    isMeasured: true,
    tooltip: `预计收益区间：${text}（${confidenceLabel} · 依据：${range.basis}）`,
  };
}
