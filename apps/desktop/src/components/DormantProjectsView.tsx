import {
  AlertTriangle,
  Archive,
  CheckCircle2,
  Clock,
  FolderArchive,
  Info,
  Link2,
  Loader2,
  Lock,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  useMemo,
  useState,
  type MouseEvent as ReactMouseEvent,
} from "react";
import { formatBytes, formatCount } from "../services/format";
import { isPathIgnoredBySet } from "../services/rowActions";
import type {
  ActivityDegradeReason,
  ArtifactConfidence,
  DormantArtifactItemDto,
  DormantProjectsReportDto,
  PlanReceipt,
  ProjectEcosystem,
  QuarantineModePolicy,
} from "../types/ipc";
import type { ContextMenuTarget } from "./ContextActionMenu";
import { DormantQuarantinePlanModal } from "./DormantQuarantinePlanModal";
import { RowQuickActions } from "./RowQuickActions";

export const DORMANT_DAY_PRESETS: readonly number[] = [
  7, 14, 30, 60, 90, 180, 365,
];

export const DORMANT_ECOSYSTEM_OPTIONS: ReadonlyArray<{
  id: ProjectEcosystem;
  label: string;
  artifactHint: string;
}> = [
  { id: "cargo", label: "Cargo (Rust)", artifactHint: "target" },
  { id: "node", label: "Node.js", artifactHint: "node_modules" },
  { id: "dotnet", label: ".NET", artifactHint: "bin / obj" },
  { id: "gradle", label: "Gradle", artifactHint: "build" },
  { id: "python", label: "Python", artifactHint: ".venv / venv" },
];

const DEGRADE_REASON_LABELS: Record<ActivityDegradeReason, string> = {
  missing_file_mtime: "部分常规文件缺少有效修改时间",
  directory_time_fallback_only: "仅能参考目录时间戳",
  unavailable_activity_time: "无法获取有效修改时间",
  missing_file_identity: "部分文件缺少 FRN 身份标识",
  future_timestamp_anomaly: "存在超前异常时间戳",
  partial_scan_inaccessible: "底层扫描存在不可访问项",
  usn_coverage_insufficient: "USN 变更日志覆盖不足",
};

function formatConfidenceLabel(conf: ArtifactConfidence): string {
  switch (conf) {
    case "high":
      return "高置信";
    case "medium":
      return "中置信";
    case "low":
      return "低置信";
  }
}

function formatActivityBadge(item: DormantArtifactItemDto): {
  label: string;
  tone: "dormant" | "running" | "recent" | "unknown";
} {
  switch (item.activity_status) {
    case "running":
      return { label: "运行中", tone: "running" };
    case "recently_active_usn":
      return {
        label: item.usn_recent_write_window
          ? `刚刚活跃 (USN ${item.usn_recent_write_window})`
          : "刚刚活跃 (USN)",
        tone: "recent",
      };
    case "unknown":
      return { label: "活跃度未知", tone: "unknown" };
    case "dormant":
    default:
      return {
        label:
          item.activity.days_since_activity !== null
            ? `休眠 ${item.activity.days_since_activity} 天`
            : "休眠",
        tone: "dormant",
      };
  }
}

export interface DormantProjectsViewProps {
  volume: string;
  data: DormantProjectsReportDto | null;
  loading: boolean;
  minDormantDays: number;
  selectedEcosystems: ProjectEcosystem[];
  includeUnknownActivity: boolean;
  query: string;
  quarantinePolicy: QuarantineModePolicy;
  ignoredPathKeys?: ReadonlySet<string>;
  onResetFilters: () => void;
  onPlanCompleted?: (receipt: PlanReceipt) => void;
  onOpenInExplorer?: (fullPath: string) => void;
  onCopyPath?: (fullPath: string) => void;
  onRowContextMenu?: (
    e: ReactMouseEvent<HTMLElement>,
    target: Omit<ContextMenuTarget, "x" | "y">,
  ) => void;
}

function buildDefaultSelectedPaths(
  data: DormantProjectsReportDto | null,
  ignoredPathKeys?: ReadonlySet<string>,
): Set<string> {
  const defaults = new Set<string>();
  if (!data) return defaults;
  for (const item of data.items) {
    if (
      item.default_selected &&
      !isPathIgnoredBySet(item.artifact_path, ignoredPathKeys)
    ) {
      defaults.add(item.artifact_path);
    }
  }
  return defaults;
}

export function DormantProjectsView({
  volume,
  data,
  loading,
  minDormantDays,
  selectedEcosystems,
  includeUnknownActivity,
  query,
  quarantinePolicy,
  ignoredPathKeys,
  onResetFilters,
  onPlanCompleted,
  onOpenInExplorer,
  onCopyPath,
  onRowContextMenu,
}: DormantProjectsViewProps) {
  const [prevSyncKey, setPrevSyncKey] = useState<{
    data: DormantProjectsReportDto | null;
    ignoredPathKeys: ReadonlySet<string> | undefined;
  }>({ data, ignoredPathKeys });
  const [selectedPaths, setSelectedPaths] = useState<Set<string>>(() =>
    buildDefaultSelectedPaths(data, ignoredPathKeys),
  );
  const [planModalOpen, setPlanModalOpen] = useState(false);

  // Synchronize default selection immediately when report or ignored set changes (avoids 1-frame unchecked flash).
  if (
    prevSyncKey.data !== data ||
    prevSyncKey.ignoredPathKeys !== ignoredPathKeys
  ) {
    setPrevSyncKey({ data, ignoredPathKeys });
    setSelectedPaths(buildDefaultSelectedPaths(data, ignoredPathKeys));
  }

  const visibleItems = useMemo(() => {
    const raw = data?.items ?? [];
    const q = query.trim().toLowerCase();
    return raw.filter((item) => {
      if (isPathIgnoredBySet(item.artifact_path, ignoredPathKeys)) {
        return false;
      }
      if (!q) return true;
      return (
        item.project_name.toLowerCase().includes(q) ||
        item.artifact_name.toLowerCase().includes(q) ||
        item.artifact_path.toLowerCase().includes(q) ||
        item.project_root_path.toLowerCase().includes(q) ||
        item.ecosystem_label.toLowerCase().includes(q)
      );
    });
  }, [data?.items, ignoredPathKeys, query]);

  const selectedVisibleItems = useMemo(
    () => visibleItems.filter((it) => selectedPaths.has(it.artifact_path)),
    [selectedPaths, visibleItems],
  );
  const selectedTotalBytes = useMemo(
    () => selectedVisibleItems.reduce((s, it) => s + it.allocated_bytes, 0),
    [selectedVisibleItems],
  );
  const selectedArtifactPaths = useMemo(
    () => selectedVisibleItems.map((it) => it.artifact_path),
    [selectedVisibleItems],
  );

  const toggleItem = (artifactPath: string) => {
    setSelectedPaths((prev) => {
      const next = new Set(prev);
      if (next.has(artifactPath)) {
        next.delete(artifactPath);
      } else {
        next.add(artifactPath);
      }
      return next;
    });
  };

  const handleRestoreDefaults = () => {
    const defaults = new Set<string>();
    for (const item of visibleItems) {
      if (item.default_selected) {
        defaults.add(item.artifact_path);
      }
    }
    setSelectedPaths(defaults);
  };

  const handleSelectAllInactive = () => {
    const next = new Set<string>();
    for (const item of visibleItems) {
      if (
        item.activity_status !== "running" &&
        item.activity_status !== "recently_active_usn"
      ) {
        next.add(item.artifact_path);
      }
    }
    setSelectedPaths(next);
  };

  const handleClearSelection = () => {
    setSelectedPaths(new Set());
  };

  const hasActiveFilters =
    minDormantDays !== 30 ||
    selectedEcosystems.length > 0 ||
    !includeUnknownActivity ||
    query.trim().length > 0;

  if (loading && !data) {
    return (
      <div
        className="dormant-loading-state"
        aria-busy="true"
        data-testid="dormant-loading"
      >
        <Loader2 size={18} className="spin" aria-hidden="true" />
        <span>
          正在基于已扫描卷 <strong className="mono">{volume}\</strong> 内存树识别休眠项目构建产物…
        </span>
      </div>
    );
  }

  return (
    <div className="dormant-view" data-testid="dormant-projects-view">
      {/* Scope, Quarantine-Only & Summary Strip */}
      <div className="dormant-summary-strip" data-testid="dormant-summary-strip">
        <div className="dormant-summary-left">
          <div className="dormant-scope-line">
            <ShieldCheck size={14} color="var(--amber)" aria-hidden="true" />
            <span>
              当前仅分析已扫描卷{" "}
              <strong className="mono">{volume}\</strong>（零二次扫盘，不涵盖未扫描卷）·{" "}
              <strong>V1.6 仅走双模式诚实隔离区，绝不自动直删</strong>
            </span>
          </div>
          {data && (
            <div className="dormant-kpis mono">
              <span>
                命中 <strong>{visibleItems.length}</strong> 个产物目录（共{" "}
                <strong>
                  {formatBytes(
                    visibleItems.reduce((s, x) => s + x.allocated_bytes, 0),
                  )}
                </strong>
                ）
              </span>
              {data.folded_nested_total > 0 && (
                <span title="位于外层命中产物目录之下的嵌套产物已统一折叠归并，绝不双计">
                  · 已折叠嵌套 <strong>{data.folded_nested_total}</strong> 处
                </span>
              )}
              {data.incomplete_lock_check_count > 0 && (
                <span className="dormant-kpi-warn">
                  · 占用检查未完整 <strong>{data.incomplete_lock_check_count}</strong> 项
                </span>
              )}
              {data.shared_hardlink_count > 0 && (
                <span className="dormant-kpi-warn">
                  · 含硬链接共享 <strong>{data.shared_hardlink_count}</strong> 项
                </span>
              )}
            </div>
          )}
        </div>

        <div className="dormant-summary-actions">
          <button
            type="button"
            className="btn btn-sm"
            disabled={visibleItems.length === 0}
            onClick={handleRestoreDefaults}
            data-testid="btn-dormant-select-defaults"
            title="仅勾选高置信、非运行中、占用检查完整且无降级风险的推荐项"
          >
            <RotateCcw size={12} aria-hidden="true" />
            <span>恢复默认推荐</span>
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={visibleItems.length === 0}
            onClick={handleSelectAllInactive}
            data-testid="btn-dormant-select-inactive"
          >
            <span>全选非活跃项</span>
          </button>
          {selectedVisibleItems.length > 0 && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={handleClearSelection}
              data-testid="btn-dormant-clear-selection"
            >
              <span>清空 ({selectedVisibleItems.length})</span>
            </button>
          )}
          <button
            type="button"
            className="btn btn-sm btn-primary"
            disabled={selectedVisibleItems.length === 0}
            onClick={() => setPlanModalOpen(true)}
            data-testid="btn-dormant-open-quarantine-plan"
          >
            <Archive size={12} aria-hidden="true" />
            <span>
              生成 {volume}\ 隔离计划 ({selectedVisibleItems.length} 项 ·{" "}
              {formatBytes(selectedTotalBytes)})
            </span>
          </button>
        </div>
      </div>

      {/* USN coverage / report warnings (never collapsed) */}
      {data &&
        (data.usn_coverage === "insufficient" ||
          Boolean(data.usn_note) ||
          data.warnings.length > 0) && (
          <div className="dormant-notices" data-testid="dormant-report-notices">
            {data.usn_coverage === "insufficient" && (
              <div className="callout warn callout-compact" role="status">
                <AlertTriangle size={14} aria-hidden="true" />
                <div className="callout-body">
                  当前卷 USN 变更日志覆盖不足，相关候选活跃度置信度已保守降级并取消默认勾选。
                  {data.usn_note ? `（${data.usn_note}）` : ""}
                </div>
              </div>
            )}
            {data.usn_coverage !== "insufficient" && data.usn_note && (
              <div className="callout info callout-compact" role="status">
                <Info size={14} aria-hidden="true" />
                <div className="callout-body">{data.usn_note}</div>
              </div>
            )}
            {data.warnings.map((w, idx) => (
              <div
                key={idx}
                className="callout warn callout-compact"
                role="status"
              >
                <AlertTriangle size={14} aria-hidden="true" />
                <div className="callout-body">{w}</div>
              </div>
            ))}
          </div>
        )}

      {/* Candidate List */}
      <div className="dormant-list-scroll" data-testid="dormant-list-scroll">
        {visibleItems.length === 0 ? (
          <div className="slimming-empty" data-testid="dormant-empty-state">
            <FolderArchive size={26} aria-hidden="true" className="empty-icon" />
            <div className="empty-title">
              {hasActiveFilters
                ? `当前筛选条件下未在 ${volume}\\ 发现匹配的休眠构建产物`
                : `在已扫描卷 ${volume}\\ 未发现 ≥ ${minDormantDays} 天的休眠构建产物`}
            </div>
            <p className="empty-desc">
              {data && data.skipped_active_count > 0
                ? `已跳过 ${data.skipped_active_count} 个近期仍有改动的活跃项目；可调低休眠天数阈值或放宽生态筛选。`
                : "仅识别具备明确项目根证据的 Cargo / Node.js / .NET / Gradle / Python 构建产物，不误扫普通源码目录。"}
            </p>
            {hasActiveFilters && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={onResetFilters}
                data-testid="btn-dormant-reset-filters"
              >
                <RotateCcw size={12} aria-hidden="true" />
                <span>重置筛选条件</span>
              </button>
            )}
          </div>
        ) : (
          <div className="dormant-rows">
            {visibleItems.map((item) => {
              const checked = selectedPaths.has(item.artifact_path);
              const activityBadge = formatActivityBadge(item);
              const isRmTruncated =
                item.lock_check.status === "incomplete_truncated" ||
                item.lock_check.truncated;
              const isRmIncompleteOther =
                !isRmTruncated &&
                (item.lock_check.status === "permission_denied" ||
                  item.lock_check.status === "failed");
              const isRmLocked = item.lock_check.status === "locked";
              const isConfirmedUnlocked =
                item.lock_check.status === "clear" &&
                item.lock_check.is_confirmed_unlocked &&
                !item.lock_check.truncated;
              const degradeTitle =
                item.activity.degrade_reasons.length > 0
                  ? item.activity.degrade_reasons
                      .map((r) => DEGRADE_REASON_LABELS[r] ?? r)
                      .join("；")
                  : undefined;

              return (
                <div
                  key={item.path_hash}
                  className={`dormant-row ${checked ? "is-selected" : ""}`}
                  data-testid={`dormant-artifact-row-${item.path_hash}`}
                  onContextMenu={
                    onRowContextMenu
                      ? (e) =>
                          onRowContextMenu(e, {
                            fullPath: item.artifact_path,
                            displayName: `${item.project_name}/${item.artifact_name}`,
                            isIgnored: false,
                            canInspect: false,
                          })
                      : undefined
                  }
                >
                  <div className="dormant-col-chk">
                    <input
                      type="checkbox"
                      className="row-chk"
                      checked={checked}
                      aria-label={`选择隔离 ${item.project_name}/${item.artifact_name}`}
                      data-testid={`dormant-chk-${item.path_hash}`}
                      onChange={() => toggleItem(item.artifact_path)}
                    />
                  </div>

                  <div className="dormant-col-main">
                    <div className="dormant-row-head">
                      <strong
                        className="dormant-project-name truncate"
                        title={item.project_root_path}
                      >
                        {item.project_name}
                      </strong>
                      <span className="meta-chip mono dormant-artifact-chip">
                        {item.artifact_name}
                      </span>
                      <span className="meta-chip dormant-eco-chip">
                        {item.ecosystem_label}
                      </span>
                      <span
                        className={`meta-chip dormant-activity-${activityBadge.tone}`}
                        data-testid={`dormant-activity-${item.path_hash}`}
                      >
                        <Clock size={10} aria-hidden="true" />
                        <span>{activityBadge.label}</span>
                      </span>
                      <span
                        className={`meta-chip dormant-conf-${item.detection_confidence}`}
                        data-testid={`dormant-detect-conf-${item.path_hash}`}
                        title={`匹配证据：${item.evidence.matched_markers.join(" + ")}`}
                      >
                        识别{formatConfidenceLabel(item.detection_confidence)}
                      </span>
                      <span
                        className={`meta-chip dormant-conf-${item.activity.confidence}`}
                        data-testid={`dormant-activity-conf-${item.path_hash}`}
                        title={
                          degradeTitle
                            ? `活跃度降级原因：${degradeTitle}`
                            : `依据常规文件修改时间（有效文件 ${formatCount(item.activity.valid_file_count)} 个）`
                        }
                      >
                        活跃{formatConfidenceLabel(item.activity.confidence)}
                      </span>
                      {item.evidence.folded_nested_count > 0 && (
                        <span
                          className="meta-chip"
                          title="内层嵌套产物已折叠至此根目录，绝不双计"
                        >
                          已折叠 {item.evidence.folded_nested_count} 处嵌套
                        </span>
                      )}
                      {item.ecosystem === "node" &&
                        item.evidence.has_lockfile === false && (
                          <span
                            className="meta-chip dormant-chip-warn"
                            data-testid={`dormant-nolock-${item.path_hash}`}
                          >
                            无锁文件·默认不勾
                          </span>
                        )}
                    </div>

                    <div
                      className="dormant-row-path mono truncate"
                      title={item.artifact_path}
                    >
                      {item.artifact_path}
                    </div>

                    {/* Diagnostic signals: Lock check status, Hardlink sharing, Activity degrade reasons */}
                    <div className="dormant-diagnostics">
                      {isConfirmedUnlocked && (
                        <span
                          className="dormant-diag-chip is-clear"
                          data-testid={`dormant-rm-clear-${item.path_hash}`}
                        >
                          <CheckCircle2 size={11} aria-hidden="true" />
                          <span>占用检查完成 · 无锁定进程</span>
                        </span>
                      )}

                      {isRmLocked && (
                        <span
                          className="dormant-diag-chip is-danger"
                          data-testid={`dormant-rm-locked-${item.path_hash}`}
                        >
                          <Lock size={11} aria-hidden="true" />
                          <span>
                            进程占用中：
                            {item.lock_check.processes
                              .map((p) => p.app_name)
                              .join("、") || "未知进程"}
                          </span>
                        </span>
                      )}

                      {isRmTruncated && (
                        <span
                          className="dormant-diag-chip is-warn"
                          data-testid={`dormant-rm-truncated-${item.path_hash}`}
                        >
                          <ShieldAlert size={11} aria-hidden="true" />
                          <span>
                            占用检查未完整完成（达到 {item.lock_check.max_files_limit}{" "}
                            文件 / 深度 {item.lock_check.max_depth_limit}{" "}
                            截断上限，请执行前手动确认关闭相关 IDE/构建进程）
                          </span>
                        </span>
                      )}

                      {isRmIncompleteOther && (
                        <span
                          className="dormant-diag-chip is-warn"
                          data-testid={`dormant-rm-incomplete-${item.path_hash}`}
                        >
                          <ShieldAlert size={11} aria-hidden="true" />
                          <span>
                            占用检查未完整完成
                            {item.lock_check.note
                              ? `（${item.lock_check.note}）`
                              : "，请手动确认无进程锁定"}
                          </span>
                        </span>
                      )}

                      {item.hardlinks.has_shared_hardlinks && (
                        <span
                          className="dormant-diag-chip is-warn"
                          data-testid={`dormant-hardlink-warning-${item.path_hash}`}
                        >
                          <Link2 size={11} aria-hidden="true" />
                          <span>
                            含硬链接共享文件（如 pnpm store，共{" "}
                            {formatCount(item.hardlinks.shared_hardlink_file_count)}{" "}
                            项
                            {item.hardlinks.primary_shared_allocated_bytes > 0
                              ? ` · 约 ${formatBytes(item.hardlinks.primary_shared_allocated_bytes)} 共享`
                              : ""}
                            ），仅在全部引用移除后才彻底释放物理块
                          </span>
                        </span>
                      )}

                      {item.activity.degrade_reasons.length > 0 && (
                        <span
                          className="dormant-diag-chip is-warn"
                          data-testid={`dormant-degrade-${item.path_hash}`}
                        >
                          <AlertTriangle size={11} aria-hidden="true" />
                          <span>
                            活跃度降级：{degradeTitle}（已取消默认勾选）
                          </span>
                        </span>
                      )}
                    </div>
                  </div>

                  <div className="dormant-col-size">
                    <strong className="mono dormant-size-val">
                      {formatBytes(item.allocated_bytes)}
                    </strong>
                    <span className="dormant-size-sub mono">
                      {formatCount(item.file_count)} 文件 · 仅隔离区
                    </span>
                  </div>

                  <div className="dormant-col-actions">
                    {onOpenInExplorer && onCopyPath && (
                      <RowQuickActions
                        fullPath={item.artifact_path}
                        displayName={`${item.project_name}/${item.artifact_name}`}
                        onOpenInExplorer={onOpenInExplorer}
                        onCopyPath={onCopyPath}
                      />
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      <DormantQuarantinePlanModal
        open={planModalOpen}
        volume={volume}
        artifactPaths={selectedArtifactPaths}
        minDormantDays={minDormantDays}
        ecosystems={selectedEcosystems}
        includeUnknownActivity={includeUnknownActivity}
        initialQuarantinePolicy={quarantinePolicy}
        onClose={() => setPlanModalOpen(false)}
        onCompleted={(receipt) => {
          onPlanCompleted?.(receipt);
        }}
      />
    </div>
  );
}
