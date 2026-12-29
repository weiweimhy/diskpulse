import {
  AlertTriangle,
  Copy,
  FileCheck2,
  FolderSearch,
  Info,
  Link2,
  Loader2,
  Lock,
  Play,
  RotateCcw,
  ShieldCheck,
  Square,
  X,
} from "lucide-react";
import {
  useMemo,
  useState,
  type MouseEvent as ReactMouseEvent,
} from "react";
import { formatBytes, formatCount, formatTimestamp } from "../services/format";
import { isPathIgnoredBySet } from "../services/rowActions";
import type {
  DuplicateDiscoveryReportDto,
  DuplicateGroupDto,
  DuplicateRetentionPolicy,
  InspectorPlanLaunchRef,
  OperationProgressEventDto,
  QuarantineModePolicy,
} from "../types/ipc";
import type { ContextMenuTarget } from "./ContextActionMenu";
import { RowQuickActions } from "./RowQuickActions";

export const DUPLICATE_MIN_SIZE_PRESETS: ReadonlyArray<{
  bytes: number;
  label: string;
}> = [
  { bytes: 64 * 1024, label: "64 KB" },
  { bytes: 1024 * 1024, label: "1 MB" },
  { bytes: 10 * 1024 * 1024, label: "10 MB" },
  { bytes: 50 * 1024 * 1024, label: "50 MB" },
  { bytes: 100 * 1024 * 1024, label: "100 MB" },
  { bytes: 500 * 1024 * 1024, label: "500 MB" },
];

export const DUPLICATE_RETENTION_POLICY_OPTIONS: ReadonlyArray<{
  value: DuplicateRetentionPolicy;
  label: string;
  desc: string;
}> = [
  {
    value: "keep_oldest",
    label: "保留最早（默认）",
    desc: "优先锁定修改时间最早的副本为主本，同时间优先路径更短且非下载目录",
  },
  {
    value: "keep_newest",
    label: "保留最新",
    desc: "优先锁定修改时间最新的副本为主本",
  },
  {
    value: "keep_shortest_path",
    label: "路径最短优先",
    desc: "优先锁定目录层级最浅、路径最短的副本为主本",
  },
  {
    value: "keep_outside_downloads",
    label: "非下载目录优先",
    desc: "优先保留结构化目录内副本，清理 Downloads / Temp 内的重复文件",
  },
  {
    value: "manual",
    label: "手动勾选（不预选）",
    desc: "默认不预选任何副本，由您手动勾选待隔离文件（仍强制每组保留主本）",
  },
];

export interface DuplicatesViewProps {
  volume: string;
  data: DuplicateDiscoveryReportDto | null;
  loading: boolean;
  cancelling?: boolean;
  progress?: OperationProgressEventDto | null;
  scopePath: string;
  minFileBytes: number;
  retentionPolicy: DuplicateRetentionPolicy;
  query: string;
  quarantinePolicy: QuarantineModePolicy;
  ignoredPathKeys?: ReadonlySet<string>;
  onRunDiscovery: () => void;
  onCancelDiscovery?: () => void;
  onResetFilters: () => void;
  onOpenPlanLaunch?: (launch: InspectorPlanLaunchRef) => void;
  onOpenInExplorer?: (fullPath: string) => void;
  onCopyPath?: (fullPath: string) => void;
  onRowContextMenu?: (
    e: ReactMouseEvent<HTMLElement>,
    target: Omit<ContextMenuTarget, "x" | "y">,
  ) => void;
  onNotice?: (tone: "info" | "danger", message: string) => void;
}

function buildInitialGroupState(
  data: DuplicateDiscoveryReportDto | null,
  ignoredPathKeys?: ReadonlySet<string>,
): {
  primaryByGroup: Record<string, string>;
  selectedPaths: Set<string>;
} {
  const primaryByGroup: Record<string, string> = {};
  const selectedPaths = new Set<string>();
  if (!data) return { primaryByGroup, selectedPaths };

  for (const group of data.groups) {
    const primary =
      group.members.find((m) => m.is_primary) ?? group.members[0];
    if (primary) {
      primaryByGroup[group.group_id] = primary.normalized_path;
    }
    for (const member of group.members) {
      if (
        member.selected_for_quarantine &&
        member.normalized_path !== primary?.normalized_path &&
        !isPathIgnoredBySet(member.path, ignoredPathKeys)
      ) {
        selectedPaths.add(member.path);
      }
    }
  }
  return { primaryByGroup, selectedPaths };
}

export function DuplicatesView({
  volume,
  data,
  loading,
  cancelling = false,
  progress = null,
  scopePath,
  minFileBytes,
  retentionPolicy,
  query,
  quarantinePolicy,
  ignoredPathKeys,
  onRunDiscovery,
  onCancelDiscovery,
  onResetFilters,
  onOpenPlanLaunch,
  onOpenInExplorer,
  onCopyPath,
  onRowContextMenu,
  onNotice,
}: DuplicatesViewProps) {
  const [syncKey, setSyncKey] = useState<{
    data: DuplicateDiscoveryReportDto | null;
    ignoredPathKeys: ReadonlySet<string> | undefined;
  }>({ data, ignoredPathKeys });

  const initialState = useMemo(
    () => buildInitialGroupState(data, ignoredPathKeys),
    [data, ignoredPathKeys],
  );
  const [primaryByGroup, setPrimaryByGroup] = useState<Record<string, string>>(
    () => initialState.primaryByGroup,
  );
  const [selectedPaths, setSelectedPaths] = useState<Set<string>>(
    () => initialState.selectedPaths,
  );

  if (
    syncKey.data !== data ||
    syncKey.ignoredPathKeys !== ignoredPathKeys
  ) {
    setSyncKey({ data, ignoredPathKeys });
    setPrimaryByGroup(initialState.primaryByGroup);
    setSelectedPaths(initialState.selectedPaths);
  }

  const visibleGroups = useMemo(() => {
    const groups = data?.groups ?? [];
    const q = query.trim().toLowerCase();
    if (!q) return groups;
    return groups.filter(
      (g) =>
        g.sha256.toLowerCase().includes(q) ||
        g.members.some(
          (m) =>
            m.file_name.toLowerCase().includes(q) ||
            m.path.toLowerCase().includes(q),
        ),
    );
  }, [data?.groups, query]);

  const selectionSummary = useMemo(() => {
    let selectedCount = 0;
    let selectedBytes = 0;
    let affectedGroups = 0;
    const orderedSelectedPaths: string[] = [];

    for (const group of visibleGroups) {
      const lockedPrimaryNorm =
        primaryByGroup[group.group_id] ??
        group.members.find((m) => m.is_primary)?.normalized_path ??
        group.members[0]?.normalized_path ??
        "";
      let groupPicked = 0;
      for (const m of group.members) {
        if (m.normalized_path === lockedPrimaryNorm) continue;
        if (selectedPaths.has(m.path)) {
          selectedCount += 1;
          selectedBytes += m.own_allocated_bytes;
          orderedSelectedPaths.push(m.path);
          groupPicked += 1;
        }
      }
      if (groupPicked > 0) {
        affectedGroups += 1;
      }
    }
    return {
      selectedCount,
      selectedBytes,
      affectedGroups,
      orderedSelectedPaths,
    };
  }, [primaryByGroup, selectedPaths, visibleGroups]);

  const handleToggleMember = (
    group: DuplicateGroupDto,
    memberPath: string,
    memberNorm: string,
  ) => {
    const lockedPrimaryNorm =
      primaryByGroup[group.group_id] ??
      group.members.find((m) => m.is_primary)?.normalized_path ??
      group.members[0]?.normalized_path ??
      "";
    if (memberNorm === lockedPrimaryNorm) {
      onNotice?.(
        "danger",
        "该文件是当前组的锁定主本，不可直接勾选隔离；如需调整请先将其他副本设为主本。",
      );
      return;
    }

    setSelectedPaths((prev) => {
      const next = new Set(prev);
      if (next.has(memberPath)) {
        next.delete(memberPath);
        return next;
      }
      // Defense-in-depth UI guard: ensure at least 1 unselected copy always survives in this group.
      const remainingUnselected = group.members.filter(
        (m) => m.path !== memberPath && !next.has(m.path),
      ).length;
      if (remainingUnselected < 1) {
        onNotice?.(
          "danger",
          "每组重复文件必须至少保留 1 份主本，已阻止全选隔离。",
        );
        return prev;
      }
      next.add(memberPath);
      return next;
    });
  };

  const handleSetPrimary = (
    group: DuplicateGroupDto,
    newPrimaryNorm: string,
    newPrimaryPath: string,
  ) => {
    setPrimaryByGroup((prev) => ({
      ...prev,
      [group.group_id]: newPrimaryNorm,
    }));
    // Always unselect the newly locked primary copy.
    setSelectedPaths((prev) => {
      if (!prev.has(newPrimaryPath)) return prev;
      const next = new Set(prev);
      next.delete(newPrimaryPath);
      return next;
    });
  };

  const handleRestorePolicySelection = () => {
    const reset = buildInitialGroupState(data, ignoredPathKeys);
    setPrimaryByGroup(reset.primaryByGroup);
    setSelectedPaths(reset.selectedPaths);
  };

  const handleClearSelection = () => {
    setSelectedPaths(new Set());
  };

  const handleLaunchQuarantinePlan = () => {
    if (!data || selectionSummary.selectedCount === 0) return;
    if (!onOpenPlanLaunch) {
      onNotice?.(
        "info",
        `已选 ${selectionSummary.selectedCount} 份重复副本，请在处置抽屉执行隔离计划`,
      );
      return;
    }
    onOpenPlanLaunch({
      recipe_kind: "duplicate_quarantine",
      volume,
      target_path: null,
      title: `重复文件安全隔离 · ${selectionSummary.affectedGroups} 组保留主本 / ${selectionSummary.selectedCount} 份副本`,
      options: {
        discovery_id: data.discovery_id,
        selected_paths: selectionSummary.orderedSelectedPaths,
        retention_policy: retentionPolicy,
        quarantine_policy: quarantinePolicy,
        protected_primary_groups: selectionSummary.affectedGroups,
        already_hardlinked_skipped: data.stats.already_hardlinked_skipped,
      },
    });
  };

  const hasCustomFilters =
    minFileBytes !== 1024 * 1024 ||
    retentionPolicy !== "keep_oldest" ||
    (scopePath.trim().length > 0 &&
      scopePath.trim().toLowerCase() !== `${volume.toLowerCase()}\\`) ||
    query.trim().length > 0;

  if (loading && !data) {
    return (
      <div
        className="duplicates-loading-state"
        aria-busy="true"
        data-testid="duplicates-loading"
      >
        <Loader2 size={20} className="spin" aria-hidden="true" />
        <div className="duplicates-loading-text">
          <strong>
            正在对 <span className="mono">{scopePath || `${volume}\\`}</span>{" "}
            执行三阶段重复文件发现…
          </strong>
          <span className="detail-muted">
            {progress
              ? `${progress.phase_label}${progress.percent != null ? ` (${progress.percent}%)` : ""}${progress.current_item ? ` · ${progress.current_item}` : ""}`
              : "Stage 1 内存体积分桶（自动排除同 FRN 硬链接与云占位）→ Stage 2 xxh3 局部哈希 → Stage 3 SHA-256 精确校验"}
          </span>
        </div>
        {onCancelDiscovery && (
          <button
            type="button"
            className="btn btn-sm"
            disabled={cancelling}
            onClick={onCancelDiscovery}
            data-testid="btn-cancel-duplicate-discovery"
          >
            <Square size={11} aria-hidden="true" />
            <span>{cancelling ? "正在取消…" : "取消发现"}</span>
          </button>
        )}
      </div>
    );
  }

  return (
    <div className="duplicates-view" data-testid="duplicates-view">
      {/* Honest Summary, Hardlink-Skipped Counter & Guardrails Strip */}
      <div
        className="duplicates-summary-strip"
        data-testid="duplicates-summary-strip"
      >
        <div className="duplicates-summary-left">
          <div className="duplicates-guardrail-line">
            <ShieldCheck size={14} color="var(--green)" aria-hidden="true" />
            <span>
              <strong>每组强制锁定 ≥ 1 份主本</strong> ·{" "}
              <strong>仅走双模式诚实隔离区（7 天可原位恢复）</strong> ·{" "}
              默认绝不自动硬链接合并
            </span>
          </div>

          {data && (
            <div className="duplicates-kpis mono">
              <span>
                范围：<strong>{data.scope_path}</strong>
              </span>
              <span>
                · 重复组：<strong data-testid="duplicates-total-groups">{data.total_groups_found}</strong> 组
                {data.truncated_groups_count > 0 && (
                  <span className="dormant-kpi-warn">
                    （已截断 {data.truncated_groups_count} 组）
                  </span>
                )}
              </span>
              <span title="仅统计非主本冗余副本物理占用，绝不计入保留主本">
                · 可隔离冗余：
                <strong
                  className="val-safe"
                  data-testid="duplicates-wasted-bytes"
                >
                  {formatBytes(data.returned_wasted_physical_bytes)}
                </strong>
              </span>
              <span
                className="duplicates-hardlink-pill"
                data-testid="duplicates-hardlink-skipped"
                title="共享同一 NTFS FRN 的硬链接文件不占双份物理空间，已自动排除绝不误报"
              >
                <Link2 size={11} aria-hidden="true" />
                <span>
                  已硬链接跳过{" "}
                  <strong>{formatCount(data.stats.already_hardlinked_skipped)}</strong>{" "}
                  项
                </span>
              </span>
              {data.stats.skipped_cloud_or_reparse > 0 && (
                <span title="已跳过 OneDrive 云占位与重解析点，绝不触发回源下载">
                  · 跳过云占位/重解析{" "}
                  <strong>{formatCount(data.stats.skipped_cloud_or_reparse)}</strong>
                </span>
              )}
              {(data.stats.skipped_inaccessible > 0 ||
                data.stats.skipped_mutated > 0) && (
                <span className="dormant-kpi-warn">
                  · 不可读/扫描期变更跳过{" "}
                  <strong>
                    {formatCount(
                      data.stats.skipped_inaccessible +
                        data.stats.skipped_mutated,
                    )}
                  </strong>
                </span>
              )}
            </div>
          )}
        </div>

        <div className="duplicates-summary-actions">
          {loading && onCancelDiscovery && (
            <button
              type="button"
              className="btn btn-sm"
              disabled={cancelling}
              onClick={onCancelDiscovery}
              data-testid="btn-cancel-duplicate-discovery"
            >
              <Square size={11} aria-hidden="true" />
              <span>{cancelling ? "正在取消…" : "取消发现"}</span>
            </button>
          )}
          <button
            type="button"
            className="btn btn-sm"
            disabled={!data || visibleGroups.length === 0 || loading}
            onClick={handleRestorePolicySelection}
            data-testid="btn-duplicates-reset-selection"
          >
            <RotateCcw size={12} aria-hidden="true" />
            <span>按策略重置预选</span>
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={selectionSummary.selectedCount === 0 || loading}
            onClick={handleClearSelection}
            data-testid="btn-duplicates-clear-selection"
          >
            <X size={12} aria-hidden="true" />
            <span>清空勾选</span>
          </button>
          <button
            type="button"
            className="btn btn-sm btn-green"
            disabled={selectionSummary.selectedCount === 0 || loading}
            onClick={handleLaunchQuarantinePlan}
            data-testid="btn-duplicates-preview-plan"
          >
            <Play size={12} aria-hidden="true" />
            <span>
              生成隔离计划 ({selectionSummary.selectedCount} 份 ·{" "}
              {formatBytes(selectionSummary.selectedBytes)})
            </span>
          </button>
        </div>
      </div>

      {/* Inline re-scanning banner when refreshing existing results */}
      {loading && data && (
        <div
          className="callout info callout-compact duplicates-inline-progress"
          role="status"
          aria-live="polite"
        >
          <Loader2 size={13} className="spin" aria-hidden="true" />
          <span>
            {progress
              ? `${progress.phase_label}${progress.percent != null ? ` (${progress.percent}%)` : ""}`
              : "正在按新条件重新执行三阶段 SHA-256 重复文件校验…"}
          </span>
        </div>
      )}

      {/* Groups List or Empty State */}
      <div className="duplicates-list-wrap">
        {!data ? (
          <div
            className="software-empty-state"
            data-testid="duplicates-empty-unrun"
          >
            <Copy size={24} className="empty-icon" aria-hidden="true" />
            <div className="empty-title">
              尚未对 {volume}\ 执行重复文件发现
            </div>
            <p className="empty-desc">
              先基于内存树按体积分桶（自动排除同 FRN 硬链接与系统/开发依赖目录），仅对碰撞候选计算局部{" "}
              <code className="mono">xxh3</code> 与精确{" "}
              <code className="mono">SHA-256</code>。
            </p>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={onRunDiscovery}
              data-testid="btn-duplicates-start-empty"
            >
              <FolderSearch size={12} aria-hidden="true" />
              <span>开始发现重复文件</span>
            </button>
          </div>
        ) : visibleGroups.length === 0 ? (
          <div
            className="software-empty-state"
            data-testid="duplicates-empty-state"
          >
            <FileCheck2 size={24} className="empty-icon" aria-hidden="true" />
            <div className="empty-title">
              {hasCustomFilters
                ? "当前筛选条件下未发现匹配重复文件组"
                : `卷 ${volume}\\ 在当前门槛（≥ ${formatBytes(data.effective_min_file_bytes)}）下未发现重复文件`}
            </div>
            <p className="empty-desc">
              已自动排除{" "}
              <strong className="mono">
                {formatCount(data.stats.already_hardlinked_skipped)}
              </strong>{" "}
              项同 FRN 硬链接共享文件与{" "}
              <strong className="mono">
                {formatCount(data.stats.skipped_excluded)}
              </strong>{" "}
              项系统/代码依赖文件。
            </p>
            {hasCustomFilters && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={onResetFilters}
                data-testid="btn-duplicates-reset-filters"
              >
                <RotateCcw size={12} aria-hidden="true" />
                <span>重置筛选条件</span>
              </button>
            )}
          </div>
        ) : (
          visibleGroups.map((group) => {
            const lockedPrimaryNorm =
              primaryByGroup[group.group_id] ??
              group.members.find((m) => m.is_primary)?.normalized_path ??
              group.members[0]?.normalized_path ??
              "";
            const groupSelectedCount = group.members.filter(
              (m) =>
                m.normalized_path !== lockedPrimaryNorm &&
                selectedPaths.has(m.path),
            ).length;

            return (
              <div
                key={group.group_id}
                className="duplicate-group-card"
                data-testid={`duplicate-group-card-${group.group_id}`}
              >
                <div className="duplicate-group-head">
                  <div className="duplicate-group-head-left">
                    <span className="duplicate-group-size mono">
                      单份 {formatBytes(group.logical_bytes)}
                    </span>
                    <span className="meta-chip mono">
                      {group.members.length} 份完全一致
                    </span>
                    <span
                      className="meta-chip is-safe mono"
                      title="仅计入非主本冗余副本，不包含必须保留的主本"
                    >
                      冗余 {formatBytes(group.wasted_physical_bytes)}
                    </span>
                    <span
                      className="meta-chip duplicate-primary-lock-chip"
                      title="每组严格锁定至少 1 份主本；执行隔离前后端还会再次验证主本存活与 SHA-256 一致"
                    >
                      <Lock size={10} aria-hidden="true" />
                      <span>已锁 1 份主本</span>
                    </span>
                  </div>

                  <div className="duplicate-group-head-right">
                    <span
                      className="duplicate-sha-chip mono"
                      title={`SHA-256: ${group.sha256}`}
                    >
                      SHA-256 {group.sha256.slice(0, 12)}…
                    </span>
                    <span className="detail-muted mono">
                      已选隔离 {groupSelectedCount} / {group.members.length - 1}
                    </span>
                  </div>
                </div>

                <div className="duplicate-member-list">
                  {group.members.map((member) => {
                    const isPrimary =
                      member.normalized_path === lockedPrimaryNorm;
                    const isIgnored = isPathIgnoredBySet(
                      member.path,
                      ignoredPathKeys,
                    );
                    const isChecked = !isPrimary && selectedPaths.has(member.path);

                    return (
                      <div
                        key={member.node_id}
                        className={`duplicate-member-row ${
                          isPrimary ? "is-primary" : ""
                        } ${isChecked ? "is-selected" : ""} ${
                          isIgnored ? "is-ignored" : ""
                        }`}
                        data-testid={`duplicate-member-row-${member.node_id}`}
                        onContextMenu={(e) => {
                          if (!onRowContextMenu) return;
                          onRowContextMenu(e, {
                            fullPath: member.path,
                            displayName: member.file_name,
                            isIgnored,
                            canInspect: false,
                          });
                        }}
                      >
                        <div className="duplicate-member-chk">
                          <input
                            type="checkbox"
                            className="row-chk"
                            checked={isChecked}
                            disabled={isPrimary || isIgnored || loading}
                            aria-label={
                              isPrimary
                                ? `${member.file_name}（主本已锁定，不可勾选）`
                                : `勾选隔离重复副本 ${member.file_name}`
                            }
                            onChange={() =>
                              handleToggleMember(
                                group,
                                member.path,
                                member.normalized_path,
                              )
                            }
                            data-testid={`duplicate-member-chk-${member.node_id}`}
                          />
                        </div>

                        <div className="duplicate-member-main">
                          <div className="duplicate-member-top">
                            <span
                              className="duplicate-member-name truncate"
                              title={member.file_name}
                            >
                              {member.file_name}
                            </span>
                            {isPrimary ? (
                              <span
                                className="meta-chip duplicate-primary-badge"
                                data-testid={`duplicate-primary-badge-${member.node_id}`}
                              >
                                <Lock size={10} aria-hidden="true" />
                                <span>主本已锁定</span>
                              </span>
                            ) : (
                              <span className="meta-chip is-quiet">可隔离副本</span>
                            )}
                            {isPrimary && member.retention_reason && (
                              <span className="duplicate-retention-reason">
                                <Info size={11} aria-hidden="true" />
                                <span>{member.retention_reason}</span>
                              </span>
                            )}
                            {isIgnored && (
                              <span className="meta-chip ignored-tag">
                                已忽略
                              </span>
                            )}
                          </div>

                          <div
                            className="duplicate-member-path mono truncate"
                            title={member.path}
                          >
                            {member.path}
                          </div>
                        </div>

                        <div className="duplicate-member-meta mono">
                          <span title="最后修改时间">
                            {formatTimestamp(member.modified_time_ms)}
                          </span>
                          <strong title="物理占用体积">
                            {formatBytes(member.own_allocated_bytes)}
                          </strong>
                        </div>

                        <div className="duplicate-member-actions">
                          {onOpenInExplorer && onCopyPath && (
                            <RowQuickActions
                              fullPath={member.path}
                              displayName={member.file_name}
                              onOpenInExplorer={onOpenInExplorer}
                              onCopyPath={onCopyPath}
                            />
                          )}
                          {!isPrimary && (
                            <button
                              type="button"
                              className="btn btn-sm btn-ghost"
                              disabled={loading}
                              title="将此副本切换为保留主本（原主本将解除锁定）"
                              onClick={() =>
                                handleSetPrimary(
                                  group,
                                  member.normalized_path,
                                  member.path,
                                )
                              }
                              data-testid={`btn-set-duplicate-primary-${member.node_id}`}
                            >
                              <Lock size={11} aria-hidden="true" />
                              <span>设为主本</span>
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            );
          })
        )}
      </div>

      {/* Bottom notice when quarantine is forced same-drive */}
      {data && visibleGroups.length > 0 && quarantinePolicy === "force_same_drive" && (
        <div
          className="callout warn callout-compact duplicates-footer-note"
          role="note"
        >
          <AlertTriangle size={13} aria-hidden="true" />
          <span>
            当前隔离偏好为同盘暂存：移入隔离区后需前往治理页手动清空才会释放 {volume}{" "}
            可用空间。
          </span>
        </div>
      )}
    </div>
  );
}
