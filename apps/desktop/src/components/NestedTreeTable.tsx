import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  ChevronDown,
  ChevronRight,
  Cloud,
  File,
  Folder,
  FolderOpen,
  FolderRoot,
  Info,
  Link2,
  Loader2,
  ShieldCheck,
  X,
} from "lucide-react";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  type KeyboardEvent,
  type MouseEvent as ReactMouseEvent,
} from "react";
import {
  formatBytes,
  formatCount,
  formatRuleCategoryLabel,
  formatSignedDelta,
  formatTimestamp,
  ratioPercent,
} from "../services/format";
import { isPathIgnoredBySet } from "../services/rowActions";
import type {
  BatchCleanTargetInput,
  DirectoryProfileDto,
  ExplorerMode,
  ExplorerRowDto,
  PathHashHex,
  RiskState,
} from "../types/ipc";
import type { ContextMenuTarget } from "./ContextActionMenu";
import { RiskBadge } from "./RiskBadge";
import { RowQuickActions } from "./RowQuickActions";

export type TreeSortKey = "primary" | "secondary" | "name" | "risk";
export type SortDirection = "desc" | "asc";

export interface ExpandedDirState {
  items: ExplorerRowDto[];
  totalChildren: number;
  loading: boolean;
  error?: string | null;
}

export interface NodeProfileState {
  loading: boolean;
  data: DirectoryProfileDto | null;
  error?: string | null;
}

interface VisibleTreeEntry {
  kind: "row";
  depth: number;
  row: ExplorerRowDto;
  isExpanded: boolean;
  isLoadingChildren: boolean;
}

interface VisibleLoadMoreEntry {
  kind: "load_more";
  depth: number;
  parentHash: PathHashHex;
  loadedCount: number;
  totalCount: number;
}

interface VisibleExpandErrorEntry {
  kind: "expand_error";
  depth: number;
  parentHash: PathHashHex;
  message: string;
}

type VisibleEntry =
  | VisibleTreeEntry
  | VisibleLoadMoreEntry
  | VisibleExpandErrorEntry;

const RISK_SORT_RANK: Record<RiskState, number> = {
  safe: 1,
  command: 2,
  migrate: 3,
  unknown: 4,
  forbidden: 5,
};

const ORIGIN_LABEL: Record<string, string> = {
  yaml_rule: "Layer 1 · 声明式 YAML 规则",
  structural_fingerprint: "Layer 1 · 通用结构指纹",
  orphan_leftover: "Layer 1 · 卸载表孤儿残留",
  structural_container: "引擎层 · 结构容器",
  system_blacklist: "引擎层 · 系统核心黑名单",
  ntfs_meta: "NTFS 文件系统元文件",
};

function compareRows(
  a: ExplorerRowDto,
  b: ExplorerRowDto,
  mode: ExplorerMode,
  sortKey: TreeSortKey,
  sortDir: SortDirection,
): number {
  const factor = sortDir === "desc" ? -1 : 1;
  let cmp = 0;
  switch (sortKey) {
    case "primary": {
      const av = mode === "diff" ? (a.delta_bytes ?? 0) : a.allocated_bytes;
      const bv = mode === "diff" ? (b.delta_bytes ?? 0) : b.allocated_bytes;
      cmp = av - bv;
      break;
    }
    case "secondary": {
      const av = mode === "diff" ? a.allocated_bytes : (a.delta_bytes ?? 0);
      const bv = mode === "diff" ? b.allocated_bytes : (b.delta_bytes ?? 0);
      cmp = av - bv;
      break;
    }
    case "name": {
      cmp = a.name.toLowerCase().localeCompare(b.name.toLowerCase());
      break;
    }
    case "risk": {
      cmp = RISK_SORT_RANK[a.risk_state] - RISK_SORT_RANK[b.risk_state];
      break;
    }
  }
  if (cmp !== 0) {
    return cmp * factor;
  }
  return a.name.toLowerCase().localeCompare(b.name.toLowerCase());
}

export interface NestedTreeTableProps {
  mode: ExplorerMode;
  isSearchMode: boolean;
  isFlatList?: boolean;
  flatColumnTitle?: string;
  rootItems: ExplorerRowDto[];
  rootTotalChildren: number;
  rootParentHash: PathHashHex;
  parentMetricBytes: number;
  loadingRoot: boolean;
  expandedDirs: Record<PathHashHex, ExpandedDirState>;
  selectedPathHash: PathHashHex | null;
  detailOpen: boolean;
  sortKey: TreeSortKey;
  sortDir: SortDirection;
  profileByHash: Record<PathHashHex, NodeProfileState>;
  onChangeSort: (key: TreeSortKey) => void;
  onToggleExpand: (row: ExplorerRowDto) => void;
  onLoadMore: (parentHash: PathHashHex) => void;
  onSelectRow: (row: ExplorerRowDto, toggleDetail?: boolean) => void;
  onCloseDetail: () => void;
  onDrillDownDir: (row: ExplorerRowDto) => void;
  onRequestProfile: (row: ExplorerRowDto, probeAuthenticode: boolean) => void;
  batchSelectedHashes?: Set<PathHashHex>;
  remediatedPaths?: Set<string>;
  ignoredPathKeys?: ReadonlySet<string>;
  onToggleBatchItem?: (item: BatchCleanTargetInput) => void;
  onToggleSelectAllSafe?: (
    items: BatchCleanTargetInput[],
    nextChecked: boolean,
  ) => void;
  onOpenInExplorer?: (fullPath: string) => void;
  onCopyPath?: (fullPath: string) => void;
  onRowContextMenu?: (
    e: ReactMouseEvent<HTMLElement>,
    target: Omit<ContextMenuTarget, "x" | "y">,
  ) => void;
  useUnifiedDrawer?: boolean;
  flatHasMore?: boolean;
  flatLoadingMore?: boolean;
  flatCappedAt?: number | null;
  onLoadMoreFlat?: () => void;
}

export function NestedTreeTable({
  mode,
  isSearchMode,
  isFlatList,
  flatColumnTitle,
  rootItems,
  rootTotalChildren,
  rootParentHash,
  parentMetricBytes,
  loadingRoot,
  expandedDirs,
  selectedPathHash,
  detailOpen,
  sortKey,
  sortDir,
  profileByHash,
  onChangeSort,
  onToggleExpand,
  onLoadMore,
  onSelectRow,
  onCloseDetail,
  onDrillDownDir,
  onRequestProfile,
  batchSelectedHashes,
  remediatedPaths,
  ignoredPathKeys,
  onToggleBatchItem,
  onToggleSelectAllSafe,
  onOpenInExplorer,
  onCopyPath,
  onRowContextMenu,
  useUnifiedDrawer = true,
  flatHasMore = false,
  flatLoadingMore = false,
  flatCappedAt = null,
  onLoadMoreFlat,
}: NestedTreeTableProps) {
  const effectiveFlat = isFlatList ?? isSearchMode;
  const rowRefs = useRef<Map<PathHashHex, HTMLDivElement>>(new Map());
  const selectAllChkRef = useRef<HTMLInputElement | null>(null);

  const visibleEntries = useMemo<VisibleEntry[]>(() => {
    const out: VisibleEntry[] = [];

    const appendLevel = (
      items: ExplorerRowDto[],
      depth: number,
      parentHash: PathHashHex,
      totalCount: number,
    ) => {
      const sorted = [...items].sort((a, b) =>
        compareRows(a, b, mode, sortKey, sortDir),
      );
      for (const row of sorted) {
        const exp = !effectiveFlat ? expandedDirs[row.path_hash] : undefined;
        const isExpanded = Boolean(exp);
        out.push({
          kind: "row",
          depth,
          row,
          isExpanded,
          isLoadingChildren: Boolean(exp?.loading),
        });
        if (exp && !exp.loading && exp.error) {
          out.push({
            kind: "expand_error",
            depth: depth + 1,
            parentHash: row.path_hash,
            message: exp.error,
          });
        } else if (exp && !exp.loading && exp.items.length > 0) {
          appendLevel(exp.items, depth + 1, row.path_hash, exp.totalChildren);
        }
      }
      if (!effectiveFlat && totalCount > items.length) {
        out.push({
          kind: "load_more",
          depth,
          parentHash,
          loadedCount: items.length,
          totalCount,
        });
      }
    };

    appendLevel(rootItems, 0, rootParentHash, rootTotalChildren);
    return out;
  }, [
    effectiveFlat,
    expandedDirs,
    mode,
    rootItems,
    rootParentHash,
    rootTotalChildren,
    sortDir,
    sortKey,
  ]);

  const visibleRowOrder = useMemo<ExplorerRowDto[]>(
    () =>
      visibleEntries
        .filter((e): e is VisibleTreeEntry => e.kind === "row")
        .map((e) => e.row),
    [visibleEntries],
  );

  const selectableSafeItems = useMemo<BatchCleanTargetInput[]>(() => {
    if (!onToggleBatchItem && !onToggleSelectAllSafe) return [];
    const out: BatchCleanTargetInput[] = [];
    for (const row of visibleRowOrder) {
      const isContainerRow = Boolean(
        row.is_container || row.origin_kind === "structural_container",
      );
      if (isContainerRow || row.risk_state !== "safe") continue;
      if (remediatedPaths?.has(row.full_path.toLowerCase())) continue;
      if (row.is_ignored || isPathIgnoredBySet(row.full_path, ignoredPathKeys)) {
        continue;
      }
      out.push({
        path_hash: row.path_hash,
        full_path: row.full_path,
        identity: row.identity ?? row.name,
        risk_state: row.risk_state,
        allocated_bytes: row.allocated_bytes,
      });
    }
    return out;
  }, [
    ignoredPathKeys,
    onToggleBatchItem,
    onToggleSelectAllSafe,
    remediatedPaths,
    visibleRowOrder,
  ]);

  const selectedSafeCount = useMemo(() => {
    if (!batchSelectedHashes || selectableSafeItems.length === 0) return 0;
    let count = 0;
    for (const item of selectableSafeItems) {
      if (batchSelectedHashes.has(item.path_hash)) count += 1;
    }
    return count;
  }, [batchSelectedHashes, selectableSafeItems]);

  const allSafeSelected =
    selectableSafeItems.length > 0 &&
    selectedSafeCount === selectableSafeItems.length;
  const someSafeSelected =
    selectedSafeCount > 0 && selectedSafeCount < selectableSafeItems.length;

  useEffect(() => {
    if (selectAllChkRef.current) {
      selectAllChkRef.current.indeterminate = someSafeSelected;
    }
  }, [someSafeSelected]);

  const handleHeaderToggleSelectAll = useCallback(() => {
    if (selectableSafeItems.length === 0) return;
    const nextChecked = !allSafeSelected;
    if (onToggleSelectAllSafe) {
      onToggleSelectAllSafe(selectableSafeItems, nextChecked);
      return;
    }
    if (!onToggleBatchItem) return;
    for (const item of selectableSafeItems) {
      const isChecked = Boolean(batchSelectedHashes?.has(item.path_hash));
      if (nextChecked && !isChecked) {
        onToggleBatchItem(item);
      } else if (!nextChecked && isChecked) {
        onToggleBatchItem(item);
      }
    }
  }, [
    allSafeSelected,
    batchSelectedHashes,
    onToggleBatchItem,
    onToggleSelectAllSafe,
    selectableSafeItems,
  ]);

  const maxVisibleMetric = useMemo(() => {
    let maxVal = parentMetricBytes > 0 ? parentMetricBytes : 0;
    for (const row of rootItems) {
      const val =
        mode === "diff"
          ? Math.abs(row.delta_bytes ?? 0)
          : row.allocated_bytes;
      if (val > maxVal) maxVal = val;
    }
    return Math.max(maxVal, 1);
  }, [mode, parentMetricBytes, rootItems]);

  const handleRowKeyDown = useCallback(
    (
      event: KeyboardEvent<HTMLDivElement>,
      entry: VisibleTreeEntry,
      rowIndex: number,
    ) => {
      // REV-R1-060: Never hijack Space/Enter/Arrow keys originating from nested interactive
      // controls (batch checkbox, expand twist button, drill-down button, action button).
      if (event.target !== event.currentTarget) {
        if (event.key === "Escape" && detailOpen) {
          event.preventDefault();
          onCloseDetail();
        }
        return;
      }

      if (event.key === "ArrowDown") {
        event.preventDefault();
        const next = visibleRowOrder[rowIndex + 1];
        if (next) {
          rowRefs.current.get(next.path_hash)?.focus();
          onSelectRow(next, false);
        }
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        const prev = visibleRowOrder[rowIndex - 1];
        if (prev) {
          rowRefs.current.get(prev.path_hash)?.focus();
          onSelectRow(prev, false);
        }
      } else if (event.key === "ArrowRight") {
        if (!effectiveFlat && entry.row.is_dir && entry.row.has_children && !entry.isExpanded) {
          event.preventDefault();
          onToggleExpand(entry.row);
        }
      } else if (event.key === "ArrowLeft") {
        if (!effectiveFlat && entry.row.is_dir && entry.isExpanded) {
          event.preventDefault();
          onToggleExpand(entry.row);
        }
      } else if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        onSelectRow(entry.row, true);
      } else if (event.key === "Escape") {
        if (detailOpen) {
          event.preventDefault();
          onCloseDetail();
        }
      }
    },
    [
      detailOpen,
      effectiveFlat,
      onCloseDetail,
      onSelectRow,
      onToggleExpand,
      visibleRowOrder,
    ],
  );

  const renderSortIcon = (key: TreeSortKey) => {
    if (sortKey !== key) {
      return <ArrowUpDown size={11} aria-hidden="true" className="sort-idle" />;
    }
    return sortDir === "desc" ? (
      <ArrowDown size={11} aria-hidden="true" />
    ) : (
      <ArrowUp size={11} aria-hidden="true" />
    );
  };

  let rowRenderIdx = -1;

  return (
    <div
      className="tree-wrap"
      role="treegrid"
      aria-label={
        effectiveFlat
          ? (flatColumnTitle ?? "路径检索结果")
          : "存量与快照 Diff 嵌套目录树"
      }
      data-testid="nested-tree-table"
    >
      <div className="tree-head" role="row">
        <div
          role="columnheader"
          className="tree-chk-cell"
          aria-label="批量可直清勾选"
        >
          {selectableSafeItems.length > 0 && (
            <input
              ref={selectAllChkRef}
              type="checkbox"
              className="row-chk"
              checked={allSafeSelected}
              aria-label={
                allSafeSelected
                  ? "取消全选当前列表可直清项"
                  : `全选当前列表 ${selectableSafeItems.length} 项可直清缓存`
              }
              title={
                allSafeSelected
                  ? "取消全选当前列表可直清项"
                  : `全选当前可见的 ${selectableSafeItems.length} 项可直清缓存`
              }
              data-testid="tree-batch-select-all"
              onChange={handleHeaderToggleSelectAll}
            />
          )}
        </div>
        <div role="columnheader" aria-sort={sortKey === "name" ? (sortDir === "desc" ? "descending" : "ascending") : "none"}>
          <button
            type="button"
            className="tree-sort-btn"
            onClick={() => onChangeSort("name")}
          >
            <span>
              {effectiveFlat
                ? (flatColumnTitle ?? "匹配路径与目录")
                : "嵌套目录树（按父节点懒加载）"}
            </span>
            {renderSortIcon("name")}
          </button>
        </div>
        <div role="columnheader" className="tree-head-identity">语义身份</div>
        <div role="columnheader" aria-sort={sortKey === "risk" ? (sortDir === "desc" ? "descending" : "ascending") : "none"}>
          <button
            type="button"
            className="tree-sort-btn"
            onClick={() => onChangeSort("risk")}
          >
            <span>风险定级</span>
            {renderSortIcon("risk")}
          </button>
        </div>
        <div role="columnheader" aria-sort={sortKey === "primary" ? (sortDir === "desc" ? "descending" : "ascending") : "none"}>
          <button
            type="button"
            className="tree-sort-btn"
            onClick={() => onChangeSort("primary")}
            data-testid="sort-primary-col"
          >
            <span>{mode === "diff" ? "较基准净增 Δ" : "物理实占"}</span>
            {renderSortIcon("primary")}
          </button>
        </div>
        <div role="columnheader" aria-sort={sortKey === "secondary" ? (sortDir === "desc" ? "descending" : "ascending") : "none"}>
          <button
            type="button"
            className="tree-sort-btn"
            onClick={() => onChangeSort("secondary")}
          >
            <span>{mode === "diff" ? "当前总占" : "较基准 Δ"}</span>
            {renderSortIcon("secondary")}
          </button>
        </div>
        <div role="columnheader" className="tree-col-right">
          操作
        </div>
      </div>

      {loadingRoot && rootItems.length === 0 ? (
        <div className="empty-state" aria-busy="true">
          <Loader2 size={14} className="spin" aria-hidden="true" />{" "}
          正在加载目录树节点…
        </div>
      ) : visibleEntries.length === 0 ? (
        <div className="empty-state" data-testid="tree-empty-state">
          {isSearchMode
            ? "未检索到符合当前关键词与风险筛选条件的目录或文件。"
            : mode === "diff"
              ? "较所选基准快照暂无超过阈值的空间变化节点。"
              : "当前筛选条件下没有匹配的目录或文件。"}
        </div>
      ) : (
        <div className="tree-body">
          {visibleEntries.map((entry) => {
            if (entry.kind === "expand_error") {
              return (
                <div
                  key={`err-${entry.parentHash}`}
                  className="tree-load-more-row"
                  style={{
                    paddingLeft: `${entry.depth * 18 + 26}px`,
                    color: "var(--red)",
                  }}
                  role="alert"
                >
                  展开子目录失败：{entry.message}
                </div>
              );
            }

            if (entry.kind === "load_more") {
              return (
                <div
                  key={`more-${entry.parentHash}`}
                  className="tree-load-more-row"
                  style={{ paddingLeft: `${entry.depth * 18 + 26}px` }}
                >
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => onLoadMore(entry.parentHash)}
                  >
                    加载更多（已显示 {entry.loadedCount} / {entry.totalCount} 项）
                  </button>
                </div>
              );
            }

            rowRenderIdx += 1;
            const currentRowIndex = rowRenderIdx;
            const { row, depth, isExpanded, isLoadingChildren } = entry;
            const isSelected = selectedPathHash === row.path_hash;
            const showDetailCard = !useUnifiedDrawer && isSelected && detailOpen;
            const profileState = profileByHash[row.path_hash];
            const isDone = Boolean(
              remediatedPaths?.has(row.full_path.toLowerCase()),
            );
            const isIgnored = Boolean(
              row.is_ignored ||
                isPathIgnoredBySet(row.full_path, ignoredPathKeys),
            );
            const isContainerRow = Boolean(
              row.is_container || row.origin_kind === "structural_container",
            );
            const canBatch =
              Boolean(onToggleBatchItem) &&
              !isContainerRow &&
              row.risk_state === "safe" &&
              !isDone &&
              !isIgnored;
            const isChecked = Boolean(batchSelectedHashes?.has(row.path_hash));
            const rowActionLabel = isContainerRow
              ? isExpanded
                ? "下钻"
                : "展开"
              : row.risk_state === "unknown"
                ? "鉴定"
                : row.risk_state === "forbidden"
                  ? "查看"
                  : "治理";

            const primaryMetric =
              mode === "diff"
                ? Math.abs(row.delta_bytes ?? 0)
                : row.allocated_bytes;
            const barWidth = Math.max(
              primaryMetric > 0 ? 3 : 0,
              ratioPercent(primaryMetric, maxVisibleMetric),
            );
            const deltaVal = row.delta_bytes ?? null;
            const deltaClass =
              deltaVal === null || deltaVal === 0
                ? "delta-inline-flat"
                : deltaVal > 0
                  ? "delta-inline-up"
                  : "delta-inline-down";

            return (
              <div key={`${row.path_hash}-${depth}`} className="tree-row-group">
                <div
                  ref={(el) => {
                    if (el) {
                      rowRefs.current.set(row.path_hash, el);
                    } else {
                      rowRefs.current.delete(row.path_hash);
                    }
                  }}
                  role="row"
                  tabIndex={0}
                  aria-level={depth + 1}
                  aria-expanded={
                    !effectiveFlat && row.is_dir && row.has_children
                      ? isExpanded
                      : undefined
                  }
                  aria-selected={isSelected}
                  className={`tree-row ${isSelected ? "selected" : ""} ${isIgnored ? "is-ignored" : ""}`}
                  data-testid="explorer-tree-row"
                  data-path-hash={row.path_hash}
                  onClick={() => onSelectRow(row, true)}
                  onKeyDown={(e) => handleRowKeyDown(e, entry, currentRowIndex)}
                  onContextMenu={(e) => {
                    if (!onRowContextMenu) return;
                    onRowContextMenu(e, {
                      fullPath: row.full_path,
                      displayName: row.identity ?? row.name,
                      isIgnored,
                      canInspect: true,
                      onInspect: () => onSelectRow(row, true),
                    });
                  }}
                >
                  <div className="tree-chk-cell">
                    {canBatch && onToggleBatchItem ? (
                      <input
                        type="checkbox"
                        className="row-chk"
                        checked={isChecked}
                        aria-label={`勾选批量清理 ${row.identity ?? row.name}`}
                        data-testid={`tree-batch-chk-${row.path_hash}`}
                        onClick={(e) => e.stopPropagation()}
                        onChange={() =>
                          onToggleBatchItem({
                            path_hash: row.path_hash,
                            full_path: row.full_path,
                            identity: row.identity ?? row.name,
                            risk_state: row.risk_state,
                            allocated_bytes: row.allocated_bytes,
                          })
                        }
                      />
                    ) : null}
                  </div>
                  <div
                    className="tree-name-cell"
                    style={{
                      paddingLeft: `${effectiveFlat ? 0 : depth * 18}px`,
                    }}
                  >
                    {!effectiveFlat && row.is_dir && row.has_children ? (
                      <button
                        type="button"
                        className="tree-twist-btn"
                        aria-label={`${isExpanded ? "收起" : "展开"} ${row.name}`}
                        data-testid={`twist-${row.path_hash}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          onToggleExpand(row);
                        }}
                      >
                        {isLoadingChildren ? (
                          <Loader2 size={12} className="spin" aria-hidden="true" />
                        ) : isExpanded ? (
                          <ChevronDown size={13} aria-hidden="true" />
                        ) : (
                          <ChevronRight size={13} aria-hidden="true" />
                        )}
                      </button>
                    ) : !effectiveFlat ? (
                      <span className="tree-twist-spacer" aria-hidden="true" />
                    ) : null}

                    <span className="tree-node-icon" aria-hidden="true">
                      {row.is_dir ? (
                        isExpanded ? (
                          <FolderOpen size={14} color="var(--accent)" />
                        ) : (
                          <Folder size={14} color="var(--text-2)" />
                        )
                      ) : (
                        <File size={13} color="var(--text-3)" />
                      )}
                    </span>

                    <div className="tree-name-stack">
                      <span
                        className="tree-path-text mono truncate"
                        title={row.full_path}
                      >
                        {effectiveFlat ? row.full_path : row.name}
                      </span>
                      {(row.identity || row.attributed_software) && (
                        <span
                          className="tree-inline-identity truncate"
                          title={
                            row.identity
                              ? row.attributed_software
                                ? `${row.identity} · 归属：${row.attributed_software.display_name}`
                                : row.identity
                              : `归属：${row.attributed_software?.display_name ?? ""}`
                          }
                        >
                          {row.identity ??
                            `归属：${row.attributed_software?.display_name ?? ""}`}
                          {row.category
                            ? ` · ${formatRuleCategoryLabel(row.category)}`
                            : ""}
                        </span>
                      )}
                      {(row.is_reparse_point ||
                        row.is_cloud_placeholder ||
                        row.is_meta ||
                        isIgnored) && (
                        <span className="tree-flag-row">
                          {isIgnored && (
                            <span
                              className="tiny-tag ignored-tag"
                              data-testid={`ignored-badge-${row.path_hash}`}
                            >
                              已忽略
                            </span>
                          )}
                          {row.is_reparse_point && (
                            <span className="tiny-tag" title="NTFS 重解析点 / Junction">
                              <Link2 size={10} aria-hidden="true" />
                              重解析点
                            </span>
                          )}
                          {row.is_cloud_placeholder && (
                            <span className="tiny-tag" title="OneDrive 云端占位，物理占用记 0">
                              <Cloud size={10} aria-hidden="true" />
                              云端占位
                            </span>
                          )}
                          {row.is_meta && (
                            <span className="tiny-tag" title="NTFS 系统元数据文件">
                              元文件
                            </span>
                          )}
                        </span>
                      )}
                    </div>
                  </div>

                  <div
                    className="tree-identity-cell"
                    title={
                      row.attributed_software
                        ? `${row.identity ?? "未命中规则目录"} · 归属：${row.attributed_software.display_name}${row.attributed_software.publisher ? `（${row.attributed_software.publisher}）` : ""} · ${row.attributed_software.reason}`
                        : (row.identity ?? (row.is_dir ? "普通目录" : "文件"))
                    }
                  >
                    <div className="tree-identity-stack">
                      {row.identity ? (
                        <span className="truncate">{row.identity}</span>
                      ) : row.attributed_software ? (
                        <span
                          className="meta-chip software-attr-chip truncate"
                          data-testid="tree-attributed-software"
                          title={`已安装软件归属：${row.attributed_software.display_name}${row.attributed_software.publisher ? `（${row.attributed_software.publisher}）` : ""} · ${row.attributed_software.reason}`}
                        >
                          归属：{row.attributed_software.display_name}
                        </span>
                      ) : (
                        <span className="muted-cell truncate">
                          {row.is_dir ? "未命中规则目录" : "文件"}
                        </span>
                      )}
                      {row.identity && row.attributed_software && (
                        <span
                          className="meta-chip software-attr-chip truncate"
                          data-testid="tree-attributed-software"
                          title={`已安装软件归属：${row.attributed_software.display_name}${row.attributed_software.publisher ? `（${row.attributed_software.publisher}）` : ""} · ${row.attributed_software.reason}`}
                        >
                          归属：{row.attributed_software.display_name}
                        </span>
                      )}
                      {row.category && (
                        <span
                          className="tiny-tag category-tag"
                          data-testid="tree-category-chip"
                        >
                          {formatRuleCategoryLabel(row.category)}
                        </span>
                      )}
                    </div>
                  </div>

                  <div className="tree-risk-cell">
                    <RiskBadge
                      state={row.risk_state}
                      isContainer={isContainerRow}
                    />
                    {isContainerRow && row.subtree_summary && (
                      <div className="tree-container-hints mono">
                        {row.subtree_summary.safe_bytes > 0 && (
                          <span
                            className="container-hint-chip safe"
                            title={`内部包含 ${row.subtree_summary.safe_count} 项可直清缓存，合计 ${formatBytes(row.subtree_summary.safe_bytes)}`}
                          >
                            可清 {formatBytes(row.subtree_summary.safe_bytes)}
                          </span>
                        )}
                        {row.subtree_summary.command_bytes > 0 && (
                          <span
                            className="container-hint-chip command"
                            title={`内部包含 ${row.subtree_summary.command_count} 项专用瘦身目标，合计 ${formatBytes(row.subtree_summary.command_bytes)}`}
                          >
                            瘦身 {formatBytes(row.subtree_summary.command_bytes)}
                          </span>
                        )}
                        {row.subtree_summary.migrate_bytes > 0 && (
                          <span
                            className="container-hint-chip migrate"
                            title={`内部包含 ${row.subtree_summary.migrate_count} 项建议搬家数据，合计 ${formatBytes(row.subtree_summary.migrate_bytes)}`}
                          >
                            可搬 {formatBytes(row.subtree_summary.migrate_bytes)}
                          </span>
                        )}
                      </div>
                    )}
                  </div>

                  <div className="size-bar-wrap">
                    <span
                      className={`mono tree-primary-val ${
                        mode === "diff" ? deltaClass : ""
                      }`}
                    >
                      {mode === "diff"
                        ? deltaVal !== null
                          ? formatSignedDelta(deltaVal)
                          : "—"
                        : formatBytes(row.allocated_bytes)}
                    </span>
                    <div className="mini-bar" aria-hidden="true">
                      <div
                        className={`mini-bar-fill ${
                          mode === "diff"
                            ? deltaVal !== null && deltaVal < 0
                              ? "fill-safe"
                              : "fill-forbidden"
                            : isContainerRow
                              ? "fill-container"
                              : `fill-${row.risk_state}`
                        }`}
                        style={{ width: `${barWidth.toFixed(1)}%` }}
                      />
                    </div>
                  </div>

                  <div className="mono tree-secondary-cell">
                    {mode === "diff" ? (
                      formatBytes(row.allocated_bytes)
                    ) : deltaVal !== null && deltaVal !== 0 ? (
                      <span className={deltaClass}>
                        {formatSignedDelta(deltaVal)}
                      </span>
                    ) : (
                      <span className="muted-cell">—</span>
                    )}
                  </div>

                  <div className="tree-col-right tree-row-actions">
                    {onOpenInExplorer && onCopyPath && (
                      <RowQuickActions
                        fullPath={row.full_path}
                        displayName={row.identity ?? row.name}
                        onOpenInExplorer={onOpenInExplorer}
                        onCopyPath={onCopyPath}
                      />
                    )}
                    {row.is_dir && (
                      <button
                        type="button"
                        className="icon-btn"
                        title="下钻并将此目录设为 Treemap 与目录树根"
                        aria-label={`下钻目录 ${row.name}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          onDrillDownDir(row);
                        }}
                      >
                        <FolderRoot size={13} aria-hidden="true" />
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={(e) => {
                        e.stopPropagation();
                        if (isContainerRow && !effectiveFlat) {
                          if (isExpanded) {
                            onDrillDownDir(row);
                          } else {
                            onToggleExpand(row);
                          }
                        } else {
                          onSelectRow(row, true);
                        }
                      }}
                    >
                      {useUnifiedDrawer
                        ? isDone
                          ? "已治理"
                          : rowActionLabel
                        : showDetailCard
                          ? "收起"
                          : "详情"}
                    </button>
                  </div>
                </div>

                {showDetailCard && (
                  <div
                    className="node-detail-card"
                    data-testid="node-detail-card"
                    role="region"
                    aria-label={`${row.name} 详情与本地结构画像`}
                  >
                    <div className="node-detail-head">
                      <div className="node-detail-title-group">
                        <span className="node-detail-title">
                          {row.identity ?? row.name}
                        </span>
                        <RiskBadge state={row.risk_state} />
                        {row.category && (
                          <span className="meta-chip">
                            {formatRuleCategoryLabel(row.category)}
                          </span>
                        )}
                        {row.origin_kind && (
                          <span className="meta-chip">
                            {ORIGIN_LABEL[row.origin_kind] ?? row.origin_kind}
                          </span>
                        )}
                        {row.attributed_software && (
                          <span className="meta-chip software-attr-chip">
                            归属：{row.attributed_software.display_name}
                          </span>
                        )}
                      </div>
                      <button
                        type="button"
                        className="icon-btn"
                        aria-label="关闭节点详情"
                        onClick={onCloseDetail}
                      >
                        <X size={13} aria-hidden="true" />
                      </button>
                    </div>

                    <div className="node-detail-path path-break" data-testid="detail-full-path">
                      {row.full_path}
                    </div>

                    <div className="node-detail-grid">
                      <div className="detail-panel">
                        <div className="detail-panel-title">
                          <Info size={13} aria-hidden="true" />
                          <span>语义解释与治理边界（Layer 1）</span>
                        </div>
                        <div className="detail-kv-row mono">
                          <span>物理实占：{formatBytes(row.allocated_bytes)}</span>
                          <span>逻辑大小：{formatBytes(row.logical_bytes)}</span>
                          {row.is_dir && (
                            <span>
                              包含：{formatCount(row.file_count)} 文件 /{" "}
                              {formatCount(row.dir_count)} 目录
                            </span>
                          )}
                          {row.delta_bytes != null && (
                            <span className={deltaClass}>
                              较基准 Δ：{formatSignedDelta(row.delta_bytes)}
                            </span>
                          )}
                        </div>
                        <p className="detail-text">
                          {row.explain_summary ??
                            "尚未命中内置离线规则或结构指纹；请参考右侧本地目录成分分析判断用途，或复制脱敏诊断摘要 / 调用 diskpulse-cli inspect 交给外部 AI Agent 分析。"}
                        </p>
                        {row.explain_impact && (
                          <p className="detail-impact">
                            影响评估：{row.explain_impact}
                          </p>
                        )}
                        {row.action_labels.length > 0 && (
                          <div className="detail-actions-preview">
                            <span className="detail-muted">推荐处置动作：</span>
                            {row.action_labels.map((lbl) => (
                              <span key={lbl} className="meta-chip">
                                {lbl}
                              </span>
                            ))}
                          </div>
                        )}
                      </div>

                      {row.is_dir && (
                        <div
                          className="detail-panel"
                          data-testid="directory-profile-panel"
                        >
                          <div className="detail-panel-head">
                            <div
                              className="detail-panel-title"
                              title="纯本地元数据统计 · 绝不读取任何文件内容（Layer 2）"
                            >
                              <ShieldCheck
                                size={13}
                                aria-hidden="true"
                                color="var(--green)"
                              />
                              <span>本地目录成分分析</span>
                            </div>
                            <span
                              className="meta-chip privacy-chip"
                              data-testid="profile-privacy-badge"
                              title="纯本地元数据统计 · 绝不读取任何文件内容"
                            >
                              零文件内容读取
                            </span>
                          </div>

                          {profileState?.loading ? (
                            <div className="empty-inline">
                              <Loader2 size={13} className="spin" aria-hidden="true" />
                              <span>正在从内存树聚合扩展名分布与离线签名…</span>
                            </div>
                          ) : profileState?.error ? (
                            <div className="detail-error">
                              <span>画像获取失败：{profileState.error}</span>
                              <button
                                type="button"
                                className="btn btn-sm"
                                onClick={() => onRequestProfile(row, true)}
                              >
                                重试
                              </button>
                            </div>
                          ) : profileState?.data ? (
                            <div className="profile-content">
                              <div className="profile-exts">
                                {profileState.data.extensions_top.length > 0 ? (
                                  profileState.data.extensions_top.map((ext) => (
                                    <div key={ext.extension} className="ext-row">
                                      <span className="mono ext-label">
                                        {ext.label}
                                      </span>
                                      <div className="mini-bar ext-bar">
                                        <div
                                          className="mini-bar-fill fill-accent"
                                          style={{
                                            width: `${Math.min(
                                              100,
                                              ext.share_bps / 100,
                                            ).toFixed(1)}%`,
                                          }}
                                        />
                                      </div>
                                      <span className="mono ext-bytes">
                                        {formatBytes(ext.bytes)}
                                      </span>
                                    </div>
                                  ))
                                ) : (
                                  <span className="detail-muted">
                                    该目录下暂无可统计的物理文件扩展名。
                                  </span>
                                )}
                              </div>

                              <div className="profile-meta mono">
                                <span>
                                  最近修改：
                                  {profileState.data.last_modified_days_ago != null
                                    ? `${profileState.data.last_modified_days_ago} 天前`
                                    : formatTimestamp(
                                        profileState.data.latest_modified_ms,
                                      )}
                                </span>
                                <span>
                                  关联签名：{profileState.data.signer_summary}
                                </span>
                                <span>
                                  文件内容读取：
                                  {profileState.data.file_contents_read
                                    ? "是"
                                    : "否"}
                                </span>
                              </div>

                              {profileState.data.associated_executable && (
                                <div
                                  className="profile-exe mono truncate"
                                  title={profileState.data.associated_executable}
                                >
                                  关联可执行文件：
                                  {profileState.data.associated_executable}
                                </div>
                              )}

                              {profileState.data.depth2_subdirs.length > 0 && (
                                <div className="profile-subdirs">
                                  <span className="detail-muted">代表子目录：</span>
                                  {profileState.data.depth2_subdirs
                                    .slice(0, 6)
                                    .map((sub) => (
                                      <span key={sub} className="meta-chip mono">
                                        {sub}
                                      </span>
                                    ))}
                                </div>
                              )}
                            </div>
                          ) : (
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => onRequestProfile(row, true)}
                            >
                              计算本地结构画像
                            </button>
                          )}
                        </div>
                      )}
                    </div>
                  </div>
                )}
              </div>
            );
          })}
          {effectiveFlat && flatHasMore && onLoadMoreFlat && (
            <div className="tree-load-more-row flat-load-more-row">
              <button
                type="button"
                className="btn btn-sm"
                disabled={flatLoadingMore}
                onClick={onLoadMoreFlat}
                data-testid="btn-flat-load-more"
              >
                {flatLoadingMore ? (
                  <>
                    <Loader2 size={12} className="spin" aria-hidden="true" />
                    <span>正在加载更多…</span>
                  </>
                ) : (
                  <span>
                    加载更多（已显示 {rootItems.length} / {rootTotalChildren}{" "}
                    项）
                  </span>
                )}
              </button>
            </div>
          )}
          {effectiveFlat &&
            !flatHasMore &&
            flatCappedAt != null &&
            rootTotalChildren > flatCappedAt && (
              <div
                className="tree-load-more-row flat-cap-hint-row"
                data-testid="flat-search-cap-hint"
              >
                <span>
                  已展示前 {flatCappedAt.toLocaleString("en-US")}{" "}
                  项，建议输入更具体的路径或关键词缩小范围
                </span>
              </div>
            )}
        </div>
      )}
    </div>
  );
}
