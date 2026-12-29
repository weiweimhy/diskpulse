import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  ChevronRight,
  File as FileIcon,
  FileArchive,
  FileCode2,
  FileText,
  Film,
  HardDrive,
  Info,
  Loader2,
  RotateCcw,
} from "lucide-react";
import { useMemo, type KeyboardEvent, type MouseEvent as ReactMouseEvent } from "react";
import {
  formatBytes,
  formatTimestamp,
  ratioPercent,
} from "../services/format";
import { isPathIgnoredBySet } from "../services/rowActions";
import type {
  InspectorTargetRef,
  LargeFileExtensionGroup,
  LargeFileItemDto,
  LargeFileSortBy,
  LargeFilesResponse,
  PathHashHex,
} from "../types/ipc";
import type { ContextMenuTarget } from "./ContextActionMenu";
import { RiskBadge } from "./RiskBadge";
import { RowQuickActions } from "./RowQuickActions";

export interface LargeFilesViewProps {
  volume: string;
  data: LargeFilesResponse | null;
  loading: boolean;
  minBytes: number;
  extensionGroup: LargeFileExtensionGroup;
  query: string;
  sortBy?: LargeFileSortBy;
  onChangeSortBy?: (next: LargeFileSortBy) => void;
  activeInspectedPathHash?: PathHashHex | null;
  remediatedPaths?: Set<string>;
  ignoredPathKeys?: ReadonlySet<string>;
  onResetFilters: () => void;
  onInspectTarget?: (target: InspectorTargetRef) => void;
  onOpenInExplorer?: (fullPath: string) => void;
  onCopyPath?: (fullPath: string) => void;
  onRowContextMenu?: (
    e: ReactMouseEvent<HTMLElement>,
    target: Omit<ContextMenuTarget, "x" | "y">,
  ) => void;
}

function renderFileExtIcon(ext: string) {
  const lower = ext.toLowerCase();
  if ([".vhdx", ".vhd", ".vmdk", ".vdi", ".qcow2"].includes(lower)) {
    return <HardDrive size={14} color="var(--amber)" aria-hidden="true" />;
  }
  if ([".gguf", ".safetensors", ".ckpt", ".pt", ".pth", ".bin", ".onnx"].includes(lower)) {
    return <FileCode2 size={14} color="var(--orange)" aria-hidden="true" />;
  }
  if (
    [".iso", ".zip", ".7z", ".rar", ".tar", ".gz", ".exe", ".msi", ".msix", ".appx"].includes(
      lower,
    )
  ) {
    return <FileArchive size={14} color="var(--accent)" aria-hidden="true" />;
  }
  if ([".mp4", ".mkv", ".mov", ".avi", ".wmv", ".flv", ".psd", ".prproj", ".aep"].includes(lower)) {
    return <Film size={14} color="var(--purple)" aria-hidden="true" />;
  }
  if ([".dmp", ".log", ".etl", ".evtx"].includes(lower)) {
    return <FileText size={14} color="var(--text-2)" aria-hidden="true" />;
  }
  return <FileIcon size={14} color="var(--text-3)" aria-hidden="true" />;
}

function largeFileActionLabel(item: LargeFileItemDto, done: boolean): string {
  if (done) return "已治理";
  if (item.risk_state === "forbidden") return "查看";
  if (item.extension.toLowerCase() === ".vhdx") return "压缩虚拟盘";
  switch (item.risk_state) {
    case "safe":
      return "清理";
    case "command":
      return "瘦身";
    case "migrate":
      return "搬家";
    default:
      return "处置";
  }
}

export function LargeFilesView({
  volume,
  data,
  loading,
  minBytes,
  extensionGroup,
  query,
  sortBy = "size_desc",
  onChangeSortBy,
  activeInspectedPathHash,
  remediatedPaths,
  ignoredPathKeys,
  onResetFilters,
  onInspectTarget,
  onOpenInExplorer,
  onCopyPath,
  onRowContextMenu,
}: LargeFilesViewProps) {
  const items = data?.items ?? [];

  const maxItemBytes = useMemo(
    () => Math.max(1, ...items.map((it) => it.allocated_bytes)),
    [items],
  );

  const inspectFile = (item: LargeFileItemDto) => {
    if (!onInspectTarget) return;
    onInspectTarget({
      volume,
      path_hash: item.path_hash,
      full_path: item.full_path,
      display_name: item.identity ? `${item.name} · ${item.identity}` : item.name,
      delta_bytes: null,
      allocated_bytes: item.allocated_bytes,
      is_dir: false,
    });
  };

  const handleRowKeyDown = (
    e: KeyboardEvent<HTMLDivElement>,
    item: LargeFileItemDto,
  ) => {
    if (e.target !== e.currentTarget) return;
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      inspectFile(item);
    }
  };

  const hasActiveFilter =
    extensionGroup !== "all" ||
    query.trim().length > 0 ||
    minBytes !== 104_857_600 ||
    sortBy !== "size_desc";

  const renderSortIcon = (col: "name" | "size" | "mtime") => {
    if (col === "name") {
      return sortBy === "name_asc" ? (
        <ArrowUp size={11} aria-hidden="true" />
      ) : (
        <ArrowUpDown size={11} aria-hidden="true" className="sort-idle" />
      );
    }
    if (col === "size") {
      return sortBy === "size_desc" ? (
        <ArrowDown size={11} aria-hidden="true" />
      ) : (
        <ArrowUpDown size={11} aria-hidden="true" className="sort-idle" />
      );
    }
    if (sortBy === "mtime_desc") {
      return <ArrowDown size={11} aria-hidden="true" />;
    }
    if (sortBy === "mtime_asc") {
      return <ArrowUp size={11} aria-hidden="true" />;
    }
    return <ArrowUpDown size={11} aria-hidden="true" className="sort-idle" />;
  };

  return (
    <div
      className="large-files-view"
      data-testid="large-files-view"
      aria-label="全盘大文件 Top N 视图"
    >
      {data && (
        <div
          className="large-files-summary-strip"
          data-testid="large-files-summary-strip"
        >
          <div className="software-summary-metrics">
            <span className="software-metric-item">
              <span className="software-metric-label">命中大文件</span>
              <strong className="mono" data-testid="large-files-matched-count">
                {data.total_matched_count}
              </strong>
            </span>
            <span className="software-metric-sep" aria-hidden="true" />
            <span className="software-metric-item">
              <span className="software-metric-label">命中总占用</span>
              <strong className="mono" data-testid="large-files-matched-bytes">
                {formatBytes(data.total_matched_bytes)}
              </strong>
            </span>
            <span className="software-metric-sep" aria-hidden="true" />
            <span className="software-metric-item">
              <span className="software-metric-label">当前展示</span>
              <strong className="mono" data-testid="large-files-shown-count">
                Top {items.length}
              </strong>
            </span>
            <span className="software-metric-sep" aria-hidden="true" />
            <span className="software-metric-item tone-muted">
              <span className="software-metric-label">体积门槛</span>
              <strong className="mono">≥ {formatBytes(data.min_bytes)}</strong>
            </span>
          </div>

          <span
            className="software-dedup-note"
            title="单趟最小堆检索全盘叶文件，已自动排除 NTFS 元文件、OneDrive 云端占位与硬链接重复项，系统目录文件自动继承黑名单锁定"
          >
            <Info size={12} aria-hidden="true" />
            <span>已排除元文件、云占位与硬链接重复 · 点击直达处置抽屉</span>
          </span>
        </div>
      )}

      <div className="large-files-table-wrap">
        <div className="large-files-table-head" role="row">
          <div
            role="columnheader"
            aria-sort={sortBy === "name_asc" ? "ascending" : "none"}
          >
            {onChangeSortBy ? (
              <button
                type="button"
                className={`tree-sort-btn ${sortBy === "name_asc" ? "is-active" : ""}`}
                onClick={() => onChangeSortBy("name_asc")}
                data-testid="btn-sort-large-name"
                title="按大文件名 A–Z 升序排列"
              >
                <span>大文件名与所在目录</span>
                {renderSortIcon("name")}
              </button>
            ) : (
              <span>大文件名与所在目录</span>
            )}
          </div>
          <div role="columnheader">风险定级与归属</div>
          <div
            role="columnheader"
            className="col-right"
            aria-sort={sortBy === "size_desc" ? "descending" : "none"}
          >
            {onChangeSortBy ? (
              <button
                type="button"
                className={`tree-sort-btn col-right ${sortBy === "size_desc" ? "is-active" : ""}`}
                onClick={() => onChangeSortBy("size_desc")}
                data-testid="btn-sort-large-size"
                title="按物理实占从大到小排列"
              >
                <span>物理实占</span>
                {renderSortIcon("size")}
              </button>
            ) : (
              <span>物理实占</span>
            )}
          </div>
          <div
            role="columnheader"
            className="col-right"
            aria-sort={
              sortBy === "mtime_desc"
                ? "descending"
                : sortBy === "mtime_asc"
                  ? "ascending"
                  : "none"
            }
          >
            {onChangeSortBy ? (
              <button
                type="button"
                className={`tree-sort-btn col-right ${
                  sortBy === "mtime_desc" || sortBy === "mtime_asc"
                    ? "is-active"
                    : ""
                }`}
                onClick={() =>
                  onChangeSortBy(
                    sortBy === "mtime_desc" ? "mtime_asc" : "mtime_desc",
                  )
                }
                data-testid="btn-sort-large-mtime"
                title={
                  sortBy === "mtime_desc"
                    ? "当前按最新修改优先，点击切换为最久未动优先"
                    : "点击按最新修改时间排序"
                }
              >
                <span>修改时间</span>
                {renderSortIcon("mtime")}
              </button>
            ) : (
              <span>修改时间</span>
            )}
          </div>
          <div role="columnheader" className="col-right">
            操作
          </div>
        </div>

        <div className="large-files-table-body">
          {loading && !data ? (
            <div className="software-empty-state" aria-busy="true">
              <Loader2 size={20} className="spin" aria-hidden="true" />
              <div className="empty-title">
                正在检索 {volume}\ 全盘大文件 Top N…
              </div>
              <p className="empty-desc">
                基于内存目录树单趟最小堆筛选虚拟盘、大模型权重、安装包与视频素材。
              </p>
            </div>
          ) : items.length === 0 ? (
            <div
              className="software-empty-state"
              data-testid="large-files-empty-state"
            >
              <HardDrive size={24} aria-hidden="true" className="empty-icon" />
              <div className="empty-title">
                {hasActiveFilter
                  ? "当前筛选条件下未找到匹配的大文件"
                  : `当前卷 ${volume}\\ 暂无超过 ${formatBytes(minBytes)} 的大文件`}
              </div>
              <p className="empty-desc">
                {hasActiveFilter
                  ? "可降低体积门槛、切换至「全部大文件」或清空搜索关键词。"
                  : "可将体积阈值调低至 ≥ 50 MB，或切回「目录树」浏览目录聚合占用。"}
              </p>
              {hasActiveFilter && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={onResetFilters}
                  data-testid="btn-reset-large-file-filters"
                >
                  <RotateCcw size={12} aria-hidden="true" />
                  <span>重置筛选</span>
                </button>
              )}
            </div>
          ) : (
            items.map((item) => {
              const isSelected = activeInspectedPathHash === item.path_hash;
              const done = Boolean(
                remediatedPaths?.has(item.full_path.toLowerCase()),
              );
              const isIgnored = Boolean(
                item.is_ignored ||
                  isPathIgnoredBySet(item.full_path, ignoredPathKeys),
              );
              const barPct = Math.max(
                3,
                ratioPercent(item.allocated_bytes, maxItemBytes),
              );
              const actionLabel = largeFileActionLabel(item, done);

              return (
                <div
                  key={item.path_hash}
                  className={`large-file-row ${isSelected ? "selected" : ""} ${done ? "is-done" : ""} ${isIgnored ? "is-ignored" : ""}`}
                  role={onInspectTarget ? "button" : undefined}
                  tabIndex={onInspectTarget ? 0 : undefined}
                  data-testid="large-file-row"
                  data-path-hash={item.path_hash}
                  onClick={() => inspectFile(item)}
                  onKeyDown={(e) => handleRowKeyDown(e, item)}
                  onContextMenu={(e) => {
                    if (!onRowContextMenu) return;
                    e.preventDefault();
                    onRowContextMenu(e, {
                      fullPath: item.full_path,
                      displayName: item.name,
                      isIgnored,
                      canInspect: Boolean(onInspectTarget),
                      onInspect: onInspectTarget
                        ? () => inspectFile(item)
                        : undefined,
                    });
                  }}
                >
                  <div className="large-file-col-main">
                    <div className="large-file-title-row">
                      <span className="large-file-icon">
                        {renderFileExtIcon(item.extension)}
                      </span>
                      <span
                        className="large-file-name mono truncate"
                        title={item.name}
                      >
                        {item.name}
                      </span>
                      {item.extension && (
                        <span className="tiny-tag mono">{item.extension}</span>
                      )}
                      {item.compactable_hole_bytes &&
                        item.compactable_hole_bytes > 0 && (
                          <span
                            className="tiny-tag large-file-hole-tag mono"
                            title={`检测到约 ${formatBytes(item.compactable_hole_bytes)} 可压缩空洞，点击可调用原生 virtdisk.dll 回收`}
                          >
                            空洞约 {formatBytes(item.compactable_hole_bytes)}
                          </span>
                        )}
                      {item.is_compressed_or_sparse &&
                        !item.compactable_hole_bytes && (
                          <span
                            className="tiny-tag"
                            title="NTFS 稀疏或压缩文件，按真实物理占用统计"
                          >
                            稀疏/压缩
                          </span>
                        )}
                      {isIgnored && (
                        <span
                          className="meta-chip ignored-tag"
                          data-testid={`ignored-badge-${item.path_hash}`}
                        >
                          已忽略
                        </span>
                      )}
                      {done && (
                        <span className="meta-chip base-tag">已治理</span>
                      )}
                    </div>
                    <div
                      className="large-file-parent mono truncate"
                      title={item.full_path}
                    >
                      {item.parent_path}
                    </div>
                  </div>

                  <div className="large-file-col-risk">
                    <RiskBadge state={item.risk_state} />
                    <div className="large-file-meta-stack">
                      {item.identity && (
                        <span
                          className="large-file-identity truncate"
                          title={item.identity}
                        >
                          {item.identity}
                        </span>
                      )}
                      {item.attributed_software && (
                        <span
                          className="meta-chip software-attr-chip truncate"
                          title={`归属已安装软件：${item.attributed_software.display_name}`}
                        >
                          归属：{item.attributed_software.display_name}
                        </span>
                      )}
                    </div>
                  </div>

                  <div className="large-file-col-size">
                    <div className="large-file-size-top mono">
                      <span>{formatBytes(item.allocated_bytes)}</span>
                    </div>
                    <div className="mini-bar" aria-hidden="true">
                      <div
                        className={`mini-bar-fill fill-${item.risk_state}`}
                        style={{ width: `${barPct.toFixed(1)}%` }}
                      />
                    </div>
                    {item.is_compressed_or_sparse &&
                      item.logical_bytes > item.allocated_bytes && (
                        <span className="large-file-logical mono">
                          逻辑 {formatBytes(item.logical_bytes)}
                        </span>
                      )}
                  </div>

                  <div className="large-file-col-mtime mono">
                    {item.modified_time_ms > 0 ? (
                      formatTimestamp(item.modified_time_ms)
                    ) : (
                      <span className="muted-cell">—</span>
                    )}
                  </div>

                  <div className="large-file-col-action">
                    {onOpenInExplorer && onCopyPath && (
                      <RowQuickActions
                        fullPath={item.full_path}
                        displayName={item.name}
                        onOpenInExplorer={onOpenInExplorer}
                        onCopyPath={onCopyPath}
                      />
                    )}
                    <button
                      type="button"
                      className="btn btn-sm slimming-action-btn"
                      title={`打开处置抽屉：${item.name}`}
                      data-testid={`btn-inspect-large-file-${item.path_hash}`}
                      onClick={(e) => {
                        e.stopPropagation();
                        inspectFile(item);
                      }}
                    >
                      <span className="truncate">{actionLabel}</span>
                      <ChevronRight size={12} aria-hidden="true" />
                    </button>
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
