import { type ReactNode, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  Cpu,
  Ghost,
  Info,
  Layers,
  Scale,
  X,
  Zap,
} from "lucide-react";
import type {
  HomeDeltaDto,
  InspectorTargetRef,
  SnapshotMeta,
  SystemHighlightKind,
  TreeStats,
  VolumeDriveInfo,
  VolumeSummary,
} from "../types/ipc";
import {
  formatBytes,
  formatPercent,
  formatSignedDelta,
  formatTimestamp,
  ratioPercent,
} from "../services/format";

export interface ReclaimableBreakdown {
  safeBytes: number;
  commandBytes: number;
  migrateBytes: number;
  extraUnlistedBytes?: number;
}

export interface LedgerCardProps {
  volume: string;
  driveInfo?: VolumeDriveInfo | null;
  summary?: VolumeSummary | null;
  previewSnapshot?: SnapshotMeta | null;
  treeStats?: TreeStats | null;
  fallbackReason?: string | null;
  deltaVsBase?: HomeDeltaDto | null;
  reclaimableEstimateBytes: number;
  reclaimableBreakdown?: ReclaimableBreakdown | null;
  scanning?: boolean;
  compact?: boolean;
  onScanMft: () => void;
  onOpenExplorerDiff: () => void;
  onInspectTarget?: (target: InspectorTargetRef) => void;
  extraActions?: ReactNode;
}

function highlightKindLabel(kind: SystemHighlightKind): string {
  switch (kind) {
    case "hiberfil":
      return "休眠镜像";
    case "pagefile":
      return "虚拟内存";
    case "swapfile":
      return "UWP 交换";
    case "driver_store":
      return "驱动仓库";
    case "windows_search_index":
      return "搜索索引";
    case "virtual_disk_vhdx":
      return "虚拟磁盘";
    case "ntfs_meta":
      return "NTFS 元文件";
    case "other":
    default:
      return "系统大户";
  }
}

export function LedgerCard({
  volume,
  driveInfo,
  summary,
  previewSnapshot = null,
  fallbackReason,
  deltaVsBase,
  reclaimableEstimateBytes,
  reclaimableBreakdown = null,
  scanning = false,
  compact = false,
  onScanMft,
  onOpenExplorerDiff,
  onInspectTarget,
  extraActions,
}: LedgerCardProps) {
  // Default collapsed so the primary slimming list commands the first screen.
  const [showBreakdown, setShowBreakdown] = useState(false);
  const popoverAnchorRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!showBreakdown) return;
    const onPointerDown = (e: MouseEvent) => {
      if (
        popoverAnchorRef.current &&
        !popoverAnchorRef.current.contains(e.target as Node)
      ) {
        setShowBreakdown(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        setShowBreakdown(false);
      }
    };
    window.addEventListener("mousedown", onPointerDown);
    window.addEventListener("keydown", onKeyDown, true);
    return () => {
      window.removeEventListener("mousedown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown, true);
    };
  }, [showBreakdown]);

  if (!summary) {
    if (previewSnapshot) {
      const capacity = Math.max(
        driveInfo?.total_capacity ?? 0,
        previewSnapshot.total_used,
      );
      const free = Math.max(0, capacity - previewSnapshot.total_used);
      const pctFiles = ratioPercent(previewSnapshot.file_allocated, capacity);
      const pctGhost = ratioPercent(previewSnapshot.ghost_bytes, capacity);

      return (
        <section
          className={`ledger-strip ledger-strip-preview ${compact ? "is-compact" : ""}`}
          aria-label="历史快照空间预览"
          data-testid="ledger-card"
          data-compact={compact ? "true" : "false"}
        >
          <div className="ledger-strip-top">
            <div className="ledger-strip-left">
              <h1 className="ledger-heading">
                <span className="mono">{volume}\</span>
                <span>
                  {driveInfo?.label ? ` ${driveInfo.label}` : " 磁盘空间"}
                </span>
              </h1>
              <div
                className="ledger-big-inline mono"
                data-testid="ledger-preview-used"
              >
                <strong>{formatBytes(previewSnapshot.total_used)}</strong>
                <span className="ledger-cap">
                  / {formatBytes(capacity)}（快照剩 {formatBytes(free)}）
                </span>
              </div>
              <span
                className="meta-chip preview-readonly-chip"
                data-testid="ledger-preview-badge"
              >
                历史快照预览 · 只读
              </span>
              {deltaVsBase && (
                <span
                  className={`delta-tag mono ${
                    deltaVsBase.delta_total_used > 0
                      ? "delta-up"
                      : deltaVsBase.delta_total_used < 0
                        ? "delta-down"
                        : "delta-flat"
                  }`}
                  data-testid="ledger-delta-badge"
                  title={`快照间对比：较「${deltaVsBase.base_label}」(${formatTimestamp(deltaVsBase.base_created_at)})`}
                >
                  {formatSignedDelta(deltaVsBase.delta_total_used)} 较上次
                </span>
              )}
            </div>
            {extraActions && <div className="action-row">{extraActions}</div>}
          </div>

          <div className="ledger-bar-group">
            <div
              className="seg-bar"
              data-testid="ledger-preview-bar"
              role="img"
              aria-label={`快照记录文件实占 ${formatBytes(previewSnapshot.file_allocated)}，系统隐藏占用 ${formatBytes(previewSnapshot.ghost_bytes)}，快照剩余 ${formatBytes(free)}`}
            >
              <div
                className="seg-files"
                data-testid="seg-file-allocated"
                style={{ width: `${pctFiles.toFixed(3)}%` }}
                title={`上次可见文件：${formatBytes(previewSnapshot.file_allocated)}`}
              />
              <div
                className="seg-ghost"
                data-testid="seg-ghost-bytes"
                style={{ width: `${pctGhost.toFixed(3)}%` }}
                title={`上次系统隐藏占用：${formatBytes(previewSnapshot.ghost_bytes)}`}
              />
              <div className="seg-free" />
            </div>

            {!compact && (
              <div
                className="seg-legend seg-legend-compact"
                data-testid="ledger-seg-legend"
              >
                <span className="legend-item">
                  <span className="swatch swatch-files" aria-hidden="true" />
                  <span>上次可见文件</span>
                  <strong className="mono">
                    {formatBytes(previewSnapshot.file_allocated)}
                  </strong>
                </span>
                <span className="legend-item">
                  <span className="swatch swatch-ghost" aria-hidden="true" />
                  <span>上次系统隐藏占用</span>
                  <strong className="mono">
                    {formatBytes(previewSnapshot.ghost_bytes)}
                  </strong>
                </span>
                <span className="legend-formula mono">
                  拍摄于 {formatTimestamp(previewSnapshot.created_at)}
                </span>
              </div>
            )}
          </div>
        </section>
      );
    }

    const used = driveInfo?.total_used ?? 0;
    const capacity = driveInfo?.total_capacity ?? 0;
    const free = driveInfo?.free_bytes ?? Math.max(0, capacity - used);
    const usedPct = ratioPercent(used, capacity);

    return (
      <section
        className="ledger-strip ledger-strip-unscanned"
        aria-label="空间总账"
        data-testid="ledger-card"
      >
        <div className="ledger-strip-top">
          <div className="ledger-strip-left">
            <h1 className="ledger-heading">
              <span className="mono">{volume}\</span>
              <span>{driveInfo?.label ? ` ${driveInfo.label}` : " 磁盘空间"}</span>
            </h1>
            <div className="ledger-big-inline mono">
              <strong>{formatBytes(used)}</strong>
              <span className="ledger-cap">
                / {formatBytes(capacity)}（剩 {formatBytes(free)}）
              </span>
            </div>
            <span className="meta-chip">
              {driveInfo?.filesystem ?? "本地卷"} · 未扫描明细
            </span>
          </div>
          {extraActions && <div className="action-row">{extraActions}</div>}
        </div>

        <div
          className="seg-bar"
          role="img"
          aria-label={`卷 ${volume} 基础已用 ${formatPercent(used, capacity)}`}
        >
          <div className="seg-files" style={{ width: `${usedPct}%` }} />
          <div className="seg-free" />
        </div>
      </section>
    );
  }

  // Strict conservation invariant (Spec 03 §5.3):
  // total_used = file_allocated + ghost_bytes; free_bytes = total_capacity - total_used.
  // system_highlights is strictly a subset of file_allocated and is NEVER added to the bar.
  const pctFiles = ratioPercent(summary.file_allocated, summary.total_capacity);
  const pctGhost = ratioPercent(summary.ghost_bytes, summary.total_capacity);
  const usedPct = ratioPercent(summary.total_used, summary.total_capacity);
  const ghostBreakdownSum =
    summary.ghost_breakdown.vss_bytes +
    summary.ghost_breakdown.unaccounted_meta_bytes;
  const highlightsSum = summary.system_highlights.reduce(
    (acc, item) => acc + item.allocated_bytes,
    0,
  );
  const isFallback = summary.scan_mode === "walk_fallback";
  const freeToneClass =
    usedPct >= 88 ? "is-critical" : usedPct >= 75 ? "is-warn" : "";

  const reclaimableTooltip = (() => {
    if (!reclaimableBreakdown) {
      return "当前卷去重后涉及可直清、专用瘦身与建议搬家的总占用规模（实际可释空间以各处置项 Dry-run 预检为准）";
    }
    const parts: string[] = [];
    if (reclaimableBreakdown.safeBytes > 0) {
      parts.push(`可直清 ${formatBytes(reclaimableBreakdown.safeBytes)}`);
    }
    if (reclaimableBreakdown.commandBytes > 0) {
      parts.push(`专用瘦身 ${formatBytes(reclaimableBreakdown.commandBytes)}`);
    }
    if (reclaimableBreakdown.migrateBytes > 0) {
      parts.push(`建议搬家 ${formatBytes(reclaimableBreakdown.migrateBytes)}`);
    }
    if ((reclaimableBreakdown.extraUnlistedBytes ?? 0) > 0) {
      parts.push(
        `其余全卷命中 ${formatBytes(reclaimableBreakdown.extraUnlistedBytes ?? 0)}`,
      );
    }
    const detail = parts.length > 0 ? `${parts.join(" + ")}；` : "";
    return `${detail}已做父子嵌套去重。虚拟盘/卷影副本等专用瘦身项按实际压缩空洞或收缩配额结算。`;
  })();

  return (
    <section
      className={`ledger-strip ${compact ? "is-compact" : ""}`}
      aria-label="空间总账"
      data-testid="ledger-card"
      data-compact={compact ? "true" : "false"}
    >
      <div className="ledger-strip-top">
        <div className="ledger-strip-left">
          <h1 className="ledger-heading">
            <span className="mono">{summary.volume}\</span>
            <span>{summary.label ? ` ${summary.label}` : " 本地磁盘"}</span>
          </h1>

          <div className="ledger-big-inline mono" data-testid="ledger-total-used">
            <strong>{formatBytes(summary.total_used)}</strong>
            <span className="ledger-cap">
              / {formatBytes(summary.total_capacity)}（
              {formatPercent(summary.total_used, summary.total_capacity)}）
            </span>
          </div>

          <span className={`ledger-free-pill mono ${freeToneClass}`}>
            剩 {formatBytes(summary.free_bytes)}
          </span>

          {deltaVsBase && (
            <span
              className={`delta-tag mono ${
                deltaVsBase.delta_total_used > 0
                  ? "delta-up"
                  : deltaVsBase.delta_total_used < 0
                    ? "delta-down"
                    : "delta-flat"
              }`}
              data-testid="ledger-delta-badge"
              title={`对比历史记录「${deltaVsBase.base_label}」(${formatTimestamp(deltaVsBase.base_created_at)})`}
            >
              {formatSignedDelta(deltaVsBase.delta_total_used)} 较上次
            </span>
          )}

          {isFallback && (
            <span
              className="mode-badge fallback"
              data-testid="scan-mode-badge"
              title="免管理员权限模式，系统受限目录与还原点暂不可见"
            >
              普通扫描
            </span>
          )}
        </div>

        <div className="ledger-strip-right">
          {reclaimableEstimateBytes > 0 && (
            <div
              className="reclaim-kpi mono"
              data-testid="ledger-reclaimable"
              title={reclaimableTooltip}
            >
              <span className="reclaim-kpi-label">预计可省</span>
              <strong>{formatBytes(reclaimableEstimateBytes)}</strong>
              <Info
                size={11}
                aria-hidden="true"
                className="reclaim-kpi-info"
              />
            </div>
          )}

          <div className="popover-anchor" ref={popoverAnchorRef}>
            <button
              type="button"
              className={`btn btn-sm ${showBreakdown ? "btn-active" : ""}`}
              onClick={() => setShowBreakdown((v) => !v)}
              aria-expanded={showBreakdown}
              data-testid="btn-toggle-ledger-breakdown"
              title="查看系统隐藏占用（还原点/保留区）与系统大文件明细"
            >
              <Scale size={12} aria-hidden="true" />
              <span>占用明细</span>
            </button>

            {showBreakdown && (
              <div
                className="ledger-popover"
                role="dialog"
                aria-label="空间占用明细"
                data-testid="ledger-breakdown-panel"
              >
                <div className="ledger-popover-head">
                  <div>
                    <div className="ledger-popover-title">
                      <span>空间占用明细</span>
                      <span
                        className={`mode-badge ${isFallback ? "fallback" : "mft"}`}
                      >
                        {isFallback ? "普通扫描" : "底层精确核账"}
                      </span>
                    </div>
                    <div
                      className="ledger-popover-sub mono"
                      data-testid="conservation-formula"
                    >
                      系统已用 {formatBytes(summary.total_used)} = 可见文件{" "}
                      {formatBytes(summary.file_allocated)} + 系统隐藏占用{" "}
                      {formatBytes(summary.ghost_bytes)}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="icon-btn"
                    aria-label="关闭占用明细"
                    onClick={() => setShowBreakdown(false)}
                  >
                    <X size={13} aria-hidden="true" />
                  </button>
                </div>

                <div className="breakdown-grid">
                  {/* Column 1: Invisible Ghost Breakdown (sums strictly to ghost_bytes) */}
                  <div
                    className="breakdown-col"
                    data-testid="ghost-breakdown-col"
                  >
                    <div className="breakdown-col-head">
                      <div className="breakdown-title">
                        <Ghost size={13} aria-hidden="true" color="var(--amber)" />
                        <span>系统隐藏占用</span>
                      </div>
                      <span className="breakdown-pill warn mono">
                        合计 {formatBytes(ghostBreakdownSum)}
                      </span>
                    </div>
                    <p className="breakdown-desc">
                      系统已用减去可见文件之和的差额，主要来自系统还原点与磁盘保留区。
                    </p>

                    <div className="breakdown-list">
                      <div
                        className={`breakdown-row ${onInspectTarget ? "clickable-row" : ""}`}
                        role={onInspectTarget ? "button" : undefined}
                        tabIndex={onInspectTarget ? 0 : undefined}
                        onClick={
                          onInspectTarget
                            ? () => {
                                setShowBreakdown(false);
                                onInspectTarget({
                                  volume: summary.volume,
                                  full_path: `${summary.volume}\\System Volume Information`,
                                  display_name: "VSS 卷影副本 / 系统还原",
                                  allocated_bytes:
                                    summary.ghost_breakdown.vss_bytes,
                                  is_dir: true,
                                });
                              }
                            : undefined
                        }
                        onKeyDown={
                          onInspectTarget
                            ? (e) => {
                                if (e.target !== e.currentTarget) return;
                                if (e.key === "Enter" || e.key === " ") {
                                  e.preventDefault();
                                  setShowBreakdown(false);
                                  onInspectTarget({
                                    volume: summary.volume,
                                    full_path: `${summary.volume}\\System Volume Information`,
                                    display_name: "VSS 卷影副本 / 系统还原",
                                    allocated_bytes:
                                      summary.ghost_breakdown.vss_bytes,
                                    is_dir: true,
                                  });
                                }
                              }
                            : undefined
                        }
                      >
                        <div className="breakdown-row-main">
                          <div className="breakdown-row-name">
                            VSS 卷影副本 / 系统还原
                          </div>
                          <div className="breakdown-row-sub">
                            {summary.ghost_breakdown.vss_available
                              ? "已通过 vssadmin 采集卷影配额（点击可调整）"
                              : "普通权限下不可读取，提权扫描后可见"}
                          </div>
                        </div>
                        <div className="breakdown-row-val mono">
                          {summary.ghost_breakdown.vss_available
                            ? formatBytes(summary.ghost_breakdown.vss_bytes)
                            : "需提权可见"}
                        </div>
                      </div>

                      <div className="breakdown-row">
                        <div className="breakdown-row-main">
                          <div className="breakdown-row-name">
                            卷保留区与未计元差额
                          </div>
                          <div className="breakdown-row-sub">
                            NTFS 保留区、集群尾隙与扫描瞬间并发写入差额（不可删）
                          </div>
                        </div>
                        <div className="breakdown-row-val mono">
                          {formatBytes(
                            summary.ghost_breakdown.unaccounted_meta_bytes,
                          )}
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Column 2: Visible System Highlights (strictly subset of file_allocated, NEVER double-counted) */}
                  <div
                    className="breakdown-col"
                    data-testid="system-highlights-col"
                  >
                    <div className="breakdown-col-head">
                      <div className="breakdown-title">
                        <Cpu size={13} aria-hidden="true" color="var(--accent)" />
                        <span>可见系统大户</span>
                      </div>
                      <span
                        className="breakdown-pill info"
                        data-testid="anti-double-count-badge"
                      >
                        <Layers size={11} aria-hidden="true" />
                        <span>已计入文件实占，不重复加总</span>
                      </span>
                    </div>
                    <p className="breakdown-desc">
                      以下系统文件与虚拟盘已包含在{" "}
                      <span className="mono">
                        {formatBytes(summary.file_allocated)}
                      </span>{" "}
                      内（本栏共列{" "}
                      <span className="mono">{formatBytes(highlightsSum)}</span>
                      ）。
                    </p>

                    {summary.system_highlights.length === 0 ? (
                      <div className="empty-inline">
                        <Info size={13} aria-hidden="true" />
                        <span>未检测到显著系统大户或 `.vhdx` 虚拟磁盘。</span>
                      </div>
                    ) : (
                      <div className="breakdown-list">
                        {summary.system_highlights.map((item) => {
                          const inspectHighlight = onInspectTarget
                            ? () => {
                                setShowBreakdown(false);
                                onInspectTarget({
                                  volume: summary.volume,
                                  full_path: item.path,
                                  display_name: item.name,
                                  allocated_bytes: item.allocated_bytes,
                                  is_dir: item.kind === "driver_store",
                                });
                              }
                            : undefined;
                          return (
                            <div
                              key={`${item.kind}-${item.path}`}
                              className={`breakdown-row ${onInspectTarget ? "clickable-row" : ""}`}
                              data-testid="system-highlight-row"
                              role={inspectHighlight ? "button" : undefined}
                              tabIndex={inspectHighlight ? 0 : undefined}
                              onClick={inspectHighlight}
                              onKeyDown={
                                inspectHighlight
                                  ? (e) => {
                                      if (e.target !== e.currentTarget) return;
                                      if (e.key === "Enter" || e.key === " ") {
                                        e.preventDefault();
                                        inspectHighlight();
                                      }
                                    }
                                  : undefined
                              }
                            >
                              <div className="breakdown-row-main">
                                <div className="breakdown-row-name">
                                  <span>{item.name}</span>
                                  <span className="meta-chip">
                                    {highlightKindLabel(item.kind)}
                                  </span>
                                </div>
                                <div
                                  className="breakdown-row-path mono truncate"
                                  title={item.path}
                                >
                                  {item.path}
                                </div>
                                {item.compactable_hole_bytes != null &&
                                  item.compactable_hole_bytes > 0 && (
                                    <div
                                      className="hole-hint mono"
                                      data-testid="vhdx-hole-hint"
                                    >
                                      NTFS 稀疏/压缩差额{" "}
                                      {formatBytes(item.compactable_hole_bytes)}
                                      （逻辑 {formatBytes(item.logical_bytes)}）
                                    </div>
                                  )}
                              </div>
                              <div className="breakdown-row-val mono">
                                {formatBytes(item.allocated_bytes)}
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </div>
                </div>
              </div>
            )}
          </div>

          {extraActions}

          <button
            type="button"
            className="btn btn-sm"
            onClick={onOpenExplorerDiff}
            title="打开全盘目录树与 Treemap 热力图"
          >
            <span>探索全盘</span>
            <ArrowRight size={12} aria-hidden="true" />
          </button>
        </div>
      </div>

      {isFallback && !compact && (
        <div
          className="callout warn callout-compact"
          data-testid="fallback-scan-callout"
        >
          <AlertTriangle size={14} aria-hidden="true" />
          <div className="callout-body">
            <div>
              <strong>普通模式扫描（免管理员权限）：</strong>
              {fallbackReason ??
                "无需 UAC 提权，系统受限目录与卷影配额（VSS / $MFT）暂不可见。"}
            </div>
            <button
              type="button"
              className="btn btn-sm"
              onClick={onScanMft}
              disabled={scanning}
              title="读取 NTFS $MFT 底层索引与 VSS 配额（按需提权）"
            >
              <Zap size={12} aria-hidden="true" />
              <span>切换极速扫描</span>
            </button>
          </div>
        </div>
      )}

      {/* Main Conservation Bar: strictly file_allocated + ghost_bytes + free_bytes */}
      <div className="ledger-bar-group">
        <div
          className="seg-bar"
          data-testid="ledger-conservation-bar"
          role="img"
          aria-label={`可见文件 ${formatBytes(summary.file_allocated)}，系统隐藏占用 ${formatBytes(summary.ghost_bytes)}，剩余可用 ${formatBytes(summary.free_bytes)}`}
        >
          <div
            className="seg-files"
            data-testid="seg-file-allocated"
            style={{ width: `${pctFiles.toFixed(3)}%` }}
            title={`可见文件（含系统大文件）：${formatBytes(summary.file_allocated)} (${formatPercent(summary.file_allocated, summary.total_capacity)})`}
          />
          <div
            className="seg-ghost"
            data-testid="seg-ghost-bytes"
            style={{ width: `${pctGhost.toFixed(3)}%` }}
            title={`系统隐藏占用：${formatBytes(summary.ghost_bytes)} (${formatPercent(summary.ghost_bytes, summary.total_capacity)})`}
          />
          <div
            className="seg-free"
            title={`剩余可用：${formatBytes(summary.free_bytes)}`}
          />
        </div>

        {!compact && (
          <div
            className="seg-legend seg-legend-compact"
            data-testid="ledger-seg-legend"
          >
            <span className="legend-item">
              <span className="swatch swatch-files" aria-hidden="true" />
              <span>可见文件</span>
              <strong className="mono" data-testid="legend-file-allocated">
                {formatBytes(summary.file_allocated)}
              </strong>
            </span>
            <span className="legend-item">
              <span className="swatch swatch-ghost" aria-hidden="true" />
              <span>系统隐藏占用</span>
              <strong className="mono" data-testid="legend-ghost-bytes">
                {formatBytes(summary.ghost_bytes)}
              </strong>
            </span>
          </div>
        )}
      </div>
    </section>
  );
}
