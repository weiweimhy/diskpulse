import { useEffect, useState } from "react";
import {
  Camera,
  Check,
  GitCompare,
  Pencil,
  Pin,
  PinOff,
  Trash2,
  X,
} from "lucide-react";
import type { SnapshotMeta, SnapshotTrigger, TrendPointDto } from "../types/ipc";
import {
  formatBytes,
  formatShortDate,
  formatTimestamp,
} from "../services/format";

export interface SnapshotTimelineProps {
  volume: string;
  snapshots: SnapshotMeta[];
  activeBaseSnapshotId?: string | null;
  trendPoints: TrendPointDto[];
  canCreateSnapshot: boolean;
  createOpen: boolean;
  onToggleCreateOpen: (open: boolean) => void;
  busy?: boolean;
  errorMessage?: string | null;
  onSelectBaseSnapshot: (id: string) => void;
  onCreateSnapshot: (label: string, isPinned: boolean) => Promise<void>;
  onRenameSnapshot: (id: string, label: string) => Promise<void>;
  onTogglePinSnapshot: (id: string, nextPinned: boolean) => Promise<void>;
  onDeleteSnapshot: (id: string) => Promise<void>;
}

function triggerLabel(trigger: SnapshotTrigger): string {
  switch (trigger) {
    case "manual":
      return "手动";
    case "auto_scan":
      return "扫描自动";
    case "scheduled":
      return "定时";
  }
}

interface SparkPoint {
  x: number;
  y: number;
  point: TrendPointDto;
}

function buildSparkPoints(points: TrendPointDto[]): SparkPoint[] {
  if (points.length === 0) return [];
  const width = 320;
  const height = 76;
  const padX = 14;
  const padY = 12;

  const values = points.map((p) => p.total_used);
  const minVal = Math.min(...values);
  const maxVal = Math.max(...values);
  const span = Math.max(maxVal - minVal, 1);

  return points.map((point, idx) => {
    const x =
      points.length === 1
        ? width / 2
        : padX + (idx / (points.length - 1)) * (width - padX * 2);
    const ratio = (point.total_used - minVal) / span;
    const y =
      points.length === 1
        ? height / 2
        : height - padY - ratio * (height - padY * 2);
    return { x, y, point };
  });
}

export function SnapshotTimeline({
  volume,
  snapshots,
  activeBaseSnapshotId,
  trendPoints,
  canCreateSnapshot,
  createOpen,
  onToggleCreateOpen,
  busy = false,
  errorMessage = null,
  onSelectBaseSnapshot,
  onCreateSnapshot,
  onRenameSnapshot,
  onTogglePinSnapshot,
  onDeleteSnapshot,
}: SnapshotTimelineProps) {
  const [newLabel, setNewLabel] = useState("");
  const [newPinned, setNewPinned] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editingLabel, setEditingLabel] = useState("");

  useEffect(() => {
    setEditingId(null);
    setEditingLabel("");
  }, [volume]);

  const sparkPoints = buildSparkPoints(trendPoints);
  const firstSpark = sparkPoints[0];
  const lastSpark = sparkPoints[sparkPoints.length - 1];
  const firstTrend = trendPoints[0];
  const lastTrend = trendPoints[trendPoints.length - 1];
  const polylineCoords = sparkPoints
    .map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`)
    .join(" ");
  const areaPath =
    sparkPoints.length >= 2 && firstSpark && lastSpark
      ? `M ${firstSpark.x.toFixed(1)} 76 ` +
        sparkPoints
          .map((p) => `L ${p.x.toFixed(1)} ${p.y.toFixed(1)}`)
          .join(" ") +
        ` L ${lastSpark.x.toFixed(1)} 76 Z`
      : null;

  const handleSubmitCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canCreateSnapshot || busy) return;
    try {
      await onCreateSnapshot(newLabel.trim() || `手动快照 (${volume})`, newPinned);
      setNewLabel("");
      setNewPinned(false);
      onToggleCreateOpen(false);
    } catch {
      // Keep form open and preserve user input when backend rejects creation.
    }
  };

  const handleStartRename = (snap: SnapshotMeta) => {
    setEditingId(snap.id);
    setEditingLabel(snap.label);
  };

  const handleCommitRename = async (id: string) => {
    const trimmed = editingLabel.trim();
    if (!trimmed || busy) return;
    try {
      await onRenameSnapshot(id, trimmed);
      setEditingId(null);
      setEditingLabel("");
    } catch {
      // Keep inline edit open when rename fails.
    }
  };

  return (
    <section
      className="card"
      aria-label="快照时间轴与趋势"
      data-testid="snapshot-timeline-card"
    >
      <div className="card-header">
        <div>
          <h2 className="card-title">
            快照时间轴与近 7 天趋势 · {volume}
            <span className="meta-chip mono">{snapshots.length} 份快照</span>
          </h2>
          <p className="card-subtitle">
            全量目录聚合 + 单文件 ≥ 10 MB 剪枝落盘至本地 SQLite；钉选快照默认受保护防误删。
          </p>
        </div>

        <button
          type="button"
          className="btn btn-sm"
          onClick={() => onToggleCreateOpen(!createOpen)}
          disabled={busy || !canCreateSnapshot}
          title={
            canCreateSnapshot
              ? "为当前卷创建手动快照并自定义标签"
              : "请先完成当前卷扫描再创建快照"
          }
          data-testid="btn-open-create-snapshot"
        >
          <Camera size={13} aria-hidden="true" />
          <span>{createOpen ? "收起拍快照" : "新建快照"}</span>
        </button>
      </div>

      {errorMessage && (
        <div className="callout warn" role="alert" data-testid="snapshot-error">
          <span>{errorMessage}</span>
        </div>
      )}

      {createOpen && (
        <form
          className="snapshot-create-form"
          onSubmit={handleSubmitCreate}
          onKeyDown={(e) => {
            if (e.key === "Escape") {
              e.stopPropagation();
              e.preventDefault();
              onToggleCreateOpen(false);
            }
          }}
          data-testid="create-snapshot-form"
        >
          <input
            type="text"
            className="text-input"
            placeholder={`快照标签（例如：装新驱动前 / ${volume} 基线）`}
            aria-label="新建快照标签"
            value={newLabel}
            onChange={(e) => setNewLabel(e.target.value)}
            autoFocus
            disabled={busy}
          />
          <label className="checkbox-inline">
            <input
              type="checkbox"
              checked={newPinned}
              onChange={(e) => setNewPinned(e.target.checked)}
              disabled={busy}
            />
            <span>钉选防误删</span>
          </label>
          <button
            type="submit"
            className="btn btn-primary btn-sm"
            disabled={busy || !canCreateSnapshot}
            data-testid="btn-submit-create-snapshot"
          >
            保存快照
          </button>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => onToggleCreateOpen(false)}
            disabled={busy}
          >
            取消
          </button>
        </form>
      )}

      <div className="timeline-layout">
        {/* Left: Trend Chart */}
        <div className="spark-panel" data-testid="trend-chart-panel">
          <div className="spark-head">
            <span>空间占用趋势（系统已用）</span>
            <span className="mono">
              {firstTrend && lastTrend
                ? `${formatBytes(firstTrend.total_used)} → ${formatBytes(lastTrend.total_used)}`
                : "暂无采样点"}
            </span>
          </div>

          {sparkPoints.length === 0 ? (
            <div className="empty-inline">
              扫描并保存快照后自动生成占用趋势曲线。
            </div>
          ) : (
            <>
              <svg
                viewBox="0 0 320 76"
                width="100%"
                height="76"
                role="img"
                aria-label={`${volume} 空间占用趋势折线图，共 ${sparkPoints.length} 个采样点`}
                data-testid="trend-svg"
              >
                <line
                  x1="14"
                  y1="12"
                  x2="306"
                  y2="12"
                  stroke="var(--border)"
                  strokeDasharray="3 3"
                />
                <line
                  x1="14"
                  y1="64"
                  x2="306"
                  y2="64"
                  stroke="var(--border)"
                  strokeDasharray="3 3"
                />
                {areaPath && (
                  <path
                    d={areaPath}
                    fill="var(--accent-bg)"
                    opacity="0.7"
                  />
                )}
                {sparkPoints.length >= 2 && (
                  <polyline
                    fill="none"
                    stroke="var(--accent)"
                    strokeWidth="2"
                    strokeLinejoin="round"
                    strokeLinecap="round"
                    points={polylineCoords}
                  />
                )}
                {sparkPoints.map((sp, index) => (
                  <g key={sp.point.snapshot_id ?? `live-${index}`}>
                    <circle
                      cx={sp.x}
                      cy={sp.y}
                      r={sp.point.is_live ? 4 : 3}
                      fill={sp.point.is_live ? "var(--green)" : "var(--accent)"}
                    >
                      <title>
                        {`${sp.point.label} · ${formatTimestamp(sp.point.timestamp_ms)} · 已用 ${formatBytes(sp.point.total_used)}`}
                      </title>
                    </circle>
                  </g>
                ))}
              </svg>

              {firstTrend && lastTrend && (
                <div className="spark-axis mono">
                  <span>
                    {formatShortDate(firstTrend.timestamp_ms)}{" "}
                    {firstTrend.label}
                  </span>
                  <span>
                    {formatShortDate(lastTrend.timestamp_ms)} {lastTrend.label}
                  </span>
                </div>
              )}
            </>
          )}
        </div>

        {/* Right: Snapshot List */}
        <div className="snapshot-list" data-testid="snapshot-list">
          {snapshots.length === 0 ? (
            <div className="empty-state">
              当前卷 {volume} 尚未保存任何快照。执行扫描后点击「新建快照」即可建立对比基线。
            </div>
          ) : (
            snapshots.map((snap) => {
              const isBase = snap.id === activeBaseSnapshotId;
              const isEditing = editingId === snap.id;

              return (
                <div
                  key={snap.id}
                  className={`snapshot-row ${isBase ? "active-base" : ""}`}
                  data-testid={`snapshot-row-${snap.id}`}
                >
                  <div className="snapshot-row-main">
                    {isEditing ? (
                      <div className="rename-inline">
                        <input
                          type="text"
                          className="text-input text-input-sm"
                          aria-label="编辑快照标签"
                          value={editingLabel}
                          onChange={(e) => setEditingLabel(e.target.value)}
                          onKeyDown={(e) => {
                            if (e.key === "Enter") {
                              void handleCommitRename(snap.id);
                            } else if (e.key === "Escape") {
                              e.stopPropagation();
                              e.preventDefault();
                              setEditingId(null);
                            }
                          }}
                          autoFocus
                          disabled={busy}
                        />
                        <button
                          type="button"
                          className="icon-btn"
                          aria-label="保存快照名称"
                          onClick={() => void handleCommitRename(snap.id)}
                          disabled={busy || !editingLabel.trim()}
                        >
                          <Check size={13} aria-hidden="true" />
                        </button>
                        <button
                          type="button"
                          className="icon-btn"
                          aria-label="取消重命名"
                          onClick={() => setEditingId(null)}
                          disabled={busy}
                        >
                          <X size={13} aria-hidden="true" />
                        </button>
                      </div>
                    ) : (
                      <div className="snapshot-title-line">
                        <span className="snapshot-label truncate" title={snap.label}>
                          {snap.label}
                        </span>
                        <span className="meta-chip">
                          {triggerLabel(snap.trigger_type)}
                        </span>
                        {snap.is_pinned && (
                          <span className="meta-chip pinned">
                            <Pin size={10} aria-hidden="true" />
                            <span>已钉选</span>
                          </span>
                        )}
                        {isBase && (
                          <span className="meta-chip base-tag">当前对比基准</span>
                        )}
                      </div>
                    )}

                    <div className="snapshot-meta mono">
                      <span>{formatTimestamp(snap.created_at)}</span>
                      <span>已用 {formatBytes(snap.total_used)}</span>
                      <span>实占 {formatBytes(snap.file_allocated)}</span>
                      <span>幽灵 {formatBytes(snap.ghost_bytes)}</span>
                    </div>
                  </div>

                  <div className="snapshot-actions">
                    <button
                      type="button"
                      className={`btn btn-sm ${isBase ? "btn-primary" : ""}`}
                      onClick={() => onSelectBaseSnapshot(snap.id)}
                      disabled={busy || isBase}
                      title="以此快照为基线计算顶部总账增量与 Top 5 暴涨异动"
                    >
                      <GitCompare size={12} aria-hidden="true" />
                      <span>{isBase ? "基准中" : "设为基准"}</span>
                    </button>

                    <button
                      type="button"
                      className="icon-btn"
                      aria-label={`重命名快照 ${snap.label}`}
                      title="重命名快照"
                      onClick={() => handleStartRename(snap)}
                      disabled={busy}
                    >
                      <Pencil size={13} aria-hidden="true" />
                    </button>

                    <button
                      type="button"
                      className="icon-btn"
                      aria-label={
                        snap.is_pinned
                          ? `取消钉选快照 ${snap.label}`
                          : `钉选保护快照 ${snap.label}`
                      }
                      title={
                        snap.is_pinned
                          ? "取消钉选保护"
                          : "钉选保护（防误删与自动保留清理）"
                      }
                      onClick={() =>
                        void onTogglePinSnapshot(snap.id, !snap.is_pinned)
                      }
                      disabled={busy}
                    >
                      {snap.is_pinned ? (
                        <PinOff size={13} aria-hidden="true" />
                      ) : (
                        <Pin size={13} aria-hidden="true" />
                      )}
                    </button>

                    <button
                      type="button"
                      className="icon-btn danger"
                      aria-label={`删除快照 ${snap.label}`}
                      title={
                        snap.is_pinned
                          ? "已钉选快照受保护，点击将触发保护提示，需先取消钉选"
                          : "删除此快照"
                      }
                      onClick={() => void onDeleteSnapshot(snap.id)}
                      disabled={busy}
                    >
                      <Trash2 size={13} aria-hidden="true" />
                    </button>
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>
    </section>
  );
}
