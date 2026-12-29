import {
  AlertTriangle,
  CheckCircle2,
  HardDrive,
  Loader2,
  RotateCcw,
  ShieldCheck,
  Square,
  X,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { getDesktopBridge, normalizeCommandError } from "../services/bridge";
import { formatBytes, formatCount, formatTimestamp } from "../services/format";
import type {
  OperationProgressEventDto,
  UndoWofBatchResultDto,
  VolumeDriveInfo,
  WofBatchItemDto,
  WofBatchListDto,
  WofBatchStatus,
} from "../types/ipc";
import { RowQuickActions } from "./RowQuickActions";

const WOF_STATUS_LABELS: Record<WofBatchStatus, string> = {
  running: "压缩中",
  completed: "已完成",
  partial: "部分完成",
  interrupted: "已中断（可撤销）",
  cancelled: "已取消（可撤销）",
  partial_undone: "部分撤销",
  undone: "已完全撤销",
};

function getWofStatusTone(status: WofBatchStatus): "green" | "amber" | "red" | "muted" {
  switch (status) {
    case "completed":
      return "green";
    case "partial":
    case "interrupted":
    case "cancelled":
    case "partial_undone":
    case "running":
      return "amber";
    case "undone":
      return "muted";
  }
}

export interface WofLedgerTabProps {
  wofList: WofBatchListDto | null;
  volumes: VolumeDriveInfo[];
  loading: boolean;
  loadingMore: boolean;
  statusFilter: "all" | WofBatchStatus;
  volumeFilter: string;
  onChangeStatusFilter: (next: "all" | WofBatchStatus) => void;
  onChangeVolumeFilter: (next: string) => void;
  onLoadMore: () => void;
  onUndoCompleted: (
    batch: WofBatchItemDto,
    result: UndoWofBatchResultDto,
  ) => void;
  onUndoFailed: (batch: WofBatchItemDto, message: string) => void;
  onOpenInExplorer?: (fullPath: string) => void;
  onCopyPath?: (fullPath: string) => void;
}

export function WofLedgerTab({
  wofList,
  volumes,
  loading,
  loadingMore,
  statusFilter,
  volumeFilter,
  onChangeStatusFilter,
  onChangeVolumeFilter,
  onLoadMore,
  onUndoCompleted,
  onUndoFailed,
  onOpenInExplorer,
  onCopyPath,
}: WofLedgerTabProps) {
  const [confirmBatch, setConfirmBatch] = useState<WofBatchItemDto | null>(null);
  const [undoing, setUndoing] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [undoError, setUndoError] = useState<string | null>(null);
  const [progress, setProgress] = useState<OperationProgressEventDto | null>(
    null,
  );
  const activeTaskIdRef = useRef<string | null>(null);

  useEffect(() => {
    if (!confirmBatch) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !undoing) {
        e.preventDefault();
        setConfirmBatch(null);
        setUndoError(null);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [confirmBatch, undoing]);

  const handleConfirmUndo = useCallback(async () => {
    if (!confirmBatch || undoing) return;
    const bridge = getDesktopBridge();
    if (typeof bridge.undoWofBatch !== "function") {
      const msg = "当前运行桥接不支持撤销 WOF 压缩批次";
      setUndoError(msg);
      onUndoFailed(confirmBatch, msg);
      return;
    }

    const taskId = `wof-undo-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
    activeTaskIdRef.current = taskId;
    setUndoing(true);
    setCancelling(false);
    setUndoError(null);
    setProgress(null);

    let unlisten: (() => void) | null = null;
    try {
      if (typeof bridge.subscribeOperationProgress === "function") {
        unlisten = await bridge.subscribeOperationProgress((evt) => {
          if (evt.task_id === taskId) {
            setProgress(evt);
          }
        });
      }

      const result = await bridge.undoWofBatch({
        batch_id: confirmBatch.batch_id,
        task_id: taskId,
      });
      const finishedBatch = confirmBatch;
      setConfirmBatch(null);
      onUndoCompleted(finishedBatch, result);
    } catch (err: unknown) {
      const norm = normalizeCommandError(err);
      const msg = norm.message || "撤销 WOF 压缩批次失败";
      setUndoError(msg);
      onUndoFailed(confirmBatch, msg);
    } finally {
      unlisten?.();
      activeTaskIdRef.current = null;
      setUndoing(false);
      setCancelling(false);
      setProgress(null);
    }
  }, [confirmBatch, onUndoCompleted, onUndoFailed, undoing]);

  const handleCancelUndo = useCallback(async () => {
    const taskId = activeTaskIdRef.current;
    const bridge = getDesktopBridge();
    if (!taskId || typeof bridge.cancelOperation !== "function") return;
    setCancelling(true);
    try {
      await bridge.cancelOperation(taskId);
    } catch {
      // Best-effort cancellation; backend commits completed sub-batches cleanly.
    }
  }, []);

  const items = wofList?.items ?? [];
  const summary = wofList?.summary ?? null;
  const knownVolumes = Array.from(
    new Set([
      ...volumes.map((v) => v.volume.toUpperCase()),
      ...items.map((it) => it.volume.toUpperCase()),
    ]),
  ).sort();

  return (
    <div className="gov-tab-panel" data-testid="gov-panel-wof">
      <div className="gov-panel-toolbar">
        <p className="card-subtitle">
          WOF 应用原地透明压缩台账（<code className="mono">wof_compression_batches</code>
          ）：按批次记录每个压缩文件的 FRN 身份与算法，仅还原本次压缩且未变更的文件，应用升级替换的新文件自动安全跳过（
          <code className="mono">undo_skipped_changed</code>）。
        </p>

        <div className="row-actions gov-env-controls">
          <label className="picker-group">
            <span className="picker-label">批次状态</span>
            <select
              aria-label="按 WOF 批次状态筛选"
              className="select-input compact-select"
              value={statusFilter}
              onChange={(e) =>
                onChangeStatusFilter(e.target.value as "all" | WofBatchStatus)
              }
              data-testid="wof-status-filter"
            >
              <option value="all">全部状态</option>
              <option value="completed">已完成</option>
              <option value="partial">部分完成</option>
              <option value="interrupted">已中断（可撤销）</option>
              <option value="cancelled">已取消（可撤销）</option>
              <option value="partial_undone">部分撤销</option>
              <option value="undone">已完全撤销</option>
            </select>
          </label>

          <label className="picker-group">
            <span className="picker-label">来源磁盘</span>
            <select
              aria-label="按来源磁盘筛选 WOF 记录"
              className="select-input compact-select"
              value={volumeFilter}
              onChange={(e) => onChangeVolumeFilter(e.target.value)}
              data-testid="wof-volume-filter"
            >
              <option value="all">全部盘符</option>
              {knownVolumes.map((v) => (
                <option key={v} value={v}>
                  {v}\
                </option>
              ))}
            </select>
          </label>
        </div>
      </div>

      {wofList && wofList.recovered_interrupted_count > 0 && (
        <div
          className="callout warn callout-compact"
          role="status"
          data-testid="wof-recovered-interrupted-banner"
        >
          <AlertTriangle size={14} aria-hidden="true" />
          <div className="callout-body">
            <span>
              已自动恢复 {wofList.recovered_interrupted_count}{" "}
              个上次异常中断的 WOF 压缩批次为「已中断」状态；此前已完成提交的小批文件均保留台账，支持一键撤销。
            </span>
          </div>
        </div>
      )}

      {summary && (
        <div className="wof-summary-strip mono" data-testid="wof-summary-strip">
          <span>累计批次：{summary.total_batches}</span>
          <span>可撤销批次：{summary.active_undoable_batches}</span>
          <span>已压缩文件：{formatCount(summary.total_compressed_files)}</span>
          <span className="tone-green">
            累计节省物理空间：{formatBytes(summary.total_saved_bytes)}
          </span>
        </div>
      )}

      <div className="gov-table-scroll">
        {loading && items.length === 0 ? (
          <div className="gov-empty" aria-busy="true">
            <Loader2 size={16} className="spin" aria-hidden="true" />
            <span>正在读取 WOF 透明压缩台账…</span>
          </div>
        ) : items.length === 0 ? (
          <div className="gov-empty" data-testid="wof-empty-state">
            <HardDrive size={22} aria-hidden="true" />
            <div>
              <strong>暂无符合条件的 WOF 压缩记录</strong>
              <p className="card-subtitle">
                可在右侧处置抽屉对符合条件的普通应用目录执行「WOF 原地透明压缩」，所有批次将持久化记录于此并支持一键撤销。
              </p>
            </div>
          </div>
        ) : (
          <>
            <table className="gov-table" data-testid="wof-batches-table">
              <thead>
                <tr>
                  <th>目标目录与批次</th>
                  <th>算法 / 状态</th>
                  <th className="col-right">文件明细</th>
                  <th className="col-right">物理空间变化</th>
                  <th>记录时间</th>
                  <th className="col-right">操作</th>
                </tr>
              </thead>
              <tbody>
                {items.map((batch) => {
                  const tone = getWofStatusTone(batch.status);
                  return (
                    <tr
                      key={batch.batch_id}
                      data-testid={`wof-batch-row-${batch.batch_id}`}
                    >
                      <td className="gov-path-cell">
                        <div className="gov-path-row">
                          <span
                            className="mono truncate"
                            title={batch.root_path}
                            data-testid={`wof-batch-path-${batch.batch_id}`}
                          >
                            {batch.root_path}
                          </span>
                          {onOpenInExplorer && onCopyPath && (
                            <RowQuickActions
                              fullPath={batch.root_path}
                              displayName={batch.root_path}
                              onOpenInExplorer={onOpenInExplorer}
                              onCopyPath={onCopyPath}
                            />
                          )}
                        </div>
                        <div className="gov-cell-sub mono">
                          {batch.volume}\ · 批次 {batch.batch_id}
                        </div>
                      </td>

                      <td>
                        <div className="wof-status-cell">
                          <span className="meta-chip mono">
                            {batch.algorithm.toUpperCase()}
                          </span>
                          <span
                            className={`meta-chip wof-status-chip is-${tone}`}
                            data-testid={`wof-batch-status-${batch.batch_id}`}
                          >
                            {WOF_STATUS_LABELS[batch.status]}
                          </span>
                        </div>
                      </td>

                      <td className="col-right mono">
                        <div>
                          压缩 {formatCount(batch.files_compressed)} /{" "}
                          {formatCount(batch.total_candidates)}
                        </div>
                        <div className="gov-cell-sub">
                          待撤销 {formatCount(batch.undoable_files)} · 已撤销{" "}
                          {formatCount(batch.undone_files)}
                          {batch.undo_skipped_changed_files > 0 && (
                            <span
                              className="tone-amber"
                              title="撤销时检测到文件身份/内容已被应用升级替换，已安全跳过"
                              data-testid={`wof-batch-skipped-changed-${batch.batch_id}`}
                            >
                              {" "}
                              · 升级跳过 {formatCount(batch.undo_skipped_changed_files)}
                            </span>
                          )}
                        </div>
                      </td>

                      <td className="col-right mono">
                        <div className="tone-green">
                          实省 {formatBytes(batch.saved_bytes)}
                        </div>
                        <div className="gov-cell-sub">
                          {formatBytes(batch.before_physical_bytes)} →{" "}
                          {formatBytes(batch.after_physical_bytes)}
                        </div>
                      </td>

                      <td className="mono gov-time-cell">
                        <div>{formatTimestamp(batch.created_at_ms)}</div>
                        {batch.undone_at_ms && (
                          <div className="gov-cell-sub">
                            撤销于 {formatTimestamp(batch.undone_at_ms)}
                          </div>
                        )}
                      </td>

                      <td className="col-right">
                        {batch.can_undo ? (
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={undoing}
                            onClick={() => {
                              setUndoError(null);
                              setConfirmBatch(batch);
                            }}
                            title={`仅还原本次压缩的 ${batch.undoable_files} 个文件（需 ${batch.volume} 剩余 ≥ ${formatBytes(batch.undo_required_space_bytes)}）`}
                            data-testid={`btn-wof-undo-${batch.batch_id}`}
                          >
                            <RotateCcw size={12} aria-hidden="true" />
                            <span>一键撤销本次压缩</span>
                          </button>
                        ) : (
                          <span
                            className="detail-muted"
                            data-testid={`wof-undo-done-${batch.batch_id}`}
                          >
                            {batch.status === "undone"
                              ? "已撤销"
                              : batch.status === "running"
                                ? "执行中"
                                : "无可撤销项"}
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>

            {wofList && (
              <div className="gov-audit-footer" data-testid="wof-pagination-bar">
                <span className="detail-muted mono">
                  已显示 {items.length} / {wofList.filtered_count} 条批次（总计{" "}
                  {wofList.total_count} 条）
                </span>
                {wofList.has_more && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={loadingMore || loading}
                    onClick={onLoadMore}
                    data-testid="btn-wof-load-more"
                  >
                    {loadingMore ? (
                      <Loader2 size={12} className="spin" aria-hidden="true" />
                    ) : null}
                    <span>{loadingMore ? "加载中…" : "加载更多"}</span>
                  </button>
                )}
              </div>
            )}
          </>
        )}
      </div>

      {/* One-Click WOF Batch Undo Transparent Confirmation Modal */}
      {confirmBatch && (
        <div
          className="modal-backdrop"
          role="presentation"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget && !undoing) {
              setConfirmBatch(null);
              setUndoError(null);
            }
          }}
        >
          <div
            className="modal-box"
            role="dialog"
            aria-modal="true"
            aria-labelledby="wof-undo-modal-title"
            data-testid="wof-undo-confirm-modal"
          >
            <div className="modal-head">
              <div className="modal-title-group">
                <RotateCcw size={16} color="var(--amber)" aria-hidden="true" />
                <h2 id="wof-undo-modal-title" className="modal-title">
                  确认仅撤销本次 WOF 压缩
                </h2>
              </div>
              <button
                type="button"
                className="icon-btn"
                aria-label="关闭撤销确认弹窗"
                disabled={undoing}
                onClick={() => {
                  setConfirmBatch(null);
                  setUndoError(null);
                }}
              >
                <X size={14} aria-hidden="true" />
              </button>
            </div>

            <div className="modal-body">
              <div className="callout info callout-compact">
                <ShieldCheck size={14} aria-hidden="true" />
                <div className="callout-body">
                  <span>
                    <strong>幂等安全边界：</strong>
                    仅还原本次批次新压缩且 FRN 身份与 WOF 状态仍一致的{" "}
                    <strong className="mono">
                      {formatCount(confirmBatch.undoable_files)}
                    </strong>{" "}
                    个文件；应用升级替换的新文件会自动安全跳过（
                    <code className="mono">undo_skipped_changed</code>
                    ），绝不误改新文件。
                  </span>
                </div>
              </div>

              <div className="wof-undo-meta mono">
                <div>目标目录：{confirmBatch.root_path}</div>
                <div>
                  批次 ID：{confirmBatch.batch_id} · 算法：
                  {confirmBatch.algorithm.toUpperCase()}
                </div>
                <div>
                  预计解压膨胀 + 64 MiB 缓冲需 {confirmBatch.volume} 剩余空间：
                  <strong>
                    {formatBytes(confirmBatch.undo_required_space_bytes)}
                  </strong>
                </div>
              </div>

              {undoing && (
                <div
                  className="operation-progress-card"
                  role="status"
                  aria-live="polite"
                  data-testid="wof-undo-progress"
                >
                  <div className="operation-progress-head">
                    <span className="operation-progress-phase">
                      <Loader2 size={13} className="spin" aria-hidden="true" />
                      <span>
                        {progress?.phase_label || "正在逐小批复验身份并解压还原…"}
                      </span>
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
                </div>
              )}

              {undoError && (
                <div
                  className="callout danger callout-compact"
                  role="alert"
                  data-testid="wof-undo-error"
                >
                  <AlertTriangle size={14} aria-hidden="true" />
                  <div className="callout-body">{undoError}</div>
                </div>
              )}
            </div>

            <div className="modal-foot">
              {undoing ? (
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={cancelling}
                  onClick={() => void handleCancelUndo()}
                  data-testid="btn-wof-undo-cancel-running"
                >
                  <Square size={11} aria-hidden="true" />
                  <span>{cancelling ? "正在取消…" : "安全取消"}</span>
                </button>
              ) : (
                <>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      setConfirmBatch(null);
                      setUndoError(null);
                    }}
                    data-testid="btn-wof-undo-dismiss"
                  >
                    取消
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    onClick={() => void handleConfirmUndo()}
                    data-testid="btn-wof-undo-confirm"
                  >
                    <CheckCircle2 size={12} aria-hidden="true" />
                    <span>确认撤销本次压缩</span>
                  </button>
                </>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
