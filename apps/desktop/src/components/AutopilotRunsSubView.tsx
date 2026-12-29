import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Loader2,
  RefreshCw,
  ShieldAlert,
  Terminal,
} from "lucide-react";
import { formatBytes, formatCount, formatTimestamp } from "../services/format";
import type {
  AutopilotRunListDto,
  AutopilotRunMode,
  AutopilotRunStatus,
  AutopilotRunTriggerSource,
} from "../types/ipc";

const TRIGGER_SOURCE_LABELS: Record<AutopilotRunTriggerSource, string> = {
  desktop_scheduler: "桌面定时调度",
  cli_headless: "无头 CLI",
  manual_test: "手动触发",
};

const RUN_MODE_LABELS: Record<AutopilotRunMode, string> = {
  dry_run: "只读预检",
  auto_execute: "受控自动执行",
};

const RUN_STATUS_META: Record<
  AutopilotRunStatus,
  { label: string; className: string }
> = {
  running: { label: "运行中", className: "status-muted" },
  succeeded: { label: "成功", className: "status-ok" },
  partial: { label: "部分完成", className: "status-warn" },
  blocked: { label: "安全拦截", className: "status-warn" },
  failed: { label: "失败", className: "status-danger" },
  skipped_cooldown: { label: "冷却跳过", className: "status-muted" },
  interrupted: { label: "中断已恢复", className: "status-danger" },
};

export interface AutopilotRunsSubViewProps {
  runsList: AutopilotRunListDto | null;
  loading: boolean;
  loadingMore: boolean;
  triggerFilter: "all" | AutopilotRunTriggerSource;
  modeFilter: "all" | AutopilotRunMode;
  statusFilter: "all" | AutopilotRunStatus;
  onChangeTriggerFilter: (next: "all" | AutopilotRunTriggerSource) => void;
  onChangeModeFilter: (next: "all" | AutopilotRunMode) => void;
  onChangeStatusFilter: (next: "all" | AutopilotRunStatus) => void;
  onRefresh: () => void;
  onLoadMore: () => void;
}

export function AutopilotRunsSubView({
  runsList,
  loading,
  loadingMore,
  triggerFilter,
  modeFilter,
  statusFilter,
  onChangeTriggerFilter,
  onChangeModeFilter,
  onChangeStatusFilter,
  onRefresh,
  onLoadMore,
}: AutopilotRunsSubViewProps) {
  const summary = runsList?.summary ?? null;
  const items = runsList?.items ?? [];
  const totalCount = runsList?.total_count ?? items.length;
  const hasMore = Boolean(runsList?.has_more);

  return (
    <div
      className="gov-audit-section gov-audit-standalone"
      data-testid="audit-subpanel-autopilot"
    >
      <div className="gov-audit-header">
        <div className="gov-audit-title-group">
          <Terminal size={15} aria-hidden="true" />
          <h2 className="gov-section-title">自治定时与无头 CLI 执行记录</h2>
          {summary && (
            <span
              className="gov-cell-sub mono"
              data-testid="autopilot-runs-summary"
            >
              共 {formatCount(summary.total_runs)} 次 · 成功{" "}
              {formatCount(summary.succeeded_runs)} · 拦截{" "}
              {formatCount(summary.blocked_runs)} · 累计实释{" "}
              {formatBytes(summary.total_reclaimed_bytes)}
            </span>
          )}
        </div>

        <div className="gov-audit-filters">
          <select
            aria-label="按触发来源筛选自治执行记录"
            className="select-input compact-select"
            value={triggerFilter}
            onChange={(e) =>
              onChangeTriggerFilter(
                e.target.value as "all" | AutopilotRunTriggerSource,
              )
            }
            data-testid="autopilot-runs-trigger-filter"
          >
            <option value="all">全部触发来源</option>
            <option value="desktop_scheduler">桌面定时调度</option>
            <option value="cli_headless">无头 CLI</option>
            <option value="manual_test">手动触发</option>
          </select>

          <select
            aria-label="按执行模式筛选自治执行记录"
            className="select-input compact-select-sm"
            value={modeFilter}
            onChange={(e) =>
              onChangeModeFilter(e.target.value as "all" | AutopilotRunMode)
            }
            data-testid="autopilot-runs-mode-filter"
          >
            <option value="all">全部模式</option>
            <option value="dry_run">仅只读预检</option>
            <option value="auto_execute">仅受控自动执行</option>
          </select>

          <select
            aria-label="按运行状态筛选自治执行记录"
            className="select-input compact-select-sm"
            value={statusFilter}
            onChange={(e) =>
              onChangeStatusFilter(e.target.value as "all" | AutopilotRunStatus)
            }
            data-testid="autopilot-runs-status-filter"
          >
            <option value="all">全部状态</option>
            <option value="succeeded">成功</option>
            <option value="partial">部分完成</option>
            <option value="blocked">安全拦截</option>
            <option value="failed">失败</option>
            <option value="interrupted">中断已恢复</option>
            <option value="skipped_cooldown">冷却跳过</option>
          </select>

          <button
            type="button"
            className="btn btn-sm"
            onClick={onRefresh}
            disabled={loading}
            data-testid="btn-autopilot-runs-refresh"
          >
            <RefreshCw
              size={12}
              className={loading ? "spin" : undefined}
              aria-hidden="true"
            />
            <span>刷新</span>
          </button>
        </div>
      </div>

      {summary && summary.interrupted_runs > 0 && (
        <div
          className="callout warn callout-compact"
          role="status"
          data-testid="autopilot-runs-interrupted-callout"
        >
          <AlertTriangle size={14} aria-hidden="true" />
          <span>
            检测到 {summary.interrupted_runs}{" "}
            次进程意外中断的自治任务记录，启动时已通过独占文件锁自动收口为「中断已恢复」。
          </span>
        </div>
      )}

      {items.length > 0 ? (
        <>
          <div
            className="autopilot-runs-list"
            data-testid="autopilot-runs-list"
          >
            {items.map((run) => {
              const statusMeta = RUN_STATUS_META[run.status] ?? {
                label: run.status,
                className: "status-muted",
              };
              const durationMs =
                typeof run.finished_at_ms === "number" &&
                run.finished_at_ms >= run.started_at_ms
                  ? run.finished_at_ms - run.started_at_ms
                  : null;
              return (
                <div
                  key={run.run_id}
                  className={`autopilot-run-row is-${run.status}`}
                  data-testid={`autopilot-run-row-${run.run_id}`}
                >
                  <div className="autopilot-run-row-top">
                    <span className="mono gov-audit-time">
                      {formatTimestamp(run.started_at_ms)}
                    </span>
                    <span className={`status-pill ${statusMeta.className}`}>
                      {run.status === "succeeded" ? (
                        <CheckCircle2 size={11} aria-hidden="true" />
                      ) : run.status === "blocked" ||
                        run.status === "failed" ||
                        run.status === "interrupted" ? (
                        <ShieldAlert size={11} aria-hidden="true" />
                      ) : (
                        <Activity size={11} aria-hidden="true" />
                      )}
                      <span>{statusMeta.label}</span>
                    </span>
                    <span className="meta-chip">
                      {RUN_MODE_LABELS[run.mode] ?? run.mode}
                    </span>
                    <span className="meta-chip">
                      {TRIGGER_SOURCE_LABELS[run.trigger_source] ??
                        run.trigger_source}
                    </span>
                    {run.schedule_id && (
                      <code className="meta-chip mono" title={run.schedule_id}>
                        {run.schedule_id}
                      </code>
                    )}
                    {durationMs !== null && (
                      <span className="detail-muted mono">
                        <Clock size={10} aria-hidden="true" /> {durationMs} ms
                      </span>
                    )}
                  </div>

                  <div className="autopilot-run-summary">{run.summary}</div>

                  <div className="autopilot-run-metrics mono">
                    <span>
                      候选 {formatCount(run.candidates_found)} · 处理{" "}
                      {formatCount(run.items_processed)}
                    </span>
                    <span
                      className={
                        run.reclaimed_bytes > 0 ? "tone-green" : "detail-muted"
                      }
                    >
                      源卷实释 {formatBytes(run.reclaimed_bytes)}
                    </span>
                    <span>
                      跨盘隔离 {formatBytes(run.cross_volume_moved_bytes)}
                    </span>
                    <span>
                      同盘暂存 {formatBytes(run.same_volume_staged_bytes)}
                    </span>
                    <span>
                      待异步脱水 {formatBytes(run.pending_async_bytes)}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>

          {hasMore && (
            <div className="gov-audit-footer">
              <button
                type="button"
                className="btn btn-sm"
                disabled={loadingMore || loading}
                onClick={onLoadMore}
                data-testid="btn-autopilot-runs-load-more"
              >
                {loadingMore && (
                  <Loader2 size={12} className="spin" aria-hidden="true" />
                )}
                <span>
                  {loadingMore
                    ? "正在加载更多…"
                    : `加载更多（已加载 ${items.length} / ${totalCount} 条）`}
                </span>
              </button>
            </div>
          )}
        </>
      ) : (
        <div className="empty-state" data-testid="autopilot-runs-empty">
          {loading
            ? "正在加载自治执行记录…"
            : "暂无符合筛选条件的定时治理或无头 CLI 执行记录。"}
        </div>
      )}
    </div>
  );
}
