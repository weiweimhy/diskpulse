import {
  ArrowUpCircle,
  BookMarked,
  Database,
  Download,
  EyeOff,
  FolderOpen,
  HelpCircle,
  LockOpen,
  Shield,
  ShieldCheck,
  X,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import {
  formatBytes,
  formatCount,
  formatCountdownMs,
  formatDurationMs,
} from "../services/format";
import type {
  AppUpdateCheckResultDto,
  AppUpdateDownloadStateDto,
  DataDirOpenTarget,
  DataDirResolution,
  HelperStatus,
  SentinelServiceStatusDto,
  TreeStats,
  VolumeSummary,
} from "../types/ipc";
import { RiskBadge } from "./RiskBadge";

export interface StatusBarProps {
  helperStatus: HelperStatus;
  sentinelStatus?: SentinelServiceStatusDto | null;
  onReleaseHelper: () => void;
  onOpenSentinelSettings?: () => void;
  releasingHelper?: boolean;
  summary?: VolumeSummary | null;
  treeStats?: TreeStats | null;
  dataDir: DataDirResolution;
  builtinRuleCount: number;
  userRuleCount: number;
  ignoredPathCount?: number;
  onOpenRulesManager?: (tab: "rules" | "ignored") => void;
  onOpenDataDir?: (target: DataDirOpenTarget) => void;
  appVersion?: string;
  appUpdate?: AppUpdateCheckResultDto | null;
  appUpdateDownload?: AppUpdateDownloadStateDto | null;
  onOpenUpdateModal?: () => void;
}

function formatHelperLabel(
  status: HelperStatus,
  sentinelStatus?: SentinelServiceStatusDto | null,
): string {
  if (status.backend_kind === "windows_service" || sentinelStatus?.running) {
    return "后台实时监控中";
  }
  switch (status.state) {
    case "connected": {
      const countdown =
        status.remaining_idle_ms != null
          ? ` · ${formatCountdownMs(status.remaining_idle_ms)}`
          : "";
      return status.is_elevated
        ? `管理员助手就绪${countdown}`
        : `扫描助手已连接${countdown}`;
    }
    case "starting":
      return "助手启动中…";
    case "releasing":
      return "正在释放权限…";
    case "unavailable":
      return "提权助手暂不可用";
    case "stopped":
    default:
      return "普通权限运行";
  }
}

export function StatusBar({
  helperStatus,
  sentinelStatus = null,
  onReleaseHelper,
  onOpenSentinelSettings,
  releasingHelper = false,
  summary,
  treeStats,
  dataDir,
  builtinRuleCount,
  userRuleCount,
  ignoredPathCount = 0,
  onOpenRulesManager,
  onOpenDataDir,
  appVersion,
  appUpdate = null,
  appUpdateDownload = null,
  onOpenUpdateModal,
}: StatusBarProps) {
  const [openPopover, setOpenPopover] = useState<"legend" | "storage" | null>(
    null,
  );
  const barRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (!openPopover) return;
    const onPointerDown = (e: MouseEvent) => {
      if (barRef.current && !barRef.current.contains(e.target as Node)) {
        setOpenPopover(null);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        setOpenPopover(null);
      }
    };
    window.addEventListener("mousedown", onPointerDown);
    window.addEventListener("keydown", onKeyDown, true);
    return () => {
      window.removeEventListener("mousedown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown, true);
    };
  }, [openPopover]);

  const isSentinelMode =
    helperStatus.backend_kind === "windows_service" ||
    Boolean(sentinelStatus?.running);
  const isHelperActive = helperStatus.state === "connected";
  const isPortable = dataDir.mode === "portable";
  const dotClass = isSentinelMode
    ? "status-dot connected"
    : helperStatus.state === "connected"
      ? "status-dot connected"
      : helperStatus.state === "starting" || helperStatus.state === "releasing"
        ? "status-dot accent"
        : helperStatus.state === "unavailable"
          ? "status-dot warn"
          : "status-dot";

  return (
    <footer
      ref={barRef}
      className="statusbar"
      aria-label="桌面状态栏"
      data-testid="desktop-statusbar"
    >
      <div className="statusbar-left">
        <div
          className={`statusbar-segment statusbar-helper ${isHelperActive || isSentinelMode ? "elevated" : ""} ${isSentinelMode && onOpenSentinelSettings ? "is-clickable" : ""}`}
          data-testid="helper-status-pill"
          role={isSentinelMode && onOpenSentinelSettings ? "button" : undefined}
          tabIndex={isSentinelMode && onOpenSentinelSettings ? 0 : undefined}
          onClick={
            isSentinelMode && onOpenSentinelSettings
              ? onOpenSentinelSettings
              : undefined
          }
          onKeyDown={
            isSentinelMode && onOpenSentinelSettings
              ? (e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    onOpenSentinelSettings();
                  }
                }
              : undefined
          }
          title={
            isSentinelMode
              ? `后台哨兵服务守护中（PID ${helperStatus.helper_pid ?? sentinelStatus?.pid ?? "—"}），点击前往高级设置`
              : isHelperActive
                ? `按需提权助手运行中（PID ${helperStatus.helper_pid ?? "—"}），空闲 5 分钟自动退出，也可随时手动释放`
                : "主界面始终以普通用户权限运行，仅扫描或系统瘦身时按需申请管理员权限"
          }
        >
          <span className={dotClass} aria-hidden="true" />
          <Shield size={11} aria-hidden="true" />
          <span>{formatHelperLabel(helperStatus, sentinelStatus)}</span>
          {isHelperActive && !isSentinelMode && (
            <button
              type="button"
              className="statusbar-release-btn"
              onClick={onReleaseHelper}
              disabled={releasingHelper}
              data-testid="btn-release-helper"
              title="立即退出提权助手，已扫描结果继续保留在内存中"
            >
              <LockOpen size={10} aria-hidden="true" />
              <span>{releasingHelper ? "释放中…" : "释放权限"}</span>
            </button>
          )}
        </div>

        {summary && (
          <div
            className="statusbar-segment statusbar-scan-meta mono"
            data-testid="statusbar-scan-meta"
            title={
              treeStats && treeStats.hardlink_deduped_bytes > 0
                ? `已自动去重硬链接共享体积 ${formatBytes(treeStats.hardlink_deduped_bytes)}，避免重复统计`
                : undefined
            }
          >
            <span>
              {summary.scan_mode === "walk_fallback" ? "普通扫描" : "极速扫描"}{" "}
              {formatDurationMs(summary.scan_duration_ms)}
            </span>
            <span className="statusbar-sep">·</span>
            <span>
              {formatCount(summary.total_files)} 文件 /{" "}
              {formatCount(summary.total_dirs)} 文件夹
            </span>
          </div>
        )}
      </div>

      <div className="statusbar-right">
        <div className="statusbar-popover-anchor">
          <button
            type="button"
            className={`statusbar-btn ${openPopover === "storage" ? "active" : ""}`}
            onClick={() =>
              setOpenPopover((cur) => (cur === "storage" ? null : "storage"))
            }
            aria-expanded={openPopover === "storage"}
            data-testid="data-dir-card"
            title={`数据目录：${dataDir.root} · ${builtinRuleCount} 条内置规则${userRuleCount > 0 ? ` + ${userRuleCount} 条自定义` : ""}`}
          >
            <Database size={11} aria-hidden="true" />
            <span>存储与规则</span>
            {isPortable && (
              <span className="statusbar-mode-tag portable">便携</span>
            )}
          </button>

          {openPopover === "storage" && (
            <div
              className="statusbar-popover"
              role="dialog"
              aria-label="数据存储与离线规则详情"
              data-testid="storage-popover"
            >
              <div className="popover-head">
                <strong>数据存储与规则库</strong>
                <button
                  type="button"
                  className="icon-btn"
                  aria-label="关闭存储详情"
                  onClick={() => setOpenPopover(null)}
                >
                  <X size={12} aria-hidden="true" />
                </button>
              </div>
              <div className="popover-kv">
                <span className="popover-k">存储模式</span>
                <span className="popover-v">
                  {isPortable ? "绿色便携目录（程序同级 data）" : "用户目录回退（LocalAppData）"}
                </span>
              </div>
              <div className="popover-kv">
                <span className="popover-k">当前数据根路径</span>
                <span className="popover-v path-break" data-testid="data-dir-root">{dataDir.root}</span>
              </div>
              <div className="popover-kv">
                <span className="popover-k">离线识别规则</span>
                <span className="popover-v mono">
                  {builtinRuleCount} 条内置规则
                  {userRuleCount > 0 ? ` + ${userRuleCount} 条个人规则` : ""}
                </span>
              </div>
              {ignoredPathCount > 0 && (
                <div className="popover-kv">
                  <span className="popover-k">路径忽略白名单</span>
                  <span className="popover-v mono">
                    已忽略 {ignoredPathCount} 项
                  </span>
                </div>
              )}
              {(onOpenRulesManager || onOpenDataDir) && (
                <div className="popover-action-strip">
                  {onOpenRulesManager && (
                    <div className="action-row">
                      <button
                        type="button"
                        className="btn btn-sm btn-primary"
                        onClick={() => {
                          setOpenPopover(null);
                          onOpenRulesManager("rules");
                        }}
                        data-testid="btn-statusbar-manage-rules"
                      >
                        <BookMarked size={11} aria-hidden="true" />
                        <span>管理个人规则</span>
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => {
                          setOpenPopover(null);
                          onOpenRulesManager("ignored");
                        }}
                        data-testid="btn-statusbar-manage-ignored"
                      >
                        <EyeOff size={11} aria-hidden="true" />
                        <span>
                          忽略列表
                          {ignoredPathCount > 0 ? ` (${ignoredPathCount})` : ""}
                        </span>
                      </button>
                    </div>
                  )}
                  {onOpenDataDir && (
                    <div className="action-row">
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => {
                          setOpenPopover(null);
                          onOpenDataDir("user_rules_dir");
                        }}
                        data-testid="btn-statusbar-open-rules-dir"
                      >
                        <FolderOpen size={11} aria-hidden="true" />
                        <span>打开 rules/</span>
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => {
                          setOpenPopover(null);
                          onOpenDataDir("data_dir");
                        }}
                        data-testid="btn-statusbar-open-data-dir"
                      >
                        <FolderOpen size={11} aria-hidden="true" />
                        <span>打开 data/</span>
                      </button>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>

        {onOpenUpdateModal && (
          <button
            type="button"
            className={`statusbar-btn statusbar-update-btn ${
              appUpdateDownload?.phase === "ready" && appUpdateDownload.verified
                ? "is-ready"
                : appUpdateDownload?.phase === "downloading" ||
                    appUpdateDownload?.phase === "verifying"
                  ? "is-downloading"
                  : appUpdate?.status === "update_available"
                    ? "is-available"
                    : ""
            }`}
            onClick={onOpenUpdateModal}
            data-testid="btn-statusbar-update"
            title={
              appUpdate?.status === "update_available" && appUpdate.latest_version
                ? `发现新版本 v${appUpdate.latest_version}，点击查看更新日志并一键升级`
                : `当前版本 v${appVersion || appUpdate?.current_version || ""}，点击检查更新`
            }
          >
            {appUpdateDownload?.phase === "ready" && appUpdateDownload.verified ? (
              <>
                <ShieldCheck size={11} aria-hidden="true" />
                <span>更新就绪 · 重启安装</span>
              </>
            ) : appUpdateDownload?.phase === "downloading" ? (
              <>
                <Download size={11} aria-hidden="true" />
                <span>
                  更新下载中
                  {appUpdateDownload.total_bytes && appUpdateDownload.total_bytes > 0
                    ? ` ${Math.min(100, Math.round((appUpdateDownload.downloaded_bytes / appUpdateDownload.total_bytes) * 100))}%`
                    : "…"}
                </span>
              </>
            ) : appUpdateDownload?.phase === "verifying" ? (
              <>
                <ShieldCheck size={11} aria-hidden="true" />
                <span>校验更新包…</span>
              </>
            ) : appUpdate?.status === "update_available" && appUpdate.latest_version ? (
              <>
                <ArrowUpCircle size={11} aria-hidden="true" />
                <span>新版本 v{appUpdate.latest_version}</span>
              </>
            ) : (
              <span className="mono">v{appVersion || appUpdate?.current_version || "2.0.0"}</span>
            )}
          </button>
        )}

        <div className="statusbar-popover-anchor">
          <button
            type="button"
            className={`statusbar-btn ${openPopover === "legend" ? "active" : ""}`}
            onClick={() =>
              setOpenPopover((cur) => (cur === "legend" ? null : "legend"))
            }
            aria-expanded={openPopover === "legend"}
            aria-label="五态语义风险图例"
            data-testid="btn-risk-legend"
          >
            <HelpCircle size={11} aria-hidden="true" />
            <span>风险图例</span>
          </button>

          {openPopover === "legend" && (
            <div
              className="statusbar-popover statusbar-popover-wide"
              role="dialog"
              aria-label="五态语义风险图例"
              data-testid="risk-legend-popover"
            >
              <div className="popover-head">
                <strong>五态风险语义说明</strong>
                <button
                  type="button"
                  className="icon-btn"
                  aria-label="关闭风险图例"
                  onClick={() => setOpenPopover(null)}
                >
                  <X size={12} aria-hidden="true" />
                </button>
              </div>
              <div className="legend-popover-list">
                <div className="legend-popover-item">
                  <RiskBadge state="safe" showTitle={false} />
                  <span>临时缓存、日志或卸载残留，可放心清理</span>
                </div>
                <div className="legend-popover-item">
                  <RiskBadge state="command" showTitle={false} />
                  <span>需调用系统或官方命令瘦身（休眠、系统还原、虚拟盘等）</span>
                </div>
                <div className="legend-popover-item">
                  <RiskBadge state="migrate" showTitle={false} />
                  <span>大模型或重要数据，建议无损搬到其他磁盘</span>
                </div>
                <div className="legend-popover-item">
                  <RiskBadge state="forbidden" showTitle={false} />
                  <span>系统关键文件，已锁定禁止误删</span>
                </div>
                <div className="legend-popover-item">
                  <RiskBadge state="unknown" showTitle={false} />
                  <span>未归类的陌生大文件夹，可查看内部成分后自行判断</span>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </footer>
  );
}
