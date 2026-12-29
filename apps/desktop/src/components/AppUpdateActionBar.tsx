import {
  AlertTriangle,
  Download,
  ExternalLink,
  Loader2,
  RotateCcw,
  ShieldCheck,
  X,
} from "lucide-react";
import { useCallback, useMemo, useState } from "react";
import { formatBytes } from "../services/format";
import type {
  AppInstallKind,
  AppUpdateCheckResultDto,
  AppUpdateDownloadStateDto,
  AppUpdateInstallResultDto,
} from "../types/ipc";

export function formatInstallKindSummary(kind: AppInstallKind): string {
  switch (kind) {
    case "portable":
      return "绿色便携版（SHA-256 校验后原地替换程序文件，保留 data/ 数据目录并自动重启）";
    case "dev":
      return "开发编译模式（请前往 GitHub Releases 手动下载便携包）";
    case "read_only":
      return "只读程序目录（当前目录无写权限，请手动下载便携包覆盖）";
    default:
      return "手动更新（前往 GitHub Releases 下载）";
  }
}

export function computeDownloadPercent(
  state: AppUpdateDownloadStateDto | null,
): number | null {
  if (!state || !state.total_bytes || state.total_bytes <= 0) {
    return null;
  }
  const pct = Math.round((state.downloaded_bytes / state.total_bytes) * 100);
  return Math.max(0, Math.min(100, pct));
}

export function isDownloadMatchingRelease(
  downloadState: AppUpdateDownloadStateDto | null,
  appUpdate: AppUpdateCheckResultDto | null,
): boolean {
  if (!downloadState || !appUpdate?.latest_version) {
    return false;
  }
  return (
    downloadState.phase !== "idle" &&
    downloadState.target_version === appUpdate.latest_version
  );
}

export interface AppUpdateActionBarProps {
  appUpdate: AppUpdateCheckResultDto | null;
  downloadState: AppUpdateDownloadStateDto | null;
  hasActiveTasks?: boolean;
  onDownload: () => Promise<AppUpdateDownloadStateDto | null>;
  onCancelDownload: () => Promise<AppUpdateDownloadStateDto | null>;
  onInstall: (confirmedActiveTasks: boolean) => Promise<AppUpdateInstallResultDto | null>;
  onOpenReleaseUrl: (url: string) => void;
  compact?: boolean;
}

export function AppUpdateActionBar({
  appUpdate,
  downloadState,
  hasActiveTasks = false,
  onDownload,
  onCancelDownload,
  onInstall,
  onOpenReleaseUrl,
  compact = false,
}: AppUpdateActionBarProps) {
  const [startingDownload, setStartingDownload] = useState(false);
  const [startingInstall, setStartingInstall] = useState(false);
  const [confirmActiveForce, setConfirmActiveForce] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);

  const isMatchingVersion = isDownloadMatchingRelease(downloadState, appUpdate);
  const activeState = isMatchingVersion ? downloadState : null;
  const phase = activeState?.phase ?? "idle";
  const canAutoInstall = downloadState?.can_auto_install === true;
  const percent = computeDownloadPercent(activeState);
  const hasNewerVersion =
    appUpdate?.status === "update_available" || appUpdate?.status === "skipped";

  const releaseUrl =
    appUpdate?.release_url ||
    appUpdate?.repo_url ||
    "https://github.com/weiweimhy/diskpulse/releases";

  const installHint = useMemo(() => {
    if (!downloadState) return null;
    return formatInstallKindSummary(downloadState.install_kind);
  }, [downloadState]);

  const handleDownload = useCallback(async () => {
    if (startingDownload || startingInstall) return;
    setLocalError(null);
    setStartingDownload(true);
    try {
      const next = await onDownload();
      if (next?.phase === "error" && next.error_message) {
        setLocalError(next.error_message);
      }
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : String(err));
    } finally {
      setStartingDownload(false);
    }
  }, [startingDownload, startingInstall, onDownload]);

  const handleCancel = useCallback(async () => {
    setLocalError(null);
    try {
      await onCancelDownload();
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : String(err));
    }
  }, [onCancelDownload]);

  const handleInstall = useCallback(
    async (confirmed: boolean) => {
      if (startingInstall) return;
      if (hasActiveTasks && !confirmed) {
        setConfirmActiveForce(true);
        return;
      }
      setConfirmActiveForce(false);
      setLocalError(null);
      setStartingInstall(true);
      try {
        const res = await onInstall(confirmed);
        if (res && !res.started && res.error) {
          setLocalError(res.error);
        }
      } catch (err) {
        setLocalError(err instanceof Error ? err.message : String(err));
      } finally {
        setStartingInstall(false);
      }
    },
    [startingInstall, hasActiveTasks, onInstall],
  );

  const displayedError =
    localError || (phase === "error" ? activeState?.error_message ?? null : null);

  return (
    <div
      className={`app-update-installer-panel ${compact ? "is-compact" : ""}`}
      data-testid="app-update-action-bar"
    >
      {installHint && (
        <div className="app-update-install-mode-hint">
          <span>更新方式：{installHint}</span>
        </div>
      )}

      {(phase === "downloading" || phase === "verifying") && activeState && (
        <div
          className="app-update-progress-wrap"
          role="status"
          aria-live="polite"
          data-testid="app-update-progress"
        >
          <div className="app-update-progress-meta">
            <span>
              {phase === "verifying"
                ? "正在校验 SHA-256 完整性…"
                : `正在下载 ${activeState.asset_name ?? "绿色便携包"}…`}
            </span>
            <span className="mono">
              {phase === "downloading" && (
                <>
                  {formatBytes(activeState.downloaded_bytes)}
                  {activeState.total_bytes
                    ? ` / ${formatBytes(activeState.total_bytes)}`
                    : ""}
                  {percent !== null ? ` (${percent}%)` : ""}
                  {activeState.bytes_per_second > 0
                    ? ` · ${formatBytes(activeState.bytes_per_second)}/s`
                    : ""}
                </>
              )}
              {phase === "verifying" && "100%"}
            </span>
          </div>
          <div className="app-update-progress-track">
            <div
              className={`app-update-progress-fill ${
                phase === "verifying" || percent === null ? "is-indeterminate" : ""
              }`}
              style={percent !== null ? { width: `${percent}%` } : undefined}
            />
          </div>
        </div>
      )}

      {phase === "ready" && activeState?.verified && (
        <div
          className="callout safe callout-compact"
          role="status"
          data-testid="app-update-verified-banner"
        >
          <ShieldCheck size={14} aria-hidden="true" />
          <span>
            更新包已下载并通过 SHA-256 完整性校验
            {activeState.sha256_actual
              ? `（${activeState.sha256_actual.slice(0, 12)}…）`
              : ""}
            ，点击下方按钮立即退出并原地替换升级（用户 data/ 目录保持不变）。
          </span>
        </div>
      )}

      {phase === "installing" && (
        <div className="callout info callout-compact" role="status">
          <Loader2 size={14} className="spin" aria-hidden="true" />
          <span>正在退出并启动便携版原地更新器，完成后将自动重启 DiskPulse…</span>
        </div>
      )}

      {confirmActiveForce && (
        <div className="callout warn callout-compact" role="alert">
          <AlertTriangle size={14} aria-hidden="true" />
          <div className="app-update-confirm-inline">
            <span>当前仍有扫描或治理任务正在运行，继续更新将立即退出应用并中断任务。</span>
            <div className="action-row">
              <button
                type="button"
                className="btn btn-sm btn-danger"
                onClick={() => void handleInstall(true)}
                data-testid="btn-update-force-install"
              >
                确认强制退出并更新
              </button>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setConfirmActiveForce(false)}
              >
                取消
              </button>
            </div>
          </div>
        </div>
      )}

      {displayedError && (
        <div className="callout danger callout-compact" role="alert">
          <AlertTriangle size={14} aria-hidden="true" />
          <span>{displayedError}</span>
        </div>
      )}

      {!canAutoInstall && downloadState?.unsupported_reason && hasNewerVersion && (
        <div className="callout info callout-compact">
          <span>{downloadState.unsupported_reason}</span>
        </div>
      )}

      <div className="action-row app-update-actions-row">
        {hasNewerVersion && canAutoInstall && (phase === "idle" || phase === "cancelled" || phase === "error") && (
          <button
            type="button"
            className="btn btn-sm btn-primary"
            disabled={startingDownload}
            onClick={() => void handleDownload()}
            data-testid="btn-update-download"
          >
            {startingDownload ? (
              <Loader2 size={13} className="spin" aria-hidden="true" />
            ) : (
              <Download size={13} aria-hidden="true" />
            )}
            <span>
              {phase === "error" || phase === "cancelled"
                ? "重新下载更新包"
                : `下载并校验 v${appUpdate?.latest_version}`}
            </span>
          </button>
        )}

        {(phase === "downloading" || phase === "verifying") && (
          <button
            type="button"
            className="btn btn-sm"
            disabled={phase === "verifying"}
            onClick={() => void handleCancel()}
            data-testid="btn-update-cancel-download"
          >
            <X size={13} aria-hidden="true" />
            <span>取消下载</span>
          </button>
        )}

        {phase === "ready" && activeState?.verified && (
          <button
            type="button"
            className="btn btn-sm btn-primary"
            disabled={startingInstall}
            onClick={() => void handleInstall(false)}
            data-testid="btn-update-install-now"
          >
            {startingInstall ? (
              <Loader2 size={13} className="spin" aria-hidden="true" />
            ) : (
              <RotateCcw size={13} aria-hidden="true" />
            )}
            <span>立即退出并更新重启</span>
          </button>
        )}

        <button
          type="button"
          className="btn btn-sm"
          onClick={() => onOpenReleaseUrl(releaseUrl)}
          data-testid="btn-update-open-releases"
        >
          <ExternalLink size={12} aria-hidden="true" />
          <span>打开 GitHub Releases</span>
        </button>
      </div>
    </div>
  );
}
