import {
  ArrowRight,
  ArrowUpCircle,
  ExternalLink,
  RefreshCw,
  Settings,
  SkipForward,
  Undo2,
  X,
} from "lucide-react";
import { useEffect } from "react";
import type {
  AppUpdateCheckResultDto,
  AppUpdateDownloadStateDto,
  AppUpdateInstallResultDto,
} from "../types/ipc";
import { AppUpdateActionBar } from "./AppUpdateActionBar";

export interface AppUpdateModalProps {
  open: boolean;
  appUpdate: AppUpdateCheckResultDto | null;
  checking: boolean;
  downloadState: AppUpdateDownloadStateDto | null;
  skippedVersion?: string | null;
  hasActiveTasks?: boolean;
  onClose: () => void;
  onRecheck: () => Promise<void>;
  onDownload: () => Promise<AppUpdateDownloadStateDto | null>;
  onCancelDownload: () => Promise<AppUpdateDownloadStateDto | null>;
  onInstall: (confirmedActiveTasks: boolean) => Promise<AppUpdateInstallResultDto | null>;
  onSetSkippedVersion: (version: string | null) => Promise<void>;
  onOpenSettings: () => void;
  onOpenReleaseUrl: (url: string) => void;
}

function formatPublishedDate(raw?: string | null): string | null {
  if (!raw) return null;
  const ms = Date.parse(raw);
  if (!Number.isFinite(ms)) return null;
  try {
    return new Date(ms).toLocaleDateString();
  } catch {
    return null;
  }
}

export function AppUpdateModal({
  open,
  appUpdate,
  checking,
  downloadState,
  skippedVersion = null,
  hasActiveTasks = false,
  onClose,
  onRecheck,
  onDownload,
  onCancelDownload,
  onInstall,
  onSetSkippedVersion,
  onOpenSettings,
  onOpenReleaseUrl,
}: AppUpdateModalProps) {
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && downloadState?.phase !== "installing") {
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, [open, downloadState?.phase, onClose]);

  if (!open) return null;

  const isDownloading = downloadState?.phase === "downloading";
  const isInstalling = downloadState?.phase === "installing";
  const publishedDate = formatPublishedDate(appUpdate?.published_at);
  const effectiveSkipped = skippedVersion ?? appUpdate?.skipped_version ?? null;
  const releaseUrl =
    appUpdate?.release_url ||
    appUpdate?.repo_url ||
    "https://github.com/weiweimhy/diskpulse/releases";

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="app-update-modal-title"
      data-testid="app-update-modal"
      onClick={(e) => {
        if (e.target === e.currentTarget && !isInstalling) {
          onClose();
        }
      }}
    >
      <div className="modal-card app-update-modal-card">
        <div className="modal-head">
          <div className="app-update-modal-title-wrap">
            <ArrowUpCircle size={18} className="app-update-modal-icon" aria-hidden="true" />
            <div>
              <h2 id="app-update-modal-title" className="modal-title">
                {appUpdate?.latest_version &&
                (appUpdate.status === "update_available" || appUpdate.status === "skipped")
                  ? `发现 DiskPulse 新版本 v${appUpdate.latest_version}`
                  : "DiskPulse 版本与更新"}
              </h2>
              <div className="app-update-modal-subtitle">
                {appUpdate ? (
                  <>
                    <span className="mono">v{appUpdate.current_version}</span>
                    {appUpdate.latest_version && (
                      <>
                        <ArrowRight size={11} aria-hidden="true" />
                        <strong className="mono">v{appUpdate.latest_version}</strong>
                      </>
                    )}
                    {appUpdate.prerelease && <span className="meta-chip">预发布</span>}
                    {publishedDate && <span>· 发布于 {publishedDate}</span>}
                  </>
                ) : (
                  <span>连接 GitHub Releases 检查最新发行版</span>
                )}
              </div>
            </div>
          </div>
          <button
            type="button"
            className="icon-btn"
            aria-label="关闭更新窗口"
            disabled={isInstalling}
            onClick={onClose}
            data-testid="btn-close-update-modal"
          >
            <X size={15} aria-hidden="true" />
          </button>
        </div>

        <div className="modal-body app-update-modal-body">
          {appUpdate?.status === "up_to_date" && (
            <div className="callout safe callout-compact">
              <span>当前已是最新版本 v{appUpdate.current_version}。</span>
            </div>
          )}

          {appUpdate?.status === "error" && appUpdate.error_message && (
            <div className="callout danger callout-compact" role="alert">
              <span>{appUpdate.error_message}</span>
            </div>
          )}

          {appUpdate?.release_notes && (
            <div className="app-update-notes-box">
              <div className="app-update-notes-head">
                <span>
                  更新日志（{appUpdate.release_name || appUpdate.release_tag || "Release"}）
                </span>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => onOpenReleaseUrl(releaseUrl)}
                >
                  <ExternalLink size={11} aria-hidden="true" />
                  <span>完整日志</span>
                </button>
              </div>
              <pre className="app-update-notes-pre">{appUpdate.release_notes}</pre>
            </div>
          )}

          <AppUpdateActionBar
            appUpdate={appUpdate}
            downloadState={downloadState}
            hasActiveTasks={hasActiveTasks}
            onDownload={onDownload}
            onCancelDownload={onCancelDownload}
            onInstall={onInstall}
            onOpenReleaseUrl={onOpenReleaseUrl}
          />

          {isDownloading && (
            <p className="field-hint">
              提示：可随时关闭此窗口继续工作，下载将在后台继续并在底部状态栏实时显示进度。
            </p>
          )}
        </div>

        <div className="modal-foot app-update-modal-foot">
          <div className="action-row">
            <button
              type="button"
              className="btn btn-sm"
              disabled={checking || isInstalling}
              onClick={() => void onRecheck()}
              data-testid="btn-modal-recheck-update"
            >
              <RefreshCw size={12} className={checking ? "spin" : undefined} aria-hidden="true" />
              <span>{checking ? "检查中…" : "重新检查"}</span>
            </button>
            <button
              type="button"
              className="btn btn-sm"
              disabled={isInstalling}
              onClick={() => {
                onClose();
                onOpenSettings();
              }}
            >
              <Settings size={12} aria-hidden="true" />
              <span>更新设置</span>
            </button>
          </div>
          <div className="action-row">
            {appUpdate?.status === "update_available" && appUpdate.latest_version && (
              <button
                type="button"
                className="btn btn-sm"
                disabled={isInstalling}
                onClick={() => {
                  void onSetSkippedVersion(appUpdate.latest_version ?? null);
                  onClose();
                }}
                data-testid="btn-modal-skip-version"
              >
                <SkipForward size={12} aria-hidden="true" />
                <span>跳过此版本</span>
              </button>
            )}
            {effectiveSkipped && (
              <button
                type="button"
                className="btn btn-sm"
                disabled={isInstalling}
                onClick={() => void onSetSkippedVersion(null)}
              >
                <Undo2 size={12} aria-hidden="true" />
                <span>取消跳过 v{effectiveSkipped}</span>
              </button>
            )}
            <button
              type="button"
              className="btn btn-sm"
              disabled={isInstalling}
              onClick={onClose}
            >
              关闭
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
