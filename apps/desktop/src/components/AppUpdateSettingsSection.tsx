import {
  ArrowUpCircle,
  CheckCircle2,
  ExternalLink,
  RefreshCw,
  Undo2,
} from "lucide-react";
import type {
  AppUpdateCheckResultDto,
  AppUpdateDownloadStateDto,
  AppUpdateInstallResultDto,
} from "../types/ipc";
import { AppUpdateActionBar } from "./AppUpdateActionBar";

export interface AppUpdateSettingsSectionProps {
  currentVersion: string;
  appUpdate: AppUpdateCheckResultDto | null;
  checking: boolean;
  downloadState: AppUpdateDownloadStateDto | null;
  autoCheckEnabled: boolean;
  includePrerelease: boolean;
  skippedVersion?: string | null;
  hasActiveTasks?: boolean;
  onChangeAutoCheck: (enabled: boolean) => void;
  onChangeIncludePrerelease: (include: boolean) => void;
  onCheckNow: () => Promise<void>;
  onDownload: () => Promise<AppUpdateDownloadStateDto | null>;
  onCancelDownload: () => Promise<AppUpdateDownloadStateDto | null>;
  onInstall: (confirmedActiveTasks: boolean) => Promise<AppUpdateInstallResultDto | null>;
  onClearSkippedVersion: () => Promise<void>;
  onOpenReleaseUrl: (url: string) => void;
}

export function AppUpdateSettingsSection({
  currentVersion,
  appUpdate,
  checking,
  downloadState,
  autoCheckEnabled,
  includePrerelease,
  skippedVersion = null,
  hasActiveTasks = false,
  onChangeAutoCheck,
  onChangeIncludePrerelease,
  onCheckNow,
  onDownload,
  onCancelDownload,
  onInstall,
  onClearSkippedVersion,
  onOpenReleaseUrl,
}: AppUpdateSettingsSectionProps) {
  const effectiveSkipped = skippedVersion ?? appUpdate?.skipped_version ?? null;
  const releaseUrl =
    appUpdate?.release_url ||
    appUpdate?.repo_url ||
    "https://github.com/weiweimhy/diskpulse/releases";

  return (
    <div className="settings-update-block" data-testid="settings-app-updates">
      <div className="settings-update-head">
        <div>
          <div className="settings-update-title">
            <ArrowUpCircle size={14} aria-hidden="true" />
            <span>版本与自动更新（GitHub Releases）</span>
          </div>
          <p className="field-hint">
            支持应用内下载、强制 SHA-256 完整性校验与便携版原地一键升级（完整保留 data/ 目录与台账）。
          </p>
        </div>
        <div className="action-row">
          <button
            type="button"
            className="btn btn-sm btn-primary"
            disabled={checking}
            onClick={() => void onCheckNow()}
            data-testid="btn-settings-check-updates"
          >
            <RefreshCw size={12} className={checking ? "spin" : undefined} aria-hidden="true" />
            <span>{checking ? "检查中…" : "立即检查更新"}</span>
          </button>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => onOpenReleaseUrl(releaseUrl)}
          >
            <ExternalLink size={12} aria-hidden="true" />
            <span>Releases</span>
          </button>
        </div>
      </div>

      <div className="settings-update-status-row">
        <span className="meta-chip mono" data-testid="settings-current-version">
          当前版本：v{appUpdate?.current_version || currentVersion}
        </span>
        {appUpdate?.status === "up_to_date" && (
          <span className="meta-chip safe" data-testid="settings-update-up-to-date">
            <CheckCircle2 size={11} aria-hidden="true" />
            <span>已是最新版本</span>
          </span>
        )}
        {appUpdate?.status === "update_available" && appUpdate.latest_version && (
          <span className="meta-chip accent" data-testid="settings-update-available">
            <ArrowUpCircle size={11} aria-hidden="true" />
            <span>
              发现新版本 v{appUpdate.latest_version}
              {appUpdate.prerelease ? "（预发布）" : ""}
            </span>
          </span>
        )}
        {appUpdate?.status === "skipped" && appUpdate.latest_version && (
          <span className="meta-chip">已跳过 v{appUpdate.latest_version}</span>
        )}
        {appUpdate?.status === "error" && (
          <span className="meta-chip danger">检查失败</span>
        )}
        {appUpdate && (
          <span className="field-hint">
            上次检查：{new Date(appUpdate.checked_at).toLocaleString()}
            {appUpdate.from_cache ? "（缓存）" : ""}
          </span>
        )}
      </div>

      {appUpdate?.status === "error" && appUpdate.error_message && (
        <div className="callout danger callout-compact" role="alert">
          <span>{appUpdate.error_message}</span>
        </div>
      )}

      {effectiveSkipped && (
        <div className="settings-update-skip-row">
          <span className="field-hint">当前已跳过提醒版本：v{effectiveSkipped}</span>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => void onClearSkippedVersion()}
          >
            <Undo2 size={11} aria-hidden="true" />
            <span>恢复提醒</span>
          </button>
        </div>
      )}

      <div className="settings-update-toggles">
        <label className="checkbox-row">
          <input
            type="checkbox"
            checked={autoCheckEnabled}
            onChange={(e) => onChangeAutoCheck(e.target.checked)}
            data-testid="toggle-update-auto-check"
          />
          <span>启动时在后台静默检查 GitHub Releases 新版本（每 2 小时最多一次）</span>
        </label>
        <label className="checkbox-row">
          <input
            type="checkbox"
            checked={includePrerelease}
            onChange={(e) => onChangeIncludePrerelease(e.target.checked)}
            data-testid="toggle-update-prerelease"
          />
          <span>包含预发布版本（Pre-release / RC 尝鲜通道）</span>
        </label>
      </div>

      {(appUpdate?.status === "update_available" ||
        appUpdate?.status === "skipped" ||
        (downloadState && downloadState.phase !== "idle")) && (
        <AppUpdateActionBar
          appUpdate={appUpdate}
          downloadState={downloadState}
          hasActiveTasks={hasActiveTasks}
          onDownload={onDownload}
          onCancelDownload={onCancelDownload}
          onInstall={onInstall}
          onOpenReleaseUrl={onOpenReleaseUrl}
          compact
        />
      )}
    </div>
  );
}
