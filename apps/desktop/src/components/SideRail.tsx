import {
  FolderTree,
  HardDrive,
  Settings,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { formatBytes, ratioPercent } from "../services/format";
import type { NavTabId, VolumeDriveInfo, VolumeRailMeta } from "../types/ipc";

function formatShortTimeHm(timestampMs: number): string {
  const date = new Date(timestampMs);
  if (Number.isNaN(date.getTime())) return "";
  const hh = String(date.getHours()).padStart(2, "0");
  const mm = String(date.getMinutes()).padStart(2, "0");
  return `${hh}:${mm}`;
}

export interface SideRailProps {
  activeTab: NavTabId;
  onSelectTab: (tab: NavTabId) => void;
  volumes: VolumeDriveInfo[];
  selectedVolume: string;
  onSelectVolume: (volume: string) => void;
  scanning?: boolean;
  governanceBadgeCount?: number;
  governanceHasAlert?: boolean;
  volumeMetaByDrive?: Record<string, VolumeRailMeta>;
}

export function SideRail({
  activeTab,
  onSelectTab,
  volumes,
  selectedVolume,
  onSelectVolume,
  scanning = false,
  governanceBadgeCount = 0,
  governanceHasAlert = false,
  volumeMetaByDrive,
}: SideRailProps) {
  const isGlobalScopeTab =
    activeTab === "governance" || activeTab === "settings";

  return (
    <aside className="rail" aria-label="主导航与磁盘切换">
      <nav className="nav-group" aria-label="工作区">
        <div className="nav-label">工作区</div>

        <button
          type="button"
          className={`nav-item ${activeTab === "home" ? "active" : ""}`}
          aria-current={activeTab === "home" ? "page" : undefined}
          onClick={() => onSelectTab("home")}
        >
          <span className="nav-item-left">
            <Sparkles size={15} aria-hidden="true" />
            <span>空间清理</span>
          </span>
        </button>

        <button
          type="button"
          className={`nav-item ${activeTab === "explorer" ? "active" : ""}`}
          aria-current={activeTab === "explorer" ? "page" : undefined}
          onClick={() => onSelectTab("explorer")}
        >
          <span className="nav-item-left">
            <FolderTree size={15} aria-hidden="true" />
            <span>空间探索</span>
          </span>
        </button>

        <button
          type="button"
          className={`nav-item ${activeTab === "governance" ? "active" : ""}`}
          aria-current={activeTab === "governance" ? "page" : undefined}
          onClick={() => onSelectTab("governance")}
        >
          <span className="nav-item-left">
            <ShieldCheck size={15} aria-hidden="true" />
            <span>安全箱与记录</span>
          </span>
          {governanceBadgeCount > 0 && (
            <span
              className={`nav-badge mono ${governanceHasAlert ? "is-alert" : ""}`}
              data-testid="nav-gov-badge"
            >
              {governanceBadgeCount}
            </span>
          )}
        </button>
      </nav>

      <div
        className={`rail-drives ${isGlobalScopeTab ? "is-global-context" : ""}`}
        aria-label="本机磁盘切换"
        title={isGlobalScopeTab ? "点击盘符切回工作台查看" : undefined}
        data-testid="rail-drives-section"
      >
        <div className="nav-label rail-drives-label">
          <span>本机磁盘</span>
        </div>
        <div
          className="drive-list"
          role="listbox"
          aria-label="当前单卷"
          data-testid="rail-drive-list"
        >
          {volumes.length === 0 ? (
            <div className="drive-empty">未检测到本地卷</div>
          ) : (
            volumes.map((drive) => {
              const isSelected =
                drive.volume.toUpperCase() === selectedVolume.toUpperCase();
              const usedPct = ratioPercent(
                drive.total_used,
                drive.total_capacity,
              );
              const toneClass =
                usedPct >= 88
                  ? "is-critical"
                  : usedPct >= 75
                    ? "is-warn"
                    : "is-normal";
              const driveMeta =
                volumeMetaByDrive?.[drive.volume.toUpperCase()] ??
                volumeMetaByDrive?.[drive.volume] ??
                null;
              const scannedTime =
                driveMeta?.scannedAtMs != null
                  ? formatShortTimeHm(driveMeta.scannedAtMs)
                  : "";
              const hasSnapshot = Boolean(driveMeta?.hasSnapshot);
              const reclaimableBytes =
                driveMeta?.reclaimableBytes != null &&
                driveMeta.reclaimableBytes > 0
                  ? driveMeta.reclaimableBytes
                  : null;
              const statusSummary = [
                scannedTime ? `已扫 ${scannedTime}` : hasSnapshot ? "有历史记录" : null,
                reclaimableBytes !== null
                  ? `预计可省 ${formatBytes(reclaimableBytes)}`
                  : null,
              ]
                .filter(Boolean)
                .join(" · ");

              return (
                <button
                  key={drive.volume}
                  type="button"
                  role="option"
                  aria-selected={isSelected}
                  disabled={scanning}
                  className={`drive-item ${isSelected ? (isGlobalScopeTab ? "active is-dimmed" : "active") : ""}`}
                  onClick={() => onSelectVolume(drive.volume)}
                  data-testid={`drive-option-${drive.volume}`}
                  title={
                    isGlobalScopeTab
                      ? `点击切回 ${drive.volume}\\ 查看${statusSummary ? `（${statusSummary}）` : ""}`
                      : `${drive.volume}\\${drive.label ? ` ${drive.label}` : ""} · 已用 ${formatBytes(drive.total_used)} / ${formatBytes(drive.total_capacity)}${statusSummary ? ` · ${statusSummary}` : ""}`
                  }
                >
                  <div className="drive-item-top">
                    <span className="drive-item-title">
                      <HardDrive size={13} aria-hidden="true" />
                      <strong className="mono">{drive.volume}</strong>
                      {drive.label && (
                        <span className="drive-item-label truncate">
                          {drive.label}
                        </span>
                      )}
                      {(scannedTime || hasSnapshot) && (
                        <span
                          className={`drive-status-dot ${scannedTime ? "is-scanned" : "is-snapshot"}`}
                          data-testid={`drive-meta-${drive.volume}`}
                          aria-hidden="true"
                        />
                      )}
                    </span>
                    <span className={`drive-item-pct mono ${toneClass}`}>
                      {Math.round(usedPct)}%
                    </span>
                  </div>
                  <div className="drive-mini-track" aria-hidden="true">
                    <div
                      className={`drive-mini-fill ${toneClass}`}
                      style={{ width: `${Math.min(100, usedPct).toFixed(1)}%` }}
                    />
                  </div>
                  <div className="drive-item-sub mono">
                    <span>剩 {formatBytes(drive.free_bytes)}</span>
                    <span>{formatBytes(drive.total_capacity)}</span>
                  </div>
                </button>
              );
            })
          )}
        </div>
      </div>

      <div className="rail-bottom" aria-label="系统设置">
        <button
          type="button"
          className={`nav-item nav-item-secondary ${activeTab === "settings" ? "active" : ""}`}
          aria-current={activeTab === "settings" ? "page" : undefined}
          onClick={() => onSelectTab("settings")}
          data-testid="nav-settings"
        >
          <span className="nav-item-left">
            <Settings size={15} aria-hidden="true" />
            <span>设置</span>
          </span>
        </button>
      </div>
    </aside>
  );
}
