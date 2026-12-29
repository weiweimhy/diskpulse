import { useEffect, useRef, useState } from "react";
import {
  ChevronDown,
  HardDrive,
  Moon,
  RefreshCw,
  Sun,
  Zap,
} from "lucide-react";
import type { DefaultScanMode, ThemeMode, VolumeDriveInfo } from "../types/ipc";

export interface TopBarProps {
  appVersion: string;
  selectedVolume: string;
  activeDrive?: VolumeDriveInfo | null;
  defaultScanMode?: DefaultScanMode;
  onScanMft: () => void;
  onScanFallback: () => void;
  scanning?: boolean;
  /** Whether the TopBar scan control should carry primary visual emphasis (false when the active view already shows an unscanned empty-state CTA). */
  emphasizeScanAction?: boolean;
  canCreateSnapshot?: boolean;
  onQuickSnapshot?: () => void;
  snapshotBusy?: boolean;
  theme: ThemeMode;
  onToggleTheme: () => void;
  themeBusy?: boolean;
}

export function TopBar({
  appVersion,
  selectedVolume,
  activeDrive,
  defaultScanMode = "mft_preferred",
  onScanMft,
  onScanFallback,
  scanning = false,
  emphasizeScanAction = true,
  theme,
  onToggleTheme,
  themeBusy = false,
}: TopBarProps) {
  const [scanMenuOpen, setScanMenuOpen] = useState(false);
  const scanSplitRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (scanning && scanMenuOpen) {
      setScanMenuOpen(false);
    }
  }, [scanning, scanMenuOpen]);

  useEffect(() => {
    if (!scanMenuOpen) {
      return;
    }
    const handlePointerDown = (event: MouseEvent) => {
      if (
        scanSplitRef.current &&
        !scanSplitRef.current.contains(event.target as Node)
      ) {
        setScanMenuOpen(false);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setScanMenuOpen(false);
      }
    };
    document.addEventListener("mousedown", handlePointerDown);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handlePointerDown);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [scanMenuOpen]);

  const scanButtonToneClass = emphasizeScanAction ? "btn-primary" : "";
  const preferFallbackScan = defaultScanMode === "walk_fallback";

  return (
    <header className="topbar">
      <div className="topbar-left">
        <div className="brand">
          <span className="brand-logo" aria-hidden="true">
            <svg
              viewBox="0 0 24 24"
              width="24"
              height="24"
              xmlns="http://www.w3.org/2000/svg"
            >
              <defs>
                <linearGradient
                  id="dp-brand-logo-bg"
                  x1="0"
                  y1="0"
                  x2="0"
                  y2="24"
                  gradientUnits="userSpaceOnUse"
                >
                  <stop offset="0%" stopColor="#192842" />
                  <stop offset="100%" stopColor="#0B111C" />
                </linearGradient>
                <linearGradient
                  id="dp-brand-logo-rim"
                  x1="0"
                  y1="1"
                  x2="0"
                  y2="23"
                  gradientUnits="userSpaceOnUse"
                >
                  <stop offset="0%" stopColor="#7DD3FC" stopOpacity="0.34" />
                  <stop offset="100%" stopColor="#38BDF8" stopOpacity="0.08" />
                </linearGradient>
              </defs>
              <rect
                x="0.5"
                y="0.5"
                width="23"
                height="23"
                rx="6"
                fill="url(#dp-brand-logo-bg)"
              />
              <rect
                x="1.25"
                y="1.25"
                width="21.5"
                height="21.5"
                rx="5.25"
                fill="none"
                stroke="url(#dp-brand-logo-rim)"
                strokeWidth="0.9"
              />
              <path
                d="M 8.3 18.4 A 7.4 7.4 0 1 1 18.3 8.1"
                fill="none"
                stroke="#E2E8F0"
                strokeWidth="2.0"
                strokeLinecap="round"
              />
              <path
                d="M 18.0 16.3 A 7.4 7.4 0 0 1 12.3 19.4"
                fill="none"
                stroke="#22D3EE"
                strokeWidth="2.0"
                strokeLinecap="round"
              />
              <path
                d="M 7.8 12.0 L 9.2 12.0 L 10.3 14.0 L 12.0 8.2 L 13.7 15.2 L 14.9 12.0 L 16.2 12.0"
                fill="none"
                stroke="#38BDF8"
                strokeWidth="1.8"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
              <circle cx="19.4" cy="12.0" r="1.25" fill="#67E8F9" />
            </svg>
          </span>
          <span className="brand-name">DiskPulse</span>
          <span className="brand-tag mono">v{appVersion}</span>
        </div>

        <span className="topbar-divider" aria-hidden="true" />

        <div
          className="topbar-drive-context"
          data-testid="topbar-active-volume"
        >
          <HardDrive size={13} aria-hidden="true" className="topbar-drive-icon" />
          <span className="topbar-drive-name mono">{selectedVolume}\</span>
          {activeDrive?.label && (
            <span className="topbar-drive-label">{activeDrive.label}</span>
          )}
        </div>
      </div>

      <div className="topbar-right">
        <div
          className={`topbar-scan-split ${emphasizeScanAction ? "is-primary" : "is-secondary"}`}
          ref={scanSplitRef}
          data-testid="topbar-scan-split"
        >
          <button
            type="button"
            className={`btn ${scanButtonToneClass} btn-sm topbar-scan-main`}
            onClick={() => {
              setScanMenuOpen(false);
              if (preferFallbackScan) {
                onScanFallback();
              } else {
                onScanMft();
              }
            }}
            disabled={scanning}
            title={
              preferFallbackScan
                ? "免管理员权限扫描普通目录（已设为默认）"
                : "快速扫描全盘文件与系统隐藏占用（按需弹出授权）"
            }
            data-testid="topbar-btn-scan-mft"
          >
            {scanning ? (
              <RefreshCw size={13} className="spin" aria-hidden="true" />
            ) : preferFallbackScan ? (
              <HardDrive size={13} aria-hidden="true" />
            ) : (
              <Zap size={13} aria-hidden="true" />
            )}
            <span>
              {scanning ? "扫描中…" : preferFallbackScan ? "普通扫描" : "极速扫描"}
            </span>
          </button>
          <button
            type="button"
            className={`btn ${scanButtonToneClass} btn-sm topbar-scan-toggle`}
            onClick={() => setScanMenuOpen((open) => !open)}
            disabled={scanning}
            aria-haspopup="menu"
            aria-expanded={scanMenuOpen}
            aria-label="更多扫描方式"
            title="切换扫描方式（支持普通模式免管理员权限扫描）"
            data-testid="topbar-btn-scan-menu"
          >
            <ChevronDown size={13} aria-hidden="true" />
          </button>

          {scanMenuOpen && !scanning && (
            <div
              className="topbar-scan-menu"
              role="menu"
              aria-label="选择扫描方式"
              data-testid="topbar-scan-menu"
            >
              <button
                type="button"
                role="menuitem"
                className="topbar-scan-menu-item"
                onClick={() => {
                  setScanMenuOpen(false);
                  onScanMft();
                }}
                data-testid="topbar-menu-scan-mft"
              >
                <Zap size={13} aria-hidden="true" className="topbar-scan-menu-icon accent" />
                <span className="topbar-scan-menu-copy">
                  <span className="topbar-scan-menu-title">极速扫描（推荐）</span>
                  <span className="topbar-scan-menu-desc">
                    秒级扫描全盘与系统还原占用（按需弹出管理员授权）
                  </span>
                </span>
              </button>
              <button
                type="button"
                role="menuitem"
                className="topbar-scan-menu-item"
                onClick={() => {
                  setScanMenuOpen(false);
                  onScanFallback();
                }}
                data-testid="topbar-menu-scan-fallback"
              >
                <HardDrive size={13} aria-hidden="true" className="topbar-scan-menu-icon" />
                <span className="topbar-scan-menu-copy">
                  <span className="topbar-scan-menu-title">普通扫描（免授权）</span>
                  <span className="topbar-scan-menu-desc">
                    不弹管理员窗口，系统受限目录暂不可见
                  </span>
                </span>
              </button>
            </div>
          )}
        </div>

        <button
          type="button"
          className="icon-btn topbar-theme-btn"
          onClick={onToggleTheme}
          disabled={themeBusy}
          aria-label={theme === "dark" ? "切换到亮色主题" : "切换到暗色主题"}
          title={theme === "dark" ? "切换到亮色主题" : "切换到暗色主题"}
        >
          {theme === "dark" ? (
            <Sun size={15} aria-hidden="true" />
          ) : (
            <Moon size={15} aria-hidden="true" />
          )}
        </button>
      </div>
    </header>
  );
}
