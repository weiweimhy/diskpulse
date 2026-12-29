import {
  AlertTriangle,
  ExternalLink,
  Loader2,
  ShieldCheck,
  Terminal,
  X,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { getDesktopBridge, normalizeCommandError } from "../services/bridge";
import { formatBytes } from "../services/format";
import type {
  BeginUninstallWatchResponseDto,
  SoftwareUsageGroupDto,
  UninstallLaunchMethod,
} from "../types/ipc";

async function copyTextSilently(text: string): Promise<void> {
  try {
    if (
      typeof navigator !== "undefined" &&
      navigator.clipboard &&
      typeof navigator.clipboard.writeText === "function"
    ) {
      await navigator.clipboard.writeText(text);
    }
  } catch {
    // Clipboard copy is best-effort; never block uninstall launch.
  }
}

export interface UninstallWatchModalProps {
  open: boolean;
  volume: string;
  group: SoftwareUsageGroupDto | null;
  onClose: () => void;
  onSessionStarted: (result: BeginUninstallWatchResponseDto) => void;
  onNotice?: (tone: "info" | "danger", message: string) => void;
}

export function UninstallWatchModal({
  open,
  volume,
  group,
  onClose,
  onSessionStarted,
  onNotice,
}: UninstallWatchModalProps) {
  const [launchMethod, setLaunchMethod] =
    useState<UninstallLaunchMethod>("ms_settings");
  const [confirmValidated, setConfirmValidated] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const isWin32 = group?.install_kind === "win32";

  useEffect(() => {
    if (open) {
      setLaunchMethod("ms_settings");
      setConfirmValidated(false);
      setSubmitting(false);
      setError(null);
    }
  }, [open, group?.software_id]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !submitting) {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose, open, submitting]);

  const handleStartWatch = useCallback(async () => {
    if (!group || submitting) return;
    const bridge = getDesktopBridge();
    setSubmitting(true);
    setError(null);

    try {
      if (typeof bridge.beginUninstallWatch === "function") {
        const effectiveMethod: UninstallLaunchMethod =
          isWin32 && launchMethod === "validated_uninstaller"
            ? "validated_uninstaller"
            : "ms_settings";
        const res = await bridge.beginUninstallWatch({
          volume,
          software_id: group.software_id,
          launch_method: effectiveMethod,
          confirm_launch_official_uninstaller:
            effectiveMethod === "validated_uninstaller"
              ? confirmValidated
              : false,
        });
        await copyTextSilently(group.display_name);
        onSessionStarted(res);
        if (res.downgraded_from_validated) {
          onNotice?.(
            "info",
            `本地卸载器未通过白名单校验（${res.downgrade_reason?.reason ?? "已安全降级"}），已改用 Windows「已安装的应用」并开始追踪“${group.display_name}”残留`,
          );
        } else if (res.launch_method === "validated_uninstaller") {
          onNotice?.(
            "info",
            `已启动“${group.display_name}”官方交互卸载向导并记录卸载前基线，完成后点击顶部横幅扫描残留`,
          );
        } else {
          onNotice?.(
            "info",
            `已打开 Windows「已安装的应用」并复制“${group.display_name}”，卸载完成后请点击顶部横幅扫描残留`,
          );
        }
        onClose();
        return;
      }

      if (typeof bridge.openWindowsAppsSettings === "function") {
        await bridge.openWindowsAppsSettings();
        await copyTextSilently(group.display_name);
        onNotice?.(
          "info",
          `已打开 Windows「已安装的应用」，已复制“${group.display_name}”便于快速搜索卸载`,
        );
        onClose();
        return;
      }

      setError("当前运行环境不支持发起官方卸载或跳转系统应用设置页");
    } catch (err: unknown) {
      const norm = normalizeCommandError(err);
      setError(norm.message || "启动官方卸载追踪失败");
    } finally {
      setSubmitting(false);
    }
  }, [
    confirmValidated,
    group,
    isWin32,
    launchMethod,
    onClose,
    onNotice,
    onSessionStarted,
    submitting,
    volume,
  ]);

  if (!open || !group) {
    return null;
  }

  const canSubmit =
    !submitting &&
    (launchMethod === "ms_settings" || (isWin32 && confirmValidated));

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget && !submitting) {
          onClose();
        }
      }}
      data-testid="uninstall-watch-modal-backdrop"
    >
      <div
        className="modal-box uninstall-watch-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="uninstall-watch-modal-title"
        data-testid="uninstall-watch-modal"
      >
        <div className="modal-head">
          <div className="modal-title-group">
            <h2 id="uninstall-watch-modal-title" className="modal-title">
              官方卸载并追踪残留 · {group.display_name}
            </h2>
            <span className="modal-subtitle">
              先记录当前已归属目录基线，待官方卸载完成后再精准核查并隔离残留
            </span>
          </div>
          <button
            type="button"
            className="icon-btn"
            aria-label="关闭弹窗"
            disabled={submitting}
            onClick={onClose}
            data-testid="btn-close-uninstall-watch-modal"
          >
            <X size={15} aria-hidden="true" />
          </button>
        </div>

        <div className="modal-body uninstall-watch-body">
          {/* Software baseline summary */}
          <div className="uninstall-baseline-card">
            <div className="uninstall-baseline-row">
              <span className="uninstall-baseline-label">目标软件</span>
              <strong className="truncate">{group.display_name}</strong>
              <span className="meta-chip mono">
                {group.install_kind === "appx" ? "Store / MSIX" : "Win32 应用"}
              </span>
            </div>
            <div className="uninstall-baseline-row">
              <span className="uninstall-baseline-label">卸载前基线</span>
              <span className="mono">
                {formatBytes(group.total_bytes)} · {group.entry_count} 个已归属条目
                {group.publisher ? ` · ${group.publisher}` : ""}
              </span>
            </div>
          </div>

          {/* Launch mode options */}
          <div
            className="uninstall-method-list"
            role="radiogroup"
            aria-label="官方卸载启动方式"
          >
            <label
              className={`uninstall-method-option ${
                launchMethod === "ms_settings" ? "is-selected" : ""
              }`}
              data-testid="radio-uninstall-ms-settings"
            >
              <input
                type="radio"
                name="uninstall-launch-method"
                value="ms_settings"
                checked={launchMethod === "ms_settings"}
                disabled={submitting}
                onChange={() => setLaunchMethod("ms_settings")}
              />
              <div className="uninstall-method-content">
                <div className="uninstall-method-title">
                  <ExternalLink size={13} aria-hidden="true" />
                  <span>打开 Windows「已安装的应用」设置页（推荐）</span>
                  <span className="meta-chip is-safe">默认安全</span>
                </div>
                <p className="uninstall-method-desc">
                  通过常量白名单打开 <code className="mono">ms-settings:appsfeatures</code>{" "}
                  并自动复制软件名称便于快速搜索；适用于所有 Win32 与 Store/MSIX 应用，零命令解析风险。
                </p>
              </div>
            </label>

            {isWin32 ? (
              <label
                className={`uninstall-method-option ${
                  launchMethod === "validated_uninstaller" ? "is-selected" : ""
                }`}
                data-testid="radio-uninstall-validated"
              >
                <input
                  type="radio"
                  name="uninstall-launch-method"
                  value="validated_uninstaller"
                  checked={launchMethod === "validated_uninstaller"}
                  disabled={submitting}
                  onChange={() => setLaunchMethod("validated_uninstaller")}
                />
                <div className="uninstall-method-content">
                  <div className="uninstall-method-title">
                    <Terminal size={13} aria-hidden="true" />
                    <span>直启经白名单校验的本机交互式官方卸载向导（次选）</span>
                  </div>
                  <p className="uninstall-method-desc">
                    仅放行 <code className="mono">msiexec.exe /X&#123;GUID&#125;</code>{" "}
                    或位于软件自身安装目录内的本地 <code className="mono">.exe</code>；硬拒绝{" "}
                    <code className="mono">cmd / powershell / /qn</code>{" "}
                    静默参数与脚本宿主，未通过校验将自动降级至系统应用设置页。
                  </p>
                </div>
              </label>
            ) : (
              <div className="detail-muted uninstall-appx-note">
                Store / MSIX 应用仅支持通过 Windows「已安装的应用」执行官方卸载。
              </div>
            )}
          </div>

          {isWin32 && launchMethod === "validated_uninstaller" && (
            <label
              className="callout warn callout-compact uninstall-confirm-box"
              data-testid="uninstall-validated-confirm-box"
            >
              <input
                type="checkbox"
                checked={confirmValidated}
                disabled={submitting}
                onChange={(e) => setConfirmValidated(e.target.checked)}
                data-testid="chk-confirm-validated-uninstaller"
              />
              <span>
                我已知晓将调用该软件自身的交互式卸载向导（绝不静默强制卸载），并在卸载完成后由 DiskPulse 复验并安全审查残留。
              </span>
            </label>
          )}

          {/* Safety invariants callout */}
          <div className="callout info callout-compact" role="note">
            <ShieldCheck size={14} aria-hidden="true" color="var(--green)" />
            <div className="callout-body">
              <strong>三项防误杀护栏：</strong>
              <span>
                ① 残留扫描前强制复验系统已安装列表，未完成卸载绝不开放清理；②
                自动保护同厂商仍在装软件共享目录；③ 残留回收 100%
                仅走双模式诚实隔离区（7 天可原位恢复，严禁永久直删与激进清注册表）。
              </span>
            </div>
          </div>

          {error && (
            <div
              className="callout danger callout-compact"
              role="alert"
              data-testid="uninstall-watch-modal-error"
            >
              <AlertTriangle size={14} aria-hidden="true" />
              <div className="callout-body">{error}</div>
            </div>
          )}
        </div>

        <div className="modal-foot">
          <button
            type="button"
            className="btn"
            disabled={submitting}
            onClick={onClose}
            data-testid="btn-cancel-uninstall-watch"
          >
            取消
          </button>
          <button
            type="button"
            className="btn btn-primary"
            disabled={!canSubmit}
            onClick={() => void handleStartWatch()}
            data-testid="btn-confirm-uninstall-watch"
          >
            {submitting ? (
              <Loader2 size={13} className="spin" aria-hidden="true" />
            ) : (
              <ExternalLink size={13} aria-hidden="true" />
            )}
            <span>
              {launchMethod === "validated_uninstaller"
                ? "启动官方卸载向导并追踪"
                : "打开系统卸载页并追踪残留"}
            </span>
          </button>
        </div>
      </div>
    </div>
  );
}
