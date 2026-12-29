import {
  Braces,
  Download,
  FileSpreadsheet,
  FileText,
  Loader2,
  ShieldCheck,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { getDesktopBridge, normalizeCommandError } from "../services/bridge";
import type {
  ExportReportFormat,
  ExportReportRequest,
  ExportReportResultDto,
} from "../types/ipc";

export interface ExportReportPopoverProps {
  disabled?: boolean;
  disabledTitle?: string;
  buildRequest: (
    format: ExportReportFormat,
    redactUserProfile: boolean,
  ) => ExportReportRequest;
  onSuccess?: (result: ExportReportResultDto) => void;
  onError?: (message: string) => void;
  testIdPrefix?: string;
  align?: "left" | "right";
}

interface FormatOption {
  format: ExportReportFormat;
  label: string;
  desc: string;
  icon: "csv" | "markdown" | "json";
}

const FORMAT_OPTIONS: FormatOption[] = [
  {
    format: "csv",
    label: "CSV 表格 (.csv)",
    desc: "UTF-8 BOM · Excel 兼容 · 防公式注入",
    icon: "csv",
  },
  {
    format: "markdown",
    label: "Markdown 报告 (.md)",
    desc: "GFM 表格 · 适合工单与分享（上限 2,000 行）",
    icon: "markdown",
  },
  {
    format: "json",
    label: "JSON 数据 (.json)",
    desc: "结构化原始数据（上限 5,000 行）",
    icon: "json",
  },
];

export function ExportReportPopover({
  disabled = false,
  disabledTitle,
  buildRequest,
  onSuccess,
  onError,
  testIdPrefix = "export-report",
  align = "right",
}: ExportReportPopoverProps) {
  const [open, setOpen] = useState(false);
  const [redactUserProfile, setRedactUserProfile] = useState(true);
  const [exportingFormat, setExportingFormat] =
    useState<ExportReportFormat | null>(null);
  const hostRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const handlePointerDown = (e: MouseEvent) => {
      if (hostRef.current && !hostRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", handlePointerDown);
    window.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handlePointerDown);
      window.removeEventListener("keydown", handleKeyDown);
    };
  }, [open]);

  const handleExport = async (format: ExportReportFormat) => {
    if (exportingFormat) return;
    const bridge = getDesktopBridge();
    if (typeof bridge.exportReport !== "function") {
      onError?.("当前运行环境不支持原生诊断报告导出");
      setOpen(false);
      return;
    }

    setExportingFormat(format);
    try {
      const request = buildRequest(format, redactUserProfile);
      const result = await bridge.exportReport(request);
      setOpen(false);
      if (result) {
        onSuccess?.(result);
      }
    } catch (err: unknown) {
      const norm = normalizeCommandError(err);
      setOpen(false);
      onError?.(norm.message || "导出诊断报告失败");
    } finally {
      setExportingFormat(null);
    }
  };

  const renderFormatIcon = (kind: FormatOption["icon"]) => {
    switch (kind) {
      case "csv":
        return <FileSpreadsheet size={14} aria-hidden="true" />;
      case "markdown":
        return <FileText size={14} aria-hidden="true" />;
      case "json":
        return <Braces size={14} aria-hidden="true" />;
    }
  };

  return (
    <div className="export-popover-host" ref={hostRef}>
      <button
        type="button"
        className={`btn btn-sm ${open ? "btn-active" : ""}`}
        disabled={disabled || exportingFormat !== null}
        aria-expanded={open}
        aria-haspopup="menu"
        title={
          disabled && disabledTitle
            ? disabledTitle
            : "导出当前视图诊断报告（支持 CSV / Markdown / JSON 与路径脱敏）"
        }
        onClick={() => setOpen((prev) => !prev)}
        data-testid={`${testIdPrefix}-trigger`}
      >
        {exportingFormat ? (
          <Loader2 size={12} className="spin" aria-hidden="true" />
        ) : (
          <Download size={12} aria-hidden="true" />
        )}
        <span>{exportingFormat ? "导出中…" : "导出报告"}</span>
      </button>

      {open && (
        <div
          className={`export-popover-panel align-${align}`}
          role="menu"
          aria-label="选择诊断报告导出格式"
          data-testid={`${testIdPrefix}-popover`}
        >
          <div className="export-popover-head">
            <span className="export-popover-title">导出当前视图诊断报告</span>
            <span className="export-popover-sub">
              经由 Windows 原生保存对话框落盘，绝不上传云端
            </span>
          </div>

          <label
            className="export-redact-row"
            title="开启后将报告路径、父路径与日志正文中的用户主目录统一替换为 %USERPROFILE%"
          >
            <input
              type="checkbox"
              checked={redactUserProfile}
              disabled={exportingFormat !== null}
              onChange={(e) => setRedactUserProfile(e.target.checked)}
              data-testid={`${testIdPrefix}-redact-toggle`}
            />
            <span className="export-redact-copy">
              <span className="export-redact-title">
                <ShieldCheck size={12} aria-hidden="true" />
                <span>脱敏用户名路径（推荐）</span>
              </span>
              <span className="export-redact-desc">
                自动将用户目录前缀替换为 <code className="mono">%USERPROFILE%</code>
              </span>
            </span>
          </label>

          <div className="export-format-list">
            {FORMAT_OPTIONS.map((opt) => {
              const busy = exportingFormat === opt.format;
              return (
                <button
                  key={opt.format}
                  type="button"
                  role="menuitem"
                  className="export-format-btn"
                  disabled={exportingFormat !== null}
                  onClick={() => void handleExport(opt.format)}
                  data-testid={`${testIdPrefix}-format-${opt.format}`}
                >
                  <span className="export-format-icon">
                    {busy ? (
                      <Loader2 size={14} className="spin" aria-hidden="true" />
                    ) : (
                      renderFormatIcon(opt.icon)
                    )}
                  </span>
                  <span className="export-format-meta">
                    <span className="export-format-label">{opt.label}</span>
                    <span className="export-format-desc">{opt.desc}</span>
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
