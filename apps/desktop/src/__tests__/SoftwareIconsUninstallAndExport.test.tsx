import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ExplorerPage } from "../pages/ExplorerPage";
import { GovernancePage } from "../pages/GovernancePage";
import { setDesktopBridgeForTests, type DesktopBridge } from "../services/bridge";
import { createPreviewBridge } from "../services/previewBridge";
import type {
  ExportReportResultDto,
  HomeOverviewDto,
  SoftwareAggregationResponse,
} from "../types/ipc";

const GIB = 1024 * 1024 * 1024;
const SAMPLE_PNG_DATA_URL =
  "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";

function makeOverviewFixture(): HomeOverviewDto {
  return {
    volume: "C:",
    drive_info: {
      volume: "C:",
      label: "Windows",
      filesystem: "NTFS",
      drive_type: "fixed",
      total_capacity: 500 * GIB,
      free_bytes: 200 * GIB,
      total_used: 300 * GIB,
      is_ntfs: true,
      is_system_drive: true,
    },
    summary: {
      volume: "C:",
      label: "Windows",
      filesystem: "NTFS",
      scan_mode: "mft_raw",
      total_capacity: 500 * GIB,
      free_bytes: 200 * GIB,
      total_used: 300 * GIB,
      file_allocated: 290 * GIB,
      ghost_bytes: 10 * GIB,
      meta_file_bytes: 1 * GIB,
      total_files: 12000,
      total_dirs: 2400,
      scanned_at: 1_765_000_000_000,
      scan_duration_ms: 480,
      ghost_breakdown: {
        vss_bytes: 6 * GIB,
        vss_available: true,
        unaccounted_meta_bytes: 4 * GIB,
      },
      system_highlights: [],
    },
    tree_stats: null,
    fallback_reason: null,
    snapshots: [
      {
        id: "snap-base-1",
        volume: "C:",
        created_at: 1_764_000_000_000,
        trigger_type: "manual",
        label: "基线快照",
        total_used: 280 * GIB,
        file_allocated: 270 * GIB,
        ghost_bytes: 10 * GIB,
        is_pinned: true,
      },
    ],
    active_base_snapshot_id: "snap-base-1",
    trend_points: [],
    delta_vs_base: null,
    top_growth: [],
    quick_wins: [],
    unknown_heavyweights_count: 0,
    unknown_heavyweights_bytes: 0,
    reclaimable_estimate_bytes: 0,
  };
}

function makeSoftwareResponse(): SoftwareAggregationResponse {
  return {
    volume: "C:",
    total_software_count: 3,
    aggregated_total_bytes: 18 * GIB,
    total_safe_bytes: 2 * GIB,
    total_command_bytes: 0,
    total_migrate_bytes: 4 * GIB,
    unattributed_bytes: 272 * GIB,
    category_summaries: [
      {
        category: "ai",
        label: "AI 与模型",
        software_count: 1,
        total_bytes: 10 * GIB,
        safe_bytes: 2 * GIB,
        command_bytes: 0,
        migrate_bytes: 4 * GIB,
      },
      {
        category: "system",
        label: "系统与驱动",
        software_count: 1,
        total_bytes: 5 * GIB,
        safe_bytes: 0,
        command_bytes: 0,
        migrate_bytes: 0,
      },
      {
        category: "dev",
        label: "开发工具",
        software_count: 1,
        total_bytes: 3 * GIB,
        safe_bytes: 0,
        command_bytes: 0,
        migrate_bytes: 0,
      },
    ],
    items: [
      {
        software_id: "win32:cursor",
        display_name: "Cursor",
        publisher: "Anysphere",
        category: "ai",
        is_installed: true,
        install_kind: "win32",
        total_bytes: 10 * GIB,
        install_bytes: 4 * GIB,
        safe_bytes: 2 * GIB,
        command_bytes: 0,
        migrate_bytes: 4 * GIB,
        forbidden_bytes: 0,
        unknown_bytes: 0,
        entry_count: 2,
        entries: [
          {
            path_hash: "1111222233334444",
            name: "Cursor",
            full_path: "C:\\Users\\Alice\\AppData\\Local\\Programs\\Cursor",
            is_dir: true,
            allocated_bytes: 4 * GIB,
            effective_bytes: 4 * GIB,
            role: "install_body",
            risk_state: "unknown",
            identity: "Cursor 安装目录",
            origin_kind: "installed_software",
            action_labels: [],
            is_nested_under_sibling: false,
            is_ignored: false,
          },
          {
            path_hash: "1111222233335555",
            name: "Cache",
            full_path: "C:\\Users\\Alice\\AppData\\Roaming\\Cursor\\Cache",
            is_dir: true,
            allocated_bytes: 2 * GIB,
            effective_bytes: 2 * GIB,
            role: "cache_safe",
            risk_state: "safe",
            identity: "Cursor 缓存",
            origin_kind: "yaml_rule",
            action_labels: ["移入隔离区"],
            is_nested_under_sibling: false,
            is_ignored: false,
          },
        ],
      },
      {
        software_id: "win32:windows-driver-store",
        display_name: "Windows DriverStore",
        publisher: "Microsoft",
        category: "system",
        is_installed: true,
        install_kind: "system",
        total_bytes: 5 * GIB,
        install_bytes: 0,
        safe_bytes: 0,
        command_bytes: 0,
        migrate_bytes: 0,
        forbidden_bytes: 5 * GIB,
        unknown_bytes: 0,
        entry_count: 1,
        entries: [
          {
            path_hash: "aaaa222233334444",
            name: "FileRepository",
            full_path: "C:\\Windows\\System32\\DriverStore\\FileRepository",
            is_dir: true,
            allocated_bytes: 5 * GIB,
            effective_bytes: 5 * GIB,
            role: "protected",
            risk_state: "forbidden",
            identity: "系统驱动仓库",
            origin_kind: "yaml_rule",
            action_labels: [],
            is_nested_under_sibling: false,
            is_ignored: false,
          },
        ],
      },
      {
        software_id: "rule:npm-cache",
        display_name: "npm 缓存",
        publisher: null,
        category: "dev",
        is_installed: false,
        install_kind: "rule_only",
        total_bytes: 3 * GIB,
        install_bytes: 0,
        safe_bytes: 0,
        command_bytes: 0,
        migrate_bytes: 0,
        forbidden_bytes: 0,
        unknown_bytes: 3 * GIB,
        entry_count: 1,
        entries: [
          {
            path_hash: "bbbb222233334444",
            name: "npm-cache",
            full_path: "C:\\Users\\Alice\\AppData\\Local\\npm-cache",
            is_dir: true,
            allocated_bytes: 3 * GIB,
            effective_bytes: 3 * GIB,
            role: "attributed_data",
            risk_state: "unknown",
            identity: "npm 缓存",
            origin_kind: "yaml_rule",
            action_labels: [],
            is_nested_under_sibling: false,
            is_ignored: false,
          },
        ],
      },
    ],
  };
}

describe("E3.6 Software Uninstall Linkage, Icons & Multi-Format Report Export", () => {
  afterEach(() => {
    setDesktopBridgeForTests(null);
    vi.restoreAllMocks();
  });

  it("renders Layer A domain icons, lazily upgrades to Layer B PNG icons with fallback, and links safe Windows uninstall settings", async () => {
    const user = userEvent.setup();
    const baseBridge = createPreviewBridge();
    const getSoftwareIcons = vi.fn().mockResolvedValue({
      "win32:cursor": SAMPLE_PNG_DATA_URL,
    });
    const openWindowsAppsSettings = vi.fn().mockResolvedValue(undefined);
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });

    const bridge: DesktopBridge = {
      ...baseBridge,
      getSoftwareAggregation: vi.fn().mockResolvedValue(makeSoftwareResponse()),
      getSoftwareIcons,
      openWindowsAppsSettings,
      beginUninstallWatch: vi.fn(baseBridge.beginUninstallWatch!),
    };
    setDesktopBridgeForTests(bridge);

    const onNotice = vi.fn();

    render(
      <ExplorerPage
        selectedVolume="C:"
        overview={makeOverviewFixture()}
        theme="dark"
        scanning={false}
        scanRevision={0}
        launchIntent={{ mode: "software", nonce: 1 }}
        onScanMft={vi.fn()}
        onScanFallback={vi.fn()}
        onQuickSnapshot={vi.fn()}
        onNotice={onNotice}
      />,
    );

    await waitFor(() => {
      expect(
        screen.getByTestId("software-group-row-win32:cursor"),
      ).toBeInTheDocument();
    });

    // Layer B lazy fetch requests only installed non-rule_only IDs and upgrades Cursor icon to extracted PNG
    await waitFor(() => {
      expect(getSoftwareIcons).toHaveBeenCalledWith("C:", [
        "win32:cursor",
        "win32:windows-driver-store",
      ]);
      expect(
        screen.getByTestId("software-icon-win32:cursor"),
      ).toHaveAttribute("data-icon-layer", "extracted");
    });

    // System & rule_only items keep Layer A domain icon cleanly
    expect(
      screen.getByTestId("software-icon-rule:npm-cache"),
    ).toHaveAttribute("data-icon-layer", "domain");

    // Simulate broken PNG image -> gracefully falls back to Layer A domain icon
    const img = screen
      .getByTestId("software-icon-win32:cursor")
      .querySelector("img")!;
    fireEvent.error(img);
    await waitFor(() => {
      expect(
        screen.getByTestId("software-icon-win32:cursor"),
      ).toHaveAttribute("data-icon-layer", "domain");
    });

    // Safe Windows uninstall button is shown ONLY for installed non-system software
    expect(
      screen.getByTestId("btn-software-uninstall-win32:cursor"),
    ).toBeInTheDocument();
    expect(
      screen.queryByTestId("btn-software-uninstall-win32:windows-driver-store"),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByTestId("btn-software-uninstall-rule:npm-cache"),
    ).not.toBeInTheDocument();

    // Clicking uninstall shortcut opens the official uninstall watch modal; confirming launches beginUninstallWatch,
    // copies software name, notifies user, and renders the active watch banner.
    await user.click(screen.getByTestId("btn-software-uninstall-win32:cursor"));
    expect(await screen.findByTestId("uninstall-watch-modal")).toBeInTheDocument();
    await user.click(screen.getByTestId("btn-confirm-uninstall-watch"));
    await waitFor(() => {
      expect(bridge.beginUninstallWatch).toHaveBeenCalledWith(
        expect.objectContaining({
          volume: "C:",
          software_id: "win32:cursor",
          launch_method: "ms_settings",
        }),
      );
      expect(writeText).toHaveBeenCalledWith("Cursor");
      expect(onNotice).toHaveBeenCalledWith(
        "info",
        expect.stringContaining("Cursor"),
      );
    });
    expect(await screen.findByTestId("uninstall-watch-banner")).toBeInTheDocument();

    // Expanding group exposes install_body row with both neutral badge & uninstall watch trigger
    await user.click(screen.getByTestId("software-group-row-win32:cursor"));
    await waitFor(() => {
      expect(
        screen.getByTestId("btn-entry-software-uninstall-1111222233334444"),
      ).toBeInTheDocument();
      expect(
        screen.getByTestId("software-install-body-badge"),
      ).toHaveTextContent("系统卸载");
    });

    await user.click(
      screen.getByTestId("btn-entry-software-uninstall-1111222233334444"),
    );
    expect(await screen.findByTestId("uninstall-watch-modal")).toBeInTheDocument();
    await user.click(screen.getByTestId("btn-confirm-uninstall-watch"));
    await waitFor(() => {
      expect(bridge.beginUninstallWatch).toHaveBeenCalledTimes(2);
    });
  });

  it("exports Explorer views (software & large files) with redaction toggle and handles dialog cancel silently", async () => {
    const user = userEvent.setup();
    const baseBridge = createPreviewBridge();
    const exportReport = vi
      .fn()
      .mockResolvedValueOnce({
        file_path: "C:\\Users\\Alice\\Desktop\\DiskPulse-C-software-usage-20261212.csv",
        kind: "software_usage",
        format: "csv",
        row_count: 3,
        bytes_written: 2048,
        redacted: true,
      } satisfies ExportReportResultDto)
      .mockResolvedValueOnce(null); // User cancelled second export dialog

    const bridge: DesktopBridge = {
      ...baseBridge,
      getSoftwareAggregation: vi.fn().mockResolvedValue(makeSoftwareResponse()),
      getSoftwareIcons: vi.fn().mockResolvedValue({}),
      exportReport,
    };
    setDesktopBridgeForTests(bridge);

    const onNotice = vi.fn();

    render(
      <ExplorerPage
        selectedVolume="C:"
        overview={makeOverviewFixture()}
        theme="dark"
        scanning={false}
        scanRevision={0}
        launchIntent={{ mode: "software", nonce: 2 }}
        onScanMft={vi.fn()}
        onScanFallback={vi.fn()}
        onQuickSnapshot={vi.fn()}
        onNotice={onNotice}
      />,
    );

    await waitFor(() => {
      expect(
        screen.getByTestId("software-group-row-win32:cursor"),
      ).toBeInTheDocument();
    });

    // Open export popover -> default redact_user_profile is checked -> click CSV
    await user.click(screen.getByTestId("explorer-export-report-trigger"));
    const redactToggle = screen.getByTestId(
      "explorer-export-report-redact-toggle",
    ) as HTMLInputElement;
    expect(redactToggle.checked).toBe(true);

    await user.click(screen.getByTestId("explorer-export-report-format-csv"));
    await waitFor(() => {
      expect(exportReport).toHaveBeenCalledWith(
        expect.objectContaining({
          kind: "software_usage",
          format: "csv",
          redact_user_profile: true,
          volume: "C:",
          include_system_software: true,
        }),
      );
      expect(onNotice).toHaveBeenCalledWith(
        "info",
        expect.stringContaining("已导出 3 条诊断记录"),
      );
    });

    // Switch to Large Files mode, uncheck redaction, click JSON -> user cancels dialog (returns null) -> no extra toast
    onNotice.mockClear();
    await user.click(screen.getByTestId("btn-mode-large-files"));
    await waitFor(() => {
      expect(screen.getByTestId("large-files-sort-select")).toBeInTheDocument();
    });

    await user.click(screen.getByTestId("explorer-export-report-trigger"));
    await user.click(
      screen.getByTestId("explorer-export-report-redact-toggle"),
    );
    await user.click(screen.getByTestId("explorer-export-report-format-json"));
    await waitFor(() => {
      expect(exportReport).toHaveBeenLastCalledWith(
        expect.objectContaining({
          kind: "large_files",
          format: "json",
          redact_user_profile: false,
          volume: "C:",
        }),
      );
    });
    expect(onNotice).not.toHaveBeenCalled();
  });

  it("exports filtered Governance Audit Logs as Markdown with active filter parameters", async () => {
    const user = userEvent.setup();
    const baseBridge = createPreviewBridge();
    const exportReport = vi.fn().mockResolvedValue({
      file_path: "C:\\Users\\Alice\\Desktop\\DiskPulse-audit-logs-20261212.md",
      kind: "audit_logs",
      format: "markdown",
      row_count: 5,
      bytes_written: 3072,
      redacted: true,
    } satisfies ExportReportResultDto);

    const bridge: DesktopBridge = {
      ...baseBridge,
      exportReport,
    };
    setDesktopBridgeForTests(bridge);

    render(
      <GovernancePage
        selectedVolume="C:"
        quarantinePolicy="auto"
        onChangeQuarantinePolicy={vi.fn()}
        initialTab="audit"
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("audit-export-report-trigger")).toBeEnabled();
    });

    await user.selectOptions(
      screen.getByTestId("audit-success-filter"),
      "success",
    );
    await user.click(screen.getByTestId("audit-export-report-trigger"));
    await user.click(screen.getByTestId("audit-export-report-format-markdown"));

    await waitFor(() => {
      expect(exportReport).toHaveBeenCalledWith(
        expect.objectContaining({
          kind: "audit_logs",
          format: "markdown",
          redact_user_profile: true,
          audit_success: true,
        }),
      );
      expect(screen.getByText(/已导出 5 条审计日志/)).toBeInTheDocument();
    });
  });
});
