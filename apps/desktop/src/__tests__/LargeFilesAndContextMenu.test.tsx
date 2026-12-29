import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ContextActionMenu } from "../components/ContextActionMenu";
import { ExplorerPage } from "../pages/ExplorerPage";
import { HomePage } from "../pages/HomePage";
import { setDesktopBridgeForTests, type DesktopBridge } from "../services/bridge";
import type {
  AppBootstrapDto,
  ExplorerChildrenResponse,
  HomeOverviewDto,
  LargeFilesParams,
  LargeFilesResponse,
  SoftwareAggregationResponse,
  TreemapResponse,
} from "../types/ipc";

const GIB = 1024 * 1024 * 1024;
const MIB = 1024 * 1024;

function makeBootstrapFixture(): AppBootstrapDto {
  return {
    app_version: "1.0.0",
    data_dir: {
      root: "C:\\DiskPulse\\data",
      mode: "portable",
      portable_candidate: "C:\\DiskPulse\\data",
      fallback_reason: null,
    },
    db_path: "C:\\DiskPulse\\data\\diskpulse.db",
    config_path: "C:\\DiskPulse\\data\\config.json",
    user_rules_dir: "C:\\DiskPulse\\data\\rules",
    is_ui_elevated: false,
    user_profile: "C:\\Users\\Alice",
    builtin_rule_count: 140,
    user_rule_count: 0,
    volumes: [
      {
        volume: "C:",
        label: "Windows",
        filesystem: "NTFS",
        drive_type: "fixed",
        total_capacity: 512 * GIB,
        free_bytes: 180 * GIB,
        total_used: 332 * GIB,
        is_ntfs: true,
        is_system_drive: true,
      },
    ],
    helper_status: {
      backend_kind: "on_demand_helper",
      state: "stopped",
      helper_pid: null,
      is_elevated: false,
      pipe_name: null,
      uptime_ms: null,
      idle_timeout_ms: 300_000,
      remaining_idle_ms: null,
      last_error: null,
    },
    default_volume: "C:",
    theme: "dark",
    preferences: {
      default_clean_mode: null,
      effective_default_clean_mode: "direct_delete",
      has_cross_drive_quarantine_target: false,
      default_quarantine_policy: "auto",
      default_migrate_drive: null,
      auto_snapshot_enabled: true,
      auto_snapshot_interval_hours: 24,
      auto_snapshot_max_unpinned_per_volume: 15,
    },
    ignored_path_count: 0,
  };
}

function makeOverviewFixture(): HomeOverviewDto {
  return {
    volume: "C:",
    drive_info: null,
    summary: {
      volume: "C:",
      label: "Windows",
      filesystem: "NTFS",
      scan_mode: "mft_raw",
      total_capacity: 512 * GIB,
      free_bytes: 180 * GIB,
      total_used: 332 * GIB,
      file_allocated: 316 * GIB,
      ghost_bytes: 16 * GIB,
      meta_file_bytes: 2 * GIB,
      total_files: 650_000,
      total_dirs: 52_000,
      scanned_at: 1_765_100_000_000,
      scan_duration_ms: 1200,
      ghost_breakdown: {
        vss_bytes: 10 * GIB,
        vss_available: true,
        unaccounted_meta_bytes: 6 * GIB,
      },
      system_highlights: [],
    },
    tree_stats: null,
    fallback_reason: null,
    snapshots: [],
    active_base_snapshot_id: null,
    trend_points: [],
    delta_vs_base: null,
    top_growth: [],
    quick_wins: [
      {
        path_hash: "aaaa000000000001",
        name: "uv Python 包缓存",
        full_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
        allocated_bytes: 4 * GIB,
        risk_state: "safe",
        category: "dev",
        explain_summary: "uv 下载缓存，清理后可按需重新拉取",
        explain_impact: "清理安全无副作用",
        action_labels: ["移入隔离区"],
        origin_kind: "yaml_rule",
      },
    ],
    unknown_heavyweights_count: 0,
    unknown_heavyweights_bytes: 0,
    reclaimable_estimate_bytes: 4 * GIB,
  };
}

function makeLargeFilesBridgeMock() {
  const openInExplorer = vi.fn(async (_path: string) => {});

  const allLargeFiles: LargeFilesResponse["items"] = [
    {
      path_hash: "9900000000000001",
      name: "ext4.vhdx",
      full_path:
        "C:\\Users\\Alice\\AppData\\Local\\Packages\\CanonicalGroupLimited.Ubuntu\\LocalState\\ext4.vhdx",
      parent_path:
        "C:\\Users\\Alice\\AppData\\Local\\Packages\\CanonicalGroupLimited.Ubuntu\\LocalState",
      extension: ".vhdx",
      allocated_bytes: 34 * GIB,
      logical_bytes: 48 * GIB,
      modified_time_ms: 1_765_100_000_000,
      risk_state: "command",
      identity: "WSL2 Ubuntu 虚拟磁盘",
      attributed_software: {
        software_id: "wsl-ubuntu",
        display_name: "Ubuntu (WSL2)",
        publisher: "Canonical",
        source_kind: "appx",
        confidence: "exact_path",
        reason: "匹配已安装的 Ubuntu",
      },
      is_ignored: false,
      is_compressed_or_sparse: true,
      compactable_hole_bytes: 14 * GIB,
    },
    {
      path_hash: "9900000000000002",
      name: "qwen-32b.gguf",
      full_path: "C:\\Users\\Alice\\.ollama\\models\\qwen-32b.gguf",
      parent_path: "C:\\Users\\Alice\\.ollama\\models",
      extension: ".gguf",
      allocated_bytes: 18 * GIB,
      logical_bytes: 18 * GIB,
      modified_time_ms: 1_765_050_000_000,
      risk_state: "migrate",
      identity: "Ollama 本地模型权重",
      attributed_software: null,
      is_ignored: false,
      is_compressed_or_sparse: false,
      compactable_hole_bytes: null,
    },
    {
      path_hash: "9900000000000003",
      name: "kernel_pack.dll",
      full_path: "C:\\Windows\\System32\\kernel_pack.dll",
      parent_path: "C:\\Windows\\System32",
      extension: ".dll",
      allocated_bytes: 600 * MIB,
      logical_bytes: 600 * MIB,
      modified_time_ms: 1_765_000_000_000,
      risk_state: "forbidden",
      identity: "受保护系统文件",
      attributed_software: null,
      is_ignored: false,
      is_compressed_or_sparse: false,
      compactable_hole_bytes: null,
    },
  ];

  const getLargeFiles = vi.fn(
    async (params: LargeFilesParams): Promise<LargeFilesResponse> => {
      const minBytes = params.min_bytes ?? 100 * MIB;
      const group = params.extension_group ?? "all";
      const filtered = allLargeFiles.filter((it) => {
        if (it.allocated_bytes < minBytes) return false;
        if (group === "virtual_disk" && it.extension !== ".vhdx") return false;
        if (group === "ai_model" && it.extension !== ".gguf") return false;
        if (group === "media") return false;
        return true;
      });
      return {
        volume: params.volume,
        min_bytes: minBytes,
        total_matched_count: filtered.length,
        total_matched_bytes: filtered.reduce((s, f) => s + f.allocated_bytes, 0),
        items: filtered.slice(0, params.limit ?? 100),
      };
    },
  );

  const rootChildren: ExplorerChildrenResponse = {
    volume: "C:",
    mode: "stock",
    parent_path_hash: "1000000000000001",
    parent_path: "C:\\",
    breadcrumbs: [
      { path_hash: "1000000000000001", name: "C:\\", full_path: "C:\\" },
    ],
    total_children: 1,
    parent_metric_bytes: 316 * GIB,
    base_snapshot_id: null,
    target_snapshot_id: null,
    items: [
      {
        path_hash: "1000000000000011",
        parent_hash: "1000000000000001",
        name: "uv-cache",
        full_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
        is_dir: true,
        has_children: false,
        allocated_bytes: 4 * GIB,
        logical_bytes: 4 * GIB,
        file_count: 1200,
        dir_count: 14,
        before_bytes: null,
        delta_bytes: null,
        diff_kind: null,
        risk_state: "safe",
        identity: "uv Python 包缓存",
        category: "dev",
        explain_summary: "可重建缓存",
        explain_impact: "安全可清",
        action_labels: ["移入隔离区"],
        origin_kind: "yaml_rule",
        is_reparse_point: false,
        is_cloud_placeholder: false,
        is_meta: false,
      },
    ],
  };

  const treemap: TreemapResponse = {
    volume: "C:",
    mode: "stock",
    root_path_hash: "1000000000000001",
    root_path: "C:\\",
    breadcrumbs: rootChildren.breadcrumbs,
    total_metric_bytes: 4 * GIB,
    base_snapshot_id: null,
    target_snapshot_id: null,
    tiles: [],
  };

  const softwareAgg: SoftwareAggregationResponse = {
    volume: "C:",
    total_software_count: 1,
    aggregated_total_bytes: 20 * GIB,
    total_safe_bytes: 2 * GIB,
    total_command_bytes: 0,
    total_migrate_bytes: 18 * GIB,
    unattributed_bytes: 296 * GIB,
    category_summaries: [
      {
        category: "ai",
        label: "AI 与模型",
        software_count: 1,
        total_bytes: 20 * GIB,
        safe_bytes: 2 * GIB,
        command_bytes: 0,
        migrate_bytes: 18 * GIB,
      },
    ],
    items: [
      {
        software_id: "ollama",
        display_name: "Ollama",
        publisher: "Ollama Inc.",
        category: "ai",
        is_installed: true,
        install_kind: "win32",
        total_bytes: 20 * GIB,
        install_bytes: 0,
        safe_bytes: 2 * GIB,
        command_bytes: 0,
        migrate_bytes: 18 * GIB,
        forbidden_bytes: 0,
        unknown_bytes: 0,
        entry_count: 1,
        entries: [
          {
            path_hash: "8800000000000001",
            name: "models",
            full_path: "C:\\Users\\Alice\\.ollama\\models",
            is_dir: true,
            allocated_bytes: 18 * GIB,
            effective_bytes: 18 * GIB,
            role: "data_migrate",
            risk_state: "migrate",
            identity: "Ollama 本地模型库",
            origin_kind: "yaml_rule",
            action_labels: ["无损搬家"],
            is_nested_under_sibling: false,
          },
        ],
      },
    ],
  };

  const bridge = {
    getExplorerChildren: vi.fn(async () => rootChildren),
    getTreemapTiles: vi.fn(async () => treemap),
    searchExplorerNodes: vi.fn(async () => ({
      volume: "C:",
      mode: "stock",
      query: "",
      total_matched: 0,
      items: [],
    })),
    getNodeProfile: vi.fn(),
    getSoftwareAggregation: vi.fn(async () => softwareAgg),
    getLargeFiles,
    openInExplorer,
  } as unknown as DesktopBridge;

  return { bridge, getLargeFiles, openInExplorer };
}

describe("E2.3 Large Files Top N, ContextActionMenu & Inline Row Quick Actions", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("switches ExplorerPage to 4th '大文件 Top' mode, filters by extension group & threshold, and opens InspectorDrawer", async () => {
    const user = userEvent.setup();
    const { bridge, getLargeFiles } = makeLargeFilesBridgeMock();
    setDesktopBridgeForTests(bridge);
    const onInspectTarget = vi.fn();

    render(
      <ExplorerPage
        selectedVolume="C:"
        overview={makeOverviewFixture()}
        theme="dark"
        scanning={false}
        scanRevision={1}
        launchIntent={null}
        onScanMft={vi.fn()}
        onScanFallback={vi.fn()}
        onQuickSnapshot={vi.fn()}
        onInspectTarget={onInspectTarget}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("btn-mode-large-files")).toBeInTheDocument();
    });

    // Switch to 4th mode "大文件 Top"
    await user.click(screen.getByTestId("btn-mode-large-files"));

    await waitFor(() => {
      expect(screen.getByTestId("large-files-view")).toBeInTheDocument();
      expect(screen.getAllByTestId("large-file-row")).toHaveLength(3);
    });

    expect(getLargeFiles).toHaveBeenCalledWith(
      expect.objectContaining({
        volume: "C:",
        min_bytes: 100 * MIB,
        extension_group: "all",
        limit: 100,
      }),
    );

    // Compactable hole badge & summary strip rendered
    expect(screen.getByTestId("large-files-matched-count")).toHaveTextContent("3");
    expect(screen.getByText(/空洞约/)).toBeInTheDocument();

    // Filter by virtual_disk (.vhdx)
    await user.click(screen.getByTestId("large-ext-virtual_disk"));
    await waitFor(() => {
      expect(screen.getAllByTestId("large-file-row")).toHaveLength(1);
    });
    expect(getLargeFiles).toHaveBeenLastCalledWith(
      expect.objectContaining({
        extension_group: "virtual_disk",
      }),
    );

    // Clicking the .vhdx row opens InspectorDrawer with exact file payload
    await user.click(screen.getByTestId("large-file-row"));
    expect(onInspectTarget).toHaveBeenCalledWith(
      expect.objectContaining({
        volume: "C:",
        path_hash: "9900000000000001",
        full_path:
          "C:\\Users\\Alice\\AppData\\Local\\Packages\\CanonicalGroupLimited.Ubuntu\\LocalState\\ext4.vhdx",
        is_dir: false,
        allocated_bytes: 34 * GIB,
      }),
    );

    // Switch to media group -> empty state + reset button restores defaults
    await user.click(screen.getByTestId("large-ext-media"));
    await waitFor(() => {
      expect(screen.getByTestId("large-files-empty-state")).toBeInTheDocument();
    });

    await user.click(screen.getByTestId("btn-reset-large-file-filters"));
    await waitFor(() => {
      expect(screen.getAllByTestId("large-file-row")).toHaveLength(3);
    });

    // Raise threshold to >= 1 GB -> filters out 600 MB system DLL
    await user.selectOptions(
      screen.getByTestId("select-large-file-min-bytes"),
      String(GIB),
    );
    await waitFor(() => {
      expect(screen.getAllByTestId("large-file-row")).toHaveLength(2);
    });

    // E3.2: Multi-dimensional sorting via toolbar select & table column headers
    await user.selectOptions(
      screen.getByTestId("large-files-sort-select"),
      "name_asc",
    );
    await waitFor(() => {
      expect(getLargeFiles).toHaveBeenLastCalledWith(
        expect.objectContaining({ sort_by: "name_asc" }),
      );
    });

    await user.click(screen.getByTestId("btn-sort-large-mtime"));
    await waitFor(() => {
      expect(getLargeFiles).toHaveBeenLastCalledWith(
        expect.objectContaining({ sort_by: "mtime_desc" }),
      );
    });

    await user.click(screen.getByTestId("btn-sort-large-mtime"));
    await waitFor(() => {
      expect(getLargeFiles).toHaveBeenLastCalledWith(
        expect.objectContaining({ sort_by: "mtime_asc" }),
      );
    });

    await user.click(screen.getByTestId("btn-sort-large-size"));
    await waitFor(() => {
      expect(getLargeFiles).toHaveBeenLastCalledWith(
        expect.objectContaining({ sort_by: "size_desc" }),
      );
    });
  });

  it("supports inline hover quick actions & right-click menu with quick-ignore in Explorer tree and Software details", async () => {
    const user = userEvent.setup();
    const clipboardSpy = vi
      .spyOn(navigator.clipboard, "writeText")
      .mockResolvedValue();
    const { bridge, openInExplorer } = makeLargeFilesBridgeMock();
    setDesktopBridgeForTests(bridge);
    const onInspectTarget = vi.fn();
    const onToggleBatchItem = vi.fn();

    render(
      <ExplorerPage
        selectedVolume="C:"
        overview={makeOverviewFixture()}
        theme="dark"
        scanning={false}
        scanRevision={1}
        launchIntent={null}
        onScanMft={vi.fn()}
        onScanFallback={vi.fn()}
        onQuickSnapshot={vi.fn()}
        onInspectTarget={onInspectTarget}
        onToggleBatchItem={onToggleBatchItem}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("explorer-tree-row")).toBeInTheDocument();
    });

    const treeRow = screen.getByTestId("explorer-tree-row");

    // 1. Inline Open in Explorer does NOT trigger drawer inspection
    await user.click(within(treeRow).getByTestId("btn-quick-open-explorer"));
    expect(openInExplorer).toHaveBeenCalledWith(
      "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
    );
    expect(onInspectTarget).not.toHaveBeenCalled();

    // 2. Inline Copy Path writes clipboard & shows lightweight toast
    await user.click(within(treeRow).getByTestId("btn-quick-copy-path"));
    expect(clipboardSpy).toHaveBeenCalledWith(
      "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
    );
    await waitFor(() => {
      expect(screen.getByTestId("action-feedback-toast")).toHaveTextContent(
        "已复制完整路径",
      );
    });

    // 3. Right-click tree row -> Ignore path -> dims row, adds badge, hides batch checkbox
    expect(
      screen.getByTestId("tree-batch-chk-1000000000000011"),
    ).toBeInTheDocument();
    fireEvent.contextMenu(treeRow, { clientX: 200, clientY: 180 });
    expect(screen.getByTestId("context-action-menu")).toBeInTheDocument();

    await user.click(screen.getByTestId("ctx-menu-ignore-path"));
    await waitFor(() => {
      expect(
        screen.getByTestId("ignored-badge-1000000000000011"),
      ).toHaveTextContent("已忽略");
    });
    expect(
      screen.queryByTestId("tree-batch-chk-1000000000000011"),
    ).not.toBeInTheDocument();

    // 4. Right-click again -> now offers "取消忽略", restoring batch checkbox
    fireEvent.contextMenu(treeRow, { clientX: 200, clientY: 180 });
    await user.click(screen.getByTestId("ctx-menu-unignore-path"));
    await waitFor(() => {
      expect(
        screen.getByTestId("tree-batch-chk-1000000000000011"),
      ).toBeInTheDocument();
    });

    // 5. Switch to "按软件查看", expand group, verify detail row context menu & quick actions
    await user.click(screen.getByTestId("btn-mode-software"));
    await waitFor(() => {
      expect(screen.getByTestId("software-group-row-ollama")).toBeInTheDocument();
    });
    await user.click(screen.getByTestId("software-group-row-ollama"));
    const swEntryRow = await screen.findByTestId("software-entry-row");

    await user.click(within(swEntryRow).getByTestId("btn-quick-open-explorer"));
    expect(openInExplorer).toHaveBeenCalledWith(
      "C:\\Users\\Alice\\.ollama\\models",
    );

    fireEvent.contextMenu(swEntryRow, { clientX: 240, clientY: 220 });
    expect(screen.getByTestId("context-action-menu")).toBeInTheDocument();
    await user.click(screen.getByTestId("ctx-menu-inspect"));
    expect(onInspectTarget).toHaveBeenCalledWith(
      expect.objectContaining({
        full_path: "C:\\Users\\Alice\\.ollama\\models",
      }),
    );
  });

  it("supports inline quick actions, context menu, and explicit clipboard error toast on HomePage slimming rows", async () => {
    const user = userEvent.setup();
    vi.spyOn(navigator.clipboard, "writeText").mockRejectedValueOnce(
      new Error("系统剪贴板忙"),
    );
    const { bridge, openInExplorer } = makeLargeFilesBridgeMock();
    setDesktopBridgeForTests(bridge);
    const onInspectTarget = vi.fn();

    render(
      <HomePage
        bootstrap={makeBootstrapFixture()}
        selectedVolume="C:"
        overview={makeOverviewFixture()}
        loadingOverview={false}
        scanning={false}
        scanError={null}
        onDismissScanError={vi.fn()}
        onScanMft={vi.fn()}
        onScanFallback={vi.fn()}
        onOpenExplorerDiff={vi.fn()}
        snapshotCreateOpen={false}
        onToggleSnapshotCreateOpen={vi.fn()}
        snapshotBusy={false}
        snapshotError={null}
        onSelectBaseSnapshot={vi.fn()}
        onCreateSnapshot={vi.fn(async () => {})}
        onRenameSnapshot={vi.fn(async () => {})}
        onTogglePinSnapshot={vi.fn(async () => {})}
        onDeleteSnapshot={vi.fn(async () => {})}
        onInspectTarget={onInspectTarget}
        onToggleBatchItem={vi.fn()}
      />,
    );

    const row = screen.getByTestId("quick-win-row");

    // Failed clipboard copy must surface explicit danger alert toast (never swallow errors)
    await user.click(within(row).getByTestId("btn-quick-copy-path"));
    await waitFor(() => {
      const toast = screen.getByTestId("action-feedback-toast");
      expect(toast).toHaveAttribute("role", "alert");
      expect(toast).toHaveTextContent("复制路径失败：系统剪贴板忙");
    });

    // Right-click menu triggers Open in Explorer cleanly
    fireEvent.contextMenu(row, { clientX: 300, clientY: 260 });
    await user.click(screen.getByTestId("ctx-menu-open-explorer"));
    expect(openInExplorer).toHaveBeenCalledWith(
      "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
    );
  });

  it("ContextActionMenu flips inside viewport edges, navigates via keyboard, and hides ignore on pure drive roots", async () => {
    const onClose = vi.fn();
    const onOpenInExplorer = vi.fn();
    const onCopyPath = vi.fn();
    const onToggleIgnore = vi.fn();
    const onInspect = vi.fn();

    Object.defineProperty(window, "innerWidth", {
      configurable: true,
      value: 1280,
    });
    Object.defineProperty(window, "innerHeight", {
      configurable: true,
      value: 800,
    });

    // 1. Pure drive root "C:\" must NEVER render ignore action
    const { rerender } = render(
      <ContextActionMenu
        target={{
          x: 1260,
          y: 785,
          fullPath: "C:\\",
          displayName: "C:\\",
          isIgnored: false,
          onInspect,
        }}
        onClose={onClose}
        onOpenInExplorer={onOpenInExplorer}
        onCopyPath={onCopyPath}
        onToggleIgnore={onToggleIgnore}
      />,
    );

    const menu = screen.getByTestId("context-action-menu");
    expect(screen.queryByTestId("ctx-menu-ignore-path")).not.toBeInTheDocument();
    expect(screen.getByTestId("ctx-menu-open-explorer")).toBeInTheDocument();

    // Flipped strictly inside 1280x800 viewport
    const leftVal = parseFloat(menu.style.left);
    const topVal = parseFloat(menu.style.top);
    expect(leftVal).toBeGreaterThanOrEqual(8);
    expect(leftVal).toBeLessThan(1260);
    expect(topVal).toBeGreaterThanOrEqual(8);
    expect(topVal).toBeLessThan(785);

    // 2. Non-root path shows ignore action & supports ArrowDown + Enter + Escape
    rerender(
      <ContextActionMenu
        target={{
          x: 120,
          y: 140,
          fullPath: "C:\\Users\\Alice\\Downloads\\big.iso",
          displayName: "big.iso",
          isIgnored: false,
          onInspect,
        }}
        onClose={onClose}
        onOpenInExplorer={onOpenInExplorer}
        onCopyPath={onCopyPath}
        onToggleIgnore={onToggleIgnore}
      />,
    );

    expect(screen.getByTestId("ctx-menu-ignore-path")).toBeInTheDocument();
    const activeMenu = screen.getByTestId("context-action-menu");
    // Move focus down from inspect (0) -> open_explorer (1) -> copy_path (2)
    fireEvent.keyDown(activeMenu, { key: "ArrowDown" });
    fireEvent.keyDown(activeMenu, { key: "ArrowDown" });
    expect(document.activeElement).toBe(screen.getByTestId("ctx-menu-copy-path"));

    // Escape closes menu
    fireEvent.keyDown(activeMenu, { key: "Escape" });
    expect(onClose).toHaveBeenCalled();
  });
});
