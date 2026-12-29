import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ExplorerPage } from "../pages/ExplorerPage";
import {
  DesktopCommandError,
  setDesktopBridgeForTests,
  type DesktopBridge,
} from "../services/bridge";
import type {
  DirectoryProfileDto,
  ExplorerChildrenResponse,
  HomeOverviewDto,
  SearchNodesResponse,
  SoftwareAggregationResponse,
  TreemapResponse,
} from "../types/ipc";

const GIB = 1024 * 1024 * 1024;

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
    snapshots: [
      {
        id: "snap-new",
        volume: "C:",
        created_at: 1_765_050_000_000,
        trigger_type: "auto_scan",
        label: "昨日自动快照",
        total_used: 326 * GIB,
        file_allocated: 310 * GIB,
        ghost_bytes: 16 * GIB,
        is_pinned: false,
      },
      {
        id: "snap-old",
        volume: "C:",
        created_at: 1_764_900_000_000,
        trigger_type: "manual",
        label: "装模型前基线",
        total_used: 300 * GIB,
        file_allocated: 285 * GIB,
        ghost_bytes: 15 * GIB,
        is_pinned: true,
      },
    ],
    active_base_snapshot_id: "snap-old",
    trend_points: [],
    delta_vs_base: null,
    top_growth: [],
    quick_wins: [],
    unknown_heavyweights_count: 1,
    unknown_heavyweights_bytes: 5 * GIB,
    reclaimable_estimate_bytes: 12 * GIB,
  };
}

function makeExplorerBridgeMock() {
  const rootChildrenStock: ExplorerChildrenResponse = {
    volume: "C:",
    mode: "stock",
    parent_path_hash: "1000000000000001",
    parent_path: "C:\\",
    breadcrumbs: [
      { path_hash: "1000000000000001", name: "C:\\", full_path: "C:\\" },
    ],
    total_children: 2,
    parent_metric_bytes: 316 * GIB,
    base_snapshot_id: "snap-old",
    target_snapshot_id: null,
    items: [
      {
        path_hash: "1000000000000010",
        parent_hash: "1000000000000001",
        name: "Users",
        full_path: "C:\\Users",
        is_dir: true,
        has_children: true,
        allocated_bytes: 164 * GIB,
        logical_bytes: 180 * GIB,
        file_count: 392_410,
        dir_count: 34_100,
        before_bytes: 140 * GIB,
        delta_bytes: 24 * GIB,
        diff_kind: "grown",
        risk_state: "unknown",
        identity: null,
        category: null,
        explain_summary: null,
        explain_impact: null,
        action_labels: [],
        origin_kind: null,
        is_reparse_point: false,
        is_cloud_placeholder: false,
        is_meta: false,
      },
      {
        path_hash: "1000000000000020",
        parent_hash: "1000000000000001",
        name: "Windows",
        full_path: "C:\\Windows",
        is_dir: true,
        has_children: false,
        allocated_bytes: 62 * GIB,
        logical_bytes: 68 * GIB,
        file_count: 286_900,
        dir_count: 24_800,
        before_bytes: 62 * GIB,
        delta_bytes: 0,
        diff_kind: "unchanged",
        risk_state: "forbidden",
        identity: "Windows 操作系统核心目录",
        category: "system",
        explain_summary: "受系统黑名单保护，严禁删除。",
        explain_impact: "强行改动会破坏系统。",
        action_labels: [],
        origin_kind: "system_blacklist",
        is_reparse_point: false,
        is_cloud_placeholder: false,
        is_meta: false,
      },
    ],
  };

  const usersChildrenStock: ExplorerChildrenResponse = {
    volume: "C:",
    mode: "stock",
    parent_path_hash: "1000000000000010",
    parent_path: "C:\\Users",
    breadcrumbs: [
      { path_hash: "1000000000000001", name: "C:\\", full_path: "C:\\" },
      { path_hash: "1000000000000010", name: "Users", full_path: "C:\\Users" },
    ],
    total_children: 1,
    parent_metric_bytes: 164 * GIB,
    base_snapshot_id: "snap-old",
    target_snapshot_id: null,
    items: [
      {
        path_hash: "4b120e8891a2c304",
        parent_hash: "1000000000000010",
        name: "uv\\cache",
        full_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
        is_dir: true,
        has_children: false,
        allocated_bytes: 12 * GIB,
        logical_bytes: 12 * GIB,
        file_count: 48_920,
        dir_count: 3_410,
        before_bytes: 5 * GIB,
        delta_bytes: 7 * GIB,
        diff_kind: "grown",
        risk_state: "safe",
        identity: "Python uv / uvx 包缓存",
        category: "ai",
        explain_summary: "纯下载缓存，可安全隔离清理。",
        explain_impact: "不影响现有虚拟环境。",
        action_labels: ["移入隔离区"],
        origin_kind: "yaml_rule",
        is_reparse_point: false,
        is_cloud_placeholder: false,
        is_meta: false,
      },
    ],
  };

  const getExplorerChildren = vi.fn().mockImplementation(async (params) => {
    if (params.parent_path_hash === "1000000000000010") {
      return {
        ...usersChildrenStock,
        mode: params.mode,
      };
    }
    if (params.mode === "diff") {
      return {
        ...rootChildrenStock,
        mode: "diff" as const,
        items: [rootChildrenStock.items[0]!],
        total_children: 1,
      };
    }
    return rootChildrenStock;
  });

  const getTreemapTiles = vi.fn().mockImplementation(async (params): Promise<TreemapResponse> => {
    if (params.root_path_hash === "1000000000000010") {
      return {
        volume: "C:",
        mode: params.mode,
        root_path_hash: "1000000000000010",
        root_path: "C:\\Users",
        breadcrumbs: usersChildrenStock.breadcrumbs,
        total_metric_bytes: 12 * GIB,
        base_snapshot_id: params.base_snapshot_id ?? null,
        target_snapshot_id: params.target_snapshot_id ?? null,
        tiles: [
          {
            path_hash: "4b120e8891a2c304",
            name: "uv\\cache",
            full_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
            is_dir: true,
            is_other_bucket: false,
            other_count: 0,
            metric_bytes: 12 * GIB,
            allocated_bytes: 12 * GIB,
            delta_bytes: 7 * GIB,
            diff_kind: "grown",
            risk_state: "safe",
            identity: "Python uv / uvx 包缓存",
          },
        ],
      };
    }
    return {
      volume: "C:",
      mode: params.mode,
      root_path_hash: "1000000000000001",
      root_path: "C:\\",
      breadcrumbs: rootChildrenStock.breadcrumbs,
      total_metric_bytes: 226 * GIB,
      base_snapshot_id: params.base_snapshot_id ?? null,
      target_snapshot_id: params.target_snapshot_id ?? null,
      tiles: [
        {
          path_hash: "1000000000000010",
          name: "Users",
          full_path: "C:\\Users",
          is_dir: true,
          is_other_bucket: false,
          other_count: 0,
          metric_bytes: 164 * GIB,
          allocated_bytes: 164 * GIB,
          delta_bytes: 24 * GIB,
          diff_kind: "grown",
          risk_state: "unknown",
          identity: null,
        },
        {
          path_hash: null,
          name: "其他 (3 项)",
          full_path: "C:\\",
          is_dir: false,
          is_other_bucket: true,
          other_count: 3,
          metric_bytes: 62 * GIB,
          allocated_bytes: 62 * GIB,
          delta_bytes: 0,
          diff_kind: null,
          risk_state: "unknown",
          identity: "尾部归并 3 个较小项目",
        },
      ],
    };
  });

  const searchExplorerNodes = vi.fn().mockImplementation(async (params): Promise<SearchNodesResponse> => ({
    volume: params.volume,
    mode: params.mode,
    query: params.query,
    total_matched: 1,
    items: usersChildrenStock.items,
  }));

  const getNodeProfile = vi.fn().mockResolvedValue({
    path_hash: "1000000000000010",
    path: "C:\\Users",
    allocated_bytes: 164 * GIB,
    logical_bytes: 180 * GIB,
    file_count: 392_410,
    dir_count: 34_100,
    depth2_subdirs: ["Alice", "Alice\\AppData"],
    extensions_top: [
      {
        extension: ".whl",
        bytes: 12 * GIB,
        file_count: 1800,
        share_bps: 6200,
        label: ".whl (62%)",
      },
    ],
    other_extensions_bytes: 4 * GIB,
    latest_modified_ms: 1_765_090_000_000,
    last_modified_days_ago: 1,
    associated_executable: "C:\\Users\\Alice\\uv.exe",
    authenticode: {
      target_path: "C:\\Users\\Alice\\uv.exe",
      status: "verified",
      signer: "Astral Software Inc.",
      issuer: "DigiCert",
      is_catalog_signed: false,
      trust_error_code: null,
    },
    signer_summary: "Astral Software Inc.",
    file_contents_read: false,
  } satisfies DirectoryProfileDto);

  const bridge = {
    getAppBootstrap: vi.fn(),
    setTheme: vi.fn(),
    listVolumes: vi.fn(),
    getHelperStatus: vi.fn(),
    releaseHelper: vi.fn(),
    scanVolume: vi.fn(),
    getHomeOverview: vi.fn(),
    listSnapshots: vi.fn(),
    createSnapshot: vi.fn(),
    renameSnapshot: vi.fn(),
    setSnapshotPinned: vi.fn(),
    deleteSnapshot: vi.fn(),
    getExplorerChildren,
    getTreemapTiles,
    searchExplorerNodes,
    getNodeProfile,
  } as unknown as DesktopBridge;

  return {
    bridge,
    getExplorerChildren,
    getTreemapTiles,
    searchExplorerNodes,
    getNodeProfile,
  };
}

const fillRectSpy = vi.fn();
const strokeRectSpy = vi.fn();
const fillTextSpy = vi.fn();

beforeEach(() => {
  fillRectSpy.mockClear();
  strokeRectSpy.mockClear();
  fillTextSpy.mockClear();
  vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockImplementation(
    () =>
      ({
        save: vi.fn(),
        restore: vi.fn(),
        scale: vi.fn(),
        fillRect: fillRectSpy,
        strokeRect: strokeRectSpy,
        fillText: fillTextSpy,
        measureText: (text: string) => ({ width: text.length * 6.5 }),
        fillStyle: "",
        strokeStyle: "",
        lineWidth: 1,
        font: "",
        textBaseline: "top",
      }) as unknown as CanvasRenderingContext2D,
  );
});

afterEach(() => {
  vi.restoreAllMocks();
  setDesktopBridgeForTests(null);
});

describe("ExplorerPage (P2.8)", () => {
  it("supports Stock <-> Diff toggle, lazy nested expansion, collapsible Treemap, search, and Layer 2 DirectoryProfile", async () => {
    const user = userEvent.setup();
    const {
      bridge,
      getExplorerChildren,
      getTreemapTiles,
      searchExplorerNodes,
      getNodeProfile,
    } = makeExplorerBridgeMock();
    setDesktopBridgeForTests(bridge);

    render(
      <ExplorerPage
        selectedVolume="C:"
        overview={makeOverviewFixture()}
        theme="dark"
        scanning={false}
        scanRevision={0}
        launchIntent={null}
        onScanMft={vi.fn()}
        onScanFallback={vi.fn()}
        onQuickSnapshot={vi.fn()}
      />,
    );

    // 1. Initial Stock view renders Treemap & root nested tree rows
    await waitFor(() => {
      expect(screen.getAllByTestId("explorer-tree-row")).toHaveLength(2);
      expect(screen.getByTestId("treemap-canvas")).toBeInTheDocument();
      expect(fillRectSpy).toHaveBeenCalled();
      expect(fillTextSpy).toHaveBeenCalled();
    });
    expect(screen.getByTestId("sort-primary-col")).toHaveTextContent("物理实占");

    // 2. Lazy-load nested child directory when clicking twist button
    await user.click(screen.getByTestId("twist-1000000000000010"));
    await waitFor(() => {
      expect(screen.getAllByTestId("explorer-tree-row")).toHaveLength(3);
    });
    expect(screen.getByText("Python uv / uvx 包缓存")).toBeInTheDocument();

    // 3. Clicking a directory row opens inline detail card & fetches Layer 2 DirectoryProfile (file_contents_read = false)
    const rows = screen.getAllByTestId("explorer-tree-row");
    await user.click(rows[0]!);
    await waitFor(() => {
      expect(screen.getByTestId("node-detail-card")).toBeInTheDocument();
      expect(getNodeProfile).toHaveBeenCalledWith({
        volume: "C:",
        path_hash: "1000000000000010",
        probe_authenticode: true,
      });
    });
    expect(screen.getByTestId("profile-privacy-badge")).toHaveTextContent(
      "零文件内容读取",
    );
    expect(screen.getByTestId("directory-profile-panel")).toHaveTextContent(
      ".whl (62%)",
    );
    expect(screen.getByTestId("directory-profile-panel")).toHaveTextContent(
      "Astral Software Inc.",
    );

    // Escape closes inline detail card
    fireEvent.keyDown(rows[0]!, { key: "Escape" });
    await waitFor(() => {
      expect(screen.queryByTestId("node-detail-card")).not.toBeInTheDocument();
    });

    // 4. Collapse and re-expand Treemap
    await user.click(screen.getByTestId("btn-toggle-treemap"));
    expect(screen.queryByTestId("treemap-canvas")).not.toBeInTheDocument();
    await user.click(screen.getByTestId("btn-toggle-treemap"));
    await waitFor(() => {
      expect(screen.getByTestId("treemap-canvas")).toBeInTheDocument();
    });

    // 5. Switch to Snapshot Diff mode via More Views menu -> column header switches to Δ and snapshot pickers appear
    await user.click(screen.getByTestId("explorer-more-views-trigger"));
    await user.click(screen.getByTestId("btn-mode-diff"));
    await waitFor(() => {
      expect(screen.getByTestId("diff-snapshot-pickers")).toBeInTheDocument();
      expect(screen.getByTestId("sort-primary-col")).toHaveTextContent(
        "较基准净增 Δ",
      );
    });
    expect(getExplorerChildren).toHaveBeenCalledWith(
      expect.objectContaining({
        volume: "C:",
        mode: "diff",
        base_snapshot_id: "snap-old",
      }),
    );

    // Selecting two persisted snapshots updates target_snapshot_id
    await user.selectOptions(
      screen.getByTestId("select-target-snapshot"),
      "snap-new",
    );
    await waitFor(() => {
      expect(getExplorerChildren).toHaveBeenCalledWith(
        expect.objectContaining({
          mode: "diff",
          base_snapshot_id: "snap-old",
          target_snapshot_id: "snap-new",
        }),
      );
    });

    // 6. Drill down via directory button updates breadcrumbs & Treemap root
    await user.click(screen.getByRole("button", { name: "下钻目录 Users" }));
    await waitFor(() => {
      expect(getTreemapTiles).toHaveBeenCalledWith(
        expect.objectContaining({
          root_path_hash: "1000000000000010",
        }),
      );
      expect(screen.getByTestId("explorer-breadcrumbs")).toHaveTextContent("Users");
    });

    // 7. Path search + risk filter triggers search_explorer_nodes
    await user.click(screen.getByTestId("filter-chip-safe"));
    const searchInput = screen.getByTestId("explorer-search-input");
    await user.type(searchInput, "uv{Enter}");
    await waitFor(() => {
      expect(searchExplorerNodes).toHaveBeenCalledWith(
        expect.objectContaining({
          volume: "C:",
          query: "uv",
          risk_filter: "safe",
        }),
      );
      expect(screen.getByTestId("search-summary-banner")).toHaveTextContent(
        "共匹配 1 项",
      );
    });
  });

  it("resets targetSnapshotId when base snapshot changes to match it, and preserves expanded dirs on Treemap toggle", async () => {
    const user = userEvent.setup();
    const { bridge, getExplorerChildren } = makeExplorerBridgeMock();
    setDesktopBridgeForTests(bridge);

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
      />,
    );

    await waitFor(() => {
      expect(screen.getAllByTestId("explorer-tree-row")).toHaveLength(2);
    });

    // Expand Users directory, then collapse Treemap -> must NOT re-fetch children or collapse Users.
    await user.click(screen.getByTestId("twist-1000000000000010"));
    await waitFor(() => {
      expect(screen.getAllByTestId("explorer-tree-row")).toHaveLength(3);
    });

    const callsBeforeToggle = getExplorerChildren.mock.calls.length;
    await user.click(screen.getByTestId("btn-toggle-treemap"));
    expect(screen.getAllByTestId("explorer-tree-row")).toHaveLength(3);
    expect(getExplorerChildren.mock.calls.length).toBe(callsBeforeToggle);

    // Switch to Diff mode via More Views menu, set target = snap-new, then switch base to snap-new -> target must reset to null (live scan).
    await user.click(screen.getByTestId("explorer-more-views-trigger"));
    await user.click(screen.getByTestId("btn-mode-diff"));
    await waitFor(() => {
      expect(screen.getByTestId("select-target-snapshot")).toBeInTheDocument();
    });
    await user.selectOptions(
      screen.getByTestId("select-target-snapshot"),
      "snap-new",
    );
    await waitFor(() => {
      expect(getExplorerChildren).toHaveBeenCalledWith(
        expect.objectContaining({
          mode: "diff",
          base_snapshot_id: "snap-old",
          target_snapshot_id: "snap-new",
        }),
      );
    });

    await user.selectOptions(
      screen.getByTestId("select-base-snapshot"),
      "snap-new",
    );
    await waitFor(() => {
      expect(getExplorerChildren).toHaveBeenLastCalledWith(
        expect.objectContaining({
          mode: "diff",
          base_snapshot_id: "snap-new",
          target_snapshot_id: null,
        }),
      );
    });
  });

  it("clears previous volume tree immediately on volume switch without issuing cross-volume mismatched IPCs (REV-R1-057)", async () => {
    const user = userEvent.setup();
    const { bridge, getExplorerChildren, getTreemapTiles, searchExplorerNodes } =
      makeExplorerBridgeMock();

    getExplorerChildren.mockImplementation(async (params) => {
      if (params.volume === "D:") {
        return {
          volume: "D:",
          mode: params.mode,
          parent_path_hash: "2000000000000001",
          parent_path: "D:\\",
          breadcrumbs: [
            { path_hash: "2000000000000001", name: "D:\\", full_path: "D:\\" },
          ],
          total_children: 1,
          parent_metric_bytes: 50 * GIB,
          base_snapshot_id: null,
          target_snapshot_id: null,
          items: [
            {
              path_hash: "2000000000000010",
              parent_hash: "2000000000000001",
              name: "Projects",
              full_path: "D:\\Projects",
              is_dir: true,
              has_children: false,
              allocated_bytes: 50 * GIB,
              logical_bytes: 50 * GIB,
              file_count: 100,
              dir_count: 10,
              before_bytes: null,
              delta_bytes: null,
              diff_kind: null,
              risk_state: "unknown",
              identity: null,
              category: null,
              explain_summary: null,
              explain_impact: null,
              action_labels: [],
              origin_kind: null,
              is_reparse_point: false,
              is_cloud_placeholder: false,
              is_meta: false,
            },
          ],
        };
      }
      if (params.parent_path_hash === "1000000000000010") {
        return {
          volume: "C:",
          mode: params.mode,
          parent_path_hash: "1000000000000010",
          parent_path: "C:\\Users",
          breadcrumbs: [
            { path_hash: "1000000000000001", name: "C:\\", full_path: "C:\\" },
            { path_hash: "1000000000000010", name: "Users", full_path: "C:\\Users" },
          ],
          total_children: 1,
          parent_metric_bytes: 12 * GIB,
          base_snapshot_id: null,
          target_snapshot_id: null,
          items: [
            {
              path_hash: "4b120e8891a2c304",
              parent_hash: "1000000000000010",
              name: "uv\\cache",
              full_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
              is_dir: true,
              has_children: false,
              allocated_bytes: 12 * GIB,
              logical_bytes: 12 * GIB,
              file_count: 100,
              dir_count: 10,
              before_bytes: null,
              delta_bytes: null,
              diff_kind: null,
              risk_state: "safe",
              identity: "uv cache",
              category: "ai",
              explain_summary: null,
              explain_impact: null,
              action_labels: [],
              origin_kind: "yaml_rule",
              is_reparse_point: false,
              is_cloud_placeholder: false,
              is_meta: false,
            },
          ],
        };
      }
      return {
        volume: "C:",
        mode: params.mode,
        parent_path_hash: "1000000000000001",
        parent_path: "C:\\",
        breadcrumbs: [
          { path_hash: "1000000000000001", name: "C:\\", full_path: "C:\\" },
        ],
        total_children: 1,
        parent_metric_bytes: 164 * GIB,
        base_snapshot_id: null,
        target_snapshot_id: null,
        items: [
          {
            path_hash: "1000000000000010",
            parent_hash: "1000000000000001",
            name: "Users",
            full_path: "C:\\Users",
            is_dir: true,
            has_children: true,
            allocated_bytes: 164 * GIB,
            logical_bytes: 164 * GIB,
            file_count: 1000,
            dir_count: 100,
            before_bytes: null,
            delta_bytes: null,
            diff_kind: null,
            risk_state: "unknown",
            identity: null,
            category: null,
            explain_summary: null,
            explain_impact: null,
            action_labels: [],
            origin_kind: null,
            is_reparse_point: false,
            is_cloud_placeholder: false,
            is_meta: false,
          },
        ],
      };
    });

    setDesktopBridgeForTests(bridge);

    const { rerender } = render(
      <ExplorerPage
        selectedVolume="C:"
        overview={makeOverviewFixture()}
        theme="dark"
        scanning={false}
        scanRevision={0}
        launchIntent={null}
        onScanMft={vi.fn()}
        onScanFallback={vi.fn()}
        onQuickSnapshot={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByRole("button", { name: "下钻目录 Users" })).toBeInTheDocument();
    });

    // Drill down into C:\Users and type a search query
    await user.click(screen.getByRole("button", { name: "下钻目录 Users" }));
    await waitFor(() => {
      expect(screen.getByTestId("explorer-breadcrumbs")).toHaveTextContent("Users");
    });
    await user.type(screen.getByTestId("explorer-search-input"), "uv{Enter}");
    await waitFor(() => {
      expect(searchExplorerNodes).toHaveBeenCalledWith(
        expect.objectContaining({ volume: "C:", query: "uv" }),
      );
    });

    getExplorerChildren.mockClear();
    getTreemapTiles.mockClear();
    searchExplorerNodes.mockClear();

    // Switch volume to D: -> must NOT query D: with C:'s rootPathHash or old search query "uv"
    rerender(
      <ExplorerPage
        selectedVolume="D:"
        overview={{ ...makeOverviewFixture(), volume: "D:", snapshots: [] }}
        theme="dark"
        scanning={false}
        scanRevision={0}
        launchIntent={null}
        onScanMft={vi.fn()}
        onScanFallback={vi.fn()}
        onQuickSnapshot={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByText("Projects")).toBeInTheDocument();
    });

    expect(searchExplorerNodes).not.toHaveBeenCalled();
    for (const [call] of getExplorerChildren.mock.calls) {
      expect(call.volume).toBe("D:");
      expect(call.parent_path_hash).toBeNull();
    }
    for (const [call] of getTreemapTiles.mock.calls) {
      expect(call.volume).toBe("D:");
      expect(call.root_path_hash).toBeNull();
    }
  });

  it("guards handleLoadMore against collapse/re-expand race and displays visible error on pagination failure (REV-R1-057)", async () => {
    const user = userEvent.setup();
    const { bridge, getExplorerChildren } = makeExplorerBridgeMock();
    let resolveStalePage!: (resp: ExplorerChildrenResponse) => void;
    let shouldFailNextPage = false;

    const childRowA = {
      path_hash: "aaaa000000000001",
      parent_hash: "1000000000000010",
      name: "PageOneItem",
      full_path: "C:\\Users\\PageOneItem",
      is_dir: false,
      has_children: false,
      allocated_bytes: 5 * GIB,
      logical_bytes: 5 * GIB,
      file_count: 1,
      dir_count: 0,
      before_bytes: null,
      delta_bytes: null,
      diff_kind: null,
      risk_state: "safe" as const,
      identity: "PageOne",
      category: "dev" as const,
      explain_summary: null,
      explain_impact: null,
      action_labels: [],
      origin_kind: "yaml_rule",
      is_reparse_point: false,
      is_cloud_placeholder: false,
      is_meta: false,
    };
    const childRowB = {
      ...childRowA,
      path_hash: "bbbb000000000002",
      name: "PageTwoItem",
      full_path: "C:\\Users\\PageTwoItem",
      identity: "PageTwo",
    };

    const baseMock = getExplorerChildren.getMockImplementation()!;
    getExplorerChildren.mockImplementation(async (params) => {
      if (params.parent_path_hash === "1000000000000010") {
        if ((params.offset ?? 0) === 0) {
          return {
            volume: "C:",
            mode: "stock",
            parent_path_hash: "1000000000000010",
            parent_path: "C:\\Users",
            breadcrumbs: [],
            total_children: 2,
            parent_metric_bytes: 10 * GIB,
            base_snapshot_id: null,
            target_snapshot_id: null,
            items: [childRowA],
          };
        }
        if (shouldFailNextPage) {
          throw new DesktopCommandError({
            code: "internal_error",
            message: "分页查询超时",
          });
        }
        return new Promise<ExplorerChildrenResponse>((res) => {
          resolveStalePage = res;
        });
      }
      return baseMock(params);
    });

    setDesktopBridgeForTests(bridge);

    render(
      <ExplorerPage
        selectedVolume="C:"
        overview={makeOverviewFixture()}
        theme="dark"
        scanning={false}
        scanRevision={0}
        launchIntent={null}
        onScanMft={vi.fn()}
        onScanFallback={vi.fn()}
        onQuickSnapshot={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("twist-1000000000000010")).toBeInTheDocument();
    });

    // Expand Users -> shows 1/2 and Load More button
    await user.click(screen.getByTestId("twist-1000000000000010"));
    await waitFor(() => {
      expect(screen.getByText(/加载更多（已显示 1 \/ 2 项）/)).toBeInTheDocument();
    });

    // Trigger slow Load More, then collapse and re-expand before it resolves
    await user.click(screen.getByText(/加载更多（已显示 1 \/ 2 项）/));
    await user.click(screen.getByTestId("twist-1000000000000010")); // collapse
    await user.click(screen.getByTestId("twist-1000000000000010")); // re-expand
    await waitFor(() => {
      expect(screen.getByText("PageOneItem")).toBeInTheDocument();
    });

    // Resolving the stale Load More from before collapse must be discarded
    resolveStalePage({
      volume: "C:",
      mode: "stock",
      parent_path_hash: "1000000000000010",
      parent_path: "C:\\Users",
      breadcrumbs: [],
      total_children: 2,
      parent_metric_bytes: 10 * GIB,
      base_snapshot_id: null,
      target_snapshot_id: null,
      items: [childRowB],
    });
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.queryByText("PageTwoItem")).not.toBeInTheDocument();

    // Now trigger a failing Load More -> visible error alert must render (never swallowed)
    shouldFailNextPage = true;
    await user.click(screen.getByText(/加载更多（已显示 1 \/ 2 项）/));
    await waitFor(() => {
      expect(screen.getByTestId("explorer-load-more-error")).toHaveTextContent(
        "分页查询超时",
      );
    });
  });

  it("does not hijack Space on row checkbox or Enter on expand twist button (REV-R1-060)", async () => {
    const user = userEvent.setup();
    const { bridge, getExplorerChildren } = makeExplorerBridgeMock();
    const baseImpl = getExplorerChildren.getMockImplementation()!;
    getExplorerChildren.mockImplementation(async (params) => {
      if (!params.parent_path_hash) {
        return {
          volume: "C:",
          mode: "stock",
          parent_path_hash: "1000000000000001",
          parent_path: "C:\\",
          breadcrumbs: [
            { path_hash: "1000000000000001", name: "C:\\", full_path: "C:\\" },
          ],
          total_children: 1,
          parent_metric_bytes: 12 * GIB,
          base_snapshot_id: null,
          target_snapshot_id: null,
          items: [
            {
              path_hash: "1000000000000010",
              parent_hash: "1000000000000001",
              name: "UsersCache",
              full_path: "C:\\UsersCache",
              is_dir: true,
              has_children: true,
              allocated_bytes: 12 * GIB,
              logical_bytes: 12 * GIB,
              file_count: 100,
              dir_count: 2,
              before_bytes: null,
              delta_bytes: null,
              diff_kind: null,
              risk_state: "safe",
              identity: "Safe Cache",
              category: "dev",
              explain_summary: null,
              explain_impact: null,
              action_labels: [],
              origin_kind: "yaml_rule",
              is_reparse_point: false,
              is_cloud_placeholder: false,
              is_meta: false,
            },
          ],
        };
      }
      return baseImpl(params);
    });
    setDesktopBridgeForTests(bridge);

    const onInspectTarget = vi.fn();
    const onToggleBatchItem = vi.fn();

    render(
      <ExplorerPage
        selectedVolume="C:"
        overview={makeOverviewFixture()}
        theme="dark"
        scanning={false}
        scanRevision={0}
        launchIntent={null}
        onScanMft={vi.fn()}
        onScanFallback={vi.fn()}
        onQuickSnapshot={vi.fn()}
        onInspectTarget={onInspectTarget}
        onToggleBatchItem={onToggleBatchItem}
        batchSelectedHashes={new Set()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("tree-batch-chk-1000000000000010")).toBeInTheDocument();
    });

    // Focus nested checkbox and press Space -> toggles batch item, does NOT open drawer
    const checkbox = screen.getByTestId("tree-batch-chk-1000000000000010");
    checkbox.focus();
    await user.keyboard(" ");
    expect(onToggleBatchItem).toHaveBeenCalledTimes(1);
    expect(onInspectTarget).not.toHaveBeenCalled();

    // Focus nested expand twist button and press Enter -> expands children, does NOT open drawer
    const twistBtn = screen.getByTestId("twist-1000000000000010");
    twistBtn.focus();
    await user.keyboard("{Enter}");
    await waitFor(() => {
      expect(screen.getAllByTestId("explorer-tree-row")).toHaveLength(2);
    });
    expect(onInspectTarget).not.toHaveBeenCalled();

    // Focus parent row itself and press Enter -> opens inspector drawer
    const rowEl = screen.getAllByTestId("explorer-tree-row")[0]!;
    rowEl.focus();
    await user.keyboard("{Enter}");
    expect(onInspectTarget).toHaveBeenCalledTimes(1);
  });

  it("renders structural container directories (e.g. C:\\Users) with neutral container badge, subtree hints, and expand action", async () => {
    const user = userEvent.setup();
    const { bridge, getExplorerChildren } = makeExplorerBridgeMock();
    const baseImpl = getExplorerChildren.getMockImplementation()!;
    getExplorerChildren.mockImplementation(async (params) => {
      const resp = await baseImpl(params);
      if (!params.parent_path_hash) {
        return {
          ...resp,
          items: resp.items.map((item: ExplorerChildrenResponse["items"][number]) =>
            item.name === "Users"
              ? {
                  ...item,
                  risk_state: "unknown" as const,
                  is_container: true,
                  origin_kind: "structural_container",
                  identity: "用户目录容器（内含软件数据与缓存）",
                  subtree_summary: {
                    safe_bytes: 12 * GIB,
                    safe_count: 1,
                    command_bytes: 0,
                    command_count: 0,
                    migrate_bytes: 28 * GIB,
                    migrate_count: 1,
                  },
                }
              : item,
          ),
        };
      }
      return resp;
    });
    setDesktopBridgeForTests(bridge);

    const onInspectTarget = vi.fn();
    render(
      <ExplorerPage
        selectedVolume="C:"
        overview={makeOverviewFixture()}
        theme="dark"
        scanning={false}
        scanRevision={0}
        launchIntent={null}
        onScanMft={vi.fn()}
        onScanFallback={vi.fn()}
        onQuickSnapshot={vi.fn()}
        onInspectTarget={onInspectTarget}
      />,
    );

    await waitFor(() => {
      expect(screen.getByText("目录容器")).toBeInTheDocument();
    });
    expect(screen.getByText(/可清 12/)).toBeInTheDocument();
    expect(screen.getByText(/可搬 28/)).toBeInTheDocument();

    // Clicking the container row's "展开" button expands children in-place instead of only opening a dead-end view
    await user.click(screen.getByRole("button", { name: "展开" }));
    await waitFor(() => {
      expect(screen.getByText("Python uv / uvx 包缓存")).toBeInTheDocument();
    });
    expect(onInspectTarget).not.toHaveBeenCalled();
  });

  it("shows neutral installed-software attribution pill on unknown rows and 8-domain category tags without altering risk_state (E1.5)", async () => {
    const { bridge, getExplorerChildren } = makeExplorerBridgeMock();
    const baseImpl = getExplorerChildren.getMockImplementation()!;
    getExplorerChildren.mockImplementation(async (params) => {
      const resp = await baseImpl(params);
      if (!params.parent_path_hash) {
        return {
          ...resp,
          items: [
            ...resp.items,
            {
              path_hash: "6a8800ff1290cafe",
              parent_hash: "1000000000000001",
              name: "ObsidianVaultCache",
              full_path: "C:\\Users\\Alice\\AppData\\Roaming\\Obsidian",
              is_dir: true,
              has_children: false,
              allocated_bytes: 5 * GIB,
              logical_bytes: 5 * GIB,
              file_count: 120,
              dir_count: 4,
              before_bytes: null,
              delta_bytes: null,
              diff_kind: null,
              risk_state: "unknown" as const,
              identity: null,
              category: null,
              explain_summary: null,
              explain_impact: null,
              action_labels: [],
              origin_kind: null,
              attributed_software: {
                software_id: "win32:obsidian",
                display_name: "Obsidian",
                publisher: "Dynalist Inc.",
                source_kind: "win32" as const,
                confidence: "strong_name" as const,
                reason: "在标准应用容器精确匹配已安装程序 'Obsidian'",
              },
              is_reparse_point: false,
              is_cloud_placeholder: false,
              is_meta: false,
            },
          ],
        };
      }
      return resp;
    });
    setDesktopBridgeForTests(bridge);

    render(
      <ExplorerPage
        selectedVolume="C:"
        overview={makeOverviewFixture()}
        theme="dark"
        scanning={false}
        scanRevision={0}
        launchIntent={null}
        onScanMft={vi.fn()}
        onScanFallback={vi.fn()}
        onQuickSnapshot={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("tree-attributed-software")).toBeInTheDocument();
    });
    expect(screen.getByTestId("tree-attributed-software")).toHaveTextContent(
      "归属：Obsidian",
    );
    // Category tag renders canonical Chinese domain label for rule-matched rows
    expect(screen.getAllByTestId("tree-category-chip").length).toBeGreaterThan(0);
    // Unknown row stays 🟣 未识别 (never promoted to safe)
    expect(screen.queryByTestId("tree-batch-chk-6a8800ff1290cafe")).not.toBeInTheDocument();
  });

  it("supports 3rd '按软件聚合' mode with 8-domain filtering, nested anti-double-count hints, drawer inspect, and 🟢 batch select (E1.6)", async () => {
    const user = userEvent.setup();
    const { bridge, getExplorerChildren, getTreemapTiles } =
      makeExplorerBridgeMock();

    const softwareFixture: SoftwareAggregationResponse = {
      volume: "C:",
      total_software_count: 2,
      aggregated_total_bytes: 34 * GIB,
      total_safe_bytes: 12 * GIB,
      total_command_bytes: 0,
      total_migrate_bytes: 21 * GIB,
      unattributed_bytes: 282 * GIB,
      category_summaries: [
        {
          category: "ai",
          label: "AI 与模型",
          software_count: 1,
          total_bytes: 10 * GIB,
          safe_bytes: 9 * GIB,
          command_bytes: 0,
          migrate_bytes: 0,
        },
        {
          category: "dev",
          label: "开发工具",
          software_count: 0,
          total_bytes: 0,
          safe_bytes: 0,
          command_bytes: 0,
          migrate_bytes: 0,
        },
        {
          category: "office",
          label: "办公与网盘",
          software_count: 0,
          total_bytes: 0,
          safe_bytes: 0,
          command_bytes: 0,
          migrate_bytes: 0,
        },
        {
          category: "social",
          label: "社交协作",
          software_count: 1,
          total_bytes: 24 * GIB,
          safe_bytes: 3 * GIB,
          command_bytes: 0,
          migrate_bytes: 21 * GIB,
        },
        {
          category: "entertainment",
          label: "影音游戏",
          software_count: 0,
          total_bytes: 0,
          safe_bytes: 0,
          command_bytes: 0,
          migrate_bytes: 0,
        },
        {
          category: "browser",
          label: "浏览器",
          software_count: 0,
          total_bytes: 0,
          safe_bytes: 0,
          command_bytes: 0,
          migrate_bytes: 0,
        },
        {
          category: "system",
          label: "系统与驱动",
          software_count: 0,
          total_bytes: 0,
          safe_bytes: 0,
          command_bytes: 0,
          migrate_bytes: 0,
        },
        {
          category: "orphan",
          label: "孤儿残留",
          software_count: 0,
          total_bytes: 0,
          safe_bytes: 0,
          command_bytes: 0,
          migrate_bytes: 0,
        },
      ],
      items: [
        {
          software_id: "win32:wechat",
          display_name: "微信 (WeChat)",
          publisher: "Tencent",
          category: "social",
          is_installed: true,
          install_kind: "win32",
          total_bytes: 24 * GIB,
          install_bytes: 0,
          safe_bytes: 3 * GIB,
          command_bytes: 0,
          migrate_bytes: 21 * GIB,
          forbidden_bytes: 0,
          unknown_bytes: 0,
          entry_count: 2,
          entries: [
            {
              path_hash: "3c1122aa44bb5501",
              name: "WeChat Files",
              full_path: "C:\\Users\\Alice\\Documents\\WeChat Files",
              is_dir: true,
              allocated_bytes: 24 * GIB,
              effective_bytes: 21 * GIB,
              role: "data_migrate",
              risk_state: "migrate",
              identity: "微信个人聊天数据与文件主目录",
              origin_kind: "yaml_rule",
              action_labels: ["微信内置存储迁移指引"],
              is_nested_under_sibling: false,
            },
            {
              path_hash: "3c1122aa44bb5502",
              name: "Cache",
              full_path:
                "C:\\Users\\Alice\\Documents\\WeChat Files\\wxid\\FileStorage\\Cache",
              is_dir: true,
              allocated_bytes: 3 * GIB,
              effective_bytes: 3 * GIB,
              role: "cache_safe",
              risk_state: "safe",
              identity: "微信本地图片缓存",
              origin_kind: "yaml_rule",
              action_labels: ["移入隔离区"],
              is_nested_under_sibling: true,
            },
          ],
        },
        {
          software_id: "win32:cursor",
          display_name: "Cursor",
          publisher: "Anysphere",
          category: "ai",
          is_installed: true,
          install_kind: "win32",
          total_bytes: 10 * GIB,
          install_bytes: 1 * GIB,
          safe_bytes: 9 * GIB,
          command_bytes: 0,
          migrate_bytes: 0,
          forbidden_bytes: 0,
          unknown_bytes: 0,
          entry_count: 2,
          entries: [
            {
              path_hash: "7d9922bb33cc4455",
              name: "Cursor\\Cache",
              full_path: "C:\\Users\\Alice\\AppData\\Roaming\\Cursor\\Cache",
              is_dir: true,
              allocated_bytes: 9 * GIB,
              effective_bytes: 9 * GIB,
              role: "cache_safe",
              risk_state: "safe",
              identity: "Cursor 缓存",
              origin_kind: "yaml_rule",
              action_labels: ["移入隔离区"],
              is_nested_under_sibling: false,
            },
            {
              path_hash: "7d9922bb33cc4456",
              name: "Cursor",
              full_path: "C:\\Users\\Alice\\AppData\\Local\\Programs\\cursor",
              is_dir: true,
              allocated_bytes: 1 * GIB,
              effective_bytes: 1 * GIB,
              role: "install_body",
              risk_state: "unknown",
              identity: "Cursor 安装目录",
              origin_kind: "installed_software",
              action_labels: [],
              is_nested_under_sibling: false,
            },
          ],
        },
      ],
    };

    const getSoftwareAggregation = vi
      .fn()
      .mockImplementation(async (params) => ({
        ...softwareFixture,
        items: params.category
          ? softwareFixture.items.filter((g) => g.category === params.category)
          : softwareFixture.items,
        total_software_count: params.category
          ? softwareFixture.items.filter((g) => g.category === params.category)
              .length
          : softwareFixture.items.length,
      }));
    bridge.getSoftwareAggregation = getSoftwareAggregation;
    setDesktopBridgeForTests(bridge);

    const onInspectTarget = vi.fn();
    const onToggleBatchItem = vi.fn();

    render(
      <ExplorerPage
        selectedVolume="C:"
        overview={makeOverviewFixture()}
        theme="dark"
        scanning={false}
        scanRevision={0}
        launchIntent={null}
        onScanMft={vi.fn()}
        onScanFallback={vi.fn()}
        onQuickSnapshot={vi.fn()}
        onInspectTarget={onInspectTarget}
        onToggleBatchItem={onToggleBatchItem}
      />,
    );

    await waitFor(() => {
      expect(screen.getAllByTestId("explorer-tree-row")).toHaveLength(2);
    });

    getExplorerChildren.mockClear();
    getTreemapTiles.mockClear();

    // 1. Switch to 3rd mode "按软件聚合"
    await user.click(screen.getByTestId("btn-mode-software"));
    await waitFor(() => {
      expect(screen.getByTestId("software-aggregation-view")).toBeInTheDocument();
      expect(screen.getByTestId("software-group-row-win32:wechat")).toBeInTheDocument();
    });
    expect(getExplorerChildren).not.toHaveBeenCalled();
    expect(getTreemapTiles).not.toHaveBeenCalled();
    expect(screen.getByTestId("software-category-filters")).toBeInTheDocument();
    expect(screen.getByTestId("software-cat-ai")).toHaveTextContent("AI 与模型");
    expect(screen.getByTestId("software-cat-social")).toHaveTextContent("社交协作");

    // 2. Filter by 8-domain category chip ("社交协作")
    await user.click(screen.getByTestId("software-cat-social"));
    await waitFor(() => {
      expect(getSoftwareAggregation).toHaveBeenCalledWith(
        expect.objectContaining({ volume: "C:", category: "social" }),
      );
      expect(
        screen.queryByTestId("software-group-row-win32:cursor"),
      ).not.toBeInTheDocument();
    });
    expect(screen.getByTestId("software-group-row-win32:wechat")).toBeInTheDocument();

    // 3. Change sort & toggle include_system
    await user.selectOptions(
      screen.getByTestId("select-software-sort"),
      "migrate_desc",
    );
    await user.click(screen.getByTestId("toggle-include-system"));
    await waitFor(() => {
      expect(getSoftwareAggregation).toHaveBeenLastCalledWith(
        expect.objectContaining({
          volume: "C:",
          category: "social",
          sort_by: "migrate_desc",
          include_system: false,
        }),
      );
    });

    // 4. Expand WeChat row via keyboard Enter -> reveals nested anti-double-count note & net effective hint
    const wechatRow = screen.getByTestId("software-group-row-win32:wechat");
    wechatRow.focus();
    await user.keyboard("{Enter}");
    await waitFor(() => {
      expect(screen.getByTestId("software-entries-win32:wechat")).toBeInTheDocument();
    });
    expect(
      screen.getByTestId("nested-sibling-hint-3c1122aa44bb5502"),
    ).toHaveTextContent("已含于上级目录，总计不重复计入");
    expect(
      screen.getByTestId("software-entries-win32:wechat"),
    ).toHaveTextContent("净计 21.0 GB");

    // 5. Only 🟢 cache_safe entry has batch checkbox (migrate entry does NOT)
    expect(
      screen.queryByTestId("software-batch-chk-3c1122aa44bb5501"),
    ).not.toBeInTheDocument();
    await user.click(screen.getByTestId("software-batch-chk-3c1122aa44bb5502"));
    expect(onToggleBatchItem).toHaveBeenCalledWith(
      expect.objectContaining({
        path_hash: "3c1122aa44bb5502",
        risk_state: "safe",
        allocated_bytes: 3 * GIB,
      }),
    );

    // 6. Clicking entry action button routes directly to InspectorDrawer via onInspectTarget
    await user.click(
      screen.getByTestId("btn-inspect-software-entry-3c1122aa44bb5501"),
    );
    expect(onInspectTarget).toHaveBeenCalledWith(
      expect.objectContaining({
        volume: "C:",
        path_hash: "3c1122aa44bb5501",
        full_path: "C:\\Users\\Alice\\Documents\\WeChat Files",
      }),
    );

    // 7. Install-body entries display neutral "系统卸载" badge instead of misleading purple "未识别"
    await user.click(screen.getByTestId("software-cat-all"));
    await waitFor(() => {
      expect(
        screen.getByTestId("software-group-row-win32:cursor"),
      ).toBeInTheDocument();
    });
    await user.click(screen.getByTestId("software-group-row-win32:cursor"));
    await waitFor(() => {
      expect(
        screen.getByTestId("software-entries-win32:cursor"),
      ).toBeInTheDocument();
    });
    const cursorEntries = screen.getByTestId("software-entries-win32:cursor");
    expect(
      screen.getByTestId("software-install-body-badge"),
    ).toHaveTextContent("系统卸载");
    expect(cursorEntries).not.toHaveTextContent("未识别");
  });

  it("preserves expanded tree directories when searching and then clearing the path query", async () => {
    const user = userEvent.setup();
    const { bridge } = makeExplorerBridgeMock();
    setDesktopBridgeForTests(bridge);

    render(
      <ExplorerPage
        selectedVolume="C:"
        overview={makeOverviewFixture()}
        theme="dark"
        scanning={false}
        scanRevision={0}
        launchIntent={null}
        onScanMft={vi.fn()}
        onScanFallback={vi.fn()}
        onQuickSnapshot={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("twist-1000000000000010")).toBeInTheDocument();
    });

    // Expand C:\Users -> reveals uv\cache
    await user.click(screen.getByTestId("twist-1000000000000010"));
    await waitFor(() => {
      expect(screen.getByText("uv\\cache")).toBeInTheDocument();
    });

    // Type a temporary search query -> shows search results
    const searchInput = screen.getByTestId("explorer-search-input");
    await user.type(searchInput, "uv");
    await waitFor(() => {
      expect(
        screen.getByText("C:\\Users\\Alice\\AppData\\Local\\uv\\cache"),
      ).toBeInTheDocument();
    });

    // Clear search -> previously expanded C:\Users child ("uv\cache") stays expanded
    await user.clear(searchInput);
    await waitFor(() => {
      expect(screen.getByText("uv\\cache")).toBeInTheDocument();
      expect(screen.getByTestId("twist-1000000000000010")).toHaveAttribute(
        "aria-label",
        "收起 Users",
      );
    });
  });

  it("auto-flattens 可直清 tab with header select-all, one-click batch clean, and tree-view toggle", async () => {
    const user = userEvent.setup();
    const { bridge, searchExplorerNodes, getExplorerChildren } =
      makeExplorerBridgeMock();

    const safeFlatItems = [
      {
        path_hash: "4b120e8891a2c304",
        parent_hash: "1000000000000010",
        name: "cache",
        full_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
        is_dir: true,
        has_children: true,
        allocated_bytes: 12 * GIB,
        logical_bytes: 12 * GIB,
        file_count: 48_920,
        dir_count: 3_410,
        before_bytes: 5 * GIB,
        delta_bytes: 7 * GIB,
        diff_kind: "grown" as const,
        risk_state: "safe" as const,
        identity: "Python uv / uvx 包缓存",
        category: "ai" as const,
        explain_summary: "纯下载缓存，可安全隔离清理。",
        explain_impact: "不影响现有虚拟环境。",
        action_labels: ["移入隔离区"],
        origin_kind: "yaml_rule",
        is_reparse_point: false,
        is_cloud_placeholder: false,
        is_meta: false,
      },
      {
        path_hash: "5c220e8891a2c305",
        parent_hash: "1000000000000020",
        name: "Temp",
        full_path: "C:\\Windows\\Temp",
        is_dir: true,
        has_children: true,
        allocated_bytes: 3 * GIB,
        logical_bytes: 3 * GIB,
        file_count: 4_200,
        dir_count: 180,
        before_bytes: 1 * GIB,
        delta_bytes: 2 * GIB,
        diff_kind: "grown" as const,
        risk_state: "safe" as const,
        identity: "Windows 系统临时文件目录",
        category: "system" as const,
        explain_summary: "纯临时缓存，可安全清理。",
        explain_impact: "无影响。",
        action_labels: ["移入隔离区"],
        origin_kind: "yaml_rule",
        is_reparse_point: false,
        is_cloud_placeholder: false,
        is_meta: false,
      },
    ];

    searchExplorerNodes.mockImplementation(async (params) => ({
      volume: params.volume,
      mode: params.mode,
      query: params.query,
      total_matched: safeFlatItems.length,
      items: safeFlatItems,
    }));

    setDesktopBridgeForTests(bridge);

    const onBatchSelectItems = vi.fn();
    const onBatchDeselectHashes = vi.fn();
    const onToggleBatchItem = vi.fn();
    const onOpenBatchDryRun = vi.fn();
    const onClearBatchSelection = vi.fn();

    const { rerender } = render(
      <ExplorerPage
        selectedVolume="C:"
        overview={makeOverviewFixture()}
        theme="dark"
        scanning={false}
        scanRevision={0}
        launchIntent={null}
        onScanMft={vi.fn()}
        onScanFallback={vi.fn()}
        onQuickSnapshot={vi.fn()}
        batchSelectedItems={[]}
        batchSelectedHashes={new Set()}
        onToggleBatchItem={onToggleBatchItem}
        onBatchSelectItems={onBatchSelectItems}
        onBatchDeselectHashes={onBatchDeselectHashes}
        onClearBatchSelection={onClearBatchSelection}
        onOpenBatchDryRun={onOpenBatchDryRun}
      />,
    );

    await waitFor(() => {
      expect(screen.getAllByTestId("explorer-tree-row")).toHaveLength(2);
    });

    // 1. Switch to 可直清 tab -> immediately calls searchExplorerNodes with empty query & risk_filter="safe"
    // and hides Treemap so all cleanable items surface flat without manual drill-down.
    await user.click(screen.getByTestId("filter-chip-safe"));
    await waitFor(() => {
      expect(searchExplorerNodes).toHaveBeenCalledWith(
        expect.objectContaining({
          volume: "C:",
          mode: "stock",
          query: "",
          risk_filter: "safe",
        }),
      );
      expect(screen.getByTestId("risk-flat-summary-banner")).toHaveTextContent(
        "共 2 项",
      );
    });
    expect(screen.queryByTestId("treemap-canvas")).not.toBeInTheDocument();
    expect(
      screen.getByText("C:\\Users\\Alice\\AppData\\Local\\uv\\cache"),
    ).toBeInTheDocument();
    expect(screen.getByText("C:\\Windows\\Temp")).toBeInTheDocument();

    // 2. Table header select-all checkbox selects all visible safe items atomically.
    const headerSelectAll = screen.getByTestId(
      "tree-batch-select-all",
    ) as HTMLInputElement;
    expect(headerSelectAll.checked).toBe(false);
    await user.click(headerSelectAll);
    expect(onBatchSelectItems).toHaveBeenCalledWith(
      expect.arrayContaining([
        expect.objectContaining({ path_hash: "4b120e8891a2c304", risk_state: "safe" }),
        expect.objectContaining({ path_hash: "5c220e8891a2c305", risk_state: "safe" }),
      ]),
    );

    // 3. One-click "全选并批量清理" selects all and opens unified Dry-run modal immediately when none selected.
    onBatchSelectItems.mockClear();
    await user.click(screen.getByTestId("btn-explorer-quick-batch-clean"));
    expect(onBatchSelectItems).toHaveBeenCalledTimes(1);
    expect(onOpenBatchDryRun).toHaveBeenCalledTimes(1);

    // 4. When both items are selected, header checkbox is checked and clicking it deselects both.
    rerender(
      <ExplorerPage
        selectedVolume="C:"
        overview={makeOverviewFixture()}
        theme="dark"
        scanning={false}
        scanRevision={0}
        launchIntent={null}
        onScanMft={vi.fn()}
        onScanFallback={vi.fn()}
        onQuickSnapshot={vi.fn()}
        batchSelectedItems={safeFlatItems.map((it) => ({
          path_hash: it.path_hash,
          full_path: it.full_path,
          identity: it.identity,
          risk_state: it.risk_state,
          allocated_bytes: it.allocated_bytes,
        }))}
        batchSelectedHashes={new Set(safeFlatItems.map((it) => it.path_hash))}
        onToggleBatchItem={onToggleBatchItem}
        onBatchSelectItems={onBatchSelectItems}
        onBatchDeselectHashes={onBatchDeselectHashes}
        onClearBatchSelection={onClearBatchSelection}
        onOpenBatchDryRun={onOpenBatchDryRun}
      />,
    );

    expect(
      (screen.getByTestId("tree-batch-select-all") as HTMLInputElement).checked,
    ).toBe(true);
    expect(screen.getByTestId("btn-explorer-select-all-safe")).toHaveTextContent(
      "取消全选",
    );
    await user.click(screen.getByTestId("tree-batch-select-all"));
    expect(onBatchDeselectHashes).toHaveBeenCalledWith([
      "4b120e8891a2c304",
      "5c220e8891a2c305",
    ]);

    // 5. User can opt back into hierarchical tree view and switch right back to flat list.
    getExplorerChildren.mockClear();
    await user.click(screen.getByTestId("btn-explorer-switch-to-tree"));
    await waitFor(() => {
      expect(getExplorerChildren).toHaveBeenCalledWith(
        expect.objectContaining({
          volume: "C:",
          risk_filter: "safe",
        }),
      );
      expect(screen.getByTestId("risk-tree-return-banner")).toBeInTheDocument();
    });

    await user.click(screen.getByTestId("btn-explorer-switch-to-flat"));
    await waitFor(() => {
      expect(screen.getByTestId("risk-flat-summary-banner")).toBeInTheDocument();
    });
  });

  it("drills down from flat actionable risk view into full directory contents", async () => {
    const user = userEvent.setup();
    const { bridge, getExplorerChildren, searchExplorerNodes } =
      makeExplorerBridgeMock();
    searchExplorerNodes.mockResolvedValue({
      volume: "C:",
      mode: "stock",
      query: "",
      total_matched: 1,
      items: [
        {
          path_hash: "1000000000000010",
          parent_hash: "1000000000000001",
          name: "Users",
          full_path: "C:\\Users",
          is_dir: true,
          has_children: true,
          allocated_bytes: 12 * GIB,
          logical_bytes: 12 * GIB,
          file_count: 100,
          dir_count: 10,
          before_bytes: null,
          delta_bytes: null,
          diff_kind: null,
          risk_state: "migrate",
          identity: "可搬家大目录",
          category: "ai",
          explain_summary: "建议搬家至 D 盘。",
          explain_impact: "无损搬家。",
          action_labels: ["无损搬家"],
          origin_kind: "yaml_rule",
          is_reparse_point: false,
          is_cloud_placeholder: false,
          is_meta: false,
        },
      ],
    });
    setDesktopBridgeForTests(bridge);

    render(
      <ExplorerPage
        selectedVolume="C:"
        overview={makeOverviewFixture()}
        theme="dark"
        scanning={false}
        scanRevision={0}
        launchIntent={null}
        onScanMft={vi.fn()}
        onScanFallback={vi.fn()}
        onQuickSnapshot={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getAllByTestId("explorer-tree-row")).toHaveLength(2);
    });

    await user.click(screen.getByTestId("filter-chip-migrate"));
    await waitFor(() => {
      expect(screen.getByTestId("risk-flat-summary-banner")).toHaveTextContent(
        "建议搬家",
      );
    });

    getExplorerChildren.mockClear();
    await user.click(screen.getByRole("button", { name: "下钻目录 Users" }));
    await waitFor(() => {
      expect(getExplorerChildren).toHaveBeenCalledWith(
        expect.objectContaining({
          parent_path_hash: "1000000000000010",
          risk_filter: "all",
        }),
      );
    });
  });

  it("clears search on mode switch, hides 'changed' chip in stock mode, and blocks Ctrl+F when modal is open (E3.2)", async () => {
    const user = userEvent.setup();
    const { bridge, getExplorerChildren, searchExplorerNodes } =
      makeExplorerBridgeMock();
    bridge.getSoftwareAggregation = vi.fn().mockResolvedValue({
      volume: "C:",
      total_software_count: 0,
      aggregated_total_bytes: 0,
      total_safe_bytes: 0,
      total_command_bytes: 0,
      total_migrate_bytes: 0,
      unattributed_bytes: 0,
      category_summaries: [],
      items: [],
    } satisfies SoftwareAggregationResponse);
    setDesktopBridgeForTests(bridge);

    const { rerender } = render(
      <ExplorerPage
        selectedVolume="C:"
        overview={makeOverviewFixture()}
        theme="dark"
        scanning={false}
        scanRevision={0}
        launchIntent={null}
        hasBlockingModalOpen={false}
        onScanMft={vi.fn()}
        onScanFallback={vi.fn()}
        onQuickSnapshot={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getAllByTestId("explorer-tree-row")).toHaveLength(2);
    });

    // 1. Stock mode must hide "仅看正增量" (`changed`) chip
    expect(screen.queryByTestId("filter-chip-changed")).not.toBeInTheDocument();

    // Switch to Diff mode via More Views menu -> `changed` chip becomes visible; select it
    await user.click(screen.getByTestId("explorer-more-views-trigger"));
    await user.click(screen.getByTestId("btn-mode-diff"));
    await waitFor(() => {
      expect(screen.getByTestId("filter-chip-changed")).toBeInTheDocument();
    });
    await user.click(screen.getByTestId("filter-chip-changed"));
    await waitFor(() => {
      expect(getExplorerChildren).toHaveBeenLastCalledWith(
        expect.objectContaining({ mode: "diff", risk_filter: "changed" }),
      );
    });

    // Switch back to Stock mode -> riskFilter auto-resets to "all" and `changed` chip disappears
    await user.click(screen.getByTestId("btn-mode-stock"));
    await waitFor(() => {
      expect(screen.queryByTestId("filter-chip-changed")).not.toBeInTheDocument();
      expect(getExplorerChildren).toHaveBeenLastCalledWith(
        expect.objectContaining({ mode: "stock", risk_filter: "all" }),
      );
    });

    // 2. Typing search query then switching mode clears searchInput & committedQuery immediately
    const searchInput = screen.getByTestId(
      "explorer-search-input",
    ) as HTMLInputElement;
    await user.type(searchInput, "uv{Enter}");
    await waitFor(() => {
      expect(searchExplorerNodes).toHaveBeenCalledWith(
        expect.objectContaining({ query: "uv", offset: 0, limit: 100 }),
      );
    });
    await user.click(screen.getByTestId("btn-mode-software"));
    await waitFor(() => {
      expect(searchInput.value).toBe("");
      expect(bridge.getSoftwareAggregation).toHaveBeenCalledWith(
        expect.objectContaining({ query: null }),
      );
    });

    // 3. Ctrl+F focuses search when no modal is open, but yields when hasBlockingModalOpen is true
    const otherBtn = screen.getByTestId("btn-mode-stock");
    otherBtn.focus();
    fireEvent.keyDown(window, { key: "f", ctrlKey: true });
    expect(document.activeElement).toBe(searchInput);

    rerender(
      <ExplorerPage
        selectedVolume="C:"
        overview={makeOverviewFixture()}
        theme="dark"
        scanning={false}
        scanRevision={0}
        launchIntent={null}
        hasBlockingModalOpen={true}
        onScanMft={vi.fn()}
        onScanFallback={vi.fn()}
        onQuickSnapshot={vi.fn()}
      />,
    );
    otherBtn.focus();
    fireEvent.keyDown(window, { key: "f", ctrlKey: true });
    expect(document.activeElement).toBe(otherBtn);
  });

  it("paginates flat search/risk results with Load More, shows 2,000 cap hint, preserves breadcrumbs, and supports autonomous multi-dir AI selection (E3.2)", async () => {
    const user = userEvent.setup();
    const { bridge, searchExplorerNodes } = makeExplorerBridgeMock();
    const page1Row = {
      path_hash: "aaaa000000000001",
      parent_hash: "1000000000000010",
      name: "CacheA",
      full_path: "C:\\Users\\Alice\\AppData\\Local\\CacheA",
      is_dir: true,
      has_children: false,
      allocated_bytes: 4 * GIB,
      logical_bytes: 4 * GIB,
      file_count: 100,
      dir_count: 5,
      before_bytes: null,
      delta_bytes: null,
      diff_kind: null,
      risk_state: "safe" as const,
      identity: "缓存目录 A",
      category: "dev" as const,
      explain_summary: null,
      explain_impact: null,
      action_labels: [],
      origin_kind: "yaml_rule",
      is_reparse_point: false,
      is_cloud_placeholder: false,
      is_meta: false,
    };
    const page2Row = {
      ...page1Row,
      path_hash: "aaaa000000000002",
      name: "CacheB",
      full_path: "C:\\Users\\Alice\\AppData\\Local\\CacheB",
      allocated_bytes: 2 * GIB,
      identity: "缓存目录 B",
    };

    searchExplorerNodes.mockImplementation(async (params): Promise<SearchNodesResponse> => {
      if ((params.offset ?? 0) === 0) {
        return {
          volume: "C:",
          mode: params.mode,
          query: params.query,
          total_matched: 2500,
          offset: 0,
          limit: 100,
          has_more: true,
          capped_at: 2000,
          items: [page1Row],
        };
      }
      return {
        volume: "C:",
        mode: params.mode,
        query: params.query,
        total_matched: 2500,
        offset: params.offset ?? 1,
        limit: 100,
        has_more: false,
        capped_at: 2000,
        items: [page2Row],
      };
    });

    setDesktopBridgeForTests(bridge);
    const onToggleBatchItem = vi.fn();

    render(
      <ExplorerPage
        selectedVolume="C:"
        overview={makeOverviewFixture()}
        theme="dark"
        scanning={false}
        scanRevision={0}
        launchIntent={null}
        onScanMft={vi.fn()}
        onScanFallback={vi.fn()}
        onQuickSnapshot={vi.fn()}
        onToggleBatchItem={onToggleBatchItem}
      />,
    );

    await waitFor(() => {
      expect(screen.getAllByTestId("explorer-tree-row")).toHaveLength(2);
    });

    // 1. Enter flat search -> preserved top breadcrumbs + Load More pagination + 2,000 cap hint
    await user.type(screen.getByTestId("explorer-search-input"), "Cache{Enter}");
    await waitFor(() => {
      expect(screen.getByTestId("flat-explorer-breadcrumbs")).toBeInTheDocument();
      expect(screen.getByTestId("btn-flat-load-more")).toHaveTextContent(
        "加载更多（已显示 1 / 2500 项）",
      );
    });

    await user.click(screen.getByTestId("btn-flat-load-more"));
    await waitFor(() => {
      expect(searchExplorerNodes).toHaveBeenLastCalledWith(
        expect.objectContaining({ offset: 1, limit: 100 }),
      );
      expect(screen.getAllByTestId("explorer-tree-row")).toHaveLength(2);
      expect(screen.getByTestId("flat-search-cap-hint")).toHaveTextContent(
        "已展示前 2,000 项",
      );
    });

    // 2. Return to directory tree via flat breadcrumb strip button
    expect(
      screen.getByTestId("tree-batch-chk-aaaa000000000001"),
    ).toBeInTheDocument();
    await user.click(screen.getByTestId("btn-flat-return-to-tree"));
    await waitFor(() => {
      expect(screen.queryByTestId("flat-explorer-breadcrumbs")).not.toBeInTheDocument();
      expect(screen.getAllByTestId("explorer-tree-row")).toHaveLength(2);
    });
  });
});
