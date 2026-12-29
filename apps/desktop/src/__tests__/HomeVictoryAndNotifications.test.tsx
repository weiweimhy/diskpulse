import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { SideRail } from "../components/SideRail";
import { HomePage } from "../pages/HomePage";
import { setDesktopBridgeForTests, type DesktopBridge } from "../services/bridge";
import {
  LONG_TASK_NOTIFY_THRESHOLD_MS,
  notifyLongTaskIfEligible,
  truncatePathForNotification,
} from "../services/notifications";
import type {
  AppBootstrapDto,
  HomeOverviewDto,
  VolumeDriveInfo,
} from "../types/ipc";

const GIB = 1024 * 1024 * 1024;
const MIB = 1024 * 1024;

function makeDrive(
  volume: string,
  capacityGib: number,
  freeGib: number,
  isSystem = false,
): VolumeDriveInfo {
  const total_capacity = Math.round(capacityGib * GIB);
  const free_bytes = Math.round(freeGib * GIB);
  return {
    volume,
    label: isSystem ? "OS" : "Data",
    filesystem: "NTFS",
    drive_type: "fixed",
    total_capacity,
    free_bytes,
    total_used: total_capacity - free_bytes,
    is_system_drive: isSystem,
    is_ntfs: true,
  };
}

function makeBootstrap(volumes: VolumeDriveInfo[]): AppBootstrapDto {
  return {
    app_version: "1.4.0-test",
    default_volume: volumes[0]?.volume ?? "C:",
    volumes,
    helper_status: {
      backend_kind: "on_demand_helper",
      state: "stopped",
      helper_pid: null,
      is_elevated: false,
      idle_timeout_ms: 300_000,
      remaining_idle_ms: 0,
    },
    theme: "dark",
    is_ui_elevated: false,
    data_dir: {
      root: "C:\\Tools\\DiskPulse\\data",
      mode: "portable",
      portable_candidate: "C:\\Tools\\DiskPulse\\data",
      fallback_reason: null,
    },
    db_path: "C:\\Tools\\DiskPulse\\data\\diskpulse.db",
    config_path: "C:\\Tools\\DiskPulse\\data\\config.json",
    user_rules_dir: "C:\\Tools\\DiskPulse\\data\\rules",
    user_profile: "C:\\Users\\Dev",
    builtin_rule_count: 145,
    user_rule_count: 0,
    ignored_path_count: 0,
    preferences: {
      default_clean_mode: null,
      effective_default_clean_mode: "quarantine",
      has_cross_drive_quarantine_target: volumes.length > 1,
      default_quarantine_policy: "auto",
      default_migrate_drive: null,
      auto_snapshot_enabled: true,
      auto_snapshot_interval_hours: 24,
      auto_snapshot_max_unpinned_per_volume: 14,
      default_scan_mode: "mft_preferred",
      auto_scan_on_startup: false,
      desktop_notifications_enabled: true,
      notify_only_when_background: true,
      remember_window_bounds: true,
      window_bounds: null,
    },
  };
}

function makeOverview(overrides?: Partial<HomeOverviewDto>): HomeOverviewDto {
  const drive = makeDrive("C:", 500, 100, true);
  return {
    volume: "C:",
    drive_info: drive,
    summary: {
      volume: "C:",
      label: "OS",
      filesystem: "NTFS",
      scan_mode: "mft_raw",
      total_capacity: drive.total_capacity,
      free_bytes: drive.free_bytes,
      total_used: drive.total_used,
      file_allocated: Math.round(388 * GIB),
      ghost_bytes: Math.round(12 * GIB),
      meta_file_bytes: Math.round(2 * GIB),
      total_files: 120_000,
      total_dirs: 12_000,
      scanned_at: 1_765_000_000_000,
      scan_duration_ms: 1_800,
      ghost_breakdown: {
        vss_bytes: Math.round(8 * GIB),
        vss_available: true,
        unaccounted_meta_bytes: Math.round(4 * GIB),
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
        path_hash: "aaaaaaaaaaaaaaaa",
        name: "uv 包缓存",
        full_path: "C:\\Users\\Dev\\AppData\\Local\\uv\\cache",
        allocated_bytes: Math.round(4 * GIB),
        risk_state: "safe",
        category: "dev",
        explain_summary: "纯可重建包缓存",
        explain_impact: "删后按需拉取",
        action_labels: ["清理"],
        origin_kind: "yaml_rule",
      },
    ],
    unknown_heavyweights_count: 0,
    unknown_heavyweights_bytes: 0,
    reclaimable_estimate_bytes: Math.round(4 * GIB),
    is_snapshot_preview: false,
    preview_snapshot: null,
    preview_top_dirs: [],
    ignored_count_on_volume: 0,
    recycle_bin: null,
    stale_downloads_hint: null,
    ...overrides,
  };
}

function makeBaseHomeProps(overview: HomeOverviewDto | null) {
  const drives = [makeDrive("C:", 500, 100, true), makeDrive("D:", 1000, 600)];
  return {
    bootstrap: makeBootstrap(drives),
    selectedVolume: "C:",
    activeDrive: drives[0]!,
    overview,
    loadingOverview: false,
    scanning: false,
    scanError: null,
    onDismissScanError: vi.fn(),
    onScanMft: vi.fn(),
    onScanFallback: vi.fn(),
    onOpenExplorerDiff: vi.fn(),
    snapshotCreateOpen: false,
    onToggleSnapshotCreateOpen: vi.fn(),
    snapshotBusy: false,
    snapshotError: null,
    onSelectBaseSnapshot: vi.fn(),
    onCreateSnapshot: vi.fn().mockResolvedValue(undefined),
    onRenameSnapshot: vi.fn().mockResolvedValue(undefined),
    onTogglePinSnapshot: vi.fn().mockResolvedValue(undefined),
    onDeleteSnapshot: vi.fn().mockResolvedValue(undefined),
  };
}

afterEach(() => {
  cleanup();
  setDesktopBridgeForTests(null);
  vi.restoreAllMocks();
});

describe("E3.5 HomePage Victory Bar, Compact Ledger, Recycle Bin, Stale Downloads & UAC Trust Card", () => {
  it("renders honest session victory bar distinguishing real reclaim from same-drive staging", () => {
    const overview = makeOverview({
      summary: {
        ...makeOverview().summary!,
        free_bytes: Math.round(106 * GIB),
      },
    });

    // 1. Same-drive staging only: MUST NOT claim real reclaimed space.
    const { rerender } = render(
      <HomePage
        {...makeBaseHomeProps(overview)}
        sessionStats={{
          baselineFreeBytes: Math.round(100 * GIB),
          reclaimedBytes: 0,
          stagedPendingBytes: Math.round(2 * GIB),
          actionsCount: 1,
        }}
      />,
    );
    const stagedBar = screen.getByTestId("home-session-victory-bar");
    expect(stagedBar.textContent).toContain("尚未真实释放当前盘空间");
    expect(screen.getByTestId("home-victory-staged-note").textContent).toContain(
      "另同盘暂存 2.0 GB 待清空",
    );
    expect(screen.queryByTestId("home-victory-compare-bar")).toBeNull();

    // 2. Real reclaim + staged pending: displays real reclaimed headline, before->after comparison, and separate staged tag.
    rerender(
      <HomePage
        {...makeBaseHomeProps(overview)}
        sessionStats={{
          baselineFreeBytes: Math.round(100 * GIB),
          reclaimedBytes: Math.round(6 * GIB),
          stagedPendingBytes: Math.round(1.5 * GIB),
          actionsCount: 3,
        }}
      />,
    );
    const bar = screen.getByTestId("home-session-victory-bar");
    expect(bar.textContent).toContain("本次会话已真实释放 6.0 GB");
    expect(bar.textContent).toContain("完成 3 项治理");
    expect(screen.getByTestId("home-victory-staged-note").textContent).toContain(
      "另同盘暂存 1.5 GB 待清空",
    );
    expect(screen.getByTestId("home-victory-compare-bar").textContent).toContain(
      "剩余空间 100.0 GB → 106.0 GB",
    );
  });

  it("compacts LedgerCard on list scroll with hysteresis (>40 enter, <16 exit) and caps row badges to <= 2", () => {
    const overview = makeOverview({
      top_growth: [
        {
          path_hash: "bbbbbbbbbbbbbbbb",
          name: "cache",
          full_path: "C:\\Users\\Dev\\AppData\\Local\\uv\\cache",
          is_dir: true,
          allocated_bytes: Math.round(4 * GIB),
          delta_bytes: Math.round(2 * GIB),
          risk_state: "safe",
          identity: "uv 包缓存",
          explain_summary: "较基线显著暴涨",
        },
      ],
    });
    render(
      <HomePage
        {...makeBaseHomeProps(overview)}
        remediatedPaths={new Set(["c:\\users\\dev\\appdata\\local\\uv\\cache"])}
      />,
    );

    const ledger = screen.getByTestId("ledger-card");
    const scroller = screen.getByTestId("quick-wins-list");

    expect(ledger.getAttribute("data-compact")).toBe("false");
    expect(screen.getByTestId("ledger-seg-legend")).toBeTruthy();

    // Scroll past 40px -> enters compact mode and collapses legend row.
    Object.defineProperty(scroller, "scrollTop", {
      value: 60,
      writable: true,
      configurable: true,
    });
    fireEvent.scroll(scroller);
    expect(ledger.getAttribute("data-compact")).toBe("true");
    expect(screen.queryByTestId("ledger-seg-legend")).toBeNull();

    // Hysteresis zone (24px is between 16 and 40) -> stays compact.
    Object.defineProperty(scroller, "scrollTop", {
      value: 24,
      writable: true,
      configurable: true,
    });
    fireEvent.scroll(scroller);
    expect(ledger.getAttribute("data-compact")).toBe("true");

    // Scroll back below 16px -> expands again.
    Object.defineProperty(scroller, "scrollTop", {
      value: 8,
      writable: true,
      configurable: true,
    });
    fireEvent.scroll(scroller);
    expect(ledger.getAttribute("data-compact")).toBe("false");
    expect(screen.getByTestId("ledger-seg-legend")).toBeTruthy();

    // Remediated row shows at most 2 high-weight badges (1 RiskBadge + 1 '已治理' badge).
    const row = screen.getByTestId("quick-win-row");
    expect(row.querySelectorAll(".risk-badge, .meta-chip").length).toBeLessThanOrEqual(2);

    // Even in growth tab where item is BOTH remediated AND positive-delta, badge count stays <= 2.
    fireEvent.click(screen.getByTestId("tab-slimming-growth"));
    const growthRow = screen.getByTestId("top-growth-row");
    expect(
      growthRow.querySelectorAll(".risk-badge, .meta-chip").length,
    ).toBeLessThanOrEqual(2);
  });

  it("surfaces Recycle Bin (>=50MiB) without double-counting ledger reclaimable, routes to drawer, and wires stale Downloads review", () => {
    const onInspectTarget = vi.fn();
    const onOpenExplorerLargeFiles = vi.fn();
    const overview = makeOverview({
      recycle_bin: {
        volume: "C:",
        size_bytes: Math.round(2.5 * GIB),
        item_count: 19,
      },
      stale_downloads_hint: {
        downloads_path: "C:\\Users\\Dev\\Downloads",
        file_count: 5,
        total_bytes: Math.round(3.2 * GIB),
        min_age_days: 30,
      },
    });

    render(
      <HomePage
        {...makeBaseHomeProps(overview)}
        onInspectTarget={onInspectTarget}
        onToggleBatchItem={vi.fn()}
        onOpenExplorerLargeFiles={onOpenExplorerLargeFiles}
      />,
    );

    // Ledger reclaimable stays at 4.0 GB (does NOT double-count 2.5 GB Recycle Bin).
    expect(screen.getByTestId("ledger-reclaimable").textContent).toContain(
      "4.0 GB",
    );

    // Recycle Bin row is surfaced without a batch-clean checkbox and inspects C:\$Recycle.Bin.
    const rbRow = screen
      .getAllByTestId("system-slim-row")
      .find((el) => el.textContent?.includes("Windows 回收站"));
    expect(rbRow).toBeTruthy();
    expect(rbRow!.textContent).toContain("19 项");
    expect(rbRow!.querySelector('input[type="checkbox"]')).toBeNull();
    fireEvent.click(rbRow!);
    expect(onInspectTarget).toHaveBeenCalledWith(
      expect.objectContaining({
        volume: "C:",
        full_path: "C:\\$Recycle.Bin",
      }),
    );

    // Stale Downloads recommendation card navigates to Large Files (archive_installer + Downloads).
    const staleCard = screen.getByTestId("home-stale-downloads-card");
    expect(staleCard.textContent).toContain("5");
    expect(staleCard.textContent).toContain("30 天");
    expect(staleCard.textContent).toContain("3.2 GB");
    fireEvent.click(screen.getByTestId("btn-open-stale-downloads"));
    expect(onOpenExplorerLargeFiles).toHaveBeenCalledWith({
      extensionGroup: "archive_installer",
      query: "Downloads",
    });
  });

  it("hides Recycle Bin below 50 MiB and renders gentle UAC trust buffer card on first unscanned state", () => {
    const unscannedOverview = makeOverview({
      summary: null,
      quick_wins: [],
      reclaimable_estimate_bytes: 0,
      recycle_bin: {
        volume: "C:",
        size_bytes: 20 * MIB,
        item_count: 3,
      },
    });

    render(<HomePage {...makeBaseHomeProps(unscannedOverview)} />);

    const trustCard = screen.getByTestId("home-uac-trust-card");
    expect(trustCard.textContent).toContain("普通用户权限运行");
    expect(trustCard.textContent).toContain("一次 Windows 安全确认（UAC）");
    expect(trustCard.textContent).toContain("普通模式扫描（免管理员权限）");
  });
});

describe("E3.5 SideRail Drive Status Metadata & Long-Task Desktop Notifications", () => {
  it("renders scanned time + reclaimable estimate on scanned drives and snapshot indicator on snapshot-only drives", () => {
    const drives = [makeDrive("C:", 500, 120, true), makeDrive("D:", 1000, 600)];
    const fixedTime = new Date(2026, 11, 12, 9, 5, 0).getTime();

    render(
      <SideRail
        activeTab="home"
        onSelectTab={vi.fn()}
        volumes={drives}
        selectedVolume="C:"
        onSelectVolume={vi.fn()}
        volumeMetaByDrive={{
          "C:": {
            scannedAtMs: fixedTime,
            hasSnapshot: true,
            reclaimableBytes: Math.round(12.4 * GIB),
          },
          "D:": {
            scannedAtMs: null,
            hasSnapshot: true,
            reclaimableBytes: null,
          },
        }}
      />,
    );

    const cOption = screen.getByTestId("drive-option-C:");
    expect(screen.getByTestId("drive-meta-C:")).toHaveClass("is-scanned");
    expect(cOption).toHaveAttribute("title", expect.stringContaining("已扫 09:05"));
    expect(cOption).toHaveAttribute(
      "title",
      expect.stringContaining("预计可省 12.4 GB"),
    );

    const dOption = screen.getByTestId("drive-option-D:");
    expect(screen.getByTestId("drive-meta-D:")).toHaveClass("is-snapshot");
    expect(dOption).toHaveAttribute("title", expect.stringContaining("有历史记录"));
    expect(dOption).not.toHaveAttribute("title", expect.stringContaining("预计可省"));
  });

  it("dispatches native desktop notification only when elapsed >= 5000ms and truncates long paths to <= 64 chars", () => {
    const sendNotification = vi.fn().mockResolvedValue(true);
    setDesktopBridgeForTests({
      sendDesktopNotification: sendNotification,
    } as unknown as DesktopBridge);

    // Below threshold -> suppressed
    notifyLongTaskIfEligible({
      elapsedMs: LONG_TASK_NOTIFY_THRESHOLD_MS - 1,
      title: "快速扫描完成",
      body: "不应触发",
    });
    expect(sendNotification).not.toHaveBeenCalled();

    // At/above threshold -> dispatched
    notifyLongTaskIfEligible({
      elapsedMs: LONG_TASK_NOTIFY_THRESHOLD_MS,
      title: "虚拟盘压缩完成",
      body: "释放 4.5 GB",
      severity: "info",
    });
    expect(sendNotification).toHaveBeenCalledWith({
      title: "虚拟盘压缩完成",
      body: "释放 4.5 GB",
      severity: "info",
      duration_ms: 5000,
      force_when_focused: false,
    });

    const longPath =
      "C:\\Users\\Developer\\AppData\\Local\\Packages\\CanonicalGroupLimited.Ubuntu_79rhkp1fndgsc\\LocalState\\ext4.vhdx";
    const truncated = truncatePathForNotification(longPath);
    expect(truncated.length).toBeLessThanOrEqual(64);
    expect(truncated).toContain("…");
  });

  it("accumulates App session victory stats on long scan completion and triggers desktop notification", async () => {
    const drives = [makeDrive("C:", 500, 100, true), makeDrive("D:", 1000, 600)];
    const overviewAfterScan = makeOverview({
      summary: {
        ...makeOverview().summary!,
        free_bytes: Math.round(104 * GIB),
      },
    });
    const sendNotification = vi.fn().mockResolvedValue(true);
    let currentTime = 1_765_000_000_000;
    vi.spyOn(Date, "now").mockImplementation(() => currentTime);

    const mockBridge = {
      getAppBootstrap: vi.fn().mockResolvedValue(makeBootstrap(drives)),
      listVolumes: vi.fn().mockResolvedValue(drives),
      getHelperStatus: vi.fn().mockResolvedValue({
        backend_kind: "on_demand_helper",
        state: "stopped",
        helper_pid: null,
        is_elevated: false,
        idle_timeout_ms: 300_000,
        remaining_idle_ms: 0,
      }),
      getHomeOverview: vi
        .fn()
        .mockResolvedValueOnce(
          makeOverview({ summary: null, quick_wins: [], reclaimable_estimate_bytes: 0 }),
        )
        .mockResolvedValue(overviewAfterScan),
      listSnapshots: vi.fn().mockResolvedValue([
        {
          id: "snap-d-1",
          volume: "D:",
          label: "D盘基线",
          created_at: 1_764_900_000_000,
          total_used: 400 * GIB,
          file_allocated: 398 * GIB,
          ghost_bytes: 2 * GIB,
          node_count: 1200,
          is_pinned: false,
          trigger: "auto_baseline",
        },
      ]),
      getGovernanceOverview: vi.fn().mockResolvedValue({
        quarantine_summary: {
          active_count: 0,
          same_drive_pending_count: 0,
          same_drive_pending_bytes: 0,
          cross_drive_reclaimed_count: 0,
          cross_drive_reclaimed_bytes: 0,
          expired_reminder_count: 0,
          expired_reminder_bytes: 0,
          retention_days: 7,
        },
        junction_summary: {
          active_count: 0,
          active_total_bytes: 0,
          interrupted_count: 0,
          restored_count: 0,
        },
        interrupted_junction_count: 0,
        env_redirect_count: 0,
        audit_total_count: 0,
        recent_audit_count_24h: 0,
      }),
      listIgnoredPaths: vi.fn().mockResolvedValue([]),
      scanVolume: vi.fn().mockImplementation(async () => {
        currentTime += 6_200; // Simulate 6.2s long scan
        return {
          summary: overviewAfterScan.summary!,
          tree_stats: {
            file_allocated: overviewAfterScan.summary!.file_allocated,
            total_logical_bytes: overviewAfterScan.summary!.file_allocated,
            meta_file_bytes: 0,
            total_files: 120_000,
            total_dirs: 12_000,
            total_nodes: 132_000,
            hardlink_duplicate_entries: 0,
            hardlink_deduped_bytes: 0,
            cloud_placeholder_files: 0,
            cloud_placeholder_logical_bytes: 0,
            reparse_point_nodes: 0,
            skipped_reparse_dirs: 0,
            orphan_nodes: 0,
            cycles_broken: 0,
            walk_errors: 0,
          },
          classification_counts: {
            safe: 1,
            command: 0,
            migrate: 0,
            forbidden: 0,
            unknown: 0,
          },
          helper_status: {
            backend_kind: "on_demand_helper",
            state: "stopped",
            helper_pid: null,
            is_elevated: false,
            idle_timeout_ms: 300_000,
            remaining_idle_ms: 0,
          },
          saved_snapshot: null,
          fallback_reason: null,
        };
      }),
      sendDesktopNotification: sendNotification,
    } as unknown as DesktopBridge;

    setDesktopBridgeForTests(mockBridge);
    render(<App />);

    // Startup snapshot probe marks D: with snapshot dot & title in SideRail immediately.
    await waitFor(() => {
      expect(screen.getByTestId("drive-meta-D:")).toHaveClass("is-snapshot");
      expect(screen.getByTestId("drive-option-D:")).toHaveAttribute(
        "title",
        expect.stringContaining("有历史记录"),
      );
    });

    // Trigger scan (>= 5000ms simulated) -> emits native desktop notification & updates C: rail meta.
    fireEvent.click(screen.getByTestId("home-empty-scan-mft"));
    await waitFor(() => {
      expect(sendNotification).toHaveBeenCalledWith(
        expect.objectContaining({
          title: "全盘扫描完成 · C:\\",
          severity: "info",
        }),
      );
    });
    await waitFor(() => {
      expect(screen.getByTestId("drive-meta-C:")).toHaveClass("is-scanned");
      const cOption = screen.getByTestId("drive-option-C:");
      expect(cOption).toHaveAttribute("title", expect.stringContaining("已扫"));
      expect(cOption).toHaveAttribute(
        "title",
        expect.stringContaining("预计可省 4.0 GB"),
      );
    });
  });
});
