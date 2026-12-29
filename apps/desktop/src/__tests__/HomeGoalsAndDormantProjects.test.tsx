import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { ExplorerPage } from "../pages/ExplorerPage";
import { HomePage } from "../pages/HomePage";
import { setDesktopBridgeForTests } from "../services/bridge";
import { createPreviewBridge } from "../services/previewBridge";
import type {
  ActionPlan,
  AppBootstrapDto,
  DormantProjectsReportDto,
  HomeOverviewDto,
  PlanReceipt,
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
    app_version: "1.6.0-test",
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

function makeScannedOverview(overrides?: Partial<HomeOverviewDto>): HomeOverviewDto {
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
      system_highlights: [
        {
          kind: "virtual_disk_vhdx",
          name: "Docker Desktop ext4.vhdx",
          path: "C:\\Users\\Dev\\AppData\\Local\\Docker\\wsl\\disk\\docker_data.vhdx",
          allocated_bytes: Math.round(22 * GIB),
          logical_bytes: Math.round(64 * GIB),
          compactable_hole_bytes: Math.round(9 * GIB),
          included_in_file_allocated: true,
          note: "可压缩空洞约 9 GB",
        },
      ],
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

function makeDormantReport(): DormantProjectsReportDto {
  const now = 1_765_000_000_000;
  const day = 86_400_000;
  return {
    volume: "C:",
    scan_generation: 3,
    now_unix_ms: now,
    min_dormant_days: 30,
    min_bytes: MIB,
    walk_errors: 0,
    usn_coverage: "unavailable",
    usn_note: "按需 Helper 模式，活跃度基于已扫描卷文件时间与 Restart Manager 检查。",
    items: [
      {
        path_hash: "1111111111111111",
        artifact_path: "C:\\Projects\\rust-cli\\target",
        project_root_path: "C:\\Projects\\rust-cli",
        artifact_name: "target",
        project_name: "rust-cli",
        ecosystem: "cargo",
        ecosystem_label: "Cargo (Rust)",
        allocated_bytes: Math.round(3.5 * GIB),
        logical_bytes: Math.round(3.5 * GIB),
        file_count: 8_200,
        dir_count: 410,
        detection_confidence: "high",
        activity: {
          last_activity_ms: now - 95 * day,
          days_since_activity: 95,
          time_source: "regular_files",
          latest_file_mtime_ms: now - 95 * day,
          latest_dir_mtime_ms: now - 95 * day,
          valid_file_count: 240,
          missing_mtime_file_count: 0,
          future_mtime_file_count: 0,
          missing_identity_file_count: 0,
          confidence: "high",
          degrade_reasons: [],
        },
        activity_status: "dormant",
        default_selected: true,
        quarantine_only: true,
        requires_elevation: false,
        usn_recent_write: false,
        lock_check: {
          status: "clear",
          is_confirmed_unlocked: true,
          scanned_file_count: 2_800,
          max_files_limit: 4096,
          max_depth_limit: 16,
          truncated: false,
          processes: [],
        },
        hardlinks: {
          has_shared_hardlinks: false,
          shared_hardlink_file_count: 0,
          deduped_duplicate_count: 0,
          primary_shared_allocated_bytes: 0,
          missing_identity_file_count: 0,
        },
        evidence: {
          matched_markers: ["Cargo.toml", "target/debug"],
          has_lockfile: null,
          folded_nested_count: 1,
          folded_nested_ecosystems: ["node"],
        },
        warnings: [],
      },
      {
        path_hash: "2222222222222222",
        artifact_path: "C:\\Projects\\pnpm-web\\node_modules",
        project_root_path: "C:\\Projects\\pnpm-web",
        artifact_name: "node_modules",
        project_name: "pnpm-web",
        ecosystem: "node",
        ecosystem_label: "Node.js",
        allocated_bytes: Math.round(2.4 * GIB),
        logical_bytes: Math.round(2.4 * GIB),
        file_count: 36_000,
        dir_count: 4_100,
        detection_confidence: "high",
        activity: {
          last_activity_ms: now - 65 * day,
          days_since_activity: 65,
          time_source: "regular_files",
          latest_file_mtime_ms: now - 65 * day,
          latest_dir_mtime_ms: now - 65 * day,
          valid_file_count: 510,
          missing_mtime_file_count: 0,
          future_mtime_file_count: 0,
          missing_identity_file_count: 0,
          confidence: "high",
          degrade_reasons: [],
        },
        activity_status: "dormant",
        default_selected: false,
        quarantine_only: true,
        requires_elevation: false,
        usn_recent_write: false,
        lock_check: {
          status: "incomplete_truncated",
          is_confirmed_unlocked: false,
          scanned_file_count: 4096,
          max_files_limit: 4096,
          max_depth_limit: 16,
          truncated: true,
          processes: [],
          note: "触发 4096 文件截断上限",
        },
        hardlinks: {
          has_shared_hardlinks: true,
          shared_hardlink_file_count: 14_200,
          deduped_duplicate_count: 3_100,
          primary_shared_allocated_bytes: Math.round(1.5 * GIB),
          missing_identity_file_count: 0,
        },
        evidence: {
          matched_markers: ["package.json", "pnpm-lock.yaml"],
          has_lockfile: true,
          folded_nested_count: 2,
          folded_nested_ecosystems: ["node"],
        },
        warnings: [],
      },
      {
        path_hash: "3333333333333333",
        artifact_path: "C:\\Projects\\py-lab\\.venv",
        project_root_path: "C:\\Projects\\py-lab",
        artifact_name: ".venv",
        project_name: "py-lab",
        ecosystem: "python",
        ecosystem_label: "Python",
        allocated_bytes: Math.round(1.2 * GIB),
        logical_bytes: Math.round(1.2 * GIB),
        file_count: 12_000,
        dir_count: 900,
        detection_confidence: "medium",
        activity: {
          last_activity_ms: now - 140 * day,
          days_since_activity: 140,
          time_source: "regular_files",
          latest_file_mtime_ms: now - 140 * day,
          latest_dir_mtime_ms: now - 140 * day,
          valid_file_count: 42,
          missing_mtime_file_count: 3,
          future_mtime_file_count: 0,
          missing_identity_file_count: 0,
          confidence: "low",
          degrade_reasons: ["missing_file_mtime"],
        },
        activity_status: "dormant",
        default_selected: false,
        quarantine_only: true,
        requires_elevation: false,
        usn_recent_write: false,
        lock_check: {
          status: "clear",
          is_confirmed_unlocked: true,
          scanned_file_count: 1_900,
          max_files_limit: 4096,
          max_depth_limit: 16,
          truncated: false,
          processes: [],
        },
        hardlinks: {
          has_shared_hardlinks: false,
          shared_hardlink_file_count: 0,
          deduped_duplicate_count: 0,
          primary_shared_allocated_bytes: 0,
          missing_identity_file_count: 0,
        },
        evidence: {
          matched_markers: ["pyproject.toml", ".venv/pyvenv.cfg"],
          has_lockfile: null,
          folded_nested_count: 0,
          folded_nested_ecosystems: [],
        },
        warnings: [],
      },
    ],
    total_allocated_bytes: Math.round(7.1 * GIB),
    default_selected_allocated_bytes: Math.round(3.5 * GIB),
    folded_nested_total: 3,
    skipped_active_count: 2,
    skipped_below_min_bytes_count: 0,
    skipped_ecosystem_count: 0,
    skipped_unknown_activity_count: 0,
    skipped_ignored_count: 0,
    running_count: 0,
    recently_active_usn_count: 0,
    incomplete_lock_check_count: 1,
    shared_hardlink_count: 1,
    warnings: [],
  };
}

afterEach(() => {
  cleanup();
  setDesktopBridgeForTests(null);
  vi.restoreAllMocks();
});

describe("E4.5b HomePage Consolidated Tools Menu & ExplorerPage Dormant Projects View", () => {
  it("shows specialized tools menu ONLY in scanned HomePage state and wires all deep-location actions", async () => {
    const user = userEvent.setup();
    const unscannedOverview = makeScannedOverview({ summary: null });

    const { rerender } = render(
      <HomePage {...makeBaseHomeProps(unscannedOverview)} />,
    );
    expect(screen.queryByTestId("btn-home-tools-menu")).toBeNull();

    // Read-only snapshot preview must also hide live specialized tools menu
    const previewOverview = makeScannedOverview({
      summary: null,
      is_snapshot_preview: true,
      preview_snapshot: {
        id: "snap-1",
        volume: "C:",
        created_at: 1_765_000_000_000,
        trigger_type: "auto_scan",
        label: "自动基线",
        total_used: 400 * GIB,
        file_allocated: 388 * GIB,
        ghost_bytes: 12 * GIB,
        is_pinned: false,
      },
    });
    rerender(<HomePage {...makeBaseHomeProps(previewOverview)} />);
    expect(screen.queryByTestId("btn-home-tools-menu")).toBeNull();

    // Scanned state shows a single compact "专项工具" trigger instead of stacked banners
    const onOpenExplorerDormant = vi.fn();
    const onOpenDockerWslSlim = vi.fn();
    const onOpenExplorerSoftware = vi.fn();
    const onInspectTarget = vi.fn();
    rerender(
      <HomePage
        {...makeBaseHomeProps(makeScannedOverview())}
        onOpenExplorerDormant={onOpenExplorerDormant}
        onOpenDockerWslSlim={onOpenDockerWslSlim}
        onOpenExplorerSoftware={onOpenExplorerSoftware}
        onInspectTarget={onInspectTarget}
      />,
    );

    expect(screen.queryByTestId("home-tools-popover")).toBeNull();

    await user.click(screen.getByTestId("btn-home-tools-menu"));
    const menu = screen.getByTestId("home-tools-popover");
    expect(within(menu).getByText("按软件处理")).toBeInTheDocument();
    expect(within(menu).getByText("闲置项目清理")).toBeInTheDocument();
    expect(within(menu).getByText("Docker / WSL 瘦身")).toBeInTheDocument();

    // Escape closes the tools popover cleanly
    await user.keyboard("{Escape}");
    expect(screen.queryByTestId("home-tools-popover")).toBeNull();

    // 1. 猎杀休眠项目 -> calls onOpenExplorerDormant and closes popover
    await user.click(screen.getByTestId("btn-home-tools-menu"));
    await user.click(screen.getByTestId("btn-goal-dormant-projects"));
    expect(onOpenExplorerDormant).toHaveBeenCalledTimes(1);
    expect(screen.queryByTestId("home-tools-popover")).toBeNull();

    // 2. Docker / WSL 瘦身 -> calls onOpenDockerWslSlim
    await user.click(screen.getByTestId("btn-home-tools-menu"));
    await user.click(screen.getByTestId("btn-goal-docker-wsl"));
    expect(onOpenDockerWslSlim).toHaveBeenCalledTimes(1);

    // 3. 按软件处理 -> calls onOpenExplorerSoftware
    await user.click(screen.getByTestId("btn-home-tools-menu"));
    await user.click(screen.getByTestId("btn-goal-large-software"));
    expect(onOpenExplorerSoftware).toHaveBeenCalledTimes(1);

    // Fallback when onOpenDockerWslSlim omitted inspects detected .vhdx target directly
    rerender(
      <HomePage
        {...makeBaseHomeProps(makeScannedOverview())}
        onOpenExplorerDormant={onOpenExplorerDormant}
        onOpenExplorerSoftware={onOpenExplorerSoftware}
        onInspectTarget={onInspectTarget}
      />,
    );
    await user.click(screen.getByTestId("btn-home-tools-menu"));
    await user.click(screen.getByTestId("btn-goal-docker-wsl"));
    expect(onInspectTarget).toHaveBeenCalledWith(
      expect.objectContaining({
        full_path:
          "C:\\Users\\Dev\\AppData\\Local\\Docker\\wsl\\disk\\docker_data.vhdx",
      }),
    );
  });

  it("navigates from HomePage '专项工具 -> 猎杀休眠项目' directly to ExplorerPage Dormant Projects Tab in App", async () => {
    const user = userEvent.setup();
    setDesktopBridgeForTests(createPreviewBridge());

    render(<App />);
    await user.click(await screen.findByTestId("btn-home-tools-menu"));
    await user.click(screen.getByTestId("btn-goal-dormant-projects"));

    await waitFor(() => {
      expect(screen.getByTestId("explorer-more-views-trigger")).toHaveTextContent(
        "休眠项目",
      );
    });
    expect(
      await screen.findByTestId("dormant-projects-view"),
    ).toBeInTheDocument();
  });

  it("supports days slider, ecosystem filters, RM truncation/hardlink/confidence cues, and per-volume quarantine-only plan", async () => {
    const user = userEvent.setup();
    const baseBridge = createPreviewBridge();
    const dormantReport = makeDormantReport();
    const discoverDormantProjects = vi.fn().mockResolvedValue(dormantReport);

    const makeMockPlan = (
      policy: "auto" | "force_cross_drive" | "force_same_drive",
    ): ActionPlan => ({
      plan_id: `plan-dormant-${policy}`,
      recipe_kind: "dormant_project_artifacts",
      volume: "C:",
      scan_generation: 3,
      title: "C: 休眠项目构建产物隔离计划",
      created_at_ms: 1_765_000_000_000,
      expires_at_ms: 1_765_000_900_000,
      requires_elevation: false,
      reversibility: "reversible",
      interrupted_entities: [],
      warnings:
        policy === "force_same_drive"
          ? [
              "当前隔离策略将采用同盘暂存，C: 不会立即释放可用空间，需在隔离区手动清空后才彻底释放。",
            ]
          : [],
      confirmations: [],
      estimated_reclaim:
        policy === "force_same_drive"
          ? {
              min_bytes: 0,
              max_bytes: 0,
              confidence: "high",
              basis: "same_drive_quarantine_staged",
            }
          : {
              min_bytes: Math.round(3.5 * GIB),
              max_bytes: Math.round(3.5 * GIB),
              confidence: "medium",
              basis: "dormant_quarantine_cross_drive",
            },
      steps: [
        {
          step_id: "dormant-001",
          label: "移入隔离区 rust-cli/target",
          kind: "quarantine_target",
          required: false,
          default_enabled: true,
          critical: false,
          depends_on: [],
          reversible: true,
          requires_elevation: false,
          confirmation_key: null,
          params_preview: {
            path: "C:\\Projects\\rust-cli\\target",
            bytes: String(Math.round(3.5 * GIB)),
            clean_mode: "quarantine",
            quarantine_only: "true",
            has_shared_hardlinks: "false",
            lock_check_truncated: "false",
            is_confirmed_unlocked: "true",
          },
        },
        {
          step_id: "settle-and-audit",
          label: "结算空间变化并写入审计日志",
          kind: "settle_and_audit",
          required: true,
          default_enabled: true,
          critical: false,
          depends_on: [],
          reversible: true,
          requires_elevation: false,
          confirmation_key: null,
          params_preview: {},
        },
      ],
      plan_fingerprint: "sha256-mock-dormant",
    });

    const previewSoftwarePlan = vi
      .fn()
      .mockImplementation(async (req) =>
        makeMockPlan(req.quarantine_policy ?? "auto"),
      );
    const mockReceipt: PlanReceipt = {
      plan_id: "plan-dormant-force_same_drive",
      recipe_kind: "dormant_project_artifacts",
      overall_status: "succeeded",
      steps: [
        {
          step_id: "dormant-001",
          status: "succeeded",
          summary: "移入隔离区 rust-cli/target 完成（同盘暂存 3.5 GB）",
        },
        {
          step_id: "settle-and-audit",
          status: "succeeded",
          summary: "已完成结算并写入审计日志",
        },
      ],
      space_delta: {
        target_physical_delta: {
          bytes: 0,
          source: "target_physical_probe",
          confidence: "high",
          note: "同盘暂存不立释源卷空间",
        },
        source_volume_free_delta: {
          bytes: 0,
          source: "volume_free_space",
          confidence: "low",
        },
        dest_volume_free_delta: null,
        cross_volume_moved_bytes: 0,
        same_volume_staged_bytes: Math.round(3.5 * GIB),
        pending_async_bytes: 0,
        internal_reclaimed_bytes: null,
      },
    };
    const executeSoftwarePlan = vi.fn().mockResolvedValue(mockReceipt);
    const onSoftwarePlanCompleted = vi.fn();

    setDesktopBridgeForTests({
      ...baseBridge,
      discoverDormantProjects,
      previewSoftwarePlan,
      executeSoftwarePlan,
    });

    render(
      <ExplorerPage
        selectedVolume="C:"
        overview={makeScannedOverview()}
        theme="dark"
        scanning={false}
        scanRevision={1}
        launchIntent={{ mode: "dormant", nonce: 1 }}
        onScanMft={vi.fn()}
        onScanFallback={vi.fn()}
        onQuickSnapshot={vi.fn()}
        onSoftwarePlanCompleted={onSoftwarePlanCompleted}
      />,
    );

    // Wait for initial dormant discovery
    await screen.findByTestId("dormant-artifact-row-1111111111111111");

    // 1. Default selection respects backend `default_selected`
    expect(screen.getByTestId("dormant-chk-1111111111111111")).toBeChecked();
    expect(screen.getByTestId("dormant-chk-2222222222222222")).not.toBeChecked();
    expect(screen.getByTestId("dormant-chk-3333333333333333")).not.toBeChecked();

    // 2. Restart Manager truncated item MUST show explicit truncation warning and NEVER say confirmed unlocked
    const pnpmRow = screen.getByTestId("dormant-artifact-row-2222222222222222");
    expect(
      within(pnpmRow).getByTestId("dormant-rm-truncated-2222222222222222")
        .textContent,
    ).toContain("占用检查未完整完成");
    expect(
      within(pnpmRow).getByTestId("dormant-rm-truncated-2222222222222222")
        .textContent,
    ).toContain("4096");
    expect(
      within(pnpmRow).queryByTestId("dormant-rm-clear-2222222222222222"),
    ).toBeNull();

    // 3. Hardlink shared warning & activity confidence degradation cues are visible
    expect(
      within(pnpmRow).getByTestId("dormant-hardlink-warning-2222222222222222")
        .textContent,
    ).toContain("含硬链接共享文件");
    const pyRow = screen.getByTestId("dormant-artifact-row-3333333333333333");
    expect(
      within(pyRow).getByTestId("dormant-activity-conf-3333333333333333")
        .textContent,
    ).toContain("活跃低置信");
    expect(
      within(pyRow).getByTestId("dormant-degrade-3333333333333333").textContent,
    ).toContain("活跃度降级");

    // 4. Days preset slider updates min_dormant_days (index 4 -> 90 days)
    const slider = screen.getByTestId("dormant-days-slider");
    fireEvent.change(slider, { target: { value: "4" } });
    expect(screen.getByTestId("dormant-days-value").textContent).toContain("90");
    await waitFor(() => {
      expect(discoverDormantProjects).toHaveBeenCalledWith(
        expect.objectContaining({ volume: "C:", min_dormant_days: 90 }),
      );
    });

    // 5. Ecosystem chip toggles ecosystems array
    await user.click(screen.getByTestId("dormant-eco-cargo"));
    await waitFor(() => {
      expect(discoverDormantProjects).toHaveBeenCalledWith(
        expect.objectContaining({
          volume: "C:",
          ecosystems: ["cargo"],
        }),
      );
    });

    // 6. Open per-volume quarantine-only plan modal
    await user.click(screen.getByTestId("btn-dormant-open-quarantine-plan"));
    const modal = await screen.findByTestId("dormant-quarantine-plan-modal");
    expect(modal.textContent).toContain("仅支持移入双模式诚实隔离区");
    // Hard boundary: NO direct delete button exists in dormant quarantine modal
    expect(within(modal).queryByText("直接彻底清理（不可恢复）")).toBeNull();
    expect(previewSoftwarePlan).toHaveBeenCalledWith(
      expect.objectContaining({
        recipe_kind: "dormant_project_artifacts",
        volume: "C:",
        clean_mode: "quarantine",
        options: expect.objectContaining({
          artifact_paths: ["C:\\Projects\\rust-cli\\target"],
        }),
      }),
    );

    // Switch to same-drive staging and verify honest 0 B estimate & execution receipt
    await user.selectOptions(
      screen.getByTestId("select-dormant-plan-quarantine-policy"),
      "force_same_drive",
    );
    await waitFor(() => {
      expect(
        screen.getByTestId("dormant-plan-estimated-reclaim").textContent,
      ).toContain("0 B");
    });

    await user.click(screen.getByTestId("btn-dormant-plan-execute"));
    await screen.findByTestId("dormant-plan-receipt");
    expect(executeSoftwarePlan).toHaveBeenCalledWith(
      expect.objectContaining({
        plan_id: "plan-dormant-force_same_drive",
        selected_optional_step_ids: ["dormant-001"],
      }),
    );
    expect(
      screen.getByTestId("dormant-receipt-same-volume-staged").textContent,
    ).toContain("3.5 GB");
    expect(onSoftwarePlanCompleted).toHaveBeenCalledWith(mockReceipt);
  });
});
