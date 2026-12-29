import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import {
  DesktopCommandError,
  setDesktopBridgeForTests,
  type DesktopBridge,
} from "../services/bridge";
import { createPreviewBridge } from "../services/previewBridge";
import type {
  AppBootstrapDto,
  HelperStatus,
  HomeOverviewDto,
  OperationProgressEventDto,
  ScanSessionDto,
  ScanVolumeParams,
  SnapshotMeta,
} from "../types/ipc";

const GIB = 1024 * 1024 * 1024;

function makeBootstrap(overrides?: Partial<AppBootstrapDto>): AppBootstrapDto {
  return {
    app_version: "1.0.0",
    data_dir: {
      root: "D:\\Tools\\DiskPulse\\data",
      mode: "portable",
      portable_candidate: "D:\\Tools\\DiskPulse\\data",
      fallback_reason: null,
    },
    db_path: "D:\\Tools\\DiskPulse\\data\\diskpulse.db",
    config_path: "D:\\Tools\\DiskPulse\\data\\config.json",
    user_rules_dir: "D:\\Tools\\DiskPulse\\data\\rules",
    is_ui_elevated: false,
    user_profile: "C:\\Users\\Alice",
    builtin_rule_count: 76,
    user_rule_count: 2,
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
      {
        volume: "D:",
        label: "Workspace",
        filesystem: "NTFS",
        drive_type: "fixed",
        total_capacity: 1024 * GIB,
        free_bytes: 500 * GIB,
        total_used: 524 * GIB,
        is_ntfs: true,
        is_system_drive: false,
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
      effective_default_clean_mode: "quarantine",
      has_cross_drive_quarantine_target: true,
      default_quarantine_policy: "auto",
      default_migrate_drive: null,
      auto_snapshot_enabled: true,
      auto_snapshot_interval_hours: 24,
      auto_snapshot_max_unpinned_per_volume: 15,
    },
    ignored_path_count: 0,
    ...overrides,
  };
}

function makeOverview(
  volume: string,
  overrides?: Partial<HomeOverviewDto>,
): HomeOverviewDto {
  const isC = volume === "C:";
  const fileAllocated = (isC ? 316 : 518) * GIB;
  const ghostBytes = (isC ? 16 : 6) * GIB;
  const totalUsed = fileAllocated + ghostBytes;
  const totalCapacity = (isC ? 512 : 1024) * GIB;

  const baseSnap: SnapshotMeta = {
    id: isC ? "snap-c-1" : "snap-d-1",
    volume,
    created_at: 1_764_900_000_000,
    trigger_type: "manual",
    label: isC ? "C盘基线" : "D盘基线",
    total_used: totalUsed - 10 * GIB,
    file_allocated: fileAllocated - 10 * GIB,
    ghost_bytes: ghostBytes,
    is_pinned: true,
  };

  return {
    volume,
    drive_info: {
      volume,
      label: isC ? "Windows" : "Workspace",
      filesystem: "NTFS",
      drive_type: "fixed",
      total_capacity: totalCapacity,
      free_bytes: totalCapacity - totalUsed,
      total_used: totalUsed,
      is_ntfs: true,
      is_system_drive: isC,
    },
    summary: {
      volume,
      label: isC ? "Windows" : "Workspace",
      filesystem: "NTFS",
      scan_mode: "mft_raw",
      total_capacity: totalCapacity,
      free_bytes: totalCapacity - totalUsed,
      total_used: totalUsed,
      file_allocated: fileAllocated,
      ghost_bytes: ghostBytes,
      meta_file_bytes: 2 * GIB,
      total_files: 650_000,
      total_dirs: 52_000,
      scanned_at: 1_765_100_000_000,
      scan_duration_ms: 1400,
      ghost_breakdown: {
        vss_bytes: isC ? 10 * GIB : 2 * GIB,
        vss_available: true,
        unaccounted_meta_bytes: isC ? 6 * GIB : 4 * GIB,
      },
      system_highlights: [
        {
          kind: "hiberfil",
          name: "hiberfil.sys",
          path: `${volume}\\hiberfil.sys`,
          allocated_bytes: 16 * GIB,
          logical_bytes: 16 * GIB,
          compactable_hole_bytes: null,
          included_in_file_allocated: true,
          note: "休眠镜像，已计入文件实占",
        },
      ],
    },
    tree_stats: null,
    fallback_reason: null,
    snapshots: [baseSnap],
    active_base_snapshot_id: baseSnap.id,
    trend_points: [
      {
        snapshot_id: baseSnap.id,
        label: baseSnap.label,
        timestamp_ms: baseSnap.created_at,
        total_used: baseSnap.total_used,
        file_allocated: baseSnap.file_allocated,
        ghost_bytes: baseSnap.ghost_bytes,
        is_live: false,
      },
      {
        snapshot_id: null,
        label: "当前实时",
        timestamp_ms: 1_765_100_000_000,
        total_used: totalUsed,
        file_allocated: fileAllocated,
        ghost_bytes: ghostBytes,
        is_live: true,
      },
    ],
    delta_vs_base: {
      base_snapshot_id: baseSnap.id,
      base_label: baseSnap.label,
      base_created_at: baseSnap.created_at,
      delta_total_used: 10 * GIB,
      delta_file_allocated: 10 * GIB,
      delta_ghost_bytes: 0,
    },
    top_growth: [
      {
        path_hash: "8f3a12c09d4e5510",
        name: "cache",
        full_path: `${volume}\\Users\\Alice\\AppData\\Local\\uv\\cache`,
        is_dir: true,
        allocated_bytes: 12 * GIB,
        delta_bytes: 6 * GIB,
        risk_state: "safe",
        identity: "Python uv 缓存",
        explain_summary: "可安全清理",
      },
    ],
    quick_wins: [
      {
        path_hash: "8f3a12c09d4e5510",
        name: "Python uv 缓存",
        full_path: `${volume}\\Users\\Alice\\AppData\\Local\\uv\\cache`,
        allocated_bytes: 12 * GIB,
        risk_state: "safe",
        category: "ai",
        explain_summary: "下载缓存",
        explain_impact: "可重建",
        action_labels: ["移入隔离区"],
        origin_kind: "yaml_rule",
      },
    ],
    unknown_heavyweights_count: 1,
    unknown_heavyweights_bytes: 4 * GIB,
    reclaimable_estimate_bytes: 12 * GIB,
    ...overrides,
  };
}

function makeMockBridge(
  bootstrap: AppBootstrapDto,
  overrides?: Partial<DesktopBridge>,
): DesktopBridge {
  return {
    getAppBootstrap: vi.fn().mockResolvedValue(bootstrap),
    setTheme: vi.fn().mockResolvedValue(undefined),
    getUserPreferences: vi.fn().mockResolvedValue(bootstrap.preferences),
    updateUserPreferences: vi.fn().mockImplementation(async (req) => ({
      ...bootstrap.preferences,
      default_clean_mode:
        "default_clean_mode" in req
          ? (req.default_clean_mode ?? null)
          : bootstrap.preferences.default_clean_mode,
      effective_default_clean_mode:
        ("default_clean_mode" in req
          ? req.default_clean_mode
          : bootstrap.preferences.default_clean_mode) ??
        bootstrap.preferences.effective_default_clean_mode,
      default_quarantine_policy:
        req.default_quarantine_policy ??
        bootstrap.preferences.default_quarantine_policy,
    })),
    openInExplorer: vi.fn().mockResolvedValue(undefined),
    listVolumes: vi.fn().mockResolvedValue(bootstrap.volumes),
    getHelperStatus: vi.fn().mockResolvedValue(bootstrap.helper_status),
    releaseHelper: vi.fn().mockResolvedValue({
      ...bootstrap.helper_status,
      state: "stopped",
      helper_pid: null,
      is_elevated: false,
      remaining_idle_ms: null,
    }),
    scanVolume: vi.fn().mockResolvedValue({
      summary: makeOverview("C:").summary!,
      tree_stats: {
        file_allocated: 316 * GIB,
        total_logical_bytes: 320 * GIB,
        meta_file_bytes: 2 * GIB,
        total_files: 650_000,
        total_dirs: 52_000,
        total_nodes: 702_000,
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
      fallback_reason: null,
      saved_snapshot: null,
      classification_counts: {
        safe: 1,
        command: 0,
        migrate: 0,
        forbidden: 0,
        yaml_match_count: 1,
        fingerprint_match_count: 0,
        orphan_match_count: 0,
      },
      helper_status: {
        backend_kind: "on_demand_helper",
        state: "connected",
        helper_pid: 4242,
        is_elevated: true,
        pipe_name: "\\\\.\\pipe\\DiskPulse.Helper.1000.0123456789abcdef0123456789abcdef",
        uptime_ms: 1000,
        idle_timeout_ms: 300_000,
        remaining_idle_ms: 299_000,
        last_error: null,
      },
    } satisfies ScanSessionDto),
    getHomeOverview: vi
      .fn()
      .mockImplementation(async (vol: string) => makeOverview(vol)),
    listSnapshots: vi.fn().mockResolvedValue([]),
    createSnapshot: vi.fn().mockResolvedValue({
      meta: makeOverview("C:").snapshots[0],
      stored_node_count: 100,
      stored_dir_count: 80,
      stored_file_count: 20,
      pruned_file_count: 500,
      collisions: [],
      duration_ms: 50,
    }),
    renameSnapshot: vi.fn().mockResolvedValue(makeOverview("C:").snapshots[0]),
    setSnapshotPinned: vi
      .fn()
      .mockResolvedValue(makeOverview("C:").snapshots[0]),
    deleteSnapshot: vi.fn().mockResolvedValue(true),
    getSoftwareAggregation: vi.fn().mockResolvedValue({
      volume: "C:",
      total_software_count: 0,
      aggregated_total_bytes: 0,
      total_safe_bytes: 0,
      total_command_bytes: 0,
      total_migrate_bytes: 0,
      unattributed_bytes: 316 * GIB,
      category_summaries: [],
      items: [],
    }),
    getExplorerChildren: vi.fn().mockImplementation(async (params) => ({
      volume: params.volume,
      mode: params.mode,
      parent_path_hash: "1000000000000001",
      parent_path: `${params.volume}\\`,
      breadcrumbs: [
        {
          path_hash: "1000000000000001",
          name: `${params.volume}\\`,
          full_path: `${params.volume}\\`,
        },
      ],
      total_children: 1,
      parent_metric_bytes: 316 * GIB,
      base_snapshot_id: params.base_snapshot_id ?? null,
      target_snapshot_id: params.target_snapshot_id ?? null,
      items: [
        {
          path_hash: "8f3a12c09d4e5510",
          parent_hash: "1000000000000001",
          name: "Users",
          full_path: `${params.volume}\\Users`,
          is_dir: true,
          has_children: true,
          allocated_bytes: 160 * GIB,
          logical_bytes: 160 * GIB,
          file_count: 1000,
          dir_count: 100,
          before_bytes: 150 * GIB,
          delta_bytes: 10 * GIB,
          diff_kind: "grown" as const,
          risk_state: "unknown" as const,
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
    })),
    getTreemapTiles: vi.fn().mockImplementation(async (params) => ({
      volume: params.volume,
      mode: params.mode,
      root_path_hash: "1000000000000001",
      root_path: `${params.volume}\\`,
      breadcrumbs: [
        {
          path_hash: "1000000000000001",
          name: `${params.volume}\\`,
          full_path: `${params.volume}\\`,
        },
      ],
      total_metric_bytes: 160 * GIB,
      base_snapshot_id: params.base_snapshot_id ?? null,
      target_snapshot_id: params.target_snapshot_id ?? null,
      tiles: [
        {
          path_hash: "8f3a12c09d4e5510",
          name: "Users",
          full_path: `${params.volume}\\Users`,
          is_dir: true,
          is_other_bucket: false,
          other_count: 0,
          metric_bytes: 160 * GIB,
          allocated_bytes: 160 * GIB,
          delta_bytes: 10 * GIB,
          diff_kind: "grown" as const,
          risk_state: "unknown" as const,
          identity: null,
        },
      ],
    })),
    searchExplorerNodes: vi.fn().mockImplementation(async (params) => ({
      volume: params.volume,
      mode: params.mode,
      query: params.query,
      total_matched: 0,
      items: [],
    })),
    getNodeProfile: vi.fn().mockResolvedValue({
      path_hash: "8f3a12c09d4e5510",
      path: "C:\\Users",
      allocated_bytes: 160 * GIB,
      logical_bytes: 160 * GIB,
      file_count: 1000,
      dir_count: 100,
      depth2_subdirs: ["Alice"],
      extensions_top: [],
      other_extensions_bytes: 0,
      latest_modified_ms: 1_765_100_000_000,
      last_modified_days_ago: 0,
      associated_executable: null,
      authenticode: null,
      signer_summary: "no_executable",
      file_contents_read: false,
    }),
    inspectRemediationTarget: vi.fn().mockResolvedValue({
      volume: "C:",
      path_hash: "8f3a12c09d4e5510",
      name: "cache",
      full_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
      is_dir: true,
      allocated_bytes: 12 * GIB,
      logical_bytes: 12 * GIB,
      file_count: 1000,
      dir_count: 100,
      delta_bytes: 6 * GIB,
      risk_state: "safe",
      identity: "Python uv 缓存",
      category: "ai",
      origin_kind: "yaml_rule",
      rule_id: "ai-uv-cache",
      explain_summary: "下载缓存",
      explain_impact: "可重建",
      is_protected_delete: false,
      delete_block_reason: null,
      is_protected_junction: false,
      junction_block_reason: null,
      is_reparse_point: false,
      is_cloud_placeholder: false,
      actions: [
        {
          action_id: "act-q",
          kind: "quarantine",
          label: "移入隔离区",
          requires_elevation: false,
          template_id: null,
          template_params: {},
          guide: null,
          default_target_path: null,
          env_var: null,
          default_subdir: null,
        },
      ],
      companion_env_redirect: null,
      available_target_drives: [],
      default_quarantine_policy: "auto",
    }),
    previewRemediationAction: vi.fn().mockResolvedValue({
      can_execute: true,
      blocked_code: null,
      blocked_reason: null,
      action_kind: "quarantine",
      requires_elevation: false,
      locking_processes: [],
      preview_commands: ["Quarantine(C:\\Users\\Alice\\AppData\\Local\\uv\\cache)"],
      reversibility: "7 天可原位恢复",
      honest_space_label: "实释 C: 12.0 GB",
      immediate_reclaim_bytes: 12 * GIB,
      staged_pending_bytes: 0,
      quarantine_location_mode: "cross_drive",
      quarantine_destination: "D:\\.DiskPulseQuarantine",
      retention_days: 7,
      warnings: [],
      companion_env_preview: null,
    }),
    executeRemediationAction: vi.fn().mockResolvedValue({
      success: true,
      action_kind: "quarantine",
      summary: "已跨盘移入隔离区，C: 立即实释 12.0 GB",
      steps: [{ label: "完成", status: "ok", detail: null }],
      immediate_reclaim_bytes: 12 * GIB,
      staged_pending_bytes: 0,
      quarantine_location_mode: "cross_drive",
      quarantine_item_id: "q-1",
      junction_entry_id: null,
      companion_env_applied: false,
      companion_env_summary: null,
      warnings: [],
      helper_status: bootstrap.helper_status,
    }),
    previewBatchSafeClean: vi.fn().mockResolvedValue({
      volume: "C:",
      quarantine_policy: "auto",
      effective_location_mode: "cross_drive",
      quarantine_root: "D:\\.DiskPulseQuarantine",
      retention_days: 7,
      total_items: 1,
      ready_count: 1,
      blocked_count: 0,
      total_size_bytes: 12 * GIB,
      total_immediate_reclaim_bytes: 12 * GIB,
      total_staged_pending_bytes: 0,
      items: [
        {
          path_hash: "8f3a12c09d4e5510",
          full_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
          identity: "Python uv 缓存",
          status: "ready",
          size_bytes: 12 * GIB,
          immediate_reclaim_bytes: 12 * GIB,
          staged_pending_bytes: 0,
          location_mode: "cross_drive",
          staged_destination: "D:\\.DiskPulseQuarantine",
          reason: null,
          locking_processes: [],
        },
      ],
    }),
    executeBatchSafeClean: vi.fn().mockResolvedValue({
      volume: "C:",
      succeeded_count: 1,
      blocked_count: 0,
      failed_count: 0,
      total_immediate_reclaim_bytes: 12 * GIB,
      total_staged_pending_bytes: 0,
      items: [
        {
          path_hash: "8f3a12c09d4e5510",
          full_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
          identity: "Python uv 缓存",
          status: "ok",
          location_mode: "cross_drive",
          immediate_reclaim_bytes: 12 * GIB,
          staged_pending_bytes: 0,
          quarantine_item_id: "q-batch-1",
          error_code: null,
          error_message: null,
          locking_processes: [],
        },
      ],
    }),
    getGovernanceOverview: vi.fn().mockResolvedValue({
      quarantine_summary: {
        active_count: 1,
        cross_drive_active_count: 1,
        cross_drive_reclaimed_bytes: 2 * GIB,
        same_drive_active_count: 0,
        same_drive_staged_bytes: 0,
        expired_reminder_count: 0,
        expired_reminder_bytes: 0,
        restored_count: 0,
        purged_count: 0,
        total_purged_bytes: 0,
      },
      junction_summary: {
        active_count: 1,
        active_total_bytes: 20 * GIB,
        interrupted_count: 0,
        restored_count: 0,
      },
      interrupted_junction_count: 0,
      env_redirected_count: 1,
      env_total_count: 6,
      audit_summary: {
        total_entries: 2,
        success_count: 2,
        failure_count: 0,
        total_reclaimed_bytes: 22 * GIB,
      },
      available_target_drives: [
        {
          volume: "D:",
          label: "Workspace",
          free_bytes: 500 * GIB,
          total_capacity: 1024 * GIB,
          is_ntfs: true,
        },
      ],
      recommended_cross_drive_root: "D:\\.DiskPulseQuarantine",
      same_drive_staging_root: "C:\\ProgramData\\DiskPulse\\Quarantine",
      checked_at_ms: 1_765_100_000_000,
    }),
    listQuarantineItems: vi.fn().mockResolvedValue({
      summary: {
        active_count: 1,
        cross_drive_active_count: 1,
        cross_drive_reclaimed_bytes: 2 * GIB,
        same_drive_active_count: 0,
        same_drive_staged_bytes: 0,
        expired_reminder_count: 0,
        expired_reminder_bytes: 0,
        restored_count: 0,
        purged_count: 0,
        total_purged_bytes: 0,
      },
      expired_reminder: {
        checked_at_ms: 1_765_100_000_000,
        total_expired_count: 0,
        total_expired_bytes: 0,
        same_drive_reclaimable_bytes: 0,
        cross_drive_quarantine_bytes: 0,
        items: [],
      },
      items: [],
      checked_at_ms: 1_765_100_000_000,
    }),
    restoreQuarantineItem: vi.fn(),
    purgeQuarantineItem: vi.fn(),
    purgeQuarantineBatch: vi.fn(),
    listJunctionEntries: vi.fn().mockResolvedValue({
      summary: {
        active_count: 1,
        active_total_bytes: 20 * GIB,
        interrupted_count: 0,
        restored_count: 0,
      },
      interrupted_tasks: [],
      items: [],
    }),
    recoverInterruptedJunction: vi.fn(),
    restoreJunctionEntry: vi.fn(),
    listEnvRedirects: vi.fn().mockResolvedValue({
      items: [],
      redirected_count: 1,
      total_count: 6,
      available_target_drives: [],
      selected_target_drive: "D:",
    }),
    applyEnvRedirect: vi.fn(),
    revertEnvRedirect: vi.fn(),
    listAuditLogs: vi.fn().mockResolvedValue({
      summary: {
        total_entries: 2,
        success_count: 2,
        failure_count: 0,
        total_reclaimed_bytes: 22 * GIB,
      },
      total_count: 2,
      items: [],
    }),
    ...overrides,
  };
}

afterEach(() => {
  setDesktopBridgeForTests(null);
});

describe("App Home Radar integration", () => {
  it("renders portable probe, ledger radar, switches single volume, toggles theme, and navigates tabs", async () => {
    const user = userEvent.setup();
    const setThemeMock = vi.fn().mockResolvedValue(undefined);
    const getHomeOverviewMock = vi
      .fn()
      .mockImplementation(async (vol: string) => makeOverview(vol));

    const bridge = makeMockBridge(makeBootstrap(), {
      setTheme: setThemeMock,
      getHomeOverview: getHomeOverviewMock,
    });
    setDesktopBridgeForTests(bridge);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("ledger-card")).toBeInTheDocument();
    });

    expect(screen.getByTestId("data-dir-card")).toHaveTextContent("存储与规则");
    expect(screen.getByTestId("data-dir-card")).toHaveTextContent("便携");
    expect(screen.getByTestId("helper-status-pill")).toHaveTextContent(
      "普通权限运行",
    );

    // Storage & Rules popover discloses full path & rule counts on demand without cluttering StatusBar
    await user.click(screen.getByTestId("data-dir-card"));
    const storagePopover = screen.getByTestId("storage-popover");
    expect(screen.getByTestId("data-dir-root")).toHaveTextContent(
      "D:\\Tools\\DiskPulse\\data",
    );
    expect(storagePopover).toHaveTextContent("76 条内置规则 + 2 条个人规则");
    await user.click(screen.getByTestId("data-dir-card"));

    // 5-state semantic risk badges all render explicit text labels in StatusBar legend popover (never color-only)
    await user.click(screen.getByTestId("btn-risk-legend"));
    const legendPopover = screen.getByTestId("risk-legend-popover");
    for (const label of ["可直清", "专用瘦身", "建议搬家", "核心禁删", "未识别"]) {
      expect(legendPopover).toHaveTextContent(label);
    }
    await user.click(screen.getByTestId("btn-risk-legend"));

    // Theme defaults to dark and persists switch to light
    expect(document.documentElement.dataset.theme).toBe("dark");
    await user.click(screen.getByRole("button", { name: "切换到亮色主题" }));

    await waitFor(() => {
      expect(setThemeMock).toHaveBeenCalledWith("light");
    });
    expect(document.documentElement.dataset.theme).toBe("light");

    // Switching single volume via SideRail drive list refreshes HomeOverviewDto for D:
    await user.click(screen.getByTestId("drive-option-D:"));
    await waitFor(() => {
      expect(getHomeOverviewMock).toHaveBeenCalledWith("D:", null);
    });
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
      "D:\\ Workspace",
    );

    // Navigation across tabs
    await user.click(screen.getByRole("button", { name: "空间探索" }));
    expect(screen.getByTestId("explorer-mode-switch")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /安全箱与记录/ }));
    await waitFor(() => {
      expect(screen.getByTestId("governance-page")).toBeInTheDocument();
    });
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
      "安全箱与记录",
    );
    expect(screen.getByTestId("kpi-env")).toBeInTheDocument();
    expect(screen.getByTestId("kpi-junction")).toBeInTheDocument();
    expect(screen.getByTestId("kpi-quarantine")).toBeInTheDocument();
    expect(screen.getByTestId("kpi-wof")).toBeInTheDocument();
    expect(screen.getByTestId("kpi-audit")).toBeInTheDocument();

    // E3.3 Tab memory: switch to Audit Logs via unified KPI tab, navigate away and back -> stays on Audit Logs
    await user.click(screen.getByTestId("kpi-audit"));
    expect(screen.getByTestId("gov-panel-audit")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "空间清理" }));
    await user.click(screen.getByRole("button", { name: /安全箱与记录/ }));
    await waitFor(() => {
      expect(screen.getByTestId("gov-panel-audit")).toBeInTheDocument();
    });
  });

  it("handles UAC elevation_cancelled with retry & normal-privilege fallback buttons and releases Helper without losing ledger", async () => {
    const user = userEvent.setup();
    let scanAttempt = 0;

    const connectedStatus: HelperStatus = {
      backend_kind: "on_demand_helper",
      state: "connected",
      helper_pid: 9012,
      is_elevated: true,
      pipe_name: "\\\\.\\pipe\\DiskPulse.Helper.1000.0123456789abcdef0123456789abcdef",
      uptime_ms: 2_000,
      idle_timeout_ms: 300_000,
      remaining_idle_ms: 298_000,
      last_error: null,
    };

    const scanVolumeMock = vi.fn().mockImplementation(async (params) => {
      scanAttempt += 1;
      if (scanAttempt === 1 && params.prefer_mft) {
        throw new DesktopCommandError({
          code: "elevation_cancelled",
          message: "用户取消了 UAC 提权弹窗",
        });
      }
      return {
        summary: makeOverview("C:").summary!,
        tree_stats: {
          file_allocated: 316 * GIB,
          total_logical_bytes: 320 * GIB,
          meta_file_bytes: 2 * GIB,
          total_files: 650_000,
          total_dirs: 52_000,
          total_nodes: 702_000,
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
        fallback_reason: null,
        saved_snapshot: null,
        classification_counts: {
          safe: 1,
          command: 0,
          migrate: 0,
          forbidden: 0,
          yaml_match_count: 1,
          fingerprint_match_count: 0,
          orphan_match_count: 0,
        },
        helper_status: params.prefer_mft
          ? connectedStatus
          : makeBootstrap().helper_status,
      };
    });

    const releaseHelperMock = vi.fn().mockResolvedValue({
      ...makeBootstrap().helper_status,
      state: "stopped",
    });

    const bridge = makeMockBridge(makeBootstrap(), {
      scanVolume: scanVolumeMock,
      releaseHelper: releaseHelperMock,
    });
    setDesktopBridgeForTests(bridge);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("ledger-card")).toBeInTheDocument();
    });

    // 1. Click MFT scan -> UAC cancelled callout with both explicit buttons
    await user.click(screen.getByRole("button", { name: "极速扫描" }));
    await waitFor(() => {
      expect(screen.getByTestId("uac-cancelled-callout")).toBeInTheDocument();
    });
    expect(screen.getByTestId("btn-retry-uac-scan")).toBeInTheDocument();
    expect(screen.getByTestId("btn-fallback-scan")).toBeInTheDocument();

    // 2. Click Retry UAC scan -> succeeds and shows elevated Helper pill with release button
    await user.click(screen.getByTestId("btn-retry-uac-scan"));
    await waitFor(() => {
      expect(screen.getByTestId("helper-status-pill")).toHaveTextContent(
        "管理员助手就绪 · 4m 58s",
      );
    });
    expect(screen.getByTestId("helper-status-pill")).toHaveAttribute(
      "title",
      expect.stringContaining("9012"),
    );
    expect(screen.getByTestId("btn-release-helper")).toBeInTheDocument();

    // 3. Release administrator privileges -> Helper stops, Ledger remains intact!
    await user.click(screen.getByTestId("btn-release-helper"));
    await waitFor(() => {
      expect(releaseHelperMock).toHaveBeenCalledTimes(1);
      expect(screen.getByTestId("helper-status-pill")).toHaveTextContent(
        "普通权限运行",
      );
    });
    expect(screen.getByTestId("ledger-total-used")).toHaveTextContent("332.0 GB");
  });

  it("displays fallback callout for LocalAppData data_dir and protects pinned snapshots from deletion", async () => {
    const user = userEvent.setup();
    const deleteMock = vi.fn().mockRejectedValue(
      new DesktopCommandError({
        code: "snapshot_pinned",
        message: "snapshot is pinned",
      }),
    );

    const bridge = makeMockBridge(
      makeBootstrap({
        data_dir: {
          root: "C:\\Users\\Alice\\AppData\\Local\\DiskPulse",
          mode: "local_app_data",
          portable_candidate: "C:\\Program Files\\DiskPulse\\data",
          fallback_reason: "Access is denied (os error 5)",
        },
        db_path: "C:\\Users\\Alice\\AppData\\Local\\DiskPulse\\diskpulse.db",
        user_rule_count: 0,
      }),
      { deleteSnapshot: deleteMock },
    );
    setDesktopBridgeForTests(bridge);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("data-dir-card")).toHaveTextContent(
        "存储与规则",
      );
    });
    expect(screen.getByTestId("data-dir-card")).not.toHaveTextContent("便携");
    expect(screen.getByTestId("data-dir-fallback-callout")).toHaveTextContent(
      /Access is denied/,
    );

    // Open snapshot popover and attempt to delete pinned snapshot -> surfaces clear pin-protection notice
    await user.click(screen.getByTestId("btn-toggle-snapshot-popover"));
    await user.click(
      screen.getByRole("button", { name: "删除快照 C盘基线" }),
    );
    await waitFor(() => {
      expect(screen.getByTestId("snapshot-error")).toHaveTextContent(
        "该快照已开启钉选保护",
      );
    });
  });

  it("opens unified right-side InspectorDrawer from Home Quick Wins and completes Batch 🟢 Dry-run Clean end-to-end", async () => {
    const user = userEvent.setup();
    const bridge = makeMockBridge(makeBootstrap());
    setDesktopBridgeForTests(bridge);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("quick-win-row")).toBeInTheDocument();
    });

    // 1. Clicking a Quick Win row opens the unified right-side Inspector Drawer
    await user.click(screen.getByTestId("quick-win-row"));
    await waitFor(() => {
      expect(screen.getByTestId("inspector-drawer")).toBeInTheDocument();
      expect(screen.getByTestId("drawer-action-section")).toBeInTheDocument();
    });

    // Close drawer via close button
    await user.click(screen.getByTestId("btn-close-drawer"));
    await waitFor(() => {
      expect(screen.queryByTestId("inspector-drawer")).not.toBeInTheDocument();
    });

    // 2. Checking a 🟢 safe Quick Win surfaces the floating BatchCleanBar -> Dry-run Modal -> Execute
    await user.click(screen.getByTestId("batch-chk-8f3a12c09d4e5510"));
    expect(screen.getByTestId("batch-clean-bar")).toHaveTextContent("已勾选 1 个");

    await user.click(screen.getByTestId("btn-batch-open-dryrun"));
    await waitFor(() => {
      expect(screen.getByTestId("batch-clean-modal")).toBeInTheDocument();
      expect(screen.getByTestId("batch-immediate-reclaim")).toHaveTextContent(
        "12.0 GB",
      );
    });

    await user.click(screen.getByTestId("btn-batch-confirm"));
    await waitFor(() => {
      expect(screen.getByTestId("batch-exec-result")).toHaveTextContent(
        "成功 1 项",
      );
    });
    await user.click(screen.getByTestId("btn-batch-done"));
    await waitFor(() => {
      expect(screen.queryByTestId("batch-clean-modal")).not.toBeInTheDocument();
      expect(screen.queryByTestId("batch-clean-bar")).not.toBeInTheDocument();
    });
  });

  it("shortens HomePage safe-cache cleaning to 2 clicks via quick batch clean CTA and header select-all checkbox", async () => {
    const user = userEvent.setup();
    const bootstrap = makeBootstrap();
    bootstrap.preferences.default_clean_mode = "direct_delete";
    bootstrap.preferences.effective_default_clean_mode = "direct_delete";
    const bridge = makeMockBridge(bootstrap);
    setDesktopBridgeForTests(bridge);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("tab-slimming-safe")).toBeInTheDocument();
    });

    // Switch to 「可直清」 tab -> header select-all checkbox and direct CTA are immediately available
    await user.click(screen.getByTestId("tab-slimming-safe"));
    const headerChk = screen.getByTestId("chk-home-select-all-safe") as HTMLInputElement;
    expect(headerChk.checked).toBe(false);

    // Header checkbox selects and clears all safe items in view
    await user.click(headerChk);
    expect(headerChk.checked).toBe(true);
    expect(screen.getByTestId("btn-home-quick-batch-clean")).toHaveTextContent(
      "清理已选 (1)",
    );
    await user.click(headerChk);
    expect(headerChk.checked).toBe(false);
    expect(screen.getByTestId("btn-home-quick-batch-clean")).toHaveTextContent(
      "清理全部可直清 (1)",
    );

    // 2-click end-to-end clean: click 1 opens Dry-run modal (auto-selecting all safe items)
    await user.click(screen.getByTestId("btn-home-quick-batch-clean"));
    await waitFor(() => {
      expect(screen.getByTestId("batch-clean-modal")).toBeInTheDocument();
      expect(screen.getByTestId("batch-direct-delete-footer")).toBeInTheDocument();
      expect(screen.getByTestId("btn-batch-confirm")).toHaveTextContent(
        "永久清理 1 项 · 12.0 GB（不可恢复）",
      );
    });

    // Click 2 executes directly without a nested confirmation bar
    await user.click(screen.getByTestId("btn-batch-confirm"));
    await waitFor(() => {
      expect(screen.getByTestId("batch-exec-result")).toHaveTextContent(
        "成功 1 项",
      );
    });
  });

  it("closes the inspector drawer when switching to governance tab", async () => {
    const user = userEvent.setup();
    const bridge = makeMockBridge(makeBootstrap());
    setDesktopBridgeForTests(bridge);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("quick-win-row")).toBeInTheDocument();
    });

    await user.click(screen.getByTestId("quick-win-row"));
    await waitFor(() => {
      expect(screen.getByTestId("inspector-drawer")).toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: /安全箱与记录/ }));
    await waitFor(() => {
      expect(screen.queryByTestId("inspector-drawer")).not.toBeInTheDocument();
    });
  });

  it("persists preview theme across reload and keeps unknown heavyweights count aligned with batch AI preview", async () => {
    const store = new Map<string, string>();
    const memoryStorage: Storage = {
      get length() {
        return store.size;
      },
      clear: () => store.clear(),
      getItem: (key: string) => store.get(key) ?? null,
      key: (index: number) => Array.from(store.keys())[index] ?? null,
      removeItem: (key: string) => {
        store.delete(key);
      },
      setItem: (key: string, value: string) => {
        store.set(key, String(value));
      },
    };
    const prevDescriptor = Object.getOwnPropertyDescriptor(
      window,
      "localStorage",
    );
    Object.defineProperty(window, "localStorage", {
      configurable: true,
      value: memoryStorage,
    });

    try {
      const first = createPreviewBridge();
      expect((await first.getAppBootstrap()).theme).toBe("dark");
      await first.setTheme("light");

      const reloaded = createPreviewBridge();
      expect((await reloaded.getAppBootstrap()).theme).toBe("light");

      const overview = await reloaded.getHomeOverview("C:", null);
      expect(overview.unknown_heavyweights_count).toBeGreaterThan(0);
    } finally {
      if (prevDescriptor) {
        Object.defineProperty(window, "localStorage", prevDescriptor);
      } else {
        delete (window as unknown as { localStorage?: Storage }).localStorage;
      }
    }
  });

  it("allows sequential env_redirect (redirect_only) -> Junction migrate on multi-action rules without locking Tab 2 (REV-R1-055)", async () => {
    const user = userEvent.setup();
    let redirected = false;

    const inspectMock = vi.fn().mockImplementation(async () => ({
      volume: "C:",
      path_hash: "8f3a12c09d4e5510",
      name: "models",
      full_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
      is_dir: true,
      allocated_bytes: 12 * GIB,
      logical_bytes: 12 * GIB,
      file_count: 1000,
      dir_count: 100,
      delta_bytes: 6 * GIB,
      risk_state: "migrate" as const,
      identity: "Ollama 本地大模型权重",
      category: "ai" as const,
      origin_kind: "yaml_rule",
      rule_id: "ai-ollama-models",
      explain_summary: "本地大模型权重目录",
      explain_impact: "建议先设置环境变量再搬家",
      is_protected_delete: false,
      delete_block_reason: null,
      is_protected_junction: false,
      junction_block_reason: null,
      is_reparse_point: false,
      is_cloud_placeholder: false,
      actions: [
        {
          action_id: "act-env",
          kind: "env_redirect" as const,
          label: "配置 OLLAMA_MODELS 源头引流",
          requires_elevation: false,
          template_id: null,
          template_params: {},
          guide: null,
          default_target_path: "D:\\AIModels\\Ollama",
          env_var: "OLLAMA_MODELS",
          default_subdir: "AIModels\\Ollama",
        },
        {
          action_id: "act-migrate",
          kind: "migrate" as const,
          label: "无损搬家 (NTFS Junction)",
          requires_elevation: false,
          template_id: null,
          template_params: {},
          guide: null,
          default_target_path: "D:\\AIModels\\Ollama",
          env_var: null,
          default_subdir: "AIModels\\Ollama",
        },
      ],
      companion_env_redirect: {
        env_var: "OLLAMA_MODELS",
        label: "配置 OLLAMA_MODELS",
        default_target_path: "D:\\AIModels\\Ollama",
        current_value: redirected ? "D:\\AIModels\\Ollama" : null,
        already_redirected: redirected,
      },
      available_target_drives: [
        {
          volume: "D:",
          label: "Workspace",
          free_bytes: 500 * GIB,
          total_capacity: 1024 * GIB,
          is_ntfs: true,
        },
      ],
      default_quarantine_policy: "auto" as const,
    }));

    const previewMock = vi.fn().mockImplementation(async (req) => ({
      can_execute: true,
      blocked_code: null,
      blocked_reason: null,
      action_kind: req.action_kind,
      requires_elevation: false,
      locking_processes: [],
      preview_commands: [`Preview(${req.action_kind})`],
      reversibility: "可逆",
      honest_space_label:
        req.action_kind === "env_redirect"
          ? "从源头拦截后续回涨（本次不删旧数据）"
          : "实释 C: 12.0 GB",
      immediate_reclaim_bytes: req.action_kind === "migrate" ? 12 * GIB : 0,
      staged_pending_bytes: 0,
      quarantine_location_mode: null,
      quarantine_destination: req.target_path ?? null,
      retention_days: null,
      warnings: [],
      companion_env_preview: null,
    }));

    const executeMock = vi.fn().mockImplementation(async (req) => {
      if (req.action_kind === "env_redirect") {
        redirected = true;
      }
      return {
        success: true,
        action_kind: req.action_kind,
        summary:
          req.action_kind === "env_redirect"
            ? "已配置 OLLAMA_MODELS = D:\\AIModels\\Ollama"
            : "已无损搬家至 D:\\AIModels\\Ollama",
        steps: [{ label: "完成", status: "ok", detail: null }],
        immediate_reclaim_bytes: req.action_kind === "migrate" ? 12 * GIB : 0,
        staged_pending_bytes: 0,
        quarantine_location_mode: null,
        quarantine_item_id: null,
        junction_entry_id: req.action_kind === "migrate" ? "j-1" : null,
        companion_env_applied: false,
        companion_env_summary: null,
        warnings: [],
        helper_status: makeBootstrap().helper_status,
      };
    });

    const bridge = makeMockBridge(makeBootstrap(), {
      inspectRemediationTarget: inspectMock,
      previewRemediationAction: previewMock,
      executeRemediationAction: executeMock,
    });
    setDesktopBridgeForTests(bridge);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("quick-win-row")).toBeInTheDocument();
    });

    // Open drawer on multi-action item (Tab 0 = env_redirect defaults to move_to_target;
    // switch explicitly to redirect_only to verify sequential redirect_only -> Junction migrate flow)
    await user.click(screen.getByTestId("quick-win-row"));
    await waitFor(() => {
      expect(screen.getByTestId("select-env-migration-mode")).toHaveValue(
        "move_to_target",
      );
      expect(screen.getByTestId("btn-execute-action")).toBeEnabled();
    });
    await user.selectOptions(
      screen.getByTestId("select-env-migration-mode"),
      "redirect_only",
    );
    await waitFor(() => {
      expect(screen.getByTestId("select-env-migration-mode")).toHaveValue(
        "redirect_only",
      );
      expect(screen.getByTestId("btn-execute-action")).toBeEnabled();
    });

    // Execute Tab 0: env_redirect (redirect_only) -> must NOT lock path as "已治理"
    await user.click(screen.getByTestId("btn-execute-action"));
    await waitFor(() => {
      expect(screen.getByTestId("drawer-exec-result")).toHaveTextContent(
        "已配置 OLLAMA_MODELS",
      );
    });
    expect(screen.queryByTestId("drawer-remediated-pill")).not.toBeInTheDocument();
    expect(screen.getByTestId("quick-win-row")).not.toHaveTextContent("已治理");

    // Continue to Tab 1 (Junction migrate) from Result View -> companion env already_redirected refreshed & execute button MUST be enabled!
    await user.click(screen.getByTestId("btn-result-continue-actions"));
    await waitFor(() => {
      expect(screen.getByTestId("action-tab-1")).toHaveAttribute(
        "aria-selected",
        "true",
      );
      expect(screen.getByTestId("btn-execute-action")).toBeEnabled();
    });
    expect(screen.queryByTestId("companion-env-toggle")).not.toBeInTheDocument();

    // Execute Tab 1 (Junction migrate) -> Result View displays governance CTA and path IS marked "已治理"
    await user.click(screen.getByTestId("btn-execute-action"));
    await waitFor(() => {
      expect(screen.getByTestId("drawer-exec-result")).toHaveTextContent(
        "已无损搬家至 D:\\AIModels\\Ollama",
      );
      expect(screen.getByTestId("btn-drawer-open-governance")).toHaveTextContent(
        "查看搬家记录",
      );
      expect(screen.getByTestId("quick-win-row")).toHaveTextContent("已治理");
    });
  });

  it("surfaces post-bootstrap theme error visibly, arbitrates layered Escape between modal and drawer, and supports keyboard row open (REV-R1-062, REV-R1-063, REV-R1-067)", async () => {
    const user = userEvent.setup();
    const bridge = makeMockBridge(makeBootstrap(), {
      setTheme: vi.fn().mockRejectedValue(
        new DesktopCommandError({
          code: "io_error",
          message: "config.json 写入被拒",
        }),
      ),
    });
    setDesktopBridgeForTests(bridge);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("quick-win-row")).toBeInTheDocument();
    });

    // 1. Theme toggle failure renders dismissible runtime error banner (REV-R1-062)
    await user.click(screen.getByRole("button", { name: "切换到亮色主题" }));
    await waitFor(() => {
      expect(screen.getByTestId("app-runtime-error")).toHaveTextContent(
        "config.json 写入被拒",
      );
    });
    await user.click(screen.getByTestId("btn-dismiss-runtime-error"));
    expect(screen.queryByTestId("app-runtime-error")).not.toBeInTheDocument();

    // 2. Keyboard Enter on quick-win-row opens InspectorDrawer (REV-R1-067)
    const quickWinRow = screen.getByTestId("quick-win-row");
    quickWinRow.focus();
    await user.keyboard("{Enter}");
    await waitFor(() => {
      expect(screen.getByTestId("inspector-drawer")).toBeInTheDocument();
    });

    // 3. Open BatchCleanModal while InspectorDrawer is open -> single Escape closes ONLY modal, drawer stays open (REV-R1-063)
    await user.click(screen.getByTestId("batch-chk-8f3a12c09d4e5510"));
    await user.click(await screen.findByTestId("btn-batch-open-dryrun"));
    await waitFor(() => {
      expect(screen.getByTestId("batch-clean-modal")).toBeInTheDocument();
    });

    await user.keyboard("{Escape}");
    await waitFor(() => {
      expect(screen.queryByTestId("batch-clean-modal")).not.toBeInTheDocument();
    });
    expect(screen.getByTestId("inspector-drawer")).toBeInTheDocument();

    // Second Escape now closes InspectorDrawer
    await user.keyboard("{Escape}");
    await waitFor(() => {
      expect(screen.queryByTestId("inspector-drawer")).not.toBeInTheDocument();
    });
  });

  it("navigates from Home tools menu '按软件处理' shortcut into Explorer Software Aggregation mode with drawer & batch clean integration (E1.6)", async () => {
    const user = userEvent.setup();
    const preview = createPreviewBridge();
    setDesktopBridgeForTests(preview);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("btn-home-tools-menu")).toBeInTheDocument();
    });

    // 1. Open HomePage tools menu -> click "按软件处理" -> opens Explorer directly in "按软件聚合" mode
    await user.click(screen.getByTestId("btn-home-tools-menu"));
    await user.click(screen.getByTestId("btn-goal-large-software"));
    await waitFor(() => {
      expect(screen.getByTestId("software-aggregation-view")).toBeInTheDocument();
      expect(screen.getByTestId("btn-mode-software")).toHaveAttribute(
        "aria-pressed",
        "true",
      );
      expect(screen.getByTestId("software-group-row-win32:wechat")).toBeInTheDocument();
    });

    // 2. Expand WeChat -> verify nested anti-double-count annotation & check 🟢 cache entry -> BatchCleanBar appears
    await user.click(screen.getByTestId("software-group-row-win32:wechat"));
    await waitFor(() => {
      expect(
        screen.getByTestId("nested-sibling-hint-3c1122aa44bb5502"),
      ).toHaveTextContent("已含于上级目录，总计不重复计入");
    });

    await user.click(screen.getByTestId("software-batch-chk-3c1122aa44bb5502"));
    await waitFor(() => {
      expect(screen.getByTestId("batch-clean-bar")).toHaveTextContent("已勾选 1 个");
    });

    // 3. Click WeChat Files action button -> opens global right-side InspectorDrawer
    await user.click(
      screen.getByTestId("btn-inspect-software-entry-3c1122aa44bb5501"),
    );
    await waitFor(() => {
      expect(screen.getByTestId("inspector-drawer")).toBeInTheDocument();
    });
  });

  it("automatically triggers a silent MFT rescan after an elevated command succeeds while Helper is connected", async () => {
    const user = userEvent.setup();
    const connectedHelper = {
      backend_kind: "on_demand_helper" as const,
      state: "connected" as const,
      helper_pid: 7788,
      is_elevated: true,
      pipe_name: "\\\\.\\pipe\\DiskPulseHelper",
      uptime_ms: 20_000,
      idle_timeout_ms: 900_000,
      remaining_idle_ms: 880_000,
      last_error: null,
    };

    const inspectMock = vi.fn().mockImplementation(async (req) => ({
      volume: req.volume,
      path_hash: req.path_hash ?? "8f3a12c09d4e5510",
      name: "FileRepository",
      full_path: req.full_path,
      is_dir: true,
      allocated_bytes: 2.7 * GIB,
      logical_bytes: 2.7 * GIB,
      delta_bytes: null,
      risk_state: "command" as const,
      identity: "Windows 驱动程序存储区 (DriverStore)",
      category: "system" as const,
      origin_kind: "yaml_rule",
      rule_id: "win_driver_store",
      explain_summary: "旧驱动包可按 pnputil 清理",
      explain_impact: "不影响当前设备驱动",
      is_protected_delete: false,
      delete_block_reason: null,
      is_protected_junction: false,
      junction_block_reason: null,
      is_reparse_point: false,
      is_cloud_placeholder: false,
      actions: [
        {
          action_id: "action-0-cmd-pnputil_delete_old_drivers",
          kind: "command" as const,
          label: "使用 pnputil 安全清理过期旧驱动包",
          requires_elevation: true,
          template_id: "pnputil_delete_old_drivers",
          template_params: { oem_inf_names: "oem12.inf" },
          guide: null,
          default_target_path: null,
          env_var: null,
          default_subdir: null,
        },
      ],
      companion_env_redirect: null,
      available_target_drives: [],
      default_quarantine_policy: "auto" as const,
    }));

    const previewMock = vi.fn().mockResolvedValue({
      can_execute: true,
      blocked_code: null,
      blocked_reason: null,
      action_kind: "command",
      requires_elevation: true,
      locking_processes: [],
      preview_commands: ["pnputil.exe /delete-driver oem12.inf"],
      reversibility: "官方驱动存储清理接口",
      honest_space_label: "按官方受控接口精准清理",
      immediate_reclaim_bytes: 0,
      staged_pending_bytes: 0,
      quarantine_location_mode: null,
      quarantine_destination: null,
      retention_days: null,
      warnings: [],
      companion_env_preview: null,
    });

    const executeMock = vi.fn().mockResolvedValue({
      success: true,
      action_kind: "command",
      summary: "过期旧驱动清理 (pnputil)完成（共 1 步），C: 可用空间净增约 1.8 GB",
      steps: [{ label: "Delete driver package oem12.inf", status: "ok", detail: "exit=0" }],
      immediate_reclaim_bytes: Math.round(1.8 * GIB),
      staged_pending_bytes: 0,
      quarantine_location_mode: null,
      quarantine_item_id: null,
      junction_entry_id: null,
      companion_env_applied: false,
      companion_env_summary: null,
      warnings: [],
      helper_status: connectedHelper,
    });

    const bridge = makeMockBridge(makeBootstrap(), {
      inspectRemediationTarget: inspectMock,
      previewRemediationAction: previewMock,
      executeRemediationAction: executeMock,
    });
    setDesktopBridgeForTests(bridge);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("quick-win-row")).toBeInTheDocument();
    });

    await user.click(screen.getByTestId("quick-win-row"));
    await waitFor(() => {
      expect(screen.getByTestId("btn-execute-action")).toBeEnabled();
    });

    await user.click(screen.getByTestId("btn-execute-action"));

    await waitFor(() => {
      expect(bridge.scanVolume).toHaveBeenCalledWith(
        expect.objectContaining({
          volume: "C:",
          prefer_mft: true,
        }),
      );
    });
  });

  it("immediately refreshes overview and triggers silent MFT rescan after batch clean when Helper is connected", async () => {
    const user = userEvent.setup();
    const connectedHelper = {
      backend_kind: "on_demand_helper" as const,
      state: "connected" as const,
      helper_pid: 8899,
      is_elevated: true,
      pipe_name: "\\\\.\\pipe\\DiskPulseHelper",
      uptime_ms: 10_000,
      idle_timeout_ms: 900_000,
      remaining_idle_ms: 890_000,
      last_error: null,
    };

    const boot = {
      ...makeBootstrap(),
      helper_status: connectedHelper,
    };
    const bridge = makeMockBridge(boot);
    setDesktopBridgeForTests(bridge);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("batch-chk-8f3a12c09d4e5510")).toBeInTheDocument();
    });

    const initialOverviewCalls = vi.mocked(bridge.getHomeOverview).mock.calls.length;

    await user.click(screen.getByTestId("batch-chk-8f3a12c09d4e5510"));
    await user.click(screen.getByTestId("btn-batch-open-dryrun"));
    await waitFor(() => {
      expect(screen.getByTestId("btn-batch-confirm")).toBeEnabled();
    });
    await user.click(screen.getByTestId("btn-batch-confirm"));

    await waitFor(() => {
      expect(vi.mocked(bridge.getHomeOverview).mock.calls.length).toBeGreaterThan(
        initialOverviewCalls,
      );
      expect(bridge.scanVolume).toHaveBeenCalledWith(
        expect.objectContaining({
          volume: "C:",
          prefer_mft: true,
        }),
      );
    });
  });

  it("deduplicates scan controls across TopBar split button, LedgerCard, and unscanned Home empty state", async () => {
    const user = userEvent.setup();
    let scanned = false;

    const scannedOverview = makeOverview("C:");
    const unscannedOverview: HomeOverviewDto = {
      ...scannedOverview,
      summary: null,
      quick_wins: [],
      top_growth: [],
      reclaimable_estimate_bytes: 0,
      unknown_heavyweights_bytes: 0,
      unknown_heavyweights_count: 0,
    };

    const getHomeOverviewMock = vi.fn().mockImplementation(async () =>
      scanned ? scannedOverview : unscannedOverview,
    );
    const scanVolumeMock = vi.fn().mockImplementation(async (params) => {
      scanned = true;
      return {
        summary: {
          ...scannedOverview.summary!,
          scan_mode: params.prefer_mft ? "mft_raw" : "walk_fallback",
        },
        tree_stats: {
          file_allocated: 316 * GIB,
          total_logical_bytes: 320 * GIB,
          meta_file_bytes: 2 * GIB,
          total_files: 650_000,
          total_dirs: 52_000,
          total_nodes: 702_000,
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
        fallback_reason: params.prefer_mft
          ? null
          : "用户选择普通权限降级扫描",
        saved_snapshot: null,
        classification_counts: {
          safe: 1,
          command: 0,
          migrate: 0,
          forbidden: 0,
          yaml_match_count: 1,
          fingerprint_match_count: 0,
          orphan_match_count: 0,
        },
        helper_status: makeBootstrap().helper_status,
      } satisfies ScanSessionDto;
    });

    const bridge = makeMockBridge(makeBootstrap(), {
      getHomeOverview: getHomeOverviewMock,
      scanVolume: scanVolumeMock,
    });
    setDesktopBridgeForTests(bridge);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("home-unscanned-empty")).toBeInTheDocument();
    });

    // Unscanned state: TopBar scan button stays secondary while empty state holds the single primary CTA,
    // and LedgerCard no longer renders duplicate scan buttons.
    expect(screen.getByTestId("topbar-scan-split")).toHaveClass("is-secondary");
    expect(screen.getByTestId("home-empty-scan-mft")).toHaveClass("btn-primary");
    expect(screen.getByTestId("ledger-card")).not.toHaveTextContent(
      "极速扫描（按需提权）",
    );

    // TopBar split button exposes fallback scan via dropdown menu and closes cleanly on Escape
    await user.click(screen.getByTestId("topbar-btn-scan-menu"));
    expect(screen.getByTestId("topbar-scan-menu")).toBeInTheDocument();
    await user.keyboard("{Escape}");
    expect(screen.queryByTestId("topbar-scan-menu")).not.toBeInTheDocument();

    await user.click(screen.getByTestId("topbar-btn-scan-menu"));
    await user.click(screen.getByTestId("topbar-menu-scan-fallback"));

    await waitFor(() => {
      expect(scanVolumeMock).toHaveBeenCalledWith(
        expect.objectContaining({
          volume: "C:",
          prefer_mft: false,
        }),
      );
    });

    // Once scanned, empty state disappears and TopBar regains primary emphasis
    await waitFor(() => {
      expect(screen.getByTestId("topbar-scan-split")).toHaveClass("is-primary");
    });
  });

  it("initializes clean mode from multi-drive vs single-drive bootstrap preferences and persists user toggle (E2.1)", async () => {
    const user = userEvent.setup();
    const multiBoot = makeBootstrap();
    const multiBridge = makeMockBridge(multiBoot);
    setDesktopBridgeForTests(multiBridge);

    const { unmount } = render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("quick-win-row")).toBeInTheDocument();
    });

    // Open InspectorDrawer on a 🟢 safe item: multi-drive smart default must select "quarantine"
    await user.click(screen.getByTestId("quick-win-row"));
    await waitFor(() => {
      expect(screen.getByTestId("drawer-clean-mode-quarantine")).toHaveAttribute(
        "aria-checked",
        "true",
      );
    });
    expect(screen.getByTestId("drawer-clean-mode-quarantine")).toHaveTextContent(
      "推荐 · 7 天可恢复",
    );

    // E3.1: Switching to direct_delete in drawer is session-only and MUST NOT silently overwrite global prefs
    await user.click(screen.getByTestId("drawer-clean-mode-direct"));
    expect(screen.getByTestId("drawer-clean-mode-direct")).toHaveAttribute(
      "aria-checked",
      "true",
    );
    expect(multiBridge.updateUserPreferences).not.toHaveBeenCalled();
    expect(
      screen.getByTestId("drawer-clean-mode-scope-hint"),
    ).toHaveTextContent("当前切换仅本次生效");

    // Only explicit click on "设为全局默认" persists via updateUserPreferences
    await user.click(screen.getByTestId("btn-promote-clean-mode-default"));
    await waitFor(() => {
      expect(multiBridge.updateUserPreferences).toHaveBeenCalledWith({
        volume: "C:",
        default_clean_mode: "direct_delete",
      });
    });

    unmount();

    // Single-drive machine bootstrap -> smart default must select "direct_delete"
    const singleBoot = makeBootstrap({
      volumes: [multiBoot.volumes[0]!],
      preferences: {
        ...multiBoot.preferences,
        default_clean_mode: null,
        effective_default_clean_mode: "direct_delete",
        has_cross_drive_quarantine_target: false,
      },
    });
    const singleBridge = makeMockBridge(singleBoot);
    setDesktopBridgeForTests(singleBridge);

    render(<App />);
    await waitFor(() => {
      expect(screen.getByTestId("quick-win-row")).toBeInTheDocument();
    });
    await user.click(screen.getByTestId("quick-win-row"));
    await waitFor(() => {
      expect(screen.getByTestId("drawer-clean-mode-direct")).toHaveAttribute(
        "aria-checked",
        "true",
      );
    });
    expect(screen.getByTestId("drawer-clean-mode-direct")).toHaveTextContent(
      "推荐 · 不经隔离区",
    );
  });

  it("renders cold-start read-only snapshot preview without allowing direct deletion and triggers auto-baseline scan (E2.1)", async () => {
    const user = userEvent.setup();
    const baseOverview = makeOverview("C:");
    const latestSnap: SnapshotMeta = {
      id: "snap-c-2",
      volume: "C:",
      created_at: 1_765_080_000_000,
      trigger_type: "auto_scan",
      label: "自动基线 (2025-12-07 12:00)",
      total_used: 332 * GIB,
      file_allocated: 316 * GIB,
      ghost_bytes: 16 * GIB,
      is_pinned: false,
    };

    const previewOverview: HomeOverviewDto = {
      ...baseOverview,
      summary: null,
      tree_stats: null,
      quick_wins: [],
      unknown_heavyweights_count: 0,
      unknown_heavyweights_bytes: 0,
      reclaimable_estimate_bytes: 0,
      snapshots: [latestSnap, baseOverview.snapshots[0]!],
      active_base_snapshot_id: baseOverview.snapshots[0]!.id,
      is_snapshot_preview: true,
      preview_snapshot: latestSnap,
      preview_top_dirs: [
        {
          path_hash: "1000000000000010",
          name: "Users",
          full_path: "C:\\Users",
          allocated_bytes: 164 * GIB,
          file_count: 392_410,
          is_dir: true,
        },
        {
          path_hash: "1000000000000020",
          name: "Windows",
          full_path: "C:\\Windows",
          allocated_bytes: 62 * GIB,
          file_count: 286_900,
          is_dir: true,
        },
      ],
    };

    let scanned = false;
    const scanVolumeMock = vi.fn().mockImplementation(async () => {
      scanned = true;
      return {
        summary: baseOverview.summary!,
        tree_stats: {
          file_allocated: 316 * GIB,
          total_logical_bytes: 320 * GIB,
          meta_file_bytes: 2 * GIB,
          total_files: 650_000,
          total_dirs: 52_000,
          total_nodes: 702_000,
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
        fallback_reason: null,
        saved_snapshot: null,
        pruned_auto_snapshot_count: 0,
        classification_counts: {
          safe: 1,
          command: 0,
          migrate: 0,
          forbidden: 0,
          yaml_match_count: 1,
          fingerprint_match_count: 0,
          orphan_match_count: 0,
        },
        helper_status: makeBootstrap().helper_status,
      } satisfies ScanSessionDto;
    });

    const bridge = makeMockBridge(makeBootstrap(), {
      getHomeOverview: vi
        .fn()
        .mockImplementation(async () =>
          scanned ? baseOverview : previewOverview,
        ),
      scanVolume: scanVolumeMock,
    });
    setDesktopBridgeForTests(bridge);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("snapshot-preview-banner")).toBeInTheDocument();
    });

    expect(screen.getByTestId("snapshot-preview-banner")).toHaveTextContent(
      "上次扫描快照预览",
    );
    expect(screen.getByTestId("ledger-preview-badge")).toHaveTextContent(
      "历史快照预览 · 只读",
    );
    expect(screen.getByTestId("snapshot-preview-trend")).toBeInTheDocument();
    expect(
      screen.getByTestId("snapshot-preview-growth-section"),
    ).toBeInTheDocument();
    expect(screen.getAllByTestId("snapshot-preview-dir-row")).toHaveLength(2);
    // Batch clean / destructive controls must NOT be offered in read-only snapshot preview
    expect(
      screen.queryByTestId("btn-select-all-safe"),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByTestId("btn-home-quick-batch-clean"),
    ).not.toBeInTheDocument();

    // Clicking a preview directory shows explicit read-only warning and NEVER opens InspectorDrawer
    await user.click(screen.getAllByTestId("snapshot-preview-dir-row")[0]!);
    expect(
      screen.getByTestId("snapshot-preview-readonly-notice"),
    ).toHaveTextContent(
      "当前为历史快照只读视图，请先执行扫描确认最新文件状态后再治理",
    );
    expect(bridge.inspectRemediationTarget).not.toHaveBeenCalled();

    // Clicking the primary CTA triggers scanVolume with apply_auto_baseline: true
    await user.click(screen.getByTestId("btn-preview-scan-now"));
    await waitFor(() => {
      expect(scanVolumeMock).toHaveBeenCalledWith(
        expect.objectContaining({
          volume: "C:",
          prefer_mft: true,
          auto_save_snapshot: false,
          apply_auto_baseline: true,
        }),
      );
    });

    // Once live scan finishes, preview banner disappears and live quick wins render
    await waitFor(() => {
      expect(
        screen.queryByTestId("snapshot-preview-banner"),
      ).not.toBeInTheDocument();
      expect(screen.getByTestId("quick-win-row")).toBeInTheDocument();
    });
  });

  it("streams live scan progress events and cancels volume scan while preserving previous overview", async () => {
    const user = userEvent.setup();
    let progressHandler: ((evt: OperationProgressEventDto) => void) | null = null;
    let rejectScan: ((err: unknown) => void) | null = null;
    let capturedTaskId = "";

    const cancelMock = vi.fn().mockResolvedValue(true);
    const scanVolumeMock = vi
      .fn()
      .mockImplementation((params: ScanVolumeParams) => {
        capturedTaskId = params.task_id ?? "";
        return new Promise<ScanSessionDto>((_resolve, reject) => {
          rejectScan = reject;
        });
      });

    const bridge = makeMockBridge(makeBootstrap(), {
      scanVolume: scanVolumeMock,
      subscribeOperationProgress: vi.fn().mockImplementation(async (cb) => {
        progressHandler = cb;
        return () => {
          progressHandler = null;
        };
      }),
      cancelOperation: cancelMock,
    });
    setDesktopBridgeForTests(bridge);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("quick-win-row")).toBeInTheDocument();
    });

    // Trigger a fresh MFT scan from TopBar
    await user.click(screen.getByTestId("topbar-btn-scan-mft"));

    await waitFor(() => {
      expect(screen.getByTestId("scan-progress-banner")).toBeInTheDocument();
      expect(capturedTaskId).not.toBe("");
    });

    // Stream reading_mft progress event
    act(() => {
      progressHandler?.({
        task_id: capturedTaskId,
        operation_kind: "scan_volume",
        target_label: "C:\\",
        phase: "reading_mft",
        phase_label: "正在读取 C: NTFS $MFT 索引",
        files_done: 120_000,
        files_total: 400_000,
        bytes_done: 100 * GIB,
        bytes_total: 320 * GIB,
        percent: 30,
        cancellable: true,
        current_item: "C:\\",
        elapsed_ms: 420,
      });
    });

    expect(screen.getByTestId("scan-progress-label")).toHaveTextContent(
      "正在读取 C: NTFS $MFT 索引",
    );

    // Click cancel scan -> calls cancelOperation with matching task_id
    await user.click(screen.getByTestId("btn-cancel-scan"));
    expect(cancelMock).toHaveBeenCalledWith(capturedTaskId);

    // Simulate backend returning operation_cancelled
    act(() => {
      rejectScan?.(
        new DesktopCommandError({
          code: "operation_cancelled",
          message: "卷扫描已取消",
        }),
      );
    });

    await waitFor(() => {
      expect(
        screen.queryByTestId("scan-progress-banner"),
      ).not.toBeInTheDocument();
      const callout = screen.getByTestId("scan-error-callout");
      expect(callout).toHaveClass("warn");
      expect(callout).toHaveTextContent("已取消扫描：");
    });

    // Prior scanned overview remains intact after cancelled rescan
    expect(screen.getByTestId("quick-win-row")).toBeInTheDocument();
  });

  it("shows global-scope SideRail hint in governance/settings and returns to Home when clicking a drive (E2.6)", async () => {
    const user = userEvent.setup();
    const getHomeOverviewMock = vi
      .fn()
      .mockImplementation(async (volume: string) => makeOverview(volume));
    const bridge = makeMockBridge(makeBootstrap(), {
      getHomeOverview: getHomeOverviewMock,
    });
    setDesktopBridgeForTests(bridge);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("topbar-btn-scan-mft")).toBeInTheDocument();
    });

    // Clean consumer-facing copy on TopBar & StatusBar
    const scanBtn = screen.getByTestId("topbar-btn-scan-mft");
    expect(scanBtn).toHaveTextContent("极速扫描");
    expect(scanBtn).toHaveAttribute(
      "title",
      expect.stringContaining("快速扫描全盘"),
    );
    const helperPill = screen.getByTestId("helper-status-pill");
    expect(helperPill).toHaveTextContent("普通权限运行");
    expect(helperPill).toHaveAttribute(
      "title",
      expect.stringContaining("普通用户权限运行"),
    );

    // Navigate to Governance -> SideRail drives dim in global scope and return to Home on click
    await user.click(screen.getByRole("button", { name: /安全箱与记录/ }));
    await waitFor(() => {
      expect(screen.getByTestId("governance-page")).toBeInTheDocument();
    });
    expect(screen.getByTestId("gov-global-scope-badge")).toHaveTextContent(
      "涵盖全部磁盘",
    );
    expect(screen.getByTestId("rail-drives-section")).toHaveClass(
      "is-global-context",
    );
    expect(screen.getByTestId("drive-option-C:")).toHaveClass("is-dimmed");

    // Clicking D: from Governance switches volume to D: AND jumps back to Home workbench
    await user.click(screen.getByTestId("drive-option-D:"));
    await waitFor(() => {
      expect(screen.getByTestId("home-workbench")).toBeInTheDocument();
      expect(getHomeOverviewMock).toHaveBeenCalledWith("D:", null);
    });
    expect(screen.getByTestId("rail-drives-section")).not.toHaveClass(
      "is-global-context",
    );

    // Navigate to Settings -> clicking currently selected D: still jumps straight back to Home
    await user.click(screen.getByTestId("nav-settings"));
    await waitFor(() => {
      expect(screen.getByTestId("settings-page")).toBeInTheDocument();
    });
    expect(screen.getByTestId("rail-drives-section")).toHaveClass(
      "is-global-context",
    );
    expect(screen.getByTestId("rail-drives-section")).toHaveAttribute(
      "title",
      expect.stringContaining("点击盘符切回工作台查看"),
    );
    await user.click(screen.getByTestId("drive-option-D:"));
    await waitFor(() => {
      expect(screen.getByTestId("home-workbench")).toBeInTheDocument();
    });
  });
});
