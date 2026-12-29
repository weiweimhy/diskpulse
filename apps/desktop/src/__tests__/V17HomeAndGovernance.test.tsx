import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { GovernancePage } from "../pages/GovernancePage";
import { HomePage } from "../pages/HomePage";
import {
  DesktopCommandError,
  setDesktopBridgeForTests,
  type DesktopBridge,
} from "../services/bridge";
import { createPreviewBridge } from "../services/previewBridge";
import type {
  AppBootstrapDto,
  AuditActionType,
  HomeOverviewDto,
  VolumeDriveInfo,
} from "../types/ipc";

const GIB = 1024 * 1024 * 1024;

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
    app_version: "1.7.0-test",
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

function makeScannedOverview(): HomeOverviewDto {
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
      file_allocated: Math.round(390 * GIB),
      ghost_bytes: Math.round(10 * GIB),
      meta_file_bytes: Math.round(2 * GIB),
      total_files: 120_000,
      total_dirs: 12_000,
      scanned_at: 1_765_000_000_000,
      scan_duration_ms: 1_500,
      ghost_breakdown: {
        vss_bytes: Math.round(6 * GIB),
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
    quick_wins: [],
    unknown_heavyweights_count: 0,
    unknown_heavyweights_bytes: 0,
    reclaimable_estimate_bytes: 0,
    is_snapshot_preview: false,
    preview_snapshot: null,
    preview_top_dirs: [],
    ignored_count_on_volume: 0,
    recycle_bin: null,
    stale_downloads_hint: null,
  };
}

afterEach(() => {
  cleanup();
  setDesktopBridgeForTests(null);
  vi.restoreAllMocks();
});

describe("E5.6b HomePage V1.7 Native Relocation Shortcuts & GovernancePage Evolution", () => {
  it("groups V1.7 native relocation actions inside HomePage tools menu and surfaces contextual cue in Migrate tab", async () => {
    const user = userEvent.setup();
    const drives = [makeDrive("C:", 500, 100, true), makeDrive("D:", 1000, 600)];
    const onOpenGovernanceRelocation = vi.fn();
    const onOpenNativeRelocationPlan = vi.fn();

    render(
      <HomePage
        bootstrap={makeBootstrap(drives)}
        selectedVolume="C:"
        activeDrive={drives[0]!}
        overview={makeScannedOverview()}
        loadingOverview={false}
        scanning={false}
        scanError={null}
        onDismissScanError={vi.fn()}
        onScanMft={vi.fn()}
        onScanFallback={vi.fn()}
        onOpenExplorerDiff={vi.fn()}
        onOpenGovernanceRelocation={onOpenGovernanceRelocation}
        onOpenNativeRelocationPlan={onOpenNativeRelocationPlan}
        snapshotCreateOpen={false}
        onToggleSnapshotCreateOpen={vi.fn()}
        snapshotBusy={false}
        snapshotError={null}
        onSelectBaseSnapshot={vi.fn()}
        onCreateSnapshot={vi.fn().mockResolvedValue(undefined)}
        onRenameSnapshot={vi.fn().mockResolvedValue(undefined)}
        onTogglePinSnapshot={vi.fn().mockResolvedValue(undefined)}
        onDeleteSnapshot={vi.fn().mockResolvedValue(undefined)}
      />,
    );

    expect(screen.getByTestId("btn-home-tools-menu")).toBeInTheDocument();
    expect(screen.queryByTestId("home-migrate-relocation-hint")).toBeNull();

    await user.click(screen.getByTestId("btn-home-tools-menu"));
    await user.click(screen.getByTestId("btn-goal-native-relocation"));
    expect(onOpenGovernanceRelocation).toHaveBeenCalledWith("config");

    await user.click(screen.getByTestId("btn-home-tools-menu"));
    await user.click(screen.getByTestId("btn-home-v17-onedrive"));
    expect(onOpenNativeRelocationPlan).toHaveBeenCalledWith(
      expect.objectContaining({
        recipe_kind: "onedrive_dehydrate",
        volume: "C:",
      }),
    );

    await user.click(screen.getByTestId("btn-home-tools-menu"));
    await user.click(screen.getByTestId("btn-home-v17-known-folder"));
    expect(onOpenNativeRelocationPlan).toHaveBeenCalledWith(
      expect.objectContaining({
        recipe_kind: "known_folder_redirect",
        volume: "C:",
        options: { folder_id: "downloads" },
      }),
    );

    await user.click(screen.getByTestId("btn-home-tools-menu"));
    await user.click(screen.getByTestId("btn-home-v17-config-relocate"));
    expect(onOpenGovernanceRelocation).toHaveBeenCalledTimes(2);

    await user.click(screen.getByTestId("btn-home-tools-menu"));
    await user.click(screen.getByTestId("btn-home-v17-im-archive"));
    expect(onOpenNativeRelocationPlan).toHaveBeenCalledWith(
      expect.objectContaining({
        recipe_kind: "im_cold_media_archive",
        volume: "C:",
      }),
    );

    // Switching to "建议搬家" tab surfaces the lightweight contextual relocation hint
    await user.click(screen.getByTestId("tab-slimming-migrate"));
    expect(
      screen.getByTestId("home-migrate-relocation-hint"),
    ).toBeInTheDocument();
    await user.click(screen.getByTestId("btn-migrate-open-relocation"));
    expect(onOpenGovernanceRelocation).toHaveBeenCalledTimes(3);
  });

  it("keeps 5-tab structure in GovernancePage and supports all 3 native relocation sub-views (config, known folders + rollback, IM exact restore)", async () => {
    const user = userEvent.setup();
    const baseBridge = createPreviewBridge();
    const rollbackSpy = vi.fn(baseBridge.rollbackRelocation!);
    const restoreImSpy = vi.fn(baseBridge.restoreImArchiveBatch!);
    const onOpenPlanLaunch = vi.fn();

    const bridge: DesktopBridge = {
      ...baseBridge,
      rollbackRelocation: rollbackSpy,
      restoreImArchiveBatch: restoreImSpy,
    };
    setDesktopBridgeForTests(bridge);

    render(
      <GovernancePage
        selectedVolume="C:"
        volumes={[makeDrive("C:", 500, 100, true), makeDrive("D:", 1000, 600)]}
        quarantinePolicy="auto"
        onChangeQuarantinePolicy={vi.fn()}
        initialTab="env"
        onOpenPlanLaunch={onOpenPlanLaunch}
      />,
    );

    // 1. Strictly 5 unified top-level Governance KPI tabs (no duplicate second tab row)
    const topTabList = screen.getByRole("tablist", {
      name: "安全箱与记录分类",
    });
    expect(within(topTabList).getAllByRole("tab")).toHaveLength(5);
    expect(screen.getByTestId("kpi-env")).toHaveTextContent("迁移与默认位置");

    // 2. Sub-view 1: Config adapters strip + env redirect table
    await screen.findByTestId("gov-config-adapters-strip");
    expect(screen.getByTestId("env-redirect-table")).toBeInTheDocument();
    await user.click(screen.getByTestId("btn-launch-config-adapter-npm"));
    expect(onOpenPlanLaunch).toHaveBeenCalledWith(
      expect.objectContaining({
        recipe_kind: "config_aware_relocate",
        options: expect.objectContaining({ adapter_id: "cfg:npm" }),
      }),
    );

    // 3. Sub-view 2: Known Folders (KFM block -> switch to OneDrive dehydrate) + Relocation Ledger Rollback
    await user.click(screen.getByTestId("relocation-subtab-known-folders"));
    await screen.findByTestId("relocation-subpanel-known-folders");
    expect(screen.getByTestId("known-folders-table")).toBeInTheDocument();
    expect(screen.getByTestId("kf-kfm-badge-documents")).toHaveTextContent(
      "OneDrive KFM 托管阻断",
    );

    await user.click(screen.getByTestId("btn-kf-switch-onedrive-documents"));
    expect(onOpenPlanLaunch).toHaveBeenCalledWith(
      expect.objectContaining({
        recipe_kind: "onedrive_dehydrate",
      }),
    );

    expect(screen.getByTestId("relocation-ledger-table")).toBeInTheDocument();
    expect(
      screen.getByTestId("reloc-backup-reloc-prev-cfg-npm"),
    ).toHaveTextContent("config_backups/reloc-prev-cfg-npm/.npmrc.bak");

    await user.click(screen.getByTestId("btn-reloc-rollback-reloc-prev-kf-videos"));
    const rollbackModal = await screen.findByTestId("reloc-rollback-modal");
    expect(
      within(rollbackModal).getByTestId("chk-reloc-move-back"),
    ).toBeChecked();
    await user.click(
      within(rollbackModal).getByTestId("btn-reloc-rollback-confirm"),
    );

    await waitFor(() => {
      expect(rollbackSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          record_id: "reloc-prev-kf-videos",
          move_data_back: true,
        }),
      );
    });
    expect(screen.getByTestId("gov-feedback")).toHaveTextContent(
      "已回滚原生迁移",
    );

    // 4. Sub-view 3: IM Cold Media Archive Index + Per-File Exact Restore
    await user.click(screen.getByTestId("relocation-subtab-im-archive"));
    await screen.findByTestId("relocation-subpanel-im-archive");
    expect(
      screen.getByTestId("im-batch-card-imarc-prev-wechat-001"),
    ).toBeInTheDocument();

    await user.click(
      screen.getByTestId("btn-im-toggle-entries-imarc-prev-wechat-001"),
    );
    const entriesTable = await screen.findByTestId(
      "im-entries-table-imarc-prev-wechat-001",
    );
    const firstFileCheckbox = within(entriesTable).getAllByRole("checkbox")[0]!;
    await user.click(firstFileCheckbox);

    await user.click(
      screen.getByTestId("btn-im-restore-selected-imarc-prev-wechat-001"),
    );
    const restoreModal = await screen.findByTestId("im-restore-confirm-modal");
    expect(
      within(restoreModal).getByTestId("chk-im-remove-archive-copy"),
    ).not.toBeChecked();
    await user.click(
      within(restoreModal).getByTestId("btn-im-restore-confirm"),
    );

    await waitFor(() => {
      expect(restoreImSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          batch_id: "imarc-prev-wechat-001",
          rel_paths: ["FileStorage\\Video\\2025-09\\demo_release.mp4"],
          remove_archive_copy_after_verify: false,
        }),
      );
    });
    expect(screen.getByTestId("gov-feedback")).toHaveTextContent(
      "精确恢复完成",
    );
  });

  it("surfaces privileged Junction badges, restore note, and elevation-cancelled feedback in Junction tab", async () => {
    const user = userEvent.setup();
    const baseBridge = createPreviewBridge();
    const restoreJunctionSpy = vi.fn(baseBridge.restoreJunctionEntry);
    const recoverJunctionSpy = vi.fn().mockRejectedValue(
      new DesktopCommandError({
        code: "elevation_cancelled",
        message: "用户取消了 UAC 提权确认",
      }),
    );

    const bridge: DesktopBridge = {
      ...baseBridge,
      listJunctionEntries: async () => {
        const base = await baseBridge.listJunctionEntries();
        return {
          ...base,
          interrupted_tasks: [
            {
              entry: {
                id: "j-priv-int-1",
                source_path: "C:\\Program Files\\VendorApp\\Data",
                target_path: "D:\\AppRelocate\\VendorApp",
                size_bytes: 2 * GIB,
                state: "verified",
                sha256_root: "abcdef1234567890",
                created_at: Date.now() - 60_000,
                updated_at: Date.now() - 30_000,
              },
              disk_state: {
                source_exists: true,
                source_is_junction: false,
                source_junction_target: null,
                backup_exists: false,
                target_exists: false,
                staging_exists: true,
              },
              can_resume: true,
              can_rollback: true,
              recommended_action: "resume",
              reason: "校验完成，等待提权助手切换。",
            },
          ],
        };
      },
      recoverInterruptedJunction: recoverJunctionSpy,
      restoreJunctionEntry: restoreJunctionSpy,
    };
    setDesktopBridgeForTests(bridge);

    render(
      <GovernancePage
        selectedVolume="C:"
        volumes={[makeDrive("C:", 500, 100, true), makeDrive("D:", 1000, 600)]}
        quarantinePolicy="auto"
        onChangeQuarantinePolicy={vi.fn()}
        initialTab="junction"
      />,
    );

    await screen.findByTestId("junction-row-j-prev-priv-1");
    expect(
      screen.getByTestId("junction-privileged-badge-j-prev-priv-1"),
    ).toHaveTextContent("白名单提权");
    expect(
      screen.getByTestId("junction-privileged-badge-j-priv-int-1"),
    ).toHaveTextContent("白名单提权恢复");

    // Privileged interrupted recovery cancelled by UAC shows clear warning
    await user.click(screen.getByTestId("btn-j-resume-j-priv-int-1"));
    await waitFor(() => {
      expect(recoverJunctionSpy).toHaveBeenCalledWith("j-priv-int-1", "resume");
    });
    expect(screen.getByTestId("gov-feedback")).toHaveTextContent(
      "取消了管理员提权确认",
    );

    // Privileged active Junction one-click migrate-back shows ExecuteJunctionAction note
    await user.click(screen.getByTestId("btn-j-restore-j-prev-priv-1"));
    const modal = await screen.findByTestId("junction-restore-modal");
    expect(
      within(modal).getByTestId("junction-privileged-restore-note"),
    ).toHaveTextContent("ExecuteJunctionAction");

    await user.click(within(modal).getByTestId("btn-j-restore-confirm"));
    await waitFor(() => {
      expect(restoreJunctionSpy).toHaveBeenCalledWith("j-prev-priv-1");
    });
  });

  it("renders all 8 V1.7 audit action Chinese labels in GovernancePage Audit tab filter and rows", async () => {
    const baseBridge = createPreviewBridge();
    const allEightV17Actions: Array<[AuditActionType, string]> = [
      ["onedrive_dehydrate", "OneDrive 官方脱水"],
      ["known_folder_redirect", "已知文件夹迁移"],
      ["config_relocate", "配置感知迁移改道"],
      ["im_cold_archive", "微信/QQ 冷媒体归档"],
      ["im_cold_restore", "微信/QQ 冷媒体恢复"],
      ["version_family_quarantine", "旧版本隔离清理"],
      ["msix_native_move", "MSIX 应用原生移动"],
      ["relocation_rollback", "原生迁移一键回滚"],
    ];

    const bridge: DesktopBridge = {
      ...baseBridge,
      listAuditLogs: async () => ({
        summary: {
          total_entries: allEightV17Actions.length,
          success_count: allEightV17Actions.length,
          failure_count: 0,
          total_reclaimed_bytes: 5 * GIB,
        },
        total_count: allEightV17Actions.length,
        filtered_count: allEightV17Actions.length,
        has_more: false,
        items: allEightV17Actions.map(([action_type, label], idx) => ({
          id: 900 + idx,
          created_at: 1_765_100_000_000 - idx * 1000,
          action_type,
          target: `C:\\Users\\Dev\\Target_${idx}`,
          detail: `测试 ${label}`,
          reclaimed: GIB,
          success: true,
        })),
      }),
    };
    setDesktopBridgeForTests(bridge);

    render(
      <GovernancePage
        selectedVolume="C:"
        volumes={[makeDrive("C:", 500, 100, true), makeDrive("D:", 1000, 600)]}
        quarantinePolicy="auto"
        onChangeQuarantinePolicy={vi.fn()}
        initialTab="audit"
      />,
    );

    await screen.findByTestId("audit-log-list");
    const filterSelect = screen.getByTestId("audit-action-filter");
    for (const [actionKey, expectedLabel] of allEightV17Actions) {
      expect(
        within(filterSelect).getByRole("option", { name: expectedLabel }),
      ).toHaveValue(actionKey);
    }

    for (let i = 0; i < allEightV17Actions.length; i++) {
      const [, expectedLabel] = allEightV17Actions[i]!;
      expect(screen.getByTestId(`audit-row-${900 + i}`)).toHaveTextContent(
        expectedLabel,
      );
    }
  });

  it("integrates HomePage V1.7 shortcuts with InspectorDrawer and GovernancePage in full App using previewBridge", async () => {
    const user = userEvent.setup();
    setDesktopBridgeForTests(createPreviewBridge());

    render(<App />);
    await screen.findByTestId("btn-home-tools-menu");

    // Opening tools menu and clicking Known Folder shortcut opens InspectorDrawer with known_folder_redirect ActionPlan
    await user.click(screen.getByTestId("btn-home-tools-menu"));
    await user.click(screen.getByTestId("btn-home-v17-known-folder"));
    const drawer = await screen.findByTestId("inspector-drawer");
    await waitFor(() => {
      expect(
        within(drawer).getByTestId("plan-known-folder-probe-card"),
      ).toBeInTheDocument();
      expect(
        within(drawer).getAllByText(/已知文件夹原生迁移/).length,
      ).toBeGreaterThan(0);
    });

    // Closing drawer and clicking Native Relocation entry jumps directly to GovernancePage env tab
    await user.click(within(drawer).getByLabelText("关闭处置抽屉"));
    await user.click(screen.getByTestId("btn-home-tools-menu"));
    await user.click(screen.getByTestId("btn-goal-native-relocation"));

    await waitFor(() => {
      expect(screen.getByTestId("governance-page")).toBeInTheDocument();
      expect(screen.getByTestId("kpi-env")).toHaveAttribute(
        "aria-selected",
        "true",
      );
      expect(
        screen.getByTestId("relocation-subtab-config"),
      ).toHaveAttribute("aria-selected", "true");
    });
  });
});
