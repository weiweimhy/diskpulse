import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { InspectorDrawer } from "../components/InspectorDrawer";
import { SoftwareUsageView } from "../components/SoftwareUsageView";
import { ExplorerPage } from "../pages/ExplorerPage";
import { setDesktopBridgeForTests, type DesktopBridge } from "../services/bridge";
import { createPreviewBridge } from "../services/previewBridge";
import type {
  ActionPlan,
  HomeOverviewDto,
  InspectorPlanLaunchRef,
  PlanReceipt,
  ScanUninstallResidueResponseDto,
  SoftwareAggregationResponse,
  UninstallSessionRecordDto,
} from "../types/ipc";

const MIB = 1024 * 1024;
const GIB = 1024 * 1024 * 1024;

afterEach(() => {
  cleanup();
  setDesktopBridgeForTests(null);
  vi.restoreAllMocks();
});

function makeOverviewFixture(): HomeOverviewDto {
  return {
    volume: "C:",
    drive_info: {
      volume: "C:",
      label: "Windows",
      filesystem: "NTFS",
      drive_type: "fixed",
      total_capacity: 500 * GIB,
      free_bytes: 180 * GIB,
      total_used: 320 * GIB,
      is_ntfs: true,
      is_system_drive: true,
    },
    summary: {
      volume: "C:",
      label: "Windows",
      filesystem: "NTFS",
      scan_mode: "mft_raw",
      total_capacity: 500 * GIB,
      free_bytes: 180 * GIB,
      total_used: 320 * GIB,
      file_allocated: 310 * GIB,
      ghost_bytes: 10 * GIB,
      meta_file_bytes: 1 * GIB,
      total_files: 4200,
      total_dirs: 600,
      scanned_at: 1_765_000_000_000,
      scan_duration_ms: 420,
      ghost_breakdown: {
        vss_bytes: 6 * GIB,
        vss_available: true,
        unaccounted_meta_bytes: 4 * GIB,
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
  };
}

function makeSoftwareFixture(): SoftwareAggregationResponse {
  return {
    volume: "C:",
    total_software_count: 2,
    aggregated_total_bytes: 12 * GIB,
    total_safe_bytes: 1 * GIB,
    total_command_bytes: 0,
    total_migrate_bytes: 0,
    unattributed_bytes: 298 * GIB,
    category_summaries: [
      {
        category: "dev",
        label: "开发工具",
        software_count: 1,
        total_bytes: 7 * GIB,
        safe_bytes: 1 * GIB,
        command_bytes: 0,
        migrate_bytes: 0,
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
    ],
    items: [
      {
        software_id: "win32:demo-ide",
        display_name: "Demo IDE",
        publisher: "Demo Publisher",
        category: "dev",
        is_installed: true,
        install_kind: "win32",
        total_bytes: 7 * GIB,
        ignored_bytes: 0,
        install_bytes: 6 * GIB,
        safe_bytes: 1 * GIB,
        command_bytes: 0,
        migrate_bytes: 0,
        forbidden_bytes: 0,
        unknown_bytes: 0,
        entry_count: 2,
        entries: [
          {
            path_hash: "aaaa000000000001",
            name: "Demo IDE",
            full_path: "C:\\Program Files\\Demo IDE",
            is_dir: true,
            allocated_bytes: 6 * GIB,
            effective_bytes: 6 * GIB,
            role: "install_body",
            risk_state: "unknown",
            identity: "Demo IDE 安装目录",
            origin_kind: "installed_software",
            action_labels: [],
            is_nested_under_sibling: false,
            is_ignored: false,
          },
          {
            path_hash: "aaaa000000000002",
            name: "Cache",
            full_path: "C:\\Users\\Developer\\AppData\\Local\\Demo IDE\\Cache",
            is_dir: true,
            allocated_bytes: 1 * GIB,
            effective_bytes: 1 * GIB,
            role: "cache_safe",
            risk_state: "safe",
            identity: "Demo IDE 缓存",
            origin_kind: "yaml_rule",
            action_labels: ["移入隔离区"],
            is_nested_under_sibling: false,
            is_ignored: false,
          },
        ],
      },
      {
        software_id: "sys:windows-core",
        display_name: "Windows Core",
        publisher: "Microsoft",
        category: "system",
        is_installed: true,
        install_kind: "system",
        total_bytes: 5 * GIB,
        ignored_bytes: 0,
        install_bytes: 0,
        safe_bytes: 0,
        command_bytes: 0,
        migrate_bytes: 0,
        forbidden_bytes: 5 * GIB,
        unknown_bytes: 0,
        entry_count: 1,
        entries: [
          {
            path_hash: "bbbb000000000001",
            name: "System32",
            full_path: "C:\\Windows\\System32",
            is_dir: true,
            allocated_bytes: 5 * GIB,
            effective_bytes: 5 * GIB,
            role: "protected",
            risk_state: "forbidden",
            identity: "Windows 系统核心",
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

describe("E6.7a V1.8 Workbench Phase 1: Uninstall Watch, Duplicate Discovery & Drawer Plans", () => {
  it("runs official uninstall watch modal (validated confirmation gate), still_installed hard block, residue scan, shared-vendor summary, and session dismiss", async () => {
    const user = userEvent.setup();
    const base = createPreviewBridge();
    const onOpenPlanLaunch = vi.fn();
    const onNotice = vi.fn();

    let scanCallCount = 0;
    const scanUninstallResidue = vi.fn(
      async (req: { session_id: string }): Promise<ScanUninstallResidueResponseDto> => {
        scanCallCount += 1;
        if (scanCallCount === 1) {
          const stillSession: UninstallSessionRecordDto = {
            session_id: req.session_id,
            software_id: "win32:demo-ide",
            display_name: "Demo IDE",
            publisher: "Demo Publisher",
            install_kind: "win32",
            registry_key: "demo-ide",
            package_family_name: null,
            launch_method: "validated_uninstaller",
            status: "still_installed",
            before_paths_json: "[]",
            before_total_bytes: Math.round(320 * MIB),
            residue_json: null,
            reclaimed_bytes: 0,
            created_at_ms: Date.now() - 10_000,
            updated_at_ms: Date.now(),
          };
          return {
            session: stillSession,
            status: "still_installed",
            verification: {
              is_uninstalled: false,
              still_present_match: { kind: "registry_key", value: "demo-ide" },
              checked_uninstall_count: 50,
              checked_appx_count: 10,
              reason: "检测到 Demo IDE 仍位于系统卸载注册表中，请确认卸载向导已完成退出。",
            },
            candidates: [],
            protected_shared_paths: [],
            blocked_paths: [],
            removed_by_uninstaller_paths: [],
            total_selectable_bytes: 0,
            default_selected_bytes: 0,
            summary: "软件尚未卸载完成，已阻断残留清理。",
          };
        }
        return base.scanUninstallResidue!(req);
      },
    );

    const beginUninstallWatch = vi.fn(base.beginUninstallWatch!);
    const dismissUninstallSession = vi.fn(base.dismissUninstallSession!);

    setDesktopBridgeForTests({
      ...base,
      getSoftwareIcons: vi.fn().mockResolvedValue({}),
      beginUninstallWatch,
      scanUninstallResidue,
      dismissUninstallSession,
    });

    render(
      <SoftwareUsageView
        volume="C:"
        data={makeSoftwareFixture()}
        loading={false}
        selectedCategory={null}
        query=""
        includeSystem={true}
        onResetFilters={vi.fn()}
        onOpenPlanLaunch={onOpenPlanLaunch}
        onNotice={onNotice}
      />,
    );

    // System components never show uninstall watch trigger
    expect(
      screen.queryByTestId("btn-software-uninstall-sys:windows-core"),
    ).not.toBeInTheDocument();

    // Open official uninstall watch modal for Win32 software
    await user.click(screen.getByTestId("btn-software-uninstall-win32:demo-ide"));
    expect(await screen.findByTestId("uninstall-watch-modal")).toBeInTheDocument();

    // Selecting validated_uninstaller requires explicit confirmation checkbox before submit
    await user.click(screen.getByTestId("radio-uninstall-validated"));
    const confirmBtn = screen.getByTestId("btn-confirm-uninstall-watch");
    expect(confirmBtn).toBeDisabled();

    await user.click(screen.getByTestId("chk-confirm-validated-uninstaller"));
    expect(confirmBtn).not.toBeDisabled();
    await user.click(confirmBtn);

    await waitFor(() => {
      expect(beginUninstallWatch).toHaveBeenCalledWith(
        expect.objectContaining({
          volume: "C:",
          software_id: "win32:demo-ide",
          launch_method: "validated_uninstaller",
          confirm_launch_official_uninstaller: true,
        }),
      );
    });

    // Active watch banner appears at the top of SoftwareUsageView
    const banner = await screen.findByTestId("uninstall-watch-banner");
    expect(banner).toBeInTheDocument();

    // 1st scan: software is still installed -> hard-blocked, never opens reclaim drawer
    const scanBtn = screen.getByTestId(/^btn-scan-uninstall-residue-/);
    await user.click(scanBtn);

    expect(
      await screen.findByTestId(/^uninstall-still-installed-/),
    ).toHaveTextContent("仍位于系统卸载注册表中");
    expect(onOpenPlanLaunch).not.toHaveBeenCalled();

    // 2nd scan: software confirmed uninstalled -> residue summary + shared vendor protection + opens drawer
    await user.click(screen.getByTestId(/^btn-scan-uninstall-residue-/));

    const summaryEl = await screen.findByTestId(/^uninstall-residue-summary-/);
    expect(summaryEl).toHaveTextContent("2 项可隔离残留");
    expect(summaryEl).toHaveTextContent("已自动保护 1 项同厂商共享目录");

    expect(onOpenPlanLaunch).toHaveBeenCalledWith(
      expect.objectContaining({
        recipe_kind: "uninstall_residue_reclaim",
        volume: "C:",
        software_id: "win32:demo-ide",
        options: expect.objectContaining({
          protected_shared_count: 1,
        }),
      }),
    );

    // Dismissing the session calls dismissUninstallSession and hides the banner
    await user.click(screen.getByTestId(/^btn-dismiss-uninstall-session-/));
    await waitFor(() => {
      expect(dismissUninstallSession).toHaveBeenCalledTimes(1);
      expect(
        screen.queryByTestId("uninstall-watch-banner"),
      ).not.toBeInTheDocument();
    });
  });

  it("renders ExplorerPage 6th mode 'duplicates' with hardlink-skipped counter, primary lock swap, retention policy switching, and DuplicateQuarantine launch", async () => {
    const user = userEvent.setup();
    const base = createPreviewBridge();
    const discoverDuplicateFiles = vi.fn(base.discoverDuplicateFiles!);
    const onOpenPlanLaunch = vi.fn();

    const bridge: DesktopBridge = {
      ...base,
      discoverDuplicateFiles,
    };
    setDesktopBridgeForTests(bridge);

    render(
      <ExplorerPage
        selectedVolume="C:"
        overview={makeOverviewFixture()}
        theme="dark"
        scanning={false}
        scanRevision={0}
        launchIntent={{ mode: "stock", nonce: 1 }}
        onScanMft={vi.fn()}
        onScanFallback={vi.fn()}
        onQuickSnapshot={vi.fn()}
        onOpenPlanLaunch={onOpenPlanLaunch}
      />,
    );

    // Switch to 6th mode: Duplicates
    await user.click(screen.getByTestId("btn-mode-duplicates"));
    expect(await screen.findByTestId("duplicates-view")).toBeInTheDocument();

    // Displays honest hardlink-skipped counter and 2 duplicate groups
    expect(
      await screen.findByTestId("duplicates-hardlink-skipped"),
    ).toHaveTextContent("已硬链接跳过 14 项");
    expect(screen.getByTestId("duplicates-total-groups")).toHaveTextContent("2");

    // Primary file is locked with badge & disabled checkbox (cannot be checked for quarantine)
    expect(screen.getByTestId("duplicate-primary-badge-9001")).toHaveTextContent(
      "主本已锁定",
    );
    expect(screen.getByTestId("duplicate-member-chk-9001")).toBeDisabled();
    expect(screen.getByTestId("duplicate-member-chk-9001")).not.toBeChecked();
    expect(screen.getByTestId("duplicate-member-chk-9002")).toBeChecked();

    // Swapping primary lock to node 9002 unlocks 9001 and automatically unchecks 9002
    await user.click(screen.getByTestId("btn-set-duplicate-primary-9002"));
    expect(screen.getByTestId("duplicate-primary-badge-9002")).toHaveTextContent(
      "主本已锁定",
    );
    expect(screen.getByTestId("duplicate-member-chk-9002")).toBeDisabled();
    expect(screen.getByTestId("duplicate-member-chk-9002")).not.toBeChecked();
    expect(screen.getByTestId("duplicate-member-chk-9001")).not.toBeDisabled();

    // Switch retention policy to `manual` -> re-runs discovery with zero preselected copies
    await user.selectOptions(
      screen.getByTestId("select-duplicates-retention-policy"),
      "manual",
    );
    await waitFor(() => {
      expect(discoverDuplicateFiles).toHaveBeenLastCalledWith(
        expect.objectContaining({
          volume: "C:",
          retention_policy: "manual",
        }),
      );
    });
    expect(screen.getByTestId("btn-duplicates-preview-plan")).toBeDisabled();

    // Switch to `keep_outside_downloads` and move min-size slider
    await user.selectOptions(
      screen.getByTestId("select-duplicates-retention-policy"),
      "keep_outside_downloads",
    );
    await waitFor(() => {
      expect(discoverDuplicateFiles).toHaveBeenLastCalledWith(
        expect.objectContaining({
          retention_policy: "keep_outside_downloads",
        }),
      );
    });

    const minSizeSlider = screen.getByTestId("duplicates-min-size-slider");
    fireEvent.change(minSizeSlider, { target: { value: "4" } }); // 100 MB -> filters out 64 MB group
    await waitFor(() => {
      expect(screen.getByTestId("duplicates-min-size-value")).toHaveTextContent(
        "≥ 100 MB",
      );
      expect(screen.getByTestId("duplicates-total-groups")).toHaveTextContent(
        "1",
      );
    });

    // Launch DuplicateQuarantine ActionPlan into InspectorDrawer (never includes locked primary)
    const previewPlanBtn = screen.getByTestId("btn-duplicates-preview-plan");
    expect(previewPlanBtn).not.toBeDisabled();
    await user.click(previewPlanBtn);

    expect(onOpenPlanLaunch).toHaveBeenCalledWith(
      expect.objectContaining({
        recipe_kind: "duplicate_quarantine",
        volume: "C:",
        options: expect.objectContaining({
          retention_policy: "keep_outside_downloads",
          already_hardlinked_skipped: 14,
          selected_paths: [
            "C:\\Users\\Developer\\Downloads\\demo-capture (1).mp4",
          ],
        }),
      }),
    );

    // Part 3 P1-06: Backend `operation_cancelled` error code on re-discovery must NOT clear
    // existing duplicateData or lock the view in an error banner.
    discoverDuplicateFiles.mockRejectedValueOnce({
      code: "operation_cancelled",
      message: "重复文件发现已取消",
    });
    await user.selectOptions(
      screen.getByTestId("select-duplicates-retention-policy"),
      "keep_oldest",
    );
    await waitFor(() => {
      expect(discoverDuplicateFiles).toHaveBeenLastCalledWith(
        expect.objectContaining({
          retention_policy: "keep_oldest",
        }),
      );
    });
    expect(screen.getByTestId("duplicates-view")).toBeInTheDocument();
    expect(screen.getByTestId("duplicates-total-groups")).toHaveTextContent("1");
    expect(screen.queryByText(/重复文件发现已取消/)).not.toBeInTheDocument();
  });

  it("renders V1.8 UninstallResidueReclaim and DuplicateQuarantine plans and strongly-attributed honest receipts in InspectorDrawer", async () => {
    const user = userEvent.setup();
    const base = createPreviewBridge();
    setDesktopBridgeForTests(base);

    // Prepare an active residue_ready uninstall session in previewBridge
    const started = await base.beginUninstallWatch!({
      volume: "C:",
      software_id: "win32:demo-ide",
      launch_method: "ms_settings",
    });
    const scanned = await base.scanUninstallResidue!({
      session_id: started.session.session_id,
    });

    const uninstallLaunch: InspectorPlanLaunchRef = {
      recipe_kind: "uninstall_residue_reclaim",
      volume: "C:",
      software_id: "win32:demo-ide",
      title: "demo-ide · 卸载残留隔离回收",
      options: {
        session_id: started.session.session_id,
        display_name: "demo-ide",
        protected_shared_count: scanned.protected_shared_paths.length,
        protected_shared_paths: scanned.protected_shared_paths,
        verification_reason: scanned.verification.reason,
      },
    };

    const onPlanCompleted = vi.fn();
    const { rerender } = render(
      <InspectorDrawer
        target={{
          volume: "C:",
          full_path: "",
          display_name: uninstallLaunch.title,
          plan_launch: uninstallLaunch,
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
        onPlanCompleted={onPlanCompleted}
      />,
    );

    // Renders shared-vendor protection & manual review notices + step metadata badges
    expect(
      await screen.findByTestId("plan-v18-uninstall-residue-card"),
    ).toBeInTheDocument();
    expect(
      screen.getByTestId("plan-uninstall-shared-vendor-protection"),
    ).toHaveTextContent("1 个共享父目录");
    expect(
      screen.getByTestId("plan-uninstall-manual-review-notice"),
    ).toHaveTextContent("默认取消勾选");
    expect(
      screen.getByTestId("plan-step-residue-meta-uninstall-residue-002"),
    ).toHaveTextContent("需人工复核");

    // Execute UninstallResidueReclaim plan -> honest receipt distinguishes residue vs official uninstall
    await user.click(screen.getByTestId("btn-drawer-plan-execute"));
    expect(await screen.findByTestId("drawer-plan-receipt")).toBeInTheDocument();
    expect(
      screen.getByTestId("drawer-receipt-v18-honesty-note"),
    ).toHaveTextContent("不包含系统官方卸载本体已释放体积");
    expect(onPlanCompleted).toHaveBeenCalledTimes(1);

    // Now test DuplicateQuarantine in InspectorDrawer
    const dupReport = await base.discoverDuplicateFiles!({
      volume: "C:",
      retention_policy: "keep_oldest",
    });
    const dupLaunch: InspectorPlanLaunchRef = {
      recipe_kind: "duplicate_quarantine",
      volume: "C:",
      title: "重复文件安全隔离 · 2 组保留主本",
      options: {
        discovery_id: dupReport.discovery_id,
        already_hardlinked_skipped: dupReport.stats.already_hardlinked_skipped,
      },
    };

    rerender(
      <InspectorDrawer
        target={{
          volume: "C:",
          full_path: "",
          display_name: dupLaunch.title,
          plan_launch: dupLaunch,
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
        onPlanCompleted={onPlanCompleted}
      />,
    );

    expect(
      await screen.findByTestId("plan-v18-duplicate-quarantine-card"),
    ).toBeInTheDocument();
    expect(
      screen.getByTestId("plan-duplicate-primary-summary"),
    ).toHaveTextContent("已锁定 2 组保留主本");
    expect(
      screen.getByTestId("plan-step-primary-dup-quarantine-001"),
    ).toHaveTextContent("保留主本：");

    await user.click(screen.getByTestId("btn-drawer-plan-execute"));
    expect(await screen.findByTestId("drawer-plan-receipt")).toBeInTheDocument();
    expect(
      screen.getByTestId("drawer-receipt-v18-honesty-note"),
    ).toHaveTextContent("保留 ≥ 1 份主本");
    expect(
      screen.getByTestId("drawer-receipt-v18-honesty-note"),
    ).toHaveTextContent("未使用硬链接合并");
  });

  it("renders CustomPlaybook and AutopilotScheduledRun plans cleanly in InspectorDrawer", async () => {
    const user = userEvent.setup();
    const base = createPreviewBridge();
    const savedPb = await base.saveUserPlaybook!({
      definition: {
        schema_version: 1,
        id: "weekly-e67a-relief",
        name: "每周减负剧本",
        description: "隔离安全开发缓存",
        target_volume: "C:",
        steps: [
          {
            step_id: "dev-cache",
            recipe_kind: "software_safe_cache",
            enabled_by_default: true,
            params: {},
          },
        ],
      },
      overwrite: true,
    });

    const autopilotPlan: ActionPlan = {
      plan_id: "plan-autopilot-demo-1",
      recipe_kind: "autopilot_scheduled_run",
      volume: "C:",
      scan_generation: 1,
      title: "受控定时自治 · 每日安全缓存预检",
      created_at_ms: Date.now(),
      expires_at_ms: Date.now() + 900_000,
      requires_elevation: false,
      reversibility: "reversible",
      interrupted_entities: [],
      warnings: ["单次熔断上限 5 GB / 50 项，仅跨盘隔离区有效。"],
      confirmations: [],
      estimated_reclaim: {
        min_bytes: 512 * MIB,
        max_bytes: 512 * MIB,
        confidence: "high",
        basis: "autopilot_safe_cache_cross_drive",
      },
      steps: [
        {
          step_id: "auto-cache-001",
          label: "跨盘隔离安全缓存 npm-cache",
          kind: "quarantine_target",
          required: false,
          default_enabled: true,
          critical: false,
          depends_on: [],
          reversible: true,
          requires_elevation: false,
          confirmation_key: null,
          params_preview: {
            path: "C:\\Users\\Developer\\AppData\\Local\\npm-cache",
          },
        },
        {
          step_id: "settle-and-audit",
          label: "结算定时治理并写入不可变审计日志",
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
      plan_fingerprint: "fp-autopilot-abcdef1234567890",
    };

    const autopilotReceipt: PlanReceipt = {
      plan_id: autopilotPlan.plan_id,
      recipe_kind: "autopilot_scheduled_run",
      overall_status: "succeeded",
      steps: [
        {
          step_id: "auto-cache-001",
          status: "succeeded",
          summary: "已跨盘隔离 npm-cache（512 MB）",
        },
        {
          step_id: "settle-and-audit",
          status: "succeeded",
          summary: "已写入 autopilot_run 审计日志",
        },
      ],
      space_delta: {
        target_physical_delta: {
          bytes: -512 * MIB,
          source: "target_physical_probe",
          confidence: "high",
        },
        source_volume_free_delta: {
          bytes: 512 * MIB,
          source: "volume_free_space",
          confidence: "low",
        },
        dest_volume_free_delta: {
          bytes: -512 * MIB,
          source: "volume_free_space",
          confidence: "low",
        },
        cross_volume_moved_bytes: 512 * MIB,
        same_volume_staged_bytes: 0,
        pending_async_bytes: 0,
        internal_reclaimed_bytes: null,
      },
    };

    const customBridge: DesktopBridge = {
      ...base,
      previewSoftwarePlan: vi.fn(async (req) => {
        if (req.recipe_kind === "autopilot_scheduled_run") {
          return autopilotPlan;
        }
        return base.previewSoftwarePlan!(req);
      }),
      executeSoftwarePlan: vi.fn(async (req) => {
        if (req.plan_id === autopilotPlan.plan_id) {
          return autopilotReceipt;
        }
        return base.executeSoftwarePlan!(req);
      }),
    };
    setDesktopBridgeForTests(customBridge);

    // 1. CustomPlaybook preview & execute via previewBridge
    const { rerender } = render(
      <InspectorDrawer
        target={{
          volume: "C:",
          full_path: "",
          display_name: "自定义剧本：每周减负剧本",
          plan_launch: {
            recipe_kind: "custom_playbook",
            volume: "C:",
            title: "自定义剧本：每周减负剧本",
            options: { playbook_id: savedPb.id },
          },
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    expect(
      await screen.findByTestId("plan-v18-custom-playbook-card"),
    ).toBeInTheDocument();
    expect(screen.getByTestId("plan-playbook-id-chip")).toHaveTextContent(
      "weekly-e67a-relief",
    );

    await user.click(screen.getByTestId("btn-drawer-plan-execute"));
    expect(await screen.findByTestId("drawer-plan-receipt")).toBeInTheDocument();
    expect(
      screen.getByTestId("drawer-receipt-v18-honesty-note"),
    ).toHaveTextContent("不可变审计落盘");

    // 2. AutopilotScheduledRun context card & receipt
    rerender(
      <InspectorDrawer
        target={{
          volume: "C:",
          full_path: "",
          display_name: "受控定时自治 · 每日安全缓存预检",
          plan_launch: {
            recipe_kind: "autopilot_scheduled_run",
            volume: "C:",
            title: "受控定时自治 · 每日安全缓存预检",
            options: {
              schedule_name: "每日安全缓存预检",
              mode: "auto_execute",
              max_reclaim_bytes: 5 * GIB,
              max_items: 50,
              policy_fingerprint: "sha256-autopilot-policy-fp",
            },
          },
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    expect(
      await screen.findByTestId("plan-v18-autopilot-run-card"),
    ).toBeInTheDocument();
    expect(
      screen.getByTestId("plan-v18-autopilot-run-card"),
    ).toHaveTextContent("DiskPulseSvc.exe");
    expect(
      screen.getByTestId("plan-v18-autopilot-run-card"),
    ).toHaveTextContent("最多 50 项");

    await user.click(screen.getByTestId("btn-drawer-plan-execute"));
    expect(await screen.findByTestId("drawer-plan-receipt")).toBeInTheDocument();
    expect(
      screen.getByTestId("drawer-receipt-cross-volume-moved"),
    ).toHaveTextContent("512.0 MB");
  });
});
