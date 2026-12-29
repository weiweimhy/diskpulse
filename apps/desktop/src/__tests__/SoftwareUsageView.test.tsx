import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SoftwareUsageView } from "../components/SoftwareUsageView";
import { ExplorerPage } from "../pages/ExplorerPage";
import { setDesktopBridgeForTests, type DesktopBridge } from "../services/bridge";
import { createPreviewBridge } from "../services/previewBridge";
import type {
  ActionPlan,
  HomeOverviewDto,
  PlanReceipt,
  SoftwareAggregationResponse,
  SoftwareUsageGroupDto,
} from "../types/ipc";

const GIB = 1024 * 1024 * 1024;

function makeMixedSoftwareFixture(): SoftwareAggregationResponse {
  const cursorGroup: SoftwareUsageGroupDto = {
    software_id: "win32:cursor",
    display_name: "Cursor",
    publisher: "Anysphere",
    category: "ai",
    is_installed: true,
    install_kind: "win32",
    total_bytes: 12 * GIB,
    ignored_bytes: 1 * GIB,
    install_bytes: 3 * GIB,
    safe_bytes: 2 * GIB,
    command_bytes: 3 * GIB,
    migrate_bytes: 4 * GIB,
    forbidden_bytes: 0,
    unknown_bytes: 0,
    estimated_reclaim: null,
    recommended_plan_hint: {
      hint_kind: "safe_cache",
      recipe_kind: "software_safe_cache",
      is_executable: true,
      requires_confirmation: false,
      target_bytes: 2 * GIB,
      target_entry_count: 1,
      headline: "可优先预检清理 1 项安全缓存",
      action_label: "预检安全缓存",
      detail: "仅涵盖当前未忽略的安全缓存目录，不触碰本体与个人数据。",
    },
    entry_count: 5,
    entries: [
      {
        path_hash: "aaaa000000000001",
        name: "Cache",
        full_path: "C:\\Users\\Alice\\AppData\\Roaming\\Cursor\\Cache",
        is_dir: true,
        allocated_bytes: 2 * GIB,
        effective_bytes: 2 * GIB,
        role: "cache_safe",
        risk_state: "safe",
        identity: "Cursor 渲染缓存",
        origin_kind: "yaml_rule",
        action_labels: ["移入隔离区"],
        is_nested_under_sibling: false,
        is_ignored: false,
      },
      {
        path_hash: "aaaa000000000002",
        name: "IgnoredCache",
        full_path: "C:\\Users\\Alice\\AppData\\Roaming\\Cursor\\IgnoredCache",
        is_dir: true,
        allocated_bytes: 1 * GIB,
        effective_bytes: 1 * GIB,
        role: "cache_safe",
        risk_state: "safe",
        identity: "Cursor 已忽略缓存",
        origin_kind: "yaml_rule",
        action_labels: ["移入隔离区"],
        is_nested_under_sibling: false,
        is_ignored: true,
      },
      {
        path_hash: "aaaa000000000003",
        name: "IndexStore",
        full_path: "C:\\Users\\Alice\\AppData\\Roaming\\Cursor\\IndexStore",
        is_dir: true,
        allocated_bytes: 3 * GIB,
        effective_bytes: 3 * GIB,
        role: "command_target",
        risk_state: "command",
        identity: "Cursor 专用索引库",
        origin_kind: "yaml_rule",
        action_labels: ["重建索引"],
        is_nested_under_sibling: false,
        is_ignored: false,
      },
      {
        path_hash: "aaaa000000000004",
        name: "Models",
        full_path: "C:\\Users\\Alice\\AppData\\Roaming\\Cursor\\Models",
        is_dir: true,
        allocated_bytes: 4 * GIB,
        effective_bytes: 4 * GIB,
        role: "data_migrate",
        risk_state: "migrate",
        identity: "Cursor 本地权重目录",
        origin_kind: "yaml_rule",
        action_labels: ["事务性无损搬家"],
        is_nested_under_sibling: false,
        is_ignored: false,
      },
      {
        path_hash: "aaaa000000000005",
        name: "Cursor",
        full_path: "C:\\Users\\Alice\\AppData\\Local\\Programs\\Cursor",
        is_dir: true,
        allocated_bytes: 3 * GIB,
        effective_bytes: 3 * GIB,
        role: "install_body",
        risk_state: "unknown",
        identity: "Cursor 安装目录",
        origin_kind: "installed_software",
        action_labels: [],
        is_nested_under_sibling: false,
        is_ignored: false,
      },
    ],
  };

  const wslGroup: SoftwareUsageGroupDto = {
    software_id: "rule:wsl2",
    display_name: "WSL2",
    publisher: "Microsoft",
    category: "dev",
    is_installed: true,
    install_kind: "win32",
    total_bytes: 30 * GIB,
    ignored_bytes: 0,
    install_bytes: 0,
    safe_bytes: 0,
    command_bytes: 30 * GIB,
    migrate_bytes: 0,
    forbidden_bytes: 0,
    unknown_bytes: 0,
    estimated_reclaim: {
      min_bytes: 8 * GIB,
      max_bytes: 12 * GIB,
      confidence: "medium",
      basis: "vhdx_sparse_probe",
    },
    recommended_plan_hint: {
      hint_kind: "docker_wsl_slim",
      recipe_kind: "docker_wsl_slim",
      is_executable: true,
      requires_confirmation: true,
      target_bytes: 30 * GIB,
      target_entry_count: 1,
      headline: "可进入 Docker / WSL 深度瘦身向导",
      action_label: "生成瘦身计划",
      detail: "支持停机复验后压缩虚拟盘（需显式确认）。",
    },
    entry_count: 1,
    entries: [
      {
        path_hash: "bbbb000000000001",
        name: "ext4.vhdx",
        full_path:
          "C:\\Users\\Alice\\AppData\\Local\\Packages\\Ubuntu\\LocalState\\ext4.vhdx",
        is_dir: false,
        allocated_bytes: 30 * GIB,
        effective_bytes: 30 * GIB,
        role: "command_target",
        risk_state: "command",
        identity: "WSL2 Ubuntu 虚拟盘",
        origin_kind: "yaml_rule",
        action_labels: ["virtdisk.dll 原生压缩"],
        is_nested_under_sibling: false,
        is_ignored: false,
      },
    ],
  };

  const protectedGroup: SoftwareUsageGroupDto = {
    software_id: "rule:windows-core",
    display_name: "Windows 核心组件",
    publisher: "Microsoft",
    category: "system",
    is_installed: true,
    install_kind: "system",
    total_bytes: 16 * GIB,
    ignored_bytes: 0,
    install_bytes: 0,
    safe_bytes: 0,
    command_bytes: 0,
    migrate_bytes: 0,
    forbidden_bytes: 16 * GIB,
    unknown_bytes: 0,
    estimated_reclaim: null,
    recommended_plan_hint: null,
    entry_count: 1,
    entries: [
      {
        path_hash: "cccc000000000001",
        name: "WinSxS",
        full_path: "C:\\Windows\\WinSxS",
        is_dir: true,
        allocated_bytes: 16 * GIB,
        effective_bytes: 16 * GIB,
        role: "protected",
        risk_state: "forbidden",
        identity: "WinSxS 组件存储",
        origin_kind: "yaml_rule",
        action_labels: [],
        is_nested_under_sibling: false,
        is_ignored: false,
      },
    ],
  };

  return {
    volume: "C:",
    total_software_count: 3,
    aggregated_total_bytes: 58 * GIB,
    total_safe_bytes: 2 * GIB,
    total_command_bytes: 33 * GIB,
    total_migrate_bytes: 4 * GIB,
    unattributed_bytes: 120 * GIB,
    category_summaries: [
      {
        category: "ai",
        label: "AI 与模型",
        software_count: 1,
        total_bytes: 12 * GIB,
        safe_bytes: 2 * GIB,
        command_bytes: 3 * GIB,
        migrate_bytes: 4 * GIB,
      },
      {
        category: "dev",
        label: "开发工具",
        software_count: 1,
        total_bytes: 30 * GIB,
        safe_bytes: 0,
        command_bytes: 30 * GIB,
        migrate_bytes: 0,
      },
      {
        category: "system",
        label: "系统与驱动",
        software_count: 1,
        total_bytes: 16 * GIB,
        safe_bytes: 0,
        command_bytes: 0,
        migrate_bytes: 0,
      },
    ],
    items: [cursorGroup, wslGroup, protectedGroup],
  };
}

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

describe("E4.5a SoftwareUsageView Workbench Upgrade", () => {
  afterEach(() => {
    setDesktopBridgeForTests(null);
    vi.restoreAllMocks();
  });

  it("renders four strictly separated calibers, deterministic recommendations, and demotes System Uninstall to secondary", () => {
    const baseBridge = createPreviewBridge();
    setDesktopBridgeForTests({
      ...baseBridge,
      getSoftwareIcons: vi.fn().mockResolvedValue({}),
    });

    const data = makeMixedSoftwareFixture();
    const onOpenSoftwarePlan = vi.fn();

    render(
      <SoftwareUsageView
        volume="C:"
        data={data}
        loading={false}
        selectedCategory={null}
        query=""
        includeSystem={true}
        onResetFilters={vi.fn()}
        onOpenSoftwarePlan={onOpenSoftwarePlan}
      />,
    );

    // 1. Table header splits all four calibers without mixing safe + command
    const head = screen.getByTestId("software-table-head");
    expect(head).toHaveTextContent("有效占用");
    expect(head).toHaveTextContent("安全缓存");
    expect(head).toHaveTextContent("专用瘦身");
    expect(head).toHaveTextContent("建议搬家");
    expect(head).toHaveTextContent("预计收益");
    expect(head).not.toHaveTextContent("可清 / 瘦身");

    // 2. Cursor row has safe_bytes=2GB & command_bytes=3GB -> strictly separate, NEVER summed to 5.0 GB
    const cursorRow = screen.getByTestId("software-group-row-win32:cursor");
    expect(screen.getByTestId("software-col-total-win32:cursor")).toHaveTextContent("12.0 GB");
    expect(screen.getByTestId("software-ignored-note-win32:cursor")).toHaveTextContent("已忽略 1.0 GB");
    expect(screen.getByTestId("software-col-safe-win32:cursor")).toHaveTextContent("2.0 GB");
    expect(screen.getByTestId("software-col-command-win32:cursor")).toHaveTextContent("3.0 GB");
    expect(screen.getByTestId("software-col-migrate-win32:cursor")).toHaveTextContent("4.0 GB");
    expect(screen.getByTestId("software-col-estimate-win32:cursor")).toHaveTextContent("待测量");
    expect(cursorRow).not.toHaveTextContent("5.0 GB");

    // Summary strip also reports total ignored bytes
    expect(screen.getByTestId("software-ignored-bytes")).toHaveTextContent("1.0 GB");

    // 3. WSL2 row displays measured estimated_reclaim range with confidence badge
    expect(screen.getByTestId("software-col-estimate-rule:wsl2")).toHaveTextContent("8.0 GB–12.0 GB");
    expect(screen.getByTestId("software-col-estimate-rule:wsl2")).toHaveTextContent("中置信");

    // 4. Deterministic recommendation conclusions & primary vs secondary action hierarchy
    expect(screen.getByTestId("software-recommendation-win32:cursor")).toHaveTextContent(
      "可优先预检清理 1 项安全缓存",
    );
    const cursorPrimary = screen.getByTestId("btn-software-primary-action-win32:cursor");
    expect(cursorPrimary).toHaveAttribute("data-role-tier", "primary");
    expect(cursorPrimary).toHaveTextContent("预检安全缓存");

    const cursorUninstall = screen.getByTestId("btn-software-uninstall-win32:cursor");
    expect(cursorUninstall).toHaveAttribute("data-role-tier", "secondary");
    expect(cursorUninstall).toHaveTextContent("卸载并追踪");

    // 5. Protected system software with null hint shows fallback conclusion & no primary/uninstall CTA
    expect(screen.getByTestId("software-recommendation-rule:windows-core")).toHaveTextContent(
      "受保护系统或应用容器，禁止直接清理",
    );
    expect(
      screen.queryByTestId("btn-software-primary-action-rule:windows-core"),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByTestId("btn-software-uninstall-rule:windows-core"),
    ).not.toBeInTheDocument();
  });

  it("routes collapsed main-row primary actions cleanly (safe_cache -> isolated modal, docker_wsl_slim -> plan hook / drawer)", async () => {
    const user = userEvent.setup();
    const baseBridge = createPreviewBridge();
    const previewSoftwarePlan = vi.fn().mockResolvedValue({
      plan_id: "plan-main-row-1",
      recipe_kind: "software_safe_cache",
      volume: "C:",
      scan_generation: 1,
      title: "Cursor · 安全缓存清理计划",
      created_at_ms: 1_765_000_000_000,
      expires_at_ms: 1_765_000_900_000,
      requires_elevation: false,
      reversibility: "reversible",
      interrupted_entities: [],
      warnings: [],
      confirmations: [],
      estimated_reclaim: {
        min_bytes: 2 * GIB,
        max_bytes: 2 * GIB,
        confidence: "medium",
        basis: "safe_cache_sum",
      },
      steps: [],
      plan_fingerprint: "sha256-main-row",
    } satisfies ActionPlan);

    setDesktopBridgeForTests({
      ...baseBridge,
      getSoftwareIcons: vi.fn().mockResolvedValue({}),
      previewSoftwarePlan,
    });

    const onOpenSoftwarePlan = vi.fn();
    const onToggleBatchItem = vi.fn();

    render(
      <SoftwareUsageView
        volume="C:"
        data={makeMixedSoftwareFixture()}
        loading={false}
        selectedCategory={null}
        query=""
        includeSystem={true}
        onResetFilters={vi.fn()}
        onOpenSoftwarePlan={onOpenSoftwarePlan}
        onToggleBatchItem={onToggleBatchItem}
      />,
    );

    // Clicking Docker/WSL primary CTA on collapsed main row delegates to onOpenSoftwarePlan without toggling expansion
    await user.click(screen.getByTestId("btn-software-primary-action-rule:wsl2"));
    expect(onOpenSoftwarePlan).toHaveBeenCalledWith(
      expect.objectContaining({
        recipe_kind: "docker_wsl_slim",
        volume: "C:",
        software_id: "rule:wsl2",
      }),
    );
    expect(screen.queryByTestId("software-entries-rule:wsl2")).not.toBeInTheDocument();

    // Clicking Cursor safe_cache primary CTA on collapsed main row opens isolated modal directly
    await user.click(screen.getByTestId("btn-software-primary-action-win32:cursor"));
    expect(
      await screen.findByTestId("software-safe-cache-plan-modal"),
    ).toBeInTheDocument();
    expect(previewSoftwarePlan).toHaveBeenCalledWith(
      expect.objectContaining({
        recipe_kind: "software_safe_cache",
        software_id: "win32:cursor",
      }),
    );
    expect(onToggleBatchItem).not.toHaveBeenCalled();
  });

  it("groups expanded entries into three semantic sections and keeps ignored cache entries out of Priority Executable", async () => {
    const user = userEvent.setup();
    const baseBridge = createPreviewBridge();
    setDesktopBridgeForTests({
      ...baseBridge,
      getSoftwareIcons: vi.fn().mockResolvedValue({}),
    });

    render(
      <SoftwareUsageView
        volume="C:"
        data={makeMixedSoftwareFixture()}
        loading={false}
        selectedCategory={null}
        query=""
        includeSystem={true}
        onResetFilters={vi.fn()}
        onInspectTarget={vi.fn()}
        onToggleBatchItem={vi.fn()}
      />,
    );

    await user.click(screen.getByTestId("software-group-row-win32:cursor"));

    const prioritySection = await screen.findByTestId(
      "software-section-priority-win32:cursor",
    );
    const confirmSection = screen.getByTestId(
      "software-section-confirm-win32:cursor",
    );
    const protectedSection = screen.getByTestId(
      "software-section-protected-win32:cursor",
    );

    // Zone 1: only non-ignored cache_safe
    expect(prioritySection).toHaveTextContent("可优先执行");
    expect(prioritySection).toHaveTextContent("Cursor 渲染缓存");
    expect(prioritySection).not.toHaveTextContent("Cursor 已忽略缓存");

    // Zone 2: command_target + data_migrate
    expect(confirmSection).toHaveTextContent("需确认计划");
    expect(confirmSection).toHaveTextContent("Cursor 专用索引库");
    expect(confirmSection).toHaveTextContent("Cursor 本地权重目录");

    // Zone 3: install_body + ignored cache entry
    expect(protectedSection).toHaveTextContent("受保护或仅指引");
    expect(protectedSection).toHaveTextContent("Cursor 安装目录");
    expect(protectedSection).toHaveTextContent("Cursor 已忽略缓存");
    expect(
      within(protectedSection).getByTestId("ignored-badge-aaaa000000000002"),
    ).toHaveTextContent("已忽略");
  });

  it("executes isolated per-software safe cache preflight without contaminating global batch selection and enforces direct-delete confirmation", async () => {
    const user = userEvent.setup();
    const baseBridge = createPreviewBridge();

    const makePlan = (cleanMode: "quarantine" | "direct_delete"): ActionPlan => ({
      plan_id: `plan-${cleanMode}-1`,
      recipe_kind: "software_safe_cache",
      volume: "C:",
      scan_generation: 3,
      title: "Cursor · 安全缓存清理计划",
      created_at_ms: 1_765_000_000_000,
      expires_at_ms: 1_765_000_900_000,
      requires_elevation: false,
      reversibility: cleanMode === "direct_delete" ? "irreversible" : "reversible",
      interrupted_entities: [],
      warnings:
        cleanMode === "quarantine"
          ? ["当前策略将采用同盘暂存，C: 不会立即释放可用空间。"]
          : [],
      confirmations:
        cleanMode === "direct_delete"
          ? [
              {
                key: "confirm_direct_delete_safe_cache",
                label: "确认直接彻底删除所选安全缓存（跳过隔离区，不可恢复）",
                required_by_step_ids: ["safe-cache-001"],
              },
            ]
          : [],
      estimated_reclaim:
        cleanMode === "quarantine"
          ? {
              min_bytes: 0,
              max_bytes: 0,
              confidence: "high",
              basis: "same_drive_quarantine_staged",
            }
          : {
              min_bytes: 2 * GIB,
              max_bytes: 2 * GIB,
              confidence: "medium",
              basis: "safe_cache_sum",
            },
      steps: [
        {
          step_id: "safe-cache-001",
          label:
            cleanMode === "direct_delete"
              ? "直接彻底清理 Cursor 渲染缓存"
              : "移入隔离区 Cursor 渲染缓存",
          kind:
            cleanMode === "direct_delete"
              ? "direct_delete_target"
              : "quarantine_target",
          required: false,
          default_enabled: true,
          critical: false,
          depends_on: [],
          reversible: cleanMode === "quarantine",
          requires_elevation: false,
          confirmation_key:
            cleanMode === "direct_delete"
              ? "confirm_direct_delete_safe_cache"
              : null,
          params_preview: {
            path: "C:\\Users\\Alice\\AppData\\Roaming\\Cursor\\Cache",
            identity: "Cursor 渲染缓存",
            bytes: String(2 * GIB),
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
      plan_fingerprint: "sha256-test",
    });

    const receiptFixture: PlanReceipt = {
      plan_id: "plan-direct_delete-1",
      recipe_kind: "software_safe_cache",
      overall_status: "succeeded",
      steps: [
        {
          step_id: "safe-cache-001",
          status: "succeeded",
          summary: "已直接彻底清理 Cursor 渲染缓存（2.0 GB）",
        },
        {
          step_id: "settle-and-audit",
          status: "succeeded",
          summary: "已完成空间对账并写入审计日志",
        },
      ],
      space_delta: {
        target_physical_delta: {
          bytes: -2 * GIB,
          source: "target_physical_probe",
          confidence: "high",
          note: null,
        },
        source_volume_free_delta: {
          bytes: null,
          source: "volume_free_space",
          confidence: "low",
          note: null,
        },
        dest_volume_free_delta: null,
        cross_volume_moved_bytes: 0,
        same_volume_staged_bytes: 0,
        pending_async_bytes: 0,
        internal_reclaimed_bytes: null,
      },
    };

    const previewSoftwarePlan = vi.fn().mockImplementation(async (req) => {
      return makePlan(req.clean_mode === "direct_delete" ? "direct_delete" : "quarantine");
    });
    const executeSoftwarePlan = vi.fn().mockResolvedValue(receiptFixture);
    const onToggleBatchItem = vi.fn();
    const onSoftwarePlanCompleted = vi.fn();

    setDesktopBridgeForTests({
      ...baseBridge,
      getSoftwareIcons: vi.fn().mockResolvedValue({}),
      previewSoftwarePlan,
      executeSoftwarePlan,
    });

    // Global batch selection already has 2 unrelated paths selected
    const preselectedGlobalHashes = new Set(["9999000000000001", "9999000000000002"]);

    render(
      <SoftwareUsageView
        volume="C:"
        data={makeMixedSoftwareFixture()}
        loading={false}
        selectedCategory={null}
        query=""
        includeSystem={true}
        batchSelectedHashes={preselectedGlobalHashes}
        globalBatchSelectedCount={2}
        cleanMode="quarantine"
        quarantinePolicy="auto"
        onResetFilters={vi.fn()}
        onToggleBatchItem={onToggleBatchItem}
        onSoftwarePlanCompleted={onSoftwarePlanCompleted}
      />,
    );

    // Expand Cursor and click the dedicated "仅预检本软件安全缓存" button
    await user.click(screen.getByTestId("software-group-row-win32:cursor"));
    const isolatedBtn = await screen.findByTestId(
      "btn-software-safe-cache-only-win32:cursor",
    );
    expect(isolatedBtn).toHaveTextContent("仅预检本软件安全缓存");

    await user.click(isolatedBtn);

    // Modal opens and shows strict global-batch isolation banner
    const modal = await screen.findByTestId("software-safe-cache-plan-modal");
    expect(modal).toBeInTheDocument();
    expect(screen.getByTestId("software-plan-isolation-banner")).toHaveTextContent(
      "已与全局已勾选的 2 项严格隔离，绝不夹带执行",
    );
    expect(previewSoftwarePlan).toHaveBeenCalledWith({
      recipe_kind: "software_safe_cache",
      volume: "C:",
      software_id: "win32:cursor",
      clean_mode: "quarantine",
      quarantine_policy: "auto",
    });
    // NEVER touches global batch selection
    expect(onToggleBatchItem).not.toHaveBeenCalled();

    // Warnings are visible and uncollapsed
    expect(screen.getByTestId("software-plan-warnings")).toHaveTextContent("同盘暂存");

    // Switch locally to direct_delete -> confirmation checkbox gates execute button
    await user.click(screen.getByTestId("btn-sw-plan-mode-direct-delete"));
    await waitFor(() => {
      expect(
        screen.getByTestId("sw-plan-confirm-confirm_direct_delete_safe_cache"),
      ).toBeInTheDocument();
    });
    expect(screen.getByTestId("btn-sw-plan-execute")).toBeDisabled();

    await user.click(
      screen.getByTestId("sw-plan-confirm-confirm_direct_delete_safe_cache"),
    );
    expect(screen.getByTestId("btn-sw-plan-execute")).toBeEnabled();

    await user.click(screen.getByTestId("btn-sw-plan-execute"));

    await waitFor(() => {
      expect(executeSoftwarePlan).toHaveBeenCalledWith(
        expect.objectContaining({
          plan_id: "plan-direct_delete-1",
          selected_optional_step_ids: ["safe-cache-001"],
          accepted_confirmation_keys: ["confirm_direct_delete_safe_cache"],
        }),
      );
      expect(screen.getByTestId("software-plan-receipt")).toBeInTheDocument();
    });

    // Receipt renders target physical delta & nullable volume free delta honestly
    expect(screen.getByTestId("receipt-target-physical-delta")).toHaveTextContent(
      "减少 2.0 GB",
    );
    expect(screen.getByTestId("receipt-volume-free-delta")).toHaveTextContent(
      "无法测量",
    );
    expect(onSoftwarePlanCompleted).toHaveBeenCalledWith(
      receiptFixture,
      expect.objectContaining({ software_id: "win32:cursor" }),
    );
    expect(onToggleBatchItem).not.toHaveBeenCalled();
  });

  it("exposes SafeCacheDesc and EstimatedReclaimDesc in ExplorerPage software sort without mixed reclaimable_desc", async () => {
    const user = userEvent.setup();
    const baseBridge = createPreviewBridge();
    const getSoftwareAggregation = vi
      .fn()
      .mockResolvedValue(makeMixedSoftwareFixture());
    const bridge: DesktopBridge = {
      ...baseBridge,
      getSoftwareAggregation,
      getSoftwareIcons: vi.fn().mockResolvedValue({}),
    };
    setDesktopBridgeForTests(bridge);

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
      />,
    );

    const sortSelect = (await screen.findByTestId(
      "select-software-sort",
    )) as HTMLSelectElement;
    const optionValues = Array.from(sortSelect.options).map((o) => o.value);
    expect(optionValues).toContain("safe_cache_desc");
    expect(optionValues).toContain("estimated_reclaim_desc");
    expect(optionValues).not.toContain("reclaimable_desc");

    await user.selectOptions(sortSelect, "safe_cache_desc");
    await waitFor(() => {
      expect(getSoftwareAggregation).toHaveBeenLastCalledWith(
        expect.objectContaining({
          volume: "C:",
          sort_by: "safe_cache_desc",
        }),
      );
    });

    await user.selectOptions(sortSelect, "estimated_reclaim_desc");
    await waitFor(() => {
      expect(getSoftwareAggregation).toHaveBeenLastCalledWith(
        expect.objectContaining({
          volume: "C:",
          sort_by: "estimated_reclaim_desc",
        }),
      );
    });
  });

  it("renders config-aware NativeRelocate CTA on collapsed main row and launches ConfigAwareRelocate plan (E5.3b)", async () => {
    const user = userEvent.setup();
    const onOpenSoftwarePlan = vi.fn();
    const ollamaGroup: SoftwareUsageGroupDto = {
      software_id: "rule:ollama",
      display_name: "Ollama",
      publisher: "Ollama",
      category: "ai",
      is_installed: true,
      install_kind: "win32",
      total_bytes: 18 * GIB,
      ignored_bytes: 0,
      install_bytes: 0,
      safe_bytes: 0,
      command_bytes: 0,
      migrate_bytes: 18 * GIB,
      forbidden_bytes: 0,
      unknown_bytes: 0,
      estimated_reclaim: null,
      recommended_plan_hint: {
        hint_kind: "native_relocate",
        recipe_kind: "config_aware_relocate",
        is_executable: true,
        requires_confirmation: true,
        target_bytes: 18 * GIB,
        target_entry_count: 1,
        headline: "支持配置感知迁移（发现 1 项配置冲突，执行时自动协调）",
        action_label: "配置感知迁移",
        detail: "已匹配 V1.7 适配器 cfg:ollama：写入 HKCU 环境变量并校验迁移数据。",
        adapter_id: "cfg:ollama",
        conflict_count: 1,
      },
      entry_count: 1,
      entries: [
        {
          path_hash: "dddd000000000001",
          name: "models",
          full_path: "C:\\Users\\Alice\\.ollama\\models",
          is_dir: true,
          allocated_bytes: 18 * GIB,
          effective_bytes: 18 * GIB,
          role: "data_migrate",
          risk_state: "migrate",
          identity: "Ollama 本地大模型库",
          origin_kind: "yaml_rule",
          action_labels: ["配置感知迁移"],
          is_nested_under_sibling: false,
          is_ignored: false,
        },
      ],
    };

    const data: SoftwareAggregationResponse = {
      volume: "C:",
      total_software_count: 1,
      aggregated_total_bytes: 18 * GIB,
      total_safe_bytes: 0,
      total_command_bytes: 0,
      total_migrate_bytes: 18 * GIB,
      unattributed_bytes: 20 * GIB,
      category_summaries: [
        {
          category: "ai",
          label: "AI 与模型",
          software_count: 1,
          total_bytes: 18 * GIB,
          safe_bytes: 0,
          command_bytes: 0,
          migrate_bytes: 18 * GIB,
        },
      ],
      items: [ollamaGroup],
    };

    render(
      <SoftwareUsageView
        volume="C:"
        data={data}
        loading={false}
        selectedCategory={null}
        query=""
        includeSystem={true}
        onResetFilters={vi.fn()}
        onOpenSoftwarePlan={onOpenSoftwarePlan}
      />,
    );

    const row = screen.getByTestId("software-group-row-rule:ollama");
    expect(row).toHaveTextContent("支持配置感知迁移（发现 1 项配置冲突");
    const cta = within(row).getByTestId("btn-software-primary-action-rule:ollama");
    expect(cta).toHaveTextContent("配置感知迁移");
    await user.click(cta);
    expect(onOpenSoftwarePlan).toHaveBeenCalledWith(
      expect.objectContaining({
        recipe_kind: "config_aware_relocate",
        volume: "C:",
        software_id: "rule:ollama",
      }),
    );
  });
});
