import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  computeStepExecutionClosure,
  formatMeasuredDeltaText,
  formatVolumeFreeDeltaText,
  toggleOptionalStepWithDependencies,
  validateDockerExpertParams,
} from "../components/ActionPlanExecutionPanel";
import { InspectorDrawer } from "../components/InspectorDrawer";
import { GovernancePage } from "../pages/GovernancePage";
import {
  setDesktopBridgeForTests,
  type DesktopBridge,
} from "../services/bridge";
import { createPreviewBridge } from "../services/previewBridge";
import type {
  ActionDryRunPlanDto,
  ActionExecutionResultDto,
  ActionPlan,
  PlanReceipt,
  PlanStep,
  RemediationInspectionDto,
  UndoWofBatchResultDto,
  WofBatchListDto,
  WofCompressionEstimateDto,
} from "../types/ipc";

const MIB = 1024 * 1024;
const GIB = 1024 * 1024 * 1024;

afterEach(() => {
  cleanup();
  setDesktopBridgeForTests(null);
  vi.restoreAllMocks();
});

describe("E4.5c ActionPlan pure helpers (dependencies, validation, nullable delta)", () => {
  it("couples optional dependencies bidirectionally and keeps required steps locked", () => {
    const steps: PlanStep[] = [
      {
        step_id: "req-1",
        label: "必选停机",
        kind: "stop_wsl",
        required: true,
        default_enabled: true,
        critical: true,
        depends_on: [],
        reversible: true,
        requires_elevation: false,
        params_preview: {},
      },
      {
        step_id: "opt-a",
        label: "可选前置步骤 A",
        kind: "command_template",
        required: false,
        default_enabled: false,
        critical: false,
        depends_on: [],
        reversible: false,
        requires_elevation: false,
        params_preview: {},
      },
      {
        step_id: "opt-b",
        label: "可选依赖步骤 B",
        kind: "command_template",
        required: false,
        default_enabled: false,
        critical: true,
        depends_on: ["opt-a", "req-1"],
        reversible: true,
        requires_elevation: true,
        params_preview: {},
      },
      {
        step_id: "settle-and-audit",
        label: "必跑结算",
        kind: "settle_and_audit",
        required: true,
        default_enabled: true,
        critical: false,
        depends_on: [],
        reversible: true,
        requires_elevation: false,
        params_preview: {},
      },
    ];

    // Enabling opt-b automatically enables opt-a
    const enabled = toggleOptionalStepWithDependencies(steps, new Set(), "opt-b");
    expect(enabled.has("opt-b")).toBe(true);
    expect(enabled.has("opt-a")).toBe(true);

    // Disabling opt-a automatically disables dependent opt-b
    const disabled = toggleOptionalStepWithDependencies(steps, enabled, "opt-a");
    expect(disabled.has("opt-a")).toBe(false);
    expect(disabled.has("opt-b")).toBe(false);

    // Closure always includes required & settle_and_audit
    const closure = computeStepExecutionClosure(steps, new Set(["opt-b"]));
    expect(Array.from(closure).sort()).toEqual([
      "opt-a",
      "opt-b",
      "req-1",
      "settle-and-audit",
    ]);
  });

  it("validates Docker expert retention parameters strictly without silent clamping", () => {
    expect(validateDockerExpertParams("", "")).toEqual({
      untilHours: undefined,
      keepStorageMb: undefined,
      error: null,
    });
    expect(validateDockerExpertParams("168", "4096")).toEqual({
      untilHours: 168,
      keepStorageMb: 4096,
      error: null,
    });
    expect(validateDockerExpertParams("0", "").error).toContain("until_hours");
    expect(validateDockerExpertParams("999999", "").error).toContain("until_hours");
    expect(validateDockerExpertParams("", "64").error).toContain("keep_storage_mb");
    expect(validateDockerExpertParams("abc", "").error).toContain("until_hours");
  });

  it("renders null MeasuredDelta honestly as '无法测量' and never substitutes 0", () => {
    expect(
      formatMeasuredDeltaText({
        bytes: null,
        source: "target_physical_probe",
        confidence: "low",
      }),
    ).toBe("无法测量");
    expect(
      formatVolumeFreeDeltaText({
        bytes: null,
        source: "volume_free_space",
        confidence: "low",
      }),
    ).toBe("无法测量");
  });
});

describe("E4.5c InspectorDrawer Unified ActionPlan, Expert Params & Honest Junction Elevation", () => {
  it("renders Docker/WSL ActionPlan with interrupted entities, fail-fast, confirmation, expert params re-preview, and nullable PlanReceipt", async () => {
    const user = userEvent.setup();
    const baseBridge = createPreviewBridge();
    const previewCalls: unknown[] = [];

    const mockPlan = (untilHours?: number): ActionPlan => ({
      plan_id: `plan-docker-${untilHours ?? "default"}`,
      recipe_kind: "docker_wsl_slim",
      volume: "C:",
      scan_generation: 2,
      title: "Docker / WSL 深度瘦身计划",
      created_at_ms: 1_765_100_000_000,
      expires_at_ms: 1_765_100_900_000,
      requires_elevation: true,
      reversibility: "partially_reversible",
      interrupted_entities: [
        "WSL: Ubuntu-24.04",
        "Docker 容器: postgres-dev (postgres:16-alpine)",
      ],
      warnings: ["Docker Local Volumes 仅作只读展示，本计划绝不自动清理任何数据卷。"],
      confirmations: [
        {
          key: "confirm_wsl_shutdown",
          label: "确认执行全局 wsl --shutdown（将中断所有运行中的 WSL2 发行版与 Docker Desktop）",
          required_by_step_ids: ["stop-wsl"],
        },
      ],
      estimated_reclaim: null,
      steps: [
        {
          step_id: "docker-builder-prune",
          label: "清理 Docker BuildKit 构建缓存（用户态）",
          kind: "command_template",
          required: false,
          default_enabled: true,
          critical: false,
          depends_on: [],
          reversible: false,
          requires_elevation: false,
          confirmation_key: null,
          params_preview: untilHours ? { until_hours: String(untilHours) } : {},
        },
        {
          step_id: "stop-wsl",
          label: "关闭全部 WSL2 实例（wsl --shutdown）并复验虚拟盘无占用",
          kind: "stop_wsl",
          required: true,
          default_enabled: true,
          critical: true,
          depends_on: [],
          reversible: true,
          requires_elevation: false,
          confirmation_key: "confirm_wsl_shutdown",
          params_preview: { mode: "shutdown_all" },
        },
        {
          step_id: "compact-vhdx-0",
          label: "压缩虚拟盘：Docker Desktop (docker_data.vhdx)",
          kind: "command_template",
          required: false,
          default_enabled: true,
          critical: true,
          depends_on: ["stop-wsl"],
          reversible: true,
          requires_elevation: true,
          confirmation_key: null,
          params_preview: {
            vhdx_path: "C:\\Users\\Alice\\AppData\\Local\\Docker\\wsl\\disk\\docker_data.vhdx",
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
      plan_fingerprint: `sha256-docker-${untilHours ?? "default"}`,
    });

    const mockReceipt: PlanReceipt = {
      plan_id: "plan-docker-168",
      recipe_kind: "docker_wsl_slim",
      overall_status: "partial",
      steps: [
        {
          step_id: "docker-builder-prune",
          status: "succeeded",
          summary: "Docker BuildKit 构建缓存清理完成（引擎回报约 8.0 GB）",
        },
        {
          step_id: "stop-wsl",
          status: "failed",
          summary: "WSL 停机复验失败：docker_data.vhdx 仍被占用",
          error_code: "locked_by_processes",
        },
        {
          step_id: "compact-vhdx-0",
          status: "skipped",
          summary: "因前置关键步骤失败，已按失败即停策略跳过",
          error_code: "skipped_due_to_prior_failure",
        },
        {
          step_id: "settle-and-audit",
          status: "succeeded",
          summary: "已完成结算并写入审计日志",
        },
      ],
      space_delta: {
        target_physical_delta: {
          bytes: null,
          source: "target_physical_probe",
          confidence: "low",
          note: "虚拟盘未压缩，宿主机物理变化无法直接测量",
        },
        source_volume_free_delta: {
          bytes: null,
          source: "volume_free_space",
          confidence: "low",
        },
        dest_volume_free_delta: null,
        cross_volume_moved_bytes: 0,
        same_volume_staged_bytes: 0,
        pending_async_bytes: 0,
        internal_reclaimed_bytes: 8 * GIB,
      },
    };

    const previewSoftwarePlan = vi.fn().mockImplementation(async (req) => {
      previewCalls.push(req);
      return mockPlan(req.options?.until_hours as number | undefined);
    });
    const executeSoftwarePlan = vi.fn().mockResolvedValue(mockReceipt);
    const onPlanCompleted = vi.fn();

    setDesktopBridgeForTests({
      ...baseBridge,
      previewSoftwarePlan,
      executeSoftwarePlan,
    });

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          full_path: "",
          display_name: "Docker / WSL 深度瘦身计划",
          plan_launch: {
            recipe_kind: "docker_wsl_slim",
            volume: "C:",
            title: "Docker / WSL 深度瘦身计划",
          },
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
        onPlanCompleted={onPlanCompleted}
        onNavigateToGovernance={vi.fn()}
      />,
    );

    // Wait for plan preview & probe card
    await screen.findByTestId("drawer-plan-preview");
    expect(screen.getByTestId("plan-docker-probe-card")).toBeInTheDocument();
    expect(screen.getByTestId("plan-docker-volumes-readonly")).toHaveTextContent(
      "绝不自动清理",
    );

    // Interrupted entities, fail-fast notice, required lock, dependency cue
    expect(
      screen.getByTestId("drawer-plan-interrupted-entities"),
    ).toHaveTextContent("WSL: Ubuntu-24.04");
    expect(
      screen.getByTestId("drawer-plan-fail-fast-notice"),
    ).toHaveTextContent("失败即停");
    expect(screen.getByTestId("drawer-plan-step-chk-stop-wsl")).toBeDisabled();
    expect(screen.getByTestId("drawer-plan-step-chk-stop-wsl")).toBeChecked();
    expect(screen.getByTestId("plan-step-deps-compact-vhdx-0")).toHaveTextContent(
      "前置依赖",
    );

    // Execute button disabled until confirm_wsl_shutdown is checked
    const execBtn = screen.getByTestId("btn-drawer-plan-execute");
    expect(execBtn).toBeDisabled();

    // Expert params: collapsed by default, validates invalid values, re-previews on valid apply
    await user.click(screen.getByTestId("btn-toggle-plan-expert-params"));
    const untilInput = screen.getByTestId("input-plan-docker-until-hours");
    await user.type(untilInput, "0");
    expect(
      screen.getByTestId("plan-expert-validation-error"),
    ).toHaveTextContent("until_hours");
    expect(screen.getByTestId("btn-plan-repreview")).toBeDisabled();

    await user.clear(untilInput);
    await user.type(untilInput, "168");
    await user.type(screen.getByTestId("input-plan-docker-keep-storage-mb"), "4096");
    await user.click(screen.getByTestId("chk-plan-docker-all"));
    await user.click(screen.getByTestId("btn-plan-repreview"));

    await waitFor(() => {
      expect(previewSoftwarePlan).toHaveBeenCalledWith(
        expect.objectContaining({
          recipe_kind: "docker_wsl_slim",
          options: expect.objectContaining({
            until_hours: 168,
            keep_storage_mb: 4096,
            all: true,
          }),
        }),
      );
    });

    // Accept required confirmation and execute
    await user.click(screen.getByTestId("drawer-plan-confirm-confirm_wsl_shutdown"));
    expect(screen.getByTestId("btn-drawer-plan-execute")).toBeEnabled();
    await user.click(screen.getByTestId("btn-drawer-plan-execute"));

    // Verify nullable PlanReceipt & internal reclaim separation
    await screen.findByTestId("drawer-plan-receipt");
    expect(
      screen.getByTestId("drawer-receipt-target-delta"),
    ).toHaveTextContent("无法测量");
    expect(
      screen.getByTestId("drawer-receipt-source-volume-delta"),
    ).toHaveTextContent("无法测量");
    expect(
      screen.getByTestId("drawer-receipt-internal-reclaimed"),
    ).toHaveTextContent("8.0 GB");
    expect(
      screen.getByTestId("drawer-receipt-step-compact-vhdx-0"),
    ).toHaveTextContent("已跳过");
    expect(onPlanCompleted).toHaveBeenCalledWith(mockReceipt);
    expect(previewCalls.length).toBeGreaterThanOrEqual(2);
  });

  it("supports switching from an eligible directory to WOF ActionPlan, changing WOF algorithm, and jumping to Governance WOF tab", async () => {
    const user = userEvent.setup();
    const baseBridge = createPreviewBridge();
    const onNavigateToGovernance = vi.fn();

    const dirInspection: RemediationInspectionDto = {
      volume: "C:",
      path_hash: "abcd1234abcd1234",
      name: "MyApp",
      full_path: "C:\\Users\\Alice\\Apps\\MyApp",
      is_dir: true,
      allocated_bytes: 2 * GIB,
      logical_bytes: 2 * GIB,
      file_count: 1800,
      dir_count: 90,
      risk_state: "migrate",
      identity: "MyApp 应用目录",
      category: "dev",
      origin_kind: "installed_software",
      explain_summary: "普通应用安装目录",
      explain_impact: "可迁移或原地 WOF 压缩",
      is_protected_delete: false,
      is_protected_junction: false,
      is_reparse_point: false,
      is_cloud_placeholder: false,
      actions: [
        {
          action_id: "act-mig",
          kind: "migrate",
          label: "无损搬家到其他盘",
          requires_elevation: false,
          template_params: {},
          default_target_path: "D:\\Apps\\MyApp",
        },
      ],
      available_target_drives: [],
      default_quarantine_policy: "auto",
    };

    const estimateWofCompression = vi.fn().mockImplementation(
      async (req): Promise<WofCompressionEstimateDto> => ({
        target_path: req.target_path,
        canonical_path: req.target_path,
        volume: "C:",
        filesystem: "NTFS",
        algorithm: req.algorithm ?? "xpress8k",
        min_file_logical_bytes: 4096,
        estimated_reclaim:
          req.algorithm === "lzx"
            ? {
                min_bytes: 800 * MIB,
                max_bytes: 1050 * MIB,
                confidence: "medium",
                basis: "sampled_wof",
              }
            : null,
        unavailable_reason:
          req.algorithm === "lzx" ? null : "all_candidates_too_large",
        unavailable_message:
          req.algorithm === "lzx"
            ? null
            : "候选文件全部超过 64 MiB 抽样上限，无法抽样估算",
        saving_ratio: req.algorithm === "lzx" ? 0.45 : null,
        expected_saved_bytes: req.algorithm === "lzx" ? 900 * MIB : null,
        worth_compressing: req.algorithm === "lzx",
        total_files_scanned: 1800,
        eligible_files: 1500,
        eligible_logical_bytes: 2 * GIB,
        eligible_physical_bytes: 2 * GIB,
        oversized_candidates: 4,
        oversized_candidate_bytes: 400 * MIB,
        sampled_files: req.algorithm === "lzx" ? 64 : 0,
        sampled_logical_bytes: req.algorithm === "lzx" ? 48 * MIB : 0,
        sample_before_physical_bytes: req.algorithm === "lzx" ? 48 * MIB : 0,
        sample_after_physical_bytes: req.algorithm === "lzx" ? 26 * MIB : 0,
        exclusions: {
          blacklist_dirs: 0,
          anti_cheat_dirs: 0,
          reparse_points: 0,
          too_small: 120,
          ntfs_compressed: 0,
          sparse_files: 0,
          encrypted_files: 0,
          system_files: 0,
          offline_files: 0,
          cloud_placeholders: 0,
          already_wof: 0,
          hardlinks: 10,
          already_compressed_ext: 100,
          database_or_random_write_ext: 70,
          virtual_disk_or_ai_weight_ext: 0,
          ai_weight_bin_files: 0,
          unreadable_entries: 0,
          unreadable_files: 0,
        },
        warnings: [],
      }),
    );

    setDesktopBridgeForTests({
      ...baseBridge,
      inspectRemediationTarget: vi.fn().mockResolvedValue(dirInspection),
      previewRemediationAction: vi.fn().mockResolvedValue({
        can_execute: true,
        action_kind: "migrate",
        requires_elevation: false,
        locking_processes: [],
        preview_commands: ["JunctionMigrate"],
        reversibility: "可一键迁回",
        honest_space_label: "实释 C: 2.0 GB",
        immediate_reclaim_bytes: 2 * GIB,
        staged_pending_bytes: 0,
        warnings: [],
      } satisfies ActionDryRunPlanDto),
      estimateWofCompression,
    });

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: "abcd1234abcd1234",
          full_path: "C:\\Users\\Alice\\Apps\\MyApp",
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
        onNavigateToGovernance={onNavigateToGovernance}
      />,
    );

    // Click WOF plan launcher button
    const wofBtn = await screen.findByTestId("btn-drawer-launch-wof-plan");
    await user.click(wofBtn);

    await screen.findByTestId("plan-wof-estimate-card");
    expect(screen.getByTestId("plan-wof-estimate-unmeasured")).toHaveTextContent(
      "无法抽样估算",
    );

    // Expand expert params and switch algorithm to lzx
    await user.click(screen.getByTestId("btn-toggle-plan-expert-params"));
    await user.selectOptions(
      screen.getByTestId("select-plan-wof-algorithm"),
      "lzx",
    );

    await waitFor(() => {
      expect(estimateWofCompression).toHaveBeenCalledWith(
        expect.objectContaining({
          target_path: "C:\\Users\\Alice\\Apps\\MyApp",
          algorithm: "lzx",
        }),
      );
    });

    // Execute WOF plan & jump to Governance WOF tab
    await user.click(screen.getByTestId("btn-drawer-plan-execute"));
    await screen.findByTestId("drawer-plan-receipt");
    const govBtn = screen.getByTestId("btn-plan-receipt-goto-gov");
    expect(govBtn).toHaveTextContent("查看 WOF 压缩记录");
    await user.click(govBtn);
    expect(onNavigateToGovernance).toHaveBeenCalledWith("wof");
  });

  it("gates DISM /ResetBase behind expert toggle + confirm_dism_reset_base and shows honest Junction elevation prompt", async () => {
    const user = userEvent.setup();
    const baseBridge = createPreviewBridge();

    const dismInspection: RemediationInspectionDto = {
      volume: "C:",
      path_hash: "1111222233334444",
      name: "WinSxS",
      full_path: "C:\\Windows\\WinSxS",
      is_dir: true,
      allocated_bytes: 12 * GIB,
      logical_bytes: 12 * GIB,
      file_count: 85_000,
      dir_count: 14_000,
      risk_state: "forbidden",
      identity: "Windows 组件存储 (WinSxS)",
      category: "system",
      origin_kind: "yaml_rule",
      explain_summary: "系统组件库",
      explain_impact: "仅可通过 DISM 官方维护",
      is_protected_delete: true,
      is_protected_junction: true,
      is_reparse_point: false,
      is_cloud_placeholder: false,
      actions: [
        {
          action_id: "act-dism",
          kind: "command",
          label: "WinSxS 组件清理 (DISM)",
          requires_elevation: true,
          template_id: "dism_start_component_cleanup",
          template_params: {},
        },
      ],
      available_target_drives: [],
      default_quarantine_policy: "auto",
    };

    const executeRemediationAction = vi.fn().mockResolvedValue({
      success: true,
      action_kind: "command",
      summary: "DISM 组件存储清理完成",
      steps: [{ label: "DISM /StartComponentCleanup /ResetBase", status: "ok" }],
      immediate_reclaim_bytes: 0,
      staged_pending_bytes: 0,
      observed_volume_free_delta: {
        bytes: 1_500_000_000,
        source: "volume_free_space",
        confidence: "low",
        note: "仅作对照",
      },
      companion_env_applied: false,
      warnings: [],
      helper_status: {
        backend_kind: "on_demand_helper",
        state: "connected",
        is_elevated: true,
        idle_timeout_ms: 300_000,
      },
    } satisfies ActionExecutionResultDto);

    setDesktopBridgeForTests({
      ...baseBridge,
      inspectRemediationTarget: vi.fn().mockResolvedValue(dismInspection),
      previewRemediationAction: vi.fn().mockResolvedValue({
        can_execute: true,
        action_kind: "command",
        requires_elevation: true,
        locking_processes: [],
        preview_commands: ["dism.exe /Online /Cleanup-Image /StartComponentCleanup"],
        reversibility: "官方组件维护接口",
        honest_space_label: "WinSxS 总占用 ≠ 可省空间",
        immediate_reclaim_bytes: 0,
        staged_pending_bytes: 0,
        warnings: [],
      } satisfies ActionDryRunPlanDto),
      executeRemediationAction,
    });

    const { rerender } = render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: "1111222233334444",
          full_path: "C:\\Windows\\WinSxS",
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    // DISM expert toggle collapsed by default, execute enabled without reset_base
    await screen.findByTestId("dism-expert-params-section");
    await waitFor(() => {
      expect(screen.getByTestId("btn-execute-action")).toBeEnabled();
    });

    // Enable /ResetBase -> requires confirm_dism_reset_base before execute is allowed
    await user.click(screen.getByTestId("btn-toggle-dism-expert"));
    await user.click(screen.getByTestId("chk-dism-reset-base"));
    expect(screen.getByTestId("dism-reset-base-confirm-box")).toBeInTheDocument();
    expect(screen.getByTestId("btn-execute-action")).toBeDisabled();

    await user.click(screen.getByTestId("chk-confirm-dism-reset-base"));
    await waitFor(() => {
      expect(screen.getByTestId("btn-execute-action")).toBeEnabled();
    });
    await user.click(screen.getByTestId("btn-execute-action"));

    await waitFor(() => {
      expect(executeRemediationAction).toHaveBeenCalledWith(
        expect.objectContaining({
          template_id: "dism_start_component_cleanup",
          template_params: expect.objectContaining({ reset_base: "true" }),
          confirm_dism_reset_base: true,
          accepted_confirmation_keys: ["confirm_dism_reset_base"],
        }),
      );
    });
    expect(
      await screen.findByTestId("drawer-exec-observed-delta"),
    ).toHaveTextContent("源卷净余量变化（对照）");

    // Now test Junction requiring elevation -> honest prompt & elevation tag
    const pfInspection: RemediationInspectionDto = {
      ...dismInspection,
      path_hash: "5555666677778888",
      name: "BigApp",
      full_path: "C:\\Program Files\\BigApp",
      risk_state: "migrate",
      identity: "BigApp 程序目录",
      is_protected_delete: false,
      is_protected_junction: false,
      actions: [
        {
          action_id: "act-junc",
          kind: "migrate",
          label: "目录联接搬家",
          requires_elevation: true,
          template_params: {},
          default_target_path: "D:\\Apps\\BigApp",
        },
      ],
    };

    setDesktopBridgeForTests({
      ...baseBridge,
      inspectRemediationTarget: vi.fn().mockResolvedValue(pfInspection),
      previewRemediationAction: vi.fn().mockResolvedValue({
        can_execute: true,
        action_kind: "migrate",
        requires_elevation: true,
        locking_processes: [],
        preview_commands: ["JunctionMigrate(C:\\Program Files\\BigApp -> D:\\Apps\\BigApp)"],
        reversibility: "支持一键迁回",
        honest_space_label: "实释 C: 12.0 GB",
        immediate_reclaim_bytes: 12 * GIB,
        staged_pending_bytes: 0,
        warnings: [],
      } satisfies ActionDryRunPlanDto),
    });

    rerender(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: "5555666677778888",
          full_path: "C:\\Program Files\\BigApp",
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    expect(
      await screen.findByTestId("drawer-junction-elevation-honest-note"),
    ).toHaveTextContent("通过白名单提权助手执行");
    expect(
      screen.getByTestId("drawer-privileged-junction-badge"),
    ).toHaveTextContent("通过白名单提权助手执行");
    expect(
      screen.getByTestId("drawer-junction-elevation-honest-note"),
    ).not.toHaveTextContent("等待 V1.7");
    await waitFor(() => {
      expect(screen.getByTestId("drawer-elevation-tag")).toHaveTextContent(
        "通过白名单提权助手执行",
      );
    });
  });
});

describe("E4.5c GovernancePage WOF Compression Ledger & One-Click Undo", () => {
  it("renders WOF KPI & interrupted alert, supports pagination/filters, and executes one-click idempotent undo", async () => {
    const user = userEvent.setup();
    const baseBridge = createPreviewBridge();
    const now = 1_765_100_000_000;

    const batchPage1: WofBatchListDto = {
      summary: {
        total_batches: 3,
        active_undoable_batches: 2,
        interrupted_batches: 1,
        undone_batches: 1,
        total_compressed_files: 5_000,
        total_saved_bytes: Math.round(1.9 * GIB),
      },
      total_count: 3,
      filtered_count: 3,
      has_more: true,
      recovered_interrupted_count: 1,
      items: [
        {
          batch_id: "wof-b-1",
          volume: "C:",
          volume_serial: 12345,
          root_path: "C:\\Program Files\\ToolA",
          algorithm: "xpress8k",
          created_at_ms: now - 3600_000,
          updated_at_ms: now - 3600_000,
          status: "completed",
          total_candidates: 2_000,
          files_compressed: 1_900,
          files_skipped: 100,
          files_failed: 0,
          before_physical_bytes: 3 * GIB,
          after_physical_bytes: Math.round(1.8 * GIB),
          saved_bytes: Math.round(1.2 * GIB),
          undone_at_ms: null,
          undoable_files: 1_900,
          undone_files: 0,
          undo_skipped_changed_files: 0,
          undo_failed_files: 0,
          undo_required_space_bytes: Math.round(1.2 * GIB) + 64 * MIB,
          can_undo: true,
        },
        {
          batch_id: "wof-b-2",
          volume: "C:",
          volume_serial: 12345,
          root_path: "C:\\Users\\Alice\\AppData\\Local\\Programs\\ToolB",
          algorithm: "xpress16k",
          created_at_ms: now - 7200_000,
          updated_at_ms: now - 7200_000,
          status: "interrupted",
          total_candidates: 1_500,
          files_compressed: 900,
          files_skipped: 50,
          files_failed: 0,
          before_physical_bytes: 2 * GIB,
          after_physical_bytes: Math.round(1.3 * GIB),
          saved_bytes: Math.round(0.7 * GIB),
          undone_at_ms: null,
          undoable_files: 900,
          undone_files: 0,
          undo_skipped_changed_files: 0,
          undo_failed_files: 0,
          undo_required_space_bytes: Math.round(0.7 * GIB) + 64 * MIB,
          can_undo: true,
        },
      ],
    };

    const batchPage2: WofBatchListDto = {
      ...batchPage1,
      has_more: false,
      recovered_interrupted_count: 0,
      items: [
        {
          batch_id: "wof-b-3",
          volume: "D:",
          volume_serial: 99999,
          root_path: "D:\\Tools\\OldTool",
          algorithm: "lzx",
          created_at_ms: now - 86_400_000,
          updated_at_ms: now - 40_000_000,
          status: "undone",
          total_candidates: 2_200,
          files_compressed: 2_200,
          files_skipped: 0,
          files_failed: 0,
          before_physical_bytes: 2 * GIB,
          after_physical_bytes: 1 * GIB,
          saved_bytes: 1 * GIB,
          undone_at_ms: now - 40_000_000,
          undoable_files: 0,
          undone_files: 2_195,
          undo_skipped_changed_files: 5,
          undo_failed_files: 0,
          undo_required_space_bytes: 0,
          can_undo: false,
        },
      ],
    };

    let undoneB1 = false;
    const listWofBatches = vi.fn().mockImplementation(async (req) => {
      if ((req?.offset ?? 0) > 0) {
        return batchPage2;
      }
      if (undoneB1) {
        return {
          ...batchPage1,
          has_more: false,
          recovered_interrupted_count: 0,
          summary: {
            ...batchPage1.summary,
            active_undoable_batches: 1,
            undone_batches: 2,
          },
          items: [
            {
              ...batchPage1.items[0]!,
              status: "undone",
              can_undo: false,
              undoable_files: 0,
              undone_files: 1_896,
              undo_skipped_changed_files: 4,
              undone_at_ms: now,
            },
            batchPage1.items[1]!,
          ],
        } satisfies WofBatchListDto;
      }
      return batchPage1;
    });

    const undoWofBatch = vi.fn().mockImplementation(
      async (): Promise<UndoWofBatchResultDto> => {
        undoneB1 = true;
        return {
          batch: {
            ...batchPage1.items[0]!,
            status: "undone",
            can_undo: false,
            undoable_files: 0,
            undone_files: 1_896,
            undo_skipped_changed_files: 4,
            undone_at_ms: now,
          },
          already_undone: false,
          cancelled: false,
          decompressed_count: 1_896,
          skipped_changed_count: 4,
          failed_count: 0,
          remaining_undoable_count: 0,
          physical_bytes_before: Math.round(1.8 * GIB),
          physical_bytes_after: 3 * GIB,
          audit_log_id: 77,
          warnings: ["4 个文件在压缩后被更新替换，已安全跳过"],
        };
      },
    );

    const onGovernanceMutated = vi.fn();
    const bridge: DesktopBridge = {
      ...baseBridge,
      listWofBatches,
      undoWofBatch,
    };
    setDesktopBridgeForTests(bridge);

    render(
      <GovernancePage
        selectedVolume="C:"
        quarantinePolicy="auto"
        onChangeQuarantinePolicy={vi.fn()}
        initialTab="quarantine"
        onGovernanceMutated={onGovernanceMutated}
      />,
    );

    // KPI tile & cross-tab interrupted WOF alert are visible
    const kpiWof = await screen.findByTestId("kpi-wof");
    expect(kpiWof).toHaveTextContent("2 批可还原");
    expect(kpiWof).toHaveTextContent("1 中断");
    expect(
      screen.getByTestId("gov-alert-wof-interrupted"),
    ).toHaveTextContent("已中断的 WOF 透明压缩批次");

    // Click KPI to switch to WOF tab
    await user.click(kpiWof);
    expect(await screen.findByTestId("gov-panel-wof")).toBeInTheDocument();
    expect(
      screen.getByTestId("wof-recovered-interrupted-banner"),
    ).toBeInTheDocument();
    expect(screen.getByTestId("wof-batch-row-wof-b-1")).toBeInTheDocument();
    expect(screen.getByTestId("wof-batch-row-wof-b-2")).toBeInTheDocument();

    // Load page 2 via pagination button
    await user.click(screen.getByTestId("btn-wof-load-more"));
    await waitFor(() => {
      expect(listWofBatches).toHaveBeenCalledWith(
        expect.objectContaining({ offset: 2 }),
      );
    });
    expect(await screen.findByTestId("wof-batch-row-wof-b-3")).toBeInTheDocument();
    expect(
      screen.getByTestId("wof-batch-skipped-changed-wof-b-3"),
    ).toHaveTextContent("升级跳过 5");

    // Filter by status
    await user.selectOptions(screen.getByTestId("wof-status-filter"), "completed");
    await waitFor(() => {
      expect(listWofBatches).toHaveBeenCalledWith(
        expect.objectContaining({ status: "completed", offset: 0 }),
      );
    });

    // Click one-click undo on wof-b-1
    await user.click(screen.getByTestId("btn-wof-undo-wof-b-1"));
    const modal = await screen.findByTestId("wof-undo-confirm-modal");
    expect(within(modal).getByText(/undo_skipped_changed/)).toBeInTheDocument();
    await user.click(screen.getByTestId("btn-wof-undo-confirm"));

    await waitFor(() => {
      expect(undoWofBatch).toHaveBeenCalledWith(
        expect.objectContaining({ batch_id: "wof-b-1" }),
      );
    });
    expect(await screen.findByTestId("gov-feedback")).toHaveTextContent(
      "安全跳过 4 个升级/变更文件",
    );
    expect(onGovernanceMutated).toHaveBeenCalledWith(["C:\\Program Files\\ToolA"]);
  });
});
