import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  didActionRemoveOrReplaceSource,
  getDefaultEnvMigrationMode,
  InspectorDrawer,
  resolveGovernanceTabForResult,
} from "../components/InspectorDrawer";
import {
  DesktopCommandError,
  setDesktopBridgeForTests,
  type DesktopBridge,
} from "../services/bridge";
import type {
  ActionDryRunPlanDto,
  ActionExecutionResultDto,
  DirectoryProfileDto,
  OperationProgressEventDto,
  RemediationActionRequest,
  RemediationInspectionDto,
} from "../types/ipc";

const GIB = 1024 * 1024 * 1024;

function makeUvInspection(): RemediationInspectionDto {
  return {
    volume: "C:",
    path_hash: "4b120e8891a2c304",
    name: "uv\\cache",
    full_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
    is_dir: true,
    allocated_bytes: 11 * GIB,
    logical_bytes: 11 * GIB,
    file_count: 42_000,
    dir_count: 2_800,
    delta_bytes: 4 * GIB,
    risk_state: "safe",
    identity: "Python uv / uvx 包缓存",
    category: "ai",
    origin_kind: "yaml_rule",
    rule_id: "ai-uv-cache",
    explain_summary: "AI 工具与 MCP 下载的 Python wheel 缓存，长期只增不减。",
    explain_impact: "清空不影响已有虚拟环境，仅下次安装新包按需下载。",
    is_protected_delete: false,
    delete_block_reason: null,
    is_protected_junction: false,
    junction_block_reason: null,
    is_reparse_point: false,
    is_cloud_placeholder: false,
    actions: [
      {
        action_id: "act-cmd",
        kind: "command",
        label: "使用官方命令精准裁剪旧缓存",
        requires_elevation: false,
        template_id: "uv_cache_prune",
        template_params: {},
        guide: null,
        default_target_path: null,
        env_var: null,
        default_subdir: null,
      },
      {
        action_id: "act-quarantine",
        kind: "quarantine",
        label: "移入隔离区清理",
        requires_elevation: false,
        template_id: null,
        template_params: {},
        guide: null,
        default_target_path: null,
        env_var: null,
        default_subdir: null,
      },
    ],
    companion_env_redirect: {
      env_var: "UV_CACHE_DIR",
      label: "配置 UV_CACHE_DIR 引流至其他盘",
      default_target_path: "D:\\DevCache\\uv",
      current_value: null,
      already_redirected: false,
    },
    available_target_drives: [
      {
        volume: "D:",
        label: "Data",
        free_bytes: 500 * GIB,
        total_capacity: 1024 * GIB,
        is_ntfs: true,
      },
    ],
    default_quarantine_policy: "auto",
  };
}

function makeProfile(): DirectoryProfileDto {
  return {
    path_hash: "4b120e8891a2c304",
    path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
    allocated_bytes: 11 * GIB,
    logical_bytes: 11 * GIB,
    file_count: 42_000,
    dir_count: 2_800,
    depth2_subdirs: ["archive-v0", "wheels-v3"],
    extensions_top: [
      {
        extension: ".whl",
        bytes: 7 * GIB,
        file_count: 1800,
        share_bps: 6400,
        label: ".whl (64%)",
      },
    ],
    other_extensions_bytes: 4 * GIB,
    latest_modified_ms: 1_765_100_000_000,
    last_modified_days_ago: 0,
    associated_executable: "C:\\Users\\Alice\\.local\\bin\\uv.exe",
    authenticode: null,
    signer_summary: "Astral Software Inc.",
    file_contents_read: false,
  };
}

afterEach(() => {
  setDesktopBridgeForTests(null);
});

describe("InspectorDrawer (P3.5)", () => {
  it("runs 1-3 step flow: identity + Layer 2 profile, Dry-run action switching, Restart Manager lock blocking, honest same-drive staging, and companion env execution", async () => {
    const user = userEvent.setup();
    let lockedOnce = true;

    const previewMock = vi.fn().mockImplementation(
      async (req): Promise<ActionDryRunPlanDto> => {
        if (req.action_kind === "quarantine") {
          if (lockedOnce) {
            return {
              can_execute: false,
              blocked_code: "locked_by_processes",
              blocked_reason: "被 uv.exe 占用",
              action_kind: "quarantine",
              requires_elevation: false,
              locking_processes: [
                {
                  pid: 5512,
                  app_name: "uv.exe",
                  service_short_name: null,
                  app_type: "console",
                  restartable: true,
                  executable_path: "C:\\Users\\Alice\\.local\\bin\\uv.exe",
                },
              ],
              preview_commands: ["Quarantine(C:\\Users\\Alice\\AppData\\Local\\uv\\cache)"],
              reversibility: "7 天可原位恢复",
              honest_space_label: "预检未通过（进程占用）",
              immediate_reclaim_bytes: 0,
              staged_pending_bytes: 0,
              quarantine_location_mode: null,
              quarantine_destination: null,
              retention_days: 7,
              warnings: [],
              companion_env_preview: null,
            };
          }
          const isSame = req.quarantine_policy === "force_same_drive";
          return {
            can_execute: true,
            blocked_code: null,
            blocked_reason: null,
            action_kind: "quarantine",
            requires_elevation: false,
            locking_processes: [],
            preview_commands: [
              isSame
                ? "Same-Drive Stage -> C:\\ProgramData\\DiskPulse\\Quarantine"
                : "Cross-Drive Quarantine -> D:\\.DiskPulseQuarantine",
            ],
            reversibility: "7 天观察期，到期仅提醒不静默删除。",
            honest_space_label: isSame
              ? "同盘暂存 11.0 GB（清空隔离区后实释 C:）"
              : "实释 C: 11.0 GB（跨盘隔离立即生效）",
            immediate_reclaim_bytes: isSame ? 0 : 11 * GIB,
            staged_pending_bytes: isSame ? 11 * GIB : 0,
            quarantine_location_mode: isSame ? "same_drive" : "cross_drive",
            quarantine_destination: isSame
              ? "C:\\ProgramData\\DiskPulse\\Quarantine"
              : "D:\\.DiskPulseQuarantine",
            retention_days: 7,
            warnings: [],
            companion_env_preview: req.apply_companion_env_redirect
              ? "顺手防复发：HKCU\\Environment\\UV_CACHE_DIR = D:\\DevCache\\uv"
              : null,
          };
        }

        return {
          can_execute: true,
          blocked_code: null,
          blocked_reason: null,
          action_kind: "command",
          requires_elevation: false,
          locking_processes: [],
          preview_commands: ["uv cache prune"],
          reversibility: "纯缓存自动重建",
          honest_space_label: "官方命令精准清理",
          immediate_reclaim_bytes: 0,
          staged_pending_bytes: 0,
          quarantine_location_mode: null,
          quarantine_destination: null,
          retention_days: null,
          warnings: [],
          companion_env_preview: req.apply_companion_env_redirect
            ? "顺手防复发：HKCU\\Environment\\UV_CACHE_DIR = D:\\DevCache\\uv"
            : null,
        };
      },
    );

    const executeMock = vi.fn().mockResolvedValue({
      success: true,
      action_kind: "quarantine",
      summary: "已原子暂存至同盘隔离区（11.0 GB 待清空，当前 C: 实释 0 B）",
      steps: [
        { label: "1/3 [Preflight] 通过", status: "ok", detail: null },
        { label: "2/3 [Same-Drive] 已移入同盘隔离区", status: "ok", detail: null },
        {
          label: "顺手防复发已生效：UV_CACHE_DIR = D:\\DevCache\\uv",
          status: "ok",
          detail: null,
        },
      ],
      immediate_reclaim_bytes: 0,
      staged_pending_bytes: 11 * GIB,
      quarantine_location_mode: "same_drive",
      quarantine_item_id: "q-001",
      junction_entry_id: null,
      companion_env_applied: true,
      companion_env_summary: "UV_CACHE_DIR=D:\\DevCache\\uv",
      warnings: [],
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
    } satisfies ActionExecutionResultDto);

    const bridge = {
      inspectRemediationTarget: vi.fn().mockResolvedValue(makeUvInspection()),
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      previewRemediationAction: previewMock,
      executeRemediationAction: executeMock,
    } as unknown as DesktopBridge;
    setDesktopBridgeForTests(bridge);

    const onCompleted = vi.fn();
    const onClose = vi.fn();

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: "4b120e8891a2c304",
          full_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
          display_name: "Python uv / uvx 包缓存",
        }}
        quarantinePolicy="auto"
        onClose={onClose}
        onActionCompleted={onCompleted}
      />,
    );

    // Identity, header size + profile (zero file contents read, details collapsed by default)
    await waitFor(() => {
      expect(screen.getByTestId("drawer-summary-section")).toBeInTheDocument();
      expect(screen.getByTestId("drawer-header-size")).toHaveTextContent("11.0 GB");
      expect(screen.getByTestId("command-preview-summary")).toHaveTextContent(
        "执行计划",
      );
    });
    expect(screen.queryByTestId("drawer-code-preview")).not.toBeInTheDocument();
    await user.click(screen.getByTestId("btn-toggle-command-preview"));
    expect(screen.getByTestId("drawer-code-preview")).toHaveTextContent(
      "uv cache prune",
    );
    expect(screen.getByTestId("drawer-full-path")).toHaveTextContent(
      "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
    );
    expect(screen.getByTestId("profile-privacy-badge")).toHaveTextContent(
      "零文件内容读取",
    );
    expect(screen.getByTestId("drawer-elevation-tag")).toHaveTextContent(
      "免 UAC",
    );
    expect(screen.getByTestId("companion-env-toggle")).toBeInTheDocument();

    // Switch to Quarantine tab -> initially blocked by Restart Manager lock
    await user.click(screen.getByTestId("action-tab-1"));
    await waitFor(() => {
      expect(screen.getByTestId("drawer-lock-warning")).toHaveTextContent(
        "uv.exe (PID 5512)",
      );
    });
    expect(screen.getByTestId("btn-execute-action")).toBeDisabled();

    // Release process lock and click recheck -> safe target defaults to direct_delete;
    // switch to quarantine mode to pick honest same-drive policy
    lockedOnce = false;
    await user.click(screen.getByTestId("btn-recheck-locks"));
    await waitFor(() => {
      expect(screen.queryByTestId("drawer-lock-warning")).not.toBeInTheDocument();
      expect(screen.getByTestId("btn-execute-action")).toBeEnabled();
    });
    expect(screen.getByTestId("drawer-clean-mode-direct")).toHaveAttribute(
      "aria-checked",
      "true",
    );
    expect(
      screen.queryByTestId("select-quarantine-policy"),
    ).not.toBeInTheDocument();

    await user.click(screen.getByTestId("drawer-clean-mode-quarantine"));
    await waitFor(() => {
      expect(screen.getByTestId("select-quarantine-policy")).toBeInTheDocument();
    });

    await user.selectOptions(
      screen.getByTestId("select-quarantine-policy"),
      "force_same_drive",
    );
    await waitFor(() => {
      expect(screen.getByTestId("drawer-honest-space-label")).toHaveTextContent(
        "同盘暂存 11.0 GB",
      );
    });

    // Execute Step 3 with companion env redirect enabled
    await user.click(screen.getByTestId("btn-execute-action"));
    await waitFor(() => {
      expect(executeMock).toHaveBeenCalledWith(
        expect.objectContaining({
          action_kind: "quarantine",
          clean_mode: "quarantine",
          quarantine_policy: "force_same_drive",
          apply_companion_env_redirect: true,
          companion_env_redirect: {
            env_var: "UV_CACHE_DIR",
            target_path: "D:\\DevCache\\uv",
          },
        }),
      );
      expect(screen.getByTestId("drawer-exec-companion-env")).toHaveTextContent(
        "UV_CACHE_DIR=D:\\DevCache\\uv",
      );
    });
    expect(onCompleted).toHaveBeenCalledTimes(1);

    // Step log is collapsed by default in Result View and expands to full step details on demand
    expect(screen.queryByTestId("drawer-exec-log")).not.toBeInTheDocument();
    await user.click(screen.getByTestId("btn-toggle-exec-log"));
    expect(screen.getByTestId("drawer-exec-log")).toHaveTextContent(
      "UV_CACHE_DIR = D:\\DevCache\\uv",
    );

    // Escape closes the drawer
    await user.keyboard("{Escape}");
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("locks hardcoded forbidden system directories with red guardrail banner and no execute button", async () => {
    const forbiddenInspection: RemediationInspectionDto = {
      ...makeUvInspection(),
      path_hash: "1000000000000021",
      name: "System32",
      full_path: "C:\\Windows\\System32",
      risk_state: "forbidden",
      identity: "Windows System32 核心系统目录",
      origin_kind: "system_blacklist",
      is_protected_delete: true,
      delete_block_reason: "C:\\Windows\\System32 属于硬编码系统核心目录，严禁删除或迁移。",
      is_protected_junction: true,
      junction_block_reason: "禁止建立 Junction",
      actions: [],
      companion_env_redirect: null,
    };

    const bridge = {
      inspectRemediationTarget: vi.fn().mockResolvedValue(forbiddenInspection),
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      previewRemediationAction: vi.fn(),
      executeRemediationAction: vi.fn(),
    } as unknown as DesktopBridge;
    setDesktopBridgeForTests(bridge);

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: "1000000000000021",
          full_path: "C:\\Windows\\System32",
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("drawer-forbidden-guard")).toBeInTheDocument();
    });
    expect(screen.getByTestId("drawer-forbidden-guard")).toHaveTextContent(
      "系统核心目录，禁止删除、隔离或建立 Junction",
    );
    expect(screen.queryByTestId("btn-execute-action")).not.toBeInTheDocument();
  });

  it("renders container drill-down navigation card with subtree summary & highlights instead of red lockout for C:\\Users", async () => {
    const user = userEvent.setup();
    const onInspectTarget = vi.fn();
    const onDrillDownContainer = vi.fn();

    const usersContainerInspection: RemediationInspectionDto = {
      ...makeUvInspection(),
      path_hash: "1000000000000010",
      name: "Users",
      full_path: "C:\\Users",
      allocated_bytes: 66_900_000_000,
      logical_bytes: 66_900_000_000,
      risk_state: "unknown",
      identity: "用户目录容器（内含软件数据与缓存）",
      category: null,
      origin_kind: "structural_container",
      is_container: true,
      subtree_summary: {
        safe_bytes: 8_400_000_000,
        safe_count: 3,
        command_bytes: 12_000_000_000,
        command_count: 1,
        migrate_bytes: 19_200_000_000,
        migrate_count: 2,
      },
      container_highlights: [
        {
          path_hash: "8f3a12c09d4e5510",
          name: "models",
          full_path: "C:\\Users\\Alice\\.ollama\\models",
          relative_path: "Alice\\.ollama\\models",
          allocated_bytes: 19_200_000_000,
          risk_state: "migrate",
          identity: "Ollama 本地模型权重",
          is_dir: true,
          is_container: false,
        },
      ],
      rule_id: null,
      explain_summary:
        "Windows 用户数据总目录：不可整目录删除或搬家，但内部包含大量软件缓存、模型数据与个人文件。",
      explain_impact: "请下钻到具体软件或个人子目录后再执行清理或无损搬家。",
      is_protected_delete: true,
      delete_block_reason: "top-level Windows structural container root cannot be deleted or quarantined",
      is_protected_junction: true,
      junction_block_reason: "NTFS Junction is forbidden on top-level Windows structural container roots",
      actions: [],
      companion_env_redirect: null,
    };

    const bridge = {
      inspectRemediationTarget: vi.fn().mockResolvedValue(usersContainerInspection),
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      previewRemediationAction: vi.fn(),
      executeRemediationAction: vi.fn(),
    } as unknown as DesktopBridge;
    setDesktopBridgeForTests(bridge);

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: "1000000000000010",
          full_path: "C:\\Users",
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
        onInspectTarget={onInspectTarget}
        onDrillDownContainer={onDrillDownContainer}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("drawer-container-nav")).toBeInTheDocument();
    });
    expect(screen.queryByTestId("drawer-forbidden-guard")).not.toBeInTheDocument();
    expect(screen.queryByTestId("btn-copy-diagnostic-summary")).not.toBeInTheDocument();
    expect(screen.getByTestId("drawer-container-summary")).toHaveTextContent("可直清");
    expect(screen.getByTestId("drawer-container-summary")).toHaveTextContent("建议搬家");

    await user.click(screen.getByText("Ollama 本地模型权重"));
    expect(onInspectTarget).toHaveBeenCalledWith({
      volume: "C:",
      path_hash: "8f3a12c09d4e5510",
      full_path: "C:\\Users\\Alice\\.ollama\\models",
      display_name: "Ollama 本地模型权重",
    });

    await user.click(screen.getByTestId("btn-drawer-drill-container"));
    expect(onDrillDownContainer).toHaveBeenCalledWith({
      volume: "C:",
      pathHash: "1000000000000010",
      fullPath: "C:\\Users",
    });
  });

  it("copies a redacted external diagnostic summary with diskpulse-cli command for an unknown directory", async () => {
    const user = userEvent.setup();
    const writeTextMock = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText: writeTextMock },
      configurable: true,
    });
    const unknownInspection: RemediationInspectionDto = {
      ...makeUvInspection(),
      path_hash: "6a8800ff1290cafe",
      name: "blobs",
      full_path: "C:\\Users\\Alice\\AppData\\Local\\open-agent-sandbox\\blobs",
      risk_state: "unknown",
      identity: "未识别目录 (blobs)",
      origin_kind: null,
      rule_id: null,
      actions: [],
      companion_env_redirect: null,
    };

    const bridge = {
      inspectRemediationTarget: vi.fn().mockResolvedValue(unknownInspection),
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      previewRemediationAction: vi.fn(),
      executeRemediationAction: vi.fn(),
    } as unknown as DesktopBridge;
    setDesktopBridgeForTests(bridge);

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: "6a8800ff1290cafe",
          full_path: "C:\\Users\\Alice\\AppData\\Local\\open-agent-sandbox\\blobs",
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("btn-copy-diagnostic-summary")).toBeInTheDocument();
    });

    await user.click(screen.getByTestId("btn-copy-diagnostic-summary"));
    expect(writeTextMock).toHaveBeenCalledTimes(1);
    const copied = String(writeTextMock.mock.calls[0]?.[0] ?? "");
    expect(copied).toContain("%USERPROFILE%\\AppData\\Local\\open-agent-sandbox\\blobs");
    expect(copied).not.toContain("Alice");
    expect(copied).toContain("diskpulse-cli inspect");
  });

  it("redacts custom non-C:\\Users profile paths across path, depth2_subdirs, and signer_summary and surfaces clipboard errors", async () => {
    const user = userEvent.setup();
    const writeTextMock = vi
      .fn()
      .mockResolvedValueOnce(undefined)
      .mockRejectedValueOnce(new Error("Clipboard permission denied"));
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText: writeTextMock },
      configurable: true,
    });

    const customProfileParentInspection: RemediationInspectionDto = {
      ...makeUvInspection(),
      path_hash: "7b9900ff1290cafe",
      name: "Profiles",
      full_path: "D:\\Profiles",
      risk_state: "unknown",
      rule_id: null,
      origin_kind: "unknown",
      actions: [],
    };
    const customProfileDto: DirectoryProfileDto = {
      ...makeProfile(),
      path_hash: "7b9900ff1290cafe",
      depth2_subdirs: ["John Doe", "John Doe\\AppData", "Public"],
      signer_summary: "Signed by Acme (D:\\Profiles\\John Doe\\tool.exe)",
    };

    const bridge = {
      inspectRemediationTarget: vi
        .fn()
        .mockResolvedValue(customProfileParentInspection),
      getNodeProfile: vi.fn().mockResolvedValue(customProfileDto),
      previewRemediationAction: vi.fn(),
      executeRemediationAction: vi.fn(),
    } as unknown as DesktopBridge;
    setDesktopBridgeForTests(bridge);

    render(
      <InspectorDrawer
        target={{
          volume: "D:",
          path_hash: "7b9900ff1290cafe",
          full_path: "D:\\Profiles",
        }}
        userProfile={"D:\\Profiles\\John Doe"}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("btn-copy-diagnostic-summary")).toBeInTheDocument();
    });

    // 1. Success path: depth2_subdirs and signer_summary must not leak `John Doe`
    await user.click(screen.getByTestId("btn-copy-diagnostic-summary"));
    expect(writeTextMock).toHaveBeenCalledTimes(1);
    const copied = String(writeTextMock.mock.calls[0]?.[0] ?? "");
    expect(copied).not.toContain("John Doe");
    expect(copied).toContain("%USERPROFILE%");
    expect(copied).toContain("Public");
    expect(copied).toContain("Signed by Acme (%USERPROFILE%\\tool.exe)");

    // 2. Failure path: clipboard rejection surfaces visible error instead of false success
    await user.click(screen.getByTestId("btn-copy-diagnostic-summary"));
    await waitFor(() => {
      expect(screen.getByTestId("diagnostic-copy-error")).toHaveTextContent(
        "复制失败",
      );
    });
    expect(
      screen.getByTestId("btn-copy-diagnostic-summary"),
    ).not.toHaveTextContent("已复制脱敏诊断摘要");
  });

  it("clears previous inspection immediately on target switch and never deadlocks executing state", async () => {
    const user = userEvent.setup();
    const targetA = {
      volume: "C:",
      path_hash: "4b120e8891a2c304",
      full_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
      display_name: "Target A",
    };
    const targetB = {
      volume: "C:",
      path_hash: "9999000000000002",
      full_path: "C:\\Users\\Alice\\AppData\\Local\\pip\\cache",
      display_name: "Target B",
    };

    let resolveInspectB!: (v: RemediationInspectionDto) => void;
    let resolveExecuteA!: (v: ActionExecutionResultDto) => void;

    const inspectMock = vi.fn().mockImplementation((params: { full_path: string }) => {
      if (params.full_path === targetA.full_path) {
        return Promise.resolve(makeUvInspection());
      }
      return new Promise<RemediationInspectionDto>((res) => {
        resolveInspectB = res;
      });
    });
    const previewMock = vi.fn().mockResolvedValue({
      can_execute: true,
      blocked_code: null,
      blocked_reason: null,
      action_kind: "command",
      requires_elevation: false,
      locking_processes: [],
      preview_commands: ["uv cache prune"],
      reversibility: "可重新下载重建",
      honest_space_label: "将回收缓存空间",
      immediate_reclaim_bytes: 0,
      staged_pending_bytes: 0,
      quarantine_location_mode: null,
      quarantine_destination: null,
      retention_days: 7,
      warnings: [],
      companion_env_preview: null,
    } satisfies ActionDryRunPlanDto);
    const executeMock = vi.fn().mockImplementation(
      () =>
        new Promise<ActionExecutionResultDto>((res) => {
          resolveExecuteA = res;
        }),
    );

    const bridge = {
      inspectRemediationTarget: inspectMock,
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      previewRemediationAction: previewMock,
      executeRemediationAction: executeMock,
    } as unknown as DesktopBridge;
    setDesktopBridgeForTests(bridge);

    const { rerender } = render(
      <InspectorDrawer
        target={targetA}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("btn-execute-action")).toBeEnabled();
    });

    // Start executing Target A, then immediately switch to Target B before execution finishes.
    await user.click(screen.getByTestId("btn-execute-action"));
    expect(screen.getByTestId("btn-close-drawer")).toBeDisabled();

    rerender(
      <InspectorDrawer
        target={targetB}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    // Target A's inspection & execute button must disappear immediately while Target B loads.
    expect(screen.queryByTestId("drawer-summary-section")).not.toBeInTheDocument();
    expect(screen.getByTestId("drawer-full-path")).toHaveTextContent(
      targetB.full_path,
    );

    // Finish Target A execution while viewing Target B -> executing lock MUST clear cleanly.
    resolveExecuteA({
      success: true,
      action_kind: "command",
      summary: "ok",
      steps: [],
      immediate_reclaim_bytes: 0,
      staged_pending_bytes: 0,
      quarantine_location_mode: null,
      quarantine_item_id: null,
      junction_entry_id: null,
      companion_env_applied: false,
      companion_env_summary: null,
      warnings: [],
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
    });

    await waitFor(() => {
      expect(screen.getByTestId("btn-close-drawer")).toBeEnabled();
    });

    // Finish Target B inspection cleanly so no pending promise leaks.
    resolveInspectB({
      ...makeUvInspection(),
      path_hash: targetB.path_hash,
      full_path: targetB.full_path,
      identity: "pip cache",
    });
    await waitFor(() => {
      expect(screen.getByTestId("drawer-summary-section")).toBeInTheDocument();
    });
  });

  it("synchronizes Step 3 companion env redirect target path with Step 2 migrate drive/path changes (REV-R1-058)", async () => {
    const user = userEvent.setup();
    const ollamaInspection: RemediationInspectionDto = {
      ...makeUvInspection(),
      path_hash: "aa11223344556677",
      name: "models",
      full_path: "C:\\Users\\Alice\\.ollama\\models",
      risk_state: "migrate",
      identity: "Ollama 本地大模型权重",
      rule_id: "ai-ollama-models",
      actions: [
        {
          action_id: "act-migrate",
          kind: "migrate",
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
        label: "配置 OLLAMA_MODELS 防复发",
        default_target_path: "D:\\AIModels\\Ollama",
        current_value: null,
        already_redirected: false,
      },
      available_target_drives: [
        {
          volume: "D:",
          label: "Data",
          free_bytes: 500 * GIB,
          total_capacity: 1024 * GIB,
          is_ntfs: true,
        },
        {
          volume: "E:",
          label: "Models",
          free_bytes: 900 * GIB,
          total_capacity: 2048 * GIB,
          is_ntfs: true,
        },
      ],
    };

    const previewMock = vi.fn().mockImplementation(async (req) => ({
      can_execute: true,
      blocked_code: null,
      blocked_reason: null,
      action_kind: "migrate" as const,
      requires_elevation: false,
      locking_processes: [],
      preview_commands: [`JunctionMigrate -> ${req.target_path}`],
      reversibility: "6 步事务状态机保护",
      honest_space_label: "实释 C: 11.0 GB",
      immediate_reclaim_bytes: 11 * GIB,
      staged_pending_bytes: 0,
      quarantine_location_mode: null,
      quarantine_destination: req.target_path,
      retention_days: null,
      warnings: [],
      companion_env_preview: req.companion_env_redirect
        ? `顺手防复发：${req.companion_env_redirect.env_var}=${req.companion_env_redirect.target_path}`
        : null,
    }));

    const executeMock = vi.fn().mockResolvedValue({
      success: true,
      action_kind: "migrate",
      summary: "已无损搬家至 E:\\AIModels\\Ollama",
      steps: [],
      immediate_reclaim_bytes: 11 * GIB,
      staged_pending_bytes: 0,
      quarantine_location_mode: null,
      quarantine_item_id: null,
      junction_entry_id: "j-1",
      companion_env_applied: true,
      companion_env_summary: "OLLAMA_MODELS=E:\\Custom\\Ollama",
      warnings: [],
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
    } satisfies ActionExecutionResultDto);

    setDesktopBridgeForTests({
      inspectRemediationTarget: vi.fn().mockResolvedValue(ollamaInspection),
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      previewRemediationAction: previewMock,
      executeRemediationAction: executeMock,
    } as unknown as DesktopBridge);

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: "aa11223344556677",
          full_path: "C:\\Users\\Alice\\.ollama\\models",
          display_name: "Ollama 本地大模型权重",
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("companion-env-target-code")).toHaveTextContent(
        "OLLAMA_MODELS=D:\\AIModels\\Ollama",
      );
    });

    // E3.1: duplicate target-drive dropdown is removed; switch target drive via drive pill D: -> E:
    expect(screen.queryByTestId("select-target-drive")).not.toBeInTheDocument();
    await user.click(screen.getByTestId("target-drive-pill-E:"));
    expect(screen.getByTestId("companion-env-target-code")).toHaveTextContent(
      "OLLAMA_MODELS=E:\\AIModels\\Ollama",
    );

    // Manually edit path to E:\Custom\Ollama -> both Dry-run preview and execute payload must use it
    const pathInput = screen.getByTestId("input-target-path");
    await user.clear(pathInput);
    await user.type(pathInput, "E:\\Custom\\Ollama");

    const toggleCmdBtn = await screen.findByTestId("btn-toggle-command-preview");
    await user.click(toggleCmdBtn);
    await waitFor(() => {
      expect(screen.getByTestId("drawer-code-preview")).toHaveTextContent(
        "OLLAMA_MODELS=E:\\Custom\\Ollama",
      );
    });

    await user.click(screen.getByTestId("btn-execute-action"));
    await waitFor(() => {
      expect(executeMock).toHaveBeenCalledWith(
        expect.objectContaining({
          action_kind: "migrate",
          target_path: "E:\\Custom\\Ollama",
          apply_companion_env_redirect: true,
          companion_env_redirect: {
            env_var: "OLLAMA_MODELS",
            target_path: "E:\\Custom\\Ollama",
          },
        }),
      );
    });
  });

  it("classifies source-removing vs non-removing actions accurately and refreshes inspection after env_redirect (REV-R1-055)", async () => {
    const baseHelper = {
      backend_kind: "on_demand_helper" as const,
      state: "stopped" as const,
      helper_pid: null,
      is_elevated: false,
      pipe_name: null,
      uptime_ms: null,
      idle_timeout_ms: 300_000,
      remaining_idle_ms: null,
      last_error: null,
    };
    const mkRes = (
      overrides: Partial<ActionExecutionResultDto>,
    ): ActionExecutionResultDto => ({
      success: true,
      action_kind: "env_redirect",
      summary: "ok",
      steps: [],
      immediate_reclaim_bytes: 0,
      staged_pending_bytes: 0,
      quarantine_location_mode: null,
      quarantine_item_id: null,
      junction_entry_id: null,
      companion_env_applied: false,
      companion_env_summary: null,
      warnings: [],
      helper_status: baseHelper,
      ...overrides,
    });

    expect(
      didActionRemoveOrReplaceSource(mkRes({ action_kind: "env_redirect" }), {
        volume: "C:",
        full_path: "C:\\Users\\Alice\\.ollama\\models",
        action_kind: "env_redirect",
        template_params: {},
        env_migration_mode: "redirect_only",
        apply_companion_env_redirect: false,
      }),
    ).toBe(false);
    expect(
      didActionRemoveOrReplaceSource(mkRes({ action_kind: "env_redirect" }), {
        volume: "C:",
        full_path: "C:\\Users\\Alice\\.ollama\\models",
        action_kind: "env_redirect",
        template_params: {},
        env_migration_mode: "copy_and_keep_source",
        apply_companion_env_redirect: false,
      }),
    ).toBe(false);
    expect(
      didActionRemoveOrReplaceSource(
        mkRes({ action_kind: "env_redirect", immediate_reclaim_bytes: 1024 }),
        {
          volume: "C:",
          full_path: "C:\\Users\\Alice\\.ollama\\models",
          action_kind: "env_redirect",
          template_params: {},
          env_migration_mode: "move_to_target",
          apply_companion_env_redirect: false,
        },
      ),
    ).toBe(true);
    expect(
      didActionRemoveOrReplaceSource(
        mkRes({
          action_kind: "env_redirect",
          warnings: ["已完整保留旧目录快照（暂不计入释放空间）"],
        }),
        {
          volume: "C:",
          full_path: "C:\\Users\\Alice\\.ollama\\models",
          action_kind: "env_redirect",
          template_params: {},
          env_migration_mode: "move_to_target",
          apply_companion_env_redirect: false,
        },
      ),
    ).toBe(false);
    expect(
      didActionRemoveOrReplaceSource(
        mkRes({
          action_kind: "quarantine",
          summary: "已跨盘移入隔离区，C: 立即实释 1.0 GB（7 天可原位恢复；源目录本体已保留）",
        }),
      ),
    ).toBe(false);
    expect(
      didActionRemoveOrReplaceSource(
        mkRes({
          action_kind: "quarantine",
          summary: "已跨盘移入隔离区，C: 立即实释 1.0 GB（7 天可原位恢复）",
        }),
      ),
    ).toBe(true);
    expect(didActionRemoveOrReplaceSource(mkRes({ action_kind: "migrate" }))).toBe(
      true,
    );
    expect(didActionRemoveOrReplaceSource(mkRes({ action_kind: "command" }))).toBe(
      false,
    );
  });

  it("handles wsl_manage_move empty target_dir, custom target drive option, and background failure callback (REV-R1-065)", async () => {
    const user = userEvent.setup();
    const wslInspection: RemediationInspectionDto = {
      ...makeUvInspection(),
      path_hash: "bb22334455667788",
      name: "ext4.vhdx",
      full_path: "C:\\Users\\Alice\\AppData\\Local\\Packages\\Ubuntu\\ext4.vhdx",
      risk_state: "migrate",
      identity: "WSL2 虚拟盘",
      actions: [
        {
          action_id: "act-wsl-move",
          kind: "native_move",
          label: "WSL 原生迁移",
          requires_elevation: false,
          template_id: "wsl_manage_move",
          template_params: {
            distro: "Ubuntu",
            target_dir: "D:\\WSL\\Ubuntu",
          },
          guide: null,
          default_target_path: "D:\\WSL\\Ubuntu",
          env_var: null,
          default_subdir: "WSL\\Ubuntu",
        },
      ],
      companion_env_redirect: null,
    };

    const previewMock = vi.fn().mockImplementation(async (req) => ({
      can_execute: Boolean(req.target_path),
      blocked_code: req.target_path ? null : "invalid_request",
      blocked_reason: req.target_path ? null : "目标目录不能为空",
      action_kind: "native_move" as const,
      requires_elevation: false,
      locking_processes: [],
      preview_commands: ["wsl --manage Ubuntu --move"],
      reversibility: "官方原生迁移",
      honest_space_label: req.target_path ? "实释 C:" : "等待参数补全",
      immediate_reclaim_bytes: 0,
      staged_pending_bytes: 0,
      quarantine_location_mode: null,
      quarantine_destination: null,
      retention_days: null,
      warnings: [],
      companion_env_preview: null,
    }));

    let rejectExec!: (e: unknown) => void;
    const executeMock = vi.fn().mockImplementation(
      () =>
        new Promise<ActionExecutionResultDto>((_res, rej) => {
          rejectExec = rej;
        }),
    );

    setDesktopBridgeForTests({
      inspectRemediationTarget: vi.fn().mockResolvedValue(wslInspection),
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      previewRemediationAction: previewMock,
      executeRemediationAction: executeMock,
    } as unknown as DesktopBridge);

    const onActionFailed = vi.fn();
    const { rerender } = render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: "bb22334455667788",
          full_path: wslInspection.full_path,
          display_name: "WSL2 虚拟盘",
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
        onActionFailed={onActionFailed}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("input-target-path")).toHaveValue("D:\\WSL\\Ubuntu");
    });

    // Clearing targetPathInput must drop template_params.target_dir
    const pathInput = screen.getByTestId("input-target-path");
    await user.clear(pathInput);
    await waitFor(() => {
      const lastReq = previewMock.mock.calls.at(-1)?.[0];
      expect(lastReq?.target_path).toBeNull();
      expect(lastReq?.template_params?.target_dir).toBeUndefined();
    });

    // Typing an unlisted drive F:\WSL clears active pill state; clicking D: pill restores D:\WSL\Ubuntu
    await user.type(pathInput, "F:\\WSL\\Ubuntu");
    expect(screen.queryByTestId("select-target-drive")).not.toBeInTheDocument();
    expect(screen.getByTestId("target-drive-pill-D:")).not.toHaveClass(
      "is-active",
    );

    await user.click(screen.getByTestId("target-drive-pill-D:"));
    expect(pathInput).toHaveValue("D:\\WSL\\Ubuntu");
    expect(screen.getByTestId("target-drive-pill-D:")).toHaveClass("is-active");

    await waitFor(() => {
      expect(screen.getByTestId("btn-execute-action")).toBeEnabled();
    });

    // Start execution, switch target mid-flight, then fail -> onActionFailed must surface the error
    await user.click(screen.getByTestId("btn-execute-action"));
    rerender(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: "4b120e8891a2c304",
          full_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
          display_name: "uv cache",
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
        onActionFailed={onActionFailed}
      />,
    );

    rejectExec(
      new DesktopCommandError({
        code: "command_failed",
        message: "WSL 迁移被进程占用",
      }),
    );

    await waitFor(() => {
      expect(onActionFailed).toHaveBeenCalledWith(
        expect.objectContaining({ full_path: wslInspection.full_path }),
        expect.objectContaining({
          code: "command_failed",
          message: "WSL 迁移被进程占用",
        }),
      );
    });
  });

  it("auto-prefills DriverStore superseded oemN.inf packages and supports checkbox selection", async () => {
    const user = userEvent.setup();
    const driverInspection: RemediationInspectionDto = {
      volume: "C:",
      path_hash: "cc33445566778899",
      name: "FileRepository",
      full_path: "C:\\Windows\\System32\\DriverStore\\FileRepository",
      is_dir: true,
      allocated_bytes: 2_700_000_000,
      logical_bytes: 2_700_000_000,
      file_count: 1167,
      dir_count: 806,
      delta_bytes: null,
      risk_state: "command",
      identity: "Windows 驱动程序存储区（DriverStore）",
      category: "system",
      origin_kind: "yaml_rule",
      rule_id: "win-driverstore",
      explain_summary: "显卡等驱动多次升级后会保留大量历史旧驱动包。",
      explain_impact: "仅允许通过官方 pnputil 清理未使用的旧版第三方驱动。",
      is_protected_delete: true,
      delete_block_reason: "受保护路径",
      is_protected_junction: true,
      junction_block_reason: "受保护路径",
      is_reparse_point: false,
      is_cloud_placeholder: false,
      actions: [
        {
          action_id: "action-0-cmd-pnputil_delete_old_drivers",
          kind: "command",
          label: "使用 pnputil 安全清理过期旧驱动包",
          requires_elevation: true,
          template_id: "pnputil_delete_old_drivers",
          template_params: { oem_inf_names: "oem4.inf,oem45.inf" },
          guide: null,
          default_target_path: null,
          env_var: null,
          default_subdir: null,
        },
      ],
      companion_env_redirect: null,
      available_target_drives: [],
      default_quarantine_policy: "auto",
      driver_candidates: {
        total_third_party_count: 56,
        superseded_count: 2,
        unused_count: 3,
        recommended_oem_infs: ["oem4.inf", "oem45.inf"],
        warnings: [],
        candidates: [
          {
            published_name: "oem4.inf",
            original_name: "nvhda.inf",
            provider_name: "NVIDIA Corporation",
            class_name: "MEDIA",
            class_guid: "{4d36e96c-e325-11ce-bfc1-08002be10318}",
            driver_date: "06/01/2025",
            driver_version: "1.4.5.0",
            in_use: false,
            bound_devices: [],
            is_superseded: true,
            newer_published_name: "oem53.inf",
            newer_driver_version: "1.4.5.7 (07/22/2026)",
          },
          {
            published_name: "oem45.inf",
            original_name: "nvhda.inf",
            provider_name: "NVIDIA Corporation",
            class_name: "MEDIA",
            class_guid: "{4d36e96c-e325-11ce-bfc1-08002be10318}",
            driver_date: "01/20/2026",
            driver_version: "1.4.5.7",
            in_use: false,
            bound_devices: [],
            is_superseded: true,
            newer_published_name: "oem53.inf",
            newer_driver_version: "1.4.5.7 (07/22/2026)",
          },
          {
            published_name: "oem37.inf",
            original_name: "prnms009.inf",
            provider_name: "Microsoft",
            class_name: "Printer",
            class_guid: "{4d36e979-e325-11ce-bfc1-08002be10318}",
            driver_date: "06/21/2006",
            driver_version: "10.0.26100.1882",
            in_use: false,
            bound_devices: [],
            is_superseded: false,
            newer_published_name: null,
            newer_driver_version: null,
          },
        ],
      },
    };

    const previewMock = vi.fn().mockImplementation(async (req) => {
      const infs = (req.template_params?.oem_inf_names ?? "").trim();
      return {
        can_execute: infs.length > 0,
        blocked_code: infs.length > 0 ? null : "invalid_command_parameter",
        blocked_reason: infs.length > 0 ? null : "请在上方勾选要清理的历史旧驱动包（oemN.inf）",
        action_kind: "command",
        requires_elevation: true,
        locking_processes: [],
        preview_commands: infs
          ? infs.split(",").map((n: string) => `pnputil.exe /delete-driver ${n}`)
          : ["pnputil.exe /delete-driver <请勾选上方第三方旧驱动 oemN.inf>"],
        reversibility: "官方驱动存储清理接口",
        honest_space_label: infs ? "按官方受控接口精准清理" : "等待选择目标参数",
        immediate_reclaim_bytes: 0,
        staged_pending_bytes: 0,
        quarantine_location_mode: null,
        quarantine_destination: null,
        retention_days: null,
        warnings: [],
        companion_env_preview: null,
      } satisfies ActionDryRunPlanDto;
    });

    setDesktopBridgeForTests({
      inspectRemediationTarget: vi.fn().mockResolvedValue(driverInspection),
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      previewRemediationAction: previewMock,
      executeRemediationAction: vi.fn(),
    } as unknown as DesktopBridge);

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: "cc33445566778899",
          full_path: driverInspection.full_path,
          display_name: "DriverStore",
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("driver-store-picker")).toBeInTheDocument();
      expect(screen.getByTestId("btn-execute-action")).toBeEnabled();
    });

    // By default only superseded drivers appear; unused driver oem37.inf is cleanly tucked behind Advanced
    expect(screen.getByTestId("driver-store-picker")).toHaveTextContent("oem4.inf");
    expect(screen.getByTestId("driver-store-picker")).not.toHaveTextContent("oem37.inf");
    expect(screen.queryByTestId("driver-store-unused-hint")).not.toBeInTheDocument();

    // Expand Advanced to inspect unused drivers, risk hint, and manual INF input
    await user.click(screen.getByTestId("btn-driver-toggle-advanced"));
    expect(screen.getByTestId("driver-store-unused-hint")).toBeInTheDocument();
    expect(screen.getByLabelText(/已选第三方旧驱动/)).toHaveValue("oem4.inf,oem45.inf");

    // Select all unused adds oem37.inf and updates preview
    await user.click(screen.getByTestId("btn-driver-select-all"));
    await waitFor(() => {
      expect(screen.getByLabelText(/已选第三方旧驱动/)).toHaveValue(
        "oem4.inf,oem45.inf,oem37.inf",
      );
    });

    // Clear disables execution cleanly
    await user.click(screen.getByTestId("btn-driver-clear"));
    await waitFor(() => {
      expect(screen.getByTestId("btn-execute-action")).toBeDisabled();
    });

    // Click "仅选已替代旧版" re-enables execution with only superseded drivers
    await user.click(screen.getByTestId("btn-driver-select-superseded"));
    await waitFor(() => {
      expect(screen.getByLabelText(/已选第三方旧驱动/)).toHaveValue("oem4.inf,oem45.inf");
      expect(screen.getByTestId("btn-execute-action")).toBeEnabled();
    });
  });

  it("renders installed-software attribution hint in Step 1 and 8-domain category chip in header (E1.5)", async () => {
    const user = userEvent.setup();
    const unknownInspection: RemediationInspectionDto = {
      ...makeUvInspection(),
      path_hash: "6a8800ff1290cafe",
      name: "Obsidian",
      full_path: "C:\\Users\\Alice\\AppData\\Roaming\\Obsidian",
      risk_state: "unknown",
      identity: "Obsidian",
      category: "office",
      origin_kind: null,
      rule_id: null,
      attributed_software: {
        software_id: "win32:obsidian",
        display_name: "Obsidian",
        publisher: "Dynalist Inc.",
        source_kind: "win32",
        confidence: "strong_name",
        reason: "在标准应用容器精确匹配已安装程序 'Obsidian'",
      },
      actions: [],
      companion_env_redirect: null,
    };

    setDesktopBridgeForTests({
      inspectRemediationTarget: vi.fn().mockResolvedValue(unknownInspection),
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      lookupAiCacheForNode: vi.fn().mockResolvedValue(null),
      previewRemediationAction: vi.fn(),
      executeRemediationAction: vi.fn(),
    } as unknown as DesktopBridge);

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: "6a8800ff1290cafe",
          full_path: unknownInspection.full_path,
          display_name: "Obsidian",
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    // Attribution reason & 8-domain category chip live cleanly in collapsible technical details
    expect(screen.queryByTestId("drawer-category-chip")).not.toBeInTheDocument();
    await user.click(await screen.findByTestId("btn-toggle-tech-details"));
    await waitFor(() => {
      expect(screen.getByTestId("drawer-attributed-software")).toBeInTheDocument();
    });
    expect(screen.getByTestId("drawer-attributed-software")).toHaveTextContent(
      "已安装软件归属：Obsidian（Dynalist Inc.） · 依据：在标准应用容器精确匹配已安装程序 'Obsidian'",
    );
    expect(screen.getByTestId("drawer-category-chip")).toHaveTextContent("办公与网盘");
  });

  it("refreshes driver candidates, displays reclaimed badge & completed button state, and supports rescan after pnputil command completes", async () => {
    const user = userEvent.setup();
    const driverAction = {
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
    };

    const initialDriverInspection: RemediationInspectionDto = {
      ...makeUvInspection(),
      path_hash: "8c2299aa1100ffee",
      name: "FileRepository",
      full_path: "C:\\Windows\\System32\\DriverStore\\FileRepository",
      risk_state: "command",
      identity: "Windows 驱动程序存储区 (DriverStore)",
      allocated_bytes: Math.round(2.7 * 1024 ** 3),
      actions: [driverAction],
      driver_candidates: {
        total_third_party_count: 10,
        superseded_count: 1,
        unused_count: 1,
        recommended_oem_infs: ["oem12.inf"],
        candidates: [
          {
            published_name: "oem12.inf",
            original_name: "nv_dispig.inf",
            provider_name: "NVIDIA",
            class_name: "Display",
            class_guid: "{4d36e968-e325-11ce-bfc1-08002be10318}",
            driver_version: "31.0.15.5123",
            driver_date: "01/18/2024",
            in_use: false,
            bound_devices: [],
            is_superseded: true,
            newer_published_name: "oem60.inf",
          },
        ],
        warnings: [],
      },
      companion_env_redirect: null,
    };

    const refreshedDriverInspection: RemediationInspectionDto = {
      ...initialDriverInspection,
      allocated_bytes: Math.round(0.9 * 1024 ** 3),
      actions: [
        {
          ...driverAction,
          template_params: { oem_inf_names: "" },
        },
      ],
      driver_candidates: {
        total_third_party_count: 9,
        superseded_count: 0,
        unused_count: 0,
        recommended_oem_infs: [],
        candidates: [],
        warnings: [],
      },
    };

    const inspectMock = vi
      .fn()
      .mockResolvedValueOnce(initialDriverInspection)
      .mockResolvedValueOnce(refreshedDriverInspection);

    const previewMock = vi.fn().mockImplementation(async (req: RemediationActionRequest) => {
      const hasInfs = Boolean(req.template_params?.oem_inf_names?.trim());
      return {
        can_execute: hasInfs,
        blocked_code: hasInfs ? null : "invalid_request",
        blocked_reason: hasInfs ? null : "请先勾选要清理的第三方旧驱动包",
        action_kind: "command",
        requires_elevation: true,
        locking_processes: [],
        preview_commands: hasInfs ? ["pnputil.exe /delete-driver oem12.inf"] : [],
        reversibility: "仅移除未绑定当前设备的第三方 oemN.inf 历史驱动。",
        honest_space_label: "按官方受控接口精准清理",
        immediate_reclaim_bytes: 0,
        staged_pending_bytes: 0,
        quarantine_location_mode: null,
        quarantine_destination: null,
        retention_days: null,
        warnings: [],
        companion_env_preview: null,
      } satisfies ActionDryRunPlanDto;
    });

    const executeMock = vi.fn().mockResolvedValue({
      success: true,
      action_kind: "command",
      summary: "过期旧驱动清理 (pnputil)完成（共 1 步），C: 可用空间净增约 1.8 GB",
      steps: [
        {
          label: "Delete driver package oem12.inf: C:\\Windows\\System32\\pnputil.exe /delete-driver oem12.inf",
          status: "ok",
          detail: "exit=0",
        },
      ],
      immediate_reclaim_bytes: Math.round(1.8 * 1024 ** 3),
      staged_pending_bytes: 0,
      quarantine_location_mode: null,
      quarantine_item_id: null,
      junction_entry_id: null,
      companion_env_applied: false,
      companion_env_summary: null,
      warnings: [],
      helper_status: {
        backend_kind: "on_demand_helper",
        state: "connected",
        helper_pid: 4200,
        is_elevated: true,
        pipe_name: "\\\\.\\pipe\\DiskPulseHelper",
        uptime_ms: 12_000,
        idle_timeout_ms: 900_000,
        remaining_idle_ms: 888_000,
        last_error: null,
      },
    } satisfies ActionExecutionResultDto);

    setDesktopBridgeForTests({
      inspectRemediationTarget: inspectMock,
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      previewRemediationAction: previewMock,
      executeRemediationAction: executeMock,
    } as unknown as DesktopBridge);

    const onRescanVolume = vi.fn();

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: "8c2299aa1100ffee",
          full_path: initialDriverInspection.full_path,
          display_name: initialDriverInspection.identity,
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
        onRescanVolume={onRescanVolume}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("btn-execute-action")).toBeEnabled();
    });

    await user.click(screen.getByTestId("btn-execute-action"));

    await waitFor(() => {
      expect(screen.getByTestId("drawer-exec-result")).toHaveTextContent(
        "过期旧驱动清理 (pnputil)完成",
      );
      expect(screen.getByTestId("drawer-exec-result")).toHaveTextContent(
        "释放空间：约 1.8 GB",
      );
      expect(screen.getByTestId("btn-result-done")).toBeInTheDocument();
      expect(screen.getByTestId("btn-drawer-rescan")).toBeInTheDocument();
    });

    await user.click(screen.getByTestId("btn-drawer-rescan"));
    expect(onRescanVolume).toHaveBeenCalledTimes(1);
  });

  it("shows locking service, hides empty 0-file preview, and lets user switch to official service cleanup on nothing_to_clean", async () => {
    const user = userEvent.setup();

    const doInspection: RemediationInspectionDto = {
      ...makeUvInspection(),
      rule_id: "win-delivery-optimization",
      identity: "Windows 传递优化下载缓存",
      name: "Cache",
      full_path:
        "C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization\\Cache",
      allocated_bytes: Math.round(1.9 * 1024 ** 3),
      actions: [
        {
          action_id: "act-do-cmd",
          kind: "command",
          label: "暂停传递优化服务并安全清理缓存",
          requires_elevation: true,
          template_id: "windows_delivery_optimization_clean",
          template_params: {},
          env_var: null,
          default_subdir: null,
          guide: null,
        },
        {
          action_id: "act-do-quarantine",
          kind: "quarantine",
          label: "将未占用缓存移入隔离区（仅清空内部子项）",
          requires_elevation: true,
          template_id: null,
          template_params: {},
          env_var: null,
          default_subdir: null,
          guide: null,
        },
      ],
    };

    const previewMock = vi
      .fn()
      .mockImplementation(async (req: RemediationActionRequest) => {
        if (req.action_kind === "quarantine") {
          return {
            can_execute: false,
            blocked_code: "nothing_to_clean",
            blocked_reason:
              "目录内全部子项均正被进程占用，已自动跳过并保持源目录本体完整；请关闭占用进程或切换至官方服务清理方案后重试。",
            action_kind: "quarantine",
            requires_elevation: true,
            locking_processes: [
              {
                pid: 27280,
                app_name: "Delivery Optimization",
                service_short_name: "DoSvc",
                app_type: "service",
                restartable: true,
                executable_path: "C:\\Windows\\System32\\svchost.exe",
              },
            ],
            preview_commands: [],
            reversibility: "高可逆",
            honest_space_label: "当前无可清理子项",
            immediate_reclaim_bytes: 0,
            staged_pending_bytes: 0,
            quarantine_location_mode: "cross_drive",
            quarantine_destination: "D:\\.DiskPulseQuarantine",
            retention_days: 7,
            warnings: [
              "已自动跳过 13 个正被进程占用的活跃临时子项，源目录本体将保持完整。",
            ],
            companion_env_preview: null,
          } satisfies ActionDryRunPlanDto;
        }
        return {
          can_execute: true,
          blocked_code: null,
          blocked_reason: null,
          action_kind: "command",
          requires_elevation: true,
          locking_processes: [],
          preview_commands: [
            "C:\\Windows\\System32\\sc.exe stop DoSvc",
            "clean directory contents: C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization\\Cache",
            "C:\\Windows\\System32\\sc.exe start DoSvc",
          ],
          reversibility: "官方服务停启与重建流程：即使中途出错也保证恢复系统服务。",
          honest_space_label: "按官方受控接口精准清理（完成后按实际回收结算）",
          immediate_reclaim_bytes: 0,
          staged_pending_bytes: 0,
          quarantine_location_mode: null,
          quarantine_destination: null,
          retention_days: null,
          warnings: [],
          companion_env_preview: null,
        } satisfies ActionDryRunPlanDto;
      });

    setDesktopBridgeForTests({
      inspectRemediationTarget: vi.fn().mockResolvedValue(doInspection),
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      previewRemediationAction: previewMock,
      executeRemediationAction: vi.fn(),
    } as unknown as DesktopBridge);

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: "do-cache-hash",
          full_path: doInspection.full_path,
          display_name: doInspection.identity,
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    // Default first action is the official DoSvc stop-clean-start command and is executable.
    await waitFor(() => {
      expect(screen.getByTestId("btn-execute-action")).toBeEnabled();
      expect(screen.getByTestId("command-preview-summary")).toHaveTextContent(
        "执行计划",
      );
    });
    await user.click(screen.getByTestId("btn-toggle-command-preview"));
    expect(screen.getByTestId("drawer-code-preview")).toHaveTextContent(
      "sc.exe stop DoSvc",
    );

    // Switch to Tab 2 (quarantine children_only) -> all children locked by DoSvc.
    await user.click(screen.getByTestId("action-tab-1"));
    await waitFor(() => {
      expect(screen.getByTestId("drawer-lock-warning")).toHaveTextContent(
        "DoSvc · Delivery Optimization (PID 27280)",
      );
      expect(
        screen.queryByTestId("command-preview-summary"),
      ).not.toBeInTheDocument();
      expect(screen.queryByTestId("drawer-code-preview")).not.toBeInTheDocument();
      expect(
        screen.queryByTestId("select-quarantine-policy"),
      ).not.toBeInTheDocument();
      expect(screen.getByTestId("btn-recheck-locks")).toBeInTheDocument();
      expect(screen.getByTestId("btn-execute-action")).toBeDisabled();
    });

    // Clicking the recommended action shortcut switches right back to Tab 0 (executable).
    await user.click(screen.getByTestId("btn-switch-recommended-action"));
    await waitFor(() => {
      expect(screen.getByTestId("btn-execute-action")).toBeEnabled();
      expect(screen.getByTestId("command-preview-summary")).toHaveTextContent(
        "执行计划",
      );
    });
  });

  it("uses honest amber expectation tag and friendly lock heading for windows_search_rebuild", async () => {
    const user = userEvent.setup();
    const searchInspection: RemediationInspectionDto = {
      ...makeUvInspection(),
      path_hash: "win-search-db",
      full_path:
        "C:\\ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows\\Windows.db",
      name: "Windows.db",
      identity: "Windows Search 全文搜索索引库（Windows.edb / Windows.db）",
      is_dir: false,
      allocated_bytes: 2_400_000_000,
      logical_bytes: 2_400_000_000,
      risk_state: "command",
      category: "system",
      actions: [
        {
          action_id: "cmd-wsearch",
          kind: "command",
          label: "停服重建 Windows 搜索索引（仅去碎片）",
          template_id: "windows_search_rebuild",
          requires_elevation: true,
          template_params: {},
          default_subdir: null,
          env_var: null,
          guide: null,
        },
      ],
    };

    const previewMock = vi.fn().mockResolvedValue({
      can_execute: true,
      blocked_code: null,
      blocked_reason: null,
      action_kind: "command",
      requires_elevation: true,
      locking_processes: [],
      preview_commands: [
        "C:\\Windows\\System32\\sc.exe qc WSearch (记录原启动模式并临时禁用，防止删除期间被 COM 自动拉起)",
        "C:\\Windows\\System32\\sc.exe stop WSearch (等待 SearchIndexer 完整落盘退出)",
        "remove Windows.edb / Windows.db (-wal/-shm/-journal) in C:\\ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows",
        "C:\\Windows\\System32\\sc.exe config WSearch start= <原启动模式> && C:\\Windows\\System32\\sc.exe start WSearch",
      ],
      reversibility:
        "官方服务停启与重建流程：即使中途出错也保证恢复系统服务，索引/缓存按需自动重建。",
      honest_space_label:
        "仅清除历史碎片，重建后会重新占用部分空间（当前体积 ≠ 可省空间）",
      immediate_reclaim_bytes: 0,
      staged_pending_bytes: 0,
      quarantine_location_mode: null,
      quarantine_destination: null,
      retention_days: null,
      warnings: [
        "预期说明：上方显示的体积是索引库当前总占用，并非全部可省。",
      ],
      companion_env_preview: null,
    });

    const executeMock = vi.fn().mockRejectedValue({
      code: "file_locked",
      message:
        "索引文件在停服等待后仍被系统进程（通常为 SearchIndexer.exe 或安全软件实时扫描）占用，已自动恢复 WSearch 服务且未损坏索引。",
      detail: "io error: 另一个程序正在使用此文件，进程无法访问。 (os error 32)",
    });

    setDesktopBridgeForTests({
      inspectRemediationTarget: vi.fn().mockResolvedValue(searchInspection),
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      previewRemediationAction: previewMock,
      executeRemediationAction: executeMock,
    } as unknown as DesktopBridge);

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: "win-search-db",
          full_path: searchInspection.full_path,
          display_name: searchInspection.identity,
          is_dir: false,
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("drawer-header-size")).toHaveTextContent("2.2 GB");
      const honestTag = screen.getByTestId("drawer-honest-space-label");
      expect(honestTag).toHaveTextContent("≠ 可省空间");
      expect(honestTag.className).toContain("tag-amber");
      expect(honestTag.className).not.toContain("tag-green");
    });

    await user.click(screen.getByTestId("btn-execute-action"));
    await waitFor(() => {
      const errBox = screen.getByTestId("drawer-exec-error");
      expect(errBox).toHaveTextContent("文件正被占用：");
      expect(errBox).toHaveTextContent("SearchIndexer.exe");
      expect(errBox).toHaveTextContent("技术详情：");
      expect(errBox).not.toHaveTextContent("internal_error");
    });
  });

  it("opens target folder and new migrated folder via openInExplorer, and defaults env_redirect on migrate items to move_to_target", async () => {
    const user = userEvent.setup();

    const ollamaInspection: RemediationInspectionDto = {
      ...makeUvInspection(),
      path_hash: "8f3a12c09d4e5510",
      name: "models",
      full_path: "C:\\Users\\Alice\\.ollama\\models",
      risk_state: "migrate",
      identity: "Ollama 本地大模型权重库",
      rule_id: "ai-ollama-models",
      actions: [
        {
          action_id: "act-env",
          kind: "env_redirect",
          label: "配置 OLLAMA_MODELS 引流至其他盘",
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
          kind: "migrate",
          label: "无损搬家（事务性 Junction）",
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
        label: "配置 OLLAMA_MODELS 引流至其他盘",
        default_target_path: "D:\\AIModels\\Ollama",
        current_value: null,
        already_redirected: false,
      },
    };

    expect(getDefaultEnvMigrationMode(ollamaInspection)).toBe("move_to_target");
    expect(
      getDefaultEnvMigrationMode({
        ...ollamaInspection,
        risk_state: "command",
      }),
    ).toBe("redirect_only");
    expect(
      getDefaultEnvMigrationMode({
        ...ollamaInspection,
        is_reparse_point: true,
      }),
    ).toBe("redirect_only");

    const openInExplorerMock = vi
      .fn()
      .mockResolvedValueOnce(undefined)
      .mockRejectedValueOnce(
        new DesktopCommandError({
          code: "path_not_found",
          message: "目标路径不存在或已被移走",
        }),
      )
      .mockResolvedValueOnce(undefined);

    const previewMock = vi.fn().mockImplementation(async (req: RemediationActionRequest) => ({
      can_execute: true,
      blocked_code: null,
      blocked_reason: null,
      action_kind: req.action_kind,
      requires_elevation: false,
      locking_processes: [],
      preview_commands: [
        `1. [Migrate] 移动至 ${req.target_path}`,
        `4. [Cleanup] 自动删除旧目录 ${req.full_path}`,
      ],
      reversibility: "安全迁移保障",
      honest_space_label: "移动后实释 C: 11.0 GB（自动删除旧目录）",
      immediate_reclaim_bytes: 11 * GIB,
      staged_pending_bytes: 0,
      quarantine_location_mode: null,
      quarantine_destination: req.target_path ?? null,
      retention_days: null,
      warnings: [],
      companion_env_preview: null,
    }));

    const executeMock = vi.fn().mockResolvedValue({
      success: true,
      action_kind: "env_redirect",
      summary: "已完成搬家并删除旧目录：OLLAMA_MODELS = D:\\AIModels\\Ollama",
      steps: [
        { label: "数据迁移完成", status: "ok", detail: null },
        { label: "已自动删除旧目录 C:\\Users\\Alice\\.ollama\\models", status: "ok", detail: null },
      ],
      immediate_reclaim_bytes: 11 * GIB,
      staged_pending_bytes: 0,
      quarantine_location_mode: null,
      quarantine_item_id: null,
      junction_entry_id: null,
      companion_env_applied: false,
      companion_env_summary: null,
      warnings: [],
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
    } satisfies ActionExecutionResultDto);

    setDesktopBridgeForTests({
      inspectRemediationTarget: vi.fn().mockResolvedValue(ollamaInspection),
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      previewRemediationAction: previewMock,
      executeRemediationAction: executeMock,
      openInExplorer: openInExplorerMock,
    } as unknown as DesktopBridge);

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: ollamaInspection.path_hash,
          full_path: ollamaInspection.full_path,
          display_name: ollamaInspection.identity,
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("select-env-migration-mode")).toHaveValue(
        "move_to_target",
      );
      expect(screen.getByTestId("btn-execute-action")).toBeEnabled();
    });

    // Dry-run preview received move_to_target by default
    expect(previewMock).toHaveBeenCalledWith(
      expect.objectContaining({
        action_kind: "env_redirect",
        env_migration_mode: "move_to_target",
      }),
    );

    // Clicking "打开文件夹" calls bridge.openInExplorer with target path
    await user.click(screen.getByTestId("btn-open-folder"));
    expect(openInExplorerMock).toHaveBeenNthCalledWith(
      1,
      "C:\\Users\\Alice\\.ollama\\models",
    );

    // Failed open surfaces inline error
    await user.click(screen.getByTestId("btn-open-folder"));
    await waitFor(() => {
      expect(screen.getByTestId("drawer-open-folder-error")).toHaveTextContent(
        "目标路径不存在或已被移走",
      );
    });

    // Executing sends move_to_target and shows "打开新文件夹" button pointing to target_path
    await user.click(screen.getByTestId("btn-execute-action"));
    await waitFor(() => {
      expect(screen.getByTestId("drawer-exec-result")).toHaveTextContent(
        "已完成搬家并删除旧目录",
      );
      expect(screen.getByTestId("btn-open-new-folder")).toBeInTheDocument();
    });
    expect(executeMock).toHaveBeenCalledWith(
      expect.objectContaining({
        action_kind: "env_redirect",
        env_migration_mode: "move_to_target",
        target_path: "D:\\AIModels\\Ollama",
      }),
    );

    await user.click(screen.getByTestId("btn-open-new-folder"));
    expect(openInExplorerMock).toHaveBeenNthCalledWith(2, "C:\\Users\\Alice\\.ollama\\models");
    expect(openInExplorerMock).toHaveBeenNthCalledWith(3, "D:\\AIModels\\Ollama");
  });

  it("defaults single safe cleanable item to direct_delete and keeps unknown items in conservative quarantine", async () => {
    const user = userEvent.setup();
    const safeInspection: RemediationInspectionDto = {
      ...makeUvInspection(),
      actions: [
        {
          action_id: "act-safe-clean",
          kind: "quarantine",
          label: "移入隔离区清理",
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
    };

    const previewMock = vi.fn(
      async (req: RemediationActionRequest): Promise<ActionDryRunPlanDto> => {
        const isDirect = req.clean_mode === "direct_delete";
        return {
          can_execute: true,
          blocked_code: null,
          blocked_reason: null,
          action_kind: "quarantine",
          clean_mode: isDirect ? "direct_delete" : "quarantine",
          requires_elevation: false,
          locking_processes: [],
          preview_commands: isDirect
            ? ["1. [Preflight] 校验通过", "2. [Direct Delete] 跳过隔离区直接删除"]
            : ["1. [Preflight] 校验通过", "2. [Cross-Drive] 移入隔离区"],
          reversibility: isDirect ? "不可恢复：已核验安全缓存直接删除" : "7 天观察期可原位还原",
          honest_space_label: isDirect
            ? "直接实释 C: 11.0 GB（不经隔离区）"
            : "实释 C: 11.0 GB（跨盘隔离立即生效）",
          immediate_reclaim_bytes: 11 * 1024 ** 3,
          staged_pending_bytes: 0,
          quarantine_location_mode: isDirect ? null : "cross_drive",
          quarantine_destination: isDirect ? null : "D:\\.DiskPulseQuarantine",
          retention_days: isDirect ? null : 7,
          warnings: [],
          companion_env_preview: null,
        };
      },
    );

    const executeMock = vi.fn().mockResolvedValue({
      success: true,
      action_kind: "quarantine",
      clean_mode: "direct_delete",
      summary: "已直接彻底清理，C: 立即实释 11.0 GB（未进隔离区）",
      steps: [{ label: "已彻底删除（不经隔离区）", status: "ok", detail: null }],
      immediate_reclaim_bytes: 11 * 1024 ** 3,
      staged_pending_bytes: 0,
      quarantine_location_mode: null,
      quarantine_item_id: null,
      junction_entry_id: null,
      companion_env_applied: false,
      companion_env_summary: null,
      warnings: [],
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
    } satisfies ActionExecutionResultDto);

    setDesktopBridgeForTests({
      inspectRemediationTarget: vi.fn().mockResolvedValue(safeInspection),
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      previewRemediationAction: previewMock,
      executeRemediationAction: executeMock,
    } as unknown as DesktopBridge);

    const { rerender } = render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: "4b120e8891a2c304",
          full_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("drawer-clean-mode-switch")).toBeInTheDocument();
      expect(screen.getByTestId("drawer-honest-space-label")).toHaveTextContent(
        "直接实释 C: 11.0 GB（不经隔离区）",
      );
    });
    expect(screen.getByTestId("drawer-clean-mode-direct")).toHaveAttribute(
      "aria-checked",
      "true",
    );
    expect(
      screen.queryByTestId("select-quarantine-policy"),
    ).not.toBeInTheDocument();
    expect(screen.getByTestId("drawer-direct-delete-footer")).toHaveTextContent(
      "跳过隔离区永久删除，不可恢复",
    );
    expect(screen.getByTestId("btn-execute-action")).toHaveTextContent(
      "永久清理 11.0 GB（不可恢复）",
    );
    expect(previewMock).toHaveBeenCalledWith(
      expect.objectContaining({
        action_kind: "quarantine",
        clean_mode: "direct_delete",
      }),
    );

    // Direct delete executes in one explicit click once Dry-run preview is ready
    await user.click(screen.getByTestId("btn-execute-action"));
    await waitFor(() => {
      expect(executeMock).toHaveBeenCalledWith(
        expect.objectContaining({
          action_kind: "quarantine",
          clean_mode: "direct_delete",
        }),
      );
      expect(screen.getByTestId("drawer-exec-result")).toHaveTextContent(
        "已直接彻底清理",
      );
    });

    // Switch to an unknown item -> MUST NOT offer direct_delete switch and MUST send clean_mode="quarantine".
    const unknownInspection: RemediationInspectionDto = {
      ...safeInspection,
      path_hash: "9999000011112222",
      name: "MysteryFolder",
      full_path: "C:\\Users\\Alice\\AppData\\Local\\MysteryFolder",
      risk_state: "unknown",
      identity: "未识别未知目录",
      origin_kind: null,
      rule_id: null,
      actions: [
        {
          action_id: "action-conservative-quarantine",
          kind: "quarantine",
          label: "保守移入隔离区观察（7 天可原位恢复）",
          requires_elevation: false,
          template_id: null,
          template_params: {},
          guide: null,
          default_target_path: null,
          env_var: null,
          default_subdir: null,
        },
      ],
    };
    previewMock.mockClear();
    setDesktopBridgeForTests({
      inspectRemediationTarget: vi.fn().mockResolvedValue(unknownInspection),
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      previewRemediationAction: previewMock,
      executeRemediationAction: executeMock,
    } as unknown as DesktopBridge);

    rerender(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: "9999000011112222",
          full_path: "C:\\Users\\Alice\\AppData\\Local\\MysteryFolder",
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("select-quarantine-policy")).toBeInTheDocument();
      expect(previewMock).toHaveBeenCalledWith(
        expect.objectContaining({
          action_kind: "quarantine",
          clean_mode: "quarantine",
        }),
      );
    });
    expect(
      screen.queryByTestId("drawer-clean-mode-switch"),
    ).not.toBeInTheDocument();
    expect(screen.getByTestId("btn-execute-action")).toHaveTextContent(
      "移入隔离区",
    );
  });

  it("does not re-run dry-run or flash target-already-exists alert after migration and scanRevision refresh, and strips pasted Windows quotes", async () => {
    const user = userEvent.setup();
    let migrated = false;

    const makeMigrateInspection = (): RemediationInspectionDto => ({
      ...makeUvInspection(),
      full_path: "C:\\Users\\Alice\\.ollama\\models",
      name: "models",
      risk_state: "migrate",
      identity: "Ollama 本地模型库",
      is_reparse_point: migrated,
      companion_env_redirect: null,
      actions: [
        {
          action_id: "act-migrate",
          kind: "migrate",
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
    });

    const inspectMock = vi.fn(async () => makeMigrateInspection());
    const previewMock = vi.fn(
      async (req: RemediationActionRequest): Promise<ActionDryRunPlanDto> => {
        if (migrated) {
          return {
            can_execute: false,
            blocked_code: "junction_target_occupied",
            blocked_reason: `目标路径「${req.target_path}」已存在且非空`,
            action_kind: "migrate",
            requires_elevation: false,
            locking_processes: [],
            preview_commands: [],
            reversibility: "预检未通过",
            honest_space_label: "预检未通过",
            immediate_reclaim_bytes: 0,
            staged_pending_bytes: 0,
            quarantine_location_mode: null,
            quarantine_destination: null,
            retention_days: null,
            warnings: [],
            companion_env_preview: null,
          };
        }
        return {
          can_execute: true,
          blocked_code: null,
          blocked_reason: null,
          action_kind: "migrate",
          requires_elevation: false,
          locking_processes: [],
          preview_commands: [`JunctionMigrate -> ${req.target_path}`],
          reversibility: "可一键迁回",
          honest_space_label: "实释 C: 12.0 GB",
          immediate_reclaim_bytes: 12 * 1024 ** 3,
          staged_pending_bytes: 0,
          quarantine_location_mode: null,
          quarantine_destination: req.target_path ?? null,
          retention_days: null,
          warnings: [],
          companion_env_preview: null,
        };
      },
    );
    const executeMock = vi.fn(async (): Promise<ActionExecutionResultDto> => {
      migrated = true;
      return {
        success: true,
        action_kind: "migrate",
        summary: "6 步事务搬家完成，C: 实释 12.00 GB",
        steps: [{ label: "5/5 [Active] 完成", status: "ok", detail: null }],
        immediate_reclaim_bytes: 12 * 1024 ** 3,
        staged_pending_bytes: 0,
        quarantine_location_mode: null,
        quarantine_item_id: null,
        junction_entry_id: "jnc-empty-1",
        companion_env_applied: false,
        companion_env_summary: null,
        warnings: [],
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
      };
    });

    setDesktopBridgeForTests({
      inspectRemediationTarget: inspectMock,
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      previewRemediationAction: previewMock,
      executeRemediationAction: executeMock,
    } as unknown as DesktopBridge);

    const targetRef = {
      volume: "C:",
      path_hash: "aaaa1111bbbb2222",
      full_path: "C:\\Users\\Alice\\.ollama\\models",
    };

    const { rerender } = render(
      <InspectorDrawer
        target={targetRef}
        quarantinePolicy="auto"
        scanRevision={0}
        onClose={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("btn-execute-action")).toBeEnabled();
    });

    // User pastes a newly created empty directory path copied via Explorer ("Copy as path").
    const pathInput = screen.getByTestId("input-target-path");
    await user.clear(pathInput);
    await user.type(pathInput, '"E:\\MyEmptyModels"');

    await waitFor(() => {
      expect(previewMock).toHaveBeenLastCalledWith(
        expect.objectContaining({
          action_kind: "migrate",
          target_path: "E:\\MyEmptyModels",
        }),
      );
    });

    const previewCountBeforeExec = previewMock.mock.calls.length;
    await user.click(screen.getByTestId("btn-execute-action"));

    await waitFor(() => {
      expect(screen.getByTestId("drawer-exec-result")).toHaveTextContent(
        "6 步事务搬家完成",
      );
      expect(screen.getByTestId("drawer-exec-result")).toHaveClass(
        "drawer-result-view",
      );
      expect(screen.getByTestId("btn-result-done")).toBeInTheDocument();
    });
    expect(executeMock).toHaveBeenCalledWith(
      expect.objectContaining({
        action_kind: "migrate",
        target_path: "E:\\MyEmptyModels",
      }),
    );

    // Simulate App.tsx incrementing scanRevision right after action completes -> silent inspect refresh runs.
    rerender(
      <InspectorDrawer
        target={targetRef}
        quarantinePolicy="auto"
        isRemediated={true}
        scanRevision={1}
        onClose={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(inspectMock).toHaveBeenCalledTimes(2);
    });
    // Wait past the 60ms dry-run debounce window to verify no post-move dry-run fires.
    await new Promise((r) => setTimeout(r, 120));
    expect(previewMock.mock.calls.length).toBe(previewCountBeforeExec);
    expect(screen.queryByTestId("drawer-dryrun-blocked")).not.toBeInTheDocument();
    expect(screen.queryByTestId("input-target-path")).not.toBeInTheDocument();
  });

  it("suppresses post-move target-occupied dry-run banner after env_redirect copy_and_keep_source and re-previews when user edits path", async () => {
    const user = userEvent.setup();
    const occupiedPaths = new Set<string>();

    const envInspection: RemediationInspectionDto = {
      ...makeUvInspection(),
      full_path: "C:\\Users\\Alice\\.ollama\\models",
      name: "models",
      risk_state: "migrate",
      companion_env_redirect: null,
      actions: [
        {
          action_id: "act-env",
          kind: "env_redirect",
          label: "配置 OLLAMA_MODELS",
          requires_elevation: false,
          template_id: null,
          template_params: {},
          guide: null,
          default_target_path: "D:\\AIModels\\Ollama",
          env_var: "OLLAMA_MODELS",
          default_subdir: "AIModels\\Ollama",
        },
      ],
    };

    const inspectMock = vi.fn().mockResolvedValue(envInspection);
    const previewMock = vi.fn(
      async (req: RemediationActionRequest): Promise<ActionDryRunPlanDto> => {
        const dst = (req.target_path ?? "").toLowerCase();
        if (occupiedPaths.has(dst)) {
          return {
            can_execute: false,
            blocked_code: "env_redirect_target_occupied",
            blocked_reason: `目标路径「${req.target_path}」已存在且非空`,
            action_kind: "env_redirect",
            requires_elevation: false,
            locking_processes: [],
            preview_commands: [],
            reversibility: "预检未通过",
            honest_space_label: "预检未通过",
            immediate_reclaim_bytes: 0,
            staged_pending_bytes: 0,
            quarantine_location_mode: null,
            quarantine_destination: null,
            retention_days: null,
            warnings: [],
            companion_env_preview: null,
          };
        }
        return {
          can_execute: true,
          blocked_code: null,
          blocked_reason: null,
          action_kind: "env_redirect",
          requires_elevation: false,
          locking_processes: [],
          preview_commands: [`Copy -> ${req.target_path}`],
          reversibility: "完全可逆",
          honest_space_label: "校验复制至新目录并保留旧目录",
          immediate_reclaim_bytes: 0,
          staged_pending_bytes: 0,
          quarantine_location_mode: null,
          quarantine_destination: req.target_path ?? null,
          retention_days: null,
          warnings: [],
          companion_env_preview: null,
        };
      },
    );
    const executeMock = vi.fn(
      async (req: RemediationActionRequest): Promise<ActionExecutionResultDto> => {
        if (req.target_path) {
          occupiedPaths.add(req.target_path.toLowerCase());
        }
        return {
          success: true,
          action_kind: "env_redirect",
          summary: `已将 OLLAMA_MODELS 重定向至 ${req.target_path}（已校验复制）`,
          steps: [{ label: "完成", status: "ok", detail: null }],
          immediate_reclaim_bytes: 0,
          staged_pending_bytes: 0,
          quarantine_location_mode: null,
          quarantine_item_id: null,
          junction_entry_id: null,
          companion_env_applied: false,
          companion_env_summary: null,
          warnings: [],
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
        };
      },
    );

    setDesktopBridgeForTests({
      inspectRemediationTarget: inspectMock,
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      previewRemediationAction: previewMock,
      executeRemediationAction: executeMock,
    } as unknown as DesktopBridge);

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: "cccc1111dddd2222",
          full_path: "C:\\Users\\Alice\\.ollama\\models",
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("select-env-migration-mode")).toBeInTheDocument();
    });
    await user.selectOptions(
      screen.getByTestId("select-env-migration-mode"),
      "copy_and_keep_source",
    );
    await waitFor(() => {
      expect(screen.getByTestId("btn-execute-action")).toBeEnabled();
    });

    const previewCountBeforeExec = previewMock.mock.calls.length;
    await user.click(screen.getByTestId("btn-execute-action"));

    // In-place inspect refresh runs after copy_and_keep_source (since source was not deleted),
    // Result View is shown cleanly, and dry-run must NOT re-trigger and flash "目标路径已存在且非空"!
    await waitFor(() => {
      expect(screen.getByTestId("drawer-exec-result")).toHaveTextContent(
        "已校验复制",
      );
      expect(inspectMock).toHaveBeenCalledTimes(2);
    });
    await new Promise((r) => setTimeout(r, 120));
    expect(previewMock.mock.calls.length).toBe(previewCountBeforeExec);
    expect(screen.queryByTestId("drawer-dryrun-blocked")).not.toBeInTheDocument();

    // Since source still exists, Result View offers returning to try another action;
    // clicking it restores the form so editing target path triggers a fresh dry-run.
    await user.click(screen.getByTestId("btn-result-continue-actions"));
    const pathInput = await screen.findByTestId("input-target-path");
    await user.clear(pathInput);
    await user.type(pathInput, "E:\\AnotherEmptyFolder");
    await waitFor(() => {
      expect(previewMock).toHaveBeenLastCalledWith(
        expect.objectContaining({
          target_path: "E:\\AnotherEmptyFolder",
        }),
      );
      expect(screen.getByTestId("btn-execute-action")).toBeEnabled();
    });
  });

  it("shows calm already-remediated notice without running dry-run when reopened on an already-remediated target", async () => {
    const inspectMock = vi.fn().mockResolvedValue(makeUvInspection());
    const previewMock = vi.fn();

    setDesktopBridgeForTests({
      inspectRemediationTarget: inspectMock,
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      previewRemediationAction: previewMock,
      executeRemediationAction: vi.fn(),
    } as unknown as DesktopBridge);

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: "abcd1234abcd1234",
          full_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
        }}
        quarantinePolicy="auto"
        isRemediated={true}
        onClose={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("drawer-already-remediated-note")).toBeInTheDocument();
    });
    await new Promise((r) => setTimeout(r, 120));
    expect(previewMock).not.toHaveBeenCalled();
    expect(screen.queryByTestId("drawer-dryrun-blocked")).not.toBeInTheDocument();
  });

  it("renders target drive free-space quick-switch pills with >1.1x low-space warnings and native pickFolder integration", async () => {
    const user = userEvent.setup();
    const migrateInspection: RemediationInspectionDto = {
      ...makeUvInspection(),
      name: "OllamaModels",
      full_path: "C:\\Users\\Alice\\.ollama\\models",
      allocated_bytes: 20 * GIB,
      logical_bytes: 20 * GIB,
      risk_state: "migrate",
      identity: "Ollama 本地大模型权重",
      actions: [
        {
          action_id: "migrate-junction",
          kind: "migrate",
          label: "6 步无损搬家（Junction）",
          requires_elevation: false,
          template_id: null,
          template_params: {},
          guide: null,
          default_target_path: "D:\\AIModels\\OllamaModels",
          env_var: null,
          default_subdir: "AIModels\\OllamaModels",
        },
      ],
      available_target_drives: [
        {
          volume: "D:",
          label: "Data",
          free_bytes: 180 * GIB,
          total_capacity: 512 * GIB,
          is_ntfs: true,
        },
        {
          volume: "E:",
          label: "SmallSSD",
          free_bytes: 15 * GIB, // <= 20 * 1.1 = 22 GiB -> low space warning!
          total_capacity: 128 * GIB,
          is_ntfs: true,
        },
      ],
    };

    const pickFolderMock = vi
      .fn()
      .mockResolvedValueOnce("D:\\CustomModels\\Ollama")
      .mockResolvedValueOnce(null)
      .mockRejectedValueOnce(
        new DesktopCommandError({
          code: "invalid_target_path",
          message: "不支持网络共享路径，请选择本地磁盘文件夹",
        }),
      );

    setDesktopBridgeForTests({
      inspectRemediationTarget: vi.fn().mockResolvedValue(migrateInspection),
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      previewRemediationAction: vi.fn().mockResolvedValue({
        can_execute: true,
        blocked_code: null,
        blocked_reason: null,
        action_kind: "migrate",
        clean_mode: null,
        requires_elevation: false,
        locking_processes: [],
        preview_commands: ["6 步事务搬家"],
        reversibility: "可随时一键迁回",
        honest_space_label: "预计实释 C: 20.00 GB",
        immediate_reclaim_bytes: 20 * GIB,
        staged_pending_bytes: 0,
        warnings: [],
      } satisfies ActionDryRunPlanDto),
      executeRemediationAction: vi.fn(),
      pickFolder: pickFolderMock,
    } as unknown as DesktopBridge);

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: "aaaa1111bbbb2222",
          full_path: "C:\\Users\\Alice\\.ollama\\models",
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("target-drive-pills")).toBeInTheDocument();
    });

    // D: has sufficient free space (> 22 GiB); E: shows explicit low-space warning badge & tooltip
    expect(screen.getByTestId("target-drive-pill-D:")).toHaveClass("is-active");
    expect(
      screen.queryByTestId("target-drive-pill-warn-D:"),
    ).not.toBeInTheDocument();
    expect(screen.getByTestId("target-drive-pill-E:")).toHaveClass(
      "is-low-space",
    );
    expect(screen.getByTestId("target-drive-pill-warn-E:")).toHaveTextContent(
      "余量不足",
    );
    expect(screen.getByTestId("target-drive-pill-E:")).toHaveAttribute(
      "title",
      expect.stringContaining("1.1 倍"),
    );

    // Clicking E: pill switches drive while preserving relative subdir
    await user.click(screen.getByTestId("target-drive-pill-E:"));
    expect(screen.getByTestId("input-target-path")).toHaveValue(
      "E:\\AIModels\\OllamaModels",
    );
    expect(screen.getByTestId("target-drive-pill-E:")).toHaveClass("is-active");

    // 1st browse click picks a custom local folder
    await user.click(screen.getByTestId("btn-pick-target-folder"));
    await waitFor(() => {
      expect(screen.getByTestId("input-target-path")).toHaveValue(
        "D:\\CustomModels\\Ollama",
      );
    });
    expect(pickFolderMock).toHaveBeenCalledWith(
      expect.stringContaining("无损搬家"),
      "E:\\AIModels\\OllamaModels",
    );

    // 2nd browse click returns null (user cancelled dialog) -> keeps existing input unchanged
    await user.click(screen.getByTestId("btn-pick-target-folder"));
    expect(screen.getByTestId("input-target-path")).toHaveValue(
      "D:\\CustomModels\\Ollama",
    );

    // 3rd browse click rejects UNC -> displays inline error
    await user.click(screen.getByTestId("btn-pick-target-folder"));
    await waitFor(() => {
      expect(
        screen.getByTestId("target-folder-picker-error"),
      ).toHaveTextContent("不支持网络共享路径");
    });
  });

  it("streams operation-progress events, locks cancel during non-cancellable atomic step, and handles cooperative cancel cleanly", async () => {
    const user = userEvent.setup();
    let progressHandler: ((evt: OperationProgressEventDto) => void) | null = null;
    let rejectExec: ((err: unknown) => void) | null = null;
    let capturedTaskId = "";

    const cancelMock = vi.fn().mockResolvedValue(true);
    const executeMock = vi
      .fn()
      .mockImplementation((req: RemediationActionRequest) => {
        capturedTaskId = req.task_id ?? "";
        return new Promise<ActionExecutionResultDto>((_resolve, reject) => {
          rejectExec = reject;
        });
      });

    setDesktopBridgeForTests({
      inspectRemediationTarget: vi.fn().mockResolvedValue(makeUvInspection()),
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      previewRemediationAction: vi.fn().mockResolvedValue({
        can_execute: true,
        blocked_code: null,
        blocked_reason: null,
        action_kind: "quarantine",
        clean_mode: "quarantine",
        requires_elevation: false,
        locking_processes: [],
        preview_commands: ["cross-drive quarantine"],
        reversibility: "7 天可原位恢复",
        honest_space_label: "C: 立即实释 11.00 GB",
        immediate_reclaim_bytes: 11 * GIB,
        staged_pending_bytes: 0,
        warnings: [],
      } satisfies ActionDryRunPlanDto),
      executeRemediationAction: executeMock,
      subscribeOperationProgress: vi.fn().mockImplementation(async (cb) => {
        progressHandler = cb;
        return () => {
          progressHandler = null;
        };
      }),
      cancelOperation: cancelMock,
    } as unknown as DesktopBridge);

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: "4b120e8891a2c304",
          full_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
        }}
        cleanMode="quarantine"
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("btn-execute-action")).toBeEnabled();
    });

    await user.click(screen.getByTestId("btn-execute-action"));

    await waitFor(() => {
      expect(
        screen.getByTestId("drawer-operation-progress"),
      ).toBeInTheDocument();
      expect(capturedTaskId).not.toBe("");
    });

    // Indeterminate pulse bar initially before percent arrives
    expect(
      screen.getByTestId("drawer-progress-indeterminate"),
    ).toBeInTheDocument();

    // Emit cancellable determinate copying progress
    act(() => {
      progressHandler?.({
        task_id: capturedTaskId,
        operation_kind: "quarantine_move",
        target_label: "cache",
        phase: "copying",
        phase_label: "正在跨盘复制到隔离区",
        files_done: 120,
        files_total: 400,
        bytes_done: 3 * GIB,
        bytes_total: 10 * GIB,
        percent: 30,
        cancellable: true,
        current_item: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache\\wheel.whl",
        elapsed_ms: 1500,
      });
    });

    expect(screen.getByTestId("drawer-operation-progress")).toHaveTextContent(
      "正在跨盘复制到隔离区",
    );
    expect(screen.getByTestId("drawer-progress-determinate")).toHaveStyle({
      width: "30%",
    });
    expect(screen.getByTestId("btn-cancel-operation")).toBeEnabled();

    // Emit non-cancellable atomic step -> cancel button must disable with explicit hint
    act(() => {
      progressHandler?.({
        task_id: capturedTaskId,
        operation_kind: "quarantine_move",
        target_label: "cache",
        phase: "deleting",
        phase_label: "正在原子清理原目录",
        files_done: 400,
        files_total: 400,
        bytes_done: 10 * GIB,
        bytes_total: 10 * GIB,
        percent: 95,
        cancellable: false,
        current_item: null,
        elapsed_ms: 2800,
      });
    });

    expect(screen.getByTestId("btn-cancel-operation")).toBeDisabled();
    expect(screen.getByTestId("drawer-atomic-lock-hint")).toHaveTextContent(
      "正在完成最终切换，暂时不能取消…",
    );

    // Switch back to cancellable phase and click cancel
    act(() => {
      progressHandler?.({
        task_id: capturedTaskId,
        operation_kind: "quarantine_move",
        target_label: "cache",
        phase: "copying",
        phase_label: "正在复制",
        files_done: 200,
        files_total: 400,
        bytes_done: 5 * GIB,
        bytes_total: 10 * GIB,
        percent: 50,
        cancellable: true,
        current_item: null,
        elapsed_ms: 3000,
      });
    });

    await user.click(screen.getByTestId("btn-cancel-operation"));
    expect(cancelMock).toHaveBeenCalledWith(capturedTaskId);

    // Reject with operation_cancelled -> calm warn callout rendered
    act(() => {
      rejectExec?.(
        new DesktopCommandError({
          code: "operation_cancelled",
          message: "跨盘隔离已安全取消，源目录保持完好",
        }),
      );
    });

    await waitFor(() => {
      const errBox = screen.getByTestId("drawer-exec-error");
      expect(errBox).toHaveClass("warn");
      expect(errBox).toHaveTextContent("已安全取消：");
      expect(errBox).toHaveTextContent("源目录保持完好");
    });
  });

  it("renders dual-layer plain-Chinese headings with geek technical tooltips and overlay backdrop close (E2.6)", async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    const migrateInspection: RemediationInspectionDto = {
      ...makeUvInspection(),
      full_path: "C:\\Users\\Alice\\.ollama\\models",
      path_hash: "aaaa1111bbbb2222",
      name: "models",
      risk_state: "migrate",
      actions: [
        {
          action_id: "migrate-junction",
          kind: "migrate",
          label: "无损搬家（事务性 Junction）",
          requires_elevation: false,
          template_id: null,
          template_params: {},
          guide: null,
          default_target_path: "D:\\AIModels\\Ollama",
          env_var: null,
          default_subdir: "AIModels\\Ollama",
        },
      ],
    };

    setDesktopBridgeForTests({
      inspectRemediationTarget: vi.fn().mockResolvedValue(migrateInspection),
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      previewRemediationAction: vi.fn().mockResolvedValue({
        can_execute: false,
        blocked_code: "file_locked",
        blocked_reason: "目标正被占用",
        action_kind: "migrate",
        clean_mode: null,
        requires_elevation: false,
        locking_processes: [
          {
            pid: 5512,
            app_name: "ollama.exe",
            app_type: "MainWindow",
            service_short_name: null,
            executable_path: "C:\\Users\\Alice\\AppData\\Local\\Programs\\Ollama\\ollama.exe",
            restartable: true,
            process_start_time_100ns: "134000000000000001",
            can_graceful_close: true,
            close_block_reason: null,
          },
        ],
        preview_commands: ["6 步事务搬家"],
        reversibility: "可随时一键迁回",
        honest_space_label: "等待解除占用",
        immediate_reclaim_bytes: 0,
        staged_pending_bytes: 0,
        warnings: [],
      } satisfies ActionDryRunPlanDto),
      executeRemediationAction: vi.fn(),
    } as unknown as DesktopBridge);

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: "aaaa1111bbbb2222",
          full_path: "C:\\Users\\Alice\\.ollama\\models",
        }}
        quarantinePolicy="auto"
        onClose={onClose}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("drawer-lock-heading")).toBeInTheDocument();
    });

    expect(screen.getByTestId("directory-profile-panel")).toHaveTextContent(
      "目录成分",
    );
    expect(screen.getByTestId("drawer-action-section")).toBeInTheDocument();

    const execBtn = screen.getByTestId("btn-execute-action");
    expect(execBtn).toHaveTextContent(/迁移到/);
    expect(execBtn).toHaveAttribute(
      "title",
      expect.stringContaining("NTFS Junction"),
    );

    expect(screen.getByTestId("drawer-lock-heading")).toHaveTextContent(
      "1 个程序正在使用此目录，暂时无法执行",
    );
    expect(screen.getByTestId("drawer-lock-warning")).toHaveTextContent(
      "请先保存工作，关闭下方程序后重新检查",
    );

    await user.click(screen.getByTestId("drawer-overlay-backdrop"));
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("R2-011: scanRevision bump during an in-flight initial inspect never leaves loadingInspect stuck forever", async () => {
    let resolveFirst!: (val: RemediationInspectionDto) => void;
    let resolveSecond!: (val: RemediationInspectionDto) => void;
    const firstPromise = new Promise<RemediationInspectionDto>((res) => {
      resolveFirst = res;
    });
    const secondPromise = new Promise<RemediationInspectionDto>((res) => {
      resolveSecond = res;
    });

    const inspectMock = vi
      .fn()
      .mockReturnValueOnce(firstPromise)
      .mockReturnValueOnce(secondPromise);

    setDesktopBridgeForTests({
      inspectRemediationTarget: inspectMock,
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      previewRemediationAction: vi.fn().mockResolvedValue({
        can_execute: true,
        blocked_code: null,
        blocked_reason: null,
        action_kind: "quarantine",
        clean_mode: "quarantine",
        requires_elevation: false,
        target_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
        destination_path: "D:\\.DiskPulseQuarantine\\uv",
        quarantine_location_mode: "cross_drive",
        immediate_reclaim_bytes: 1_200_000_000,
        staged_pending_bytes: 0,
        honest_space_label: "立即实释 C: 1.12 GB",
        file_count: 100,
        dir_count: 10,
        children_only: false,
        skipped_children_count: 0,
        locking_processes: [],
        preview_commands: [],
        warnings: [],
        companion_env_preview: null,
        driver_candidates: [],
      }),
      executeRemediationAction: vi.fn(),
    } as unknown as DesktopBridge);

    const target = {
      volume: "C:",
      path_hash: "abcd1234abcd1234",
      full_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
    };

    const { rerender } = render(
      <InspectorDrawer
        target={target}
        quarantinePolicy="auto"
        scanRevision={0}
        onClose={vi.fn()}
      />,
    );

    // Trigger a scanRevision bump while the initial inspectRemediationTarget is still pending.
    rerender(
      <InspectorDrawer
        target={target}
        quarantinePolicy="auto"
        scanRevision={1}
        onClose={vi.fn()}
      />,
    );

    // Resolve the second (superseding) request and verify loading skeleton clears cleanly.
    resolveSecond(makeUvInspection());
    await waitFor(() => {
      expect(screen.getByTestId("drawer-action-section")).toBeInTheDocument();
    });
    // Resolve stale first request afterwards; drawer must remain healthy and interactive.
    resolveFirst(makeUvInspection());
    await waitFor(() => {
      expect(screen.getByTestId("btn-execute-action")).toBeEnabled();
    });
  });

  it("renders Step 1 migration advisory, cached AI impact/hints, and Step 2 Junction soft warnings", async () => {
    const installInspection: RemediationInspectionDto = {
      ...makeUvInspection(),
      name: "CustomNote Studio",
      full_path: "C:\\Program Files\\CustomNote Studio",
      risk_state: "unknown",
      identity: "CustomNote Studio",
      category: null,
      origin_kind: null,
      rule_id: null,
      explain_summary: "尚未命中离线规则。",
      explain_impact: "未知目录请谨慎处置。",
      migration_advisory: {
        scenario: "install_body",
        headline: "疑似「CustomNote Studio」程序安装本体：不建议删除，也不推荐直接建软链接",
        native_setting_tip:
          "优先通过 Windows「设置 → 应用 → 已安装的应用」卸载并重装到其他盘。",
        junction_suitability: "caution",
        junction_tip:
          "对程序安装本体建 NTFS Junction 可能导致自动更新失败或校验异常。",
      },
      actions: [
        {
          action_id: "action-install-reinstall-guide",
          kind: "native_move",
          label: "卸载后重装至其他盘（推荐）",
          requires_elevation: false,
          template_id: null,
          template_params: {},
          guide: "打开 Windows 设置 → 应用 → 已安装的应用卸载后重装。",
          default_target_path: null,
          env_var: null,
          default_subdir: null,
        },
        {
          action_id: "action-conservative-migrate",
          kind: "migrate",
          label: "无损搬家到其他盘（NTFS Junction · 谨慎）",
          requires_elevation: false,
          template_id: null,
          template_params: {},
          guide: null,
          default_target_path: "D:\\AppDataLink\\CustomNote Studio",
          env_var: null,
          default_subdir: "AppDataLink\\CustomNote Studio",
        },
      ],
      companion_env_redirect: null,
    };

    const cachedAi = {
      path_hash: installInspection.path_hash,
      display_name: "CustomNote Studio",
      full_path: installInspection.full_path,
      dir_fingerprint: "fp-custom-note",
      from_cache: true,
      provider: "openai_compatible",
      model: "gpt-4o-mini",
      diagnosed_at_ms: 1_765_000_000_000,
      diagnosis: {
        redacted_path: "C:\\Program Files\\CustomNote Studio",
        identity: "CustomNote Studio 程序本体",
        risk_level: "migrate" as const,
        recommended_action: "manual_only" as const,
        summary: "桌面端主程序与依赖动态库。",
        impact: "删除会导致程序无法启动。",
        native_move_hint: "建议在 Windows 设置中卸载并重新安装到 D 盘。",
        junction_advice: "caution" as const,
        confidence: 0.9,
        guardrail_override_reason: null,
      },
    };

    setDesktopBridgeForTests({
      inspectRemediationTarget: vi.fn().mockResolvedValue(installInspection),
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      lookupAiCacheForNode: vi.fn().mockResolvedValue(cachedAi),
      previewRemediationAction: vi.fn().mockImplementation(async (req) => {
        if (req.action_kind === "migrate") {
          return {
            can_execute: true,
            blocked_code: null,
            blocked_reason: null,
            action_kind: "migrate",
            clean_mode: null,
            requires_elevation: false,
            locking_processes: [],
            preview_commands: ["1/6 [preflight] OK"],
            reversibility: "随时可一键迁回原盘。",
            honest_space_label: "实释 C: 1.2 GB（搬家至 D:）",
            immediate_reclaim_bytes: 1_200_000_000,
            staged_pending_bytes: 0,
            quarantine_location_mode: null,
            quarantine_destination: "D:\\AppDataLink\\CustomNote Studio",
            retention_days: null,
            warnings: [
              "疑似程序安装本体目录（包含可执行程序/动态库）：创建 NTFS Junction 可能导致软件自动更新失败。",
            ],
            companion_env_preview: null,
          };
        }
        return {
          can_execute: false,
          blocked_code: "manual_guide_only",
          blocked_reason: "请按软件官方设置完成迁移。",
          action_kind: "native_move",
          clean_mode: null,
          requires_elevation: false,
          locking_processes: [],
          preview_commands: [],
          reversibility: "仅提供官方操作指引。",
          honest_space_label: "仅官方指引",
          immediate_reclaim_bytes: 0,
          staged_pending_bytes: 0,
          quarantine_location_mode: null,
          quarantine_destination: null,
          retention_days: null,
          warnings: [],
          companion_env_preview: null,
        };
      }),
      executeRemediationAction: vi.fn(),
    } as unknown as DesktopBridge);

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: installInspection.path_hash,
          full_path: installInspection.full_path,
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    const advisory = await screen.findByTestId("drawer-migration-advisory");
    expect(advisory).toHaveTextContent("疑似「CustomNote Studio」程序安装本体");
    expect(screen.getByTestId("drawer-advisory-suitability")).toHaveTextContent(
      "目录联接需谨慎",
    );
    expect(screen.getByTestId("drawer-manual-guide-card")).toHaveTextContent(
      "已安装的应用",
    );

    // Switching to Junction tab surfaces soft warning & suitability detail inside advisory.
    const user = userEvent.setup();
    await user.click(screen.getByTestId("action-tab-1"));
    expect(advisory).toHaveTextContent("已安装的应用");
    await waitFor(() => {
      expect(
        screen.getByText(/疑似程序安装本体目录（包含可执行程序\/动态库）/),
      ).toBeInTheDocument();
    });
  });

  it("supports collapsible profile/command summaries, direct-delete confirm Esc/switch, external diagnostic copy, governance jump, and batch graceful close (E3.1)", async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    const onNavigateToGovernance = vi.fn();
    const batchGracefulCloseMock = vi.fn().mockResolvedValue({
      exited_count: 2,
      still_running_count: 0,
      no_window_count: 0,
      blocked_count: 0,
      results: [
        {
          pid: 6011,
          app_name: "Cursor.exe",
          outcome: "exited",
          message: "已安全退出",
        },
        {
          pid: 6022,
          app_name: "node.exe",
          outcome: "exited",
          message: "已安全退出",
        },
      ],
      remaining_locking_processes: [],
      summary: "批量温和关闭完成：已安全退出 2 个；目标路径已解除全部进程占用。",
    });
    let locksRemaining = true;
    const safeInspection: RemediationInspectionDto = {
      ...makeUvInspection(),
      risk_state: "safe",
      companion_env_redirect: null,
      actions: [
        {
          action_id: "action-safe-clean",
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
    };

    const previewMock = vi.fn().mockImplementation(async (req) => {
      if (locksRemaining) {
        return {
          can_execute: false,
          blocked_code: "file_locked",
          blocked_reason: "被多个进程占用",
          action_kind: "quarantine",
          clean_mode: req.clean_mode,
          requires_elevation: false,
          locking_processes: [
            {
              pid: 6011,
              process_start_time_100ns: "134011111111111111",
              app_name: "Cursor.exe",
              service_short_name: null,
              app_type: "mainwindow",
              restartable: true,
              executable_path: "C:\\Users\\Alice\\AppData\\Local\\Programs\\Cursor\\Cursor.exe",
              can_graceful_close: true,
              close_block_reason: null,
            },
            {
              pid: 6022,
              process_start_time_100ns: "134022222222222222",
              app_name: "node.exe",
              service_short_name: null,
              app_type: "console",
              restartable: true,
              executable_path: "C:\\Program Files\\nodejs\\node.exe",
              can_graceful_close: true,
              close_block_reason: null,
            },
            {
              pid: 777,
              process_start_time_100ns: "134033333333333333",
              app_name: "svchost.exe",
              service_short_name: "WSearch",
              app_type: "service",
              restartable: false,
              executable_path: "C:\\Windows\\System32\\svchost.exe",
              can_graceful_close: false,
              close_block_reason: "系统服务进程不可由工具关闭",
            },
          ],
          preview_commands: ["direct_delete C:\\Users\\Alice\\AppData\\Local\\uv\\cache"],
          reversibility: "直接永久删除（不可从隔离区恢复）。",
          honest_space_label: "直接实释 C: 11.0 GB",
          immediate_reclaim_bytes: 11_000_000_000,
          staged_pending_bytes: 0,
          quarantine_location_mode: null,
          quarantine_destination: null,
          retention_days: null,
          warnings: ["检测到活动进程锁，关闭后可继续清理。"],
          companion_env_preview: null,
        };
      }
      return {
        can_execute: true,
        blocked_code: null,
        blocked_reason: null,
        action_kind: "quarantine",
        clean_mode: req.clean_mode,
        requires_elevation: false,
        locking_processes: [],
        preview_commands: [
          req.clean_mode === "direct_delete"
            ? "direct_delete C:\\Users\\Alice\\AppData\\Local\\uv\\cache"
            : "move_to_quarantine C:\\Users\\Alice\\AppData\\Local\\uv\\cache -> D:\\.DiskPulseQuarantine",
        ],
        reversibility:
          req.clean_mode === "direct_delete"
            ? "直接永久删除（不可恢复）。"
            : "7 天可原位恢复。",
        honest_space_label: "立即实释 C: 11.0 GB",
        immediate_reclaim_bytes: 11_000_000_000,
        staged_pending_bytes: 0,
        quarantine_location_mode:
          req.clean_mode === "direct_delete" ? null : "cross_drive",
        quarantine_destination:
          req.clean_mode === "direct_delete"
            ? null
            : "D:\\.DiskPulseQuarantine",
        retention_days: req.clean_mode === "direct_delete" ? null : 7,
        warnings: [],
        companion_env_preview: null,
      };
    });

    const executeMock = vi.fn().mockResolvedValue({
      success: true,
      action_kind: "quarantine",
      clean_mode: "direct_delete",
      summary: "已直接彻底清理并释放 11.0 GB。",
      steps: [{ label: "直接删除完成", status: "ok", detail: "11.0 GB" }],
      immediate_reclaim_bytes: 11_000_000_000,
      staged_pending_bytes: 0,
      quarantine_location_mode: null,
      quarantine_item_id: null,
      junction_entry_id: null,
      companion_env_applied: false,
      companion_env_summary: null,
      warnings: [],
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
    } satisfies ActionExecutionResultDto);

    setDesktopBridgeForTests({
      inspectRemediationTarget: vi.fn().mockResolvedValue(safeInspection),
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      previewRemediationAction: previewMock,
      executeRemediationAction: executeMock,
      gracefulCloseLockingProcessesBatch: vi.fn().mockImplementation(async (params) => {
        locksRemaining = false;
        return batchGracefulCloseMock(params);
      }),
    } as unknown as DesktopBridge);

    const { rerender } = render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: "4b120e8891a2c304",
          full_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
        }}
        cleanMode="direct_delete"
        quarantinePolicy="auto"
        onClose={onClose}
        onNavigateToGovernance={onNavigateToGovernance}
      />,
    );

    // 1. Sticky footer + scroll body structure & collapsed profile details + always-visible lock/warnings
    await waitFor(() => {
      expect(screen.getByTestId("drawer-scroll-body")).toBeInTheDocument();
      expect(screen.getByTestId("drawer-sticky-footer")).toHaveClass(
        "drawer-sticky-footer",
      );
      expect(screen.getByTestId("drawer-lock-warning")).toBeInTheDocument();
      expect(
        screen.getByText("请先保存工作，关闭下方程序后重新检查"),
      ).toBeInTheDocument();
    });

    expect(screen.getByTestId("profile-summary-line")).toBeInTheDocument();
    expect(
      screen.queryByTestId("profile-details-expanded"),
    ).not.toBeInTheDocument();
    expect(screen.getByTestId("btn-toggle-profile-details")).toHaveAttribute(
      "aria-expanded",
      "false",
    );
    await user.click(screen.getByTestId("btn-toggle-profile-details"));
    expect(screen.getByTestId("btn-toggle-profile-details")).toHaveAttribute(
      "aria-expanded",
      "true",
    );
    expect(screen.getByTestId("profile-details-expanded")).toBeInTheDocument();

    // 2. Multi-process "全部温和关闭并重检 (2)" confirmation & execution
    const closeAllBtn = screen.getByTestId("btn-graceful-close-all");
    expect(closeAllBtn).toHaveTextContent("全部温和关闭并重检 (2)");
    await user.click(closeAllBtn);

    const confirmAllBox = screen.getByTestId("confirm-graceful-close-all");
    expect(confirmAllBox).toHaveTextContent("Cursor.exe (PID 6011)");
    expect(confirmAllBox).toHaveTextContent("node.exe (PID 6022)");
    expect(confirmAllBox).not.toHaveTextContent("svchost.exe");

    await user.click(screen.getByTestId("btn-confirm-graceful-close-all"));
    await waitFor(() => {
      expect(batchGracefulCloseMock).toHaveBeenCalledWith({
        targets: [
          { pid: 6011, process_start_time_100ns: "134011111111111111" },
          { pid: 6022, process_start_time_100ns: "134022222222222222" },
        ],
        target_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
        wait_timeout_ms: 3000,
      });
      expect(screen.getByTestId("btn-execute-action")).toBeEnabled();
    });

    // 3. Direct delete single-step footer exposes 7-day quarantine escape hatch; confirm executes & enters Result View with Governance jump ("audit")
    expect(screen.getByTestId("drawer-direct-delete-footer")).toBeInTheDocument();
    await user.click(screen.getByTestId("btn-switch-to-quarantine-instead"));
    expect(screen.getByTestId("drawer-clean-mode-quarantine")).toHaveAttribute(
      "aria-checked",
      "true",
    );
    expect(executeMock).not.toHaveBeenCalled();

    // Switch back to direct_delete, confirm permanent deletion in one click, and jump to governance ("audit") from Result View
    await user.click(screen.getByTestId("drawer-clean-mode-direct"));
    await waitFor(() => {
      expect(screen.getByTestId("btn-execute-action")).toBeEnabled();
    });
    await user.click(screen.getByTestId("btn-execute-action"));

    const govBtn = await screen.findByTestId("btn-drawer-open-governance");
    expect(screen.getByTestId("drawer-exec-result")).toHaveClass(
      "drawer-result-view",
    );
    expect(screen.getByTestId("btn-result-done")).toBeInTheDocument();
    await user.click(govBtn);
    expect(onNavigateToGovernance).toHaveBeenCalledWith("audit");

    // 4. Unknown directory with cached AI diagnosis: no raw enum leakage, rule-save disclosure opens 8-category selector
    const unknownWithAi: RemediationInspectionDto = {
      ...safeInspection,
      path_hash: "cafe000011112222",
      full_path: "C:\\Users\\Alice\\AppData\\Local\\CustomGameCache",
      name: "CustomGameCache",
      risk_state: "unknown",
      identity: "未知游戏渲染缓存",
      origin_kind: null,
      rule_id: null,
    };
    setDesktopBridgeForTests({
      inspectRemediationTarget: vi.fn().mockResolvedValue(unknownWithAi),
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      previewRemediationAction: previewMock,
      executeRemediationAction: executeMock,
    } as unknown as DesktopBridge);

    rerender(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: "cafe000011112222",
          full_path: unknownWithAi.full_path,
        }}
        cleanMode="quarantine"
        quarantinePolicy="auto"
        onClose={onClose}
        onNavigateToGovernance={onNavigateToGovernance}
      />,
    );

    const extCard = await screen.findByTestId("drawer-external-diagnostic-card");
    expect(extCard).toHaveTextContent("diskpulse-cli inspect");
    expect(screen.getByTestId("btn-copy-diagnostic-summary")).toBeInTheDocument();
  });

  it("maps execution results to the exact Governance target tab (E3.1)", () => {
    const base: ActionExecutionResultDto = {
      success: true,
      action_kind: "command",
      clean_mode: null,
      summary: "ok",
      steps: [],
      immediate_reclaim_bytes: 0,
      staged_pending_bytes: 0,
      quarantine_location_mode: null,
      quarantine_item_id: null,
      junction_entry_id: null,
      companion_env_applied: false,
      companion_env_summary: null,
      warnings: [],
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
    };
    expect(
      resolveGovernanceTabForResult({ ...base, quarantine_item_id: "q-1" }),
    ).toBe("quarantine");
    expect(
      resolveGovernanceTabForResult({ ...base, junction_entry_id: "j-1" }),
    ).toBe("junction");
    expect(
      resolveGovernanceTabForResult({ ...base, action_kind: "env_redirect" }),
    ).toBe("env");
    expect(
      resolveGovernanceTabForResult({ ...base, companion_env_applied: true }),
    ).toBe("env");
    expect(
      resolveGovernanceTabForResult({
        ...base,
        action_kind: "quarantine",
        clean_mode: "direct_delete",
      }),
    ).toBe("audit");
  });

  it("uses dryRunPlan.immediate_reclaim_bytes with children_only scope clarity on direct_delete confirm", async () => {
    const wuInspection: RemediationInspectionDto = {
      ...makeUvInspection(),
      path_hash: "wu00001111222233",
      name: "Download",
      full_path: "C:\\Windows\\SoftwareDistribution\\Download",
      allocated_bytes: 10 * GIB,
      logical_bytes: 10 * GIB,
      delta_bytes: 0,
      risk_state: "safe",
      identity: "Windows Update 下载缓存",
      category: "system",
      origin_kind: "yaml_rule",
      rule_id: "win-wu-download-cache",
      actions: [
        {
          action_id: "act-wu-quarantine",
          kind: "quarantine",
          label: "清理下载缓存",
          requires_elevation: false,
          template_id: null,
          template_params: { cleanup_scope: "children_only" },
          guide: null,
          default_target_path: null,
          env_var: null,
          default_subdir: null,
        },
      ],
      companion_env_redirect: null,
    };

    const plan: ActionDryRunPlanDto = {
      can_execute: true,
      blocked_code: null,
      blocked_reason: null,
      action_kind: "quarantine",
      requires_elevation: false,
      locking_processes: [],
      preview_commands: [
        "仅清空目录内部可清理子项（保留目录外壳）：C:\\Windows\\SoftwareDistribution\\Download",
      ],
      reversibility: "将永久删除，无法从隔离区找回",
      honest_space_label: "实释 C: 2.0 GB（直接彻底清理）",
      immediate_reclaim_bytes: 2 * GIB,
      staged_pending_bytes: 0,
      quarantine_location_mode: null,
      quarantine_destination: null,
      retention_days: null,
      warnings: [],
      companion_env_preview: null,
    };

    setDesktopBridgeForTests({
      inspectRemediationTarget: vi.fn().mockResolvedValue(wuInspection),
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      lookupAiCacheForNode: vi.fn().mockResolvedValue(null),
      previewRemediationAction: vi.fn().mockResolvedValue(plan),
      executeRemediationAction: vi.fn(),
    } as unknown as DesktopBridge);

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: wuInspection.path_hash,
          full_path: wuInspection.full_path,
        }}
        cleanMode="direct_delete"
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("btn-execute-action")).toBeEnabled();
    });
    const directFooter = screen.getByTestId("drawer-direct-delete-footer");
    expect(directFooter).toHaveTextContent(
      "仅清理内部子项（保留目录本体）",
    );
    expect(screen.getByTestId("btn-execute-action")).toHaveTextContent(
      "永久清理 2.0 GB（不可恢复）",
    );
    expect(directFooter).not.toHaveTextContent("10.0 GB");
  });

  it("displays header size+delta, localizes origin enums inside tech disclosure, never truncates reversibility, and completes Result View flow", async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();

    const rbInspection: RemediationInspectionDto = {
      ...makeUvInspection(),
      path_hash: "rb00001111222233",
      name: "$Recycle.Bin",
      full_path: "C:\\$Recycle.Bin",
      allocated_bytes: 6 * GIB,
      logical_bytes: 6 * GIB,
      delta_bytes: 2 * GIB,
      risk_state: "command",
      identity: "Windows 系统回收站",
      category: "system",
      origin_kind: "system_recycle_bin",
      rule_id: "win-recycle-bin",
      actions: [
        {
          action_id: "act-empty-rb",
          kind: "command",
          label: "清空回收站",
          requires_elevation: false,
          template_id: "empty_recycle_bin",
          template_params: {},
          guide: null,
          default_target_path: null,
          env_var: null,
          default_subdir: null,
        },
      ],
      companion_env_redirect: null,
    };

    const rbPlan: ActionDryRunPlanDto = {
      can_execute: true,
      blocked_code: null,
      blocked_reason: null,
      action_kind: "command",
      requires_elevation: false,
      locking_processes: [],
      preview_commands: ["调用系统安全接口清空所有卷的回收站（可免 UAC 执行）"],
      reversibility:
        "回收站清空后文件将不再保留于回收站目录，此操作不可通过隔离区撤销，请确认无误后再执行。",
      honest_space_label: "实释 C: 6.0 GB（清空系统回收站）",
      immediate_reclaim_bytes: 6 * GIB,
      staged_pending_bytes: 0,
      quarantine_location_mode: null,
      quarantine_destination: null,
      retention_days: null,
      warnings: [],
      companion_env_preview: null,
    };

    const rbExecResult: ActionExecutionResultDto = {
      success: true,
      action_kind: "command",
      clean_mode: null,
      summary: "已清空系统回收站，释放 6.0 GB。",
      steps: [
        { label: "校验系统回收站接口", status: "ok", detail: "准备完成" },
        { label: "执行 SHEmptyRecycleBin", status: "ok", detail: "释放 6.0 GB" },
      ],
      immediate_reclaim_bytes: 6 * GIB,
      staged_pending_bytes: 0,
      quarantine_location_mode: null,
      quarantine_item_id: null,
      junction_entry_id: null,
      companion_env_applied: false,
      companion_env_summary: null,
      warnings: [],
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
    };

    setDesktopBridgeForTests({
      inspectRemediationTarget: vi.fn().mockResolvedValue(rbInspection),
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      lookupAiCacheForNode: vi.fn().mockResolvedValue(null),
      previewRemediationAction: vi.fn().mockResolvedValue(rbPlan),
      executeRemediationAction: vi.fn().mockResolvedValue(rbExecResult),
    } as unknown as DesktopBridge);

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: rbInspection.path_hash,
          full_path: rbInspection.full_path,
        }}
        quarantinePolicy="auto"
        onClose={onClose}
      />,
    );

    const headerSize = await screen.findByTestId("drawer-header-size");
    expect(headerSize).toHaveTextContent("6.0 GB");
    expect(headerSize).toHaveTextContent("+2.0 GB");

    // Technical enums remain tucked behind disclosure by default
    const drawer = screen.getByTestId("inspector-drawer");
    expect(drawer).not.toHaveTextContent("system_recycle_bin");
    expect(drawer).not.toHaveTextContent("win-recycle-bin");
    expect(screen.queryByTestId("drawer-origin-chip")).not.toBeInTheDocument();

    // Non-truncated full-wrap reversibility line
    const revLine = await screen.findByTestId("drawer-reversibility-line");
    expect(revLine).not.toHaveClass("truncate");
    expect(revLine).toHaveTextContent(
      "此操作不可通过隔离区撤销，请确认无误后再执行。",
    );

    // Expanding technical details shows localized Chinese labels without leaking raw origin enum
    await user.click(screen.getByTestId("btn-toggle-tech-details"));
    expect(screen.getByTestId("drawer-tech-details-expanded")).toBeInTheDocument();
    expect(screen.getByTestId("drawer-category-chip")).toHaveTextContent("系统与驱动");
    expect(screen.getByTestId("drawer-origin-chip")).toHaveTextContent(
      "系统回收站接口",
    );
    expect(screen.getByTestId("drawer-origin-chip")).not.toHaveTextContent(
      "system_recycle_bin",
    );

    // Execute switches to dedicated Result View with collapsed log & Done close
    await user.click(screen.getByTestId("btn-execute-action"));
    const resultCard = await screen.findByTestId("drawer-exec-result");
    expect(resultCard).toHaveClass("drawer-result-view");
    expect(screen.queryByTestId("drawer-exec-log")).not.toBeInTheDocument();

    await user.click(screen.getByTestId("btn-toggle-exec-log"));
    expect(screen.getByTestId("drawer-exec-log")).toHaveTextContent(
      "执行 SHEmptyRecycleBin",
    );

    await user.click(screen.getByTestId("btn-result-done"));
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("surfaces failed ActionExecutionResultDto (success=false) with auto-expanded log and return-to-retry action", async () => {
    const user = userEvent.setup();
    const onNavigateToGovernance = vi.fn();
    const uvInspection = makeUvInspection();

    const failedResult: ActionExecutionResultDto = {
      success: false,
      action_kind: "command",
      clean_mode: null,
      summary: "部分步骤未完成，已中止执行",
      steps: [
        { label: "1/2 [Preflight] 核验目标路径", status: "ok", detail: null },
        { label: "2/2 [Prune] 清理缓存失败", status: "fail", detail: "I/O 超时" },
      ],
      immediate_reclaim_bytes: 0,
      staged_pending_bytes: 0,
      quarantine_location_mode: null,
      quarantine_item_id: null,
      junction_entry_id: null,
      companion_env_applied: false,
      companion_env_summary: null,
      warnings: ["源目录保持完好，请稍后重试"],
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
    };

    const okResult: ActionExecutionResultDto = {
      ...failedResult,
      success: true,
      summary: "已成功清理 uv 缓存",
      steps: [{ label: "1/1 [Prune] 完成", status: "ok", detail: "释放 2.0 GB" }],
      immediate_reclaim_bytes: 2 * GIB,
      warnings: [],
    };

    const executeMock = vi
      .fn()
      .mockResolvedValueOnce(failedResult)
      .mockResolvedValueOnce(okResult);

    const basicPlan: ActionDryRunPlanDto = {
      can_execute: true,
      blocked_code: null,
      blocked_reason: null,
      action_kind: "command",
      requires_elevation: false,
      locking_processes: [],
      preview_commands: ["uv cache prune"],
      reversibility: "缓存将在下次安装包时按需重建",
      honest_space_label: "按官方接口释放空间",
      immediate_reclaim_bytes: 2 * GIB,
      staged_pending_bytes: 0,
      quarantine_location_mode: null,
      quarantine_destination: null,
      retention_days: null,
      warnings: [],
      companion_env_preview: null,
    };

    setDesktopBridgeForTests({
      inspectRemediationTarget: vi.fn().mockResolvedValue(uvInspection),
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      lookupAiCacheForNode: vi.fn().mockResolvedValue(null),
      previewRemediationAction: vi.fn().mockResolvedValue(basicPlan),
      executeRemediationAction: executeMock,
    } as unknown as DesktopBridge);

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: uvInspection.path_hash,
          full_path: uvInspection.full_path,
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
        onNavigateToGovernance={onNavigateToGovernance}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("btn-execute-action")).toBeEnabled();
    });

    // First execution resolves with success=false: must NOT swallow result
    await user.click(screen.getByTestId("btn-execute-action"));
    const resultView = await screen.findByTestId("drawer-exec-result");
    expect(resultView).toHaveTextContent("部分步骤未完成，已中止执行");
    expect(resultView.querySelector(".exec-result-card")).toHaveClass("is-failed");
    expect(screen.getByTestId("drawer-exec-log")).toHaveTextContent("I/O 超时");
    expect(screen.queryByTestId("btn-drawer-open-governance")).not.toBeInTheDocument();

    // Return to retry stays on the same tab (Tab 0) and allows re-execution
    const retryBtn = screen.getByTestId("btn-result-continue-actions");
    expect(retryBtn).toHaveTextContent("返回修改或重试");
    await user.click(retryBtn);

    await waitFor(() => {
      expect(screen.getByTestId("action-tab-0")).toHaveAttribute(
        "aria-selected",
        "true",
      );
      expect(screen.getByTestId("btn-execute-action")).toBeEnabled();
    });

    await user.click(screen.getByTestId("btn-execute-action"));
    await waitFor(() => {
      expect(screen.getByTestId("drawer-exec-result")).toHaveTextContent(
        "已成功清理 uv 缓存",
      );
    });
    expect(executeMock).toHaveBeenCalledTimes(2);
  });

  it("keeps AttributedSoftwareData migration advisory visible even when junction_suitability is recommended and identity matches display_name", async () => {
    const obsidianInspection: RemediationInspectionDto = {
      ...makeUvInspection(),
      path_hash: "obs000011112222",
      name: "Obsidian",
      full_path: "C:\\Users\\Alice\\AppData\\Roaming\\Obsidian",
      risk_state: "unknown",
      identity: "Obsidian",
      category: "office",
      origin_kind: null,
      rule_id: null,
      attributed_software: {
        software_id: "win32:obsidian",
        display_name: "Obsidian",
        publisher: "Dynalist Inc.",
        source_kind: "win32",
        confidence: "strong_name",
        reason: "在标准应用容器精确匹配已安装程序 'Obsidian'",
      },
      migration_advisory: {
        scenario: "attributed_software_data",
        headline:
          "属于已安装软件「Obsidian」的数据目录：切勿盲删，可优先查设置改盘或目录联接搬家",
        native_setting_tip:
          "建议先打开「Obsidian」的设置，查看是否支持修改存储/下载/缓存路径。",
        junction_suitability: "recommended",
        junction_tip:
          "若软件不支持改路径，彻底退出后可通过目录联接（NTFS Junction）搬至其他盘并支持迁回。",
      },
      actions: [
        {
          action_id: "act-obs-q",
          kind: "quarantine",
          label: "保守移入隔离区观察",
          requires_elevation: false,
          template_id: null,
          template_params: {},
          guide: null,
          default_target_path: null,
          env_var: null,
          default_subdir: null,
        },
        {
          action_id: "act-obs-mig",
          kind: "migrate",
          label: "无损搬家（NTFS Junction）",
          requires_elevation: false,
          template_id: null,
          template_params: {},
          guide: null,
          default_target_path: "D:\\AppData\\Obsidian",
          env_var: null,
          default_subdir: "Obsidian",
        },
      ],
      companion_env_redirect: null,
    };

    const obsidianPlan: ActionDryRunPlanDto = {
      can_execute: true,
      blocked_code: null,
      blocked_reason: null,
      action_kind: "quarantine",
      requires_elevation: false,
      locking_processes: [],
      preview_commands: ["Cross-Drive Quarantine -> D:\\.DiskPulseQuarantine"],
      reversibility: "保留 7 天观察期，可从隔离区一键还原",
      honest_space_label: "实释 C: 2.0 GB",
      immediate_reclaim_bytes: 2 * GIB,
      staged_pending_bytes: 0,
      quarantine_location_mode: "cross_drive",
      quarantine_destination: "D:\\.DiskPulseQuarantine",
      retention_days: 7,
      warnings: [],
      companion_env_preview: null,
    };

    setDesktopBridgeForTests({
      inspectRemediationTarget: vi.fn().mockResolvedValue(obsidianInspection),
      getNodeProfile: vi.fn().mockResolvedValue(makeProfile()),
      lookupAiCacheForNode: vi.fn().mockResolvedValue(null),
      previewRemediationAction: vi.fn().mockResolvedValue(obsidianPlan),
      executeRemediationAction: vi.fn(),
    } as unknown as DesktopBridge);

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: obsidianInspection.path_hash,
          full_path: obsidianInspection.full_path,
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    const advisory = await screen.findByTestId("drawer-migration-advisory");
    expect(advisory).toHaveTextContent("属于已安装软件「Obsidian」的数据目录");
    expect(advisory).toHaveTextContent(
      "建议先打开「Obsidian」的设置，查看是否支持修改存储/下载/缓存路径。",
    );
  });
});
