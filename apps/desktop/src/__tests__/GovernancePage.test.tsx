import { StrictMode } from "react";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { GovernancePage } from "../pages/GovernancePage";
import {
  DesktopCommandError,
  setDesktopBridgeForTests,
  type DesktopBridge,
} from "../services/bridge";
import type {
  AuditLogListDto,
  EnvRedirectListDto,
  GovernanceOverviewDto,
  JunctionListDto,
  QuarantineListDto,
} from "../types/ipc";

const GIB = 1024 * 1024 * 1024;
const NOW = 1_765_100_000_000;
const DAY_MS = 24 * 60 * 60 * 1000;

function makeFixtures() {
  const overview: GovernanceOverviewDto = {
    quarantine_summary: {
      active_count: 2,
      cross_drive_active_count: 1,
      cross_drive_reclaimed_bytes: 3 * GIB,
      same_drive_active_count: 1,
      same_drive_staged_bytes: 5 * GIB,
      expired_reminder_count: 1,
      expired_reminder_bytes: 5 * GIB,
      restored_count: 0,
      purged_count: 0,
      total_purged_bytes: 0,
    },
    junction_summary: {
      active_count: 1,
      active_total_bytes: 28 * GIB,
      interrupted_count: 1,
      restored_count: 0,
    },
    interrupted_junction_count: 1,
    env_redirected_count: 1,
    env_total_count: 2,
    audit_summary: {
      total_entries: 2,
      success_count: 1,
      failure_count: 1,
      total_reclaimed_bytes: 3 * GIB,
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
    recommended_cross_drive_root: "D:\\.DiskPulseQuarantine",
    same_drive_staging_root: "C:\\ProgramData\\DiskPulse\\Quarantine",
    checked_at_ms: NOW,
  };

  const quarantineList: QuarantineListDto = {
    summary: overview.quarantine_summary,
    expired_reminder: {
      checked_at_ms: NOW,
      total_expired_count: 1,
      total_expired_bytes: 5 * GIB,
      same_drive_reclaimable_bytes: 5 * GIB,
      cross_drive_quarantine_bytes: 0,
      items: [
        {
          id: "q-same-exp",
          orig_path: "C:\\Users\\Alice\\AppData\\Local\\Cursor\\Cache",
          staged_path: "C:\\ProgramData\\DiskPulse\\Quarantine\\q-same-exp\\Cache",
          location_mode: "same_drive",
          size_bytes: 5 * GIB,
          moved_at: NOW - 9 * DAY_MS,
          expire_at: NOW - 2 * DAY_MS,
          status: "active",
        },
      ],
    },
    items: [
      {
        id: "q-cross-1",
        name: "npm-cache",
        orig_path: "C:\\Users\\Alice\\AppData\\Local\\npm-cache",
        orig_volume: "C:",
        staged_path: "D:\\.DiskPulseQuarantine\\q-cross-1\\npm-cache",
        location_mode: "cross_drive",
        size_bytes: 3 * GIB,
        immediate_reclaim_bytes: 3 * GIB,
        staged_pending_bytes: 0,
        moved_at: NOW - DAY_MS,
        expire_at: NOW + 6 * DAY_MS,
        status: "active",
        is_expired: false,
        remaining_days: 6,
      },
      {
        id: "q-same-exp",
        name: "Cursor\\Cache",
        orig_path: "C:\\Users\\Alice\\AppData\\Local\\Cursor\\Cache",
        orig_volume: "C:",
        staged_path: "C:\\ProgramData\\DiskPulse\\Quarantine\\q-same-exp\\Cache",
        location_mode: "same_drive",
        size_bytes: 5 * GIB,
        immediate_reclaim_bytes: 0,
        staged_pending_bytes: 5 * GIB,
        moved_at: NOW - 9 * DAY_MS,
        expire_at: NOW - 2 * DAY_MS,
        status: "active",
        is_expired: true,
        remaining_days: 0,
      },
    ],
    checked_at_ms: NOW,
  };

  const junctionList: JunctionListDto = {
    summary: overview.junction_summary,
    interrupted_tasks: [
      {
        entry: {
          id: "j-int-1",
          source_path: "C:\\Users\\Alice\\.cache\\huggingface\\hub",
          target_path: "D:\\AIModels\\huggingface\\hub",
          size_bytes: 14 * GIB,
          state: "verified",
          sha256_root: "f01e23a4b5c6d7e8",
          created_at: NOW - 60_000,
          updated_at: NOW - 30_000,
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
        reason: "校验已完成且暂存目录完整，可直接续跑或回滚。",
      },
    ],
    items: [
      {
        id: "j-act-1",
        name: "models",
        source_path: "C:\\Users\\Alice\\.ollama\\models",
        target_path: "D:\\AIModels\\ollama",
        size_bytes: 28 * GIB,
        state: "active",
        sha256_root: "a94f81c2e70d3b6591a0c4e8",
        created_at: NOW - 2 * DAY_MS,
        updated_at: NOW - 2 * DAY_MS,
        health_status: "healthy",
        health_detail: null,
      },
    ],
  };

  const envList: EnvRedirectListDto = {
    items: [
      {
        rule_id: "ai-uv-cache",
        tool_name: "Python uv 缓存",
        category: "ai",
        env_var: "UV_CACHE_DIR",
        label: "配置 UV_CACHE_DIR",
        default_subdir: "DevCache\\uv",
        default_source_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
        default_source_exists: true,
        current_value: null,
        effective_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
        suggested_target_path: "D:\\DevCache\\uv",
        status: "default_system_drive",
        explain_summary: "Python wheel 缓存",
        is_tool_installed: true,
        installed_signal: "检测到本地默认数据目录",
      },
      {
        rule_id: "ai-hf-home",
        tool_name: "Hugging Face Hub",
        category: "ai",
        env_var: "HF_HOME",
        label: "配置 HF_HOME",
        default_subdir: "AIModels\\huggingface",
        default_source_path: "C:\\Users\\Alice\\.cache\\huggingface",
        default_source_exists: false,
        current_value: "D:\\AIModels\\huggingface",
        effective_path: "D:\\AIModels\\huggingface",
        suggested_target_path: "D:\\AIModels\\huggingface",
        status: "redirected",
        explain_summary: "大模型权重缓存",
        is_tool_installed: true,
        installed_signal: "已配置用户环境变量",
      },
    ],
    redirected_count: 1,
    total_count: 2,
    available_target_drives: overview.available_target_drives,
    selected_target_drive: "D:",
  };

  const auditList: AuditLogListDto = {
    summary: overview.audit_summary,
    total_count: 2,
    items: [
      {
        id: 10,
        created_at: NOW - 1000,
        action_type: "quarantine_move",
        target: "C:\\Users\\Alice\\AppData\\Local\\npm-cache",
        detail: "跨盘移入 D:\\.DiskPulseQuarantine，C: 实释 3.0 GB",
        reclaimed: 3 * GIB,
        success: true,
      },
      {
        id: 9,
        created_at: NOW - 5000,
        action_type: "guard_blocked",
        target: "C:\\Windows\\WinSxS",
        detail: "引擎层系统核心黑名单拦截",
        reclaimed: 0,
        success: false,
      },
    ],
  };

  return { overview, quarantineList, junctionList, envList, auditList };
}

afterEach(() => {
  setDesktopBridgeForTests(null);
});

describe("GovernancePage (P3.6)", () => {
  it("renders honest dual-mode quarantine, 7-day reminder without auto-delete, restore, and explicit confirmed purge", async () => {
    const user = userEvent.setup();
    const fx = makeFixtures();
    const onPolicyChange = vi.fn();
    const restoreQMock = vi.fn().mockResolvedValue({
      item: { ...fx.quarantineList.items[0], status: "restored" },
      restored_at_ms: NOW + 1000,
      audit_log_id: 11,
    });
    const purgeBatchMock = vi.fn().mockResolvedValue({
      mode: "expired",
      checked_at_ms: NOW + 2000,
      purged: [
        {
          item: { ...fx.quarantineList.items[1], status: "purged" },
          purged_at_ms: NOW + 2000,
          source_volume_reclaimed_bytes: 5 * GIB,
          quarantine_volume_freed_bytes: 5 * GIB,
          already_missing_on_disk: false,
          audit_log_id: 12,
        },
      ],
      failed: [],
      total_source_volume_reclaimed_bytes: 5 * GIB,
      total_quarantine_volume_freed_bytes: 5 * GIB,
    });

    const bridge = {
      getGovernanceOverview: vi.fn().mockResolvedValue(fx.overview),
      listQuarantineItems: vi.fn().mockResolvedValue(fx.quarantineList),
      restoreQuarantineItem: restoreQMock,
      purgeQuarantineItem: vi.fn(),
      purgeQuarantineBatch: purgeBatchMock,
      listJunctionEntries: vi.fn().mockResolvedValue(fx.junctionList),
      recoverInterruptedJunction: vi.fn(),
      restoreJunctionEntry: vi.fn(),
      listEnvRedirects: vi.fn().mockResolvedValue(fx.envList),
      applyEnvRedirect: vi.fn(),
      revertEnvRedirect: vi.fn(),
      listAuditLogs: vi.fn().mockResolvedValue(fx.auditList),
    } as unknown as DesktopBridge;
    setDesktopBridgeForTests(bridge);

    render(
      <GovernancePage
        selectedVolume="C:"
        quarantinePolicy="auto"
        onChangeQuarantinePolicy={onPolicyChange}
      />,
    );

    // Honest KPI separates cross-drive reclaimed vs same-drive staged
    await waitFor(() => {
      expect(screen.getByTestId("kpi-quarantine")).toHaveTextContent("跨盘已省 3.0 GB");
    });
    expect(screen.getByTestId("kpi-quarantine")).toHaveTextContent("同盘暂存 5.0 GB");

    // 7-day reminder callout explicitly states no silent background deletion
    expect(screen.getByTestId("quarantine-expired-reminder")).toHaveTextContent(
      "绝不在后台静默自动删除文件",
    );
    expect(screen.getByTestId("quarantine-row-q-cross-1")).toHaveTextContent(
      "跨盘隔离 · C: 已立即实释",
    );
    expect(screen.getByTestId("quarantine-row-q-same-exp")).toHaveTextContent(
      "同盘暂存 · 清空后释放 C:",
    );

    // Switching global quarantine policy propagates up to App.tsx
    await user.click(screen.getByTestId("policy-btn-force_same_drive"));
    expect(onPolicyChange).toHaveBeenCalledWith("force_same_drive");

    // In-place restore calls restoreQuarantineItem
    await user.click(screen.getByTestId("btn-q-restore-q-cross-1"));
    await waitFor(() => {
      expect(restoreQMock).toHaveBeenCalledWith("q-cross-1");
    });

    // Clicking purge expired opens explicit confirmation modal first (never purges directly)
    await user.click(screen.getByTestId("btn-purge-expired"));
    expect(purgeBatchMock).not.toHaveBeenCalled();
    expect(screen.getByTestId("purge-confirm-modal")).toHaveTextContent(
      "本次原盘新增真实释放： 5.0 GB",
    );

    await user.click(screen.getByTestId("btn-purge-confirm"));
    await waitFor(() => {
      expect(purgeBatchMock).toHaveBeenCalledWith(
        "expired",
        true,
        "desktop_governance_ui",
      );
    });
    expect(screen.getByTestId("gov-feedback")).toHaveTextContent(
      "已手动清空 1 个隔离项",
    );
  });

  it("recovers interrupted Junction tasks and performs confirmed SHA-256 one-click migrate-back", async () => {
    const user = userEvent.setup();
    const fx = makeFixtures();
    const recoverMock = vi.fn().mockResolvedValue({
      outcome: "resumed",
      entry: {
        ...fx.junctionList.items[0],
        id: "j-int-1",
        name: "hub",
        state: "active",
        health_status: "healthy",
      },
      summary: "已续跑完成无损搬家（SHA-256 校验通过）",
      audit_log_id: 21,
      sha256_root: "f01e23a4b5c6d7e8",
      reclaimed_source_volume_bytes: 14 * GIB,
    });
    const restoreJMock = vi.fn().mockResolvedValue({
      entry: {
        ...fx.junctionList.items[0],
        state: "restored",
        health_status: "restored",
      },
      file_count: 42,
      dir_count: 5,
      logical_bytes: 28 * GIB,
      sha256_root: "a94f81c2e70d3b6591a0c4e8",
      was_cross_volume: true,
      restored_at_ms: NOW + 3000,
      audit_log_id: 22,
    });

    const bridge = {
      getGovernanceOverview: vi.fn().mockResolvedValue(fx.overview),
      listQuarantineItems: vi.fn().mockResolvedValue(fx.quarantineList),
      restoreQuarantineItem: vi.fn(),
      purgeQuarantineItem: vi.fn(),
      purgeQuarantineBatch: vi.fn(),
      listJunctionEntries: vi.fn().mockResolvedValue(fx.junctionList),
      recoverInterruptedJunction: recoverMock,
      restoreJunctionEntry: restoreJMock,
      listEnvRedirects: vi.fn().mockResolvedValue(fx.envList),
      applyEnvRedirect: vi.fn(),
      revertEnvRedirect: vi.fn(),
      listAuditLogs: vi.fn().mockResolvedValue(fx.auditList),
    } as unknown as DesktopBridge;
    setDesktopBridgeForTests(bridge);

    render(
      <GovernancePage
        selectedVolume="C:"
        quarantinePolicy="auto"
        onChangeQuarantinePolicy={vi.fn()}
        initialTab="junction"
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("interrupted-junction-panel")).toBeInTheDocument();
    });

    // Resume interrupted Junction transaction
    await user.click(screen.getByTestId("btn-j-resume-j-int-1"));
    await waitFor(() => {
      expect(recoverMock).toHaveBeenCalledWith("j-int-1", "resume");
    });

    // Click one-click migrate-back -> opens confirmation modal first
    await user.click(screen.getByTestId("btn-j-restore-j-act-1"));
    expect(restoreJMock).not.toHaveBeenCalled();
    expect(screen.getByTestId("junction-restore-modal")).toHaveTextContent(
      "SHA-256 校验树 100% 一致",
    );

    await user.click(screen.getByTestId("btn-j-restore-confirm"));
    await waitFor(() => {
      expect(restoreJMock).toHaveBeenCalledWith("j-act-1");
    });
    expect(screen.getByTestId("gov-feedback")).toHaveTextContent("42 个文件");
  });

  it("manages HKCU env redirects and filters immutable audit logs", async () => {
    const user = userEvent.setup();
    const fx = makeFixtures();
    const applyEnvMock = vi.fn().mockResolvedValue({
      env_var: "UV_CACHE_DIR",
      target_dir: "D:\\DevCache\\uv",
      previous_value: null,
      migration_mode: "redirect_only",
      migrated_files: 0,
      migrated_bytes: 0,
      sha256_root: null,
      reclaimed_bytes: 0,
      source_removed: false,
      broadcast_delivered: true,
      broadcast_warning: null,
      warnings: [],
    });
    const revertEnvMock = vi.fn().mockResolvedValue({
      env_var: "HF_HOME",
      deleted_value: true,
      restored_value: null,
      broadcast_delivered: true,
      broadcast_warning: null,
    });
    const listAuditMock = vi.fn().mockResolvedValue(fx.auditList);

    const bridge = {
      getGovernanceOverview: vi.fn().mockResolvedValue(fx.overview),
      listQuarantineItems: vi.fn().mockResolvedValue(fx.quarantineList),
      restoreQuarantineItem: vi.fn(),
      purgeQuarantineItem: vi.fn(),
      purgeQuarantineBatch: vi.fn(),
      listJunctionEntries: vi.fn().mockResolvedValue(fx.junctionList),
      recoverInterruptedJunction: vi.fn(),
      restoreJunctionEntry: vi.fn(),
      listEnvRedirects: vi.fn().mockResolvedValue(fx.envList),
      applyEnvRedirect: applyEnvMock,
      revertEnvRedirect: revertEnvMock,
      listAuditLogs: listAuditMock,
    } as unknown as DesktopBridge;
    setDesktopBridgeForTests(bridge);

    render(
      <GovernancePage
        selectedVolume="C:"
        quarantinePolicy="auto"
        onChangeQuarantinePolicy={vi.fn()}
        initialTab="env"
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("env-row-UV_CACHE_DIR")).toBeInTheDocument();
    });

    await user.click(screen.getByTestId("btn-env-apply-UV_CACHE_DIR"));
    await waitFor(() => {
      expect(applyEnvMock).toHaveBeenCalledWith({
        env_var: "UV_CACHE_DIR",
        target_dir: "D:\\DevCache\\uv",
        migration_mode: "redirect_only",
      });
    });

    await user.click(screen.getByTestId("btn-env-revert-HF_HOME"));
    await waitFor(() => {
      expect(revertEnvMock).toHaveBeenCalledWith("HF_HOME");
    });

    // Quarantine tab no longer embeds audit logs; switch via unified KPI tabs
    await user.click(screen.getByTestId("kpi-quarantine"));
    expect(screen.queryByTestId("audit-log-section")).not.toBeInTheDocument();

    await user.click(screen.getByTestId("kpi-audit"));
    await waitFor(() => {
      expect(screen.getByTestId("audit-log-section")).toHaveTextContent(
        "SQLite 触发器仅追加防篡改",
      );
    });

    await user.selectOptions(
      screen.getByTestId("audit-action-filter"),
      "guard_blocked",
    );
    await waitFor(() => {
      expect(listAuditMock).toHaveBeenLastCalledWith(
        expect.objectContaining({
          action_type: "guard_blocked",
          offset: 0,
        }),
      );
    });
  });

  it("batch purge confirmation modal previews full unfiltered active scope even when UI filter hides items (P0-3)", async () => {
    const user = userEvent.setup();
    const fx = makeFixtures();

    const listQuarantineMock = vi
      .fn()
      .mockImplementation(
        async (params?: {
          status?: string | null;
          location_mode?: string | null;
          expired_only?: boolean;
        }) => {
          let items = fx.quarantineList.items;
          if (params?.status) {
            items = items.filter((i) => i.status === params.status);
          }
          if (params?.location_mode) {
            items = items.filter((i) => i.location_mode === params.location_mode);
          }
          if (params?.expired_only) {
            items = items.filter((i) => i.is_expired);
          }
          return {
            ...fx.quarantineList,
            items,
          };
        },
      );

    const bridge = {
      getGovernanceOverview: vi.fn().mockResolvedValue(fx.overview),
      listQuarantineItems: listQuarantineMock,
      restoreQuarantineItem: vi.fn(),
      purgeQuarantineItem: vi.fn(),
      purgeQuarantineBatch: vi.fn(),
      listJunctionEntries: vi.fn().mockResolvedValue(fx.junctionList),
      recoverInterruptedJunction: vi.fn(),
      restoreJunctionEntry: vi.fn(),
      listEnvRedirects: vi.fn().mockResolvedValue(fx.envList),
      applyEnvRedirect: vi.fn(),
      revertEnvRedirect: vi.fn(),
      listAuditLogs: vi.fn().mockResolvedValue(fx.auditList),
    } as unknown as DesktopBridge;
    setDesktopBridgeForTests(bridge);

    render(
      <GovernancePage
        selectedVolume="C:"
        quarantinePolicy="auto"
        onChangeQuarantinePolicy={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("quarantine-row-q-cross-1")).toBeInTheDocument();
      expect(screen.getByTestId("quarantine-row-q-same-exp")).toBeInTheDocument();
    });

    // Narrow the table filter to `cross_drive` only -> same_drive row disappears from the table.
    await user.click(screen.getByTestId("q-mode-cross_drive"));
    await waitFor(() => {
      expect(screen.queryByTestId("quarantine-row-q-same-exp")).not.toBeInTheDocument();
    });

    // Open "彻底清空全部观察项" modal -> MUST fetch and show ALL 2 active items (including same_drive)!
    await user.click(screen.getByTestId("btn-purge-all-active"));
    await waitFor(() => {
      expect(screen.getByTestId("btn-purge-confirm")).toHaveTextContent("确认永久清空 (2 项)");
    });
    expect(screen.getByTestId("btn-purge-confirm")).not.toBeDisabled();
  });

  it("displays visible modal-local error alerts when purge or junction restore fails (REV-R1-056)", async () => {
    const user = userEvent.setup();
    const fx = makeFixtures();

    const bridge = {
      getGovernanceOverview: vi.fn().mockResolvedValue(fx.overview),
      listQuarantineItems: vi.fn().mockResolvedValue(fx.quarantineList),
      restoreQuarantineItem: vi.fn(),
      purgeQuarantineItem: vi.fn().mockRejectedValue(
        new DesktopCommandError({
          code: "locked_by_processes",
          message: "隔离副本正被杀软或文件句柄占用，无法彻底删除",
        }),
      ),
      purgeQuarantineBatch: vi.fn(),
      listJunctionEntries: vi.fn().mockResolvedValue(fx.junctionList),
      recoverInterruptedJunction: vi.fn(),
      restoreJunctionEntry: vi.fn().mockRejectedValue(
        new DesktopCommandError({
          code: "insufficient_space",
          message: "原盘 C: 剩余空间不足 1.1× 搬家体积，无法安全迁回",
        }),
      ),
      listEnvRedirects: vi.fn().mockResolvedValue(fx.envList),
      applyEnvRedirect: vi.fn(),
      revertEnvRedirect: vi.fn(),
      listAuditLogs: vi.fn().mockResolvedValue(fx.auditList),
    } as unknown as DesktopBridge;
    setDesktopBridgeForTests(bridge);

    render(
      <GovernancePage
        selectedVolume="C:"
        quarantinePolicy="auto"
        onChangeQuarantinePolicy={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("quarantine-row-q-cross-1")).toBeInTheDocument();
    });

    // 1. Trigger single-item purge modal failure -> modal stays open AND shows alert inside modal
    await user.click(screen.getByTestId("btn-q-purge-q-cross-1"));
    expect(screen.getByTestId("purge-confirm-modal")).toBeInTheDocument();
    await user.click(screen.getByTestId("btn-purge-confirm"));

    await waitFor(() => {
      expect(screen.getByTestId("purge-modal-error")).toHaveTextContent(
        "隔离副本正被杀软或文件句柄占用",
      );
    });
    expect(screen.getByTestId("purge-modal-error")).toHaveAttribute(
      "role",
      "alert",
    );

    // Closing and reopening clears stale modal error
    await user.click(screen.getByTestId("btn-purge-cancel"));
    await user.click(screen.getByTestId("btn-q-purge-q-cross-1"));
    expect(screen.queryByTestId("purge-modal-error")).not.toBeInTheDocument();
    await user.click(screen.getByTestId("btn-purge-cancel"));

    // 2. Switch to Junction tab and trigger restore modal failure -> visible alert inside modal
    await user.click(screen.getByTestId("kpi-junction"));
    await waitFor(() => {
      expect(screen.getByTestId("btn-j-restore-j-act-1")).toBeInTheDocument();
    });
    await user.click(screen.getByTestId("btn-j-restore-j-act-1"));
    await user.click(screen.getByTestId("btn-j-restore-confirm"));

    await waitFor(() => {
      expect(
        screen.getByTestId("junction-restore-modal-error"),
      ).toHaveTextContent("原盘 C: 剩余空间不足 1.1× 搬家体积");
    });
    expect(screen.getByTestId("junction-restore-modal-error")).toHaveAttribute(
      "role",
      "alert",
    );
  });

  it("avoids duplicate granular filter IPCs under StrictMode and offers direct redirect on custom_system_drive (REV-R1-066)", async () => {
    const fx = makeFixtures();
    fx.envList.items.push({
      rule_id: "ai-torch-cache",
      tool_name: "PyTorch 缓存",
      category: "ai",
      env_var: "TORCH_HOME",
      label: "配置 TORCH_HOME",
      default_subdir: "AIModels\\torch",
      default_source_path: "C:\\Users\\Alice\\.cache\\torch",
      default_source_exists: true,
      current_value: "C:\\CustomTorch",
      effective_path: "C:\\CustomTorch",
      suggested_target_path: "D:\\AIModels\\torch",
      status: "custom_system_drive",
      explain_summary: "自定义但仍在系统盘",
      is_tool_installed: true,
      installed_signal: "已配置用户环境变量",
    });

    const getOverviewMock = vi.fn().mockResolvedValue(fx.overview);
    const listEnvMock = vi.fn().mockResolvedValue(fx.envList);
    const listJunctionMock = vi.fn().mockResolvedValue(fx.junctionList);
    const listQuarantineMock = vi.fn().mockResolvedValue(fx.quarantineList);
    const listAuditMock = vi.fn().mockResolvedValue(fx.auditList);

    const bridge = {
      getGovernanceOverview: getOverviewMock,
      listQuarantineItems: listQuarantineMock,
      restoreQuarantineItem: vi.fn(),
      purgeQuarantineItem: vi.fn(),
      purgeQuarantineBatch: vi.fn(),
      listJunctionEntries: listJunctionMock,
      recoverInterruptedJunction: vi.fn(),
      restoreJunctionEntry: vi.fn(),
      listEnvRedirects: listEnvMock,
      applyEnvRedirect: vi.fn(),
      revertEnvRedirect: vi.fn(),
      listAuditLogs: listAuditMock,
    } as unknown as DesktopBridge;
    setDesktopBridgeForTests(bridge);

    render(
      <StrictMode>
        <GovernancePage
          selectedVolume="C:"
          quarantinePolicy="auto"
          onChangeQuarantinePolicy={vi.fn()}
          initialTab="env"
        />
      </StrictMode>,
    );

    await waitFor(() => {
      expect(screen.getByTestId("env-row-TORCH_HOME")).toBeInTheDocument();
    });

    // Under StrictMode double-mount, granular filter effects must NOT add extra calls beyond loadAll()
    expect(listEnvMock.mock.calls.length).toBe(getOverviewMock.mock.calls.length);
    expect(listJunctionMock.mock.calls.length).toBe(
      getOverviewMock.mock.calls.length,
    );
    expect(listQuarantineMock.mock.calls.length).toBe(
      getOverviewMock.mock.calls.length,
    );
    expect(listAuditMock.mock.calls.length).toBe(
      getOverviewMock.mock.calls.length,
    );

    // custom_system_drive renders BOTH direct one-click redirect AND revert buttons
    expect(screen.getByTestId("btn-env-apply-TORCH_HOME")).toBeInTheDocument();
    expect(screen.getByTestId("btn-env-revert-TORCH_HOME")).toBeInTheDocument();
  });

  it("displays installed tool badges, signals, 8-domain labels, and de-emphasizes uninstalled env redirects (E1.5)", async () => {
    const fx = makeFixtures();
    fx.envList.items.push({
      rule_id: "dev-playwright-browsers",
      tool_name: "Playwright 浏览器内核",
      category: "dev",
      env_var: "PLAYWRIGHT_BROWSERS_PATH",
      label: "配置 PLAYWRIGHT_BROWSERS_PATH",
      default_subdir: "DevCache\\ms-playwright",
      default_source_path: "C:\\Users\\Alice\\AppData\\Local\\ms-playwright",
      default_source_exists: false,
      current_value: null,
      effective_path: "C:\\Users\\Alice\\AppData\\Local\\ms-playwright",
      suggested_target_path: "D:\\DevCache\\ms-playwright",
      status: "default_system_drive",
      explain_summary: "自动化测试浏览器内核",
      is_tool_installed: false,
      installed_signal: null,
    });
    const bridge = {
      getGovernanceOverview: vi.fn().mockResolvedValue(fx.overview),
      listQuarantineItems: vi.fn().mockResolvedValue(fx.quarantineList),
      restoreQuarantineItem: vi.fn(),
      purgeQuarantineItem: vi.fn(),
      purgeQuarantineBatch: vi.fn(),
      listJunctionEntries: vi.fn().mockResolvedValue(fx.junctionList),
      recoverInterruptedJunction: vi.fn(),
      restoreJunctionEntry: vi.fn(),
      listEnvRedirects: vi.fn().mockResolvedValue(fx.envList),
      applyEnvRedirect: vi.fn(),
      revertEnvRedirect: vi.fn(),
      listAuditLogs: vi.fn().mockResolvedValue(fx.auditList),
    } as unknown as DesktopBridge;
    setDesktopBridgeForTests(bridge);

    render(
      <GovernancePage
        selectedVolume="C:"
        quarantinePolicy="auto"
        onChangeQuarantinePolicy={vi.fn()}
        initialTab="env"
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("env-installed-badge-UV_CACHE_DIR")).toBeInTheDocument();
    });

    expect(screen.getByTestId("env-installed-badge-UV_CACHE_DIR")).toHaveTextContent(
      "本机已安装",
    );
    expect(screen.getByTestId("env-installed-signal-UV_CACHE_DIR")).toHaveTextContent(
      "依据：检测到本地默认数据目录",
    );
    expect(screen.getByTestId("env-category-UV_CACHE_DIR")).toHaveTextContent("AI 与模型");
    expect(screen.getByTestId("env-category-PLAYWRIGHT_BROWSERS_PATH")).toHaveTextContent(
      "开发工具",
    );
    expect(
      screen.getByTestId("env-uninstalled-tag-PLAYWRIGHT_BROWSERS_PATH"),
    ).toHaveTextContent("未检测到安装");
    expect(screen.getByTestId("env-row-PLAYWRIGHT_BROWSERS_PATH")).toHaveClass(
      "env-row-uninstalled",
    );
  });

  it("displays global cross-volume badge, dual-layer tab titles, and filters quarantine & junction rows by source drive (E2.6)", async () => {
    const user = userEvent.setup();
    const fx = makeFixtures();
    fx.quarantineList.items.push({
      ...fx.quarantineList.items[0]!,
      id: "q-d-drive",
      name: "D盘缓存项",
      orig_path: "D:\\Cache\\OldBuild",
      orig_volume: "D:",
      staged_path: "E:\\.DiskPulseQuarantine\\q-d-drive",
    });
    fx.junctionList.items.push({
      ...fx.junctionList.items[0]!,
      id: "j-d-drive",
      name: "D盘搬家目录",
      source_path: "D:\\Models\\Cache",
      target_path: "E:\\AppDataLink\\Models",
    });

    const bridge = {
      getGovernanceOverview: vi.fn().mockResolvedValue(fx.overview),
      listQuarantineItems: vi.fn().mockResolvedValue(fx.quarantineList),
      restoreQuarantineItem: vi.fn(),
      purgeQuarantineItem: vi.fn(),
      purgeQuarantineBatch: vi.fn(),
      listJunctionEntries: vi.fn().mockResolvedValue(fx.junctionList),
      recoverInterruptedJunction: vi.fn(),
      restoreJunctionEntry: vi.fn(),
      listEnvRedirects: vi.fn().mockResolvedValue(fx.envList),
      applyEnvRedirect: vi.fn(),
      revertEnvRedirect: vi.fn(),
      listAuditLogs: vi.fn().mockResolvedValue(fx.auditList),
    } as unknown as DesktopBridge;
    setDesktopBridgeForTests(bridge);

    render(
      <GovernancePage
        selectedVolume="C:"
        quarantinePolicy="auto"
        onChangeQuarantinePolicy={vi.fn()}
        initialTab="quarantine"
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("quarantine-row-q-d-drive")).toBeInTheDocument();
    });

    // Global cross-volume badge & consumer-friendly unified KPI tab labels
    expect(screen.getByTestId("gov-global-scope-badge")).toHaveTextContent(
      "涵盖全部磁盘",
    );
    const envTab = screen.getByTestId("kpi-env");
    expect(envTab).toHaveTextContent("迁移与默认位置");
    const junctionTab = screen.getByTestId("kpi-junction");
    expect(junctionTab).toHaveTextContent("目录搬家记录");

    // Filter quarantine table by source drive D: -> only D: item remains
    await user.selectOptions(
      screen.getByTestId("quarantine-source-drive-filter"),
      "D:",
    );
    expect(screen.getByTestId("quarantine-row-q-d-drive")).toBeInTheDocument();
    expect(screen.queryByTestId("quarantine-row-q-1")).not.toBeInTheDocument();

    // Switch to junction tab and filter by source drive D:
    await user.click(junctionTab);
    await waitFor(() => {
      expect(screen.getByTestId("junction-row-j-d-drive")).toBeInTheDocument();
    });
    await user.selectOptions(
      screen.getByTestId("junction-source-drive-filter"),
      "D:",
    );
    expect(screen.getByTestId("junction-row-j-d-drive")).toBeInTheDocument();
    expect(screen.queryByTestId("junction-row-j-1")).not.toBeInTheDocument();
  });

  it("supports 4-tab split, clickable KPI direct jump with active border, and independent audit log pagination (E3.3)", async () => {
    const user = userEvent.setup();
    const fx = makeFixtures();
    const onTabChange = vi.fn();

    const listAuditMock = vi.fn().mockImplementation(async (params?: { offset?: number | null }) => {
      const offset = params?.offset ?? 0;
      if (offset === 0) {
        return {
          summary: fx.overview.audit_summary,
          total_count: 5,
          filtered_count: 3,
          has_more: true,
          items: [
            fx.auditList.items[0]!,
            fx.auditList.items[1]!,
          ],
        };
      }
      return {
        summary: fx.overview.audit_summary,
        total_count: 5,
        filtered_count: 3,
        has_more: false,
        items: [
          fx.auditList.items[1]!, // duplicate id to verify dedup
          {
            id: 8,
            created_at: NOW - 9000,
            action_type: "env_redirect",
            target: "UV_CACHE_DIR=D:\\DevCache\\uv",
            detail: "redirected",
            reclaimed: 0,
            success: true,
          },
        ],
      };
    });

    const bridge = {
      getGovernanceOverview: vi.fn().mockResolvedValue(fx.overview),
      listQuarantineItems: vi.fn().mockResolvedValue(fx.quarantineList),
      restoreQuarantineItem: vi.fn(),
      purgeQuarantineItem: vi.fn(),
      purgeQuarantineBatch: vi.fn(),
      listJunctionEntries: vi.fn().mockResolvedValue(fx.junctionList),
      recoverInterruptedJunction: vi.fn(),
      restoreJunctionEntry: vi.fn(),
      listEnvRedirects: vi.fn().mockResolvedValue(fx.envList),
      applyEnvRedirect: vi.fn(),
      revertEnvRedirect: vi.fn(),
      listAuditLogs: listAuditMock,
    } as unknown as DesktopBridge;
    setDesktopBridgeForTests(bridge);

    render(
      <GovernancePage
        selectedVolume="C:"
        quarantinePolicy="auto"
        onChangeQuarantinePolicy={vi.fn()}
        onTabChange={onTabChange}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("kpi-quarantine")).toHaveClass("is-active");
    });
    expect(screen.getByTestId("kpi-audit")).toBeInTheDocument();
    expect(screen.queryByTestId("audit-log-section")).not.toBeInTheDocument();

    // Clicking Audit KPI button jumps directly to Audit tab & notifies parent for tab memory
    await user.click(screen.getByTestId("kpi-audit"));
    expect(onTabChange).toHaveBeenCalledWith("audit");
    expect(screen.getByTestId("kpi-audit")).toHaveClass("is-active");
    expect(screen.getByTestId("gov-panel-audit")).toBeInTheDocument();
    expect(screen.getByTestId("audit-count-summary")).toHaveTextContent(
      "已加载 2 / 3 条",
    );

    // Click "加载更多" -> fetches offset=2, deduplicates id=9, appends id=8, hides button when has_more=false
    const loadMoreBtn = screen.getByTestId("btn-audit-load-more");
    expect(loadMoreBtn).toHaveTextContent("加载更多（已加载 2 / 3 条）");
    await user.click(loadMoreBtn);
    await waitFor(() => {
      expect(screen.getByTestId("audit-row-8")).toBeInTheDocument();
    });
    expect(listAuditMock).toHaveBeenLastCalledWith(
      expect.objectContaining({ offset: 2, limit: 100 }),
    );
    expect(screen.queryByTestId("btn-audit-load-more")).not.toBeInTheDocument();

    // Clicking Env KPI jumps to Env tab
    await user.click(screen.getByTestId("kpi-env"));
    expect(onTabChange).toHaveBeenLastCalledWith("env");
    expect(screen.getByTestId("gov-panel-env")).toBeInTheDocument();
  });

  it("supports env migration mode toggle, direct retarget on redirected drive mismatch, installed-only filter, and batch redirect modal (E3.3)", async () => {
    const user = userEvent.setup();
    const fx = makeFixtures();
    fx.envList.available_target_drives = [
      ...fx.overview.available_target_drives,
      {
        volume: "E:",
        label: "FastSSD",
        free_bytes: 800 * GIB,
        total_capacity: 1024 * GIB,
        is_ntfs: true,
      },
    ];
    fx.envList.items.push({
      rule_id: "dev-pub-cache",
      tool_name: "Flutter Pub 缓存",
      category: "dev",
      env_var: "PUB_CACHE",
      label: "配置 PUB_CACHE",
      default_subdir: "DevCache\\pub",
      default_source_path: "C:\\Users\\Alice\\AppData\\Local\\Pub\\Cache",
      default_source_exists: false,
      current_value: null,
      effective_path: "C:\\Users\\Alice\\AppData\\Local\\Pub\\Cache",
      suggested_target_path: "D:\\DevCache\\pub",
      status: "default_system_drive",
      explain_summary: "Flutter 包缓存",
      is_tool_installed: false,
      installed_signal: null,
    });

    const listEnvMock = vi.fn().mockImplementation(async (preferredDrive?: string | null) => {
      const drive = preferredDrive || "D:";
      return {
        ...fx.envList,
        selected_target_drive: drive,
        items: fx.envList.items.map((it) => ({
          ...it,
          suggested_target_path: `${drive}\\${it.default_subdir}`,
        })),
      };
    });
    const applyEnvMock = vi.fn().mockResolvedValue({
      env_var: "HF_HOME",
      target_dir: "E:\\AIModels\\huggingface",
      previous_value: "D:\\AIModels\\huggingface",
      migration_mode: "move_to_target",
      migrated_files: 3,
      migrated_bytes: 2 * GIB,
      sha256_root: "abcd",
      reclaimed_bytes: 2 * GIB,
      source_removed: true,
      broadcast_delivered: true,
      broadcast_warning: null,
      warnings: [],
    });
    const applyEnvBatchMock = vi.fn().mockResolvedValue({
      succeeded_count: 1,
      failed_count: 0,
      total_migrated_bytes: 1 * GIB,
      total_reclaimed_bytes: 1 * GIB,
      broadcast_delivered: true,
      broadcast_warning: null,
      results: [
        {
          env_var: "UV_CACHE_DIR",
          target_dir: "E:\\DevCache\\uv",
          success: true,
          effective_migration_mode: "move_to_target",
          migrated_files: 5,
          migrated_bytes: 1 * GIB,
          reclaimed_bytes: 1 * GIB,
          source_removed: true,
          error_code: null,
          error_message: null,
          warnings: [],
        },
      ],
    });

    const bridge = {
      getGovernanceOverview: vi.fn().mockResolvedValue(fx.overview),
      listQuarantineItems: vi.fn().mockResolvedValue(fx.quarantineList),
      restoreQuarantineItem: vi.fn(),
      purgeQuarantineItem: vi.fn(),
      purgeQuarantineBatch: vi.fn(),
      listJunctionEntries: vi.fn().mockResolvedValue(fx.junctionList),
      recoverInterruptedJunction: vi.fn(),
      restoreJunctionEntry: vi.fn(),
      listEnvRedirects: listEnvMock,
      applyEnvRedirect: applyEnvMock,
      applyEnvRedirectsBatch: applyEnvBatchMock,
      revertEnvRedirect: vi.fn(),
      listAuditLogs: vi.fn().mockResolvedValue(fx.auditList),
    } as unknown as DesktopBridge;
    setDesktopBridgeForTests(bridge);

    render(
      <GovernancePage
        selectedVolume="C:"
        quarantinePolicy="auto"
        onChangeQuarantinePolicy={vi.fn()}
        initialTab="env"
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("env-row-PUB_CACHE")).toBeInTheDocument();
    });

    // Switch target drive to E: -> already-redirected HF_HOME (on D:) exposes direct retarget button
    await user.selectOptions(screen.getByTestId("env-target-drive-select"), "E:");
    await waitFor(() => {
      expect(screen.getByTestId("btn-env-retarget-HF_HOME")).toHaveTextContent(
        "改道至 E:",
      );
    });

    // Switch migration strategy to move_to_target and retarget HF_HOME directly
    await user.selectOptions(
      screen.getByTestId("env-migration-mode-select"),
      "move_to_target",
    );
    await user.click(screen.getByTestId("btn-env-retarget-HF_HOME"));
    await waitFor(() => {
      expect(applyEnvMock).toHaveBeenCalledWith({
        env_var: "HF_HOME",
        target_dir: "E:\\AIModels\\huggingface",
        source_dir: "D:\\AIModels\\huggingface",
        migration_mode: "move_to_target",
      });
    });

    // Toggle "仅看本机已安装" -> hides uninstalled PUB_CACHE
    await user.click(screen.getByTestId("env-installed-only-toggle"));
    expect(screen.queryByTestId("env-row-PUB_CACHE")).not.toBeInTheDocument();
    expect(screen.getByTestId("env-row-UV_CACHE_DIR")).toBeInTheDocument();

    // Uncheck filter so both UV_CACHE_DIR (installed) and PUB_CACHE (uninstalled) are candidates
    await user.click(screen.getByTestId("env-installed-only-toggle"));
    await user.click(screen.getByTestId("btn-env-batch-apply"));
    expect(screen.getByTestId("env-batch-confirm-modal")).toBeInTheDocument();
    // Default checks installed UV_CACHE_DIR, leaves uninstalled PUB_CACHE unchecked
    expect(screen.getByTestId("env-batch-check-UV_CACHE_DIR")).toBeChecked();
    expect(screen.getByTestId("env-batch-check-PUB_CACHE")).not.toBeChecked();

    await user.click(screen.getByTestId("btn-env-batch-confirm"));
    await waitFor(() => {
      expect(applyEnvBatchMock).toHaveBeenCalledWith(
        [
          {
            env_var: "UV_CACHE_DIR",
            target_dir: "E:\\DevCache\\uv",
            source_dir: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
          },
        ],
        "move_to_target",
      );
    });
    expect(screen.getByTestId("gov-feedback")).toHaveTextContent("批量引流完成：成功 1 项");
  });

  it("supports quarantine multi-select batch restore, batch purge selected/filtered, and row quick actions on quarantine & junction paths (E3.3)", async () => {
    const user = userEvent.setup();
    const fx = makeFixtures();
    const onOpenInExplorer = vi.fn();
    const onCopyPath = vi.fn();
    const restoreBatchMock = vi.fn().mockResolvedValue({
      restored: [
        {
          item: { ...fx.quarantineList.items[0], status: "restored" },
          restored_at_ms: NOW + 1000,
          audit_log_id: 30,
        },
      ],
      failed: [],
    });
    const purgeSelectedMock = vi.fn().mockResolvedValue({
      mode: "selected",
      checked_at_ms: NOW + 2000,
      purged: [
        {
          item: { ...fx.quarantineList.items[1], status: "purged" },
          purged_at_ms: NOW + 2000,
          source_volume_reclaimed_bytes: 5 * GIB,
          quarantine_volume_freed_bytes: 5 * GIB,
          already_missing_on_disk: false,
          audit_log_id: 31,
        },
      ],
      failed: [],
      total_source_volume_reclaimed_bytes: 5 * GIB,
      total_quarantine_volume_freed_bytes: 5 * GIB,
    });

    const bridge = {
      getGovernanceOverview: vi.fn().mockResolvedValue(fx.overview),
      listQuarantineItems: vi.fn().mockResolvedValue(fx.quarantineList),
      restoreQuarantineItem: vi.fn(),
      restoreQuarantineBatch: restoreBatchMock,
      purgeQuarantineItem: vi.fn(),
      purgeQuarantineBatch: vi.fn(),
      purgeQuarantineSelected: purgeSelectedMock,
      listJunctionEntries: vi.fn().mockResolvedValue(fx.junctionList),
      recoverInterruptedJunction: vi.fn(),
      restoreJunctionEntry: vi.fn(),
      listEnvRedirects: vi.fn().mockResolvedValue(fx.envList),
      applyEnvRedirect: vi.fn(),
      revertEnvRedirect: vi.fn(),
      listAuditLogs: vi.fn().mockResolvedValue(fx.auditList),
    } as unknown as DesktopBridge;
    setDesktopBridgeForTests(bridge);

    render(
      <GovernancePage
        selectedVolume="C:"
        quarantinePolicy="auto"
        onChangeQuarantinePolicy={vi.fn()}
        onOpenInExplorer={onOpenInExplorer}
        onCopyPath={onCopyPath}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("q-select-q-cross-1")).toBeInTheDocument();
    });

    // Quick actions on Quarantine row (orig_path & staged_path)
    const openOrigBtn = screen.getByRole("button", {
      name: "在资源管理器中打开 npm-cache 原始路径",
    });
    await user.click(openOrigBtn);
    expect(onOpenInExplorer).toHaveBeenCalledWith(
      "C:\\Users\\Alice\\AppData\\Local\\npm-cache",
    );
    const copyStagedBtn = screen.getByRole("button", {
      name: "复制完整路径 npm-cache 暂存路径",
    });
    await user.click(copyStagedBtn);
    expect(onCopyPath).toHaveBeenCalledWith(
      "D:\\.DiskPulseQuarantine\\q-cross-1\\npm-cache",
    );

    // Select one row and batch restore
    await user.click(screen.getByTestId("q-select-q-cross-1"));
    expect(screen.getByTestId("btn-q-restore-selected")).toHaveTextContent(
      "批量恢复已选 (1)",
    );
    await user.click(screen.getByTestId("btn-q-restore-selected"));
    await waitFor(() => {
      expect(restoreBatchMock).toHaveBeenCalledWith(["q-cross-1"]);
    });

    // Select second row and open batch purge selected modal
    await user.click(screen.getByTestId("q-select-q-same-exp"));
    await user.click(screen.getByTestId("btn-q-purge-selected"));
    expect(screen.getByTestId("purge-confirm-modal")).toHaveTextContent(
      "确认彻底清空已选的 1 个活跃隔离项？",
    );
    await user.click(screen.getByTestId("btn-purge-confirm"));
    await waitFor(() => {
      expect(purgeSelectedMock).toHaveBeenCalledWith(
        ["q-same-exp"],
        true,
        "desktop_governance_ui",
      );
    });

    // Switch to Junction tab and verify quick actions on source & target paths
    await user.click(screen.getByTestId("kpi-junction"));
    await waitFor(() => {
      expect(screen.getByTestId("junction-row-j-act-1")).toBeInTheDocument();
    });
    await user.click(
      screen.getByRole("button", {
        name: "在资源管理器中打开 models 目标物理位置",
      }),
    );
    expect(onOpenInExplorer).toHaveBeenCalledWith("D:\\AIModels\\ollama");
    await user.click(
      screen.getByRole("button", {
        name: "复制完整路径 models 原位入口",
      }),
    );
    expect(onCopyPath).toHaveBeenCalledWith("C:\\Users\\Alice\\.ollama\\models");
  });

  it("displays V1.7 config conflict badges and downgraded-to-guide pill in env redirect tab (E5.3b)", async () => {
    const user = userEvent.setup();
    const fx = makeFixtures();
    const conflictEnvList: EnvRedirectListDto = {
      ...fx.envList,
      conflict_count: 1,
      items: fx.envList.items.map((it, idx) =>
        idx === 0
          ? {
              ...it,
              config_adapter_id: "cfg:ollama",
              config_availability: "ready" as const,
              config_conflicts: [
                {
                  kind: "config_overrides_env" as const,
                  source_label: ".npmrc (cache=)",
                  current_value: "C:\\LegacyNpm",
                  auto_resolvable: true,
                  message: ".npmrc 中的 cache= 覆盖了环境变量",
                },
              ],
            }
          : {
              ...it,
              config_adapter_id: "cfg:lm_studio",
              config_availability: "downgraded_to_guide" as const,
            },
      ),
    };

    const bridge = {
      getGovernanceOverview: vi.fn().mockResolvedValue(fx.overview),
      listEnvRedirects: vi.fn().mockResolvedValue(conflictEnvList),
      applyEnvRedirect: vi.fn(),
      revertEnvRedirect: vi.fn(),
      listJunctionEntries: vi.fn().mockResolvedValue(fx.junctionList),
      recoverInterruptedJunction: vi.fn(),
      restoreJunctionEntry: vi.fn(),
      listQuarantineItems: vi.fn().mockResolvedValue(fx.quarantineList),
      restoreQuarantineItem: vi.fn(),
      purgeQuarantineItem: vi.fn(),
      purgeQuarantineBatch: vi.fn(),
      listAuditLogs: vi.fn().mockResolvedValue(fx.auditList),
    } as unknown as DesktopBridge;
    setDesktopBridgeForTests(bridge);

    render(
      <GovernancePage
        selectedVolume="C:"
        quarantinePolicy="auto"
        onChangeQuarantinePolicy={vi.fn()}
      />,
    );

    await user.click(await screen.findByTestId("kpi-env"));

    const firstVar = conflictEnvList.items[0]!.env_var;
    const secondVar = conflictEnvList.items[1]?.env_var;

    expect(
      await screen.findByTestId("env-conflict-summary-pill"),
    ).toHaveTextContent("发现 1 项配置冲突");
    expect(
      screen.getByTestId(`env-conflict-badge-${firstVar}`),
    ).toHaveTextContent("配置冲突 (1)");
    if (secondVar) {
      expect(
        screen.getByTestId(`env-downgraded-badge-${secondVar}`),
      ).toHaveTextContent("仅人工指引");
    }
  });
});
