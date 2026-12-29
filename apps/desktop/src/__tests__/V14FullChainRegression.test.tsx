import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { setDesktopBridgeForTests, type DesktopBridge } from "../services/bridge";
import { createPreviewBridge } from "../services/previewBridge";

afterEach(() => {
  setDesktopBridgeForTests(null);
  vi.restoreAllMocks();
});

function createSpiedPreviewBridge(): {
  bridge: DesktopBridge;
  spies: {
    updateUserPreferences: ReturnType<typeof vi.fn>;
    executeRemediationAction: ReturnType<typeof vi.fn>;
    openWindowsAppsSettings: ReturnType<typeof vi.fn>;
    beginUninstallWatch: ReturnType<typeof vi.fn>;
    exportReport: ReturnType<typeof vi.fn>;
  };
} {
  const base = createPreviewBridge();
  const updateUserPreferences = vi.fn(base.updateUserPreferences);
  const executeRemediationAction = vi.fn(base.executeRemediationAction);
  const openWindowsAppsSettings = vi.fn(base.openWindowsAppsSettings);
  const beginUninstallWatch = vi.fn(base.beginUninstallWatch!);
  const exportReport = vi.fn(base.exportReport);

  const bridge: DesktopBridge = {
    ...base,
    updateUserPreferences,
    executeRemediationAction,
    openWindowsAppsSettings,
    beginUninstallWatch,
    exportReport,
  };

  return {
    bridge,
    spies: {
      updateUserPreferences,
      executeRemediationAction,
      openWindowsAppsSettings,
      beginUninstallWatch,
      exportReport,
    },
  };
}

describe("V1.4 全链路跨视图前端交互回归 (E3.7)", () => {
  it("闭环 1：工作台 → 抽屉吸底瘦身/直删二次防误触/偏好隔离 → 安全清理战果 → 直达治理页并记忆 Tab", async () => {
    const user = userEvent.setup();
    const { bridge, spies } = createSpiedPreviewBridge();
    setDesktopBridgeForTests(bridge);

    render(<App />);

    // 1. 等待工作台就绪并点击一条 🟢 安全缓存条目进入抽屉
    await waitFor(() => {
      expect(screen.getByTestId("home-workbench")).toBeInTheDocument();
      expect(screen.getByTestId("tab-slimming-safe")).toBeInTheDocument();
    });

    await user.click(screen.getByTestId("tab-slimming-safe"));
    await waitFor(() => {
      expect(document.querySelectorAll(".slimming-row").length).toBeGreaterThan(0);
    });
    const firstSafeRow = document.querySelector(".slimming-row") as HTMLElement;
    await user.click(firstSafeRow);

    // 2. 验证 E3.1/V1.5 抽屉视觉瘦身：三段吸底存在、命令预览默认折叠可展开、无重复目标盘下拉框
    const drawer = await screen.findByTestId("inspector-drawer");
    expect(within(drawer).getByTestId("drawer-scroll-body")).toBeInTheDocument();
    expect(within(drawer).getByTestId("drawer-sticky-footer")).toBeInTheDocument();
    expect(within(drawer).getByTestId("drawer-header-size")).toBeInTheDocument();
    expect(within(drawer).queryByTestId("select-target-drive")).not.toBeInTheDocument();

    await waitFor(() => {
      expect(
        within(drawer).getByTestId("btn-toggle-command-preview"),
      ).toHaveAttribute("aria-expanded", "false");
    });
    expect(within(drawer).queryByTestId("drawer-code-preview")).not.toBeInTheDocument();
    await user.click(within(drawer).getByTestId("btn-toggle-command-preview"));
    expect(within(drawer).getByTestId("drawer-code-preview")).toBeInTheDocument();

    // 3. 切换至隔离清理动作标签（action-tab-1），验证 E3.1 偏好隔离：切「直接彻底清理」仅本次生效，绝不静默写全局偏好
    await user.click(within(drawer).getByTestId("action-tab-1"));
    await user.click(await within(drawer).findByTestId("drawer-clean-mode-direct"));
    await waitFor(() => {
      expect(
        within(drawer).getByTestId("drawer-clean-mode-scope-hint"),
      ).toBeInTheDocument();
    });
    expect(spies.updateUserPreferences).not.toHaveBeenCalled();

    // 4. 验证直删模式直出不可恢复警示与一键切回 7 天隔离区退路：无需二次展开，切回隔离区后再执行
    await waitFor(() => {
      expect(within(drawer).getByTestId("drawer-direct-delete-footer")).toBeInTheDocument();
      expect(within(drawer).getByTestId("btn-execute-action")).not.toBeDisabled();
    });
    expect(spies.executeRemediationAction).not.toHaveBeenCalled();

    await user.click(
      within(drawer).getByTestId("btn-switch-to-quarantine-instead"),
    );
    await waitFor(() => {
      expect(
        within(drawer).queryByTestId("drawer-direct-delete-footer"),
      ).not.toBeInTheDocument();
      expect(within(drawer).getByTestId("btn-execute-action")).not.toBeDisabled();
    });
    expect(spies.updateUserPreferences).not.toHaveBeenCalled();

    // 5. 以安全跨盘隔离执行清理，验证 E3.5 诚实战果条与 E3.1/E3.3 直达治理页「双态隔离区」Tab 并记忆
    await user.click(within(drawer).getByTestId("btn-execute-action"));
    await waitFor(() => {
      expect(spies.executeRemediationAction).toHaveBeenCalledTimes(1);
      expect(within(drawer).getByTestId("drawer-exec-result")).toBeInTheDocument();
    });

    expect(
      await screen.findByTestId("home-session-victory-bar"),
    ).toBeInTheDocument();

    await user.click(within(drawer).getByTestId("btn-drawer-open-governance"));
    await waitFor(() => {
      expect(screen.getByTestId("governance-page")).toBeInTheDocument();
      expect(screen.getByTestId("kpi-quarantine")).toHaveAttribute(
        "aria-selected",
        "true",
      );
    });

    // 切去操作记录 Tab 后再切回空间清理并返回安全箱页，验证 Tab 记忆生效
    await user.click(screen.getByTestId("kpi-audit"));
    await waitFor(() => {
      expect(screen.getByTestId("kpi-audit")).toHaveAttribute(
        "aria-selected",
        "true",
      );
    });
    await user.click(screen.getByRole("button", { name: "空间清理" }));
    await screen.findByTestId("home-workbench");
    await user.click(screen.getByRole("button", { name: /安全箱与记录/ }));
    await waitFor(() => {
      expect(screen.getByTestId("kpi-audit")).toHaveAttribute(
        "aria-selected",
        "true",
      );
    });
  });

  it("闭环 2：探索页切模式清搜索 + 软件卸载直达与报表脱敏导出", async () => {
    const user = userEvent.setup();
    const { bridge, spies } = createSpiedPreviewBridge();
    setDesktopBridgeForTests(bridge);

    render(<App />);
    await screen.findByTestId("home-workbench");

    // 1. 进入空间探索，核验 stock 存量模式隐藏 changed 芯片；经「更多视角」切 diff 出现 changed，搜词后切 software 自动清空搜索词
    await user.click(screen.getByRole("button", { name: "空间探索" }));
    await screen.findByTestId("explorer-mode-switch");

    expect(screen.queryByTestId("filter-chip-changed")).not.toBeInTheDocument();
    await user.click(screen.getByTestId("explorer-more-views-trigger"));
    await user.click(screen.getByTestId("btn-mode-diff"));
    expect(await screen.findByTestId("filter-chip-changed")).toBeInTheDocument();

    const searchInput = screen.getByTestId("explorer-search-input") as HTMLInputElement;
    await user.type(searchInput, "uv-cache");
    expect(searchInput.value).toBe("uv-cache");

    await user.click(screen.getByTestId("btn-mode-software"));
    await waitFor(() => {
      expect((screen.getByTestId("explorer-search-input") as HTMLInputElement).value).toBe("");
    });

    // 2. 验证 E3.6 / E6.7a 官方卸载追踪弹窗与按软件聚合报告导出（默认开启脱敏）
    const uninstallButtons = await screen.findAllByTestId(/^btn-software-uninstall-/);
    expect(uninstallButtons.length).toBeGreaterThan(0);
    await user.click(uninstallButtons[0]!);
    expect(await screen.findByTestId("uninstall-watch-modal")).toBeInTheDocument();
    await user.click(screen.getByTestId("btn-confirm-uninstall-watch"));
    await waitFor(() => {
      expect(spies.beginUninstallWatch).toHaveBeenCalledTimes(1);
    });

    await user.click(screen.getByTestId("explorer-export-report-trigger"));
    expect(
      await screen.findByTestId("explorer-export-report-popover"),
    ).toBeInTheDocument();
    expect(
      screen.getByTestId("explorer-export-report-redact-toggle"),
    ).toBeChecked();
    await user.click(screen.getByTestId("explorer-export-report-format-csv"));
    await waitFor(() => {
      expect(spies.exportReport).toHaveBeenCalledWith(
        expect.objectContaining({
          kind: "software_usage",
          format: "csv",
          redact_user_profile: true,
        }),
      );
    });
  });

  it("闭环 3：状态栏直跳设置页消弹窗套娃 → 脏态切页拦截 → 治理审计报表导出", async () => {
    const user = userEvent.setup();
    const { bridge, spies } = createSpiedPreviewBridge();
    setDesktopBridgeForTests(bridge);

    render(<App />);
    await screen.findByTestId("home-workbench");

    // 1. E3.4 状态栏存储浮层直跳设置页「高级与自动化 -> 个人规则」（不弹 RulesAndIgnoreModal 套娃）
    await user.click(screen.getByTestId("data-dir-card"));
    await screen.findByTestId("storage-popover");
    await user.click(screen.getByTestId("btn-statusbar-manage-rules"));

    await screen.findByTestId("settings-page");
    expect(screen.getByTestId("settings-section-rules")).toBeInTheDocument();

    // 切回基础设置，核验快捷键卡并修改桌面通用偏好触发脏态
    await user.click(screen.getByTestId("settings-tab-basic"));
    expect(screen.getByTestId("settings-shortcuts-panel")).toBeInTheDocument();

    // 2. E3.4 修改桌面通用偏好触发脏态
    await user.click(screen.getByTestId("checkbox-auto-scan-on-startup"));
    expect(
      await screen.findByTestId("settings-dirty-badge-general"),
    ).toBeInTheDocument();

    // 3. E3.4 未保存导航拦截：点侧栏安全箱页触发弹窗，先选「留在设置页」，再选「放弃更改并离开」
    await user.click(screen.getByRole("button", { name: /安全箱与记录/ }));
    expect(
      await screen.findByTestId("settings-unsaved-modal"),
    ).toBeInTheDocument();

    await user.click(screen.getByTestId("btn-settings-stay"));
    await waitFor(() => {
      expect(
        screen.queryByTestId("settings-unsaved-modal"),
      ).not.toBeInTheDocument();
    });
    expect(screen.getByTestId("settings-page")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /安全箱与记录/ }));
    await screen.findByTestId("settings-unsaved-modal");
    await user.click(screen.getByTestId("btn-settings-discard-and-leave"));

    // 4. E3.3 + E3.6 落地安全箱页统一 KPI 导航，切换操作记录 Tab 并导出 Markdown 报告
    await screen.findByTestId("governance-page");
    await user.click(screen.getByTestId("kpi-audit"));
    await waitFor(() => {
      expect(screen.getByTestId("kpi-audit")).toHaveAttribute(
        "aria-selected",
        "true",
      );
    });

    await user.click(screen.getByTestId("audit-export-report-trigger"));
    await screen.findByTestId("audit-export-report-popover");
    await user.click(screen.getByTestId("audit-export-report-format-markdown"));
    await waitFor(() => {
      expect(spies.exportReport).toHaveBeenCalledWith(
        expect.objectContaining({
          kind: "audit_logs",
          format: "markdown",
          redact_user_profile: true,
        }),
      );
    });
  });
});
