import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { InspectorDrawer } from "../components/InspectorDrawer";
import { setDesktopBridgeForTests, type DesktopBridge } from "../services/bridge";
import { createPreviewBridge } from "../services/previewBridge";
import type {
  ActionDryRunPlanDto,
  GracefulCloseResultDto,
  RemediationInspectionDto,
  UpdateUserPreferencesRequest,
} from "../types/ipc";

afterEach(() => {
  setDesktopBridgeForTests(null);
});

describe("E2.5 Settings & Rules Center Page", () => {
  it("saves user cleanup/migrate/snapshot preferences and adds ignored folder via native picker", async () => {
    const user = userEvent.setup();
    const base = createPreviewBridge();

    const updatePrefsSpy = vi.fn(
      async (req: UpdateUserPreferencesRequest) =>
        base.updateUserPreferences(req),
    );
    const pickFolderSpy = vi.fn(async () => "C:\\Work\\KeepThisCache");

    const bridge: DesktopBridge = {
      ...base,
      updateUserPreferences: updatePrefsSpy,
      pickFolder: pickFolderSpy,
    };
    setDesktopBridgeForTests(bridge);

    render(<App />);
    await user.click(await screen.findByTestId("nav-settings"));
    await screen.findByTestId("settings-section-preferences");

    // Basic tab renders only the 3 consumer-facing sections by default
    for (const expectedHeading of [
      "外观与常规",
      "清理、搬家与隔离习惯",
      "已忽略的文件夹",
    ]) {
      expect(
        screen.getByRole("heading", { level: 2, name: expectedHeading }),
      ).toBeInTheDocument();
    }
    expect(
      screen.queryByTestId("settings-section-sentinel"),
    ).not.toBeInTheDocument();

    // Switching to Advanced & Automation reveals the 4 power-user sections cleanly
    await user.click(screen.getByTestId("settings-tab-advanced"));
    for (const expectedHeading of [
      "后台实时监控（哨兵服务 · 可选）",
      "定时任务与命令行（CLI）",
      "个人识别规则",
      "自定义治理剧本",
    ]) {
      expect(
        screen.getByRole("heading", { level: 2, name: expectedHeading }),
      ).toBeInTheDocument();
    }

    // Switch back to Basic tab to update preferences
    await user.click(screen.getByTestId("settings-tab-basic"));

    // Update preferences
    await user.selectOptions(
      screen.getByTestId("select-default-clean-mode"),
      "direct_delete",
    );
    await user.selectOptions(
      screen.getByTestId("select-quarantine-policy"),
      "force_cross_drive",
    );
    const hoursInput = screen.getByTestId(
      "input-auto-snapshot-hours",
    ) as HTMLInputElement;
    await user.clear(hoursInput);
    await user.type(hoursInput, "12");
    const maxInput = screen.getByTestId(
      "input-auto-snapshot-max",
    ) as HTMLInputElement;
    await user.clear(maxInput);
    await user.type(maxInput, "20");

    await user.click(screen.getByTestId("btn-save-user-preferences"));
    await waitFor(() => {
      expect(updatePrefsSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          default_clean_mode: "direct_delete",
          default_quarantine_policy: "force_cross_drive",
          auto_snapshot_interval_hours: 12,
          auto_snapshot_max_unpinned_per_volume: 20,
        }),
      );
    });
    expect(
      await screen.findByTestId("settings-prefs-notice"),
    ).toHaveTextContent("已保存");

    // Add ignored folder via native folder picker with optional note
    await user.type(
      screen.getByTestId("input-settings-ignore-note"),
      "研发缓存白名单",
    );
    await user.click(screen.getByTestId("btn-settings-add-ignored-folder"));
    await waitFor(() => {
      expect(pickFolderSpy).toHaveBeenCalled();
    });

    const ignoredSection = screen.getByTestId("settings-section-ignored");
    await waitFor(() => {
      expect(within(ignoredSection).getByText("C:\\Work\\KeepThisCache")).toBeInTheDocument();
    });
    expect(within(ignoredSection).getByText(/研发缓存白名单/)).toBeInTheDocument();
  });
});

describe("E3.4 SettingsPage Unsaved Guard, Inline Validation & General Prefs", () => {
  it("enforces real-time inline validation, blocks invalid saves, intercepts unsaved tab/drive switches, and converges StatusBar entries", async () => {
    const user = userEvent.setup();
    const base = createPreviewBridge();
    setDesktopBridgeForTests(base);

    render(<App />);
    await screen.findByTestId("home-workbench");

    // StatusBar storage popover -> 管理个人规则 jumps directly to SettingsPage #rules without modal nesting
    await user.click(screen.getByTestId("data-dir-card"));
    await user.click(await screen.findByTestId("btn-statusbar-manage-rules"));
    await screen.findByTestId("settings-page");
    expect(screen.queryByTestId("rules-and-ignore-modal")).not.toBeInTheDocument();
    expect(screen.getByTestId("settings-nav-rules")).toHaveClass("active");

    // StatusBar storage popover -> 忽略列表 jumps directly to #ignored
    await user.click(screen.getByTestId("data-dir-card"));
    await user.click(await screen.findByTestId("btn-statusbar-manage-ignored"));
    expect(screen.getByTestId("settings-nav-ignored")).toHaveClass("active");

    // Real-time inline validation on snapshot hours (1-720) & max unpinned (3-100)
    const hoursInput = screen.getByTestId("input-auto-snapshot-hours");
    await user.clear(hoursInput);
    await user.type(hoursInput, "0");
    expect(screen.getByTestId("error-auto-snapshot-hours")).toHaveAttribute(
      "role",
      "alert",
    );
    expect(screen.getByTestId("btn-save-user-preferences")).toBeDisabled();

    const maxInput = screen.getByTestId("input-auto-snapshot-max");
    await user.clear(maxInput);
    await user.type(maxInput, "500");
    expect(screen.getByTestId("error-auto-snapshot-max")).toHaveAttribute(
      "role",
      "alert",
    );
    expect(screen.getByTestId("btn-save-user-preferences")).toBeDisabled();

    // Unsaved navigation guard intercepts SideRail tab click -> Stay keeps SettingsPage
    await user.click(screen.getByRole("button", { name: /空间清理/ }));
    expect(await screen.findByTestId("settings-unsaved-modal")).toBeInTheDocument();
    await user.click(screen.getByTestId("btn-settings-stay"));
    expect(screen.queryByTestId("settings-unsaved-modal")).not.toBeInTheDocument();
    expect(screen.getByTestId("settings-page")).toBeInTheDocument();

    // Unsaved navigation guard intercepts SideRail drive switch -> Discard & Leave navigates away
    await user.click(screen.getByTestId("drive-option-D:"));
    expect(await screen.findByTestId("settings-unsaved-modal")).toBeInTheDocument();
    await user.click(screen.getByTestId("btn-settings-discard-and-leave"));
    await screen.findByTestId("home-workbench");
    expect(screen.getByTestId("topbar-active-volume")).toHaveTextContent("D:\\");
  });

  it("syncs theme bidirectionally, persists general preferences & shortcuts, and honors auto_scan_on_startup", async () => {
    const user = userEvent.setup();
    const base = createPreviewBridge();
    const setThemeSpy = vi.fn((t) => base.setTheme(t));
    const updatePrefsSpy = vi.fn((req: UpdateUserPreferencesRequest) =>
      base.updateUserPreferences(req),
    );
    const scanVolumeSpy = vi.fn((params) => base.scanVolume(params));

    setDesktopBridgeForTests({
      ...base,
      setTheme: setThemeSpy,
      updateUserPreferences: updatePrefsSpy,
      scanVolume: scanVolumeSpy,
    });

    const { unmount } = render(<App />);
    await user.click(await screen.findByTestId("nav-settings"));
    await screen.findByTestId("settings-section-general");

    // Keyboard shortcuts reference panel is rendered
    const shortcuts = screen.getByTestId("settings-shortcuts-panel");
    expect(shortcuts).toHaveTextContent("Ctrl + F");
    expect(shortcuts).toHaveTextContent("Esc");
    expect(shortcuts).toHaveTextContent("Enter / Space");

    // Bidirectional theme sync
    await user.click(screen.getByTestId("settings-theme-light"));
    await waitFor(() => {
      expect(setThemeSpy).toHaveBeenCalledWith("light");
    });
    expect(document.documentElement.dataset.theme).toBe("light");

    // Change default scan mode, startup auto-scan, window bounds, notifications and save
    await user.selectOptions(
      screen.getByTestId("select-default-scan-mode"),
      "walk_fallback",
    );
    await user.click(screen.getByTestId("checkbox-auto-scan-on-startup"));
    await user.click(screen.getByTestId("checkbox-remember-window-bounds"));
    await user.click(screen.getByTestId("checkbox-desktop-notifications"));
    expect(screen.getByTestId("checkbox-notify-only-background")).toBeDisabled();
    expect(screen.getByTestId("settings-dirty-badge-general")).toBeInTheDocument();

    await user.click(screen.getByTestId("btn-save-general-preferences"));
    await waitFor(() => {
      expect(updatePrefsSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          default_scan_mode: "walk_fallback",
          auto_scan_on_startup: true,
          remember_window_bounds: false,
          desktop_notifications_enabled: false,
        }),
      );
    });
    expect(screen.getByTestId("topbar-btn-scan-mft")).toHaveTextContent("普通扫描");

    // Simulate cold restart with persisted auto_scan_on_startup=true & walk_fallback -> triggers 1 scan with prefer_mft=false
    unmount();
    scanVolumeSpy.mockClear();
    render(<App />);
    await waitFor(() => {
      expect(scanVolumeSpy).toHaveBeenCalledTimes(1);
      expect(scanVolumeSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          volume: "C:",
          prefer_mft: false,
        }),
      );
    });
  });
});

describe("E2.5 InspectorDrawer Restart Manager Graceful WM_CLOSE & Safety Guardrails", () => {
  it("renders inline double-confirmation WM_CLOSE only for eligible non-system processes, blocks system processes, and rechecks locks", async () => {
    const user = userEvent.setup();
    const base = createPreviewBridge();

    let unlocked = false;

    const inspection: RemediationInspectionDto = {
      volume: "C:",
      path_hash: "000000000000cafe",
      name: "Cache",
      full_path: "C:\\Users\\Developer\\AppData\\Local\\WeChat\\Cache",
      is_dir: true,
      allocated_bytes: 2 * 1024 * 1024 * 1024,
      logical_bytes: 2 * 1024 * 1024 * 1024,
      file_count: 180,
      dir_count: 8,
      risk_state: "safe",
      identity: "微信本地缓存",
      category: "social",
      origin_kind: "yaml_rule",
      explain_summary: "微信临时媒体缓存目录",
      explain_impact: "清理后聊天图片将按需重新下载",
      is_protected_delete: false,
      is_protected_junction: false,
      is_reparse_point: false,
      is_cloud_placeholder: false,
      actions: [
        {
          action_id: "quarantine",
          kind: "quarantine",
          label: "清理缓存",
          requires_elevation: false,
          template_params: {},
        },
      ],
      available_target_drives: [],
      default_quarantine_policy: "auto",
    };

    const previewRemediationAction = vi.fn(
      async (): Promise<ActionDryRunPlanDto> => {
        if (unlocked) {
          return {
            can_execute: true,
            blocked_code: null,
            blocked_reason: null,
            action_kind: "quarantine",
            clean_mode: "quarantine",
            requires_elevation: false,
            locking_processes: [],
            preview_commands: ["Quarantine(C:\\Users\\Developer\\AppData\\Local\\WeChat\\Cache)"],
            reversibility: "高可逆：保留 7 天观察期",
            honest_space_label: "实释 C: 2.0 GB",
            immediate_reclaim_bytes: 2 * 1024 * 1024 * 1024,
            staged_pending_bytes: 0,
            quarantine_location_mode: "cross_drive",
            quarantine_destination: "D:\\.DiskPulseQuarantine",
            retention_days: 7,
            warnings: [],
          };
        }
        return {
          can_execute: false,
          blocked_code: "locked_by_processes",
          blocked_reason: "Restart Manager 检测到 2 个进程正在占用目标文件。",
          action_kind: "quarantine",
          clean_mode: "quarantine",
          requires_elevation: false,
          locking_processes: [
            {
              pid: 12345,
              process_start_time_100ns: "134012345678901234",
              app_name: "WeChat.exe",
              service_short_name: null,
              app_type: "mainwindow",
              restartable: true,
              executable_path: "C:\\Program Files\\Tencent\\WeChat\\WeChat.exe",
              can_graceful_close: true,
              close_block_reason: null,
            },
            {
              pid: 888,
              process_start_time_100ns: "134012345678900001",
              app_name: "svchost.exe",
              service_short_name: "WSearch",
              app_type: "service",
              restartable: false,
              executable_path: "C:\\Windows\\System32\\svchost.exe",
              can_graceful_close: false,
              close_block_reason: "系统服务进程不可由工具关闭",
            },
          ],
          preview_commands: ["Quarantine(C:\\Users\\Developer\\AppData\\Local\\WeChat\\Cache)"],
          reversibility: "当前被占用",
          honest_space_label: "预检未通过（文件正被占用）",
          immediate_reclaim_bytes: 0,
          staged_pending_bytes: 0,
          warnings: [],
        };
      },
    );

    const gracefulCloseLockingProcess = vi.fn(
      async (): Promise<GracefulCloseResultDto> => {
        unlocked = true;
        return {
          outcome: "exited",
          pid: 12345,
          app_name: "WeChat.exe",
          message: "已向 WeChat.exe (PID 12345) 发送正常关闭请求，进程已安全退出。",
          remaining_locking_processes: [],
        };
      },
    );

    const bridge: DesktopBridge = {
      ...base,
      inspectRemediationTarget: vi.fn(async () => inspection),
      previewRemediationAction,
      gracefulCloseLockingProcess,
    };
    setDesktopBridgeForTests(bridge);

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: "000000000000cafe",
          full_path: inspection.full_path,
          display_name: "Cache",
        }}
        cleanMode="quarantine"
        hasCrossDriveQuarantineTarget={true}
        quarantinePolicy="auto"
        onClose={vi.fn()}
        onActionCompleted={vi.fn()}
        onHelperStatusChanged={vi.fn()}
      />,
    );

    const lockBanner = await screen.findByTestId("drawer-lock-warning");

    // System service process (PID 888) MUST NOT expose a graceful close button and MUST show block reason.
    expect(
      within(lockBanner).queryByTestId("btn-graceful-close-888"),
    ).not.toBeInTheDocument();
    expect(
      within(lockBanner).getByTestId("lock-proc-blocked-888"),
    ).toHaveTextContent("系统服务进程不可由工具关闭");

    // Non-system user process (PID 12345) exposes '温和关闭' button and requires inline double confirmation.
    const closeBtn = within(lockBanner).getByTestId("btn-graceful-close-12345");
    await user.click(closeBtn);
    expect(gracefulCloseLockingProcess).not.toHaveBeenCalled();

    const confirmBox = await screen.findByTestId(
      "confirm-graceful-close-12345",
    );
    expect(confirmBox).toHaveTextContent("不会强制结束进程");

    // Cancel dismisses confirmation without calling backend
    await user.click(screen.getByTestId("btn-cancel-graceful-close-12345"));
    expect(
      screen.queryByTestId("confirm-graceful-close-12345"),
    ).not.toBeInTheDocument();
    expect(gracefulCloseLockingProcess).not.toHaveBeenCalled();

    // Confirm sends decimal string start time and triggers automatic Step 2 Dry-run recheck
    await user.click(screen.getByTestId("btn-graceful-close-12345"));
    await user.click(screen.getByTestId("btn-confirm-graceful-close-12345"));

    await waitFor(() => {
      expect(gracefulCloseLockingProcess).toHaveBeenCalledWith({
        pid: 12345,
        process_start_time_100ns: "134012345678901234",
        target_path: inspection.full_path,
        wait_timeout_ms: 3000,
      });
    });

    // Lock warning disappears after automatic dry-run refresh
    await waitFor(() => {
      expect(
        screen.queryByTestId("drawer-lock-warning"),
      ).not.toBeInTheDocument();
    });
    expect(previewRemediationAction.mock.calls.length).toBeGreaterThanOrEqual(2);
  });
});
