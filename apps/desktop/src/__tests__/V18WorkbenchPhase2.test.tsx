import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { GovernancePage } from "../pages/GovernancePage";
import { SettingsPage } from "../pages/SettingsPage";
import { setDesktopBridgeForTests, type DesktopBridge } from "../services/bridge";
import { createPreviewBridge } from "../services/previewBridge";
import type {
  AuditActionType,
  AutopilotRunRecordDto,
  AutopilotScheduleItemDto,
  SentinelServiceStatusDto,
  UsnAdvisoryCooldownItemDto,
  UsnGovernanceAdvisoryDto,
  UsnTelemetrySnapshot,
  VolumeDriveInfo,
} from "../types/ipc";

const MIB = 1024 * 1024;
const GIB = 1024 * MIB;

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

function makeRunningSentinel(): SentinelServiceStatusDto {
  return {
    service_name: "DiskPulseService",
    installed: true,
    running: true,
    pid: 9200,
    start_type: "AUTO_START",
    binary_path: "D:\\Tools\\DiskPulse\\DiskPulseSvc.exe",
    service_account: "LocalSystem",
    state_label: "running",
    service_exe_available: true,
    service_exe_path: "D:\\Tools\\DiskPulse\\DiskPulseSvc.exe",
    backend_kind: "windows_service",
    pipe_connected: true,
    watched_volumes: ["C:"],
    service_memory_working_set_bytes: 19 * MIB,
    service_uptime_ms: 120_000,
    last_error: null,
  };
}

function makeTelemetryWithSurge(): UsnTelemetrySnapshot {
  const now = Date.now();
  return {
    volumes: [
      {
        volume: "C:",
        journal_status: "tracking",
        journal_id: 777,
        next_usn: 8192,
        live_summary: null,
        window_10m_net_bytes: 3 * GIB,
        window_10m_gross_bytes: 3.1 * GIB,
        window_10m_events: 85,
        window_1h_net_bytes: 5.5 * GIB,
        window_1h_gross_bytes: 5.8 * GIB,
        window_1h_events: 210,
        top_10m_dirs: [
          {
            frn: 11,
            path: "C:\\Users\\Dev\\Downloads",
            delta_bytes: 2.6 * GIB,
          },
        ],
        top_1h_dirs: [],
        last_event_at_ms: now,
        error_detail: null,
      },
    ],
    alerts: [
      {
        alert_id: "surge-e67b-1",
        volume: "C:",
        window_kind: "ten_minutes",
        detected_at_ms: now,
        net_delta_bytes: 3 * GIB,
        threshold_bytes: 2 * GIB,
        volume_free_bytes: 4 * GIB,
        top_contributors: [
          {
            frn: 11,
            path: "C:\\Users\\Dev\\Downloads",
            delta_bytes: 2.6 * GIB,
          },
          {
            frn: 12,
            path: "C:\\Users\\Dev\\AppData\\Local\\Temp",
            delta_bytes: 600 * MIB,
          },
        ],
        acknowledged: false,
      },
    ],
    service_memory_working_set_bytes: 19 * MIB,
    service_uptime_ms: 120_000,
    collected_at_ms: now,
  };
}

afterEach(() => {
  cleanup();
  setDesktopBridgeForTests(null);
  vi.restoreAllMocks();
});

describe("E6.7b Frontend Workbench Phase 2 (Home USN Advisories, AI Recipe Mode, Settings Autopilot/Playbooks, Governance Audit Sub-View)", () => {
  it("renders HomePage USN governance advisory cards with preflight launch, 24h snooze, mute path, and V1.8 AI Recipe / Playbook quick entries", async () => {
    const user = userEvent.setup();
    if (!HTMLElement.prototype.scrollIntoView) {
      HTMLElement.prototype.scrollIntoView = vi.fn();
    }

    const base = createPreviewBridge();
    const sentinel = makeRunningSentinel();
    const telemetry = makeTelemetryWithSurge();
    const now = Date.now();

    let activeAdvisories: UsnGovernanceAdvisoryDto[] = [
      {
        advisory_id: "adv-downloads",
        cooldown_key: "ck-downloads",
        alert_id: "surge-e67b-1",
        volume: "C:",
        window_kind: "ten_minutes",
        detected_at_ms: now,
        volume_free_bytes: 4 * GIB,
        contributor_path: "C:\\Users\\Dev\\Downloads",
        matched_prefix: "C:\\Users\\Dev\\Downloads",
        delta_bytes: Math.round(2.6 * GIB),
        action_kind: "recipe",
        suggested_recipe_kind: "known_folder_redirect",
        cooldown_recipe_key: "known_folder_redirect",
        follow_up_actions: ["preview_recipe", "inspect_in_explorer"],
        match_source: "known_folder",
        priority: "high",
        is_escalated: true,
        escalation_reason: "low_volume_free_space",
        title: "系统盘「下载」目录快速增长",
        summary: "建议将下载目录原生重定向至数据盘，源头释放系统盘。",
        safety_note: "USN 暴涨仅提供只读治理建议，绝不自动静默删除文件。",
        read_only_advisory: true,
        known_folder_id: "downloads",
      },
      {
        advisory_id: "adv-temp",
        cooldown_key: "ck-temp",
        alert_id: "surge-e67b-1",
        volume: "C:",
        window_kind: "ten_minutes",
        detected_at_ms: now,
        volume_free_bytes: 4 * GIB,
        contributor_path: "C:\\Users\\Dev\\AppData\\Local\\Temp",
        matched_prefix: "C:\\Users\\Dev\\AppData\\Local\\Temp",
        delta_bytes: 600 * MIB,
        action_kind: "recipe",
        suggested_recipe_kind: "software_safe_cache",
        cooldown_recipe_key: "software_safe_cache",
        follow_up_actions: ["preview_recipe", "inspect_in_explorer"],
        match_source: "safe_rule",
        priority: "normal",
        is_escalated: false,
        escalation_reason: null,
        title: "临时缓存目录快速增长",
        summary: "建议打开抽屉预检安全缓存隔离，保留 7 天可恢复。",
        safety_note: "USN 暴涨仅提供只读治理建议，绝不自动静默删除文件。",
        read_only_advisory: true,
      },
    ];
    let mutedPaths: UsnAdvisoryCooldownItemDto[] = [];
    let activeCooldowns: UsnAdvisoryCooldownItemDto[] = [];

    const snoozeSpy = vi.fn().mockImplementation(async (req) => {
      activeAdvisories = activeAdvisories.filter(
        (a) => a.matched_prefix !== req.path_prefix,
      );
      const item: UsnAdvisoryCooldownItemDto = {
        cooldown_key: "ck-temp",
        volume: req.volume,
        path_prefix: req.path_prefix,
        suggested_recipe_kind: req.suggested_recipe_kind,
        action_taken: "snoozed",
        cooldown_until_ms: Date.now() + 86_400_000,
        baseline_delta_bytes: req.baseline_delta_bytes ?? 0,
        updated_at_ms: Date.now(),
        is_muted: false,
      };
      activeCooldowns = [item];
      return item;
    });

    const muteSpy = vi.fn().mockImplementation(async (req) => {
      activeAdvisories = activeAdvisories.filter(
        (a) => a.matched_prefix !== req.path_prefix,
      );
      const item: UsnAdvisoryCooldownItemDto = {
        cooldown_key: "ck-downloads-muted",
        volume: req.volume,
        path_prefix: req.path_prefix,
        suggested_recipe_kind: "*",
        action_taken: "muted",
        cooldown_until_ms: Number.MAX_SAFE_INTEGER,
        baseline_delta_bytes: req.baseline_delta_bytes ?? 0,
        updated_at_ms: Date.now(),
        is_muted: true,
      };
      mutedPaths = [item];
      return item;
    });

    const bridge: DesktopBridge = {
      ...base,
      async getAppBootstrap() {
        const boot = await base.getAppBootstrap();
        return {
          ...boot,
          helper_status: {
            backend_kind: "windows_service",
            state: "connected",
            helper_pid: 9200,
            is_elevated: true,
            idle_timeout_ms: 0,
            remaining_idle_ms: null,
          },
          sentinel_status: sentinel,
        };
      },
      async getSentinelStatus() {
        return sentinel;
      },
      async getUsnTelemetry() {
        return telemetry;
      },
      async listUsnGovernanceAdvisories() {
        return {
          evaluated_at_ms: Date.now(),
          sentinel_connected: true,
          telemetry_error: null,
          active_alert_count: 1,
          advisories: [...activeAdvisories],
          suppression_counts: {
            suppressed_by_self_mutation: 0,
            suppressed_by_cooldown: activeCooldowns.length,
            suppressed_by_mute: mutedPaths.length,
            escalated_over_cooldown: 1,
            skipped_non_positive_delta: 0,
          },
          active_cooldown_count: activeCooldowns.length,
          muted_path_count: mutedPaths.length,
          muted_paths: [...mutedPaths],
          active_cooldowns: [...activeCooldowns],
          read_only_advisory_only: true,
        };
      },
      snoozeUsnAdvisory: snoozeSpy,
      muteUsnAdvisoryPath: muteSpy,
      async sendDesktopNotification() {
        return true;
      },
    };
    setDesktopBridgeForTests(bridge);

    render(<App />);

    // 1. USN advisory panel renders with escalated badge and recipe recommendation
    const panel = await screen.findByTestId("home-usn-advisories-panel");
    expect(panel).toHaveTextContent("USN 暴涨联动治理建议（2 条");
    expect(
      screen.getByTestId("usn-adv-escalated-adv-downloads"),
    ).toHaveTextContent("卷剩余空间 < 5 GiB");
    expect(screen.getByTestId("usn-adv-recipe-adv-downloads")).toHaveTextContent(
      "已知文件夹迁移",
    );

    // 2. Clicking "预检计划" opens InspectorDrawer with KnownFolderRedirect plan
    await user.click(screen.getByTestId("btn-usn-adv-preview-adv-downloads"));
    await screen.findByTestId("inspector-drawer");
    await screen.findByTestId("drawer-action-plan-panel");
    await user.click(screen.getByTestId("btn-close-drawer"));

    // 3. Clicking "稍后 24h" calls snoozeUsnAdvisory and dismisses that card
    await user.click(screen.getByTestId("btn-usn-adv-snooze-24h-adv-temp"));
    await waitFor(() => {
      expect(snoozeSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          volume: "C:",
          path_prefix: "C:\\Users\\Dev\\AppData\\Local\\Temp",
          preset: "24h",
        }),
      );
      expect(
        screen.queryByTestId("home-usn-advisory-card-adv-temp"),
      ).not.toBeInTheDocument();
    });

    // 4. Clicking "静音路径" calls muteUsnAdvisoryPath and shows suppressed strip
    await user.click(screen.getByTestId("btn-usn-adv-mute-adv-downloads"));
    await waitFor(() => {
      expect(muteSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          volume: "C:",
          path_prefix: "C:\\Users\\Dev\\Downloads",
          suggested_recipe_kind: "*",
        }),
      );
      expect(
        screen.getByTestId("home-usn-advisory-suppressed-strip"),
      ).toHaveTextContent("已静音路径 1 条");
    });

    // 5. HomePage tools menu "自定义治理剧本" jumps to SettingsPage #playbooks
    await user.click(screen.getByTestId("btn-home-tools-menu"));
    await user.click(screen.getByTestId("btn-home-v18-playbooks"));
    await screen.findByTestId("settings-section-playbooks");
    expect(screen.getByTestId("settings-nav-playbooks")).toHaveClass("active");
  });

  it("supports SettingsPage autopilot schedules, validation, OS task toggle, CLI example, USN mute restore, and custom YAML playbooks editor", async () => {
    const user = userEvent.setup();
    const base = createPreviewBridge();
    const writeTextMock = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText: writeTextMock },
      configurable: true,
    });

    // Seed one muted USN path in previewBridge
    await base.muteUsnAdvisoryPath!({
      volume: "C:",
      path_prefix: "C:\\Users\\Dev\\Downloads",
      suggested_recipe_kind: "*",
      baseline_delta_bytes: GIB,
    });

    const onOpenPlanLaunch = vi.fn();
    setDesktopBridgeForTests(base);

    const boot = await base.getAppBootstrap();
    render(
      <SettingsPage
        selectedVolume="C:"
        volumes={boot.volumes}
        userPreferences={boot.preferences}
        onPreferencesUpdated={vi.fn()}
        ignoredEntries={[]}
        onAddIgnoredPath={vi.fn()}
        onRestoreIgnoredPath={vi.fn()}
        onOpenInExplorer={vi.fn()}
        rulesRefreshSignal={0}
        onRuleDeleted={vi.fn()}
        onOpenPlanLaunch={onOpenPlanLaunch}
      />,
    );

    // Switch to Advanced & Automation tab where Autopilot & Playbooks live
    await user.click(screen.getByTestId("settings-tab-advanced"));

    // 1. Autopilot section loads default schedule, CLI example, and muted USN path
    await screen.findByTestId("autopilot-schedule-card-sched-prev-daily-cache");
    expect(screen.getByTestId("autopilot-cli-example-card")).toHaveTextContent(
      "diskpulse-cli.exe preflight",
    );
    await user.click(screen.getByTestId("btn-copy-cli-preflight-example"));
    expect(writeTextMock).toHaveBeenCalledWith(
      expect.stringContaining("diskpulse-cli.exe preflight"),
    );

    // 2. Run dry-run now and register opt-in user-level OS scheduled task
    await user.click(
      screen.getByTestId("btn-autopilot-dryrun-sched-prev-daily-cache"),
    );
    await screen.findByTestId("autopilot-last-run-card");

    await user.click(
      screen.getByTestId("btn-autopilot-ostask-sched-prev-daily-cache"),
    );
    await waitFor(() => {
      expect(
        screen.getByTestId("btn-autopilot-ostask-sched-prev-daily-cache"),
      ).toHaveTextContent("已注册计划任务");
    });

    // 3. New schedule validation: auto_execute requires explicit checkbox confirmation
    await user.click(screen.getByTestId("btn-autopilot-new-schedule"));
    await user.click(screen.getByTestId("btn-autopilot-mode-auto"));
    expect(screen.getByTestId("error-autopilot-auto-confirm")).toBeInTheDocument();
    expect(screen.getByTestId("btn-save-autopilot-schedule")).toBeDisabled();

    await user.click(
      screen.getByTestId("checkbox-confirm-autopilot-auto-execute"),
    );
    await user.clear(screen.getByTestId("input-autopilot-name"));
    await user.type(
      screen.getByTestId("input-autopilot-name"),
      "每周高置信缓存隔离",
    );
    await user.click(screen.getByTestId("btn-save-autopilot-schedule"));
    await waitFor(() => {
      expect(screen.getByTestId("autopilot-schedule-list")).toHaveTextContent(
        "每周高置信缓存隔离",
      );
    });

    // 4. Restore muted USN path
    const mutedList = await screen.findByTestId("usn-muted-list");
    expect(mutedList).toHaveTextContent("C:\\Users\\Dev\\Downloads");
    const unmuteBtn = within(mutedList).getByRole("button", {
      name: /恢复提示/,
    });
    await user.click(unmuteBtn);
    await screen.findByTestId("usn-muted-empty");

    // 5. Custom Playbooks section: preview existing playbook + create new visual playbook + export redacted YAML
    await screen.findByTestId("playbook-card-weekly-dev-relief");
    await user.click(screen.getByTestId("btn-preview-playbook-weekly-dev-relief"));
    expect(onOpenPlanLaunch).toHaveBeenCalledWith(
      expect.objectContaining({
        recipe_kind: "custom_playbook",
        options: { playbook_id: "weekly-dev-relief" },
      }),
    );

    await user.click(screen.getByTestId("btn-export-playbook-weekly-dev-relief"));
    expect(writeTextMock).toHaveBeenCalledWith(
      expect.stringContaining("weekly-dev-relief"),
    );

    await user.click(screen.getByTestId("btn-playbook-new-visual"));
    await user.clear(screen.getByTestId("input-playbook-id"));
    await user.type(screen.getByTestId("input-playbook-id"), "weekend-slim");
    await user.clear(screen.getByTestId("input-playbook-name"));
    await user.type(screen.getByTestId("input-playbook-name"), "周末减负组合");
    await user.click(screen.getByTestId("btn-playbook-add-step"));
    await user.selectOptions(
      screen.getByTestId("select-playbook-step-recipe-1"),
      "duplicate_quarantine",
    );
    await user.click(screen.getByTestId("btn-save-playbook"));

    const newCard = await screen.findByTestId("playbook-card-weekend-slim");
    expect(newCard).toHaveTextContent("周末减负组合");
    expect(newCard).toHaveTextContent("2 步");
  });

  it("keeps strictly 5 tabs and 5 KPIs in GovernancePage while adding the Autopilot Runs sub-view and all 6 V1.8 audit labels inside audit tab", async () => {
    const user = userEvent.setup();
    const base = createPreviewBridge();
    const now = Date.now();

    const v18AuditActionTypes: Array<{ type: AuditActionType; label: string }> = [
      { type: "uninstall_launch", label: "发起官方卸载" },
      { type: "uninstall_residue_reclaim", label: "卸载残留隔离回收" },
      { type: "duplicate_quarantine", label: "重复文件隔离回收" },
      { type: "autopilot_run", label: "受控定时 / CLI 自治执行" },
      { type: "playbook_execute", label: "自定义剧本执行" },
      { type: "ai_recipe_recommend", label: "AI 受控方案推荐" },
    ];

    const customRuns: AutopilotRunRecordDto[] = [
      {
        run_id: "aprun-cli-001",
        schedule_id: "sched-prev-daily-cache",
        trigger_source: "cli_headless",
        mode: "auto_execute",
        status: "succeeded",
        candidates_found: 3,
        items_processed: 3,
        reclaimed_bytes: 512 * MIB,
        cross_volume_moved_bytes: 512 * MIB,
        same_volume_staged_bytes: 0,
        pending_async_bytes: 0,
        summary: "无头 CLI 执行安全缓存跨盘隔离完成",
        report_json: null,
        started_at_ms: now - 3600_000,
        finished_at_ms: now - 3599_200,
      },
      {
        run_id: "aprun-desk-002",
        schedule_id: "sched-prev-daily-cache",
        trigger_source: "desktop_scheduler",
        mode: "dry_run",
        status: "blocked",
        candidates_found: 2,
        items_processed: 0,
        reclaimed_bytes: 0,
        cross_volume_moved_bytes: 0,
        same_volume_staged_bytes: 0,
        pending_async_bytes: 0,
        summary: "单盘无跨盘介质，已降级仅预检",
        report_json: null,
        started_at_ms: now - 1800_000,
        finished_at_ms: now - 1799_800,
      },
    ];

    const listRunsSpy = vi.fn().mockImplementation(async (req) => {
      const filtered = customRuns.filter((r) => {
        if (req?.trigger_source && r.trigger_source !== req.trigger_source)
          return false;
        if (req?.mode && r.mode !== req.mode) return false;
        if (req?.status && r.status !== req.status) return false;
        return true;
      });
      return {
        items: filtered,
        summary: {
          total_schedules: 1,
          enabled_schedules: 1,
          total_runs: customRuns.length,
          succeeded_runs: 1,
          partial_runs: 0,
          blocked_runs: 1,
          failed_runs: 0,
          interrupted_runs: 0,
          total_reclaimed_bytes: 512 * MIB,
        },
        total_count: filtered.length,
        has_more: false,
      };
    });

    const bridge: DesktopBridge = {
      ...base,
      listAutopilotRuns: listRunsSpy,
      async listAuditLogs() {
        return {
          items: v18AuditActionTypes.map((entry, idx) => ({
            id: 900 + idx,
            created_at: now - idx * 60_000,
            action_type: entry.type,
            target: `C:\\Sample\\Target_${idx}`,
            reclaimed: idx === 1 ? 256 * MIB : 0,
            success: true,
            detail: `V1.8 audit detail ${entry.type}`,
          })),
          summary: {
            total_entries: v18AuditActionTypes.length,
            success_count: v18AuditActionTypes.length,
            failure_count: 0,
            total_reclaimed_bytes: 256 * MIB,
            latest_created_at: now,
          },
          total_count: v18AuditActionTypes.length,
          filtered_count: v18AuditActionTypes.length,
          has_more: false,
        };
      },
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

    // 1. Strictly 5 unified top-level Governance KPI tabs (no redundant duplicate tab strip)
    const topTabList = screen.getByRole("tablist", {
      name: "安全箱与记录分类",
    });
    expect(within(topTabList).getAllByRole("tab")).toHaveLength(5);
    expect(screen.getByTestId("kpi-quarantine")).toBeInTheDocument();
    expect(screen.getByTestId("kpi-junction")).toBeInTheDocument();
    expect(screen.getByTestId("kpi-env")).toBeInTheDocument();
    expect(screen.getByTestId("kpi-wof")).toBeInTheDocument();
    expect(screen.getByTestId("kpi-audit")).toBeInTheDocument();

    // 2. All 6 V1.8 audit action labels appear in filter dropdown and audit rows
    const actionSelect = await screen.findByTestId("audit-action-filter");
    for (const entry of v18AuditActionTypes) {
      expect(actionSelect).toHaveTextContent(entry.label);
    }
    const auditList = await screen.findByTestId("audit-log-list");
    for (const entry of v18AuditActionTypes) {
      expect(auditList).toHaveTextContent(entry.label);
    }

    // 3. Switch to "自治执行记录" sub-view inside audit tab
    await user.click(screen.getByTestId("audit-subtab-autopilot"));
    const runsPanel = await screen.findByTestId("audit-subpanel-autopilot");
    expect(runsPanel).toHaveTextContent("无头 CLI 执行安全缓存跨盘隔离完成");
    expect(runsPanel).toHaveTextContent("源卷实释 512.0 MB");
    expect(runsPanel).toHaveTextContent("跨盘隔离 512.0 MB");
    expect(runsPanel).toHaveTextContent("同盘暂存 0 B");
    expect(runsPanel).toHaveTextContent("待异步脱水 0 B");

    // 4. Filtering by trigger_source reloads matching rows via listAutopilotRuns
    await user.selectOptions(
      screen.getByTestId("autopilot-runs-trigger-filter"),
      "cli_headless",
    );
    await waitFor(() => {
      expect(listRunsSpy).toHaveBeenLastCalledWith(
        expect.objectContaining({ trigger_source: "cli_headless" }),
      );
      expect(
        screen.queryByTestId("autopilot-run-row-aprun-desk-002"),
      ).not.toBeInTheDocument();
      expect(
        screen.getByTestId("autopilot-run-row-aprun-cli-001"),
      ).toBeInTheDocument();
    });
  });

  it("P1-3: renders unknown-directory USN advisory strictly as read-only Explorer inspection without built-in AI button", async () => {
    const user = userEvent.setup();
    const base = createPreviewBridge();
    const sentinel = makeRunningSentinel();
    const telemetry = makeTelemetryWithSurge();
    const now = Date.now();

    const unknownAdvisory: UsnGovernanceAdvisoryDto = {
      advisory_id: "adv-unknown-blobs",
      cooldown_key: "ck-unknown-blobs",
      alert_id: "surge-e67b-1",
      volume: "D:",
      window_kind: "ten_minutes",
      detected_at_ms: now,
      volume_free_bytes: 12 * GIB,
      contributor_path: "D:\\MysteryAgent\\RunBlobs\\",
      matched_prefix: "D:\\MysteryAgent\\RunBlobs",
      delta_bytes: Math.round(1.5 * GIB),
      action_kind: "inspect_directory",
      suggested_recipe_kind: null,
      cooldown_recipe_key: "inspect_directory",
      follow_up_actions: ["inspect_in_explorer"],
      match_source: "unknown_directory",
      priority: "normal",
      is_escalated: false,
      escalation_reason: null,
      title: "未识别目录快速暴涨",
      summary: "建议先在空间探索查看或通过 diskpulse-cli inspect 诊断。",
      safety_note: "USN 暴涨仅提供只读治理建议，绝不自动静默删除文件。",
      read_only_advisory: true,
    };

    setDesktopBridgeForTests({
      ...base,
      async getAppBootstrap() {
        const boot = await base.getAppBootstrap();
        return {
          ...boot,
          helper_status: {
            backend_kind: "windows_service",
            state: "connected",
            helper_pid: 9200,
            is_elevated: true,
            idle_timeout_ms: 0,
            remaining_idle_ms: null,
          },
          sentinel_status: sentinel,
        };
      },
      async getSentinelStatus() {
        return sentinel;
      },
      async getUsnTelemetry() {
        return telemetry;
      },
      async listUsnGovernanceAdvisories() {
        return {
          evaluated_at_ms: now,
          sentinel_connected: true,
          telemetry_error: null,
          active_alert_count: 1,
          advisories: [unknownAdvisory],
          suppression_counts: {
            suppressed_by_self_mutation: 0,
            suppressed_by_cooldown: 0,
            suppressed_by_mute: 0,
            escalated_over_cooldown: 0,
            skipped_non_positive_delta: 0,
          },
          active_cooldown_count: 0,
          muted_path_count: 0,
          muted_paths: [],
          active_cooldowns: [],
          read_only_advisory_only: true,
        };
      },
      async sendDesktopNotification() {
        return true;
      },
    });

    render(<App />);

    await screen.findByTestId("home-usn-advisory-card-adv-unknown-blobs");
    expect(
      screen.queryByTestId("btn-usn-adv-ai-adv-unknown-blobs"),
    ).not.toBeInTheDocument();
    await user.click(screen.getByTestId("btn-usn-adv-explore-adv-unknown-blobs"));
    await screen.findByTestId("explorer-mode-switch");
  });

  it("P1-4: forces fresh confirmation when editing auto_execute autopilot schedules, resets confirmation on scope changes, and clears pendingApplyScheduleId", async () => {
    const user = userEvent.setup();
    const base = createPreviewBridge();
    const now = Date.now();

    const existingAutoSchedule: AutopilotScheduleItemDto = {
      schedule_id: "sched-auto-edit-p14",
      name: "D盘安全缓存自动隔离",
      volume: "D:",
      schedule_kind: "safe_cache",
      playbook_id: null,
      mode: "auto_execute",
      enabled: true,
      interval_hours: 24,
      max_reclaim_bytes: 512 * MIB,
      max_items: 20,
      config_json: "{}",
      config: {},
      policy_fingerprint: "abcdef0123456789abcdef0123456789",
      os_task_registered: true,
      os_task_path: "\\DiskPulse\\Schedule-sched-auto-edit-p14",
      cli_dry_run_command:
        "diskpulse-cli.exe schedule run --id sched-auto-edit-p14 --dry-run",
      last_run_at_ms: null,
      next_run_at_ms: now + 86_400_000,
      created_at_ms: now - 86_400_000,
      updated_at_ms: now - 3600_000,
    };

    const saveScheduleSpy = vi.fn().mockImplementation(async (req) => ({
      ...existingAutoSchedule,
      ...req,
      policy_fingerprint: "99999999999999999999999999999999",
    }));

    setDesktopBridgeForTests({
      ...base,
      listAutopilotSchedules: vi.fn().mockResolvedValue({
        schedules: [existingAutoSchedule],
        summary: {
          total_schedules: 1,
          enabled_schedules: 1,
          total_runs: 0,
          succeeded_runs: 0,
          partial_runs: 0,
          blocked_runs: 0,
          failed_runs: 0,
          interrupted_runs: 0,
          total_reclaimed_bytes: 0,
        },
        cli_available: true,
        cli_exe_path: "D:\\Tools\\DiskPulse\\diskpulse-cli.exe",
        cli_preflight_example: "diskpulse-cli.exe preflight --volume C:",
      }),
      saveAutopilotSchedule: saveScheduleSpy,
    });

    const boot = await base.getAppBootstrap();
    render(
      <SettingsPage
        selectedVolume="C:"
        volumes={boot.volumes}
        userPreferences={boot.preferences}
        onPreferencesUpdated={vi.fn()}
        ignoredEntries={[]}
        onAddIgnoredPath={vi.fn()}
        onRestoreIgnoredPath={vi.fn()}
        onOpenInExplorer={vi.fn()}
        rulesRefreshSignal={0}
        onRuleDeleted={vi.fn()}
      />,
    );

    await user.click(screen.getByTestId("settings-tab-advanced"));
    await screen.findByTestId("autopilot-schedule-card-sched-auto-edit-p14");

    // Trigger inline manual apply confirmation first (pendingApplyScheduleId active)
    await user.click(
      screen.getByTestId("btn-autopilot-apply-trigger-sched-auto-edit-p14"),
    );
    expect(
      screen.getByTestId("btn-autopilot-apply-confirm-sched-auto-edit-p14"),
    ).toBeInTheDocument();

    // Open Edit: stale pending apply bar MUST disappear, and confirmation checkbox MUST start unchecked!
    await user.click(
      screen.getByTestId("btn-autopilot-edit-sched-auto-edit-p14"),
    );
    expect(
      screen.queryByTestId("btn-autopilot-apply-confirm-sched-auto-edit-p14"),
    ).not.toBeInTheDocument();

    const confirmCheckbox = screen.getByTestId(
      "checkbox-confirm-autopilot-auto-execute",
    ) as HTMLInputElement;
    expect(confirmCheckbox.checked).toBe(false);
    expect(screen.getByTestId("btn-save-autopilot-schedule")).toBeDisabled();
    expect(screen.getByTestId("error-autopilot-auto-confirm")).toBeInTheDocument();

    // User ticks confirm, then widens volume & max_reclaim_mb -> checkbox MUST auto-reset to false!
    await user.click(confirmCheckbox);
    expect(confirmCheckbox.checked).toBe(true);
    expect(screen.getByTestId("btn-save-autopilot-schedule")).toBeEnabled();

    await user.selectOptions(
      screen.getByTestId("select-autopilot-volume"),
      "C:",
    );
    expect(confirmCheckbox.checked).toBe(false);
    expect(screen.getByTestId("btn-save-autopilot-schedule")).toBeDisabled();

    // Tick confirm again, then widen max_reclaim_mb -> must auto-reset again!
    await user.click(confirmCheckbox);
    expect(confirmCheckbox.checked).toBe(true);
    await user.clear(screen.getByTestId("input-autopilot-max-reclaim-mb"));
    await user.type(
      screen.getByTestId("input-autopilot-max-reclaim-mb"),
      "51200",
    );
    expect(confirmCheckbox.checked).toBe(false);
    expect(screen.getByTestId("btn-save-autopilot-schedule")).toBeDisabled();

    // Re-confirm after final widened parameters -> Save succeeds with explicit confirmation
    await user.click(confirmCheckbox);
    expect(screen.getByTestId("btn-save-autopilot-schedule")).toBeEnabled();
    await user.click(screen.getByTestId("btn-save-autopilot-schedule"));

    await waitFor(() => {
      expect(saveScheduleSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          schedule_id: "sched-auto-edit-p14",
          volume: "C:",
          max_reclaim_bytes: 51200 * MIB,
          mode: "auto_execute",
          confirm_autopilot_auto_execute: true,
        }),
      );
    });
  });

  it("guards switching from Advanced to Basic settings tab when an autopilot schedule editor draft is open", async () => {
    const user = userEvent.setup();
    const preview = createPreviewBridge();
    setDesktopBridgeForTests(preview);
    const onDirtyStateChange = vi.fn();
    const boot = await preview.getAppBootstrap();

    render(
      <SettingsPage
        selectedVolume="C:"
        volumes={boot.volumes}
        userPreferences={boot.preferences}
        onPreferencesUpdated={vi.fn()}
        ignoredEntries={[]}
        onAddIgnoredPath={vi.fn()}
        onRestoreIgnoredPath={vi.fn()}
        onOpenInExplorer={vi.fn()}
        rulesRefreshSignal={0}
        onRuleDeleted={vi.fn()}
        onDirtyStateChange={onDirtyStateChange}
      />,
    );

    await user.click(screen.getByTestId("settings-tab-advanced"));
    await screen.findByTestId("autopilot-schedule-card-sched-prev-daily-cache");

    // Open schedule editor -> switching to Basic tab must show confirmation guard instead of silently discarding draft
    await user.click(screen.getByTestId("btn-autopilot-new-schedule"));
    expect(screen.getByTestId("input-autopilot-name")).toBeInTheDocument();
    expect(onDirtyStateChange).toHaveBeenCalledWith(true);

    await user.click(screen.getByTestId("settings-tab-basic"));
    expect(
      screen.getByTestId("settings-group-switch-confirm"),
    ).toBeInTheDocument();

    // Staying preserves the open editor
    await user.click(screen.getByTestId("btn-settings-group-stay"));
    expect(
      screen.queryByTestId("settings-group-switch-confirm"),
    ).not.toBeInTheDocument();
    expect(screen.getByTestId("input-autopilot-name")).toBeInTheDocument();

    // Confirming discard switches cleanly to Basic tab
    await user.click(screen.getByTestId("settings-tab-basic"));
    await user.click(screen.getByTestId("btn-settings-group-discard"));
    expect(screen.getByTestId("settings-section-general")).toBeInTheDocument();
  });
});
