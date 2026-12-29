import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { setDesktopBridgeForTests, type DesktopBridge } from "../services/bridge";
import { createPreviewBridge } from "../services/previewBridge";
import type {
  SentinelServiceStatusDto,
  UsnTelemetrySnapshot,
} from "../types/ipc";

const MIB = 1024 * 1024;
const GIB = 1024 * MIB;

function makeRunningSentinelStatus(
  overrides?: Partial<SentinelServiceStatusDto>,
): SentinelServiceStatusDto {
  return {
    service_name: "DiskPulseService",
    installed: true,
    running: true,
    pid: 8842,
    start_type: "AUTO_START",
    binary_path: "D:\\Tools\\DiskPulse\\DiskPulseSvc.exe",
    service_account: "LocalSystem",
    state_label: "running",
    service_exe_available: true,
    service_exe_path: "D:\\Tools\\DiskPulse\\DiskPulseSvc.exe",
    backend_kind: "windows_service",
    pipe_connected: true,
    watched_volumes: ["C:"],
    service_memory_working_set_bytes: 18 * MIB,
    service_uptime_ms: 90_000,
    last_error: null,
    ...overrides,
  };
}

function makeSurgeTelemetry(
  overrides?: Partial<UsnTelemetrySnapshot>,
): UsnTelemetrySnapshot {
  return {
    volumes: [
      {
        volume: "C:",
        journal_status: "tracking",
        journal_id: 9001,
        next_usn: 4096,
        live_summary: null,
        window_10m_net_bytes: 2_500 * MIB,
        window_10m_gross_bytes: 2_600 * MIB,
        window_10m_events: 42,
        window_1h_net_bytes: 5_400 * MIB,
        window_1h_gross_bytes: 5_600 * MIB,
        window_1h_events: 135,
        top_10m_dirs: [
          {
            frn: 101,
            path: "C:\\Users\\Alice\\.cache\\pip",
            delta_bytes: 2_400 * MIB,
          },
        ],
        top_1h_dirs: [],
        last_event_at_ms: Date.now(),
        error_detail: null,
      },
    ],
    alerts: [
      {
        alert_id: "surge-c-1",
        volume: "C:",
        window_kind: "ten_minutes",
        detected_at_ms: Date.now(),
        net_delta_bytes: 2_500 * MIB,
        threshold_bytes: 2_048 * MIB,
        volume_free_bytes: 40 * GIB,
        top_contributors: [
          {
            frn: 101,
            path: "C:\\Users\\Alice\\.cache\\pip",
            delta_bytes: 2_400 * MIB,
          },
        ],
        acknowledged: false,
      },
    ],
    service_memory_working_set_bytes: 18 * MIB,
    service_uptime_ms: 90_000,
    collected_at_ms: Date.now(),
    ...overrides,
  };
}

afterEach(() => {
  setDesktopBridgeForTests(null);
  vi.restoreAllMocks();
});

describe("P5.3 V1.5 Sentinel Service, Zero-UAC 0s Startup, USN Surge Alerts & Tray Settings", () => {
  it("performs 0s zero-UAC startup sync from live tree, renders sentinel StatusBar + rate strip, dispatches deduped surge toast, and supports alert ack/diff jump", async () => {
    const user = userEvent.setup();
    if (!HTMLElement.prototype.scrollIntoView) {
      HTMLElement.prototype.scrollIntoView = vi.fn();
    }

    const base = createPreviewBridge();
    const sentinelStatus = makeRunningSentinelStatus();
    let currentTelemetry = makeSurgeTelemetry();
    const scanCalls: Array<Record<string, unknown>> = [];
    const ackCalls: string[][] = [];
    const notifyCalls: Array<{
      title: string;
      body: string;
      severity?: string;
      dedup_key?: string | null;
    }> = [];
    let surgeEventHandler: (() => void) | undefined;

    const bridge: DesktopBridge = {
      ...base,
      async getAppBootstrap() {
        const boot = await base.getAppBootstrap();
        return {
          ...boot,
          helper_status: {
            backend_kind: "windows_service",
            state: "connected",
            helper_pid: 8842,
            is_elevated: true,
            pipe_name: "\\\\.\\pipe\\DiskPulse.Service",
            uptime_ms: 90_000,
            idle_timeout_ms: 0,
            remaining_idle_ms: null,
            last_error: null,
          },
          sentinel_status: sentinelStatus,
        };
      },
      async scanVolume(params) {
        scanCalls.push(params as unknown as Record<string, unknown>);
        const res = await base.scanVolume(params);
        return {
          ...res,
          helper_status: {
            backend_kind: "windows_service",
            state: "connected",
            helper_pid: 8842,
            is_elevated: true,
            pipe_name: "\\\\.\\pipe\\DiskPulse.Service",
            uptime_ms: 90_000,
            idle_timeout_ms: 0,
            remaining_idle_ms: null,
            last_error: null,
          },
        };
      },
      async getSentinelStatus() {
        return sentinelStatus;
      },
      async getUsnTelemetry() {
        return currentTelemetry;
      },
      async acknowledgeUsnAlerts(alertIds) {
        ackCalls.push(alertIds);
        currentTelemetry = {
          ...currentTelemetry,
          alerts: currentTelemetry.alerts.map((a) =>
            alertIds.includes(a.alert_id) ? { ...a, acknowledged: true } : a,
          ),
        };
      },
      async sendDesktopNotification(req) {
        notifyCalls.push({
          title: req.title,
          body: req.body,
          severity: req.severity,
          dedup_key: req.dedup_key,
        });
        return true;
      },
      async subscribeSentinelEvents(handlers) {
        surgeEventHandler = handlers.onSurgeCheck;
        return () => {};
      },
    };

    setDesktopBridgeForTests(bridge);
    render(<App />);

    // 1. 0s startup auto-sync must invoke scanVolume with use_sentinel_live_snapshot: true
    await waitFor(() => {
      expect(scanCalls.length).toBeGreaterThanOrEqual(1);
    });
    expect(scanCalls[0]?.use_sentinel_live_snapshot).toBe(true);

    // 2. StatusBar shows resident Sentinel state (PID in tooltip) and hides on-demand release button
    const helperPill = await screen.findByTestId("helper-status-pill");
    expect(helperPill.textContent).toContain("后台实时监控中");
    expect(helperPill).toHaveAttribute("title", expect.stringContaining("8842"));
    expect(screen.queryByTestId("btn-release-helper")).toBeNull();

    // 3. HomePage displays real-time USN 10m/1h growth strip & surge warning banner
    const rateStrip = await screen.findByTestId("home-usn-rate-strip");
    expect(rateStrip.textContent).toContain("近 10 分钟净增");
    expect(rateStrip.textContent).toContain("近 1 小时净增");
    expect(rateStrip.textContent).toContain("18");

    const surgeBanner = await screen.findByTestId("home-usn-surge-banner");
    expect(surgeBanner.textContent).toContain("磁盘空间异常暴涨预警（C:\\");
    expect(surgeBanner.textContent).toContain(".cache\\pip");

    // 4. Surge toast fires once via DesktopNotifier for unacked alert_id
    await waitFor(() => {
      expect(notifyCalls).toHaveLength(1);
    });
    expect(notifyCalls[0]?.severity).toBe("warning");
    expect(notifyCalls[0]?.dedup_key).toBe("surge-c-1");
    expect(notifyCalls[0]?.title).toContain("C:");
    expect(notifyCalls[0]?.body).toContain("10 分钟内净增");
    expect(notifyCalls[0]?.body).toContain(".cache");

    // Triggering a second telemetry check via tray event without ack does NOT duplicate the same toast
    await act(async () => {
      surgeEventHandler?.();
    });
    expect(notifyCalls).toHaveLength(1);

    // 5. Acknowledge dismisses banner cleanly
    await user.click(screen.getByTestId("btn-surge-ack-surge-c-1"));
    await waitFor(() => {
      expect(ackCalls).toEqual([["surge-c-1"]]);
      expect(screen.queryByTestId("home-usn-surge-banner")).toBeNull();
    });

    // 6. Clicking StatusBar sentinel badge navigates to Settings sentinel section without
    //    redundantly re-fetching live tree snapshot when Sentinel was already running.
    const scansBeforeSettings = scanCalls.length;
    await user.click(helperPill);
    expect(await screen.findByTestId("settings-section-sentinel")).toBeTruthy();
    await act(async () => {
      await Promise.resolve();
    });
    expect(scanCalls).toHaveLength(scansBeforeSettings);
  });

  it("supports SettingsPage sentinel install, watch/tray/threshold inline validation, dirty guard, and uninstall purge", async () => {
    const user = userEvent.setup();
    if (!HTMLElement.prototype.scrollIntoView) {
      HTMLElement.prototype.scrollIntoView = vi.fn();
    }

    const base = createPreviewBridge();
    let installedStatus: SentinelServiceStatusDto = makeRunningSentinelStatus({
      installed: false,
      running: false,
      pid: null,
      state_label: "not_installed",
      backend_kind: "on_demand_helper",
      pipe_connected: false,
      watched_volumes: [],
    });
    const installCalls: string[][] = [];
    const uninstallCalls: boolean[] = [];
    const watchConfigCalls: Array<{
      watchedVolumes: string[];
      surge10mMb: number;
      surge1hMb: number;
    }> = [];
    const prefUpdateCalls: Array<Record<string, unknown>> = [];

    const bridge: DesktopBridge = {
      ...base,
      async getAppBootstrap() {
        const boot = await base.getAppBootstrap();
        return {
          ...boot,
          sentinel_status: installedStatus,
        };
      },
      async getSentinelStatus() {
        return installedStatus;
      },
      async installSentinelService(watchedVolumes) {
        installCalls.push(watchedVolumes);
        installedStatus = makeRunningSentinelStatus({
          watched_volumes: watchedVolumes,
        });
        return installedStatus;
      },
      async uninstallSentinelService(purgeConfig) {
        uninstallCalls.push(purgeConfig);
        installedStatus = makeRunningSentinelStatus({
          installed: false,
          running: false,
          pid: null,
          state_label: "not_installed",
          backend_kind: "on_demand_helper",
          pipe_connected: false,
          watched_volumes: [],
        });
        return installedStatus;
      },
      async updateSentinelWatchConfig(watchedVolumes, surge10mMb, surge1hMb) {
        watchConfigCalls.push({ watchedVolumes, surge10mMb, surge1hMb });
      },
      async updateUserPreferences(req) {
        prefUpdateCalls.push(req as Record<string, unknown>);
        return base.updateUserPreferences(req);
      },
    };

    setDesktopBridgeForTests(bridge);
    render(<App />);

    // Open Settings via SideRail button and switch to Advanced & Automation tab
    const navSettings = await screen.findByTestId("nav-settings");
    await user.click(navSettings);
    await user.click(await screen.findByTestId("settings-tab-advanced"));
    const sentinelSec = await screen.findByTestId("settings-section-sentinel");
    expect(within(sentinelSec).getByTestId("sentinel-status-badge").textContent).toContain(
      "未安装",
    );

    // Select additional volume D: and click install (single UAC)
    await user.click(screen.getByTestId("checkbox-sentinel-vol-D:"));
    await user.click(screen.getByTestId("btn-install-sentinel"));
    await waitFor(() => {
      expect(installCalls).toEqual([["C:", "D:"]]);
    });
    expect(within(sentinelSec).getByTestId("sentinel-status-badge").textContent).toContain(
      "运行中",
    );

    // Invalid poll interval blocks save with inline error
    const pollInput = screen.getByTestId("input-sentinel-poll-secs");
    await user.clear(pollInput);
    await user.type(pollInput, "2");
    expect(await screen.findByTestId("error-sentinel-poll-secs")).toBeTruthy();
    expect(
      (screen.getByTestId("btn-save-sentinel-config") as HTMLButtonElement).disabled,
    ).toBe(true);

    // Restore valid poll interval (30s) & enable minimize-to-tray -> dirty badge + save works
    await user.clear(pollInput);
    await user.type(pollInput, "30");
    await user.click(screen.getByTestId("checkbox-minimize-to-tray"));
    expect(await screen.findByTestId("settings-dirty-badge-sentinel")).toBeTruthy();
    await user.click(screen.getByTestId("btn-save-sentinel-config"));

    await waitFor(() => {
      expect(watchConfigCalls).toHaveLength(1);
    });
    expect(watchConfigCalls[0]).toEqual({
      watchedVolumes: ["C:", "D:"],
      surge10mMb: 2048,
      surge1hMb: 5120,
    });
    expect(prefUpdateCalls.some((p) => p.sentinel_poll_interval_secs === 30)).toBe(true);
    expect(prefUpdateCalls.some((p) => p.minimize_to_tray_on_close === true)).toBe(true);

    // Zero-residue purge checkbox defaults to true; uninstall propagates purgeConfig = true
    const purgeCheckbox = screen.getByTestId(
      "checkbox-sentinel-purge-config",
    ) as HTMLInputElement;
    expect(purgeCheckbox.checked).toBe(true);
    await user.click(screen.getByTestId("btn-uninstall-sentinel"));
    await waitFor(() => {
      expect(uninstallCalls).toEqual([true]);
    });
  });
});
