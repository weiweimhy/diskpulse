import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { AppUpdateModal } from "../components/AppUpdateModal";
import { AppUpdateSettingsSection } from "../components/AppUpdateSettingsSection";
import { StatusBar } from "../components/StatusBar";
import type {
  AppUpdateCheckResultDto,
  AppUpdateDownloadStateDto,
  DataDirResolution,
  HelperStatus,
} from "../types/ipc";

const SAMPLE_RELEASE: AppUpdateCheckResultDto = {
  status: "update_available",
  current_version: "2.0.0",
  latest_version: "2.1.0",
  release_tag: "v2.1.0",
  release_name: "DiskPulse v2.1.0",
  release_url: "https://github.com/weiweimhy/diskpulse/releases/tag/v2.1.0",
  published_at: "2026-12-30T10:00:00Z",
  prerelease: false,
  release_notes: "## Highlights\n- Improved $MFT parsing speed",
  assets: [
    {
      name: "DiskPulse-v2.1.0-win64-portable.zip",
      size_bytes: 18 * 1024 * 1024,
      download_url:
        "https://github.com/weiweimhy/diskpulse/releases/download/v2.1.0/DiskPulse-v2.1.0-win64-portable.zip",
      kind: "portable_zip",
    },
  ],
  checked_at: Date.now(),
  from_cache: false,
  skipped_version: null,
  error_message: null,
  repo_url: "https://github.com/weiweimhy/diskpulse/releases",
};

const PORTABLE_IDLE_DL: AppUpdateDownloadStateDto = {
  revision: 0,
  phase: "idle",
  install_kind: "portable",
  can_auto_install: true,
  unsupported_reason: null,
  target_version: null,
  release_tag: null,
  asset_name: null,
  downloaded_bytes: 0,
  total_bytes: null,
  bytes_per_second: 0,
  sha256_expected: null,
  sha256_actual: null,
  verified: false,
  downloaded_file_path: null,
  error_message: null,
  updated_at: Date.now(),
};

const SAMPLE_HELPER: HelperStatus = {
  state: "stopped",
  is_elevated: false,
  backend_kind: "on_demand_helper",
  idle_timeout_ms: 300_000,
};

const SAMPLE_DATA_DIR: DataDirResolution = {
  root: "D:\\Tools\\DiskPulse\\data",
  mode: "portable",
  portable_candidate: "D:\\Tools\\DiskPulse\\data",
  fallback_reason: null,
};

describe("Self-update UI (StatusBar, AppUpdateModal, AppUpdateSettingsSection)", () => {
  it("highlights available update in StatusBar and opens modal on click", () => {
    const onOpenModal = vi.fn();
    render(
      <StatusBar
        helperStatus={SAMPLE_HELPER}
        onReleaseHelper={() => {}}
        dataDir={SAMPLE_DATA_DIR}
        builtinRuleCount={224}
        userRuleCount={0}
        appVersion="2.0.0"
        appUpdate={SAMPLE_RELEASE}
        appUpdateDownload={PORTABLE_IDLE_DL}
        onOpenUpdateModal={onOpenModal}
      />,
    );

    const btn = screen.getByTestId("btn-statusbar-update");
    expect(btn.textContent).toContain("新版本 v2.1.0");
    fireEvent.click(btn);
    expect(onOpenModal).toHaveBeenCalledTimes(1);
  });

  it("renders release notes, triggers download, and allows installing verified package", async () => {
    const onDownload = vi.fn().mockResolvedValue(PORTABLE_IDLE_DL);
    const onInstall = vi
      .fn()
      .mockResolvedValue({ started: true, should_exit: true, helper_pid: 9999 });
    const onSkip = vi.fn().mockResolvedValue(undefined);

    const { rerender } = render(
      <AppUpdateModal
        open
        appUpdate={SAMPLE_RELEASE}
        checking={false}
        downloadState={PORTABLE_IDLE_DL}
        onClose={() => {}}
        onRecheck={async () => {}}
        onDownload={onDownload}
        onCancelDownload={async () => PORTABLE_IDLE_DL}
        onInstall={onInstall}
        onSetSkippedVersion={onSkip}
        onOpenSettings={() => {}}
        onOpenReleaseUrl={() => {}}
      />,
    );

    expect(screen.getByText(/Improved \$MFT parsing speed/)).toBeTruthy();
    fireEvent.click(screen.getByTestId("btn-update-download"));
    await waitFor(() => expect(onDownload).toHaveBeenCalledTimes(1));

    const readyDl: AppUpdateDownloadStateDto = {
      ...PORTABLE_IDLE_DL,
      phase: "ready",
      target_version: "2.1.0",
      verified: true,
      sha256_expected: "abcdef0123456789",
      sha256_actual: "abcdef0123456789",
      downloaded_file_path: "D:\\Tools\\DiskPulse\\data\\updates\\v2.1.0\\pkg.zip",
    };

    rerender(
      <AppUpdateModal
        open
        appUpdate={SAMPLE_RELEASE}
        checking={false}
        downloadState={readyDl}
        onClose={() => {}}
        onRecheck={async () => {}}
        onDownload={onDownload}
        onCancelDownload={async () => readyDl}
        onInstall={onInstall}
        onSetSkippedVersion={onSkip}
        onOpenSettings={() => {}}
        onOpenReleaseUrl={() => {}}
      />,
    );

    expect(screen.getByTestId("app-update-verified-banner")).toBeTruthy();
    fireEvent.click(screen.getByTestId("btn-update-install-now"));
    await waitFor(() => expect(onInstall).toHaveBeenCalledWith(false));

    fireEvent.click(screen.getByTestId("btn-modal-skip-version"));
    await waitFor(() => expect(onSkip).toHaveBeenCalledWith("2.1.0"));
  });

  it("wires check-now and preference toggles in AppUpdateSettingsSection", async () => {
    const onCheckNow = vi.fn().mockResolvedValue(undefined);
    const onChangeAuto = vi.fn();
    const onChangePre = vi.fn();

    render(
      <AppUpdateSettingsSection
        currentVersion="2.0.0"
        appUpdate={{ ...SAMPLE_RELEASE, status: "up_to_date", latest_version: "2.0.0" }}
        checking={false}
        downloadState={PORTABLE_IDLE_DL}
        autoCheckEnabled
        includePrerelease={false}
        onChangeAutoCheck={onChangeAuto}
        onChangeIncludePrerelease={onChangePre}
        onCheckNow={onCheckNow}
        onDownload={async () => PORTABLE_IDLE_DL}
        onCancelDownload={async () => PORTABLE_IDLE_DL}
        onInstall={async () => null}
        onClearSkippedVersion={async () => {}}
        onOpenReleaseUrl={() => {}}
      />,
    );

    expect(screen.getByTestId("settings-update-up-to-date")).toBeTruthy();
    fireEvent.click(screen.getByTestId("btn-settings-check-updates"));
    await waitFor(() => expect(onCheckNow).toHaveBeenCalledTimes(1));

    fireEvent.click(screen.getByTestId("toggle-update-auto-check"));
    expect(onChangeAuto).toHaveBeenCalledWith(false);

    fireEvent.click(screen.getByTestId("toggle-update-prerelease"));
    expect(onChangePre).toHaveBeenCalledWith(true);
  });
});
