import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { LedgerCard } from "../components/LedgerCard";
import type { VolumeSummary } from "../types/ipc";

const GIB = 1024 * 1024 * 1024;

function makeSummary(overrides?: Partial<VolumeSummary>): VolumeSummary {
  return {
    volume: "C:",
    label: "Windows",
    filesystem: "NTFS",
    scan_mode: "mft_raw",
    total_capacity: 500 * GIB,
    free_bytes: 150 * GIB,
    total_used: 350 * GIB,
    file_allocated: 330 * GIB,
    ghost_bytes: 20 * GIB,
    meta_file_bytes: 2 * GIB,
    total_files: 842_190,
    total_dirs: 68_420,
    scanned_at: 1_765_100_000_000,
    scan_duration_ms: 1620,
    ghost_breakdown: {
      vss_bytes: 12 * GIB,
      vss_available: true,
      unaccounted_meta_bytes: 8 * GIB,
    },
    system_highlights: [
      {
        kind: "hiberfil",
        name: "hiberfil.sys",
        path: "C:\\hiberfil.sys",
        allocated_bytes: 16 * GIB,
        logical_bytes: 16 * GIB,
        compactable_hole_bytes: null,
        included_in_file_allocated: true,
        note: "休眠文件，已计入文件实占",
      },
      {
        kind: "virtual_disk_vhdx",
        name: "ext4.vhdx",
        path: "C:\\Users\\Alice\\AppData\\Local\\Packages\\Ubuntu\\LocalState\\ext4.vhdx",
        allocated_bytes: 34 * GIB,
        logical_bytes: 49 * GIB,
        compactable_hole_bytes: 15 * GIB,
        included_in_file_allocated: true,
        note: "WSL2 虚拟盘",
      },
    ],
    ...overrides,
  };
}

describe("LedgerCard anti-double-count accounting", () => {
  it("renders strict conservation bar (file_allocated + ghost_bytes) without double-counting system_highlights", async () => {
    const user = userEvent.setup();
    render(
      <LedgerCard
        volume="C:"
        summary={makeSummary()}
        reclaimableEstimateBytes={45 * GIB}
        onScanMft={vi.fn()}
        onOpenExplorerDiff={vi.fn()}
      />,
    );

    // 330 / 500 = 66.000%, 20 / 500 = 4.000% (50 GB of system_highlights MUST NOT be added!)
    expect(screen.getByTestId("seg-file-allocated")).toHaveStyle({
      width: "66.000%",
    });
    expect(screen.getByTestId("seg-ghost-bytes")).toHaveStyle({
      width: "4.000%",
    });
    // Legend shows each segment once without duplicating ghost bytes on the button or free space from the top pill.
    expect(screen.getByTestId("legend-file-allocated")).toHaveTextContent(
      "330.0 GB",
    );
    expect(screen.getByTestId("legend-ghost-bytes")).toHaveTextContent(
      "20.0 GB",
    );
    expect(screen.getByTestId("btn-toggle-ledger-breakdown")).toHaveTextContent(
      /^占用明细$/,
    );
    expect(screen.queryByTestId("legend-free-bytes")).not.toBeInTheDocument();

    // Breakdown popover is collapsed by default so ghost space never hijacks first paint
    expect(
      screen.queryByTestId("ledger-breakdown-panel"),
    ).not.toBeInTheDocument();

    // Open on-demand space accounting popover and verify conservation formula + two-column anti-double-count breakdown
    await user.click(screen.getByTestId("btn-toggle-ledger-breakdown"));
    expect(screen.getByTestId("conservation-formula")).toHaveTextContent(
      "系统已用 350.0 GB = 可见文件 330.0 GB + 系统隐藏占用 20.0 GB",
    );
    expect(screen.getByTestId("ghost-breakdown-col")).toHaveTextContent(
      "合计 20.0 GB",
    );
    expect(screen.getByTestId("anti-double-count-badge")).toHaveTextContent(
      "已计入文件实占，不重复加总",
    );
    expect(screen.getByTestId("vhdx-hole-hint")).toHaveTextContent(
      "NTFS 稀疏/压缩差额 15.0 GB",
    );

    // Close breakdown popover
    await user.click(screen.getByTestId("btn-toggle-ledger-breakdown"));
    expect(
      screen.queryByTestId("ledger-breakdown-panel"),
    ).not.toBeInTheDocument();
  });

  it("shows normal-privilege VSS unavailable hint and fallback callout in walk_fallback mode", async () => {
    const user = userEvent.setup();
    const onScanMft = vi.fn();

    render(
      <LedgerCard
        volume="C:"
        summary={makeSummary({
          scan_mode: "walk_fallback",
          ghost_breakdown: {
            vss_bytes: 0,
            vss_available: false,
            unaccounted_meta_bytes: 20 * GIB,
          },
        })}
        fallbackReason="用户主动选择普通权限降级扫描"
        reclaimableEstimateBytes={0}
        onScanMft={onScanMft}
        onOpenExplorerDiff={vi.fn()}
      />,
    );

    expect(screen.getByTestId("scan-mode-badge")).toHaveTextContent(
      "普通扫描",
    );
    expect(screen.getByTestId("fallback-scan-callout")).toHaveTextContent(
      "用户主动选择普通权限降级扫描",
    );
    await user.click(screen.getByTestId("btn-toggle-ledger-breakdown"));
    expect(screen.getByTestId("ghost-breakdown-col")).toHaveTextContent(
      "普通权限下不可读取，提权扫描后可见",
    );

    await user.click(screen.getByRole("button", { name: "切换极速扫描" }));
    expect(onScanMft).toHaveBeenCalledTimes(1);
  });

  it("omits duplicate scan buttons in unscanned ledger strip so TopBar and empty state stay single-focus", () => {
    render(
      <LedgerCard
        volume="D:"
        driveInfo={{
          volume: "D:",
          label: "Data",
          filesystem: "NTFS",
          drive_type: "fixed",
          total_capacity: 500 * GIB,
          free_bytes: 200 * GIB,
          total_used: 300 * GIB,
          is_ntfs: true,
          is_system_drive: false,
        }}
        summary={null}
        reclaimableEstimateBytes={0}
        onScanMft={vi.fn()}
        onOpenExplorerDiff={vi.fn()}
      />,
    );

    expect(screen.getByTestId("ledger-card")).toHaveTextContent("未扫描明细");
    expect(
      screen.queryByRole("button", { name: /极速扫描/ }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /普通模式扫描/ }),
    ).not.toBeInTheDocument();
  });

  it("exposes clear reclaimable breakdown formula tooltip matching workbench categories", () => {
    render(
      <LedgerCard
        volume="C:"
        summary={makeSummary()}
        reclaimableEstimateBytes={107 * GIB}
        reclaimableBreakdown={{
          safeBytes: 12 * GIB,
          commandBytes: 67 * GIB,
          migrateBytes: 28 * GIB,
        }}
        onScanMft={vi.fn()}
        onOpenExplorerDiff={vi.fn()}
      />,
    );

    const kpi = screen.getByTestId("ledger-reclaimable");
    expect(kpi).toHaveTextContent("107.0 GB");
    expect(kpi).toHaveAttribute(
      "title",
      expect.stringContaining("可直清 12.0 GB + 专用瘦身 67.0 GB + 建议搬家 28.0 GB"),
    );
  });

  it("renders historical read-only distribution bar when previewSnapshot is provided without live summary (E2.1)", () => {
    render(
      <LedgerCard
        volume="C:"
        driveInfo={{
          volume: "C:",
          label: "Windows",
          filesystem: "NTFS",
          drive_type: "fixed",
          total_capacity: 500 * GIB,
          free_bytes: 150 * GIB,
          total_used: 350 * GIB,
          is_ntfs: true,
          is_system_drive: true,
        }}
        summary={null}
        previewSnapshot={{
          id: "snap-1",
          volume: "C:",
          created_at: 1_765_080_000_000,
          trigger_type: "auto_scan",
          label: "首次自动基线 (2025-12-07 12:00)",
          total_used: 350 * GIB,
          file_allocated: 330 * GIB,
          ghost_bytes: 20 * GIB,
          is_pinned: false,
        }}
        reclaimableEstimateBytes={0}
        onScanMft={vi.fn()}
        onOpenExplorerDiff={vi.fn()}
      />,
    );

    expect(screen.getByTestId("ledger-preview-badge")).toHaveTextContent(
      "历史快照预览 · 只读",
    );
    expect(screen.getByTestId("seg-file-allocated")).toHaveStyle({
      width: "66.000%",
    });
    expect(screen.getByTestId("seg-ghost-bytes")).toHaveStyle({
      width: "4.000%",
    });
  });
});
