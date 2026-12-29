import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { SnapshotTimeline } from "../components/SnapshotTimeline";
import type { SnapshotMeta, TrendPointDto } from "../types/ipc";

const GIB = 1024 * 1024 * 1024;

const SAMPLE_SNAPSHOTS: SnapshotMeta[] = [
  {
    id: "snap-2",
    volume: "C:",
    created_at: 1_765_100_000_000,
    trigger_type: "auto_scan",
    label: "昨日自动快照",
    total_used: 340 * GIB,
    file_allocated: 325 * GIB,
    ghost_bytes: 15 * GIB,
    is_pinned: false,
  },
  {
    id: "snap-1",
    volume: "C:",
    created_at: 1_764_900_000_000,
    trigger_type: "manual",
    label: "装模型前基线",
    total_used: 310 * GIB,
    file_allocated: 296 * GIB,
    ghost_bytes: 14 * GIB,
    is_pinned: true,
  },
];

const SAMPLE_TREND: TrendPointDto[] = [
  {
    snapshot_id: "snap-1",
    label: "装模型前基线",
    timestamp_ms: 1_764_900_000_000,
    total_used: 310 * GIB,
    file_allocated: 296 * GIB,
    ghost_bytes: 14 * GIB,
    is_live: false,
  },
  {
    snapshot_id: "snap-2",
    label: "昨日自动快照",
    timestamp_ms: 1_765_100_000_000,
    total_used: 340 * GIB,
    file_allocated: 325 * GIB,
    ghost_bytes: 15 * GIB,
    is_live: false,
  },
];

describe("SnapshotTimeline", () => {
  it("renders trend SVG, supports creating, renaming, pinning, deleting, and selecting baseline", async () => {
    const user = userEvent.setup();
    const onSelectBase = vi.fn();
    const onCreate = vi.fn().mockResolvedValue(undefined);
    const onRename = vi.fn().mockResolvedValue(undefined);
    const onTogglePin = vi.fn().mockResolvedValue(undefined);
    const onDelete = vi.fn().mockResolvedValue(undefined);
    const onToggleCreateOpen = vi.fn();

    render(
      <SnapshotTimeline
        volume="C:"
        snapshots={SAMPLE_SNAPSHOTS}
        activeBaseSnapshotId="snap-1"
        trendPoints={SAMPLE_TREND}
        canCreateSnapshot={true}
        createOpen={true}
        onToggleCreateOpen={onToggleCreateOpen}
        onSelectBaseSnapshot={onSelectBase}
        onCreateSnapshot={onCreate}
        onRenameSnapshot={onRename}
        onTogglePinSnapshot={onTogglePin}
        onDeleteSnapshot={onDelete}
      />,
    );

    expect(screen.getByTestId("trend-svg")).toBeInTheDocument();
    expect(screen.getByTestId("snapshot-row-snap-1")).toHaveTextContent("已钉选");
    expect(screen.getByTestId("snapshot-row-snap-1")).toHaveTextContent(
      "当前对比基准",
    );

    // Create a new pinned snapshot
    await user.type(
      screen.getByRole("textbox", { name: "新建快照标签" }),
      "升级显卡驱动前",
    );
    await user.click(screen.getByRole("checkbox", { name: "钉选防误删" }));
    await user.click(screen.getByTestId("btn-submit-create-snapshot"));
    expect(onCreate).toHaveBeenCalledWith("升级显卡驱动前", true);

    // Switch baseline to snap-2
    await user.click(screen.getByRole("button", { name: "设为基准" }));
    expect(onSelectBase).toHaveBeenCalledWith("snap-2");

    // Rename snap-2 inline via Enter
    await user.click(
      screen.getByRole("button", { name: "重命名快照 昨日自动快照" }),
    );
    const editInput = screen.getByRole("textbox", { name: "编辑快照标签" });
    await user.clear(editInput);
    await user.type(editInput, "清理前快照{Enter}");
    expect(onRename).toHaveBeenCalledWith("snap-2", "清理前快照");

    // Toggle pin on snap-1 (unpin)
    await user.click(
      screen.getByRole("button", { name: "取消钉选快照 装模型前基线" }),
    );
    expect(onTogglePin).toHaveBeenCalledWith("snap-1", false);

    // Delete snap-2
    await user.click(
      screen.getByRole("button", { name: "删除快照 昨日自动快照" }),
    );
    expect(onDelete).toHaveBeenCalledWith("snap-2");
  });
});
