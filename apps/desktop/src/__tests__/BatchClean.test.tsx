import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { BatchCleanBar } from "../components/BatchCleanBar";
import { BatchCleanModal } from "../components/BatchCleanModal";
import {
  setDesktopBridgeForTests,
  type DesktopBridge,
} from "../services/bridge";
import type {
  BatchCleanProgressEvent,
  BatchCleanTargetInput,
  BatchSafeCleanPlanDto,
  BatchSafeCleanResultDto,
} from "../types/ipc";

const GIB = 1024 * 1024 * 1024;

const SAMPLE_ITEMS: BatchCleanTargetInput[] = [
  {
    path_hash: "4b120e8891a2c304",
    full_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
    identity: "Python uv / uvx 包缓存",
    risk_state: "safe",
    allocated_bytes: 11 * GIB,
  },
  {
    path_hash: "5c7711aa22bb3344",
    full_path: "C:\\Users\\Alice\\AppData\\Local\\Adobe\\Common\\Media Cache Files",
    identity: "疑似已卸载软件残留 (Adobe Premiere)",
    risk_state: "safe",
    allocated_bytes: 6 * GIB,
  },
];

afterEach(() => {
  setDesktopBridgeForTests(null);
});

describe("BatchCleanBar & BatchCleanModal (P3.5)", () => {
  it("defaults to direct_delete with live progress card, and supports switching to honest quarantine mode", async () => {
    const user = userEvent.setup();

    const previewBatchMock = vi.fn().mockImplementation(
      async (req): Promise<BatchSafeCleanPlanDto> => {
        const isDirect = (req.clean_mode ?? "direct_delete") === "direct_delete";
        const isSame = !isDirect && req.quarantine_policy === "force_same_drive";
        return {
          volume: "C:",
          clean_mode: req.clean_mode ?? "direct_delete",
          quarantine_policy: req.quarantine_policy ?? "auto",
          effective_location_mode: isDirect
            ? "direct_delete"
            : isSame
              ? "same_drive"
              : "cross_drive",
          quarantine_root: isDirect
            ? null
            : isSame
              ? "C:\\ProgramData\\DiskPulse\\Quarantine"
              : "D:\\.DiskPulseQuarantine",
          retention_days: 7,
          total_items: 2,
          ready_count: 1,
          blocked_count: 1,
          total_size_bytes: 11 * GIB,
          total_immediate_reclaim_bytes: isSame ? 0 : 11 * GIB,
          total_staged_pending_bytes: isSame ? 11 * GIB : 0,
          items: [
            {
              path_hash: "4b120e8891a2c304",
              full_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
              identity: "Python uv / uvx 包缓存",
              status: "ready",
              size_bytes: 11 * GIB,
              immediate_reclaim_bytes: isSame ? 0 : 11 * GIB,
              staged_pending_bytes: isSame ? 11 * GIB : 0,
              location_mode: isDirect ? null : isSame ? "same_drive" : "cross_drive",
              staged_destination: isDirect
                ? null
                : isSame
                  ? "C:\\ProgramData\\DiskPulse\\Quarantine"
                  : "D:\\.DiskPulseQuarantine",
              reason: null,
              locking_processes: [],
            },
            {
              path_hash: "5c7711aa22bb3344",
              full_path:
                "C:\\Users\\Alice\\AppData\\Local\\Adobe\\Common\\Media Cache Files",
              identity: "疑似已卸载软件残留 (Adobe Premiere)",
              status: "locked",
              size_bytes: 6 * GIB,
              immediate_reclaim_bytes: 0,
              staged_pending_bytes: 0,
              location_mode: null,
              staged_destination: null,
              reason: "被进程占用：Adobe.exe (PID 2020)",
              locking_processes: [
                {
                  pid: 2020,
                  app_name: "Adobe.exe",
                  service_short_name: null,
                  app_type: "main_window",
                  restartable: true,
                  executable_path: null,
                },
              ],
            },
          ],
        };
      },
    );

    let progressHandler: ((evt: BatchCleanProgressEvent) => void) | null = null;
    let resolveExec!: (res: BatchSafeCleanResultDto) => void;
    const executeBatchMock = vi.fn().mockImplementation(
      () =>
        new Promise<BatchSafeCleanResultDto>((res) => {
          resolveExec = res;
        }),
    );
    const subscribeMock = vi.fn().mockImplementation(
      async (handler: (evt: BatchCleanProgressEvent) => void) => {
        progressHandler = handler;
        return () => {
          progressHandler = null;
        };
      },
    );

    const bridge = {
      previewBatchSafeClean: previewBatchMock,
      executeBatchSafeClean: executeBatchMock,
      subscribeBatchCleanProgress: subscribeMock,
    } as unknown as DesktopBridge;
    setDesktopBridgeForTests(bridge);

    const onOpenDryRun = vi.fn();
    const onClear = vi.fn();
    const onCompleted = vi.fn();
    const { rerender } = render(
      <>
        <BatchCleanBar
          selectedItems={SAMPLE_ITEMS}
          quarantinePolicy="auto"
          onClearSelection={onClear}
          onOpenDryRunModal={onOpenDryRun}
        />
        <BatchCleanModal
          open={true}
          volume="C:"
          items={SAMPLE_ITEMS}
          quarantinePolicy="auto"
          onChangeQuarantinePolicy={vi.fn()}
          onRemoveItem={vi.fn()}
          onClose={vi.fn()}
          onCompleted={onCompleted}
        />
      </>,
    );

    expect(screen.getByTestId("batch-clean-bar")).toHaveTextContent("已勾选 2 个");
    expect(screen.getByTestId("batch-clean-bar")).toHaveTextContent("默认直接清理");
    await user.click(screen.getByTestId("btn-batch-open-dryrun"));
    expect(onOpenDryRun).toHaveBeenCalledTimes(1);

    // Default mode is direct_delete: shows immediate reclaim & no quarantine policy selector
    await waitFor(() => {
      expect(screen.getByTestId("batch-immediate-reclaim")).toHaveTextContent(
        "11.0 GB",
      );
    });
    expect(screen.queryByTestId("batch-select-policy")).not.toBeInTheDocument();
    expect(screen.getByTestId("batch-plan-items")).toHaveTextContent("就绪 · 直接清理");
    expect(screen.getByTestId("batch-plan-items")).toHaveTextContent("Adobe.exe (PID 2020)");

    // Switch to quarantine mode -> shows policy dropdown and honest cross-drive vs same-drive split
    await user.click(screen.getByTestId("batch-mode-quarantine"));
    await waitFor(() => {
      expect(screen.getByTestId("batch-select-policy")).toBeInTheDocument();
      expect(screen.getByTestId("batch-staged-pending")).toHaveTextContent("0 B");
    });

    // Switch quarantine policy to same-drive -> honest space split flips to 0 B immediate & 11.0 GB staged
    rerender(
      <BatchCleanModal
        open={true}
        volume="C:"
        items={SAMPLE_ITEMS}
        cleanMode="quarantine"
        onChangeCleanMode={vi.fn()}
        quarantinePolicy="force_same_drive"
        onChangeQuarantinePolicy={vi.fn()}
        onRemoveItem={vi.fn()}
        onClose={vi.fn()}
        onCompleted={onCompleted}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("batch-immediate-reclaim")).toHaveTextContent(
        "0 B",
      );
      expect(screen.getByTestId("batch-staged-pending")).toHaveTextContent(
        "11.0 GB",
      );
    });

    // Switch back to direct_delete and execute with live progress event
    rerender(
      <BatchCleanModal
        open={true}
        volume="C:"
        items={SAMPLE_ITEMS}
        cleanMode="direct_delete"
        onChangeCleanMode={vi.fn()}
        quarantinePolicy="auto"
        onChangeQuarantinePolicy={vi.fn()}
        onRemoveItem={vi.fn()}
        onClose={vi.fn()}
        onCompleted={onCompleted}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("batch-direct-delete-footer")).toBeInTheDocument();
      expect(screen.getByTestId("btn-batch-confirm")).toHaveTextContent(
        "永久清理 1 项 · 11.0 GB（不可恢复）",
      );
    });

    // Direct delete executes in a single explicit click once Dry-run preview is ready
    await user.click(screen.getByTestId("btn-batch-confirm"));
    await waitFor(() => {
      expect(screen.getByTestId("batch-exec-progress")).toBeInTheDocument();
      expect(progressHandler).not.toBeNull();
    });

    act(() => {
      progressHandler?.({
        volume: "C:",
        clean_mode: "direct_delete",
        current_index: 1,
        total_items: 2,
        current_identity: "Python uv / uvx 包缓存",
        current_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
        phase: "deleting",
        current_item_files_done: 1420,
        current_item_bytes_done: 5 * GIB,
        completed_bytes: 0,
        completed_items: 0,
      });
    });

    expect(screen.getByTestId("batch-exec-progress")).toHaveTextContent("并行删除中");
    expect(screen.getByTestId("batch-exec-progress")).toHaveTextContent("1,420 个文件");

    act(() => {
      resolveExec({
        volume: "C:",
        clean_mode: "direct_delete",
        succeeded_count: 1,
        blocked_count: 1,
        failed_count: 0,
        total_immediate_reclaim_bytes: 11 * GIB,
        total_staged_pending_bytes: 0,
        items: [
          {
            path_hash: "4b120e8891a2c304",
            full_path: "C:\\Users\\Alice\\AppData\\Local\\uv\\cache",
            identity: "Python uv / uvx 包缓存",
            status: "ok",
            location_mode: null,
            immediate_reclaim_bytes: 11 * GIB,
            staged_pending_bytes: 0,
            quarantine_item_id: null,
            error_code: null,
            error_message: null,
            locking_processes: [],
          },
          {
            path_hash: "5c7711aa22bb3344",
            full_path:
              "C:\\Users\\Alice\\AppData\\Local\\Adobe\\Common\\Media Cache Files",
            identity: "疑似已卸载软件残留 (Adobe Premiere)",
            status: "blocked",
            location_mode: null,
            immediate_reclaim_bytes: 0,
            staged_pending_bytes: 0,
            quarantine_item_id: null,
            error_code: "locked_by_processes",
            error_message: "目标被运行中的进程占用，已安全跳过",
            locking_processes: [],
          },
        ],
      });
    });

    await waitFor(() => {
      expect(executeBatchMock).toHaveBeenCalledTimes(1);
      expect(screen.getByTestId("batch-exec-result")).toHaveTextContent(
        "成功 1 项 · 跳过/占用 1 项",
      );
      expect(screen.getByTestId("batch-exec-result")).toHaveTextContent(
        "已直接清理并实释 11.0 GB",
      );
    });
    expect(onCompleted).toHaveBeenCalledTimes(1);
  });

  it("keeps accurate completed title after parent empties items and invalidates stale preview on close (REV-R1-064)", async () => {
    const user = userEvent.setup();
    let resolveSlowPreview!: (plan: BatchSafeCleanPlanDto) => void;
    let callCount = 0;

    const readyPlan: BatchSafeCleanPlanDto = {
      volume: "C:",
      clean_mode: "direct_delete",
      quarantine_policy: "auto",
      effective_location_mode: "direct_delete",
      quarantine_root: null,
      retention_days: 7,
      total_items: 2,
      ready_count: 2,
      blocked_count: 0,
      total_size_bytes: 17 * GIB,
      total_immediate_reclaim_bytes: 17 * GIB,
      total_staged_pending_bytes: 0,
      items: [
        {
          path_hash: SAMPLE_ITEMS[0]!.path_hash,
          full_path: SAMPLE_ITEMS[0]!.full_path,
          identity: SAMPLE_ITEMS[0]!.identity!,
          status: "ready",
          size_bytes: 11 * GIB,
          immediate_reclaim_bytes: 11 * GIB,
          staged_pending_bytes: 0,
          location_mode: null,
          staged_destination: null,
          reason: null,
          locking_processes: [],
        },
      ],
    };

    const previewBatchMock = vi.fn().mockImplementation(() => {
      callCount += 1;
      if (callCount === 1) {
        return new Promise<BatchSafeCleanPlanDto>((res) => {
          resolveSlowPreview = res;
        });
      }
      return Promise.resolve(readyPlan);
    });

    const executeBatchMock = vi.fn().mockResolvedValue({
      volume: "C:",
      clean_mode: "direct_delete",
      succeeded_count: 2,
      blocked_count: 0,
      failed_count: 0,
      total_immediate_reclaim_bytes: 17 * GIB,
      total_staged_pending_bytes: 0,
      items: [
        {
          path_hash: SAMPLE_ITEMS[0]!.path_hash,
          full_path: SAMPLE_ITEMS[0]!.full_path,
          identity: SAMPLE_ITEMS[0]!.identity!,
          status: "ok",
          location_mode: null,
          immediate_reclaim_bytes: 11 * GIB,
          staged_pending_bytes: 0,
          quarantine_item_id: null,
          error_code: null,
          error_message: null,
          locking_processes: [],
        },
        {
          path_hash: SAMPLE_ITEMS[1]!.path_hash,
          full_path: SAMPLE_ITEMS[1]!.full_path,
          identity: SAMPLE_ITEMS[1]!.identity!,
          status: "ok",
          location_mode: null,
          immediate_reclaim_bytes: 6 * GIB,
          staged_pending_bytes: 0,
          quarantine_item_id: null,
          error_code: null,
          error_message: null,
          locking_processes: [],
        },
      ],
    } satisfies BatchSafeCleanResultDto);

    setDesktopBridgeForTests({
      previewBatchSafeClean: previewBatchMock,
      executeBatchSafeClean: executeBatchMock,
    } as unknown as DesktopBridge);

    const { rerender } = render(
      <BatchCleanModal
        open={true}
        volume="C:"
        items={SAMPLE_ITEMS}
        quarantinePolicy="auto"
        onChangeQuarantinePolicy={vi.fn()}
        onRemoveItem={vi.fn()}
        onClose={vi.fn()}
        onCompleted={vi.fn()}
      />,
    );

    // Close modal while first preview is in-flight, then resolve stale preview -> must be ignored
    rerender(
      <BatchCleanModal
        open={false}
        volume="C:"
        items={SAMPLE_ITEMS}
        quarantinePolicy="auto"
        onChangeQuarantinePolicy={vi.fn()}
        onRemoveItem={vi.fn()}
        onClose={vi.fn()}
        onCompleted={vi.fn()}
      />,
    );
    resolveSlowPreview({ ...readyPlan, total_immediate_reclaim_bytes: 999 * GIB });
    await new Promise((r) => setTimeout(r, 15));

    // Reopen -> loads fresh plan and executes; parent clears items to [] upon completion
    rerender(
      <BatchCleanModal
        open={true}
        volume="C:"
        items={SAMPLE_ITEMS}
        quarantinePolicy="auto"
        onChangeQuarantinePolicy={vi.fn()}
        onRemoveItem={vi.fn()}
        onClose={vi.fn()}
        onCompleted={() => {
          rerender(
            <BatchCleanModal
              open={true}
              volume="C:"
              items={[]}
              quarantinePolicy="auto"
              onChangeQuarantinePolicy={vi.fn()}
              onRemoveItem={vi.fn()}
              onClose={vi.fn()}
              onCompleted={vi.fn()}
            />,
          );
        }}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("btn-batch-confirm")).toBeEnabled();
    });
    await user.click(screen.getByTestId("btn-batch-confirm"));

    await waitFor(() => {
      expect(screen.getByTestId("batch-exec-result")).toBeInTheDocument();
    });
    expect(screen.getByRole("heading", { level: 2 })).toHaveTextContent(
      "批量清理执行结果（共处理 2 项）",
    );
  });

  it("projects mode switches, quarantine policy changes, and item removal in 0ms with a single preview IPC call", async () => {
    const user = userEvent.setup();
    const previewBatchMock = vi.fn().mockResolvedValue({
      volume: "C:",
      clean_mode: "quarantine",
      quarantine_policy: "auto",
      effective_location_mode: "mixed",
      quarantine_root: "D:\\.DiskPulseQuarantine",
      retention_days: 7,
      total_items: 2,
      ready_count: 2,
      blocked_count: 0,
      total_size_bytes: 17 * GIB,
      total_immediate_reclaim_bytes: 11 * GIB,
      total_staged_pending_bytes: 6 * GIB,
      volume_snapshot: {
        source_volume: "C:",
        same_drive_root: "C:\\ProgramData\\DiskPulse\\Quarantine",
        free_space_margin_percent: 10,
        cross_drive_candidates: [
          {
            drive: "D:",
            quarantine_root: "D:\\.DiskPulseQuarantine",
            // Enough for 11 GiB * 1.1 = 12.1 GiB, NOT enough for 11 + 6 * 1.1 = 17.6 GiB
            available_bytes: 14 * GIB,
          },
        ],
      },
      items: [
        {
          path_hash: SAMPLE_ITEMS[0]!.path_hash,
          full_path: SAMPLE_ITEMS[0]!.full_path,
          identity: SAMPLE_ITEMS[0]!.identity!,
          status: "ready",
          size_bytes: 11 * GIB,
          immediate_reclaim_bytes: 11 * GIB,
          staged_pending_bytes: 0,
          location_mode: "cross_drive",
          staged_destination: "D:\\.DiskPulseQuarantine",
          reason: null,
          locking_processes: [],
        },
        {
          path_hash: SAMPLE_ITEMS[1]!.path_hash,
          full_path: SAMPLE_ITEMS[1]!.full_path,
          identity: SAMPLE_ITEMS[1]!.identity!,
          status: "ready",
          size_bytes: 6 * GIB,
          immediate_reclaim_bytes: 0,
          staged_pending_bytes: 6 * GIB,
          location_mode: "same_drive",
          staged_destination: "C:\\ProgramData\\DiskPulse\\Quarantine",
          reason: null,
          locking_processes: [],
        },
      ],
    } satisfies BatchSafeCleanPlanDto);

    setDesktopBridgeForTests({
      previewBatchSafeClean: previewBatchMock,
      executeBatchSafeClean: vi.fn(),
    } as unknown as DesktopBridge);

    let currentPolicy: "auto" | "force_cross_drive" | "force_same_drive" = "auto";
    let currentItems = [...SAMPLE_ITEMS];
    const { rerender } = render(
      <BatchCleanModal
        open={true}
        volume="C:"
        items={currentItems}
        cleanMode="quarantine"
        onChangeCleanMode={(next) => {
          rerender(
            <BatchCleanModal
              open={true}
              volume="C:"
              items={currentItems}
              cleanMode={next}
              onChangeCleanMode={vi.fn()}
              quarantinePolicy={currentPolicy}
              onChangeQuarantinePolicy={vi.fn()}
              onRemoveItem={vi.fn()}
              onClose={vi.fn()}
              onCompleted={vi.fn()}
            />,
          );
        }}
        quarantinePolicy={currentPolicy}
        onChangeQuarantinePolicy={vi.fn()}
        onRemoveItem={vi.fn()}
        onClose={vi.fn()}
        onCompleted={vi.fn()}
      />,
    );

    // 1. Initial quarantine + auto: 11 GB cross-drive immediate + 6 GB same-drive staged
    await waitFor(() => {
      expect(screen.getByTestId("batch-immediate-reclaim")).toHaveTextContent(
        "11.0 GB",
      );
      expect(screen.getByTestId("batch-staged-pending")).toHaveTextContent(
        "6.0 GB",
      );
    });
    expect(previewBatchMock).toHaveBeenCalledTimes(1);

    // 2. Switch to force_cross_drive -> 2nd item overflows 14 GB D: budget and becomes blocked (0 IPC!)
    currentPolicy = "force_cross_drive";
    rerender(
      <BatchCleanModal
        open={true}
        volume="C:"
        items={currentItems}
        cleanMode="quarantine"
        onChangeCleanMode={vi.fn()}
        quarantinePolicy={currentPolicy}
        onChangeQuarantinePolicy={vi.fn()}
        onRemoveItem={vi.fn()}
        onClose={vi.fn()}
        onCompleted={vi.fn()}
      />,
    );
    expect(screen.getByTestId("batch-immediate-reclaim")).toHaveTextContent(
      "11.0 GB",
    );
    expect(screen.getByTestId("batch-staged-pending")).toHaveTextContent("0 B");
    expect(screen.getByTestId("btn-batch-confirm")).toHaveTextContent(
      "确认批量隔离（1 项就绪）",
    );
    expect(previewBatchMock).toHaveBeenCalledTimes(1);

    // 3. Switch to direct_delete -> previously cross-drive-blocked 2nd item immediately unblocks (0 IPC!)
    rerender(
      <BatchCleanModal
        open={true}
        volume="C:"
        items={currentItems}
        cleanMode="direct_delete"
        onChangeCleanMode={vi.fn()}
        quarantinePolicy={currentPolicy}
        onChangeQuarantinePolicy={vi.fn()}
        onRemoveItem={vi.fn()}
        onClose={vi.fn()}
        onCompleted={vi.fn()}
      />,
    );
    expect(screen.getByTestId("batch-immediate-reclaim")).toHaveTextContent(
      "17.0 GB",
    );
    expect(screen.getByTestId("btn-batch-confirm")).toHaveTextContent(
      "永久清理 2 项 · 17.0 GB（不可恢复）",
    );
    expect(previewBatchMock).toHaveBeenCalledTimes(1);

    // 4. Remove 1st item -> immediately recomputes to 6.0 GB with 0 extra IPC calls!
    currentItems = [SAMPLE_ITEMS[1]!];
    rerender(
      <BatchCleanModal
        open={true}
        volume="C:"
        items={currentItems}
        cleanMode="direct_delete"
        onChangeCleanMode={vi.fn()}
        quarantinePolicy={currentPolicy}
        onChangeQuarantinePolicy={vi.fn()}
        onRemoveItem={vi.fn()}
        onClose={vi.fn()}
        onCompleted={vi.fn()}
      />,
    );
    expect(screen.getByTestId("batch-immediate-reclaim")).toHaveTextContent(
      "6.0 GB",
    );
    expect(screen.getByTestId("btn-batch-confirm")).toHaveTextContent(
      "永久清理 1 项 · 6.0 GB（不可恢复）",
    );
    expect(previewBatchMock).toHaveBeenCalledTimes(1);

    // 5. Explicit "重新预检" button triggers fresh backend IPC
    await user.click(screen.getByRole("button", { name: "重新预检" }));
    await waitFor(() => {
      expect(previewBatchMock).toHaveBeenCalledTimes(2);
    });
  });

  it("isolates session mode switches from global defaults and offers single-step irreversible CTA with quarantine escape hatch", async () => {
    const user = userEvent.setup();
    const promoteCleanMode = vi.fn();
    const promotePolicy = vi.fn();
    const onClose = vi.fn();
    const executeBatchMock = vi.fn();

    setDesktopBridgeForTests({
      previewBatchSafeClean: vi.fn().mockResolvedValue({
        volume: "C:",
        clean_mode: "quarantine",
        quarantine_policy: "auto",
        effective_location_mode: "cross_drive",
        quarantine_root: "D:\\.DiskPulseQuarantine",
        retention_days: 7,
        total_items: 2,
        ready_count: 2,
        blocked_count: 0,
        total_size_bytes: 11 * GIB,
        total_immediate_reclaim_bytes: 11 * GIB,
        total_staged_pending_bytes: 0,
        requires_elevation: false,
        volume_snapshot: {
          source_volume: "C:",
          same_drive_root: "C:\\ProgramData\\DiskPulse\\Quarantine",
          free_space_margin_percent: 10,
          cross_drive_candidates: [
            {
              drive: "D:",
              quarantine_root: "D:\\.DiskPulseQuarantine",
              available_bytes: 100 * GIB,
            },
          ],
        },
        items: [
          {
            path_hash: SAMPLE_ITEMS[0]!.path_hash,
            full_path: SAMPLE_ITEMS[0]!.full_path,
            identity: SAMPLE_ITEMS[0]!.identity!,
            size_bytes: 5 * GIB,
            status: "ready",
            immediate_reclaim_bytes: 5 * GIB,
            staged_pending_bytes: 0,
            location_mode: "cross_drive",
            staged_destination: "D:\\.DiskPulseQuarantine",
            reason: null,
          },
          {
            path_hash: SAMPLE_ITEMS[1]!.path_hash,
            full_path: SAMPLE_ITEMS[1]!.full_path,
            identity: SAMPLE_ITEMS[1]!.identity!,
            size_bytes: 6 * GIB,
            status: "ready",
            immediate_reclaim_bytes: 6 * GIB,
            staged_pending_bytes: 0,
            location_mode: "cross_drive",
            staged_destination: "D:\\.DiskPulseQuarantine",
            reason: null,
          },
        ],
      }),
      executeBatchSafeClean: executeBatchMock,
    } as unknown as DesktopBridge);

    render(
      <BatchCleanModal
        open={true}
        volume="C:"
        items={SAMPLE_ITEMS}
        cleanMode="quarantine"
        onPromoteCleanModeDefault={promoteCleanMode}
        quarantinePolicy="auto"
        onPromoteQuarantinePolicyDefault={promotePolicy}
        onRemoveItem={vi.fn()}
        onClose={onClose}
        onCompleted={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByTestId("btn-batch-confirm")).toBeEnabled();
    });

    // Switch quarantine policy locally -> must NOT silently persist global default
    await user.selectOptions(
      screen.getByTestId("batch-select-policy"),
      "force_same_drive",
    );
    expect(promotePolicy).not.toHaveBeenCalled();
    expect(
      screen.getByTestId("batch-quarantine-policy-scope-hint"),
    ).toHaveTextContent("当前切换仅本次生效");
    await user.click(
      screen.getByTestId("btn-promote-quarantine-policy-default"),
    );
    expect(promotePolicy).toHaveBeenCalledWith("force_same_drive");

    // Switch clean mode locally to direct_delete -> must NOT silently persist global default
    await user.click(screen.getByTestId("batch-mode-direct"));
    expect(promoteCleanMode).not.toHaveBeenCalled();
    expect(
      screen.getByTestId("batch-clean-mode-scope-hint"),
    ).toHaveTextContent("当前切换仅本次生效");
    await user.click(screen.getByTestId("btn-promote-clean-mode-default"));
    expect(promoteCleanMode).toHaveBeenCalledWith("direct_delete");

    // Direct delete footer immediately exposes irreversible scope + 7-day quarantine escape hatch
    const directFooter = screen.getByTestId("batch-direct-delete-footer");
    expect(directFooter).toHaveTextContent("永久清理 2 项 · 11.0 GB（不可恢复）");
    expect(executeBatchMock).not.toHaveBeenCalled();

    // One-click switch back safely to 7-day quarantine without executing
    await user.click(screen.getByTestId("btn-batch-switch-to-quarantine"));
    expect(screen.getByTestId("batch-mode-quarantine")).toHaveAttribute(
      "aria-checked",
      "true",
    );
    expect(executeBatchMock).not.toHaveBeenCalled();

    // Escape cleanly closes modal when not executing
    await user.keyboard("{Escape}");
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});
