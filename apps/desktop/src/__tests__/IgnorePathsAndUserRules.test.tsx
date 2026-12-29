import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { UserRulesPanel } from "../components/UserRulesPanel";
import { setDesktopBridgeForTests, type DesktopBridge } from "../services/bridge";
import { createPreviewBridge } from "../services/previewBridge";
import type {
  DataDirOpenTarget,
  UserRuleListDto,
  UserRuleMutationResultDto,
} from "../types/ipc";

afterEach(() => {
  setDesktopBridgeForTests(null);
});

describe("E2.4 UserRulesPanel CRUD & openDataDir", () => {
  it("lists rules, isolates parse warnings, toggles YAML, deletes with confirmation, and opens dirs", async () => {
    const user = userEvent.setup();
    const openedTargets: DataDirOpenTarget[] = [];
    const onRuleDeleted = vi.fn();

    let currentRules: UserRuleListDto = {
      rules_dir: "C:\\DiskPulse\\data\\rules",
      data_dir: "C:\\DiskPulse\\data",
      builtin_rule_count: 140,
      user_rule_count: 2,
      items: [
        {
          rule_id: "user-ai-synth",
          name: "Custom Synth 渲染缓存",
          category: "entertainment",
          risk_level: "safe",
          paths: ["%LOCALAPPDATA%\\CustomSynth\\Cache"],
          explain_summary: "音视频临时缓存",
          explain_impact: "清理后自动重建",
          file_name: "user-ai-synth.yaml",
          file_path: "C:\\DiskPulse\\data\\rules\\user-ai-synth.yaml",
          is_multi_rule_file: false,
          raw_yaml: "id: user-ai-synth\ncategory: entertainment\n",
        },
        {
          rule_id: "user-pack-alpha",
          name: "Alpha 模型缓存",
          category: "ai",
          risk_level: "migrate",
          paths: ["%USERPROFILE%\\.alpha\\models"],
          explain_summary: "自定义本地模型目录",
          explain_impact: "建议搬家至非系统盘",
          file_name: "pack.yaml",
          file_path: "C:\\DiskPulse\\data\\rules\\pack.yaml",
          is_multi_rule_file: true,
          raw_yaml: "id: user-pack-alpha\ncategory: ai\n",
        },
      ],
      parse_warnings: ["个人规则文件 'broken.yaml' 解析或校验失败（已跳过展示）"],
    };

    const mockBridge = {
      listUserRules: vi.fn(async () => ({
        ...currentRules,
        items: currentRules.items.map((x) => ({ ...x })),
      })),
      deleteUserRule: vi.fn(
        async (ruleId: string): Promise<UserRuleMutationResultDto> => {
          currentRules = {
            ...currentRules,
            user_rule_count: currentRules.items.length - 1,
            items: currentRules.items.filter((x) => x.rule_id !== ruleId),
          };
          return {
            deleted_rule_id: ruleId,
            file_path: `C:\\DiskPulse\\data\\rules\\${ruleId}.yaml`,
            file_removed: true,
            remaining_rules_in_file: 0,
            builtin_rule_count: 140,
            user_rule_count: currentRules.items.length,
          };
        },
      ),
      openDataDir: vi.fn(async (target: DataDirOpenTarget) => {
        openedTargets.push(target);
      }),
    } as unknown as DesktopBridge;
    setDesktopBridgeForTests(mockBridge);

    render(<UserRulesPanel onRuleDeleted={onRuleDeleted} />);

    // Both valid rules and corrupt YAML warning render together.
    await screen.findByTestId("user-rule-card-user-ai-synth");
    expect(screen.getByTestId("user-rule-card-user-pack-alpha")).toBeInTheDocument();
    expect(screen.getByTestId("user-rules-parse-warnings")).toHaveTextContent(
      "broken.yaml",
    );

    // Open rules/ and data/ directories.
    await user.click(screen.getByTestId("btn-open-user-rules-dir"));
    await user.click(screen.getByTestId("btn-open-data-dir"));
    expect(openedTargets).toEqual(["user_rules_dir", "data_dir"]);

    // Expand raw YAML preview.
    await user.click(screen.getByTestId("btn-toggle-yaml-user-ai-synth"));
    expect(screen.getByTestId("yaml-preview-user-ai-synth")).toHaveTextContent(
      "category: entertainment",
    );

    // Two-step confirmation delete.
    await user.click(screen.getByTestId("btn-delete-user-rule-user-ai-synth"));
    await user.click(screen.getByTestId("btn-confirm-delete-rule-user-ai-synth"));

    await waitFor(() => {
      expect(onRuleDeleted).toHaveBeenCalledTimes(1);
    });
    expect(
      screen.queryByTestId("user-rule-card-user-ai-synth"),
    ).not.toBeInTheDocument();
    expect(screen.getByTestId("user-rule-card-user-pack-alpha")).toBeInTheDocument();
  });
});

describe("E2.4 App ignored path persistence, workbench deduction & restore flow", () => {
  it("ignores a workbench item, deducts reclaimable estimate, and restores via modal", async () => {
    const user = userEvent.setup();
    const preview = createPreviewBridge();
    // Pre-scan C: so HomePage renders live slimming items immediately.
    await preview.scanVolume({
      volume: "C:",
      prefer_mft: true,
      auto_save_snapshot: false,
    });
    const addSpy = vi.spyOn(preview, "addIgnoredPath" as never);
    const removeSpy = vi.spyOn(preview, "removeIgnoredPath" as never);
    setDesktopBridgeForTests(preview);

    render(<App />);

    // Wait for uv cache quick-win row on HomePage.
    const uvRow = await screen.findByText("Python uv / uvx 包缓存");
    const rowEl = uvRow.closest(".slimming-row") as HTMLElement;
    expect(rowEl).toBeTruthy();

    // Right-click -> "忽略此路径"
    fireEvent.contextMenu(rowEl, { clientX: 200, clientY: 160 });
    const menu = await screen.findByTestId("context-action-menu");
    await user.click(within(menu).getByTestId("ctx-menu-ignore-path"));

    await waitFor(() => {
      expect(addSpy).toHaveBeenCalledWith(
        "C:\\Users\\Developer\\AppData\\Local\\uv\\cache",
        null,
      );
    });

    // Item disappears from HomePage recommendations and ignored hint button appears.
    await waitFor(() => {
      expect(screen.queryByText("Python uv / uvx 包缓存")).not.toBeInTheDocument();
    });
    const ignoredBtn = await screen.findByTestId("btn-home-manage-ignored");
    expect(ignoredBtn).toHaveTextContent("已忽略 1 项");

    // Click ignored hint button -> jumps directly to SettingsPage #ignored (no nested modal, Spec 06 §5.4).
    await user.click(ignoredBtn);
    expect(
      screen.queryByTestId("rules-and-ignore-modal"),
    ).not.toBeInTheDocument();
    const ignoredSection = await screen.findByTestId("settings-section-ignored");
    const restoreBtn = within(ignoredSection).getByRole("button", {
      name: "恢复显示",
    });
    await user.click(restoreBtn);

    await waitFor(() => {
      expect(removeSpy).toHaveBeenCalledWith(
        "C:\\Users\\Developer\\AppData\\Local\\uv\\cache",
      );
    });

    // Return to HomePage and verify item is back in recommendations!
    await user.click(screen.getByRole("button", { name: /空间清理/ }));
    await screen.findByText("Python uv / uvx 包缓存");
  });

  it("R2-010: useRowActionController emits non-empty ignored list snapshot to onIgnoredListChanged under React 19 batching", async () => {
    const { renderHook, act } = await import("@testing-library/react");
    const { useRowActionController } = await import("../hooks/useRowActionController");

    const addIgnoredPath = vi.fn().mockResolvedValue({
      normalized_path: "c:\\users\\alice\\appdata\\local\\demo_cache",
      display_path: "C:\\Users\\Alice\\AppData\\Local\\demo_cache",
      volume: "C:",
      note: "keep",
      created_at_ms: 1_765_000_000_000,
    });
    const removeIgnoredPath = vi.fn().mockResolvedValue(true);
    setDesktopBridgeForTests({
      listIgnoredPaths: vi.fn().mockResolvedValue([]),
      addIgnoredPath,
      removeIgnoredPath,
      openInExplorer: vi.fn().mockResolvedValue(undefined),
    } as unknown as DesktopBridge);

    const onChanged = vi.fn();
    const { result } = renderHook(() =>
      useRowActionController({
        autoLoadPersisted: false,
        onIgnoredListChanged: onChanged,
      }),
    );

    await act(async () => {
      await result.current.handleToggleIgnorePath(
        "C:\\Users\\Alice\\AppData\\Local\\demo_cache",
        true,
        "keep",
      );
    });

    expect(onChanged).toHaveBeenCalledTimes(1);
    const snapshot = onChanged.mock.calls[0]?.[0];
    expect(snapshot).toHaveLength(1);
    expect(snapshot[0]?.normalized_path).toBe(
      "c:\\users\\alice\\appdata\\local\\demo_cache",
    );

    await act(async () => {
      await result.current.handleToggleIgnorePath(
        "C:\\Users\\Alice\\AppData\\Local\\demo_cache",
        false,
      );
    });
    expect(onChanged).toHaveBeenCalledTimes(2);
    expect(onChanged.mock.calls[1]?.[0]).toHaveLength(0);
  });
});
