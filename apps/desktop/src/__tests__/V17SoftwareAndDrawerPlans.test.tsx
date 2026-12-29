import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  extractConfigBackupPath,
  formatDestVolumeAddedUsageText,
} from "../components/ActionPlanExecutionPanel";
import { InspectorDrawer } from "../components/InspectorDrawer";
import { SoftwareUsageView } from "../components/SoftwareUsageView";
import { setDesktopBridgeForTests } from "../services/bridge";
import { createPreviewBridge } from "../services/previewBridge";
import { resolveSoftwarePlanHint } from "../services/softwarePlanHints";
import type {
  ActionDryRunPlanDto,
  ActionPlan,
  ConfigRelocationProbeReportDto,
  ImColdMediaDiscoveryReportDto,
  KnownFoldersProbeReportDto,
  MsixRelocationProbeDto,
  OneDriveCandidatesReportDto,
  PlanReceipt,
  RemediationInspectionDto,
  SoftwareAggregationResponse,
  SoftwareAttributedDataInspectionDto,
  SoftwareUsageGroupDto,
  VersionFamilyDiscoveryReportDto,
} from "../types/ipc";

const MIB = 1024 * 1024;
const GIB = 1024 * 1024 * 1024;

afterEach(() => {
  cleanup();
  setDesktopBridgeForTests(null);
  vi.restoreAllMocks();
});

describe("E5.6a SoftwareUsageView V1.7 Main-Row Recommendations & AttributedData Drilldown", () => {
  it("elevates V1.7 executable hints (OneDrive, WeChat, JetBrains, MSIX) while respecting backend adapter downgrades", async () => {
    const user = userEvent.setup();
    const baseBridge = createPreviewBridge();
    setDesktopBridgeForTests({
      ...baseBridge,
      getSoftwareIcons: vi.fn().mockResolvedValue({}),
    });

    const onedriveGroup: SoftwareUsageGroupDto = {
      software_id: "win32:onedrive",
      display_name: "Microsoft OneDrive",
      publisher: "Microsoft",
      category: "office",
      is_installed: true,
      install_kind: "win32",
      total_bytes: 15 * GIB,
      ignored_bytes: 0,
      install_bytes: 0,
      safe_bytes: 0,
      command_bytes: 0,
      migrate_bytes: 0,
      forbidden_bytes: 15 * GIB,
      unknown_bytes: 0,
      recommended_plan_hint: null,
      entry_count: 1,
      entries: [
        {
          path_hash: "od00000000000001",
          name: "OneDrive",
          full_path: "C:\\Users\\Alice\\OneDrive",
          is_dir: true,
          allocated_bytes: 15 * GIB,
          effective_bytes: 15 * GIB,
          role: "protected",
          risk_state: "forbidden",
          identity: "OneDrive 同步根",
          origin_kind: "yaml_rule",
          action_labels: [],
          is_nested_under_sibling: false,
        },
      ],
    };

    const wechatGroup: SoftwareUsageGroupDto = {
      software_id: "win32:wechat",
      display_name: "微信 (WeChat)",
      publisher: "Tencent",
      category: "social",
      is_installed: true,
      install_kind: "win32",
      total_bytes: 28 * GIB,
      ignored_bytes: 0,
      install_bytes: 0,
      safe_bytes: 0,
      command_bytes: 0,
      migrate_bytes: 28 * GIB,
      forbidden_bytes: 0,
      unknown_bytes: 0,
      recommended_plan_hint: {
        hint_kind: "manual_guide_only",
        recipe_kind: null,
        is_executable: false,
        requires_confirmation: true,
        target_bytes: 28 * GIB,
        target_entry_count: 1,
        headline: "含 1 项可迁移数据目录，建议按指引迁移至其他盘",
        action_label: "查看迁移指引",
        detail: "旧版纯指引",
      },
      entry_count: 1,
      entries: [
        {
          path_hash: "wx00000000000001",
          name: "WeChat Files",
          full_path: "C:\\Users\\Alice\\Documents\\WeChat Files",
          is_dir: true,
          allocated_bytes: 28 * GIB,
          effective_bytes: 28 * GIB,
          role: "data_migrate",
          risk_state: "migrate",
          identity: "微信聊天数据目录",
          origin_kind: "yaml_rule",
          action_labels: ["迁移指引"],
          is_nested_under_sibling: false,
        },
      ],
    };

    const lmStudioDowngraded: SoftwareUsageGroupDto = {
      software_id: "rule:lmstudio",
      display_name: "LM Studio",
      publisher: "LM Studio",
      category: "ai",
      is_installed: true,
      install_kind: "win32",
      total_bytes: 10 * GIB,
      ignored_bytes: 0,
      install_bytes: 0,
      safe_bytes: 0,
      command_bytes: 0,
      migrate_bytes: 10 * GIB,
      forbidden_bytes: 0,
      unknown_bytes: 0,
      recommended_plan_hint: {
        hint_kind: "manual_guide_only",
        recipe_kind: null,
        is_executable: false,
        requires_confirmation: true,
        target_bytes: 10 * GIB,
        target_entry_count: 1,
        headline: "检测到配置结构需人工核对，已降级为安全迁移指引",
        action_label: "查看迁移指引",
        detail: "settings.json 缺少已知 modelsDirectory 字段",
        adapter_id: "cfg:lm_studio",
      },
      entry_count: 1,
      entries: [
        {
          path_hash: "lm00000000000001",
          name: "models",
          full_path: "C:\\Users\\Alice\\.lmstudio\\models",
          is_dir: true,
          allocated_bytes: 10 * GIB,
          effective_bytes: 10 * GIB,
          role: "data_migrate",
          risk_state: "migrate",
          identity: "LM Studio 模型目录",
          origin_kind: "yaml_rule",
          action_labels: [],
          is_nested_under_sibling: false,
        },
      ],
    };

    const jetbrainsGroup: SoftwareUsageGroupDto = {
      software_id: "win32:jetbrains-idea",
      display_name: "JetBrains IntelliJ IDEA",
      publisher: "JetBrains",
      category: "dev",
      is_installed: true,
      install_kind: "win32",
      total_bytes: 9 * GIB,
      ignored_bytes: 0,
      install_bytes: 2 * GIB,
      safe_bytes: 0,
      command_bytes: 0,
      migrate_bytes: 0,
      forbidden_bytes: 0,
      unknown_bytes: 7 * GIB,
      recommended_plan_hint: {
        hint_kind: "inspect_only",
        recipe_kind: null,
        is_executable: false,
        requires_confirmation: false,
        target_bytes: 7 * GIB,
        target_entry_count: 1,
        headline: "含 1 项未细分的关联数据目录",
        action_label: "查看明细",
        detail: "未知归属目录",
      },
      entry_count: 1,
      entries: [
        {
          path_hash: "jb00000000000001",
          name: "JetBrains",
          full_path: "C:\\Users\\Alice\\AppData\\Local\\JetBrains",
          is_dir: true,
          allocated_bytes: 7 * GIB,
          effective_bytes: 7 * GIB,
          role: "attributed_data",
          risk_state: "unknown",
          identity: "JetBrains 数据目录",
          origin_kind: "installed_software",
          action_labels: [],
          is_nested_under_sibling: false,
        },
      ],
    };

    // Pure helper verifies backend downgrade is preserved (never overridden)
    expect(resolveSoftwarePlanHint(lmStudioDowngraded)?.hint_kind).toBe(
      "manual_guide_only",
    );
    expect(resolveSoftwarePlanHint(onedriveGroup)?.recipe_kind).toBe(
      "onedrive_dehydrate",
    );
    expect(resolveSoftwarePlanHint(wechatGroup)?.recipe_kind).toBe(
      "im_cold_media_archive",
    );
    expect(resolveSoftwarePlanHint(jetbrainsGroup)?.recipe_kind).toBe(
      "version_family_quarantine",
    );

    const data: SoftwareAggregationResponse = {
      volume: "C:",
      total_software_count: 4,
      aggregated_total_bytes: 62 * GIB,
      total_safe_bytes: 0,
      total_command_bytes: 0,
      total_migrate_bytes: 38 * GIB,
      unattributed_bytes: 10 * GIB,
      category_summaries: [],
      items: [onedriveGroup, wechatGroup, lmStudioDowngraded, jetbrainsGroup],
    };

    const onOpenSoftwarePlan = vi.fn();
    render(
      <SoftwareUsageView
        volume="C:"
        data={data}
        loading={false}
        selectedCategory={null}
        query=""
        includeSystem={true}
        onResetFilters={vi.fn()}
        onOpenSoftwarePlan={onOpenSoftwarePlan}
      />,
    );

    // Clicking OneDrive primary CTA launches onedrive_dehydrate plan
    const odBtn = screen.getByTestId("btn-software-primary-action-win32:onedrive");
    expect(odBtn).toHaveAttribute("data-hint-kind", "cloud_dehydrate");
    await user.click(odBtn);
    expect(onOpenSoftwarePlan).toHaveBeenCalledWith(
      expect.objectContaining({
        recipe_kind: "onedrive_dehydrate",
        software_id: "win32:onedrive",
      }),
    );

    // Clicking WeChat primary CTA launches im_cold_media_archive plan
    const wxBtn = screen.getByTestId("btn-software-primary-action-win32:wechat");
    expect(wxBtn).toHaveAttribute("data-hint-kind", "cold_media_archive");
    await user.click(wxBtn);
    expect(onOpenSoftwarePlan).toHaveBeenCalledWith(
      expect.objectContaining({
        recipe_kind: "im_cold_media_archive",
        software_id: "win32:wechat",
      }),
    );

    // Clicking JetBrains primary CTA launches version_family_quarantine plan
    const jbBtn = screen.getByTestId(
      "btn-software-primary-action-win32:jetbrains-idea",
    );
    expect(jbBtn).toHaveAttribute("data-hint-kind", "old_version_cleanup");
    await user.click(jbBtn);
    expect(onOpenSoftwarePlan).toHaveBeenCalledWith(
      expect.objectContaining({
        recipe_kind: "version_family_quarantine",
        software_id: "win32:jetbrains-idea",
      }),
    );
  });

  it("opens AttributedData drilldown panel with adapter metadata card, keeps unmatched subdirs unknown, and launches matched adapter plan", async () => {
    const user = userEvent.setup();
    const baseBridge = createPreviewBridge();

    const drilldownDto: SoftwareAttributedDataInspectionDto = {
      volume: "C:",
      scan_generation: 4,
      software_id: "win32:jetbrains-idea",
      display_name: "JetBrains IntelliJ IDEA",
      publisher: "JetBrains",
      category: "dev",
      total_attributed_bytes: 7 * GIB,
      attributed_root_count: 1,
      attributed_roots: ["C:\\Users\\Alice\\AppData\\Local\\JetBrains"],
      subdirs: [
        {
          path_hash: "sub0000000000001",
          full_path: "C:\\Users\\Alice\\AppData\\Local\\JetBrains\\IntelliJIdea2023.3",
          parent_attributed_root: "C:\\Users\\Alice\\AppData\\Local\\JetBrains",
          relative_path: "IntelliJIdea2023.3",
          name: "IntelliJIdea2023.3",
          depth_from_root: 1,
          allocated_bytes: 4 * GIB,
          logical_bytes: 4 * GIB,
          file_count: 8400,
          dir_count: 420,
          extensions_top: [
            { extension: ".jar", bytes: 2.5 * GIB, file_count: 1200, share_bps: 6250, label: "JAR 包" },
          ],
          latest_modified_ms: 1_750_000_000_000,
          last_modified_days_ago: 120,
          is_reparse_point: false,
          risk_state: "unknown",
          matched_adapter: {
            adapter_kind: "version_family",
            adapter_id: "vf:jetbrains:intellijidea",
            recipe_kind: "version_family_quarantine",
            label: "历史旧版本（可隔离）",
            detail: "已保护活跃最高版本 IntelliJIdea2024.3，旧版 2023.3 可隔离清理",
            can_launch_plan: true,
            plan_options: {
              family_id: "vf:jetbrains:intellijidea",
              paths: ["C:\\Users\\Alice\\AppData\\Local\\JetBrains\\IntelliJIdea2023.3"],
            },
          },
        },
        {
          path_hash: "sub0000000000002",
          full_path: "C:\\Users\\Alice\\AppData\\Local\\JetBrains\\CustomPlugins",
          parent_attributed_root: "C:\\Users\\Alice\\AppData\\Local\\JetBrains",
          relative_path: "CustomPlugins",
          name: "CustomPlugins",
          depth_from_root: 1,
          allocated_bytes: 1.5 * GIB,
          logical_bytes: 1.5 * GIB,
          file_count: 300,
          dir_count: 20,
          extensions_top: [
            { extension: ".dat", bytes: 1.2 * GIB, file_count: 80, share_bps: 8000, label: "数据文件" },
          ],
          latest_modified_ms: 1_764_000_000_000,
          last_modified_days_ago: 3,
          is_reparse_point: false,
          risk_state: "unknown",
          matched_adapter: null,
        },
      ],
      adapter_metadata: {
        software_id: "win32:jetbrains-idea",
        display_name: "JetBrains IntelliJ IDEA",
        capabilities: [
          {
            adapter_kind: "version_family",
            adapter_id: "vf:jetbrains:intellijidea",
            title: "多版本旧版隔离",
            recipe_kind: "version_family_quarantine",
            status: "available",
            is_executable: true,
            candidate_bytes: 4 * GIB,
            candidate_count: 1,
            reason: "发现 1 个历史大版本可安全移入隔离区",
            matched_paths: [
              "C:\\Users\\Alice\\AppData\\Local\\JetBrains\\IntelliJIdea2023.3",
            ],
          },
          {
            adapter_kind: "wof_in_place_compress",
            adapter_id: "wof:app",
            title: "WOF 原地透明压缩",
            recipe_kind: "wof_in_place_compress",
            status: "degraded",
            is_executable: false,
            candidate_bytes: 0,
            candidate_count: 0,
            reason: "需先评估 NTFS 压缩收益",
            matched_paths: [],
          },
        ],
        executable_adapter_count: 1,
        summary: "已挂载 2 项 V1.7 能力，其中 1 项可直接生成可执行计划。",
      },
      warnings: [],
    };

    const inspectSoftwareAttributedData = vi.fn().mockResolvedValue(drilldownDto);
    setDesktopBridgeForTests({
      ...baseBridge,
      getSoftwareIcons: vi.fn().mockResolvedValue({}),
      inspectSoftwareAttributedData,
    });

    const group: SoftwareUsageGroupDto = {
      software_id: "win32:jetbrains-idea",
      display_name: "JetBrains IntelliJ IDEA",
      publisher: "JetBrains",
      category: "dev",
      is_installed: true,
      install_kind: "win32",
      total_bytes: 7 * GIB,
      ignored_bytes: 0,
      install_bytes: 0,
      safe_bytes: 0,
      command_bytes: 0,
      migrate_bytes: 0,
      forbidden_bytes: 0,
      unknown_bytes: 7 * GIB,
      entry_count: 1,
      entries: [
        {
          path_hash: "jb00000000000001",
          name: "JetBrains",
          full_path: "C:\\Users\\Alice\\AppData\\Local\\JetBrains",
          is_dir: true,
          allocated_bytes: 7 * GIB,
          effective_bytes: 7 * GIB,
          role: "attributed_data",
          risk_state: "unknown",
          identity: "JetBrains 数据目录",
          origin_kind: "installed_software",
          action_labels: [],
          is_nested_under_sibling: false,
        },
      ],
    };

    const onOpenSoftwarePlan = vi.fn();
    render(
      <SoftwareUsageView
        volume="C:"
        data={{
          volume: "C:",
          total_software_count: 1,
          aggregated_total_bytes: 7 * GIB,
          total_safe_bytes: 0,
          total_command_bytes: 0,
          total_migrate_bytes: 0,
          unattributed_bytes: 10 * GIB,
          category_summaries: [],
          items: [group],
        }}
        loading={false}
        selectedCategory={null}
        query=""
        includeSystem={true}
        onResetFilters={vi.fn()}
        onOpenSoftwarePlan={onOpenSoftwarePlan}
        onInspectTarget={vi.fn()}
      />,
    );

    // Expand group -> click "下钻分析未知目录"
    await user.click(
      screen.getByTestId("software-group-row-win32:jetbrains-idea"),
    );
    await user.click(
      await screen.findByTestId("btn-software-drilldown-win32:jetbrains-idea"),
    );

    await waitFor(() => {
      expect(inspectSoftwareAttributedData).toHaveBeenCalledWith({
        volume: "C:",
        software_id: "win32:jetbrains-idea",
        max_subdirs: 20,
      });
    });

    // Adapter metadata card renders capabilities
    const metaCard = await screen.findByTestId(
      "software-adapter-metadata-win32:jetbrains-idea",
    );
    expect(metaCard).toHaveTextContent("可执行能力 1 项");
    expect(metaCard).toHaveTextContent("多版本旧版隔离");

    // Unmatched subdir strictly remains 🟣 unknown (never marked safe)
    const unmatchedRow = screen.getByTestId(
      "attributed-subdir-row-sub0000000000002",
    );
    expect(unmatchedRow).toHaveTextContent("未识别");
    expect(
      within(unmatchedRow).queryByTestId("btn-attributed-launch-sub0000000000002"),
    ).not.toBeInTheDocument();

    // Matched subdir launches corresponding V1.7 ActionPlan with exact plan_options
    await user.click(
      screen.getByTestId("btn-attributed-launch-sub0000000000001"),
    );
    expect(onOpenSoftwarePlan).toHaveBeenCalledWith(
      expect.objectContaining({
        recipe_kind: "version_family_quarantine",
        target_path:
          "C:\\Users\\Alice\\AppData\\Local\\JetBrains\\IntelliJIdea2023.3",
        options: expect.objectContaining({
          family_id: "vf:jetbrains:intellijidea",
        }),
      }),
    );
  });
});

describe("E5.6a InspectorDrawer V1.7 6 ActionPlans, KFM/Pinned/Conflict Prompts & Strongly-Attributed Receipts", () => {
  it("supports OneDrive dehydration controls (age/pinned), confirm_unpin_onedrive_files, and pending_async_bytes receipt", async () => {
    const user = userEvent.setup();
    const baseBridge = createPreviewBridge();

    const odProbe: OneDriveCandidatesReportDto = {
      volume: "C:",
      scan_generation: 2,
      now_unix_ms: 1_765_000_000_000,
      min_file_bytes: MIB,
      min_age_days: 14,
      include_pinned: false,
      sync_roots: [],
      active_roots_on_volume: 1,
      folder_groups: [],
      total_candidate_files: 42,
      total_candidate_bytes: 6 * GIB,
      default_selected_files: 30,
      default_selected_bytes: 5 * GIB,
      pinned_files: 5,
      pinned_bytes: 2 * GIB,
      skipped_ignored_files: 0,
      skipped_below_min_bytes: 0,
      skipped_cloud_placeholder: 100,
      skipped_risky_extension: 2,
      skipped_encrypted_or_system: 0,
      skipped_reparse_surrogate: 0,
      skipped_not_in_active_sync_root: 0,
      skipped_hardlink_duplicate: 0,
      warnings: [],
    };

    const previewSoftwarePlan = vi.fn().mockImplementation(async (req): Promise<ActionPlan> => {
      const includePinned = Boolean(req.options?.include_pinned);
      return {
        plan_id: `plan-od-${includePinned ? "pinned" : "default"}`,
        recipe_kind: "onedrive_dehydrate",
        volume: "C:",
        scan_generation: 2,
        title: "OneDrive 官方脱水计划",
        created_at_ms: 1_765_000_000_000,
        expires_at_ms: 1_765_000_900_000,
        requires_elevation: false,
        reversibility: "reversible",
        interrupted_entities: [],
        warnings: [],
        confirmations: includePinned
          ? [
              {
                key: "confirm_unpin_onedrive_files",
                label: "确认取消固定“始终保留在此设备上”的文件并释放本地空间",
                required_by_step_ids: ["od-group-0"],
              },
            ]
          : [],
        estimated_reclaim: {
          min_bytes: 5 * GIB,
          max_bytes: 7 * GIB,
          confidence: "high",
          basis: "onedrive_hydrated_bytes",
        },
        steps: [
          {
            step_id: "od-group-0",
            label: "脱水 OneDrive\\Documents（35 文件）",
            kind: "dehydrate_cloud_files",
            required: false,
            default_enabled: true,
            critical: false,
            depends_on: [],
            reversible: true,
            requires_elevation: false,
            confirmation_key: includePinned ? "confirm_unpin_onedrive_files" : null,
            params_preview: { target_path: "C:\\Users\\Alice\\OneDrive\\Documents" },
          },
          {
            step_id: "settle-and-audit",
            label: "结算空间变化并写入审计日志",
            kind: "settle_and_audit",
            required: true,
            default_enabled: true,
            critical: false,
            depends_on: [],
            reversible: true,
            requires_elevation: false,
            params_preview: {},
          },
        ],
        plan_fingerprint: "sha256-od",
      };
    });

    const odReceipt: PlanReceipt = {
      plan_id: "plan-od-pinned",
      recipe_kind: "onedrive_dehydrate",
      overall_status: "succeeded",
      steps: [
        {
          step_id: "od-group-0",
          status: "succeeded",
          summary: "已同步脱水 3.0 GB，另有 2.0 GB 标记仅联机等待后台释放",
        },
      ],
      space_delta: {
        target_physical_delta: {
          bytes: -3 * GIB,
          source: "target_physical_probe",
          confidence: "high",
        },
        source_volume_free_delta: {
          bytes: 3 * GIB,
          source: "volume_free_space",
          confidence: "low",
        },
        dest_volume_free_delta: null,
        cross_volume_moved_bytes: 0,
        same_volume_staged_bytes: 0,
        pending_async_bytes: 2 * GIB,
        internal_reclaimed_bytes: null,
      },
    };

    const executeSoftwarePlan = vi.fn().mockResolvedValue(odReceipt);
    setDesktopBridgeForTests({
      ...baseBridge,
      discoverOneDriveDehydrateCandidates: vi.fn().mockResolvedValue(odProbe),
      previewSoftwarePlan,
      executeSoftwarePlan,
    });

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          full_path: "",
          display_name: "OneDrive 官方脱水计划",
          plan_launch: {
            recipe_kind: "onedrive_dehydrate",
            volume: "C:",
          },
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    await screen.findByTestId("plan-onedrive-probe-card");
    expect(screen.getByTestId("plan-onedrive-pinned-notice")).toHaveTextContent(
      "已默认保护 5 个",
    );

    // Toggle include_pinned -> re-previews and requires confirm_unpin_onedrive_files
    await user.click(screen.getByTestId("chk-plan-onedrive-include-pinned"));
    await screen.findByTestId("drawer-plan-confirm-confirm_unpin_onedrive_files");
    expect(screen.getByTestId("btn-drawer-plan-execute")).toBeDisabled();

    await user.click(
      screen.getByTestId("drawer-plan-confirm-confirm_unpin_onedrive_files"),
    );
    await user.click(screen.getByTestId("btn-drawer-plan-execute"));

    // Receipt strictly separates immediate physical delta vs pending_async_bytes
    await screen.findByTestId("drawer-plan-receipt");
    expect(screen.getByTestId("drawer-receipt-target-delta")).toHaveTextContent(
      "减少 3.0 GB",
    );
    expect(screen.getByTestId("drawer-receipt-pending-async")).toHaveTextContent(
      "2.0 GB",
    );
    expect(screen.getByTestId("drawer-plan-receipt")).toHaveTextContent(
      "待异步脱水",
    );
  });

  it("blocks KFM-managed Known Folder with mutual-exclusion card and switches seamlessly to OneDrive dehydration", async () => {
    const user = userEvent.setup();
    const baseBridge = createPreviewBridge();
    const previewSoftwarePlan = vi.fn();

    const kfProbe: KnownFoldersProbeReportDto = {
      system_drive: "C:",
      folders: [
        {
          folder_id: "documents",
          adapter_id: "kf:documents",
          display_name: "文档 (Documents)",
          current_path: "C:\\Users\\Alice\\OneDrive\\Documents",
          current_volume: "C:",
          is_on_system_drive: true,
          exists_on_disk: true,
          capabilities: {
            raw_bits: 1,
            redirectable: true,
            deny_policy_redirected: false,
            deny_policy: false,
            deny_permissions: false,
            deny_other: false,
          },
          managed_by_onedrive: true,
          can_redirect: false,
          block_code: "known_folder_managed_by_onedrive",
          block_reason:
            "该文件夹正由 OneDrive 备份托管：请优先使用 OneDrive 官方脱水，或先在 OneDrive 设置中停止同步备份后再迁移。",
          requires_app_compat_confirmation: true,
          is_top_recommended: false,
          nested_known_subfolders: [],
          scanned_allocated_bytes: 5 * GIB,
          scanned_file_count: 400,
        },
      ],
      onedrive_kfm_blocked_count: 1,
      policy_denied_count: 0,
      redirectable_count: 0,
    };

    setDesktopBridgeForTests({
      ...baseBridge,
      probeKnownFolders: vi.fn().mockResolvedValue(kfProbe),
      previewSoftwarePlan,
    });

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          full_path: "",
          display_name: "已知文件夹原生迁移",
          plan_launch: {
            recipe_kind: "known_folder_redirect",
            volume: "C:",
            options: { folder_id: "documents" },
          },
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    const kfmCard = await screen.findByTestId("plan-known-folder-kfm-blocked");
    expect(kfmCard).toHaveTextContent("OneDrive KFM 互斥阻断");
    // Must NEVER call previewSoftwarePlan when KFM blocks the folder
    expect(previewSoftwarePlan).not.toHaveBeenCalled();
    expect(screen.getByTestId("btn-drawer-plan-execute")).toBeDisabled();

    // Clicking switch button jumps drawer directly into OneDrive official dehydration plan
    await user.click(screen.getByTestId("btn-kfm-switch-onedrive-dehydrate"));
    await screen.findByTestId("plan-onedrive-probe-card");
  });

  it("renders ConfigAwareRelocate conflict prompts, config_backup_path receipt, and strict cross-volume attribution", async () => {
    const user = userEvent.setup();
    const baseBridge = createPreviewBridge();

    const cfgProbe: ConfigRelocationProbeReportDto = {
      system_drive: "C:",
      available_target_drives: [],
      selected_target_drive: "D:",
      adapters: [
        {
          adapter: "npm",
          adapter_id: "cfg:npm",
          display_name: "npm 全局缓存",
          rule_id: "dev-npm-cache",
          default_subdir: "DevCaches\\npm-cache",
          mechanism: "env_and_config_file",
          availability: "ready",
          manual_guide: "npm config set cache D:\\DevCaches\\npm-cache",
          primary_env_var: "NPM_CONFIG_CACHE",
          current_env_value: null,
          config_file_path: "C:\\Users\\Alice\\.npmrc",
          config_file_exists: true,
          current_config_value: "C:\\LegacyNpm",
          detected_source_dir: "C:\\Users\\Alice\\AppData\\Local\\npm-cache",
          source_exists: true,
          effective_current_path: "C:\\LegacyNpm",
          suggested_target_path: "D:\\DevCaches\\npm-cache",
          is_on_system_drive: true,
          default_migration_mode: "move_to_target",
          running_processes: [],
          conflicts: [
            {
              kind: "config_overrides_env",
              source_label: ".npmrc (cache=)",
              current_value: "C:\\LegacyNpm",
              auto_resolvable: true,
              message: ".npmrc 中的 cache= 优先级高于 NPM_CONFIG_CACHE",
            },
          ],
          advisories: [],
          has_hub_symlinks: false,
          hub_symlink_count: 0,
          is_tool_installed: true,
        },
      ],
      ready_count: 1,
      downgraded_count: 0,
      conflict_count: 1,
    };

    const cfgPlan: ActionPlan = {
      plan_id: "plan-cfg-npm-1",
      recipe_kind: "config_aware_relocate",
      volume: "C:",
      scan_generation: 3,
      title: "配置感知迁移 · npm 全局缓存",
      created_at_ms: 1_765_000_000_000,
      expires_at_ms: 1_765_000_900_000,
      requires_elevation: false,
      reversibility: "reversible",
      interrupted_entities: [],
      warnings: [],
      confirmations: [],
      estimated_reclaim: null,
      steps: [
        {
          step_id: "cfg-patch",
          label: "备份并更新 .npmrc 与 NPM_CONFIG_CACHE",
          kind: "patch_tool_config",
          required: true,
          default_enabled: true,
          critical: true,
          depends_on: [],
          reversible: true,
          requires_elevation: false,
          params_preview: { config_file: "C:\\Users\\Alice\\.npmrc" },
        },
        {
          step_id: "settle-and-audit",
          label: "结算空间变化并写入审计日志",
          kind: "settle_and_audit",
          required: true,
          default_enabled: true,
          critical: false,
          depends_on: [],
          reversible: true,
          requires_elevation: false,
          params_preview: {},
        },
      ],
      plan_fingerprint: "sha256-cfg",
    };

    const cfgReceipt: PlanReceipt = {
      plan_id: "plan-cfg-npm-1",
      recipe_kind: "config_aware_relocate",
      overall_status: "succeeded",
      steps: [
        {
          step_id: "cfg-patch",
          status: "succeeded",
          summary: "已完成配置备份与跨盘迁移",
          detail:
            "record_id=reloc-1 config_backup=config_backups/reloc-1/ env_vars=NPM_CONFIG_CACHE",
        },
      ],
      space_delta: {
        target_physical_delta: {
          bytes: -4 * GIB,
          source: "target_physical_probe",
          confidence: "high",
        },
        source_volume_free_delta: {
          bytes: 4 * GIB,
          source: "volume_free_space",
          confidence: "low",
        },
        dest_volume_free_delta: {
          bytes: -4 * GIB,
          source: "volume_free_space",
          confidence: "low",
        },
        cross_volume_moved_bytes: 4 * GIB,
        same_volume_staged_bytes: 0,
        pending_async_bytes: 0,
      },
    };

    expect(extractConfigBackupPath(cfgReceipt, cfgPlan)).toBe(
      "config_backups/reloc-1/",
    );
    expect(
      formatDestVolumeAddedUsageText({
        bytes: -4 * GIB,
        source: "volume_free_space",
        confidence: "low",
      }),
    ).toBe("新增占用 4.0 GB");

    setDesktopBridgeForTests({
      ...baseBridge,
      probeConfigRelocations: vi.fn().mockResolvedValue(cfgProbe),
      previewSoftwarePlan: vi.fn().mockResolvedValue(cfgPlan),
      executeSoftwarePlan: vi.fn().mockResolvedValue(cfgReceipt),
    });

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          full_path: "",
          display_name: "npm 配置感知迁移",
          plan_launch: {
            recipe_kind: "config_aware_relocate",
            volume: "C:",
            options: { adapter_id: "cfg:npm" },
          },
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    const conflictCard = await screen.findByTestId("plan-config-conflicts-card");
    expect(conflictCard).toHaveTextContent(".npmrc (cache=)");
    expect(conflictCard).toHaveTextContent("优先级高于 NPM_CONFIG_CACHE");

    await user.click(screen.getByTestId("btn-drawer-plan-execute"));
    await screen.findByTestId("drawer-plan-receipt");

    expect(
      screen.getByTestId("drawer-receipt-cross-volume-moved"),
    ).toHaveTextContent("4.0 GB");
    expect(screen.getByTestId("drawer-plan-receipt")).toHaveTextContent(
      "本盘实释（跨盘转移）",
    );
    expect(screen.getByTestId("drawer-plan-receipt")).toHaveTextContent(
      "绝非全机净释放",
    );
    expect(
      screen.getByTestId("drawer-receipt-dest-volume-delta"),
    ).toHaveTextContent("新增占用 4.0 GB");
    expect(
      screen.getByTestId("drawer-receipt-config-backup"),
    ).toHaveTextContent("config_backups/reloc-1/");
  });

  it("supports IM cold media category/month selection, VersionFamily active-version protection, and MSIX dual-gate (Gate B -> Gate A)", async () => {
    const user = userEvent.setup();
    const baseBridge = createPreviewBridge();

    // 1. IM Cold Media
    const imProbe: ImColdMediaDiscoveryReportDto = {
      min_age_days: 90,
      min_file_bytes: MIB,
      categories: ["video", "file"],
      age_preset_days: [30, 60, 90, 180, 365],
      available_target_drives: [
        {
          volume: "D:",
          label: "Data",
          free_bytes: 200 * GIB,
          total_capacity: 500 * GIB,
          is_ntfs: true,
        },
      ],
      selected_target_drive: "D:",
      total_accounts: 1,
      total_candidate_files: 64,
      total_logical_bytes: 5 * GIB,
      total_physical_bytes: 5 * GIB,
      transparency_notice: "归档后可在资源管理器查看或一键恢复",
      accounts: [
        {
          app_kind: "wechat_v3",
          app_display_name: "微信 3.x",
          account_label: "wxid_demo",
          account_hash8: "a1b2c3d4",
          source_root: "C:\\Users\\Alice\\Documents\\WeChat Files\\wxid_demo",
          source_volume: "C:",
          min_age_days: 90,
          min_file_bytes: MIB,
          total_candidate_files: 64,
          total_logical_bytes: 5 * GIB,
          total_physical_bytes: 5 * GIB,
          skipped_forbidden_count: 4,
          skipped_reparse_count: 0,
          skipped_too_recent_count: 10,
          skipped_too_small_count: 20,
          skipped_category_count: 5,
          month_buckets: [
            {
              month_ym: "2025-10",
              media_category: "video",
              file_count: 30,
              total_logical_bytes: 3 * GIB,
              total_physical_bytes: 3 * GIB,
            },
            {
              month_ym: "2025-11",
              media_category: "file",
              file_count: 34,
              total_logical_bytes: 2 * GIB,
              total_physical_bytes: 2 * GIB,
            },
          ],
          sample_files: [],
          files_truncated: false,
          running_processes: [],
          warnings: [],
        },
      ],
      warnings: [],
    };

    const previewSoftwarePlan = vi.fn().mockResolvedValue({
      plan_id: "plan-im-1",
      recipe_kind: "im_cold_media_archive",
      volume: "C:",
      scan_generation: 1,
      title: "微信冷媒体跨盘归档计划",
      created_at_ms: 1_765_000_000_000,
      expires_at_ms: 1_765_000_900_000,
      requires_elevation: false,
      reversibility: "reversible",
      interrupted_entities: [],
      warnings: [],
      confirmations: [
        {
          key: "confirm_im_cold_archive",
          label: "确认归档所选冷媒体至 D:（未恢复前聊天窗口无法直接播放）",
          required_by_step_ids: ["im-archive-0"],
        },
      ],
      estimated_reclaim: null,
      steps: [
        {
          step_id: "im-archive-0",
          label: "归档微信冷媒体（2025-10）",
          kind: "archive_cold_media",
          required: true,
          default_enabled: true,
          critical: true,
          depends_on: [],
          reversible: true,
          requires_elevation: false,
          confirmation_key: "confirm_im_cold_archive",
          params_preview: { archive_root: "D:\\DiskPulseArchive\\wechat_v3\\batch-1" },
        },
      ],
      plan_fingerprint: "sha256-im",
    } satisfies ActionPlan);

    setDesktopBridgeForTests({
      ...baseBridge,
      discoverImColdMedia: vi.fn().mockResolvedValue(imProbe),
      previewSoftwarePlan,
    });

    const { rerender } = render(
      <InspectorDrawer
        target={{
          volume: "C:",
          full_path: "",
          display_name: "微信冷媒体归档",
          plan_launch: {
            recipe_kind: "im_cold_media_archive",
            volume: "C:",
          },
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    await screen.findByTestId("plan-im-probe-card");
    expect(screen.getByTestId("plan-im-probe-card")).toHaveTextContent(
      "聊天数据库绝对禁区",
    );
    await user.click(screen.getByTestId("chk-plan-im-cat-image"));
    await user.click(screen.getByTestId("chk-plan-im-month-2025-10"));
    await user.click(screen.getByTestId("btn-plan-im-repreview"));

    await waitFor(() => {
      expect(previewSoftwarePlan).toHaveBeenCalledWith(
        expect.objectContaining({
          recipe_kind: "im_cold_media_archive",
          options: expect.objectContaining({
            categories: ["video", "file", "image"],
            months: ["2025-10"],
          }),
        }),
      );
    });

    // 2. VersionFamily active protection card
    const vfProbe: VersionFamilyDiscoveryReportDto = {
      volume: "C:",
      scan_generation: 2,
      now_unix_ms: 1_765_000_000_000,
      families: [
        {
          family_id: "vf:jetbrains:idea",
          family_kind: "jetbrains",
          family_kind_label: "JetBrains 历史大版本",
          display_name: "IntelliJ IDEA",
          product_key: "intellijidea",
          container_paths: ["C:\\Users\\Alice\\AppData\\Local\\JetBrains"],
          confidence: "high",
          total_version_count: 2,
          protected_version_count: 1,
          reclaimable_version_count: 1,
          total_allocated_bytes: 8 * GIB,
          reclaimable_allocated_bytes: 4 * GIB,
          default_selected_allocated_bytes: 4 * GIB,
          requires_elevation: false,
          members: [
            {
              path_hash: "vf1",
              path: "C:\\Users\\Alice\\AppData\\Local\\JetBrains\\IntelliJIdea2024.3",
              dir_name: "IntelliJIdea2024.3",
              version_label: "2024.3",
              allocated_bytes: 4 * GIB,
              logical_bytes: 4 * GIB,
              file_count: 1000,
              dir_count: 50,
              latest_modified_ms: 1_765_000_000_000,
              disposition: "protected_active",
              protection_signals: ["highest_version"],
              protection_reasons: ["当前最高语义版本"],
              default_selected: false,
              quarantine_only: true,
              requires_elevation: false,
              is_ignored: false,
            },
          ],
          warnings: [],
        },
      ],
      total_reclaimable_bytes: 4 * GIB,
      default_selected_bytes: 4 * GIB,
      skipped_single_version_families: 0,
      skipped_below_min_bytes_count: 0,
      skipped_protected_families: 0,
      skipped_ignored_count: 0,
      warnings: [],
    };

    setDesktopBridgeForTests({
      ...baseBridge,
      discoverVersionFamilies: vi.fn().mockResolvedValue(vfProbe),
      previewSoftwarePlan: vi.fn().mockResolvedValue({
        plan_id: "plan-vf-1",
        recipe_kind: "version_family_quarantine",
        volume: "C:",
        scan_generation: 2,
        title: "旧版本隔离清理计划",
        created_at_ms: 1_765_000_000_000,
        expires_at_ms: 1_765_000_900_000,
        requires_elevation: false,
        reversibility: "reversible",
        interrupted_entities: [],
        warnings: [],
        confirmations: [],
        steps: [
          {
            step_id: "vf-q-0",
            label: "隔离旧版本 IntelliJIdea2023.3",
            kind: "quarantine_target",
            required: false,
            default_enabled: true,
            critical: false,
            depends_on: [],
            reversible: true,
            requires_elevation: false,
            params_preview: {
              path: "C:\\Users\\Alice\\AppData\\Local\\JetBrains\\IntelliJIdea2023.3",
            },
          },
        ],
        plan_fingerprint: "sha256-vf",
      } satisfies ActionPlan),
    });

    rerender(
      <InspectorDrawer
        target={{
          volume: "C:",
          full_path: "",
          display_name: "旧版本隔离清理",
          plan_launch: {
            recipe_kind: "version_family_quarantine",
            volume: "C:",
          },
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    const vfCard = await screen.findByTestId("plan-version-family-probe-card");
    expect(vfCard).toHaveTextContent("已保护：IntelliJ IDEA 2024.3");
    expect(vfCard).toHaveTextContent("永不直删");

    // 3. MSIX Dual-Gate (requires_same_user_elevation -> explicit probe -> Gate A + fallback settings button)
    const openWindowsAppsSettings = vi.fn().mockResolvedValue(undefined);
    const probeMsixRelocation = vi
      .fn()
      .mockImplementation(async (req): Promise<MsixRelocationProbeDto> => {
        if (req?.probe_with_elevation) {
          return {
            capability_status: "ready_elevated_same_user",
            capability_reason: "同账号管理员 Helper 已就绪，可执行 Gate A 原生移动试点",
            can_execute_native_move: true,
            fallback_settings_uri: "ms-settings:appsfeatures",
            fallback_guidance: "也可随时在系统设置移动",
            backend_kind: "on_demand_helper",
            helper_connected: true,
            helper_same_user_elevated: true,
            volumes: [
              {
                name: "",
                mount_point: "D:\\",
                volume_letter: "D:",
                package_store_path: "",
                is_system_volume: false,
                is_offline: false,
                supports_hard_links: true,
                is_registered_package_volume: false,
                is_ntfs_local_fixed: true,
                free_bytes: 300 * GIB,
              },
            ],
            movable_packages: [
              {
                package_full_name: "DemoStudio.BigGame_1.0.0_x64__abc",
                package_name: "DemoStudio.BigGame",
                package_family_name: "DemoStudio.BigGame_abc",
                display_name: "Demo Big Game",
                current_volume: "C:",
                signature_kind: "store",
                estimated_bytes: 25 * GIB,
                is_on_system_volume: true,
              },
            ],
            filtered_out_count: 18,
            warnings: [],
          };
        }
        return {
          capability_status: "requires_same_user_elevation",
          capability_reason: "尚未连接同账号管理员 Helper（当前零意外 UAC）",
          can_execute_native_move: false,
          fallback_settings_uri: "ms-settings:appsfeatures",
          fallback_guidance: "可点击同账号提权验证，或直接跳转系统应用设置手动移动。",
          backend_kind: "on_demand_helper",
          helper_connected: false,
          helper_same_user_elevated: false,
          volumes: [],
          movable_packages: [
            {
              package_full_name: "DemoStudio.BigGame_1.0.0_x64__abc",
              package_name: "DemoStudio.BigGame",
              package_family_name: "DemoStudio.BigGame_abc",
              display_name: "Demo Big Game",
              current_volume: "C:",
              signature_kind: "store",
              estimated_bytes: 25 * GIB,
              is_on_system_volume: true,
            },
          ],
          filtered_out_count: 18,
          warnings: [],
        };
      });

    const previewMsixPlan = vi.fn().mockResolvedValue({
      plan_id: "plan-msix-1",
      recipe_kind: "msix_native_move",
      volume: "C:",
      scan_generation: 2,
      title: "MSIX 原生移动计划",
      created_at_ms: 1_765_000_000_000,
      expires_at_ms: 1_765_000_900_000,
      requires_elevation: true,
      reversibility: "reversible",
      interrupted_entities: [],
      warnings: [],
      confirmations: [
        {
          key: "confirm_add_msix_package_volume",
          label: "确认将 D: 初始化注册为 Windows MSIX 应用包卷",
          required_by_step_ids: ["msix-add-volume"],
        },
        {
          key: "confirm_msix_volume_move",
          label: "确认将 Demo Big Game 移动至 D:",
          required_by_step_ids: ["msix-move"],
        },
      ],
      steps: [
        {
          step_id: "msix-add-volume",
          label: "注册 D: 为 MSIX 包卷",
          kind: "move_msix_package",
          required: true,
          default_enabled: true,
          critical: true,
          depends_on: [],
          reversible: false,
          requires_elevation: true,
          confirmation_key: "confirm_add_msix_package_volume",
          params_preview: { target_volume: "D:" },
        },
        {
          step_id: "msix-move",
          label: "移动 Demo Big Game 至 D:",
          kind: "move_msix_package",
          required: true,
          default_enabled: true,
          critical: true,
          depends_on: ["msix-add-volume"],
          reversible: true,
          requires_elevation: true,
          confirmation_key: "confirm_msix_volume_move",
          params_preview: { package_full_name: "DemoStudio.BigGame_1.0.0_x64__abc" },
        },
      ],
      plan_fingerprint: "sha256-msix",
    } satisfies ActionPlan);

    setDesktopBridgeForTests({
      ...baseBridge,
      probeMsixRelocation,
      previewSoftwarePlan: previewMsixPlan,
      openWindowsAppsSettings,
    });

    rerender(
      <InspectorDrawer
        target={{
          volume: "C:",
          full_path: "",
          display_name: "MSIX 应用迁移评估",
          plan_launch: {
            recipe_kind: "msix_native_move",
            volume: "C:",
          },
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    // Initially probes with probe_with_elevation: false (zero unexpected UAC)
    await screen.findByTestId("plan-msix-gate-b-fallback");
    expect(probeMsixRelocation).toHaveBeenCalledWith(
      expect.objectContaining({ probe_with_elevation: false }),
    );
    await user.click(screen.getByTestId("btn-msix-open-windows-settings"));
    expect(openWindowsAppsSettings).toHaveBeenCalledTimes(1);

    // Explicit click on "同账号提权验证" triggers elevated probe and unlocks Gate A dual confirmations
    await user.click(screen.getByTestId("btn-msix-probe-elevated"));
    await waitFor(() => {
      expect(probeMsixRelocation).toHaveBeenCalledWith(
        expect.objectContaining({ probe_with_elevation: true }),
      );
    });
    expect(
      await screen.findByTestId("drawer-plan-confirm-confirm_add_msix_package_volume"),
    ).toBeInTheDocument();
    expect(
      screen.getByTestId("drawer-plan-confirm-confirm_msix_volume_move"),
    ).toBeInTheDocument();
  });

  it("clearly explains whitelist/permission refusal when privileged Junction dry-run is blocked", async () => {
    const baseBridge = createPreviewBridge();
    const blockedInspection: RemediationInspectionDto = {
      volume: "C:",
      path_hash: "7777888899990000",
      name: "AntiCheatGame",
      full_path: "C:\\Program Files\\AntiCheatGame",
      is_dir: true,
      allocated_bytes: 20 * GIB,
      logical_bytes: 20 * GIB,
      file_count: 3000,
      dir_count: 100,
      risk_state: "migrate",
      identity: "含反作弊驱动游戏目录",
      category: "entertainment",
      origin_kind: "installed_software",
      explain_summary: "受系统 ACL 与反作弊护栏限制",
      explain_impact: "不建议强行建立目录联接",
      is_protected_delete: false,
      is_protected_junction: false,
      is_reparse_point: false,
      is_cloud_placeholder: false,
      actions: [
        {
          action_id: "act-mig",
          kind: "migrate",
          label: "无损搬家到其他盘",
          requires_elevation: true,
          template_params: {},
          default_target_path: "D:\\Games\\AntiCheatGame",
        },
      ],
      available_target_drives: [],
      default_quarantine_policy: "auto",
    };

    setDesktopBridgeForTests({
      ...baseBridge,
      inspectRemediationTarget: vi.fn().mockResolvedValue(blockedInspection),
      previewRemediationAction: vi.fn().mockResolvedValue({
        can_execute: false,
        action_kind: "migrate",
        requires_elevation: true,
        locking_processes: [],
        preview_commands: [],
        reversibility: "已拦截",
        honest_space_label: "无法执行",
        immediate_reclaim_bytes: 0,
        staged_pending_bytes: 0,
        warnings: ["命中反作弊保护目录，服务端白名单提权搬家已拒绝。"],
      } satisfies ActionDryRunPlanDto),
    });

    render(
      <InspectorDrawer
        target={{
          volume: "C:",
          path_hash: "7777888899990000",
          full_path: "C:\\Program Files\\AntiCheatGame",
        }}
        quarantinePolicy="auto"
        onClose={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(
        screen.getByTestId("drawer-privileged-junction-badge"),
      ).toHaveTextContent("白名单提权已拦截");
      expect(
        screen.getByTestId("drawer-junction-elevation-honest-note"),
      ).toHaveTextContent("命中反作弊保护目录");
    });
  });
});
