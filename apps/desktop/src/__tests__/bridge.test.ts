import { afterEach, describe, expect, it, vi } from "vitest";
import type {
  AuditActionType,
  AutopilotLedgerSummaryDto,
  AutopilotRunRecordDto,
  AutopilotScheduleRecordDto,
  ImArchiveBatchDto,
  PlanStepKind,
  RecipeKind,
  RelocationRecordDto,
  SoftwarePlanHintKind,
  UninstallSessionRecordDto,
  UsnAdvisoryCooldownDto,
} from "../types/ipc";
import {
  DesktopCommandError,
  getDesktopBridge,
  isTauriRuntime,
  normalizeCommandError,
  setDesktopBridgeForTests,
} from "../services/bridge";

afterEach(() => {
  setDesktopBridgeForTests(null);
  vi.unstubAllEnvs();
  const win = window as unknown as Record<string, unknown>;
  delete win.__TAURI_INTERNALS__;
});

describe("bridge fail-closed & error normalization (REV-R1-068)", () => {
  it("normalizes structured command errors, Error instances, and primitives consistently", () => {
    const existing = new DesktopCommandError({
      code: "elevation_cancelled",
      message: "cancelled",
      detail: "user pressed No",
    });
    expect(normalizeCommandError(existing)).toBe(existing);

    const structured = normalizeCommandError({
      code: "guard_blocked",
      message: "黑名单拦截",
      detail: "C:\\Windows\\System32",
    });
    expect(structured).toBeInstanceOf(DesktopCommandError);
    expect(structured.code).toBe("guard_blocked");
    expect(structured.message).toBe("黑名单拦截");
    expect(structured.detail).toBe("C:\\Windows\\System32");

    const fromError = normalizeCommandError(new Error("boom"));
    expect(fromError.code).toBe("internal_error");
    expect(fromError.message).toBe("boom");
    expect(fromError.detail).toBeNull();

    const fromPrimitive = normalizeCommandError("plain failure");
    expect(fromPrimitive.code).toBe("internal_error");
    expect(fromPrimitive.message).toBe("plain failure");
  });

  it("detects Tauri runtime strictly via window.__TAURI_INTERNALS__", () => {
    expect(isTauriRuntime()).toBe(false);
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    expect(isTauriRuntime()).toBe(true);
  });

  it("fails closed with runtime_unavailable in PROD mode when Tauri IPC is absent (never falls back to previewBridge)", async () => {
    vi.stubEnv("PROD", true);
    const bridge = getDesktopBridge();

    await expect(bridge.getAppBootstrap()).rejects.toMatchObject({
      name: "DesktopCommandError",
      code: "runtime_unavailable",
    });
    await expect(
      bridge.scanVolume({
        volume: "C:",
        prefer_mft: true,
        auto_save_snapshot: false,
      }),
    ).rejects.toMatchObject({
      code: "runtime_unavailable",
    });
  });

  it("syncs previewBridge getSoftwareAggregation conservation math, filtering, and attribution (E1.5)", async () => {
    const { createPreviewBridge } = await import("../services/previewBridge");
    const preview = createPreviewBridge();

    const agg = await preview.getSoftwareAggregation({ volume: "C:" });
    expect(agg.volume).toBe("C:");
    expect(agg.category_summaries).toHaveLength(8);
    expect(agg.total_software_count).toBe(agg.items.length);

    let sumGroups = 0;
    for (const g of agg.items) {
      expect(g.total_bytes).toBe(
        g.install_bytes +
          g.safe_bytes +
          g.command_bytes +
          g.migrate_bytes +
          g.forbidden_bytes +
          g.unknown_bytes,
      );
      expect(g.entry_count).toBe(g.entries.length);
      sumGroups += g.total_bytes;
    }
    expect(sumGroups).toBe(agg.aggregated_total_bytes);

    // Nested WeChat cache entry is marked `is_nested_under_sibling` without double-counting
    const wechat = agg.items.find((g) => g.display_name === "微信");
    expect(wechat).toBeDefined();
    expect(wechat!.entries.some((e) => e.is_nested_under_sibling)).toBe(true);

    // Filtering by category keeps all 8 summaries while scoping items
    const aiOnly = await preview.getSoftwareAggregation({
      volume: "C:",
      category: "ai",
    });
    expect(aiOnly.category_summaries).toHaveLength(8);
    expect(aiOnly.items.length).toBeGreaterThan(0);
    expect(aiOnly.items.every((g) => g.category === "ai")).toBe(true);

    // Unscanned volume raises structured `not_scanned` error
    await expect(
      preview.getSoftwareAggregation({ volume: "Z:" }),
    ).rejects.toMatchObject({ code: "not_scanned" });

    // Positive attribution propagates to Explorer rows and Inspector targets
    const envRes = await preview.listEnvRedirects("D:");
    expect(envRes.items[0]!.is_tool_installed).toBe(true);
    expect(envRes.items.some((it) => !it.is_tool_installed)).toBe(true);

    const inspected = await preview.inspectRemediationTarget({
      volume: "C:",
      path_hash: "6a8800ff1290cafe",
      full_path: "C:\\Users\\Developer\\AppData\\Local\\open-agent-sandbox\\blobs",
    });
    expect(inspected.risk_state).toBe("unknown");
    expect(inspected.attributed_software?.display_name).toBe("Open Agent Sandbox");
  });

  it("enforces ActionPlan lifecycle, confirmation, ignored-subtree exclusion, and replay guard in previewBridge (E4.1b)", async () => {
    const { createPreviewBridge } = await import("../services/previewBridge");
    const preview = createPreviewBridge();

    // Unsupported recipe fails closed
    await expect(
      preview.previewSoftwarePlan!({
        recipe_kind: "unknown_recipe" as RecipeKind,
        volume: "C:",
      }),
    ).rejects.toMatchObject({ code: "unsupported_recipe" });

    // Locate a software group with a `cache_safe` entry
    const agg = await preview.getSoftwareAggregation({
      volume: "C:",
      sort_by: "safe_cache_desc",
    });
    const uvGroup = agg.items.find((g) => g.safe_bytes > 0);
    expect(uvGroup).toBeDefined();
    expect(agg.items[0]!.safe_bytes).toBeGreaterThanOrEqual(agg.items[1]!.safe_bytes);
    const safeEntry = uvGroup!.entries.find(
      (e) => e.role === "cache_safe" && !e.is_nested_under_sibling,
    )!;

    // Direct delete requires explicit confirmation and cannot be replayed
    const ddPlan = await preview.previewSoftwarePlan!({
      recipe_kind: "software_safe_cache",
      volume: "C:",
      software_id: uvGroup!.software_id,
      clean_mode: "direct_delete",
    });
    expect(ddPlan.reversibility).toBe("irreversible");
    expect(ddPlan.steps.length).toBeGreaterThanOrEqual(2);
    const targetStepId = ddPlan.steps[0]!.step_id;

    await expect(
      preview.executeSoftwarePlan!({
        plan_id: ddPlan.plan_id,
        selected_optional_step_ids: [targetStepId],
        accepted_confirmation_keys: [],
      }),
    ).rejects.toMatchObject({ code: "confirmation_required" });

    const receipt = await preview.executeSoftwarePlan!({
      plan_id: ddPlan.plan_id,
      selected_optional_step_ids: [targetStepId],
      accepted_confirmation_keys: ["confirm_direct_delete_safe_cache"],
    });
    expect(receipt.overall_status).toBe("succeeded");
    expect(receipt.space_delta.same_volume_staged_bytes).toBe(0);
    expect(receipt.space_delta.target_physical_delta.bytes).toBeLessThan(0);
    expect(receipt.steps.at(-1)?.step_id).toBe("settle-and-audit");

    await expect(
      preview.executeSoftwarePlan!({
        plan_id: ddPlan.plan_id,
        selected_optional_step_ids: [targetStepId],
        accepted_confirmation_keys: ["confirm_direct_delete_safe_cache"],
      }),
    ).rejects.toMatchObject({ code: "plan_already_executed" });

    // Same-drive quarantine stages honestly without claiming immediate reclaim
    const qPlan = await preview.previewSoftwarePlan!({
      recipe_kind: "software_safe_cache",
      volume: "C:",
      software_id: uvGroup!.software_id,
      clean_mode: "quarantine",
      quarantine_policy: "force_same_drive",
    });
    expect(qPlan.estimated_reclaim?.max_bytes).toBe(0);
    const qReceipt = await preview.executeSoftwarePlan!({
      plan_id: qPlan.plan_id,
      selected_optional_step_ids: [qPlan.steps[0]!.step_id],
    });
    expect(qReceipt.space_delta.same_volume_staged_bytes).toBeGreaterThan(0);
    expect(qReceipt.space_delta.target_physical_delta.bytes).toBe(0);

    // Ignoring a strict descendant excludes the cache directory from the plan
    await preview.addIgnoredPath!(`${safeEntry.full_path}\\keep-subdir`, "keep");
    const filteredPlan = await preview.previewSoftwarePlan!({
      recipe_kind: "software_safe_cache",
      volume: "C:",
      software_id: uvGroup!.software_id,
    });
    expect(filteredPlan.steps.map((s) => s.step_id)).toEqual(["settle-and-audit"]);
    expect(filteredPlan.warnings.some((w) => w.includes("keep-subdir"))).toBe(true);
  });

  it("syncs previewBridge discoverDormantProjects and quarantine-only DormantProjectArtifacts plans (E4.5b)", async () => {
    const { createPreviewBridge } = await import("../services/previewBridge");
    const preview = createPreviewBridge();

    // Unscanned volume fails closed with not_scanned
    await expect(
      preview.discoverDormantProjects!({ volume: "Z:" }),
    ).rejects.toMatchObject({ code: "not_scanned" });

    // Discover on C: includes RM truncated, hardlink shared, and excludes D: items
    const report = await preview.discoverDormantProjects!({
      volume: "C:",
      min_dormant_days: 30,
    });
    expect(report.volume).toBe("C:");
    expect(report.items.length).toBeGreaterThanOrEqual(5);
    expect(report.items.every((it) => it.artifact_path.startsWith("C:\\"))).toBe(
      true,
    );
    expect(report.items.every((it) => it.quarantine_only === true)).toBe(true);
    expect(report.incomplete_lock_check_count).toBeGreaterThan(0);
    expect(report.shared_hardlink_count).toBeGreaterThan(0);

    // Days + ecosystem filtering narrows results accurately
    const cargoOnly = await preview.discoverDormantProjects!({
      volume: "C:",
      min_dormant_days: 90,
      ecosystems: ["cargo"],
    });
    expect(cargoOnly.items).toHaveLength(1);
    expect(cargoOnly.items[0]!.ecosystem).toBe("cargo");

    // V1.6 hard safety boundary: direct_delete MUST be rejected
    await expect(
      preview.previewSoftwarePlan!({
        recipe_kind: "dormant_project_artifacts",
        volume: "C:",
        clean_mode: "direct_delete",
      }),
    ).rejects.toMatchObject({ code: "direct_delete_not_allowed" });

    // Per-volume hard boundary: cross-volume artifact_paths MUST be rejected
    await expect(
      preview.previewSoftwarePlan!({
        recipe_kind: "dormant_project_artifacts",
        volume: "C:",
        options: {
          artifact_paths: ["D:\\Archive\\old-rust-demo\\target"],
        },
      }),
    ).rejects.toMatchObject({ code: "cross_volume_not_allowed" });

    // Generate & execute per-volume quarantine plan for the cargo artifact
    const targetPath = cargoOnly.items[0]!.artifact_path;
    const plan = await preview.previewSoftwarePlan!({
      recipe_kind: "dormant_project_artifacts",
      volume: "C:",
      clean_mode: "quarantine",
      quarantine_policy: "auto",
      options: { artifact_paths: [targetPath] },
    });
    expect(plan.reversibility).toBe("reversible");
    expect(plan.steps[0]!.kind).toBe("quarantine_target");
    const stepId = plan.steps[0]!.step_id;

    const receipt = await preview.executeSoftwarePlan!({
      plan_id: plan.plan_id,
      selected_optional_step_ids: [stepId],
    });
    expect(receipt.overall_status).toBe("succeeded");
    expect(receipt.space_delta.cross_volume_moved_bytes).toBeGreaterThan(0);

    // Quarantined artifact no longer appears on subsequent discovery
    const afterReport = await preview.discoverDormantProjects!({
      volume: "C:",
      ecosystems: ["cargo"],
    });
    expect(
      afterReport.items.some((it) => it.artifact_path === targetPath),
    ).toBe(false);
  });

  it("syncs previewBridge Docker/WSL probe, WOF estimate/compress plan, paginated ledger, and idempotent undo (E4.5c)", async () => {
    const { createPreviewBridge } = await import("../services/previewBridge");
    const preview = createPreviewBridge();

    // 1. Probe Docker/WSL in normal-privilege user mode
    const probe = await preview.probeDockerWsl!();
    expect(probe.docker.status).toBe("ready");
    expect(probe.docker.can_prune).toBe(true);
    expect(
      probe.docker.df_items.some(
        (i) => i.category === "local_volumes" && i.read_only,
      ),
    ).toBe(true);
    expect(probe.vhdx_disks.length).toBeGreaterThanOrEqual(2);

    // 2. Docker/WSL slim plan requires confirmation for global wsl --shutdown
    const dockerPlan = await preview.previewSoftwarePlan!({
      recipe_kind: "docker_wsl_slim",
      volume: "C:",
      options: { until_hours: 168, keep_storage_mb: 4096, all: true },
    });
    expect(
      dockerPlan.confirmations.some((c) => c.key === "confirm_wsl_shutdown"),
    ).toBe(true);
    await expect(
      preview.executeSoftwarePlan!({
        plan_id: dockerPlan.plan_id,
        selected_optional_step_ids: ["docker-builder-prune", "compact-vhdx-0"],
        accepted_confirmation_keys: [],
      }),
    ).rejects.toMatchObject({ code: "confirmation_required" });

    const dockerReceipt = await preview.executeSoftwarePlan!({
      plan_id: dockerPlan.plan_id,
      selected_optional_step_ids: ["docker-builder-prune", "compact-vhdx-0"],
      accepted_confirmation_keys: ["confirm_wsl_shutdown"],
    });
    expect(dockerReceipt.overall_status).toBe("succeeded");
    expect(dockerReceipt.space_delta.internal_reclaimed_bytes).toBeGreaterThan(0);

    // 3. WOF estimate + compress plan creates a persisted ledger batch
    const est = await preview.estimateWofCompression!({
      target_path: "C:\\Tools\\MyApp",
      algorithm: "lzx",
    });
    expect(est.algorithm).toBe("lzx");
    expect(est.estimated_reclaim?.basis).toBe("sampled_wof");

    const wofPlan = await preview.previewSoftwarePlan!({
      recipe_kind: "wof_in_place_compress",
      volume: "C:",
      target_path: "C:\\Tools\\MyApp",
      options: { algorithm: "lzx" },
    });
    const wofReceipt = await preview.executeSoftwarePlan!({
      plan_id: wofPlan.plan_id,
      selected_optional_step_ids: [],
    });
    expect(wofReceipt.overall_status).toBe("succeeded");

    // 4. Paginated list_wof_batches & idempotent undo_wof_batch
    const page1 = await preview.listWofBatches!({ limit: 2, offset: 0 });
    expect(page1.items).toHaveLength(2);
    expect(page1.has_more).toBe(true);
    const createdBatch = page1.items.find(
      (b) => b.root_path === "C:\\Tools\\MyApp",
    );
    expect(createdBatch).toBeDefined();
    expect(createdBatch!.can_undo).toBe(true);

    const undo1 = await preview.undoWofBatch!({
      batch_id: createdBatch!.batch_id,
    });
    expect(undo1.already_undone).toBe(false);
    expect(undo1.batch.status).toBe("undone");
    expect(undo1.batch.can_undo).toBe(false);

    const undo2 = await preview.undoWofBatch!({
      batch_id: createdBatch!.batch_id,
    });
    expect(undo2.already_undone).toBe(true);
  });

  it("enforces backend-parity confirm_dism_reset_base gate for DISM /ResetBase (P1-4)", async () => {
    const { createPreviewBridge } = await import("../services/previewBridge");
    const preview = createPreviewBridge();
    const baseReq = {
      volume: "C:",
      full_path: "C:\\Windows\\WinSxS",
      action_kind: "command" as const,
      template_id: "dism_start_component_cleanup",
      template_params: { reset_base: "true" },
      apply_companion_env_redirect: false,
    };

    await expect(preview.executeRemediationAction(baseReq)).rejects.toMatchObject({
      code: "confirmation_required",
    });

    await expect(
      preview.executeRemediationAction({
        ...baseReq,
        confirm_dism_reset_base: false,
        accepted_confirmation_keys: ["confirm_dism_reset_base"],
      }),
    ).rejects.toMatchObject({
      code: "confirmation_required",
    });

    const ok = await preview.executeRemediationAction({
      ...baseReq,
      confirm_dism_reset_base: true,
      accepted_confirmation_keys: ["confirm_dism_reset_base"],
    });
    expect(ok.success).toBe(true);
  });

  it("syncs V1.7 RecipeKind / PlanStepKind / SoftwarePlanHintKind / AuditActionType and ledger contracts in previewBridge (E5.1a / E5.6b)", async () => {
    const { createPreviewBridge } = await import("../services/previewBridge");
    const preview = createPreviewBridge();

    const v17Recipes: RecipeKind[] = [
      "onedrive_dehydrate",
      "known_folder_redirect",
      "config_aware_relocate",
      "im_cold_media_archive",
      "version_family_quarantine",
      "msix_native_move",
    ];
    for (const recipe_kind of v17Recipes) {
      const plan = await preview.previewSoftwarePlan!({
        recipe_kind,
        volume: "C:",
      });
      expect(plan.recipe_kind).toBe(recipe_kind);
      expect(plan.steps.length).toBeGreaterThanOrEqual(1);
    }

    // Verify previewBridge Known Folder KFM block & relocation/IM archive ledger round-trip
    await expect(
      preview.previewSoftwarePlan!({
        recipe_kind: "known_folder_redirect",
        volume: "C:",
        options: { folder_id: "documents" },
      }),
    ).rejects.toMatchObject({ code: "known_folder_managed_by_onedrive" });

    const relocList = await preview.listRelocationRecords!();
    expect(relocList.items.length).toBeGreaterThan(0);
    const firstReloc = relocList.items[0]!;
    const rollbackRes = await preview.rollbackRelocation!({
      record_id: firstReloc.record_id,
      move_data_back: true,
    });
    expect(rollbackRes.record.status).toBe("rolled_back");

    const imList = await preview.listImArchiveBatches!({ include_entries: true });
    expect(imList.items.length).toBeGreaterThan(0);
    const firstBatch = imList.items[0]!;
    const firstEntry = firstBatch.entries?.[0];
    expect(firstEntry).toBeDefined();
    const restoreRes = await preview.restoreImArchiveBatch!({
      batch_id: firstBatch.batch_id,
      rel_paths: [firstEntry!.rel_path],
    });
    expect(restoreRes.restored_files).toBe(1);

    const v17StepKinds: PlanStepKind[] = [
      "dehydrate_cloud_files",
      "redirect_known_folder",
      "patch_tool_config",
      "migrate_data_verified",
      "archive_cold_media",
      "privileged_junction_migrate",
      "move_msix_package",
    ];
    expect(v17StepKinds).toHaveLength(7);

    const v17HintKinds: SoftwarePlanHintKind[] = [
      "native_relocate",
      "cloud_dehydrate",
      "cold_media_archive",
      "old_version_cleanup",
    ];
    expect(v17HintKinds).toHaveLength(4);

    const v17AuditActions: AuditActionType[] = [
      "onedrive_dehydrate",
      "known_folder_redirect",
      "config_relocate",
      "im_cold_archive",
      "im_cold_restore",
      "version_family_quarantine",
      "msix_native_move",
      "relocation_rollback",
    ];
    for (const action_type of v17AuditActions) {
      const res = await preview.listAuditLogs({ action_type });
      expect(Array.isArray(res.items)).toBe(true);
    }

    // Compile-time + structural contract sanity for V1.7 SQLite ledger DTOs
    const sampleReloc: RelocationRecordDto = {
      record_id: "reloc-1",
      relocation_kind: "known_folder",
      adapter_id: "kf:downloads",
      display_name: "Downloads",
      source_path: "C:\\Users\\Dev\\Downloads",
      target_path: "D:\\UserData\\Downloads",
      moved_bytes: 1024,
      file_count: 1,
      status: "interrupted",
      reversible: true,
      before_state_json: "{\"previous_path\":\"C:\\\\Users\\\\Dev\\\\Downloads\"}",
      created_at_ms: 1_700_000_000_000,
      updated_at_ms: 1_700_000_000_000,
    };
    const sampleImBatch: ImArchiveBatchDto = {
      batch_id: "imarc-1",
      app_kind: "wechat_v3",
      account_label: "wxid_demo****",
      source_root: "C:\\Users\\Dev\\Documents\\WeChat Files\\wxid_demo",
      archive_root: "D:\\DiskPulseArchive\\wechat_v3\\abcd1234\\imarc-1",
      min_age_days: 90,
      status: "interrupted",
      total_files: 2,
      archived_files: 1,
      restored_files: 0,
      failed_files: 0,
      archived_bytes: 4096,
      manifest_path: "D:\\DiskPulseArchive\\wechat_v3\\abcd1234\\imarc-1\\manifest.json",
      created_at_ms: 1_700_000_000_000,
      updated_at_ms: 1_700_000_000_000,
    };
    expect(sampleReloc.relocation_kind).toBe("known_folder");
    expect(sampleImBatch.app_kind).toBe("wechat_v3");
  });

  it("syncs V1.8 RecipeKind / PlanStepKind / SoftwarePlanHintKind / AuditActionType and ledger DTOs in previewBridge (E6.1a)", async () => {
    const { createPreviewBridge } = await import("../services/previewBridge");
    const preview = createPreviewBridge();

    // E6.6b / E6.7a: `custom_playbook` requires options.playbook_id (matches Rust backend);
    // `autopilot_scheduled_run` stays unsupported via previewSoftwarePlan (runs via autopilot scheduler).
    await expect(
      preview.previewSoftwarePlan!({
        recipe_kind: "custom_playbook",
        volume: "C:",
      }),
    ).rejects.toMatchObject({ code: "invalid_request" });

    await expect(
      preview.previewSoftwarePlan!({
        recipe_kind: "autopilot_scheduled_run",
        volume: "C:",
      }),
    ).rejects.toMatchObject({ code: "unsupported_recipe" });

    // E6.3b: duplicate discovery -> primary-never-lost / no-direct-delete / quarantine-only flow
    const dupReport = await preview.discoverDuplicateFiles!({
      volume: "C:",
      retention_policy: "keep_oldest",
    });
    expect(dupReport.hardlink_merge_allowed).toBe(false);
    expect(dupReport.disposition_mode).toBe("quarantine_only");
    expect(dupReport.groups.length).toBeGreaterThanOrEqual(1);
    const dupGroup = dupReport.groups[0]!;
    await expect(
      preview.previewSoftwarePlan!({
        recipe_kind: "duplicate_quarantine",
        volume: "C:",
        clean_mode: "direct_delete",
        options: { discovery_id: dupReport.discovery_id },
      }),
    ).rejects.toMatchObject({ code: "direct_delete_not_allowed" });
    await expect(
      preview.previewSoftwarePlan!({
        recipe_kind: "duplicate_quarantine",
        volume: "C:",
        options: {
          discovery_id: dupReport.discovery_id,
          selected_paths: dupGroup.members.map((m) => m.path),
        },
      }),
    ).rejects.toMatchObject({ code: "duplicate_group_no_primary_retained" });
    const dupPlan = await preview.previewSoftwarePlan!({
      recipe_kind: "duplicate_quarantine",
      volume: "C:",
      clean_mode: "quarantine",
      quarantine_policy: "auto",
      options: { discovery_id: dupReport.discovery_id },
    });
    expect(dupPlan.recipe_kind).toBe("duplicate_quarantine");
    const dupStepId = dupPlan.steps.find(
      (s) => s.kind === "quarantine_duplicates_verified",
    )?.step_id;
    expect(dupStepId).toBeTruthy();
    const dupReceipt = await preview.executeSoftwarePlan!({
      plan_id: dupPlan.plan_id,
      selected_optional_step_ids: dupStepId ? [dupStepId] : [],
      accepted_confirmation_keys: [],
    });
    expect(dupReceipt.overall_status).toBe("succeeded");

    // E6.2b: official uninstall watch -> residue scan -> quarantine-only reclaim flow
    const started = await preview.beginUninstallWatch!({
      volume: "C:",
      software_id: "win32:demoapp",
      launch_method: "validated_uninstaller",
      confirm_launch_official_uninstaller: false,
    });
    expect(started.launch_method).toBe("ms_settings");
    expect(started.downgraded_from_validated).toBe(true);
    expect(started.session.status).toBe("waiting_uninstall");

    const listedActive = await preview.listUninstallSessions!({
      active_only: true,
    });

    // E6.4b: USN governance advisories list -> snooze -> mute -> unmute roundtrip
    const advBefore = await preview.listUsnGovernanceAdvisories!({
      volume: "C:",
      include_cooldowns: true,
    });
    expect(advBefore.read_only_advisory_only).toBe(true);
    expect(advBefore.advisories.length).toBeGreaterThanOrEqual(1);
    expect(advBefore.advisories.every((a) => a.read_only_advisory)).toBe(true);
    const firstAdv = advBefore.advisories[0]!;
    const snoozedItem = await preview.snoozeUsnAdvisory!({
      volume: firstAdv.volume,
      path_prefix: firstAdv.matched_prefix,
      suggested_recipe_kind: firstAdv.cooldown_recipe_key,
      preset: "6h",
      baseline_delta_bytes: firstAdv.delta_bytes,
    });
    expect(snoozedItem.action_taken).toBe("snoozed");
    expect(snoozedItem.is_muted).toBe(false);
    const mutedItem = await preview.muteUsnAdvisoryPath!({
      volume: firstAdv.volume,
      path_prefix: firstAdv.matched_prefix,
      suggested_recipe_kind: null,
      baseline_delta_bytes: firstAdv.delta_bytes,
    });
    expect(mutedItem.is_muted).toBe(true);
    expect(mutedItem.suggested_recipe_kind).toBe("*");
    const unmutedResp = await preview.unmuteUsnAdvisoryPath!({
      cooldown_key: mutedItem.cooldown_key,
    });
    expect(unmutedResp.removed).toBe(true);
    await preview.unmuteUsnAdvisoryPath!({
      cooldown_key: snoozedItem.cooldown_key,
    });
    expect(listedActive.active_count).toBeGreaterThanOrEqual(1);

    const scanned = await preview.scanUninstallResidue!({
      session_id: started.session.session_id,
    });
    expect(scanned.status).toBe("residue_ready");
    expect(scanned.candidates[0]?.quarantine_only).toBe(true);

    // DirectDelete MUST be hard-rejected for uninstall_residue_reclaim
    await expect(
      preview.previewSoftwarePlan!({
        recipe_kind: "uninstall_residue_reclaim",
        volume: "C:",
        clean_mode: "direct_delete",
        options: { session_id: started.session.session_id },
      }),
    ).rejects.toMatchObject({ code: "direct_delete_not_allowed" });

    const reclaimPlan = await preview.previewSoftwarePlan!({
      recipe_kind: "uninstall_residue_reclaim",
      volume: "C:",
      clean_mode: "quarantine",
      quarantine_policy: "auto",
      options: { session_id: started.session.session_id },
    });
    expect(reclaimPlan.recipe_kind).toBe("uninstall_residue_reclaim");
    const stepId = reclaimPlan.steps.find(
      (s) => s.kind === "reclaim_uninstall_residue",
    )?.step_id;
    expect(stepId).toBeTruthy();
    const receipt = await preview.executeSoftwarePlan!({
      plan_id: reclaimPlan.plan_id,
      selected_optional_step_ids: stepId ? [stepId] : [],
      accepted_confirmation_keys: [],
    });
    expect(receipt.overall_status).toBe("succeeded");

    const started2 = await preview.beginUninstallWatch!({
      volume: "C:",
      software_id: "win32:dismissme",
    });
    const dismissed = await preview.dismissUninstallSession!({
      session_id: started2.session.session_id,
    });
    expect(dismissed.status).toBe("dismissed");

    const v18StepKinds: PlanStepKind[] = [
      "reclaim_uninstall_residue",
      "quarantine_duplicates_verified",
    ];
    expect(v18StepKinds).toHaveLength(2);

    const v18HintKinds: SoftwarePlanHintKind[] = ["uninstall_residue_review"];
    expect(v18HintKinds).toHaveLength(1);

    const v18AuditActions: AuditActionType[] = [
      "uninstall_launch",
      "uninstall_residue_reclaim",
      "duplicate_quarantine",
      "autopilot_run",
      "playbook_execute",
      "ai_recipe_recommend",
    ];
    for (const action_type of v18AuditActions) {
      const res = await preview.listAuditLogs({ action_type });
      expect(Array.isArray(res.items)).toBe(true);
    }

    // Compile-time + structural contract sanity for the 4 V1.8 SQLite ledger tables
    const sampleUninstall: UninstallSessionRecordDto = {
      session_id: "uninst-1",
      software_id: "win32:demo",
      display_name: "Demo App",
      install_kind: "win32",
      launch_method: "ms_settings",
      status: "waiting_uninstall",
      before_paths_json: "[]",
      before_total_bytes: 0,
      reclaimed_bytes: 0,
      created_at_ms: 1_700_000_000_000,
      updated_at_ms: 1_700_000_000_000,
    };
    const sampleCooldown: UsnAdvisoryCooldownDto = {
      cooldown_key: "0".repeat(64),
      volume: "C:",
      path_prefix: "C:\\Users\\Dev\\AppData\\Local\\npm-cache",
      suggested_recipe_kind: "software_safe_cache",
      action_taken: "snoozed",
      cooldown_until_ms: 1_700_086_400_000,
      baseline_delta_bytes: 500_000_000,
      updated_at_ms: 1_700_000_000_000,
    };
    const sampleSchedule: AutopilotScheduleRecordDto = {
      schedule_id: "sched-1",
      name: "Daily Preflight",
      volume: "C:",
      schedule_kind: "safe_cache",
      mode: "preflight_only",
      enabled: false,
      interval_hours: 24,
      max_reclaim_bytes: 5 * 1024 * 1024 * 1024,
      max_items: 50,
      config_json: "{}",
      policy_fingerprint: "a".repeat(64),
      os_task_registered: false,
      created_at_ms: 1_700_000_000_000,
      updated_at_ms: 1_700_000_000_000,
    };
    const sampleRun: AutopilotRunRecordDto = {
      run_id: "aprun-1",
      schedule_id: "sched-1",
      trigger_source: "cli_headless",
      mode: "dry_run",
      status: "interrupted",
      candidates_found: 0,
      items_processed: 0,
      reclaimed_bytes: 0,
      cross_volume_moved_bytes: 0,
      same_volume_staged_bytes: 0,
      pending_async_bytes: 0,
      summary: "Interrupted run recovered on startup",
      started_at_ms: 1_700_000_000_000,
      finished_at_ms: 1_700_000_005_000,
    };
    const sampleSummary: AutopilotLedgerSummaryDto = {
      total_schedules: 1,
      enabled_schedules: 0,
      total_runs: 1,
      succeeded_runs: 0,
      partial_runs: 0,
      blocked_runs: 0,
      failed_runs: 0,
      interrupted_runs: 1,
      total_reclaimed_bytes: 0,
    };

    expect(sampleUninstall.status).toBe("waiting_uninstall");
    expect(sampleCooldown.action_taken).toBe("snoozed");
    expect(sampleSchedule.mode).toBe("preflight_only");
    expect(sampleRun.status).toBe("interrupted");
    expect(sampleSummary.interrupted_runs).toBe(1);
  });

  it("supports V1.8 E6.5b autopilot schedule CRUD, runs history, and opt-in TASK_RUNLEVEL_LUA OS task sync in previewBridge", async () => {
    const { createPreviewBridge } = await import("../services/previewBridge");
    const preview = createPreviewBridge();

    const initial = await preview.listAutopilotSchedules!();
    expect(initial.cli_available).toBe(true);
    expect(initial.schedules.length).toBeGreaterThanOrEqual(1);

    // Rejects auto_execute without explicit confirmation
    await expect(
      preview.saveAutopilotSchedule!({
        name: "Auto Without Confirm",
        volume: "C:",
        schedule_kind: "safe_cache",
        mode: "auto_execute",
        confirm_autopilot_auto_execute: false,
      }),
    ).rejects.toMatchObject({ code: "autopilot_confirmation_required" });

    // Creates preflight_only schedule by default, runs dry_run, registers & removes OS task
    const created = await preview.saveAutopilotSchedule!({
      schedule_id: "sched-test-e65b",
      name: "每周安全预检",
      volume: "C:",
      schedule_kind: "safe_cache",
      enabled: true,
    });
    expect(created.mode).toBe("preflight_only");
    expect(created.os_task_path).toBe("\\DiskPulse\\Schedule-sched-test-e65b");

    const synced = await preview.syncAutopilotOsTask!({
      schedule_id: created.schedule_id,
      register: true,
    });
    expect(synced.registered).toBe(true);
    expect(synced.run_level).toBe("TASK_RUNLEVEL_LUA");

    const exec = await preview.runAutopilotScheduleNow!({
      schedule_id: created.schedule_id,
    });
    expect(exec.run.mode).toBe("dry_run");
    expect(exec.run.status).toBe("succeeded");

    const runs = await preview.listAutopilotRuns!({
      schedule_id: created.schedule_id,
    });
    expect(runs.items.length).toBe(1);

    const deleted = await preview.deleteAutopilotSchedule!(created.schedule_id);
    expect(deleted.deleted).toBe(true);
    expect(deleted.os_task_removed).toBe(true);
  });

  it("supports V1.8 E6.6b user playbook CRUD/preview in previewBridge", async () => {
    const { createPreviewBridge } = await import("../services/previewBridge");
    const preview = createPreviewBridge();

    const listed = await preview.listUserPlaybooks!();
    expect(listed.allowed_recipes.length).toBe(8);
    expect(listed.playbooks.length).toBeGreaterThanOrEqual(1);

    const saved = await preview.saveUserPlaybook!({
      definition: {
        schema_version: 1,
        id: "test-e66b-pb",
        name: "测试剧本",
        target_volume: "C:",
        steps: [
          {
            step_id: "step-cache",
            recipe_kind: "software_safe_cache",
            enabled_by_default: true,
            params: { categories: ["dev"], clean_mode: "quarantine" },
          },
        ],
      },
    });
    expect(saved.id).toBe("test-e66b-pb");

    const plan = await preview.previewUserPlaybook!({
      playbook_id: "test-e66b-pb",
      volume: "C:",
    });
    expect(plan.recipe_kind).toBe("custom_playbook");
    expect(plan.plan_fingerprint.length).toBeGreaterThan(0);

    const del = await preview.deleteUserPlaybook!("test-e66b-pb");
    expect(del.deleted_id).toBe("test-e66b-pb");
  });
});
