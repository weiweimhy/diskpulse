//! Desktop-side User Custom YAML Playbook CRUD & standard `ActionPlan` compiler
//! (`<data_dir>/playbooks/*.yaml`, `E6.6b`, Spec 10 §8.2 & §9.1).
//!
//! Security & architectural invariants:
//! 1. **Closed 8-recipe whitelist**: delegates all YAML parsing, `#[serde(deny_unknown_fields)]`,
//!    `<= 256 KiB` / `1..=16` steps caps, `FORBIDDEN_SHELL_KEYS` rejection, canonical `<data_dir>/playbooks/`
//!    containment, and symlink/reparse rejection to [`core_rules::playbook`].
//! 2. **Unified `ActionPlan` compilation (zero bypass)**: `preview_user_playbook` compiles every
//!    playbook step through the exact same deterministic per-recipe engines (`SafeCache`,
//!    `DormantProjectArtifacts`, `DockerWslSlim`, `WofInPlaceCompress`, `OneDriveDehydrate`,
//!    `ImColdMediaArchive`, `VersionFamilyQuarantine`, `DuplicateQuarantine`), namespaces and
//!    remaps `depends_on` & `confirmations`, computes a fresh SHA-256 `plan_fingerprint` with
//!    15-minute TTL, and stores the immutable plan in `DesktopState::action_plans` so execution
//!    runs exclusively through `execute_software_plan` (anti-replay, confirmation closure,
//!    cancellation, primary-never-lost, and immutable `AuditActionType::PlaybookExecute` audit).

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use core_actions::{
    is_permission_denied_action_error, path_requires_elevation_for_mutation, AuditActionType,
    AuditLogStore, ImArchiveAppKind, ImArchiveMediaCategory, LockInspector, NewAuditLog, PathGuard,
    QuarantineConfig, QuarantineManager, QuarantineModePolicy, VolumeProbe, WindowsRestartManager,
    WindowsVolumeProbe,
};
use core_protocol::{normalize_path_for_hash, normalize_volume};
use core_rules::{
    delete_playbook_from_dir, export_playbook_yaml_redacted, import_playbook_yaml,
    load_playbook_by_id, save_playbook_to_dir, scan_playbooks_dir, ArtifactConfidence,
    DuplicateRetentionPolicy, PlaybookError, PlaybookFileEntry, PlaybookParseWarning,
    PlaybookRecipeKind, ProjectEcosystem, RuleCategory, UserPlaybookDefinition, UserPlaybookStep,
    VersionFamilyKind, ALL_PLAYBOOK_RECIPES,
};
use serde::{Deserialize, Serialize};

use crate::actions::{
    compute_action_plan_fingerprint, current_epoch_ms_desktop, deduplicate_batch_targets,
    generate_plan_uuid_v4, ActionPlan, BatchCleanMode, BatchCleanTargetInput, CachedActionPlan,
    PlanConfirmation, PlanLifecycleState, PlanReversibility, PlanStep, PlanStepKind,
    PlannedStepPayload, PreviewSoftwarePlanRequest, SafeCacheStepPayload,
    CONFIRM_DIRECT_DELETE_SAFE_CACHE, DEFAULT_ACTION_PLAN_TTL_MS, PLAN_SETTLE_STEP_ID,
};
use crate::dormant::DiscoverDormantProjectsRequest;
use crate::dto::{
    find_ignored_descendants, is_path_ignored, CommandError, EstimateConfidence,
    EstimatedReclaimRange, RecipeKind, RiskStateDto,
};
use crate::duplicates::DiscoverDuplicateFilesRequest;
use crate::im_archive::DiscoverImColdMediaRequest;
use crate::software::{aggregate_software_usage, SoftwareAggregationRequest, SoftwareEntryRole};
use crate::state::DesktopState;

// ============================================================================
// IPC Request / Response DTOs (Spec 10 §8.2 & §9.1)
// ============================================================================

/// Single validated user playbook returned by `list_user_playbooks` / `save_user_playbook`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserPlaybookEntryDto {
    pub id: String,
    pub name: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_volume: Option<String>,
    pub step_count: usize,
    pub file_name: String,
    pub file_path: String,
    pub raw_yaml: String,
    pub redacted_export_yaml: String,
    pub definition: UserPlaybookDefinition,
}

/// Response DTO returned by `list_user_playbooks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserPlaybookListDto {
    pub playbooks_dir: String,
    pub playbooks: Vec<UserPlaybookEntryDto>,
    pub parse_warnings: Vec<PlaybookParseWarning>,
    pub allowed_recipes: Vec<String>,
}

/// Request DTO for `save_user_playbook` (supports either structured editor save or raw YAML import).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SaveUserPlaybookRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition: Option<UserPlaybookDefinition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_yaml: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overwrite: Option<bool>,
}

/// Result DTO returned by `delete_user_playbook`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteUserPlaybookResultDto {
    pub deleted_id: String,
    pub file_name: String,
    pub file_path: String,
}

/// Request DTO for `preview_user_playbook` (compiles saved playbook into a standard `ActionPlan`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PreviewUserPlaybookRequest {
    pub playbook_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_policy: Option<QuarantineModePolicy>,
}

// ============================================================================
// Internal Sub-Plan Representation
// ============================================================================

struct CompiledSubPlan {
    steps: Vec<PlanStep>,
    payloads: BTreeMap<String, PlannedStepPayload>,
    confirmations: Vec<PlanConfirmation>,
    warnings: Vec<String>,
    interrupted_entities: Vec<String>,
    estimated_reclaim: Option<EstimatedReclaimRange>,
    has_direct_delete: bool,
    has_quarantine: bool,
}

// ============================================================================
// DesktopState Implementation
// ============================================================================

impl DesktopState {
    /// Lists all valid user custom playbooks in `<data_dir>/playbooks/*.yaml` with redacted
    /// portable export YAML and isolated `parse_warnings` for corrupt files (Spec 10 §8.2 & §9.1).
    pub fn list_user_playbooks(&self) -> Result<UserPlaybookListDto, CommandError> {
        let playbooks_dir = self.data_dir().playbooks_dir();
        let report = scan_playbooks_dir(&playbooks_dir).map_err(map_playbook_error)?;
        let env = self
            .rule_engine()
            .read()
            .map_err(|_| CommandError::new("internal_error", "rule_engine lock poisoned"))?
            .env()
            .clone();

        let mut parse_warnings = report.parse_warnings;
        let mut playbooks = Vec::with_capacity(report.playbooks.len());
        for entry in report.playbooks {
            let file_name = entry.file_name.clone();
            let (dto, warn_opt) = to_entry_dto(entry, &env);
            if let Some(warn_reason) = warn_opt {
                parse_warnings.push(PlaybookParseWarning {
                    file_name,
                    reason: warn_reason,
                });
            }
            playbooks.push(dto);
        }

        Ok(UserPlaybookListDto {
            playbooks_dir: report.playbooks_dir,
            playbooks,
            parse_warnings,
            allowed_recipes: ALL_PLAYBOOK_RECIPES
                .iter()
                .map(|r| r.as_str().to_string())
                .collect(),
        })
    }

    /// Validates, round-trip verifies, and atomically persists a user custom playbook into
    /// canonical `<data_dir>/playbooks/<id>.yaml` (supports structured definition or raw YAML import).
    pub fn save_user_playbook(
        &self,
        req: &SaveUserPlaybookRequest,
    ) -> Result<UserPlaybookEntryDto, CommandError> {
        let _write_guard = self
            .action_write_lock()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "action_write_lock poisoned"))?;

        let playbooks_dir = self.data_dir().playbooks_dir();
        let overwrite = req.overwrite.unwrap_or(true);

        let entry = match (&req.definition, &req.raw_yaml) {
            (Some(_), Some(_)) => {
                return Err(CommandError::new(
                    "invalid_request",
                    "save_user_playbook 不能同时传入 definition 与 raw_yaml，请二选一",
                ));
            }
            (None, None) => {
                return Err(CommandError::new(
                    "invalid_request",
                    "save_user_playbook 缺少 definition 或 raw_yaml",
                ));
            }
            (Some(def), None) => {
                if !overwrite && playbooks_dir.exists() {
                    if let Ok(existing) = load_playbook_by_id(&playbooks_dir, &def.id) {
                        return Err(CommandError::new(
                            "playbook_already_exists",
                            format!(
                                "剧本 '{}' 已存在（文件 {}），请勾选覆盖或更换剧本 ID",
                                existing.id, existing.file_name
                            ),
                        ));
                    }
                }
                save_playbook_to_dir(&playbooks_dir, def).map_err(map_playbook_error)?
            }
            (None, Some(raw)) => {
                import_playbook_yaml(&playbooks_dir, raw, overwrite).map_err(map_playbook_error)?
            }
        };

        let env = self
            .rule_engine()
            .read()
            .map_err(|_| CommandError::new("internal_error", "rule_engine lock poisoned"))?
            .env()
            .clone();

        if let Ok(mut audit) = AuditLogStore::open_in_data_dir(self.data_dir()) {
            let detail = serde_json::json!({
                "playbook_id": entry.id,
                "name": entry.name,
                "step_count": entry.step_count,
                "file_name": entry.file_name,
            })
            .to_string();
            let _ = audit.append(&NewAuditLog::success(
                AuditActionType::Custom("playbook_saved".to_string()),
                entry.file_path.clone(),
                detail,
                0,
            ));
        }

        let (dto, warn_opt) = to_entry_dto(entry, &env);
        if let Some(warn_reason) = warn_opt {
            return Err(CommandError::new(
                "playbook_redacted_export_failed",
                warn_reason,
            ));
        }
        Ok(dto)
    }

    /// Safely deletes a user custom playbook strictly inside canonical `<data_dir>/playbooks/`.
    pub fn delete_user_playbook(
        &self,
        playbook_id: &str,
    ) -> Result<DeleteUserPlaybookResultDto, CommandError> {
        let _write_guard = self
            .action_write_lock()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "action_write_lock poisoned"))?;

        let playbooks_dir = self.data_dir().playbooks_dir();
        let res =
            delete_playbook_from_dir(&playbooks_dir, playbook_id).map_err(map_playbook_error)?;

        if let Ok(mut audit) = AuditLogStore::open_in_data_dir(self.data_dir()) {
            let detail = serde_json::json!({
                "deleted_id": res.deleted_id,
                "file_name": res.file_name,
            })
            .to_string();
            let _ = audit.append(&NewAuditLog::success(
                AuditActionType::Custom("playbook_deleted".to_string()),
                res.file_path.clone(),
                detail,
                0,
            ));
        }

        Ok(DeleteUserPlaybookResultDto {
            deleted_id: res.deleted_id,
            file_name: res.file_name,
            file_path: res.file_path,
        })
    }

    /// Loads a saved user custom playbook from `<data_dir>/playbooks/` and compiles it into a
    /// standard immutable [`ActionPlan`] (`RecipeKind::CustomPlaybook`) cached in
    /// `DesktopState::action_plans` with SHA-256 fingerprint, 15-minute TTL, unified confirmation
    /// closure, and `AuditActionType::PlaybookExecute` settlement (Spec 10 §8.2 & §9.1).
    pub fn preview_user_playbook(
        &self,
        req: &PreviewUserPlaybookRequest,
    ) -> Result<ActionPlan, CommandError> {
        let guard = PathGuard::from_user_context(self.user_context());
        let rm = WindowsRestartManager;
        let vol_probe = WindowsVolumeProbe;
        let policy = req.quarantine_policy.unwrap_or(QuarantineModePolicy::Auto);
        let q_mgr = QuarantineManager::new(
            &guard,
            &rm,
            &vol_probe,
            QuarantineConfig {
                mode_policy: policy,
                ..QuarantineConfig::default()
            },
        );
        self.preview_user_playbook_with(req, &q_mgr, &rm)
    }

    /// Bridges `preview_software_plan(RecipeKind::CustomPlaybook)` directly into the playbook
    /// compiler (`options.playbook_id`).
    pub(crate) fn preview_user_playbook_from_plan_request_with<
        'a,
        L: LockInspector,
        V: VolumeProbe,
    >(
        &self,
        req: &PreviewSoftwarePlanRequest,
        q_mgr: &QuarantineManager<'a, L, V>,
    ) -> Result<ActionPlan, CommandError> {
        let playbook_id = req
            .options
            .get("playbook_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CommandError::new(
                    "invalid_request",
                    "执行 CustomPlaybook 预检时必须提供 options.playbook_id",
                )
            })?
            .to_string();
        let volume = (!req.volume.trim().is_empty()).then(|| req.volume.clone());
        let rm = WindowsRestartManager;
        self.preview_user_playbook_with(
            &PreviewUserPlaybookRequest {
                playbook_id,
                volume,
                quarantine_policy: req.quarantine_policy,
            },
            q_mgr,
            &rm,
        )
    }

    /// Testable entry point accepting injectable [`QuarantineManager`] and [`LockInspector`].
    pub(crate) fn preview_user_playbook_with<
        'a,
        L: LockInspector,
        V: VolumeProbe,
        L2: LockInspector,
    >(
        &self,
        req: &PreviewUserPlaybookRequest,
        q_mgr: &QuarantineManager<'a, L, V>,
        lock_inspector: &L2,
    ) -> Result<ActionPlan, CommandError> {
        let playbooks_dir = self.data_dir().playbooks_dir();
        let entry =
            load_playbook_by_id(&playbooks_dir, &req.playbook_id).map_err(map_playbook_error)?;
        let playbook = entry.definition;

        let raw_volume = req
            .volume
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(playbook.target_volume.as_deref())
            .ok_or_else(|| {
                CommandError::new(
                    "invalid_request",
                    format!(
                        "剧本 '{}' 未声明 target_volume，请在预检请求中显式指定目标卷（如 C:）",
                        playbook.id
                    ),
                )
            })?;
        let canonical_vol = normalize_volume(raw_volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;
        let quarantine_policy = req.quarantine_policy.unwrap_or(QuarantineModePolicy::Auto);

        let mut merged_steps: Vec<PlanStep> = Vec::new();
        let mut merged_payloads: BTreeMap<String, PlannedStepPayload> = BTreeMap::new();
        let mut merged_confirmations: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
        let mut merged_warnings: Vec<String> = Vec::new();
        let mut merged_interrupted: Vec<String> = Vec::new();
        let mut seen_interrupted: HashSet<String> = HashSet::new();
        let mut seen_mutated_paths: Vec<String> = Vec::new();
        let mut protected_duplicate_primaries: Vec<String> = Vec::new();

        let mut est_min_total: u64 = 0;
        let mut est_max_total: u64 = 0;
        let mut est_any = false;
        let mut est_confidence = EstimateConfidence::High;
        let mut any_direct_delete = false;
        let mut any_quarantine = false;

        for pb_step in &playbook.steps {
            let compiled = match self.compile_playbook_step(
                &canonical_vol,
                quarantine_policy,
                pb_step,
                q_mgr,
                lock_inspector,
            ) {
                Ok(Some(sub)) => sub,
                Ok(None) => {
                    merged_warnings.push(format!(
                        "剧本步骤 '{}'（{}）在卷 {} 上当前无可执行候选项，已跳过。",
                        pb_step.step_id,
                        pb_step.recipe_kind.as_str(),
                        canonical_vol
                    ));
                    continue;
                }
                Err(err) if is_skippable_empty_step_error(&err.code) => {
                    merged_warnings.push(format!(
                        "剧本步骤 '{}'（{}）跳过：{}",
                        pb_step.step_id,
                        pb_step.recipe_kind.as_str(),
                        err.message
                    ));
                    continue;
                }
                Err(err) => return Err(err),
            };

            let prefix = format!("pb-{}-", pb_step.step_id);
            let mut kept_step_ids: HashSet<String> = HashSet::new();

            for mut sub_step in compiled.steps {
                if sub_step.kind == PlanStepKind::SettleAndAudit {
                    continue;
                }
                let Some(payload) = compiled.payloads.get(&sub_step.step_id).cloned() else {
                    continue;
                };

                // Cross-step ancestor/descendant overlap check AND duplicate primary-never-lost
                // protection across multiple playbook steps (Part 3 P1-05):
                // 1. No two mutating steps may target identical or ancestor/descendant paths.
                // 2. No directory-mutating step may target a retained duplicate primary or its
                //    ancestor directory, and no DuplicateQuarantine step may rely on a retained
                //    primary already slated for deletion/quarantine by an earlier step.
                if let PlannedStepPayload::DuplicateQuarantine(dq) = &payload {
                    let primary_norm = dq.retained_primary_norm_path.as_str();
                    if seen_mutated_paths
                        .iter()
                        .any(|prev| paths_overlap_ancestor_or_descendant(prev, primary_norm))
                    {
                        merged_warnings.push(format!(
                            "剧本步骤 '{}' 重复文件副本 '{}' 的保留主本 '{}' 位于前置步骤待清理目录下，为守卫主本不灭已安全跳过。",
                            pb_step.step_id, dq.full_path, dq.retained_primary_path
                        ));
                        continue;
                    }
                }
                if let Some(target_path) = extract_exclusive_target_path(&payload) {
                    let norm = normalize_path_for_hash(target_path);
                    if seen_mutated_paths
                        .iter()
                        .any(|prev| paths_overlap_ancestor_or_descendant(prev, &norm))
                    {
                        merged_warnings.push(format!(
                            "剧本步骤 '{}' 目标路径 '{}' 与前置步骤存在相同或父子目录重叠，已自动去重跳过。",
                            pb_step.step_id, target_path
                        ));
                        continue;
                    }
                    if protected_duplicate_primaries
                        .iter()
                        .any(|prim| paths_overlap_ancestor_or_descendant(prim, &norm))
                    {
                        merged_warnings.push(format!(
                            "剧本步骤 '{}' 目标路径 '{}' 覆盖前置重复文件步骤的保留主本路径，为守卫主本不灭已安全跳过。",
                            pb_step.step_id, target_path
                        ));
                        continue;
                    }
                    seen_mutated_paths.push(norm);
                }
                if let PlannedStepPayload::DuplicateQuarantine(dq) = &payload {
                    protected_duplicate_primaries.push(dq.retained_primary_norm_path.clone());
                }

                let new_id = format!("{prefix}{}", sub_step.step_id);
                let remapped_deps: Vec<String> = sub_step
                    .depends_on
                    .into_iter()
                    .map(|d| format!("{prefix}{d}"))
                    .collect();

                // Honor `enabled_by_default: false` on the playbook step while preserving internal
                // `depends_on` closures when a user opts in.
                if !pb_step.enabled_by_default {
                    sub_step.default_enabled = false;
                    sub_step.required = false;
                }

                sub_step.step_id = new_id.clone();
                sub_step.depends_on = remapped_deps;
                sub_step
                    .params_preview
                    .insert("playbook_step_id".to_string(), pb_step.step_id.clone());
                sub_step.params_preview.insert(
                    "playbook_recipe".to_string(),
                    pb_step.recipe_kind.as_str().to_string(),
                );

                kept_step_ids.insert(new_id.clone());
                merged_steps.push(sub_step);
                merged_payloads.insert(new_id, payload);
            }

            if kept_step_ids.is_empty() {
                continue;
            }

            any_direct_delete |= compiled.has_direct_delete;
            any_quarantine |= compiled.has_quarantine;

            for conf in compiled.confirmations {
                let remapped_req: Vec<String> = conf
                    .required_by_step_ids
                    .into_iter()
                    .map(|sid| format!("{prefix}{sid}"))
                    .filter(|sid| kept_step_ids.contains(sid))
                    .collect();
                if remapped_req.is_empty() {
                    continue;
                }
                let entry = merged_confirmations
                    .entry(conf.key)
                    .or_insert_with(|| (conf.label, Vec::new()));
                for sid in remapped_req {
                    if !entry.1.contains(&sid) {
                        entry.1.push(sid);
                    }
                }
            }

            for ent in compiled.interrupted_entities {
                if seen_interrupted.insert(ent.clone()) {
                    merged_interrupted.push(ent);
                }
            }
            merged_warnings.extend(compiled.warnings);

            if let Some(est) = compiled.estimated_reclaim {
                est_any = true;
                est_min_total = est_min_total.saturating_add(est.min_bytes);
                est_max_total = est_max_total.saturating_add(est.max_bytes);
                est_confidence = min_confidence(est_confidence, est.confidence);
            }
        }

        if merged_steps.is_empty() {
            return Err(CommandError::with_detail(
                "playbook_no_actionable_steps",
                format!(
                    "剧本「{}」在卷 {} 上当前无可执行的有效候选项，未生成空计划",
                    playbook.name, canonical_vol
                ),
                merged_warnings.join("；"),
            ));
        }

        let all_reversible = merged_steps.iter().all(|s| s.reversible);
        let any_reversible = merged_steps.iter().any(|s| s.reversible);
        let reversibility = if all_reversible {
            PlanReversibility::Reversible
        } else if any_reversible {
            PlanReversibility::PartiallyReversible
        } else {
            PlanReversibility::Irreversible
        };

        merged_steps.push(PlanStep {
            step_id: PLAN_SETTLE_STEP_ID.to_string(),
            label: "结算自定义剧本空间变化并写入不可变审计日志".to_string(),
            kind: PlanStepKind::SettleAndAudit,
            required: true,
            default_enabled: true,
            critical: false,
            depends_on: Vec::new(),
            reversible: true,
            requires_elevation: false,
            confirmation_key: None,
            params_preview: BTreeMap::new(),
        });
        merged_payloads.insert(
            PLAN_SETTLE_STEP_ID.to_string(),
            PlannedStepPayload::SettleAndAudit,
        );

        let confirmations: Vec<PlanConfirmation> = merged_confirmations
            .into_iter()
            .map(|(key, (label, required_by_step_ids))| PlanConfirmation {
                key,
                label,
                required_by_step_ids,
            })
            .collect();

        let estimated_reclaim = est_any.then(|| EstimatedReclaimRange {
            min_bytes: est_min_total,
            max_bytes: est_max_total,
            confidence: est_confidence,
            basis: "custom_playbook_steps_sum".to_string(),
        });

        let scan_generation = self.current_scan_generation(&canonical_vol).unwrap_or(0);
        let created_at_ms = current_epoch_ms_desktop();
        let expires_at_ms = created_at_ms.saturating_add(DEFAULT_ACTION_PLAN_TTL_MS);
        let requires_elevation = merged_steps.iter().any(|s| s.requires_elevation);
        let target_identity = format!("playbook:{}", playbook.id);
        let effective_clean_mode = if any_direct_delete && !any_quarantine {
            Some(BatchCleanMode::DirectDelete)
        } else if any_quarantine {
            Some(BatchCleanMode::Quarantine)
        } else {
            None
        };

        let mut plan = ActionPlan {
            plan_id: generate_plan_uuid_v4(),
            recipe_kind: RecipeKind::CustomPlaybook,
            volume: canonical_vol,
            scan_generation,
            title: format!("自定义剧本：{}", playbook.name),
            created_at_ms,
            expires_at_ms,
            requires_elevation,
            reversibility,
            interrupted_entities: merged_interrupted,
            warnings: merged_warnings,
            confirmations,
            estimated_reclaim,
            steps: merged_steps,
            plan_fingerprint: String::new(),
        };
        plan.plan_fingerprint = compute_action_plan_fingerprint(
            &plan,
            &target_identity,
            effective_clean_mode,
            Some(quarantine_policy),
            &merged_payloads,
        );

        let cached = CachedActionPlan {
            plan: plan.clone(),
            state: PlanLifecycleState::Previewed,
            target_identity,
            payloads: merged_payloads,
            clean_mode: effective_clean_mode,
            quarantine_policy: Some(quarantine_policy),
        };
        self.cache_action_plan(cached, created_at_ms)?;
        Ok(plan)
    }

    // ------------------------------------------------------------------------
    // Per-Recipe Step Compilers (all 8 closed `PlaybookRecipeKind` variants)
    // ------------------------------------------------------------------------

    fn compile_playbook_step<'a, L: LockInspector, V: VolumeProbe, L2: LockInspector>(
        &self,
        canonical_vol: &str,
        quarantine_policy: QuarantineModePolicy,
        pb_step: &UserPlaybookStep,
        q_mgr: &QuarantineManager<'a, L, V>,
        lock_inspector: &L2,
    ) -> Result<Option<CompiledSubPlan>, CommandError> {
        match pb_step.recipe_kind {
            PlaybookRecipeKind::SoftwareSafeCache => self.compile_playbook_safe_cache_step(
                canonical_vol,
                quarantine_policy,
                pb_step,
                q_mgr,
            ),
            PlaybookRecipeKind::DormantProjectArtifacts => self.compile_playbook_dormant_step(
                canonical_vol,
                quarantine_policy,
                pb_step,
                q_mgr,
                lock_inspector,
            ),
            PlaybookRecipeKind::DockerWslSlim => {
                self.compile_playbook_docker_wsl_step(canonical_vol, pb_step)
            }
            PlaybookRecipeKind::WofInPlaceCompress => {
                self.compile_playbook_wof_step(canonical_vol, pb_step)
            }
            PlaybookRecipeKind::OneDriveDehydrate => {
                self.compile_playbook_onedrive_step(canonical_vol, pb_step)
            }
            PlaybookRecipeKind::ImColdMediaArchive => {
                self.compile_playbook_im_archive_step(canonical_vol, pb_step)
            }
            PlaybookRecipeKind::VersionFamilyQuarantine => self
                .compile_playbook_version_family_step(
                    canonical_vol,
                    quarantine_policy,
                    pb_step,
                    q_mgr,
                    lock_inspector,
                ),
            PlaybookRecipeKind::DuplicateQuarantine => self.compile_playbook_duplicate_step(
                canonical_vol,
                quarantine_policy,
                pb_step,
                q_mgr,
                lock_inspector,
            ),
        }
    }

    /// 1. `SoftwareSafeCache`: collects non-ignored 🟢 Safe caches across matching categories /
    ///    `software_ids`, preserving full `PathGuard`, `verify_path_safe_for_direct_clean`, and
    ///    `CONFIRM_DIRECT_DELETE_SAFE_CACHE` guardrails.
    fn compile_playbook_safe_cache_step<'a, L: LockInspector, V: VolumeProbe>(
        &self,
        canonical_vol: &str,
        quarantine_policy: QuarantineModePolicy,
        pb_step: &UserPlaybookStep,
        q_mgr: &QuarantineManager<'a, L, V>,
    ) -> Result<Option<CompiledSubPlan>, CommandError> {
        let clean_mode = match pb_step
            .params
            .get("clean_mode")
            .and_then(|v| v.as_str())
            .map(str::trim)
        {
            Some("direct_delete") => BatchCleanMode::DirectDelete,
            _ => BatchCleanMode::Quarantine,
        };
        let max_items = pb_step
            .params
            .get("max_items")
            .and_then(|v| v.as_u64())
            .unwrap_or(50)
            .clamp(1, 500) as usize;

        let allowed_categories: Option<HashSet<RuleCategory>> = pb_step
            .params
            .get("categories")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| serde_json::from_value::<RuleCategory>(v.clone()).ok())
                    .collect()
            })
            .filter(|s: &HashSet<RuleCategory>| !s.is_empty());

        let allowed_software_ids: Option<HashSet<String>> = pb_step
            .params
            .get("software_ids")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.trim().to_ascii_lowercase()))
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .filter(|s: &HashSet<String>| !s.is_empty());

        let ignored_paths = self.ignored_paths_snapshot();

        let raw_candidates: Vec<BatchCleanTargetInput> =
            {
                let cache = self.cached_scans().read().map_err(|_| {
                    CommandError::new("internal_error", "cached_scans lock poisoned")
                })?;
                let Some(cached) = cache.get(canonical_vol) else {
                    return Err(CommandError::new(
                        "not_scanned",
                        format!(
                            "卷 {canonical_vol} 尚未在当前会话扫描，请先执行扫描后再预检自定义剧本"
                        ),
                    ));
                };
                let engine = self.rule_engine().read().map_err(|_| {
                    CommandError::new("internal_error", "rule_engine lock poisoned")
                })?;
                let agg = aggregate_software_usage(
                    canonical_vol,
                    cached,
                    engine.env(),
                    engine.blacklist(),
                    &SoftwareAggregationRequest {
                        volume: canonical_vol.to_string(),
                        include_system: Some(true),
                        min_total_bytes: Some(0),
                        ..Default::default()
                    },
                    &ignored_paths,
                );
                let mut out = Vec::new();
                for group in agg.items {
                    if let Some(ref sw_filter) = allowed_software_ids {
                        if !sw_filter.contains(&group.software_id.to_ascii_lowercase()) {
                            continue;
                        }
                    }
                    if let Some(ref cat_filter) = allowed_categories {
                        if !cat_filter.contains(&group.category) {
                            continue;
                        }
                    }
                    for entry in group.entries {
                        if entry.role != SoftwareEntryRole::CacheSafe
                            || entry.is_ignored
                            || entry.is_nested_under_sibling
                            || entry.effective_bytes == 0
                        {
                            continue;
                        }
                        out.push(BatchCleanTargetInput {
                            path_hash: entry.path_hash,
                            full_path: entry.full_path,
                            identity: Some(entry.identity),
                            risk_state: RiskStateDto::Safe,
                            allocated_bytes: entry.effective_bytes,
                        });
                    }
                }
                out
            };

        let mut deduped = deduplicate_batch_targets(&raw_candidates);
        deduped.sort_by(|a, b| {
            b.allocated_bytes
                .cmp(&a.allocated_bytes)
                .then_with(|| a.full_path.cmp(&b.full_path))
        });
        deduped.truncate(max_items);

        let guard = PathGuard::from_user_context(self.user_context());
        let volume_snapshot = q_mgr.list_quarantine_volume_snapshot(canonical_vol).ok();
        let has_cross_drive = volume_snapshot
            .as_ref()
            .is_some_and(|s| !s.cross_drive_candidates.is_empty());

        let mut steps = Vec::new();
        let mut payloads = BTreeMap::new();
        let mut target_step_ids = Vec::new();
        let mut warnings = Vec::new();
        let mut total_bytes = 0u64;

        for target in deduped {
            let identity = target
                .identity
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| target.full_path.clone());

            if is_path_ignored(&target.full_path, &ignored_paths) {
                continue;
            }
            if !find_ignored_descendants(&target.full_path, &ignored_paths).is_empty() {
                warnings.push(format!(
                    "安全缓存步骤 '{}' 已跳过「{}」：包含被忽略子路径。",
                    pb_step.step_id, identity
                ));
                continue;
            }
            if let Some(reason) = self.verify_path_safe_for_direct_clean(
                canonical_vol,
                &target.full_path,
                "自定义剧本安全缓存清理",
            ) {
                warnings.push(format!("已跳过「{identity}」：{reason}"));
                continue;
            }

            let children_only = self.should_use_children_only_quarantine(&target.full_path);
            let source_path = Path::new(&target.full_path);
            let mut requires_elevation =
                path_requires_elevation_for_mutation(source_path, self.user_context());
            match guard.ensure_delete_scope_allowed_on_disk(source_path, children_only) {
                Ok(_) => {}
                Err(ref err) if is_permission_denied_action_error(err) => {
                    requires_elevation = true;
                    if let Err(lex_err) =
                        guard.ensure_delete_scope_allowed(&target.full_path, children_only)
                    {
                        warnings.push(format!("已跳过「{identity}」：{lex_err}"));
                        continue;
                    }
                }
                Err(err) => {
                    warnings.push(format!("已跳过「{identity}」：{err}"));
                    continue;
                }
            }

            let step_idx = target_step_ids.len() + 1;
            let step_id = format!("safe-cache-{step_idx:03}");
            let mut params_preview = BTreeMap::new();
            params_preview.insert("path".to_string(), target.full_path.clone());
            params_preview.insert("identity".to_string(), identity.clone());
            params_preview.insert("bytes".to_string(), target.allocated_bytes.to_string());
            params_preview.insert(
                "clean_mode".to_string(),
                match clean_mode {
                    BatchCleanMode::DirectDelete => "direct_delete",
                    BatchCleanMode::Quarantine => "quarantine",
                }
                .to_string(),
            );

            steps.push(PlanStep {
                step_id: step_id.clone(),
                label: match clean_mode {
                    BatchCleanMode::DirectDelete => format!("直接彻底清理 {identity}"),
                    BatchCleanMode::Quarantine => format!("移入隔离区 {identity}"),
                },
                kind: match clean_mode {
                    BatchCleanMode::DirectDelete => PlanStepKind::DirectDeleteTarget,
                    BatchCleanMode::Quarantine => PlanStepKind::QuarantineTarget,
                },
                required: false,
                default_enabled: true,
                critical: false,
                depends_on: Vec::new(),
                reversible: clean_mode == BatchCleanMode::Quarantine,
                requires_elevation,
                confirmation_key: (clean_mode == BatchCleanMode::DirectDelete)
                    .then(|| CONFIRM_DIRECT_DELETE_SAFE_CACHE.to_string()),
                params_preview,
            });
            payloads.insert(
                step_id.clone(),
                PlannedStepPayload::SafeCache(SafeCacheStepPayload {
                    full_path: target.full_path,
                    identity,
                    children_only,
                    clean_mode,
                    quarantine_policy,
                    expected_bytes: target.allocated_bytes,
                }),
            );
            target_step_ids.push(step_id);
            total_bytes = total_bytes.saturating_add(target.allocated_bytes);
        }

        if target_step_ids.is_empty() {
            return Ok(None);
        }

        let is_same_drive_only = clean_mode == BatchCleanMode::Quarantine
            && (quarantine_policy == QuarantineModePolicy::ForceSameDrive
                || (quarantine_policy == QuarantineModePolicy::Auto && !has_cross_drive));
        if is_same_drive_only {
            warnings.push(format!(
                "当前隔离策略将采用同盘暂存，{canonical_vol} 不会立即释放可用空间，需在隔离区手动清空后才彻底释放。"
            ));
        }

        let confirmations = if clean_mode == BatchCleanMode::DirectDelete {
            vec![PlanConfirmation {
                key: CONFIRM_DIRECT_DELETE_SAFE_CACHE.to_string(),
                label: "确认直接彻底删除所选安全缓存（跳过隔离区，不可恢复）".to_string(),
                required_by_step_ids: target_step_ids,
            }]
        } else {
            Vec::new()
        };

        let estimated_reclaim = if is_same_drive_only {
            Some(EstimatedReclaimRange {
                min_bytes: 0,
                max_bytes: 0,
                confidence: EstimateConfidence::High,
                basis: "same_drive_quarantine_staged".to_string(),
            })
        } else {
            Some(EstimatedReclaimRange {
                min_bytes: total_bytes,
                max_bytes: total_bytes,
                confidence: EstimateConfidence::Medium,
                basis: "safe_cache_sum".to_string(),
            })
        };

        Ok(Some(CompiledSubPlan {
            steps,
            payloads,
            confirmations,
            warnings,
            interrupted_entities: Vec::new(),
            estimated_reclaim,
            has_direct_delete: clean_mode == BatchCleanMode::DirectDelete,
            has_quarantine: clean_mode == BatchCleanMode::Quarantine,
        }))
    }

    /// 2. `DormantProjectArtifacts`: strictly quarantine-only, honoring `ecosystems`,
    ///    `min_dormant_days`, `min_bytes`, `include_python_venv`, and `high_confidence_only`.
    fn compile_playbook_dormant_step<'a, L: LockInspector, V: VolumeProbe, L2: LockInspector>(
        &self,
        canonical_vol: &str,
        quarantine_policy: QuarantineModePolicy,
        pb_step: &UserPlaybookStep,
        q_mgr: &QuarantineManager<'a, L, V>,
        lock_inspector: &L2,
    ) -> Result<Option<CompiledSubPlan>, CommandError> {
        let ecosystems = parse_playbook_ecosystems(pb_step.params.get("ecosystems"));
        let min_dormant_days = pb_step
            .params
            .get("min_dormant_days")
            .and_then(|v| v.as_u64())
            .and_then(|v| u32::try_from(v).ok());
        let min_bytes = pb_step.params.get("min_bytes").and_then(|v| v.as_u64());
        let include_python_venv = pb_step
            .params
            .get("include_python_venv")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let high_confidence_only = pb_step
            .params
            .get("high_confidence_only")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let report = self.discover_dormant_projects_with(
            &DiscoverDormantProjectsRequest {
                volume: canonical_vol.to_string(),
                min_dormant_days,
                min_bytes,
                ecosystems: ecosystems.clone(),
                include_unknown_activity: Some(!high_confidence_only),
            },
            lock_inspector,
            None,
        )?;

        let chosen_paths: Vec<String> = report
            .items
            .into_iter()
            .filter(|item| {
                if !include_python_venv && item.ecosystem == ProjectEcosystem::Python {
                    return false;
                }
                if high_confidence_only
                    && (item.detection_confidence != ArtifactConfidence::High
                        || item.activity.confidence != ArtifactConfidence::High)
                {
                    return false;
                }
                true
            })
            .map(|item| item.artifact_path)
            .collect();

        if chosen_paths.is_empty() {
            return Ok(None);
        }

        let mut options = BTreeMap::new();
        if let Some(d) = min_dormant_days {
            options.insert("min_dormant_days".to_string(), serde_json::json!(d));
        }
        if let Some(b) = min_bytes {
            options.insert("min_bytes".to_string(), serde_json::json!(b));
        }
        if let Some(ref ecos) = ecosystems {
            options.insert("ecosystems".to_string(), serde_json::json!(ecos));
        }
        options.insert(
            "include_unknown_activity".to_string(),
            serde_json::json!(!high_confidence_only),
        );
        options.insert(
            "artifact_paths".to_string(),
            serde_json::json!(chosen_paths),
        );

        let sub_plan = self.preview_dormant_projects_plan_with(
            &PreviewSoftwarePlanRequest {
                recipe_kind: RecipeKind::DormantProjectArtifacts,
                volume: canonical_vol.to_string(),
                software_id: None,
                clean_mode: Some(BatchCleanMode::Quarantine),
                quarantine_policy: Some(quarantine_policy),
                target_path: None,
                options,
            },
            q_mgr,
            lock_inspector,
            None,
        )?;
        self.pop_compiled_sub_plan(&sub_plan.plan_id, false, true)
            .map(Some)
    }

    /// 3. `DockerWslSlim`: delegates to `preview_docker_wsl_slim_plan`, mapping `keep_storage`,
    ///    `until`, `distros`, `prune_builder`, `prune_dangling_images`, and `compact_vhdx`.
    fn compile_playbook_docker_wsl_step(
        &self,
        canonical_vol: &str,
        pb_step: &UserPlaybookStep,
    ) -> Result<Option<CompiledSubPlan>, CommandError> {
        let prune_builder = pb_step
            .params
            .get("prune_builder")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let prune_dangling_images = pb_step
            .params
            .get("prune_dangling_images")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let compact_vhdx = pb_step
            .params
            .get("compact_vhdx")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);

        let mut options = BTreeMap::new();
        if let Some(raw_keep) = pb_step.params.get("keep_storage").and_then(|v| v.as_str()) {
            if let Some(mb) = parse_size_to_mb(raw_keep) {
                options.insert("keep_storage_mb".to_string(), serde_json::json!(mb));
            }
        }
        if let Some(raw_until) = pb_step.params.get("until").and_then(|v| v.as_str()) {
            if let Some(hours) = parse_duration_to_hours(raw_until) {
                options.insert("until_hours".to_string(), serde_json::json!(hours));
            }
        }

        let report = self.probe_docker_wsl()?;
        let mut effective_compact_vhdx = compact_vhdx;
        let mut zero_distro_warning: Option<String> = None;
        if let Some(distros) = pb_step.params.get("distros").and_then(|v| v.as_array()) {
            let wanted: HashSet<String> = distros
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.trim().to_ascii_lowercase()))
                .filter(|s| !s.is_empty())
                .collect();
            if !wanted.is_empty() {
                let matching_vhdx: Vec<String> = report
                    .vhdx_disks
                    .iter()
                    .filter(|d| {
                        d.distro_name
                            .as_deref()
                            .is_some_and(|n| wanted.contains(&n.to_ascii_lowercase()))
                    })
                    .map(|d| d.path.clone())
                    .collect();
                if matching_vhdx.is_empty() {
                    // Fail closed: NEVER omit `vhdx_paths` and fall back to compacting ALL .vhdx
                    // disks when the user explicitly scoped `distros` and zero disks matched!
                    effective_compact_vhdx = false;
                    zero_distro_warning = Some(format!(
                        "剧本步骤 '{}' 指定的 WSL 发行版未在本机匹配到任何 .vhdx，已安全跳过虚拟盘压缩（绝不回退全量 .vhdx）。",
                        pb_step.step_id
                    ));
                } else {
                    options.insert("vhdx_paths".to_string(), serde_json::json!(matching_vhdx));
                }
            }
        }

        if !prune_builder && !prune_dangling_images && !effective_compact_vhdx {
            return Ok(None);
        }

        let sub_plan = self.preview_docker_wsl_slim_plan_from_report(
            &PreviewSoftwarePlanRequest {
                recipe_kind: RecipeKind::DockerWslSlim,
                volume: canonical_vol.to_string(),
                software_id: None,
                clean_mode: None,
                quarantine_policy: None,
                target_path: None,
                options,
            },
            &report,
        )?;
        let mut sub = self.pop_compiled_sub_plan(&sub_plan.plan_id, false, false)?;
        if let Some(warn) = zero_distro_warning {
            sub.warnings.push(warn);
        }

        // Honor explicit boolean toggles in playbook params while keeping `StopWsl` paired with
        // `CompactVhdx`.
        let mut removed_ids: HashSet<String> = HashSet::new();
        sub.steps.retain(|s| {
            let keep = match sub.payloads.get(&s.step_id) {
                Some(PlannedStepPayload::DockerBuilderPrune(_)) => prune_builder,
                Some(PlannedStepPayload::DockerImagePruneDangling(_)) => prune_dangling_images,
                Some(
                    PlannedStepPayload::StopWslAndVerifyLocks(_)
                    | PlannedStepPayload::CompactVhdx(_),
                ) => effective_compact_vhdx,
                _ => true,
            };
            if !keep {
                removed_ids.insert(s.step_id.clone());
            }
            keep
        });
        for id in &removed_ids {
            sub.payloads.remove(id);
        }
        for s in &mut sub.steps {
            s.depends_on.retain(|d| !removed_ids.contains(d));
        }

        let has_actionable = sub.steps.iter().any(|s| {
            !matches!(
                s.kind,
                PlanStepKind::SettleAndAudit | PlanStepKind::HealthCheck
            )
        });
        if !has_actionable {
            return Ok(None);
        }
        Ok(Some(sub))
    }

    /// 4. `WofInPlaceCompress`: compiles WOF compression for matching software install dirs on
    ///    `canonical_vol` respecting `algorithm`, `software_ids`, and `min_saving_ratio`.
    fn compile_playbook_wof_step(
        &self,
        canonical_vol: &str,
        pb_step: &UserPlaybookStep,
    ) -> Result<Option<CompiledSubPlan>, CommandError> {
        let algorithm = pb_step
            .params
            .get("algorithm")
            .and_then(|v| v.as_str())
            .unwrap_or("xpress8k")
            .to_string();
        let min_saving_ratio = pb_step
            .params
            .get("min_saving_ratio")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.05);
        let allowed_sw: Option<HashSet<String>> = pb_step
            .params
            .get("software_ids")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.trim().to_ascii_lowercase()))
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .filter(|s: &HashSet<String>| !s.is_empty());

        let ignored_paths = self.ignored_paths_snapshot();
        let candidate_dirs: Vec<String> =
            {
                let cache = self.cached_scans().read().map_err(|_| {
                    CommandError::new("internal_error", "cached_scans lock poisoned")
                })?;
                let Some(cached) = cache.get(canonical_vol) else {
                    return Err(CommandError::new(
                        "not_scanned",
                        format!(
                        "卷 {canonical_vol} 尚未在当前会话扫描，请先执行扫描后再预检 WOF 压缩剧本"
                    ),
                    ));
                };
                let engine = self.rule_engine().read().map_err(|_| {
                    CommandError::new("internal_error", "rule_engine lock poisoned")
                })?;
                let agg = aggregate_software_usage(
                    canonical_vol,
                    cached,
                    engine.env(),
                    engine.blacklist(),
                    &SoftwareAggregationRequest {
                        volume: canonical_vol.to_string(),
                        include_system: Some(false),
                        min_total_bytes: Some(100 * 1024 * 1024),
                        ..Default::default()
                    },
                    &ignored_paths,
                );
                let mut dirs = Vec::new();
                for g in agg.items {
                    if let Some(ref sw) = allowed_sw {
                        if !sw.contains(&g.software_id.to_ascii_lowercase()) {
                            continue;
                        }
                    }
                    for e in g.entries {
                        if e.role == SoftwareEntryRole::InstallBody
                            && !e.is_ignored
                            && !e.is_nested_under_sibling
                        {
                            dirs.push(e.full_path);
                        }
                    }
                }
                dirs.truncate(5);
                dirs
            };

        let mut combined_steps = Vec::new();
        let mut combined_payloads = BTreeMap::new();
        let mut combined_confirmations = Vec::new();
        let mut combined_warnings = Vec::new();
        let mut total_min = 0u64;
        let mut total_max = 0u64;
        let mut any_est = false;

        for (idx, dir) in candidate_dirs.into_iter().enumerate() {
            let mut options = BTreeMap::new();
            options.insert("algorithm".to_string(), serde_json::json!(algorithm));
            let res = self.preview_wof_compress_plan(&PreviewSoftwarePlanRequest {
                recipe_kind: RecipeKind::WofInPlaceCompress,
                volume: canonical_vol.to_string(),
                software_id: None,
                clean_mode: None,
                quarantine_policy: None,
                target_path: Some(dir.clone()),
                options,
            });
            let Ok(sub_plan) = res else {
                continue;
            };
            let sub = self.pop_compiled_sub_plan(&sub_plan.plan_id, false, false)?;
            // Respect min_saving_ratio when estimate available.
            if let Some(ref est) = sub.estimated_reclaim {
                let target_bytes = sub
                    .steps
                    .iter()
                    .find_map(|s| {
                        s.params_preview
                            .get("eligible_physical_bytes")
                            .and_then(|v| v.parse::<u64>().ok())
                    })
                    .unwrap_or(0);
                if target_bytes > 0
                    && (est.max_bytes as f64 / target_bytes as f64) < min_saving_ratio
                {
                    combined_warnings.push(format!(
                        "WOF 步骤 '{}' 跳过「{}」：预计压缩节省比例低于 {:.0}%。",
                        pb_step.step_id,
                        dir,
                        min_saving_ratio * 100.0
                    ));
                    continue;
                }
                any_est = true;
                total_min = total_min.saturating_add(est.min_bytes);
                total_max = total_max.saturating_add(est.max_bytes);
            }
            let sub_prefix = format!("t{idx:02}-");
            for mut st in sub.steps {
                if st.kind == PlanStepKind::SettleAndAudit {
                    continue;
                }
                if let Some(p) = sub.payloads.get(&st.step_id).cloned() {
                    let nid = format!("{sub_prefix}{}", st.step_id);
                    st.depends_on = st
                        .depends_on
                        .into_iter()
                        .map(|d| format!("{sub_prefix}{d}"))
                        .collect();
                    st.step_id = nid.clone();
                    combined_steps.push(st);
                    combined_payloads.insert(nid, p);
                }
            }
            for mut c in sub.confirmations {
                c.required_by_step_ids = c
                    .required_by_step_ids
                    .into_iter()
                    .map(|id| format!("{sub_prefix}{id}"))
                    .collect();
                combined_confirmations.push(c);
            }
            combined_warnings.extend(sub.warnings);
        }

        if combined_steps.is_empty() {
            return Ok(None);
        }

        Ok(Some(CompiledSubPlan {
            steps: combined_steps,
            payloads: combined_payloads,
            confirmations: combined_confirmations,
            warnings: combined_warnings,
            interrupted_entities: Vec::new(),
            estimated_reclaim: any_est.then(|| EstimatedReclaimRange {
                min_bytes: total_min,
                max_bytes: total_max,
                confidence: EstimateConfidence::Medium,
                basis: "wof_stratified_sampling".to_string(),
            }),
            has_direct_delete: false,
            has_quarantine: false,
        }))
    }

    /// 5. `OneDriveDehydrate`: delegates strictly to `preview_onedrive_dehydrate_plan` (`IN_SYNC`
    ///    hard gate + `confirm_unpin_onedrive_files` when `include_pinned == true`).
    fn compile_playbook_onedrive_step(
        &self,
        canonical_vol: &str,
        pb_step: &UserPlaybookStep,
    ) -> Result<Option<CompiledSubPlan>, CommandError> {
        let mut options = BTreeMap::new();
        for key in ["min_age_days", "min_file_bytes", "include_pinned"] {
            if let Some(val) = pb_step.params.get(key) {
                options.insert(key.to_string(), val.clone());
            }
        }
        let sub_plan = self.preview_onedrive_dehydrate_plan(&PreviewSoftwarePlanRequest {
            recipe_kind: RecipeKind::OneDriveDehydrate,
            volume: canonical_vol.to_string(),
            software_id: None,
            clean_mode: None,
            quarantine_policy: None,
            target_path: None,
            options,
        })?;
        let mut sub = self.pop_compiled_sub_plan(&sub_plan.plan_id, false, false)?;

        // Optional relative subpath filtering under sync root.
        if let Some(subpaths) = pb_step.params.get("subpaths").and_then(|v| v.as_array()) {
            let wanted: Vec<String> = subpaths
                .iter()
                .filter_map(|v| {
                    v.as_str()
                        .map(|s| s.trim().replace('/', "\\").to_ascii_lowercase())
                })
                .filter(|s| !s.is_empty())
                .collect();
            if !wanted.is_empty() {
                sub.steps.retain(|s| {
                    let Some(PlannedStepPayload::OneDriveDehydrate(od)) =
                        sub.payloads.get(&s.step_id)
                    else {
                        return true;
                    };
                    let folder_lower = od.folder_path.to_ascii_lowercase();
                    let sync_lower = od
                        .sync_root_path
                        .trim_end_matches('\\')
                        .to_ascii_lowercase();
                    let rel = folder_lower
                        .strip_prefix(&sync_lower)
                        .unwrap_or(&folder_lower)
                        .trim_start_matches('\\');
                    wanted
                        .iter()
                        .any(|w| rel == w || rel.starts_with(&format!("{w}\\")))
                });
            }
        }

        let has_actionable = sub
            .steps
            .iter()
            .any(|s| s.kind != PlanStepKind::SettleAndAudit);
        if !has_actionable {
            return Ok(None);
        }
        Ok(Some(sub))
    }

    /// 6. `ImColdMediaArchive`: delegates to `discover_im_cold_media` +
    ///    `preview_im_cold_media_archive_plan` (whitelist media subtrees only, NEVER `.db`).
    fn compile_playbook_im_archive_step(
        &self,
        canonical_vol: &str,
        pb_step: &UserPlaybookStep,
    ) -> Result<Option<CompiledSubPlan>, CommandError> {
        let min_age_days = pb_step
            .params
            .get("min_age_days")
            .and_then(|v| v.as_u64())
            .and_then(|v| u32::try_from(v).ok());
        let min_file_bytes = pb_step
            .params
            .get("min_file_bytes")
            .and_then(|v| v.as_u64());
        let preferred_target_drive = pb_step
            .params
            .get("dest_volume")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        let categories = match parse_playbook_im_categories(pb_step.params.get("categories"))? {
            ImCategoryFilter::DefaultAll => None,
            ImCategoryFilter::EmptyExplicit => return Ok(None),
            ImCategoryFilter::Explicit(cats) => Some(cats),
        };
        let allowed_clients = match parse_playbook_im_clients(pb_step.params.get("clients"))? {
            ImClientFilter::DefaultAll => None,
            ImClientFilter::EmptyExplicit => return Ok(None),
            ImClientFilter::Explicit(clients) => Some(clients),
        };

        let report = self.discover_im_cold_media(&DiscoverImColdMediaRequest {
            volume: Some(canonical_vol.to_string()),
            app_kind: None,
            min_age_days,
            min_file_bytes,
            categories: categories.clone(),
            preferred_target_drive: preferred_target_drive.clone(),
            max_files_per_account: Some(50),
        })?;

        let mut combined_steps = Vec::new();
        let mut combined_payloads = BTreeMap::new();
        let mut combined_confirmations = Vec::new();
        let mut combined_warnings = Vec::new();
        let mut combined_interrupted = Vec::new();
        let mut total_min = 0u64;
        let mut total_max = 0u64;
        let mut any_est = false;

        for (idx, account) in report.accounts.into_iter().enumerate() {
            if account.total_candidate_files == 0 {
                continue;
            }
            if let Some(ref clients) = allowed_clients {
                if !clients.contains(&account.app_kind) {
                    continue;
                }
            }
            let mut options = BTreeMap::new();
            options.insert(
                "source_root".to_string(),
                serde_json::json!(account.source_root),
            );
            options.insert("app_kind".to_string(), serde_json::json!(account.app_kind));
            if let Some(d) = min_age_days {
                options.insert("min_age_days".to_string(), serde_json::json!(d));
            }
            if let Some(b) = min_file_bytes {
                options.insert("min_file_bytes".to_string(), serde_json::json!(b));
            }
            if let Some(ref cats) = categories {
                options.insert("categories".to_string(), serde_json::json!(cats));
            }
            if let Some(ref dest) = preferred_target_drive {
                options.insert("target_drive".to_string(), serde_json::json!(dest));
            }

            let sub_plan =
                self.preview_im_cold_media_archive_plan(&PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::ImColdMediaArchive,
                    volume: canonical_vol.to_string(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: None,
                    options,
                })?;
            let sub = self.pop_compiled_sub_plan(&sub_plan.plan_id, false, false)?;
            let sub_prefix = format!("acc{idx:02}-");
            for mut st in sub.steps {
                if st.kind == PlanStepKind::SettleAndAudit {
                    continue;
                }
                if let Some(p) = sub.payloads.get(&st.step_id).cloned() {
                    let nid = format!("{sub_prefix}{}", st.step_id);
                    st.depends_on = st
                        .depends_on
                        .into_iter()
                        .map(|d| format!("{sub_prefix}{d}"))
                        .collect();
                    st.step_id = nid.clone();
                    combined_steps.push(st);
                    combined_payloads.insert(nid, p);
                }
            }
            for mut c in sub.confirmations {
                c.required_by_step_ids = c
                    .required_by_step_ids
                    .into_iter()
                    .map(|id| format!("{sub_prefix}{id}"))
                    .collect();
                combined_confirmations.push(c);
            }
            combined_interrupted.extend(sub.interrupted_entities);
            combined_warnings.extend(sub.warnings);
            if let Some(est) = sub.estimated_reclaim {
                any_est = true;
                total_min = total_min.saturating_add(est.min_bytes);
                total_max = total_max.saturating_add(est.max_bytes);
            }
        }

        if combined_steps.is_empty() {
            return Ok(None);
        }

        Ok(Some(CompiledSubPlan {
            steps: combined_steps,
            payloads: combined_payloads,
            confirmations: combined_confirmations,
            warnings: combined_warnings,
            interrupted_entities: combined_interrupted,
            estimated_reclaim: any_est.then(|| EstimatedReclaimRange {
                min_bytes: total_min,
                max_bytes: total_max,
                confidence: EstimateConfidence::High,
                basis: "im_cold_media_archive".to_string(),
            }),
            has_direct_delete: false,
            has_quarantine: false,
        }))
    }

    /// 7. `VersionFamilyQuarantine`: delegates to `preview_version_family_quarantine_plan_with`
    ///    (strictly quarantine-only, active versions hard-protected).
    fn compile_playbook_version_family_step<
        'a,
        L: LockInspector,
        V: VolumeProbe,
        L2: LockInspector,
    >(
        &self,
        canonical_vol: &str,
        quarantine_policy: QuarantineModePolicy,
        pb_step: &UserPlaybookStep,
        q_mgr: &QuarantineManager<'a, L, V>,
        lock_inspector: &L2,
    ) -> Result<Option<CompiledSubPlan>, CommandError> {
        let mut options = BTreeMap::new();
        if let Some(raw_kinds) = pb_step
            .params
            .get("family_kinds")
            .and_then(|v| v.as_array())
        {
            let parsed: Vec<VersionFamilyKind> = raw_kinds
                .iter()
                .filter_map(|v| serde_json::from_value::<VersionFamilyKind>(v.clone()).ok())
                .collect();
            if !parsed.is_empty() {
                options.insert("family_kinds".to_string(), serde_json::json!(parsed));
            }
        }
        if let Some(keep_recent_days) = pb_step
            .params
            .get("keep_recent_days")
            .and_then(|v| v.as_u64())
        {
            options.insert(
                "keep_recent_days".to_string(),
                serde_json::json!(keep_recent_days),
            );
            options.insert(
                "jetbrains_recent_protect_days".to_string(),
                serde_json::json!(keep_recent_days),
            );
            options.insert(
                "sdk_recent_protect_days".to_string(),
                serde_json::json!(keep_recent_days),
            );
        }
        if let Some(keep_count) = pb_step.params.get("keep_count").and_then(|v| v.as_u64()) {
            options.insert("keep_count".to_string(), serde_json::json!(keep_count));
        }

        let sub_plan = self.preview_version_family_quarantine_plan_with(
            &PreviewSoftwarePlanRequest {
                recipe_kind: RecipeKind::VersionFamilyQuarantine,
                volume: canonical_vol.to_string(),
                software_id: None,
                clean_mode: Some(BatchCleanMode::Quarantine),
                quarantine_policy: Some(quarantine_policy),
                target_path: None,
                options,
            },
            q_mgr,
            lock_inspector,
            None,
            None,
        )?;
        self.pop_compiled_sub_plan(&sub_plan.plan_id, false, true)
            .map(Some)
    }

    /// 8. `DuplicateQuarantine`: runs `discover_duplicate_files` then delegates strictly to
    ///    `preview_duplicate_quarantine_plan_with` (quarantine-only, zero hardlink merge,
    ///    primary-never-lost iron law enforced both at preview and execution).
    fn compile_playbook_duplicate_step<'a, L: LockInspector, V: VolumeProbe, L2: LockInspector>(
        &self,
        canonical_vol: &str,
        quarantine_policy: QuarantineModePolicy,
        pb_step: &UserPlaybookStep,
        q_mgr: &QuarantineManager<'a, L, V>,
        lock_inspector: &L2,
    ) -> Result<Option<CompiledSubPlan>, CommandError> {
        let retention_policy = pb_step
            .params
            .get("retention_policy")
            .and_then(|v| serde_json::from_value::<DuplicateRetentionPolicy>(v.clone()).ok())
            .unwrap_or(DuplicateRetentionPolicy::KeepOldest);
        let min_file_bytes = pb_step
            .params
            .get("min_file_bytes")
            .and_then(|v| v.as_u64());
        let max_groups = pb_step
            .params
            .get("max_groups")
            .and_then(|v| v.as_u64())
            .and_then(|v| usize::try_from(v).ok());
        let scope_path = match pb_step.params.get("scope_subpath").and_then(|v| v.as_str()) {
            Some(raw) => {
                let sub = raw.trim();
                if sub.is_empty() {
                    None
                } else {
                    if !core_rules::is_safe_relative_subdir(sub) {
                        return Err(CommandError::new(
                            "playbook_invalid_param",
                            format!(
                                "剧本步骤 '{}' 的 scope_subpath '{}' 不是安全相对子路径",
                                pb_step.step_id, sub
                            ),
                        ));
                    }
                    Some(format!(
                        r"{canonical_vol}\{}",
                        sub.replace('/', "\\").trim_start_matches('\\')
                    ))
                }
            }
            None => None,
        };

        let report = self.discover_duplicate_files(&DiscoverDuplicateFilesRequest {
            volume: canonical_vol.to_string(),
            scope_path,
            min_file_bytes,
            max_groups,
            retention_policy: Some(retention_policy),
            task_id: None,
        })?;

        if report.groups.is_empty() {
            return Ok(None);
        }

        let mut options = BTreeMap::new();
        options.insert(
            "discovery_id".to_string(),
            serde_json::json!(report.discovery_id),
        );
        options.insert(
            "retention_policy".to_string(),
            serde_json::json!(retention_policy),
        );

        let sub_plan = self.preview_duplicate_quarantine_plan_with(
            &PreviewSoftwarePlanRequest {
                recipe_kind: RecipeKind::DuplicateQuarantine,
                volume: canonical_vol.to_string(),
                software_id: None,
                clean_mode: Some(BatchCleanMode::Quarantine),
                quarantine_policy: Some(quarantine_policy),
                target_path: None,
                options,
            },
            q_mgr,
            lock_inspector,
        )?;
        self.pop_compiled_sub_plan(&sub_plan.plan_id, false, true)
            .map(Some)
    }

    /// Removes a freshly constructed temporary sub-plan from `DesktopState::action_plans` so only
    /// the merged parent `CustomPlaybook` plan stays cached and executable.
    fn pop_compiled_sub_plan(
        &self,
        sub_plan_id: &str,
        has_direct_delete: bool,
        has_quarantine: bool,
    ) -> Result<CompiledSubPlan, CommandError> {
        let mut plans = self
            .action_plans()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "action_plans lock poisoned"))?;
        let entry = plans.remove(sub_plan_id).ok_or_else(|| {
            CommandError::new(
                "internal_error",
                format!("内部编译错误：未能提取子计划 '{sub_plan_id}'"),
            )
        })?;
        Ok(CompiledSubPlan {
            steps: entry.plan.steps,
            payloads: entry.payloads,
            confirmations: entry.plan.confirmations,
            warnings: entry.plan.warnings,
            interrupted_entities: entry.plan.interrupted_entities,
            estimated_reclaim: entry.plan.estimated_reclaim,
            has_direct_delete,
            has_quarantine,
        })
    }
}

// ============================================================================
// Pure Helpers
// ============================================================================

fn to_entry_dto(
    entry: PlaybookFileEntry,
    env: &core_rules::EnvContext,
) -> (UserPlaybookEntryDto, Option<String>) {
    match export_playbook_yaml_redacted(&entry.definition, env) {
        Ok(redacted_export_yaml) => (
            UserPlaybookEntryDto {
                id: entry.id,
                name: entry.name,
                description: entry.description,
                target_volume: entry.target_volume,
                step_count: entry.step_count,
                file_name: entry.file_name,
                file_path: entry.file_path,
                raw_yaml: entry.raw_yaml,
                redacted_export_yaml,
                definition: entry.definition,
            },
            None,
        ),
        Err(err) => {
            // Fail closed (Part 3 P2-01): NEVER fall back to unredacted `entry.raw_yaml` inside
            // `redacted_export_yaml`.
            let reason = format!(
                "脱敏导出剧本 '{}' 失败（已按 Fail-Closed 阻断未脱敏回退）：{err}",
                entry.id
            );
            (
                UserPlaybookEntryDto {
                    id: entry.id,
                    name: entry.name,
                    description: entry.description,
                    target_volume: entry.target_volume,
                    step_count: entry.step_count,
                    file_name: entry.file_name,
                    file_path: entry.file_path,
                    raw_yaml: entry.raw_yaml,
                    redacted_export_yaml: String::new(),
                    definition: entry.definition,
                },
                Some(reason),
            )
        }
    }
}

fn paths_overlap_ancestor_or_descendant(norm_a: &str, norm_b: &str) -> bool {
    if norm_a == norm_b {
        return true;
    }
    (norm_a.len() > norm_b.len()
        && norm_a.starts_with(norm_b)
        && norm_a.as_bytes()[norm_b.len()] == b'\\')
        || (norm_b.len() > norm_a.len()
            && norm_b.starts_with(norm_a)
            && norm_b.as_bytes()[norm_a.len()] == b'\\')
}

fn map_playbook_error(err: PlaybookError) -> CommandError {
    CommandError::new(err.code(), err.to_string())
}

fn is_skippable_empty_step_error(code: &str) -> bool {
    matches!(
        code,
        "no_eligible_targets"
            | "no_dormant_artifacts"
            | "no_dehydratable_candidates"
            | "no_version_families"
            | "no_duplicates_selected"
            | "no_duplicate_groups"
            | "docker_wsl_nothing_to_slim"
            | "no_cold_media_candidates"
    )
}

fn extract_exclusive_target_path(payload: &PlannedStepPayload) -> Option<&str> {
    match payload {
        PlannedStepPayload::SafeCache(p) => Some(p.full_path.as_str()),
        PlannedStepPayload::DormantArtifact(p) => Some(p.full_path.as_str()),
        PlannedStepPayload::VersionFamilyQuarantine(p) => Some(p.full_path.as_str()),
        PlannedStepPayload::DuplicateQuarantine(p) => Some(p.full_path.as_str()),
        _ => None,
    }
}

fn min_confidence(a: EstimateConfidence, b: EstimateConfidence) -> EstimateConfidence {
    match (a, b) {
        (EstimateConfidence::Low, _) | (_, EstimateConfidence::Low) => EstimateConfidence::Low,
        (EstimateConfidence::Medium, _) | (_, EstimateConfidence::Medium) => {
            EstimateConfidence::Medium
        }
        (EstimateConfidence::High, EstimateConfidence::High) => EstimateConfidence::High,
    }
}

fn parse_playbook_ecosystems(val: Option<&serde_json::Value>) -> Option<Vec<ProjectEcosystem>> {
    let arr = val?.as_array()?;
    let out: Vec<ProjectEcosystem> = arr
        .iter()
        .filter_map(|v| match v.as_str()?.trim().to_ascii_lowercase().as_str() {
            "cargo" => Some(ProjectEcosystem::Cargo),
            "node" => Some(ProjectEcosystem::Node),
            "dotnet" => Some(ProjectEcosystem::Dotnet),
            "gradle" => Some(ProjectEcosystem::Gradle),
            "python" => Some(ProjectEcosystem::Python),
            _ => None,
        })
        .collect();
    (!out.is_empty()).then_some(out)
}

enum ImClientFilter {
    DefaultAll,
    EmptyExplicit,
    Explicit(HashSet<ImArchiveAppKind>),
}

enum ImCategoryFilter {
    DefaultAll,
    EmptyExplicit,
    Explicit(Vec<ImArchiveMediaCategory>),
}

fn parse_playbook_im_clients(
    val: Option<&serde_json::Value>,
) -> Result<ImClientFilter, CommandError> {
    let Some(v) = val else {
        return Ok(ImClientFilter::DefaultAll);
    };
    let Some(arr) = v.as_array() else {
        return Err(CommandError::new(
            "playbook_invalid_param",
            "IM 归档剧本参数 clients 必须为字符串数组",
        ));
    };
    if arr.is_empty() {
        return Ok(ImClientFilter::EmptyExplicit);
    }
    let mut out = HashSet::new();
    for item in arr {
        let raw = item.as_str().ok_or_else(|| {
            CommandError::new(
                "playbook_invalid_param",
                "IM 归档剧本参数 clients 数组元素必须为字符串",
            )
        })?;
        match raw.trim().to_ascii_lowercase().as_str() {
            "wechat" => {
                out.insert(ImArchiveAppKind::WechatV3);
            }
            "weixin4" => {
                out.insert(ImArchiveAppKind::WechatV4);
            }
            "qq" => {
                out.insert(ImArchiveAppKind::QqLegacy);
            }
            "ntqq" => {
                out.insert(ImArchiveAppKind::Ntqq);
            }
            other => {
                return Err(CommandError::new(
                    "playbook_invalid_param",
                    format!("不支持的 IM 客户端 '{other}'（绝不静默回退全客户端归档）"),
                ));
            }
        }
    }
    Ok(ImClientFilter::Explicit(out))
}

fn parse_playbook_im_categories(
    val: Option<&serde_json::Value>,
) -> Result<ImCategoryFilter, CommandError> {
    let Some(v) = val else {
        return Ok(ImCategoryFilter::DefaultAll);
    };
    let Some(arr) = v.as_array() else {
        return Err(CommandError::new(
            "playbook_invalid_param",
            "IM 归档剧本参数 categories 必须为字符串数组",
        ));
    };
    if arr.is_empty() {
        return Ok(ImCategoryFilter::EmptyExplicit);
    }
    let mut out = Vec::new();
    for item in arr {
        let raw = item.as_str().ok_or_else(|| {
            CommandError::new(
                "playbook_invalid_param",
                "IM 归档剧本参数 categories 数组元素必须为字符串",
            )
        })?;
        match raw.trim().to_ascii_lowercase().as_str() {
            "image" => out.push(ImArchiveMediaCategory::Image),
            "video" => out.push(ImArchiveMediaCategory::Video),
            "file" => out.push(ImArchiveMediaCategory::File),
            other => {
                return Err(CommandError::new(
                    "playbook_invalid_param",
                    format!(
                        "不支持的 IM 冷媒体分类 '{other}'（仅支持 image/video/file，绝不静默回退全媒体归档）"
                    ),
                ));
            }
        }
    }
    Ok(ImCategoryFilter::Explicit(out))
}

fn parse_size_to_mb(raw: &str) -> Option<u64> {
    let s = raw.trim().to_ascii_uppercase();
    if let Some(num) = s.strip_suffix("GB").or_else(|| s.strip_suffix('G')) {
        let v: f64 = num.trim().parse().ok()?;
        return (v.is_finite() && v >= 0.0).then_some((v * 1024.0).round() as u64);
    }
    if let Some(num) = s.strip_suffix("MB").or_else(|| s.strip_suffix('M')) {
        let v: f64 = num.trim().parse().ok()?;
        return (v.is_finite() && v >= 0.0).then_some(v.round() as u64);
    }
    s.parse::<u64>().ok()
}

fn parse_duration_to_hours(raw: &str) -> Option<u32> {
    let s = raw.trim().to_ascii_lowercase();
    if let Some(num) = s.strip_suffix('d') {
        let days: u32 = num.trim().parse().ok()?;
        return days.checked_mul(24);
    }
    if let Some(num) = s.strip_suffix('h') {
        return num.trim().parse().ok();
    }
    s.parse::<u32>().ok()
}

// ============================================================================
// Unit & Integration Tests (E6.6b)
// ============================================================================

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use core_actions::{
        AuditActionType, AuditLogFilter, AuditLogStore, MockLockInspector, MockVolumeProbe,
        PathGuard, QuarantineConfig, QuarantineManager, QuarantineModePolicy,
    };
    use core_mft::{walk_directory_tree, WalkOptions};
    use core_protocol::{
        BackendKind, DataDirMode, DataDirResolution, GhostBreakdown, HelperStatus,
        InstalledSoftwareInventoryPayload, IpcError, IpcErrorCode, PongInfo, PrivilegedBackend,
        ScanMode, ScanVolumeIpcOutput, ScanVolumeIpcRequest, UserContext, VolumeSummary,
    };
    use core_rules::{
        EnvContext, PlaybookRecipeKind, SoftwareAttributionIndex, UserPlaybookDefinition,
        UserPlaybookStep, PLAYBOOK_SCHEMA_VERSION,
    };

    use super::*;
    use crate::actions::{
        ExecuteSoftwarePlanRequest, PlanOverallStatus, CONFIRM_DIRECT_DELETE_SAFE_CACHE,
    };
    use crate::state::{build_dir_hash_index, CachedVolumeScan};

    struct DummyBackend;
    impl PrivilegedBackend for DummyBackend {
        fn backend_kind(&self) -> BackendKind {
            BackendKind::OnDemandHelper
        }
        fn status(&self) -> HelperStatus {
            HelperStatus::stopped(BackendKind::OnDemandHelper, 300_000)
        }
        fn ping(&self, _: &UserContext) -> Result<PongInfo, IpcError> {
            Err(IpcError::new(IpcErrorCode::UnsupportedCommand, "dummy"))
        }
        fn scan_volume(
            &self,
            _: &UserContext,
            _: &ScanVolumeIpcRequest,
        ) -> Result<ScanVolumeIpcOutput, IpcError> {
            Err(IpcError::new(IpcErrorCode::UnsupportedCommand, "dummy"))
        }
        fn collect_software_inventory(
            &self,
            _: &UserContext,
        ) -> Result<InstalledSoftwareInventoryPayload, IpcError> {
            Err(IpcError::new(IpcErrorCode::UnsupportedCommand, "dummy"))
        }
        fn shutdown(&self) -> Result<(), IpcError> {
            Ok(())
        }
    }

    fn temp_test_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "diskpulse-e66b-playbook-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn seed_scanned_tree(state: &DesktopState, vol: &str, scan_root: &Path) {
        let root_label = scan_root.to_string_lossy();
        let tree = walk_directory_tree(scan_root, &root_label, &WalkOptions::default())
            .expect("walk_directory_tree");
        let stats = *tree.stats();
        let dir_hash_index = build_dir_hash_index(&tree);
        let total_capacity = 500 * 1024 * 1024 * 1024u64;
        let total_used = stats.file_allocated.saturating_add(1024 * 1024);
        let summary = VolumeSummary {
            volume: vol.to_string(),
            label: Some("System".to_string()),
            filesystem: Some("NTFS".to_string()),
            scan_mode: ScanMode::MftRaw,
            scanned_at: current_epoch_ms_desktop(),
            total_capacity,
            total_used,
            free_bytes: total_capacity.saturating_sub(total_used),
            file_allocated: stats.file_allocated,
            meta_file_bytes: stats.meta_file_bytes,
            ghost_bytes: VolumeSummary::compute_ghost_bytes(total_used, stats.file_allocated),
            ghost_breakdown: GhostBreakdown::from_ghost_and_vss(
                VolumeSummary::compute_ghost_bytes(total_used, stats.file_allocated),
                None,
            ),
            system_highlights: Vec::new(),
            total_files: stats.total_files,
            total_dirs: stats.total_dirs,
            scan_duration_ms: 5,
        };
        let gen = state.next_scan_generation();
        state.cached_scans().write().unwrap().insert(
            vol.to_string(),
            CachedVolumeScan {
                summary,
                tree,
                dir_hash_index,
                classification: None,
                class_by_node: HashMap::new(),
                class_by_norm_path: HashMap::new(),
                risk_ancestor_mask: HashMap::new(),
                subtree_summaries: HashMap::new(),
                software_index: Arc::new(SoftwareAttributionIndex::default()),
                attributions_by_node: HashMap::new(),
                fallback_reason: None,
                auto_snapshot_id: None,
                scan_generation: gen,
            },
        );
        state.reload_rules_and_reclassify().unwrap();
    }

    fn build_sandbox_state_with_cache_and_dormant(root: &Path) -> (DesktopState, PathBuf, PathBuf) {
        let data_root = root.join("data");
        let rules_dir = root.join("rules");
        let user_profile = root.join("profile");
        let local_app_data = user_profile.join("AppData").join("Local");
        let npm_cache_dir = local_app_data.join("npm-cache");
        let project_root = user_profile.join("Projects").join("old-rust-app");
        let target_dir = project_root.join("target");
        let debug_dir = target_dir.join("debug");

        std::fs::create_dir_all(&data_root).unwrap();
        std::fs::create_dir_all(&rules_dir).unwrap();
        std::fs::create_dir_all(&npm_cache_dir).unwrap();
        std::fs::create_dir_all(&debug_dir).unwrap();

        // Populate real sandbox files so quarantine / direct-delete execute end-to-end.
        std::fs::write(npm_cache_dir.join("pkg.tgz"), vec![b'A'; 128 * 1024]).unwrap();
        let old_time = SystemTime::now() - std::time::Duration::from_secs(120 * 86_400);
        for (p, data) in [
            (
                project_root.join("Cargo.toml"),
                b"[package]\nname=\"demo\"\n".to_vec(),
            ),
            (project_root.join("Cargo.lock"), b"# lock\n".to_vec()),
            (debug_dir.join("demo.pdb"), vec![b'B'; 2 * 1024 * 1024]),
        ] {
            std::fs::write(&p, data).unwrap();
            let f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
            f.set_modified(old_time).unwrap();
        }

        std::fs::write(
            rules_dir.join("dev.yaml"),
            r#"rules:
  - id: npm-cache-pb-test
    name: npm 缓存
    category: dev
    risk_level: safe
    match:
      paths:
        - "%LOCALAPPDATA%\\npm-cache"
    explain:
      summary: "npm 下载缓存。"
      impact: "可自动重建。"
    actions:
      - type: quarantine
        label: "移入隔离区清理"
"#,
        )
        .unwrap();

        let vol = normalize_volume(&root.to_string_lossy()[..2]).unwrap();
        let data_dir = DataDirResolution {
            root: data_root.clone(),
            mode: DataDirMode::Portable,
            portable_candidate: data_root,
            fallback_reason: None,
        };
        let user_ctx = UserContext {
            username: Some("PlaybookTester".to_string()),
            user_profile: user_profile.to_string_lossy().into_owned(),
            local_app_data: local_app_data.to_string_lossy().into_owned(),
            user_sid: "S-1-5-21-1000-2000-3000-1002".to_string(),
            user_env_overrides: BTreeMap::new(),
        };
        let env = EnvContext::from_user_context(
            &user_ctx.user_profile,
            Some(&user_ctx.local_app_data),
            &user_ctx.user_env_overrides,
        );

        let state = DesktopState::initialize_with(
            "1.8.0-test".to_string(),
            data_dir,
            &rules_dir,
            env,
            user_ctx,
            false,
            Arc::new(DummyBackend),
        )
        .unwrap();

        seed_scanned_tree(&state, &vol, &user_profile);

        (state, npm_cache_dir, target_dir)
    }

    #[test]
    fn e66b_user_playbook_crud_isolation_redacted_export_and_shell_rejection() {
        let root = temp_test_dir("crud");
        let (state, _, _) = build_sandbox_state_with_cache_and_dormant(&root);
        let vol = normalize_volume(&root.to_string_lossy()[..2]).unwrap();

        // 1. Save valid structured playbook containing user profile path in description.
        let mut safe_params = serde_json::Map::new();
        safe_params.insert("categories".to_string(), serde_json::json!(["dev"]));
        safe_params.insert("clean_mode".to_string(), serde_json::json!("quarantine"));
        let def = UserPlaybookDefinition {
            schema_version: PLAYBOOK_SCHEMA_VERSION,
            id: "weekly-dev-relief".to_string(),
            name: "每周开发环境减负".to_string(),
            description: format!("清理 {} 下的开发缓存", state.user_context().user_profile),
            target_volume: Some(vol.clone()),
            steps: vec![UserPlaybookStep {
                step_id: "safe-dev-cache".to_string(),
                recipe_kind: PlaybookRecipeKind::SoftwareSafeCache,
                enabled_by_default: true,
                params: safe_params,
            }],
        };

        let saved = state
            .save_user_playbook(&SaveUserPlaybookRequest {
                definition: Some(def.clone()),
                raw_yaml: None,
                overwrite: Some(false),
            })
            .expect("save structured playbook should succeed");
        assert_eq!(saved.id, "weekly-dev-relief");
        assert!(saved.redacted_export_yaml.contains("%USERPROFILE%"));
        assert!(!saved
            .redacted_export_yaml
            .contains(&state.user_context().user_profile));

        // 2. Duplicate save with overwrite=false must reject.
        let dup_err = state
            .save_user_playbook(&SaveUserPlaybookRequest {
                definition: Some(def),
                raw_yaml: None,
                overwrite: Some(false),
            })
            .unwrap_err();
        assert_eq!(dup_err.code, "playbook_already_exists");

        // 3. Inject corrupt YAML alongside valid playbook -> list isolates into parse_warnings.
        std::fs::write(
            state.data_dir().playbooks_dir().join("corrupt.yaml"),
            "schema_version: 1\nid: bad\nunknown_field: true\n",
        )
        .unwrap();
        let listed = state.list_user_playbooks().unwrap();
        assert_eq!(listed.playbooks.len(), 1);
        assert_eq!(listed.parse_warnings.len(), 1);
        assert_eq!(listed.allowed_recipes.len(), 8);

        // 4. Shell smuggling in raw_yaml import must fail closed.
        let shell_yaml = r#"
schema_version: 1
id: evil-pb
name: Evil
steps:
  - step_id: s1
    recipe_kind: software_safe_cache
    params:
      shell: "del /f /s /q C:\\*"
"#;
        let shell_err = state
            .save_user_playbook(&SaveUserPlaybookRequest {
                definition: None,
                raw_yaml: Some(shell_yaml.to_string()),
                overwrite: Some(true),
            })
            .unwrap_err();
        assert_eq!(shell_err.code, "forbidden_shell_payload");

        // 5. Path traversal delete must fail closed.
        let trav_err = state.delete_user_playbook("../config").unwrap_err();
        assert_eq!(trav_err.code, "playbook_schema_invalid");

        // 6. Legitimate delete removes file cleanly.
        let deleted = state.delete_user_playbook("weekly-dev-relief").unwrap();
        assert_eq!(deleted.deleted_id, "weekly-dev-relief");
        assert!(!Path::new(&deleted.file_path).exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn e66b_playbook_compiles_to_standard_action_plan_with_confirmation_fingerprint_and_audit() {
        let root = temp_test_dir("compile-exec");
        let (state, npm_cache_dir, target_dir) = build_sandbox_state_with_cache_and_dormant(&root);
        let vol = normalize_volume(&root.to_string_lossy()[..2]).unwrap();

        // Save 2-step playbook:
        //   step 1: SoftwareSafeCache with direct_delete (requires CONFIRM_DIRECT_DELETE_SAFE_CACHE!)
        //   step 2: DormantProjectArtifacts (quarantine-only, enabled_by_default = true)
        let yaml = format!(
            r#"schema_version: 1
id: dev-combo
name: 开发减负组合剧本
description: "直清安全缓存并隔离休眠构建产物"
target_volume: "{vol}"
steps:
  - step_id: clean-cache
    recipe_kind: software_safe_cache
    enabled_by_default: true
    params:
      categories: ["dev"]
      clean_mode: "direct_delete"
  - step_id: dormant-cargo
    recipe_kind: dormant_project_artifacts
    enabled_by_default: true
    params:
      ecosystems: ["cargo"]
      min_dormant_days: 60
      min_bytes: 0
"#
        );
        state
            .save_user_playbook(&SaveUserPlaybookRequest {
                definition: None,
                raw_yaml: Some(yaml),
                overwrite: Some(true),
            })
            .expect("save combo playbook");

        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();
        let vol_probe = MockVolumeProbe::single_drive(&vol, 100 * 1024 * 1024 * 1024);
        let q_mgr = QuarantineManager::new(
            &guard,
            &rm,
            &vol_probe,
            QuarantineConfig {
                mode_policy: QuarantineModePolicy::ForceSameDrive,
                same_drive_root_override: Some(root.join("quarantine-staging")),
                ..QuarantineConfig::default()
            },
        );

        let plan = state
            .preview_user_playbook_with(
                &PreviewUserPlaybookRequest {
                    playbook_id: "dev-combo".to_string(),
                    volume: Some(vol.clone()),
                    quarantine_policy: Some(QuarantineModePolicy::ForceSameDrive),
                },
                &q_mgr,
                &rm,
            )
            .expect("playbook compilation into ActionPlan should succeed");

        assert_eq!(plan.recipe_kind, RecipeKind::CustomPlaybook);
        assert_eq!(plan.reversibility, PlanReversibility::PartiallyReversible);
        assert!(!plan.plan_fingerprint.is_empty());
        assert!(plan
            .confirmations
            .iter()
            .any(|c| c.key == CONFIRM_DIRECT_DELETE_SAFE_CACHE));

        let non_settle_ids: Vec<String> = plan
            .steps
            .iter()
            .filter(|s| s.kind != PlanStepKind::SettleAndAudit)
            .map(|s| s.step_id.clone())
            .collect();
        assert_eq!(non_settle_ids.len(), 2);
        assert!(non_settle_ids
            .iter()
            .any(|id| id.starts_with("pb-clean-cache-")));
        assert!(non_settle_ids
            .iter()
            .any(|id| id.starts_with("pb-dormant-cargo-")));

        // Attempt execution WITHOUT accepting direct-delete confirmation -> MUST be rejected!
        let no_conf_err = state
            .execute_software_plan_with(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan.plan_id.clone(),
                    selected_optional_step_ids: non_settle_ids.clone(),
                    accepted_confirmation_keys: Vec::new(),
                    task_id: None,
                },
                &q_mgr,
                |_| {},
                &|_| Some(100 * 1024 * 1024 * 1024),
                &|_| {},
            )
            .unwrap_err();
        assert_eq!(no_conf_err.code, "confirmation_required");

        // Execute WITH confirmation -> succeeds, deletes npm-cache, quarantines dormant target,
        // and writes AuditActionType::PlaybookExecute!
        let receipt = state
            .execute_software_plan_with(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan.plan_id.clone(),
                    selected_optional_step_ids: non_settle_ids.clone(),
                    accepted_confirmation_keys: vec![CONFIRM_DIRECT_DELETE_SAFE_CACHE.to_string()],
                    task_id: None,
                },
                &q_mgr,
                |_| {},
                &|_| Some(100 * 1024 * 1024 * 1024),
                &|_| {},
            )
            .expect("confirmed playbook execution should succeed");

        assert_eq!(receipt.recipe_kind, RecipeKind::CustomPlaybook);
        assert_eq!(receipt.overall_status, PlanOverallStatus::Succeeded);
        assert!(!npm_cache_dir.join("pkg.tgz").exists());
        assert!(!target_dir.exists());

        // Anti-replay: second execution of same plan_id MUST fail with `plan_already_executed`.
        let replay_err = state
            .execute_software_plan_with(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan.plan_id.clone(),
                    selected_optional_step_ids: non_settle_ids,
                    accepted_confirmation_keys: vec![CONFIRM_DIRECT_DELETE_SAFE_CACHE.to_string()],
                    task_id: None,
                },
                &q_mgr,
                |_| {},
                &|_| Some(100 * 1024 * 1024 * 1024),
                &|_| {},
            )
            .unwrap_err();
        assert_eq!(replay_err.code, "plan_already_executed");

        // Immutable audit log MUST contain `AuditActionType::PlaybookExecute`.
        let audit_store = AuditLogStore::open_in_data_dir(state.data_dir()).unwrap();
        let logs = audit_store
            .list(&AuditLogFilter {
                action_type: Some(AuditActionType::PlaybookExecute),
                limit: Some(10),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(logs.len(), 1);
        assert!(logs[0].success);
        assert!(logs[0].target.contains("playbook:dev-combo"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn e66b_playbook_with_duplicate_quarantine_enforces_primary_never_lost() {
        let root = temp_test_dir("dup-playbook");
        let (state, _, _) = build_sandbox_state_with_cache_and_dormant(&root);
        let vol = normalize_volume(&root.to_string_lossy()[..2]).unwrap();

        // Create two identical duplicate files inside sandbox and walk them into the scanned tree.
        let dup_dir = root.join("profile").join("Downloads");
        std::fs::create_dir_all(&dup_dir).unwrap();
        let content = vec![b'Z'; 128 * 1024];
        let f1 = dup_dir.join("archive_a.bin");
        let f2 = dup_dir.join("archive_b.bin");
        std::fs::write(&f1, &content).unwrap();
        std::fs::write(&f2, &content).unwrap();
        let older_time = SystemTime::now() - std::time::Duration::from_secs(10 * 86_400);
        let newer_time = SystemTime::now() - std::time::Duration::from_secs(2 * 86_400);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&f1)
            .unwrap()
            .set_modified(older_time)
            .unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&f2)
            .unwrap()
            .set_modified(newer_time)
            .unwrap();

        seed_scanned_tree(&state, &vol, &root.join("profile"));

        let yaml = format!(
            r#"schema_version: 1
id: dup-cleanup
name: 重复文件安全隔离剧本
target_volume: "{vol}"
steps:
  - step_id: dedup-dl
    recipe_kind: duplicate_quarantine
    enabled_by_default: true
    params:
      retention_policy: "keep_oldest"
      min_file_bytes: 65536
"#
        );
        state
            .save_user_playbook(&SaveUserPlaybookRequest {
                definition: None,
                raw_yaml: Some(yaml),
                overwrite: Some(true),
            })
            .unwrap();

        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();
        let vol_probe = MockVolumeProbe::single_drive(&vol, 100 * 1024 * 1024 * 1024);
        let q_mgr = QuarantineManager::new(
            &guard,
            &rm,
            &vol_probe,
            QuarantineConfig {
                mode_policy: QuarantineModePolicy::ForceSameDrive,
                same_drive_root_override: Some(root.join("q-staging")),
                ..QuarantineConfig::default()
            },
        );

        let plan = state
            .preview_user_playbook_with(
                &PreviewUserPlaybookRequest {
                    playbook_id: "dup-cleanup".to_string(),
                    volume: Some(vol.clone()),
                    quarantine_policy: Some(QuarantineModePolicy::ForceSameDrive),
                },
                &q_mgr,
                &rm,
            )
            .expect("duplicate playbook compilation should succeed");

        assert_eq!(plan.recipe_kind, RecipeKind::CustomPlaybook);
        assert_eq!(plan.reversibility, PlanReversibility::Reversible);
        // Only the 1 non-primary duplicate copy should become a QuarantineDuplicatesVerified step!
        let dup_steps: Vec<&PlanStep> = plan
            .steps
            .iter()
            .filter(|s| s.kind == PlanStepKind::QuarantineDuplicatesVerified)
            .collect();
        assert_eq!(dup_steps.len(), 1);

        let receipt = state
            .execute_software_plan_with(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan.plan_id.clone(),
                    selected_optional_step_ids: vec![dup_steps[0].step_id.clone()],
                    accepted_confirmation_keys: Vec::new(),
                    task_id: None,
                },
                &q_mgr,
                |_| {},
                &|_| Some(100 * 1024 * 1024 * 1024),
                &|_| {},
            )
            .expect("duplicate playbook execution should succeed");
        assert_eq!(receipt.overall_status, PlanOverallStatus::Succeeded);
        // Primary (`archive_a.bin`, oldest) MUST survive; only duplicate `archive_b.bin` moved!
        assert!(f1.exists());
        assert!(!f2.exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn e66b_playbook_optional_step_dedup_bridge_and_stale_scan_invalidation() {
        let root = temp_test_dir("opt-dedup-stale");
        let (state, _, _) = build_sandbox_state_with_cache_and_dormant(&root);
        let vol = normalize_volume(&root.to_string_lossy()[..2]).unwrap();

        // Two safe-cache steps pointing at overlapping category -> second step deduplicated;
        // dormant step marked `enabled_by_default: false` -> optional and unchecked by default.
        let yaml = format!(
            r#"schema_version: 1
id: opt-dedup-pb
name: 去重与可选步骤剧本
target_volume: "{vol}"
steps:
  - step_id: cache-a
    recipe_kind: software_safe_cache
    enabled_by_default: true
    params:
      categories: ["dev"]
      clean_mode: "quarantine"
  - step_id: cache-b
    recipe_kind: software_safe_cache
    enabled_by_default: true
    params:
      categories: ["dev"]
      clean_mode: "quarantine"
  - step_id: dormant-opt
    recipe_kind: dormant_project_artifacts
    enabled_by_default: false
    params:
      ecosystems: ["cargo"]
      min_dormant_days: 60
      min_bytes: 0
"#
        );
        state
            .save_user_playbook(&SaveUserPlaybookRequest {
                definition: None,
                raw_yaml: Some(yaml),
                overwrite: Some(true),
            })
            .unwrap();

        // Invoke via unified `preview_software_plan(RecipeKind::CustomPlaybook)` bridge!
        let mut opts = BTreeMap::new();
        opts.insert("playbook_id".to_string(), serde_json::json!("opt-dedup-pb"));
        let plan = state
            .preview_software_plan(&PreviewSoftwarePlanRequest {
                recipe_kind: RecipeKind::CustomPlaybook,
                volume: vol.clone(),
                software_id: None,
                clean_mode: None,
                quarantine_policy: Some(QuarantineModePolicy::ForceSameDrive),
                target_path: None,
                options: opts,
            })
            .expect("preview_software_plan(CustomPlaybook) should compile playbook");

        assert_eq!(plan.recipe_kind, RecipeKind::CustomPlaybook);
        let cache_steps: Vec<&PlanStep> = plan
            .steps
            .iter()
            .filter(|s| s.kind == PlanStepKind::QuarantineTarget)
            .collect();
        // 1 deduplicated safe-cache step + 1 optional dormant step (not 2 safe-cache steps!)
        assert_eq!(cache_steps.len(), 2);
        let dormant_step = cache_steps
            .iter()
            .find(|s| s.step_id.starts_with("pb-dormant-opt-"))
            .expect("optional dormant step present");
        assert!(!dormant_step.default_enabled);
        assert!(!dormant_step.required);
        assert!(plan.warnings.iter().any(|w| w.contains("去重")));

        // Rescan bumps `scan_generation` -> executing stale playbook plan MUST fail with `plan_stale_scan`.
        let next_gen = state.next_scan_generation();
        if let Some(entry) = state.cached_scans().write().unwrap().get_mut(&vol) {
            entry.scan_generation = next_gen;
        }
        let stale_err = state
            .execute_software_plan(&ExecuteSoftwarePlanRequest {
                plan_id: plan.plan_id,
                selected_optional_step_ids: vec![cache_steps[0].step_id.clone()],
                accepted_confirmation_keys: Vec::new(),
                task_id: None,
            })
            .unwrap_err();
        assert_eq!(stale_err.code, "plan_stale_scan");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn p3_p1_01_duplicate_playbook_enforces_scope_subpath_without_broadening_to_volume() {
        let root = temp_test_dir("p3-p1-01-scope");
        let (state, _, _) = build_sandbox_state_with_cache_and_dormant(&root);
        let vol = normalize_volume(&root.to_string_lossy()[..2]).unwrap();

        let in_scope_dir = root.join("profile").join("ScopedDownloads");
        let out_scope_dir = root.join("profile").join("UnrelatedVault");
        std::fs::create_dir_all(&in_scope_dir).unwrap();
        std::fs::create_dir_all(&out_scope_dir).unwrap();

        let in_bytes = vec![b'A'; 128 * 1024];
        let out_bytes = vec![b'B'; 128 * 1024];
        let in_1 = in_scope_dir.join("in_a.bin");
        let in_2 = in_scope_dir.join("in_b.bin");
        let out_1 = out_scope_dir.join("out_a.bin");
        let out_2 = out_scope_dir.join("out_b.bin");
        std::fs::write(&in_1, &in_bytes).unwrap();
        std::fs::write(&in_2, &in_bytes).unwrap();
        std::fs::write(&out_1, &out_bytes).unwrap();
        std::fs::write(&out_2, &out_bytes).unwrap();

        seed_scanned_tree(&state, &vol, &root.join("profile"));

        // Derive safe relative `scope_subpath` under the volume root.
        let full_in = in_scope_dir.to_string_lossy().replace('/', "\\");
        let rel_subpath = full_in
            .strip_prefix(&format!(r"{vol}\"))
            .unwrap()
            .to_string();

        let yaml = format!(
            r#"schema_version: 1
id: dup-scoped-pb
name: 仅限指定子目录重复文件隔离
target_volume: "{vol}"
steps:
  - step_id: scoped-dedup
    recipe_kind: duplicate_quarantine
    enabled_by_default: true
    params:
      retention_policy: "keep_oldest"
      min_file_bytes: 65536
      scope_subpath: "{}"
"#,
            rel_subpath.replace('\\', r"\\")
        );
        state
            .save_user_playbook(&SaveUserPlaybookRequest {
                definition: None,
                raw_yaml: Some(yaml),
                overwrite: Some(true),
            })
            .unwrap();

        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();
        let vol_probe = MockVolumeProbe::single_drive(&vol, 100 * 1024 * 1024 * 1024);
        let q_mgr = QuarantineManager::new(
            &guard,
            &rm,
            &vol_probe,
            QuarantineConfig {
                mode_policy: QuarantineModePolicy::ForceSameDrive,
                same_drive_root_override: Some(root.join("q-staging")),
                ..QuarantineConfig::default()
            },
        );

        let plan = state
            .preview_user_playbook_with(
                &PreviewUserPlaybookRequest {
                    playbook_id: "dup-scoped-pb".to_string(),
                    volume: Some(vol.clone()),
                    quarantine_policy: Some(QuarantineModePolicy::ForceSameDrive),
                },
                &q_mgr,
                &rm,
            )
            .expect("scoped duplicate playbook should compile");

        let dup_steps: Vec<&PlanStep> = plan
            .steps
            .iter()
            .filter(|s| s.kind == PlanStepKind::QuarantineDuplicatesVerified)
            .collect();
        // Exactly 1 in-scope duplicate copy; out-of-scope `UnrelatedVault` MUST NOT be touched!
        assert_eq!(dup_steps.len(), 1);
        let target_in_step = dup_steps[0]
            .params_preview
            .get("path")
            .cloned()
            .unwrap_or_default();
        assert!(
            target_in_step
                .to_ascii_lowercase()
                .contains("scopeddownloads"),
            "step path must stay inside scope_subpath, got: {target_in_step}"
        );
        assert!(
            !target_in_step
                .to_ascii_lowercase()
                .contains("unrelatedvault"),
            "out-of-scope duplicates must never be included"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn p3_p1_02_03_04_05_and_p2_01_playbook_hardening_guards() {
        // P1-04: ImColdMediaArchive rejects unsupported "voice" and never falls back to DefaultAll.
        let voice_val = serde_json::json!(["voice"]);
        let voice_err = parse_playbook_im_categories(Some(&voice_val))
            .err()
            .expect("voice must fail closed instead of broadening to all media");
        assert_eq!(voice_err.code, "playbook_invalid_param");

        let empty_arr = serde_json::json!([]);
        assert!(matches!(
            parse_playbook_im_categories(Some(&empty_arr)).unwrap(),
            ImCategoryFilter::EmptyExplicit
        ));
        assert!(matches!(
            parse_playbook_im_categories(None).unwrap(),
            ImCategoryFilter::DefaultAll
        ));
        let valid_cats = serde_json::json!(["video", "file"]);
        assert!(matches!(
            parse_playbook_im_categories(Some(&valid_cats)).unwrap(),
            ImCategoryFilter::Explicit(ref v) if v.len() == 2
        ));

        // P1-05: Ancestor/descendant path overlap detection helper.
        assert!(paths_overlap_ancestor_or_descendant(
            r"c:\users\alice\cache",
            r"c:\users\alice\cache\sub\file.bin"
        ));
        assert!(paths_overlap_ancestor_or_descendant(
            r"c:\users\alice\cache\sub\file.bin",
            r"c:\users\alice\cache"
        ));
        assert!(!paths_overlap_ancestor_or_descendant(
            r"c:\users\alice\cache",
            r"c:\users\alice\cache2\file.bin"
        ));

        // P1-03: VersionFamilyQuarantine `keep_count` and `keep_recent_days` options honored end-to-end.
        let root = temp_test_dir("p3-p1-03-vf");
        let (state, npm_cache_dir, _) = build_sandbox_state_with_cache_and_dormant(&root);
        let vol = normalize_volume(&root.to_string_lossy()[..2]).unwrap();

        let jb_base = root
            .join("profile")
            .join("AppData")
            .join("Local")
            .join("JetBrains");
        let v_old_1 = jb_base.join("IntelliJIdea2022.1");
        let v_old_2 = jb_base.join("IntelliJIdea2023.2");
        let v_new = jb_base.join("IntelliJIdea2025.1");
        for (idx, d) in [&v_old_1, &v_old_2, &v_new].iter().enumerate() {
            std::fs::create_dir_all(d).unwrap();
            let blob = d.join("caches.dat");
            std::fs::write(&blob, vec![0x51 + idx as u8; 1200 * 1024]).unwrap();
            // Make all 3 blob files 120 days old while dir mtime stays fresh for keep_recent_days check.
            let old_ts = SystemTime::now() - std::time::Duration::from_secs(120 * 86_400);
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .open(&blob)
                .unwrap()
                .set_modified(old_ts);
        }
        seed_scanned_tree(&state, &vol, &root.join("profile"));

        let vf_yaml = format!(
            r#"schema_version: 1
id: vf-keep-2
name: 保留最新2个旧版本家族剧本
target_volume: "{vol}"
steps:
  - step_id: vf-step
    recipe_kind: version_family_quarantine
    enabled_by_default: true
    params:
      family_kinds: ["jetbrains"]
      keep_recent_days: 0
      keep_count: 2
"#
        );
        state
            .save_user_playbook(&SaveUserPlaybookRequest {
                definition: None,
                raw_yaml: Some(vf_yaml),
                overwrite: Some(true),
            })
            .unwrap();

        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();
        let vol_probe = MockVolumeProbe::single_drive(&vol, 100 * 1024 * 1024 * 1024);
        let q_mgr = QuarantineManager::new(
            &guard,
            &rm,
            &vol_probe,
            QuarantineConfig {
                mode_policy: QuarantineModePolicy::ForceSameDrive,
                same_drive_root_override: Some(root.join("q-staging")),
                ..QuarantineConfig::default()
            },
        );

        let vf_plan = state
            .preview_user_playbook_with(
                &PreviewUserPlaybookRequest {
                    playbook_id: "vf-keep-2".to_string(),
                    volume: Some(vol.clone()),
                    quarantine_policy: Some(QuarantineModePolicy::ForceSameDrive),
                },
                &q_mgr,
                &rm,
            )
            .expect("version family playbook with keep_count=2 should compile");
        let vf_steps: Vec<&PlanStep> = vf_plan
            .steps
            .iter()
            .filter(|s| s.kind == PlanStepKind::QuarantineTarget)
            .collect();
        // Out of 3 versions (2025.1, 2023.2, 2022.1), `keep_count: 2` protects 2025.1 & 2023.2,
        // leaving ONLY 2022.1 eligible for quarantine!
        assert_eq!(
            vf_steps.len(),
            1,
            "keep_count=2 must protect the newest 2 versions"
        );
        assert!(
            vf_steps[0]
                .params_preview
                .get("path")
                .is_some_and(|p| p.contains("2022.1")),
            "only oldest 2022.1 should be targeted: {:?}",
            vf_steps[0].params_preview
        );

        // Now verify `keep_recent_days: 30` protects freshly created directories (mtime = 0d < 30d)
        // so zero old versions are eligible even when `keep_count: 1`.
        let vf_recent_yaml = format!(
            r#"schema_version: 1
id: vf-keep-recent
name: 保护近30天旧版本家族剧本
target_volume: "{vol}"
steps:
  - step_id: vf-recent-step
    recipe_kind: version_family_quarantine
    enabled_by_default: true
    params:
      family_kinds: ["jetbrains"]
      keep_recent_days: 30
      keep_count: 1
"#
        );
        state
            .save_user_playbook(&SaveUserPlaybookRequest {
                definition: None,
                raw_yaml: Some(vf_recent_yaml),
                overwrite: Some(true),
            })
            .unwrap();
        let recent_err = state
            .preview_user_playbook_with(
                &PreviewUserPlaybookRequest {
                    playbook_id: "vf-keep-recent".to_string(),
                    volume: Some(vol.clone()),
                    quarantine_policy: Some(QuarantineModePolicy::ForceSameDrive),
                },
                &q_mgr,
                &rm,
            )
            .expect_err("keep_recent_days=30 must protect all freshly-modified versions");
        assert_eq!(recent_err.code, "playbook_no_actionable_steps");

        // P1-05 end-to-end in `preview_user_playbook_with`: Step 1 `duplicate_quarantine` retains
        // primary inside `v_old_1` (`IntelliJIdea2022.1`), while Step 2 `version_family_quarantine`
        // tries to quarantine `v_old_1` -> Step 2 MUST be skipped to preserve the retained primary!
        let _ = npm_cache_dir;
        let dup_other_dir = root.join("profile").join("DupExternal");
        std::fs::create_dir_all(&dup_other_dir).unwrap();
        let dup_bytes = vec![b'P'; 128 * 1024];
        let prim_in_vf = v_old_1.join("primary_kept.bin");
        let copy_external = dup_other_dir.join("copy_external.bin");
        std::fs::write(&prim_in_vf, &dup_bytes).unwrap();
        std::fs::write(&copy_external, &dup_bytes).unwrap();
        let older_ts = SystemTime::now() - std::time::Duration::from_secs(30 * 86_400);
        let newer_ts = SystemTime::now() - std::time::Duration::from_secs(86_400);
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .open(&prim_in_vf)
            .unwrap()
            .set_modified(older_ts);
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .open(&copy_external)
            .unwrap()
            .set_modified(newer_ts);
        seed_scanned_tree(&state, &vol, &root.join("profile"));

        let combo_yaml = format!(
            r#"schema_version: 1
id: dup-plus-parent-vf
name: 跨步骤主本防覆盖校验
target_volume: "{vol}"
steps:
  - step_id: dedup-first
    recipe_kind: duplicate_quarantine
    enabled_by_default: true
    params:
      retention_policy: "keep_oldest"
      min_file_bytes: 65536
  - step_id: vf-second
    recipe_kind: version_family_quarantine
    enabled_by_default: true
    params:
      family_kinds: ["jetbrains"]
      keep_recent_days: 0
      keep_count: 2
"#
        );
        state
            .save_user_playbook(&SaveUserPlaybookRequest {
                definition: None,
                raw_yaml: Some(combo_yaml),
                overwrite: Some(true),
            })
            .unwrap();

        let combo_plan = state
            .preview_user_playbook_with(
                &PreviewUserPlaybookRequest {
                    playbook_id: "dup-plus-parent-vf".to_string(),
                    volume: Some(vol.clone()),
                    quarantine_policy: Some(QuarantineModePolicy::ForceSameDrive),
                },
                &q_mgr,
                &rm,
            )
            .expect("combo plan should compile with conflicting step skipped");
        assert!(
            combo_plan
                .steps
                .iter()
                .any(|s| s.kind == PlanStepKind::QuarantineDuplicatesVerified),
            "duplicate quarantine step should remain"
        );
        assert!(
            !combo_plan
                .steps
                .iter()
                .any(|s| s.step_id.starts_with("pb-vf-second-")),
            "second step targeting primary's enclosing version directory MUST be skipped"
        );
        assert!(
            combo_plan.warnings.iter().any(|w| w.contains("主本")),
            "warning must explain primary-never-lost skip: {:?}",
            combo_plan.warnings
        );

        // P2-01: `to_entry_dto` fails closed and NEVER falls back to unredacted `raw_yaml`.
        let mut oversized_def = core_rules::parse_and_validate_playbook_yaml(&format!(
            r#"schema_version: 1
id: p2-01-redaction-fail-closed
name: Redaction Fail Closed
description: 'C:\Users\A\secret'
target_volume: "{vol}"
steps:
  - step_id: s1
    recipe_kind: software_safe_cache
"#
        ))
        .unwrap();
        // Force `export_playbook_yaml_redacted` to fail size cap (>256 KiB) after redaction.
        oversized_def.description = "x".repeat(300 * 1024);
        let fake_entry = PlaybookFileEntry {
            id: oversized_def.id.clone(),
            name: oversized_def.name.clone(),
            description: oversized_def.description.clone(),
            target_volume: oversized_def.target_volume.clone(),
            step_count: 1,
            file_name: "p2-01.yaml".to_string(),
            file_path: r"C:\data\playbooks\p2-01.yaml".to_string(),
            raw_yaml: r"description: C:\Users\RealSecretUser\private".to_string(),
            definition: oversized_def,
        };
        let env = core_rules::EnvContext::new();
        let (dto, warn_opt) = to_entry_dto(fake_entry, &env);
        let warn = warn_opt
            .expect("redacted export failure must return warning instead of raw_yaml fallback");
        assert!(dto.redacted_export_yaml.is_empty());
        assert!(!dto.redacted_export_yaml.contains("RealSecretUser"));
        assert!(warn.contains("Fail-Closed"));

        // P1-02: `DockerWslSlim` with zero matching `distros` and disabled Docker prune skips cleanly.
        let docker_step = core_rules::UserPlaybookStep {
            step_id: "wsl-nomatch".to_string(),
            recipe_kind: PlaybookRecipeKind::DockerWslSlim,
            enabled_by_default: true,
            params: serde_json::json!({
                "prune_builder": false,
                "prune_dangling_images": false,
                "compact_vhdx": true,
                "distros": ["NonExistent-Distro-99999"]
            })
            .as_object()
            .unwrap()
            .clone(),
        };
        let docker_res = state.compile_playbook_docker_wsl_step(&vol, &docker_step);
        assert!(
            matches!(docker_res, Ok(None)),
            "zero-matching distros must return Ok(None) and NEVER fall back to all .vhdx"
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
