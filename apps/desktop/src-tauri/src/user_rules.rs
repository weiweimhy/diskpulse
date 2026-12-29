//! Personal YAML rule CRUD (`list_user_rules`, `delete_user_rule`) and safe data/rules directory
//! opening (`open_data_dir`) under strict `<data_dir>/rules/` containment guardrails (E2.4, Spec 05 §7.3).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use core_actions::{AuditActionType, AuditLogStore, NewAuditLog};
use core_rules::{
    is_valid_rule_id, load_rules_from_dir, parse_rules_yaml, scan_user_rules_dir,
    serialize_rules_yaml, RiskLevel, RuleCategory, RuleDefinition, RuleSource,
};
use serde::{Deserialize, Serialize};

use crate::dto::CommandError;
use crate::state::DesktopState;

/// Target directory selector accepted by `open_data_dir` (Spec 05 §7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataDirOpenTarget {
    DataDir,
    UserRulesDir,
    BuiltinRulesDir,
}

/// Single personal YAML rule item surfaced by `list_user_rules` (Spec 05 §7.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRuleItemDto {
    pub rule_id: String,
    pub name: String,
    pub category: RuleCategory,
    pub risk_level: RiskLevel,
    pub paths: Vec<String>,
    pub explain_summary: String,
    pub explain_impact: String,
    pub file_name: String,
    pub file_path: String,
    pub is_multi_rule_file: bool,
    pub raw_yaml: String,
}

/// Response payload returned by `list_user_rules` (Spec 05 §7.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRuleListDto {
    pub rules_dir: String,
    pub data_dir: String,
    pub builtin_rule_count: usize,
    pub user_rule_count: usize,
    pub items: Vec<UserRuleItemDto>,
    pub parse_warnings: Vec<String>,
}

/// Result returned by `delete_user_rule` after safe file removal/rewrite and hot reload (Spec 05 §7.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRuleMutationResultDto {
    pub deleted_rule_id: String,
    pub file_path: String,
    pub file_removed: bool,
    pub remaining_rules_in_file: usize,
    pub builtin_rule_count: usize,
    pub user_rule_count: usize,
}

impl DesktopState {
    /// Lists all personal YAML rules under `<data_dir>/rules/`, surfacing corrupt YAML files via
    /// `parse_warnings` without blocking valid rules (Spec 05 §7.3).
    pub fn list_user_rules(&self) -> Result<UserRuleListDto, CommandError> {
        let user_rules_dir = self.data_dir().user_rules_dir();
        let report = scan_user_rules_dir(&user_rules_dir);
        let (builtin_rule_count, user_rule_count) = self.rule_counts();

        let mut items = Vec::new();
        for file_entry in report.files {
            let is_multi_rule_file = file_entry.rules.len() > 1;
            let file_name = file_entry
                .path
                .strip_prefix(&user_rules_dir)
                .unwrap_or(&file_entry.path)
                .to_string_lossy()
                .into_owned();
            let file_path = file_entry.path.to_string_lossy().into_owned();

            for loaded in file_entry.rules {
                let def = loaded.definition;
                let raw_yaml = if is_multi_rule_file {
                    serialize_rules_yaml(std::slice::from_ref(&def))
                        .unwrap_or_else(|_| file_entry.raw_yaml.clone())
                } else {
                    file_entry.raw_yaml.clone()
                };

                items.push(UserRuleItemDto {
                    rule_id: def.id,
                    name: def.name,
                    category: def.category,
                    risk_level: def.risk_level,
                    paths: def.match_spec.paths,
                    explain_summary: def.explain.summary,
                    explain_impact: def.explain.impact,
                    file_name: file_name.clone(),
                    file_path: file_path.clone(),
                    is_multi_rule_file,
                    raw_yaml,
                });
            }
        }

        Ok(UserRuleListDto {
            rules_dir: user_rules_dir.to_string_lossy().into_owned(),
            data_dir: self.data_dir().root.to_string_lossy().into_owned(),
            builtin_rule_count,
            user_rule_count,
            items,
            parse_warnings: report.warnings,
        })
    }

    /// Safely deletes a personal YAML rule strictly inside `<data_dir>/rules/` and immediately
    /// hot-reloads `CompiledRuleEngine` and cached volume classifications (Spec 05 §7.3).
    ///
    /// Security & durability invariants:
    /// - Acquires `action_write_lock` to serialize disk + engine mutations.
    /// - Never deletes built-in rules or files outside canonical `<data_dir>/rules/`.
    /// - Deletes single-rule files cleanly; atomically rewrites multi-rule files (never writes an
    ///   empty zero-rule YAML file).
    /// - Rolls back the disk change if `reload_rules_and_reclassify()` fails.
    pub fn delete_user_rule(
        &self,
        rule_id: &str,
    ) -> Result<UserRuleMutationResultDto, CommandError> {
        let trimmed_id = rule_id.trim();
        if !is_valid_rule_id(trimmed_id) {
            return Err(CommandError::new(
                "invalid_request",
                format!("无效的个人规则 ID：'{trimmed_id}'"),
            ));
        }

        let _write_guard = self
            .action_write_lock()
            .lock()
            .map_err(|_| CommandError::new("internal_error", "action_write_lock poisoned"))?;

        let user_rules_dir = self.data_dir().user_rules_dir();
        let found = if user_rules_dir.exists() {
            let report = scan_user_rules_dir(&user_rules_dir);
            report.files.into_iter().find_map(|file_entry| {
                if file_entry
                    .rules
                    .iter()
                    .any(|r| r.definition.id == trimmed_id)
                {
                    Some(file_entry)
                } else {
                    None
                }
            })
        } else {
            None
        };

        let Some(target_entry) = found else {
            let is_builtin = load_rules_from_dir(self.builtin_rules_dir(), RuleSource::Builtin)
                .ok()
                .and_then(|set| set.get(trimmed_id).map(|r| r.source))
                == Some(RuleSource::Builtin);
            if is_builtin {
                return Err(CommandError::new(
                    "builtin_rule_protected",
                    format!("规则 '{trimmed_id}' 属于内置开源规则库，受保护不可删除"),
                ));
            }
            return Err(CommandError::new(
                "user_rule_not_found",
                format!("未在个人规则目录中找到规则 '{trimmed_id}'"),
            ));
        };

        // Strict canonical containment & symlink guard inside `<data_dir>/rules/`.
        let canon_root = fs::canonicalize(&user_rules_dir).map_err(|err| {
            CommandError::with_detail("io_error", "无法解析个人规则根目录", err.to_string())
        })?;
        let target_meta = fs::symlink_metadata(&target_entry.path).map_err(|err| {
            CommandError::with_detail(
                "io_error",
                "无法读取目标个人规则文件元数据",
                err.to_string(),
            )
        })?;
        if target_meta.file_type().is_symlink() || !target_meta.is_file() {
            return Err(CommandError::new(
                "guard_blocked",
                "安全拦截：禁止删除符号链接或非普通文件",
            ));
        }
        let canon_target = fs::canonicalize(&target_entry.path).map_err(|err| {
            CommandError::with_detail("io_error", "无法解析目标个人规则路径", err.to_string())
        })?;
        if !canon_target.starts_with(&canon_root) {
            return Err(CommandError::new(
                "guard_blocked",
                "安全拦截：目标规则文件位于个人规则目录之外，拒绝删除",
            ));
        }

        let previous_bytes = fs::read(&canon_target).map_err(|err| {
            CommandError::with_detail("io_error", "读取个人规则文件备份失败", err.to_string())
        })?;

        let remaining_defs: Vec<RuleDefinition> = target_entry
            .rules
            .into_iter()
            .map(|r| r.definition)
            .filter(|d| d.id != trimmed_id)
            .collect();

        let file_removed = if remaining_defs.is_empty() {
            fs::remove_file(&canon_target).map_err(|err| {
                CommandError::with_detail(
                    "io_error",
                    format!("删除个人规则文件失败：{}", canon_target.display()),
                    err.to_string(),
                )
            })?;
            true
        } else {
            let rewritten_yaml = serialize_rules_yaml(&remaining_defs).map_err(|err| {
                CommandError::with_detail(
                    "rule_validation_failed",
                    "序列化剩余个人规则 YAML 失败",
                    err.to_string(),
                )
            })?;
            // Round-trip parse verification before touching disk (upholds loader.rs zero-rule invariant).
            let parsed_back = parse_rules_yaml(
                &rewritten_yaml,
                RuleSource::User,
                Some(canon_target.clone()),
            )
            .map_err(|err| {
                CommandError::with_detail(
                    "rule_validation_failed",
                    "重写后的多规则 YAML 回读校验失败",
                    err.to_string(),
                )
            })?;
            if parsed_back.len() != remaining_defs.len() {
                return Err(CommandError::new(
                    "rule_validation_failed",
                    "重写后的多规则 YAML 条目数不一致，已中止写入",
                ));
            }
            atomic_replace_file(&canon_target, rewritten_yaml.as_bytes(), &previous_bytes)?;
            false
        };

        let (builtin_rule_count, user_rule_count) = match self.reload_rules_and_reclassify() {
            Ok(counts) => counts,
            Err(reload_err) => {
                // Roll back so disk & in-memory state remain consistent.
                let _ = fs::write(&canon_target, &previous_bytes);
                return Err(reload_err);
            }
        };

        let file_path_str = target_entry.path.to_string_lossy().into_owned();
        if let Ok(mut audit) = AuditLogStore::open(self.data_dir().db_path()) {
            let detail = if file_removed {
                format!("删除个人 YAML 规则 {trimmed_id} 并移除空规则文件 {file_path_str}")
            } else {
                format!(
                    "从多规则文件 {file_path_str} 移除个人 YAML 规则 {trimmed_id}（剩余 {} 条）",
                    remaining_defs.len()
                )
            };
            let _ = audit.append(&NewAuditLog::success(
                AuditActionType::Custom("user_rule_deleted".to_string()),
                file_path_str.clone(),
                detail,
                0,
            ));
        }

        Ok(UserRuleMutationResultDto {
            deleted_rule_id: trimmed_id.to_string(),
            file_path: file_path_str,
            file_removed,
            remaining_rules_in_file: remaining_defs.len(),
            builtin_rule_count,
            user_rule_count,
        })
    }

    /// Resolves (and ensures existence when appropriate) the target local directory for
    /// `open_data_dir` without spawning Explorer (Spec 05 §7.3).
    pub fn resolve_data_dir_open_path(
        &self,
        target: DataDirOpenTarget,
    ) -> Result<PathBuf, CommandError> {
        match target {
            DataDirOpenTarget::DataDir => {
                let path = self.data_dir().root.clone();
                if !path.exists() {
                    fs::create_dir_all(&path).map_err(|err| {
                        CommandError::with_detail(
                            "io_error",
                            format!("创建数据目录失败：{}", path.display()),
                            err.to_string(),
                        )
                    })?;
                }
                Ok(path)
            }
            DataDirOpenTarget::UserRulesDir => {
                let path = self.data_dir().user_rules_dir();
                if !path.exists() {
                    fs::create_dir_all(&path).map_err(|err| {
                        CommandError::with_detail(
                            "io_error",
                            format!("创建个人规则目录失败：{}", path.display()),
                            err.to_string(),
                        )
                    })?;
                }
                Ok(path)
            }
            DataDirOpenTarget::BuiltinRulesDir => {
                let path = self.builtin_rules_dir().to_path_buf();
                if !path.exists() {
                    return Err(CommandError::new(
                        "not_found",
                        format!("未找到内置规则目录：{}", path.display()),
                    ));
                }
                Ok(path)
            }
        }
    }

    /// Opens `data/`, `<data_dir>/rules/`, or built-in `rules/` in Windows File Explorer under
    /// normal user privilege (Spec 05 §7.3).
    pub fn open_data_dir(&self, target: DataDirOpenTarget) -> Result<(), CommandError> {
        let path = self.resolve_data_dir_open_path(target)?;
        crate::actions::open_in_explorer(&path.to_string_lossy())
    }
}

fn atomic_replace_file(
    target_file: &PathBuf,
    new_bytes: &[u8],
    previous_bytes: &[u8],
) -> Result<(), CommandError> {
    let parent = target_file
        .parent()
        .ok_or_else(|| CommandError::new("io_error", "无法定位个人规则父目录"))?;
    let stem = target_file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("user-rules.yaml");
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_file = parent.join(format!("{stem}.{}.{ts}.tmp", std::process::id()));

    fs::write(&tmp_file, new_bytes).map_err(|err| {
        CommandError::with_detail("io_error", "写入个人规则临时文件失败", err.to_string())
    })?;

    if let Err(err) = fs::rename(&tmp_file, target_file) {
        let _ = fs::remove_file(target_file);
        if let Err(err2) = fs::rename(&tmp_file, target_file) {
            let _ = fs::remove_file(&tmp_file);
            let _ = fs::write(target_file, previous_bytes);
            return Err(CommandError::with_detail(
                "io_error",
                format!("原子替换个人规则文件失败：{}", target_file.display()),
                format!("{err}; retry: {err2}"),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use core_mft::{walk_directory_tree, WalkOptions};
    use core_protocol::{
        BackendKind, DataDirMode, DataDirResolution, GhostBreakdown, HelperStatus,
        InstalledSoftwareInventoryPayload, IpcError, IpcErrorCode, PongInfo, PrivilegedBackend,
        ScanMode, ScanVolumeIpcOutput, ScanVolumeIpcRequest, UserContext, VolumeSummary,
    };
    use core_rules::{
        EnvContext, InstalledSoftwareInventory, RuleAction, RuleExplain, RuleMatchSpec,
    };

    use crate::dto::{ExplorerMode, RiskStateDto};
    use crate::explorer::ExplorerChildrenRequest;

    use super::*;

    struct NoopBackend;

    impl PrivilegedBackend for NoopBackend {
        fn backend_kind(&self) -> BackendKind {
            BackendKind::OnDemandHelper
        }
        fn status(&self) -> HelperStatus {
            HelperStatus::stopped(BackendKind::OnDemandHelper, 300_000)
        }
        fn ping(&self, _: &UserContext) -> Result<PongInfo, IpcError> {
            Err(IpcError::new(IpcErrorCode::UnsupportedCommand, "unused"))
        }
        fn scan_volume(
            &self,
            _: &UserContext,
            _: &ScanVolumeIpcRequest,
        ) -> Result<ScanVolumeIpcOutput, IpcError> {
            Err(IpcError::new(IpcErrorCode::UnsupportedCommand, "unused"))
        }
        fn collect_software_inventory(
            &self,
            _: &UserContext,
        ) -> Result<InstalledSoftwareInventoryPayload, IpcError> {
            Err(IpcError::new(IpcErrorCode::UnsupportedCommand, "unused"))
        }
        fn shutdown(&self) -> Result<(), IpcError> {
            Ok(())
        }
    }

    fn temp_data_dir(prefix: &str) -> DataDirResolution {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "diskpulse-user-rules-test-{prefix}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        DataDirResolution {
            root: root.clone(),
            mode: DataDirMode::Portable,
            portable_candidate: root,
            fallback_reason: None,
        }
    }

    fn test_env() -> EnvContext {
        EnvContext::from_user_context(
            r"C:\Users\Alice",
            Some(r"C:\Users\Alice\AppData\Local"),
            &BTreeMap::new(),
        )
    }

    fn test_user_ctx() -> UserContext {
        UserContext {
            user_sid: "S-1-5-21-1000-2000-3000-1001".to_string(),
            user_profile: r"C:\Users\Alice".to_string(),
            local_app_data: r"C:\Users\Alice\AppData\Local".to_string(),
            username: Some("Alice".to_string()),
            user_env_overrides: BTreeMap::new(),
        }
    }

    fn make_state(data_dir: DataDirResolution) -> DesktopState {
        let builtin_rules_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../rules");
        DesktopState::initialize_with(
            "1.0.0-test".to_string(),
            data_dir,
            &builtin_rules_dir,
            test_env(),
            test_user_ctx(),
            false,
            Arc::new(NoopBackend),
        )
        .unwrap()
    }

    fn sample_rule_def(id: &str, name: &str, path: &str, category: RuleCategory) -> RuleDefinition {
        RuleDefinition {
            id: id.to_string(),
            name: name.to_string(),
            category,
            risk_level: RiskLevel::Safe,
            match_spec: RuleMatchSpec {
                paths: vec![path.to_string()],
                exclude_paths: Vec::new(),
                min_size_bytes: None,
            },
            explain: RuleExplain {
                summary: format!("{name} 缓存"),
                impact: "可安全清理并在下次启动后自动重建".to_string(),
            },
            actions: vec![RuleAction::Quarantine {
                label: "安全隔离清理".to_string(),
                children_only: false,
            }],
        }
    }

    #[test]
    fn list_and_delete_user_rules_handles_single_multi_corrupt_and_hot_reload() {
        let data_dir = temp_data_dir("crud");
        let root_cleanup = data_dir.root.clone();
        let fake_c = data_dir.root.join("fake_c");
        let custom_app = fake_c.join(r"Users\Alice\AppData\Local\CustomSynthCache");
        fs::create_dir_all(&custom_app).unwrap();
        fs::write(custom_app.join("blob.bin"), vec![0xCD; 256 * 1024]).unwrap();

        let state = make_state(data_dir);

        // Seed an in-memory scan containing a custom unknown directory that our user rule will match.
        let tree = walk_directory_tree(&fake_c, "C:", &WalkOptions::default()).unwrap();
        let file_allocated = tree.stats().file_allocated;
        let total_capacity = 500 * 1024 * 1024 * 1024_u64;
        let summary = VolumeSummary {
            volume: "C:".to_string(),
            label: Some("System".to_string()),
            filesystem: Some("NTFS".to_string()),
            scan_mode: ScanMode::WalkFallback,
            total_capacity,
            free_bytes: total_capacity - file_allocated,
            total_used: file_allocated,
            file_allocated,
            ghost_bytes: 0,
            meta_file_bytes: 0,
            total_files: tree.stats().total_files,
            total_dirs: tree.stats().total_dirs,
            scanned_at: 1_765_000_000_000,
            scan_duration_ms: 20,
            ghost_breakdown: GhostBreakdown {
                vss_bytes: 0,
                vss_available: false,
                unaccounted_meta_bytes: 0,
            },
            system_highlights: Vec::new(),
        };
        state
            .ingest_scan_result(
                "C:".to_string(),
                summary,
                tree,
                None,
                false,
                None,
                &InstalledSoftwareInventory::default(),
            )
            .unwrap();

        // Save 1st single-rule user YAML file with explicit Entertainment category and hot-reload.
        let user_rules_dir = state.data_dir().user_rules_dir();
        fs::create_dir_all(&user_rules_dir).unwrap();
        let single_rule_id = "user-custom-synth-cache";
        let single_rule_path = user_rules_dir.join(format!("{single_rule_id}.yaml"));
        let single_rule_def = sample_rule_def(
            single_rule_id,
            "Custom Synth 渲染缓存",
            r"%USERPROFILE%\AppData\Local\CustomSynthCache",
            RuleCategory::Entertainment,
        );
        fs::write(
            &single_rule_path,
            serialize_rules_yaml(&[single_rule_def]).unwrap(),
        )
        .unwrap();
        let (_, user_rule_count) = state.reload_rules_and_reclassify().unwrap();
        assert_eq!(user_rule_count, 1);

        // Verify hot reload classified the directory as Safe / Entertainment.
        let children = state
            .get_explorer_children(&ExplorerChildrenRequest {
                volume: "C:".to_string(),
                mode: ExplorerMode::Stock,
                parent_path_hash: Some(crate::dto::encode_path_hash(
                    core_protocol::compute_path_hash(r"C:\Users\Alice\AppData\Local"),
                )),
                base_snapshot_id: None,
                target_snapshot_id: None,
                risk_filter: None,
                query: None,
                noise_threshold_bytes: None,
                offset: None,
                limit: None,
            })
            .unwrap();
        let matched_row = children
            .items
            .iter()
            .find(|r| r.name == "CustomSynthCache")
            .unwrap();
        assert_eq!(matched_row.risk_state, RiskStateDto::Safe);
        assert_eq!(matched_row.category, Some(RuleCategory::Entertainment));

        // Add a multi-rule user YAML file + a corrupt YAML file to verify warning isolation.
        let multi_path = user_rules_dir.join("multi-pack.yaml");
        let r_a = sample_rule_def(
            "user-pack-alpha",
            "Alpha Tool Cache",
            r"%LOCALAPPDATA%\AlphaTool\Cache",
            RuleCategory::Ai,
        );
        let r_b = sample_rule_def(
            "user-pack-beta",
            "Beta Tool Cache",
            r"%LOCALAPPDATA%\BetaTool\Cache",
            RuleCategory::Office,
        );
        fs::write(&multi_path, serialize_rules_yaml(&[r_a, r_b]).unwrap()).unwrap();
        let corrupt_path = user_rules_dir.join("corrupt-hand-edited.yaml");
        fs::write(&corrupt_path, "id: [broken\n").unwrap();

        let listed = state.list_user_rules().unwrap();
        assert_eq!(listed.items.len(), 3);
        assert_eq!(listed.parse_warnings.len(), 1);
        assert!(listed.parse_warnings[0].contains("corrupt-hand-edited.yaml"));

        let saved_item = listed
            .items
            .iter()
            .find(|it| it.rule_id == single_rule_id)
            .unwrap();
        assert_eq!(saved_item.category, RuleCategory::Entertainment);
        assert!(!saved_item.is_multi_rule_file);
        assert!(saved_item.raw_yaml.contains(single_rule_id));

        let alpha_item = listed
            .items
            .iter()
            .find(|it| it.rule_id == "user-pack-alpha")
            .unwrap();
        assert!(alpha_item.is_multi_rule_file);
        assert_eq!(alpha_item.category, RuleCategory::Ai);

        // Remove corrupt file so hot-reload succeeds cleanly for deletion tests.
        fs::remove_file(&corrupt_path).unwrap();
        state.reload_rules_and_reclassify().unwrap();

        // Deleting a built-in rule MUST be blocked.
        let builtin_set =
            load_rules_from_dir(state.builtin_rules_dir(), RuleSource::Builtin).unwrap();
        let builtin_id = builtin_set.rules()[0].definition.id.clone();
        let builtin_err = state.delete_user_rule(&builtin_id).unwrap_err();
        assert_eq!(builtin_err.code, "builtin_rule_protected");

        // Deleting a path-traversal / invalid ID MUST be rejected.
        let bad_err = state.delete_user_rule("../rules/windows").unwrap_err();
        assert_eq!(bad_err.code, "invalid_request");

        // Delete one rule from the multi-rule file -> file stays with remaining 1 rule!
        let multi_del = state.delete_user_rule("user-pack-alpha").unwrap();
        assert!(!multi_del.file_removed);
        assert_eq!(multi_del.remaining_rules_in_file, 1);
        assert_eq!(multi_del.user_rule_count, 2);
        assert!(multi_path.exists());

        // Delete the single-rule file -> file removed & in-memory classification reverts to Unknown!
        let single_del = state.delete_user_rule(single_rule_id).unwrap();
        assert!(single_del.file_removed);
        assert_eq!(single_del.remaining_rules_in_file, 0);
        assert_eq!(single_del.user_rule_count, 1);
        assert!(!single_rule_path.exists());

        let children_after = state
            .get_explorer_children(&ExplorerChildrenRequest {
                volume: "C:".to_string(),
                mode: ExplorerMode::Stock,
                parent_path_hash: Some(crate::dto::encode_path_hash(
                    core_protocol::compute_path_hash(r"C:\Users\Alice\AppData\Local"),
                )),
                base_snapshot_id: None,
                target_snapshot_id: None,
                risk_filter: None,
                query: None,
                noise_threshold_bytes: None,
                offset: None,
                limit: None,
            })
            .unwrap();
        let reverted_row = children_after
            .items
            .iter()
            .find(|r| r.name == "CustomSynthCache")
            .unwrap();
        assert_eq!(reverted_row.risk_state, RiskStateDto::Unknown);

        let _ = fs::remove_dir_all(root_cleanup);
    }

    #[test]
    fn resolve_data_dir_open_path_creates_user_rules_dir_when_missing() {
        let data_dir = temp_data_dir("open-dirs");
        let root_cleanup = data_dir.root.clone();
        let state = make_state(data_dir);

        let user_rules = state.data_dir().user_rules_dir();
        assert!(!user_rules.exists());

        let resolved_user = state
            .resolve_data_dir_open_path(DataDirOpenTarget::UserRulesDir)
            .unwrap();
        assert_eq!(resolved_user, user_rules);
        assert!(resolved_user.is_dir());

        let resolved_data = state
            .resolve_data_dir_open_path(DataDirOpenTarget::DataDir)
            .unwrap();
        assert_eq!(resolved_data, state.data_dir().root);
        assert!(resolved_data.is_dir());

        let resolved_builtin = state
            .resolve_data_dir_open_path(DataDirOpenTarget::BuiltinRulesDir)
            .unwrap();
        assert!(resolved_builtin.is_dir());

        let _ = fs::remove_dir_all(root_cleanup);
    }
}
