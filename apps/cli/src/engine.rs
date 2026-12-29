//! Headless execution engine for `diskpulse-cli.exe` (`E6.5b`, Spec 10 §7.1–§7.2).
//!
//! Security & architectural invariants:
//! - Always runs as normal interactive user (`asInvoker`), never elevated.
//! - Connects to `DiskPulseService` strictly for read-only commands (`Ping`, `GetLiveTreeSnapshot`,
//!   `ScanVolume`, `GetUsnTelemetry`, `CollectSoftwareInventory`).
//! - Uses `core_actions::autopilot` as the single source of truth for policy validation, SHA-256
//!   `policy_fingerprint`, narrow whitelist, scale & headroom circuit breakers, and RM conservative
//!   skip.
//! - Acquires `<data_dir>/autopilot.lock` before crash recovery or schedule execution; lock busy
//!   yields deterministic exit code `4`.
//! - Never executes direct permanent delete, same-drive staging in `auto_execute`, or arbitrary
//!   shell commands from playbooks.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use core_actions::{
    action_error_to_cli_exit_code, autopilot_exit_codes, compute_next_run_at_ms,
    discover_onedrive_sync_roots, evaluate_autopilot_run, evaluate_onedrive_tree_candidates,
    execute_onedrive_dehydrate, path_requires_elevation_for_mutation,
    verify_schedule_policy_integrity, ActionError, AutopilotCandidate, AutopilotCandidateKind,
    AutopilotEvaluationReport, AutopilotEvaluationRequest, AutopilotFileLock, AutopilotLedgerStore,
    AutopilotRunCompletion, AutopilotRunMode, AutopilotRunRecord, AutopilotRunStatus,
    AutopilotRunTriggerSource, AutopilotScheduleConfig, AutopilotScheduleKind,
    AutopilotScheduleMode, AutopilotScheduleRecord, LockCheckMode, LockCheckOptions, LockInspector,
    MockCloudFilterRuntime, NewAutopilotRun, OneDriveDehydrateRequest, OneDriveDiscoveryOptions,
    OneDriveFileOutcomeStatus, OneDriveSyncRootInfo, OneDriveTreeFileInput, PathGuard,
    QuarantineConfig, QuarantineLocationMode, QuarantineManager, QuarantineModePolicy,
    QuarantineMoveOptions, QuarantineStore, VolumeProbe, WindowsRestartManager, WindowsVolumeProbe,
    DEFAULT_ONEDRIVE_MIN_FILE_BYTES,
};
use core_mft::{
    decode_tree_binary, is_name_surrogate_reparse_tag, scan_volume, walk_directory_tree,
    DirectoryTree, ScanOptions, WalkOptions,
};
use core_protocol::{
    normalize_path_for_hash, normalize_volume, CancelToken, DataDirMode, DataDirResolution,
    PrivilegedBackend, ScanVolumeIpcRequest, UserContext, VolumeSummary,
};
use core_rules::{
    discover_dormant_artifacts, discover_duplicate_files,
    discover_duplicate_files_with_system_scope, is_database_storage_dir,
    is_diskpulse_quarantine_path, is_fixed_size_shard_filename, is_virtual_disk_or_db_file,
    load_rules_with_user_overrides, ArtifactConfidence, CompiledRuleEngine, DormantDiscoveryConfig,
    DuplicateDiscoveryConfig, DuplicateExclusionFilter, DuplicateRetentionPolicy, EnvContext,
    InstalledSoftwareInventory, MatchOrigin, ProjectEcosystem, ProtectedBlacklist, RiskLevel,
};
use core_snapshot::SnapshotStore;
use diskpulse_service::{collect_current_user_context, WindowsServiceBackend};
use serde::{Deserialize, Serialize};

use crate::activity_probe::HostActivitySnapshot;
use crate::agent_inspect::{
    build_rule_engine_status, build_scan_quality, build_source_info,
    enrich_action_json_with_command_example, PageInfoDto, PrivacyInfoDto,
    CLI_READONLY_SCHEMA_VERSION,
};
use crate::args::{
    DetailLevel, IncludeSection, PlaybookListArgs, PlaybookPreviewArgs, PlaybookValidateArgs,
    PreflightArgs, PreflightProfile, ScheduleListArgs, ScheduleRunArgs, ScheduleShowArgs,
    ScheduleValidateArgs, TreeSourceArgs,
};
use crate::output::{
    format_bytes_human, format_preflight_report, write_output_file_safely,
    PreflightAiVenvDuplicationDto, PreflightAiVenvEnvItem, PreflightDormantItem,
    PreflightDuplicateGroupItem, PreflightDuplicateMemberItem, PreflightReport,
    PreflightSafeCacheItem, SafeOutputError,
};
use crate::playbook::{
    load_playbook_by_id, playbook_error_to_cli_exit_code, scan_playbooks_dir, PlaybookRecipeKind,
    UserPlaybookDefinition,
};

/// Result of running a single CLI invocation, capturing stdout, stderr, and deterministic exit code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliExecutionResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CliExecutionResult {
    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            exit_code: autopilot_exit_codes::SUCCESS,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    pub fn with_code(exit_code: i32, stdout: impl Into<String>, stderr: impl Into<String>) -> Self {
        Self {
            exit_code,
            stdout: stdout.into(),
            stderr: stderr.into(),
        }
    }

    pub fn err(exit_code: i32, stderr: impl Into<String>) -> Self {
        Self {
            exit_code,
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }
}

/// Optional dependency overrides for deterministic unit & integration testing.
#[derive(Default)]
pub struct CliRuntimeOverrides {
    pub user_context: Option<UserContext>,
    pub env_context: Option<EnvContext>,
    pub service_backend: Option<Arc<dyn PrivilegedBackend>>,
    pub lock_inspector: Option<Arc<dyn LockInspector>>,
    pub volume_probe: Option<Arc<dyn VolumeProbe>>,
    pub onedrive_sync_roots: Option<Vec<OneDriveSyncRootInfo>>,
    pub cloud_filter_runtime: Option<Arc<MockCloudFilterRuntime>>,
    pub quarantine_cross_drive_root_override: Option<PathBuf>,
    pub software_inventory: Option<InstalledSoftwareInventory>,
    pub host_activity_snapshot: Option<HostActivitySnapshot>,
    pub now_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ScheduleValidateOutput {
    pub schedule_id: String,
    pub valid: bool,
    pub mode: AutopilotScheduleMode,
    pub schedule_kind: AutopilotScheduleKind,
    pub policy_fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ScheduleRunOutput {
    pub run: AutopilotRunRecord,
    pub evaluation: AutopilotEvaluationReport,
    pub executed_items: usize,
    pub failed_items: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PlaybookValidateOutput {
    pub id: String,
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_count: Option<usize>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PlaybookPreviewStepOutput {
    pub step_id: String,
    pub recipe_kind: PlaybookRecipeKind,
    pub enabled_by_default: bool,
    pub read_only: bool,
    pub candidates_found: usize,
    pub estimated_bytes: u64,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PlaybookPreviewOutput {
    pub playbook_id: String,
    pub playbook_name: String,
    pub volume: String,
    pub tree_source: String,
    pub read_only: bool,
    pub total_candidates: usize,
    pub total_estimated_bytes: u64,
    pub steps: Vec<PlaybookPreviewStepOutput>,
    pub warnings: Vec<String>,
}

pub(crate) fn current_epoch_ms(overrides: &CliRuntimeOverrides) -> i64 {
    overrides.now_ms.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    })
}

pub(crate) fn resolve_cli_data_dir(
    explicit: Option<&Path>,
) -> Result<DataDirResolution, CliExecutionResult> {
    if let Some(dir) = explicit {
        if let Err(err) = fs::create_dir_all(dir) {
            return Err(CliExecutionResult::err(
                autopilot_exit_codes::INTERNAL_ERROR,
                format!("无法创建或访问 --data-dir '{}': {err}", dir.display()),
            ));
        }
        return Ok(DataDirResolution {
            root: dir.to_path_buf(),
            mode: DataDirMode::Portable,
            portable_candidate: dir.to_path_buf(),
            fallback_reason: None,
        });
    }
    core_protocol::resolve_data_dir().map_err(|err| {
        CliExecutionResult::err(
            autopilot_exit_codes::INTERNAL_ERROR,
            format!("无法解析 DiskPulse 数据目录: {err}"),
        )
    })
}

/// Strictly read-only data directory resolution for 100% read-only commands such as `report`.
/// Never creates directories, never writes probe files, and never initializes SQLite files.
pub(crate) fn resolve_cli_data_dir_read_only(
    explicit: Option<&Path>,
) -> Result<DataDirResolution, CliExecutionResult> {
    if let Some(dir) = explicit {
        return Ok(DataDirResolution {
            root: dir.to_path_buf(),
            mode: DataDirMode::Portable,
            portable_candidate: dir.to_path_buf(),
            fallback_reason: None,
        });
    }
    let portable_candidate = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join(core_protocol::PORTABLE_SUBDIR)))
        .unwrap_or_else(|| PathBuf::from(core_protocol::PORTABLE_SUBDIR));
    if portable_candidate.is_dir() {
        return Ok(DataDirResolution {
            root: portable_candidate.clone(),
            mode: DataDirMode::Portable,
            portable_candidate,
            fallback_reason: None,
        });
    }
    if let Some(local_base) = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
    {
        let fallback_candidate = local_base.join(core_protocol::FALLBACK_APP_DIR);
        if fallback_candidate.is_dir() {
            return Ok(DataDirResolution {
                root: fallback_candidate,
                mode: DataDirMode::LocalAppData,
                portable_candidate,
                fallback_reason: Some(
                    "portable data directory not present (read-only lookup)".to_string(),
                ),
            });
        }
    }
    Ok(DataDirResolution {
        root: portable_candidate.clone(),
        mode: DataDirMode::Portable,
        portable_candidate,
        fallback_reason: None,
    })
}

fn is_trusted_non_reparse_dir(dir: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return false;
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return false;
    }
    if core_actions::is_reparse_point(dir).unwrap_or(true) {
        return false;
    }
    // Also ensure no ancestor up to the volume root is a Junction/symlink.
    let mut cursor = dir.parent();
    while let Some(anc) = cursor {
        if anc.parent().is_none() {
            break;
        }
        let Ok(anc_meta) = fs::symlink_metadata(anc) else {
            return false;
        };
        if anc_meta.file_type().is_symlink() || core_actions::is_reparse_point(anc).unwrap_or(true)
        {
            return false;
        }
        cursor = anc.parent();
    }
    true
}

fn resolve_cli_rules_dir(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = explicit {
        if is_trusted_non_reparse_dir(dir) {
            return fs::canonicalize(dir).ok();
        }
        return None;
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let sibling = parent.join("rules");
            if is_trusted_non_reparse_dir(&sibling) {
                return fs::canonicalize(&sibling).ok();
            }
            #[cfg(debug_assertions)]
            {
                for anc in exe.ancestors().skip(1).take(8) {
                    let candidate = anc.join("rules");
                    if anc.join("Cargo.toml").is_file() && is_trusted_non_reparse_dir(&candidate) {
                        return fs::canonicalize(&candidate).ok();
                    }
                }
            }
        }
    }
    // NEVER fall back to relative CWD `./rules` (prevents untrusted working-directory hijacking).
    None
}

pub(crate) fn resolve_user_context(
    overrides: &CliRuntimeOverrides,
) -> Result<UserContext, CliExecutionResult> {
    if let Some(ctx) = &overrides.user_context {
        return Ok(ctx.clone());
    }
    collect_current_user_context().map_err(|err| {
        CliExecutionResult::err(
            autopilot_exit_codes::INTERNAL_ERROR,
            format!("获取当前用户上下文失败: {err}"),
        )
    })
}

pub(crate) fn resolve_env_context(overrides: &CliRuntimeOverrides) -> EnvContext {
    overrides
        .env_context
        .clone()
        .unwrap_or_else(EnvContext::from_current_process)
}

pub(crate) fn load_ignored_paths(data_dir: &DataDirResolution) -> Vec<String> {
    let cfg_path = data_dir.config_path();
    let Ok(raw) = fs::read_to_string(&cfg_path) else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return Vec::new();
    };
    val.get("ignored_paths")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    item.get("normalized_path")
                        .and_then(|s| s.as_str())
                        .or_else(|| item.get("display_path").and_then(|s| s.as_str()))
                        .map(normalize_path_for_hash)
                })
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn is_path_ignored(path: &str, ignored_norm: &[String]) -> bool {
    if ignored_norm.is_empty() {
        return false;
    }
    let norm = normalize_path_for_hash(path);
    ignored_norm.iter().any(|ig| {
        norm == *ig
            || (norm.len() > ig.len()
                && norm.starts_with(ig.as_str())
                && norm.as_bytes()[ig.len()] == b'\\')
    })
}

pub(crate) struct AcquiredVolumeTree {
    pub tree: DirectoryTree,
    pub tree_source: String,
    pub source_kind: String,
    pub observed_at_ms: Option<i64>,
    pub is_pruned_snapshot: bool,
    pub volume_summary: Option<VolumeSummary>,
}

pub(crate) fn load_compiled_rule_engine_with_status(
    data_dir: &DataDirResolution,
    rules_dir_override: Option<&Path>,
    env: &EnvContext,
) -> (Option<CompiledRuleEngine>, Option<String>) {
    let Some(builtin_dir) = resolve_cli_rules_dir(rules_dir_override) else {
        return (
            None,
            Some("未定位到可信的内置 rules/ 目录（可通过 --rules-dir 显式指定）".to_string()),
        );
    };
    let user_rules_dir = data_dir.user_rules_dir();
    let user_dir_opt = user_rules_dir.is_dir().then_some(user_rules_dir.as_path());
    let ruleset = match load_rules_with_user_overrides(&builtin_dir, user_dir_opt) {
        Ok(rs) => rs,
        Err(err) => {
            return (None, Some(format!("加载 YAML 规则集失败: {err}")));
        }
    };
    match CompiledRuleEngine::compile(ruleset, env.clone()) {
        Ok(engine) => (Some(engine), None),
        Err(err) => (None, Some(format!("编译 YAML 规则引擎失败: {err}"))),
    }
}

pub(crate) fn load_compiled_rule_engine(
    data_dir: &DataDirResolution,
    rules_dir_override: Option<&Path>,
    env: &EnvContext,
) -> Option<CompiledRuleEngine> {
    load_compiled_rule_engine_with_status(data_dir, rules_dir_override, env).0
}

pub(crate) fn acquire_volume_tree_with_meta(
    volume: &str,
    source: &TreeSourceArgs,
    data_dir: &DataDirResolution,
    user_context: &UserContext,
    overrides: &CliRuntimeOverrides,
) -> Result<AcquiredVolumeTree, CliExecutionResult> {
    let canonical_vol = normalize_volume(volume).map_err(|err| {
        CliExecutionResult::err(
            autopilot_exit_codes::INVALID_ARGS,
            format!("无效卷参数 '{volume}': {err}"),
        )
    })?;

    match source {
        TreeSourceArgs::FromSnapshot => {
            let Some(store) =
                SnapshotStore::open_read_only_in_data_dir(data_dir).map_err(|err| {
                    CliExecutionResult::err(
                        autopilot_exit_codes::INTERNAL_ERROR,
                        format!("打开快照数据库失败: {err}"),
                    )
                })?
            else {
                return Err(CliExecutionResult::err(
                    autopilot_exit_codes::LOCK_BUSY_OR_UNAVAILABLE,
                    format!(
                        "卷 {canonical_vol} 尚无历史快照，请改用 --fallback 或连接 DiskPulseService"
                    ),
                ));
            };
            let snaps = store.list_snapshots(Some(&canonical_vol)).map_err(|err| {
                CliExecutionResult::err(
                    autopilot_exit_codes::INTERNAL_ERROR,
                    format!("查询卷 {canonical_vol} 快照列表失败: {err}"),
                )
            })?;
            let Some(latest) = snaps.first() else {
                return Err(CliExecutionResult::err(
                    autopilot_exit_codes::LOCK_BUSY_OR_UNAVAILABLE,
                    format!(
                        "卷 {canonical_vol} 尚无历史快照，请改用 --fallback 或连接 DiskPulseService"
                    ),
                ));
            };
            let nodes = store.load_snapshot_nodes(&latest.id).map_err(|err| {
                CliExecutionResult::err(
                    autopilot_exit_codes::INTERNAL_ERROR,
                    format!("加载快照 '{}' 节点失败: {err}", latest.id),
                )
            })?;
            let tree =
                DirectoryTree::from_snapshot_nodes(&canonical_vol, &nodes).map_err(|err| {
                    CliExecutionResult::err(
                        autopilot_exit_codes::INTERNAL_ERROR,
                        format!("重建快照目录树失败: {err}"),
                    )
                })?;
            Ok(AcquiredVolumeTree {
                tree,
                tree_source: format!("snapshot:{}", latest.id),
                source_kind: "snapshot".to_string(),
                observed_at_ms: Some(latest.created_at),
                is_pruned_snapshot: true,
                volume_summary: None,
            })
        }
        TreeSourceArgs::Fallback => {
            let opts = ScanOptions {
                force_fallback: true,
                allow_fallback: true,
                ..ScanOptions::default()
            };
            let scan = scan_volume(&canonical_vol, &opts).map_err(|err| {
                CliExecutionResult::err(
                    autopilot_exit_codes::LOCK_BUSY_OR_UNAVAILABLE,
                    format!("卷 {canonical_vol} 降级扫描失败: {err}"),
                )
            })?;
            Ok(AcquiredVolumeTree {
                tree: scan.tree,
                tree_source: "fallback_walk".to_string(),
                source_kind: "fallback_walk".to_string(),
                observed_at_ms: Some(current_epoch_ms(overrides)),
                is_pruned_snapshot: false,
                volume_summary: None,
            })
        }
        TreeSourceArgs::WalkDir(dir) => {
            if !dir.is_dir() {
                return Err(CliExecutionResult::err(
                    autopilot_exit_codes::LOCK_BUSY_OR_UNAVAILABLE,
                    format!("--walk-dir 目标目录不存在或不可访问: '{}'", dir.display()),
                ));
            }
            let opts = WalkOptions::default();
            let tree = walk_directory_tree(dir, &canonical_vol, &opts).map_err(|err| {
                CliExecutionResult::err(
                    autopilot_exit_codes::INTERNAL_ERROR,
                    format!("遍历目录 '{}' 失败: {err}", dir.display()),
                )
            })?;
            Ok(AcquiredVolumeTree {
                tree,
                tree_source: format!("walk_dir:{}", dir.display()),
                source_kind: "walk_dir".to_string(),
                observed_at_ms: Some(current_epoch_ms(overrides)),
                is_pruned_snapshot: false,
                volume_summary: None,
            })
        }
        TreeSourceArgs::ServicePreferred => {
            let backend: Arc<dyn PrivilegedBackend> = overrides
                .service_backend
                .clone()
                .unwrap_or_else(|| Arc::new(WindowsServiceBackend::new_default()));

            // Strictly read-only commands: Ping -> GetLiveTreeSnapshot -> fallback ScanVolume.
            if let Err(err) = backend.ping(user_context) {
                return Err(CliExecutionResult::err(
                    autopilot_exit_codes::LOCK_BUSY_OR_UNAVAILABLE,
                    format!(
                        "无法连接 DiskPulseService 只读通道（{err}）；可改用 --from-snapshot 或 --fallback 离线执行"
                    ),
                ));
            }

            if let Ok(live) = backend.get_live_tree_snapshot(user_context, &canonical_vol, false) {
                if let Ok(tree) = decode_tree_binary(&live.binary_tree_payload) {
                    return Ok(AcquiredVolumeTree {
                        tree,
                        tree_source: "sentinel_service_live".to_string(),
                        source_kind: "sentinel_service_live".to_string(),
                        observed_at_ms: Some(current_epoch_ms(overrides)),
                        is_pruned_snapshot: false,
                        volume_summary: Some(live.meta.summary),
                    });
                }
            }

            let mut req = ScanVolumeIpcRequest::new(&canonical_vol);
            req.force_fallback = false;
            req.allow_fallback = true;
            req.query_vss = false;
            let output = backend.scan_volume(user_context, &req).map_err(|err| {
                CliExecutionResult::err(
                    autopilot_exit_codes::LOCK_BUSY_OR_UNAVAILABLE,
                    format!(
                        "通过 DiskPulseService 只读扫描卷 {canonical_vol} 失败（{err}）；可改用 --from-snapshot 或 --fallback"
                    ),
                )
            })?;
            let tree = decode_tree_binary(&output.binary_tree_payload).map_err(|err| {
                CliExecutionResult::err(
                    autopilot_exit_codes::INTERNAL_ERROR,
                    format!("解析服务返回目录树失败: {err}"),
                )
            })?;
            Ok(AcquiredVolumeTree {
                tree,
                tree_source: "sentinel_service_scan".to_string(),
                source_kind: "sentinel_service_scan".to_string(),
                observed_at_ms: Some(current_epoch_ms(overrides)),
                is_pruned_snapshot: false,
                volume_summary: Some(output.meta.summary),
            })
        }
    }
}

pub(crate) fn acquire_volume_tree(
    volume: &str,
    source: &TreeSourceArgs,
    data_dir: &DataDirResolution,
    user_context: &UserContext,
    overrides: &CliRuntimeOverrides,
) -> Result<(DirectoryTree, String), CliExecutionResult> {
    let acquired =
        acquire_volume_tree_with_meta(volume, source, data_dir, user_context, overrides)?;
    Ok((acquired.tree, acquired.tree_source))
}

/// Constructs a [`PathGuard`] from `user_context` augmented with all active OneDrive sync roots.
pub(crate) fn build_path_guard_with_sync_roots(
    user_context: &UserContext,
    sync_roots: &[OneDriveSyncRootInfo],
) -> PathGuard {
    let mut guard = PathGuard::from_user_context(user_context);
    for root in sync_roots {
        if root.is_active_cloud_sync_root {
            guard = guard.with_onedrive_root(&root.canonical_path);
        }
    }
    guard
}

/// Discovers deduplicated 🟢 `RiskLevel::Safe` cache nodes from a `DirectoryTree`, strictly
/// excluding any path denied by [`ProtectedBlacklist`] or [`PathGuard`] (including active
/// custom OneDrive sync roots).
pub(crate) fn discover_safe_cache_items(
    tree: &DirectoryTree,
    rule_engine: Option<&CompiledRuleEngine>,
    blacklist: &ProtectedBlacklist,
    guard: &PathGuard,
    ignored_paths: &[String],
    user_context: &UserContext,
    category_filter: &[String],
) -> Vec<PreflightSafeCacheItem> {
    let Some(engine) = rule_engine else {
        return Vec::new();
    };
    let classification = engine.classify_tree(tree);
    discover_safe_cache_items_from_classification(
        tree,
        &classification,
        blacklist,
        guard,
        ignored_paths,
        user_context,
        category_filter,
    )
}

/// Discovers deduplicated 🟢 `RiskLevel::Safe` cache nodes from a pre-computed
/// [`core_rules::TreeClassification`], avoiding redundant full-tree rule passes while enforcing
/// [`ProtectedBlacklist`] and [`PathGuard`] delete-policy guardrails (e.g. active OneDrive roots).
pub(crate) fn discover_safe_cache_items_from_classification(
    tree: &DirectoryTree,
    classification: &core_rules::TreeClassification,
    blacklist: &ProtectedBlacklist,
    guard: &PathGuard,
    ignored_paths: &[String],
    user_context: &UserContext,
    category_filter: &[String],
) -> Vec<PreflightSafeCacheItem> {
    let mut raw_items: Vec<(String, PreflightSafeCacheItem)> = Vec::new();

    for cls in &classification.items {
        if cls.risk_level != RiskLevel::Safe {
            continue;
        }
        let Some(node) = tree.get(cls.node_id) else {
            continue;
        };
        if node.allocated_bytes == 0 || node.is_meta || node.is_reparse_point {
            continue;
        }
        let full_path = cls.path.clone();
        if is_path_ignored(&full_path, ignored_paths) || is_diskpulse_quarantine_path(&full_path) {
            continue;
        }

        let rule_id = match &cls.origin {
            MatchOrigin::YamlRule { rule_id, .. } => Some(rule_id.clone()),
            MatchOrigin::StructuralFingerprint { .. } => None,
            MatchOrigin::OrphanLeftover { .. } => continue,
        };
        let category = serde_json::to_value(cls.category)
            .ok()
            .and_then(|v| v.as_str().map(ToString::to_string))
            .unwrap_or_else(|| "dev".to_string());

        if !category_filter.is_empty()
            && !category_filter
                .iter()
                .any(|c| c.eq_ignore_ascii_case(&category))
        {
            continue;
        }

        let norm = normalize_path_for_hash(&full_path);
        let req_elev = path_requires_elevation_for_mutation(Path::new(&full_path), user_context);
        let rule_children_only = node.is_dir
            && cls.actions.iter().any(|a| {
                matches!(
                    a,
                    core_rules::RuleAction::Quarantine {
                        children_only: true,
                        ..
                    }
                )
            });
        let guard_children_only = node.is_dir && guard.requires_children_only_for_delete(&norm);
        let children_only = rule_children_only || guard_children_only;
        if blacklist.check_delete_forbidden(&full_path).is_some()
            || guard
                .ensure_delete_scope_allowed(&full_path, children_only)
                .is_err()
        {
            continue;
        }
        let origin = serde_json::to_value(&cls.origin).unwrap_or(serde_json::Value::Null);
        let recommended_actions: Vec<serde_json::Value> = cls
            .actions
            .iter()
            .filter_map(|a| serde_json::to_value(a).ok())
            .map(enrich_action_json_with_command_example)
            .collect();
        raw_items.push((
            norm,
            PreflightSafeCacheItem {
                path: full_path,
                rule_id,
                rule_name: cls.name.clone(),
                category,
                origin,
                allocated_bytes: node.allocated_bytes,
                logical_bytes: node.logical_bytes,
                file_count: node.file_count,
                requires_elevation: req_elev,
                rule_children_only,
                guard_children_only,
                children_only,
                explain_summary: Some(cls.explain.summary.clone()),
                explain_impact: Some(cls.explain.impact.clone()),
                recommended_actions,
            },
        ));
    }

    // Remove descendants already covered by a selected ancestor safe-cache directory in O(N * depth).
    raw_items.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));
    let mut kept_norms: HashSet<String> = HashSet::with_capacity(raw_items.len());
    let mut items: Vec<PreflightSafeCacheItem> = Vec::with_capacity(raw_items.len());
    for (norm, item) in raw_items {
        let mut covered = kept_norms.contains(&norm);
        if !covered {
            for (idx, &b) in norm.as_bytes().iter().enumerate() {
                if b == b'\\' && idx > 0 && kept_norms.contains(&norm[..idx]) {
                    covered = true;
                    break;
                }
            }
        }
        if !covered {
            kept_norms.insert(norm);
            items.push(item);
        }
    }
    items.sort_by(|a, b| {
        b.allocated_bytes
            .cmp(&a.allocated_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    items
}

fn collect_onedrive_tree_files(
    tree: &DirectoryTree,
    sync_roots: &[OneDriveSyncRootInfo],
    ignored_paths: &[String],
) -> Vec<OneDriveTreeFileInput> {
    let active_roots: Vec<(&OneDriveSyncRootInfo, String)> = sync_roots
        .iter()
        .filter(|r| r.is_active_cloud_sync_root)
        .map(|r| (r, normalize_path_for_hash(&r.canonical_path)))
        .collect();
    if active_roots.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::new();
    for (node_id, node) in tree.iter_preorder() {
        if node.is_dir || node.is_meta || node.is_cloud_placeholder || node.is_hardlink_duplicate {
            continue;
        }
        if node.reparse_tag.is_some_and(is_name_surrogate_reparse_tag) {
            continue;
        }
        let full_path = tree.full_path(node_id);
        if is_path_ignored(&full_path, ignored_paths) {
            continue;
        }
        let norm = normalize_path_for_hash(&full_path);
        let under_root = active_roots.iter().any(|(_, r_norm)| {
            norm.len() > r_norm.len()
                && norm.starts_with(r_norm.as_str())
                && norm.as_bytes()[r_norm.len()] == b'\\'
        });
        if !under_root {
            continue;
        }
        let parent_dir = node
            .parent
            .map(|pid| tree.full_path(pid))
            .unwrap_or_else(|| tree.volume().to_string());
        out.push(OneDriveTreeFileInput {
            path: full_path,
            parent_dir,
            own_allocated_bytes: node.own_allocated_bytes,
            logical_bytes: node.logical_bytes,
            modified_time_ms: node.modified_time_ms,
            file_attributes: node.file_attributes,
            is_reparse_point: node.is_reparse_point,
            reparse_tag: node.reparse_tag,
            is_cloud_placeholder: node.is_cloud_placeholder,
            is_hardlink_duplicate: node.is_hardlink_duplicate,
        });
    }
    out
}

fn preflight_slice_page<T>(
    mut all: Vec<T>,
    offset: usize,
    limit: usize,
    bytes_of: impl Fn(&T) -> u64,
) -> (Vec<T>, PageInfoDto) {
    let total_matched = all.len();
    let start = offset.min(total_matched);
    let end = start.saturating_add(limit).min(total_matched);
    let omitted_bytes = if end < total_matched {
        Some(all[end..].iter().map(&bytes_of).sum())
    } else {
        None
    };
    let items: Vec<T> = all.drain(start..end).collect();
    let returned = items.len();
    let truncated = end < total_matched;
    (
        items,
        PageInfoDto {
            total_matched,
            returned,
            offset: start,
            limit,
            truncated,
            omitted_bytes,
        },
    )
}

/// Pure metadata-only duplicate candidate discovery (`file_contents_read == false`).
/// Groups files strictly by identical `logical_bytes >= min_file_bytes` without reading any file
/// bytes, skips already-hardlinked FRN duplicates, applies the same system/app/dev-store
/// exclusion filter as full-hash duplicate discovery unless `include_system == true`, and marks
/// every group `identity_verified = false`.
pub(crate) fn discover_metadata_duplicate_candidates(
    tree: &DirectoryTree,
    env: &EnvContext,
    blacklist: &ProtectedBlacklist,
    ignored_paths: &[String],
    min_file_bytes: u64,
    is_pruned_snapshot: bool,
    include_system: bool,
) -> (Vec<PreflightDuplicateGroupItem>, u64, u64) {
    use std::collections::HashMap;
    let exclusion = DuplicateExclusionFilter::new(env, blacklist, ignored_paths, include_system);
    let mut by_size: HashMap<u64, Vec<PreflightDuplicateMemberItem>> = HashMap::new();
    let mut hardlinked_skipped = 0u64;

    let mut stack: Vec<core_mft::NodeId> = Vec::new();
    if let Some(root) = tree.get(core_mft::NodeId::ROOT) {
        if root.is_dir {
            stack.push(core_mft::NodeId::ROOT);
        }
    }

    while let Some(dir_id) = stack.pop() {
        for cid in tree.children(dir_id) {
            let Some(node) = tree.get(cid) else {
                continue;
            };
            if node.is_meta {
                continue;
            }
            if node.is_dir {
                if !is_pruned_snapshot
                    && (node.is_cloud_placeholder || node.is_name_surrogate_reparse())
                {
                    continue;
                }
                let dir_path = tree.full_path(cid);
                if exclusion.is_dir_excluded(&dir_path, &node.name)
                    || (!include_system && is_database_storage_dir(tree, cid, &node.name))
                {
                    continue;
                }
                stack.push(cid);
                continue;
            }
            if node.is_hardlink_duplicate {
                hardlinked_skipped += 1;
                continue;
            }
            if !is_pruned_snapshot && (node.is_cloud_placeholder || node.is_reparse_point) {
                continue;
            }
            if node.logical_bytes < min_file_bytes || node.own_allocated_bytes == 0 {
                continue;
            }
            if !include_system && is_virtual_disk_or_db_file(&node.name) {
                continue;
            }
            let full_path = tree.full_path(cid);
            if exclusion.is_file_excluded(&full_path) {
                continue;
            }
            by_size
                .entry(node.logical_bytes)
                .or_default()
                .push(PreflightDuplicateMemberItem {
                    path: full_path,
                    logical_bytes: node.logical_bytes,
                    own_allocated_bytes: node.own_allocated_bytes,
                    modified_time_ms: if is_pruned_snapshot || node.modified_time_ms <= 0 {
                        None
                    } else {
                        Some(node.modified_time_ms)
                    },
                    frn: if is_pruned_snapshot {
                        None
                    } else {
                        node.frn.map(|f| f.to_string())
                    },
                    hard_link_count: (!is_pruned_snapshot).then_some(node.hard_link_count),
                    is_policy_primary: false,
                    retention_reason: None,
                });
        }
    }

    let mut groups: Vec<PreflightDuplicateGroupItem> = Vec::new();
    let mut total_wasted = 0u64;
    for (logical_bytes, mut members) in by_size {
        if members.len() < 2 {
            continue;
        }
        // In `size_only` metadata mode (unless `--include-system` is explicitly requested), filter
        // out same-directory clusters of >= 3 equal-sized extensionless/numeric shard files
        // (e.g. PostgreSQL 1 GiB relation segments or 16 MiB WAL/storage blocks) so preflight does
        // not report hundreds of GB of false-positive duplicates.
        if !include_system && members.len() >= 3 {
            let mut shard_counts_by_parent: HashMap<String, usize> = HashMap::new();
            for m in &members {
                if let Some((parent, name)) = m.path.rsplit_once('\\') {
                    if is_fixed_size_shard_filename(name) {
                        *shard_counts_by_parent
                            .entry(parent.to_ascii_lowercase())
                            .or_default() += 1;
                    }
                }
            }
            if shard_counts_by_parent.values().any(|&c| c >= 3) {
                members.retain(|m| {
                    let Some((parent, name)) = m.path.rsplit_once('\\') else {
                        return true;
                    };
                    if !is_fixed_size_shard_filename(name) {
                        return true;
                    }
                    shard_counts_by_parent
                        .get(&parent.to_ascii_lowercase())
                        .copied()
                        .unwrap_or(0)
                        < 3
                });
            }
        }
        if members.len() < 2 {
            continue;
        }
        members.sort_by(|a, b| a.path.cmp(&b.path));
        let total_physical: u64 = members.iter().map(|m| m.own_allocated_bytes).sum();
        let max_single: u64 = members
            .iter()
            .map(|m| m.own_allocated_bytes)
            .max()
            .unwrap_or(0);
        let wasted = total_physical.saturating_sub(max_single);
        total_wasted = total_wasted.saturating_add(wasted);
        groups.push(PreflightDuplicateGroupItem {
            identity_verified: false,
            sha256: None,
            retention_policy: "manual".to_string(),
            primary_path: None,
            member_count: members.len(),
            logical_bytes,
            total_physical_bytes: total_physical,
            wasted_physical_bytes: wasted,
            members,
        });
    }
    groups.sort_by(|a, b| {
        b.wasted_physical_bytes
            .cmp(&a.wasted_physical_bytes)
            .then_with(|| b.logical_bytes.cmp(&a.logical_bytes))
    });
    (groups, total_wasted, hardlinked_skipped)
}

fn is_heavy_ai_cuda_lib_file(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    if !lower.ends_with(".dll") && !lower.ends_with(".pyd") && !lower.ends_with(".so") {
        return false;
    }
    lower.starts_with("torch_cuda")
        || lower.starts_with("torch_cpu")
        || lower.starts_with("cudnn")
        || lower.starts_with("cublas")
        || lower.starts_with("cusparse")
        || lower.starts_with("cusolver")
        || lower.starts_with("cufft")
        || lower.starts_with("nvrtc")
        || lower.starts_with("onnxruntime_providers_cuda")
        || lower.starts_with("triton")
}

/// Pure metadata discovery of repeated heavy PyTorch / CUDA virtual environments (`.venv`/`venv`)
/// across multiple AI/ML projects on the scanned volume (`file_contents_read == false`), strictly
/// excluding paths protected by [`ProtectedBlacklist`] or [`PathGuard`] (e.g. active OneDrive roots).
pub(crate) fn discover_duplicate_ai_venvs(
    tree: &DirectoryTree,
    blacklist: &ProtectedBlacklist,
    guard: &PathGuard,
    ignored_paths: &[String],
) -> Option<PreflightAiVenvDuplicationDto> {
    const MIN_HEAVY_AI_LIBS_BYTES: u64 = 100 * 1024 * 1024; // 100 MiB per env
    let mut envs: Vec<PreflightAiVenvEnvItem> = Vec::new();

    for (nid, node) in tree.iter_preorder() {
        if !node.is_dir || node.is_meta || node.is_name_surrogate_reparse() {
            continue;
        }
        let lower_name = node.name.to_ascii_lowercase();
        if !matches!(lower_name.as_str(), ".venv" | "venv") {
            continue;
        }
        if node.allocated_bytes < MIN_HEAVY_AI_LIBS_BYTES {
            continue;
        }
        let venv_path = tree.full_path(nid);
        if is_path_ignored(&venv_path, ignored_paths)
            || is_diskpulse_quarantine_path(&venv_path)
            || blacklist.check_delete_forbidden(&venv_path).is_some()
            || guard
                .ensure_delete_scope_allowed(&venv_path, false)
                .is_err()
        {
            continue;
        }
        // Scan inside this `.venv` subtree for heavy PyTorch/CUDA DLLs/PYDs.
        let mut heavy_bytes = 0u64;
        let mut matched_libs: Vec<String> = Vec::new();
        let mut stack = vec![nid];
        while let Some(cur) = stack.pop() {
            for cid in tree.children(cur) {
                let Some(cn) = tree.get(cid) else {
                    continue;
                };
                if cn.is_meta || cn.is_hardlink_duplicate {
                    continue;
                }
                if cn.is_dir {
                    if !cn.is_name_surrogate_reparse() {
                        stack.push(cid);
                    }
                } else if is_heavy_ai_cuda_lib_file(&cn.name) {
                    heavy_bytes = heavy_bytes.saturating_add(cn.own_allocated_bytes);
                    if matched_libs.len() < 6
                        && !matched_libs
                            .iter()
                            .any(|l| l.eq_ignore_ascii_case(&cn.name))
                    {
                        matched_libs.push(cn.name.clone());
                    }
                }
            }
        }
        if heavy_bytes >= MIN_HEAVY_AI_LIBS_BYTES {
            let project_root_path = node
                .parent
                .map(|pid| tree.full_path(pid))
                .unwrap_or_else(|| venv_path.clone());
            matched_libs.sort();
            envs.push(PreflightAiVenvEnvItem {
                venv_path,
                project_root_path,
                total_venv_bytes: node.allocated_bytes,
                heavy_ai_libs_bytes: heavy_bytes,
                matched_libraries: matched_libs,
            });
        }
    }

    if envs.len() < 2 {
        return None;
    }

    envs.sort_by(|a, b| {
        b.heavy_ai_libs_bytes
            .cmp(&a.heavy_ai_libs_bytes)
            .then_with(|| a.venv_path.cmp(&b.venv_path))
    });
    let total_venv_bytes: u64 = envs.iter().map(|e| e.total_venv_bytes).sum();
    let total_heavy_ai_libs_bytes: u64 = envs.iter().map(|e| e.heavy_ai_libs_bytes).sum();
    let max_single = envs
        .iter()
        .map(|e| e.heavy_ai_libs_bytes)
        .max()
        .unwrap_or(0);
    let estimated_redundant_ai_libs_bytes = total_heavy_ai_libs_bytes.saturating_sub(max_single);

    Some(PreflightAiVenvDuplicationDto {
        env_count: envs.len(),
        total_venv_bytes,
        total_heavy_ai_libs_bytes,
        estimated_redundant_ai_libs_bytes,
        environments: envs,
        recommendation: "检测到多个独立项目虚拟环境重复安装了大型 PyTorch / CUDA 运行库；建议清理闲置实验项目的 .venv（可通过 uv/requirements 重建），或为同 CUDA 版本实验共享基础环境。".to_string(),
    })
}

pub(crate) fn enum_snake<T: Serialize>(v: &T, fallback: &str) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|val| val.as_str().map(ToString::to_string))
        .unwrap_or_else(|| fallback.to_string())
}

/// Executes `diskpulse-cli preflight ...` (100% read-only; pure metadata by default unless
/// `--verify-duplicate-hashes` is explicitly passed).
pub fn execute_preflight(
    args: &PreflightArgs,
    overrides: &CliRuntimeOverrides,
) -> CliExecutionResult {
    const MIB: u64 = 1024 * 1024;
    let data_dir = match resolve_cli_data_dir(args.data_dir.as_deref()) {
        Ok(d) => d,
        Err(res) => return res,
    };
    let user_context = match resolve_user_context(overrides) {
        Ok(u) => u,
        Err(res) => return res,
    };
    let canonical_vol = match normalize_volume(&args.volume) {
        Ok(v) => v,
        Err(err) => {
            return CliExecutionResult::err(
                autopilot_exit_codes::INVALID_ARGS,
                format!("无效 --volume '{}': {err}", args.volume),
            );
        }
    };
    let acquired = match acquire_volume_tree_with_meta(
        &canonical_vol,
        &args.tree_source,
        &data_dir,
        &user_context,
        overrides,
    ) {
        Ok(a) => a,
        Err(res) => return res,
    };
    let tree = &acquired.tree;

    let env = resolve_env_context(overrides);
    let blacklist = ProtectedBlacklist::from_env(&env);
    let sync_roots = overrides
        .onedrive_sync_roots
        .clone()
        .unwrap_or_else(discover_onedrive_sync_roots);
    let guard = build_path_guard_with_sync_roots(&user_context, &sync_roots);
    let ignored_paths = load_ignored_paths(&data_dir);
    let (rule_engine, rule_err) =
        load_compiled_rule_engine_with_status(&data_dir, args.rules_dir.as_deref(), &env);
    let now_ms = current_epoch_ms(overrides);
    let mut warnings = Vec::new();
    if rule_engine.is_none()
        && matches!(
            args.profile,
            PreflightProfile::SafeCache | PreflightProfile::All
        )
    {
        warnings.push(rule_err.clone().unwrap_or_else(|| {
            "未定位到内置 rules/ 目录，安全缓存匹配可能为空（可通过 --rules-dir 指定）".to_string()
        }));
    }
    if tree.stats().walk_errors > 0 {
        warnings.push(format!(
            "底层扫描存在 {} 处权限拒绝或 I/O 跳过（scan_quality.walk_errors），部分受限目录可能未覆盖。",
            tree.stats().walk_errors
        ));
    }

    let include_rules =
        args.detail != DetailLevel::Compact || args.include.contains(&IncludeSection::Rules);
    let include_activity =
        args.detail != DetailLevel::Compact || args.include.contains(&IncludeSection::Activity);
    let include_members =
        args.detail != DetailLevel::Compact || args.include.contains(&IncludeSection::Members);

    let mut all_safe_cache_items = if matches!(
        args.profile,
        PreflightProfile::SafeCache | PreflightProfile::All
    ) {
        discover_safe_cache_items(
            tree,
            rule_engine.as_ref(),
            &blacklist,
            &guard,
            &ignored_paths,
            &user_context,
            &[],
        )
    } else {
        Vec::new()
    };
    if !include_rules {
        for it in &mut all_safe_cache_items {
            it.explain_summary = None;
            it.explain_impact = None;
            it.recommended_actions.clear();
        }
    }
    let safe_cache_count = all_safe_cache_items.len();
    let safe_cache_bytes: u64 = all_safe_cache_items.iter().map(|i| i.allocated_bytes).sum();
    let (safe_cache_items, safe_cache_page) =
        preflight_slice_page(all_safe_cache_items, args.offset, args.limit, |i| {
            i.allocated_bytes
        });

    let (all_dormant_items, dormant_high_conf_count, dormant_bytes) = if matches!(
        args.profile,
        PreflightProfile::Dormant | PreflightProfile::All
    ) {
        let cfg = DormantDiscoveryConfig {
            min_dormant_days: args.min_dormant_days,
            now_unix_ms: Some(now_ms),
            ..DormantDiscoveryConfig::default()
        };
        let disc = discover_dormant_artifacts(tree, &blacklist, &cfg);
        let items: Vec<PreflightDormantItem> = disc
            .artifacts
            .into_iter()
            .filter(|a| {
                !is_path_ignored(&a.artifact_path, &ignored_paths)
                    && guard
                        .ensure_delete_scope_allowed(&a.artifact_path, false)
                        .is_ok()
            })
            .map(|a| PreflightDormantItem {
                artifact_path: a.artifact_path,
                project_root_path: a.project_root_path,
                ecosystem: ecosystem_to_str(a.ecosystem).to_string(),
                detection_confidence: confidence_to_str(a.detection_confidence).to_string(),
                activity_confidence: confidence_to_str(a.activity.confidence).to_string(),
                activity_time_source: enum_snake(&a.activity.time_source, "unavailable"),
                last_activity_ms: a.activity.last_activity_ms,
                latest_file_mtime_ms: if include_activity {
                    a.activity.latest_file_mtime_ms
                } else {
                    None
                },
                latest_dir_mtime_ms: if include_activity {
                    a.activity.latest_dir_mtime_ms
                } else {
                    None
                },
                days_since_activity: a.activity.days_since_activity,
                degrade_reasons: if include_activity {
                    a.activity
                        .degrade_reasons
                        .iter()
                        .map(|r| enum_snake(r, "unknown"))
                        .collect()
                } else {
                    Vec::new()
                },
                allocated_bytes: a.allocated_bytes,
                logical_bytes: a.logical_bytes,
                file_count: a.file_count,
                has_shared_hardlinks: a.hardlinks.has_shared_hardlinks,
                shared_hardlink_file_count: a.hardlinks.shared_hardlink_file_count,
                primary_shared_allocated_bytes: a.hardlinks.primary_shared_allocated_bytes,
                matched_markers: if include_activity {
                    a.evidence.matched_markers
                } else {
                    Vec::new()
                },
                has_lockfile: a.evidence.has_lockfile,
                folded_nested_count: a.evidence.folded_nested_count,
                warnings: a.warnings,
            })
            .collect();
        let high_cnt = items
            .iter()
            .filter(|i| i.detection_confidence == "high" && i.activity_confidence == "high")
            .count();
        let total_b: u64 = items.iter().map(|i| i.allocated_bytes).sum();
        (items, high_cnt, total_b)
    } else {
        (Vec::new(), 0, 0)
    };
    let dormant_count = all_dormant_items.len();
    let (dormant_items, dormant_page) =
        preflight_slice_page(all_dormant_items, args.offset, args.limit, |i| {
            i.allocated_bytes
        });

    let dup_requested = matches!(
        args.profile,
        PreflightProfile::Duplicates | PreflightProfile::All
    );
    let mut file_contents_read = false;
    let mut duplicate_hashes_verified = false;
    let (all_duplicate_groups, duplicate_wasted_bytes, duplicate_already_hardlinked_skipped) =
        if dup_requested {
            let min_dup_bytes = args.min_dup_mb.saturating_mul(MIB);
            if args.verify_duplicate_hashes {
                if matches!(args.tree_source, TreeSourceArgs::FromSnapshot) {
                    warnings.push(
                        "快照模式仅保留目录与 >= 10 MiB 文件，重复文件精确哈希仅覆盖现存快照节点"
                            .to_string(),
                    );
                }
                file_contents_read = true;
                let dup_cfg = DuplicateDiscoveryConfig {
                    min_file_bytes: min_dup_bytes,
                    retention_policy: args.retention_policy.to_core(),
                    ignored_paths: ignored_paths.clone(),
                    ..DuplicateDiscoveryConfig::default()
                };
                match discover_duplicate_files_with_system_scope(
                    tree,
                    &env,
                    &blacklist,
                    &dup_cfg,
                    args.include_system,
                ) {
                    Ok(rep) => {
                        duplicate_hashes_verified = true;
                        let policy_label = args.retention_policy.as_str().to_string();
                        let groups = rep
                            .groups
                            .into_iter()
                            .map(|g| {
                                let is_manual_policy = args.retention_policy
                                    == crate::args::CliDuplicateRetentionPolicy::Manual;
                                let primary_path = if is_manual_policy {
                                    None
                                } else {
                                    Some(g.primary_path)
                                };
                                let members: Vec<PreflightDuplicateMemberItem> = g
                                    .members
                                    .into_iter()
                                    .map(|m| PreflightDuplicateMemberItem {
                                        path: m.path,
                                        logical_bytes: m.logical_bytes,
                                        own_allocated_bytes: m.own_allocated_bytes,
                                        modified_time_ms: if m.modified_time_ms <= 0 {
                                            None
                                        } else {
                                            Some(m.modified_time_ms)
                                        },
                                        frn: m.frn.map(|f| f.to_string()),
                                        hard_link_count: (!matches!(
                                            args.tree_source,
                                            TreeSourceArgs::FromSnapshot
                                        ))
                                        .then_some(m.hard_link_count),
                                        is_policy_primary: !is_manual_policy && m.is_primary,
                                        retention_reason: if is_manual_policy {
                                            None
                                        } else {
                                            m.retention_reason
                                        },
                                    })
                                    .collect();
                                PreflightDuplicateGroupItem {
                                    identity_verified: true,
                                    sha256: Some(g.sha256),
                                    retention_policy: policy_label.clone(),
                                    primary_path,
                                    member_count: members.len(),
                                    logical_bytes: g.logical_bytes,
                                    total_physical_bytes: g.total_physical_bytes,
                                    wasted_physical_bytes: g.wasted_physical_bytes,
                                    members,
                                }
                            })
                            .collect();
                        (
                            groups,
                            rep.total_wasted_physical_bytes,
                            rep.stats.already_hardlinked_skipped,
                        )
                    }
                    Err(err) => {
                        warnings.push(format!("重复文件哈希核验跳过: {err}"));
                        (Vec::new(), 0, 0)
                    }
                }
            } else {
                warnings.push(
                    "重复文件预检默认仅使用纯元数据同大小分组（file_contents_read=false, identity_verified=false）；如需读取文件内容计算 SHA-256 精确核验，请显式传入 --verify-duplicate-hashes。"
                        .to_string(),
                );
                discover_metadata_duplicate_candidates(
                    tree,
                    &env,
                    &blacklist,
                    &ignored_paths,
                    min_dup_bytes,
                    acquired.is_pruned_snapshot,
                    args.include_system,
                )
            }
        } else {
            (Vec::new(), 0, 0)
        };
    let duplicate_group_count = all_duplicate_groups.len();
    let (mut duplicate_groups, duplicate_page) =
        preflight_slice_page(all_duplicate_groups, args.offset, args.limit, |g| {
            g.wasted_physical_bytes
        });
    if !include_members {
        for g in &mut duplicate_groups {
            g.members.clear();
        }
    }

    let ai_venv_duplication = if matches!(
        args.profile,
        PreflightProfile::All | PreflightProfile::Dormant | PreflightProfile::Duplicates
    ) {
        discover_duplicate_ai_venvs(tree, &blacklist, &guard, &ignored_paths)
    } else {
        None
    };

    let source = build_source_info(&acquired, false, &env, None);
    let rule_engine_status =
        build_rule_engine_status(rule_engine.as_ref(), None, rule_err, false, &env);

    let mut report = PreflightReport {
        schema_version: CLI_READONLY_SCHEMA_VERSION,
        volume: canonical_vol,
        profile: args.profile,
        tree_source: acquired.tree_source,
        source,
        privacy: PrivacyInfoDto {
            read_only: true,
            paths_redacted: false,
            file_contents_read,
        },
        rule_engine: rule_engine_status,
        scan_quality: build_scan_quality(tree),
        read_only: true,
        paths_redacted: false,
        file_contents_read,
        duplicate_hashes_verified,
        total_files: tree.stats().total_files,
        total_dirs: tree.stats().total_dirs,
        file_allocated_bytes: tree.stats().file_allocated,
        safe_cache_count,
        safe_cache_bytes,
        safe_cache_page,
        safe_cache_items,
        dormant_count,
        dormant_high_conf_count,
        dormant_bytes,
        dormant_page,
        dormant_items,
        duplicate_group_count,
        duplicate_wasted_bytes,
        duplicate_already_hardlinked_skipped,
        duplicate_page,
        duplicate_groups,
        ai_venv_duplication,
        warnings,
    };

    if args.redact_paths {
        let profile = if user_context.user_profile.trim().is_empty() {
            None
        } else {
            Some(user_context.user_profile.as_str())
        };
        report.redact_paths_with_env(&env, profile);
    }

    let rendered = match format_preflight_report(&report, args.format, args.compact_json) {
        Ok(s) => s,
        Err(msg) => {
            return CliExecutionResult::err(autopilot_exit_codes::INTERNAL_ERROR, msg);
        }
    };

    if let Some(out_path) = &args.output {
        if let Err(err) = write_output_file_safely(out_path, &rendered) {
            let code = match err {
                SafeOutputError::PolicyDenied(_) => autopilot_exit_codes::POLICY_OR_GUARD_DENIED,
                SafeOutputError::Io(_) => autopilot_exit_codes::INTERNAL_ERROR,
            };
            return CliExecutionResult::err(code, err.to_string());
        }
    }

    CliExecutionResult::ok(rendered)
}

/// Executes `diskpulse-cli schedule list`.
pub fn execute_schedule_list(args: &ScheduleListArgs) -> CliExecutionResult {
    let data_dir = match resolve_cli_data_dir(args.data_dir.as_deref()) {
        Ok(d) => d,
        Err(res) => return res,
    };
    let store = match AutopilotLedgerStore::open_in_data_dir(&data_dir) {
        Ok(s) => s,
        Err(err) => {
            return CliExecutionResult::err(
                action_error_to_cli_exit_code(&err),
                format!("打开定时策略台账失败: {err}"),
            );
        }
    };
    let vol_filter = match args.volume.as_deref() {
        Some(v) => match normalize_volume(v) {
            Ok(norm) => Some(norm),
            Err(err) => {
                return CliExecutionResult::err(
                    autopilot_exit_codes::INVALID_ARGS,
                    format!("无效 --volume '{v}': {err}"),
                );
            }
        },
        None => None,
    };
    let schedules = match store.list_schedules(vol_filter.as_deref(), args.enabled_only) {
        Ok(list) => list,
        Err(err) => {
            return CliExecutionResult::err(
                action_error_to_cli_exit_code(&err),
                format!("读取定时策略失败: {err}"),
            );
        }
    };

    if args.json {
        match serde_json::to_string_pretty(&schedules) {
            Ok(s) => CliExecutionResult::ok(s),
            Err(err) => CliExecutionResult::err(
                autopilot_exit_codes::INTERNAL_ERROR,
                format!("JSON 序列化失败: {err}"),
            ),
        }
    } else if schedules.is_empty() {
        CliExecutionResult::ok("当前没有已配置的受控定时治理策略。\n")
    } else {
        let mut out =
            String::from("ID | 卷 | 策略类型 | 模式 | 启用 | 周期(h) | 单次上限 | 名称\n");
        for s in &schedules {
            out.push_str(&format!(
                "{} | {} | {} | {} | {} | {}h | {} / {}项 | {}\n",
                s.schedule_id,
                s.volume,
                s.schedule_kind,
                s.mode,
                if s.enabled { "on" } else { "off" },
                s.interval_hours,
                format_bytes_human(s.max_reclaim_bytes),
                s.max_items,
                s.name
            ));
        }
        CliExecutionResult::ok(out)
    }
}

/// Executes `diskpulse-cli schedule show --id <id>`.
pub fn execute_schedule_show(args: &ScheduleShowArgs) -> CliExecutionResult {
    let data_dir = match resolve_cli_data_dir(args.data_dir.as_deref()) {
        Ok(d) => d,
        Err(res) => return res,
    };
    let store = match AutopilotLedgerStore::open_in_data_dir(&data_dir) {
        Ok(s) => s,
        Err(err) => {
            return CliExecutionResult::err(
                action_error_to_cli_exit_code(&err),
                format!("打开定时策略台账失败: {err}"),
            );
        }
    };
    let record = match store.get_schedule(&args.id) {
        Ok(Some(r)) => r,
        Ok(None) => {
            return CliExecutionResult::err(
                autopilot_exit_codes::INTERNAL_ERROR,
                format!("未找到定时策略 '{}'", args.id),
            );
        }
        Err(err) => {
            return CliExecutionResult::err(
                action_error_to_cli_exit_code(&err),
                format!("查询定时策略失败: {err}"),
            );
        }
    };

    if args.json {
        match serde_json::to_string_pretty(&record) {
            Ok(s) => CliExecutionResult::ok(s),
            Err(err) => CliExecutionResult::err(
                autopilot_exit_codes::INTERNAL_ERROR,
                format!("JSON 序列化失败: {err}"),
            ),
        }
    } else {
        let out = format!(
            "Schedule: {} ({})\n  Volume            : {}\n  Kind              : {}\n  Mode              : {}\n  Enabled           : {}\n  Interval          : {}h\n  Limits            : {} / {} items\n  OS Task           : {}\n  Policy Fingerprint: {}\n  Config            : {}\n",
            record.schedule_id,
            record.name,
            record.volume,
            record.schedule_kind,
            record.mode,
            record.enabled,
            record.interval_hours,
            format_bytes_human(record.max_reclaim_bytes),
            record.max_items,
            record.os_task_registered,
            record.policy_fingerprint,
            record.config_json
        );
        CliExecutionResult::ok(out)
    }
}

/// Executes `diskpulse-cli schedule validate --id <id>`.
pub fn execute_schedule_validate(args: &ScheduleValidateArgs) -> CliExecutionResult {
    let data_dir = match resolve_cli_data_dir(args.data_dir.as_deref()) {
        Ok(d) => d,
        Err(res) => return res,
    };
    let store = match AutopilotLedgerStore::open_in_data_dir(&data_dir) {
        Ok(s) => s,
        Err(err) => {
            return CliExecutionResult::err(
                action_error_to_cli_exit_code(&err),
                format!("打开定时策略台账失败: {err}"),
            );
        }
    };
    let record = match store.get_schedule(&args.id) {
        Ok(Some(r)) => r,
        Ok(None) => {
            return CliExecutionResult::err(
                autopilot_exit_codes::INTERNAL_ERROR,
                format!("未找到定时策略 '{}'", args.id),
            );
        }
        Err(err) => {
            return CliExecutionResult::err(
                action_error_to_cli_exit_code(&err),
                format!("查询定时策略失败: {err}"),
            );
        }
    };

    match verify_schedule_policy_integrity(&record, args.confirm_policy_hash.as_deref(), false) {
        Ok((_cfg, fp)) => {
            let payload = ScheduleValidateOutput {
                schedule_id: record.schedule_id.clone(),
                valid: true,
                mode: record.mode,
                schedule_kind: record.schedule_kind,
                policy_fingerprint: fp,
                error_code: None,
                message: "策略结构与防篡改 SHA-256 指纹校验通过".to_string(),
            };
            if args.json {
                CliExecutionResult::ok(serde_json::to_string_pretty(&payload).unwrap_or_default())
            } else {
                CliExecutionResult::ok(format!(
                    "[OK] schedule '{}' valid (mode={}, fingerprint={})\n",
                    payload.schedule_id, payload.mode, payload.policy_fingerprint
                ))
            }
        }
        Err(err) => {
            let code = action_error_to_cli_exit_code(&err);
            let payload = ScheduleValidateOutput {
                schedule_id: record.schedule_id.clone(),
                valid: false,
                mode: record.mode,
                schedule_kind: record.schedule_kind,
                policy_fingerprint: record.policy_fingerprint.clone(),
                error_code: Some(err.code().to_string()),
                message: err.to_string(),
            };
            if args.json {
                CliExecutionResult::with_code(
                    code,
                    serde_json::to_string_pretty(&payload).unwrap_or_default(),
                    err.to_string(),
                )
            } else {
                CliExecutionResult::err(
                    code,
                    format!(
                        "[DENIED] schedule '{}' validation failed [{}]: {err}",
                        record.schedule_id,
                        err.code()
                    ),
                )
            }
        }
    }
}

/// Executes `diskpulse-cli schedule run --id <id> [--dry-run | --apply --confirm-policy-hash <sha256>]`.
pub fn execute_schedule_run(
    args: &ScheduleRunArgs,
    overrides: &CliRuntimeOverrides,
) -> CliExecutionResult {
    let requested_mode = if args.apply {
        if args
            .confirm_policy_hash
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
        {
            return CliExecutionResult::err(
                autopilot_exit_codes::POLICY_OR_GUARD_DENIED,
                "安全门禁拒绝：--apply 必须同时提供 --confirm-policy-hash <sha256>",
            );
        }
        if args.rules_dir.is_some() {
            return CliExecutionResult::err(
                autopilot_exit_codes::POLICY_OR_GUARD_DENIED,
                "安全门禁拒绝：schedule run --apply 禁止使用 --rules-dir 覆盖内置规则目录",
            );
        }
        if matches!(args.tree_source, TreeSourceArgs::WalkDir(_)) {
            return CliExecutionResult::err(
                autopilot_exit_codes::POLICY_OR_GUARD_DENIED,
                "安全门禁拒绝：schedule run --apply 禁止使用 --walk-dir 覆盖扫描来源",
            );
        }
        AutopilotRunMode::AutoExecute
    } else {
        AutopilotRunMode::DryRun
    };

    let data_dir = match resolve_cli_data_dir(args.data_dir.as_deref()) {
        Ok(d) => d,
        Err(res) => return res,
    };
    let user_context = match resolve_user_context(overrides) {
        Ok(u) => u,
        Err(res) => return res,
    };

    // Acquire cross-process exclusive lock BEFORE startup recovery & run (exit code 4 if busy).
    let _file_lock = match AutopilotFileLock::try_acquire_in_data_dir(&data_dir) {
        Ok(guard) => guard,
        Err(err) => {
            return CliExecutionResult::err(
                action_error_to_cli_exit_code(&err),
                format!("无法获取并发锁 autopilot.lock: {err}"),
            );
        }
    };

    let mut ledger = match AutopilotLedgerStore::open_in_data_dir(&data_dir) {
        Ok(s) => s,
        Err(err) => {
            return CliExecutionResult::err(
                action_error_to_cli_exit_code(&err),
                format!("打开定时策略台账失败: {err}"),
            );
        }
    };
    let now_ms = current_epoch_ms(overrides);
    let _ = ledger.mark_stale_running_as_interrupted(&HashSet::new(), Some(now_ms));

    let schedule = match ledger.get_schedule(&args.id) {
        Ok(Some(r)) => r,
        Ok(None) => {
            return CliExecutionResult::err(
                autopilot_exit_codes::INTERNAL_ERROR,
                format!("未找到定时策略 '{}'", args.id),
            );
        }
        Err(err) => {
            return CliExecutionResult::err(
                action_error_to_cli_exit_code(&err),
                format!("查询定时策略失败: {err}"),
            );
        }
    };

    // Fast-fail integrity & authorization checks BEFORE scanning disk!
    let (canonical_cfg, _verified_fp) = match verify_schedule_policy_integrity(
        &schedule,
        args.confirm_policy_hash.as_deref(),
        requested_mode == AutopilotRunMode::AutoExecute,
    ) {
        Ok(pair) => pair,
        Err(err) => {
            return CliExecutionResult::err(
                action_error_to_cli_exit_code(&err),
                format!("策略防篡改或指纹校验失败 [{}]: {err}", err.code()),
            );
        }
    };

    if requested_mode == AutopilotRunMode::AutoExecute {
        if !schedule.enabled {
            return CliExecutionResult::err(
                autopilot_exit_codes::POLICY_OR_GUARD_DENIED,
                format!(
                    "策略 '{}' 当前处于禁用状态 (enabled=false)，拒绝 --apply 自动执行",
                    schedule.schedule_id
                ),
            );
        }
        if schedule.mode != AutopilotScheduleMode::AutoExecute
            || schedule.schedule_kind.is_preflight_only_enforced()
        {
            return CliExecutionResult::err(
                autopilot_exit_codes::POLICY_OR_GUARD_DENIED,
                format!(
                    "策略 '{}' 为仅预检模式 ({} / {})，拒绝 --apply 自动执行",
                    schedule.schedule_id, schedule.schedule_kind, schedule.mode
                ),
            );
        }
    }

    let (tree, _tree_source) = match acquire_volume_tree(
        &schedule.volume,
        &args.tree_source,
        &data_dir,
        &user_context,
        overrides,
    ) {
        Ok(pair) => pair,
        Err(res) => return res,
    };

    let env = resolve_env_context(overrides);
    let blacklist = ProtectedBlacklist::from_env(&env);
    let ignored_paths = load_ignored_paths(&data_dir);
    let rule_engine = load_compiled_rule_engine(
        &data_dir,
        if requested_mode == AutopilotRunMode::AutoExecute {
            None
        } else {
            args.rules_dir.as_deref()
        },
        &env,
    );
    let sync_roots = overrides
        .onedrive_sync_roots
        .clone()
        .unwrap_or_else(discover_onedrive_sync_roots);

    let candidates = discover_schedule_candidates(
        &schedule,
        &canonical_cfg,
        &tree,
        rule_engine.as_ref(),
        &env,
        &blacklist,
        &ignored_paths,
        &user_context,
        &sync_roots,
        &data_dir,
        now_ms,
        matches!(args.tree_source, TreeSourceArgs::FromSnapshot),
    );

    let mut guard = PathGuard::from_user_context(&user_context);
    for root in &sync_roots {
        if root.is_active_cloud_sync_root {
            guard = guard.with_onedrive_root(&root.canonical_path);
        }
    }

    let default_rm = WindowsRestartManager;
    let lock_inspector: &dyn LockInspector = match &overrides.lock_inspector {
        Some(l) => l.as_ref(),
        None => &default_rm,
    };
    let default_vp = WindowsVolumeProbe;
    let volume_probe: &dyn VolumeProbe = match &overrides.volume_probe {
        Some(v) => v.as_ref(),
        None => &default_vp,
    };

    let eval_req = AutopilotEvaluationRequest {
        requested_mode,
        confirm_policy_hash: args.confirm_policy_hash.clone(),
        require_confirm_policy_hash: requested_mode == AutopilotRunMode::AutoExecute,
        now_ms,
        lock_options: LockCheckOptions::default(),
    };

    let evaluation = match evaluate_autopilot_run(
        &schedule,
        &eval_req,
        &candidates,
        &guard,
        lock_inspector,
        volume_probe,
    ) {
        Ok(rep) => rep,
        Err(err) => {
            return CliExecutionResult::err(
                action_error_to_cli_exit_code(&err),
                format!("定时策略评估拒绝 [{}]: {err}", err.code()),
            );
        }
    };

    let run_id = core_actions::generate_autopilot_run_id();
    let new_run = NewAutopilotRun {
        run_id: run_id.clone(),
        schedule_id: Some(schedule.schedule_id.clone()),
        trigger_source: AutopilotRunTriggerSource::CliHeadless,
        mode: evaluation.effective_mode,
        summary: format!(
            "CLI 启动策略「{}」({})",
            schedule.name, evaluation.effective_mode
        ),
        started_at_ms: Some(now_ms),
    };
    if let Err(err) = ledger.begin_run(&new_run) {
        return CliExecutionResult::err(
            action_error_to_cli_exit_code(&err),
            format!("写入 autopilot_runs 启动记录失败: {err}"),
        );
    }

    let mut executed_items = 0usize;
    let mut failed_items = 0usize;
    let mut reclaimed_bytes = 0u64;
    let mut cross_volume_moved_bytes = 0u64;
    let mut pending_async_bytes = 0u64;
    let mut warnings = Vec::new();
    let mut final_status = evaluation.status;

    if evaluation.effective_mode == AutopilotRunMode::AutoExecute
        && evaluation.status == AutopilotRunStatus::Succeeded
        && !evaluation.approved_candidates.is_empty()
    {
        match schedule.schedule_kind {
            AutopilotScheduleKind::SafeCache | AutopilotScheduleKind::DormantHighConf => {
                let q_cfg = QuarantineConfig {
                    preferred_cross_drive: evaluation.quarantine_target_volume.clone(),
                    cross_drive_root_override: overrides
                        .quarantine_cross_drive_root_override
                        .clone(),
                    mode_policy: QuarantineModePolicy::ForceCrossDrive,
                    ..QuarantineConfig::default()
                };
                match QuarantineStore::open_in_data_dir(&data_dir) {
                    Ok(mut q_store) => {
                        let lock_ref = DynLockInspectorRef(lock_inspector);
                        let vol_ref = DynVolumeProbeRef(volume_probe);
                        let q_mgr = QuarantineManager::new(&guard, &lock_ref, &vol_ref, q_cfg);
                        for item in &evaluation.approved_candidates {
                            let move_opts = QuarantineMoveOptions {
                                now_ms: Some(now_ms),
                                lock_options: LockCheckOptions::default(),
                                children_only: item.children_only,
                                lock_check_mode: LockCheckMode::StrictPreflight,
                            };
                            match q_mgr.quarantine(&mut q_store, &item.path, &move_opts) {
                                Ok(rep) => {
                                    executed_items += 1;
                                    if rep.item.location_mode == QuarantineLocationMode::CrossDrive
                                    {
                                        reclaimed_bytes = reclaimed_bytes
                                            .saturating_add(rep.immediate_reclaim_bytes);
                                        cross_volume_moved_bytes = cross_volume_moved_bytes
                                            .saturating_add(rep.immediate_reclaim_bytes);
                                    }
                                }
                                Err(err) => {
                                    failed_items += 1;
                                    warnings.push(format!(
                                        "隔离 '{}' 失败: {err}",
                                        item.path.display()
                                    ));
                                }
                            }
                        }
                    }
                    Err(err) => {
                        failed_items = evaluation.approved_candidates.len();
                        warnings.push(format!("打开隔离区数据库失败: {err}"));
                    }
                }
            }
            AutopilotScheduleKind::OneDriveDehydrate => {
                let req = OneDriveDehydrateRequest {
                    file_paths: evaluation
                        .approved_candidates
                        .iter()
                        .map(|c| c.path.clone())
                        .collect(),
                    include_pinned: false,
                    confirm_unpin_onedrive_files: false,
                };
                let cancel = CancelToken::new();
                match execute_onedrive_dehydrate(&guard, &req, None, Some(&cancel), &mut |_| {}) {
                    Ok(rep) => {
                        for outcome in &rep.outcomes {
                            match outcome.status {
                                OneDriveFileOutcomeStatus::Dehydrated
                                | OneDriveFileOutcomeStatus::PendingAsync => {
                                    executed_items += 1;
                                }
                                OneDriveFileOutcomeStatus::Failed => {
                                    failed_items += 1;
                                    if let Some(detail) = &outcome.note {
                                        warnings.push(format!(
                                            "脱水 '{}' 失败: {detail}",
                                            outcome.path
                                        ));
                                    }
                                }
                                _ => {}
                            }
                        }
                        reclaimed_bytes = rep.reclaimed_bytes;
                        pending_async_bytes = rep.pending_async_bytes;
                    }
                    Err(err) => {
                        failed_items = evaluation.approved_candidates.len();
                        warnings.push(format!("OneDrive 官方脱水执行失败: {err}"));
                    }
                }
            }
            AutopilotScheduleKind::PlaybookPreflight => {
                // Strictly read-only, unreachable under AutoExecute.
            }
        }

        if failed_items > 0 {
            final_status = if executed_items > 0 {
                AutopilotRunStatus::Partial
            } else {
                AutopilotRunStatus::Failed
            };
        }
    }

    let summary = if evaluation.effective_mode == AutopilotRunMode::AutoExecute
        && final_status != AutopilotRunStatus::Blocked
    {
        format!(
            "策略「{}」[CLI 自动执行/{}]：执行 {}/{} 项，实释 {}，跨盘转移 {}，待异步脱水 {}，失败 {} 项",
            schedule.name,
            final_status,
            executed_items,
            evaluation.approved_candidates.len(),
            format_bytes_human(reclaimed_bytes),
            format_bytes_human(cross_volume_moved_bytes),
            format_bytes_human(pending_async_bytes),
            failed_items
        )
    } else {
        evaluation.summary.clone()
    };

    let report_json = serde_json::to_string(&evaluation).ok();
    let completion = AutopilotRunCompletion {
        status: final_status,
        candidates_found: evaluation.candidates_evaluated as u64,
        items_processed: if evaluation.effective_mode == AutopilotRunMode::AutoExecute {
            executed_items as u64
        } else {
            evaluation.approved_candidates.len() as u64
        },
        reclaimed_bytes,
        cross_volume_moved_bytes,
        same_volume_staged_bytes: 0,
        pending_async_bytes,
        summary,
        report_json,
        finished_at_ms: Some(now_ms),
    };

    let finished_run = match ledger.finish_run(&run_id, &completion) {
        Ok((run_rec, _audit)) => run_rec,
        Err(err) => {
            return CliExecutionResult::err(
                action_error_to_cli_exit_code(&err),
                format!("结算 autopilot_runs 记录失败: {err}"),
            );
        }
    };

    let next_run_at = compute_next_run_at_ms(schedule.interval_hours, now_ms);
    let _ = ledger.update_schedule_run_times(
        &schedule.schedule_id,
        now_ms,
        Some(next_run_at),
        Some(now_ms),
    );

    let exit_code = match final_status {
        AutopilotRunStatus::Blocked => autopilot_exit_codes::POLICY_OR_GUARD_DENIED,
        AutopilotRunStatus::Partial => autopilot_exit_codes::PARTIAL,
        AutopilotRunStatus::Failed | AutopilotRunStatus::Interrupted => {
            autopilot_exit_codes::INTERNAL_ERROR
        }
        AutopilotRunStatus::Succeeded
        | AutopilotRunStatus::SkippedCooldown
        | AutopilotRunStatus::Running => autopilot_exit_codes::SUCCESS,
    };

    let out_payload = ScheduleRunOutput {
        run: finished_run,
        evaluation,
        executed_items,
        failed_items,
        warnings,
    };

    if args.json {
        let json_str = serde_json::to_string_pretty(&out_payload).unwrap_or_default();
        CliExecutionResult::with_code(exit_code, json_str, String::new())
    } else {
        let mut text = format!("{}\n", out_payload.run.summary);
        for w in &out_payload.warnings {
            text.push_str(&format!("  [warn] {w}\n"));
        }
        CliExecutionResult::with_code(exit_code, text, String::new())
    }
}

#[allow(clippy::too_many_arguments)]
fn discover_schedule_candidates(
    schedule: &AutopilotScheduleRecord,
    config: &AutopilotScheduleConfig,
    tree: &DirectoryTree,
    rule_engine: Option<&CompiledRuleEngine>,
    env: &EnvContext,
    blacklist: &ProtectedBlacklist,
    ignored_paths: &[String],
    user_context: &UserContext,
    sync_roots: &[OneDriveSyncRootInfo],
    data_dir: &DataDirResolution,
    now_ms: i64,
    from_snapshot: bool,
) -> Vec<AutopilotCandidate> {
    let guard = build_path_guard_with_sync_roots(user_context, sync_roots);
    match schedule.schedule_kind {
        AutopilotScheduleKind::SafeCache => {
            let items = discover_safe_cache_items(
                tree,
                rule_engine,
                blacklist,
                &guard,
                ignored_paths,
                user_context,
                &config.categories,
            );
            items
                .into_iter()
                .enumerate()
                .map(|(idx, item)| AutopilotCandidate {
                    candidate_id: format!("safe_{idx:04}"),
                    path: PathBuf::from(&item.path),
                    size_bytes: item.allocated_bytes,
                    kind: AutopilotCandidateKind::SafeCacheCrossDriveQuarantine,
                    requires_elevation: item.requires_elevation,
                    is_verified_safe_cache: true,
                    category: Some(item.category),
                    ecosystem: None,
                    is_high_confidence_dormant: false,
                    age_days: None,
                    is_onedrive_pinned: false,
                    is_onedrive_in_sync: false,
                    is_active_cloud_sync_root: false,
                    skip_live_fs_checks_in_dry_run: from_snapshot,
                    children_only: item.children_only,
                })
                .collect()
        }
        AutopilotScheduleKind::DormantHighConf => {
            let min_days = config.min_dormant_days.unwrap_or(60);
            let ecosystems: Vec<ProjectEcosystem> = config
                .ecosystems
                .iter()
                .filter_map(|e| parse_ecosystem(e))
                .collect();
            let cfg = DormantDiscoveryConfig {
                min_dormant_days: min_days,
                ecosystems: if ecosystems.is_empty() {
                    None
                } else {
                    Some(ecosystems)
                },
                now_unix_ms: Some(now_ms),
                ..DormantDiscoveryConfig::default()
            };
            let disc = discover_dormant_artifacts(tree, blacklist, &cfg);
            disc.artifacts
                .into_iter()
                .filter(|a| {
                    !is_path_ignored(&a.artifact_path, ignored_paths)
                        && guard
                            .ensure_delete_scope_allowed(&a.artifact_path, false)
                            .is_ok()
                })
                .enumerate()
                .map(|(idx, art)| {
                    let req_elev = path_requires_elevation_for_mutation(
                        Path::new(&art.artifact_path),
                        user_context,
                    );
                    AutopilotCandidate {
                        candidate_id: format!("dormant_{idx:04}"),
                        path: PathBuf::from(&art.artifact_path),
                        size_bytes: art.allocated_bytes,
                        kind: AutopilotCandidateKind::DormantHighConfCrossDriveQuarantine,
                        requires_elevation: req_elev,
                        is_verified_safe_cache: false,
                        category: None,
                        ecosystem: Some(ecosystem_to_str(art.ecosystem).to_string()),
                        is_high_confidence_dormant: art.detection_confidence
                            == ArtifactConfidence::High,
                        age_days: art.activity.days_since_activity,
                        is_onedrive_pinned: false,
                        is_onedrive_in_sync: false,
                        is_active_cloud_sync_root: false,
                        skip_live_fs_checks_in_dry_run: from_snapshot,
                        children_only: false,
                    }
                })
                .collect()
        }
        AutopilotScheduleKind::OneDriveDehydrate => {
            let tree_files = collect_onedrive_tree_files(tree, sync_roots, ignored_paths);
            let opts = OneDriveDiscoveryOptions {
                min_file_bytes: config
                    .min_file_bytes
                    .unwrap_or(DEFAULT_ONEDRIVE_MIN_FILE_BYTES),
                min_age_days: config.min_age_days.unwrap_or(30),
                include_pinned: config.include_pinned,
                now_unix_ms: Some(now_ms),
            };
            let eval = evaluate_onedrive_tree_candidates(sync_roots, &tree_files, &opts);
            let mut out = Vec::new();
            let mut idx = 0usize;
            for grp in eval.folder_groups {
                for file in grp.files {
                    out.push(AutopilotCandidate {
                        candidate_id: format!("od_{idx:04}"),
                        path: PathBuf::from(&file.path),
                        size_bytes: file.own_allocated_bytes,
                        kind: AutopilotCandidateKind::OneDriveDehydrate,
                        requires_elevation: false,
                        is_verified_safe_cache: false,
                        category: None,
                        ecosystem: None,
                        is_high_confidence_dormant: false,
                        age_days: file.age_days,
                        is_onedrive_pinned: file.is_pinned,
                        is_onedrive_in_sync: true,
                        is_active_cloud_sync_root: true,
                        skip_live_fs_checks_in_dry_run: from_snapshot,
                        children_only: false,
                    });
                    idx += 1;
                }
            }
            out
        }
        AutopilotScheduleKind::PlaybookPreflight => {
            let Some(pb_id) = schedule.playbook_id.as_deref() else {
                return Vec::new();
            };
            let Ok(pb) = load_playbook_by_id(&data_dir.playbooks_dir(), pb_id) else {
                return Vec::new();
            };
            let preview = preview_playbook_steps(
                &pb.definition,
                tree,
                rule_engine,
                env,
                blacklist,
                ignored_paths,
                user_context,
                sync_roots,
                now_ms,
            );
            preview
                .0
                .into_iter()
                .map(|step| AutopilotCandidate {
                    candidate_id: step.step_id,
                    path: PathBuf::from(format!(r"{}\", schedule.volume)),
                    size_bytes: step.estimated_bytes,
                    kind: AutopilotCandidateKind::CustomPlaybookStep,
                    requires_elevation: false,
                    is_verified_safe_cache: false,
                    category: None,
                    ecosystem: None,
                    is_high_confidence_dormant: false,
                    age_days: None,
                    is_onedrive_pinned: false,
                    is_onedrive_in_sync: false,
                    is_active_cloud_sync_root: false,
                    skip_live_fs_checks_in_dry_run: true,
                    children_only: false,
                })
                .collect()
        }
    }
}

/// Executes `diskpulse-cli playbook list`.
pub fn execute_playbook_list(args: &PlaybookListArgs) -> CliExecutionResult {
    let data_dir = match resolve_cli_data_dir(args.data_dir.as_deref()) {
        Ok(d) => d,
        Err(res) => return res,
    };
    let report = match scan_playbooks_dir(&data_dir.playbooks_dir()) {
        Ok(r) => r,
        Err(err) => {
            return CliExecutionResult::err(playbook_error_to_cli_exit_code(&err), err.to_string());
        }
    };

    if args.json {
        CliExecutionResult::ok(serde_json::to_string_pretty(&report).unwrap_or_default())
    } else if report.playbooks.is_empty() {
        let mut out = format!("目录 '{}' 下尚无有效自定义剧本。\n", report.playbooks_dir);
        for w in &report.parse_warnings {
            out.push_str(&format!("  [warn] {}: {}\n", w.file_name, w.reason));
        }
        CliExecutionResult::ok(out)
    } else {
        let mut out = String::from("ID | 步骤数 | 目标卷 | 名称 | 文件\n");
        for p in &report.playbooks {
            out.push_str(&format!(
                "{} | {} | {} | {} | {}\n",
                p.id,
                p.step_count,
                p.target_volume.as_deref().unwrap_or("-"),
                p.name,
                p.file_name
            ));
        }
        for w in &report.parse_warnings {
            out.push_str(&format!("  [warn] {}: {}\n", w.file_name, w.reason));
        }
        CliExecutionResult::ok(out)
    }
}

/// Executes `diskpulse-cli playbook validate --id <id>`.
pub fn execute_playbook_validate(args: &PlaybookValidateArgs) -> CliExecutionResult {
    let data_dir = match resolve_cli_data_dir(args.data_dir.as_deref()) {
        Ok(d) => d,
        Err(res) => return res,
    };
    match load_playbook_by_id(&data_dir.playbooks_dir(), &args.id) {
        Ok(entry) => {
            let out = PlaybookValidateOutput {
                id: entry.id.clone(),
                valid: true,
                name: Some(entry.name.clone()),
                step_count: Some(entry.step_count),
                message: "剧本契约与安全护栏校验通过（零任意 Shell）".to_string(),
            };
            if args.json {
                CliExecutionResult::ok(serde_json::to_string_pretty(&out).unwrap_or_default())
            } else {
                CliExecutionResult::ok(format!(
                    "[OK] playbook '{}' valid ({} steps)\n",
                    entry.id, entry.step_count
                ))
            }
        }
        Err(err) => {
            let code = playbook_error_to_cli_exit_code(&err);
            let out = PlaybookValidateOutput {
                id: args.id.clone(),
                valid: false,
                name: None,
                step_count: None,
                message: err.to_string(),
            };
            if args.json {
                CliExecutionResult::with_code(
                    code,
                    serde_json::to_string_pretty(&out).unwrap_or_default(),
                    err.to_string(),
                )
            } else {
                CliExecutionResult::err(code, format!("[INVALID] playbook '{}': {err}", args.id))
            }
        }
    }
}

/// Executes `diskpulse-cli playbook preview --id <id> --volume <C:>` (100% read-only).
pub fn execute_playbook_preview(
    args: &PlaybookPreviewArgs,
    overrides: &CliRuntimeOverrides,
) -> CliExecutionResult {
    let data_dir = match resolve_cli_data_dir(args.data_dir.as_deref()) {
        Ok(d) => d,
        Err(res) => return res,
    };
    let user_context = match resolve_user_context(overrides) {
        Ok(u) => u,
        Err(res) => return res,
    };
    let canonical_vol = match normalize_volume(&args.volume) {
        Ok(v) => v,
        Err(err) => {
            return CliExecutionResult::err(
                autopilot_exit_codes::INVALID_ARGS,
                format!("无效 --volume '{}': {err}", args.volume),
            );
        }
    };

    let entry = match load_playbook_by_id(&data_dir.playbooks_dir(), &args.id) {
        Ok(e) => e,
        Err(err) => {
            return CliExecutionResult::err(playbook_error_to_cli_exit_code(&err), err.to_string());
        }
    };

    let (tree, tree_source) = match acquire_volume_tree(
        &canonical_vol,
        &args.tree_source,
        &data_dir,
        &user_context,
        overrides,
    ) {
        Ok(pair) => pair,
        Err(res) => return res,
    };

    let env = resolve_env_context(overrides);
    let blacklist = ProtectedBlacklist::from_env(&env);
    let ignored_paths = load_ignored_paths(&data_dir);
    let rule_engine = load_compiled_rule_engine(&data_dir, args.rules_dir.as_deref(), &env);
    let sync_roots = overrides
        .onedrive_sync_roots
        .clone()
        .unwrap_or_else(discover_onedrive_sync_roots);
    let now_ms = current_epoch_ms(overrides);

    let (steps, warnings) = preview_playbook_steps(
        &entry.definition,
        &tree,
        rule_engine.as_ref(),
        &env,
        &blacklist,
        &ignored_paths,
        &user_context,
        &sync_roots,
        now_ms,
    );
    let total_candidates: usize = steps.iter().map(|s| s.candidates_found).sum();
    let total_estimated_bytes: u64 = steps.iter().map(|s| s.estimated_bytes).sum();

    let output = PlaybookPreviewOutput {
        playbook_id: entry.id,
        playbook_name: entry.name,
        volume: canonical_vol,
        tree_source,
        read_only: true,
        total_candidates,
        total_estimated_bytes,
        steps,
        warnings,
    };

    if args.json {
        CliExecutionResult::ok(serde_json::to_string_pretty(&output).unwrap_or_default())
    } else {
        let mut text = format!(
            "Playbook Preview: {} ({}) on {} [read_only=true, source={}]\n",
            output.playbook_id, output.playbook_name, output.volume, output.tree_source
        );
        for s in &output.steps {
            text.push_str(&format!(
                "  - {} [{}] enabled={} candidates={} est={} ({})\n",
                s.step_id,
                s.recipe_kind.as_str(),
                s.enabled_by_default,
                s.candidates_found,
                format_bytes_human(s.estimated_bytes),
                s.note
            ));
        }
        text.push_str(&format!(
            "  Total: {} candidates, {}\n",
            output.total_candidates,
            format_bytes_human(output.total_estimated_bytes)
        ));
        CliExecutionResult::ok(text)
    }
}

#[allow(clippy::too_many_arguments)]
fn preview_playbook_steps(
    def: &UserPlaybookDefinition,
    tree: &DirectoryTree,
    rule_engine: Option<&CompiledRuleEngine>,
    env: &EnvContext,
    blacklist: &ProtectedBlacklist,
    ignored_paths: &[String],
    user_context: &UserContext,
    sync_roots: &[OneDriveSyncRootInfo],
    now_ms: i64,
) -> (Vec<PlaybookPreviewStepOutput>, Vec<String>) {
    let guard = build_path_guard_with_sync_roots(user_context, sync_roots);
    let mut steps_out = Vec::with_capacity(def.steps.len());
    let mut warnings = Vec::new();

    for step in &def.steps {
        match step.recipe_kind {
            PlaybookRecipeKind::SoftwareSafeCache => {
                let cats: Vec<String> = step
                    .params
                    .get("categories")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(|s| s.to_ascii_lowercase()))
                            .collect()
                    })
                    .unwrap_or_default();
                let items = discover_safe_cache_items(
                    tree,
                    rule_engine,
                    blacklist,
                    &guard,
                    ignored_paths,
                    user_context,
                    &cats,
                );
                let bytes: u64 = items.iter().map(|i| i.allocated_bytes).sum();
                steps_out.push(PlaybookPreviewStepOutput {
                    step_id: step.step_id.clone(),
                    recipe_kind: step.recipe_kind,
                    enabled_by_default: step.enabled_by_default,
                    read_only: true,
                    candidates_found: items.len(),
                    estimated_bytes: bytes,
                    note: "只读预检安全缓存（仅在桌面端经标准 ActionPlan 确认后执行）".to_string(),
                });
            }
            PlaybookRecipeKind::DormantProjectArtifacts => {
                let min_days = step
                    .params
                    .get("min_dormant_days")
                    .and_then(|v| v.as_u64())
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(60);
                let ecosystems: Vec<ProjectEcosystem> = step
                    .params
                    .get("ecosystems")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().and_then(parse_ecosystem))
                            .collect()
                    })
                    .unwrap_or_default();
                let cfg = DormantDiscoveryConfig {
                    min_dormant_days: min_days,
                    ecosystems: if ecosystems.is_empty() {
                        None
                    } else {
                        Some(ecosystems)
                    },
                    now_unix_ms: Some(now_ms),
                    ..DormantDiscoveryConfig::default()
                };
                let disc = discover_dormant_artifacts(tree, blacklist, &cfg);
                let items: Vec<_> = disc
                    .artifacts
                    .into_iter()
                    .filter(|a| {
                        !is_path_ignored(&a.artifact_path, ignored_paths)
                            && guard
                                .ensure_delete_scope_allowed(&a.artifact_path, false)
                                .is_ok()
                    })
                    .collect();
                let bytes: u64 = items.iter().map(|a| a.allocated_bytes).sum();
                steps_out.push(PlaybookPreviewStepOutput {
                    step_id: step.step_id.clone(),
                    recipe_kind: step.recipe_kind,
                    enabled_by_default: step.enabled_by_default,
                    read_only: true,
                    candidates_found: items.len(),
                    estimated_bytes: bytes,
                    note: format!("只读预检休眠 >= {min_days} 天项目产物（仅隔离区）"),
                });
            }
            PlaybookRecipeKind::OneDriveDehydrate => {
                let min_age_days = step
                    .params
                    .get("min_age_days")
                    .and_then(|v| v.as_u64())
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(30);
                let files = collect_onedrive_tree_files(tree, sync_roots, ignored_paths);
                let eval = evaluate_onedrive_tree_candidates(
                    sync_roots,
                    &files,
                    &OneDriveDiscoveryOptions {
                        min_age_days,
                        include_pinned: false,
                        now_unix_ms: Some(now_ms),
                        ..OneDriveDiscoveryOptions::default()
                    },
                );
                steps_out.push(PlaybookPreviewStepOutput {
                    step_id: step.step_id.clone(),
                    recipe_kind: step.recipe_kind,
                    enabled_by_default: step.enabled_by_default,
                    read_only: true,
                    candidates_found: eval.total_candidate_files,
                    estimated_bytes: eval.total_candidate_bytes,
                    note: "只读预检 OneDrive 本地水合文件".to_string(),
                });
            }
            PlaybookRecipeKind::DuplicateQuarantine => {
                let dup_cfg = DuplicateDiscoveryConfig {
                    retention_policy: DuplicateRetentionPolicy::KeepOldest,
                    ignored_paths: ignored_paths.to_vec(),
                    ..DuplicateDiscoveryConfig::default()
                };
                match discover_duplicate_files(tree, env, blacklist, &dup_cfg) {
                    Ok(rep) => {
                        steps_out.push(PlaybookPreviewStepOutput {
                            step_id: step.step_id.clone(),
                            recipe_kind: step.recipe_kind,
                            enabled_by_default: step.enabled_by_default,
                            read_only: true,
                            candidates_found: rep.total_groups_found,
                            estimated_bytes: rep.total_wasted_physical_bytes,
                            note: "只读预检重复文件组（保留主本，默认不硬链接合并）".to_string(),
                        });
                    }
                    Err(err) => {
                        warnings.push(format!("步骤 '{}' 重复文件预检跳过: {err}", step.step_id));
                        steps_out.push(PlaybookPreviewStepOutput {
                            step_id: step.step_id.clone(),
                            recipe_kind: step.recipe_kind,
                            enabled_by_default: step.enabled_by_default,
                            read_only: true,
                            candidates_found: 0,
                            estimated_bytes: 0,
                            note: format!("预检跳过: {err}"),
                        });
                    }
                }
            }
            PlaybookRecipeKind::DockerWslSlim
            | PlaybookRecipeKind::WofInPlaceCompress
            | PlaybookRecipeKind::ImColdMediaArchive
            | PlaybookRecipeKind::VersionFamilyQuarantine => {
                steps_out.push(PlaybookPreviewStepOutput {
                    step_id: step.step_id.clone(),
                    recipe_kind: step.recipe_kind,
                    enabled_by_default: step.enabled_by_default,
                    read_only: true,
                    candidates_found: 0,
                    estimated_bytes: 0,
                    note: "需在桌面端经交互式预检与二次确认编译为标准 ActionPlan 后执行"
                        .to_string(),
                });
            }
        }
    }

    (steps_out, warnings)
}

pub(crate) fn ecosystem_to_str(eco: ProjectEcosystem) -> &'static str {
    match eco {
        ProjectEcosystem::Cargo => "cargo",
        ProjectEcosystem::Node => "node",
        ProjectEcosystem::Dotnet => "dotnet",
        ProjectEcosystem::Gradle => "gradle",
        ProjectEcosystem::Python => "python",
    }
}

pub(crate) fn confidence_to_str(conf: ArtifactConfidence) -> &'static str {
    match conf {
        ArtifactConfidence::High => "high",
        ArtifactConfidence::Medium => "medium",
        ArtifactConfidence::Low => "low",
    }
}

fn parse_ecosystem(raw: &str) -> Option<ProjectEcosystem> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "cargo" | "rust" => Some(ProjectEcosystem::Cargo),
        "node" | "nodejs" | "npm" | "pnpm" => Some(ProjectEcosystem::Node),
        "dotnet" | ".net" => Some(ProjectEcosystem::Dotnet),
        "gradle" => Some(ProjectEcosystem::Gradle),
        "python" | "venv" => Some(ProjectEcosystem::Python),
        _ => None,
    }
}

/// Thin adapter allowing `&dyn LockInspector` to be passed to generic `QuarantineManager`.
struct DynLockInspectorRef<'a>(&'a dyn LockInspector);

impl LockInspector for DynLockInspectorRef<'_> {
    fn inspect_path(
        &self,
        path: &Path,
        options: &LockCheckOptions,
    ) -> Result<core_actions::LockCheckReport, ActionError> {
        self.0.inspect_path(path, options)
    }

    fn inspect_files(
        &self,
        root: &Path,
        files: &[PathBuf],
        options: &LockCheckOptions,
    ) -> Result<core_actions::LockCheckReport, ActionError> {
        self.0.inspect_files(root, files, options)
    }
}

/// Thin adapter allowing `&dyn VolumeProbe` to be passed to generic `QuarantineManager`.
struct DynVolumeProbeRef<'a>(&'a dyn VolumeProbe);

impl VolumeProbe for DynVolumeProbeRef<'_> {
    fn list_fixed_volumes(&self) -> Result<Vec<core_actions::VolumeCandidate>, ActionError> {
        self.0.list_fixed_volumes()
    }

    fn available_space(&self, path: &Path) -> Result<u64, ActionError> {
        self.0.available_space(path)
    }
}
