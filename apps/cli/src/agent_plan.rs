//! Controlled two-stage `plan` -> `apply` engine for `diskpulse-cli.exe`.
//!
//! Security & honesty invariants:
//! - Only reversible, narrow primitives are permitted: `quarantine` (honest dual-mode quarantine)
//!   and `dehydrate` (official OneDrive cloud dehydration). Direct permanent delete and arbitrary
//!   shell commands are impossible by construction (`CliPlanActionKind` closed enum +
//!   `#[serde(deny_unknown_fields)]`).
//! - `plan` is 100% read-only: checks `ProtectedBlacklist`, `PathGuard`, reparse points,
//!   elevation boundaries, Restart Manager locks, and target drive free space, then signs the
//!   plan with a deterministic SHA-256 `plan_hash`.
//! - `apply` defaults to `--dry-run`; real mutation requires BOTH `--execute` AND an exact
//!   `--confirm-plan-hash <SHA256>` match, rejects symlink/reparse plan files, acquires
//!   `<data_dir>/autopilot.lock`, and re-verifies `PathGuard` live before touching any file.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use core_actions::{
    action_error_to_cli_exit_code, autopilot_exit_codes, canonicalize_action_path,
    classify_reparse_point, detect_user_writable_same_drive_override, discover_onedrive_sync_roots,
    execute_onedrive_dehydrate_with, is_onedrive_already_dehydrated_attributes,
    is_onedrive_excluded_attributes, is_onedrive_excluded_filename_or_ext,
    is_onedrive_pinned_attribute, is_reparse_kind_allowed, is_reparse_point,
    path_requires_elevation_for_mutation, ActionError, AuditActionType, AuditLogStore,
    AutopilotFileLock, CloudFilterRuntime, LockCheckMode, LockCheckOptions, LockInspector,
    LockingProcess, ManualPurgeConfirmation, NewAuditLog, OneDriveDehydrateRequest,
    OneDriveFileOutcomeStatus, PathGuard, QuarantineConfig, QuarantineFilter, QuarantineItem,
    QuarantineItemStatus, QuarantineLocationMode, QuarantineManager, QuarantineModePolicy,
    QuarantineMoveOptions, QuarantinePurgeOptions, QuarantineStore, ReparseOperation,
    VolumeCandidate, VolumeProbe, WindowsCloudFilterRuntime, WindowsRestartManager,
    WindowsVolumeProbe, ONEDRIVE_WIN_ATTR_DIRECTORY, ONEDRIVE_WIN_ATTR_REPARSE_POINT,
    REPARSE_TAG_NAME_SURROGATE_BIT, USER_LOCAL_SAME_DRIVE_QUARANTINE_SUBDIR,
};
use core_mft::{get_compressed_file_size, is_cloud_placeholder_attributes, query_file_identity};
use core_protocol::{normalize_volume, CancelToken};
use core_rules::{redact_embedded_paths_in_text, EnvContext, RuleAction};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::args::{
    ApplyArgs, CliPlanActionKind, OutputFormat, PlanArgs, QuarantineGcArgs, QuarantinePurgeArgs,
    MAX_CLI_PLAN_TARGETS,
};
use crate::engine::{
    current_epoch_ms, load_compiled_rule_engine, resolve_cli_data_dir, resolve_env_context,
    resolve_user_context, CliExecutionResult, CliRuntimeOverrides,
};
use crate::output::{
    format_bytes_human, read_input_file_safely, redact_path, write_output_file_safely,
};

pub const CLI_PLAN_SCHEMA_VERSION: u32 = 1;
/// Hard file size cap for `plan --target-file` and `apply --plan-file` inputs (8 MiB,
/// comfortably accommodates up to `MAX_CLI_PLAN_TARGETS = 1024` pretty-printed plan items while
/// rejecting oversized/malicious files fail-closed).
const MAX_PLAN_FILE_BYTES: u64 = 8 * 1024 * 1024; // 8 MiB

fn default_estimate_basis() -> String {
    "physical_allocated".to_string()
}

fn default_true() -> bool {
    true
}

fn default_lock_status() -> String {
    "not_requested".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CliPlanItem {
    pub target_path: String,
    pub exists: bool,
    pub is_dir: bool,
    /// Physical allocated bytes used for space/destination estimation (kept as `estimated_bytes`
    /// for backward compatibility alongside explicit `allocated_bytes` / `logical_bytes`).
    pub estimated_bytes: u64,
    #[serde(default)]
    pub allocated_bytes: u64,
    #[serde(default)]
    pub logical_bytes: u64,
    #[serde(default = "default_estimate_basis")]
    pub estimate_basis: String,
    #[serde(default = "default_true")]
    pub estimate_complete: bool,
    pub children_only: bool,
    #[serde(default)]
    pub rule_children_only: bool,
    #[serde(default)]
    pub guard_children_only: bool,
    pub allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<String>,
    #[serde(default = "default_lock_status")]
    pub lock_check_status: String,
    #[serde(default)]
    pub locking_processes: Vec<LockingProcess>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planned_location_mode: Option<String>,
    pub reclaims_source_immediately: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CliActionPlan {
    pub schema_version: u32,
    pub action: CliPlanActionKind,
    pub volume: String,
    pub created_at_ms: i64,
    pub executable: bool,
    pub paths_redacted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_drive: Option<String>,
    pub quarantine_policy: QuarantineModePolicy,
    pub items: Vec<CliPlanItem>,
    pub allowed_count: usize,
    pub blocked_count: usize,
    pub estimated_immediate_reclaim_bytes: u64,
    pub estimated_same_volume_staged_bytes: u64,
    pub estimated_async_dehydrate_bytes: u64,
    pub plan_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apply_dry_run_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apply_execute_command: Option<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliApplyItemOutcome {
    pub target_path: String,
    pub status: String,
    pub immediate_reclaim_bytes: u64,
    pub same_volume_staged_bytes: u64,
    pub async_dehydrate_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_item_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliApplyReport {
    pub plan_hash: String,
    pub action: CliPlanActionKind,
    pub volume: String,
    pub dry_run: bool,
    pub executed_count: usize,
    pub skipped_count: usize,
    pub failed_count: usize,
    pub immediate_reclaim_bytes: u64,
    pub same_volume_staged_bytes: u64,
    pub async_dehydrate_bytes: u64,
    pub outcomes: Vec<CliApplyItemOutcome>,
    pub warnings: Vec<String>,
}

struct DynLockRef<'a>(&'a dyn LockInspector);
impl LockInspector for DynLockRef<'_> {
    fn inspect_path(
        &self,
        path: &Path,
        options: &LockCheckOptions,
    ) -> Result<core_actions::LockCheckReport, ActionError> {
        self.0.inspect_path(path, options)
    }

    fn inspect_files(
        &self,
        target_path: &Path,
        files: &[PathBuf],
        options: &LockCheckOptions,
    ) -> Result<core_actions::LockCheckReport, ActionError> {
        self.0.inspect_files(target_path, files, options)
    }
}

struct DynVolRef<'a>(&'a dyn VolumeProbe);
impl VolumeProbe for DynVolRef<'_> {
    fn list_fixed_volumes(&self) -> Result<Vec<VolumeCandidate>, ActionError> {
        self.0.list_fixed_volumes()
    }

    fn available_space(&self, path: &Path) -> Result<u64, ActionError> {
        self.0.available_space(path)
    }
}

/// Computes a deterministic SHA-256 hex fingerprint over the canonical plan security surface.
pub fn compute_cli_plan_hash(plan: &CliActionPlan) -> String {
    #[derive(Serialize)]
    struct CanonicalItem<'a> {
        target_path: &'a str,
        children_only: bool,
        allowed: bool,
    }
    #[derive(Serialize)]
    struct CanonicalPlan<'a> {
        schema_version: u32,
        action: CliPlanActionKind,
        volume: &'a str,
        executable: bool,
        paths_redacted: bool,
        quarantine_drive: Option<&'a str>,
        quarantine_policy: QuarantineModePolicy,
        items: Vec<CanonicalItem<'a>>,
    }

    let canonical = CanonicalPlan {
        schema_version: plan.schema_version,
        action: plan.action,
        volume: &plan.volume,
        executable: plan.executable,
        paths_redacted: plan.paths_redacted,
        quarantine_drive: plan.quarantine_drive.as_deref(),
        quarantine_policy: plan.quarantine_policy,
        items: plan
            .items
            .iter()
            .map(|it| CanonicalItem {
                target_path: &it.target_path,
                children_only: it.children_only,
                allowed: it.allowed,
            })
            .collect(),
    };
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn extract_canonical_volume_upper(canon: &str) -> Option<String> {
    let bytes = canon.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

fn is_canonical_same_or_nested(a: &str, b: &str) -> bool {
    a == b
        || (a.len() > b.len() && a.starts_with(b) && a.as_bytes()[b.len()] == b'\\')
        || (b.len() > a.len() && b.starts_with(a) && b.as_bytes()[a.len()] == b'\\')
}

fn redact_locking_processes_in_place(
    procs: &mut [LockingProcess],
    redact: bool,
    env: &EnvContext,
    user_profile: Option<&str>,
) {
    if !redact {
        return;
    }
    for proc in procs {
        if let Some(ref exe) = proc.executable_path {
            proc.executable_path = Some(redact_path(exe, env, user_profile));
        }
    }
}

fn inspect_dehydrate_target_with<R: CloudFilterRuntime>(
    guard: &PathGuard,
    runtime: &R,
    path: &Path,
) -> Result<u64, (String, String)> {
    if let Err(err) =
        guard.ensure_dehydrate_allowed_on_disk_with(path, |p| runtime.get_sync_root_info(p).is_ok())
    {
        return Err((err.code().to_string(), err.to_string()));
    }
    if let Some(reason) = is_onedrive_excluded_filename_or_ext(path) {
        return Err((
            reason.to_string(),
            format!("OneDrive 安全护栏排除高风险文件类型/系统元数据 ({reason})"),
        ));
    }
    let attr_snap = runtime.inspect_file(path).map_err(|err| {
        (
            "onedrive_inspect_failed".to_string(),
            format!("检查 OneDrive 文件属性与同步状态失败: {err}"),
        )
    })?;
    if attr_snap.is_dir || (attr_snap.file_attributes & ONEDRIVE_WIN_ATTR_DIRECTORY) != 0 {
        return Err((
            "dehydrate_requires_file".to_string(),
            "OneDrive 官方脱水仅接受单个同步文件路径，不接受目录".to_string(),
        ));
    }
    if (attr_snap.file_attributes & ONEDRIVE_WIN_ATTR_REPARSE_POINT) != 0
        && (attr_snap.reparse_tag & REPARSE_TAG_NAME_SURROGATE_BIT) != 0
    {
        return Err((
            "reparse_point_blocked".to_string(),
            "目标为符号链接/重解析点，安全护栏拒绝自动处置".to_string(),
        ));
    }
    if let Some(reason) = is_onedrive_excluded_attributes(attr_snap.file_attributes) {
        return Err((
            "onedrive_excluded_attributes".to_string(),
            format!("OneDrive 安全护栏排除受保护属性文件: {reason}"),
        ));
    }
    if attr_snap.physical_bytes == 0
        && is_onedrive_already_dehydrated_attributes(attr_snap.file_attributes)
    {
        return Err((
            "already_dehydrated".to_string(),
            "目标文件已是仅联机占位符，无需重复脱水".to_string(),
        ));
    }
    if !attr_snap.placeholder_state.is_in_sync_placeholder() {
        return Err((
            "onedrive_not_in_sync".to_string(),
            "目标文件未处于 OneDrive 已同步占位符状态 (IN_SYNC)，禁止脱水以防丢数据".to_string(),
        ));
    }
    if is_onedrive_pinned_attribute(attr_snap.file_attributes) {
        return Err((
            "onedrive_pinned_protected".to_string(),
            "目标文件已固定为「始终保留在此设备上」，CLI 默认禁止取消固定".to_string(),
        ));
    }
    Ok(attr_snap.physical_bytes)
}

fn inspect_dehydrate_target(
    guard: &PathGuard,
    overrides: &CliRuntimeOverrides,
    path: &Path,
) -> Result<u64, (String, String)> {
    if let Some(ref mock) = overrides.cloud_filter_runtime {
        inspect_dehydrate_target_with(guard, mock.as_ref(), path)
    } else {
        let runtime = WindowsCloudFilterRuntime;
        inspect_dehydrate_target_with(guard, &runtime, path)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PathSpaceEstimate {
    allocated_bytes: u64,
    logical_bytes: u64,
    basis: &'static str,
    complete: bool,
}

fn file_attributes_of_meta(meta: &fs::Metadata) -> u32 {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes()
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        0
    }
}

/// Measures a target path's physical on-disk allocated bytes (via `GetCompressedFileSizeW`) and
/// logical bytes without mutating disk, deduplicating hard links by `(volume_serial, file_index)`
/// and zeroing cloud placeholders so sparse/WOF/OneDrive files never inflate reclaim estimates.
fn measure_path_space_readonly(path: &Path) -> PathSpaceEstimate {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return PathSpaceEstimate {
            allocated_bytes: 0,
            logical_bytes: 0,
            basis: "unavailable",
            complete: false,
        };
    };
    if meta.file_type().is_symlink() {
        return PathSpaceEstimate {
            allocated_bytes: 0,
            logical_bytes: 0,
            basis: "physical_allocated",
            complete: true,
        };
    }
    // Never traverse top-level directory junctions / mount points / name-surrogate reparse points:
    // on Windows `FileType::is_symlink()` is false for NTFS junctions while `meta.is_dir()` is true.
    let top_is_reparse = is_reparse_point(path).unwrap_or(false);
    if meta.is_dir() && top_is_reparse {
        return PathSpaceEstimate {
            allocated_bytes: 0,
            logical_bytes: 0,
            basis: "physical_allocated",
            complete: true,
        };
    }
    if meta.is_file() && top_is_reparse {
        let allowed_file_reparse = classify_reparse_point(path)
            .is_ok_and(|kind| is_reparse_kind_allowed(kind, false, ReparseOperation::Quarantine));
        if !allowed_file_reparse {
            return PathSpaceEstimate {
                allocated_bytes: 0,
                logical_bytes: 0,
                basis: "physical_allocated",
                complete: true,
            };
        }
    }

    let mut seen_hardlinks: HashSet<(u32, u64)> = HashSet::new();
    let mut allocated_total = 0u64;
    let mut logical_total = 0u64;
    let mut used_fallback = false;
    let mut complete = true;

    let mut measure_file = |p: &Path, m: &fs::Metadata| {
        let attrs = file_attributes_of_meta(m);
        let logical = m.len();
        if is_cloud_placeholder_attributes(attrs) {
            logical_total = logical_total.saturating_add(logical);
            return;
        }
        if let Ok(id) = query_file_identity(p) {
            if id.link_count > 1 && !seen_hardlinks.insert((id.volume_serial, id.file_index)) {
                return;
            }
        }
        logical_total = logical_total.saturating_add(logical);
        match get_compressed_file_size(p) {
            Ok(phys) => {
                allocated_total = allocated_total.saturating_add(phys);
            }
            Err(_) => {
                used_fallback = true;
                allocated_total = allocated_total.saturating_add(logical);
            }
        }
    };

    if meta.is_file() {
        measure_file(path, &meta);
        return PathSpaceEstimate {
            allocated_bytes: allocated_total,
            logical_bytes: logical_total,
            basis: if used_fallback {
                "logical_fallback"
            } else {
                "physical_allocated"
            },
            complete,
        };
    }
    if !meta.is_dir() {
        return PathSpaceEstimate {
            allocated_bytes: 0,
            logical_bytes: 0,
            basis: "physical_allocated",
            complete: true,
        };
    }

    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => {
                complete = false;
                continue;
            }
        };
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                complete = false;
                continue;
            };
            let p = entry.path();
            let Ok(m) = fs::symlink_metadata(&p) else {
                complete = false;
                continue;
            };
            if m.file_type().is_symlink() || is_reparse_point(&p).unwrap_or(false) {
                continue;
            }
            if m.is_dir() {
                stack.push(p);
            } else if m.is_file() {
                measure_file(&p, &m);
            }
        }
    }

    PathSpaceEstimate {
        allocated_bytes: allocated_total,
        logical_bytes: logical_total,
        basis: if used_fallback {
            "logical_fallback"
        } else {
            "physical_allocated"
        },
        complete,
    }
}

fn metadata_mtime_unix_ms(meta: &fs::Metadata) -> Option<i64> {
    let modified = meta.modified().ok()?;
    let dur = modified.duration_since(std::time::UNIX_EPOCH).ok()?;
    i64::try_from(dur.as_millis()).ok().filter(|&ms| ms > 0)
}

const MAX_OLDER_THAN_EXPAND_DEPTH: usize = 64;

struct OlderThanSubtreeEval {
    all_older: bool,
    file_count: usize,
    targets: Vec<String>,
    truncated: bool,
}

/// Single-pass post-order directory traversal (`O(N)` filesystem I/O, never crossing symlinks or
/// reparse points) used by `plan --older-than`.
///
/// - When `collapse_whole_dirs` is `true` (`quarantine`), a child directory whose EVERY regular
///   file has `mtime <= cutoff_ms` (and contains at least one file, with zero reparse/unreadable
///   entries) is collapsed into a single directory target — EVEN when that child directory
///   contains more than `remaining_budget` individual files.
/// - When `collapse_whole_dirs` is `false` (`dehydrate`), only individual expired regular files
///   are emitted so `dehydrate_requires_file` never rejects expanded targets.
fn evaluate_older_than_subtree(
    dir: &Path,
    cutoff_ms: i64,
    collapse_whole_dirs: bool,
    depth: usize,
    remaining_budget: usize,
) -> OlderThanSubtreeEval {
    if depth >= MAX_OLDER_THAN_EXPAND_DEPTH {
        return OlderThanSubtreeEval {
            all_older: false,
            file_count: 0,
            targets: Vec::new(),
            truncated: false,
        };
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return OlderThanSubtreeEval {
            all_older: false,
            file_count: 0,
            targets: Vec::new(),
            truncated: false,
        };
    };
    let mut child_paths: Vec<PathBuf> = Vec::new();
    let mut all_older = true;
    for entry_res in entries {
        match entry_res {
            Ok(e) => child_paths.push(e.path()),
            Err(_) => {
                all_older = false;
            }
        }
    }
    child_paths.sort();

    let mut file_count = 0usize;
    let mut targets: Vec<String> = Vec::new();
    let mut local_truncated = false;
    for p in child_paths {
        let Ok(m) = fs::symlink_metadata(&p) else {
            all_older = false;
            continue;
        };
        if m.file_type().is_symlink() || is_reparse_point(&p).unwrap_or(true) {
            all_older = false;
            continue;
        }
        if m.is_dir() {
            let sub_budget = remaining_budget.saturating_sub(targets.len());
            // When we cannot possibly collapse the current directory as a single target (either
            // `dehydrate`, top-level `depth == 0`, or `all_older` is already false) and the target
            // budget is exhausted, stop early and report truncation.
            let can_still_collapse_self = collapse_whole_dirs && depth > 0 && all_older;
            if sub_budget == 0 && !can_still_collapse_self {
                local_truncated = true;
                break;
            }
            let sub = evaluate_older_than_subtree(
                &p,
                cutoff_ms,
                collapse_whole_dirs,
                depth + 1,
                sub_budget,
            );
            file_count = file_count.saturating_add(sub.file_count);
            if !sub.all_older {
                all_older = false;
            }
            if collapse_whole_dirs && sub.all_older && sub.file_count > 0 {
                // Entire child subtree expired: collapse into 1 directory target regardless of how
                // many files live inside `p` (discarding any inner fallback truncation).
                if targets.len() < remaining_budget {
                    targets.push(p.display().to_string());
                } else {
                    local_truncated = true;
                }
            } else {
                if sub.truncated {
                    local_truncated = true;
                }
                for item in sub.targets {
                    if targets.len() < remaining_budget {
                        targets.push(item);
                    } else {
                        local_truncated = true;
                        break;
                    }
                }
            }
        } else if m.is_file() {
            file_count = file_count.saturating_add(1);
            match metadata_mtime_unix_ms(&m) {
                Some(mt) if mt <= cutoff_ms => {
                    if targets.len() < remaining_budget {
                        targets.push(p.display().to_string());
                    } else {
                        // Do NOT flip `all_older = false` here: this file IS expired, so an
                        // ancestor directory may still collapse this entire subtree into 1 entry.
                        local_truncated = true;
                    }
                }
                _ => {
                    all_older = false;
                }
            }
        } else {
            all_older = false;
        }
    }

    OlderThanSubtreeEval {
        all_older,
        file_count,
        targets,
        truncated: local_truncated,
    }
}

fn expand_dir_targets_older_than(
    dir: &Path,
    cutoff_ms: i64,
    collapse_whole_dirs: bool,
    cap: usize,
    out: &mut Vec<String>,
    truncated: &mut bool,
) {
    let remaining = cap.saturating_sub(out.len());
    if remaining == 0 {
        *truncated = true;
        return;
    }
    let eval = evaluate_older_than_subtree(dir, cutoff_ms, collapse_whole_dirs, 0, remaining);
    if eval.truncated {
        *truncated = true;
    }
    for item in eval.targets {
        if out.len() >= cap {
            *truncated = true;
            break;
        }
        out.push(item);
    }
}

/// Executes `diskpulse-cli plan ...` (100% read-only planning with SHA-256 fingerprint).
pub fn execute_plan(args: &PlanArgs, overrides: &CliRuntimeOverrides) -> CliExecutionResult {
    let data_dir = match resolve_cli_data_dir(args.data_dir.as_deref()) {
        Ok(d) => d,
        Err(res) => return res,
    };
    let user_context = match resolve_user_context(overrides) {
        Ok(u) => u,
        Err(res) => return res,
    };

    let mut raw_targets = args.targets.clone();
    let mut warnings = Vec::new();
    if let Some(ref tf_path) = args.target_file {
        let raw_text = match read_input_file_safely(tf_path, MAX_PLAN_FILE_BYTES) {
            Ok(s) => s,
            Err(err) => {
                let code = match err {
                    crate::output::SafeOutputError::PolicyDenied(_) => {
                        autopilot_exit_codes::POLICY_OR_GUARD_DENIED
                    }
                    crate::output::SafeOutputError::Io(_) => autopilot_exit_codes::INTERNAL_ERROR,
                };
                return CliExecutionResult::err(code, err.to_string());
            }
        };
        for (line_idx, line) in raw_text.lines().enumerate() {
            let cleaned = if line_idx == 0 {
                line.trim_start_matches('\u{feff}').trim()
            } else {
                line.trim()
            };
            if cleaned.is_empty() || cleaned.starts_with('#') {
                continue;
            }
            raw_targets.push(cleaned.to_string());
        }
    }

    for raw in &mut raw_targets {
        *raw =
            crate::agent_inspect::expand_user_profile_placeholder(raw, &user_context.user_profile);
    }

    if raw_targets.is_empty() {
        return CliExecutionResult::err(
            autopilot_exit_codes::INVALID_ARGS,
            "plan 未收集到任何有效目标路径（请检查 --target / --target-file 内容）",
        );
    }
    if raw_targets.len() > MAX_CLI_PLAN_TARGETS {
        return CliExecutionResult::err(
            autopilot_exit_codes::POLICY_OR_GUARD_DENIED,
            format!(
                "安全门禁拒绝：单次 CLI plan 最多包含 {MAX_CLI_PLAN_TARGETS} 个目标路径，收到 {}",
                raw_targets.len()
            ),
        );
    }

    let raw_volume = if !args.volume.trim().is_empty() {
        args.volume.clone()
    } else if let Some(inferred) = raw_targets.iter().find_map(|t| {
        let b = t.trim().as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            Some(format!("{}:", (b[0] as char).to_ascii_uppercase()))
        } else {
            None
        }
    }) {
        inferred
    } else {
        return CliExecutionResult::err(
            autopilot_exit_codes::INVALID_ARGS,
            "plan 无法从目标路径推断盘符，请显式传入 --volume <C:>",
        );
    };

    let canonical_vol = match normalize_volume(&raw_volume) {
        Ok(v) => v,
        Err(err) => {
            return CliExecutionResult::err(
                autopilot_exit_codes::INVALID_ARGS,
                format!("无效卷参数 '{raw_volume}': {err}"),
            );
        }
    };
    let q_drive = match args.quarantine_drive.as_deref() {
        Some(d) => match normalize_volume(d) {
            Ok(v) => Some(v),
            Err(err) => {
                return CliExecutionResult::err(
                    autopilot_exit_codes::INVALID_ARGS,
                    format!("无效 --quarantine-drive '{d}': {err}"),
                );
            }
        },
        None => None,
    };

    let env = resolve_env_context(overrides);
    let mut text_env = env.clone();
    if !user_context.user_profile.trim().is_empty() {
        text_env.set("USERPROFILE", &user_context.user_profile);
    }
    let rule_engine = load_compiled_rule_engine(&data_dir, args.rules_dir.as_deref(), &env);
    let sync_roots = overrides
        .onedrive_sync_roots
        .clone()
        .unwrap_or_else(discover_onedrive_sync_roots);
    let mut guard = PathGuard::from_user_context(&user_context);
    for root in &sync_roots {
        if root.is_active_cloud_sync_root {
            guard = guard.with_onedrive_root(&root.canonical_path);
        }
    }

    // Optional `--older-than` expansion: directories expand into expired children/files (never
    // crossing symlinks/reparse points or deleting protected OS roots); single files keep exact
    // target semantics and are checked against cutoff below.
    let older_cutoff_ms = args
        .older_than_ms
        .map(|d| current_epoch_ms(overrides).saturating_sub(d));
    let mut effective_targets: Vec<String> = Vec::with_capacity(raw_targets.len());
    if let Some(cutoff_ms) = older_cutoff_ms {
        let mut truncated = false;
        for raw_t in &raw_targets {
            if effective_targets.len() >= MAX_CLI_PLAN_TARGETS {
                truncated = true;
                break;
            }
            let p = Path::new(raw_t);
            let meta = fs::symlink_metadata(p).ok();
            let is_plain_dir = meta
                .as_ref()
                .is_some_and(|m| m.is_dir() && !m.file_type().is_symlink())
                && !is_reparse_point(p).unwrap_or(true);
            let dir_expand_allowed = match args.action {
                CliPlanActionKind::Quarantine => {
                    guard.ensure_delete_scope_allowed_on_disk(p, true).is_ok()
                }
                CliPlanActionKind::Dehydrate => true,
            };
            if is_plain_dir && dir_expand_allowed {
                let before = effective_targets.len();
                let collapse_whole_dirs = args.action == CliPlanActionKind::Quarantine;
                expand_dir_targets_older_than(
                    p,
                    cutoff_ms,
                    collapse_whole_dirs,
                    MAX_CLI_PLAN_TARGETS,
                    &mut effective_targets,
                    &mut truncated,
                );
                if effective_targets.len() == before {
                    warnings.push(format!(
                        "目录 '{}' 内未发现早于 --older-than 阈值的合规文件/子目录。",
                        if args.redact_paths {
                            redact_path(raw_t, &env, Some(&user_context.user_profile))
                        } else {
                            raw_t.clone()
                        }
                    ));
                }
            } else {
                effective_targets.push(raw_t.clone());
            }
        }
        if truncated {
            warnings.push(format!(
                "按 --older-than 展开后超出单批上限 {MAX_CLI_PLAN_TARGETS} 项，已截断前 {MAX_CLI_PLAN_TARGETS} 项；可分批生成计划。"
            ));
        }
    } else {
        effective_targets = raw_targets;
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

    let default_q_cfg = QuarantineConfig::default();
    let same_drive_override = if overrides.quarantine_cross_drive_root_override.is_none() {
        detect_user_writable_same_drive_override(&default_q_cfg.system_drive)
    } else {
        None
    };
    let q_cfg = QuarantineConfig {
        preferred_cross_drive: q_drive.clone(),
        cross_drive_root_override: overrides.quarantine_cross_drive_root_override.clone(),
        same_drive_root_override: same_drive_override,
        mode_policy: args.quarantine_policy,
        ..default_q_cfg
    };
    let lock_ref = DynLockRef(lock_inspector);
    let vol_ref = DynVolRef(volume_probe);
    let q_mgr = QuarantineManager::new(&guard, &lock_ref, &vol_ref, q_cfg);

    let mut items = Vec::with_capacity(effective_targets.len());
    let mut seen_canonical_targets: Vec<String> = Vec::with_capacity(effective_targets.len());
    let mut est_immediate = 0u64;
    let mut est_staged = 0u64;
    let mut est_dehydrate = 0u64;
    let mut allowed_count = 0usize;
    let mut blocked_count = 0usize;

    if args.redact_paths {
        warnings.push(
            "已启用 --redact-paths：输出为只读脱敏预览计划 (executable=false)，不可直接传入 apply --execute。".to_string(),
        );
    }

    for raw_target in &effective_targets {
        let p = Path::new(raw_target);
        let meta = fs::symlink_metadata(p).ok();
        let exists = meta.is_some();
        let is_dir = meta.as_ref().is_some_and(|m| m.is_dir());
        let space_est = if exists {
            measure_path_space_readonly(p)
        } else {
            PathSpaceEstimate {
                allocated_bytes: 0,
                logical_bytes: 0,
                basis: "unavailable",
                complete: false,
            }
        };
        let mut estimated_bytes = space_est.allocated_bytes;
        let logical_bytes = space_est.logical_bytes;
        let mut estimate_basis = space_est.basis.to_string();
        let mut estimate_complete = space_est.complete;

        let canonical_res = canonicalize_action_path(raw_target);
        let guard_children_only = canonical_res
            .as_deref()
            .is_ok_and(|canon| guard.requires_children_only_for_delete(canon));
        let rule_children_only = rule_engine
            .as_ref()
            .and_then(|eng| eng.match_path(raw_target))
            .is_some_and(|m| {
                m.actions.iter().any(|a| {
                    matches!(
                        a,
                        RuleAction::Quarantine {
                            children_only: true,
                            ..
                        }
                    )
                })
            });
        let children_only = guard_children_only || rule_children_only;

        let mut allowed = true;
        let mut blocked_code: Option<String> = None;
        let mut blocked_reason: Option<String> = None;
        let mut lock_check_status = "skipped_blocked".to_string();
        let mut locking_processes = Vec::new();
        let mut planned_location_mode: Option<String> = None;
        let mut reclaims_source_immediately = false;

        if let Some(cutoff_ms) = older_cutoff_ms {
            if exists && !is_dir {
                let mtime_ok = meta
                    .as_ref()
                    .and_then(metadata_mtime_unix_ms)
                    .is_some_and(|mt| mt <= cutoff_ms);
                if !mtime_ok {
                    allowed = false;
                    blocked_code = Some("not_older_than_threshold".to_string());
                    blocked_reason =
                        Some("目标文件修改时间晚于 --older-than 阈值，已跳过保护".to_string());
                }
            }
        }

        if !allowed {
            // Already blocked by `--older-than` filter.
        } else if let Err(ref err) = canonical_res {
            allowed = false;
            blocked_code = Some(err.code().to_string());
            blocked_reason = Some(err.to_string());
        } else {
            let canon = canonical_res.as_ref().unwrap();
            let target_vol = extract_canonical_volume_upper(canon);
            if target_vol.as_deref() != Some(canonical_vol.as_str()) {
                allowed = false;
                blocked_code = Some("volume_mismatch".to_string());
                blocked_reason = Some(format!(
                    "目标路径所属卷 ({}) 与计划声明的 --volume {} 不一致",
                    target_vol.as_deref().unwrap_or("未知"),
                    canonical_vol
                ));
            } else if seen_canonical_targets
                .iter()
                .any(|seen| is_canonical_same_or_nested(canon, seen))
            {
                allowed = false;
                blocked_code = Some("duplicate_or_overlapping_target".to_string());
                blocked_reason = Some(
                    "目标路径与本计划中其他目标重复或存在父子嵌套关系，已跳过以防重复计费与并发冲突"
                        .to_string(),
                );
            } else if !exists {
                allowed = false;
                blocked_code = Some("target_not_found".to_string());
                blocked_reason = Some("目标路径不存在或无法访问".to_string());
            } else if path_requires_elevation_for_mutation(p, &user_context) {
                allowed = false;
                blocked_code = Some("elevation_required".to_string());
                blocked_reason = Some(
                    "目标路径需要管理员权限；普通权限 diskpulse-cli 仅处置当前用户权限内目录"
                        .to_string(),
                );
            } else {
                match args.action {
                    CliPlanActionKind::Quarantine => {
                        let reparse_allowed = meta
                            .as_ref()
                            .is_some_and(|m| !m.file_type().is_symlink())
                            && classify_reparse_point(p).is_ok_and(|kind| {
                                is_reparse_kind_allowed(kind, is_dir, ReparseOperation::Quarantine)
                            });
                        if !reparse_allowed {
                            allowed = false;
                            blocked_code = Some("reparse_point_blocked".to_string());
                            blocked_reason = Some(
                                "目标为符号链接/重解析点或不受支持的云占位符，安全护栏拒绝自动处置"
                                    .to_string(),
                            );
                        } else if let Err(err) =
                            guard.ensure_delete_scope_allowed_on_disk(p, children_only)
                        {
                            allowed = false;
                            blocked_code = Some(err.code().to_string());
                            blocked_reason = Some(err.to_string());
                        } else {
                            match lock_inspector.inspect_path(p, &LockCheckOptions::default()) {
                                Ok(report) => {
                                    lock_check_status = "checked".to_string();
                                    let locks = report.processes;
                                    if !locks.is_empty() && !children_only {
                                        allowed = false;
                                        blocked_code = Some("file_locked".to_string());
                                        blocked_reason = Some(format!(
                                            "目标正被 {} 个进程占用，请先关闭相关应用",
                                            locks.len()
                                        ));
                                        locking_processes = locks;
                                    } else {
                                        if !locks.is_empty() && children_only {
                                            warnings.push(format!(
                                                "受保护缓存容器 '{}' 内存在 {} 个进程占用的子项，执行 children_only 隔离时将自动跳过被占用子项并保留容器目录本体",
                                                if args.redact_paths {
                                                    redact_path(raw_target, &env, Some(&user_context.user_profile))
                                                } else {
                                                    raw_target.clone()
                                                },
                                                locks.len()
                                            ));
                                            locking_processes = locks;
                                        }
                                        match q_mgr.resolve_destination(raw_target, estimated_bytes)
                                        {
                                            Ok(dest) => {
                                                let is_cross = dest.location_mode
                                                    == QuarantineLocationMode::CrossDrive;
                                                planned_location_mode =
                                                    Some(dest.location_mode.as_str().to_string());
                                                reclaims_source_immediately = is_cross;
                                                if is_cross {
                                                    est_immediate = est_immediate
                                                        .saturating_add(estimated_bytes);
                                                } else {
                                                    est_staged =
                                                        est_staged.saturating_add(estimated_bytes);
                                                }
                                            }
                                            Err(err) => {
                                                allowed = false;
                                                blocked_code = Some(err.code().to_string());
                                                blocked_reason = Some(err.to_string());
                                            }
                                        }
                                    }
                                }
                                Err(err) => {
                                    lock_check_status = "error".to_string();
                                    if !children_only {
                                        allowed = false;
                                        blocked_code = Some("lock_check_failed".to_string());
                                        blocked_reason = Some(format!(
                                            "占用探测失败（Fail-Closed 拦截，未确认是否无占用）: {err}"
                                        ));
                                    } else {
                                        let err_text = if args.redact_paths {
                                            redact_embedded_paths_in_text(
                                                &err.to_string(),
                                                &text_env,
                                            )
                                        } else {
                                            err.to_string()
                                        };
                                        warnings.push(format!(
                                            "受保护缓存容器 '{}' 占用探测失败（{err_text}），children_only 隔离执行期将由引擎按子项重新校验占用",
                                            if args.redact_paths {
                                                redact_path(raw_target, &env, Some(&user_context.user_profile))
                                            } else {
                                                raw_target.clone()
                                            }
                                        ));
                                        match q_mgr.resolve_destination(raw_target, estimated_bytes)
                                        {
                                            Ok(dest) => {
                                                let is_cross = dest.location_mode
                                                    == QuarantineLocationMode::CrossDrive;
                                                planned_location_mode =
                                                    Some(dest.location_mode.as_str().to_string());
                                                reclaims_source_immediately = is_cross;
                                                if is_cross {
                                                    est_immediate = est_immediate
                                                        .saturating_add(estimated_bytes);
                                                } else {
                                                    est_staged =
                                                        est_staged.saturating_add(estimated_bytes);
                                                }
                                            }
                                            Err(qerr) => {
                                                allowed = false;
                                                blocked_code = Some(qerr.code().to_string());
                                                blocked_reason = Some(qerr.to_string());
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    CliPlanActionKind::Dehydrate => {
                        lock_check_status = "not_requested".to_string();
                        if is_dir {
                            allowed = false;
                            blocked_code = Some("dehydrate_requires_file".to_string());
                            blocked_reason = Some(
                                "OneDrive 官方脱水仅接受单个同步文件路径，不接受目录".to_string(),
                            );
                        } else {
                            match inspect_dehydrate_target(&guard, overrides, p) {
                                Ok(physical_bytes) => {
                                    estimated_bytes = physical_bytes;
                                    estimate_basis = "onedrive_physical".to_string();
                                    estimate_complete = true;
                                    planned_location_mode =
                                        Some("onedrive_async_dehydrate".to_string());
                                    est_dehydrate = est_dehydrate.saturating_add(physical_bytes);
                                }
                                Err((code, reason)) => {
                                    allowed = false;
                                    blocked_code = Some(code);
                                    blocked_reason = Some(reason);
                                }
                            }
                        }
                    }
                }
            }
            if allowed {
                seen_canonical_targets.push(canon.clone());
            }
        }

        if allowed {
            allowed_count += 1;
        } else {
            blocked_count += 1;
        }

        let display_target = if args.redact_paths {
            redact_path(raw_target, &env, Some(&user_context.user_profile))
        } else {
            raw_target.clone()
        };
        if args.redact_paths {
            if let Some(ref reason) = blocked_reason {
                blocked_reason = Some(redact_embedded_paths_in_text(reason, &text_env));
            }
            redact_locking_processes_in_place(
                &mut locking_processes,
                true,
                &env,
                Some(&user_context.user_profile),
            );
        }

        items.push(CliPlanItem {
            target_path: display_target,
            exists,
            is_dir,
            estimated_bytes,
            allocated_bytes: estimated_bytes,
            logical_bytes,
            estimate_basis,
            estimate_complete,
            children_only,
            rule_children_only,
            guard_children_only,
            allowed,
            blocked_code,
            blocked_reason,
            lock_check_status,
            locking_processes,
            planned_location_mode,
            reclaims_source_immediately,
        });
    }

    let executable = !args.redact_paths && allowed_count > 0;
    let mut plan = CliActionPlan {
        schema_version: CLI_PLAN_SCHEMA_VERSION,
        action: args.action,
        volume: canonical_vol,
        created_at_ms: current_epoch_ms(overrides),
        executable,
        paths_redacted: args.redact_paths,
        quarantine_drive: q_drive,
        quarantine_policy: args.quarantine_policy,
        items,
        allowed_count,
        blocked_count,
        estimated_immediate_reclaim_bytes: est_immediate,
        estimated_same_volume_staged_bytes: est_staged,
        estimated_async_dehydrate_bytes: est_dehydrate,
        plan_hash: String::new(),
        apply_dry_run_command: None,
        apply_execute_command: None,
        warnings,
    };

    let hash = compute_cli_plan_hash(&plan);
    let plan_file_hint = args
        .output
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "plan.json".to_string());
    plan.plan_hash = hash.clone();
    if executable {
        plan.apply_dry_run_command = Some(format!(
            "diskpulse-cli apply --plan-file \"{plan_file_hint}\" --confirm-plan-hash {hash} --dry-run"
        ));
        plan.apply_execute_command = Some(format!(
            "diskpulse-cli apply --plan-file \"{plan_file_hint}\" --confirm-plan-hash {hash} --execute"
        ));
    }

    // When `--output` is specified, always persist machine-parseable JSON so `apply --plan-file` can read it.
    if let Some(ref out_path) = args.output {
        let json_for_file = match serde_json::to_string_pretty(&plan) {
            Ok(s) => s,
            Err(err) => {
                return CliExecutionResult::err(
                    autopilot_exit_codes::INTERNAL_ERROR,
                    format!("计划 JSON 序列化失败: {err}"),
                );
            }
        };
        if let Err(err) = write_output_file_safely(out_path, &json_for_file) {
            return CliExecutionResult::err(err.exit_code(), err.to_string());
        }
    }

    let rendered = match args.format {
        OutputFormat::Json => {
            let res = if args.compact_json {
                serde_json::to_string(&plan)
            } else {
                serde_json::to_string_pretty(&plan)
            };
            match res {
                Ok(s) => s,
                Err(err) => {
                    return CliExecutionResult::err(
                        autopilot_exit_codes::INTERNAL_ERROR,
                        format!("JSON 序列化失败: {err}"),
                    );
                }
            }
        }
        OutputFormat::Markdown => format_plan_markdown(&plan),
        OutputFormat::Table => format_plan_table(&plan),
    };

    let exit_code = if allowed_count == 0 {
        autopilot_exit_codes::POLICY_OR_GUARD_DENIED
    } else if blocked_count > 0 {
        autopilot_exit_codes::PARTIAL
    } else {
        autopilot_exit_codes::SUCCESS
    };
    CliExecutionResult::with_code(exit_code, rendered, String::new())
}

/// Executes `diskpulse-cli apply ...` (defaults to `--dry-run`; requires `--execute` + exact `--confirm-plan-hash`).
pub fn execute_apply(args: &ApplyArgs, overrides: &CliRuntimeOverrides) -> CliExecutionResult {
    let data_dir = match resolve_cli_data_dir(args.data_dir.as_deref()) {
        Ok(d) => d,
        Err(res) => return res,
    };
    let user_context = match resolve_user_context(overrides) {
        Ok(u) => u,
        Err(res) => return res,
    };

    // 1. Validate plan file path, ALL ancestor directories, and leaf file (fail-closed against
    //    UNC/device paths, ancestor Junctions, leaf symlinks/reparse points, and oversized files).
    let raw = match read_input_file_safely(&args.plan_file, MAX_PLAN_FILE_BYTES) {
        Ok(s) => s,
        Err(err) => {
            return CliExecutionResult::err(err.exit_code(), err.to_string());
        }
    };
    let plan: CliActionPlan = match serde_json::from_str(&raw) {
        Ok(p) => p,
        Err(err) => {
            return CliExecutionResult::err(
                autopilot_exit_codes::POLICY_OR_GUARD_DENIED,
                format!("计划 JSON 结构校验失败（拒绝未知字段或非法动作）: {err}"),
            );
        }
    };

    if plan.schema_version != CLI_PLAN_SCHEMA_VERSION {
        return CliExecutionResult::err(
            autopilot_exit_codes::POLICY_OR_GUARD_DENIED,
            format!(
                "不支持的计划 schema_version={}（仅支持 {}）",
                plan.schema_version, CLI_PLAN_SCHEMA_VERSION
            ),
        );
    }
    if !plan.executable || plan.paths_redacted {
        return CliExecutionResult::err(
            autopilot_exit_codes::POLICY_OR_GUARD_DENIED,
            "安全门禁拒绝：该计划为脱敏预览或无可执行项 (executable=false)，禁止执行",
        );
    }

    // 2. Verify cryptographic SHA-256 plan_hash against both embedded hash and caller `--confirm-plan-hash`.
    let recomputed_hash = compute_cli_plan_hash(&plan);
    if !plan.plan_hash.eq_ignore_ascii_case(&recomputed_hash) {
        return CliExecutionResult::err(
            autopilot_exit_codes::POLICY_OR_GUARD_DENIED,
            "安全门禁拒绝：计划文件内容与内嵌 plan_hash 不一致，疑似被篡改",
        );
    }
    if !args
        .confirm_plan_hash
        .trim()
        .eq_ignore_ascii_case(&recomputed_hash)
    {
        return CliExecutionResult::err(
            autopilot_exit_codes::POLICY_OR_GUARD_DENIED,
            format!(
                "安全门禁拒绝：--confirm-plan-hash 与计划实际指纹不匹配（期望 {recomputed_hash}）"
            ),
        );
    }

    // 2b. Re-verify structural invariants enforced by `plan` (defense against hand-crafted plans
    //     with self-computed SHA-256): valid volume, batch cap <= MAX_CLI_PLAN_TARGETS, valid
    //     quarantine_drive, all allowed items belonging to `plan.volume`, and no duplicate/nested
    //     allowed targets.
    let canonical_vol = match normalize_volume(&plan.volume) {
        Ok(v) => v,
        Err(err) => {
            return CliExecutionResult::err(
                autopilot_exit_codes::POLICY_OR_GUARD_DENIED,
                format!(
                    "安全门禁拒绝：计划中的 volume '{}' 非法: {err}",
                    plan.volume
                ),
            );
        }
    };
    if plan.items.is_empty() || plan.items.len() > MAX_CLI_PLAN_TARGETS {
        return CliExecutionResult::err(
            autopilot_exit_codes::POLICY_OR_GUARD_DENIED,
            format!(
                "安全门禁拒绝：单次 CLI apply 目标数必须在 1..={MAX_CLI_PLAN_TARGETS} 之间，收到 {}",
                plan.items.len()
            ),
        );
    }
    let normalized_q_drive = match plan.quarantine_drive.as_deref() {
        Some(d) => match normalize_volume(d) {
            Ok(v) => Some(v),
            Err(err) => {
                return CliExecutionResult::err(
                    autopilot_exit_codes::POLICY_OR_GUARD_DENIED,
                    format!("安全门禁拒绝：计划中的 quarantine_drive '{d}' 非法: {err}"),
                );
            }
        },
        None => None,
    };
    let mut seen_allowed_targets: Vec<String> = Vec::with_capacity(plan.items.len());
    for item in &plan.items {
        if !item.allowed {
            continue;
        }
        let canon = match canonicalize_action_path(&item.target_path) {
            Ok(c) => c,
            Err(err) => {
                return CliExecutionResult::err(
                    autopilot_exit_codes::POLICY_OR_GUARD_DENIED,
                    format!(
                        "安全门禁拒绝：计划目标 '{}' 路径非法: {err}",
                        item.target_path
                    ),
                );
            }
        };
        let target_vol = extract_canonical_volume_upper(&canon);
        if target_vol.as_deref() != Some(canonical_vol.as_str()) {
            return CliExecutionResult::err(
                autopilot_exit_codes::POLICY_OR_GUARD_DENIED,
                format!(
                    "安全门禁拒绝：计划目标 '{}' 所属卷 ({}) 与计划声明的 volume {} 不一致",
                    item.target_path,
                    target_vol.as_deref().unwrap_or("未知"),
                    canonical_vol
                ),
            );
        }
        if seen_allowed_targets
            .iter()
            .any(|seen| is_canonical_same_or_nested(&canon, seen))
        {
            return CliExecutionResult::err(
                autopilot_exit_codes::POLICY_OR_GUARD_DENIED,
                format!(
                    "安全门禁拒绝：计划包含重复或父子嵌套的可执行目标 '{}'",
                    item.target_path
                ),
            );
        }
        seen_allowed_targets.push(canon);
    }

    let sync_roots = overrides
        .onedrive_sync_roots
        .clone()
        .unwrap_or_else(discover_onedrive_sync_roots);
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

    // 3. Acquire `<data_dir>/autopilot.lock` exclusively before any real disk mutation.
    let _lock_guard = if args.execute {
        match AutopilotFileLock::try_acquire_in_data_dir(&data_dir) {
            Ok(g) => Some(g),
            Err(err) => {
                return CliExecutionResult::err(
                    action_error_to_cli_exit_code(&err),
                    format!("获取并发锁 autopilot.lock 失败: {err}"),
                );
            }
        }
    } else {
        None
    };

    let now_ms = current_epoch_ms(overrides);
    let mut outcomes = Vec::with_capacity(plan.items.len());
    let mut warnings = Vec::new();
    let mut executed_count = 0usize;
    let mut skipped_count = 0usize;
    let mut failed_count = 0usize;
    let mut immediate_reclaim_bytes = 0u64;
    let mut same_volume_staged_bytes = 0u64;
    let mut async_dehydrate_bytes = 0u64;

    if !args.execute {
        // Pure dry-run: re-verify guardrails, elevation, reparse points, locks, and LIVE reclaim
        // accounting without touching disk (never trusting unsigned JSON byte/mode estimates).
        let default_q_cfg = QuarantineConfig::default();
        let same_drive_override = if overrides.quarantine_cross_drive_root_override.is_none() {
            detect_user_writable_same_drive_override(&default_q_cfg.system_drive)
        } else {
            None
        };
        let q_cfg = QuarantineConfig {
            preferred_cross_drive: normalized_q_drive.clone(),
            cross_drive_root_override: overrides.quarantine_cross_drive_root_override.clone(),
            same_drive_root_override: same_drive_override,
            mode_policy: plan.quarantine_policy,
            ..default_q_cfg
        };
        let lock_ref = DynLockRef(lock_inspector);
        let vol_ref = DynVolRef(volume_probe);
        let q_mgr = QuarantineManager::new(&guard, &lock_ref, &vol_ref, q_cfg);

        for item in &plan.items {
            if !item.allowed {
                skipped_count += 1;
                outcomes.push(CliApplyItemOutcome {
                    target_path: item.target_path.clone(),
                    status: "skipped_blocked_in_plan".to_string(),
                    immediate_reclaim_bytes: 0,
                    same_volume_staged_bytes: 0,
                    async_dehydrate_bytes: 0,
                    quarantine_item_id: None,
                    location_mode: item.planned_location_mode.clone(),
                    message: item.blocked_reason.clone(),
                });
                continue;
            }
            let p = Path::new(&item.target_path);
            let meta = fs::symlink_metadata(p).ok();
            if meta.is_none() {
                failed_count += 1;
                outcomes.push(CliApplyItemOutcome {
                    target_path: item.target_path.clone(),
                    status: "blocked_target_not_found".to_string(),
                    immediate_reclaim_bytes: 0,
                    same_volume_staged_bytes: 0,
                    async_dehydrate_bytes: 0,
                    quarantine_item_id: None,
                    location_mode: None,
                    message: Some("目标路径不存在或已被移除".to_string()),
                });
                continue;
            }
            if path_requires_elevation_for_mutation(p, &user_context) {
                failed_count += 1;
                outcomes.push(CliApplyItemOutcome {
                    target_path: item.target_path.clone(),
                    status: "blocked_elevation_required".to_string(),
                    immediate_reclaim_bytes: 0,
                    same_volume_staged_bytes: 0,
                    async_dehydrate_bytes: 0,
                    quarantine_item_id: None,
                    location_mode: None,
                    message: Some("目标路径需要管理员权限，普通权限 CLI 拒绝执行".to_string()),
                });
                continue;
            }
            let (imm, staged, dehyd, live_location_mode) = match plan.action {
                CliPlanActionKind::Quarantine => {
                    let is_dir = meta.as_ref().is_some_and(|m| m.is_dir());
                    let reparse_allowed =
                        meta.as_ref().is_some_and(|m| !m.file_type().is_symlink())
                            && classify_reparse_point(p).is_ok_and(|kind| {
                                is_reparse_kind_allowed(kind, is_dir, ReparseOperation::Quarantine)
                            });
                    if !reparse_allowed {
                        failed_count += 1;
                        outcomes.push(CliApplyItemOutcome {
                            target_path: item.target_path.clone(),
                            status: "blocked_live_guard".to_string(),
                            immediate_reclaim_bytes: 0,
                            same_volume_staged_bytes: 0,
                            async_dehydrate_bytes: 0,
                            quarantine_item_id: None,
                            location_mode: None,
                            message: Some(
                                "目标已变为符号链接或不受支持的重解析点，安全门禁拒绝".to_string(),
                            ),
                        });
                        continue;
                    }
                    let effective_children_only = item.children_only
                        || canonicalize_action_path(&item.target_path)
                            .is_ok_and(|c| guard.requires_children_only_for_delete(&c));
                    if let Err(err) =
                        guard.ensure_delete_scope_allowed_on_disk(p, effective_children_only)
                    {
                        failed_count += 1;
                        outcomes.push(CliApplyItemOutcome {
                            target_path: item.target_path.clone(),
                            status: "blocked_live_guard".to_string(),
                            immediate_reclaim_bytes: 0,
                            same_volume_staged_bytes: 0,
                            async_dehydrate_bytes: 0,
                            quarantine_item_id: None,
                            location_mode: None,
                            message: Some(err.to_string()),
                        });
                        continue;
                    }
                    if !effective_children_only {
                        match lock_inspector.inspect_path(p, &LockCheckOptions::default()) {
                            Ok(report) => {
                                if !report.processes.is_empty() {
                                    failed_count += 1;
                                    outcomes.push(CliApplyItemOutcome {
                                        target_path: item.target_path.clone(),
                                        status: "blocked_file_locked".to_string(),
                                        immediate_reclaim_bytes: 0,
                                        same_volume_staged_bytes: 0,
                                        async_dehydrate_bytes: 0,
                                        quarantine_item_id: None,
                                        location_mode: None,
                                        message: Some(format!(
                                            "目标正被 {} 个进程占用，请先关闭相关应用",
                                            report.processes.len()
                                        )),
                                    });
                                    continue;
                                }
                            }
                            Err(err) => {
                                failed_count += 1;
                                outcomes.push(CliApplyItemOutcome {
                                    target_path: item.target_path.clone(),
                                    status: "blocked_lock_check_failed".to_string(),
                                    immediate_reclaim_bytes: 0,
                                    same_volume_staged_bytes: 0,
                                    async_dehydrate_bytes: 0,
                                    quarantine_item_id: None,
                                    location_mode: None,
                                    message: Some(format!(
                                        "实时占用探测失败（Fail-Closed 拒绝）: {err}"
                                    )),
                                });
                                continue;
                            }
                        }
                    }
                    let live_space = measure_path_space_readonly(p);
                    let live_bytes = live_space.allocated_bytes;
                    match q_mgr.resolve_destination(&item.target_path, live_bytes) {
                        Ok(dest) => {
                            let is_cross = dest.location_mode == QuarantineLocationMode::CrossDrive;
                            (
                                if is_cross { live_bytes } else { 0 },
                                if is_cross { 0 } else { live_bytes },
                                0,
                                Some(dest.location_mode.as_str().to_string()),
                            )
                        }
                        Err(err) => {
                            failed_count += 1;
                            outcomes.push(CliApplyItemOutcome {
                                target_path: item.target_path.clone(),
                                status: "blocked_live_guard".to_string(),
                                immediate_reclaim_bytes: 0,
                                same_volume_staged_bytes: 0,
                                async_dehydrate_bytes: 0,
                                quarantine_item_id: None,
                                location_mode: None,
                                message: Some(err.to_string()),
                            });
                            continue;
                        }
                    }
                }
                CliPlanActionKind::Dehydrate => {
                    match inspect_dehydrate_target(&guard, overrides, p) {
                        Ok(physical_bytes) => (
                            0,
                            0,
                            physical_bytes,
                            Some("onedrive_async_dehydrate".to_string()),
                        ),
                        Err((_, reason)) => {
                            failed_count += 1;
                            outcomes.push(CliApplyItemOutcome {
                                target_path: item.target_path.clone(),
                                status: "blocked_live_guard".to_string(),
                                immediate_reclaim_bytes: 0,
                                same_volume_staged_bytes: 0,
                                async_dehydrate_bytes: 0,
                                quarantine_item_id: None,
                                location_mode: None,
                                message: Some(reason),
                            });
                            continue;
                        }
                    }
                }
            };
            executed_count += 1;
            immediate_reclaim_bytes = immediate_reclaim_bytes.saturating_add(imm);
            same_volume_staged_bytes = same_volume_staged_bytes.saturating_add(staged);
            async_dehydrate_bytes = async_dehydrate_bytes.saturating_add(dehyd);
            outcomes.push(CliApplyItemOutcome {
                target_path: item.target_path.clone(),
                status: "dry_run_ready".to_string(),
                immediate_reclaim_bytes: imm,
                same_volume_staged_bytes: staged,
                async_dehydrate_bytes: dehyd,
                quarantine_item_id: None,
                location_mode: live_location_mode,
                message: Some("Dry-run 校验通过（未修改磁盘；添加 --execute 执行）".to_string()),
            });
        }
    } else {
        match plan.action {
            CliPlanActionKind::Quarantine => {
                let mut q_store = match QuarantineStore::open_in_data_dir(&data_dir) {
                    Ok(s) => s,
                    Err(err) => {
                        return CliExecutionResult::err(
                            action_error_to_cli_exit_code(&err),
                            format!("打开隔离区数据库失败: {err}"),
                        );
                    }
                };
                let default_q_cfg = QuarantineConfig::default();
                let same_drive_override =
                    if overrides.quarantine_cross_drive_root_override.is_none() {
                        detect_user_writable_same_drive_override(&default_q_cfg.system_drive)
                    } else {
                        None
                    };
                let q_cfg = QuarantineConfig {
                    preferred_cross_drive: normalized_q_drive.clone(),
                    cross_drive_root_override: overrides
                        .quarantine_cross_drive_root_override
                        .clone(),
                    same_drive_root_override: same_drive_override,
                    mode_policy: plan.quarantine_policy,
                    ..default_q_cfg
                };
                let lock_ref = DynLockRef(lock_inspector);
                let vol_ref = DynVolRef(volume_probe);
                let q_mgr = QuarantineManager::new(&guard, &lock_ref, &vol_ref, q_cfg);

                for item in &plan.items {
                    if !item.allowed {
                        skipped_count += 1;
                        outcomes.push(CliApplyItemOutcome {
                            target_path: item.target_path.clone(),
                            status: "skipped_blocked_in_plan".to_string(),
                            immediate_reclaim_bytes: 0,
                            same_volume_staged_bytes: 0,
                            async_dehydrate_bytes: 0,
                            quarantine_item_id: None,
                            location_mode: item.planned_location_mode.clone(),
                            message: item.blocked_reason.clone(),
                        });
                        continue;
                    }
                    let p = Path::new(&item.target_path);
                    if path_requires_elevation_for_mutation(p, &user_context) {
                        failed_count += 1;
                        outcomes.push(CliApplyItemOutcome {
                            target_path: item.target_path.clone(),
                            status: "blocked_elevation_required".to_string(),
                            immediate_reclaim_bytes: 0,
                            same_volume_staged_bytes: 0,
                            async_dehydrate_bytes: 0,
                            quarantine_item_id: None,
                            location_mode: None,
                            message: Some(
                                "目标路径需要管理员权限，普通权限 CLI 拒绝执行".to_string(),
                            ),
                        });
                        continue;
                    }
                    let effective_children_only = item.children_only
                        || canonicalize_action_path(&item.target_path)
                            .is_ok_and(|c| guard.requires_children_only_for_delete(&c));
                    let move_opts = QuarantineMoveOptions {
                        now_ms: Some(now_ms),
                        lock_options: LockCheckOptions::default(),
                        children_only: effective_children_only,
                        lock_check_mode: LockCheckMode::StrictPreflight,
                    };
                    match q_mgr.quarantine(&mut q_store, p, &move_opts) {
                        Ok(rep) => {
                            executed_count += 1;
                            let is_cross =
                                rep.item.location_mode == QuarantineLocationMode::CrossDrive;
                            let imm = if is_cross {
                                rep.immediate_reclaim_bytes
                            } else {
                                0
                            };
                            let staged = if is_cross {
                                0
                            } else {
                                rep.staged_pending_bytes
                            };
                            immediate_reclaim_bytes = immediate_reclaim_bytes.saturating_add(imm);
                            same_volume_staged_bytes =
                                same_volume_staged_bytes.saturating_add(staged);
                            outcomes.push(CliApplyItemOutcome {
                                target_path: item.target_path.clone(),
                                status: "quarantined".to_string(),
                                immediate_reclaim_bytes: imm,
                                same_volume_staged_bytes: staged,
                                async_dehydrate_bytes: 0,
                                quarantine_item_id: Some(rep.item.id),
                                location_mode: Some(rep.item.location_mode.as_str().to_string()),
                                message: Some(if is_cross {
                                    "已跨盘移入隔离区，源卷空间已实时释放".to_string()
                                } else {
                                    "已同盘暂存隔离区（源卷空间尚未释放，需确认清空后释放）"
                                        .to_string()
                                }),
                            });
                        }
                        Err(err) => {
                            failed_count += 1;
                            warnings.push(format!("隔离 '{}' 失败: {err}", item.target_path));
                            outcomes.push(CliApplyItemOutcome {
                                target_path: item.target_path.clone(),
                                status: "failed".to_string(),
                                immediate_reclaim_bytes: 0,
                                same_volume_staged_bytes: 0,
                                async_dehydrate_bytes: 0,
                                quarantine_item_id: None,
                                location_mode: None,
                                message: Some(err.to_string()),
                            });
                        }
                    }
                }
            }
            CliPlanActionKind::Dehydrate => {
                let mut allowed_paths: Vec<PathBuf> = Vec::new();
                for item in &plan.items {
                    if !item.allowed {
                        skipped_count += 1;
                        outcomes.push(CliApplyItemOutcome {
                            target_path: item.target_path.clone(),
                            status: "skipped_blocked_in_plan".to_string(),
                            immediate_reclaim_bytes: 0,
                            same_volume_staged_bytes: 0,
                            async_dehydrate_bytes: 0,
                            quarantine_item_id: None,
                            location_mode: None,
                            message: item.blocked_reason.clone(),
                        });
                        continue;
                    }
                    let p = Path::new(&item.target_path);
                    if path_requires_elevation_for_mutation(p, &user_context) {
                        failed_count += 1;
                        outcomes.push(CliApplyItemOutcome {
                            target_path: item.target_path.clone(),
                            status: "blocked_elevation_required".to_string(),
                            immediate_reclaim_bytes: 0,
                            same_volume_staged_bytes: 0,
                            async_dehydrate_bytes: 0,
                            quarantine_item_id: None,
                            location_mode: None,
                            message: Some(
                                "目标路径需要管理员权限，普通权限 CLI 拒绝执行".to_string(),
                            ),
                        });
                        continue;
                    }
                    allowed_paths.push(p.to_path_buf());
                }
                if !allowed_paths.is_empty() {
                    let req = OneDriveDehydrateRequest {
                        file_paths: allowed_paths.clone(),
                        include_pinned: false,
                        confirm_unpin_onedrive_files: false,
                    };
                    let cancel = CancelToken::new();
                    let mut audit_store = AuditLogStore::open_in_data_dir(&data_dir).ok();
                    let dehydrate_res = if let Some(ref mock) = overrides.cloud_filter_runtime {
                        execute_onedrive_dehydrate_with(
                            &guard,
                            mock.as_ref(),
                            &req,
                            audit_store.as_mut(),
                            Some(&cancel),
                            &mut |_| {},
                        )
                    } else {
                        let runtime = WindowsCloudFilterRuntime;
                        execute_onedrive_dehydrate_with(
                            &guard,
                            &runtime,
                            &req,
                            audit_store.as_mut(),
                            Some(&cancel),
                            &mut |_| {},
                        )
                    };
                    match dehydrate_res {
                        Ok(rep) => {
                            immediate_reclaim_bytes =
                                immediate_reclaim_bytes.saturating_add(rep.reclaimed_bytes);
                            async_dehydrate_bytes =
                                async_dehydrate_bytes.saturating_add(rep.pending_async_bytes);
                            for oc in rep.outcomes {
                                match oc.status {
                                    OneDriveFileOutcomeStatus::Dehydrated
                                    | OneDriveFileOutcomeStatus::PendingAsync => {
                                        executed_count += 1;
                                        outcomes.push(CliApplyItemOutcome {
                                            target_path: oc.path,
                                            status: format!("{:?}", oc.status).to_ascii_lowercase(),
                                            immediate_reclaim_bytes: oc.reclaimed_bytes,
                                            same_volume_staged_bytes: 0,
                                            async_dehydrate_bytes: oc.pending_async_bytes,
                                            quarantine_item_id: None,
                                            location_mode: Some("onedrive_dehydrate".to_string()),
                                            message: oc.note,
                                        });
                                    }
                                    OneDriveFileOutcomeStatus::Failed => {
                                        failed_count += 1;
                                        outcomes.push(CliApplyItemOutcome {
                                            target_path: oc.path,
                                            status: "failed".to_string(),
                                            immediate_reclaim_bytes: 0,
                                            same_volume_staged_bytes: 0,
                                            async_dehydrate_bytes: 0,
                                            quarantine_item_id: None,
                                            location_mode: None,
                                            message: oc.note,
                                        });
                                    }
                                    _ => {
                                        skipped_count += 1;
                                        outcomes.push(CliApplyItemOutcome {
                                            target_path: oc.path,
                                            status: "skipped".to_string(),
                                            immediate_reclaim_bytes: 0,
                                            same_volume_staged_bytes: 0,
                                            async_dehydrate_bytes: 0,
                                            quarantine_item_id: None,
                                            location_mode: None,
                                            message: oc.note,
                                        });
                                    }
                                }
                            }
                        }
                        Err(err) => {
                            let err_msg = format!("OneDrive 脱水执行失败: {err}");
                            warnings.push(err_msg.clone());
                            for p in &allowed_paths {
                                failed_count += 1;
                                outcomes.push(CliApplyItemOutcome {
                                    target_path: p.display().to_string(),
                                    status: "failed".to_string(),
                                    immediate_reclaim_bytes: 0,
                                    same_volume_staged_bytes: 0,
                                    async_dehydrate_bytes: 0,
                                    quarantine_item_id: None,
                                    location_mode: None,
                                    message: Some(err_msg.clone()),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    let report = CliApplyReport {
        plan_hash: recomputed_hash,
        action: plan.action,
        volume: plan.volume,
        dry_run: !args.execute,
        executed_count,
        skipped_count,
        failed_count,
        immediate_reclaim_bytes,
        same_volume_staged_bytes,
        async_dehydrate_bytes,
        outcomes,
        warnings,
    };

    let exit_code = if failed_count > 0 && executed_count == 0 {
        autopilot_exit_codes::POLICY_OR_GUARD_DENIED
    } else if failed_count > 0 || skipped_count > 0 {
        autopilot_exit_codes::PARTIAL
    } else {
        autopilot_exit_codes::SUCCESS
    };

    let rendered = match args.format {
        OutputFormat::Json => {
            if args.compact_json {
                serde_json::to_string(&report).unwrap_or_default()
            } else {
                serde_json::to_string_pretty(&report).unwrap_or_default()
            }
        }
        OutputFormat::Markdown => format_apply_markdown(&report),
        OutputFormat::Table => format_apply_table(&report),
    };
    CliExecutionResult::with_code(exit_code, rendered, String::new())
}

fn format_plan_markdown(p: &CliActionPlan) -> String {
    let mut out = format!(
        "# DiskPulse 受控处置计划 ({})\n\n- 动作：`{}` | 卷：`{}` | 可执行：`{}`\n- 允许：{} 项 | 拦截：{} 项\n- 预计立即实释（跨盘）：{} | 预计同盘暂存：{} | 预计异步脱水：{}\n- 计划指纹 (`plan_hash`)：`{}`\n\n",
        p.volume,
        p.action.as_str(),
        p.volume,
        p.executable,
        p.allowed_count,
        p.blocked_count,
        format_bytes_human(p.estimated_immediate_reclaim_bytes),
        format_bytes_human(p.estimated_same_volume_staged_bytes),
        format_bytes_human(p.estimated_async_dehydrate_bytes),
        p.plan_hash
    );
    out.push_str("| 状态 | 体积 | 路径 | 说明 |\n| :--- | ---: | :--- | :--- |\n");
    for it in &p.items {
        out.push_str(&format!(
            "| {} | {} | `{}` | {} |\n",
            if it.allowed { "ALLOW" } else { "BLOCKED" },
            format_bytes_human(it.estimated_bytes),
            it.target_path.replace('`', "'"),
            it.blocked_reason
                .as_deref()
                .or(it.planned_location_mode.as_deref())
                .unwrap_or("-")
        ));
    }
    if let Some(ref cmd) = p.apply_execute_command {
        out.push_str(&format!(
            "\n执行命令（需人工确认）：\n```powershell\n{cmd}\n```\n"
        ));
    }
    out
}

fn format_plan_table(p: &CliActionPlan) -> String {
    let mut out = format!(
        "DiskPulse Plan [action={}, volume={}, allowed={}, blocked={}, plan_hash={}]\n",
        p.action.as_str(),
        p.volume,
        p.allowed_count,
        p.blocked_count,
        p.plan_hash
    );
    for it in &p.items {
        out.push_str(&format!(
            "  [{:<7}]  {:>10}  {}  ({})\n",
            if it.allowed { "ALLOW" } else { "BLOCKED" },
            format_bytes_human(it.estimated_bytes),
            it.target_path,
            it.blocked_reason
                .as_deref()
                .or(it.planned_location_mode.as_deref())
                .unwrap_or("-")
        ));
    }
    out
}

fn format_apply_markdown(r: &CliApplyReport) -> String {
    format!(
        "# DiskPulse 计划执行回执 ({})\n\n- 模式：{}\n- 指纹：`{}`\n- 成功：{} | 跳过：{} | 失败：{}\n- 立即实释：{} | 同盘暂存（未释放源卷）：{} | 异步脱水：{}\n",
        r.volume,
        if r.dry_run { "Dry-run（未写盘）" } else { "已执行" },
        r.plan_hash,
        r.executed_count,
        r.skipped_count,
        r.failed_count,
        format_bytes_human(r.immediate_reclaim_bytes),
        format_bytes_human(r.same_volume_staged_bytes),
        format_bytes_human(r.async_dehydrate_bytes),
    )
}

fn format_apply_table(r: &CliApplyReport) -> String {
    format!(
        "DiskPulse Apply [dry_run={}, ok={}, skipped={}, failed={}, immediate_reclaim={}, same_drive_staged={}]\n",
        r.dry_run,
        r.executed_count,
        r.skipped_count,
        r.failed_count,
        format_bytes_human(r.immediate_reclaim_bytes),
        format_bytes_human(r.same_volume_staged_bytes),
    )
}

// ============================================================================
// Controlled Two-Stage `diskpulse-cli quarantine purge`
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinePurgeTargetDto {
    pub id: String,
    pub orig_path: String,
    pub staged_path: String,
    pub location_mode: String,
    pub size_bytes: u64,
    pub moved_at: i64,
    pub expire_at: i64,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinePurgeReportDto {
    pub schema_version: u32,
    pub dry_run: bool,
    pub paths_redacted: bool,
    pub purge_hash: String,
    pub selected_count: usize,
    pub purged_count: usize,
    pub failed_count: usize,
    /// Honest source-volume bytes newly reclaimed (`SameDrive` items only; `CrossDrive` items
    /// already reclaimed source volume at quarantine-move time).
    pub source_volume_reclaimed_bytes: u64,
    /// Bytes freed on the quarantine volume (both `SameDrive` and `CrossDrive`).
    pub quarantine_volume_freed_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execute_command_hint: Option<String>,
    pub items: Vec<QuarantinePurgeTargetDto>,
    pub warnings: Vec<String>,
}

pub fn compute_quarantine_purge_hash(items: &[QuarantineItem]) -> String {
    #[derive(Serialize)]
    struct CanonicalItem<'a> {
        id: &'a str,
        orig_path: &'a str,
        staged_path: &'a str,
        location_mode: &'a str,
        size_bytes: u64,
    }
    #[derive(Serialize)]
    struct CanonicalPayload<'a> {
        schema_version: u32,
        items: Vec<CanonicalItem<'a>>,
    }
    let payload = CanonicalPayload {
        schema_version: 1,
        items: items
            .iter()
            .map(|it| CanonicalItem {
                id: &it.id,
                orig_path: &it.orig_path,
                staged_path: &it.staged_path,
                location_mode: it.location_mode.as_str(),
                size_bytes: it.size_bytes,
            })
            .collect(),
    };
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

pub fn execute_quarantine_purge(
    args: &QuarantinePurgeArgs,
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
    let env = resolve_env_context(overrides);
    let vol_prefix = match args.volume.as_deref() {
        Some(v) => match normalize_volume(v) {
            Ok(norm) => Some(format!("{}\\", norm.to_ascii_lowercase())),
            Err(err) => {
                return CliExecutionResult::err(
                    autopilot_exit_codes::INVALID_ARGS,
                    format!("无效 --volume '{v}': {err}"),
                );
            }
        },
        None => None,
    };

    // Acquire `autopilot.lock` BEFORE reading the quarantine ledger and computing/verifying
    // `purge_hash` when `--execute` is requested, eliminating TOCTOU windows against concurrent
    // quarantine moves, restores, or GC runs.
    let _exec_lock = if args.execute {
        match AutopilotFileLock::try_acquire_in_data_dir(&data_dir) {
            Ok(l) => Some(l),
            Err(err) => {
                return CliExecutionResult::err(
                    autopilot_exit_codes::LOCK_BUSY_OR_UNAVAILABLE,
                    format!("无法获取并发执行锁 autopilot.lock: {err}"),
                );
            }
        }
    } else {
        None
    };

    let mut store = match QuarantineStore::open_in_data_dir(&data_dir) {
        Ok(s) => s,
        Err(err) => {
            return CliExecutionResult::err(
                action_error_to_cli_exit_code(&err),
                format!("打开隔离区台账失败: {err}"),
            );
        }
    };

    let now_ms = current_epoch_ms(overrides);
    let mut selected: Vec<QuarantineItem> = Vec::new();
    if !args.ids.is_empty() {
        for id in &args.ids {
            match store.get(id) {
                Ok(Some(item)) => {
                    if item.status != QuarantineItemStatus::Active {
                        return CliExecutionResult::err(
                            autopilot_exit_codes::POLICY_OR_GUARD_DENIED,
                            format!(
                                "隔离条目 '{}' 当前状态为 '{}'，仅允许清空 active 状态条目",
                                item.id,
                                item.status.as_str()
                            ),
                        );
                    }
                    if let Some(ref prefix) = vol_prefix {
                        if !item.orig_path.to_ascii_lowercase().starts_with(prefix) {
                            return CliExecutionResult::err(
                                autopilot_exit_codes::POLICY_OR_GUARD_DENIED,
                                format!(
                                    "隔离条目 '{}' 的原路径不属于指定卷 {}",
                                    item.id,
                                    args.volume.as_deref().unwrap_or("")
                                ),
                            );
                        }
                    }
                    selected.push(item);
                }
                Ok(None) => {
                    return CliExecutionResult::err(
                        autopilot_exit_codes::INVALID_ARGS,
                        format!("未找到隔离条目 ID '{id}'"),
                    );
                }
                Err(err) => {
                    return CliExecutionResult::err(
                        action_error_to_cli_exit_code(&err),
                        format!("查询隔离条目 '{id}' 失败: {err}"),
                    );
                }
            }
        }
    } else {
        let filter = QuarantineFilter {
            status: Some(QuarantineItemStatus::Active),
            ..QuarantineFilter::default()
        };
        let active = match store.list(&filter) {
            Ok(items) => items,
            Err(err) => {
                return CliExecutionResult::err(
                    action_error_to_cli_exit_code(&err),
                    format!("读取隔离区台账失败: {err}"),
                );
            }
        };
        for item in active {
            if args.expired_only && item.expire_at > now_ms {
                continue;
            }
            if let Some(ref prefix) = vol_prefix {
                if !item.orig_path.to_ascii_lowercase().starts_with(prefix) {
                    continue;
                }
            }
            selected.push(item);
        }
    }

    selected.sort_by(|a, b| a.id.cmp(&b.id));
    let purge_hash = compute_quarantine_purge_hash(&selected);

    let maybe_redact_p = |raw: &str| {
        if args.redact_paths {
            redact_path(raw, &env, Some(&user_context.user_profile))
        } else {
            raw.to_string()
        }
    };

    let mut warnings = Vec::new();
    let mut outcomes: Vec<QuarantinePurgeTargetDto> = Vec::with_capacity(selected.len());
    let mut purged_count = 0usize;
    let mut failed_count = 0usize;
    let mut source_reclaimed = 0u64;
    let mut quarantine_freed = 0u64;

    if !args.execute {
        for it in &selected {
            if it.location_mode == QuarantineLocationMode::SameDrive {
                source_reclaimed = source_reclaimed.saturating_add(it.size_bytes);
            }
            quarantine_freed = quarantine_freed.saturating_add(it.size_bytes);
            outcomes.push(QuarantinePurgeTargetDto {
                id: it.id.clone(),
                orig_path: maybe_redact_p(&it.orig_path),
                staged_path: maybe_redact_p(&it.staged_path),
                location_mode: it.location_mode.as_str().to_string(),
                size_bytes: it.size_bytes,
                moved_at: it.moved_at,
                expire_at: it.expire_at,
                status: "dry_run_ready".to_string(),
                message: Some(if it.location_mode == QuarantineLocationMode::SameDrive {
                    "同盘暂存项：清空后将真正释放源卷与暂存空间".to_string()
                } else {
                    "跨盘隔离项：源卷已在隔离时释放，清空将释放隔离盘空间".to_string()
                }),
            });
        }
        let hint = if selected.is_empty() {
            None
        } else {
            let selector = if !args.ids.is_empty() {
                args.ids
                    .iter()
                    .map(|id| format!("--id {id}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            } else if args.expired_only {
                "--expired".to_string()
            } else {
                "--all-active".to_string()
            };
            let vol_part = args
                .volume
                .as_deref()
                .map(|v| format!(" --volume {v}"))
                .unwrap_or_default();
            Some(format!(
                "diskpulse-cli quarantine purge {selector}{vol_part} --confirm-purge-hash {purge_hash} --execute --json"
            ))
        };
        let report = QuarantinePurgeReportDto {
            schema_version: 1,
            dry_run: true,
            paths_redacted: args.redact_paths,
            purge_hash,
            selected_count: selected.len(),
            purged_count: 0,
            failed_count: 0,
            source_volume_reclaimed_bytes: source_reclaimed,
            quarantine_volume_freed_bytes: quarantine_freed,
            execute_command_hint: hint,
            items: outcomes,
            warnings,
        };
        let rendered = format_quarantine_purge(&report, args.format, args.compact_json);
        return CliExecutionResult::ok(rendered);
    }

    // Real execution requires exact SHA-256 `confirm_purge_hash` match.
    let provided_hash = args.confirm_purge_hash.as_deref().unwrap_or("").trim();
    if !provided_hash.eq_ignore_ascii_case(&purge_hash) {
        return CliExecutionResult::err(
            autopilot_exit_codes::POLICY_OR_GUARD_DENIED,
            format!(
                "安全门禁拒绝：--confirm-purge-hash 不匹配（隔离区集合可能已变更；期望 {purge_hash}，收到 {provided_hash}）。请重新运行不带 --execute 的预演核对最新指纹。"
            ),
        );
    }

    if selected.is_empty() {
        let report = QuarantinePurgeReportDto {
            schema_version: 1,
            dry_run: false,
            paths_redacted: args.redact_paths,
            purge_hash,
            selected_count: 0,
            purged_count: 0,
            failed_count: 0,
            source_volume_reclaimed_bytes: 0,
            quarantine_volume_freed_bytes: 0,
            execute_command_hint: None,
            items: Vec::new(),
            warnings,
        };
        return CliExecutionResult::ok(format_quarantine_purge(
            &report,
            args.format,
            args.compact_json,
        ));
    }

    let sync_roots = overrides
        .onedrive_sync_roots
        .clone()
        .unwrap_or_else(discover_onedrive_sync_roots);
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
    let default_q_cfg = QuarantineConfig::default();
    let same_drive_override = if overrides.quarantine_cross_drive_root_override.is_none() {
        detect_user_writable_same_drive_override(&default_q_cfg.system_drive)
    } else {
        None
    };
    let q_cfg = QuarantineConfig {
        cross_drive_root_override: overrides.quarantine_cross_drive_root_override.clone(),
        same_drive_root_override: same_drive_override,
        ..default_q_cfg
    };
    let lock_ref = DynLockRef(lock_inspector);
    let vol_ref = DynVolRef(volume_probe);
    let q_mgr = QuarantineManager::new(&guard, &lock_ref, &vol_ref, q_cfg);

    let confirmation = ManualPurgeConfirmation::confirmed(format!(
        "diskpulse-cli:purge_hash:{}",
        &purge_hash[..purge_hash.len().min(16)]
    ));
    let purge_opts = QuarantinePurgeOptions {
        now_ms: Some(now_ms),
        lock_options: LockCheckOptions::default(),
    };

    for it in &selected {
        match q_mgr.purge_item(&mut store, &it.id, &confirmation, &purge_opts) {
            Ok(rep) => {
                purged_count += 1;
                source_reclaimed =
                    source_reclaimed.saturating_add(rep.source_volume_reclaimed_bytes);
                quarantine_freed =
                    quarantine_freed.saturating_add(rep.quarantine_volume_freed_bytes);
                outcomes.push(QuarantinePurgeTargetDto {
                    id: it.id.clone(),
                    orig_path: maybe_redact_p(&it.orig_path),
                    staged_path: maybe_redact_p(&it.staged_path),
                    location_mode: it.location_mode.as_str().to_string(),
                    size_bytes: it.size_bytes,
                    moved_at: it.moved_at,
                    expire_at: it.expire_at,
                    status: "purged".to_string(),
                    message: if rep.already_missing_on_disk {
                        Some("暂存文件已在外部移除，台账已标记为 purged".to_string())
                    } else {
                        None
                    },
                });
            }
            Err(err) => {
                failed_count += 1;
                let msg = if args.redact_paths {
                    redact_embedded_paths_in_text(&err.to_string(), &env)
                } else {
                    err.to_string()
                };
                warnings.push(format!("清空条目 '{}' 失败: {msg}", it.id));
                outcomes.push(QuarantinePurgeTargetDto {
                    id: it.id.clone(),
                    orig_path: maybe_redact_p(&it.orig_path),
                    staged_path: maybe_redact_p(&it.staged_path),
                    location_mode: it.location_mode.as_str().to_string(),
                    size_bytes: it.size_bytes,
                    moved_at: it.moved_at,
                    expire_at: it.expire_at,
                    status: "failed".to_string(),
                    message: Some(msg),
                });
            }
        }
    }

    let report = QuarantinePurgeReportDto {
        schema_version: 1,
        dry_run: false,
        paths_redacted: args.redact_paths,
        purge_hash,
        selected_count: selected.len(),
        purged_count,
        failed_count,
        source_volume_reclaimed_bytes: source_reclaimed,
        quarantine_volume_freed_bytes: quarantine_freed,
        execute_command_hint: None,
        items: outcomes,
        warnings,
    };

    let exit_code = if failed_count > 0 && purged_count == 0 {
        autopilot_exit_codes::POLICY_OR_GUARD_DENIED
    } else if failed_count > 0 {
        autopilot_exit_codes::PARTIAL
    } else {
        autopilot_exit_codes::SUCCESS
    };
    let rendered = format_quarantine_purge(&report, args.format, args.compact_json);
    CliExecutionResult::with_code(exit_code, rendered, String::new())
}

fn format_quarantine_purge(
    r: &QuarantinePurgeReportDto,
    format: OutputFormat,
    compact_json: bool,
) -> String {
    match format {
        OutputFormat::Json => {
            if compact_json {
                serde_json::to_string(r).unwrap_or_default()
            } else {
                serde_json::to_string_pretty(r).unwrap_or_default()
            }
        }
        OutputFormat::Markdown => {
            let mut out = format!(
                "# DiskPulse 隔离区清空{} ({} 项)\n\n- 指纹 (`purge_hash`)：`{}`\n- 成功：{} | 失败：{}\n- 源卷真实释放（仅同盘项）：{} | 隔离盘释放：{}\n\n",
                if r.dry_run { "预演 (Dry-run)" } else { "回执" },
                r.selected_count,
                r.purge_hash,
                r.purged_count,
                r.failed_count,
                format_bytes_human(r.source_volume_reclaimed_bytes),
                format_bytes_human(r.quarantine_volume_freed_bytes),
            );
            if !r.items.is_empty() {
                out.push_str(
                    "| ID | 模式 | 体积 | 状态 | 原路径 |\n| :--- | :--- | ---: | :--- | :--- |\n",
                );
                for it in &r.items {
                    out.push_str(&format!(
                        "| `{}` | {} | {} | {} | `{}` |\n",
                        it.id,
                        it.location_mode,
                        format_bytes_human(it.size_bytes),
                        it.status,
                        it.orig_path.replace('`', "'")
                    ));
                }
            }
            if let Some(ref hint) = r.execute_command_hint {
                out.push_str(&format!("\n确认执行命令：\n```powershell\n{hint}\n```\n"));
            }
            out
        }
        OutputFormat::Table => {
            let mut out = format!(
                "DiskPulse Quarantine Purge [dry_run={}, selected={}, purged={}, failed={}, source_reclaimed={}, quarantine_freed={}, purge_hash={}]\n",
                r.dry_run,
                r.selected_count,
                r.purged_count,
                r.failed_count,
                format_bytes_human(r.source_volume_reclaimed_bytes),
                format_bytes_human(r.quarantine_volume_freed_bytes),
                r.purge_hash,
            );
            for it in &r.items {
                out.push_str(&format!(
                    "  [{}] {} | {:>10} | {} | {}\n",
                    it.status,
                    it.id,
                    format_bytes_human(it.size_bytes),
                    it.location_mode,
                    it.orig_path
                ));
            }
            out
        }
    }
}

// ============================================================================
// Disk Reconciliation & Two-Stage `diskpulse-cli quarantine gc`
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanedQuarantineDirDto {
    pub dir_name: String,
    pub path: String,
    pub volume: String,
    pub quarantine_root: String,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_time_ms: Option<i64>,
    /// `missing_from_ledger` | `purged_in_ledger` | `restored_in_ledger`
    pub ledger_status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineGcTargetDto {
    pub dir_name: String,
    pub path: String,
    pub volume: String,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub ledger_status: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineGcReportDto {
    pub schema_version: u32,
    pub dry_run: bool,
    pub paths_redacted: bool,
    pub gc_hash: String,
    pub selected_count: usize,
    pub removed_count: usize,
    pub failed_count: usize,
    pub reclaimed_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execute_command_hint: Option<String>,
    pub items: Vec<QuarantineGcTargetDto>,
    pub warnings: Vec<String>,
}

fn count_regular_files_no_reparse(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() || is_reparse_point(path).unwrap_or(false) {
        return 0;
    }
    if meta.is_file() {
        return 1;
    }
    if !meta.is_dir() {
        return 0;
    }
    let mut count = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let p = entry.path();
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if m.file_type().is_symlink() || is_reparse_point(&p).unwrap_or(false) {
                continue;
            }
            if m.is_dir() {
                stack.push(p);
            } else if m.is_file() {
                count = count.saturating_add(1);
            }
        }
    }
    count
}

fn is_valid_quarantine_root_dir(dir: &Path) -> bool {
    let s = dir
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    let trimmed = s.trim_end_matches('\\');
    trimmed.ends_with(r"\.diskpulsequarantine") || trimmed.ends_with(r"\diskpulse\quarantine")
}

fn collect_quarantine_roots_to_probe(
    volume_filter: Option<&str>,
    user_context: &core_protocol::UserContext,
    overrides: &CliRuntimeOverrides,
) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push_unique = |p: PathBuf| {
        let key = p
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        if !key.is_empty() && seen.insert(key) {
            roots.push(p);
        }
    };

    if let Some(ref test_root) = overrides.quarantine_cross_drive_root_override {
        if test_root.is_dir() {
            if let Some(vf) = volume_filter {
                let test_vol = extract_canonical_volume_upper(&test_root.to_string_lossy());
                if test_vol
                    .as_deref()
                    .is_none_or(|v| v.eq_ignore_ascii_case(vf))
                {
                    push_unique(test_root.clone());
                }
            } else {
                push_unique(test_root.clone());
            }
        }
        return roots;
    }

    let default_vp = WindowsVolumeProbe;
    let vp: &dyn VolumeProbe = match &overrides.volume_probe {
        Some(v) => v.as_ref(),
        None => &default_vp,
    };

    if let Ok(vols) = vp.list_fixed_volumes() {
        for v in vols {
            let Ok(norm_vol) = normalize_volume(&v.drive) else {
                continue;
            };
            if volume_filter.is_some_and(|vf| !vf.eq_ignore_ascii_case(&norm_vol)) {
                continue;
            }
            let qroot = PathBuf::from(format!(r"{norm_vol}\.DiskPulseQuarantine"));
            if qroot.is_dir() {
                push_unique(qroot);
            }
        }
    } else if let Some(vf) = volume_filter {
        let qroot = PathBuf::from(format!(r"{vf}\.DiskPulseQuarantine"));
        if qroot.is_dir() {
            push_unique(qroot);
        }
    }

    if !user_context.local_app_data.trim().is_empty() {
        let user_q = PathBuf::from(&user_context.local_app_data)
            .join(USER_LOCAL_SAME_DRIVE_QUARANTINE_SUBDIR);
        if user_q.is_dir() {
            let matches_vol = volume_filter.is_none_or(|vf| {
                extract_canonical_volume_upper(&user_q.to_string_lossy())
                    .is_some_and(|v| v.eq_ignore_ascii_case(vf))
            });
            if matches_vol {
                push_unique(user_q);
            }
        }
    }
    let pd_q = PathBuf::from(r"C:\ProgramData\DiskPulse\Quarantine");
    if pd_q.is_dir() && volume_filter.is_none_or(|vf| vf.eq_ignore_ascii_case("C:")) {
        push_unique(pd_q);
    }

    roots
}

/// Scans on-disk DiskPulse quarantine staging roots (`<Vol>\.DiskPulseQuarantine\qrn-*`,
/// `%LOCALAPPDATA%\DiskPulse\Quarantine\qrn-*`, `C:\ProgramData\DiskPulse\Quarantine\qrn-*`) and
/// reconciles them against `QuarantineStore` so any directory lacking an `active` ledger entry is
/// surfaced as an orphaned quarantine directory.
pub(crate) fn discover_orphaned_quarantine_dirs(
    store: &QuarantineStore,
    volume_filter: Option<&str>,
    user_context: &core_protocol::UserContext,
    overrides: &CliRuntimeOverrides,
) -> Result<Vec<OrphanedQuarantineDirDto>, ActionError> {
    let roots = collect_quarantine_roots_to_probe(volume_filter, user_context, overrides);
    if roots.is_empty() {
        return Ok(Vec::new());
    }

    // Fail-Closed: NEVER silently default to an empty ledger when SQLite read fails, otherwise
    // active quarantine items still inside their recovery window would be misclassified as orphans.
    let all_records = store.list(&QuarantineFilter::default())?;
    let mut status_by_staged_norm: std::collections::HashMap<String, QuarantineItemStatus> =
        std::collections::HashMap::new();
    let mut status_by_id: std::collections::HashMap<String, QuarantineItemStatus> =
        std::collections::HashMap::new();
    for rec in all_records {
        let staged_norm = core_protocol::normalize_path_for_hash(&rec.staged_path);
        status_by_staged_norm
            .entry(staged_norm)
            .and_modify(|s| {
                if rec.status == QuarantineItemStatus::Active {
                    *s = QuarantineItemStatus::Active;
                }
            })
            .or_insert(rec.status);
        status_by_id
            .entry(rec.id.to_ascii_lowercase())
            .and_modify(|s| {
                if rec.status == QuarantineItemStatus::Active {
                    *s = QuarantineItemStatus::Active;
                }
            })
            .or_insert(rec.status);
    }

    let mut orphans = Vec::new();
    for root in roots {
        let Ok(root_meta) = fs::symlink_metadata(&root) else {
            continue;
        };
        if !root_meta.is_dir()
            || root_meta.file_type().is_symlink()
            || is_reparse_point(&root).unwrap_or(true)
        {
            continue;
        }
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        let root_str = root.to_string_lossy().into_owned();
        let vol = extract_canonical_volume_upper(&root_str).unwrap_or_else(|| "?".to_string());

        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.to_ascii_lowercase().starts_with("qrn-") {
                continue;
            }
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() || is_reparse_point(&p).unwrap_or(true) {
                continue;
            }
            let path_str = p.to_string_lossy().into_owned();
            let path_norm = core_protocol::normalize_path_for_hash(&path_str);

            let direct_status = status_by_staged_norm.get(&path_norm).copied().or_else(|| {
                if status_by_staged_norm.iter().any(|(k, st)| {
                    *st == QuarantineItemStatus::Active
                        && k.len() > path_norm.len()
                        && k.starts_with(path_norm.as_str())
                        && k.as_bytes()[path_norm.len()] == b'\\'
                }) {
                    return Some(QuarantineItemStatus::Active);
                }
                status_by_id.get(&name.to_ascii_lowercase()).copied()
            });

            if direct_status == Some(QuarantineItemStatus::Active) {
                continue;
            }

            let ledger_status = match direct_status {
                Some(QuarantineItemStatus::Purged) => "purged_in_ledger",
                Some(QuarantineItemStatus::Restored) => "restored_in_ledger",
                _ => "missing_from_ledger",
            };

            let space = measure_path_space_readonly(&p);
            let file_count = count_regular_files_no_reparse(&p);
            let modified_time_ms = metadata_mtime_unix_ms(&meta);

            orphans.push(OrphanedQuarantineDirDto {
                dir_name: name,
                path: path_str,
                volume: vol.clone(),
                quarantine_root: root_str.clone(),
                allocated_bytes: space.allocated_bytes,
                logical_bytes: space.logical_bytes,
                file_count,
                modified_time_ms,
                ledger_status: ledger_status.to_string(),
            });
        }
    }

    orphans.sort_by(|a, b| {
        b.allocated_bytes
            .cmp(&a.allocated_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    Ok(orphans)
}

pub fn compute_quarantine_gc_hash(items: &[OrphanedQuarantineDirDto]) -> String {
    #[derive(Serialize)]
    struct CanonicalItem<'a> {
        dir_name: &'a str,
        path: &'a str,
        allocated_bytes: u64,
    }
    #[derive(Serialize)]
    struct CanonicalPayload<'a> {
        schema_version: u32,
        items: Vec<CanonicalItem<'a>>,
    }
    let mut ordered: Vec<&OrphanedQuarantineDirDto> = items.iter().collect();
    ordered.sort_by(|a, b| a.path.cmp(&b.path));
    let payload = CanonicalPayload {
        schema_version: 1,
        items: ordered
            .into_iter()
            .map(|it| CanonicalItem {
                dir_name: &it.dir_name,
                path: &it.path,
                allocated_bytes: it.allocated_bytes,
            })
            .collect(),
    };
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

#[cfg(windows)]
fn clear_readonly_attribute_if_needed(path: &Path) {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_READONLY, FILE_FLAGS_AND_ATTRIBUTES,
        INVALID_FILE_ATTRIBUTES,
    };
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    if attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY.0) != 0 {
        let cleared = FILE_FLAGS_AND_ATTRIBUTES(attrs & !FILE_ATTRIBUTE_READONLY.0);
        let _ = unsafe { SetFileAttributesW(PCWSTR(wide.as_ptr()), cleared) };
    }
}

#[cfg(not(windows))]
fn clear_readonly_attribute_if_needed(_path: &Path) {}

#[cfg(windows)]
fn is_metadata_directory_entry(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
    (meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY) != 0
}

#[cfg(not(windows))]
fn is_metadata_directory_entry(meta: &fs::Metadata) -> bool {
    meta.is_dir()
}

fn remove_tree_no_reparse(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("无法读取目标元数据: {e}"))?;
    if meta.file_type().is_symlink() || is_reparse_point(path).unwrap_or(true) {
        return Err("拒绝删除符号链接或重解析点".to_string());
    }
    if meta.is_file() {
        clear_readonly_attribute_if_needed(path);
        return fs::remove_file(path).map_err(|e| format!("删除文件失败: {e}"));
    }
    if !meta.is_dir() {
        return Err("目标既不是普通文件也不是普通目录".to_string());
    }
    let mut stack: Vec<(PathBuf, bool)> = vec![(path.to_path_buf(), false)];
    while let Some((cur, visited)) = stack.pop() {
        if visited {
            clear_readonly_attribute_if_needed(&cur);
            fs::remove_dir(&cur).map_err(|e| format!("删除目录 '{}' 失败: {e}", cur.display()))?;
            continue;
        }
        stack.push((cur.clone(), true));
        let entries =
            fs::read_dir(&cur).map_err(|e| format!("读取目录 '{}' 失败: {e}", cur.display()))?;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| format!("枚举目录项失败: {e}"))?;
            let child = entry.path();
            let cm = fs::symlink_metadata(&child)
                .map_err(|e| format!("读取子项 '{}' 元数据失败: {e}", child.display()))?;
            // Fail-Closed: if reparse-point attributes cannot be verified, refuse to recurse.
            let child_is_reparse = is_reparse_point(&child).map_err(|e| {
                format!(
                    "无法校验子项 '{}' 重解析点属性（Fail-Closed 中止）: {e}",
                    child.display()
                )
            })?;
            if cm.file_type().is_symlink() || child_is_reparse {
                // On Windows, `Metadata::is_dir()` returns `false` for directory symlinks and NTFS
                // junctions obtained via `symlink_metadata`; inspect `FILE_ATTRIBUTE_DIRECTORY`
                // directly so directory reparse points use `RemoveDirectoryW` (`fs::remove_dir`).
                if is_metadata_directory_entry(&cm) {
                    fs::remove_dir(&child)
                        .map_err(|e| format!("移除子重解析点 '{}' 失败: {e}", child.display()))?;
                } else {
                    fs::remove_file(&child)
                        .map_err(|e| format!("移除子符号链接 '{}' 失败: {e}", child.display()))?;
                }
                continue;
            }
            if cm.is_dir() {
                stack.push((child, false));
            } else {
                clear_readonly_attribute_if_needed(&child);
                fs::remove_file(&child)
                    .map_err(|e| format!("删除文件 '{}' 失败: {e}", child.display()))?;
            }
        }
    }
    Ok(())
}

/// Executes controlled two-stage `diskpulse-cli quarantine gc` to reclaim orphaned `qrn-*`
/// quarantine directories that are no longer tracked as `active` in SQLite.
pub fn execute_quarantine_gc(
    args: &QuarantineGcArgs,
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
    let env = resolve_env_context(overrides);
    let vol_opt = match args.volume.as_deref() {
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

    // Acquire `autopilot.lock` BEFORE reading the quarantine ledger and probing on-disk orphan
    // directories when `--execute` is requested, eliminating TOCTOU races with concurrent
    // quarantine moves or restores.
    let _exec_lock = if args.execute {
        match AutopilotFileLock::try_acquire_in_data_dir(&data_dir) {
            Ok(l) => Some(l),
            Err(err) => {
                return CliExecutionResult::err(
                    autopilot_exit_codes::LOCK_BUSY_OR_UNAVAILABLE,
                    format!("无法获取并发执行锁 autopilot.lock: {err}"),
                );
            }
        }
    } else {
        None
    };

    let store = match QuarantineStore::open_in_data_dir(&data_dir) {
        Ok(s) => s,
        Err(err) => {
            return CliExecutionResult::err(
                action_error_to_cli_exit_code(&err),
                format!("打开隔离区台账失败: {err}"),
            );
        }
    };

    let all_orphans = match discover_orphaned_quarantine_dirs(
        &store,
        vol_opt.as_deref(),
        &user_context,
        overrides,
    ) {
        Ok(list) => list,
        Err(err) => {
            return CliExecutionResult::err(
                action_error_to_cli_exit_code(&err),
                format!("读取隔离区台账核对孤儿目录失败（Fail-Closed 中止）: {err}"),
            );
        }
    };

    let selected: Vec<OrphanedQuarantineDirDto> = if !args.names.is_empty() {
        let mut matched = Vec::new();
        for want in &args.names {
            let found: Vec<_> = all_orphans
                .iter()
                .filter(|o| o.dir_name.eq_ignore_ascii_case(want))
                .cloned()
                .collect();
            if found.is_empty() {
                return CliExecutionResult::err(
                    autopilot_exit_codes::INVALID_ARGS,
                    format!("未找到无台账孤儿隔离目录 '{want}'"),
                );
            }
            matched.extend(found);
        }
        matched
    } else {
        all_orphans
    };

    let gc_hash = compute_quarantine_gc_hash(&selected);
    let maybe_redact_p = |raw: &str| {
        if args.redact_paths {
            redact_path(raw, &env, Some(&user_context.user_profile))
        } else {
            raw.to_string()
        }
    };

    if !args.execute {
        let total_reclaim: u64 = selected.iter().map(|i| i.allocated_bytes).sum();
        let items: Vec<QuarantineGcTargetDto> = selected
            .iter()
            .map(|o| QuarantineGcTargetDto {
                dir_name: o.dir_name.clone(),
                path: maybe_redact_p(&o.path),
                volume: o.volume.clone(),
                allocated_bytes: o.allocated_bytes,
                logical_bytes: o.logical_bytes,
                file_count: o.file_count,
                ledger_status: o.ledger_status.clone(),
                status: "dry_run_ready".to_string(),
                message: Some("无台账孤儿隔离目录：回收后将永久释放所在卷空间".to_string()),
            })
            .collect();
        let hint = if selected.is_empty() {
            None
        } else {
            let selector = if !args.names.is_empty() {
                args.names
                    .iter()
                    .map(|n| format!("--name {n}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            } else {
                "--all".to_string()
            };
            let vol_part = vol_opt
                .as_deref()
                .map(|v| format!(" --volume {v}"))
                .unwrap_or_default();
            Some(format!(
                "diskpulse-cli quarantine gc {selector}{vol_part} --confirm-gc-hash {gc_hash} --execute --json"
            ))
        };
        let report = QuarantineGcReportDto {
            schema_version: 1,
            dry_run: true,
            paths_redacted: args.redact_paths,
            gc_hash,
            selected_count: selected.len(),
            removed_count: 0,
            failed_count: 0,
            reclaimed_bytes: total_reclaim,
            execute_command_hint: hint,
            items,
            warnings: Vec::new(),
        };
        return CliExecutionResult::ok(format_quarantine_gc(
            &report,
            args.format,
            args.compact_json,
        ));
    }

    let provided_hash = args.confirm_gc_hash.as_deref().unwrap_or("").trim();
    if !provided_hash.eq_ignore_ascii_case(&gc_hash) {
        return CliExecutionResult::err(
            autopilot_exit_codes::POLICY_OR_GUARD_DENIED,
            format!(
                "安全门禁拒绝：--confirm-gc-hash 不匹配（孤儿目录集合可能已变更；期望 {gc_hash}，收到 {provided_hash}）。请重新运行不带 --execute 的预演核对最新指纹。"
            ),
        );
    }

    if selected.is_empty() {
        let report = QuarantineGcReportDto {
            schema_version: 1,
            dry_run: false,
            paths_redacted: args.redact_paths,
            gc_hash,
            selected_count: 0,
            removed_count: 0,
            failed_count: 0,
            reclaimed_bytes: 0,
            execute_command_hint: None,
            items: Vec::new(),
            warnings: Vec::new(),
        };
        return CliExecutionResult::ok(format_quarantine_gc(
            &report,
            args.format,
            args.compact_json,
        ));
    }

    let default_rm = WindowsRestartManager;
    let lock_inspector: &dyn LockInspector = match &overrides.lock_inspector {
        Some(l) => l.as_ref(),
        None => &default_rm,
    };
    let mut audit_store = AuditLogStore::open_in_data_dir(&data_dir).ok();
    let now_ms = current_epoch_ms(overrides);
    let gc_hash_short = &gc_hash[..gc_hash.len().min(16)];

    let mut removed_count = 0usize;
    let mut failed_count = 0usize;
    let mut reclaimed_bytes = 0u64;
    let mut warnings = Vec::new();
    let mut outcomes = Vec::with_capacity(selected.len());

    for item in &selected {
        let target_path = Path::new(&item.path);
        let parent_ok = target_path.parent().is_some_and(|p| {
            overrides
                .quarantine_cross_drive_root_override
                .as_ref()
                .is_some_and(|ov| {
                    core_protocol::normalize_path_for_hash(&p.to_string_lossy())
                        == core_protocol::normalize_path_for_hash(&ov.to_string_lossy())
                })
                || is_valid_quarantine_root_dir(p)
        });
        let name_ok = item.dir_name.to_ascii_lowercase().starts_with("qrn-");
        if !parent_ok || !name_ok {
            failed_count += 1;
            let msg = "安全护栏拒绝：目标不在合法 DiskPulse 隔离根或目录名非 qrn-*".to_string();
            if let Some(ref mut audit) = audit_store {
                let _ = audit.append(
                    &NewAuditLog::failure(
                        AuditActionType::GuardBlocked,
                        &item.path,
                        format!("quarantine gc blocked (gc_hash={gc_hash_short}): {msg}"),
                    )
                    .with_created_at(now_ms),
                );
            }
            warnings.push(format!("跳过 '{}': {msg}", item.dir_name));
            outcomes.push(QuarantineGcTargetDto {
                dir_name: item.dir_name.clone(),
                path: maybe_redact_p(&item.path),
                volume: item.volume.clone(),
                allocated_bytes: item.allocated_bytes,
                logical_bytes: item.logical_bytes,
                file_count: item.file_count,
                ledger_status: item.ledger_status.clone(),
                status: "blocked".to_string(),
                message: Some(msg),
            });
            continue;
        }

        // Fail-Closed Restart Manager lock check before permanent orphan deletion.
        match lock_inspector.inspect_path(target_path, &LockCheckOptions::default()) {
            Ok(lock_report) => {
                if let Err(lock_err) = lock_report.ensure_unlocked() {
                    failed_count += 1;
                    let raw_msg = format!("孤儿目录正被进程占用，拒绝删除: {lock_err}");
                    if let Some(ref mut audit) = audit_store {
                        let _ = audit.append(
                            &NewAuditLog::failure(
                                AuditActionType::LockCheckBlocked,
                                &item.path,
                                format!("quarantine gc lock blocked (gc_hash={gc_hash_short}): {raw_msg}"),
                            )
                            .with_created_at(now_ms),
                        );
                    }
                    let msg = if args.redact_paths {
                        redact_embedded_paths_in_text(&raw_msg, &env)
                    } else {
                        raw_msg
                    };
                    warnings.push(format!("跳过 '{}': {msg}", item.dir_name));
                    outcomes.push(QuarantineGcTargetDto {
                        dir_name: item.dir_name.clone(),
                        path: maybe_redact_p(&item.path),
                        volume: item.volume.clone(),
                        allocated_bytes: item.allocated_bytes,
                        logical_bytes: item.logical_bytes,
                        file_count: item.file_count,
                        ledger_status: item.ledger_status.clone(),
                        status: "locked".to_string(),
                        message: Some(msg),
                    });
                    continue;
                }
            }
            Err(err) => {
                failed_count += 1;
                let raw_msg = format!("占用检查失败（Fail-Closed 拒绝删除）: {err}");
                if let Some(ref mut audit) = audit_store {
                    let _ = audit.append(
                        &NewAuditLog::failure(
                            AuditActionType::LockCheckBlocked,
                            &item.path,
                            format!("quarantine gc lock check error (gc_hash={gc_hash_short}): {raw_msg}"),
                        )
                        .with_created_at(now_ms),
                    );
                }
                let msg = if args.redact_paths {
                    redact_embedded_paths_in_text(&raw_msg, &env)
                } else {
                    raw_msg
                };
                warnings.push(format!("跳过 '{}': {msg}", item.dir_name));
                outcomes.push(QuarantineGcTargetDto {
                    dir_name: item.dir_name.clone(),
                    path: maybe_redact_p(&item.path),
                    volume: item.volume.clone(),
                    allocated_bytes: item.allocated_bytes,
                    logical_bytes: item.logical_bytes,
                    file_count: item.file_count,
                    ledger_status: item.ledger_status.clone(),
                    status: "failed".to_string(),
                    message: Some(msg),
                });
                continue;
            }
        }

        match remove_tree_no_reparse(target_path) {
            Ok(()) => {
                removed_count += 1;
                reclaimed_bytes = reclaimed_bytes.saturating_add(item.allocated_bytes);
                if let Some(ref mut audit) = audit_store {
                    let _ = audit.append(
                        &NewAuditLog::success(
                            AuditActionType::QuarantinePurge,
                            &item.path,
                            format!(
                                "quarantine gc removed orphan '{}' (ledger_status={}, gc_hash={gc_hash_short})",
                                item.dir_name, item.ledger_status
                            ),
                            item.allocated_bytes,
                        )
                        .with_created_at(now_ms),
                    );
                }
                outcomes.push(QuarantineGcTargetDto {
                    dir_name: item.dir_name.clone(),
                    path: maybe_redact_p(&item.path),
                    volume: item.volume.clone(),
                    allocated_bytes: item.allocated_bytes,
                    logical_bytes: item.logical_bytes,
                    file_count: item.file_count,
                    ledger_status: item.ledger_status.clone(),
                    status: "removed".to_string(),
                    message: None,
                });
            }
            Err(err) => {
                failed_count += 1;
                if let Some(ref mut audit) = audit_store {
                    let _ = audit.append(
                        &NewAuditLog::failure(
                            AuditActionType::QuarantinePurge,
                            &item.path,
                            format!(
                                "quarantine gc failed for orphan '{}' (gc_hash={gc_hash_short}): {err}",
                                item.dir_name
                            ),
                        )
                        .with_created_at(now_ms),
                    );
                }
                let msg = if args.redact_paths {
                    redact_embedded_paths_in_text(&err, &env)
                } else {
                    err
                };
                warnings.push(format!("回收孤儿目录 '{}' 失败: {msg}", item.dir_name));
                outcomes.push(QuarantineGcTargetDto {
                    dir_name: item.dir_name.clone(),
                    path: maybe_redact_p(&item.path),
                    volume: item.volume.clone(),
                    allocated_bytes: item.allocated_bytes,
                    logical_bytes: item.logical_bytes,
                    file_count: item.file_count,
                    ledger_status: item.ledger_status.clone(),
                    status: "failed".to_string(),
                    message: Some(msg),
                });
            }
        }
    }

    let report = QuarantineGcReportDto {
        schema_version: 1,
        dry_run: false,
        paths_redacted: args.redact_paths,
        gc_hash,
        selected_count: selected.len(),
        removed_count,
        failed_count,
        reclaimed_bytes,
        execute_command_hint: None,
        items: outcomes,
        warnings,
    };
    let exit_code = if failed_count > 0 && removed_count == 0 {
        autopilot_exit_codes::POLICY_OR_GUARD_DENIED
    } else if failed_count > 0 {
        autopilot_exit_codes::PARTIAL
    } else {
        autopilot_exit_codes::SUCCESS
    };
    CliExecutionResult::with_code(
        exit_code,
        format_quarantine_gc(&report, args.format, args.compact_json),
        String::new(),
    )
}

fn format_quarantine_gc(
    r: &QuarantineGcReportDto,
    format: OutputFormat,
    compact_json: bool,
) -> String {
    match format {
        OutputFormat::Json => {
            if compact_json {
                serde_json::to_string(r).unwrap_or_default()
            } else {
                serde_json::to_string_pretty(r).unwrap_or_default()
            }
        }
        OutputFormat::Markdown => {
            let mut out = format!(
                "# DiskPulse 孤儿隔离目录回收{} ({} 项)\n\n- 指纹 (`gc_hash`)：`{}`\n- 已回收：{} | 失败：{} | 释放体积：{}\n\n",
                if r.dry_run { "预演 (Dry-run)" } else { "回执" },
                r.selected_count,
                r.gc_hash,
                r.removed_count,
                r.failed_count,
                format_bytes_human(r.reclaimed_bytes),
            );
            if !r.items.is_empty() {
                out.push_str("| 目录名 | 卷 | 体积 | 台账状态 | 执行状态 | 路径 |\n| :--- | :--- | ---: | :--- | :--- | :--- |\n");
                for it in &r.items {
                    out.push_str(&format!(
                        "| `{}` | {} | {} | {} | {} | `{}` |\n",
                        it.dir_name,
                        it.volume,
                        format_bytes_human(it.allocated_bytes),
                        it.ledger_status,
                        it.status,
                        it.path.replace('`', "'")
                    ));
                }
            }
            if let Some(ref hint) = r.execute_command_hint {
                out.push_str(&format!("\n确认执行命令：\n```powershell\n{hint}\n```\n"));
            }
            out
        }
        OutputFormat::Table => {
            let mut out = format!(
                "DiskPulse Quarantine GC [dry_run={}, selected={}, removed={}, failed={}, reclaimed={}, gc_hash={}]\n",
                r.dry_run,
                r.selected_count,
                r.removed_count,
                r.failed_count,
                format_bytes_human(r.reclaimed_bytes),
                r.gc_hash,
            );
            for it in &r.items {
                out.push_str(&format!(
                    "  [{}] {} | {:>10} | {} | {}\n",
                    it.status,
                    it.dir_name,
                    format_bytes_human(it.allocated_bytes),
                    it.ledger_status,
                    it.path
                ));
            }
            out
        }
    }
}
