//! Desktop-side dormant project build-artifact discovery (`E4.2b`, Spec 08 §4.2–§4.3 & §7.1).
//!
//! Wraps [`core_rules::discover_dormant_artifacts`] (zero secondary disk traversal) and layers:
//! 1. Persistent user ignored paths (exact match, ancestor match, and strict `\` descendant match).
//! 2. Optional V1.5 USN Change Journal coverage & rolling-window (10m / 1h) recent-write overlay
//!    (zero UAC; gracefully degrades when the sentinel service is unavailable).
//! 3. Windows Restart Manager occupancy inspection with explicit handling of the default `4096`
//!    files / depth `16` `truncated` boundary, permission errors, and failures — never labeling an
//!    incomplete or failed check as "confirmed unlocked".
//!
//! **Safety invariant**: Discovered dormant artifacts are NEVER mapped to `RiskLevel::Safe` and
//! may only be routed to dual-mode honest quarantine in V1.6 (`DormantProjectArtifacts`).

use std::path::Path;

use core_actions::{
    is_permission_denied_action_error, path_requires_elevation_for_mutation, LockCheckOptions,
    LockInspector, WindowsRestartManager, DEFAULT_LOCK_CHECK_MAX_DEPTH,
    DEFAULT_LOCK_CHECK_MAX_FILES,
};
use core_protocol::{
    compute_path_hash, normalize_path_for_hash, normalize_volume, IpcErrorCode, SurgeContributor,
    SurgeWindowKind, UsnJournalState, UsnTelemetrySnapshot,
};
use core_rules::{
    discover_dormant_artifacts, ArtifactConfidence, ArtifactEvidence, ArtifactHardlinkInfo,
    DormantDiscoveryConfig, ProjectActivity, ProjectEcosystem, DEFAULT_DORMANT_MIN_BYTES,
    DEFAULT_DORMANT_MIN_DAYS,
};
use serde::{Deserialize, Serialize};

use crate::actions::LockingProcessDto;
use crate::dto::{encode_path_hash, find_ignored_descendants, is_path_ignored, CommandError};
use crate::state::DesktopState;

/// Request payload for `discover_dormant_projects` (Spec 08 §7.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoverDormantProjectsRequest {
    /// Target scanned volume (e.g. `"C:"` or `"D:"`).
    pub volume: String,
    /// Minimum inactivity age in days (defaults to `30`; presets `7/14/30/60/90/180/365`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_dormant_days: Option<u32>,
    /// Minimum deduplicated physical allocated bytes (defaults to `1 MiB`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_bytes: Option<u64>,
    /// Optional ecosystem allowlist (`None` or empty means all 5 ecosystems).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystems: Option<Vec<ProjectEcosystem>>,
    /// Whether to include artifacts whose project activity time could not be determined.
    /// Defaults to `true` (always returned as `Low` confidence with `default_selected = false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_unknown_activity: Option<bool>,
}

/// USN Change Journal coverage classification for the target volume during dormant discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DormantUsnCoverage {
    /// Sentinel service is online and actively tracking this volume's USN journal.
    Tracking,
    /// Sentinel service is monitoring this volume, but journal coverage is incomplete/degraded
    /// (`catching_up`, `baseline_scanning`, `journal_inactive`, `error`) or telemetry errored.
    /// Triggers `ActivityDegradeReason::UsnCoverageInsufficient` (`Low` confidence, unchecked).
    Insufficient,
    /// Sentinel service is running but not configured to watch this volume.
    NotWatched,
    /// Volume filesystem does not support NTFS USN Change Journal.
    NonNtfs,
    /// Sentinel service is not installed/running (V1 on-demand Helper mode).
    Unavailable,
}

/// Effective post-overlay activity state for a discovered dormant artifact root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DormantActivityStatus {
    /// One or more locking processes hold open handles inside the artifact root.
    Running,
    /// USN rolling window (10m / 1h) detected recent writes under the project or artifact root.
    RecentlyActiveUsn,
    /// Project activity timestamp could not be determined.
    Unknown,
    /// Meets the dormancy threshold with no active locking or USN recent-write overlay.
    Dormant,
}

/// Outcome classification of the Restart Manager occupancy check for an artifact root.
///
/// Only [`Self::Clear`] may be treated as "confirmed unlocked" (`is_confirmed_unlocked == true`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DormantLockCheckStatus {
    /// Full traversal completed (`truncated == false`) with zero locking processes.
    Clear,
    /// One or more locking processes were detected (`processes` non-empty).
    Locked,
    /// Zero locking processes detected so far, but traversal hit the `4096` files / depth `16` cap
    /// (`truncated == true`). MUST NOT be labeled as confirmed unlocked.
    IncompleteTruncated,
    /// Inspection failed due to insufficient permissions. MUST NOT be labeled as confirmed unlocked.
    PermissionDenied,
    /// Inspection failed due to an I/O, missing-path, or Restart Manager error.
    Failed,
}

/// Restart Manager occupancy preflight report attached to a single dormant artifact candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DormantLockCheckDto {
    pub status: DormantLockCheckStatus,
    /// Strictly `true` ONLY when `status == DormantLockCheckStatus::Clear`.
    pub is_confirmed_unlocked: bool,
    pub scanned_file_count: usize,
    pub max_files_limit: usize,
    pub max_depth_limit: usize,
    pub truncated: bool,
    pub processes: Vec<LockingProcessDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

/// Single discovered dormant project build-artifact candidate enriched with desktop overlays.
///
/// Intentionally omits `RiskLevel::Safe` and any direct-delete flag: V1.6 allows quarantine only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DormantArtifactItemDto {
    pub path_hash: String,
    pub artifact_path: String,
    pub project_root_path: String,
    pub artifact_name: String,
    pub project_name: String,
    pub ecosystem: ProjectEcosystem,
    pub ecosystem_label: String,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub detection_confidence: ArtifactConfidence,
    pub activity: ProjectActivity,
    pub activity_status: DormantActivityStatus,
    /// Final default selection after rule confidence, activity degradation, USN recent writes,
    /// and Restart Manager lock-check overlays.
    pub default_selected: bool,
    /// Always `true` in V1.6 (dual-mode honest quarantine only; never direct-delete).
    pub quarantine_only: bool,
    /// Best-effort advisory whether mutating this path may require administrator elevation.
    pub requires_elevation: bool,
    pub usn_recent_write: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usn_recent_write_window: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usn_recent_write_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usn_recent_write_delta_bytes: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_usn_event_at_ms: Option<i64>,
    pub lock_check: DormantLockCheckDto,
    pub hardlinks: ArtifactHardlinkInfo,
    pub evidence: ArtifactEvidence,
    pub warnings: Vec<String>,
}

/// Aggregated response returned by `discover_dormant_projects` (Spec 08 §4.2 & §7.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DormantProjectsReportDto {
    pub volume: String,
    pub scan_generation: u64,
    pub now_unix_ms: i64,
    pub min_dormant_days: u32,
    pub min_bytes: u64,
    pub walk_errors: u64,
    pub usn_coverage: DormantUsnCoverage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usn_note: Option<String>,
    pub items: Vec<DormantArtifactItemDto>,
    pub total_allocated_bytes: u64,
    pub default_selected_allocated_bytes: u64,
    pub folded_nested_total: u32,
    pub skipped_active_count: u32,
    pub skipped_below_min_bytes_count: u32,
    pub skipped_ecosystem_count: u32,
    pub skipped_unknown_activity_count: u32,
    pub skipped_ignored_count: u32,
    pub running_count: u32,
    pub recently_active_usn_count: u32,
    pub incomplete_lock_check_count: u32,
    pub shared_hardlink_count: u32,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
struct UsnWriteHint {
    window: &'static str,
    frn: u64,
    raw_path: String,
    norm_path: String,
    delta_bytes: i64,
}

#[derive(Debug, Clone)]
struct ResolvedUsnOverlay {
    coverage: DormantUsnCoverage,
    coverage_insufficient: bool,
    note: Option<String>,
    last_event_at_ms: Option<i64>,
    recent_writes: Vec<UsnWriteHint>,
}

impl DesktopState {
    /// Discovers dormant project build artifacts over the already-scanned in-memory tree for a
    /// single volume, layering ignored paths, USN rolling-window writes, and Restart Manager lock
    /// checks (zero secondary disk traversal, zero UAC; Spec 08 §4.2–§4.3 & §7.1).
    pub fn discover_dormant_projects(
        &self,
        req: &DiscoverDormantProjectsRequest,
    ) -> Result<DormantProjectsReportDto, CommandError> {
        let rm = WindowsRestartManager;
        self.discover_dormant_projects_with(req, &rm, None)
    }

    /// Testable entry point allowing dependency injection of [`LockInspector`] and deterministic
    /// reference wall-clock `now_unix_ms`.
    pub(crate) fn discover_dormant_projects_with<L: LockInspector>(
        &self,
        req: &DiscoverDormantProjectsRequest,
        lock_inspector: &L,
        now_unix_ms: Option<i64>,
    ) -> Result<DormantProjectsReportDto, CommandError> {
        let canonical_vol = normalize_volume(&req.volume)
            .map_err(|err| CommandError::new("invalid_request", err.to_string()))?;
        let min_dormant_days = req.min_dormant_days.unwrap_or(DEFAULT_DORMANT_MIN_DAYS);
        let min_bytes = req.min_bytes.unwrap_or(DEFAULT_DORMANT_MIN_BYTES);
        let include_unknown_activity = req.include_unknown_activity.unwrap_or(true);
        let ecosystems = req.ecosystems.clone().filter(|list| !list.is_empty());

        // 1. Collect ignore list and USN telemetry BEFORE acquiring `cached_scans` lock.
        let ignored_paths = self.ignored_paths_snapshot();
        let usn_overlay = self.resolve_usn_overlay(&canonical_vol);

        let config = DormantDiscoveryConfig {
            min_dormant_days,
            min_bytes,
            ecosystems,
            include_unknown_activity,
            usn_coverage_insufficient: usn_overlay.coverage_insufficient,
            now_unix_ms,
        };

        // 2. Run pure in-memory discovery under `cached_scans` -> `rule_engine` read locks.
        let (scan_generation, raw_report, frn_pairs) = {
            let cache = self
                .cached_scans()
                .read()
                .map_err(|_| CommandError::new("internal_error", "cached_scans lock poisoned"))?;
            let Some(cached) = cache.get(&canonical_vol) else {
                return Err(CommandError::new(
                    "not_scanned",
                    format!("卷 {canonical_vol} 尚未在当前会话扫描，请先执行扫描后再检索休眠项目"),
                ));
            };
            let engine = self
                .rule_engine()
                .read()
                .map_err(|_| CommandError::new("internal_error", "rule_engine lock poisoned"))?;
            let report = discover_dormant_artifacts(&cached.tree, engine.blacklist(), &config);
            let frns: Vec<(Option<u64>, Option<u64>)> = report
                .artifacts
                .iter()
                .map(|a| {
                    let art_frn = cached.tree.get(a.node_id).and_then(|n| n.frn);
                    let proj_frn = cached.tree.get(a.project_root_id).and_then(|n| n.frn);
                    (art_frn, proj_frn)
                })
                .collect();
            (cached.scan_generation, report, frns)
        };

        // 3. Apply ignore filtering, USN recent-write overlay, and Restart Manager inspection.
        let lock_opts = LockCheckOptions::default();
        let mut items = Vec::with_capacity(raw_report.artifacts.len());
        let mut skipped_ignored_count = 0u32;
        let mut running_count = 0u32;
        let mut recently_active_usn_count = 0u32;
        let mut incomplete_lock_check_count = 0u32;
        let mut shared_hardlink_count = 0u32;
        let mut folded_nested_total = 0u32;
        let mut total_allocated_bytes = 0u64;
        let mut default_selected_allocated_bytes = 0u64;

        for (mut artifact, (art_frn, proj_frn)) in raw_report.artifacts.into_iter().zip(frn_pairs) {
            // Filter if artifact itself, an ancestor (e.g. project root), or any strict descendant
            // is present in the persistent ignore list.
            if is_path_ignored(&artifact.artifact_path, &ignored_paths)
                || !find_ignored_descendants(&artifact.artifact_path, &ignored_paths).is_empty()
            {
                skipped_ignored_count = skipped_ignored_count.saturating_add(1);
                continue;
            }

            let norm_artifact = normalize_path_for_hash(&artifact.artifact_path);
            let norm_project = normalize_path_for_hash(&artifact.project_root_path);
            let usn_match = match_usn_recent_write(
                &usn_overlay.recent_writes,
                &norm_project,
                &norm_artifact,
                proj_frn,
                art_frn,
            );

            let (
                usn_recent_write,
                usn_recent_write_window,
                usn_recent_write_path,
                usn_recent_write_delta_bytes,
                last_usn_event_at_ms,
            ) = if let Some(hit) = usn_match {
                let win_label = if hit.window == "10m" {
                    "近 10 分钟"
                } else {
                    "近 1 小时"
                };
                artifact.warnings.push(format!(
                    "USN 滚动窗（{win_label}）检测到「{}」有近期写入，已标记为「刚刚活跃」并取消默认勾选。",
                    hit.raw_path
                ));
                (
                    true,
                    Some(hit.window.to_string()),
                    Some(hit.raw_path.clone()),
                    Some(hit.delta_bytes),
                    usn_overlay.last_event_at_ms,
                )
            } else {
                (false, None, None, None, None)
            };

            let artifact_path_ref = Path::new(&artifact.artifact_path);
            let mut requires_elevation =
                path_requires_elevation_for_mutation(artifact_path_ref, self.user_context());

            let lock_check =
                self.inspect_dormant_artifact_locks(artifact_path_ref, lock_inspector, &lock_opts);
            match lock_check.status {
                DormantLockCheckStatus::Clear => {}
                DormantLockCheckStatus::Locked => {
                    running_count = running_count.saturating_add(1);
                    if let Some(ref note) = lock_check.note {
                        artifact.warnings.push(note.clone());
                    }
                }
                DormantLockCheckStatus::IncompleteTruncated => {
                    incomplete_lock_check_count = incomplete_lock_check_count.saturating_add(1);
                    if let Some(ref note) = lock_check.note {
                        artifact.warnings.push(note.clone());
                    }
                }
                DormantLockCheckStatus::PermissionDenied => {
                    requires_elevation = true;
                    incomplete_lock_check_count = incomplete_lock_check_count.saturating_add(1);
                    if let Some(ref note) = lock_check.note {
                        artifact.warnings.push(note.clone());
                    }
                }
                DormantLockCheckStatus::Failed => {
                    incomplete_lock_check_count = incomplete_lock_check_count.saturating_add(1);
                    if let Some(ref note) = lock_check.note {
                        artifact.warnings.push(note.clone());
                    }
                }
            }

            let activity_status = if lock_check.status == DormantLockCheckStatus::Locked {
                DormantActivityStatus::Running
            } else if usn_recent_write {
                DormantActivityStatus::RecentlyActiveUsn
            } else if artifact.activity.last_activity_ms.is_none() {
                DormantActivityStatus::Unknown
            } else {
                DormantActivityStatus::Dormant
            };

            if usn_recent_write {
                recently_active_usn_count = recently_active_usn_count.saturating_add(1);
            }
            if artifact.hardlinks.has_shared_hardlinks {
                shared_hardlink_count = shared_hardlink_count.saturating_add(1);
            }

            let default_selected = artifact.default_selected
                && !usn_recent_write
                && lock_check.status == DormantLockCheckStatus::Clear;

            total_allocated_bytes = total_allocated_bytes.saturating_add(artifact.allocated_bytes);
            if default_selected {
                default_selected_allocated_bytes =
                    default_selected_allocated_bytes.saturating_add(artifact.allocated_bytes);
            }
            folded_nested_total =
                folded_nested_total.saturating_add(artifact.evidence.folded_nested_count);

            let path_hash = encode_path_hash(compute_path_hash(&artifact.artifact_path));
            let ecosystem_label = artifact.ecosystem.display_name().to_string();

            items.push(DormantArtifactItemDto {
                path_hash,
                artifact_path: artifact.artifact_path,
                project_root_path: artifact.project_root_path,
                artifact_name: artifact.artifact_name,
                project_name: artifact.project_name,
                ecosystem: artifact.ecosystem,
                ecosystem_label,
                allocated_bytes: artifact.allocated_bytes,
                logical_bytes: artifact.logical_bytes,
                file_count: artifact.file_count,
                dir_count: artifact.dir_count,
                detection_confidence: artifact.detection_confidence,
                activity: artifact.activity,
                activity_status,
                default_selected,
                quarantine_only: true,
                requires_elevation,
                usn_recent_write,
                usn_recent_write_window,
                usn_recent_write_path,
                usn_recent_write_delta_bytes,
                last_usn_event_at_ms,
                lock_check,
                hardlinks: artifact.hardlinks,
                evidence: artifact.evidence,
                warnings: artifact.warnings,
            });
        }

        let mut report_warnings = Vec::new();
        if let Some(ref note) = usn_overlay.note {
            if matches!(
                usn_overlay.coverage,
                DormantUsnCoverage::Insufficient | DormantUsnCoverage::NonNtfs
            ) {
                report_warnings.push(note.clone());
            }
        }
        if incomplete_lock_check_count > 0 {
            report_warnings.push(format!(
                "有 {incomplete_lock_check_count} 项休眠产物的占用检查未完整完成（可能触及 {DEFAULT_LOCK_CHECK_MAX_FILES} 文件 / 深度 {DEFAULT_LOCK_CHECK_MAX_DEPTH} 上限或权限不足），不可视为确认无占用，已自动取消默认勾选。"
            ));
        }
        if recently_active_usn_count > 0 {
            report_warnings.push(format!(
                "有 {recently_active_usn_count} 项在 USN 滚动窗内存在近期写入，已标记为「刚刚活跃」并取消默认勾选。"
            ));
        }

        Ok(DormantProjectsReportDto {
            volume: canonical_vol,
            scan_generation,
            now_unix_ms: raw_report.now_unix_ms,
            min_dormant_days: raw_report.min_dormant_days,
            min_bytes: raw_report.min_bytes,
            walk_errors: raw_report.walk_errors,
            usn_coverage: usn_overlay.coverage,
            usn_note: usn_overlay.note,
            items,
            total_allocated_bytes,
            default_selected_allocated_bytes,
            folded_nested_total,
            skipped_active_count: raw_report.skipped_active_count,
            skipped_below_min_bytes_count: raw_report.skipped_below_min_bytes_count,
            skipped_ecosystem_count: raw_report.skipped_ecosystem_count,
            skipped_unknown_activity_count: raw_report.skipped_unknown_activity_count,
            skipped_ignored_count,
            running_count,
            recently_active_usn_count,
            incomplete_lock_check_count,
            shared_hardlink_count,
            warnings: report_warnings,
        })
    }

    fn resolve_usn_overlay(&self, canonical_vol: &str) -> ResolvedUsnOverlay {
        match self
            .backend()
            .query_usn_telemetry(self.user_context(), Some(canonical_vol))
        {
            Ok(snapshot) => build_usn_overlay_from_snapshot(canonical_vol, &snapshot),
            Err(err) => match err.code {
                IpcErrorCode::UnsupportedCommand
                | IpcErrorCode::HelperNotFound
                | IpcErrorCode::PipeBroken => ResolvedUsnOverlay {
                    coverage: DormantUsnCoverage::Unavailable,
                    coverage_insufficient: false,
                    note: Some(
                        "V1.5 哨兵服务未运行，当前仅依据文件修改时间与 Restart Manager 占用检查判断活跃度。"
                            .to_string(),
                    ),
                    last_event_at_ms: None,
                    recent_writes: Vec::new(),
                },
                _ => ResolvedUsnOverlay {
                    coverage: DormantUsnCoverage::Insufficient,
                    coverage_insufficient: true,
                    note: Some(format!(
                        "查询卷 {canonical_vol} 的 USN 遥测失败（{}），活跃度判断已降级并取消默认勾选。",
                        err.message
                    )),
                    last_event_at_ms: None,
                    recent_writes: Vec::new(),
                },
            },
        }
    }

    fn inspect_dormant_artifact_locks<L: LockInspector>(
        &self,
        artifact_path: &Path,
        lock_inspector: &L,
        options: &LockCheckOptions,
    ) -> DormantLockCheckDto {
        match lock_inspector.inspect_path(artifact_path, options) {
            Ok(report) => {
                let processes = self.to_locking_process_dtos(report.processes);
                if !processes.is_empty() {
                    let names_joined = processes
                        .iter()
                        .take(3)
                        .map(|p| p.app_name.as_str())
                        .collect::<Vec<_>>()
                        .join("、");
                    let suffix = if processes.len() > 3 {
                        format!(" 等 {} 个进程", processes.len())
                    } else {
                        String::new()
                    };
                    let trunc_hint = if report.truncated {
                        format!(
                            "；且占用检查未完整完成（已触及 {} 文件 / 深度 {} 上限）",
                            options.max_files, options.max_depth
                        )
                    } else {
                        String::new()
                    };
                    let note = format!(
                        "检测到占用进程（{names_joined}{suffix}），项目当前「运行中」，已取消默认勾选{trunc_hint}。"
                    );
                    DormantLockCheckDto {
                        status: DormantLockCheckStatus::Locked,
                        is_confirmed_unlocked: false,
                        scanned_file_count: report.scanned_file_count,
                        max_files_limit: options.max_files,
                        max_depth_limit: options.max_depth,
                        truncated: report.truncated,
                        processes,
                        note: Some(note),
                        error_code: None,
                    }
                } else if report.truncated {
                    DormantLockCheckDto {
                        status: DormantLockCheckStatus::IncompleteTruncated,
                        is_confirmed_unlocked: false,
                        scanned_file_count: report.scanned_file_count,
                        max_files_limit: options.max_files,
                        max_depth_limit: options.max_depth,
                        truncated: true,
                        processes,
                        note: Some(format!(
                            "占用检查未完整完成（已扫描 {} 个文件，触及 Restart Manager 默认上限：{} 文件 / 深度 {}），不可视为确认无占用，请手动确认已关闭相关进程。",
                            report.scanned_file_count, options.max_files, options.max_depth
                        )),
                        error_code: Some("lock_check_truncated".to_string()),
                    }
                } else {
                    DormantLockCheckDto {
                        status: DormantLockCheckStatus::Clear,
                        is_confirmed_unlocked: true,
                        scanned_file_count: report.scanned_file_count,
                        max_files_limit: options.max_files,
                        max_depth_limit: options.max_depth,
                        truncated: false,
                        processes,
                        note: None,
                        error_code: None,
                    }
                }
            }
            Err(err) if is_permission_denied_action_error(&err) => DormantLockCheckDto {
                status: DormantLockCheckStatus::PermissionDenied,
                is_confirmed_unlocked: false,
                scanned_file_count: 0,
                max_files_limit: options.max_files,
                max_depth_limit: options.max_depth,
                truncated: false,
                processes: Vec::new(),
                note: Some(
                    "占用检查因权限不足未完整完成，不可视为确认无占用，请手动确认已关闭相关进程（执行隔离时可能需要管理员权限）。"
                        .to_string(),
                ),
                error_code: Some(err.code().to_string()),
            },
            Err(err) => DormantLockCheckDto {
                status: DormantLockCheckStatus::Failed,
                is_confirmed_unlocked: false,
                scanned_file_count: 0,
                max_files_limit: options.max_files,
                max_depth_limit: options.max_depth,
                truncated: false,
                processes: Vec::new(),
                note: Some(format!(
                    "占用检查失败未完整完成（{}），不可视为确认无占用，请手动确认已关闭相关进程。",
                    err
                )),
                error_code: Some(err.code().to_string()),
            },
        }
    }
}

fn build_usn_overlay_from_snapshot(
    canonical_vol: &str,
    snapshot: &UsnTelemetrySnapshot,
) -> ResolvedUsnOverlay {
    let vol_entry = snapshot
        .volumes
        .iter()
        .find(|v| v.volume.eq_ignore_ascii_case(canonical_vol));

    let Some(vol) = vol_entry else {
        return ResolvedUsnOverlay {
            coverage: DormantUsnCoverage::NotWatched,
            coverage_insufficient: false,
            note: Some(format!(
                "哨兵服务当前未监控卷 {canonical_vol}，仅依据文件修改时间与占用检查判断活跃度。"
            )),
            last_event_at_ms: None,
            recent_writes: Vec::new(),
        };
    };

    let (coverage, coverage_insufficient, note) = match vol.journal_status {
        UsnJournalState::Tracking => (DormantUsnCoverage::Tracking, false, None),
        UsnJournalState::NonNtfsUnsupported => (
            DormantUsnCoverage::NonNtfs,
            false,
            Some(format!(
                "卷 {canonical_vol} 非 NTFS 文件系统，不支持 USN 变更日志追踪。"
            )),
        ),
        UsnJournalState::CatchingUp => (
            DormantUsnCoverage::Insufficient,
            true,
            Some(format!(
                "卷 {canonical_vol} 的 USN 变更日志正在追赶中，覆盖不足，已降级活跃度置信度并取消默认勾选。"
            )),
        ),
        UsnJournalState::BaselineScanning => (
            DormantUsnCoverage::Insufficient,
            true,
            Some(format!(
                "卷 {canonical_vol} 正在执行哨兵基线扫描，USN 覆盖不足，已降级活跃度置信度并取消默认勾选。"
            )),
        ),
        UsnJournalState::JournalInactive => (
            DormantUsnCoverage::Insufficient,
            true,
            Some(format!(
                "卷 {canonical_vol} 的 USN 变更日志未启用，覆盖不足，已降级活跃度置信度并取消默认勾选。"
            )),
        ),
        UsnJournalState::Error => (
            DormantUsnCoverage::Insufficient,
            true,
            Some(format!(
                "卷 {canonical_vol} 的 USN 追踪异常{}，覆盖不足，已降级活跃度置信度并取消默认勾选。",
                vol.error_detail
                    .as_deref()
                    .map(|d| format!("（{d}）"))
                    .unwrap_or_default()
            )),
        ),
    };

    let mut recent_writes = Vec::new();
    push_contributors(&mut recent_writes, "10m", &vol.top_10m_dirs);
    push_contributors(&mut recent_writes, "1h", &vol.top_1h_dirs);
    for alert in &snapshot.alerts {
        if !alert.volume.eq_ignore_ascii_case(canonical_vol) {
            continue;
        }
        let window = match alert.window_kind {
            SurgeWindowKind::TenMinutes => "10m",
            SurgeWindowKind::OneHour => "1h",
        };
        push_contributors(&mut recent_writes, window, &alert.top_contributors);
    }

    ResolvedUsnOverlay {
        coverage,
        coverage_insufficient,
        note,
        last_event_at_ms: vol.last_event_at_ms,
        recent_writes,
    }
}

fn push_contributors(out: &mut Vec<UsnWriteHint>, window: &'static str, list: &[SurgeContributor]) {
    for c in list {
        let trimmed = c.path.trim();
        let norm_path = if trimmed.is_empty() {
            String::new()
        } else {
            normalize_path_for_hash(trimmed)
        };
        if c.frn == 0 && norm_path.is_empty() {
            continue;
        }
        out.push(UsnWriteHint {
            window,
            frn: c.frn,
            raw_path: if trimmed.is_empty() {
                format!("FRN:{}", c.frn)
            } else {
                trimmed.to_string()
            },
            norm_path,
            delta_bytes: c.delta_bytes,
        });
    }
}

/// Returns the most recent (preferring `"10m"` over `"1h"`) USN write hint residing AT OR INSIDE
/// `norm_project` or `norm_artifact` (or matching their non-zero FRN).
///
/// Ancestor directories (e.g. `C:\` or `C:\Users`) intentionally do NOT match, avoiding false
/// positives across unrelated dormant projects on the same volume.
fn match_usn_recent_write<'a>(
    hints: &'a [UsnWriteHint],
    norm_project: &str,
    norm_artifact: &str,
    proj_frn: Option<u64>,
    art_frn: Option<u64>,
) -> Option<&'a UsnWriteHint> {
    let mut best_1h: Option<&'a UsnWriteHint> = None;
    for hint in hints {
        let frn_hit = hint.frn != 0 && (proj_frn == Some(hint.frn) || art_frn == Some(hint.frn));
        let path_hit = !hint.norm_path.is_empty()
            && (is_same_or_descendant(&hint.norm_path, norm_project)
                || is_same_or_descendant(&hint.norm_path, norm_artifact));
        if frn_hit || path_hit {
            if hint.window == "10m" {
                return Some(hint);
            }
            if best_1h.is_none() {
                best_1h = Some(hint);
            }
        }
    }
    best_1h
}

#[inline]
fn is_same_or_descendant(candidate: &str, root: &str) -> bool {
    if root.is_empty() {
        return false;
    }
    let root_trimmed = root.trim_end_matches('\\');
    if root_trimmed.is_empty() {
        return false;
    }
    candidate == root_trimmed
        || candidate == root
        || (candidate.len() > root_trimmed.len()
            && candidate.starts_with(root_trimmed)
            && candidate.as_bytes()[root_trimmed.len()] == b'\\')
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    use core_actions::{
        ActionError, AuditLogFilter, AuditLogStore, LockCheckReport, LockingAppType,
        LockingProcess, MockLockInspector, MockVolumeProbe, PathGuard, QuarantineConfig,
        QuarantineManager, QuarantineModePolicy, VolumeCandidate,
    };
    use core_protocol::{
        BackendKind, DataDirMode, DataDirResolution, GhostBreakdown, HelperStatus,
        InstalledSoftwareInventoryPayload, IpcError, PongInfo, PrivilegedBackend, ScanMode,
        ScanVolumeIpcOutput, ScanVolumeIpcRequest, SurgeContributor, SurgeWindowKind, UserContext,
        UsnJournalState, UsnSurgeAlert, UsnTelemetrySnapshot, UsnVolumeTelemetry, VolumeSummary,
    };
    use core_rules::{
        ActivityDegradeReason, EnvContext, InstalledSoftwareInventory, OrphanConfig,
        SoftwareAttributionIndex,
    };

    use super::*;
    use crate::actions::{
        BatchCleanMode, ExecuteSoftwarePlanRequest, PlanOverallStatus, PlanReversibility,
        PlanStepKind, PreviewSoftwarePlanRequest, RemediationActionKind, RemediationActionRequest,
        StepStatus,
    };
    use crate::dto::RecipeKind;
    use crate::explorer::build_classification_indices;
    use crate::state::{build_dir_hash_index, CachedVolumeScan};

    struct TempSandbox(PathBuf);

    impl TempSandbox {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "diskpulse_e42b_{tag}_{}_{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }

        fn drive(&self) -> String {
            self.0
                .to_string_lossy()
                .chars()
                .take(2)
                .collect::<String>()
                .to_ascii_uppercase()
        }
    }

    impl Drop for TempSandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct StubUsnBackend {
        response: Mutex<Result<UsnTelemetrySnapshot, IpcError>>,
    }

    impl StubUsnBackend {
        fn unsupported() -> Self {
            Self {
                response: Mutex::new(Err(IpcError::new(
                    IpcErrorCode::UnsupportedCommand,
                    "USN telemetry unsupported in Helper mode",
                ))),
            }
        }

        fn with_snapshot(snapshot: UsnTelemetrySnapshot) -> Self {
            Self {
                response: Mutex::new(Ok(snapshot)),
            }
        }

        fn with_error(code: IpcErrorCode, msg: &str) -> Self {
            Self {
                response: Mutex::new(Err(IpcError::new(code, msg))),
            }
        }
    }

    impl PrivilegedBackend for StubUsnBackend {
        fn backend_kind(&self) -> BackendKind {
            BackendKind::WindowsService
        }
        fn status(&self) -> HelperStatus {
            HelperStatus::stopped(BackendKind::WindowsService, 300_000)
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
        fn query_usn_telemetry(
            &self,
            _: &UserContext,
            _: Option<&str>,
        ) -> Result<UsnTelemetrySnapshot, IpcError> {
            self.response.lock().unwrap().clone()
        }
        fn shutdown(&self) -> Result<(), IpcError> {
            Ok(())
        }
    }

    enum ScriptedLockOutcome {
        Clear {
            scanned: usize,
        },
        Truncated {
            scanned: usize,
        },
        Locked {
            processes: Vec<LockingProcess>,
            truncated: bool,
        },
        PermissionDenied,
        IoFailed(&'static str),
    }

    struct ScriptedLockInspector {
        outcomes: HashMap<String, ScriptedLockOutcome>,
    }

    impl ScriptedLockInspector {
        fn new() -> Self {
            Self {
                outcomes: HashMap::new(),
            }
        }

        fn set(mut self, path: &Path, outcome: ScriptedLockOutcome) -> Self {
            self.outcomes
                .insert(normalize_path_for_hash(&path.to_string_lossy()), outcome);
            self
        }
    }

    impl LockInspector for ScriptedLockInspector {
        fn inspect_path(
            &self,
            path: &Path,
            _options: &LockCheckOptions,
        ) -> Result<LockCheckReport, ActionError> {
            let norm = normalize_path_for_hash(&path.to_string_lossy());
            match self.outcomes.get(&norm) {
                Some(ScriptedLockOutcome::Clear { scanned }) => Ok(LockCheckReport {
                    target_path: path.to_path_buf(),
                    scanned_file_count: *scanned,
                    truncated: false,
                    processes: Vec::new(),
                    reboot_reasons: 0,
                }),
                Some(ScriptedLockOutcome::Truncated { scanned }) => Ok(LockCheckReport {
                    target_path: path.to_path_buf(),
                    scanned_file_count: *scanned,
                    truncated: true,
                    processes: Vec::new(),
                    reboot_reasons: 0,
                }),
                Some(ScriptedLockOutcome::Locked {
                    processes,
                    truncated,
                }) => Ok(LockCheckReport {
                    target_path: path.to_path_buf(),
                    scanned_file_count: 12,
                    truncated: *truncated,
                    processes: processes.clone(),
                    reboot_reasons: 0,
                }),
                Some(ScriptedLockOutcome::PermissionDenied) => Err(ActionError::Io(
                    std::io::Error::new(std::io::ErrorKind::PermissionDenied, "access denied"),
                )),
                Some(ScriptedLockOutcome::IoFailed(msg)) => {
                    Err(ActionError::Io(std::io::Error::other(*msg)))
                }
                None => Ok(LockCheckReport {
                    target_path: path.to_path_buf(),
                    scanned_file_count: 1,
                    truncated: false,
                    processes: Vec::new(),
                    reboot_reasons: 0,
                }),
            }
        }

        fn inspect_files(
            &self,
            target_path: &Path,
            files: &[PathBuf],
            _options: &LockCheckOptions,
        ) -> Result<LockCheckReport, ActionError> {
            Ok(LockCheckReport {
                target_path: target_path.to_path_buf(),
                scanned_file_count: files.len(),
                truncated: false,
                processes: Vec::new(),
                reboot_reasons: 0,
            })
        }
    }

    fn build_state(sandbox: &TempSandbox, backend: Arc<dyn PrivilegedBackend>) -> DesktopState {
        let data_root = sandbox.path().join("data");
        fs::create_dir_all(&data_root).unwrap();
        let data_dir = DataDirResolution {
            root: data_root.clone(),
            mode: DataDirMode::Portable,
            portable_candidate: data_root,
            fallback_reason: None,
        };
        let repo_rules = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("rules");
        let user_ctx = UserContext {
            user_sid: "S-1-5-21-1000-2000-3000-1001".to_string(),
            user_profile: sandbox.path().join("profile").to_string_lossy().to_string(),
            local_app_data: sandbox
                .path()
                .join("profile")
                .join("AppData")
                .join("Local")
                .to_string_lossy()
                .to_string(),
            username: Some("TestDev".to_string()),
            user_env_overrides: BTreeMap::new(),
        };
        let env = EnvContext::from_user_context(
            &user_ctx.user_profile,
            Some(&user_ctx.local_app_data),
            &user_ctx.user_env_overrides,
        );
        DesktopState::initialize_with(
            "0.1.0-test".to_string(),
            data_dir,
            &repo_rules,
            env,
            user_ctx,
            false,
            backend,
        )
        .unwrap()
    }

    fn seed_walked_scan(state: &DesktopState, workspace_dir: &Path, drive: &str, generation: u64) {
        let tree = core_mft::walk_directory_tree(
            workspace_dir,
            &workspace_dir.to_string_lossy(),
            &core_mft::WalkOptions::default(),
        )
        .unwrap();
        let dir_hash_index = build_dir_hash_index(&tree);
        let engine = state.rule_engine().read().unwrap();
        let cls = engine.classify_tree_with_inventory(
            &tree,
            &InstalledSoftwareInventory::default(),
            &OrphanConfig::default(),
        );
        let indices = build_classification_indices(&tree, &cls, &engine);
        drop(engine);

        let initial_alloc = tree.stats().file_allocated;
        state.cached_scans().write().unwrap().insert(
            drive.to_string(),
            CachedVolumeScan {
                summary: VolumeSummary {
                    volume: drive.to_string(),
                    label: Some("Test".to_string()),
                    filesystem: Some("NTFS".to_string()),
                    scan_mode: ScanMode::WalkFallback,
                    total_capacity: 500 * 1024 * 1024,
                    total_used: initial_alloc + 100_000,
                    free_bytes: 500 * 1024 * 1024 - (initial_alloc + 100_000),
                    file_allocated: initial_alloc,
                    ghost_bytes: 100_000,
                    meta_file_bytes: 0,
                    total_files: tree.stats().total_files,
                    total_dirs: tree.stats().total_dirs,
                    scanned_at: 1_700_000_000_000,
                    scan_duration_ms: 5,
                    ghost_breakdown: GhostBreakdown::from_ghost_and_vss(100_000, None),
                    system_highlights: Vec::new(),
                },
                tree,
                dir_hash_index,
                classification: Some(cls),
                class_by_node: indices.class_by_node,
                class_by_norm_path: indices.class_by_norm_path,
                risk_ancestor_mask: indices.risk_ancestor_mask,
                subtree_summaries: indices.subtree_summaries,
                software_index: Arc::new(SoftwareAttributionIndex::build(
                    &InstalledSoftwareInventory::default(),
                )),
                attributions_by_node: HashMap::new(),
                fallback_reason: None,
                auto_snapshot_id: None,
                scan_generation: generation,
            },
        );
    }

    fn create_cargo_project(parent: &Path, name: &str, payload_bytes: usize) -> (PathBuf, PathBuf) {
        let proj = parent.join(name);
        let target = proj.join("target");
        let debug = target.join("debug");
        let src = proj.join("src");
        fs::create_dir_all(&debug).unwrap();
        fs::create_dir_all(&src).unwrap();
        fs::write(proj.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
        fs::write(src.join("main.rs"), "fn main() {}\n").unwrap();
        fs::write(debug.join("demo.bin"), vec![b'x'; payload_bytes]).unwrap();
        (proj, target)
    }

    fn future_now_plus_days(days: i64) -> i64 {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        now_ms + days * 86_400_000
    }

    #[test]
    fn discover_overlays_ignore_paths_usn_writes_and_coverage() {
        let sandbox = TempSandbox::new("overlays");
        let drive = sandbox.drive();
        let ws = sandbox.path().join("ws");
        fs::create_dir_all(&ws).unwrap();

        let (proj_clean, target_clean) = create_cargo_project(&ws, "app-clean", 8192);
        let (proj_ig_anc, _target_ig_anc) = create_cargo_project(&ws, "app-ig-anc", 8192);
        let (_proj_ig_self, target_ig_self) = create_cargo_project(&ws, "app-ig-self", 8192);
        let (_proj_ig_sub, target_ig_sub) = create_cargo_project(&ws, "app-ig-sub", 8192);
        let (proj_usn, target_usn) = create_cargo_project(&ws, "app-usn", 8192);

        // Same-prefix sibling of `target_clean` must NOT suppress `target_clean`.
        let sibling_ignored = proj_clean.join("target-old");
        fs::create_dir_all(&sibling_ignored).unwrap();
        let sub_ignored = target_ig_sub.join("keep");
        fs::create_dir_all(&sub_ignored).unwrap();
        fs::write(sub_ignored.join("pinned.dat"), b"keep").unwrap();

        let usn_snapshot = UsnTelemetrySnapshot {
            volumes: vec![UsnVolumeTelemetry {
                volume: drive.clone(),
                journal_status: UsnJournalState::Tracking,
                last_event_at_ms: Some(1_750_000_000_000),
                top_10m_dirs: vec![
                    // Volume root / workspace ancestor must NOT falsely mark `app-clean` active.
                    SurgeContributor {
                        frn: 0,
                        path: format!("{drive}\\"),
                        delta_bytes: 99_999,
                    },
                    SurgeContributor {
                        frn: 0,
                        path: ws.to_string_lossy().to_string(),
                        delta_bytes: 50_000,
                    },
                    // Descendant write inside `app-usn\src` marks `app-usn` recently active.
                    SurgeContributor {
                        frn: 0,
                        path: proj_usn.join("src").to_string_lossy().to_string(),
                        delta_bytes: 4096,
                    },
                ],
                ..Default::default()
            }],
            alerts: vec![UsnSurgeAlert {
                alert_id: "a1".to_string(),
                volume: drive.clone(),
                window_kind: SurgeWindowKind::OneHour,
                top_contributors: vec![],
                ..Default::default()
            }],
            ..Default::default()
        };

        let state = build_state(
            &sandbox,
            Arc::new(StubUsnBackend::with_snapshot(usn_snapshot)),
        );
        state
            .add_ignored_path(&proj_ig_anc.to_string_lossy(), Some("ancestor"))
            .unwrap();
        state
            .add_ignored_path(&target_ig_self.to_string_lossy(), Some("exact"))
            .unwrap();
        state
            .add_ignored_path(&sub_ignored.to_string_lossy(), Some("descendant"))
            .unwrap();
        state
            .add_ignored_path(&sibling_ignored.to_string_lossy(), Some("sibling"))
            .unwrap();
        seed_walked_scan(&state, &ws, &drive, 7);

        let rm = MockLockInspector::unlocked();
        let req = DiscoverDormantProjectsRequest {
            volume: drive.clone(),
            min_dormant_days: Some(30),
            min_bytes: Some(1024),
            ecosystems: None,
            include_unknown_activity: Some(true),
        };
        let report = state
            .discover_dormant_projects_with(&req, &rm, Some(future_now_plus_days(60)))
            .unwrap();

        assert_eq!(report.usn_coverage, DormantUsnCoverage::Tracking);
        assert_eq!(report.scan_generation, 7);
        assert_eq!(report.skipped_ignored_count, 3);
        assert_eq!(report.recently_active_usn_count, 1);
        assert_eq!(report.items.len(), 2);

        let clean = report
            .items
            .iter()
            .find(|i| {
                i.artifact_path
                    .eq_ignore_ascii_case(&target_clean.to_string_lossy())
            })
            .expect("app-clean must survive sibling ignore and ancestor USN hint");
        assert_eq!(clean.activity_status, DormantActivityStatus::Dormant);
        assert!(!clean.usn_recent_write);
        assert!(clean.default_selected);
        assert!(clean.quarantine_only);
        assert!(clean.lock_check.is_confirmed_unlocked);

        let usn_item = report
            .items
            .iter()
            .find(|i| {
                i.artifact_path
                    .eq_ignore_ascii_case(&target_usn.to_string_lossy())
            })
            .expect("app-usn must be returned with recent-write overlay");
        assert_eq!(
            usn_item.activity_status,
            DormantActivityStatus::RecentlyActiveUsn
        );
        assert!(usn_item.usn_recent_write);
        assert_eq!(usn_item.usn_recent_write_window.as_deref(), Some("10m"));
        assert!(!usn_item.default_selected);

        // Insufficient USN coverage degrades confidence to Low and disables default selection.
        let catching_up = UsnTelemetrySnapshot {
            volumes: vec![UsnVolumeTelemetry {
                volume: drive.clone(),
                journal_status: UsnJournalState::CatchingUp,
                ..Default::default()
            }],
            ..Default::default()
        };
        let state_insuf = build_state(
            &sandbox,
            Arc::new(StubUsnBackend::with_snapshot(catching_up)),
        );
        seed_walked_scan(&state_insuf, &ws, &drive, 8);
        let rep_insuf = state_insuf
            .discover_dormant_projects_with(&req, &rm, Some(future_now_plus_days(60)))
            .unwrap();
        assert_eq!(rep_insuf.usn_coverage, DormantUsnCoverage::Insufficient);
        assert!(rep_insuf.items.iter().all(|i| {
            i.activity.confidence == ArtifactConfidence::Low
                && !i.default_selected
                && i.activity
                    .degrade_reasons
                    .contains(&ActivityDegradeReason::UsnCoverageInsufficient)
        }));

        // UnsupportedCommand (Helper mode) marks Unavailable without degrading valid projects.
        let state_helper = build_state(&sandbox, Arc::new(StubUsnBackend::unsupported()));
        seed_walked_scan(&state_helper, &ws, &drive, 9);
        let rep_helper = state_helper
            .discover_dormant_projects_with(&req, &rm, Some(future_now_plus_days(60)))
            .unwrap();
        assert_eq!(rep_helper.usn_coverage, DormantUsnCoverage::Unavailable);
        assert!(rep_helper.items.iter().any(|i| i.default_selected));

        // Unexpected telemetry IPC error degrades to Insufficient.
        let state_err = build_state(
            &sandbox,
            Arc::new(StubUsnBackend::with_error(
                IpcErrorCode::InternalError,
                "boom",
            )),
        );
        seed_walked_scan(&state_err, &ws, &drive, 10);
        let rep_err = state_err
            .discover_dormant_projects_with(&req, &rm, Some(future_now_plus_days(60)))
            .unwrap();
        assert_eq!(rep_err.usn_coverage, DormantUsnCoverage::Insufficient);
    }

    #[test]
    fn discover_handles_restart_manager_truncated_and_failure_matrix() {
        let sandbox = TempSandbox::new("rm_matrix");
        let drive = sandbox.drive();
        let ws = sandbox.path().join("ws");
        fs::create_dir_all(&ws).unwrap();

        let (_, t_clear) = create_cargo_project(&ws, "p-clear", 4096);
        let (_, t_trunc) = create_cargo_project(&ws, "p-trunc", 4096);
        let (_, t_locked) = create_cargo_project(&ws, "p-locked", 4096);
        let (_, t_denied) = create_cargo_project(&ws, "p-denied", 4096);
        let (_, t_failed) = create_cargo_project(&ws, "p-failed", 4096);

        let inspector = ScriptedLockInspector::new()
            .set(&t_clear, ScriptedLockOutcome::Clear { scanned: 5 })
            .set(&t_trunc, ScriptedLockOutcome::Truncated { scanned: 4096 })
            .set(
                &t_locked,
                ScriptedLockOutcome::Locked {
                    processes: vec![LockingProcess {
                        pid: 4242,
                        process_start_time_100ns: 133_000_000_000_000_000,
                        app_name: "rust-analyzer.exe".to_string(),
                        service_short_name: None,
                        app_type: LockingAppType::Console,
                        session_id: 1,
                        restartable: true,
                        executable_path: None,
                    }],
                    truncated: false,
                },
            )
            .set(&t_denied, ScriptedLockOutcome::PermissionDenied)
            .set(&t_failed, ScriptedLockOutcome::IoFailed("rm failure"));

        let state = build_state(&sandbox, Arc::new(StubUsnBackend::unsupported()));
        seed_walked_scan(&state, &ws, &drive, 1);

        let report = state
            .discover_dormant_projects_with(
                &DiscoverDormantProjectsRequest {
                    volume: drive,
                    min_dormant_days: Some(30),
                    min_bytes: Some(1024),
                    ecosystems: None,
                    include_unknown_activity: Some(true),
                },
                &inspector,
                Some(future_now_plus_days(60)),
            )
            .unwrap();

        assert_eq!(report.running_count, 1);
        assert_eq!(report.incomplete_lock_check_count, 3);

        let find = |p: &Path| {
            report
                .items
                .iter()
                .find(|i| i.artifact_path.eq_ignore_ascii_case(&p.to_string_lossy()))
                .unwrap()
        };

        let clear = find(&t_clear);
        assert_eq!(clear.lock_check.status, DormantLockCheckStatus::Clear);
        assert!(clear.lock_check.is_confirmed_unlocked);
        assert!(clear.default_selected);

        let trunc = find(&t_trunc);
        assert_eq!(
            trunc.lock_check.status,
            DormantLockCheckStatus::IncompleteTruncated
        );
        assert!(!trunc.lock_check.is_confirmed_unlocked);
        assert!(trunc.lock_check.truncated);
        assert_eq!(
            trunc.lock_check.max_files_limit,
            DEFAULT_LOCK_CHECK_MAX_FILES
        );
        assert_eq!(
            trunc.lock_check.max_depth_limit,
            DEFAULT_LOCK_CHECK_MAX_DEPTH
        );
        assert!(!trunc.default_selected);
        assert!(trunc
            .warnings
            .iter()
            .any(|w| w.contains("占用检查未完整完成") && w.contains("4096")));

        let locked = find(&t_locked);
        assert_eq!(locked.lock_check.status, DormantLockCheckStatus::Locked);
        assert_eq!(locked.activity_status, DormantActivityStatus::Running);
        assert!(!locked.lock_check.is_confirmed_unlocked);
        assert!(!locked.default_selected);
        assert_eq!(locked.lock_check.processes[0].app_name, "rust-analyzer.exe");

        let denied = find(&t_denied);
        assert_eq!(
            denied.lock_check.status,
            DormantLockCheckStatus::PermissionDenied
        );
        assert!(!denied.lock_check.is_confirmed_unlocked);
        assert!(denied.requires_elevation);
        assert!(!denied.default_selected);

        let failed = find(&t_failed);
        assert_eq!(failed.lock_check.status, DormantLockCheckStatus::Failed);
        assert!(!failed.lock_check.is_confirmed_unlocked);
        assert!(!failed.default_selected);
    }

    #[test]
    fn dormant_plan_enforces_quarantine_only_and_executes_with_reconciliation() {
        let sandbox = TempSandbox::new("plan_exec");
        let drive = sandbox.drive();
        let ws = sandbox.path().join("ws");
        let q_root = sandbox.path().join("quarantine_same");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&q_root).unwrap();

        let (_, t_keep_ignored_later) = create_cargo_project(&ws, "app-a", 16 * 1024);
        let (_, t_move) = create_cargo_project(&ws, "app-b", 32 * 1024);
        // Add a shared hard link from an external store into `app-b\target` to test cross-drive
        // min_bytes adjustment while still keeping `app-b` quarantine-only.
        let store_file = sandbox.path().join("shared_store.bin");
        fs::write(&store_file, vec![b's'; 16 * 1024]).unwrap();
        let linked_in_target = t_move.join("debug").join("shared.bin");
        fs::hard_link(&store_file, &linked_in_target).unwrap();

        let state = build_state(&sandbox, Arc::new(StubUsnBackend::unsupported()));
        let initial_gen = state.next_scan_generation();
        seed_walked_scan(&state, &ws, &drive, initial_gen);
        let future_now = future_now_plus_days(60);

        let guard = PathGuard::from_user_context(state.user_context());
        let rm = MockLockInspector::unlocked();
        let same_probe =
            MockVolumeProbe::new(vec![VolumeCandidate::fixed(&drive, 100 * 1024 * 1024)]);
        let q_mgr_same = QuarantineManager::new(
            &guard,
            &rm,
            &same_probe,
            QuarantineConfig {
                same_drive_root_override: Some(q_root),
                mode_policy: QuarantineModePolicy::ForceSameDrive,
                ..QuarantineConfig::default()
            },
        );

        let mut base_opts = BTreeMap::new();
        base_opts.insert("min_dormant_days".to_string(), serde_json::json!(30));
        base_opts.insert("min_bytes".to_string(), serde_json::json!(1024));

        // 1. DirectDelete via `clean_mode` is strictly rejected.
        let err_dd = state
            .preview_dormant_projects_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::DormantProjectArtifacts,
                    volume: drive.clone(),
                    software_id: None,
                    clean_mode: Some(BatchCleanMode::DirectDelete),
                    quarantine_policy: None,
                    target_path: None,
                    options: base_opts.clone(),
                },
                &q_mgr_same,
                &rm,
                Some(future_now),
            )
            .unwrap_err();
        assert_eq!(err_dd.code, "direct_delete_not_allowed");

        // 2. DirectDelete via `options.clean_mode` is strictly rejected.
        let mut dd_opts = base_opts.clone();
        dd_opts.insert("clean_mode".to_string(), serde_json::json!("direct_delete"));
        let err_dd_opt = state
            .preview_dormant_projects_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::DormantProjectArtifacts,
                    volume: drive.clone(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: None,
                    options: dd_opts,
                },
                &q_mgr_same,
                &rm,
                Some(future_now),
            )
            .unwrap_err();
        assert_eq!(err_dd_opt.code, "direct_delete_not_allowed");

        // 3. Cross-volume artifact_paths is strictly rejected.
        let other_drive = if drive == "Z:" { "Y:" } else { "Z:" };
        let mut cross_opts = base_opts.clone();
        cross_opts.insert(
            "artifact_paths".to_string(),
            serde_json::json!([format!("{other_drive}\\foreign\\target")]),
        );
        let err_cross = state
            .preview_dormant_projects_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::DormantProjectArtifacts,
                    volume: drive.clone(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: None,
                    options: cross_opts,
                },
                &q_mgr_same,
                &rm,
                Some(future_now),
            )
            .unwrap_err();
        assert_eq!(err_cross.code, "cross_volume_not_allowed");

        // 4. Non-eligible/arbitrary path is strictly rejected.
        let mut bogus_opts = base_opts.clone();
        bogus_opts.insert(
            "artifact_paths".to_string(),
            serde_json::json!([ws.join("not-a-project").to_string_lossy().to_string()]),
        );
        let err_bogus = state
            .preview_dormant_projects_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::DormantProjectArtifacts,
                    volume: drive.clone(),
                    software_id: None,
                    clean_mode: None,
                    quarantine_policy: None,
                    target_path: None,
                    options: bogus_opts,
                },
                &q_mgr_same,
                &rm,
                Some(future_now),
            )
            .unwrap_err();
        assert_eq!(err_bogus.code, "dormant_artifact_not_eligible");

        // 5. Dormant artifact is NOT mapped to RiskLevel::Safe: single direct-delete gate still blocks it.
        let single_dd_preview = state
            .preview_remediation_action(&RemediationActionRequest {
                volume: drive.clone(),
                full_path: t_move.to_string_lossy().to_string(),
                action_kind: RemediationActionKind::Quarantine,
                template_id: None,
                template_params: BTreeMap::new(),
                guide: None,
                target_path: None,
                env_var: None,
                env_migration_mode: None,
                clean_mode: Some(BatchCleanMode::DirectDelete),
                quarantine_policy: None,
                apply_companion_env_redirect: false,
                companion_env_redirect: None,
                confirm_dism_reset_base: None,
                accepted_confirmation_keys: Vec::new(),
                task_id: None,
            })
            .unwrap();
        assert_eq!(
            single_dd_preview.blocked_code.as_deref(),
            Some("direct_delete_not_allowed")
        );

        // 6. Cross-drive preview adjusts estimated_reclaim.min_bytes for shared hard links.
        let cross_probe = MockVolumeProbe::new(vec![
            VolumeCandidate::fixed(&drive, 100 * 1024 * 1024),
            VolumeCandidate::fixed(other_drive, 200 * 1024 * 1024),
        ]);
        let q_mgr_cross = QuarantineManager::new(
            &guard,
            &rm,
            &cross_probe,
            QuarantineConfig {
                mode_policy: QuarantineModePolicy::Auto,
                ..QuarantineConfig::default()
            },
        );
        let cross_plan = state
            .preview_dormant_projects_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::DormantProjectArtifacts,
                    volume: drive.clone(),
                    software_id: None,
                    clean_mode: Some(BatchCleanMode::Quarantine),
                    quarantine_policy: Some(QuarantineModePolicy::Auto),
                    target_path: None,
                    options: base_opts.clone(),
                },
                &q_mgr_cross,
                &rm,
                Some(future_now),
            )
            .unwrap();
        let est_cross = cross_plan.estimated_reclaim.as_ref().unwrap();
        assert!(est_cross.max_bytes > 0);
        assert!(est_cross.min_bytes < est_cross.max_bytes);

        // 7. Same-drive preview returns honest 0..0 estimated_reclaim and all steps QuarantineTarget.
        let plan = state
            .preview_dormant_projects_plan_with(
                &PreviewSoftwarePlanRequest {
                    recipe_kind: RecipeKind::DormantProjectArtifacts,
                    volume: drive.clone(),
                    software_id: None,
                    clean_mode: Some(BatchCleanMode::Quarantine),
                    quarantine_policy: Some(QuarantineModePolicy::ForceSameDrive),
                    target_path: None,
                    options: base_opts,
                },
                &q_mgr_same,
                &rm,
                Some(future_now),
            )
            .unwrap();
        assert_eq!(plan.recipe_kind, RecipeKind::DormantProjectArtifacts);
        assert_eq!(plan.reversibility, PlanReversibility::Reversible);
        assert_eq!(plan.scan_generation, initial_gen);
        assert_eq!(plan.estimated_reclaim.as_ref().unwrap().max_bytes, 0);
        assert_eq!(
            plan.estimated_reclaim.as_ref().unwrap().basis,
            "same_drive_quarantine_staged"
        );
        assert!(plan
            .steps
            .iter()
            .filter(|s| s.kind != PlanStepKind::SettleAndAudit)
            .all(|s| s.kind == PlanStepKind::QuarantineTarget && s.reversible));

        // 8. Ignore `app-a\target` AFTER preview: live execution must intercept it with `target_ignored`.
        state
            .add_ignored_path(&t_keep_ignored_later.to_string_lossy(), Some("late"))
            .unwrap();
        let selected_ids: Vec<String> = plan
            .steps
            .iter()
            .filter(|s| !s.required)
            .map(|s| s.step_id.clone())
            .collect();
        assert_eq!(selected_ids.len(), 2);

        let receipt = state
            .execute_software_plan_with(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan.plan_id.clone(),
                    selected_optional_step_ids: selected_ids.clone(),
                    accepted_confirmation_keys: Vec::new(),
                    task_id: None,
                },
                &q_mgr_same,
                |_| {},
                &|_| Some(100 * 1024 * 1024),
                &|_| {},
            )
            .unwrap();

        assert_eq!(receipt.recipe_kind, RecipeKind::DormantProjectArtifacts);
        assert_eq!(receipt.overall_status, PlanOverallStatus::Partial);
        assert!(
            t_keep_ignored_later.exists(),
            "newly ignored artifact must remain intact"
        );
        assert!(
            !t_move.exists(),
            "selected artifact must be moved to quarantine"
        );
        assert!(
            store_file.exists(),
            "external hard-link target must remain intact"
        );
        assert!(receipt.space_delta.same_volume_staged_bytes > 0);
        assert_eq!(receipt.space_delta.cross_volume_moved_bytes, 0);
        assert_eq!(receipt.space_delta.target_physical_delta.bytes, Some(0));
        assert!(receipt
            .steps
            .iter()
            .any(|s| s.status == StepStatus::Failed
                && s.error_code.as_deref() == Some("target_ignored")));
        assert!(receipt.steps.iter().any(|s| {
            s.status == StepStatus::Succeeded && s.summary.contains("含硬链接共享文件")
        }));

        // Memory tree reconciled and scan_generation incremented.
        assert!(state.current_scan_generation(&drive).unwrap() > initial_gen);
        let post_report = state
            .discover_dormant_projects_with(
                &DiscoverDormantProjectsRequest {
                    volume: drive.clone(),
                    min_dormant_days: Some(30),
                    min_bytes: Some(1024),
                    ecosystems: None,
                    include_unknown_activity: Some(true),
                },
                &rm,
                Some(future_now),
            )
            .unwrap();
        assert!(
            post_report.items.is_empty(),
            "moved artifact must be removed from reconciled tree and late-ignored artifact filtered"
        );
        // Previously previewed cross-drive plan must now be rejected as stale.
        let stale_err = state
            .execute_software_plan_with(
                &ExecuteSoftwarePlanRequest {
                    plan_id: cross_plan.plan_id,
                    selected_optional_step_ids: Vec::new(),
                    accepted_confirmation_keys: Vec::new(),
                    task_id: None,
                },
                &q_mgr_cross,
                |_| {},
                &|_| None,
                &|_| {},
            )
            .unwrap_err();
        assert_eq!(stale_err.code, "plan_stale_scan");
        // Audit log persisted.
        let audit_store = AuditLogStore::open_in_data_dir(state.data_dir()).unwrap();
        let logs = audit_store.list(&AuditLogFilter::default()).unwrap();
        assert!(logs.iter().any(|row| row.action_type
            == core_actions::AuditActionType::Custom("action_plan_execute".to_string())
            && row.target.contains(&format!("dormant:{drive}"))));

        // Replaying the same plan_id must fail.
        let replay_err = state
            .execute_software_plan_with(
                &ExecuteSoftwarePlanRequest {
                    plan_id: plan.plan_id,
                    selected_optional_step_ids: selected_ids,
                    accepted_confirmation_keys: Vec::new(),
                    task_id: None,
                },
                &q_mgr_same,
                |_| {},
                &|_| None,
                &|_| {},
            )
            .unwrap_err();
        assert_eq!(replay_err.code, "plan_already_executed");
    }
}
