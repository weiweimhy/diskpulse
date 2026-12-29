//! Shared controlled autopilot policy engine for DiskPulse V1.8 (`E6.5a`, Spec 10 §7.2).
//!
//! Used identically by the normal-privilege desktop scheduler (`apps/desktop`) and headless CLI
//! (`apps/cli` / `diskpulse-cli.exe`) — NEVER hosted inside `DiskPulseSvc.exe`.
//!
//! Security & safety invariants enforced by this module:
//! 1. **Default read-only (`preflight_only`)**: Every new schedule defaults to `preflight_only`
//!    and every run defaults to `dry_run`. Enabling `auto_execute` requires explicit
//!    `confirm_autopilot_auto_execute` authorization and passes strict narrow-whitelist checks.
//! 2. **Narrow `auto_execute` whitelist (engine-level unoverridable)**:
//!    - `safe_cache`: verified `RiskLevel::Safe` caches -> **cross-drive reversible quarantine
//!      ONLY** (single-drive hosts without an eligible cross-drive fixed volume automatically
//!      downgrade to `preflight_only` / `Blocked`, NEVER falling back to direct delete or
//!      same-drive staging).
//!    - `dormant_high_conf`: strictly `confidence == High` AND `dormant_days >= 60` ->
//!      **cross-drive reversible quarantine ONLY**.
//!    - `onedrive_dehydrate`: strictly `age_days >= 30`, `include_pinned == false`,
//!      `is_onedrive_pinned == false`, `is_onedrive_in_sync == true`, and verified active Cloud
//!      Filter sync root via `ActionKind::Dehydrate`.
//!    - Hard-forbidden in `auto_execute`: `DirectDelete`, `SameDriveQuarantine`,
//!      `UninstallResidue`, `DuplicateFile`, `DockerWslSlim`, `WofCompress`, `JunctionMigrate`,
//!      `KnownFolderRedirect`, `ConfigRelocate`, `ImColdMediaArchive`, `MsixMove`,
//!      `DismResetBase`, `PlaybookPreflight`, custom playbook steps, and any operation requiring
//!      UAC elevation (`requires_elevation == true`).
//! 3. **Anti-tamper `policy_fingerprint`**: Canonical SHA-256 over all policy-defining schedule
//!    fields (`schedule_id`, `volume`, `schedule_kind`, `playbook_id`, `mode`, `interval_hours`,
//!    `max_reclaim_bytes`, `max_items`, `canonical_config_json`). Recomputed before every run;
//!    any SQLite tamper or CLI `--confirm-policy-hash` mismatch aborts immediately with
//!    `ActionError::AutopilotPolicyFingerprintMismatch` (`code() == "schedule_fingerprint_mismatch"`).
//! 4. **Scale & destination headroom circuit breakers**:
//!    - Hard bounds: `interval_hours` in `6..=720` (default `24`), `max_reclaim_bytes` in
//!      `256 MiB..=50 GiB` (default `5 GiB`), `max_items` in `1..=500` (default `50`).
//!    - Cross-drive quarantine headroom: `available_bytes >= ceil(batch_bytes * 1.2) + 2 GiB`.
//! 5. **Unattended Restart Manager conservative skip**:
//!    - Any candidate with locking processes OR `lock_report.truncated == true` (4096 files /
//!      depth 16 cutoff) OR lock inspection error is conservatively skipped — NEVER sends
//!      `WM_CLOSE` or prompts interactively.

use std::fs;
use std::path::{Path, PathBuf};

use core_protocol::normalize_volume;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::autopilot_ledger::{
    AutopilotRunMode, AutopilotRunStatus, AutopilotScheduleKind, AutopilotScheduleMode,
    AutopilotScheduleRecord, UpsertAutopilotSchedule,
};
use crate::error::ActionError;
use crate::guardrails::{
    canonicalize_action_path, is_metadata_reparse_point, matching_anti_cheat_segment, PathGuard,
};
use crate::onedrive::{is_path_in_active_cloud_sync_root, DEFAULT_ONEDRIVE_MIN_FILE_BYTES};
use crate::quarantine::{VolumeCandidate, VolumeProbe};
use crate::restart_manager::{LockCheckOptions, LockInspector};

/// Explicit confirmation token required when switching a schedule to `auto_execute` (Spec 10 §7.2).
pub const CONFIRM_AUTOPILOT_AUTO_EXECUTE: &str = "confirm_autopilot_auto_execute";

/// Default schedule mode: read-only preflight reporting with zero filesystem mutations.
pub const AUTOPILOT_DEFAULT_SCHEDULE_MODE: AutopilotScheduleMode =
    AutopilotScheduleMode::PreflightOnly;

/// Schedule interval bounds in hours (`6..=720`, default `24`).
pub const AUTOPILOT_MIN_INTERVAL_HOURS: u32 = 6;
pub const AUTOPILOT_DEFAULT_INTERVAL_HOURS: u32 = 24;
pub const AUTOPILOT_MAX_INTERVAL_HOURS: u32 = 720;

/// Single-run scale circuit breaker byte bounds (`256 MiB..=50 GiB`, default `5 GiB`).
pub const AUTOPILOT_MIN_RECLAIM_BYTES: u64 = 256 * 1024 * 1024;
pub const AUTOPILOT_DEFAULT_RECLAIM_BYTES: u64 = 5 * 1024 * 1024 * 1024;
pub const AUTOPILOT_MAX_RECLAIM_BYTES: u64 = 50 * 1024 * 1024 * 1024;

/// Single-run scale circuit breaker item count bounds (`1..=500`, default `50`).
pub const AUTOPILOT_MIN_ITEMS: u32 = 1;
pub const AUTOPILOT_DEFAULT_ITEMS: u32 = 50;
pub const AUTOPILOT_MAX_ITEMS: u32 = 500;

/// Hard minimum dormancy age (days) required for `dormant_high_conf` in `auto_execute`.
pub const AUTOPILOT_MIN_DORMANT_DAYS_AUTO: u32 = 60;

/// Hard minimum file age (days) required for `onedrive_dehydrate` in `auto_execute`.
pub const AUTOPILOT_MIN_ONEDRIVE_AGE_DAYS_AUTO: u32 = 30;

/// Cross-drive quarantine free-space circuit breaker formula: `batch_bytes * 1.2 + 2 GiB`.
pub const AUTOPILOT_QUARANTINE_HEADROOM_NUMERATOR: u128 = 12;
pub const AUTOPILOT_QUARANTINE_HEADROOM_DENOMINATOR: u128 = 10;
pub const AUTOPILOT_QUARANTINE_HEADROOM_FLOOR_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Structural length caps for schedule metadata.
pub const AUTOPILOT_MAX_SCHEDULE_ID_LEN: usize = 96;
pub const AUTOPILOT_MAX_SCHEDULE_NAME_LEN: usize = 120;
pub const AUTOPILOT_MAX_PLAYBOOK_ID_LEN: usize = 96;

/// Deterministic CLI exit code contract shared with `apps/cli` (`diskpulse-cli.exe`, Spec 10 §7.1).
pub mod exit_codes {
    pub const SUCCESS: i32 = 0;
    pub const INTERNAL_ERROR: i32 = 1;
    pub const INVALID_ARGS: i32 = 2;
    pub const POLICY_OR_GUARD_DENIED: i32 = 3;
    pub const LOCK_BUSY_OR_UNAVAILABLE: i32 = 4;
    pub const PARTIAL: i32 = 5;
}

/// Allowed schedule configuration parameters stored canonically in `autopilot_schedules.config_json`.
///
/// Uses `#[serde(deny_unknown_fields)]` so arbitrary shell strings, `clean_mode: "direct_delete"`,
/// or unknown keys can never be smuggled into persisted schedule configs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutopilotScheduleConfig {
    /// Allowed rule categories for `safe_cache` (lowercase, sorted, deduplicated; empty = all).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<String>,
    /// Optional preferred cross-drive quarantine volume (e.g. `"D:"`) for cross-drive kinds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_volume: Option<String>,
    /// Allowed ecosystems for `dormant_high_conf` (lowercase, sorted, deduplicated; empty = all).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ecosystems: Vec<String>,
    /// Minimum inactivity days for `dormant_high_conf` (`auto_execute` enforces `>= 60`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_dormant_days: Option<u32>,
    /// Minimum file age days for `onedrive_dehydrate` (`auto_execute` enforces `>= 30`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_age_days: Option<u32>,
    /// Minimum physical size bytes for `onedrive_dehydrate` (defaults to `1 MiB`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_file_bytes: Option<u64>,
    /// Whether pinned OneDrive files are included; `auto_execute` HARD-REJECTS `true`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub include_pinned: bool,
}

const fn is_false(value: &bool) -> bool {
    !*value
}

/// Input draft used to create or update an [`AutopilotScheduleRecord`] through the shared policy
/// validator and SHA-256 `policy_fingerprint` generator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutopilotScheduleDraft {
    pub schedule_id: String,
    pub name: String,
    pub volume: String,
    pub schedule_kind: AutopilotScheduleKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub playbook_id: Option<String>,
    /// Defaults to [`AutopilotScheduleMode::PreflightOnly`].
    #[serde(default = "default_schedule_mode")]
    pub mode: AutopilotScheduleMode,
    /// Must be `true` when `mode == AutopilotScheduleMode::AutoExecute`.
    #[serde(default)]
    pub confirm_autopilot_auto_execute: bool,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_interval_hours")]
    pub interval_hours: u32,
    #[serde(default = "default_max_reclaim_bytes")]
    pub max_reclaim_bytes: u64,
    #[serde(default = "default_max_items")]
    pub max_items: u32,
    #[serde(default)]
    pub config: AutopilotScheduleConfig,
    #[serde(default)]
    pub os_task_registered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_run_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now_ms: Option<i64>,
}

const fn default_schedule_mode() -> AutopilotScheduleMode {
    AUTOPILOT_DEFAULT_SCHEDULE_MODE
}

const fn default_interval_hours() -> u32 {
    AUTOPILOT_DEFAULT_INTERVAL_HOURS
}

const fn default_max_reclaim_bytes() -> u64 {
    AUTOPILOT_DEFAULT_RECLAIM_BYTES
}

const fn default_max_items() -> u32 {
    AUTOPILOT_DEFAULT_ITEMS
}

impl AutopilotScheduleDraft {
    /// Creates a conservative `preflight_only`, disabled schedule draft with safe default limits.
    pub fn default_for(
        schedule_id: impl Into<String>,
        name: impl Into<String>,
        volume: impl Into<String>,
        schedule_kind: AutopilotScheduleKind,
    ) -> Self {
        let mut config = AutopilotScheduleConfig::default();
        match schedule_kind {
            AutopilotScheduleKind::DormantHighConf => {
                config.min_dormant_days = Some(AUTOPILOT_MIN_DORMANT_DAYS_AUTO);
            }
            AutopilotScheduleKind::OneDriveDehydrate => {
                config.min_age_days = Some(AUTOPILOT_MIN_ONEDRIVE_AGE_DAYS_AUTO);
                config.min_file_bytes = Some(DEFAULT_ONEDRIVE_MIN_FILE_BYTES);
                config.include_pinned = false;
            }
            AutopilotScheduleKind::SafeCache | AutopilotScheduleKind::PlaybookPreflight => {}
        }
        Self {
            schedule_id: schedule_id.into(),
            name: name.into(),
            volume: volume.into(),
            schedule_kind,
            playbook_id: None,
            mode: AUTOPILOT_DEFAULT_SCHEDULE_MODE,
            confirm_autopilot_auto_execute: false,
            enabled: false,
            interval_hours: AUTOPILOT_DEFAULT_INTERVAL_HOURS,
            max_reclaim_bytes: AUTOPILOT_DEFAULT_RECLAIM_BYTES,
            max_items: AUTOPILOT_DEFAULT_ITEMS,
            config,
            os_task_registered: false,
            last_run_at_ms: None,
            next_run_at_ms: None,
            now_ms: None,
        }
    }
}

/// Candidate action kind presented to the shared autopilot evaluator.
///
/// Only the first three variants are ever permitted in `auto_execute`; every other variant is
/// unconditionally rejected by the engine-level narrow whitelist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutopilotCandidateKind {
    /// Verified `RiskLevel::Safe` cache targeted strictly to cross-drive reversible quarantine.
    SafeCacheCrossDriveQuarantine,
    /// High-confidence (`>= 60d`) dormant build artifact targeted strictly to cross-drive quarantine.
    DormantHighConfCrossDriveQuarantine,
    /// Verified `IN_SYNC`, non-pinned (`>= 30d`) OneDrive hydrated file targeted for official dehydration.
    OneDriveDehydrate,
    // --- Hard-forbidden non-whitelisted kinds (explicitly typed for deterministic rejection) ---
    DirectDelete,
    SameDriveQuarantine,
    UninstallResidue,
    DuplicateFile,
    DockerWslSlim,
    WofCompress,
    JunctionMigrate,
    KnownFolderRedirect,
    ConfigRelocate,
    ImColdMediaArchive,
    MsixMove,
    DismResetBase,
    CustomPlaybookStep,
}

impl AutopilotCandidateKind {
    /// Returns `true` iff this action kind belongs to the engine-level `auto_execute` whitelist.
    #[inline]
    pub const fn is_allowed_in_auto_execute(self) -> bool {
        matches!(
            self,
            Self::SafeCacheCrossDriveQuarantine
                | Self::DormantHighConfCrossDriveQuarantine
                | Self::OneDriveDehydrate
        )
    }

    /// Returns `true` iff this action kind matches `schedule_kind` under the narrow whitelist.
    #[inline]
    pub const fn matches_schedule_kind(self, schedule_kind: AutopilotScheduleKind) -> bool {
        matches!(
            (schedule_kind, self),
            (
                AutopilotScheduleKind::SafeCache,
                Self::SafeCacheCrossDriveQuarantine
            ) | (
                AutopilotScheduleKind::DormantHighConf,
                Self::DormantHighConfCrossDriveQuarantine
            ) | (
                AutopilotScheduleKind::OneDriveDehydrate,
                Self::OneDriveDehydrate
            ) | (
                AutopilotScheduleKind::PlaybookPreflight,
                Self::CustomPlaybookStep
            )
        )
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SafeCacheCrossDriveQuarantine => "safe_cache_cross_drive_quarantine",
            Self::DormantHighConfCrossDriveQuarantine => "dormant_high_conf_cross_drive_quarantine",
            Self::OneDriveDehydrate => "onedrive_dehydrate",
            Self::DirectDelete => "direct_delete",
            Self::SameDriveQuarantine => "same_drive_quarantine",
            Self::UninstallResidue => "uninstall_residue",
            Self::DuplicateFile => "duplicate_file",
            Self::DockerWslSlim => "docker_wsl_slim",
            Self::WofCompress => "wof_compress",
            Self::JunctionMigrate => "junction_migrate",
            Self::KnownFolderRedirect => "known_folder_redirect",
            Self::ConfigRelocate => "config_relocate",
            Self::ImColdMediaArchive => "im_cold_media_archive",
            Self::MsixMove => "msix_move",
            Self::DismResetBase => "dism_reset_base",
            Self::CustomPlaybookStep => "custom_playbook_step",
        }
    }
}

/// Candidate item supplied by local discovery to [`evaluate_autopilot_run`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutopilotCandidate {
    pub candidate_id: String,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub kind: AutopilotCandidateKind,
    /// Any candidate requiring UAC elevation is unconditionally forbidden in autopilot runs.
    #[serde(default)]
    pub requires_elevation: bool,
    /// Must be `true` for `SafeCacheCrossDriveQuarantine`.
    #[serde(default)]
    pub is_verified_safe_cache: bool,
    /// Optional rule category (e.g. `"dev"`, `"browser"`) checked against `config.categories`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// Optional ecosystem (e.g. `"cargo"`, `"node"`) checked against `config.ecosystems`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<String>,
    /// Must be `true` for `DormantHighConfCrossDriveQuarantine` (never Medium/Low confidence).
    #[serde(default)]
    pub is_high_confidence_dormant: bool,
    /// Age in days (dormancy age for dormant artifacts, file mtime age for OneDrive files).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub age_days: Option<u32>,
    /// OneDrive candidate metadata (enforced for `OneDriveDehydrate`).
    #[serde(default)]
    pub is_onedrive_pinned: bool,
    #[serde(default)]
    pub is_onedrive_in_sync: bool,
    #[serde(default)]
    pub is_active_cloud_sync_root: bool,
    /// When `true` in `DryRun` mode only, allows offline dry-run evaluation without requiring the
    /// path to exist on disk for on-disk symlink/RM checks. Ignored in `AutoExecute` mode.
    #[serde(default)]
    pub skip_live_fs_checks_in_dry_run: bool,
    /// When `true`, quarantine must preserve the root directory itself and move only interior
    /// children (e.g. `%TEMP%` or rules declaring `children_only: true`).
    #[serde(default)]
    pub children_only: bool,
}

/// Runtime evaluation options passed to [`evaluate_autopilot_run`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutopilotEvaluationRequest {
    /// Requested run mode; defaults to [`AutopilotRunMode::DryRun`].
    pub requested_mode: AutopilotRunMode,
    /// Optional explicit policy fingerprint confirmation (CLI `--confirm-policy-hash <sha256>`).
    pub confirm_policy_hash: Option<String>,
    /// When `true` (e.g. CLI `--apply`), `AutoExecute` fails if `confirm_policy_hash` is absent.
    pub require_confirm_policy_hash: bool,
    /// Evaluation timestamp (Unix epoch milliseconds).
    pub now_ms: i64,
    /// Restart Manager inspection options used for unattended lock & truncation checks.
    pub lock_options: LockCheckOptions,
}

impl AutopilotEvaluationRequest {
    /// Creates a safe read-only `DryRun` evaluation request.
    pub fn dry_run(now_ms: i64) -> Self {
        Self {
            requested_mode: AutopilotRunMode::DryRun,
            confirm_policy_hash: None,
            require_confirm_policy_hash: false,
            now_ms,
            lock_options: LockCheckOptions::default(),
        }
    }

    /// Creates an `AutoExecute` evaluation request requiring explicit SHA-256 fingerprint match.
    pub fn auto_execute_with_hash(now_ms: i64, confirm_policy_hash: impl Into<String>) -> Self {
        Self {
            requested_mode: AutopilotRunMode::AutoExecute,
            confirm_policy_hash: Some(confirm_policy_hash.into()),
            require_confirm_policy_hash: true,
            now_ms,
            lock_options: LockCheckOptions::default(),
        }
    }
}

/// Reason a candidate was skipped during controlled autopilot evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum AutopilotSkipReason {
    ActionNotWhitelisted {
        kind: String,
    },
    KindMismatchForSchedule {
        expected: String,
        actual: String,
    },
    ElevationForbidden,
    VolumeMismatch {
        expected_volume: String,
        actual_path: String,
    },
    NotVerifiedSafeCache,
    CategoryFiltered {
        category: Option<String>,
    },
    EcosystemFiltered {
        ecosystem: Option<String>,
    },
    DormantConfidenceNotHigh,
    AgeBelowMinimum {
        actual_days: Option<u32>,
        min_days: u32,
    },
    OneDrivePinnedForbidden,
    OneDriveNotInSync,
    OneDriveSyncRootInactive,
    OneDriveBelowMinFileSize {
        actual_bytes: u64,
        min_bytes: u64,
    },
    GuardBlocked {
        error_code: String,
        detail: String,
    },
    PathNotFound,
    LockedByProcesses {
        process_count: usize,
        process_names: Vec<String>,
    },
    RestartManagerTruncated {
        scanned_file_count: usize,
    },
    LockInspectionFailed {
        detail: String,
    },
    MaxItemsCircuitBreakerReached {
        max_items: u32,
    },
    MaxBytesCircuitBreakerReached {
        max_reclaim_bytes: u64,
        current_bytes: u64,
        candidate_bytes: u64,
    },
}

/// Run-level block reason causing `auto_execute` to downgrade to `preflight_only` / `Blocked`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum AutopilotBlockReason {
    /// Single-drive machine or no eligible writable fixed cross-drive volume available;
    /// NEVER downgrades to `DirectDelete` or `SameDriveQuarantine`.
    NoCrossDriveQuarantineVolume {
        source_volume: String,
        preferred_volume: Option<String>,
    },
    /// Selected cross-drive quarantine destination lacks `ceil(batch_bytes * 1.2) + 2 GiB`.
    InsufficientQuarantineHeadroom {
        target_volume: String,
        required_bytes: u64,
        available_bytes: u64,
    },
}

/// Candidate approved by every guardrail, whitelist, lock check, and scale circuit breaker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutopilotApprovedItem {
    pub candidate_id: String,
    pub path: PathBuf,
    pub canonical_path: String,
    pub size_bytes: u64,
    pub kind: AutopilotCandidateKind,
    #[serde(default)]
    pub children_only: bool,
}

/// Candidate rejected/skipped during evaluation with structured audit reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutopilotSkippedItem {
    pub candidate_id: String,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub reason: AutopilotSkipReason,
}

/// Complete deterministic outcome of evaluating a schedule against candidates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutopilotEvaluationReport {
    pub schedule_id: String,
    pub schedule_kind: AutopilotScheduleKind,
    pub volume: String,
    pub policy_fingerprint: String,
    pub requested_mode: AutopilotRunMode,
    pub effective_mode: AutopilotRunMode,
    pub status: AutopilotRunStatus,
    pub downgraded_to_preflight: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_reason: Option<AutopilotBlockReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_target_volume: Option<String>,
    pub required_quarantine_free_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_quarantine_free_bytes: Option<u64>,
    pub candidates_evaluated: usize,
    pub approved_candidates: Vec<AutopilotApprovedItem>,
    pub skipped_candidates: Vec<AutopilotSkippedItem>,
    pub total_approved_bytes: u64,
    pub circuit_breaker_hit: bool,
    pub summary: String,
}

impl AutopilotEvaluationReport {
    /// Maps this evaluation report to the Spec 10 §7.1 deterministic CLI exit code.
    pub const fn cli_exit_code(&self) -> i32 {
        match self.status {
            AutopilotRunStatus::Blocked => exit_codes::POLICY_OR_GUARD_DENIED,
            AutopilotRunStatus::Partial => exit_codes::PARTIAL,
            AutopilotRunStatus::Failed | AutopilotRunStatus::Interrupted => {
                exit_codes::INTERNAL_ERROR
            }
            AutopilotRunStatus::Succeeded
            | AutopilotRunStatus::SkippedCooldown
            | AutopilotRunStatus::Running => exit_codes::SUCCESS,
        }
    }
}

/// Maps an [`ActionError`] to the Spec 10 §7.1 deterministic CLI exit code.
pub const fn action_error_to_cli_exit_code(err: &ActionError) -> i32 {
    match err {
        ActionError::AutopilotLockBusy { .. } | ActionError::InsufficientSpace { .. } => {
            exit_codes::LOCK_BUSY_OR_UNAVAILABLE
        }
        ActionError::AutopilotPolicyFingerprintMismatch { .. }
        | ActionError::AutopilotAutoExecuteNotAllowed { .. }
        | ActionError::AutopilotConfirmationRequired { .. }
        | ActionError::BlacklistBlocked { .. }
        | ActionError::InvalidAutopilotSchedule { .. } => exit_codes::POLICY_OR_GUARD_DENIED,
        _ => exit_codes::INTERNAL_ERROR,
    }
}

/// Clamps raw UI/CLI draft limits into the Spec 10 §7.2 hard bounds:
/// `interval_hours` in `6..=720`, `max_reclaim_bytes` in `256 MiB..=50 GiB`, `max_items` in `1..=500`.
pub const fn clamp_autopilot_limits(
    interval_hours: u32,
    max_reclaim_bytes: u64,
    max_items: u32,
) -> (u32, u64, u32) {
    let clamped_hours = if interval_hours < AUTOPILOT_MIN_INTERVAL_HOURS {
        AUTOPILOT_MIN_INTERVAL_HOURS
    } else if interval_hours > AUTOPILOT_MAX_INTERVAL_HOURS {
        AUTOPILOT_MAX_INTERVAL_HOURS
    } else {
        interval_hours
    };
    let clamped_bytes = if max_reclaim_bytes < AUTOPILOT_MIN_RECLAIM_BYTES {
        AUTOPILOT_MIN_RECLAIM_BYTES
    } else if max_reclaim_bytes > AUTOPILOT_MAX_RECLAIM_BYTES {
        AUTOPILOT_MAX_RECLAIM_BYTES
    } else {
        max_reclaim_bytes
    };
    let clamped_items = if max_items < AUTOPILOT_MIN_ITEMS {
        AUTOPILOT_MIN_ITEMS
    } else if max_items > AUTOPILOT_MAX_ITEMS {
        AUTOPILOT_MAX_ITEMS
    } else {
        max_items
    };
    (clamped_hours, clamped_bytes, clamped_items)
}

/// Computes the Spec 10 §7.2 cross-drive quarantine free-space headroom requirement:
/// `ceil(batch_bytes * 1.2) + 2 GiB` using overflow-safe 128-bit arithmetic.
pub fn compute_autopilot_quarantine_required_bytes(batch_bytes: u64) -> u64 {
    let scaled = (u128::from(batch_bytes).saturating_mul(AUTOPILOT_QUARANTINE_HEADROOM_NUMERATOR))
        .div_ceil(AUTOPILOT_QUARANTINE_HEADROOM_DENOMINATOR);
    let total = scaled.saturating_add(u128::from(AUTOPILOT_QUARANTINE_HEADROOM_FLOOR_BYTES));
    u64::try_from(total).unwrap_or(u64::MAX)
}

/// Computes `next_run_at_ms = from_ms + interval_hours * 3_600_000` with saturating arithmetic.
pub fn compute_next_run_at_ms(interval_hours: u32, from_ms: i64) -> i64 {
    let delta_ms = i64::from(interval_hours).saturating_mul(3_600_000);
    from_ms.saturating_add(delta_ms)
}

/// Returns `true` when an enabled schedule is due to run at `now_ms`.
pub fn is_schedule_due(schedule: &AutopilotScheduleRecord, now_ms: i64) -> bool {
    if !schedule.enabled {
        return false;
    }
    match schedule.next_run_at_ms {
        Some(next_ms) => now_ms >= next_ms,
        None => match schedule.last_run_at_ms {
            Some(last_ms) => now_ms >= compute_next_run_at_ms(schedule.interval_hours, last_ms),
            None => true,
        },
    }
}

/// Validates a schedule or playbook identifier (`[a-zA-Z0-9_-]`, no path traversal).
pub fn is_valid_autopilot_identifier(id: &str, max_len: usize) -> bool {
    let trimmed = id.trim();
    if trimmed.is_empty() || trimmed.len() > max_len {
        return false;
    }
    trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Validates and canonicalizes an [`AutopilotScheduleConfig`] for the given `(volume, kind, mode)`.
pub fn validate_and_canonicalize_schedule_config(
    source_volume: &str,
    schedule_kind: AutopilotScheduleKind,
    mode: AutopilotScheduleMode,
    raw: &AutopilotScheduleConfig,
) -> Result<(AutopilotScheduleConfig, String), ActionError> {
    let norm_vol =
        normalize_volume(source_volume).map_err(|_| ActionError::InvalidAutopilotSchedule {
            reason: format!("invalid target volume '{source_volume}'"),
        })?;

    let mut canonical = AutopilotScheduleConfig::default();

    match schedule_kind {
        AutopilotScheduleKind::SafeCache => {
            if !raw.ecosystems.is_empty()
                || raw.min_dormant_days.is_some()
                || raw.min_age_days.is_some()
                || raw.min_file_bytes.is_some()
                || raw.include_pinned
            {
                return Err(ActionError::InvalidAutopilotSchedule {
                    reason: "safe_cache config only permits categories and quarantine_volume"
                        .to_string(),
                });
            }
            canonical.categories = normalize_string_list(&raw.categories, "categories")?;
            canonical.quarantine_volume = normalize_cross_drive_quarantine_volume(
                raw.quarantine_volume.as_deref(),
                &norm_vol,
            )?;
        }
        AutopilotScheduleKind::DormantHighConf => {
            if !raw.categories.is_empty()
                || raw.min_age_days.is_some()
                || raw.min_file_bytes.is_some()
                || raw.include_pinned
            {
                return Err(ActionError::InvalidAutopilotSchedule {
                    reason: "dormant_high_conf config only permits ecosystems, min_dormant_days, and quarantine_volume".to_string(),
                });
            }
            let min_days = raw
                .min_dormant_days
                .unwrap_or(AUTOPILOT_MIN_DORMANT_DAYS_AUTO);
            if mode == AutopilotScheduleMode::AutoExecute
                && min_days < AUTOPILOT_MIN_DORMANT_DAYS_AUTO
            {
                return Err(ActionError::InvalidAutopilotSchedule {
                    reason: format!(
                        "dormant_high_conf auto_execute requires min_dormant_days >= {AUTOPILOT_MIN_DORMANT_DAYS_AUTO} (got {min_days})"
                    ),
                });
            }
            if min_days == 0 {
                return Err(ActionError::InvalidAutopilotSchedule {
                    reason: "min_dormant_days must be >= 1".to_string(),
                });
            }
            canonical.ecosystems = normalize_string_list(&raw.ecosystems, "ecosystems")?;
            canonical.min_dormant_days = Some(min_days);
            canonical.quarantine_volume = normalize_cross_drive_quarantine_volume(
                raw.quarantine_volume.as_deref(),
                &norm_vol,
            )?;
        }
        AutopilotScheduleKind::OneDriveDehydrate => {
            if !raw.categories.is_empty()
                || !raw.ecosystems.is_empty()
                || raw.min_dormant_days.is_some()
                || raw.quarantine_volume.is_some()
            {
                return Err(ActionError::InvalidAutopilotSchedule {
                    reason: "onedrive_dehydrate config only permits min_age_days, min_file_bytes, and include_pinned".to_string(),
                });
            }
            let min_age = raw
                .min_age_days
                .unwrap_or(AUTOPILOT_MIN_ONEDRIVE_AGE_DAYS_AUTO);
            if mode == AutopilotScheduleMode::AutoExecute {
                if min_age < AUTOPILOT_MIN_ONEDRIVE_AGE_DAYS_AUTO {
                    return Err(ActionError::InvalidAutopilotSchedule {
                        reason: format!(
                            "onedrive_dehydrate auto_execute requires min_age_days >= {AUTOPILOT_MIN_ONEDRIVE_AGE_DAYS_AUTO} (got {min_age})"
                        ),
                    });
                }
                if raw.include_pinned {
                    return Err(ActionError::InvalidAutopilotSchedule {
                        reason:
                            "onedrive_dehydrate auto_execute strictly forbids include_pinned = true"
                                .to_string(),
                    });
                }
            }
            let min_file_bytes = raw
                .min_file_bytes
                .unwrap_or(DEFAULT_ONEDRIVE_MIN_FILE_BYTES)
                .max(64 * 1024);
            canonical.min_age_days = Some(min_age);
            canonical.min_file_bytes = Some(min_file_bytes);
            canonical.include_pinned = raw.include_pinned;
        }
        AutopilotScheduleKind::PlaybookPreflight => {
            if mode == AutopilotScheduleMode::AutoExecute {
                return Err(ActionError::AutopilotAutoExecuteNotAllowed {
                    schedule_id: String::new(),
                    reason: "playbook_preflight schedules are strictly read-only and forbidden from auto_execute".to_string(),
                });
            }
            if !raw.categories.is_empty()
                || !raw.ecosystems.is_empty()
                || raw.quarantine_volume.is_some()
                || raw.min_dormant_days.is_some()
                || raw.min_age_days.is_some()
                || raw.min_file_bytes.is_some()
                || raw.include_pinned
            {
                return Err(ActionError::InvalidAutopilotSchedule {
                    reason: "playbook_preflight config must be empty ({})".to_string(),
                });
            }
        }
    }

    let canonical_json =
        serde_json::to_string(&canonical).map_err(|err| ActionError::InvalidAutopilotSchedule {
            reason: format!("failed to serialize canonical autopilot config: {err}"),
        })?;
    Ok((canonical, canonical_json))
}

/// Structured inputs hashed canonically into `autopilot_schedules.policy_fingerprint` (Spec 10 §7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutopilotPolicyFingerprintInput<'a> {
    pub schedule_id: &'a str,
    pub volume: &'a str,
    pub schedule_kind: AutopilotScheduleKind,
    pub playbook_id: Option<&'a str>,
    pub mode: AutopilotScheduleMode,
    pub interval_hours: u32,
    pub max_reclaim_bytes: u64,
    pub max_items: u32,
    pub canonical_config_json: &'a str,
}

/// Canonical payload structure hashed to form `policy_fingerprint` (Spec 10 §7.2).
#[derive(Serialize)]
struct FingerprintInput<'a> {
    version: u8,
    schedule_id: &'a str,
    volume: &'a str,
    schedule_kind: &'a str,
    playbook_id: Option<&'a str>,
    mode: &'a str,
    interval_hours: u32,
    max_reclaim_bytes: u64,
    max_items: u32,
    canonical_config_json: &'a str,
}

/// Computes the canonical SHA-256 hex `policy_fingerprint` from normalized schedule parameters
/// (Spec 10 §7.2).
pub fn compute_autopilot_policy_fingerprint(
    input: &AutopilotPolicyFingerprintInput<'_>,
) -> Result<String, ActionError> {
    let norm_vol =
        normalize_volume(input.volume).map_err(|_| ActionError::InvalidAutopilotSchedule {
            reason: format!("invalid target volume '{}'", input.volume),
        })?;
    let payload = FingerprintInput {
        version: 1,
        schedule_id: input.schedule_id.trim(),
        volume: &norm_vol,
        schedule_kind: input.schedule_kind.as_str(),
        playbook_id: input.playbook_id.map(str::trim).filter(|s| !s.is_empty()),
        mode: input.mode.as_str(),
        interval_hours: input.interval_hours,
        max_reclaim_bytes: input.max_reclaim_bytes,
        max_items: input.max_items,
        canonical_config_json: input.canonical_config_json,
    };
    let encoded =
        serde_json::to_string(&payload).map_err(|err| ActionError::InvalidAutopilotSchedule {
            reason: format!("failed to serialize policy fingerprint payload: {err}"),
        })?;
    let mut hasher = Sha256::new();
    hasher.update(encoded.as_bytes());
    let digest = hasher.finalize();
    Ok(hex_encode_lower(&digest))
}

/// Recomputes `policy_fingerprint` for a persisted [`AutopilotScheduleRecord`] after parsing and
/// canonicalizing its stored `config_json`.
pub fn compute_schedule_record_policy_fingerprint(
    schedule: &AutopilotScheduleRecord,
) -> Result<(AutopilotScheduleConfig, String), ActionError> {
    let parsed_cfg: AutopilotScheduleConfig =
        serde_json::from_str(&schedule.config_json).map_err(|err| {
            ActionError::InvalidAutopilotSchedule {
                reason: format!("invalid stored config_json: {err}"),
            }
        })?;
    let (canonical_cfg, canonical_json) = validate_and_canonicalize_schedule_config(
        &schedule.volume,
        schedule.schedule_kind,
        schedule.mode,
        &parsed_cfg,
    )?;
    let fp = compute_autopilot_policy_fingerprint(&AutopilotPolicyFingerprintInput {
        schedule_id: &schedule.schedule_id,
        volume: &schedule.volume,
        schedule_kind: schedule.schedule_kind,
        playbook_id: schedule.playbook_id.as_deref(),
        mode: schedule.mode,
        interval_hours: schedule.interval_hours,
        max_reclaim_bytes: schedule.max_reclaim_bytes,
        max_items: schedule.max_items,
        canonical_config_json: &canonical_json,
    })?;
    Ok((canonical_cfg, fp))
}

/// Validates an [`AutopilotScheduleDraft`], enforces bounds and confirmation gates, and produces
/// a ready-to-persist [`UpsertAutopilotSchedule`] with its canonical `config_json` and SHA-256
/// `policy_fingerprint`.
pub fn build_validated_autopilot_schedule(
    draft: &AutopilotScheduleDraft,
) -> Result<UpsertAutopilotSchedule, ActionError> {
    let schedule_id = draft.schedule_id.trim();
    if !is_valid_autopilot_identifier(schedule_id, AUTOPILOT_MAX_SCHEDULE_ID_LEN) {
        return Err(ActionError::InvalidAutopilotSchedule {
            reason: format!(
                "schedule_id '{schedule_id}' must be 1..={AUTOPILOT_MAX_SCHEDULE_ID_LEN} ASCII alphanumeric/'-'/'_' characters"
            ),
        });
    }

    let name = draft.name.trim();
    if name.is_empty() || name.chars().count() > AUTOPILOT_MAX_SCHEDULE_NAME_LEN {
        return Err(ActionError::InvalidAutopilotSchedule {
            reason: format!(
                "schedule name must be 1..={AUTOPILOT_MAX_SCHEDULE_NAME_LEN} characters"
            ),
        });
    }

    let norm_vol =
        normalize_volume(&draft.volume).map_err(|_| ActionError::InvalidAutopilotSchedule {
            reason: format!("invalid target volume '{}'", draft.volume),
        })?;

    if draft.schedule_kind.is_preflight_only_enforced()
        && draft.mode == AutopilotScheduleMode::AutoExecute
    {
        return Err(ActionError::AutopilotAutoExecuteNotAllowed {
            schedule_id: schedule_id.to_string(),
            reason:
                "playbook_preflight schedules are strictly read-only and cannot enable auto_execute"
                    .to_string(),
        });
    }

    if draft.mode == AutopilotScheduleMode::AutoExecute && !draft.confirm_autopilot_auto_execute {
        return Err(ActionError::AutopilotConfirmationRequired {
            confirmation_key: CONFIRM_AUTOPILOT_AUTO_EXECUTE,
            reason: "enabling auto_execute on a scheduled autopilot policy requires explicit user confirmation".to_string(),
        });
    }

    let playbook_id = draft
        .playbook_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    match draft.schedule_kind {
        AutopilotScheduleKind::PlaybookPreflight => {
            let Some(pid) = playbook_id.as_deref() else {
                return Err(ActionError::InvalidAutopilotSchedule {
                    reason: "playbook_preflight schedule requires a valid playbook_id".to_string(),
                });
            };
            if !is_valid_autopilot_identifier(pid, AUTOPILOT_MAX_PLAYBOOK_ID_LEN) {
                return Err(ActionError::InvalidAutopilotSchedule {
                    reason: format!("invalid playbook_id '{pid}'"),
                });
            }
        }
        _ => {
            if playbook_id.is_some() {
                return Err(ActionError::InvalidAutopilotSchedule {
                    reason: "playbook_id is only allowed when schedule_kind is playbook_preflight"
                        .to_string(),
                });
            }
        }
    }

    let (interval_hours, max_reclaim_bytes, max_items) = clamp_autopilot_limits(
        draft.interval_hours,
        draft.max_reclaim_bytes,
        draft.max_items,
    );

    let (_canonical_cfg, canonical_config_json) = validate_and_canonicalize_schedule_config(
        &norm_vol,
        draft.schedule_kind,
        draft.mode,
        &draft.config,
    )
    .map_err(|err| match err {
        ActionError::AutopilotAutoExecuteNotAllowed { reason, .. } => {
            ActionError::AutopilotAutoExecuteNotAllowed {
                schedule_id: schedule_id.to_string(),
                reason,
            }
        }
        other => other,
    })?;

    let policy_fingerprint =
        compute_autopilot_policy_fingerprint(&AutopilotPolicyFingerprintInput {
            schedule_id,
            volume: &norm_vol,
            schedule_kind: draft.schedule_kind,
            playbook_id: playbook_id.as_deref(),
            mode: draft.mode,
            interval_hours,
            max_reclaim_bytes,
            max_items,
            canonical_config_json: &canonical_config_json,
        })?;

    Ok(UpsertAutopilotSchedule {
        schedule_id: schedule_id.to_string(),
        name: name.to_string(),
        volume: norm_vol,
        schedule_kind: draft.schedule_kind,
        playbook_id,
        mode: draft.mode,
        enabled: draft.enabled,
        interval_hours,
        max_reclaim_bytes,
        max_items,
        config_json: canonical_config_json,
        policy_fingerprint,
        os_task_registered: draft.os_task_registered,
        last_run_at_ms: draft.last_run_at_ms,
        next_run_at_ms: draft.next_run_at_ms,
        now_ms: draft.now_ms,
    })
}

/// Strictly verifies a persisted [`AutopilotScheduleRecord`] before any run:
/// 1. Structural & hard-bounds check (catches direct SQLite tampering of limits/mode/kind).
/// 2. Recomputes SHA-256 `policy_fingerprint` and verifies exact match with stored fingerprint.
/// 3. If `confirm_policy_hash` is provided (or required), verifies exact match.
pub fn verify_schedule_policy_integrity(
    schedule: &AutopilotScheduleRecord,
    confirm_policy_hash: Option<&str>,
    require_confirm_policy_hash: bool,
) -> Result<(AutopilotScheduleConfig, String), ActionError> {
    if !is_valid_autopilot_identifier(&schedule.schedule_id, AUTOPILOT_MAX_SCHEDULE_ID_LEN) {
        return Err(ActionError::InvalidAutopilotSchedule {
            reason: format!("invalid schedule_id '{}'", schedule.schedule_id),
        });
    }
    let _norm_vol =
        normalize_volume(&schedule.volume).map_err(|_| ActionError::InvalidAutopilotSchedule {
            reason: format!("invalid volume '{}'", schedule.volume),
        })?;

    if schedule.schedule_kind.is_preflight_only_enforced()
        && schedule.mode == AutopilotScheduleMode::AutoExecute
    {
        return Err(ActionError::AutopilotAutoExecuteNotAllowed {
            schedule_id: schedule.schedule_id.clone(),
            reason: "playbook_preflight schedule cannot run in auto_execute mode".to_string(),
        });
    }

    if schedule.interval_hours < AUTOPILOT_MIN_INTERVAL_HOURS
        || schedule.interval_hours > AUTOPILOT_MAX_INTERVAL_HOURS
    {
        return Err(ActionError::AutopilotPolicyFingerprintMismatch {
            schedule_id: schedule.schedule_id.clone(),
            reason: format!(
                "interval_hours {} outside allowed range {}..={}",
                schedule.interval_hours, AUTOPILOT_MIN_INTERVAL_HOURS, AUTOPILOT_MAX_INTERVAL_HOURS
            ),
        });
    }
    if schedule.max_reclaim_bytes < AUTOPILOT_MIN_RECLAIM_BYTES
        || schedule.max_reclaim_bytes > AUTOPILOT_MAX_RECLAIM_BYTES
    {
        return Err(ActionError::AutopilotPolicyFingerprintMismatch {
            schedule_id: schedule.schedule_id.clone(),
            reason: format!(
                "max_reclaim_bytes {} outside allowed range {}..={}",
                schedule.max_reclaim_bytes,
                AUTOPILOT_MIN_RECLAIM_BYTES,
                AUTOPILOT_MAX_RECLAIM_BYTES
            ),
        });
    }
    if schedule.max_items < AUTOPILOT_MIN_ITEMS || schedule.max_items > AUTOPILOT_MAX_ITEMS {
        return Err(ActionError::AutopilotPolicyFingerprintMismatch {
            schedule_id: schedule.schedule_id.clone(),
            reason: format!(
                "max_items {} outside allowed range {}..={}",
                schedule.max_items, AUTOPILOT_MIN_ITEMS, AUTOPILOT_MAX_ITEMS
            ),
        });
    }

    let (canonical_cfg, expected_fp) = compute_schedule_record_policy_fingerprint(schedule)?;

    if !is_valid_sha256_hex(&schedule.policy_fingerprint)
        || !constant_time_eq_ascii_ignore_case(&schedule.policy_fingerprint, &expected_fp)
    {
        return Err(ActionError::AutopilotPolicyFingerprintMismatch {
            schedule_id: schedule.schedule_id.clone(),
            reason: "stored policy_fingerprint does not match recomputed schedule SHA-256 (possible tampering)".to_string(),
        });
    }

    match confirm_policy_hash.map(str::trim).filter(|s| !s.is_empty()) {
        Some(provided) => {
            if !is_valid_sha256_hex(provided)
                || !constant_time_eq_ascii_ignore_case(provided, &expected_fp)
            {
                return Err(ActionError::AutopilotPolicyFingerprintMismatch {
                    schedule_id: schedule.schedule_id.clone(),
                    reason:
                        "provided --confirm-policy-hash does not match schedule policy_fingerprint"
                            .to_string(),
                });
            }
        }
        None if require_confirm_policy_hash => {
            return Err(ActionError::AutopilotPolicyFingerprintMismatch {
                schedule_id: schedule.schedule_id.clone(),
                reason: "missing required --confirm-policy-hash for auto_execute".to_string(),
            });
        }
        None => {}
    }

    Ok((canonical_cfg, expected_fp))
}

/// Evaluates an autopilot schedule against discovered local candidates, enforcing:
/// - SHA-256 `policy_fingerprint` anti-tamper check
/// - Narrow `auto_execute` whitelist (`safe_cache`, `dormant_high_conf >= 60d`, `onedrive_dehydrate >= 30d non-pinned`)
/// - `PathGuard` system blacklist / `ActionKind::Dehydrate` reverse-allowlist
/// - Unattended Restart Manager lock & `truncated == true` conservative skip
/// - Scale circuit breakers (`max_items`, `max_reclaim_bytes`)
/// - Cross-drive quarantine availability & headroom circuit breaker (`batch * 1.2 + 2 GiB`)
pub fn evaluate_autopilot_run(
    schedule: &AutopilotScheduleRecord,
    request: &AutopilotEvaluationRequest,
    candidates: &[AutopilotCandidate],
    guard: &PathGuard,
    lock_inspector: &dyn LockInspector,
    volume_probe: &dyn VolumeProbe,
) -> Result<AutopilotEvaluationReport, ActionError> {
    evaluate_autopilot_run_with_sync_root_verifier(
        schedule,
        request,
        candidates,
        guard,
        lock_inspector,
        volume_probe,
        is_path_in_active_cloud_sync_root,
    )
}

/// Testable variant of [`evaluate_autopilot_run`] allowing an injectable Cloud Filter sync-root
/// verifier (for deterministic OneDrive live filesystem guardrail tests without live OneDrive).
pub fn evaluate_autopilot_run_with_sync_root_verifier<F>(
    schedule: &AutopilotScheduleRecord,
    request: &AutopilotEvaluationRequest,
    candidates: &[AutopilotCandidate],
    guard: &PathGuard,
    lock_inspector: &dyn LockInspector,
    volume_probe: &dyn VolumeProbe,
    verify_sync_root: F,
) -> Result<AutopilotEvaluationReport, ActionError>
where
    F: Fn(&Path) -> bool,
{
    let require_hash = request.requested_mode == AutopilotRunMode::AutoExecute
        && request.require_confirm_policy_hash;
    let (config, policy_fingerprint) = verify_schedule_policy_integrity(
        schedule,
        request.confirm_policy_hash.as_deref(),
        require_hash,
    )?;

    if request.requested_mode == AutopilotRunMode::AutoExecute {
        if schedule.mode != AutopilotScheduleMode::AutoExecute {
            return Err(ActionError::AutopilotAutoExecuteNotAllowed {
                schedule_id: schedule.schedule_id.clone(),
                reason: "schedule mode is preflight_only; refusing auto_execute override"
                    .to_string(),
            });
        }
        if schedule.schedule_kind.is_preflight_only_enforced() {
            return Err(ActionError::AutopilotAutoExecuteNotAllowed {
                schedule_id: schedule.schedule_id.clone(),
                reason: "playbook_preflight is strictly read-only".to_string(),
            });
        }
    }

    let norm_vol =
        normalize_volume(&schedule.volume).map_err(|_| ActionError::InvalidAutopilotSchedule {
            reason: format!("invalid schedule volume '{}'", schedule.volume),
        })?;

    let mut approved_candidates: Vec<AutopilotApprovedItem> = Vec::new();
    let mut skipped_candidates: Vec<AutopilotSkippedItem> = Vec::new();
    let mut total_approved_bytes: u64 = 0;
    let mut circuit_breaker_hit = false;

    for candidate in candidates {
        if let Some(reason) = evaluate_single_candidate(
            schedule,
            &norm_vol,
            &config,
            request,
            candidate,
            guard,
            lock_inspector,
            &verify_sync_root,
        ) {
            skipped_candidates.push(AutopilotSkippedItem {
                candidate_id: candidate.candidate_id.clone(),
                path: candidate.path.clone(),
                size_bytes: candidate.size_bytes,
                reason,
            });
            continue;
        }

        // Scale circuit breaker #1: max_items
        if approved_candidates.len() >= schedule.max_items as usize {
            circuit_breaker_hit = true;
            skipped_candidates.push(AutopilotSkippedItem {
                candidate_id: candidate.candidate_id.clone(),
                path: candidate.path.clone(),
                size_bytes: candidate.size_bytes,
                reason: AutopilotSkipReason::MaxItemsCircuitBreakerReached {
                    max_items: schedule.max_items,
                },
            });
            continue;
        }

        // Scale circuit breaker #2: max_reclaim_bytes
        if total_approved_bytes.saturating_add(candidate.size_bytes) > schedule.max_reclaim_bytes {
            circuit_breaker_hit = true;
            skipped_candidates.push(AutopilotSkippedItem {
                candidate_id: candidate.candidate_id.clone(),
                path: candidate.path.clone(),
                size_bytes: candidate.size_bytes,
                reason: AutopilotSkipReason::MaxBytesCircuitBreakerReached {
                    max_reclaim_bytes: schedule.max_reclaim_bytes,
                    current_bytes: total_approved_bytes,
                    candidate_bytes: candidate.size_bytes,
                },
            });
            continue;
        }

        let canonical_path = match ensure_guard_path_allowed(
            guard,
            schedule.schedule_kind,
            &candidate.path.to_string_lossy(),
            candidate.children_only,
        ) {
            Ok(c) => c,
            Err(err) => {
                skipped_candidates.push(AutopilotSkippedItem {
                    candidate_id: candidate.candidate_id.clone(),
                    path: candidate.path.clone(),
                    size_bytes: candidate.size_bytes,
                    reason: AutopilotSkipReason::GuardBlocked {
                        error_code: err.code().to_string(),
                        detail: err.to_string(),
                    },
                });
                continue;
            }
        };

        total_approved_bytes = total_approved_bytes.saturating_add(candidate.size_bytes);
        approved_candidates.push(AutopilotApprovedItem {
            candidate_id: candidate.candidate_id.clone(),
            path: candidate.path.clone(),
            canonical_path,
            size_bytes: candidate.size_bytes,
            kind: candidate.kind,
            children_only: candidate.children_only,
        });
    }

    // Cross-drive quarantine availability & headroom circuit breaker for quarantine-based schedules.
    let needs_cross_drive_quarantine = matches!(
        schedule.schedule_kind,
        AutopilotScheduleKind::SafeCache | AutopilotScheduleKind::DormantHighConf
    );

    let mut effective_mode = request.requested_mode;
    let mut status = AutopilotRunStatus::Succeeded;
    let mut downgraded_to_preflight = false;
    let mut block_reason: Option<AutopilotBlockReason> = None;
    let mut quarantine_target_volume: Option<String> = None;
    let mut required_quarantine_free_bytes: u64 = 0;
    let mut available_quarantine_free_bytes: Option<u64> = None;

    if needs_cross_drive_quarantine {
        required_quarantine_free_bytes =
            compute_autopilot_quarantine_required_bytes(total_approved_bytes);
        let volumes = volume_probe.list_fixed_volumes()?;
        let selected_dest = select_cross_drive_quarantine_volume(
            &volumes,
            &norm_vol,
            config.quarantine_volume.as_deref(),
        );

        match selected_dest {
            None => {
                if request.requested_mode == AutopilotRunMode::AutoExecute {
                    effective_mode = AutopilotRunMode::DryRun;
                    status = AutopilotRunStatus::Blocked;
                    downgraded_to_preflight = true;
                    block_reason = Some(AutopilotBlockReason::NoCrossDriveQuarantineVolume {
                        source_volume: norm_vol.clone(),
                        preferred_volume: config.quarantine_volume.clone(),
                    });
                }
            }
            Some(dest) => {
                quarantine_target_volume = Some(dest.drive.clone());
                available_quarantine_free_bytes = Some(dest.available_bytes);
                if request.requested_mode == AutopilotRunMode::AutoExecute
                    && !approved_candidates.is_empty()
                    && dest.available_bytes < required_quarantine_free_bytes
                {
                    effective_mode = AutopilotRunMode::DryRun;
                    status = AutopilotRunStatus::Blocked;
                    downgraded_to_preflight = true;
                    block_reason = Some(AutopilotBlockReason::InsufficientQuarantineHeadroom {
                        target_volume: dest.drive,
                        required_bytes: required_quarantine_free_bytes,
                        available_bytes: dest.available_bytes,
                    });
                }
            }
        }
    }

    let summary = build_evaluation_summary(&EvaluationSummaryContext {
        schedule_name: &schedule.name,
        effective_mode,
        status,
        block_reason: block_reason.as_ref(),
        approved_count: approved_candidates.len(),
        skipped_count: skipped_candidates.len(),
        approved_bytes: total_approved_bytes,
        circuit_breaker_hit,
    });

    Ok(AutopilotEvaluationReport {
        schedule_id: schedule.schedule_id.clone(),
        schedule_kind: schedule.schedule_kind,
        volume: norm_vol,
        policy_fingerprint,
        requested_mode: request.requested_mode,
        effective_mode,
        status,
        downgraded_to_preflight,
        block_reason,
        quarantine_target_volume,
        required_quarantine_free_bytes,
        available_quarantine_free_bytes,
        candidates_evaluated: candidates.len(),
        approved_candidates,
        skipped_candidates,
        total_approved_bytes,
        circuit_breaker_hit,
        summary,
    })
}

#[allow(clippy::too_many_arguments)]
fn evaluate_single_candidate<F>(
    schedule: &AutopilotScheduleRecord,
    norm_vol: &str,
    config: &AutopilotScheduleConfig,
    request: &AutopilotEvaluationRequest,
    candidate: &AutopilotCandidate,
    guard: &PathGuard,
    lock_inspector: &dyn LockInspector,
    verify_sync_root: &F,
) -> Option<AutopilotSkipReason>
where
    F: Fn(&Path) -> bool,
{
    if candidate.requires_elevation {
        return Some(AutopilotSkipReason::ElevationForbidden);
    }

    if request.requested_mode == AutopilotRunMode::AutoExecute
        && !candidate.kind.is_allowed_in_auto_execute()
    {
        return Some(AutopilotSkipReason::ActionNotWhitelisted {
            kind: candidate.kind.as_str().to_string(),
        });
    }

    if !candidate.kind.matches_schedule_kind(schedule.schedule_kind) {
        if !candidate.kind.is_allowed_in_auto_execute()
            && schedule.schedule_kind != AutopilotScheduleKind::PlaybookPreflight
        {
            return Some(AutopilotSkipReason::ActionNotWhitelisted {
                kind: candidate.kind.as_str().to_string(),
            });
        }
        return Some(AutopilotSkipReason::KindMismatchForSchedule {
            expected: schedule.schedule_kind.as_str().to_string(),
            actual: candidate.kind.as_str().to_string(),
        });
    }

    let path_str = candidate.path.to_string_lossy();
    if !path_belongs_to_volume(&path_str, norm_vol) {
        return Some(AutopilotSkipReason::VolumeMismatch {
            expected_volume: norm_vol.to_string(),
            actual_path: path_str.into_owned(),
        });
    }

    // Strategy-specific narrow whitelist invariants.
    match schedule.schedule_kind {
        AutopilotScheduleKind::SafeCache => {
            if !candidate.is_verified_safe_cache {
                return Some(AutopilotSkipReason::NotVerifiedSafeCache);
            }
            if !config.categories.is_empty() {
                let matched = candidate.category.as_deref().is_some_and(|cat| {
                    let norm = cat.trim().to_ascii_lowercase();
                    config.categories.iter().any(|allowed| allowed == &norm)
                });
                if !matched {
                    return Some(AutopilotSkipReason::CategoryFiltered {
                        category: candidate.category.clone(),
                    });
                }
            }
        }
        AutopilotScheduleKind::DormantHighConf => {
            if !candidate.is_high_confidence_dormant {
                return Some(AutopilotSkipReason::DormantConfidenceNotHigh);
            }
            if !config.ecosystems.is_empty() {
                let matched = candidate.ecosystem.as_deref().is_some_and(|eco| {
                    let norm = eco.trim().to_ascii_lowercase();
                    config.ecosystems.iter().any(|allowed| allowed == &norm)
                });
                if !matched {
                    return Some(AutopilotSkipReason::EcosystemFiltered {
                        ecosystem: candidate.ecosystem.clone(),
                    });
                }
            }
            let min_days = config
                .min_dormant_days
                .unwrap_or(AUTOPILOT_MIN_DORMANT_DAYS_AUTO);
            let enforced_min_days = if request.requested_mode == AutopilotRunMode::AutoExecute {
                min_days.max(AUTOPILOT_MIN_DORMANT_DAYS_AUTO)
            } else {
                min_days
            };
            if candidate.age_days.is_none_or(|d| d < enforced_min_days) {
                return Some(AutopilotSkipReason::AgeBelowMinimum {
                    actual_days: candidate.age_days,
                    min_days: enforced_min_days,
                });
            }
        }
        AutopilotScheduleKind::OneDriveDehydrate => {
            if !candidate.is_active_cloud_sync_root {
                return Some(AutopilotSkipReason::OneDriveSyncRootInactive);
            }
            if !candidate.is_onedrive_in_sync {
                return Some(AutopilotSkipReason::OneDriveNotInSync);
            }
            if candidate.is_onedrive_pinned
                && (request.requested_mode == AutopilotRunMode::AutoExecute
                    || !config.include_pinned)
            {
                return Some(AutopilotSkipReason::OneDrivePinnedForbidden);
            }
            let min_age = config
                .min_age_days
                .unwrap_or(AUTOPILOT_MIN_ONEDRIVE_AGE_DAYS_AUTO);
            let enforced_min_age = if request.requested_mode == AutopilotRunMode::AutoExecute {
                min_age.max(AUTOPILOT_MIN_ONEDRIVE_AGE_DAYS_AUTO)
            } else {
                min_age
            };
            if candidate.age_days.is_none_or(|d| d < enforced_min_age) {
                return Some(AutopilotSkipReason::AgeBelowMinimum {
                    actual_days: candidate.age_days,
                    min_days: enforced_min_age,
                });
            }
            let min_bytes = config
                .min_file_bytes
                .unwrap_or(DEFAULT_ONEDRIVE_MIN_FILE_BYTES);
            if candidate.size_bytes < min_bytes {
                return Some(AutopilotSkipReason::OneDriveBelowMinFileSize {
                    actual_bytes: candidate.size_bytes,
                    min_bytes,
                });
            }
        }
        AutopilotScheduleKind::PlaybookPreflight => {}
    }

    // Engine-level PathGuard check (blacklist + children_only scope for Delete, reverse-allowlist
    // for Dehydrate).
    let lexical_canonical = match ensure_guard_path_allowed(
        guard,
        schedule.schedule_kind,
        &path_str,
        candidate.children_only,
    ) {
        Ok(c) => c,
        Err(err) => {
            return Some(AutopilotSkipReason::GuardBlocked {
                error_code: err.code().to_string(),
                detail: err.to_string(),
            });
        }
    };

    if matches!(
        schedule.schedule_kind,
        AutopilotScheduleKind::SafeCache | AutopilotScheduleKind::DormantHighConf
    ) {
        if let Some(ac) = matching_anti_cheat_segment(&lexical_canonical) {
            return Some(AutopilotSkipReason::GuardBlocked {
                error_code: "guardrail_blocked".to_string(),
                detail: format!(
                    "autopilot refuses anti-cheat directory '{ac}': '{lexical_canonical}'"
                ),
            });
        }
    }

    let run_live_fs_checks = request.requested_mode == AutopilotRunMode::AutoExecute
        || !candidate.skip_live_fs_checks_in_dry_run;

    if run_live_fs_checks {
        match schedule.schedule_kind {
            AutopilotScheduleKind::SafeCache | AutopilotScheduleKind::DormantHighConf => {
                // Explicitly reject candidate symlinks / Junctions / reparse points (even when
                // pointing outside system blacklists) and fail closed on metadata errors.
                match fs::symlink_metadata(&candidate.path) {
                    Ok(meta) => {
                        if is_metadata_reparse_point(&meta) {
                            return Some(AutopilotSkipReason::GuardBlocked {
                                error_code: "reparse_point_forbidden".to_string(),
                                detail: format!(
                                    "autopilot refuses symlink/junction/reparse-point candidate '{}'",
                                    candidate.path.display()
                                ),
                            });
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        return Some(AutopilotSkipReason::PathNotFound);
                    }
                    Err(err) => {
                        return Some(AutopilotSkipReason::GuardBlocked {
                            error_code: "io_error".to_string(),
                            detail: format!(
                                "failed to inspect symlink metadata for '{}': {err}",
                                candidate.path.display()
                            ),
                        });
                    }
                }

                if let Err(err) = guard
                    .ensure_delete_scope_allowed_on_disk(&candidate.path, candidate.children_only)
                {
                    return Some(match err {
                        ActionError::PathNotFound { .. } => AutopilotSkipReason::PathNotFound,
                        other => AutopilotSkipReason::GuardBlocked {
                            error_code: other.code().to_string(),
                            detail: other.to_string(),
                        },
                    });
                }

                // Re-check resolved real path for anti-cheat segments (prevents ancestor junction
                // aliasing into EasyAntiCheat / BattlEye / Vanguard / etc.).
                match fs::canonicalize(&candidate.path) {
                    Ok(real_path) => {
                        let real_raw = real_path.to_string_lossy();
                        let real_norm = match canonicalize_action_path(&real_raw) {
                            Ok(n) => n,
                            Err(err) => {
                                return Some(AutopilotSkipReason::GuardBlocked {
                                    error_code: err.code().to_string(),
                                    detail: err.to_string(),
                                });
                            }
                        };
                        if let Some(ac) = matching_anti_cheat_segment(&real_norm) {
                            return Some(AutopilotSkipReason::GuardBlocked {
                                error_code: "guardrail_blocked".to_string(),
                                detail: format!(
                                    "autopilot refuses resolved anti-cheat directory '{ac}': '{real_norm}'"
                                ),
                            });
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        return Some(AutopilotSkipReason::PathNotFound);
                    }
                    Err(err) => {
                        return Some(AutopilotSkipReason::GuardBlocked {
                            error_code: "io_error".to_string(),
                            detail: format!(
                                "failed to canonicalize candidate '{}': {err}",
                                candidate.path.display()
                            ),
                        });
                    }
                }

                // Unattended Restart Manager check: skip conservatively on ANY lock OR `truncated == true`!
                if let Some(skip) =
                    check_unattended_lock(lock_inspector, &candidate.path, &request.lock_options)
                {
                    return Some(skip);
                }
            }
            AutopilotScheduleKind::OneDriveDehydrate => {
                // Live filesystem + Cloud Filter sync-root + reparse-point check (blocks symlink /
                // Junction escape and inactive sync roots even if caller set `is_active_cloud_sync_root`).
                if let Err(err) =
                    guard.ensure_dehydrate_allowed_on_disk_with(&candidate.path, verify_sync_root)
                {
                    return Some(match err {
                        ActionError::PathNotFound { .. } => AutopilotSkipReason::PathNotFound,
                        other => AutopilotSkipReason::GuardBlocked {
                            error_code: other.code().to_string(),
                            detail: other.to_string(),
                        },
                    });
                }

                // Unattended Restart Manager check on OneDrive file before dehydration.
                if let Some(skip) =
                    check_unattended_lock(lock_inspector, &candidate.path, &request.lock_options)
                {
                    return Some(skip);
                }
            }
            AutopilotScheduleKind::PlaybookPreflight => {}
        }
    }

    None
}

fn check_unattended_lock(
    lock_inspector: &dyn LockInspector,
    path: &Path,
    lock_options: &LockCheckOptions,
) -> Option<AutopilotSkipReason> {
    match lock_inspector.inspect_path(path, lock_options) {
        Ok(report) => {
            if report.is_locked() {
                let process_names = report
                    .processes
                    .iter()
                    .take(5)
                    .map(|p| p.app_name.clone())
                    .collect();
                return Some(AutopilotSkipReason::LockedByProcesses {
                    process_count: report.processes.len(),
                    process_names,
                });
            }
            if report.truncated {
                return Some(AutopilotSkipReason::RestartManagerTruncated {
                    scanned_file_count: report.scanned_file_count,
                });
            }
            None
        }
        Err(ActionError::PathNotFound { .. }) => Some(AutopilotSkipReason::PathNotFound),
        Err(err) => Some(AutopilotSkipReason::LockInspectionFailed {
            detail: err.to_string(),
        }),
    }
}

fn ensure_guard_path_allowed(
    guard: &PathGuard,
    kind: AutopilotScheduleKind,
    path: &str,
    children_only: bool,
) -> Result<String, ActionError> {
    match kind {
        AutopilotScheduleKind::OneDriveDehydrate => guard.ensure_dehydrate_allowed(path),
        AutopilotScheduleKind::SafeCache | AutopilotScheduleKind::DormantHighConf => {
            guard.ensure_delete_scope_allowed(path, children_only)
        }
        AutopilotScheduleKind::PlaybookPreflight => guard.ensure_delete_allowed(path),
    }
}

fn select_cross_drive_quarantine_volume(
    volumes: &[VolumeCandidate],
    source_volume: &str,
    preferred_volume: Option<&str>,
) -> Option<VolumeCandidate> {
    let mut eligible: Vec<VolumeCandidate> = volumes
        .iter()
        .filter(|v| v.is_fixed && !v.drive.eq_ignore_ascii_case(source_volume))
        .filter(|v| preferred_volume.is_none_or(|pref| v.drive.eq_ignore_ascii_case(pref)))
        .cloned()
        .collect();
    eligible.sort_by(|a, b| {
        b.available_bytes
            .cmp(&a.available_bytes)
            .then_with(|| a.drive.cmp(&b.drive))
    });
    eligible.into_iter().next()
}

fn normalize_cross_drive_quarantine_volume(
    raw: Option<&str>,
    source_volume: &str,
) -> Result<Option<String>, ActionError> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let norm = normalize_volume(trimmed).map_err(|_| ActionError::InvalidAutopilotSchedule {
        reason: format!("invalid quarantine_volume '{trimmed}'"),
    })?;
    if norm.eq_ignore_ascii_case(source_volume) {
        return Err(ActionError::InvalidAutopilotSchedule {
            reason: format!(
                "quarantine_volume '{norm}' must differ from source volume '{source_volume}' (same-drive staging is forbidden in autopilot)"
            ),
        });
    }
    Ok(Some(norm))
}

fn normalize_string_list(items: &[String], field: &str) -> Result<Vec<String>, ActionError> {
    let mut out = Vec::with_capacity(items.len());
    for raw in items {
        let norm = raw.trim().to_ascii_lowercase();
        if norm.is_empty() || norm.len() > 64 {
            return Err(ActionError::InvalidAutopilotSchedule {
                reason: format!("invalid entry '{raw}' in autopilot config '{field}'"),
            });
        }
        if !norm
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(ActionError::InvalidAutopilotSchedule {
                reason: format!("invalid characters in autopilot config '{field}': '{raw}'"),
            });
        }
        out.push(norm);
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn path_belongs_to_volume(path: &str, norm_vol: &str) -> bool {
    let normalized = path.replace('/', "\\");
    let stripped = normalized.strip_prefix(r"\\?\").unwrap_or(&normalized);
    let prefix = format!(r"{norm_vol}\");
    stripped
        .get(..prefix.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(&prefix))
}

fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

fn constant_time_eq_ascii_ignore_case(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.as_bytes().iter().zip(b.as_bytes().iter()) {
        diff |= x.to_ascii_lowercase() ^ y.to_ascii_lowercase();
    }
    diff == 0
}

fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

struct EvaluationSummaryContext<'a> {
    schedule_name: &'a str,
    effective_mode: AutopilotRunMode,
    status: AutopilotRunStatus,
    block_reason: Option<&'a AutopilotBlockReason>,
    approved_count: usize,
    skipped_count: usize,
    approved_bytes: u64,
    circuit_breaker_hit: bool,
}

fn build_evaluation_summary(ctx: &EvaluationSummaryContext<'_>) -> String {
    if let Some(reason) = ctx.block_reason {
        return match reason {
            AutopilotBlockReason::NoCrossDriveQuarantineVolume { source_volume, .. } => format!(
                "策略「{}」已降级为仅预检并阻断：{} 无可用跨盘固定卷，禁止降级为直接删除或同盘暂存",
                ctx.schedule_name, source_volume
            ),
            AutopilotBlockReason::InsufficientQuarantineHeadroom {
                target_volume,
                required_bytes,
                available_bytes,
            } => format!(
                "策略「{}」已熔断阻断：隔离目标卷 {} 可用空间（{} B）低于安全余量要求（{} B）",
                ctx.schedule_name, target_volume, available_bytes, required_bytes
            ),
        };
    }

    let mode_label = match ctx.effective_mode {
        AutopilotRunMode::DryRun => "只读预检",
        AutopilotRunMode::AutoExecute => "受控自动执行",
    };
    let breaker_note = if ctx.circuit_breaker_hit {
        "（已触发单次规模熔断上限）"
    } else {
        ""
    };
    format!(
        "策略「{}」[{mode_label}/{}]：通过 {} 项（{} B），跳过 {} 项{breaker_note}",
        ctx.schedule_name, ctx.status, ctx.approved_count, ctx.approved_bytes, ctx.skipped_count
    )
}

/// Checks whether a candidate path is syntactically safe for unattended autopilot quarantine
/// (helper for CLI / desktop discovery adapters).
pub fn is_path_on_volume(path: &Path, volume: &str) -> bool {
    normalize_volume(volume)
        .ok()
        .is_some_and(|norm| path_belongs_to_volume(&path.to_string_lossy(), &norm))
}
