use std::fmt;
use std::io;
use std::path::PathBuf;

use crate::guardrails::{ActionKind, ProtectedCategory};
use crate::restart_manager::LockingProcess;

/// Errors returned by `core-actions` guardrails, Restart Manager lock detection,
/// and immutable SQLite `audit_logs` persistence.
#[derive(Debug)]
pub enum ActionError {
    /// Target path is malformed, relative, contains wildcards/ADS/NUL, or attempts `..` escape.
    InvalidPath { path: String, reason: String },
    /// Target path does not exist on disk when filesystem verification or lock inspection is required.
    PathNotFound { path: PathBuf },
    /// Operation was blocked by the hardcoded engine-level system path or Junction blacklist.
    BlacklistBlocked {
        action: ActionKind,
        path: String,
        canonical_path: String,
        category: ProtectedCategory,
        reason: String,
    },
    /// Junction source/target pair violates structural safety invariants (e.g. ancestor/descendant
    /// loop, identical paths, UNC share, or source already being a reparse point).
    InvalidJunctionPair {
        source: String,
        target: String,
        reason: String,
    },
    /// One or more active Windows processes hold open handles locking files under the target path.
    LockedByProcesses {
        path: PathBuf,
        processes: Vec<LockingProcess>,
    },
    /// Windows Restart Manager API returned a non-success Win32 error code.
    RestartManagerFailed {
        operation: &'static str,
        win32_code: u32,
        message: String,
    },
    /// Audit log entry failed structural validation (e.g. empty `action_type` or `target`).
    InvalidAuditEntry { reason: String },
    /// Destination volume lacks sufficient free space for a safe cross-drive transfer.
    InsufficientSpace {
        path: PathBuf,
        required_bytes: u64,
        available_bytes: u64,
    },
    /// Quarantine ledger item was not found for the given identifier.
    QuarantineItemNotFound { id: String },
    /// Quarantine item is not in the required lifecycle state for the requested operation.
    InvalidQuarantineState {
        id: String,
        current_status: String,
        expected: &'static str,
    },
    /// Original path is already occupied on disk; refusing to overwrite user data on restore.
    RestoreTargetOccupied { orig_path: PathBuf },
    /// Permanent purge requires explicit interactive user confirmation (never silent auto-delete).
    PurgeConfirmationRequired { reason: String },
    /// Cross-drive quarantine copy failed post-copy verification before source removal.
    QuarantineVerificationFailed {
        source: PathBuf,
        staged: PathBuf,
        reason: String,
    },
    /// Target cannot be safely quarantined (e.g. reparse point, quarantine root, or nested link).
    UnsupportedQuarantineTarget { path: PathBuf, reason: String },
    /// Junction ledger entry was not found for the given identifier.
    JunctionLedgerNotFound { id: String },
    /// Junction ledger entry is not in the required state for the requested operation.
    InvalidJunctionState {
        id: String,
        current_state: String,
        expected: &'static str,
    },
    /// Another active or interrupted Junction transaction already owns `source_path`.
    JunctionTransactionInProgress {
        source_path: String,
        existing_id: String,
        current_state: String,
    },
    /// Junction target or staging/backup path is already occupied on disk; refusing to overwrite.
    JunctionTargetOccupied { path: PathBuf },
    /// SHA-256 verification tree or file/byte count check failed during Junction migration/restore.
    JunctionVerificationFailed {
        source: PathBuf,
        target: PathBuf,
        reason: String,
    },
    /// Native Windows reparse point IOCTL (`FSCTL_SET_REPARSE_POINT` / `FSCTL_GET_REPARSE_POINT`) failed.
    JunctionReparseFailed {
        operation: &'static str,
        path: PathBuf,
        reason: String,
    },
    /// On-disk Junction link does not match the persisted `junction_ledger` target.
    JunctionIntegrityMismatch {
        source: PathBuf,
        expected_target: PathBuf,
        reason: String,
    },
    /// Interrupted Junction transaction could not be safely recovered or rolled back automatically.
    JunctionRecoveryFailed {
        id: String,
        state: String,
        reason: String,
    },
    /// Source tree contains unsupported content (e.g. nested reparse points) for safe Junction migration.
    UnsupportedJunctionContent { path: PathBuf, reason: String },
    /// Rule or caller referenced a `template_id` outside the hardcoded `CommandTemplate` whitelist.
    UnknownCommandTemplate { template_id: String },
    /// Structured parameter supplied to a `CommandTemplate` failed validation (regex, bounds, or blacklist).
    InvalidCommandParameter {
        template_id: &'static str,
        parameter: &'static str,
        reason: String,
    },
    /// Whitelisted native command exited non-zero or failed to launch.
    CommandExecutionFailed {
        template_id: &'static str,
        program: String,
        exit_code: Option<i32>,
        stderr: String,
        message: String,
    },
    /// Virtual disk compaction failed via native `virtdisk.dll` (and optional `diskpart` fallback).
    VhdxCompactionFailed {
        path: PathBuf,
        primary_error: String,
        fallback_error: Option<String>,
    },
    /// Environment variable name is syntactically invalid for Windows `HKCU\Environment`.
    InvalidEnvVar { name: String, reason: String },
    /// Environment variable is protected (e.g. `PATH`, `SYSTEMROOT`, `USERPROFILE`) and cannot be redirected.
    ProtectedEnvVar { name: String, reason: String },
    /// Windows Registry operation on `HKCU\Environment` (or `HKEY_USERS\<sid>\Environment`) failed.
    EnvRegistryFailed {
        operation: &'static str,
        var_name: String,
        win32_code: Option<u32>,
        message: String,
    },
    /// Destination directory for environment redirection + data migration is already occupied on disk.
    EnvRedirectTargetOccupied { path: PathBuf },
    /// Persisted SQLite row contained unexpected or out-of-range values.
    CorruptedData { message: String },
    /// Target filesystem or volume does not support the requested operation (e.g. non-NTFS or WOF unavailable).
    UnsupportedFilesystem {
        path: PathBuf,
        filesystem: String,
        reason: String,
    },
    /// WOF compression batch ledger row was not found for the given `batch_id`.
    WofBatchNotFound { batch_id: String },
    /// WOF compression batch is not in a valid lifecycle state for the requested operation.
    InvalidWofBatchState {
        batch_id: String,
        current_status: String,
        expected: &'static str,
    },
    /// Native relocation ledger row (`relocation_records`) was not found for the given `record_id`.
    RelocationRecordNotFound { record_id: String },
    /// Native relocation ledger row is not in a valid lifecycle state for the requested operation.
    InvalidRelocationState {
        record_id: String,
        current_status: String,
        expected: &'static str,
    },
    /// IM cold media archive batch (`im_archive_batches`) was not found for the given `batch_id`.
    ImArchiveBatchNotFound { batch_id: String },
    /// IM cold media archive batch is not in a valid lifecycle state for the requested operation.
    InvalidImArchiveBatchState {
        batch_id: String,
        current_status: String,
        expected: &'static str,
    },
    /// IM cold media archive requires explicit user confirmation (`confirm_im_cold_archive`).
    ImArchiveConfirmationRequired {
        confirmation_key: &'static str,
        reason: String,
    },
    /// Source root, relative path, or archive target violated IM cold media whitelist/cross-drive rules.
    ImArchiveTargetInvalid { path: String, reason: String },
    /// Known Folder is managed by OneDrive Known Folder Move (KFM) or another active cloud sync root.
    KnownFolderManagedByOneDrive {
        folder: String,
        path: String,
        reason: String,
    },
    /// Windows policy or permissions deny redirecting this Known Folder (`GetRedirectionCapabilities`).
    KnownFolderPolicyDenied {
        folder: String,
        capabilities_bits: u32,
        reason: String,
    },
    /// Target path for Known Folder redirection failed safety, non-system-drive, nesting, or empty-dir checks.
    KnownFolderTargetInvalid {
        folder: String,
        target: String,
        reason: String,
    },
    /// Redirecting `Documents` or `Desktop` requires explicit app-compatibility secondary confirmation.
    KnownFolderConfirmationRequired {
        folder: String,
        confirmation_key: &'static str,
        reason: String,
    },
    /// Win32 `IKnownFolderManager::Redirect` or post-redirect verification failed.
    KnownFolderRedirectFailed {
        folder: String,
        operation: &'static str,
        hresult: Option<i32>,
        reason: String,
    },
    /// Application config file exceeded the `<= 1 MiB` safety read limit.
    ConfigFileTooLarge {
        path: PathBuf,
        size_bytes: u64,
        max_bytes: u64,
    },
    /// Application config file (or its leaf) is a symlink / reparse point and refused for safety.
    ConfigFileSymlinkBlocked { path: PathBuf, reason: String },
    /// Adapter automatically downgraded to manual guidance because the config schema is unknown,
    /// corrupted, ambiguous, or missing for a strict-schema application.
    ConfigRelocateDowngradedToGuide {
        adapter_id: String,
        config_path: Option<Box<PathBuf>>,
        reason: String,
        manual_guide: String,
    },
    /// Config-aware relocation requires explicit user secondary confirmation (e.g. `CARGO_HOME` PATH impact).
    ConfigRelocateConfirmationRequired {
        adapter_id: String,
        confirmation_key: &'static str,
        reason: String,
    },
    /// Target config file or environment variable was modified by the user after DiskPulse applied
    /// the relocation; rollback requires explicit confirmation to avoid overwriting user edits.
    ConfigRelocateModifiedSinceApply {
        record_id: String,
        path: Option<PathBuf>,
        reason: String,
    },
    /// Persisted `.bak` config backup is missing or failed SHA-256 integrity verification during rollback.
    ConfigRelocateBackupCorrupted {
        record_id: String,
        backup_path: PathBuf,
        reason: String,
    },
    /// MSIX relocation was blocked because the active privileged backend runs under `LocalSystem`
    /// (`DiskPulseSvc.exe`) or a cross-account elevated Administrator token (SID != interactive user).
    MsixBlockedCrossAccountOrService { reason: String },
    /// MSIX native move requires launching a same-user elevated Helper (`helper_sid == user_sid`).
    MsixRequiresSameUserElevation { reason: String },
    /// Windows blocked unpackaged portable process from calling WinRT MSIX deployment APIs
    /// (`E_ACCESSDENIED` / `APPMODEL_ERROR_NO_PACKAGE` / `E_ILLEGAL_METHOD_CALL`); downgrade to Gate B.
    MsixBlockedByUnpackagedIdentity {
        operation: &'static str,
        hresult: Option<i32>,
        reason: String,
    },
    /// Target MSIX package is an OS inbox, system-signed, framework, resource, optional, or
    /// non-removable package and cannot be moved.
    MsixSystemPackageBlocked {
        package_full_name: String,
        reason: String,
    },
    /// MSIX volume initialization (`AddPackageVolumeAsync`) or package move requires explicit confirmation.
    MsixConfirmationRequired {
        confirmation_key: &'static str,
        reason: String,
    },
    /// WinRT `PackageManager` operation failed with an unexpected runtime/deployment error.
    MsixOperationFailed {
        operation: &'static str,
        hresult: Option<i32>,
        reason: String,
    },
    /// Cross-process exclusive `<data_dir>/autopilot.lock` is currently held by another process
    /// (desktop scheduler or `diskpulse-cli.exe`, E6.1a).
    AutopilotLockBusy { lock_path: PathBuf },
    /// Official uninstall tracking session (`uninstall_sessions`) was not found (E6.1a).
    UninstallSessionNotFound { session_id: String },
    /// Official uninstall tracking session is not in a valid lifecycle state (E6.1a).
    InvalidUninstallSessionState {
        session_id: String,
        current_status: String,
        expected: &'static str,
    },
    /// Controlled autopilot schedule (`autopilot_schedules`) failed validation (E6.1a).
    InvalidAutopilotSchedule { reason: String },
    /// Controlled autopilot schedule (`autopilot_schedules`) was not found (E6.1a).
    AutopilotScheduleNotFound { schedule_id: String },
    /// Controlled autopilot run (`autopilot_runs`) was not found (E6.1a).
    AutopilotRunNotFound { run_id: String },
    /// Controlled autopilot run is not in a valid lifecycle state (E6.1a).
    InvalidAutopilotRunState {
        run_id: String,
        current_status: String,
        expected: &'static str,
    },
    /// Controlled autopilot schedule failed SHA-256 `policy_fingerprint` anti-tamper check
    /// or CLI `--confirm-policy-hash` verification (E6.5a, Spec 10 §7.2).
    AutopilotPolicyFingerprintMismatch { schedule_id: String, reason: String },
    /// Controlled autopilot schedule or kind is not authorized for `auto_execute` (E6.5a).
    AutopilotAutoExecuteNotAllowed { schedule_id: String, reason: String },
    /// Enabling `auto_execute` on an autopilot schedule requires explicit user confirmation (E6.5a).
    AutopilotConfirmationRequired {
        confirmation_key: &'static str,
        reason: String,
    },
    /// Operation was cooperatively cancelled by the user and safely rolled back.
    Cancelled { phase: String, message: String },
    /// Underlying SQLite error from `rusqlite`.
    Sqlite(rusqlite::Error),
    /// Filesystem I/O error.
    Io(io::Error),
}

impl ActionError {
    /// Stable machine-readable error code for IPC / frontend presentation.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidPath { .. } => "invalid_path",
            Self::PathNotFound { .. } => "path_not_found",
            Self::BlacklistBlocked {
                action: ActionKind::Junction,
                ..
            } => "junction_forbidden",
            Self::BlacklistBlocked { .. } => "blacklist_blocked",
            Self::InvalidJunctionPair { .. } => "invalid_junction_pair",
            Self::LockedByProcesses { .. } => "locked_by_processes",
            Self::RestartManagerFailed { .. } => "restart_manager_failed",
            Self::InvalidAuditEntry { .. } => "invalid_audit_entry",
            Self::InsufficientSpace { .. } => "insufficient_space",
            Self::QuarantineItemNotFound { .. } => "quarantine_item_not_found",
            Self::InvalidQuarantineState { .. } => "invalid_quarantine_state",
            Self::RestoreTargetOccupied { .. } => "restore_target_occupied",
            Self::PurgeConfirmationRequired { .. } => "purge_confirmation_required",
            Self::QuarantineVerificationFailed { .. } => "quarantine_verification_failed",
            Self::UnsupportedQuarantineTarget { .. } => "unsupported_quarantine_target",
            Self::JunctionLedgerNotFound { .. } => "junction_ledger_not_found",
            Self::InvalidJunctionState { .. } => "invalid_junction_state",
            Self::JunctionTransactionInProgress { .. } => "junction_transaction_in_progress",
            Self::JunctionTargetOccupied { .. } => "junction_target_occupied",
            Self::JunctionVerificationFailed { .. } => "junction_verification_failed",
            Self::JunctionReparseFailed { .. } => "junction_reparse_failed",
            Self::JunctionIntegrityMismatch { .. } => "junction_integrity_mismatch",
            Self::JunctionRecoveryFailed { .. } => "junction_recovery_failed",
            Self::UnsupportedJunctionContent { .. } => "unsupported_junction_content",
            Self::UnknownCommandTemplate { .. } => "unknown_command_template",
            Self::InvalidCommandParameter { .. } => "invalid_command_parameter",
            Self::CommandExecutionFailed { .. } => "command_execution_failed",
            Self::VhdxCompactionFailed { .. } => "vhdx_compaction_failed",
            Self::InvalidEnvVar { .. } => "invalid_env_var",
            Self::ProtectedEnvVar { .. } => "protected_env_var",
            Self::EnvRegistryFailed { .. } => "env_registry_failed",
            Self::EnvRedirectTargetOccupied { .. } => "env_redirect_target_occupied",
            Self::CorruptedData { .. } => "corrupted_data",
            Self::UnsupportedFilesystem { .. } => "unsupported_filesystem",
            Self::WofBatchNotFound { .. } => "wof_batch_not_found",
            Self::InvalidWofBatchState { .. } => "invalid_wof_batch_state",
            Self::RelocationRecordNotFound { .. } => "relocation_record_not_found",
            Self::InvalidRelocationState { .. } => "invalid_relocation_state",
            Self::ImArchiveBatchNotFound { .. } => "im_archive_batch_not_found",
            Self::InvalidImArchiveBatchState { .. } => "invalid_im_archive_batch_state",
            Self::ImArchiveConfirmationRequired { .. } => "im_archive_confirmation_required",
            Self::ImArchiveTargetInvalid { .. } => "im_archive_target_invalid",
            Self::KnownFolderManagedByOneDrive { .. } => "known_folder_managed_by_onedrive",
            Self::KnownFolderPolicyDenied { .. } => "known_folder_policy_denied",
            Self::KnownFolderTargetInvalid { .. } => "known_folder_target_invalid",
            Self::KnownFolderConfirmationRequired { .. } => "known_folder_confirmation_required",
            Self::KnownFolderRedirectFailed { .. } => "known_folder_redirect_failed",
            Self::ConfigFileTooLarge { .. } => "config_file_too_large",
            Self::ConfigFileSymlinkBlocked { .. } => "config_file_symlink_blocked",
            Self::ConfigRelocateDowngradedToGuide { .. } => "config_relocate_downgraded_to_guide",
            Self::ConfigRelocateConfirmationRequired { .. } => {
                "config_relocate_confirmation_required"
            }
            Self::ConfigRelocateModifiedSinceApply { .. } => "config_relocate_modified_since_apply",
            Self::ConfigRelocateBackupCorrupted { .. } => "config_relocate_backup_corrupted",
            Self::MsixBlockedCrossAccountOrService { .. } => {
                "msix_blocked_cross_account_or_service"
            }
            Self::MsixRequiresSameUserElevation { .. } => "msix_requires_same_user_elevation",
            Self::MsixBlockedByUnpackagedIdentity { .. } => "msix_blocked_by_unpackaged_identity",
            Self::MsixSystemPackageBlocked { .. } => "msix_system_package_blocked",
            Self::MsixConfirmationRequired { .. } => "msix_confirmation_required",
            Self::MsixOperationFailed { .. } => "msix_operation_failed",
            Self::AutopilotLockBusy { .. } => "autopilot_lock_busy",
            Self::UninstallSessionNotFound { .. } => "uninstall_session_not_found",
            Self::InvalidUninstallSessionState { .. } => "invalid_uninstall_session_state",
            Self::InvalidAutopilotSchedule { .. } => "invalid_autopilot_schedule",
            Self::AutopilotScheduleNotFound { .. } => "autopilot_schedule_not_found",
            Self::AutopilotRunNotFound { .. } => "autopilot_run_not_found",
            Self::InvalidAutopilotRunState { .. } => "invalid_autopilot_run_state",
            Self::AutopilotPolicyFingerprintMismatch { .. } => "schedule_fingerprint_mismatch",
            Self::AutopilotAutoExecuteNotAllowed { .. } => "autopilot_auto_execute_not_allowed",
            Self::AutopilotConfirmationRequired { .. } => "autopilot_confirmation_required",
            Self::Cancelled { .. } => "operation_cancelled",
            Self::Sqlite(_) => "sqlite_error",
            Self::Io(_) => "io_error",
        }
    }
}

impl fmt::Display for ActionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath { path, reason } => {
                write!(f, "invalid action path '{path}': {reason}")
            }
            Self::PathNotFound { path } => {
                write!(f, "action target path not found: '{}'", path.display())
            }
            Self::BlacklistBlocked {
                action,
                path,
                canonical_path,
                category,
                reason,
            } => write!(
                f,
                "blocked {action:?} on '{path}' (canonical: '{canonical_path}', category: {category:?}): {reason}"
            ),
            Self::InvalidJunctionPair {
                source,
                target,
                reason,
            } => write!(
                f,
                "invalid Junction pair ('{source}' -> '{target}'): {reason}"
            ),
            Self::LockedByProcesses { path, processes } => {
                let summary: Vec<String> = processes
                    .iter()
                    .take(5)
                    .map(|p| format!("{} (PID {})", p.app_name, p.pid))
                    .collect();
                write!(
                    f,
                    "path '{}' is locked by {} process(es): {}",
                    path.display(),
                    processes.len(),
                    summary.join(", ")
                )
            }
            Self::RestartManagerFailed {
                operation,
                win32_code,
                message,
            } => write!(
                f,
                "Windows Restart Manager {operation} failed (Win32 error {win32_code}): {message}"
            ),
            Self::InvalidAuditEntry { reason } => {
                write!(f, "invalid audit log entry: {reason}")
            }
            Self::InsufficientSpace {
                path,
                required_bytes,
                available_bytes,
            } => write!(
                f,
                "insufficient free space at '{}': need {required_bytes} bytes, only {available_bytes} bytes available",
                path.display()
            ),
            Self::QuarantineItemNotFound { id } => {
                write!(f, "quarantine item not found: '{id}'")
            }
            Self::InvalidQuarantineState {
                id,
                current_status,
                expected,
            } => write!(
                f,
                "quarantine item '{id}' is in state '{current_status}', expected '{expected}'"
            ),
            Self::RestoreTargetOccupied { orig_path } => write!(
                f,
                "cannot restore quarantine item because original path already exists: '{}'",
                orig_path.display()
            ),
            Self::PurgeConfirmationRequired { reason } => {
                write!(f, "manual purge confirmation required: {reason}")
            }
            Self::QuarantineVerificationFailed {
                source,
                staged,
                reason,
            } => write!(
                f,
                "quarantine copy verification failed ('{}' -> '{}'): {reason}",
                source.display(),
                staged.display()
            ),
            Self::UnsupportedQuarantineTarget { path, reason } => write!(
                f,
                "unsupported quarantine target '{}': {reason}",
                path.display()
            ),
            Self::JunctionLedgerNotFound { id } => {
                write!(f, "junction ledger entry not found: '{id}'")
            }
            Self::InvalidJunctionState {
                id,
                current_state,
                expected,
            } => write!(
                f,
                "junction ledger entry '{id}' is in state '{current_state}', expected '{expected}'"
            ),
            Self::JunctionTransactionInProgress {
                source_path,
                existing_id,
                current_state,
            } => write!(
                f,
                "junction transaction '{existing_id}' for '{source_path}' is already in state '{current_state}'"
            ),
            Self::JunctionTargetOccupied { path } => write!(
                f,
                "junction path is already occupied on disk (refusing to overwrite): '{}'",
                path.display()
            ),
            Self::JunctionVerificationFailed {
                source,
                target,
                reason,
            } => write!(
                f,
                "junction SHA-256 verification failed ('{}' <-> '{}'): {reason}",
                source.display(),
                target.display()
            ),
            Self::JunctionReparseFailed {
                operation,
                path,
                reason,
            } => write!(
                f,
                "NTFS Junction {operation} failed on '{}': {reason}",
                path.display()
            ),
            Self::JunctionIntegrityMismatch {
                source,
                expected_target,
                reason,
            } => write!(
                f,
                "junction integrity mismatch on '{}' (expected target '{}'): {reason}",
                source.display(),
                expected_target.display()
            ),
            Self::JunctionRecoveryFailed { id, state, reason } => write!(
                f,
                "junction recovery failed for '{id}' (state '{state}'): {reason}"
            ),
            Self::UnsupportedJunctionContent { path, reason } => write!(
                f,
                "unsupported content for Junction migration at '{}': {reason}",
                path.display()
            ),
            Self::UnknownCommandTemplate { template_id } => write!(
                f,
                "unknown command template_id '{template_id}' (not in core-actions whitelist)"
            ),
            Self::InvalidCommandParameter {
                template_id,
                parameter,
                reason,
            } => write!(
                f,
                "invalid parameter '{parameter}' for command template '{template_id}': {reason}"
            ),
            Self::CommandExecutionFailed {
                template_id,
                program,
                exit_code,
                stderr,
                message,
            } => {
                if let Some(code) = exit_code {
                    if stderr.trim().is_empty() {
                        write!(
                            f,
                            "command template '{template_id}' ('{program}') exited with code {code}: {message}"
                        )
                    } else {
                        write!(
                            f,
                            "command template '{template_id}' ('{program}') exited with code {code}: {message} (stderr: {})",
                            stderr.trim()
                        )
                    }
                } else {
                    write!(
                        f,
                        "command template '{template_id}' ('{program}') failed: {message}"
                    )
                }
            }
            Self::VhdxCompactionFailed {
                path,
                primary_error,
                fallback_error,
            } => match fallback_error {
                Some(fb) => write!(
                    f,
                    "virtual disk compaction failed for '{}': virtdisk.dll error: {primary_error}; diskpart fallback error: {fb}",
                    path.display()
                ),
                None => write!(
                    f,
                    "virtual disk compaction failed for '{}': virtdisk.dll error: {primary_error}",
                    path.display()
                ),
            },
            Self::InvalidEnvVar { name, reason } => {
                write!(f, "invalid environment variable name '{name}': {reason}")
            }
            Self::ProtectedEnvVar { name, reason } => write!(
                f,
                "environment variable '{name}' is protected and cannot be redirected: {reason}"
            ),
            Self::EnvRegistryFailed {
                operation,
                var_name,
                win32_code,
                message,
            } => match win32_code {
                Some(code) => write!(
                    f,
                    "registry {operation} for '{var_name}' failed (Win32 error {code}): {message}"
                ),
                None => write!(
                    f,
                    "registry {operation} for '{var_name}' failed: {message}"
                ),
            },
            Self::EnvRedirectTargetOccupied { path } => write!(
                f,
                "environment redirect migration target already exists and is non-empty: '{}'",
                path.display()
            ),
            Self::CorruptedData { message } => write!(f, "corrupted action data: {message}"),
            Self::UnsupportedFilesystem {
                path,
                filesystem,
                reason,
            } => write!(
                f,
                "unsupported filesystem '{filesystem}' at '{}': {reason}",
                path.display()
            ),
            Self::WofBatchNotFound { batch_id } => {
                write!(f, "WOF compression batch not found: '{batch_id}'")
            }
            Self::InvalidWofBatchState {
                batch_id,
                current_status,
                expected,
            } => write!(
                f,
                "WOF compression batch '{batch_id}' is in state '{current_status}', expected '{expected}'"
            ),
            Self::RelocationRecordNotFound { record_id } => {
                write!(f, "relocation record not found: '{record_id}'")
            }
            Self::InvalidRelocationState {
                record_id,
                current_status,
                expected,
            } => write!(
                f,
                "relocation record '{record_id}' is in state '{current_status}', expected '{expected}'"
            ),
            Self::ImArchiveBatchNotFound { batch_id } => {
                write!(f, "IM cold media archive batch not found: '{batch_id}'")
            }
            Self::InvalidImArchiveBatchState {
                batch_id,
                current_status,
                expected,
            } => write!(
                f,
                "IM cold media archive batch '{batch_id}' is in state '{current_status}', expected '{expected}'"
            ),
            Self::ImArchiveConfirmationRequired {
                confirmation_key,
                reason,
            } => write!(
                f,
                "secondary confirmation '{confirmation_key}' required for IM cold media archive: {reason}"
            ),
            Self::ImArchiveTargetInvalid { path, reason } => write!(
                f,
                "invalid IM cold media archive path '{path}': {reason}"
            ),
            Self::KnownFolderManagedByOneDrive {
                folder,
                path,
                reason,
            } => write!(
                f,
                "known folder '{folder}' ('{path}') is managed by OneDrive/cloud sync: {reason}"
            ),
            Self::KnownFolderPolicyDenied {
                folder,
                capabilities_bits,
                reason,
            } => write!(
                f,
                "known folder '{folder}' redirection denied by policy/permissions (caps=0x{capabilities_bits:08X}): {reason}"
            ),
            Self::KnownFolderTargetInvalid {
                folder,
                target,
                reason,
            } => write!(
                f,
                "invalid redirection target '{target}' for known folder '{folder}': {reason}"
            ),
            Self::KnownFolderConfirmationRequired {
                folder,
                confirmation_key,
                reason,
            } => write!(
                f,
                "secondary confirmation '{confirmation_key}' required to redirect known folder '{folder}': {reason}"
            ),
            Self::KnownFolderRedirectFailed {
                folder,
                operation,
                hresult,
                reason,
            } => match hresult {
                Some(hr) => write!(
                    f,
                    "known folder '{folder}' {operation} failed (HRESULT 0x{:08X}): {reason}",
                    *hr as u32
                ),
                None => write!(f, "known folder '{folder}' {operation} failed: {reason}"),
            },
            Self::ConfigFileTooLarge {
                path,
                size_bytes,
                max_bytes,
            } => write!(
                f,
                "config file '{}' is {size_bytes} bytes, exceeding the {max_bytes}-byte safety limit",
                path.display()
            ),
            Self::ConfigFileSymlinkBlocked { path, reason } => write!(
                f,
                "config file '{}' is a symlink/reparse point and cannot be edited safely: {reason}",
                path.display()
            ),
            Self::ConfigRelocateDowngradedToGuide {
                adapter_id,
                config_path,
                reason,
                manual_guide,
            } => match config_path {
                Some(p) => write!(
                    f,
                    "config adapter '{adapter_id}' downgraded to manual guide for '{}': {reason} (guide: {manual_guide})",
                    p.display()
                ),
                None => write!(
                    f,
                    "config adapter '{adapter_id}' downgraded to manual guide: {reason} (guide: {manual_guide})"
                ),
            },
            Self::ConfigRelocateConfirmationRequired {
                adapter_id,
                confirmation_key,
                reason,
            } => write!(
                f,
                "secondary confirmation '{confirmation_key}' required for config adapter '{adapter_id}': {reason}"
            ),
            Self::ConfigRelocateModifiedSinceApply {
                record_id,
                path,
                reason,
            } => match path {
                Some(p) => write!(
                    f,
                    "cannot rollback relocation '{record_id}' without confirmation because '{}' was modified after apply: {reason}",
                    p.display()
                ),
                None => write!(
                    f,
                    "cannot rollback relocation '{record_id}' without confirmation because state was modified after apply: {reason}"
                ),
            },
            Self::ConfigRelocateBackupCorrupted {
                record_id,
                backup_path,
                reason,
            } => write!(
                f,
                "config backup '{}' for relocation '{record_id}' failed integrity verification: {reason}",
                backup_path.display()
            ),
            Self::MsixBlockedCrossAccountOrService { reason } => write!(
                f,
                "MSIX relocation blocked in cross-account/service context: {reason}"
            ),
            Self::MsixRequiresSameUserElevation { reason } => write!(
                f,
                "MSIX relocation requires same-user elevation: {reason}"
            ),
            Self::MsixBlockedByUnpackagedIdentity {
                operation,
                hresult,
                reason,
            } => match hresult {
                Some(hr) => write!(
                    f,
                    "MSIX {operation} blocked by unpackaged portable identity (HRESULT 0x{:08X}): {reason}",
                    *hr as u32
                ),
                None => write!(
                    f,
                    "MSIX {operation} blocked by unpackaged portable identity: {reason}"
                ),
            },
            Self::MsixSystemPackageBlocked {
                package_full_name,
                reason,
            } => write!(
                f,
                "MSIX system/framework package '{package_full_name}' cannot be moved: {reason}"
            ),
            Self::MsixConfirmationRequired {
                confirmation_key,
                reason,
            } => write!(
                f,
                "MSIX confirmation '{confirmation_key}' required: {reason}"
            ),
            Self::MsixOperationFailed {
                operation,
                hresult,
                reason,
            } => match hresult {
                Some(hr) => write!(
                    f,
                    "MSIX {operation} failed (HRESULT 0x{:08X}): {reason}",
                    *hr as u32
                ),
                None => write!(f, "MSIX {operation} failed: {reason}"),
            },
            Self::AutopilotLockBusy { lock_path } => write!(
                f,
                "autopilot exclusive lock '{}' is currently held by another active process",
                lock_path.display()
            ),
            Self::UninstallSessionNotFound { session_id } => {
                write!(f, "uninstall session not found: '{session_id}'")
            }
            Self::InvalidUninstallSessionState {
                session_id,
                current_status,
                expected,
            } => write!(
                f,
                "uninstall session '{session_id}' is in state '{current_status}', expected '{expected}'"
            ),
            Self::InvalidAutopilotSchedule { reason } => {
                write!(f, "invalid autopilot schedule: {reason}")
            }
            Self::AutopilotScheduleNotFound { schedule_id } => {
                write!(f, "autopilot schedule not found: '{schedule_id}'")
            }
            Self::AutopilotRunNotFound { run_id } => {
                write!(f, "autopilot run not found: '{run_id}'")
            }
            Self::InvalidAutopilotRunState {
                run_id,
                current_status,
                expected,
            } => write!(
                f,
                "autopilot run '{run_id}' is in state '{current_status}', expected '{expected}'"
            ),
            Self::AutopilotPolicyFingerprintMismatch {
                schedule_id,
                reason,
            } => write!(
                f,
                "autopilot schedule '{schedule_id}' policy_fingerprint mismatch: {reason}"
            ),
            Self::AutopilotAutoExecuteNotAllowed {
                schedule_id,
                reason,
            } => write!(
                f,
                "autopilot schedule '{schedule_id}' is not permitted for auto_execute: {reason}"
            ),
            Self::AutopilotConfirmationRequired {
                confirmation_key,
                reason,
            } => write!(
                f,
                "explicit confirmation '{confirmation_key}' required for autopilot auto_execute: {reason}"
            ),
            Self::Cancelled { phase, message } => {
                write!(f, "operation cancelled during {phase}: {message}")
            }
            Self::Sqlite(err) => write!(f, "sqlite error: {err}"),
            Self::Io(err) => write!(f, "io error: {err}"),
        }
    }
}

impl std::error::Error for ActionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sqlite(err) => Some(err),
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<rusqlite::Error> for ActionError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Sqlite(value)
    }
}

impl From<io::Error> for ActionError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}
