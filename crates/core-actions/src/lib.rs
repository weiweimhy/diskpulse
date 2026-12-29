//! Transactional action guardrails, dual-mode honest quarantine, 6-step recoverable
//! transactional NTFS Junction migration engine, strongly-typed `CommandTemplate` whitelist,
//! and `HKCU\Environment` source redirector for DiskPulse (`P3.1`–`P3.4`).
//!
//! Implemented capabilities:
//! - **Hardcoded System Path Blacklist & Junction Forbidden List** ([`PathGuard`]):
//!   - Fail-closed security canonicalizer ([`canonicalize_action_path`]) stripping Win32/NT device
//!     prefixes (`\\?\`, `\\.\`, `\??\`), trailing dots/spaces, and rejecting relative paths,
//!     `..` root escapes, wildcards, control chars, and Alternate Data Streams.
//!   - Explicit [`core_protocol::UserContext`] injection so elevated Helpers protect the real
//!     interactive user's profile (`%LOCALAPPDATA%\Packages`, OneDrive, WSL) rather than
//!     `Administrator`.
//!   - On-disk symlink/reparse point hardening ([`PathGuard::ensure_delete_allowed_on_disk`],
//!     [`PathGuard::ensure_junction_pair_allowed_on_disk`], [`is_reparse_point`]).
//! - **Windows Restart Manager Lock Detection** ([`WindowsRestartManager`], [`LockInspector`]):
//!   - RAII-guarded `RmStartSession` / `RmRegisterResources` / `RmGetList` (`ERROR_MORE_DATA` retry
//!     loop) / `RmEndSession` over concrete files and reparse-safe directory trees, with start-time
//!     verified executable path enrichment and deterministic [`MockLockInspector`].
//! - **Immutable SQLite Audit Ledger** ([`AuditLogStore`]):
//!   - Exact V1 `audit_logs` schema enforced as append-only via both Rust API design and SQLite
//!     `BEFORE UPDATE` / `BEFORE DELETE` abort triggers, plus connection-level helpers for shared
//!     transactional writes in P3.2/P3.3.
//! - **Dual-Mode Honest Quarantine** ([`QuarantineManager`], [`QuarantineStore`]):
//!   - Distinguishes immediate source-volume reclamation (`cross_drive`, e.g. `D:\.DiskPulseQuarantine`)
//!     from same-volume atomic staging (`same_drive`, e.g. `C:\ProgramData\DiskPulse\Quarantine`)
//!     without ever inflating reclaimed byte figures.
//!   - Exact V1 `quarantine_items` SQLite ledger persisted atomically with `audit_logs`, in-place
//!     restore with target-collision protection, read-only 7-day expiry reminders (never silent
//!     background auto-deletion), and explicitly user-confirmed manual purge APIs.
//! - **6-Step Recoverable Transactional Junction Migration** ([`JunctionManager`], [`JunctionStore`]):
//!   - Persists every step (`preflight` -> `copying` -> `verified` -> `swapped` -> `active`, plus
//!     `rolling_back` / `restored`) into the exact V1 `junction_ledger` SQLite table.
//!   - Streaming copy, independent SHA-256 verification tree (`sha256_root`), native Win32
//!     `FSCTL_SET_REPARSE_POINT` / `FSCTL_GET_REPARSE_POINT` (`IO_REPARSE_TAG_MOUNT_POINT`),
//!     automatic startup interruption discovery & resume/rollback, and one-click migrate-back.

//! - **Strongly-Typed Command Whitelist (`CommandTemplate`) & Native Compaction** ([`CommandExecutor`]):
//!   - Hardcoded Rust enum covering all built-in rule `template_id`s (`uv`/`pip`/`conda`/`npm`/
//!     `pnpm`/`yarn`/`cargo`/`dotnet nuget`/`go`/`docker`, `wsl --manage --move`, `DISM`,
//!     `powercfg`, `vssadmin`, `pnputil`, Windows Update/Search maintenance, `SHEmptyRecycleBinW`)
//!     and native `virtdisk.dll` (`OpenVirtualDisk` + `CompactVirtualDisk`) with automatic
//!     `diskpart.exe /s` fallback for all Windows 10/11 editions.
//!   - Strict structured parameter validation (drive regex, numeric bounds, `oemN.inf` regex,
//!     WSL distro regex, guardrail path checks) and zero-shell direct argv execution.
//! - **`HKCU\Environment` Source Redirector** ([`EnvRedirector`]):
//!   - Hardcoded protected system variable denylist (`PATH`, `SYSTEMROOT`, `USERPROFILE`, etc.),
//!     [`PathGuard`] destination validation, optional Restart Manager + SHA-256 verified migration,
//!     Win32 `HKCU\Environment` persistence, `WM_SETTINGCHANGE("Environment")` broadcast, and revert.

pub mod audit;
pub mod autopilot;
pub mod autopilot_ledger;
pub mod autopilot_lock;
pub mod command;
pub mod config_relocate;
pub mod docker_wsl;
pub mod driver_store;
pub mod env_redirect;
pub mod error;
pub mod guardrails;
pub mod im_archive;
pub mod im_archive_ledger;
pub mod junction;
pub mod known_folders;
pub mod msix;
pub mod onedrive;
pub mod quarantine;
pub mod relocation_ledger;
pub mod restart_manager;
pub mod uninstall;
pub mod uninstall_ledger;
pub mod usn_cooldown_ledger;
pub mod wof;
pub mod wof_exec;
pub mod wof_ledger;

use std::path::Path;

use serde::{Deserialize, Serialize};

/// Streaming progress event emitted by long-running `core-actions` operations
/// (6-step Junction migration, cross-drive quarantine, direct delete, VHDX compaction).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionProgress {
    pub phase: String,
    pub phase_label: String,
    pub files_done: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files_total: Option<u64>,
    pub bytes_done: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percent: Option<u8>,
    pub cancellable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_item: Option<String>,
}

pub use audit::{
    append_audit_log_on_conn, init_audit_schema, AuditActionType, AuditLogEntry, AuditLogFilter,
    AuditLogStore, AuditLogSummary, NewAuditLog, AUDIT_LOGS_SCHEMA_SQL,
};
pub use autopilot::{
    action_error_to_cli_exit_code, build_validated_autopilot_schedule, clamp_autopilot_limits,
    compute_autopilot_policy_fingerprint, compute_autopilot_quarantine_required_bytes,
    compute_next_run_at_ms, compute_schedule_record_policy_fingerprint, evaluate_autopilot_run,
    evaluate_autopilot_run_with_sync_root_verifier, exit_codes as autopilot_exit_codes,
    is_path_on_volume, is_schedule_due, is_valid_autopilot_identifier,
    validate_and_canonicalize_schedule_config, verify_schedule_policy_integrity,
    AutopilotApprovedItem, AutopilotBlockReason, AutopilotCandidate, AutopilotCandidateKind,
    AutopilotEvaluationReport, AutopilotEvaluationRequest, AutopilotPolicyFingerprintInput,
    AutopilotScheduleConfig, AutopilotScheduleDraft, AutopilotSkipReason, AutopilotSkippedItem,
    AUTOPILOT_DEFAULT_INTERVAL_HOURS, AUTOPILOT_DEFAULT_ITEMS, AUTOPILOT_DEFAULT_RECLAIM_BYTES,
    AUTOPILOT_DEFAULT_SCHEDULE_MODE, AUTOPILOT_MAX_INTERVAL_HOURS, AUTOPILOT_MAX_ITEMS,
    AUTOPILOT_MAX_PLAYBOOK_ID_LEN, AUTOPILOT_MAX_RECLAIM_BYTES, AUTOPILOT_MAX_SCHEDULE_ID_LEN,
    AUTOPILOT_MAX_SCHEDULE_NAME_LEN, AUTOPILOT_MIN_DORMANT_DAYS_AUTO, AUTOPILOT_MIN_INTERVAL_HOURS,
    AUTOPILOT_MIN_ITEMS, AUTOPILOT_MIN_ONEDRIVE_AGE_DAYS_AUTO, AUTOPILOT_MIN_RECLAIM_BYTES,
    AUTOPILOT_QUARANTINE_HEADROOM_DENOMINATOR, AUTOPILOT_QUARANTINE_HEADROOM_FLOOR_BYTES,
    AUTOPILOT_QUARANTINE_HEADROOM_NUMERATOR, CONFIRM_AUTOPILOT_AUTO_EXECUTE,
};
pub use autopilot_ledger::{
    generate_autopilot_run_id, generate_autopilot_schedule_id, init_autopilot_ledger_schema,
    init_v18_ledger_schemas, AutopilotLedgerStore, AutopilotLedgerSummary, AutopilotRunCompletion,
    AutopilotRunFilter, AutopilotRunMode, AutopilotRunRecord, AutopilotRunStatus,
    AutopilotRunTriggerSource, AutopilotScheduleKind, AutopilotScheduleMode,
    AutopilotScheduleRecord, NewAutopilotRun, UpsertAutopilotSchedule, AUTOPILOT_LEDGER_SCHEMA_SQL,
};
pub use autopilot_lock::AutopilotFileLock;
pub use command::{
    build_diskpart_compact_script, encode_diskpart_script_utf16le_bom, is_forbidden_shell_program,
    poll_vhdx_unlocked_with, validate_docker_builder_prune_params, validate_drive_letter,
    validate_oem_inf_name, validate_vhdx_path, validate_wsl_distro_name, validate_wsl_move_target,
    CommandExecutionMode, CommandExecutionReport, CommandExecutor, CommandStepResult,
    CommandTemplate, MockProcessRunner, MockRecycleBinCleaner, MockVhdxCompactor,
    MockVhdxLockVerifier, ProcessInvocation, ProcessOutput, ProcessRunner, RawProcessOutput,
    RecycleBinCleaner, ValidatedCommandPlan, VhdxCompactError, VhdxCompactionEngine,
    VhdxCompactionStats, VhdxCompactor, VhdxLockProbeOutcome, VhdxLockVerifier, VssMaxSize,
    WindowsProcessRunner, WindowsRecycleBinCleaner, WindowsVhdxLockVerifier,
    WindowsVirtDiskCompactor, DEFAULT_VHDX_LOCK_POLL_INTERVAL, DEFAULT_VHDX_LOCK_POLL_TIMEOUT,
    KNOWN_COMMAND_TEMPLATE_IDS, MAX_COMMAND_OUTPUT_BYTES, MAX_DOCKER_BUILDER_PRUNE_KEEP_STORAGE_MB,
    MAX_DOCKER_BUILDER_PRUNE_UNTIL_HOURS, MAX_PNPUTIL_BATCH_SIZE, MAX_VSS_MEGABYTES,
    MAX_VSS_PERCENT, MAX_WSL_DISTRO_NAME_LEN, MIN_DOCKER_BUILDER_PRUNE_KEEP_STORAGE_MB,
    MIN_DOCKER_BUILDER_PRUNE_UNTIL_HOURS, MIN_VSS_MEGABYTES, MIN_VSS_PERCENT,
};
pub use config_relocate::{
    atomic_write_config_file, execute_config_relocate_with, preflight_config_relocate_with,
    probe_all_config_relocations, probe_all_config_relocations_with, probe_config_adapter_with,
    rollback_config_relocation_with, CargoMigrationScope, ConfigAdapterId, ConfigAdapterProbeItem,
    ConfigConflict, ConfigConflictKind, ConfigEnvAfterSnapshot, ConfigEnvBeforeSnapshot,
    ConfigFileAfterSnapshot, ConfigFileBeforeSnapshot, ConfigRelocateAfterState,
    ConfigRelocateAvailability, ConfigRelocateBeforeState, ConfigRelocateDeps, ConfigRelocateEnv,
    ConfigRelocateMechanism, ConfigRelocatePreflightReport, ConfigRelocateReport,
    ConfigRelocateRequest, ConfigRelocationProbeReport, ConfigRollbackOptions,
    ConfigRollbackReport, MockProcessNameProbe, PlannedConfigFileMutation, PlannedEnvMutation,
    ProcessNameProbe, RunningProcessInfo, WindowsProcessNameProbe, CONFIG_BACKUPS_SUBDIR,
    CONFIG_RELOCATE_FREE_SPACE_MARGIN_PERCENT, CONFIRM_CARGO_HOME_PATH_IMPACT,
    CONFIRM_CONFIG_ROLLBACK_MODIFIED, MAX_CONFIG_FILE_BYTES,
};
pub use docker_wsl::{
    build_docker_prune_invocation, decode_wsl_output, execute_verified_local_docker_prune,
    execute_verified_local_docker_prune_with, is_allowed_local_context_endpoint,
    is_valid_docker_context_name, is_whitelisted_local_docker_endpoint,
    is_wsl_no_running_or_installed_message, parse_docker_human_size,
    parse_docker_prune_reclaimed_bytes, parse_docker_ps_json, parse_docker_system_df_json,
    parse_wsl_list_verbose, probe_docker_wsl, probe_docker_wsl_with, redact_endpoint_credentials,
    resolve_verified_local_docker_target, resolve_verified_local_docker_target_with,
    verify_docker_daemon_identity, verify_docker_daemon_identity_with, BoundedRawWindowsRunner,
    DockerDfCategory, DockerDfItem, DockerEnvSnapshot, DockerProbeReport, DockerProbeStatus,
    DockerRunningContainer, DockerWslProbeReport, LxssDistroRecord, RawProcessRunner,
    VerifiedLocalDockerTarget, VhdxDiskProbeInfo, VhdxFileStats, VhdxStatReader,
    WindowsVhdxStatReader, WindowsWslRegistryReader, WslDistroProbeInfo, WslDistroState,
    WslListEntry, WslProbeReport, WslProbeStatus, WslRegistryReader,
    ALLOWED_LOCAL_DOCKER_ENDPOINTS, DOCKER_LOCAL_PRUNE_TIMEOUT, DOCKER_WSL_PROBE_TIMEOUT,
};
pub use driver_store::{
    build_discovery_report, discover_old_driver_packages, discover_old_driver_packages_with,
    parse_pnputil_drivers_text, parse_pnputil_drivers_xml, DriverPackageInfo,
    DriverStoreDiscoveryReport,
};
pub use env_redirect::{
    is_protected_env_var, resolve_env_redirect_target, validate_env_redirect_target,
    validate_env_var_name, EnvBroadcastResult, EnvChangeBroadcaster, EnvMigrationMode,
    EnvRedirectPlan, EnvRedirectReport, EnvRedirectRequest, EnvRedirector, EnvRegistryScope,
    EnvRegistryStore, EnvRegistryValue, EnvRegistryValueType, EnvRevertReport, MockEnvBroadcaster,
    MockEnvRegistryStore, WindowsEnvBroadcaster, WindowsEnvRegistryStore,
    DEFAULT_ENV_BROADCAST_TIMEOUT_MS, MAX_ENV_VAR_NAME_LEN, PROTECTED_ENV_VARS,
};
pub use error::ActionError;
pub use guardrails::{
    canonicalize_action_path, classify_metadata_reparse_point, classify_reparse_point,
    classify_reparse_tag, is_anti_cheat_dir_name, is_reparse_entry_allowed,
    is_reparse_kind_allowed, is_reparse_point, matching_anti_cheat_segment,
    parse_wof_external_info, parse_wof_reparse_buffer, resolve_trusted_user_profile_for_sid,
    verify_local_fixed_ntfs_volume, ActionKind, GuardViolation, PathGuard,
    PrivilegedJunctionSourceDomain, ProtectedCategory, ReparseOperation, ReparsePointKind,
    IO_REPARSE_TAG_CLOUD, IO_REPARSE_TAG_CLOUD_MASK, IO_REPARSE_TAG_WOF,
    REPARSE_TAG_NAME_SURROGATE_BIT, WOF_ANTI_CHEAT_DIR_NAMES, WOF_CURRENT_VERSION,
    WOF_PROVIDER_FILE, WOF_PROVIDER_WIM,
};
pub use im_archive::{
    classify_im_media_rel_path, compute_im_account_hash8, default_im_archive_categories,
    discover_im_cold_media_for_account, enumerate_im_account_roots, execute_im_archive,
    execute_im_archive_with, im_client_process_names, is_file_cold_enough,
    is_forbidden_im_dir_segment, is_forbidden_im_file_name, is_non_account_dir_name,
    month_end_epoch_ms, parse_yyyy_mm, preflight_im_archive, preflight_im_archive_with,
    read_im_archive_manifest, redact_im_account_label, resolve_im_archive_batch_root,
    resolve_im_archive_parent_root, restore_im_archive_batch, restore_im_archive_batch_with,
    verify_local_fixed_ntfs_or_exfat_volume, ImAccountRootInput, ImArchiveDeps,
    ImArchiveExecutionReport, ImArchiveManifest, ImArchiveManifestEntry, ImArchivePreflightReport,
    ImArchiveRequest, ImArchiveRestoreReport, ImArchiveRestoreRequest, ImColdMediaAccountDiscovery,
    ImColdMediaCandidateFile, ImColdMediaDiscoveryOptions, ImColdMediaMonthBucket, ImVolumeFsProbe,
    ImWhitelistDecision, ImWhitelistMatch, MockImVolumeFsProbe, WindowsImVolumeFsProbe,
    CONFIRM_IM_COLD_ARCHIVE, DEFAULT_IM_ARCHIVE_MAX_WALK_DEPTH, DEFAULT_IM_ARCHIVE_MIN_AGE_DAYS,
    DEFAULT_IM_ARCHIVE_MIN_FILE_BYTES, IM_ARCHIVE_AGE_PRESET_DAYS, IM_ARCHIVE_DIR_NAME,
    IM_ARCHIVE_FREE_SPACE_MARGIN_PERCENT, IM_ARCHIVE_MANIFEST_FILE_NAME,
    IM_ARCHIVE_MANIFEST_SCHEMA_VERSION, IM_ARCHIVE_RESTORE_FREE_SPACE_HEADROOM_BYTES,
    IM_ARCHIVE_TRANSPARENCY_NOTICE,
};
pub use im_archive_ledger::{
    generate_im_archive_batch_id, init_im_archive_ledger_schema, ImArchiveAppKind,
    ImArchiveBatchEntryCounts, ImArchiveBatchFilter, ImArchiveBatchRecord, ImArchiveBatchStatus,
    ImArchiveEntryRecord, ImArchiveEntryStatus, ImArchiveLedgerStore, ImArchiveLedgerSummary,
    ImArchiveMediaCategory, ImArchiveRestoreUpdate, NewImArchiveBatch,
    IM_ARCHIVE_COMMIT_CHUNK_SIZE, IM_ARCHIVE_LEDGER_SCHEMA_SQL,
};
pub use junction::{
    apply_privileged_target_acl, compute_sha256_tree, compute_sha256_tree_following_root,
    create_junction, ensure_sid_read_write_access, ensure_system_protected_target_ancestors_safe,
    generate_junction_id, get_junction_by_source_on_conn, get_junction_entry_on_conn,
    init_junction_schema, insert_junction_entry_on_conn, is_junction,
    is_privileged_junction_auth_error, junction_backup_path, junction_restore_staging_path,
    junction_staging_path, path_should_route_privileged_junction, read_junction_target,
    remove_junction, resolve_privileged_target_acl_policy, update_junction_state_on_conn,
    verify_junction_points_to, verify_sha256_trees, BatchRecoveryReport, InterruptedJunctionTask,
    JunctionConfig, JunctionDiskSnapshot, JunctionHookAction, JunctionHookPoint,
    JunctionLedgerEntry, JunctionLedgerFilter, JunctionLedgerSummary, JunctionManager,
    JunctionMigrateOptions, JunctionMigrateReport, JunctionPlan, JunctionRecoverFsOutcome,
    JunctionRecoveryFailure, JunctionRecoveryOutcome, JunctionRestoreFsOutcome,
    JunctionRestoreOptions, JunctionRestoreReport, JunctionRollbackReport,
    JunctionStagingFsOutcome, JunctionState, JunctionStore, JunctionSwapFsOutcome,
    PrivilegedJunctionOp, PrivilegedJunctionResponse, PrivilegedTargetAclPolicy, RecoveryStrategy,
    Sha256FileDigest, Sha256TreeManifest, DEFAULT_JUNCTION_FREE_SPACE_MARGIN_PERCENT,
    IO_REPARSE_TAG_MOUNT_POINT, JUNCTION_BACKUP_SUFFIX, JUNCTION_LEDGER_SCHEMA_SQL,
    JUNCTION_RESTORE_STAGING_SUFFIX, JUNCTION_STAGING_SUFFIX, SYSTEM_PROTECTED_DIR_SDDL,
};
pub use known_folders::{
    abort_staged_known_folder_copy_with, commit_known_folder_redirect_with,
    compute_required_space_with_margin, execute_known_folder_redirect,
    execute_known_folder_redirect_only_with, execute_known_folder_redirect_with,
    preflight_known_folder_redirect, preflight_known_folder_redirect_with, probe_known_folders,
    probe_known_folders_with, rollback_known_folder_relocation,
    rollback_known_folder_relocation_with, stage_known_folder_copy_with, CopiedKnownFileRecord,
    KnownFolderAfterState, KnownFolderBeforeState, KnownFolderDeps, KnownFolderId,
    KnownFolderPreflightReport, KnownFolderProbeItem, KnownFolderProbeReport,
    KnownFolderRedirectMode, KnownFolderRedirectReport, KnownFolderRedirectRequest,
    KnownFolderRedirectionCaps, KnownFolderRollbackOptions, KnownFolderRollbackReport,
    KnownFolderRuntime, KnownFolderRuntimeError, KnownFolderStagedCopy, KnownFolderTargetPolicy,
    MockKnownFolderRuntime, WindowsKnownFolderRuntime, CONFIRM_KNOWN_FOLDER_APP_COMPAT,
    KF_CAP_ALLOW_ALL, KF_CAP_DENY_ALL, KF_CAP_DENY_PERMISSIONS, KF_CAP_DENY_POLICY,
    KF_CAP_DENY_POLICY_REDIRECTED, KF_CAP_REDIRECTABLE, KNOWN_FOLDER_FREE_SPACE_MARGIN_PERCENT,
    KNOWN_FOLDER_ONEDRIVE_KFM_GUIDANCE,
};
pub use msix::{
    classify_msix_package_filter, evaluate_msix_capability_status, execute_msix_move_with,
    extract_drive_letter_from_path, extract_package_name_from_full_name,
    is_system_msix_package_name, is_unpackaged_identity_hresult,
    measure_msix_install_location_bytes, normalize_msix_drive_letter, probe_msix_relocation_with,
    validate_msix_package_full_name, validate_msix_target_volume, MockMsixRuntime,
    MockMsixVolumeFsProbe, MsixAfterState, MsixBeforeState, MsixCapabilityStatus,
    MsixInventoryHint, MsixMovablePackageInfo, MsixMoveDeps, MsixMoveOutcome, MsixMoveRequest,
    MsixPackageFilterReason, MsixPackageVolumeInfo, MsixRawPackageInfo, MsixRelocationProbeReport,
    MsixRuntime, MsixRuntimeBackendContext, MsixRuntimeError, MsixSignatureKind, MsixVolumeFsProbe,
    WindowsMsixRuntime, WindowsMsixVolumeFsProbe, CONFIRM_ADD_MSIX_PACKAGE_VOLUME,
    CONFIRM_MSIX_VOLUME_MOVE, HRESULT_APPMODEL_ERROR_NO_PACKAGE, HRESULT_E_ACCESSDENIED,
    HRESULT_E_ILLEGAL_METHOD_CALL, MAX_MSIX_PACKAGE_FULL_NAME_LEN,
    MSIX_CROSS_ACCOUNT_FALLBACK_GUIDANCE, MSIX_ELEVATION_REQUIRED_GUIDANCE,
    MSIX_FALLBACK_SETTINGS_URI, MSIX_MOVE_FREE_SPACE_MARGIN_PERCENT, MSIX_READY_GUIDANCE,
    MSIX_UNPACKAGED_FALLBACK_GUIDANCE,
};
pub use onedrive::{
    discover_onedrive_sync_roots, discover_onedrive_sync_roots_with,
    evaluate_onedrive_tree_candidates, execute_onedrive_dehydrate, execute_onedrive_dehydrate_with,
    is_onedrive_already_dehydrated_attributes, is_onedrive_excluded_attributes,
    is_onedrive_excluded_filename_or_ext, is_onedrive_pinned_attribute,
    is_path_in_active_cloud_sync_root, read_hkcu_onedrive_account_folders, CfFileAttrSnapshot,
    CfPinState, CfPlaceholderBasicSnapshot, CfPlaceholderStateFlags, CfRuntimeError,
    CfSyncRootProbe, CloudFilterRuntime, MockCfFileBehavior, MockCfHandle, MockCloudFilterRuntime,
    OneDriveAccountKind, OneDriveCandidateFile, OneDriveCandidateFolderGroup,
    OneDriveDehydrateReport, OneDriveDehydrateRequest, OneDriveDiscoveryOptions,
    OneDriveDiscoverySummary, OneDriveFileOutcome, OneDriveFileOutcomeStatus, OneDriveSyncRootInfo,
    OneDriveTreeFileInput, OwnedCfHandle, WindowsCloudFilterRuntime, DEFAULT_ONEDRIVE_MIN_AGE_DAYS,
    DEFAULT_ONEDRIVE_MIN_FILE_BYTES, ONEDRIVE_AGE_PRESET_DAYS, ONEDRIVE_EXCLUDED_EXTENSIONS,
    ONEDRIVE_EXCLUDED_FILENAMES, ONEDRIVE_PENDING_ASYNC_NOTICE, ONEDRIVE_WIN_ATTR_DIRECTORY,
    ONEDRIVE_WIN_ATTR_ENCRYPTED, ONEDRIVE_WIN_ATTR_OFFLINE, ONEDRIVE_WIN_ATTR_PINNED,
    ONEDRIVE_WIN_ATTR_READONLY, ONEDRIVE_WIN_ATTR_RECALL_ON_DATA_ACCESS,
    ONEDRIVE_WIN_ATTR_REPARSE_POINT, ONEDRIVE_WIN_ATTR_SYSTEM, ONEDRIVE_WIN_ATTR_UNPINNED,
};
pub use quarantine::{
    detect_user_writable_same_drive_override, generate_quarantine_id, get_quarantine_item_on_conn,
    init_quarantine_schema, insert_quarantine_item_on_conn, is_permission_denied_action_error,
    path_requires_elevation_for_mutation, resolve_user_local_same_drive_quarantine_root,
    transition_quarantine_status_on_conn, validate_staged_path_is_quarantine_payload,
    BatchPurgeReport, DirectDeleteFsOutcome, DirectDeletePlan, DirectDeleteReport,
    ExpiredQuarantineReminder, LockCheckMode, ManualPurgeConfirmation, MockVolumeProbe,
    PrivilegedQuarantineOp, PrivilegedQuarantineResponse, PurgeFailure, PurgeFsOutcome,
    PurgeItemReport, QuarantineConfig, QuarantineFilter, QuarantineFsOutcome, QuarantineItem,
    QuarantineItemStatus, QuarantineLocationMode, QuarantineManager, QuarantineModePolicy,
    QuarantineMoveOptions, QuarantineMoveReport, QuarantinePlan, QuarantinePurgeOptions,
    QuarantineRestoreOptions, QuarantineRestoreReport, QuarantineStore, QuarantineSummary,
    QuarantineVolumeCandidateSnapshot, QuarantineVolumeSnapshot, ResolvedQuarantineDestination,
    RestoreFsOutcome, TransferPhase, TransferProgress, VolumeCandidate, VolumeProbe,
    WindowsVolumeProbe, CROSS_DRIVE_QUARANTINE_DIR_NAME, DEFAULT_FREE_SPACE_MARGIN_PERCENT,
    DEFAULT_QUARANTINE_RETENTION_DAYS, DEFAULT_QUARANTINE_RETENTION_MS, MILLIS_PER_DAY,
    QUARANTINE_ITEMS_SCHEMA_SQL, SAME_DRIVE_SYSTEM_QUARANTINE_SUBDIR,
    USER_LOCAL_SAME_DRIVE_QUARANTINE_SUBDIR,
};
pub use relocation_ledger::{
    generate_relocation_record_id, init_relocation_ledger_schema, NewRelocationRecord,
    RelocationCompletion, RelocationFilter, RelocationKind, RelocationLedgerStore,
    RelocationLedgerSummary, RelocationRecord, RelocationStatus, RELOCATION_RECORDS_SCHEMA_SQL,
};
pub use restart_manager::{
    clamp_graceful_close_timeout_ms, collect_files_for_lock_check, graceful_close_process,
    graceful_close_processes_batch, GracefulCloseExecution, GracefulCloseOutcome, LockCheckOptions,
    LockCheckReport, LockInspector, LockingAppType, LockingProcess, MockLockInspector,
    ProcessCloseContext, ProcessCloseDecision, ProcessCloseGuard, ProcessTokenSnapshot,
    WindowsRestartManager, DEFAULT_GRACEFUL_CLOSE_TIMEOUT_MS, DEFAULT_LOCK_CHECK_BATCH_SIZE,
    DEFAULT_LOCK_CHECK_MAX_DEPTH, DEFAULT_LOCK_CHECK_MAX_FILES, MAX_GRACEFUL_CLOSE_BATCH_TARGETS,
    MAX_GRACEFUL_CLOSE_TIMEOUT_MS, MIN_GRACEFUL_CLOSE_TIMEOUT_MS, PROTECTED_SYSTEM_PROCESS_NAMES,
};
pub use uninstall::{
    check_uninstall_target_eligibility, execute_uninstall_launch, guard_uninstall_residue_path,
    guard_uninstall_residue_paths_batch, is_strict_braced_guid, resolve_uninstall_launch_plan,
    validate_win32_uninstall_string, verify_validated_uninstaller_on_disk, MockUninstallLauncher,
    UninstallEligibilityKind, UninstallIneligibleReason, UninstallLaunchPlan,
    UninstallLaunchReceipt, UninstallLauncher, UninstallResidueDisposition,
    UninstallResidueGuardReport, UninstallTargetEligibilityInput, UninstallerRejectCode,
    UninstallerRejection, ValidatedUninstaller, ValidatedUninstallerKind, WindowsUninstallLauncher,
    FORBIDDEN_SHELL_METACHARS, FORBIDDEN_SILENT_SWITCHES, FORBIDDEN_UNINSTALL_HOST_EXES,
    MAX_UNINSTALL_ARG_COUNT, MAX_UNINSTALL_ARG_LEN, MAX_UNINSTALL_STRING_LEN,
    WINDOWS_APPS_FEATURES_URI,
};
pub use uninstall_ledger::{
    generate_uninstall_session_id, init_uninstall_ledger_schema, NewUninstallSession,
    UninstallInstallKind, UninstallLaunchMethod, UninstallSessionFilter, UninstallSessionRecord,
    UninstallSessionStatus, UninstallSessionStore, UNINSTALL_SESSIONS_SCHEMA_SQL,
};
pub use usn_cooldown_ledger::{
    compute_usn_advisory_cooldown_key, init_usn_cooldown_schema, UpsertUsnAdvisoryCooldown,
    UsnAdvisoryActionTaken, UsnAdvisoryCooldownRecord, UsnAdvisoryCooldownStore,
    USN_ADVISORY_COOLDOWNS_SCHEMA_SQL,
};
pub use wof::{
    build_protected_temp_sddl, build_wof_file_provider_buffer, classify_cheap_file_exclusion,
    classify_probe_file_exclusion, compute_wof_estimate_math, estimate_wof_compression,
    estimate_wof_compression_with, is_ai_weight_fingerprint_file, select_stratified_sample,
    WindowsWofRuntime, WofAlgorithm, WofCandidate, WofCompressOutcome, WofEstimateConfidence,
    WofEstimateMath, WofEstimateOptions, WofEstimateRange, WofEstimateReport,
    WofEstimateUnavailableReason, WofExclusionCounts, WofFileExclusionReason, WofFileProbe,
    WofRuntime, WofRuntimeError, WofSamplingEnvironment, WofVolumeInfo,
    FILE_PROVIDER_COMPRESSION_LZX, FILE_PROVIDER_COMPRESSION_XPRESS16K,
    FILE_PROVIDER_COMPRESSION_XPRESS4K, FILE_PROVIDER_COMPRESSION_XPRESS8K,
    FILE_PROVIDER_CURRENT_VERSION, WIN32_ERROR_COMPRESSION_NOT_BENEFICIAL, WIN_ATTR_COMPRESSED,
    WIN_ATTR_DIRECTORY, WIN_ATTR_ENCRYPTED, WIN_ATTR_OFFLINE, WIN_ATTR_RECALL_ON_DATA_ACCESS,
    WIN_ATTR_RECALL_ON_OPEN, WIN_ATTR_REPARSE_POINT, WIN_ATTR_SPARSE_FILE, WIN_ATTR_SYSTEM,
    WOF_AI_WEIGHT_FINGERPRINT_EXTS, WOF_AI_WEIGHT_MIN_DIR_BYTES, WOF_AI_WEIGHT_MIN_RATIO_PCT,
    WOF_ESTIMATE_BASIS, WOF_EXCLUDED_ARCHIVE_MEDIA_EXTS, WOF_EXCLUDED_DB_RANDOM_WRITE_EXTS,
    WOF_EXCLUDED_VHD_AI_WEIGHT_EXTS, WOF_MAX_SAMPLE_FILES, WOF_MAX_SAMPLE_TOTAL_BYTES,
    WOF_MAX_WALK_DEPTH, WOF_MIN_FILE_LOGICAL_BYTES, WOF_PROBE_SPACE_HEADROOM_BYTES,
    WOF_SAVING_RATIO_HIGH_FACTOR, WOF_SAVING_RATIO_LOW_FACTOR, WOF_SAVING_RATIO_MAX_CLAMP,
    WOF_TEMP_SPACE_HEADROOM_BYTES, WOF_WORTH_MIN_BYTES, WOF_WORTH_MIN_RATIO,
};
pub use wof_exec::{
    build_compact_exe_invocation, estimate_compact_cmdline_utf16_len, execute_wof_batch_with,
    parse_wof_file_provider_info, probe_wof_target_entry, resolve_system32_compact_exe,
    split_wof_target_batches, validate_wof_batch_request, validate_wof_relative_path,
    validate_wof_target_root, verify_handle_snapshot_for_entry, ValidatedWofBatch,
    WindowsWofBatchBackend, WofBatchBackend, WofBatchExecutionReport, WofCompactBatchRequest,
    WofCompactMode, WofExecutionEngine, WofExpectedBeforeState, WofExternalBackingInfo,
    WofFileIdentitySnapshot, WofFileOutcome, WofFileOutcomeStatus, WofInspectError,
    WofNativeApplyResult, WofPrecheckFailure, WofRootSnapshot, WofTargetEntry, WOF_MAX_BATCH_FILES,
    WOF_MAX_BATCH_PAYLOAD_BYTES, WOF_MAX_CMDLINE_UTF16_CHARS,
};
pub use wof_ledger::{
    collect_wof_compress_targets, compute_undo_required_space_bytes, generate_wof_batch_id,
    init_wof_ledger_schema, run_wof_compression_session, run_wof_undo_session,
    undo_entry_to_target_entry, wof_outcome_to_compress_entry, wof_outcome_to_undo_update,
    CollectedWofTargets, NewWofBatch, WofBatchEntryCounts, WofBatchFilter, WofBatchRecord,
    WofBatchStatus, WofCompressRunReport, WofEntryRecord, WofEntryStatus, WofLedgerStore,
    WofLedgerSummary, WofUndoBatchReport, WofUndoUpdate, WOF_LEDGER_SCHEMA_SQL,
    WOF_UNDONE_RETENTION_DAYS, WOF_UNDONE_RETENTION_MS, WOF_UNDO_SPACE_HEADROOM_BYTES,
};

/// Result of a passing delete/quarantine or Junction preflight guardrail check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightPass {
    pub canonical_source: String,
    pub canonical_target: Option<String>,
    pub lock_report: LockCheckReport,
}

/// Composed preflight guardrail runner combining [`PathGuard`], [`LockInspector`], and optional
/// immutable [`AuditLogStore`] recording on guardrail blocks.
pub struct ActionPreflight<'a, L: LockInspector> {
    guard: &'a PathGuard,
    lock_inspector: &'a L,
    lock_options: LockCheckOptions,
}

impl<'a, L: LockInspector> ActionPreflight<'a, L> {
    pub fn new(guard: &'a PathGuard, lock_inspector: &'a L) -> Self {
        Self {
            guard,
            lock_inspector,
            lock_options: LockCheckOptions::default(),
        }
    }

    pub fn with_lock_options(mut self, options: LockCheckOptions) -> Self {
        self.lock_options = options;
        self
    }

    /// Runs full delete/quarantine preflight:
    /// 1. Hardcoded blacklist + on-disk symlink resolution check.
    /// 2. Restart Manager occupancy check (blocking if any locking process is detected).
    /// 3. If `audit` is supplied and either check blocks, appends an immutable audit record.
    pub fn check_delete(
        &self,
        path: &Path,
        audit: Option<&mut AuditLogStore>,
    ) -> Result<PreflightPass, ActionError> {
        let canonical = match self.guard.ensure_delete_allowed_on_disk(path) {
            Ok(c) => c,
            Err(err) => {
                record_preflight_block(audit, AuditActionType::GuardBlocked, path, &err);
                return Err(err);
            }
        };

        let lock_report = self.lock_inspector.inspect_path(path, &self.lock_options)?;
        if let Err(err) = lock_report.ensure_unlocked() {
            record_preflight_block(audit, AuditActionType::LockCheckBlocked, path, &err);
            return Err(err);
        }

        Ok(PreflightPass {
            canonical_source: canonical,
            canonical_target: None,
            lock_report,
        })
    }

    /// Runs full Junction migration preflight:
    /// 1. Junction forbidden list + source/target pair validation + non-reparse directory check.
    /// 2. Restart Manager occupancy check on `source`.
    /// 3. If `audit` is supplied and either check blocks, appends an immutable audit record.
    pub fn check_junction_move(
        &self,
        source: &Path,
        target: &Path,
        audit: Option<&mut AuditLogStore>,
    ) -> Result<PreflightPass, ActionError> {
        let (canonical_source, canonical_target) = match self
            .guard
            .ensure_junction_pair_allowed_on_disk(source, target)
        {
            Ok(pair) => pair,
            Err(err) => {
                record_preflight_block(audit, AuditActionType::GuardBlocked, source, &err);
                return Err(err);
            }
        };

        let lock_report = self
            .lock_inspector
            .inspect_path(source, &self.lock_options)?;
        if let Err(err) = lock_report.ensure_unlocked() {
            record_preflight_block(audit, AuditActionType::LockCheckBlocked, source, &err);
            return Err(err);
        }

        Ok(PreflightPass {
            canonical_source,
            canonical_target: Some(canonical_target),
            lock_report,
        })
    }
}

fn record_preflight_block(
    audit: Option<&mut AuditLogStore>,
    action_type: AuditActionType,
    path: &Path,
    err: &ActionError,
) {
    if let Some(store) = audit {
        let target = path.display().to_string();
        if !target.trim().is_empty() {
            let _ = store.append(&NewAuditLog::failure(action_type, target, err.to_string()));
        }
    }
}
