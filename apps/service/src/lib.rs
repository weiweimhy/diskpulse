//! V1.5 optional lightweight Windows Service (`DiskPulseSvc.exe`), ACL-protected Named Pipe
//! IPC server, compact `< 30MB` memory layout, and `WindowsServiceBackend` client.
//!
//! Architecture & security guarantees (Spec 07):
//! - Strict Opt-in: never installed silently by portable packages; requires explicit user
//!   authorization + single UAC confirmation, and supports `--purge-config` zero-residue removal.
//! - Session 0 isolation: never calls GUI APIs or touches its own `%USERPROFILE%`/`HKCU`.
//! - Private `%ProgramData%\DiskPulse\` directory protected with `D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)`.
//! - Fixed Named Pipe `\\.\pipe\DiskPulse.Service.v1` (max 4 concurrent instances; instance `#0`
//!   enforces `FILE_FLAG_FIRST_PIPE_INSTANCE`) with strict SDDL + Medium MIC (`S:(ML;;NW;;;ME)`).
//! - Pre-I/O 5-layer client verification (SID/Admin + Integrity >= Medium + Session isolation +
//!   `ClientImagePolicy::PinnedUiExe` + `UserContext` SID match) and client-side SCM PID binding.
//! - Compact `< 30MB` resident directory topology + cold FRN index (`28 B/file`).

pub mod cli;
pub mod client;
pub mod config;
pub mod memory;
pub mod pipe;
pub mod scm;
pub mod security;
pub mod server;
pub mod usn_engine;
pub mod usn_journal;
pub mod usn_window;
pub mod volumes;

pub use cli::{parse_cli_command, ServiceCliCommand};
pub use client::{
    resolve_service_executable, DirectProcessServiceVerifier, ScmServiceVerifier,
    ServiceEndpointVerifier, VerifiedServiceEndpoint, WindowsServiceBackend,
    WindowsServiceClientConfig,
};
pub use config::{
    apply_protected_dir_acl, authorize_sid_in_config, load_or_default_service_config,
    purge_service_data_dir, resolve_service_data_dir, revoke_sid_in_config, save_service_config,
    ServiceConfig, ServiceDataPaths, PROGRAM_DATA_ACL_SDDL, SERVICE_CONFIG_FILE_NAME,
};
pub use memory::{
    build_compact_topology_and_cold_index, load_cached_volume_meta, read_cold_frn_entry,
    save_cached_volume_meta, CachedVolumeMeta, CompactDirEntry, CompactDirTopology,
    FrnColdIndexEntry, HotFrnEntry, HotFrnSizeCache, LargeFileEntry, LargeFilesMap,
    PendingOpenExtend, PendingOpenExtends, UncompactedFileState, UsnOpLog, VolumeColdCachePaths,
    FRN_COLD_ENTRY_BYTES, HOT_FRN_CACHE_CAP, MAX_PENDING_OPEN_EXTENDS, MAX_USN_OP_LOG_LEN,
};
pub use scm::{
    install_service, query_service_status, resolve_default_cli_exe_beside_ui,
    run_scm_service_dispatcher, uninstall_service, ServiceInstallOptions, ServiceRuntimeStatus,
};
pub use security::{
    build_service_pipe_sddl, classify_client_image_role, classify_client_image_role_on_disk,
    collect_current_user_context, is_current_process_elevated, paths_refer_to_same_exe,
    query_current_process_creation_time, query_current_process_sid,
    query_current_process_working_set_bytes, query_process_creation_and_sid,
    trim_current_process_working_set, validate_windows_sid, ClientImagePolicy, PipeClientRole,
    VerifiedPipeClient, CLI_EXE_NAME,
};
pub use server::{
    is_command_allowed_for_role, run_pipe_server, run_pipe_server_with_handle,
    ServicePipeServerHandle, ServiceRuntimeState, ServiceServerConfig,
};
pub use usn_engine::{UsnCoordinator, UsnVolumeTracker, OPEN_EXTEND_POLL_INTERVAL_MS};
pub use usn_journal::{
    compute_effective_physical_bytes, parse_usn_records_v2, ParsedUsnRecord, UsnFilePhysicalInfo,
    UsnJournalMeta, UsnQueryError, UsnReadBatch, UsnVolumeDriver, VolumeDriveSupport,
    Win32UsnVolumeDriver, USN_WATCH_REASON_MASK,
};
pub use usn_window::{
    is_alert_exempt_path, RollingWindowSnapshot, RollingWindowTracker, SurgeAlertEvaluator,
};
pub use volumes::list_local_volumes;
