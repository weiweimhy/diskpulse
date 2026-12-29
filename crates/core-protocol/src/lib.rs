//! Shared protocol types, volume accounting invariants, snapshot/diff DTOs,
//! canonical `xxh3_64` path hashing, and portable data directory probing for DiskPulse.

pub mod cancel;
pub mod data_dir;
pub mod error;
pub mod ipc;
pub mod path_hash;
pub mod snapshot;
pub mod volume;

pub use cancel::CancelToken;
pub use data_dir::{
    probe_dir_writable, resolve_data_dir, resolve_data_dir_with, DataDirMode, DataDirResolution,
    AUTOPILOT_LOCK_FILE_NAME, CONFIG_FILE_NAME, DB_FILE_NAME, FALLBACK_APP_DIR, PLAYBOOKS_SUBDIR,
    PORTABLE_SUBDIR, USER_RULES_SUBDIR,
};
pub use error::ProtocolError;
pub use ipc::{
    binary_attachment_checksum, clamp_helper_idle_timeout_secs, format_helper_pipe_name,
    is_valid_sid_syntax, parse_helper_pipe_name, read_binary_attachment, read_json_frame,
    read_json_frame_with_progress, read_raw_frame, require_backend_capability,
    write_binary_attachment, write_json_frame, write_progress_frame, write_raw_frame, BackendKind,
    ConfigureServiceWatchRequest, HelperConnectionState, HelperStatus,
    InstalledSoftwareInventoryPayload, IpcCommand, IpcError, IpcErrorCode, IpcErrorPayload,
    IpcProgressEvent, IpcRequestEnvelope, IpcResponse, IpcResponseEnvelope, PongInfo,
    PrivilegedBackend, ScanVolumeIpcOutput, ScanVolumeIpcRequest, ScanVolumeMeta, SurgeContributor,
    SurgeDetectionConfig, SurgeWindowKind, UserContext, UsnJournalState, UsnSurgeAlert,
    UsnTelemetrySnapshot, UsnVolumeTelemetry, VolumeDriveInfo, CAP_JUNCTION_PRIVILEGED_V1,
    CAP_MSIX_CROSS_ACCOUNT_V1, CAP_MSIX_SAME_USER_ELEVATED_V1, CAP_WOF_COMPACT_PRIVILEGED_V1,
    DEFAULT_BINARY_CHUNK_BYTES, DEFAULT_HELPER_IDLE_TIMEOUT_SECS, DEFAULT_IPC_MAX_VHDX_HIGHLIGHTS,
    DEFAULT_SERVICE_MEMORY_LIMIT_MB, DEFAULT_SURGE_10M_THRESHOLD_BYTES,
    DEFAULT_SURGE_1H_THRESHOLD_BYTES, DEFAULT_SURGE_COOLDOWN_SECS, FRAME_HEADER_BYTES,
    FRAME_TYPE_BINARY_CHUNK, FRAME_TYPE_BINARY_EOF, FRAME_TYPE_JSON_CONTROL, FRAME_TYPE_PROGRESS,
    HELPER_PIPE_PREFIX, HELPER_STARTUP_TIMEOUT_SECS, IPC_PROTOCOL_VERSION,
    MAX_BINARY_ATTACHMENT_BYTES, MAX_BINARY_CHUNK_BYTES, MAX_BINARY_CHUNK_FRAME_BYTES,
    MAX_HELPER_IDLE_TIMEOUT_SECS, MAX_JSON_CONTROL_FRAME_BYTES, MAX_PROGRESS_FRAME_BYTES,
    MAX_SERVICE_PIPE_INSTANCES, MIN_HELPER_IDLE_TIMEOUT_SECS, SERVICE_DISPLAY_NAME,
    SERVICE_EXE_NAME, SERVICE_NAME, SERVICE_PIPE_NAME,
};
pub use path_hash::{
    compute_normalized_path_hash, compute_path_hash, hash_i64_to_u64, hash_u64_to_i64,
    normalize_path_for_hash, normalize_volume, remap_zero_hash, ROOT_PARENT_HASH,
    ZERO_HASH_FALLBACK,
};
pub use snapshot::{
    signed_delta, DiffKind, DiffNode, DiffSummary, SnapshotMeta, SnapshotNode, SnapshotTrigger,
    DEFAULT_DIFF_NOISE_THRESHOLD_BYTES, DEFAULT_PRUNE_MIN_FILE_BYTES,
};
pub use volume::{GhostBreakdown, ScanMode, SystemHighlight, SystemHighlightKind, VolumeSummary};
