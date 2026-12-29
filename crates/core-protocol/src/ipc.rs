use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read, Write};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use xxhash_rust::xxh3::xxh3_64;

use crate::cancel::CancelToken;
use crate::volume::VolumeSummary;

/// Current Named Pipe / PrivilegedBackend IPC protocol version.
pub const IPC_PROTOCOL_VERSION: u16 = 1;

/// Frame type tag for UTF-8 JSON request/response control envelopes.
pub const FRAME_TYPE_JSON_CONTROL: u8 = 0x01;
/// Frame type tag for sequenced binary attachment chunks (`[chunk_seq: u32 LE][bytes...]`).
pub const FRAME_TYPE_BINARY_CHUNK: u8 = 0x02;
/// Frame type tag for binary attachment EOF sentinel (`[total_chunks: u32 LE][xxh3_low32: u32 LE]`).
pub const FRAME_TYPE_BINARY_EOF: u8 = 0x03;
/// Frame type tag for streaming UTF-8 JSON progress events (`IpcProgressEvent`, max 64 KiB).
pub const FRAME_TYPE_PROGRESS: u8 = 0x04;

/// Size of the fixed frame header (`payload_len: u32` + `frame_type: u8`).
pub const FRAME_HEADER_BYTES: usize = 5;
/// Maximum allowed payload size for a `JsonControl` frame (16 MiB).
pub const MAX_JSON_CONTROL_FRAME_BYTES: usize = 16 * 1024 * 1024;
/// Maximum allowed payload size for a `Progress` (`0x04`) frame (64 KiB).
pub const MAX_PROGRESS_FRAME_BYTES: usize = 64 * 1024;
/// Default raw data bytes per `BinaryChunk` frame (2 MiB).
pub const DEFAULT_BINARY_CHUNK_BYTES: usize = 2 * 1024 * 1024;
/// Maximum allowed raw data bytes per `BinaryChunk` frame (4 MiB).
pub const MAX_BINARY_CHUNK_BYTES: usize = 4 * 1024 * 1024;
/// Maximum allowed payload size of a `BinaryChunk` frame (`4-byte seq + 4 MiB data`).
pub const MAX_BINARY_CHUNK_FRAME_BYTES: usize = 4 + MAX_BINARY_CHUNK_BYTES;
/// Maximum total reassembled binary attachment size (512 MiB).
pub const MAX_BINARY_ATTACHMENT_BYTES: usize = 512 * 1024 * 1024;

/// Mandatory Windows Named Pipe prefix for V1 on-demand Helper instances.
pub const HELPER_PIPE_PREFIX: &str = r"\\.\pipe\DiskPulse.Helper.";
/// Default Helper idle auto-exit timeout in seconds (5 minutes).
pub const DEFAULT_HELPER_IDLE_TIMEOUT_SECS: u64 = 300;
/// Minimum allowed Helper idle timeout in seconds (hard clamp in Helper CLI).
pub const MIN_HELPER_IDLE_TIMEOUT_SECS: u64 = 30;
/// Maximum allowed Helper idle timeout in seconds (hard clamp in Helper CLI).
pub const MAX_HELPER_IDLE_TIMEOUT_SECS: u64 = 1800;
/// Maximum wait window (seconds) for Helper startup & initial client handshake.
pub const HELPER_STARTUP_TIMEOUT_SECS: u64 = 15;

/// Default maximum `.vhdx` highlight entries requested via IPC.
pub const DEFAULT_IPC_MAX_VHDX_HIGHLIGHTS: usize = 32;

/// V1.5 Windows Service SCM name (`DiskPulseService`).
pub const SERVICE_NAME: &str = "DiskPulseService";
/// V1.5 Windows Service SCM display name.
pub const SERVICE_DISPLAY_NAME: &str = "DiskPulse Sentinel Service";
/// V1.5 Windows Service executable filename placed alongside `diskpulse.exe`.
pub const SERVICE_EXE_NAME: &str = "DiskPulseSvc.exe";
/// V1.5 fixed Named Pipe path protected by SDDL + Medium MIC + Pre-I/O 5-layer auth.
pub const SERVICE_PIPE_NAME: &str = r"\\.\pipe\DiskPulse.Service.v1";
/// Maximum concurrent Named Pipe instances opened by `DiskPulseSvc.exe`.
/// Sized to comfortably serve the resident desktop UI plus parallel headless CLI queries.
pub const MAX_SERVICE_PIPE_INSTANCES: u32 = 16;
/// Resident Working Set memory budget target (30 MiB) for `DiskPulseSvc.exe`.
pub const DEFAULT_SERVICE_MEMORY_LIMIT_MB: u64 = 30;
/// Default 10-minute net growth surge threshold (2 GiB).
pub const DEFAULT_SURGE_10M_THRESHOLD_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Default 1-hour net growth surge threshold (5 GiB).
pub const DEFAULT_SURGE_1H_THRESHOLD_BYTES: u64 = 5 * 1024 * 1024 * 1024;
/// Default cooldown window (15 minutes) per `(volume, window_kind)` alert key.
pub const DEFAULT_SURGE_COOLDOWN_SECS: u32 = 900;

const fn default_true() -> bool {
    true
}

const fn default_max_vhdx_highlights() -> usize {
    DEFAULT_IPC_MAX_VHDX_HIGHLIGHTS
}

/// Identifies the underlying privileged execution backend implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    /// V1 on-demand UAC Helper process communicating over a per-session Named Pipe.
    OnDemandHelper,
    /// V1.5 optional resident Windows Service communicating over an ACL-protected Named Pipe.
    WindowsService,
}

/// Observable connection/lifecycle state of the privileged backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelperConnectionState {
    Stopped,
    Starting,
    Connected,
    Releasing,
    Unavailable,
}

/// Snapshot of the privileged backend's runtime status (safe to query without triggering UAC).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperStatus {
    pub backend_kind: BackendKind,
    pub state: HelperConnectionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub helper_pid: Option<u32>,
    pub is_elevated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pipe_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime_ms: Option<u64>,
    pub idle_timeout_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_idle_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

impl HelperStatus {
    /// Constructs a clean `Stopped` status for an on-demand Helper backend.
    pub fn stopped(backend_kind: BackendKind, idle_timeout_ms: u64) -> Self {
        Self {
            backend_kind,
            state: HelperConnectionState::Stopped,
            helper_pid: None,
            is_elevated: false,
            pipe_name: None,
            uptime_ms: None,
            idle_timeout_ms,
            remaining_idle_ms: None,
            last_error: None,
        }
    }
}

/// Explicit identity and environment context of the real interactive user running the UI.
///
/// Always transmitted on every privileged IPC request so an elevated Helper running under a
/// different Administrator token never resolves `%USERPROFILE%`, `%LOCALAPPDATA%`, `HKCU`, or
/// user-scoped environment overrides against the wrong account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserContext {
    /// Windows security identifier of the interactive user (e.g. `"S-1-5-21-..."`).
    pub user_sid: String,
    /// Explicit `%USERPROFILE%` path of the interactive user (e.g. `"C:\\Users\\Alice"`).
    pub user_profile: String,
    /// Explicit `%LOCALAPPDATA%` path of the interactive user.
    pub local_app_data: String,
    /// Optional username for redacted diagnostic display only (never used for authorization).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Explicit user-scoped environment overrides forwarded by the normal-privilege UI
    /// (e.g. `APPDATA`, `ONEDRIVE*`, `CARGO_HOME`, `HF_HOME`).
    #[serde(default)]
    pub user_env_overrides: BTreeMap<String, String>,
}

impl UserContext {
    /// Validates basic structural invariants of `UserContext`.
    pub fn validate(&self) -> Result<(), IpcError> {
        if !is_valid_sid_syntax(&self.user_sid) {
            return Err(IpcError::new(
                IpcErrorCode::InvalidRequest,
                format!("invalid user_sid syntax: '{}'", self.user_sid),
            ));
        }
        if self.user_profile.trim().is_empty() {
            return Err(IpcError::new(
                IpcErrorCode::InvalidRequest,
                "user_profile must not be empty",
            ));
        }
        if self.local_app_data.trim().is_empty() {
            return Err(IpcError::new(
                IpcErrorCode::InvalidRequest,
                "local_app_data must not be empty",
            ));
        }
        Ok(())
    }
}

/// Capability token advertised in [`PongInfo::capabilities`] when the privileged backend supports
/// `CommandTemplate::WofCompactPrivileged` (structured relative-path batches, independent app-root
/// whitelist, `ActionKind::Compress` guardrails, and handle-based identity verification; E4.4c).
pub const CAP_WOF_COMPACT_PRIVILEGED_V1: &str = "wof_compact_privileged_v1";

/// Capability token advertised in [`PongInfo::capabilities`] when the privileged backend supports
/// whitelisted `IpcCommand::ExecuteJunctionAction` (stateless `PrivilegedJunctionOp` phases,
/// OS-SID anchored source-root whitelist, anti-cheat/cross-user guards, `0x04` progress & cancel; E5.1b).
pub const CAP_JUNCTION_PRIVILEGED_V1: &str = "junction_privileged_v1";

/// Capability token advertised in [`PongInfo::capabilities`] when the on-demand elevated Helper is
/// running under the **same interactive user SID** (`helper_token_sid == verified_client_sid`) and
/// may run the Gate A MSIX `PackageManager` feasibility probe and native move pilot (E5.5b).
/// Never advertised by `LocalSystem` Windows Service or cross-account UAC Helpers.
pub const CAP_MSIX_SAME_USER_ELEVATED_V1: &str = "msix_same_user_elevated_v1";

/// Diagnostic capability token advertised in [`PongInfo::capabilities`] when an elevated Helper is
/// running under a **different administrator account** than the interactive UI client
/// (`helper_token_sid != verified_client_sid`), signaling `BlockedCrossAccountOrService` for MSIX
/// without triggering another UAC prompt (E5.5b).
pub const CAP_MSIX_CROSS_ACCOUNT_V1: &str = "msix_cross_account_v1";

/// Handshake and liveness response returned by `IpcCommand::Ping`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PongInfo {
    pub helper_pid: u32,
    pub helper_version: String,
    pub is_elevated: bool,
    pub uptime_ms: u64,
    pub idle_timeout_ms: u64,
    pub remaining_idle_ms: u64,
    /// Structured capability tokens advertised by the privileged backend.
    /// Defaults to empty when deserialized from legacy V1.0–V1.5 Helper/Service responses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
}

impl PongInfo {
    /// Returns `true` when the backend explicitly advertises `capability`.
    pub fn has_capability(&self, capability: &str) -> bool {
        self.capabilities.iter().any(|c| c == capability)
    }
}

/// Probes `backend` via `Ping` and verifies it explicitly advertises `required_capability`.
///
/// Legacy Helper/Service binaries that predate capability advertising return an empty
/// `capabilities` list and are rejected with [`IpcErrorCode::UnsupportedCommand`] rather than
/// silently downgraded (Spec 08 §0 & §6.3).
pub fn require_backend_capability(
    backend: &dyn PrivilegedBackend,
    user_ctx: &UserContext,
    required_capability: &str,
) -> Result<PongInfo, IpcError> {
    let pong = backend.ping(user_ctx)?;
    if !pong.has_capability(required_capability) {
        return Err(IpcError::with_detail(
            IpcErrorCode::UnsupportedCommand,
            format!(
                "privileged backend (v{}) does not support required capability '{required_capability}'",
                pong.helper_version
            ),
            format!(
                "advertised capabilities: {:?}; upgrade or restart DiskPulse Helper/Service",
                pong.capabilities
            ),
        ));
    }
    Ok(pong)
}

/// Local Windows drive metadata returned by `ListVolumes` (or local unprivileged enumeration).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeDriveInfo {
    /// Canonical volume identifier, e.g. `"C:"`.
    pub volume: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filesystem: Option<String>,
    /// Normalized drive category: `"fixed"`, `"removable"`, `"remote"`, `"cdrom"`, `"ramdisk"`, `"unknown"`.
    pub drive_type: String,
    pub total_capacity: u64,
    pub free_bytes: u64,
    pub total_used: u64,
    pub is_ntfs: bool,
    pub is_system_drive: bool,
}

/// Request payload for `IpcCommand::ScanVolume`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanVolumeIpcRequest {
    /// Single volume identifier (e.g. `"C:"` or `"D:\\"`).
    pub volume: String,
    #[serde(default = "default_true")]
    pub allow_fallback: bool,
    #[serde(default)]
    pub force_fallback: bool,
    #[serde(default = "default_true")]
    pub query_vss: bool,
    #[serde(default = "default_true")]
    pub include_ntfs_meta_highlight: bool,
    #[serde(default = "default_max_vhdx_highlights")]
    pub max_vhdx_highlights: usize,
    /// Optional subdirectory root on `volume` used exclusively when `force_fallback == true`
    /// (enables fast, bounded end-to-end integration tests without walking an entire system disk).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_root_override: Option<String>,
    /// When `true`, the Helper streams `FRAME_TYPE_PROGRESS` (`0x04`) frames prior to the final
    /// `0x01` `IpcResponseEnvelope` (Spec 05 §5.3). Defaults to `false` for backward compatibility.
    #[serde(default)]
    pub stream_progress: bool,
}

impl ScanVolumeIpcRequest {
    /// Builds a standard single-volume scan request with `$MFT` preferred and fallback enabled.
    pub fn new(volume: impl Into<String>) -> Self {
        Self {
            volume: volume.into(),
            allow_fallback: true,
            force_fallback: false,
            query_vss: true,
            include_ntfs_meta_highlight: true,
            max_vhdx_highlights: DEFAULT_IPC_MAX_VHDX_HIGHLIGHTS,
            fallback_root_override: None,
            stream_progress: false,
        }
    }
}

/// Streaming progress event emitted inside `FRAME_TYPE_PROGRESS` (`0x04`) frames from Helper to
/// Desktop when the caller sets `stream_progress: true` (Spec 05 §5.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcProgressEvent {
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

/// Metadata returned in the JSON control frame before the `BinaryTreeV1` binary attachment stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanVolumeMeta {
    pub summary: VolumeSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mft_record_count: Option<u64>,
    pub binary_node_count: u32,
    pub binary_byte_len: u64,
}

/// Combined scan result returned by [`PrivilegedBackend::scan_volume`].
///
/// Carries `binary_tree_payload` as raw `BinaryTreeV1` bytes so `core-protocol` does not depend on
/// `core-mft`; callers decode it with `core_mft::decode_tree_binary`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanVolumeIpcOutput {
    pub meta: ScanVolumeMeta,
    pub binary_tree_payload: Vec<u8>,
}

/// Transparent JSON carrier for `core_rules::InstalledSoftwareInventory` across the IPC boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledSoftwareInventoryPayload {
    pub json: String,
}

/// Runtime tracking state of a monitored volume's NTFS USN Change Journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsnJournalState {
    Tracking,
    CatchingUp,
    BaselineScanning,
    #[default]
    JournalInactive,
    NonNtfsUnsupported,
    Error,
}

/// Rolling time window kind for USN surge detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SurgeWindowKind {
    #[default]
    TenMinutes,
    OneHour,
}

/// Service-side surge detection rules and noise-exemption prefixes (Spec 07 §5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SurgeDetectionConfig {
    pub enabled: bool,
    pub surge_10m_threshold_bytes: u64,
    pub surge_1h_threshold_bytes: u64,
    pub cooldown_secs: u32,
    pub ignored_alert_prefixes: Vec<String>,
}

impl Default for SurgeDetectionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            surge_10m_threshold_bytes: DEFAULT_SURGE_10M_THRESHOLD_BYTES,
            surge_1h_threshold_bytes: DEFAULT_SURGE_1H_THRESHOLD_BYTES,
            cooldown_secs: DEFAULT_SURGE_COOLDOWN_SECS,
            ignored_alert_prefixes: Vec::new(),
        }
    }
}

/// Directory contributor breakdown entry attached to USN telemetry or surge alerts.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SurgeContributor {
    pub frn: u64,
    pub path: String,
    pub delta_bytes: i64,
}

/// Rolling-window surge alert generated by the V1.5 sentinel service (Spec 07 §5.2).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UsnSurgeAlert {
    pub alert_id: String,
    pub volume: String,
    pub window_kind: SurgeWindowKind,
    pub detected_at_ms: i64,
    pub net_delta_bytes: i64,
    pub threshold_bytes: u64,
    pub volume_free_bytes: u64,
    pub top_contributors: Vec<SurgeContributor>,
    pub acknowledged: bool,
}

/// Per-volume live USN Change Journal and rolling-window telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UsnVolumeTelemetry {
    pub volume: String,
    pub journal_status: UsnJournalState,
    pub journal_id: Option<u64>,
    pub next_usn: Option<i64>,
    pub live_summary: Option<VolumeSummary>,
    pub window_10m_net_bytes: i64,
    pub window_10m_gross_bytes: u64,
    pub window_10m_events: u64,
    pub window_1h_net_bytes: i64,
    pub window_1h_gross_bytes: u64,
    pub window_1h_events: u64,
    pub top_10m_dirs: Vec<SurgeContributor>,
    pub top_1h_dirs: Vec<SurgeContributor>,
    pub last_event_at_ms: Option<i64>,
    pub error_detail: Option<String>,
}

/// Aggregated USN telemetry snapshot returned by `IpcCommand::GetUsnTelemetry`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UsnTelemetrySnapshot {
    pub volumes: Vec<UsnVolumeTelemetry>,
    pub alerts: Vec<UsnSurgeAlert>,
    pub service_memory_working_set_bytes: u64,
    pub service_uptime_ms: u64,
    pub collected_at_ms: i64,
}

/// Request payload for `IpcCommand::ConfigureServiceWatch`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ConfigureServiceWatchRequest {
    pub watched_volumes: Vec<String>,
    pub surge_rules: SurgeDetectionConfig,
    pub enable_usn_journal_if_inactive: bool,
}

/// Full IPC command set (`protocol_version = 1`), including P2.5 active commands and P3/V1.5
/// forward-reserved variants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum IpcCommand {
    Ping,
    GetStatus,
    ListVolumes,
    ScanVolume(ScanVolumeIpcRequest),
    CollectSoftwareInventory {
        #[serde(default = "default_true")]
        include_machine_hives: bool,
    },
    Shutdown {
        reason: String,
    },
    /// Executes or dry-run plans a strongly-typed `core_actions::CommandTemplate` inside the
    /// privileged Helper context (P3.5). Never accepts arbitrary shell strings.
    ExecuteCommandTemplate {
        template_json: String,
        #[serde(default)]
        dry_run: bool,
        #[serde(default)]
        stream_progress: bool,
    },
    /// Executes or dry-run plans a strongly-typed `core_actions::PrivilegedQuarantineOp` inside
    /// the privileged Helper context for ACL-restricted system cache directories (never writes UI SQLite).
    ExecuteQuarantineAction {
        action_json: String,
        #[serde(default)]
        dry_run: bool,
    },
    /// Executes or dry-run plans a strongly-typed `core_actions::PrivilegedJunctionOp` inside
    /// the privileged Helper/Service context for whitelisted ACL-protected directories (never writes UI SQLite; E5.1b).
    ExecuteJunctionAction {
        action_json: String,
        #[serde(default)]
        dry_run: bool,
        #[serde(default)]
        stream_progress: bool,
    },
    /// Reserved placeholder for P3 transactional action commands (`UnsupportedCommand` in P2.5).
    ReservedAction {
        action: String,
    },
    /// Reserved placeholder for V1.5 USN Change Journal commands (`UnsupportedCommand` in V1 Helper).
    ReservedUsn {
        operation: String,
    },
    /// Queries live USN Change Journal rolling telemetry and unacknowledged surge alerts (V1.5).
    GetUsnTelemetry {
        #[serde(default)]
        volume: Option<String>,
    },
    /// Fetches a reconciled live `BinaryTreeV1` snapshot from the resident Windows Service (V1.5).
    GetLiveTreeSnapshot {
        volume: String,
        #[serde(default)]
        force_rescan: bool,
    },
    /// Marks one or more USN surge alerts as acknowledged inside the service ring buffer (V1.5).
    AcknowledgeUsnAlerts {
        #[serde(default)]
        alert_ids: Vec<String>,
    },
    /// Updates monitored volumes and surge alert rules inside the service configuration (V1.5).
    ConfigureServiceWatch(ConfigureServiceWatchRequest),
}

/// Response payloads returned inside [`IpcResponseEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum IpcResponse {
    Pong(PongInfo),
    Status(HelperStatus),
    Volumes(Vec<VolumeDriveInfo>),
    ScanVolumeMeta(ScanVolumeMeta),
    SoftwareInventoryJson { json: String },
    CommandExecutionJson { json: String },
    QuarantineActionJson { json: String },
    JunctionActionJson { json: String },
    UsnTelemetry(UsnTelemetrySnapshot),
    Ack { message: String },
}

/// Standardized machine-readable error codes shared across Helper, Desktop Rust, and Frontend UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpcErrorCode {
    ElevationCancelled,
    HelperNotFound,
    HelperStartTimeout,
    AuthRejected,
    ProtocolVersionMismatch,
    InvalidRequest,
    ScanFailed,
    PipeBroken,
    UnsupportedCommand,
    OperationCancelled,
    InternalError,
}

/// Serializable error payload embedded in [`IpcResponseEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcErrorPayload {
    pub code: IpcErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Rich structured IPC error type returned by [`PrivilegedBackend`] and framing helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcError {
    pub code: IpcErrorCode,
    pub message: String,
    pub detail: Option<String>,
}

impl IpcError {
    pub fn new(code: IpcErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            detail: None,
        }
    }

    pub fn with_detail(
        code: IpcErrorCode,
        message: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            detail: Some(detail.into()),
        }
    }

    pub fn from_payload(payload: IpcErrorPayload) -> Self {
        Self {
            code: payload.code,
            message: payload.message,
            detail: payload.detail,
        }
    }

    pub fn to_payload(&self) -> IpcErrorPayload {
        IpcErrorPayload {
            code: self.code,
            message: self.message.clone(),
            detail: self.detail.clone(),
        }
    }
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.detail {
            Some(detail) if !detail.is_empty() => {
                write!(f, "[{:?}] {}: {}", self.code, self.message, detail)
            }
            _ => write!(f, "[{:?}] {}", self.code, self.message),
        }
    }
}

impl std::error::Error for IpcError {}

/// Top-level JSON control frame sent from UI client to Helper/Service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcRequestEnvelope {
    pub protocol_version: u16,
    pub request_id: u64,
    pub user_context: UserContext,
    pub command: IpcCommand,
}

/// Top-level JSON control frame returned from Helper/Service to UI client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcResponseEnvelope {
    pub protocol_version: u16,
    pub request_id: u64,
    pub result: Result<IpcResponse, IpcErrorPayload>,
    /// When `true`, one or more `0x02` (`BinaryChunk`) frames followed by a `0x03` (`BinaryEof`)
    /// frame immediately follow this control envelope on the pipe.
    pub has_binary_attachment: bool,
}

/// Synchronous privilege-separation boundary implemented by V1 `OnDemandHelperBackend` and
/// V1.5 `WindowsServiceBackend`.
///
/// Kept purely synchronous so `core-protocol` has zero async runtime dependencies; `apps/desktop`
/// invokes methods inside `tauri::async_runtime::spawn_blocking`.
pub trait PrivilegedBackend: Send + Sync {
    /// Returns the active backend implementation kind (`OnDemandHelper` / `WindowsService`).
    fn backend_kind(&self) -> BackendKind;

    /// Queries the current connection/helper runtime state without triggering UAC.
    fn status(&self) -> HelperStatus;

    /// Performs a liveness handshake, launching the Helper on demand if needed.
    fn ping(&self, user_ctx: &UserContext) -> Result<PongInfo, IpcError>;

    /// Executes a single-volume scan in the privileged backend (`$MFT` preferred + VSS query)
    /// and returns reconciled volume metadata together with the raw `BinaryTreeV1` byte stream.
    fn scan_volume(
        &self,
        user_ctx: &UserContext,
        req: &ScanVolumeIpcRequest,
    ) -> Result<ScanVolumeIpcOutput, IpcError>;

    /// Variant of [`Self::scan_volume`] supporting `FRAME_TYPE_PROGRESS` (`0x04`) streaming and
    /// cooperative cancellation (Spec 05 §5.3). Default delegates to [`Self::scan_volume`].
    fn scan_volume_with_progress(
        &self,
        user_ctx: &UserContext,
        req: &ScanVolumeIpcRequest,
        cancel: Option<&CancelToken>,
        _on_progress: &mut dyn FnMut(IpcProgressEvent),
    ) -> Result<ScanVolumeIpcOutput, IpcError> {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(IpcError::new(
                IpcErrorCode::OperationCancelled,
                "卷扫描已取消",
            ));
        }
        self.scan_volume(user_ctx, req)
    }

    /// Collects installed Win32 Uninstall and Appx inventory using `user_ctx.user_sid` to prevent
    /// elevated account hive mismatch.
    fn collect_software_inventory(
        &self,
        user_ctx: &UserContext,
    ) -> Result<InstalledSoftwareInventoryPayload, IpcError>;

    /// Executes (or dry-run plans) a strongly-typed `core_actions::CommandTemplate` JSON payload
    /// inside the privileged backend, enforcing `user_ctx`-scoped guardrails without writing UI SQLite.
    fn execute_command_template(
        &self,
        _user_ctx: &UserContext,
        _template_json: &str,
        _dry_run: bool,
    ) -> Result<String, IpcError> {
        Err(IpcError::new(
            IpcErrorCode::UnsupportedCommand,
            "execute_command_template is not implemented by this backend",
        ))
    }

    /// Variant of [`Self::execute_command_template`] supporting `FRAME_TYPE_PROGRESS` (`0x04`)
    /// streaming and cooperative cancellation (Spec 05 §5.3).
    fn execute_command_template_with_progress(
        &self,
        user_ctx: &UserContext,
        template_json: &str,
        dry_run: bool,
        cancel: Option<&CancelToken>,
        _on_progress: &mut dyn FnMut(IpcProgressEvent),
    ) -> Result<String, IpcError> {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(IpcError::new(
                IpcErrorCode::OperationCancelled,
                "操作已取消",
            ));
        }
        self.execute_command_template(user_ctx, template_json, dry_run)
    }

    /// Executes (or dry-run plans) a strongly-typed `core_actions::PrivilegedQuarantineOp` JSON
    /// payload inside the privileged backend for ACL-restricted system cache paths without writing
    /// UI SQLite.
    fn execute_quarantine_action(
        &self,
        _user_ctx: &UserContext,
        _action_json: &str,
        _dry_run: bool,
    ) -> Result<String, IpcError> {
        Err(IpcError::new(
            IpcErrorCode::UnsupportedCommand,
            "execute_quarantine_action is not implemented by this backend",
        ))
    }

    /// Executes (or dry-run plans) a strongly-typed `core_actions::PrivilegedJunctionOp` JSON
    /// payload inside the privileged backend for whitelisted ACL-protected directories without
    /// writing UI SQLite (Spec 09 §3.3; E5.1b).
    fn execute_junction_action(
        &self,
        _user_ctx: &UserContext,
        _action_json: &str,
        _dry_run: bool,
    ) -> Result<String, IpcError> {
        Err(IpcError::new(
            IpcErrorCode::UnsupportedCommand,
            "execute_junction_action is not implemented by this backend",
        ))
    }

    /// Variant of [`Self::execute_junction_action`] supporting `FRAME_TYPE_PROGRESS` (`0x04`)
    /// streaming and cooperative cancellation during `CopyAndVerifyStaging` / recovery (E5.1b).
    fn execute_junction_action_with_progress(
        &self,
        user_ctx: &UserContext,
        action_json: &str,
        dry_run: bool,
        cancel: Option<&CancelToken>,
        _on_progress: &mut dyn FnMut(IpcProgressEvent),
    ) -> Result<String, IpcError> {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(IpcError::new(
                IpcErrorCode::OperationCancelled,
                "操作已取消",
            ));
        }
        self.execute_junction_action(user_ctx, action_json, dry_run)
    }

    /// Queries V1.5 USN Change Journal telemetry and rolling surge alerts (`UnsupportedCommand` on
    /// V1 on-demand Helper).
    fn query_usn_telemetry(
        &self,
        _user_ctx: &UserContext,
        _volume: Option<&str>,
    ) -> Result<UsnTelemetrySnapshot, IpcError> {
        Err(IpcError::new(
            IpcErrorCode::UnsupportedCommand,
            "query_usn_telemetry is only supported by WindowsServiceBackend",
        ))
    }

    /// Retrieves a live reconciled `BinaryTreeV1` snapshot directly from the resident V1.5
    /// Windows Service (`UnsupportedCommand` on V1 on-demand Helper).
    fn get_live_tree_snapshot(
        &self,
        _user_ctx: &UserContext,
        _volume: &str,
        _force_rescan: bool,
    ) -> Result<ScanVolumeIpcOutput, IpcError> {
        Err(IpcError::new(
            IpcErrorCode::UnsupportedCommand,
            "get_live_tree_snapshot is only supported by WindowsServiceBackend",
        ))
    }

    /// Marks V1.5 USN surge alerts as acknowledged (`UnsupportedCommand` on V1 on-demand Helper).
    fn acknowledge_usn_alerts(
        &self,
        _user_ctx: &UserContext,
        _alert_ids: &[String],
    ) -> Result<(), IpcError> {
        Err(IpcError::new(
            IpcErrorCode::UnsupportedCommand,
            "acknowledge_usn_alerts is only supported by WindowsServiceBackend",
        ))
    }

    /// Updates monitored volumes and surge detection rules on the V1.5 Windows Service
    /// (`UnsupportedCommand` on V1 on-demand Helper).
    fn configure_service_watch(
        &self,
        _user_ctx: &UserContext,
        _req: &ConfigureServiceWatchRequest,
    ) -> Result<(), IpcError> {
        Err(IpcError::new(
            IpcErrorCode::UnsupportedCommand,
            "configure_service_watch is only supported by WindowsServiceBackend",
        ))
    }

    /// Releases elevated privileges immediately by sending `Shutdown`, closing the pipe, and
    /// waiting for the Helper process to exit (for `WindowsServiceBackend`, only closes the UI
    /// client pipe handle without stopping the resident Windows Service).
    fn shutdown(&self) -> Result<(), IpcError>;
}

/// Validates basic Windows SID string syntax (`S-1-<authority>-<subauth>...`).
///
/// Note: on Windows, Helper additionally validates the SID via Win32 `ConvertStringSidToSidW`.
pub fn is_valid_sid_syntax(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return false;
    };
    let mut parts = rest.split('-');
    let Some(authority) = parts.next() else {
        return false;
    };
    if authority.is_empty() || !authority.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut sub_count = 0usize;
    for sub in parts {
        if sub.is_empty() || !sub.bytes().all(|b| b.is_ascii_digit()) || sub.parse::<u32>().is_err()
        {
            return false;
        }
        sub_count += 1;
    }
    sub_count >= 1
}

/// Formats a V1 Helper Named Pipe path from the UI client PID and 16 CSPRNG bytes.
pub fn format_helper_pipe_name(client_pid: u32, random_bytes: [u8; 16]) -> String {
    let mut hex = String::with_capacity(32);
    for byte in random_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    format!("{HELPER_PIPE_PREFIX}{client_pid}.{hex}")
}

/// Strictly validates and parses `\\.\pipe\DiskPulse.Helper.<client_pid>.<32_lowercase_hex>`.
pub fn parse_helper_pipe_name(pipe_name: &str) -> Result<(u32, [u8; 16]), IpcError> {
    let Some(rest) = pipe_name.strip_prefix(HELPER_PIPE_PREFIX) else {
        return Err(IpcError::new(
            IpcErrorCode::InvalidRequest,
            format!("pipe name does not start with expected prefix: '{pipe_name}'"),
        ));
    };

    let Some((pid_str, hex_str)) = rest.split_once('.') else {
        return Err(IpcError::new(
            IpcErrorCode::InvalidRequest,
            format!("pipe name missing '<pid>.<32hex>' separator: '{pipe_name}'"),
        ));
    };

    if pid_str.is_empty() || !pid_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(IpcError::new(
            IpcErrorCode::InvalidRequest,
            format!("pipe name contains invalid client PID: '{pid_str}'"),
        ));
    }

    let pid = pid_str.parse::<u32>().map_err(|_| {
        IpcError::new(
            IpcErrorCode::InvalidRequest,
            format!("pipe name client PID out of u32 range: '{pid_str}'"),
        )
    })?;
    if pid == 0 || pid.to_string() != pid_str {
        return Err(IpcError::new(
            IpcErrorCode::InvalidRequest,
            format!("pipe name client PID must be canonical non-zero u32: '{pid_str}'"),
        ));
    }

    if hex_str.len() != 32
        || !hex_str
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(IpcError::new(
            IpcErrorCode::InvalidRequest,
            "pipe name nonce must be exactly 32 lowercase hexadecimal characters",
        ));
    }

    let mut nonce = [0u8; 16];
    let (pairs, _) = hex_str.as_bytes().as_chunks::<2>();
    for (idx, chunk) in pairs.iter().enumerate() {
        let hi = hex_nibble(chunk[0]);
        let lo = hex_nibble(chunk[1]);
        nonce[idx] = (hi << 4) | lo;
    }

    Ok((pid, nonce))
}

#[inline]
const fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        _ => 0,
    }
}

/// Clamps an idle timeout value (seconds) to the Helper's hard safety bounds (`30..=1800`).
#[inline]
pub const fn clamp_helper_idle_timeout_secs(secs: u64) -> u64 {
    if secs < MIN_HELPER_IDLE_TIMEOUT_SECS {
        MIN_HELPER_IDLE_TIMEOUT_SECS
    } else if secs > MAX_HELPER_IDLE_TIMEOUT_SECS {
        MAX_HELPER_IDLE_TIMEOUT_SECS
    } else {
        secs
    }
}

/// Computes the Spec 03 §3.1 integrity tag (`xxh3_64` low 32 bits) for a binary attachment stream.
#[inline]
pub fn binary_attachment_checksum(bytes: &[u8]) -> u32 {
    (xxh3_64(bytes) & 0xFFFF_FFFF) as u32
}

/// Writes a single raw frame (`[payload_len: u32 LE][frame_type: u8][payload]`).
pub fn write_raw_frame<W: Write>(
    writer: &mut W,
    frame_type: u8,
    payload: &[u8],
) -> Result<(), IpcError> {
    let payload_len = u32::try_from(payload.len()).map_err(|_| {
        IpcError::new(
            IpcErrorCode::InvalidRequest,
            "IPC frame payload length exceeds u32::MAX",
        )
    })?;
    let mut header = [0u8; FRAME_HEADER_BYTES];
    header[0..4].copy_from_slice(&payload_len.to_le_bytes());
    header[4] = frame_type;

    // Coalesce small frames (including all <= 64 KiB `0x04` progress frames and typical JSON
    // control frames) into a single `write_all` call so a partial timeout cannot leave an orphaned
    // 5-byte frame header on the Named Pipe stream.
    if payload.len() <= MAX_PROGRESS_FRAME_BYTES {
        let mut combined = Vec::with_capacity(FRAME_HEADER_BYTES + payload.len());
        combined.extend_from_slice(&header);
        combined.extend_from_slice(payload);
        writer.write_all(&combined).map_err(io_err_to_pipe_broken)?;
    } else {
        writer.write_all(&header).map_err(io_err_to_pipe_broken)?;
        writer.write_all(payload).map_err(io_err_to_pipe_broken)?;
    }
    writer.flush().map_err(io_err_to_pipe_broken)?;
    Ok(())
}

/// Reads a single raw frame header + payload, enforcing a caller-supplied byte limit before
/// allocating memory.
pub fn read_raw_frame<R: Read>(
    reader: &mut R,
    max_payload_len: usize,
) -> Result<(u8, Vec<u8>), IpcError> {
    let mut header = [0u8; FRAME_HEADER_BYTES];
    reader
        .read_exact(&mut header)
        .map_err(io_err_to_pipe_broken)?;

    let payload_len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize;
    let frame_type = header[4];

    if payload_len > max_payload_len {
        return Err(IpcError::new(
            IpcErrorCode::InvalidRequest,
            format!(
                "IPC frame type 0x{frame_type:02X} payload length {payload_len} exceeds limit {max_payload_len}"
            ),
        ));
    }

    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader
            .read_exact(&mut payload)
            .map_err(io_err_to_pipe_broken)?;
    }
    Ok((frame_type, payload))
}

/// Serializes `value` as UTF-8 JSON and writes it as a `0x01` (`JsonControl`) frame.
pub fn write_json_frame<W: Write, T: Serialize>(writer: &mut W, value: &T) -> Result<(), IpcError> {
    let bytes = serde_json::to_vec(value).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InternalError,
            "failed to serialize JSON control frame",
            err.to_string(),
        )
    })?;
    if bytes.len() > MAX_JSON_CONTROL_FRAME_BYTES {
        return Err(IpcError::new(
            IpcErrorCode::InvalidRequest,
            format!(
                "JSON control frame size {} exceeds 16 MiB limit",
                bytes.len()
            ),
        ));
    }
    write_raw_frame(writer, FRAME_TYPE_JSON_CONTROL, &bytes)
}

/// Reads a `0x01` (`JsonControl`) frame and deserializes it into `T`.
pub fn read_json_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<T, IpcError> {
    let (frame_type, payload) = read_raw_frame(reader, MAX_JSON_CONTROL_FRAME_BYTES)?;
    if frame_type != FRAME_TYPE_JSON_CONTROL {
        return Err(IpcError::new(
            IpcErrorCode::InvalidRequest,
            format!("expected JsonControl frame (0x01), received 0x{frame_type:02X}"),
        ));
    }
    serde_json::from_slice(&payload).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InvalidRequest,
            "failed to deserialize JSON control frame",
            err.to_string(),
        )
    })
}

/// Serializes `event` as UTF-8 JSON and writes it as a `0x04` (`Progress`) frame (capped at 64 KiB).
pub fn write_progress_frame<W: Write>(
    writer: &mut W,
    event: &IpcProgressEvent,
) -> Result<(), IpcError> {
    let bytes = serde_json::to_vec(event).map_err(|err| {
        IpcError::with_detail(
            IpcErrorCode::InternalError,
            "failed to serialize progress frame",
            err.to_string(),
        )
    })?;
    if bytes.len() > MAX_PROGRESS_FRAME_BYTES {
        return Err(IpcError::new(
            IpcErrorCode::InvalidRequest,
            format!("progress frame size {} exceeds 64 KiB limit", bytes.len()),
        ));
    }
    write_raw_frame(writer, FRAME_TYPE_PROGRESS, &bytes)
}

/// Reads zero or more `0x04` (`Progress`) frames (delivering each to `on_progress`) followed by
/// the final `0x01` (`JsonControl`) frame deserialized as `T`.
pub fn read_json_frame_with_progress<R: Read, T: DeserializeOwned, F>(
    reader: &mut R,
    mut on_progress: F,
) -> Result<T, IpcError>
where
    F: FnMut(IpcProgressEvent),
{
    loop {
        let (frame_type, payload) = read_raw_frame(reader, MAX_JSON_CONTROL_FRAME_BYTES)?;
        match frame_type {
            FRAME_TYPE_PROGRESS => {
                if payload.len() > MAX_PROGRESS_FRAME_BYTES {
                    return Err(IpcError::new(
                        IpcErrorCode::InvalidRequest,
                        format!(
                            "progress frame payload {} exceeds 64 KiB limit",
                            payload.len()
                        ),
                    ));
                }
                let event: IpcProgressEvent = serde_json::from_slice(&payload).map_err(|err| {
                    IpcError::with_detail(
                        IpcErrorCode::InvalidRequest,
                        "failed to deserialize progress frame",
                        err.to_string(),
                    )
                })?;
                on_progress(event);
            }
            FRAME_TYPE_JSON_CONTROL => {
                return serde_json::from_slice(&payload).map_err(|err| {
                    IpcError::with_detail(
                        IpcErrorCode::InvalidRequest,
                        "failed to deserialize JSON control frame",
                        err.to_string(),
                    )
                });
            }
            other => {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidRequest,
                    format!(
                        "expected Progress (0x04) or JsonControl (0x01) frame, received 0x{other:02X}"
                    ),
                ));
            }
        }
    }
}

/// Streams a binary attachment as sequenced `0x02` (`BinaryChunk`) frames terminated by a `0x03`
/// (`BinaryEof`) frame carrying `[total_chunks: u32 LE][xxh3_low32: u32 LE]`.
pub fn write_binary_attachment<W: Write>(
    writer: &mut W,
    data: &[u8],
    chunk_size: usize,
) -> Result<(), IpcError> {
    if data.len() > MAX_BINARY_ATTACHMENT_BYTES {
        return Err(IpcError::new(
            IpcErrorCode::InvalidRequest,
            format!(
                "binary attachment size {} exceeds 512 MiB limit",
                data.len()
            ),
        ));
    }
    let effective_chunk = chunk_size.clamp(1, MAX_BINARY_CHUNK_BYTES);

    let mut chunk_seq: u32 = 0;
    let mut frame_buf = Vec::with_capacity(4 + effective_chunk.min(data.len()));

    for chunk in data.chunks(effective_chunk) {
        frame_buf.clear();
        frame_buf.extend_from_slice(&chunk_seq.to_le_bytes());
        frame_buf.extend_from_slice(chunk);
        write_raw_frame(writer, FRAME_TYPE_BINARY_CHUNK, &frame_buf)?;
        chunk_seq = chunk_seq.checked_add(1).ok_or_else(|| {
            IpcError::new(
                IpcErrorCode::InternalError,
                "binary attachment chunk count overflowed u32",
            )
        })?;
    }

    let checksum = binary_attachment_checksum(data);
    let mut eof_payload = [0u8; 8];
    eof_payload[0..4].copy_from_slice(&chunk_seq.to_le_bytes());
    eof_payload[4..8].copy_from_slice(&checksum.to_le_bytes());
    write_raw_frame(writer, FRAME_TYPE_BINARY_EOF, &eof_payload)
}

/// Reads sequenced `0x02` (`BinaryChunk`) frames until `0x03` (`BinaryEof`), verifying chunk
/// ordering, size limits, total chunk count, and `xxh3_64` low-32-bit integrity checksum.
pub fn read_binary_attachment<R: Read>(
    reader: &mut R,
    expected_byte_len: Option<usize>,
) -> Result<Vec<u8>, IpcError> {
    if let Some(expected) = expected_byte_len {
        if expected > MAX_BINARY_ATTACHMENT_BYTES {
            return Err(IpcError::new(
                IpcErrorCode::InvalidRequest,
                format!("expected binary attachment length {expected} exceeds 512 MiB limit"),
            ));
        }
    }

    let mut out = match expected_byte_len {
        Some(expected) => Vec::with_capacity(expected.min(16 * 1024 * 1024)),
        None => Vec::new(),
    };
    let mut expected_seq: u32 = 0;

    loop {
        let (frame_type, payload) = read_raw_frame(reader, MAX_BINARY_CHUNK_FRAME_BYTES)?;
        match frame_type {
            FRAME_TYPE_BINARY_CHUNK => {
                if payload.len() < 4 {
                    return Err(IpcError::new(
                        IpcErrorCode::InvalidRequest,
                        "BinaryChunk frame shorter than 4-byte sequence header",
                    ));
                }
                let seq = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                if seq != expected_seq {
                    return Err(IpcError::new(
                        IpcErrorCode::InvalidRequest,
                        format!("BinaryChunk out of sequence: expected {expected_seq}, got {seq}"),
                    ));
                }
                let data_slice = &payload[4..];
                if data_slice.is_empty() {
                    return Err(IpcError::new(
                        IpcErrorCode::InvalidRequest,
                        "BinaryChunk frame contains 0 data bytes",
                    ));
                }
                if data_slice.len() > MAX_BINARY_CHUNK_BYTES {
                    return Err(IpcError::new(
                        IpcErrorCode::InvalidRequest,
                        "BinaryChunk data exceeds 4 MiB limit",
                    ));
                }
                let new_len = out.len().saturating_add(data_slice.len());
                if new_len > MAX_BINARY_ATTACHMENT_BYTES {
                    return Err(IpcError::new(
                        IpcErrorCode::InvalidRequest,
                        "reassembled binary attachment exceeds 512 MiB limit",
                    ));
                }
                out.extend_from_slice(data_slice);
                expected_seq = expected_seq.checked_add(1).ok_or_else(|| {
                    IpcError::new(
                        IpcErrorCode::InvalidRequest,
                        "BinaryChunk sequence counter overflow",
                    )
                })?;
            }
            FRAME_TYPE_BINARY_EOF => {
                if payload.len() != 8 {
                    return Err(IpcError::new(
                        IpcErrorCode::InvalidRequest,
                        format!(
                            "BinaryEof frame must be exactly 8 bytes, got {}",
                            payload.len()
                        ),
                    ));
                }
                let total_chunks =
                    u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let expected_checksum =
                    u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
                if total_chunks != expected_seq {
                    return Err(IpcError::new(
                        IpcErrorCode::InvalidRequest,
                        format!(
                            "BinaryEof chunk count mismatch: expected {expected_seq}, header reported {total_chunks}"
                        ),
                    ));
                }
                if let Some(expected_len) = expected_byte_len {
                    if out.len() != expected_len {
                        return Err(IpcError::new(
                            IpcErrorCode::InvalidRequest,
                            format!(
                                "binary attachment length mismatch: expected {expected_len}, received {}",
                                out.len()
                            ),
                        ));
                    }
                }
                let actual_checksum = binary_attachment_checksum(&out);
                if actual_checksum != expected_checksum {
                    return Err(IpcError::new(
                        IpcErrorCode::InvalidRequest,
                        format!(
                            "binary attachment checksum mismatch: expected 0x{expected_checksum:08x}, computed 0x{actual_checksum:08x}"
                        ),
                    ));
                }
                return Ok(out);
            }
            other => {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidRequest,
                    format!("unexpected frame type 0x{other:02X} while reading binary attachment"),
                ));
            }
        }
    }
}

fn io_err_to_pipe_broken(err: io::Error) -> IpcError {
    IpcError::with_detail(
        IpcErrorCode::PipeBroken,
        "IPC pipe I/O failed",
        err.to_string(),
    )
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn sample_user_context() -> UserContext {
        let mut overrides = BTreeMap::new();
        overrides.insert("CARGO_HOME".to_string(), r"D:\Dev\.cargo".to_string());
        UserContext {
            user_sid: "S-1-5-21-3623811015-3361044348-30300820-1013".to_string(),
            user_profile: r"C:\Users\Alice".to_string(),
            local_app_data: r"C:\Users\Alice\AppData\Local".to_string(),
            username: Some("Alice".to_string()),
            user_env_overrides: overrides,
        }
    }

    #[test]
    fn pipe_name_format_and_strict_parse() {
        let nonce = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];
        let pipe = format_helper_pipe_name(4242, nonce);
        assert_eq!(
            pipe,
            r"\\.\pipe\DiskPulse.Helper.4242.0123456789abcdeffedcba9876543210"
        );
        let (pid, parsed_nonce) = parse_helper_pipe_name(&pipe).unwrap();
        assert_eq!(pid, 4242);
        assert_eq!(parsed_nonce, nonce);

        // Reject uppercase hex, wrong prefix, zero PID, leading zeros, wrong length
        assert!(parse_helper_pipe_name(
            r"\\.\pipe\DiskPulse.Helper.4242.0123456789ABCDEFFEDCBA9876543210"
        )
        .is_err());
        assert!(
            parse_helper_pipe_name(r"\\.\pipe\Other.4242.0123456789abcdeffedcba9876543210")
                .is_err()
        );
        assert!(parse_helper_pipe_name(
            r"\\.\pipe\DiskPulse.Helper.0.0123456789abcdeffedcba9876543210"
        )
        .is_err());
        assert!(parse_helper_pipe_name(
            r"\\.\pipe\DiskPulse.Helper.04242.0123456789abcdeffedcba9876543210"
        )
        .is_err());
        assert!(parse_helper_pipe_name(r"\\.\pipe\DiskPulse.Helper.4242.01234567").is_err());
    }

    #[test]
    fn sid_syntax_and_user_context_validation() {
        let valid = sample_user_context();
        assert!(valid.validate().is_ok());

        let mut bad_sid = valid.clone();
        bad_sid.user_sid = "S-1-5-21-abc".to_string();
        assert_eq!(
            bad_sid.validate().unwrap_err().code,
            IpcErrorCode::InvalidRequest
        );

        let mut empty_profile = valid.clone();
        empty_profile.user_profile = "   ".to_string();
        assert_eq!(
            empty_profile.validate().unwrap_err().code,
            IpcErrorCode::InvalidRequest
        );
    }

    #[test]
    fn idle_timeout_clamping() {
        assert_eq!(clamp_helper_idle_timeout_secs(0), 30);
        assert_eq!(clamp_helper_idle_timeout_secs(29), 30);
        assert_eq!(clamp_helper_idle_timeout_secs(300), 300);
        assert_eq!(clamp_helper_idle_timeout_secs(9999), 1800);
    }

    #[test]
    fn json_control_envelope_roundtrip() {
        let req = IpcRequestEnvelope {
            protocol_version: IPC_PROTOCOL_VERSION,
            request_id: 7,
            user_context: sample_user_context(),
            command: IpcCommand::ScanVolume(ScanVolumeIpcRequest::new("C:")),
        };

        let mut wire = Vec::new();
        write_json_frame(&mut wire, &req).unwrap();
        let decoded: IpcRequestEnvelope = read_json_frame(&mut Cursor::new(&wire)).unwrap();
        assert_eq!(decoded, req);

        // Verify error code snake_case serialization
        let err_json = serde_json::to_string(&IpcErrorCode::ElevationCancelled).unwrap();
        assert_eq!(err_json, "\"elevation_cancelled\"");
        let err_json2 = serde_json::to_string(&IpcErrorCode::ProtocolVersionMismatch).unwrap();
        assert_eq!(err_json2, "\"protocol_version_mismatch\"");
    }

    #[test]
    fn binary_attachment_multi_chunk_roundtrip_and_corruption_detection() {
        let data: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let mut wire = Vec::new();
        write_binary_attachment(&mut wire, &data, 1024).unwrap();

        let decoded = read_binary_attachment(&mut Cursor::new(&wire), Some(data.len())).unwrap();
        assert_eq!(decoded, data);

        // Empty attachment also roundtrips cleanly
        let mut empty_wire = Vec::new();
        write_binary_attachment(&mut empty_wire, &[], 1024).unwrap();
        let decoded_empty = read_binary_attachment(&mut Cursor::new(&empty_wire), Some(0)).unwrap();
        assert!(decoded_empty.is_empty());

        // Flip a byte in the payload -> checksum mismatch
        let mut corrupted = wire.clone();
        corrupted[12] ^= 0xFF;
        let err =
            read_binary_attachment(&mut Cursor::new(&corrupted), Some(data.len())).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::InvalidRequest);
        assert!(err.message.contains("checksum mismatch"));

        // Corrupt chunk sequence number -> out-of-sequence error
        let mut bad_seq = wire.clone();
        bad_seq[5] = 9;
        let err = read_binary_attachment(&mut Cursor::new(&bad_seq), Some(data.len())).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::InvalidRequest);
        assert!(err.message.contains("out of sequence"));
    }

    #[test]
    fn progress_frames_stream_before_json_control_and_enforce_size_limit() {
        let p1 = IpcProgressEvent {
            phase: "reading_mft".to_string(),
            phase_label: "读取 NTFS $MFT".to_string(),
            files_done: 1200,
            files_total: Some(10_000),
            bytes_done: 1024 * 1024,
            bytes_total: Some(10 * 1024 * 1024),
            percent: Some(10),
            cancellable: true,
            current_item: None,
        };
        let p2 = IpcProgressEvent {
            phase: "reconciling".to_string(),
            phase_label: "对账空间总账".to_string(),
            files_done: 10_000,
            files_total: Some(10_000),
            bytes_done: 10 * 1024 * 1024,
            bytes_total: Some(10 * 1024 * 1024),
            percent: Some(95),
            cancellable: true,
            current_item: Some(r"C:\".to_string()),
        };
        let resp = IpcResponseEnvelope {
            protocol_version: IPC_PROTOCOL_VERSION,
            request_id: 9,
            result: Ok(IpcResponse::Ack {
                message: "done".to_string(),
            }),
            has_binary_attachment: false,
        };

        let mut wire = Vec::new();
        write_progress_frame(&mut wire, &p1).unwrap();
        write_progress_frame(&mut wire, &p2).unwrap();
        write_json_frame(&mut wire, &resp).unwrap();

        let mut received = Vec::new();
        let decoded: IpcResponseEnvelope =
            read_json_frame_with_progress(&mut Cursor::new(&wire), |ev| received.push(ev)).unwrap();
        assert_eq!(received, vec![p1, p2]);
        assert_eq!(decoded, resp);

        // Oversized progress frame (> 64 KiB) must be rejected.
        let huge = IpcProgressEvent {
            phase: "reading_mft".to_string(),
            phase_label: "x".repeat(MAX_PROGRESS_FRAME_BYTES + 128),
            files_done: 0,
            files_total: None,
            bytes_done: 0,
            bytes_total: None,
            percent: None,
            cancellable: true,
            current_item: None,
        };
        let err = write_progress_frame(&mut Vec::new(), &huge).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::InvalidRequest);

        // Backward compatibility: deserializing legacy ScanVolumeIpcRequest without `stream_progress`
        let legacy_json = r#"{"volume":"C:"}"#;
        let legacy: ScanVolumeIpcRequest = serde_json::from_str(legacy_json).unwrap();
        assert!(!legacy.stream_progress);
    }

    #[test]
    fn rev_r1_008_read_binary_attachment_rejects_empty_zero_byte_chunk() {
        let mut wire = Vec::new();
        let empty_chunk_payload = 0u32.to_le_bytes();
        write_raw_frame(&mut wire, FRAME_TYPE_BINARY_CHUNK, &empty_chunk_payload).unwrap();
        let err = read_binary_attachment(&mut Cursor::new(&wire), None).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::InvalidRequest);
        assert!(err.message.contains("0 data bytes"));
    }

    #[test]
    fn v15_service_dtos_and_commands_roundtrip_with_serde_defaults() {
        let cfg: SurgeDetectionConfig = serde_json::from_str("{}").unwrap();
        assert!(cfg.enabled);
        assert_eq!(
            cfg.surge_10m_threshold_bytes,
            DEFAULT_SURGE_10M_THRESHOLD_BYTES
        );
        assert_eq!(
            cfg.surge_1h_threshold_bytes,
            DEFAULT_SURGE_1H_THRESHOLD_BYTES
        );
        assert_eq!(cfg.cooldown_secs, DEFAULT_SURGE_COOLDOWN_SECS);

        let snap = UsnTelemetrySnapshot {
            volumes: vec![UsnVolumeTelemetry {
                volume: "C:".to_string(),
                journal_status: UsnJournalState::Tracking,
                journal_id: Some(12345),
                next_usn: Some(67890),
                live_summary: None,
                window_10m_net_bytes: 1024,
                window_10m_gross_bytes: 2048,
                window_10m_events: 12,
                window_1h_net_bytes: 4096,
                window_1h_gross_bytes: 8192,
                window_1h_events: 34,
                top_10m_dirs: vec![SurgeContributor {
                    frn: 5,
                    path: r"C:\Temp".to_string(),
                    delta_bytes: 1024,
                }],
                top_1h_dirs: vec![],
                last_event_at_ms: Some(1_700_000_000_000),
                error_detail: None,
            }],
            alerts: vec![UsnSurgeAlert {
                alert_id: "alert-1".to_string(),
                volume: "C:".to_string(),
                window_kind: SurgeWindowKind::TenMinutes,
                detected_at_ms: 1_700_000_000_000,
                net_delta_bytes: 3_000_000_000,
                threshold_bytes: DEFAULT_SURGE_10M_THRESHOLD_BYTES,
                volume_free_bytes: 50_000_000_000,
                top_contributors: vec![],
                acknowledged: false,
            }],
            service_memory_working_set_bytes: 18 * 1024 * 1024,
            service_uptime_ms: 42_000,
            collected_at_ms: 1_700_000_000_123,
        };

        let resp_env = IpcResponseEnvelope {
            protocol_version: IPC_PROTOCOL_VERSION,
            request_id: 42,
            result: Ok(IpcResponse::UsnTelemetry(snap.clone())),
            has_binary_attachment: false,
        };
        let mut wire = Vec::new();
        write_json_frame(&mut wire, &resp_env).unwrap();
        let decoded: IpcResponseEnvelope = read_json_frame(&mut Cursor::new(&wire)).unwrap();
        assert_eq!(decoded, resp_env);

        let cmd = IpcCommand::ConfigureServiceWatch(ConfigureServiceWatchRequest {
            watched_volumes: vec!["C:".to_string()],
            surge_rules: cfg,
            enable_usn_journal_if_inactive: false,
        });
        let req_env = IpcRequestEnvelope {
            protocol_version: IPC_PROTOCOL_VERSION,
            request_id: 43,
            user_context: sample_user_context(),
            command: cmd,
        };
        let json = serde_json::to_string(&req_env).unwrap();
        let back: IpcRequestEnvelope = serde_json::from_str(&json).unwrap();
        assert_eq!(back, req_env);
    }

    #[test]
    fn e44c_pong_capabilities_backward_compat_and_capability_probe() {
        // Legacy v1.5.0 PongInfo JSON has no `capabilities` field; must deserialize as empty.
        let legacy_json = r#"{
            "helper_pid": 4321,
            "helper_version": "1.5.0",
            "is_elevated": true,
            "uptime_ms": 100,
            "idle_timeout_ms": 300000,
            "remaining_idle_ms": 299900
        }"#;
        let legacy: PongInfo = serde_json::from_str(legacy_json).unwrap();
        assert!(legacy.capabilities.is_empty());
        assert!(!legacy.has_capability(CAP_WOF_COMPACT_PRIVILEGED_V1));

        // Modern PongInfo advertises capability tokens and roundtrips cleanly.
        let mut modern = legacy.clone();
        modern
            .capabilities
            .push(CAP_WOF_COMPACT_PRIVILEGED_V1.to_string());
        let modern_json = serde_json::to_string(&modern).unwrap();
        assert!(modern_json.contains(CAP_WOF_COMPACT_PRIVILEGED_V1));
        let back: PongInfo = serde_json::from_str(&modern_json).unwrap();
        assert!(back.has_capability(CAP_WOF_COMPACT_PRIVILEGED_V1));

        struct MockPongBackend(PongInfo);
        impl PrivilegedBackend for MockPongBackend {
            fn backend_kind(&self) -> BackendKind {
                BackendKind::OnDemandHelper
            }
            fn status(&self) -> HelperStatus {
                HelperStatus::stopped(BackendKind::OnDemandHelper, 300_000)
            }
            fn ping(&self, _user_ctx: &UserContext) -> Result<PongInfo, IpcError> {
                Ok(self.0.clone())
            }
            fn scan_volume(
                &self,
                _user_ctx: &UserContext,
                _req: &ScanVolumeIpcRequest,
            ) -> Result<ScanVolumeIpcOutput, IpcError> {
                Err(IpcError::new(IpcErrorCode::UnsupportedCommand, "unused"))
            }
            fn collect_software_inventory(
                &self,
                _user_ctx: &UserContext,
            ) -> Result<InstalledSoftwareInventoryPayload, IpcError> {
                Err(IpcError::new(IpcErrorCode::UnsupportedCommand, "unused"))
            }
            fn shutdown(&self) -> Result<(), IpcError> {
                Ok(())
            }
        }

        let ctx = sample_user_context();
        let legacy_backend = MockPongBackend(legacy);
        let err = require_backend_capability(&legacy_backend, &ctx, CAP_WOF_COMPACT_PRIVILEGED_V1)
            .unwrap_err();
        assert_eq!(err.code, IpcErrorCode::UnsupportedCommand);
        assert!(err.message.contains(CAP_WOF_COMPACT_PRIVILEGED_V1));

        let modern_backend = MockPongBackend(modern);
        let ok = require_backend_capability(&modern_backend, &ctx, CAP_WOF_COMPACT_PRIVILEGED_V1)
            .unwrap();
        assert_eq!(ok.helper_pid, 4321);
    }

    #[test]
    fn e44c_oversized_json_control_frame_is_rejected_on_write_and_read() {
        // 1. Reader rejects header advertising `MAX_JSON_CONTROL_FRAME_BYTES + 1` before allocating.
        let oversized_len = (MAX_JSON_CONTROL_FRAME_BYTES as u32) + 1;
        let mut header = [0u8; FRAME_HEADER_BYTES];
        header[0..4].copy_from_slice(&oversized_len.to_le_bytes());
        header[4] = FRAME_TYPE_JSON_CONTROL;
        let read_err =
            read_json_frame::<_, IpcRequestEnvelope>(&mut Cursor::new(&header)).unwrap_err();
        assert_eq!(read_err.code, IpcErrorCode::InvalidRequest);
        assert!(read_err.message.contains("exceeds limit"));

        // 2. Writer rejects serialized control frame exceeding 16 MiB.
        let huge_payload = "x".repeat(MAX_JSON_CONTROL_FRAME_BYTES + 64);
        let req = IpcRequestEnvelope {
            protocol_version: IPC_PROTOCOL_VERSION,
            request_id: 99,
            user_context: sample_user_context(),
            command: IpcCommand::ExecuteCommandTemplate {
                template_json: huge_payload,
                dry_run: true,
                stream_progress: false,
            },
        };
        let mut wire = Vec::new();
        let write_err = write_json_frame(&mut wire, &req).unwrap_err();
        assert_eq!(write_err.code, IpcErrorCode::InvalidRequest);
        assert!(write_err.message.contains("16 MiB"));
        assert!(wire.is_empty(), "oversized frame must not write any bytes");
    }

    #[test]
    fn e51b_execute_junction_action_wire_roundtrip_and_capability_gate() {
        let req = IpcRequestEnvelope {
            protocol_version: IPC_PROTOCOL_VERSION,
            request_id: 51,
            user_context: sample_user_context(),
            command: IpcCommand::ExecuteJunctionAction {
                action_json: r#"{"op":"plan_migrate","source_path":"C:\\Program Files\\Demo","target_path":"D:\\Moved\\Demo"}"#.to_string(),
                dry_run: true,
                stream_progress: false,
            },
        };
        let mut wire = Vec::new();
        write_json_frame(&mut wire, &req).unwrap();
        let decoded: IpcRequestEnvelope = read_json_frame(&mut Cursor::new(&wire)).unwrap();
        assert_eq!(decoded, req);

        // Default flags deserialize cleanly when omitted.
        let minimal_cmd_json =
            r#"{"type":"execute_junction_action","payload":{"action_json":"{}"}}"#;
        let minimal_cmd: IpcCommand = serde_json::from_str(minimal_cmd_json).unwrap();
        assert_eq!(
            minimal_cmd,
            IpcCommand::ExecuteJunctionAction {
                action_json: "{}".to_string(),
                dry_run: false,
                stream_progress: false,
            }
        );

        let resp_env = IpcResponseEnvelope {
            protocol_version: IPC_PROTOCOL_VERSION,
            request_id: 51,
            result: Ok(IpcResponse::JunctionActionJson {
                json: r#"{"kind":"plan_migrate","data":{}}"#.to_string(),
            }),
            has_binary_attachment: false,
        };
        let mut resp_wire = Vec::new();
        write_json_frame(&mut resp_wire, &resp_env).unwrap();
        let decoded_resp: IpcResponseEnvelope =
            read_json_frame(&mut Cursor::new(&resp_wire)).unwrap();
        assert_eq!(decoded_resp, resp_env);

        // Verify CAP_JUNCTION_PRIVILEGED_V1 constant & capability check.
        assert_eq!(CAP_JUNCTION_PRIVILEGED_V1, "junction_privileged_v1");
        let pong = PongInfo {
            helper_pid: 8888,
            helper_version: "1.6.0".to_string(),
            is_elevated: true,
            uptime_ms: 10,
            idle_timeout_ms: 300_000,
            remaining_idle_ms: 299_990,
            capabilities: vec![CAP_WOF_COMPACT_PRIVILEGED_V1.to_string()],
        };
        assert!(!pong.has_capability(CAP_JUNCTION_PRIVILEGED_V1));
        let mut v17_pong = pong;
        v17_pong
            .capabilities
            .push(CAP_JUNCTION_PRIVILEGED_V1.to_string());
        assert!(v17_pong.has_capability(CAP_JUNCTION_PRIVILEGED_V1));
    }
}
