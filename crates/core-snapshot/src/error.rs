use std::fmt;
use std::io;

use core_protocol::ProtocolError;

/// Errors returned by [`crate::SnapshotStore`], pruning validation, and the Diff engine.
#[derive(Debug)]
pub enum SnapshotError {
    /// Underlying SQLite error from `rusqlite`.
    Sqlite(rusqlite::Error),
    /// Filesystem I/O error (e.g. creating parent directory for database file).
    Io(io::Error),
    /// Protocol-level validation error (e.g. invalid volume identifier or trigger string).
    Protocol(ProtocolError),
    /// Requested snapshot ID does not exist in `snapshots`.
    SnapshotNotFound { id: String },
    /// Attempted to insert a snapshot with an ID that already exists.
    SnapshotAlreadyExists { id: String },
    /// Refused to delete a pinned snapshot when `force_if_pinned` is `false`.
    SnapshotPinned { id: String },
    /// Attempted to diff snapshots (or live scan) belonging to different volumes.
    VolumeMismatch {
        base_volume: String,
        target_volume: String,
    },
    /// Snapshot metadata violates `ghost_bytes == total_used.saturating_sub(file_allocated)`.
    InvalidAccounting {
        id: String,
        total_used: u64,
        file_allocated: u64,
        ghost_bytes: u64,
    },
    /// A node used `path_hash == 0`, which is strictly reserved for `ROOT_PARENT_HASH`.
    InvalidNodeHash { name: String },
    /// Persisted SQLite row contained unexpected or out-of-range values.
    CorruptedData { message: String },
}

impl fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(err) => write!(f, "sqlite error: {err}"),
            Self::Io(err) => write!(f, "io error: {err}"),
            Self::Protocol(err) => write!(f, "protocol error: {err}"),
            Self::SnapshotNotFound { id } => write!(f, "snapshot not found: '{id}'"),
            Self::SnapshotAlreadyExists { id } => write!(f, "snapshot already exists: '{id}'"),
            Self::SnapshotPinned { id } => {
                write!(f, "snapshot '{id}' is pinned and cannot be deleted without force")
            }
            Self::VolumeMismatch {
                base_volume,
                target_volume,
            } => write!(
                f,
                "cannot diff snapshots across different volumes: base '{base_volume}' vs target '{target_volume}'"
            ),
            Self::InvalidAccounting {
                id,
                total_used,
                file_allocated,
                ghost_bytes,
            } => write!(
                f,
                "snapshot '{id}' violates accounting conservation: total_used={total_used}, file_allocated={file_allocated}, ghost_bytes={ghost_bytes}"
            ),
            Self::InvalidNodeHash { name } => write!(
                f,
                "snapshot node '{name}' has invalid path_hash 0 (reserved for ROOT_PARENT_HASH)"
            ),
            Self::CorruptedData { message } => write!(f, "corrupted snapshot data: {message}"),
        }
    }
}

impl std::error::Error for SnapshotError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sqlite(err) => Some(err),
            Self::Io(err) => Some(err),
            Self::Protocol(err) => Some(err),
            _ => None,
        }
    }
}

impl From<rusqlite::Error> for SnapshotError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Sqlite(value)
    }
}

impl From<io::Error> for SnapshotError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<ProtocolError> for SnapshotError {
    fn from(value: ProtocolError) -> Self {
        Self::Protocol(value)
    }
}
