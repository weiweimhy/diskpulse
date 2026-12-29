use std::fmt;
use std::path::PathBuf;

/// Core protocol validation and runtime probe errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    /// Volume identifier cannot be normalized to a Windows single-volume letter (e.g. `C:`).
    InvalidVolume { input: String },
    /// Unknown snapshot trigger string encountered when parsing persisted data.
    InvalidSnapshotTrigger { input: String },
    /// Neither the portable `exe\data` directory nor `%LOCALAPPDATA%\DiskPulse` is writable.
    DataDirUnavailable {
        portable_candidate: PathBuf,
        portable_error: String,
        fallback_candidate: Option<PathBuf>,
        fallback_error: String,
    },
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidVolume { input } => {
                write!(f, "invalid Windows volume identifier: '{input}'")
            }
            Self::InvalidSnapshotTrigger { input } => {
                write!(f, "invalid snapshot trigger type: '{input}'")
            }
            Self::DataDirUnavailable {
                portable_candidate,
                portable_error,
                fallback_candidate,
                fallback_error,
            } => {
                write!(
                    f,
                    "no writable data directory available (portable '{}' failed: {}; fallback {:?} failed: {})",
                    portable_candidate.display(),
                    portable_error,
                    fallback_candidate,
                    fallback_error,
                )
            }
        }
    }
}

impl std::error::Error for ProtocolError {}
