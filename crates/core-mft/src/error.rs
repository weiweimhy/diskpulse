use std::fmt;
use std::io;

/// Errors produced while parsing NTFS boot sectors, `$MFT` records, Data Runs, or attributes.
#[derive(Debug)]
pub enum MftError {
    /// Underlying I/O error when reading raw volume bytes.
    Io(io::Error),
    /// Buffer is too small for the requested NTFS structure.
    BufferTooShort {
        context: &'static str,
        expected: usize,
        actual: usize,
    },
    /// Boot sector is not a valid NTFS volume boot record.
    InvalidBootSector { reason: &'static str },
    /// FILE record signature is neither `"FILE"` nor expected header format.
    InvalidRecordSignature { actual: [u8; 4] },
    /// FILE record carries the `"BAAD"` damaged-sector signature.
    BadRecordSignature,
    /// Update Sequence Array (USA) metadata is out of bounds or malformed.
    InvalidUsaHeader {
        usa_offset: u16,
        usa_count: u16,
        record_len: usize,
    },
    /// USA fixup verification failed: a 512-byte sector tail did not match the USN.
    UsaFixupMismatch {
        sector_index: usize,
        expected_usn: u16,
        actual_word: u16,
    },
    /// FILE record header contains out-of-bounds offsets or sizes.
    InvalidRecordHeader { reason: &'static str },
    /// Attribute header or payload is malformed or out of bounds.
    InvalidAttribute {
        attr_type: u32,
        reason: &'static str,
    },
    /// Non-resident Data Run stream is malformed or truncated.
    InvalidDataRun { reason: &'static str },
    /// `$ATTRIBUTE_LIST (0x20)` payload is malformed or truncated.
    InvalidAttributeList { reason: &'static str },
    /// Record 0 (`$MFT`) is missing its `$DATA` attribute or its extension records cannot be resolved.
    InvalidMftRecord0 { reason: &'static str },
    /// VCN or byte offset cannot be mapped to a physical volume cluster.
    UnmappedVcn { vcn: u64 },
    /// Integer overflow occurred during offset or size calculation.
    ArithmeticOverflow { context: &'static str },
    /// Invalid Windows volume identifier supplied to scanner.
    InvalidVolume { input: String },
    /// Directory arena capacity exceeded `u32::MAX` nodes.
    ArenaOverflow,
    /// `BinaryTreeV1` wire payload failed encoding or decoding validation.
    InvalidBinaryTree { reason: String },
    /// Volume scan was cooperatively cancelled via `CancelToken`.
    Cancelled,
}

impl From<io::Error> for MftError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl fmt::Display for MftError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "volume read I/O error: {err}"),
            Self::BufferTooShort {
                context,
                expected,
                actual,
            } => write!(
                f,
                "{context}: buffer too short (expected at least {expected} bytes, got {actual})"
            ),
            Self::InvalidBootSector { reason } => {
                write!(f, "invalid NTFS boot sector: {reason}")
            }
            Self::InvalidRecordSignature { actual } => {
                write!(f, "invalid FILE record signature: {actual:02X?}")
            }
            Self::BadRecordSignature => write!(f, "damaged FILE record ('BAAD' signature)"),
            Self::InvalidUsaHeader {
                usa_offset,
                usa_count,
                record_len,
            } => write!(
                f,
                "invalid USA fixup header (offset={usa_offset}, count={usa_count}, record_len={record_len})"
            ),
            Self::UsaFixupMismatch {
                sector_index,
                expected_usn,
                actual_word,
            } => write!(
                f,
                "USA fixup mismatch at 512-byte sector {sector_index}: expected USN 0x{expected_usn:04X}, found 0x{actual_word:04X}"
            ),
            Self::InvalidRecordHeader { reason } => {
                write!(f, "invalid FILE record header: {reason}")
            }
            Self::InvalidAttribute { attr_type, reason } => {
                write!(f, "invalid NTFS attribute 0x{attr_type:02X}: {reason}")
            }
            Self::InvalidDataRun { reason } => write!(f, "invalid NTFS data run: {reason}"),
            Self::InvalidAttributeList { reason } => {
                write!(f, "invalid $ATTRIBUTE_LIST (0x20): {reason}")
            }
            Self::InvalidMftRecord0 { reason } => {
                write!(f, "invalid $MFT Record 0: {reason}")
            }
            Self::UnmappedVcn { vcn } => {
                write!(f, "VCN {vcn} is not mapped by any physical data run")
            }
            Self::ArithmeticOverflow { context } => {
                write!(f, "arithmetic overflow during {context}")
            }
            Self::InvalidVolume { input } => {
                write!(f, "invalid Windows volume identifier: '{input}'")
            }
            Self::ArenaOverflow => {
                write!(f, "directory tree arena exceeded u32::MAX nodes")
            }
            Self::InvalidBinaryTree { reason } => {
                write!(f, "invalid BinaryTreeV1 payload: {reason}")
            }
            Self::Cancelled => write!(f, "volume scan cancelled"),
        }
    }
}

impl std::error::Error for MftError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}
