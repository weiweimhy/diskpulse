use serde::{Deserialize, Serialize};

use crate::error::MftError;

/// NTFS attribute type identifiers.
pub const ATTR_STANDARD_INFORMATION: u32 = 0x10;
pub const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
pub const ATTR_FILE_NAME: u32 = 0x30;
pub const ATTR_OBJECT_ID: u32 = 0x40;
pub const ATTR_SECURITY_DESCRIPTOR: u32 = 0x50;
pub const ATTR_VOLUME_NAME: u32 = 0x60;
pub const ATTR_VOLUME_INFORMATION: u32 = 0x70;
pub const ATTR_DATA: u32 = 0x80;
pub const ATTR_INDEX_ROOT: u32 = 0x90;
pub const ATTR_INDEX_ALLOCATION: u32 = 0xA0;
pub const ATTR_BITMAP: u32 = 0xB0;
pub const ATTR_REPARSE_POINT: u32 = 0xC0;
pub const ATTR_END_MARKER: u32 = 0xFFFF_FFFF;

/// NTFS attribute header flags (`offset 0x0C`).
pub const ATTR_FLAG_COMPRESSED: u16 = 0x0001;
pub const ATTR_FLAG_ENCRYPTED: u16 = 0x4000;
pub const ATTR_FLAG_SPARSE: u16 = 0x8000;

/// Selected Windows `FILE_ATTRIBUTE_*` flags carried in `$STANDARD_INFORMATION`.
pub const FILE_ATTR_SYSTEM: u32 = 0x0000_0004;
pub const FILE_ATTR_DIRECTORY: u32 = 0x0000_0010;
pub const FILE_ATTR_SPARSE_FILE: u32 = 0x0000_0200;
pub const FILE_ATTR_REPARSE_POINT: u32 = 0x0000_0400;
pub const FILE_ATTR_COMPRESSED: u32 = 0x0000_0800;
pub const FILE_ATTR_OFFLINE: u32 = 0x0000_1000;
pub const FILE_ATTR_RECALL_ON_OPEN: u32 = 0x0004_0000;
pub const FILE_ATTR_PINNED: u32 = 0x0008_0000;
pub const FILE_ATTR_UNPINNED: u32 = 0x0010_0000;
pub const FILE_ATTR_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

/// Common NTFS reparse tags useful for Junction / Symlink / WOF / Cloud placeholder detection.
pub const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
pub const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
pub const IO_REPARSE_TAG_WOF: u32 = 0x8000_0017;
pub const IO_REPARSE_TAG_APPEXECLINK: u32 = 0x8000_001B;
pub const IO_REPARSE_TAG_LX_SYMLINK: u32 = 0xA000_001D;
pub const IO_REPARSE_TAG_CLOUD: u32 = 0x9000_001A;
pub const IO_REPARSE_TAG_CLOUD_MASK: u32 = 0xFFFF_0FFF;

/// Reparse tag bit 29 (`IsReparseTagNameSurrogate`): indicates the reparse point represents
/// another named entity (e.g. NTFS Junction, Volume Mount Point, or Symbolic Link).
pub const REPARSE_TAG_NAME_SURROGATE_BIT: u32 = 0x2000_0000;

/// Returns `true` when `file_attributes` indicate a cloud/offline placeholder file
/// (OneDrive Files On-Demand, iCloud, Dropbox, etc.) whose physical on-disk footprint is `0`.
#[inline]
pub const fn is_cloud_placeholder_attributes(file_attributes: u32) -> bool {
    (file_attributes & (FILE_ATTR_RECALL_ON_DATA_ACCESS | FILE_ATTR_OFFLINE)) != 0
}

/// Returns `true` when `tag` is an NTFS name-surrogate reparse point (Junction, Volume Mount Point,
/// Symbolic Link, WSL symlink) that must NEVER be recursively traversed to prevent loops or
/// cross-volume escape.
///
/// Non-surrogate filter tags such as WOF (`0x8000_0017`) and Cloud Filter (`0x9000_xx1A`) return
/// `false` so local hydrated files inside OneDrive folders and CompactOS files remain accounted for.
#[inline]
pub const fn is_name_surrogate_reparse_tag(tag: u32) -> bool {
    (tag & REPARSE_TAG_NAME_SURROGATE_BIT) != 0
}

/// Returns `true` when `tag` belongs to the Windows Cloud Filter (`IO_REPARSE_TAG_CLOUD*`) family.
#[inline]
pub const fn is_cloud_reparse_tag(tag: u32) -> bool {
    (tag & IO_REPARSE_TAG_CLOUD_MASK) == IO_REPARSE_TAG_CLOUD
}

/// 64-bit NTFS File Reference (`48-bit FRN` + `16-bit sequence number`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FileReference {
    raw: u64,
}

impl FileReference {
    const FRN_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

    /// Constructs a [`FileReference`] from its raw on-disk 64-bit little-endian value.
    #[inline]
    pub const fn from_raw(raw: u64) -> Self {
        Self { raw }
    }

    /// Constructs a [`FileReference`] from a 48-bit FRN and 16-bit sequence number.
    #[inline]
    pub const fn from_parts(frn: u64, sequence: u16) -> Self {
        Self {
            raw: (frn & Self::FRN_MASK) | ((sequence as u64) << 48),
        }
    }

    /// Returns the raw 64-bit on-disk value.
    #[inline]
    pub const fn raw(self) -> u64 {
        self.raw
    }

    /// Returns the 48-bit MFT File Record Number (FRN).
    #[inline]
    pub const fn frn(self) -> u64 {
        self.raw & Self::FRN_MASK
    }

    /// Returns the 16-bit MFT record sequence number.
    #[inline]
    pub const fn sequence(self) -> u16 {
        (self.raw >> 48) as u16
    }

    /// Returns `true` when the raw reference is all zeros (used for base records).
    #[inline]
    pub const fn is_zero(self) -> bool {
        self.raw == 0
    }
}

/// Namespace of a `$FILE_NAME (0x30)` attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileNameNamespace {
    Posix,
    Win32,
    Dos,
    Win32AndDos,
    Unknown(u8),
}

impl FileNameNamespace {
    #[inline]
    pub const fn from_raw(value: u8) -> Self {
        match value {
            0 => Self::Posix,
            1 => Self::Win32,
            2 => Self::Dos,
            3 => Self::Win32AndDos,
            other => Self::Unknown(other),
        }
    }

    /// Returns `true` for 8.3 DOS short-name aliases that should not supersede long names.
    #[inline]
    pub const fn is_dos_only(self) -> bool {
        matches!(self, Self::Dos)
    }
}

/// Parsed `$STANDARD_INFORMATION (0x10)` attribute payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandardInformationAttr {
    pub created_time: u64,
    pub modified_time: u64,
    pub mft_modified_time: u64,
    pub accessed_time: u64,
    pub file_attributes: u32,
}

/// A single entry inside `$ATTRIBUTE_LIST (0x20)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributeListEntry {
    pub attr_type: u32,
    pub name: String,
    pub lowest_vcn: u64,
    pub file_reference: FileReference,
    pub attribute_id: u16,
}

/// Parsed `$FILE_NAME (0x30)` attribute payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileNameAttr {
    pub parent_ref: FileReference,
    pub created_time: u64,
    pub modified_time: u64,
    pub mft_modified_time: u64,
    pub accessed_time: u64,
    pub allocated_size: u64,
    pub real_size: u64,
    pub flags: u32,
    pub reparse_value: u32,
    pub namespace: FileNameNamespace,
    pub name: String,
}

/// Parsed non-resident attribute header metadata and raw Data Runs slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonResidentHeader<'a> {
    pub lowest_vcn: u64,
    pub highest_vcn: u64,
    pub compression_unit: u16,
    pub allocated_size: u64,
    pub data_size: u64,
    pub initialized_size: u64,
    /// Authoritative physical allocated size at offset `0x40` for compressed/sparse streams
    /// (`lowest_vcn == 0`), when present in the attribute header.
    pub compressed_size: Option<u64>,
    pub data_runs_raw: &'a [u8],
}

/// Body of a raw attribute within a FILE record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttributeBody<'a> {
    Resident { value: &'a [u8] },
    NonResident(NonResidentHeader<'a>),
}

/// Decoded header and borrowed body of one NTFS attribute inside a FILE record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawAttribute<'a> {
    pub attr_type: u32,
    pub attr_length: u32,
    pub flags: u16,
    pub attribute_id: u16,
    pub name: String,
    pub body: AttributeBody<'a>,
}

impl RawAttribute<'_> {
    /// Returns `true` if the attribute carries the compressed or sparse flag or has a non-zero
    /// compression unit.
    #[inline]
    pub fn is_compressed_or_sparse(&self) -> bool {
        let flag_hit = (self.flags & (ATTR_FLAG_COMPRESSED | ATTR_FLAG_SPARSE)) != 0;
        let cu_hit = match self.body {
            AttributeBody::NonResident(nr) => nr.compression_unit > 0,
            AttributeBody::Resident { .. } => false,
        };
        flag_hit || cu_hit
    }
}

/// Iterates over all attributes in a fixup-applied FILE record starting at `first_attr_offset`
/// up to `used_size` (or the `0xFFFF_FFFF` end marker).
pub fn parse_raw_attributes(
    record: &[u8],
    first_attr_offset: usize,
    used_size: usize,
) -> Result<Vec<RawAttribute<'_>>, MftError> {
    let limit = used_size.min(record.len());
    if first_attr_offset > limit {
        return Err(MftError::InvalidRecordHeader {
            reason: "first_attr_offset exceeds used_size",
        });
    }

    let mut attrs = Vec::new();
    let mut offset = first_attr_offset;

    while offset + 4 <= limit {
        let attr_type = read_u32_le(record, offset);
        if attr_type == ATTR_END_MARKER {
            break;
        }
        if offset + 16 > limit {
            return Err(MftError::InvalidAttribute {
                attr_type,
                reason: "truncated common attribute header",
            });
        }

        let attr_length = read_u32_le(record, offset + 4);
        let attr_len = usize::try_from(attr_length).map_err(|_| MftError::InvalidAttribute {
            attr_type,
            reason: "attribute length overflows usize",
        })?;
        if attr_len < 16 || offset + attr_len > limit {
            return Err(MftError::InvalidAttribute {
                attr_type,
                reason: "attribute length is zero, too small, or exceeds record used_size",
            });
        }

        let slice = &record[offset..offset + attr_len];
        let non_resident = slice[8] != 0;
        let name_length = usize::from(slice[9]);
        let name_offset = usize::from(read_u16_le(slice, 10));
        let flags = read_u16_le(slice, 12);
        let attribute_id = read_u16_le(slice, 14);

        let name = if name_length == 0 {
            String::new()
        } else {
            let name_byte_len = name_length * 2;
            if name_offset < 16 || name_offset + name_byte_len > attr_len {
                return Err(MftError::InvalidAttribute {
                    attr_type,
                    reason: "attribute name slice is out of bounds",
                });
            }
            decode_utf16le_lossy(&slice[name_offset..name_offset + name_byte_len])
        };

        let body = if !non_resident {
            if attr_len < 24 {
                return Err(MftError::InvalidAttribute {
                    attr_type,
                    reason: "resident attribute header shorter than 24 bytes",
                });
            }
            let value_length = usize::try_from(read_u32_le(slice, 16)).map_err(|_| {
                MftError::InvalidAttribute {
                    attr_type,
                    reason: "resident value length overflows usize",
                }
            })?;
            let value_offset = usize::from(read_u16_le(slice, 20));
            if value_offset < 24 || value_offset.saturating_add(value_length) > attr_len {
                return Err(MftError::InvalidAttribute {
                    attr_type,
                    reason: "resident attribute value slice is out of bounds",
                });
            }
            AttributeBody::Resident {
                value: &slice[value_offset..value_offset + value_length],
            }
        } else {
            if attr_len < 64 {
                return Err(MftError::InvalidAttribute {
                    attr_type,
                    reason: "non-resident attribute header shorter than 64 bytes",
                });
            }
            let lowest_vcn = read_u64_le(slice, 0x10);
            let highest_vcn = read_u64_le(slice, 0x18);
            let data_runs_offset = usize::from(read_u16_le(slice, 0x20));
            let compression_unit = read_u16_le(slice, 0x22);
            let allocated_size = read_u64_le(slice, 0x28);
            let data_size = read_u64_le(slice, 0x30);
            let initialized_size = read_u64_le(slice, 0x38);

            if data_runs_offset < 0x40 || data_runs_offset > attr_len {
                return Err(MftError::InvalidAttribute {
                    attr_type,
                    reason: "non-resident data_runs_offset is out of bounds",
                });
            }

            // NTFS places `CompressedSize` at offset 0x40..0x48 on the first extent (`lowest_vcn == 0`)
            // of compressed/sparse attributes, before any attribute name or data runs.
            let is_comp_or_sparse =
                (flags & (ATTR_FLAG_COMPRESSED | ATTR_FLAG_SPARSE)) != 0 || compression_unit > 0;
            let name_allows_compressed_field = name_length == 0 || name_offset >= 0x48;
            let compressed_size = if lowest_vcn == 0
                && is_comp_or_sparse
                && data_runs_offset >= 0x48
                && name_allows_compressed_field
                && attr_len >= 0x48
            {
                Some(read_u64_le(slice, 0x40))
            } else {
                None
            };

            AttributeBody::NonResident(NonResidentHeader {
                lowest_vcn,
                highest_vcn,
                compression_unit,
                allocated_size,
                data_size,
                initialized_size,
                compressed_size,
                data_runs_raw: &slice[data_runs_offset..],
            })
        };

        attrs.push(RawAttribute {
            attr_type,
            attr_length,
            flags,
            attribute_id,
            name,
            body,
        });

        offset += attr_len;
    }

    Ok(attrs)
}

/// Parses a `$STANDARD_INFORMATION (0x10)` attribute payload.
pub fn parse_standard_information(bytes: &[u8]) -> Result<StandardInformationAttr, MftError> {
    if bytes.len() < 48 {
        return Err(MftError::InvalidAttribute {
            attr_type: ATTR_STANDARD_INFORMATION,
            reason: "$STANDARD_INFORMATION shorter than 48 bytes",
        });
    }

    Ok(StandardInformationAttr {
        created_time: read_u64_le(bytes, 0x00),
        modified_time: read_u64_le(bytes, 0x08),
        mft_modified_time: read_u64_le(bytes, 0x10),
        accessed_time: read_u64_le(bytes, 0x18),
        file_attributes: read_u32_le(bytes, 0x20),
    })
}

/// Parses a `$FILE_NAME (0x30)` attribute payload.
pub fn parse_file_name(bytes: &[u8]) -> Result<FileNameAttr, MftError> {
    if bytes.len() < 66 {
        return Err(MftError::InvalidAttribute {
            attr_type: ATTR_FILE_NAME,
            reason: "$FILE_NAME shorter than 66 bytes",
        });
    }

    let name_len = usize::from(bytes[0x40]);
    let namespace = FileNameNamespace::from_raw(bytes[0x41]);
    let name_byte_len = name_len * 2;
    if 0x42 + name_byte_len > bytes.len() {
        return Err(MftError::InvalidAttribute {
            attr_type: ATTR_FILE_NAME,
            reason: "$FILE_NAME UTF-16 name exceeds attribute payload",
        });
    }

    let name = decode_utf16le_lossy(&bytes[0x42..0x42 + name_byte_len]);

    Ok(FileNameAttr {
        parent_ref: FileReference::from_raw(read_u64_le(bytes, 0x00)),
        created_time: read_u64_le(bytes, 0x08),
        modified_time: read_u64_le(bytes, 0x10),
        mft_modified_time: read_u64_le(bytes, 0x18),
        accessed_time: read_u64_le(bytes, 0x20),
        allocated_size: read_u64_le(bytes, 0x28),
        real_size: read_u64_le(bytes, 0x30),
        flags: read_u32_le(bytes, 0x38),
        reparse_value: read_u32_le(bytes, 0x3C),
        namespace,
        name,
    })
}

/// Parses a `$ATTRIBUTE_LIST (0x20)` payload (from either resident value bytes or assembled
/// non-resident clusters).
pub fn parse_attribute_list(bytes: &[u8]) -> Result<Vec<AttributeListEntry>, MftError> {
    let mut entries = Vec::new();
    let mut offset = 0usize;

    while offset < bytes.len() {
        if offset + 26 > bytes.len() {
            return Err(MftError::InvalidAttributeList {
                reason: "truncated attribute list entry header",
            });
        }

        let attr_type = read_u32_le(bytes, offset);
        let record_length = usize::from(read_u16_le(bytes, offset + 4));
        if record_length < 26 || offset + record_length > bytes.len() {
            return Err(MftError::InvalidAttributeList {
                reason: "attribute list entry length is invalid or out of bounds",
            });
        }

        let name_length = usize::from(bytes[offset + 6]);
        let name_offset = usize::from(bytes[offset + 7]);
        let lowest_vcn = read_u64_le(bytes, offset + 8);
        let file_reference = FileReference::from_raw(read_u64_le(bytes, offset + 16));
        let attribute_id = read_u16_le(bytes, offset + 24);

        let name = if name_length == 0 {
            String::new()
        } else {
            let name_byte_len = name_length * 2;
            if name_offset < 26 || name_offset + name_byte_len > record_length {
                return Err(MftError::InvalidAttributeList {
                    reason: "attribute list entry name slice is out of bounds",
                });
            }
            decode_utf16le_lossy(&bytes[offset + name_offset..offset + name_offset + name_byte_len])
        };

        entries.push(AttributeListEntry {
            attr_type,
            name,
            lowest_vcn,
            file_reference,
            attribute_id,
        });

        offset += record_length;
    }

    Ok(entries)
}

/// Parses the 32-bit reparse tag from a resident `$REPARSE_POINT (0xC0)` payload.
pub fn parse_reparse_tag(bytes: &[u8]) -> Result<u32, MftError> {
    if bytes.len() < 4 {
        return Err(MftError::InvalidAttribute {
            attr_type: ATTR_REPARSE_POINT,
            reason: "$REPARSE_POINT payload shorter than 4 bytes",
        });
    }
    Ok(read_u32_le(bytes, 0))
}

/// Decodes a UTF-16LE byte slice directly into a `String`, replacing unpaired surrogates
/// with U+FFFD without allocating an intermediate `Vec<u16>`.
pub fn decode_utf16le_lossy(bytes: &[u8]) -> String {
    let iter = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&chunk| u16::from_le_bytes(chunk));
    let mut out = String::with_capacity(bytes.len() / 2);
    for ch in char::decode_utf16(iter) {
        out.push(ch.unwrap_or(char::REPLACEMENT_CHARACTER));
    }
    out
}

#[inline]
pub(crate) fn read_u16_le(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

#[inline]
pub(crate) fn read_u32_le(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

#[inline]
pub(crate) fn read_u64_le(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_attribute_list_entries_with_and_without_names() {
        let mut buf = Vec::new();
        // Entry 1: unnamed $DATA (0x80) at lowest_vcn = 0, FRN = 0, seq = 1 (32-byte aligned entry)
        let mut e1 = vec![0u8; 32];
        e1[0..4].copy_from_slice(&ATTR_DATA.to_le_bytes());
        e1[4..6].copy_from_slice(&32u16.to_le_bytes());
        e1[6] = 0; // name_length
        e1[7] = 26; // name_offset
        e1[8..16].copy_from_slice(&0u64.to_le_bytes());
        e1[16..24].copy_from_slice(&FileReference::from_parts(0, 1).raw().to_le_bytes());
        e1[24..26].copy_from_slice(&3u16.to_le_bytes());
        buf.extend_from_slice(&e1);

        // Entry 2: named $DATA "$J" at lowest_vcn = 128, FRN = 42, seq = 7
        let name_utf16: Vec<u8> = "$J".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut e2 = vec![0u8; 32];
        e2[0..4].copy_from_slice(&ATTR_DATA.to_le_bytes());
        e2[4..6].copy_from_slice(&32u16.to_le_bytes());
        e2[6] = 2; // 2 UTF-16 code units
        e2[7] = 26;
        e2[8..16].copy_from_slice(&128u64.to_le_bytes());
        e2[16..24].copy_from_slice(&FileReference::from_parts(42, 7).raw().to_le_bytes());
        e2[24..26].copy_from_slice(&5u16.to_le_bytes());
        e2[26..26 + name_utf16.len()].copy_from_slice(&name_utf16);
        buf.extend_from_slice(&e2);

        let entries = parse_attribute_list(&buf).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].attr_type, ATTR_DATA);
        assert_eq!(entries[0].name, "");
        assert_eq!(entries[0].lowest_vcn, 0);
        assert_eq!(entries[0].file_reference.frn(), 0);
        assert_eq!(entries[0].file_reference.sequence(), 1);

        assert_eq!(entries[1].name, "$J");
        assert_eq!(entries[1].lowest_vcn, 128);
        assert_eq!(entries[1].file_reference.frn(), 42);
        assert_eq!(entries[1].file_reference.sequence(), 7);
    }

    #[test]
    fn parses_non_resident_compressed_size_only_when_header_layout_allows() {
        // Build a minimal record buffer containing a sparse $DATA attribute with CompressedSize at 0x40.
        let mut rec = vec![0u8; 128];
        let attr_len = 80u32;
        rec[0..4].copy_from_slice(&ATTR_DATA.to_le_bytes());
        rec[4..8].copy_from_slice(&attr_len.to_le_bytes());
        rec[8] = 1; // non-resident
        rec[9] = 0; // unnamed
        rec[10..12].copy_from_slice(&0x48u16.to_le_bytes()); // name_offset
        rec[12..14].copy_from_slice(&ATTR_FLAG_SPARSE.to_le_bytes());
        rec[0x10..0x18].copy_from_slice(&0u64.to_le_bytes()); // lowest_vcn = 0
        rec[0x18..0x20].copy_from_slice(&15u64.to_le_bytes()); // highest_vcn
        rec[0x20..0x22].copy_from_slice(&0x48u16.to_le_bytes()); // data_runs_offset = 0x48
        rec[0x22..0x24].copy_from_slice(&4u16.to_le_bytes()); // compression_unit = 4
        rec[0x28..0x30].copy_from_slice(&65_536u64.to_le_bytes()); // allocated_size
        rec[0x30..0x38].copy_from_slice(&65_536u64.to_le_bytes()); // data_size
        rec[0x38..0x40].copy_from_slice(&65_536u64.to_le_bytes()); // initialized_size
        rec[0x40..0x48].copy_from_slice(&16_384u64.to_le_bytes()); // compressed_size = 16 KiB
        rec[0x48] = 0x00; // empty data run sentinel
        rec[80..84].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());

        let attrs = parse_raw_attributes(&rec, 0, 84).unwrap();
        assert_eq!(attrs.len(), 1);
        match attrs[0].body {
            AttributeBody::NonResident(nr) => {
                assert_eq!(nr.allocated_size, 65_536);
                assert_eq!(nr.data_size, 65_536);
                assert_eq!(nr.compressed_size, Some(16_384));
            }
            _ => panic!("expected non-resident attribute"),
        }
    }
}
