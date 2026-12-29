use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::attributes::{
    parse_file_name, parse_raw_attributes, parse_reparse_tag, parse_standard_information,
    read_u16_le, read_u32_le, read_u64_le, AttributeBody, FileNameAttr, FileReference,
    StandardInformationAttr, ATTR_DATA, ATTR_FILE_NAME, ATTR_FLAG_COMPRESSED, ATTR_FLAG_SPARSE,
    ATTR_REPARSE_POINT, ATTR_STANDARD_INFORMATION,
};
use crate::data_runs::{non_sparse_cluster_count, parse_data_runs};
use crate::error::MftError;
use crate::fixup::{BAAD_RECORD_MAGIC, FILE_RECORD_MAGIC};

/// FILE record header flag: slot is currently in use.
pub const FILE_RECORD_FLAG_IN_USE: u16 = 0x0001;

/// FILE record header flag: entry represents a directory.
pub const FILE_RECORD_FLAG_IS_DIRECTORY: u16 = 0x0002;

/// Well-known NTFS system File Record Numbers (FRNs).
pub const FRN_MFT: u64 = 0;
pub const FRN_ROOT_DIR: u64 = 5;
pub const FRN_BADCLUS: u64 = 8;
pub const FRN_EXTEND: u64 = 11;
pub const FIRST_USER_FRN: u64 = 16;

/// Parsed 42/48-byte NTFS FILE record header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRecordHeader {
    pub usa_offset: u16,
    pub usa_count: u16,
    pub lsn: u64,
    pub sequence_number: u16,
    pub hard_link_count: u16,
    pub first_attr_offset: u16,
    pub flags: u16,
    pub used_size: u32,
    pub allocated_size: u32,
    /// `None` for base records (`base_file_record == 0`), or `Some(base_ref)` for extension records.
    ///
    /// Note: extension records of `$MFT` (FRN 0) have `frn == 0` and `sequence != 0`, so checking
    /// raw 64-bit non-zero preserves them as `Some(...)`.
    pub base_file_record: Option<FileReference>,
    pub next_attr_id: u16,
    /// NTFS 3.1+ 32-bit record number at offset `0x2C`, when `first_attr_offset >= 0x30`.
    pub record_number: Option<u32>,
}

impl FileRecordHeader {
    /// Parses a FILE record header from a fixup-applied (or raw) FILE record buffer.
    pub fn parse(record: &[u8]) -> Result<Self, MftError> {
        if record.len() < 42 {
            return Err(MftError::BufferTooShort {
                context: "FILE record header",
                expected: 42,
                actual: record.len(),
            });
        }

        let magic = [record[0], record[1], record[2], record[3]];
        if magic == BAAD_RECORD_MAGIC {
            return Err(MftError::BadRecordSignature);
        }
        if magic != FILE_RECORD_MAGIC {
            return Err(MftError::InvalidRecordSignature { actual: magic });
        }

        let usa_offset = read_u16_le(record, 0x04);
        let usa_count = read_u16_le(record, 0x06);
        let lsn = read_u64_le(record, 0x08);
        let sequence_number = read_u16_le(record, 0x10);
        let hard_link_count = read_u16_le(record, 0x12);
        let first_attr_offset = read_u16_le(record, 0x14);
        let flags = read_u16_le(record, 0x16);
        let used_size = read_u32_le(record, 0x18);
        let allocated_size = read_u32_le(record, 0x1C);
        let base_raw = read_u64_le(record, 0x20);
        let next_attr_id = read_u16_le(record, 0x28);

        let first_attr = usize::from(first_attr_offset);
        let used = usize::try_from(used_size).map_err(|_| MftError::InvalidRecordHeader {
            reason: "used_size overflows usize",
        })?;
        if first_attr < 42 || first_attr > record.len() {
            return Err(MftError::InvalidRecordHeader {
                reason: "first_attr_offset is out of bounds",
            });
        }
        if used < first_attr || used > record.len() {
            return Err(MftError::InvalidRecordHeader {
                reason: "used_size is smaller than first_attr_offset or exceeds record length",
            });
        }

        let record_number = if first_attr >= 0x30 && record.len() >= 0x30 {
            Some(read_u32_le(record, 0x2C))
        } else {
            None
        };

        let base_file_record = if base_raw == 0 {
            None
        } else {
            Some(FileReference::from_raw(base_raw))
        };

        Ok(Self {
            usa_offset,
            usa_count,
            lsn,
            sequence_number,
            hard_link_count,
            first_attr_offset,
            flags,
            used_size,
            allocated_size,
            base_file_record,
            next_attr_id,
            record_number,
        })
    }

    #[inline]
    pub const fn is_in_use(&self) -> bool {
        (self.flags & FILE_RECORD_FLAG_IN_USE) != 0
    }

    #[inline]
    pub const fn is_directory(&self) -> bool {
        (self.flags & FILE_RECORD_FLAG_IS_DIRECTORY) != 0
    }

    #[inline]
    pub const fn is_extension(&self) -> bool {
        self.base_file_record.is_some()
    }
}

/// One raw `$DATA (0x80)` attribute extent extracted from a base or extension record
/// prior to multi-extent stream merging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawDataExtent {
    pub name: String,
    pub is_resident: bool,
    pub flags: u16,
    pub compression_unit: u16,
    pub lowest_vcn: u64,
    pub highest_vcn: u64,
    pub header_allocated_size: u64,
    pub header_data_size: u64,
    pub header_compressed_size: Option<u64>,
    /// Populated when physical bytes must be derived from non-sparse Data Runs (e.g., compressed
    /// or sparse streams lacking a header `CompressedSize` field, or `$BadClus:$Bad`).
    pub non_sparse_clusters: Option<u64>,
}

/// Parsed attributes from a single FILE record (base or extension) before extension merging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRawRecord {
    pub frn: u64,
    pub header: FileRecordHeader,
    pub standard_info: Option<StandardInformationAttr>,
    pub names: Vec<FileNameAttr>,
    pub data_extents: Vec<RawDataExtent>,
    pub reparse_tag: Option<u32>,
}

/// Parses a single fixup-applied FILE record into a [`ParsedRawRecord`].
///
/// The caller must apply [`crate::fixup::apply_usa_fixup`] before calling this function.
pub fn parse_fixup_applied_record(frn: u64, record: &[u8]) -> Result<ParsedRawRecord, MftError> {
    let header = FileRecordHeader::parse(record)?;
    let raw_attrs = parse_raw_attributes(
        record,
        usize::from(header.first_attr_offset),
        header.used_size as usize,
    )?;

    let target_frn = header.base_file_record.map_or(frn, FileReference::frn);
    let mut standard_info = None;
    let mut names = Vec::new();
    let mut data_extents = Vec::new();
    let mut reparse_tag = None;

    for attr in raw_attrs {
        match attr.attr_type {
            ATTR_STANDARD_INFORMATION => {
                if let AttributeBody::Resident { value } = attr.body {
                    standard_info = Some(parse_standard_information(value)?);
                }
            }
            ATTR_FILE_NAME => {
                if let AttributeBody::Resident { value } = attr.body {
                    names.push(parse_file_name(value)?);
                }
            }
            ATTR_DATA => match attr.body {
                AttributeBody::Resident { value } => {
                    data_extents.push(RawDataExtent {
                        name: attr.name,
                        is_resident: true,
                        flags: attr.flags,
                        compression_unit: 0,
                        lowest_vcn: 0,
                        highest_vcn: 0,
                        header_allocated_size: 0,
                        header_data_size: value.len() as u64,
                        header_compressed_size: None,
                        non_sparse_clusters: None,
                    });
                }
                AttributeBody::NonResident(nr) => {
                    let is_comp_or_sparse =
                        (attr.flags & (ATTR_FLAG_COMPRESSED | ATTR_FLAG_SPARSE)) != 0
                            || nr.compression_unit > 0;
                    let is_badclus_stream = target_frn == FRN_BADCLUS && attr.name == "$Bad";
                    let need_run_count =
                        is_badclus_stream || (is_comp_or_sparse && nr.compressed_size.is_none());

                    let non_sparse_clusters = if need_run_count {
                        let runs = parse_data_runs(nr.data_runs_raw, nr.lowest_vcn)?;
                        Some(non_sparse_cluster_count(&runs)?)
                    } else {
                        None
                    };

                    data_extents.push(RawDataExtent {
                        name: attr.name,
                        is_resident: false,
                        flags: attr.flags,
                        compression_unit: nr.compression_unit,
                        lowest_vcn: nr.lowest_vcn,
                        highest_vcn: nr.highest_vcn,
                        header_allocated_size: nr.allocated_size,
                        header_data_size: nr.data_size,
                        header_compressed_size: nr.compressed_size,
                        non_sparse_clusters,
                    });
                }
            },
            ATTR_REPARSE_POINT => {
                if let AttributeBody::Resident { value } = attr.body {
                    reparse_tag = Some(parse_reparse_tag(value)?);
                }
            }
            _ => {}
        }
    }

    Ok(ParsedRawRecord {
        frn,
        header,
        standard_info,
        names,
        data_extents,
        reparse_tag,
    })
}

/// Merged `$DATA` stream accounting for a single FRN and stream name (`""` = default unnamed stream).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataStream {
    pub name: String,
    pub is_resident: bool,
    pub is_compressed: bool,
    pub is_sparse: bool,
    pub compression_unit: u16,
    /// Actual physical on-disk bytes allocated by this stream (`0` for resident data;
    /// `CompressedSize` or non-sparse run bytes for compressed/sparse streams).
    pub allocated_size: u64,
    /// Logical data size in bytes.
    pub logical_size: u64,
}

/// Fully merged MFT record combining the base FILE record and all valid extension records
/// (`base_file_record != 0` with matching base FRN and sequence number).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MftRecord {
    pub frn: u64,
    pub sequence_number: u16,
    pub is_directory: bool,
    /// `true` for NTFS system metadata files (`FRN < 16` excluding root `FRN 5`, or children of `$Extend`).
    pub is_meta: bool,
    pub file_attributes: u32,
    pub created_time: u64,
    pub modified_time: u64,
    pub hard_link_count: u16,
    pub reparse_tag: Option<u32>,
    pub names: Vec<FileNameAttr>,
    pub streams: Vec<DataStream>,
    /// Total physical on-disk bytes across all `$DATA` streams of this FRN.
    pub allocated_size: u64,
    /// Logical file size (unnamed `$DATA` stream when present; otherwise sum of named streams
    /// except `$BadClus:$Bad`).
    pub logical_size: u64,
    pub is_compressed_or_sparse: bool,
    /// Count of extension records merged into this base FRN.
    pub merged_extension_count: u32,
}

impl MftRecord {
    /// Returns the preferred display name, favoring Win32 / Win32AndDos / Posix over DOS-only 8.3 names.
    pub fn primary_name(&self) -> Option<&FileNameAttr> {
        self.names
            .iter()
            .find(|n| !n.namespace.is_dos_only())
            .or_else(|| self.names.first())
    }

    /// Iterates over all non-DOS `$FILE_NAME` links (used for hard-link aware directory tree construction).
    pub fn non_dos_names(&self) -> impl Iterator<Item = &FileNameAttr> {
        self.names.iter().filter(|n| !n.namespace.is_dos_only())
    }
}

/// Merge statistics produced by [`MftRecordMerger::finish`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeStats {
    pub base_records: u64,
    pub merged_extension_records: u64,
    pub orphaned_extension_records: u64,
    pub sequence_mismatch_extensions: u64,
}

struct PendingExtension {
    expected_sequence: u16,
    standard_info: Option<StandardInformationAttr>,
    names: Vec<FileNameAttr>,
    data_extents: Vec<RawDataExtent>,
    reparse_tag: Option<u32>,
}

/// Order-independent accumulator that merges NTFS extension records (`BaseFileRecordSegment != 0`)
/// into their corresponding base FRN records with sequence-number verification.
#[derive(Default)]
pub struct MftRecordMerger {
    bases: HashMap<u64, ParsedRawRecord>,
    extensions: HashMap<u64, Vec<PendingExtension>>,
}

impl MftRecordMerger {
    /// Creates an empty merger with optional pre-allocated capacity for base records.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            bases: HashMap::with_capacity(capacity),
            extensions: HashMap::new(),
        }
    }

    /// Inserts a parsed FILE record (either base or extension) into the merger.
    ///
    /// Extension records may arrive either before or after their base record.
    pub fn push_record(&mut self, record: ParsedRawRecord) {
        if let Some(base_ref) = record.header.base_file_record {
            self.extensions
                .entry(base_ref.frn())
                .or_default()
                .push(PendingExtension {
                    expected_sequence: base_ref.sequence(),
                    standard_info: record.standard_info,
                    names: record.names,
                    data_extents: record.data_extents,
                    reparse_tag: record.reparse_tag,
                });
        } else {
            self.bases.insert(record.frn, record);
        }
    }

    /// Finalizes merging, drops stale/orphaned extensions, computes per-stream and per-FRN
    /// physical (`CompressedSize`-aware) and logical sizes, and returns records sorted by FRN.
    pub fn finish(mut self, bytes_per_cluster: u32) -> (Vec<MftRecord>, MergeStats) {
        let mut stats = MergeStats {
            base_records: self.bases.len() as u64,
            ..MergeStats::default()
        };

        let mut records = Vec::with_capacity(self.bases.len());

        for (frn, mut base) in self.bases {
            let mut merged_extension_count = 0u32;

            if let Some(exts) = self.extensions.remove(&frn) {
                for ext in exts {
                    if ext.expected_sequence != base.header.sequence_number {
                        stats.sequence_mismatch_extensions += 1;
                        continue;
                    }
                    if base.standard_info.is_none() {
                        base.standard_info = ext.standard_info;
                    }
                    base.names.extend(ext.names);
                    base.data_extents.extend(ext.data_extents);
                    if base.reparse_tag.is_none() {
                        base.reparse_tag = ext.reparse_tag;
                    }
                    merged_extension_count += 1;
                    stats.merged_extension_records += 1;
                }
            }

            records.push(finalize_single_record(
                base,
                merged_extension_count,
                bytes_per_cluster,
            ));
        }

        for remaining in self.extensions.values() {
            stats.orphaned_extension_records += remaining.len() as u64;
        }

        records.sort_unstable_by_key(|rec| rec.frn);
        (records, stats)
    }
}

struct StreamAcc {
    name: String,
    is_resident: bool,
    flags: u16,
    compression_unit: u16,
    has_lowest_vcn_zero: bool,
    header_allocated_size: u64,
    header_data_size: u64,
    header_compressed_size: Option<u64>,
    non_sparse_clusters_sum: u64,
    has_non_sparse_cluster_count: bool,
}

fn finalize_single_record(
    base: ParsedRawRecord,
    merged_extension_count: u32,
    bytes_per_cluster: u32,
) -> MftRecord {
    let frn = base.frn;
    let is_directory = base.header.is_directory();
    let is_meta = (frn < FIRST_USER_FRN && frn != FRN_ROOT_DIR)
        || base.names.iter().any(|n| n.parent_ref.frn() == FRN_EXTEND);

    let (file_attributes, created_time, modified_time) = match base.standard_info {
        Some(si) => (si.file_attributes, si.created_time, si.modified_time),
        None => match base.names.first() {
            Some(fn_attr) => (fn_attr.flags, fn_attr.created_time, fn_attr.modified_time),
            None => (0, 0, 0),
        },
    };

    let streams = merge_data_extents(frn, base.data_extents, bytes_per_cluster);

    let allocated_size = streams
        .iter()
        .map(|s| s.allocated_size)
        .fold(0u64, u64::saturating_add);

    let logical_size = if let Some(unnamed) = streams.iter().find(|s| s.name.is_empty()) {
        unnamed.logical_size
    } else if frn == FRN_BADCLUS {
        // `$BadClus:$Bad` reports the entire volume size as its sparse logical size;
        // do not let it masquerade as user/meta logical volume data.
        allocated_size
    } else {
        streams
            .iter()
            .map(|s| s.logical_size)
            .fold(0u64, u64::saturating_add)
    };

    let is_compressed_or_sparse = streams.iter().any(|s| s.is_compressed || s.is_sparse);

    MftRecord {
        frn,
        sequence_number: base.header.sequence_number,
        is_directory,
        is_meta,
        file_attributes,
        created_time,
        modified_time,
        hard_link_count: base.header.hard_link_count,
        reparse_tag: base.reparse_tag,
        names: base.names,
        streams,
        allocated_size,
        logical_size,
        is_compressed_or_sparse,
        merged_extension_count,
    }
}

fn merge_data_extents(
    frn: u64,
    extents: Vec<RawDataExtent>,
    bytes_per_cluster: u32,
) -> Vec<DataStream> {
    let mut accs: Vec<StreamAcc> = Vec::new();

    for ext in extents {
        let acc = match accs.iter_mut().find(|a| a.name == ext.name) {
            Some(existing) => existing,
            None => {
                accs.push(StreamAcc {
                    name: ext.name,
                    is_resident: ext.is_resident,
                    flags: ext.flags,
                    compression_unit: ext.compression_unit,
                    has_lowest_vcn_zero: false,
                    header_allocated_size: 0,
                    header_data_size: 0,
                    header_compressed_size: None,
                    non_sparse_clusters_sum: 0,
                    has_non_sparse_cluster_count: false,
                });
                accs.last_mut().expect("just pushed stream accumulator")
            }
        };

        acc.flags |= ext.flags;
        if ext.compression_unit > acc.compression_unit {
            acc.compression_unit = ext.compression_unit;
        }

        if ext.is_resident {
            acc.is_resident = true;
            acc.has_lowest_vcn_zero = true;
            acc.header_allocated_size = 0;
            acc.header_data_size = ext.header_data_size;
        } else {
            acc.is_resident = false;
            if ext.lowest_vcn == 0 {
                acc.has_lowest_vcn_zero = true;
                acc.header_allocated_size = ext.header_allocated_size;
                acc.header_data_size = ext.header_data_size;
                if ext.header_compressed_size.is_some() {
                    acc.header_compressed_size = ext.header_compressed_size;
                }
            }
            if let Some(clusters) = ext.non_sparse_clusters {
                acc.has_non_sparse_cluster_count = true;
                acc.non_sparse_clusters_sum = acc.non_sparse_clusters_sum.saturating_add(clusters);
            }
        }
    }

    let bpc = u64::from(bytes_per_cluster);
    accs.into_iter()
        .map(|acc| {
            let is_compressed = (acc.flags & ATTR_FLAG_COMPRESSED) != 0;
            let is_sparse = (acc.flags & ATTR_FLAG_SPARSE) != 0;
            let is_badclus_stream = frn == FRN_BADCLUS && acc.name == "$Bad";

            let allocated_size = if acc.is_resident {
                // Resident small files live inside the 1024-byte MFT record itself,
                // which is already accounted for by `$MFT` (FRN 0).
                0
            } else if is_badclus_stream {
                acc.non_sparse_clusters_sum.saturating_mul(bpc)
            } else if let Some(cs) = acc.header_compressed_size {
                // Authoritative NTFS CompressedSize (offset 0x40) for sparse/compressed files.
                cs
            } else if (is_compressed || is_sparse || acc.compression_unit > 0)
                && acc.has_non_sparse_cluster_count
            {
                // Fallback when a sparse/compressed stream omits the offset 0x40 field.
                acc.non_sparse_clusters_sum.saturating_mul(bpc)
            } else if acc.has_lowest_vcn_zero {
                acc.header_allocated_size
            } else {
                0
            };

            let logical_size = if acc.has_lowest_vcn_zero {
                acc.header_data_size
            } else {
                0
            };

            DataStream {
                name: acc.name,
                is_resident: acc.is_resident,
                is_compressed,
                is_sparse,
                compression_unit: acc.compression_unit,
                allocated_size,
                logical_size,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attributes::FileNameNamespace;

    fn dummy_header(
        sequence_number: u16,
        base_file_record: Option<FileReference>,
    ) -> FileRecordHeader {
        FileRecordHeader {
            usa_offset: 0x30,
            usa_count: 3,
            lsn: 1,
            sequence_number,
            hard_link_count: 1,
            first_attr_offset: 0x38,
            flags: FILE_RECORD_FLAG_IN_USE,
            used_size: 0x100,
            allocated_size: 1024,
            base_file_record,
            next_attr_id: 4,
            record_number: None,
        }
    }

    #[test]
    fn merges_extension_arriving_before_base_and_rejects_stale_sequence() {
        let mut merger = MftRecordMerger::default();

        // Extension arrives BEFORE base record (FRN 100, seq 5) with the file's entire sparse $DATA
        merger.push_record(ParsedRawRecord {
            frn: 50,
            header: dummy_header(1, Some(FileReference::from_parts(100, 5))),
            standard_info: None,
            names: vec![],
            data_extents: vec![RawDataExtent {
                name: String::new(),
                is_resident: false,
                flags: ATTR_FLAG_SPARSE,
                compression_unit: 4,
                lowest_vcn: 0,
                highest_vcn: 16_383,
                header_allocated_size: 64 * 1024 * 1024,
                header_data_size: 64 * 1024 * 1024,
                header_compressed_size: Some(12 * 1024 * 1024),
                non_sparse_clusters: None,
            }],
            reparse_tag: None,
        });

        // Stale recycled extension pointing to FRN 100 with old sequence 4 (must be ignored!)
        merger.push_record(ParsedRawRecord {
            frn: 51,
            header: dummy_header(1, Some(FileReference::from_parts(100, 4))),
            standard_info: None,
            names: vec![],
            data_extents: vec![RawDataExtent {
                name: "stale".to_string(),
                is_resident: false,
                flags: 0,
                compression_unit: 0,
                lowest_vcn: 0,
                highest_vcn: 10,
                header_allocated_size: 999_999,
                header_data_size: 999_999,
                header_compressed_size: None,
                non_sparse_clusters: None,
            }],
            reparse_tag: None,
        });

        // Base record arrives AFTER extensions
        merger.push_record(ParsedRawRecord {
            frn: 100,
            header: dummy_header(5, None),
            standard_info: None,
            names: vec![FileNameAttr {
                parent_ref: FileReference::from_parts(5, 5),
                created_time: 10,
                modified_time: 20,
                mft_modified_time: 20,
                accessed_time: 20,
                allocated_size: 0,
                real_size: 0,
                flags: 0,
                reparse_value: 0,
                namespace: FileNameNamespace::Win32,
                name: "ext4.vhdx".to_string(),
            }],
            data_extents: vec![],
            reparse_tag: None,
        });

        let (records, stats) = merger.finish(4096);
        assert_eq!(records.len(), 1);
        assert_eq!(stats.base_records, 1);
        assert_eq!(stats.merged_extension_records, 1);
        assert_eq!(stats.sequence_mismatch_extensions, 1);
        assert_eq!(stats.orphaned_extension_records, 0);

        let vhdx = &records[0];
        assert_eq!(vhdx.frn, 100);
        assert_eq!(vhdx.allocated_size, 12 * 1024 * 1024);
        assert_eq!(vhdx.logical_size, 64 * 1024 * 1024);
        assert!(vhdx.is_compressed_or_sparse);
        assert_eq!(vhdx.merged_extension_count, 1);
    }

    #[test]
    fn treats_resident_data_as_zero_allocated_and_sums_wof_streams() {
        let mut merger = MftRecordMerger::default();

        // Small resident file
        merger.push_record(ParsedRawRecord {
            frn: 40,
            header: dummy_header(1, None),
            standard_info: None,
            names: vec![],
            data_extents: vec![RawDataExtent {
                name: String::new(),
                is_resident: true,
                flags: 0,
                compression_unit: 0,
                lowest_vcn: 0,
                highest_vcn: 0,
                header_allocated_size: 0,
                header_data_size: 256,
                header_compressed_size: None,
                non_sparse_clusters: None,
            }],
            reparse_tag: None,
        });

        // WOF-compressed file: unnamed sparse $DATA (compressed_size=0, logical=100 KiB)
        // + named "WofCompressedData" (allocated=32 KiB)
        merger.push_record(ParsedRawRecord {
            frn: 41,
            header: dummy_header(1, None),
            standard_info: None,
            names: vec![],
            data_extents: vec![
                RawDataExtent {
                    name: String::new(),
                    is_resident: false,
                    flags: ATTR_FLAG_SPARSE,
                    compression_unit: 0,
                    lowest_vcn: 0,
                    highest_vcn: 24,
                    header_allocated_size: 102_400,
                    header_data_size: 102_400,
                    header_compressed_size: Some(0),
                    non_sparse_clusters: None,
                },
                RawDataExtent {
                    name: "WofCompressedData".to_string(),
                    is_resident: false,
                    flags: 0,
                    compression_unit: 0,
                    lowest_vcn: 0,
                    highest_vcn: 7,
                    header_allocated_size: 32_768,
                    header_data_size: 30_000,
                    header_compressed_size: None,
                    non_sparse_clusters: None,
                },
            ],
            reparse_tag: Some(crate::attributes::IO_REPARSE_TAG_WOF),
        });

        let (records, _) = merger.finish(4096);
        assert_eq!(records[0].allocated_size, 0);
        assert_eq!(records[0].logical_size, 256);

        assert_eq!(records[1].allocated_size, 32_768);
        assert_eq!(records[1].logical_size, 102_400);
    }
}
