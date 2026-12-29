use std::collections::{BTreeMap, HashSet};
use std::io::{self, Read, Seek, SeekFrom};

use core_protocol::CancelToken;
use serde::{Deserialize, Serialize};

use crate::attributes::{
    parse_attribute_list, parse_raw_attributes, AttributeBody, FileReference, ATTR_ATTRIBUTE_LIST,
    ATTR_DATA,
};
use crate::boot_sector::{NtfsBootSector, BOOT_SECTOR_SIZE};
use crate::data_runs::{map_vcn_to_lcn, parse_data_runs, DataRun};
use crate::error::MftError;
use crate::fixup::{apply_usa_fixup, BAAD_RECORD_MAGIC, FILE_RECORD_MAGIC};
use crate::record::{
    parse_fixup_applied_record, FileRecordHeader, MergeStats, MftRecord, MftRecordMerger, FRN_MFT,
};

/// Default chunk size (1 MiB) used when streaming contiguous `$MFT` runs.
const STREAM_CHUNK_BYTES: usize = 1024 * 1024;

/// Sanity upper bound for a non-resident `$ATTRIBUTE_LIST (0x20)` payload (16 MiB).
const MAX_ATTRIBUTE_LIST_BYTES: u64 = 16 * 1024 * 1024;

/// Synchronous random-access byte reader over an NTFS raw volume or binary image fixture.
pub trait VolumeReader {
    /// Reads exactly `buf.len()` bytes starting at byte `offset` from the beginning of the volume.
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), MftError>;
}

/// In-memory [`VolumeReader`] backed by a byte slice (ideal for binary fixture tests).
#[derive(Debug, Clone, Copy)]
pub struct SliceVolumeReader<'a> {
    data: &'a [u8],
}

impl<'a> SliceVolumeReader<'a> {
    #[inline]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.data.len()
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

impl VolumeReader for SliceVolumeReader<'_> {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), MftError> {
        let start = usize::try_from(offset).map_err(|_| {
            MftError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "volume read offset exceeds usize",
            ))
        })?;
        let end = start.checked_add(buf.len()).ok_or_else(|| {
            MftError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "volume read end overflows usize",
            ))
        })?;
        if end > self.data.len() {
            return Err(MftError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "read past end of volume slice: requested {}..{}, len={}",
                    start,
                    end,
                    self.data.len()
                ),
            )));
        }
        buf.copy_from_slice(&self.data[start..end]);
        Ok(())
    }
}

/// Generic [`VolumeReader`] adapter over any `Read + Seek` stream (e.g., `std::fs::File` or `Cursor`).
#[derive(Debug)]
pub struct SeekVolumeReader<R> {
    inner: R,
}

impl<R: Read + Seek> SeekVolumeReader<R> {
    #[inline]
    pub fn new(inner: R) -> Self {
        Self { inner }
    }

    #[inline]
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read + Seek> VolumeReader for SeekVolumeReader<R> {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), MftError> {
        self.inner.seek(SeekFrom::Start(offset))?;
        self.inner.read_exact(buf)?;
        Ok(())
    }
}

/// Resolved `$MFT` physical layout discovered from the boot sector and Record 0
/// (including any `$ATTRIBUTE_LIST (0x20)` extension records).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MftLayout {
    pub boot: NtfsBootSector,
    /// Ordered Data Runs covering the entire `$MFT` unnamed `$DATA` stream.
    pub mft_data_runs: Vec<DataRun>,
    /// Authoritative logical byte length of `$MFT` (`data_size` from `lowest_vcn == 0`).
    pub mft_data_size: u64,
    /// Total MFT record slots (`mft_data_size / mft_record_size`).
    pub total_record_slots: u64,
    /// `true` when Record 0 used `$ATTRIBUTE_LIST (0x20)` to describe fragmented `$MFT` extents.
    pub used_attribute_list: bool,
    /// Extension record FRNs resolved via Record 0's `$ATTRIBUTE_LIST (0x20)`.
    pub resolved_mft_extension_frns: Vec<u64>,
}

/// Diagnostic counters emitted by [`parse_mft_from_volume`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MftParseStats {
    pub total_record_slots: u64,
    pub sparse_record_slots: u64,
    pub unused_records: u64,
    pub baad_records: u64,
    pub invalid_magic_records: u64,
    pub usa_error_records: u64,
    pub malformed_records: u64,
    pub extension_records_seen: u64,
    pub merge: MergeStats,
}

/// Complete output of parsing an NTFS volume's `$MFT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MftParseResult {
    pub layout: MftLayout,
    /// Merged, in-use base MFT records sorted ascending by FRN.
    pub records: Vec<MftRecord>,
    pub stats: MftParseStats,
}

/// Reads the NTFS boot sector and Record 0 (`$MFT`), resolving both direct `$DATA` Data Runs
/// and fragmented `$MFT` extents overflowing through `$ATTRIBUTE_LIST (0x20)` (resident or
/// non-resident).
pub fn resolve_mft_layout<R: VolumeReader>(reader: &mut R) -> Result<MftLayout, MftError> {
    let mut boot_buf = [0u8; BOOT_SECTOR_SIZE];
    reader.read_exact_at(0, &mut boot_buf)?;
    let boot = NtfsBootSector::parse(&boot_buf)?;

    let record_size = boot.mft_record_size as usize;
    let mft_offset = boot.mft_start_offset()?;

    let mut rec0 = vec![0u8; record_size];
    reader.read_exact_at(mft_offset, &mut rec0)?;
    apply_usa_fixup(&mut rec0)?;

    let rec0_header = FileRecordHeader::parse(&rec0)?;
    if !rec0_header.is_in_use() || rec0_header.is_extension() {
        return Err(MftError::InvalidMftRecord0 {
            reason: "Record 0 is not an in-use base FILE record",
        });
    }

    let rec0_attrs = parse_raw_attributes(
        &rec0,
        usize::from(rec0_header.first_attr_offset),
        rec0_header.used_size as usize,
    )?;

    let mut extents_by_lowest_vcn: BTreeMap<u64, Vec<DataRun>> = BTreeMap::new();
    let mut mft_data_size: Option<u64> = None;
    let mut attr_list_bytes: Option<Vec<u8>> = None;

    for attr in rec0_attrs {
        match attr.attr_type {
            ATTR_DATA if attr.name.is_empty() => {
                if let AttributeBody::NonResident(nr) = attr.body {
                    let runs = parse_data_runs(nr.data_runs_raw, nr.lowest_vcn)?;
                    if nr.lowest_vcn == 0 {
                        mft_data_size = Some(nr.data_size);
                    }
                    extents_by_lowest_vcn.insert(nr.lowest_vcn, runs);
                }
            }
            ATTR_ATTRIBUTE_LIST => match attr.body {
                AttributeBody::Resident { value } => {
                    attr_list_bytes = Some(value.to_vec());
                }
                AttributeBody::NonResident(nr) => {
                    if nr.data_size > MAX_ATTRIBUTE_LIST_BYTES {
                        return Err(MftError::InvalidAttributeList {
                            reason: "non-resident $ATTRIBUTE_LIST exceeds 16 MiB sanity limit",
                        });
                    }
                    let list_runs = parse_data_runs(nr.data_runs_raw, nr.lowest_vcn)?;
                    let bytes = read_runs_to_vec(reader, &boot, &list_runs, nr.data_size)?;
                    attr_list_bytes = Some(bytes);
                }
            },
            _ => {}
        }
    }

    let mut known_runs = flatten_extents(&extents_by_lowest_vcn);
    let mut used_attribute_list = false;
    let mut resolved_mft_extension_frns = Vec::new();

    if let Some(raw_list) = attr_list_bytes {
        used_attribute_list = true;
        let entries = parse_attribute_list(&raw_list)?;

        let mut seen_ext_frns = HashSet::new();
        let mut pending: Vec<(u64, FileReference)> = Vec::new();

        for entry in entries {
            if entry.attr_type == ATTR_DATA
                && entry.name.is_empty()
                && entry.file_reference.frn() != FRN_MFT
                && seen_ext_frns.insert(entry.file_reference.frn())
            {
                pending.push((entry.lowest_vcn, entry.file_reference));
            }
        }

        // Resolve lower-VCN extension records first so chained extensions become reachable.
        pending.sort_unstable_by_key(|(lowest_vcn, _)| *lowest_vcn);

        let expected_base = FileReference::from_parts(FRN_MFT, rec0_header.sequence_number);
        let mut ext_buf = vec![0u8; record_size];

        while !pending.is_empty() {
            let mut progressed = false;
            let mut still_pending = Vec::new();

            for (lowest_vcn, ext_ref) in pending {
                match read_mft_record_from_runs(
                    reader,
                    &boot,
                    &known_runs,
                    ext_ref.frn(),
                    &mut ext_buf,
                ) {
                    Ok(()) => {
                        apply_usa_fixup(&mut ext_buf)?;
                        let ext_header = FileRecordHeader::parse(&ext_buf)?;
                        if !ext_header.is_in_use()
                            || ext_header.sequence_number != ext_ref.sequence()
                            || ext_header.base_file_record != Some(expected_base)
                        {
                            return Err(MftError::InvalidMftRecord0 {
                                reason: "$MFT extension record header or sequence mismatch",
                            });
                        }

                        let ext_attrs = parse_raw_attributes(
                            &ext_buf,
                            usize::from(ext_header.first_attr_offset),
                            ext_header.used_size as usize,
                        )?;

                        let mut found_data = false;
                        for attr in ext_attrs {
                            if attr.attr_type == ATTR_DATA && attr.name.is_empty() {
                                if let AttributeBody::NonResident(nr) = attr.body {
                                    let runs = parse_data_runs(nr.data_runs_raw, nr.lowest_vcn)?;
                                    if nr.lowest_vcn == 0 && mft_data_size.is_none() {
                                        mft_data_size = Some(nr.data_size);
                                    }
                                    extents_by_lowest_vcn.insert(nr.lowest_vcn, runs);
                                    found_data = true;
                                }
                            }
                        }

                        if !found_data {
                            return Err(MftError::InvalidMftRecord0 {
                                reason: "$MFT extension record contained no non-resident $DATA",
                            });
                        }

                        known_runs = flatten_extents(&extents_by_lowest_vcn);
                        resolved_mft_extension_frns.push(ext_ref.frn());
                        progressed = true;
                    }
                    Err(MftError::UnmappedVcn { .. }) => {
                        still_pending.push((lowest_vcn, ext_ref));
                    }
                    Err(other) => return Err(other),
                }
            }

            if !progressed && !still_pending.is_empty() {
                return Err(MftError::InvalidMftRecord0 {
                    reason: "cannot resolve $MFT extension record from known Data Runs",
                });
            }

            pending = still_pending;
        }
    }

    let mft_data_runs = flatten_extents(&extents_by_lowest_vcn);
    if mft_data_runs.is_empty() {
        return Err(MftError::InvalidMftRecord0 {
            reason: "Record 0 has no non-resident unnamed $DATA runs",
        });
    }

    let mft_data_size = mft_data_size.ok_or(MftError::InvalidMftRecord0 {
        reason: "Record 0 is missing lowest_vcn == 0 $DATA extent",
    })?;
    if mft_data_size < u64::from(boot.mft_record_size) {
        return Err(MftError::InvalidMftRecord0 {
            reason: "$MFT data_size is smaller than one FILE record",
        });
    }

    // Verify runs are ordered without overlapping VCN ranges.
    let mut prev_end = 0u64;
    for (idx, run) in mft_data_runs.iter().enumerate() {
        if idx > 0 && run.vcn_start < prev_end {
            return Err(MftError::InvalidMftRecord0 {
                reason: "overlapping VCN ranges in assembled $MFT Data Runs",
            });
        }
        prev_end = run.vcn_end().ok_or(MftError::ArithmeticOverflow {
            context: "$MFT data run vcn_end",
        })?;
    }

    let total_record_slots = mft_data_size / u64::from(boot.mft_record_size);

    Ok(MftLayout {
        boot,
        mft_data_runs,
        mft_data_size,
        total_record_slots,
        used_attribute_list,
        resolved_mft_extension_frns,
    })
}

/// Progress snapshot emitted while streaming `$MFT` records in [`parse_mft_with_layout_with_progress_and_cancel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MftReadProgress {
    pub records_done: u64,
    pub records_total: u64,
    pub bytes_done: u64,
    pub bytes_total: u64,
}

/// Parses an entire NTFS `$MFT` from a raw volume reader:
/// 1. Reads the Boot Sector and Record 0 (`$MFT`), resolving `$ATTRIBUTE_LIST (0x20)` if fragmented.
/// 2. Streams every MFT record across all assembled `$MFT` Data Runs.
/// 3. Applies USA Fixup to each record before parsing attributes.
/// 4. Merges all extension records (`BaseFileRecordSegment != 0`) into their base FRN records.
/// 5. Computes accurate physical (`CompressedSize`-aware) and logical sizes per stream and FRN.
pub fn parse_mft_from_volume<R: VolumeReader>(reader: &mut R) -> Result<MftParseResult, MftError> {
    parse_mft_from_volume_with_progress_and_cancel(reader, None, &mut |_| {})
}

/// Variant of [`parse_mft_from_volume`] supporting cooperative cancellation and chunk-level progress.
pub fn parse_mft_from_volume_with_progress_and_cancel<R: VolumeReader, F>(
    reader: &mut R,
    cancel: Option<&CancelToken>,
    on_progress: &mut F,
) -> Result<MftParseResult, MftError>
where
    F: FnMut(MftReadProgress),
{
    if cancel.is_some_and(CancelToken::is_cancelled) {
        return Err(MftError::Cancelled);
    }
    let layout = resolve_mft_layout(reader)?;
    parse_mft_with_layout_with_progress_and_cancel(reader, layout, cancel, on_progress)
}

/// Streams and parses all `$MFT` records using a previously resolved [`MftLayout`].
pub fn parse_mft_with_layout<R: VolumeReader>(
    reader: &mut R,
    layout: MftLayout,
) -> Result<MftParseResult, MftError> {
    parse_mft_with_layout_with_progress_and_cancel(reader, layout, None, &mut |_| {})
}

/// Variant of [`parse_mft_with_layout`] supporting cooperative cancellation and chunk-level progress.
pub fn parse_mft_with_layout_with_progress_and_cancel<R: VolumeReader, F>(
    reader: &mut R,
    layout: MftLayout,
    cancel: Option<&CancelToken>,
    on_progress: &mut F,
) -> Result<MftParseResult, MftError>
where
    F: FnMut(MftReadProgress),
{
    if cancel.is_some_and(CancelToken::is_cancelled) {
        return Err(MftError::Cancelled);
    }
    let record_size = layout.boot.mft_record_size as usize;
    let record_size_u64 = u64::from(layout.boot.mft_record_size);
    let bytes_per_cluster = u64::from(layout.boot.bytes_per_cluster);

    let total_valid_bytes = layout.total_record_slots * record_size_u64;
    let capacity_hint = usize::try_from(layout.total_record_slots.min(1_048_576)).unwrap_or(65_536);

    let mut merger = MftRecordMerger::with_capacity(capacity_hint);
    let mut stats = MftParseStats {
        total_record_slots: layout.total_record_slots,
        ..MftParseStats::default()
    };

    let chunk_cap = STREAM_CHUNK_BYTES
        .max(record_size)
        .next_multiple_of(record_size);
    let mut chunk_buf = vec![0u8; chunk_cap];
    let mut carry: Vec<u8> = Vec::new();
    let mut processed_mft_bytes = 0u64;
    let mut records_in_chunk = 0u64;

    on_progress(MftReadProgress {
        records_done: 0,
        records_total: layout.total_record_slots,
        bytes_done: 0,
        bytes_total: total_valid_bytes,
    });

    for run in &layout.mft_data_runs {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(MftError::Cancelled);
        }
        let run_vcn_byte_start =
            run.vcn_start
                .checked_mul(bytes_per_cluster)
                .ok_or(MftError::ArithmeticOverflow {
                    context: "mft run start byte",
                })?;

        if run_vcn_byte_start >= total_valid_bytes {
            break;
        }

        // If there is a VCN gap before this run, advance offset as sparse slots while preserving
        // exact record-boundary alignment even when `bytes_per_cluster < mft_record_size`.
        if run_vcn_byte_start > processed_mft_bytes {
            let old_slot = processed_mft_bytes / record_size_u64;
            let new_slot = run_vcn_byte_start / record_size_u64;
            stats.sparse_record_slots += new_slot.saturating_sub(old_slot);
            processed_mft_bytes = run_vcn_byte_start;
            let misaligned = (processed_mft_bytes % record_size_u64) as usize;
            carry.clear();
            if misaligned > 0 {
                carry.resize(misaligned, 0);
            }
        }

        let run_bytes_total = run.cluster_count.checked_mul(bytes_per_cluster).ok_or(
            MftError::ArithmeticOverflow {
                context: "mft run length bytes",
            },
        )?;
        let remaining_mft = total_valid_bytes.saturating_sub(processed_mft_bytes);
        let run_bytes_to_read = run_bytes_total.min(remaining_mft);
        if run_bytes_to_read == 0 {
            break;
        }

        let Some(lcn) = run.lcn else {
            // Sparse run inside `$MFT`: skip without disk I/O while keeping record alignment.
            let old_slot = processed_mft_bytes / record_size_u64;
            processed_mft_bytes += run_bytes_to_read;
            let new_slot = processed_mft_bytes / record_size_u64;
            stats.sparse_record_slots += new_slot.saturating_sub(old_slot);
            let misaligned = (processed_mft_bytes % record_size_u64) as usize;
            carry.clear();
            if misaligned > 0 {
                carry.resize(misaligned, 0);
            }
            on_progress(MftReadProgress {
                records_done: processed_mft_bytes / record_size_u64,
                records_total: layout.total_record_slots,
                bytes_done: processed_mft_bytes,
                bytes_total: total_valid_bytes,
            });
            continue;
        };

        let run_phys_start =
            lcn.checked_mul(bytes_per_cluster)
                .ok_or(MftError::ArithmeticOverflow {
                    context: "mft run physical start",
                })?;
        run_phys_start
            .checked_add(run_bytes_to_read)
            .ok_or(MftError::ArithmeticOverflow {
                context: "mft run physical end",
            })?;

        let mut run_offset = 0u64;
        while run_offset < run_bytes_to_read {
            if cancel.is_some_and(CancelToken::is_cancelled) {
                return Err(MftError::Cancelled);
            }
            let to_read =
                usize::try_from((run_bytes_to_read - run_offset).min(chunk_buf.len() as u64))
                    .expect("clamped to chunk_buf.len()");

            let slice = &mut chunk_buf[..to_read];
            let read_offset =
                run_phys_start
                    .checked_add(run_offset)
                    .ok_or(MftError::ArithmeticOverflow {
                        context: "mft run read offset",
                    })?;
            reader.read_exact_at(read_offset, slice)?;

            let mut cursor = 0usize;

            // Complete a record straddling the previous chunk/run boundary if `carry` is non-empty.
            if !carry.is_empty() {
                let needed = record_size - carry.len();
                let take = needed.min(to_read);
                carry.extend_from_slice(&slice[..take]);
                cursor += take;
                processed_mft_bytes += take as u64;

                if carry.len() == record_size {
                    let frn = (processed_mft_bytes - record_size_u64) / record_size_u64;
                    process_raw_record_slot(frn, &mut carry, &mut merger, &mut stats);
                    carry.clear();
                }
            }

            // Process full records in-place inside `slice` with zero per-record allocation.
            while cursor + record_size <= to_read {
                let frn = processed_mft_bytes / record_size_u64;
                process_raw_record_slot(
                    frn,
                    &mut slice[cursor..cursor + record_size],
                    &mut merger,
                    &mut stats,
                );
                cursor += record_size;
                processed_mft_bytes += record_size_u64;
                records_in_chunk += 1;
                if records_in_chunk.is_multiple_of(512)
                    && cancel.is_some_and(CancelToken::is_cancelled)
                {
                    return Err(MftError::Cancelled);
                }
            }

            // Save any trailing partial record bytes into `carry`.
            if cursor < to_read {
                carry.extend_from_slice(&slice[cursor..to_read]);
                processed_mft_bytes += (to_read - cursor) as u64;
            }

            run_offset += to_read as u64;
            on_progress(MftReadProgress {
                records_done: processed_mft_bytes / record_size_u64,
                records_total: layout.total_record_slots,
                bytes_done: processed_mft_bytes,
                bytes_total: total_valid_bytes,
            });
        }
    }

    if cancel.is_some_and(CancelToken::is_cancelled) {
        return Err(MftError::Cancelled);
    }

    let (records, merge_stats) = merger.finish(layout.boot.bytes_per_cluster);
    stats.merge = merge_stats;

    Ok(MftParseResult {
        layout,
        records,
        stats,
    })
}

fn process_raw_record_slot(
    frn: u64,
    record_buf: &mut [u8],
    merger: &mut MftRecordMerger,
    stats: &mut MftParseStats,
) {
    let magic = [record_buf[0], record_buf[1], record_buf[2], record_buf[3]];
    if magic == [0, 0, 0, 0] {
        stats.unused_records += 1;
        return;
    }
    if magic == BAAD_RECORD_MAGIC {
        stats.baad_records += 1;
        return;
    }
    if magic != FILE_RECORD_MAGIC {
        stats.invalid_magic_records += 1;
        return;
    }

    if apply_usa_fixup(record_buf).is_err() {
        stats.usa_error_records += 1;
        return;
    }

    match parse_fixup_applied_record(frn, record_buf) {
        Ok(parsed) => {
            if !parsed.header.is_in_use() {
                stats.unused_records += 1;
                return;
            }
            if parsed.header.is_extension() {
                stats.extension_records_seen += 1;
            }
            merger.push_record(parsed);
        }
        Err(_) => {
            stats.malformed_records += 1;
        }
    }
}

fn flatten_extents(extents_by_lowest_vcn: &BTreeMap<u64, Vec<DataRun>>) -> Vec<DataRun> {
    let mut out = Vec::new();
    for runs in extents_by_lowest_vcn.values() {
        out.extend_from_slice(runs);
    }
    out.sort_unstable_by_key(|r| r.vcn_start);
    out
}

fn read_runs_to_vec<R: VolumeReader>(
    reader: &mut R,
    boot: &NtfsBootSector,
    runs: &[DataRun],
    data_size: u64,
) -> Result<Vec<u8>, MftError> {
    let target_len = usize::try_from(data_size).map_err(|_| MftError::ArithmeticOverflow {
        context: "non-resident attribute length",
    })?;
    let mut out = vec![0u8; target_len];
    let bytes_per_cluster = u64::from(boot.bytes_per_cluster);
    let mut written = 0usize;

    for run in runs {
        if written >= target_len {
            break;
        }
        let run_bytes = run.cluster_count.checked_mul(bytes_per_cluster).ok_or(
            MftError::ArithmeticOverflow {
                context: "non-resident run bytes",
            },
        )?;
        let remaining = target_len - written;
        let to_read = usize::try_from(run_bytes.min(remaining as u64)).expect("clamped to usize");

        if let Some(lcn) = run.lcn {
            let phys_offset =
                lcn.checked_mul(bytes_per_cluster)
                    .ok_or(MftError::ArithmeticOverflow {
                        context: "non-resident run physical offset",
                    })?;
            reader.read_exact_at(phys_offset, &mut out[written..written + to_read])?;
        }
        // Sparse runs remain zero-filled in `out`.
        written += to_read;
    }

    if written < target_len {
        return Err(MftError::InvalidAttributeList {
            reason: "non-resident $ATTRIBUTE_LIST runs shorter than data_size",
        });
    }

    Ok(out)
}

fn read_mft_record_from_runs<R: VolumeReader>(
    reader: &mut R,
    boot: &NtfsBootSector,
    runs: &[DataRun],
    frn: u64,
    buf: &mut [u8],
) -> Result<(), MftError> {
    let record_size = u64::from(boot.mft_record_size);
    let bytes_per_cluster = u64::from(boot.bytes_per_cluster);
    let mut cur_byte = frn
        .checked_mul(record_size)
        .ok_or(MftError::ArithmeticOverflow {
            context: "mft record byte offset",
        })?;
    let mut dst_pos = 0usize;

    while dst_pos < buf.len() {
        let vcn = cur_byte / bytes_per_cluster;
        let offset_in_cluster = (cur_byte % bytes_per_cluster) as usize;
        let take = (buf.len() - dst_pos).min(boot.bytes_per_cluster as usize - offset_in_cluster);

        let lcn = map_vcn_to_lcn(runs, vcn)?.ok_or(MftError::InvalidMftRecord0 {
            reason: "referenced $MFT extension record falls inside a sparse run",
        })?;

        let phys_offset = lcn
            .checked_mul(bytes_per_cluster)
            .and_then(|base| base.checked_add(offset_in_cluster as u64))
            .ok_or(MftError::ArithmeticOverflow {
                context: "mft extension physical offset",
            })?;

        reader.read_exact_at(phys_offset, &mut buf[dst_pos..dst_pos + take])?;
        cur_byte += take as u64;
        dst_pos += take;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct RejectingVolumeReader;

    impl VolumeReader for RejectingVolumeReader {
        fn read_exact_at(&mut self, _offset: u64, _buf: &mut [u8]) -> Result<(), MftError> {
            panic!("overflowing physical offset must be rejected before calling read_exact_at");
        }
    }

    #[test]
    fn rejects_mft_run_physical_end_overflow_before_reading() {
        // REV-R1-003: high LCN where `lcn * bytes_per_cluster` fits in u64,
        // but `run_phys_start + run_bytes_to_read` overflows u64.
        let bytes_per_cluster = 4096u32;
        let max_lcn = u64::MAX / u64::from(bytes_per_cluster);
        let boot = NtfsBootSector {
            bytes_per_sector: 512,
            sectors_per_cluster: 8,
            bytes_per_cluster,
            total_sectors: 1_000_000,
            mft_lcn: 4,
            mft_mirror_lcn: 8,
            mft_record_size: 1024,
            index_record_size: 4096,
            volume_serial_number: 0x1234_5678,
        };
        let layout = MftLayout {
            boot,
            mft_data_runs: vec![DataRun {
                vcn_start: 0,
                cluster_count: 2,
                lcn: Some(max_lcn),
            }],
            mft_data_size: 8192,
            total_record_slots: 8,
            used_attribute_list: false,
            resolved_mft_extension_frns: Vec::new(),
        };

        let mut reader = RejectingVolumeReader;
        let err = parse_mft_with_layout(&mut reader, layout).unwrap_err();
        assert!(matches!(
            err,
            MftError::ArithmeticOverflow {
                context: "mft run physical end"
            }
        ));
    }

    #[test]
    fn parse_mft_with_layout_honors_cancel_token_before_reading() {
        let boot = NtfsBootSector {
            bytes_per_sector: 512,
            sectors_per_cluster: 8,
            bytes_per_cluster: 4096,
            total_sectors: 10_000,
            mft_lcn: 4,
            mft_mirror_lcn: 8,
            mft_record_size: 1024,
            index_record_size: 4096,
            volume_serial_number: 0x1234_5678,
        };
        let layout = MftLayout {
            boot,
            mft_data_runs: vec![DataRun {
                vcn_start: 0,
                cluster_count: 1,
                lcn: Some(4),
            }],
            mft_data_size: 4096,
            total_record_slots: 4,
            used_attribute_list: false,
            resolved_mft_extension_frns: Vec::new(),
        };
        let cancel = CancelToken::new();
        cancel.cancel();
        let mut reader = RejectingVolumeReader;
        let err = parse_mft_with_layout_with_progress_and_cancel(
            &mut reader,
            layout,
            Some(&cancel),
            &mut |_| {},
        )
        .unwrap_err();
        assert!(matches!(err, MftError::Cancelled));
    }
}
