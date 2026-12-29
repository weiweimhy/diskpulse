use std::io::Cursor;

use core_mft::{
    encode_usa_fixup, parse_mft_from_volume, resolve_mft_layout, DataRun, FileNameNamespace,
    FileReference, SeekVolumeReader, SliceVolumeReader, ATTR_ATTRIBUTE_LIST, ATTR_DATA,
    ATTR_END_MARKER, ATTR_FILE_NAME, ATTR_FLAG_COMPRESSED, ATTR_FLAG_SPARSE, ATTR_REPARSE_POINT,
    ATTR_STANDARD_INFORMATION, FILE_ATTR_OFFLINE, FILE_ATTR_RECALL_ON_DATA_ACCESS,
    FILE_ATTR_REPARSE_POINT, FILE_RECORD_FLAG_IN_USE, FILE_RECORD_FLAG_IS_DIRECTORY,
    FILE_RECORD_MAGIC, FRN_BADCLUS, FRN_EXTEND, FRN_MFT, FRN_ROOT_DIR, IO_REPARSE_TAG_MOUNT_POINT,
    IO_REPARSE_TAG_WOF, NTFS_OEM_ID,
};

/// Minimal raw NTFS binary volume builder for deterministic fixture tests.
struct NtfsVolumeBuilder {
    bytes_per_sector: u16,
    sectors_per_cluster: u8,
    bytes_per_cluster: usize,
    mft_record_size: usize,
    image: Vec<u8>,
}

impl NtfsVolumeBuilder {
    fn new(
        total_clusters: usize,
        bytes_per_sector: u16,
        sectors_per_cluster: u8,
        mft_lcn: u64,
        mft_record_size: usize,
    ) -> Self {
        let bytes_per_cluster = usize::from(bytes_per_sector) * usize::from(sectors_per_cluster);
        let mut image = vec![0u8; total_clusters * bytes_per_cluster];

        // Write valid NTFS BPB at offset 0.
        image[0x03..0x0B].copy_from_slice(NTFS_OEM_ID);
        image[0x0B..0x0D].copy_from_slice(&bytes_per_sector.to_le_bytes());
        image[0x0D] = sectors_per_cluster;
        let total_sectors = (total_clusters * usize::from(sectors_per_cluster)) as u64;
        image[0x28..0x30].copy_from_slice(&total_sectors.to_le_bytes());
        image[0x30..0x38].copy_from_slice(&mft_lcn.to_le_bytes());
        image[0x38..0x40].copy_from_slice(&(mft_lcn + 1).to_le_bytes());
        let record_shift = -(mft_record_size.trailing_zeros() as i8);
        image[0x40] = record_shift as u8;
        image[0x44] = 1; // 1 cluster per index record
        image[0x48..0x50].copy_from_slice(&0xCAFE_BABE_1234_5678u64.to_le_bytes());
        image[0x1FE] = 0x55;
        image[0x1FF] = 0xAA;

        Self {
            bytes_per_sector,
            sectors_per_cluster,
            bytes_per_cluster,
            mft_record_size,
            image,
        }
    }

    fn write_cluster(&mut self, lcn: u64, data: &[u8]) {
        let start = (lcn as usize) * self.bytes_per_cluster;
        assert!(data.len() <= self.bytes_per_cluster);
        self.image[start..start + data.len()].copy_from_slice(data);
    }

    fn write_mft_record_at_lcn(&mut self, lcn: u64, slot_in_cluster: usize, record: &[u8]) {
        assert_eq!(record.len(), self.mft_record_size);
        let start =
            (lcn as usize) * self.bytes_per_cluster + slot_in_cluster * self.mft_record_size;
        self.image[start..start + self.mft_record_size].copy_from_slice(record);
    }

    fn write_raw_at(&mut self, byte_offset: usize, data: &[u8]) {
        self.image[byte_offset..byte_offset + data.len()].copy_from_slice(data);
    }

    fn bytes(&self) -> &[u8] {
        let _ = (self.bytes_per_sector, self.sectors_per_cluster);
        &self.image
    }
}

/// Builder for a single USA-protected NTFS FILE record.
struct FileRecordBuilder {
    buf: Vec<u8>,
    cursor: usize,
    next_attr_id: u16,
}

impl FileRecordBuilder {
    fn new(
        record_size: usize,
        frn: u32,
        sequence_number: u16,
        flags: u16,
        base_file_record: Option<FileReference>,
    ) -> Self {
        let mut buf = vec![0u8; record_size];
        let usa_offset = 0x30u16;
        let usa_count = ((record_size / 512) + 1) as u16;
        let first_attr_offset = align_up(usize::from(usa_offset) + usize::from(usa_count) * 2, 8);

        buf[0..4].copy_from_slice(&FILE_RECORD_MAGIC);
        buf[0x04..0x06].copy_from_slice(&usa_offset.to_le_bytes());
        buf[0x06..0x08].copy_from_slice(&usa_count.to_le_bytes());
        buf[0x08..0x10].copy_from_slice(&1u64.to_le_bytes()); // LSN
        buf[0x10..0x12].copy_from_slice(&sequence_number.to_le_bytes());
        buf[0x12..0x14].copy_from_slice(&1u16.to_le_bytes()); // hard_link_count
        buf[0x14..0x16].copy_from_slice(&(first_attr_offset as u16).to_le_bytes());
        buf[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
        buf[0x1C..0x20].copy_from_slice(&(record_size as u32).to_le_bytes());
        let base_raw = base_file_record.map_or(0, FileReference::raw);
        buf[0x20..0x28].copy_from_slice(&base_raw.to_le_bytes());
        buf[0x2C..0x30].copy_from_slice(&frn.to_le_bytes());

        Self {
            buf,
            cursor: first_attr_offset,
            next_attr_id: 0,
        }
    }

    fn set_hard_link_count(&mut self, count: u16) -> &mut Self {
        self.buf[0x12..0x14].copy_from_slice(&count.to_le_bytes());
        self
    }

    fn add_standard_info(
        &mut self,
        file_attributes: u32,
        created: u64,
        modified: u64,
    ) -> &mut Self {
        let mut val = [0u8; 48];
        val[0x00..0x08].copy_from_slice(&created.to_le_bytes());
        val[0x08..0x10].copy_from_slice(&modified.to_le_bytes());
        val[0x10..0x18].copy_from_slice(&modified.to_le_bytes());
        val[0x18..0x20].copy_from_slice(&modified.to_le_bytes());
        val[0x20..0x24].copy_from_slice(&file_attributes.to_le_bytes());
        self.add_resident_attr(ATTR_STANDARD_INFORMATION, "", 0, &val)
    }

    fn add_file_name(
        &mut self,
        parent_ref: FileReference,
        name: &str,
        namespace: u8,
        flags: u32,
    ) -> &mut Self {
        let utf16: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut val = vec![0u8; 66 + utf16.len()];
        val[0x00..0x08].copy_from_slice(&parent_ref.raw().to_le_bytes());
        val[0x38..0x3C].copy_from_slice(&flags.to_le_bytes());
        val[0x40] = (utf16.len() / 2) as u8;
        val[0x41] = namespace;
        val[0x42..].copy_from_slice(&utf16);
        self.add_resident_attr(ATTR_FILE_NAME, "", 0, &val)
    }

    fn add_reparse_point(&mut self, tag: u32) -> &mut Self {
        let mut val = [0u8; 8];
        val[0..4].copy_from_slice(&tag.to_le_bytes());
        self.add_resident_attr(ATTR_REPARSE_POINT, "", 0, &val)
    }

    fn add_resident_attr(
        &mut self,
        attr_type: u32,
        name: &str,
        flags: u16,
        value: &[u8],
    ) -> &mut Self {
        let name_utf16: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let name_offset = 24usize;
        let value_offset = align_up(name_offset + name_utf16.len(), 8);
        let attr_len = align_up(value_offset + value.len(), 8);
        assert!(self.cursor + attr_len + 4 <= self.buf.len());

        let dst = &mut self.buf[self.cursor..self.cursor + attr_len];
        dst[0..4].copy_from_slice(&attr_type.to_le_bytes());
        dst[4..8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        dst[8] = 0; // resident
        dst[9] = (name_utf16.len() / 2) as u8;
        dst[10..12].copy_from_slice(&(name_offset as u16).to_le_bytes());
        dst[12..14].copy_from_slice(&flags.to_le_bytes());
        dst[14..16].copy_from_slice(&self.next_attr_id.to_le_bytes());
        dst[16..20].copy_from_slice(&(value.len() as u32).to_le_bytes());
        dst[20..22].copy_from_slice(&(value_offset as u16).to_le_bytes());
        dst[name_offset..name_offset + name_utf16.len()].copy_from_slice(&name_utf16);
        dst[value_offset..value_offset + value.len()].copy_from_slice(value);

        self.next_attr_id += 1;
        self.cursor += attr_len;
        self
    }

    #[allow(clippy::too_many_arguments)]
    fn add_non_resident_attr(
        &mut self,
        attr_type: u32,
        name: &str,
        flags: u16,
        lowest_vcn: u64,
        highest_vcn: u64,
        compression_unit: u16,
        allocated_size: u64,
        data_size: u64,
        compressed_size: Option<u64>,
        data_runs: &[u8],
    ) -> &mut Self {
        let name_utf16: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let header_base = if compressed_size.is_some() {
            0x48
        } else {
            0x40
        };
        let name_offset = header_base;
        let runs_offset = align_up(name_offset + name_utf16.len(), 8);
        let attr_len = align_up(runs_offset + data_runs.len(), 8);
        assert!(self.cursor + attr_len + 4 <= self.buf.len());

        let dst = &mut self.buf[self.cursor..self.cursor + attr_len];
        dst[0..4].copy_from_slice(&attr_type.to_le_bytes());
        dst[4..8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        dst[8] = 1; // non-resident
        dst[9] = (name_utf16.len() / 2) as u8;
        dst[10..12].copy_from_slice(&(name_offset as u16).to_le_bytes());
        dst[12..14].copy_from_slice(&flags.to_le_bytes());
        dst[14..16].copy_from_slice(&self.next_attr_id.to_le_bytes());
        dst[0x10..0x18].copy_from_slice(&lowest_vcn.to_le_bytes());
        dst[0x18..0x20].copy_from_slice(&highest_vcn.to_le_bytes());
        dst[0x20..0x22].copy_from_slice(&(runs_offset as u16).to_le_bytes());
        dst[0x22..0x24].copy_from_slice(&compression_unit.to_le_bytes());
        dst[0x28..0x30].copy_from_slice(&allocated_size.to_le_bytes());
        dst[0x30..0x38].copy_from_slice(&data_size.to_le_bytes());
        dst[0x38..0x40].copy_from_slice(&data_size.to_le_bytes());
        if let Some(cs) = compressed_size {
            dst[0x40..0x48].copy_from_slice(&cs.to_le_bytes());
        }
        dst[name_offset..name_offset + name_utf16.len()].copy_from_slice(&name_utf16);
        dst[runs_offset..runs_offset + data_runs.len()].copy_from_slice(data_runs);

        self.next_attr_id += 1;
        self.cursor += attr_len;
        self
    }

    fn finish_with_usn(mut self, usn: u16) -> Vec<u8> {
        self.buf[self.cursor..self.cursor + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());
        let used_size = align_up(self.cursor + 8, 8).min(self.buf.len());
        self.buf[0x18..0x1C].copy_from_slice(&(used_size as u32).to_le_bytes());
        self.buf[0x28..0x2A].copy_from_slice(&self.next_attr_id.to_le_bytes());
        encode_usa_fixup(&mut self.buf, usn).expect("valid USA encoding");
        self.buf
    }
}

fn align_up(val: usize, align: usize) -> usize {
    (val + align - 1) & !(align - 1)
}

fn encode_data_runs(runs: &[(u64, Option<i64>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut prev_lcn = 0i64;
    for &(len, lcn_opt) in runs {
        let len_bytes = encode_unsigned_le(len);
        match lcn_opt {
            None => {
                out.push(len_bytes.len() as u8);
                out.extend_from_slice(&len_bytes);
            }
            Some(target_lcn) => {
                let delta = target_lcn - prev_lcn;
                prev_lcn = target_lcn;
                let off_bytes = encode_signed_le(delta);
                let header = ((off_bytes.len() as u8) << 4) | (len_bytes.len() as u8);
                out.push(header);
                out.extend_from_slice(&len_bytes);
                out.extend_from_slice(&off_bytes);
            }
        }
    }
    out.push(0x00);
    out
}

fn encode_unsigned_le(v: u64) -> Vec<u8> {
    let all = v.to_le_bytes();
    let mut n = 8;
    while n > 1 && all[n - 1] == 0 {
        n -= 1;
    }
    all[..n].to_vec()
}

fn encode_signed_le(v: i64) -> Vec<u8> {
    let all = v.to_le_bytes();
    let mut n = 8;
    while n > 1 {
        let last = all[n - 1];
        let prev = all[n - 2];
        if (last == 0x00 && (prev & 0x80) == 0) || (last == 0xFF && (prev & 0x80) != 0) {
            n -= 1;
        } else {
            break;
        }
    }
    all[..n].to_vec()
}

fn encode_attr_list_entry(
    attr_type: u32,
    name: &str,
    lowest_vcn: u64,
    file_ref: FileReference,
    attr_id: u16,
) -> Vec<u8> {
    let name_utf16: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let rec_len = align_up(26 + name_utf16.len(), 8);
    let mut out = vec![0u8; rec_len];
    out[0..4].copy_from_slice(&attr_type.to_le_bytes());
    out[4..6].copy_from_slice(&(rec_len as u16).to_le_bytes());
    out[6] = (name_utf16.len() / 2) as u8;
    out[7] = 26;
    out[8..16].copy_from_slice(&lowest_vcn.to_le_bytes());
    out[16..24].copy_from_slice(&file_ref.raw().to_le_bytes());
    out[24..26].copy_from_slice(&attr_id.to_le_bytes());
    out[26..26 + name_utf16.len()].copy_from_slice(&name_utf16);
    out
}

#[test]
fn parses_fragmented_mft_with_resident_attribute_list_chained_extensions_and_backward_jump() {
    // 4096B clusters, 1024B MFT records (4 records per cluster).
    // $MFT has 24 record slots = 6 clusters total, fragmented across 3 non-contiguous chunks:
    //   VCN 0..2 -> LCN 4  (FRN 0..7)
    //   VCN 2..4 -> LCN 20 (FRN 8..15)
    //   VCN 4..6 -> LCN 10 (FRN 16..23)  [backward jump from LCN 20 to LCN 10!]
    let mut vol = NtfsVolumeBuilder::new(32, 512, 8, 4, 1024);

    // Record 0 ($MFT): has first $DATA extent (VCN 0..2 -> LCN 4) + resident $ATTRIBUTE_LIST
    // pointing to FRN 6 (for VCN 2..4) and FRN 14 (for VCN 4..6, chained via FRN 6!).
    let mut attr_list = Vec::new();
    attr_list.extend(encode_attr_list_entry(
        ATTR_DATA,
        "",
        0,
        FileReference::from_parts(FRN_MFT, 1),
        0,
    ));
    attr_list.extend(encode_attr_list_entry(
        ATTR_DATA,
        "",
        2,
        FileReference::from_parts(6, 2),
        1,
    ));
    attr_list.extend(encode_attr_list_entry(
        ATTR_DATA,
        "",
        4,
        FileReference::from_parts(14, 3),
        2,
    ));

    let runs_0 = encode_data_runs(&[(2, Some(4))]);
    let mut rec0 = FileRecordBuilder::new(1024, 0, 1, FILE_RECORD_FLAG_IN_USE, None);
    rec0.add_standard_info(0, 100, 100)
        .add_file_name(FileReference::from_parts(FRN_ROOT_DIR, 5), "$MFT", 3, 0)
        .add_resident_attr(ATTR_ATTRIBUTE_LIST, "", 0, &attr_list)
        .add_non_resident_attr(
            ATTR_DATA,
            "",
            0,
            0,
            1,
            0,
            24 * 1024, // total allocated $MFT bytes
            24 * 1024, // total data_size (24 records)
            None,
            &runs_0,
        );
    vol.write_mft_record_at_lcn(4, 0, &rec0.finish_with_usn(0x0011));

    // Record 5 (Root directory ".")
    let mut rec5 = FileRecordBuilder::new(
        1024,
        5,
        5,
        FILE_RECORD_FLAG_IN_USE | FILE_RECORD_FLAG_IS_DIRECTORY,
        None,
    );
    rec5.add_standard_info(0x10, 100, 100).add_file_name(
        FileReference::from_parts(FRN_ROOT_DIR, 5),
        ".",
        3,
        0x10,
    );
    vol.write_mft_record_at_lcn(5, 1, &rec5.finish_with_usn(0x0015));

    // Record 6 ($MFT extension record #1 -> lives in VCN 1, slot 2 = LCN 5, slot 2).
    // Points VCN 2..4 -> LCN 20. Notice base_file_record has FRN=0 and seq=1 (raw != 0!).
    let runs_1 = encode_data_runs(&[(2, Some(20))]);
    let mut rec6 = FileRecordBuilder::new(
        1024,
        6,
        2,
        FILE_RECORD_FLAG_IN_USE,
        Some(FileReference::from_parts(FRN_MFT, 1)),
    );
    rec6.add_non_resident_attr(ATTR_DATA, "", 0, 2, 3, 0, 0, 0, None, &runs_1);
    vol.write_mft_record_at_lcn(5, 2, &rec6.finish_with_usn(0x0016));

    // Record 12 (User file in fragment #2 -> VCN 3, slot 0 = LCN 21, slot 0)
    let mut rec12 = FileRecordBuilder::new(1024, 12, 1, FILE_RECORD_FLAG_IN_USE, None);
    let file_runs = encode_data_runs(&[(10, Some(25))]);
    rec12
        .add_standard_info(0, 200, 300)
        .add_file_name(
            FileReference::from_parts(FRN_ROOT_DIR, 5),
            "frag2.bin",
            1,
            0,
        )
        .add_non_resident_attr(ATTR_DATA, "", 0, 0, 9, 0, 40_960, 39_000, None, &file_runs);
    vol.write_mft_record_at_lcn(21, 0, &rec12.finish_with_usn(0x0022));

    // Record 14 ($MFT extension record #2 -> lives in VCN 3, slot 2 = LCN 21, slot 2).
    // Only reachable AFTER Record 6 is resolved! Maps VCN 4..6 -> LCN 10.
    let runs_2 = encode_data_runs(&[(2, Some(10))]);
    let mut rec14 = FileRecordBuilder::new(
        1024,
        14,
        3,
        FILE_RECORD_FLAG_IN_USE,
        Some(FileReference::from_parts(FRN_MFT, 1)),
    );
    rec14.add_non_resident_attr(ATTR_DATA, "", 0, 4, 5, 0, 0, 0, None, &runs_2);
    vol.write_mft_record_at_lcn(21, 2, &rec14.finish_with_usn(0x0024));

    // Record 20 (User file in fragment #3 -> VCN 5, slot 0 = LCN 11, slot 0).
    let mut rec20 = FileRecordBuilder::new(1024, 20, 1, FILE_RECORD_FLAG_IN_USE, None);
    rec20
        .add_standard_info(0, 400, 500)
        .add_file_name(
            FileReference::from_parts(FRN_ROOT_DIR, 5),
            "frag3_resident.txt",
            1,
            0,
        )
        .add_resident_attr(ATTR_DATA, "", 0, b"hello from fragment 3!");
    vol.write_mft_record_at_lcn(11, 0, &rec20.finish_with_usn(0x0033));

    let mut slice_reader = SliceVolumeReader::new(vol.bytes());
    let result = parse_mft_from_volume(&mut slice_reader).unwrap();

    assert!(result.layout.used_attribute_list);
    assert_eq!(result.layout.resolved_mft_extension_frns, vec![6, 14]);
    assert_eq!(result.layout.total_record_slots, 24);
    assert_eq!(
        result.layout.mft_data_runs,
        vec![
            DataRun {
                vcn_start: 0,
                cluster_count: 2,
                lcn: Some(4),
            },
            DataRun {
                vcn_start: 2,
                cluster_count: 2,
                lcn: Some(20),
            },
            DataRun {
                vcn_start: 4,
                cluster_count: 2,
                lcn: Some(10),
            },
        ]
    );

    // Verify `$MFT` merged both of its extension records without double-counting its size.
    let mft_rec = result.records.iter().find(|r| r.frn == FRN_MFT).unwrap();
    assert!(mft_rec.is_meta);
    assert_eq!(mft_rec.merged_extension_count, 2);
    assert_eq!(mft_rec.allocated_size, 24 * 1024);
    assert_eq!(mft_rec.logical_size, 24 * 1024);

    let root = result
        .records
        .iter()
        .find(|r| r.frn == FRN_ROOT_DIR)
        .unwrap();
    assert!(root.is_directory);
    assert!(!root.is_meta);

    let frag2 = result.records.iter().find(|r| r.frn == 12).unwrap();
    assert_eq!(frag2.primary_name().unwrap().name, "frag2.bin");
    assert_eq!(frag2.allocated_size, 40_960);
    assert_eq!(frag2.logical_size, 39_000);

    let frag3 = result.records.iter().find(|r| r.frn == 20).unwrap();
    assert_eq!(frag3.primary_name().unwrap().name, "frag3_resident.txt");
    assert_eq!(frag3.allocated_size, 0); // Resident small file -> 0 data cluster bytes
    assert_eq!(frag3.logical_size, b"hello from fragment 3!".len() as u64);

    // SeekVolumeReader must yield bit-identical results.
    let mut seek_reader = SeekVolumeReader::new(Cursor::new(vol.bytes().to_vec()));
    let seek_result = parse_mft_from_volume(&mut seek_reader).unwrap();
    assert_eq!(seek_result, result);
}

#[test]
fn parses_fragmented_mft_with_non_resident_attribute_list() {
    let mut vol = NtfsVolumeBuilder::new(24, 512, 8, 2, 1024);

    // Write the $ATTRIBUTE_LIST payload out-of-band into LCN 18.
    let mut attr_list = Vec::new();
    attr_list.extend(encode_attr_list_entry(
        ATTR_DATA,
        "",
        0,
        FileReference::from_parts(FRN_MFT, 1),
        0,
    ));
    attr_list.extend(encode_attr_list_entry(
        ATTR_DATA,
        "",
        1,
        FileReference::from_parts(3, 1),
        1,
    ));
    vol.write_cluster(18, &attr_list);

    let list_runs = encode_data_runs(&[(1, Some(18))]);
    let mft_run0 = encode_data_runs(&[(1, Some(2))]);
    let mut rec0 = FileRecordBuilder::new(1024, 0, 1, FILE_RECORD_FLAG_IN_USE, None);
    rec0.add_non_resident_attr(
        ATTR_ATTRIBUTE_LIST,
        "",
        0,
        0,
        0,
        0,
        4096,
        attr_list.len() as u64,
        None,
        &list_runs,
    )
    .add_non_resident_attr(
        ATTR_DATA,
        "",
        0,
        0,
        0,
        0,
        8 * 1024,
        8 * 1024,
        None,
        &mft_run0,
    );
    vol.write_mft_record_at_lcn(2, 0, &rec0.finish_with_usn(0x0041));

    // FRN 3 ($MFT extension in LCN 2 slot 3) maps VCN 1..2 -> LCN 12.
    let mft_run1 = encode_data_runs(&[(1, Some(12))]);
    let mut rec3 = FileRecordBuilder::new(
        1024,
        3,
        1,
        FILE_RECORD_FLAG_IN_USE,
        Some(FileReference::from_parts(FRN_MFT, 1)),
    );
    rec3.add_non_resident_attr(ATTR_DATA, "", 0, 1, 1, 0, 0, 0, None, &mft_run1);
    vol.write_mft_record_at_lcn(2, 3, &rec3.finish_with_usn(0x0042));

    // FRN 6 (in LCN 12, slot 2): user file discovered via non-resident $ATTRIBUTE_LIST!
    let mut rec6 = FileRecordBuilder::new(1024, 6, 1, FILE_RECORD_FLAG_IN_USE, None);
    rec6.add_file_name(
        FileReference::from_parts(FRN_ROOT_DIR, 5),
        "via_nonresident_attrlist.dat",
        1,
        0,
    )
    .add_non_resident_attr(
        ATTR_DATA,
        "",
        0,
        0,
        3,
        0,
        16_384,
        15_000,
        None,
        &encode_data_runs(&[(4, Some(14))]),
    );
    vol.write_mft_record_at_lcn(12, 2, &rec6.finish_with_usn(0x0043));

    let mut reader = SliceVolumeReader::new(vol.bytes());
    let layout = resolve_mft_layout(&mut reader).unwrap();
    assert!(layout.used_attribute_list);
    assert_eq!(layout.resolved_mft_extension_frns, vec![3]);
    assert_eq!(layout.total_record_slots, 8);

    let parsed = parse_mft_from_volume(&mut reader).unwrap();
    let target = parsed.records.iter().find(|r| r.frn == 6).unwrap();
    assert_eq!(
        target.primary_name().unwrap().name,
        "via_nonresident_attrlist.dat"
    );
    assert_eq!(target.allocated_size, 16_384);
}

#[test]
fn verifies_usa_fixup_across_sector_tail_compressed_size_extensions_and_special_records() {
    // 4096B clusters, 1024B records; $MFT at LCN 2 with 8 clusters = 32 record slots.
    let mut vol = NtfsVolumeBuilder::new(32, 512, 8, 2, 1024);

    let mft_runs = encode_data_runs(&[(8, Some(2))]);
    let mut rec0 = FileRecordBuilder::new(1024, 0, 1, FILE_RECORD_FLAG_IN_USE, None);
    rec0.add_standard_info(0, 1, 1)
        .add_file_name(FileReference::from_parts(FRN_ROOT_DIR, 5), "$MFT", 3, 0)
        .add_non_resident_attr(
            ATTR_DATA,
            "",
            0,
            0,
            7,
            0,
            32 * 1024,
            32 * 1024,
            None,
            &mft_runs,
        );
    vol.write_mft_record_at_lcn(2, 0, &rec0.finish_with_usn(0x0001));

    // FRN 8 ($BadClus): sparse $Bad stream whose real_size is 100 GiB but Data Runs are pure sparse.
    let badclus_runs = encode_data_runs(&[(26_214_400, None)]);
    let mut rec8 = FileRecordBuilder::new(1024, 8, 1, FILE_RECORD_FLAG_IN_USE, None);
    rec8.add_file_name(FileReference::from_parts(FRN_ROOT_DIR, 5), "$BadClus", 3, 0)
        .add_non_resident_attr(
            ATTR_DATA,
            "$Bad",
            0, // Note: real NTFS often omits SPARSE flag on $BadClus:$Bad!
            0,
            26_214_399,
            0,
            100 * 1024 * 1024 * 1024,
            100 * 1024 * 1024 * 1024,
            None,
            &badclus_runs,
        );
    vol.write_mft_record_at_lcn(4, 0, &rec8.finish_with_usn(0x0008));

    // FRN 16: USA Fixup stress test — pad attributes so a long UTF-16 filename straddles byte 510..512!
    let mut rec16 = FileRecordBuilder::new(1024, 16, 1, FILE_RECORD_FLAG_IN_USE, None);
    rec16.add_standard_info(0, 10, 20);
    // Add a resident dummy payload so the subsequent $FILE_NAME crosses byte offset 510!
    rec16.add_resident_attr(ATTR_DATA, "pad", 0, &[0xAA; 320]);
    let long_name =
        "this_very_long_filename_crosses_the_512_byte_usa_sector_boundary_cleanly_2026.log";
    rec16.add_file_name(FileReference::from_parts(FRN_ROOT_DIR, 5), long_name, 1, 0);
    let rec16_bytes = rec16.finish_with_usn(0x1337);
    // Confirm on-disk sector tail at 510..512 was actually overwritten by USN 0x1337!
    assert_eq!(&rec16_bytes[510..512], &0x1337u16.to_le_bytes());
    vol.write_mft_record_at_lcn(6, 0, &rec16_bytes);

    // FRN 17: Sparse WSL2 `ext4.vhdx` with CompressedSize (18 GiB physical / 64 GiB logical).
    let mut rec17 = FileRecordBuilder::new(1024, 17, 1, FILE_RECORD_FLAG_IN_USE, None);
    rec17
        .add_standard_info(0, 10, 20)
        .add_file_name(
            FileReference::from_parts(FRN_ROOT_DIR, 5),
            "ext4.vhdx",
            1,
            0,
        )
        .add_non_resident_attr(
            ATTR_DATA,
            "",
            ATTR_FLAG_SPARSE,
            0,
            16_777_215,
            4,
            64 * 1024 * 1024 * 1024,
            64 * 1024 * 1024 * 1024,
            Some(18 * 1024 * 1024 * 1024),
            &encode_data_runs(&[(10, Some(20))]),
        );
    vol.write_mft_record_at_lcn(6, 1, &rec17.finish_with_usn(0x0017));

    // FRN 18: NTFS-compressed file (3 MiB compressed / 10 MiB logical).
    let mut rec18 = FileRecordBuilder::new(1024, 18, 1, FILE_RECORD_FLAG_IN_USE, None);
    rec18
        .add_file_name(
            FileReference::from_parts(FRN_ROOT_DIR, 5),
            "compressed.tar",
            1,
            0,
        )
        .add_non_resident_attr(
            ATTR_DATA,
            "",
            ATTR_FLAG_COMPRESSED,
            0,
            2559,
            4,
            10 * 1024 * 1024,
            10 * 1024 * 1024,
            Some(3 * 1024 * 1024),
            &encode_data_runs(&[(768, Some(22))]),
        );
    vol.write_mft_record_at_lcn(6, 2, &rec18.finish_with_usn(0x0018));

    // FRN 19: Sparse file WITHOUT offset 0x40 CompressedSize -> fallback sums non-sparse runs:
    // (5 physical + 100 sparse + 3 physical) * 4096 = 32_768 bytes.
    let sparse_fallback_runs = encode_data_runs(&[(5, Some(10)), (100, None), (3, Some(20))]);
    let mut rec19 = FileRecordBuilder::new(1024, 19, 1, FILE_RECORD_FLAG_IN_USE, None);
    rec19
        .add_file_name(
            FileReference::from_parts(FRN_ROOT_DIR, 5),
            "sparse_no_cs_field.bin",
            1,
            0,
        )
        .add_non_resident_attr(
            ATTR_DATA,
            "",
            ATTR_FLAG_SPARSE,
            0,
            107,
            0,
            108 * 4096,
            108 * 4096,
            None,
            &sparse_fallback_runs,
        );
    vol.write_mft_record_at_lcn(6, 3, &rec19.finish_with_usn(0x0019));

    // FRN 20 (extension BEFORE base FRN 22, seq 3): carries entire $DATA (lowest_vcn = 0) + hard link!
    let mut rec20 = FileRecordBuilder::new(
        1024,
        20,
        1,
        FILE_RECORD_FLAG_IN_USE,
        Some(FileReference::from_parts(22, 3)),
    );
    rec20
        .add_file_name(
            FileReference::from_parts(50, 1),
            "model_hardlink.gguf",
            1,
            0,
        )
        .add_non_resident_attr(
            ATTR_DATA,
            "",
            0,
            0,
            99,
            0,
            800 * 1024,
            790 * 1024,
            None,
            &encode_data_runs(&[(100, Some(10))]),
        );
    vol.write_mft_record_at_lcn(7, 0, &rec20.finish_with_usn(0x0020));

    // FRN 21 (STALE extension pointing to FRN 22 with outdated sequence 2 -> MUST BE REJECTED!)
    let mut rec21 = FileRecordBuilder::new(
        1024,
        21,
        1,
        FILE_RECORD_FLAG_IN_USE,
        Some(FileReference::from_parts(22, 2)),
    );
    rec21.add_non_resident_attr(
        ATTR_DATA,
        "ghost_stream",
        0,
        0,
        10,
        0,
        500 * 1024 * 1024,
        500 * 1024 * 1024,
        None,
        &encode_data_runs(&[(10, Some(15))]),
    );
    vol.write_mft_record_at_lcn(7, 1, &rec21.finish_with_usn(0x0021));

    // FRN 22 (Base record, seq 3): DOS 8.3 short name + Win32 name, no $DATA directly in base.
    let mut rec22 = FileRecordBuilder::new(1024, 22, 3, FILE_RECORD_FLAG_IN_USE, None);
    rec22
        .set_hard_link_count(2)
        .add_standard_info(0, 700, 800)
        .add_file_name(
            FileReference::from_parts(FRN_ROOT_DIR, 5),
            "MODEL~1.GGU",
            2,
            0,
        )
        .add_file_name(
            FileReference::from_parts(FRN_ROOT_DIR, 5),
            "model.gguf",
            1,
            0,
        );
    vol.write_mft_record_at_lcn(7, 2, &rec22.finish_with_usn(0x0022));

    // FRN 23 (extension AFTER base FRN 22, seq 3): continuation $DATA extent (lowest_vcn = 100, sizes = 0).
    let mut rec23 = FileRecordBuilder::new(
        1024,
        23,
        1,
        FILE_RECORD_FLAG_IN_USE,
        Some(FileReference::from_parts(22, 3)),
    );
    rec23.add_non_resident_attr(
        ATTR_DATA,
        "",
        0,
        100,
        199,
        0,
        0,
        0,
        None,
        &encode_data_runs(&[(100, Some(120))]),
    );
    vol.write_mft_record_at_lcn(7, 3, &rec23.finish_with_usn(0x0023));

    // FRN 24: WOF-compressed system binary + $REPARSE_POINT(IO_REPARSE_TAG_WOF).
    let mut rec24 = FileRecordBuilder::new(1024, 24, 1, FILE_RECORD_FLAG_IN_USE, None);
    rec24
        .add_standard_info(FILE_ATTR_REPARSE_POINT, 10, 20)
        .add_file_name(
            FileReference::from_parts(FRN_ROOT_DIR, 5),
            "ntdll.dll",
            1,
            0,
        )
        .add_non_resident_attr(
            ATTR_DATA,
            "",
            ATTR_FLAG_SPARSE,
            0,
            49,
            0,
            204_800,
            200_000,
            Some(0),
            &encode_data_runs(&[(50, None)]),
        )
        .add_non_resident_attr(
            ATTR_DATA,
            "WofCompressedData",
            0,
            0,
            11,
            0,
            49_152,
            47_500,
            None,
            &encode_data_runs(&[(12, Some(18))]),
        )
        .add_reparse_point(IO_REPARSE_TAG_WOF);
    vol.write_mft_record_at_lcn(8, 0, &rec24.finish_with_usn(0x0024));

    // FRN 25: OneDrive placeholder + Junction reparse tag check.
    let mut rec25 = FileRecordBuilder::new(
        1024,
        25,
        1,
        FILE_RECORD_FLAG_IN_USE | FILE_RECORD_FLAG_IS_DIRECTORY,
        None,
    );
    rec25
        .add_standard_info(
            FILE_ATTR_REPARSE_POINT | FILE_ATTR_OFFLINE | FILE_ATTR_RECALL_ON_DATA_ACCESS,
            10,
            20,
        )
        .add_file_name(
            FileReference::from_parts(FRN_ROOT_DIR, 5),
            "CloudLink",
            1,
            0,
        )
        .add_reparse_point(IO_REPARSE_TAG_MOUNT_POINT);
    vol.write_mft_record_at_lcn(8, 1, &rec25.finish_with_usn(0x0025));

    // FRN 26: Child of $Extend ($UsnJrnl) -> must be flagged `is_meta == true`!
    let mut rec26 = FileRecordBuilder::new(1024, 26, 1, FILE_RECORD_FLAG_IN_USE, None);
    rec26
        .add_file_name(FileReference::from_parts(FRN_EXTEND, 11), "$UsnJrnl", 3, 0)
        .add_non_resident_attr(
            ATTR_DATA,
            "$J",
            ATTR_FLAG_SPARSE,
            0,
            8191,
            0,
            32 * 1024 * 1024,
            32 * 1024 * 1024,
            Some(4 * 1024 * 1024),
            &encode_data_runs(&[(1024, Some(20))]),
        );
    vol.write_mft_record_at_lcn(8, 2, &rec26.finish_with_usn(0x0026));

    // FRN 27: Damaged "BAAD" record -> counted, does not abort scan.
    let mut baad = [0u8; 1024];
    baad[0..4].copy_from_slice(b"BAAD");
    vol.write_mft_record_at_lcn(8, 3, &baad);

    // FRN 28: Torn USA sector tail -> counted in `usa_error_records`, does not abort scan.
    let mut torn =
        FileRecordBuilder::new(1024, 28, 1, FILE_RECORD_FLAG_IN_USE, None).finish_with_usn(0x5555);
    torn[510..512].copy_from_slice(&0x9999u16.to_le_bytes());
    vol.write_mft_record_at_lcn(9, 0, &torn);

    // FRN 29: Deleted (not IN_USE) record -> counted in `unused_records`.
    let deleted = FileRecordBuilder::new(1024, 29, 1, 0, None).finish_with_usn(0x0029);
    vol.write_mft_record_at_lcn(9, 1, &deleted);

    let mut reader = SliceVolumeReader::new(vol.bytes());
    let parsed = parse_mft_from_volume(&mut reader).unwrap();

    // Diagnostics check
    assert_eq!(parsed.stats.baad_records, 1);
    assert_eq!(parsed.stats.usa_error_records, 1);
    assert_eq!(parsed.stats.merge.merged_extension_records, 2);
    assert_eq!(parsed.stats.merge.sequence_mismatch_extensions, 1);

    // FRN 8 ($BadClus): sparse $Bad must report 0 physical bytes!
    let badclus = parsed
        .records
        .iter()
        .find(|r| r.frn == FRN_BADCLUS)
        .unwrap();
    assert!(badclus.is_meta);
    assert_eq!(badclus.allocated_size, 0);
    assert_eq!(badclus.logical_size, 0);

    // FRN 16: USA Fixup restored exact filename across offset 510..512!
    let usa_rec = parsed.records.iter().find(|r| r.frn == 16).unwrap();
    assert_eq!(usa_rec.primary_name().unwrap().name, long_name);

    // FRN 17: Sparse `.vhdx` uses CompressedSize (18 GiB), NOT allocated_size (64 GiB)!
    let vhdx = parsed.records.iter().find(|r| r.frn == 17).unwrap();
    assert_eq!(vhdx.allocated_size, 18 * 1024 * 1024 * 1024);
    assert_eq!(vhdx.logical_size, 64 * 1024 * 1024 * 1024);
    assert!(vhdx.is_compressed_or_sparse);

    // FRN 18: NTFS-compressed file uses CompressedSize (3 MiB).
    let comp = parsed.records.iter().find(|r| r.frn == 18).unwrap();
    assert_eq!(comp.allocated_size, 3 * 1024 * 1024);
    assert_eq!(comp.logical_size, 10 * 1024 * 1024);

    // FRN 19: Sparse file without offset 0x40 uses non-sparse run sum = 8 * 4096.
    let fallback = parsed.records.iter().find(|r| r.frn == 19).unwrap();
    assert_eq!(fallback.allocated_size, 32_768);
    assert_eq!(fallback.logical_size, 108 * 4096);

    // FRN 22: Merged extensions before + after base, rejected stale extension, prefers Win32 name over DOS.
    let merged = parsed.records.iter().find(|r| r.frn == 22).unwrap();
    assert_eq!(merged.merged_extension_count, 2);
    assert_eq!(merged.allocated_size, 800 * 1024);
    assert_eq!(merged.logical_size, 790 * 1024);
    assert_eq!(merged.primary_name().unwrap().name, "model.gguf");
    assert_eq!(
        merged.primary_name().unwrap().namespace,
        FileNameNamespace::Win32
    );
    assert_eq!(merged.non_dos_names().count(), 2);

    // FRN 24: WOF-compressed file
    let wof = parsed.records.iter().find(|r| r.frn == 24).unwrap();
    assert_eq!(wof.allocated_size, 49_152);
    assert_eq!(wof.logical_size, 200_000);
    assert_eq!(wof.reparse_tag, Some(IO_REPARSE_TAG_WOF));

    // FRN 25: Reparse point + Cloud placeholder flags preserved
    let cloud = parsed.records.iter().find(|r| r.frn == 25).unwrap();
    assert_eq!(cloud.reparse_tag, Some(IO_REPARSE_TAG_MOUNT_POINT));
    assert_ne!(cloud.file_attributes & FILE_ATTR_RECALL_ON_DATA_ACCESS, 0);
    assert_ne!(cloud.file_attributes & FILE_ATTR_OFFLINE, 0);

    // FRN 26: $Extend child ($UsnJrnl) marked `is_meta` with CompressedSize 4 MiB
    let usn = parsed.records.iter().find(|r| r.frn == 26).unwrap();
    assert!(usn.is_meta);
    assert_eq!(usn.allocated_size, 4 * 1024 * 1024);
}

#[test]
fn handles_record_straddling_two_non_contiguous_clusters_when_cluster_smaller_than_record() {
    // Exotic NTFS geometry: 512B sectors, 1 sector per cluster (512B cluster), 1024B MFT record!
    // Each MFT record spans 2 clusters.
    // $MFT has 3 records (6 clusters = 3072 bytes) split across non-contiguous runs:
    //   VCN 0..3 -> LCN 4 (covers FRN 0 [VCN 0..2] + first half of FRN 1 [VCN 2])
    //   VCN 3..6 -> LCN 12 (covers second half of FRN 1 [VCN 3] + FRN 2 [VCN 4..6])
    let mut vol = NtfsVolumeBuilder::new(24, 512, 1, 4, 1024);

    let mft_runs = encode_data_runs(&[(3, Some(4)), (3, Some(12))]);
    let mut rec0 = FileRecordBuilder::new(1024, 0, 1, FILE_RECORD_FLAG_IN_USE, None);
    rec0.add_non_resident_attr(ATTR_DATA, "", 0, 0, 5, 0, 3072, 3072, None, &mft_runs);
    let rec0_bytes = rec0.finish_with_usn(0x0001);
    vol.write_raw_at(4 * 512, &rec0_bytes);

    // FRN 1 straddles VCN 2 (LCN 6) and VCN 3 (LCN 12)!
    let mut rec1 = FileRecordBuilder::new(1024, 1, 1, FILE_RECORD_FLAG_IN_USE, None);
    rec1.add_file_name(
        FileReference::from_parts(FRN_ROOT_DIR, 5),
        "straddling_record.bin",
        1,
        0,
    )
    .add_resident_attr(ATTR_DATA, "", 0, b"split across two physical clusters");
    let rec1_bytes = rec1.finish_with_usn(0x0002);
    vol.write_raw_at(6 * 512, &rec1_bytes[..512]);
    vol.write_raw_at(12 * 512, &rec1_bytes[512..]);

    // FRN 2 lives in VCN 4..6 (LCN 13..15).
    let mut rec2 = FileRecordBuilder::new(1024, 2, 1, FILE_RECORD_FLAG_IN_USE, None);
    rec2.add_file_name(
        FileReference::from_parts(FRN_ROOT_DIR, 5),
        "after_straddle.bin",
        1,
        0,
    );
    vol.write_raw_at(13 * 512, &rec2.finish_with_usn(0x0003));

    let mut reader = SliceVolumeReader::new(vol.bytes());
    let parsed = parse_mft_from_volume(&mut reader).unwrap();

    assert_eq!(parsed.records.len(), 3);
    let r1 = parsed.records.iter().find(|r| r.frn == 1).unwrap();
    assert_eq!(r1.primary_name().unwrap().name, "straddling_record.bin");
    assert_eq!(
        r1.logical_size,
        b"split across two physical clusters".len() as u64
    );

    let r2 = parsed.records.iter().find(|r| r.frn == 2).unwrap();
    assert_eq!(r2.primary_name().unwrap().name, "after_straddle.bin");
}

#[test]
fn skips_sparse_mft_hole_runs_and_preserves_subsequent_frns() {
    // 4096B clusters, 1024B records (4 records per cluster).
    // $MFT runs:
    //   VCN 0..1 -> LCN 2 (FRN 0..3)
    //   VCN 1..3 -> Sparse hole (FRN 4..11 -> 8 sparse slots)
    //   VCN 3..4 -> LCN 6 (FRN 12..15)
    let mut vol = NtfsVolumeBuilder::new(16, 512, 8, 2, 1024);

    let mft_runs = encode_data_runs(&[(1, Some(2)), (2, None), (1, Some(6))]);
    let mut rec0 = FileRecordBuilder::new(1024, 0, 1, FILE_RECORD_FLAG_IN_USE, None);
    rec0.add_non_resident_attr(
        ATTR_DATA,
        "",
        ATTR_FLAG_SPARSE,
        0,
        3,
        0,
        16 * 1024,
        16 * 1024,
        Some(8 * 1024),
        &mft_runs,
    );
    vol.write_mft_record_at_lcn(2, 0, &rec0.finish_with_usn(0x0051));

    // FRN 13 lives at LCN 6, slot 1 (after the 8-record sparse hole).
    let mut rec13 = FileRecordBuilder::new(1024, 13, 1, FILE_RECORD_FLAG_IN_USE, None);
    rec13
        .add_file_name(
            FileReference::from_parts(FRN_ROOT_DIR, 5),
            "after_sparse_mft_hole.txt",
            1,
            0,
        )
        .add_resident_attr(ATTR_DATA, "", 0, b"ok");
    vol.write_mft_record_at_lcn(6, 1, &rec13.finish_with_usn(0x0052));

    let mut reader = SliceVolumeReader::new(vol.bytes());
    let parsed = parse_mft_from_volume(&mut reader).unwrap();

    assert_eq!(parsed.stats.sparse_record_slots, 8);
    let rec = parsed.records.iter().find(|r| r.frn == 13).unwrap();
    assert_eq!(
        rec.primary_name().unwrap().name,
        "after_sparse_mft_hole.txt"
    );
    assert_eq!(rec.allocated_size, 0);
    assert_eq!(rec.logical_size, 2);
}

#[test]
fn parses_4096_byte_mft_records_with_8_usa_sectors() {
    let mut vol = NtfsVolumeBuilder::new(16, 512, 8, 2, 4096);

    let mft_runs = encode_data_runs(&[(2, Some(2))]);
    let mut rec0 = FileRecordBuilder::new(4096, 0, 1, FILE_RECORD_FLAG_IN_USE, None);
    rec0.add_non_resident_attr(ATTR_DATA, "", 0, 0, 1, 0, 8192, 8192, None, &mft_runs);
    vol.write_mft_record_at_lcn(2, 0, &rec0.finish_with_usn(0x0071));

    let mut rec1 = FileRecordBuilder::new(4096, 1, 1, FILE_RECORD_FLAG_IN_USE, None);
    rec1.add_resident_attr(ATTR_DATA, "pad", 0, &[0x5A; 2000])
        .add_file_name(
            FileReference::from_parts(FRN_ROOT_DIR, 5),
            "four_k_record.bin",
            1,
            0,
        );
    let rec1_bytes = rec1.finish_with_usn(0x7777);
    assert_eq!(&rec1_bytes[510..512], &0x7777u16.to_le_bytes());
    assert_eq!(&rec1_bytes[4094..4096], &0x7777u16.to_le_bytes());
    vol.write_mft_record_at_lcn(3, 0, &rec1_bytes);

    let mut reader = SliceVolumeReader::new(vol.bytes());
    let parsed = parse_mft_from_volume(&mut reader).unwrap();

    assert_eq!(parsed.layout.boot.mft_record_size, 4096);
    assert_eq!(parsed.records.len(), 2);
    let r1 = parsed.records.iter().find(|r| r.frn == 1).unwrap();
    assert_eq!(r1.primary_name().unwrap().name, "four_k_record.bin");
}
