use crate::error::MftError;

/// NTFS Multi-Sector Transfer Protection always operates on 512-byte strides.
pub const USA_SECTOR_SIZE: usize = 512;

/// Valid NTFS FILE record signature (`"FILE"`).
pub const FILE_RECORD_MAGIC: [u8; 4] = *b"FILE";

/// Damaged NTFS FILE record signature (`"BAAD"`).
pub const BAAD_RECORD_MAGIC: [u8; 4] = *b"BAAD";

/// Minimum FILE record header length prior to USA array (NTFS 1.x / 3.0 = 42 bytes).
const MIN_USA_OFFSET: usize = 42;

/// Applies NTFS Update Sequence Array (USA) fixup in-place to a raw MFT FILE record.
///
/// Verification is performed across all 512-byte sector tails before mutating the buffer,
/// so a mismatch leaves `record` unchanged and returns [`MftError::UsaFixupMismatch`].
///
/// Returns the verified Update Sequence Number (USN) on success.
pub fn apply_usa_fixup(record: &mut [u8]) -> Result<u16, MftError> {
    if record.len() < USA_SECTOR_SIZE || !record.len().is_multiple_of(USA_SECTOR_SIZE) {
        return Err(MftError::BufferTooShort {
            context: "FILE record for USA fixup",
            expected: USA_SECTOR_SIZE,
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

    let usa_offset = u16::from_le_bytes([record[0x04], record[0x05]]);
    let usa_count = u16::from_le_bytes([record[0x06], record[0x07]]);
    let usa_off = usize::from(usa_offset);
    let count = usize::from(usa_count);

    if count < 2 || usa_off < MIN_USA_OFFSET {
        return Err(MftError::InvalidUsaHeader {
            usa_offset,
            usa_count,
            record_len: record.len(),
        });
    }

    let sector_count = count - 1;
    let usa_byte_len = count.checked_mul(2).ok_or(MftError::InvalidUsaHeader {
        usa_offset,
        usa_count,
        record_len: record.len(),
    })?;
    let usa_end = usa_off
        .checked_add(usa_byte_len)
        .ok_or(MftError::InvalidUsaHeader {
            usa_offset,
            usa_count,
            record_len: record.len(),
        })?;

    // USA array itself must stay before the first 512-byte sector tail (offset 510),
    // and the protected sectors must cover the exact full `record.len()` so no sector tail
    // can silently skip torn-write USN verification or restoration.
    if usa_end > USA_SECTOR_SIZE - 2
        || sector_count.checked_mul(USA_SECTOR_SIZE) != Some(record.len())
    {
        return Err(MftError::InvalidUsaHeader {
            usa_offset,
            usa_count,
            record_len: record.len(),
        });
    }

    let expected_usn = u16::from_le_bytes([record[usa_off], record[usa_off + 1]]);

    // Pass 1: verify every sector tail matches the USN before patching any bytes.
    for sector_idx in 0..sector_count {
        let tail_pos = (sector_idx + 1) * USA_SECTOR_SIZE - 2;
        let actual_word = u16::from_le_bytes([record[tail_pos], record[tail_pos + 1]]);
        if actual_word != expected_usn {
            return Err(MftError::UsaFixupMismatch {
                sector_index: sector_idx,
                expected_usn,
                actual_word,
            });
        }
    }

    // Pass 2: restore original sector-tail bytes from the fixup array.
    for sector_idx in 0..sector_count {
        let entry_pos = usa_off + (sector_idx + 1) * 2;
        let tail_pos = (sector_idx + 1) * USA_SECTOR_SIZE - 2;
        record[tail_pos] = record[entry_pos];
        record[tail_pos + 1] = record[entry_pos + 1];
    }

    Ok(expected_usn)
}

/// Encodes NTFS Update Sequence Array (USA) fixup into a raw FILE record buffer.
///
/// Saves each 512-byte sector's trailing 2 bytes into the USA array located at the
/// record's `usa_offset`, writes `usn` into `usa[0]`, and overwrites each sector tail
/// with `usn`. Primarily used by binary fixture builders and unit tests.
pub fn encode_usa_fixup(record: &mut [u8], usn: u16) -> Result<(), MftError> {
    if record.len() < USA_SECTOR_SIZE || !record.len().is_multiple_of(USA_SECTOR_SIZE) {
        return Err(MftError::BufferTooShort {
            context: "FILE record for USA encoding",
            expected: USA_SECTOR_SIZE,
            actual: record.len(),
        });
    }

    let usa_offset = u16::from_le_bytes([record[0x04], record[0x05]]);
    let usa_count = u16::from_le_bytes([record[0x06], record[0x07]]);
    let usa_off = usize::from(usa_offset);
    let count = usize::from(usa_count);

    if count < 2 || usa_off < MIN_USA_OFFSET {
        return Err(MftError::InvalidUsaHeader {
            usa_offset,
            usa_count,
            record_len: record.len(),
        });
    }

    let sector_count = count - 1;
    let usa_byte_len = count.checked_mul(2).ok_or(MftError::InvalidUsaHeader {
        usa_offset,
        usa_count,
        record_len: record.len(),
    })?;
    let usa_end = usa_off
        .checked_add(usa_byte_len)
        .ok_or(MftError::InvalidUsaHeader {
            usa_offset,
            usa_count,
            record_len: record.len(),
        })?;
    if usa_end > USA_SECTOR_SIZE - 2
        || sector_count.checked_mul(USA_SECTOR_SIZE) != Some(record.len())
    {
        return Err(MftError::InvalidUsaHeader {
            usa_offset,
            usa_count,
            record_len: record.len(),
        });
    }

    let usn_bytes = usn.to_le_bytes();
    record[usa_off..usa_off + 2].copy_from_slice(&usn_bytes);

    for sector_idx in 0..sector_count {
        let entry_pos = usa_off + (sector_idx + 1) * 2;
        let tail_pos = (sector_idx + 1) * USA_SECTOR_SIZE - 2;
        record[entry_pos] = record[tail_pos];
        record[entry_pos + 1] = record[tail_pos + 1];
        record[tail_pos] = usn_bytes[0];
        record[tail_pos + 1] = usn_bytes[1];
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_record_with_tail_bytes(tail0: [u8; 2], tail1: [u8; 2]) -> [u8; 1024] {
        let mut rec = [0u8; 1024];
        rec[0..4].copy_from_slice(&FILE_RECORD_MAGIC);
        rec[0x04..0x06].copy_from_slice(&0x30u16.to_le_bytes()); // usa_offset = 48
        rec[0x06..0x08].copy_from_slice(&3u16.to_le_bytes()); // 1 USN + 2 sector fixups
        rec[510..512].copy_from_slice(&tail0);
        rec[1022..1024].copy_from_slice(&tail1);
        rec
    }

    #[test]
    fn encodes_and_restores_1024_byte_record_usa_fixup() {
        let mut rec = make_record_with_tail_bytes([0xAB, 0xCD], [0x12, 0x34]);
        encode_usa_fixup(&mut rec, 0x0042).unwrap();

        // Sector tails are replaced with USN on disk
        assert_eq!(&rec[510..512], &0x0042u16.to_le_bytes());
        assert_eq!(&rec[1022..1024], &0x0042u16.to_le_bytes());

        let usn = apply_usa_fixup(&mut rec).unwrap();
        assert_eq!(usn, 0x0042);
        assert_eq!(&rec[510..512], &[0xAB, 0xCD]);
        assert_eq!(&rec[1022..1024], &[0x12, 0x34]);
    }

    #[test]
    fn detects_torn_sector_mismatch_without_mutating_record() {
        let mut rec = make_record_with_tail_bytes([0xDE, 0xAD], [0xBE, 0xEF]);
        encode_usa_fixup(&mut rec, 0x0007).unwrap();
        // Corrupt second sector tail to simulate a torn write
        rec[1022..1024].copy_from_slice(&0x9999u16.to_le_bytes());
        let snapshot = rec;

        let err = apply_usa_fixup(&mut rec).unwrap_err();
        assert!(matches!(
            err,
            MftError::UsaFixupMismatch {
                sector_index: 1,
                expected_usn: 0x0007,
                actual_word: 0x9999,
            }
        ));
        // Must remain unmodified on error
        assert_eq!(rec, snapshot);
    }

    #[test]
    fn rejects_baad_and_invalid_magic_records() {
        let mut baad = [0u8; 1024];
        baad[0..4].copy_from_slice(&BAAD_RECORD_MAGIC);
        assert!(matches!(
            apply_usa_fixup(&mut baad),
            Err(MftError::BadRecordSignature)
        ));

        let mut zeroed = [0u8; 1024];
        assert!(matches!(
            apply_usa_fixup(&mut zeroed),
            Err(MftError::InvalidRecordSignature {
                actual: [0, 0, 0, 0]
            })
        ));
    }

    #[test]
    fn rejects_undersized_usa_count_that_skips_trailing_sectors() {
        // REV-R1-002: 1024-byte record has 2 sectors and requires usa_count == 3.
        // A corrupted usa_count == 2 would skip verifying and restoring the second 512B sector.
        let mut rec = make_record_with_tail_bytes([0x11, 0x22], [0x33, 0x44]);
        rec[0x06..0x08].copy_from_slice(&2u16.to_le_bytes());

        assert!(matches!(
            encode_usa_fixup(&mut rec, 0x0009),
            Err(MftError::InvalidUsaHeader {
                usa_count: 2,
                record_len: 1024,
                ..
            })
        ));

        // Even if sector 0 tail matches USN, apply_usa_fixup must reject undersized usa_count.
        rec[0x30..0x32].copy_from_slice(&0x0009u16.to_le_bytes());
        rec[510..512].copy_from_slice(&0x0009u16.to_le_bytes());
        assert!(matches!(
            apply_usa_fixup(&mut rec),
            Err(MftError::InvalidUsaHeader {
                usa_count: 2,
                record_len: 1024,
                ..
            })
        ));

        // 4096-byte record requires usa_count == 9 (1 USN + 8 sectors); usa_count == 3 must fail.
        let mut rec4k = [0u8; 4096];
        rec4k[0..4].copy_from_slice(&FILE_RECORD_MAGIC);
        rec4k[0x04..0x06].copy_from_slice(&0x30u16.to_le_bytes());
        rec4k[0x06..0x08].copy_from_slice(&3u16.to_le_bytes());
        assert!(matches!(
            apply_usa_fixup(&mut rec4k),
            Err(MftError::InvalidUsaHeader {
                usa_count: 3,
                record_len: 4096,
                ..
            })
        ));

        rec4k[0x06..0x08].copy_from_slice(&9u16.to_le_bytes());
        encode_usa_fixup(&mut rec4k, 0x0055).expect("valid 4096B USA count must encode");
        assert_eq!(apply_usa_fixup(&mut rec4k).unwrap(), 0x0055);
    }
}
