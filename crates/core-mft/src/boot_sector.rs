use serde::{Deserialize, Serialize};

use crate::error::MftError;

/// Standard size of an NTFS Volume Boot Record (VBR).
pub const BOOT_SECTOR_SIZE: usize = 512;

/// Expected 8-byte OEM identifier in an NTFS boot sector (`0x03..0x0B`).
pub const NTFS_OEM_ID: &[u8; 8] = b"NTFS    ";

/// Parsed NTFS Volume Boot Record (BPB) geometry parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NtfsBootSector {
    /// Physical or logical sector size in bytes (typically 512 or 4096).
    pub bytes_per_sector: u16,
    /// Number of sectors per cluster (supports both standard 1..=128 and Win10+ negative-exponent encoding).
    pub sectors_per_cluster: u32,
    /// Cluster size in bytes (`bytes_per_sector * sectors_per_cluster`).
    pub bytes_per_cluster: u32,
    /// Total sectors on the volume.
    pub total_sectors: u64,
    /// Starting Logical Cluster Number (LCN) of `$MFT` (Record 0).
    pub mft_lcn: u64,
    /// Starting Logical Cluster Number (LCN) of `$MFTMirr`.
    pub mft_mirror_lcn: u64,
    /// Size of each MFT FILE record in bytes (typically 1024 or 4096).
    pub mft_record_size: u32,
    /// Size of each index allocation buffer in bytes (typically 4096).
    pub index_record_size: u32,
    /// 64-bit NTFS volume serial number.
    pub volume_serial_number: u64,
}

impl NtfsBootSector {
    /// Parses and validates a 512-byte NTFS boot sector.
    pub fn parse(bytes: &[u8]) -> Result<Self, MftError> {
        if bytes.len() < BOOT_SECTOR_SIZE {
            return Err(MftError::BufferTooShort {
                context: "NTFS boot sector",
                expected: BOOT_SECTOR_SIZE,
                actual: bytes.len(),
            });
        }

        if &bytes[0x03..0x0B] != NTFS_OEM_ID {
            return Err(MftError::InvalidBootSector {
                reason: "OEM ID is not 'NTFS    '",
            });
        }

        if bytes[0x1FE] != 0x55 || bytes[0x1FF] != 0xAA {
            return Err(MftError::InvalidBootSector {
                reason: "missing 0x55AA boot sector signature",
            });
        }

        let bytes_per_sector = u16::from_le_bytes([bytes[0x0B], bytes[0x0C]]);
        if !(512..=4096).contains(&bytes_per_sector) || !bytes_per_sector.is_power_of_two() {
            return Err(MftError::InvalidBootSector {
                reason: "bytes_per_sector must be a power of two between 512 and 4096",
            });
        }

        let raw_spc = bytes[0x0D];
        let sectors_per_cluster = decode_sectors_per_cluster(raw_spc)?;
        let bytes_per_cluster = u32::from(bytes_per_sector)
            .checked_mul(sectors_per_cluster)
            .ok_or(MftError::ArithmeticOverflow {
                context: "bytes_per_cluster",
            })?;
        // NTFS maximum cluster size is 2 MiB (Windows 10 1709+); reject absurd values.
        if bytes_per_cluster == 0 || bytes_per_cluster > 2 * 1024 * 1024 {
            return Err(MftError::InvalidBootSector {
                reason: "bytes_per_cluster exceeds NTFS 2 MiB limit",
            });
        }

        let total_sectors = read_u64_le(bytes, 0x28);
        if total_sectors == 0 {
            return Err(MftError::InvalidBootSector {
                reason: "total_sectors is zero",
            });
        }

        let mft_lcn = read_u64_le(bytes, 0x30);
        let mft_mirror_lcn = read_u64_le(bytes, 0x38);

        let raw_mft_record = bytes[0x40] as i8;
        let mft_record_size = decode_record_size(raw_mft_record, bytes_per_cluster)?;
        if !(512..=65536).contains(&mft_record_size) || !mft_record_size.is_power_of_two() {
            return Err(MftError::InvalidBootSector {
                reason: "mft_record_size must be a power of two between 512 and 65536",
            });
        }

        let raw_index_record = bytes[0x44] as i8;
        let index_record_size = decode_record_size(raw_index_record, bytes_per_cluster)?;
        if !(512..=1024 * 1024).contains(&index_record_size) || !index_record_size.is_power_of_two()
        {
            return Err(MftError::InvalidBootSector {
                reason: "index_record_size is out of valid NTFS range",
            });
        }

        let volume_serial_number = read_u64_le(bytes, 0x48);

        Ok(Self {
            bytes_per_sector,
            sectors_per_cluster,
            bytes_per_cluster,
            total_sectors,
            mft_lcn,
            mft_mirror_lcn,
            mft_record_size,
            index_record_size,
            volume_serial_number,
        })
    }

    /// Returns the starting byte offset of `$MFT` Record 0 on the volume.
    pub fn mft_start_offset(&self) -> Result<u64, MftError> {
        self.mft_lcn
            .checked_mul(u64::from(self.bytes_per_cluster))
            .ok_or(MftError::ArithmeticOverflow {
                context: "mft_start_offset",
            })
    }

    /// Returns the total volume size in bytes (`total_sectors * bytes_per_sector`).
    pub fn total_volume_bytes(&self) -> Result<u64, MftError> {
        self.total_sectors
            .checked_mul(u64::from(self.bytes_per_sector))
            .ok_or(MftError::ArithmeticOverflow {
                context: "total_volume_bytes",
            })
    }
}

fn decode_sectors_per_cluster(raw: u8) -> Result<u32, MftError> {
    if raw == 0 {
        return Err(MftError::InvalidBootSector {
            reason: "sectors_per_cluster is zero",
        });
    }
    if raw <= 128 {
        if !raw.is_power_of_two() {
            return Err(MftError::InvalidBootSector {
                reason: "sectors_per_cluster must be a power of two",
            });
        }
        return Ok(u32::from(raw));
    }
    // Windows 10+ large clusters: 0xF4..=0xFF encodes 2^(256 - raw) = 2^(-signed_i8).
    let signed = raw as i8;
    if (-12..=-1).contains(&signed) {
        let shift = (-signed) as u32;
        return Ok(1u32 << shift);
    }
    Err(MftError::InvalidBootSector {
        reason: "unsupported sectors_per_cluster encoding",
    })
}

fn decode_record_size(raw: i8, bytes_per_cluster: u32) -> Result<u32, MftError> {
    if raw > 0 {
        return (raw as u32)
            .checked_mul(bytes_per_cluster)
            .ok_or(MftError::ArithmeticOverflow {
                context: "record_size",
            });
    }
    if raw < 0 {
        let shift = i32::from(raw).unsigned_abs();
        if shift > 20 {
            return Err(MftError::InvalidBootSector {
                reason: "negative record size shift exceeds valid range",
            });
        }
        return Ok(1u32 << shift);
    }
    Err(MftError::InvalidBootSector {
        reason: "clusters_per_record is zero",
    })
}

#[inline]
fn read_u64_le(bytes: &[u8], offset: usize) -> u64 {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&bytes[offset..offset + 8]);
    u64::from_le_bytes(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_standard_boot_sector() -> [u8; 512] {
        let mut buf = [0u8; 512];
        buf[0x03..0x0B].copy_from_slice(NTFS_OEM_ID);
        buf[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
        buf[0x0D] = 8; // 4096-byte clusters
        buf[0x28..0x30].copy_from_slice(&200_000u64.to_le_bytes());
        buf[0x30..0x38].copy_from_slice(&4u64.to_le_bytes()); // MFT at LCN 4
        buf[0x38..0x40].copy_from_slice(&16u64.to_le_bytes());
        buf[0x40] = (-10i8) as u8; // 1024-byte MFT record
        buf[0x44] = 1u8; // 1 cluster (4096 bytes) index record
        buf[0x48..0x50].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        buf[0x1FE] = 0x55;
        buf[0x1FF] = 0xAA;
        buf
    }

    #[test]
    fn parses_standard_4k_cluster_1k_record_boot_sector() {
        let raw = build_standard_boot_sector();
        let bpb = NtfsBootSector::parse(&raw).unwrap();
        assert_eq!(bpb.bytes_per_sector, 512);
        assert_eq!(bpb.sectors_per_cluster, 8);
        assert_eq!(bpb.bytes_per_cluster, 4096);
        assert_eq!(bpb.mft_lcn, 4);
        assert_eq!(bpb.mft_record_size, 1024);
        assert_eq!(bpb.index_record_size, 4096);
        assert_eq!(bpb.mft_start_offset().unwrap(), 16_384);
        assert_eq!(bpb.volume_serial_number, 0x1122_3344_5566_7788);
    }

    #[test]
    fn parses_large_cluster_and_4k_record_boot_sector() {
        let mut raw = build_standard_boot_sector();
        raw[0x0D] = (-10i8) as u8; // 2^10 = 1024 sectors -> 512 KiB cluster
        raw[0x40] = (-12i8) as u8; // 4096-byte MFT record
        let bpb = NtfsBootSector::parse(&raw).unwrap();
        assert_eq!(bpb.sectors_per_cluster, 1024);
        assert_eq!(bpb.bytes_per_cluster, 512 * 1024);
        assert_eq!(bpb.mft_record_size, 4096);
    }

    #[test]
    fn rejects_non_ntfs_or_corrupt_boot_sector() {
        let mut raw = build_standard_boot_sector();
        raw[0x03..0x0B].copy_from_slice(b"EXFAT   ");
        assert!(matches!(
            NtfsBootSector::parse(&raw),
            Err(MftError::InvalidBootSector { .. })
        ));

        let mut bad_sig = build_standard_boot_sector();
        bad_sig[0x1FF] = 0x00;
        assert!(matches!(
            NtfsBootSector::parse(&bad_sig),
            Err(MftError::InvalidBootSector { .. })
        ));

        assert!(matches!(
            NtfsBootSector::parse(&[0u8; 64]),
            Err(MftError::BufferTooShort { .. })
        ));
    }
}
