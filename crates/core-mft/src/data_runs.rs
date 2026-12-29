use serde::{Deserialize, Serialize};

use crate::error::MftError;

/// A single decoded NTFS non-resident Data Run mapping a contiguous VCN range
/// to either a physical LCN on the volume or a sparse hole (`lcn: None`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataRun {
    /// Starting Virtual Cluster Number (VCN) for this run.
    pub vcn_start: u64,
    /// Number of clusters covered by this run (always `> 0`).
    pub cluster_count: u64,
    /// Physical Logical Cluster Number (LCN), or `None` for a sparse run.
    pub lcn: Option<u64>,
}

impl DataRun {
    /// Returns `true` when this run represents an unallocated sparse region.
    #[inline]
    pub const fn is_sparse(&self) -> bool {
        self.lcn.is_none()
    }

    /// Returns the exclusive ending VCN (`vcn_start + cluster_count`).
    #[inline]
    pub const fn vcn_end(&self) -> Option<u64> {
        self.vcn_start.checked_add(self.cluster_count)
    }
}

/// Decodes an NTFS Data Run byte sequence starting at `starting_vcn`.
///
/// Handles variable-width unsigned cluster lengths (`1..=8` bytes), signed two's-complement
/// relative LCN deltas (`1..=8` bytes, including negative backward jumps), and sparse runs
/// (`off_size == 0`, which leave the running LCN anchor unchanged).
pub fn parse_data_runs(bytes: &[u8], starting_vcn: u64) -> Result<Vec<DataRun>, MftError> {
    let mut runs = Vec::new();
    let mut pos = 0usize;
    let mut current_lcn: i64 = 0;
    let mut current_vcn = starting_vcn;

    loop {
        if pos >= bytes.len() {
            return Err(MftError::InvalidDataRun {
                reason: "data run list terminated without 0x00 sentinel",
            });
        }

        let header = bytes[pos];
        pos += 1;
        if header == 0 {
            break;
        }

        let len_size = usize::from(header & 0x0F);
        let off_size = usize::from((header >> 4) & 0x0F);

        if len_size == 0 || len_size > 8 || off_size > 8 {
            return Err(MftError::InvalidDataRun {
                reason: "invalid length or offset byte-width nibble in data run header",
            });
        }

        let needed = len_size + off_size;
        if pos + needed > bytes.len() {
            return Err(MftError::InvalidDataRun {
                reason: "truncated data run payload",
            });
        }

        let mut len_buf = [0u8; 8];
        len_buf[..len_size].copy_from_slice(&bytes[pos..pos + len_size]);
        let cluster_count = u64::from_le_bytes(len_buf);
        pos += len_size;

        if cluster_count == 0 {
            return Err(MftError::InvalidDataRun {
                reason: "data run has zero cluster length",
            });
        }

        let lcn = if off_size == 0 {
            // Sparse run: no physical clusters allocated; anchor LCN stays unchanged.
            None
        } else {
            let sign_byte = if (bytes[pos + off_size - 1] & 0x80) != 0 {
                0xFF
            } else {
                0x00
            };
            let mut off_buf = [sign_byte; 8];
            off_buf[..off_size].copy_from_slice(&bytes[pos..pos + off_size]);
            let delta = i64::from_le_bytes(off_buf);
            pos += off_size;

            current_lcn = current_lcn
                .checked_add(delta)
                .ok_or(MftError::InvalidDataRun {
                    reason: "signed LCN delta overflowed i64",
                })?;
            if current_lcn < 0 {
                return Err(MftError::InvalidDataRun {
                    reason: "resolved LCN became negative",
                });
            }
            Some(current_lcn as u64)
        };

        runs.push(DataRun {
            vcn_start: current_vcn,
            cluster_count,
            lcn,
        });

        current_vcn =
            current_vcn
                .checked_add(cluster_count)
                .ok_or(MftError::ArithmeticOverflow {
                    context: "data run VCN advance",
                })?;
    }

    Ok(runs)
}

/// Sums the cluster counts of all non-sparse (physically allocated) runs.
pub fn non_sparse_cluster_count(runs: &[DataRun]) -> Result<u64, MftError> {
    let mut total = 0u64;
    for run in runs {
        if !run.is_sparse() {
            total = total
                .checked_add(run.cluster_count)
                .ok_or(MftError::ArithmeticOverflow {
                    context: "non_sparse_cluster_count",
                })?;
        }
    }
    Ok(total)
}

/// Translates a Virtual Cluster Number (`vcn`) to its physical LCN using `runs`.
///
/// - `Ok(Some(lcn))` means the VCN maps to physical cluster `lcn`.
/// - `Ok(None)` means the VCN falls inside a sparse run.
/// - `Err(MftError::UnmappedVcn { vcn })` means no run covers `vcn`.
pub fn map_vcn_to_lcn(runs: &[DataRun], vcn: u64) -> Result<Option<u64>, MftError> {
    for run in runs {
        let vcn_end = run.vcn_end().ok_or(MftError::ArithmeticOverflow {
            context: "data run vcn_end",
        })?;
        if vcn >= run.vcn_start && vcn < vcn_end {
            return match run.lcn {
                Some(base_lcn) => {
                    let offset = vcn - run.vcn_start;
                    let resolved =
                        base_lcn
                            .checked_add(offset)
                            .ok_or(MftError::ArithmeticOverflow {
                                context: "vcn_to_lcn",
                            })?;
                    Ok(Some(resolved))
                }
                None => Ok(None),
            };
        }
    }
    Err(MftError::UnmappedVcn { vcn })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_positive_sparse_and_negative_delta_runs() {
        // Run 1: len=16 (1 byte: 0x10), lcn=+1024 (2 bytes: 0x00, 0x04) -> header 0x21
        // Run 2 (sparse): len=8 (1 byte: 0x08), off=0 bytes -> header 0x01
        // Run 3 (backward): len=4 (1 byte: 0x04), delta=-512 (2 bytes: 0x00, 0xFE) -> header 0x21
        // Sentinel: 0x00
        let raw = [
            0x21, 0x10, 0x00, 0x04, // LCN 1024, count 16
            0x01, 0x08, // Sparse, count 8 (anchor stays 1024)
            0x21, 0x04, 0x00, 0xFE, // LCN 1024 - 512 = 512, count 4
            0x00,
        ];

        let runs = parse_data_runs(&raw, 0).unwrap();
        assert_eq!(
            runs,
            vec![
                DataRun {
                    vcn_start: 0,
                    cluster_count: 16,
                    lcn: Some(1024),
                },
                DataRun {
                    vcn_start: 16,
                    cluster_count: 8,
                    lcn: None,
                },
                DataRun {
                    vcn_start: 24,
                    cluster_count: 4,
                    lcn: Some(512),
                },
            ]
        );
        assert_eq!(non_sparse_cluster_count(&runs).unwrap(), 20);
        assert_eq!(map_vcn_to_lcn(&runs, 0).unwrap(), Some(1024));
        assert_eq!(map_vcn_to_lcn(&runs, 15).unwrap(), Some(1039));
        assert_eq!(map_vcn_to_lcn(&runs, 20).unwrap(), None);
        assert_eq!(map_vcn_to_lcn(&runs, 26).unwrap(), Some(514));
        assert!(matches!(
            map_vcn_to_lcn(&runs, 28),
            Err(MftError::UnmappedVcn { vcn: 28 })
        ));
    }

    #[test]
    fn decodes_single_byte_negative_delta_and_nonzero_starting_vcn() {
        // Run 1: len=2, lcn=+100 (0x64) -> header 0x11
        // Run 2: len=3, delta=-1 (0xFF) -> LCN 99 -> header 0x11
        let raw = [0x11, 0x02, 0x64, 0x11, 0x03, 0xFF, 0x00];
        let runs = parse_data_runs(&raw, 40).unwrap();
        assert_eq!(runs[0].vcn_start, 40);
        assert_eq!(runs[0].lcn, Some(100));
        assert_eq!(runs[1].vcn_start, 42);
        assert_eq!(runs[1].lcn, Some(99));
    }

    #[test]
    fn rejects_negative_resolved_lcn_and_truncated_runs() {
        // Delta = -10 from anchor 0 -> negative LCN
        let neg = [0x11, 0x01, 0xF6, 0x00];
        assert!(matches!(
            parse_data_runs(&neg, 0),
            Err(MftError::InvalidDataRun { .. })
        ));

        // Missing sentinel
        let trunc = [0x11, 0x02, 0x05];
        assert!(matches!(
            parse_data_runs(&trunc, 0),
            Err(MftError::InvalidDataRun { .. })
        ));

        // Zero length nibble
        let zero_len = [0x10, 0x05, 0x00];
        assert!(matches!(
            parse_data_runs(&zero_len, 0),
            Err(MftError::InvalidDataRun { .. })
        ));
    }
}
