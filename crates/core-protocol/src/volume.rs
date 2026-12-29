use serde::{Deserialize, Serialize};

/// Strategy used to scan a volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanMode {
    /// Direct NTFS `$MFT` raw volume parsing.
    MftRaw,
    /// Parallel filesystem traversal fallback (`jwalk` + `GetCompressedFileSizeW`)
    /// for non-NTFS volumes or restricted handle environments.
    WalkFallback,
}

/// Breakdown of invisible disk usage (`ghost_bytes = total_used.saturating_sub(file_allocated)`).
///
/// Never includes visible system files such as `hiberfil.sys` or `pagefile.sys`, which are
/// already accounted for inside `file_allocated` and surfaced in `system_highlights`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhostBreakdown {
    /// Volume Shadow Copy Service (VSS) allocated storage in bytes (`0` if unavailable).
    pub vss_bytes: u64,
    /// Whether the VSS query succeeded on this volume and privilege level.
    pub vss_available: bool,
    /// Residual invisible gap (`ghost_bytes.saturating_sub(vss_bytes)`): volume reserved regions,
    /// cluster tail slack, or transient concurrent writes during scanning.
    pub unaccounted_meta_bytes: u64,
}

impl GhostBreakdown {
    /// Constructs a reconciled `GhostBreakdown` from total `ghost_bytes` and optional `vss_bytes`.
    pub const fn from_ghost_and_vss(ghost_bytes: u64, vss_bytes: Option<u64>) -> Self {
        match vss_bytes {
            Some(vss) => Self {
                vss_bytes: vss,
                vss_available: true,
                unaccounted_meta_bytes: ghost_bytes.saturating_sub(vss),
            },
            None => Self {
                vss_bytes: 0,
                vss_available: false,
                unaccounted_meta_bytes: ghost_bytes,
            },
        }
    }
}

/// Category of visible high-impact system space consumer (subset of `file_allocated`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemHighlightKind {
    Hiberfil,
    Pagefile,
    Swapfile,
    DriverStore,
    WindowsSearchIndex,
    VirtualDiskVhdx,
    NtfsMeta,
    Other,
}

/// Visible system heavyweight entry highlighted independently without double-counting.
///
/// Every entry with `included_in_file_allocated == true` is already counted in
/// `VolumeSummary::file_allocated` and must never be added on top of `file_allocated + ghost_bytes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemHighlight {
    pub kind: SystemHighlightKind,
    pub name: String,
    pub path: String,
    /// Physical allocated bytes on disk.
    pub allocated_bytes: u64,
    /// Logical file size in bytes.
    pub logical_bytes: u64,
    /// Estimated compactable sparse hole bytes (primarily for WSL2 / Docker `.vhdx` files).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compactable_hole_bytes: Option<u64>,
    /// Explicit anti-double-count marker: `true` means already included in `file_allocated`.
    pub included_in_file_allocated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl SystemHighlight {
    /// Creates a visible system highlight item marked as already included in `file_allocated`.
    pub fn visible(
        kind: SystemHighlightKind,
        name: impl Into<String>,
        path: impl Into<String>,
        allocated_bytes: u64,
        logical_bytes: u64,
    ) -> Self {
        Self {
            kind,
            name: name.into(),
            path: path.into(),
            allocated_bytes,
            logical_bytes,
            compactable_hole_bytes: None,
            included_in_file_allocated: true,
            note: None,
        }
    }
}

/// Single-volume scan summary enforcing strict conservation:
/// `total_used = file_allocated + ghost_bytes` (with saturating subtraction for transient writes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeSummary {
    /// Canonical single-volume identifier, e.g. `"C:"`.
    pub volume: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filesystem: Option<String>,
    pub scan_mode: ScanMode,
    /// Total volume capacity reported by `GetDiskFreeSpaceExW`.
    pub total_capacity: u64,
    /// Free volume bytes reported by `GetDiskFreeSpaceExW`.
    pub free_bytes: u64,
    /// Total used bytes reported by `GetDiskFreeSpaceExW`.
    pub total_used: u64,
    /// FRN-deduplicated physical allocated bytes (including `is_meta` NTFS metafiles,
    /// matching WizTree accounting).
    pub file_allocated: u64,
    /// Invisible disk gap: `total_used.saturating_sub(file_allocated)`.
    pub ghost_bytes: u64,
    /// Subset of `file_allocated` attributable to NTFS system metafiles (`$MFT`, `$LogFile`, etc.).
    pub meta_file_bytes: u64,
    pub total_files: u64,
    pub total_dirs: u64,
    /// Scan completion timestamp (Unix epoch ms).
    pub scanned_at: i64,
    pub scan_duration_ms: u64,
    pub ghost_breakdown: GhostBreakdown,
    pub system_highlights: Vec<SystemHighlight>,
}

impl VolumeSummary {
    /// Computes invisible ghost bytes with saturating subtraction to guard against
    /// tiny negative deltas caused by concurrent writes during scanning.
    #[inline]
    pub const fn compute_ghost_bytes(total_used: u64, file_allocated: u64) -> u64 {
        total_used.saturating_sub(file_allocated)
    }

    /// Validates that anti-double-count and conservation invariants hold on this summary.
    pub fn is_accounting_consistent(&self) -> bool {
        let expected_ghost = Self::compute_ghost_bytes(self.total_used, self.file_allocated);
        let expected_unaccounted = expected_ghost.saturating_sub(self.ghost_breakdown.vss_bytes);

        self.ghost_bytes == expected_ghost
            && self.meta_file_bytes <= self.file_allocated
            && self.ghost_breakdown.unaccounted_meta_bytes == expected_unaccounted
            && self
                .system_highlights
                .iter()
                .all(|item| item.included_in_file_allocated)
    }

    /// Returns the total physical bytes of visible system highlights.
    ///
    /// Note: this is a subset of `file_allocated` for UI callout display and must never be
    /// added to `file_allocated + ghost_bytes`.
    pub fn total_system_highlights_bytes(&self) -> u64 {
        self.system_highlights
            .iter()
            .map(|item| item.allocated_bytes)
            .fold(0_u64, u64::saturating_add)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ghost_breakdown_reconciles_with_and_without_vss() {
        let with_vss = GhostBreakdown::from_ghost_and_vss(10_000, Some(6_500));
        assert!(with_vss.vss_available);
        assert_eq!(with_vss.vss_bytes, 6_500);
        assert_eq!(with_vss.unaccounted_meta_bytes, 3_500);

        // Guard against transient underflow when VSS quota exceeds ghost_bytes
        let clamped = GhostBreakdown::from_ghost_and_vss(4_000, Some(5_000));
        assert_eq!(clamped.unaccounted_meta_bytes, 0);

        let without_vss = GhostBreakdown::from_ghost_and_vss(10_000, None);
        assert!(!without_vss.vss_available);
        assert_eq!(without_vss.vss_bytes, 0);
        assert_eq!(without_vss.unaccounted_meta_bytes, 10_000);
    }

    #[test]
    fn volume_summary_conservation_and_json_roundtrip() {
        let total_used = 300_000_000_000;
        let file_allocated = 282_000_000_000;
        let ghost_bytes = VolumeSummary::compute_ghost_bytes(total_used, file_allocated);

        let mut vhdx = SystemHighlight::visible(
            SystemHighlightKind::VirtualDiskVhdx,
            "WSL2 Ubuntu (ext4.vhdx)",
            r"C:\Users\dev\AppData\Local\Packages\Ubuntu\LocalState\ext4.vhdx",
            48_000_000_000,
            64_000_000_000,
        );
        vhdx.compactable_hole_bytes = Some(19_000_000_000);

        let summary = VolumeSummary {
            volume: "C:".to_string(),
            label: Some("Windows".to_string()),
            filesystem: Some("NTFS".to_string()),
            scan_mode: ScanMode::MftRaw,
            total_capacity: 512_000_000_000,
            free_bytes: 212_000_000_000,
            total_used,
            file_allocated,
            ghost_bytes,
            meta_file_bytes: 1_200_000_000,
            total_files: 680_000,
            total_dirs: 95_000,
            scanned_at: 1_765_100_000_000,
            scan_duration_ms: 1_850,
            ghost_breakdown: GhostBreakdown::from_ghost_and_vss(ghost_bytes, Some(12_000_000_000)),
            system_highlights: vec![
                SystemHighlight::visible(
                    SystemHighlightKind::Hiberfil,
                    "hiberfil.sys",
                    r"C:\hiberfil.sys",
                    12_800_000_000,
                    12_800_000_000,
                ),
                vhdx,
            ],
        };

        assert!(summary.is_accounting_consistent());
        assert_eq!(summary.ghost_bytes, 18_000_000_000);
        assert_eq!(
            summary.ghost_breakdown.unaccounted_meta_bytes,
            6_000_000_000
        );
        assert_eq!(summary.total_system_highlights_bytes(), 60_800_000_000);

        let json = serde_json::to_string(&summary).unwrap();
        let decoded: VolumeSummary = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, summary);
    }

    #[test]
    fn volume_summary_detects_double_count_or_inconsistent_ghost() {
        let mut bad = VolumeSummary {
            volume: "C:".to_string(),
            label: None,
            filesystem: Some("NTFS".to_string()),
            scan_mode: ScanMode::WalkFallback,
            total_capacity: 100,
            free_bytes: 40,
            total_used: 60,
            file_allocated: 50,
            ghost_bytes: 10,
            meta_file_bytes: 5,
            total_files: 10,
            total_dirs: 2,
            scanned_at: 0,
            scan_duration_ms: 10,
            ghost_breakdown: GhostBreakdown::from_ghost_and_vss(10, None),
            system_highlights: vec![SystemHighlight {
                kind: SystemHighlightKind::Pagefile,
                name: "pagefile.sys".to_string(),
                path: r"C:\pagefile.sys".to_string(),
                allocated_bytes: 16,
                logical_bytes: 16,
                compactable_hole_bytes: None,
                included_in_file_allocated: false,
                note: None,
            }],
        };

        assert!(!bad.is_accounting_consistent());

        bad.system_highlights[0].included_in_file_allocated = true;
        assert!(bad.is_accounting_consistent());

        // Concurrent write makes file_allocated slightly exceed total_used -> ghost saturates to 0
        assert_eq!(VolumeSummary::compute_ghost_bytes(50, 55), 0);
    }
}
