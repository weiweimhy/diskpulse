use core_protocol::SnapshotMeta;
use serde::{Deserialize, Serialize};

/// Default minimum hours between automatic baseline snapshots for a single volume.
pub const DEFAULT_AUTO_SNAPSHOT_INTERVAL_HOURS: u32 = 24;
/// Minimum allowed interval hours for automatic baseline snapshots.
pub const MIN_AUTO_SNAPSHOT_INTERVAL_HOURS: u32 = 1;
/// Maximum allowed interval hours for automatic baseline snapshots (30 days).
pub const MAX_AUTO_SNAPSHOT_INTERVAL_HOURS: u32 = 720;
/// Default maximum number of unpinned snapshots retained per volume during rolling pruning.
pub const DEFAULT_AUTO_SNAPSHOT_MAX_UNPINNED: usize = 15;
/// Minimum allowed unpinned snapshot retention cap per volume.
pub const MIN_AUTO_SNAPSHOT_MAX_UNPINNED: usize = 3;
/// Maximum allowed unpinned snapshot retention cap per volume.
pub const MAX_AUTO_SNAPSHOT_MAX_UNPINNED: usize = 100;

const MS_PER_HOUR: i64 = 3_600_000;

/// Per-volume automatic baseline snapshot policy (Spec 05 §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoBaselinePolicy {
    pub enabled: bool,
    pub interval_hours: u32,
    pub max_unpinned_per_volume: usize,
}

impl Default for AutoBaselinePolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_hours: DEFAULT_AUTO_SNAPSHOT_INTERVAL_HOURS,
            max_unpinned_per_volume: DEFAULT_AUTO_SNAPSHOT_MAX_UNPINNED,
        }
    }
}

impl AutoBaselinePolicy {
    /// Clamps interval hours and rolling retention count into the safe specification bounds.
    pub fn sanitized(self) -> Self {
        Self {
            enabled: self.enabled,
            interval_hours: self.interval_hours.clamp(
                MIN_AUTO_SNAPSHOT_INTERVAL_HOURS,
                MAX_AUTO_SNAPSHOT_INTERVAL_HOURS,
            ),
            max_unpinned_per_volume: self.max_unpinned_per_volume.clamp(
                MIN_AUTO_SNAPSHOT_MAX_UNPINNED,
                MAX_AUTO_SNAPSHOT_MAX_UNPINNED,
            ),
        }
    }

    /// Returns the clamped minimum interval in milliseconds.
    pub fn interval_ms(self) -> i64 {
        i64::from(self.sanitized().interval_hours) * MS_PER_HOUR
    }
}

/// Deterministic decision produced by [`evaluate_auto_baseline`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoBaselineDecision {
    /// Automatic baseline snapshots are disabled by user preference.
    SkipDisabled,
    /// A recent snapshot already exists within the configured interval window.
    SkipWithinInterval {
        latest_created_at: i64,
        remaining_ms: i64,
    },
    /// First scan for this volume (no persisted snapshots yet).
    SaveFirstBaseline,
    /// Latest snapshot is older than or equal to the configured interval.
    SaveIntervalBaseline { elapsed_ms: i64 },
}

impl AutoBaselineDecision {
    /// Returns `true` if a new unpinned automatic baseline snapshot should be persisted.
    pub const fn should_save(self) -> bool {
        matches!(
            self,
            Self::SaveFirstBaseline | Self::SaveIntervalBaseline { .. }
        )
    }
}

/// Evaluates whether a newly completed volume scan should persist an automatic unpinned baseline
/// snapshot given the existing snapshots for that volume and the current scan timestamp (`now_ms`).
pub fn evaluate_auto_baseline(
    policy: &AutoBaselinePolicy,
    existing_snapshots: &[SnapshotMeta],
    now_ms: i64,
) -> AutoBaselineDecision {
    let policy = policy.sanitized();
    if !policy.enabled {
        return AutoBaselineDecision::SkipDisabled;
    }

    let Some(latest_created_at) = existing_snapshots.iter().map(|s| s.created_at).max() else {
        return AutoBaselineDecision::SaveFirstBaseline;
    };

    let interval_ms = policy.interval_ms();
    let elapsed_ms = now_ms.saturating_sub(latest_created_at);
    if elapsed_ms >= interval_ms {
        AutoBaselineDecision::SaveIntervalBaseline { elapsed_ms }
    } else {
        let clamped_elapsed = elapsed_ms.max(0);
        AutoBaselineDecision::SkipWithinInterval {
            latest_created_at,
            remaining_ms: interval_ms.saturating_sub(clamped_elapsed),
        }
    }
}

/// Formats the human-readable automatic baseline snapshot label per Spec 05 §4.1:
/// - First scan: `"首次自动基线 (YYYY-MM-DD HH:mm)"`
/// - Interval refresh: `"自动基线 (YYYY-MM-DD HH:mm)"`
pub fn format_auto_baseline_label(
    decision: AutoBaselineDecision,
    timestamp_hm: &str,
) -> Option<String> {
    match decision {
        AutoBaselineDecision::SaveFirstBaseline => Some(format!("首次自动基线 ({timestamp_hm})")),
        AutoBaselineDecision::SaveIntervalBaseline { .. } => {
            Some(format!("自动基线 ({timestamp_hm})"))
        }
        AutoBaselineDecision::SkipDisabled | AutoBaselineDecision::SkipWithinInterval { .. } => {
            None
        }
    }
}

/// Zero-dependency UTC `"YYYY-MM-DD HH:mm"` formatter used as a deterministic fallback when local
/// SQLite time formatting is unavailable.
pub fn format_epoch_ms_utc_hm(epoch_ms: i64) -> String {
    let secs = epoch_ms.div_euclid(1_000);
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}")
}

/// Howard Hinnant's proleptic Gregorian calendar conversion from days since 1970-01-01.
fn civil_from_days(days_since_unix_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_unix_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use core_protocol::SnapshotTrigger;

    use super::*;

    fn sample_meta(id: &str, created_at: i64, is_pinned: bool) -> SnapshotMeta {
        SnapshotMeta {
            id: id.to_string(),
            volume: "C:".to_string(),
            created_at,
            trigger_type: SnapshotTrigger::AutoScan,
            label: id.to_string(),
            total_used: 1000,
            file_allocated: 900,
            ghost_bytes: 100,
            is_pinned,
        }
    }

    #[test]
    fn policy_sanitizes_interval_and_retention_bounds() {
        let low = AutoBaselinePolicy {
            enabled: true,
            interval_hours: 0,
            max_unpinned_per_volume: 1,
        }
        .sanitized();
        assert_eq!(low.interval_hours, MIN_AUTO_SNAPSHOT_INTERVAL_HOURS);
        assert_eq!(low.max_unpinned_per_volume, MIN_AUTO_SNAPSHOT_MAX_UNPINNED);

        let high = AutoBaselinePolicy {
            enabled: true,
            interval_hours: 9999,
            max_unpinned_per_volume: 500,
        }
        .sanitized();
        assert_eq!(high.interval_hours, MAX_AUTO_SNAPSHOT_INTERVAL_HOURS);
        assert_eq!(high.max_unpinned_per_volume, MAX_AUTO_SNAPSHOT_MAX_UNPINNED);
    }

    #[test]
    fn evaluate_auto_baseline_handles_first_scan_interval_skip_and_disabled() {
        let policy = AutoBaselinePolicy {
            enabled: true,
            interval_hours: 24,
            max_unpinned_per_volume: 15,
        };
        let t0 = 1_765_000_000_000_i64;

        // First scan: no existing snapshots -> SaveFirstBaseline
        let first = evaluate_auto_baseline(&policy, &[], t0);
        assert_eq!(first, AutoBaselineDecision::SaveFirstBaseline);
        assert!(first.should_save());
        assert_eq!(
            format_auto_baseline_label(first, "2026-12-09 22:50").as_deref(),
            Some("首次自动基线 (2026-12-09 22:50)")
        );

        let existing = vec![sample_meta("snap-1", t0, false)];

        // Within interval (23h 59m 59s) -> SkipWithinInterval
        let within = evaluate_auto_baseline(&policy, &existing, t0 + 24 * MS_PER_HOUR - 1_000);
        assert_eq!(
            within,
            AutoBaselineDecision::SkipWithinInterval {
                latest_created_at: t0,
                remaining_ms: 1_000,
            }
        );
        assert!(!within.should_save());
        assert_eq!(format_auto_baseline_label(within, "2026-12-10 22:49"), None);

        // Clock skew backwards (now < latest) -> SkipWithinInterval safely
        let skew = evaluate_auto_baseline(&policy, &existing, t0 - 60_000);
        assert_eq!(
            skew,
            AutoBaselineDecision::SkipWithinInterval {
                latest_created_at: t0,
                remaining_ms: 24 * MS_PER_HOUR,
            }
        );

        // Exact interval boundary (24h) -> SaveIntervalBaseline
        let exact = evaluate_auto_baseline(&policy, &existing, t0 + 24 * MS_PER_HOUR);
        assert_eq!(
            exact,
            AutoBaselineDecision::SaveIntervalBaseline {
                elapsed_ms: 24 * MS_PER_HOUR,
            }
        );
        assert!(exact.should_save());
        assert_eq!(
            format_auto_baseline_label(exact, "2026-12-10 22:50").as_deref(),
            Some("自动基线 (2026-12-10 22:50)")
        );

        // Disabled policy always skips even when no snapshots exist
        let disabled = AutoBaselinePolicy {
            enabled: false,
            ..policy
        };
        assert_eq!(
            evaluate_auto_baseline(&disabled, &[], t0),
            AutoBaselineDecision::SkipDisabled
        );
    }

    #[test]
    fn evaluate_auto_baseline_uses_newest_snapshot_regardless_of_slice_order() {
        let policy = AutoBaselinePolicy {
            enabled: true,
            interval_hours: 12,
            max_unpinned_per_volume: 10,
        };
        let t0 = 1_765_000_000_000_i64;
        let unsorted = vec![
            sample_meta("old", t0 - 48 * MS_PER_HOUR, true),
            sample_meta("recent", t0 - 2 * MS_PER_HOUR, false),
        ];

        let decision = evaluate_auto_baseline(&policy, &unsorted, t0);
        assert_eq!(
            decision,
            AutoBaselineDecision::SkipWithinInterval {
                latest_created_at: t0 - 2 * MS_PER_HOUR,
                remaining_ms: 10 * MS_PER_HOUR,
            }
        );
    }

    #[test]
    fn format_epoch_ms_utc_hm_formats_known_dates_accurately() {
        assert_eq!(format_epoch_ms_utc_hm(0), "1970-01-01 00:00");
        // 2026-12-09 14:35:00 UTC = 1796826900000 ms
        assert_eq!(
            format_epoch_ms_utc_hm(1_796_826_900_000),
            "2026-12-09 14:35"
        );
        // Leap day: 2024-02-29 23:59:00 UTC = 1709251140000 ms
        assert_eq!(
            format_epoch_ms_utc_hm(1_709_251_140_000),
            "2024-02-29 23:59"
        );
    }
}
