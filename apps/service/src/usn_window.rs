//! Deterministic 10-minute / 1-hour rolling time-window tracker and surge alert evaluator
//! for `DiskPulseService` (Spec 07 §5.1–5.2).
//!
//! All time-dependent methods take an explicit `now_ms: i64` parameter so unit tests can advance
//! or jump the clock deterministically without `std::thread::sleep`.

use std::collections::HashMap;
use std::path::Path;

use core_mft::FRN_ROOT_DIR;
use core_protocol::{SurgeContributor, SurgeDetectionConfig, SurgeWindowKind, UsnSurgeAlert};

pub const TEN_MIN_SLOTS: usize = 60;
pub const TEN_MIN_STEP_SECS: i64 = 10;
pub const ONE_HOUR_SLOTS: usize = 60;
pub const ONE_HOUR_STEP_SECS: i64 = 60;
pub const MAX_BUCKET_DIRS: usize = 256;

pub const LOW_FREE_SPACE_ACCELERATION_FREE_BYTES: u64 = 10 * 1024 * 1024 * 1024; // 10 GiB
pub const LOW_FREE_SPACE_10M_THRESHOLD_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB
pub const SURGE_ESCALATION_STEP_BYTES: i64 = 2 * 1024 * 1024 * 1024; // 2 GiB

const FRN48_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

/// Single time-slice bucket inside a rolling window ring buffer.
#[derive(Debug, Clone, Default)]
pub struct WindowBucket {
    pub occupied: bool,
    pub bucket_epoch_sec: i64,
    pub net_allocated_delta: i64,
    pub gross_written_bytes: u64,
    pub events_count: u64,
    pub dir_net_deltas: HashMap<u64, i64>,
}

impl WindowBucket {
    fn clear(&mut self) {
        self.occupied = false;
        self.bucket_epoch_sec = 0;
        self.net_allocated_delta = 0;
        self.gross_written_bytes = 0;
        self.events_count = 0;
        self.dir_net_deltas.clear();
    }

    fn record_dir_delta(&mut self, dir_frn48: u64, alloc_delta: i64) {
        let key = dir_frn48 & FRN48_MASK;
        let entry = self.dir_net_deltas.entry(key).or_insert(0);
        *entry = entry.saturating_add(alloc_delta);

        if self.dir_net_deltas.len() > MAX_BUCKET_DIRS {
            self.enforce_dir_cap();
        }
    }

    fn enforce_dir_cap(&mut self) {
        if self.dir_net_deltas.len() <= MAX_BUCKET_DIRS {
            return;
        }
        // Keep Top 255 by |delta| (never evicting FRN_ROOT_DIR), folding the overflow into ROOT.
        let mut non_root: Vec<(u64, i64)> = self
            .dir_net_deltas
            .iter()
            .filter(|(&frn, _)| frn != FRN_ROOT_DIR)
            .map(|(&frn, &delta)| (frn, delta))
            .collect();

        non_root.sort_unstable_by(|a, b| {
            b.1.unsigned_abs()
                .cmp(&a.1.unsigned_abs())
                .then_with(|| a.0.cmp(&b.0))
        });

        let keep_non_root = MAX_BUCKET_DIRS - 1;
        if non_root.len() <= keep_non_root {
            return;
        }

        let mut overflow_sum: i64 = self.dir_net_deltas.get(&FRN_ROOT_DIR).copied().unwrap_or(0);
        for &(frn, delta) in &non_root[keep_non_root..] {
            self.dir_net_deltas.remove(&frn);
            overflow_sum = overflow_sum.saturating_add(delta);
        }
        self.dir_net_deltas.insert(FRN_ROOT_DIR, overflow_sum);
    }
}

/// Generic ring buffer for a single rolling time window (`10m` or `1h`).
#[derive(Debug, Clone)]
pub struct WindowRing {
    step_secs: i64,
    buckets: Vec<WindowBucket>,
}

impl WindowRing {
    pub fn new(slot_count: usize, step_secs: i64) -> Self {
        Self {
            step_secs: step_secs.max(1),
            buckets: vec![WindowBucket::default(); slot_count.max(1)],
        }
    }

    /// Clears any stale or clock-rewound slots relative to `now_ms`.
    pub fn prune_expired(&mut self, now_ms: i64) {
        let now_sec = now_ms.div_euclid(1000);
        let cur_bucket_idx = now_sec.div_euclid(self.step_secs);
        let slot_count = self.buckets.len() as i64;

        for slot in &mut self.buckets {
            if !slot.occupied {
                continue;
            }
            let slot_bucket_idx = slot.bucket_epoch_sec.div_euclid(self.step_secs);
            let forward_age = cur_bucket_idx.saturating_sub(slot_bucket_idx);
            let backward_jump = slot_bucket_idx.saturating_sub(cur_bucket_idx);
            if forward_age >= slot_count || backward_jump > 1 {
                slot.clear();
            }
        }
    }

    /// Records a single physical delta into the slot corresponding to `now_ms`.
    pub fn record_delta(&mut self, now_ms: i64, dir_frn48: u64, alloc_delta: i64) {
        self.prune_expired(now_ms);
        let now_sec = now_ms.div_euclid(1000);
        let cur_bucket_idx = now_sec.div_euclid(self.step_secs);
        let epoch_sec = cur_bucket_idx.saturating_mul(self.step_secs);
        let slot_idx = cur_bucket_idx.rem_euclid(self.buckets.len() as i64) as usize;

        let slot = &mut self.buckets[slot_idx];
        if !slot.occupied || slot.bucket_epoch_sec != epoch_sec {
            slot.clear();
            slot.occupied = true;
            slot.bucket_epoch_sec = epoch_sec;
        }

        slot.net_allocated_delta = slot.net_allocated_delta.saturating_add(alloc_delta);
        if alloc_delta > 0 {
            slot.gross_written_bytes = slot.gross_written_bytes.saturating_add(alloc_delta as u64);
        }
        slot.events_count = slot.events_count.saturating_add(1);
        if alloc_delta != 0 {
            slot.record_dir_delta(dir_frn48, alloc_delta);
        }
    }

    /// Aggregates net bytes, gross written bytes, event count, and positive top directory deltas.
    pub fn aggregate(&mut self, now_ms: i64) -> (i64, u64, u64, Vec<(u64, i64)>) {
        self.prune_expired(now_ms);
        let mut net_bytes: i64 = 0;
        let mut gross_bytes: u64 = 0;
        let mut events: u64 = 0;
        let mut dir_totals: HashMap<u64, i64> = HashMap::new();

        for slot in &self.buckets {
            if !slot.occupied {
                continue;
            }
            net_bytes = net_bytes.saturating_add(slot.net_allocated_delta);
            gross_bytes = gross_bytes.saturating_add(slot.gross_written_bytes);
            events = events.saturating_add(slot.events_count);
            for (&frn, &delta) in &slot.dir_net_deltas {
                let entry = dir_totals.entry(frn).or_insert(0);
                *entry = entry.saturating_add(delta);
            }
        }

        let mut positive_dirs: Vec<(u64, i64)> = dir_totals
            .into_iter()
            .filter(|&(_, delta)| delta > 0)
            .collect();
        positive_dirs.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        (net_bytes, gross_bytes, events, positive_dirs)
    }
}

/// Aggregated view of both 10-minute and 1-hour windows at a given timestamp.
#[derive(Debug, Clone, Default)]
pub struct RollingWindowSnapshot {
    pub window_10m_net_bytes: i64,
    pub window_10m_gross_bytes: u64,
    pub window_10m_events: u64,
    pub window_1h_net_bytes: i64,
    pub window_1h_gross_bytes: u64,
    pub window_1h_events: u64,
    pub top_10m_dir_deltas: Vec<(u64, i64)>,
    pub top_1h_dir_deltas: Vec<(u64, i64)>,
}

/// Dual-horizon rolling window tracker (`TenMinutes` + `OneHour`) per monitored volume.
#[derive(Debug, Clone)]
pub struct RollingWindowTracker {
    ten_min: WindowRing,
    one_hour: WindowRing,
}

impl Default for RollingWindowTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl RollingWindowTracker {
    pub fn new() -> Self {
        Self {
            ten_min: WindowRing::new(TEN_MIN_SLOTS, TEN_MIN_STEP_SECS),
            one_hour: WindowRing::new(ONE_HOUR_SLOTS, ONE_HOUR_STEP_SECS),
        }
    }

    pub fn record_delta(&mut self, now_ms: i64, dir_frn48: u64, alloc_delta: i64) {
        self.ten_min.record_delta(now_ms, dir_frn48, alloc_delta);
        self.one_hour.record_delta(now_ms, dir_frn48, alloc_delta);
    }

    pub fn snapshot(&mut self, now_ms: i64) -> RollingWindowSnapshot {
        let (n10, g10, e10, top10) = self.ten_min.aggregate(now_ms);
        let (n1h, g1h, e1h, top1h) = self.one_hour.aggregate(now_ms);
        RollingWindowSnapshot {
            window_10m_net_bytes: n10,
            window_10m_gross_bytes: g10,
            window_10m_events: e10,
            window_1h_net_bytes: n1h,
            window_1h_gross_bytes: g1h,
            window_1h_events: e1h,
            top_10m_dir_deltas: top10,
            top_1h_dir_deltas: top1h,
        }
    }
}

/// Normalizes a Windows path for case-insensitive segment/prefix exemption checks.
pub fn normalize_alert_path(raw: &str) -> String {
    let trimmed = raw.trim().replace('/', "\\");
    let stripped = trimmed.strip_prefix(r"\\?\").unwrap_or(&trimmed);
    stripped.trim_end_matches('\\').to_ascii_lowercase()
}

fn path_matches_prefix(norm_path: &str, norm_prefix: &str) -> bool {
    if norm_prefix.is_empty() {
        return false;
    }
    if norm_path == norm_prefix {
        return true;
    }
    norm_path
        .strip_prefix(norm_prefix)
        .is_some_and(|rest| rest.starts_with('\\'))
}

fn path_contains_segment(norm_path: &str, segment_lower: &str) -> bool {
    norm_path.split('\\').any(|seg| seg == segment_lower)
}

/// Returns `true` when `path` falls inside DiskPulse's own quarantine/cache directories,
/// `$Recycle.Bin`, `System Volume Information`, or any user-configured `ignored_alert_prefixes`
/// (Spec 07 §5.2: still updates tree & VolumeSummary, excluded from surge alert windows).
pub fn is_alert_exempt_path(
    path: &str,
    service_cache_dir: &Path,
    ignored_alert_prefixes: &[String],
) -> bool {
    let norm = normalize_alert_path(path);
    if norm.is_empty() {
        return false;
    }

    if path_contains_segment(&norm, ".diskpulsequarantine")
        || path_contains_segment(&norm, "$recycle.bin")
        || path_contains_segment(&norm, "system volume information")
        || path_contains_segment(&norm, "$extend")
    {
        return true;
    }

    let cache_norm = normalize_alert_path(&service_cache_dir.to_string_lossy());
    if path_matches_prefix(&norm, &cache_norm) {
        return true;
    }

    if norm.contains(r"\programdata\diskpulse\cache") {
        return true;
    }

    for raw_prefix in ignored_alert_prefixes {
        let prefix_norm = normalize_alert_path(raw_prefix);
        if path_matches_prefix(&norm, &prefix_norm) {
            return true;
        }
    }

    false
}

#[derive(Debug, Clone, Copy)]
struct CooldownRecord {
    last_alert_at_ms: i64,
    last_alert_net_bytes: i64,
}

/// Evaluates rolling window snapshots against [`SurgeDetectionConfig`] with low-free-space
/// acceleration, per-`(volume, window_kind)` cooldowns, and `+2 GiB` escalation (Spec 07 §5.2).
#[derive(Debug, Default)]
pub struct SurgeAlertEvaluator {
    cooldowns: HashMap<(String, SurgeWindowKind), CooldownRecord>,
    seq: u64,
}

impl SurgeAlertEvaluator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Evaluates `window_snap` and emits zero or more new [`UsnSurgeAlert`] entries.
    pub fn evaluate<F>(
        &mut self,
        now_ms: i64,
        volume: &str,
        volume_free_bytes: u64,
        window_snap: &RollingWindowSnapshot,
        config: &SurgeDetectionConfig,
        mut resolve_dir_path: F,
    ) -> Vec<UsnSurgeAlert>
    where
        F: FnMut(u64) -> Option<String>,
    {
        if !config.enabled {
            return Vec::new();
        }

        let thresh_10m = config
            .surge_10m_threshold_bytes
            .clamp(256 * 1024 * 1024, 100 * 1024 * 1024 * 1024);
        let thresh_1h = config
            .surge_1h_threshold_bytes
            .clamp(512 * 1024 * 1024, 500 * 1024 * 1024 * 1024);
        let cooldown_ms = i64::from(config.cooldown_secs.clamp(60, 3600)) * 1000;

        let mut alerts = Vec::new();

        // 1. 10-minute rule + low-free-space acceleration rule (< 10 GiB free && >= 1 GiB in 10m).
        let ten_m_net = window_snap.window_10m_net_bytes;
        let triggered_10m_threshold = if ten_m_net >= 0 && (ten_m_net as u64) >= thresh_10m {
            Some(thresh_10m)
        } else if volume_free_bytes < LOW_FREE_SPACE_ACCELERATION_FREE_BYTES
            && ten_m_net >= 0
            && (ten_m_net as u64) >= LOW_FREE_SPACE_10M_THRESHOLD_BYTES
        {
            Some(LOW_FREE_SPACE_10M_THRESHOLD_BYTES)
        } else {
            None
        };

        if let Some(threshold_bytes) = triggered_10m_threshold {
            if self.can_emit(
                now_ms,
                volume,
                SurgeWindowKind::TenMinutes,
                ten_m_net,
                cooldown_ms,
            ) {
                let contributors = Self::build_top_contributors(
                    &window_snap.top_10m_dir_deltas,
                    &mut resolve_dir_path,
                );
                alerts.push(self.make_alert(
                    now_ms,
                    volume,
                    SurgeWindowKind::TenMinutes,
                    ten_m_net,
                    threshold_bytes,
                    volume_free_bytes,
                    contributors,
                ));
            }
        }

        // 2. 1-hour sustained growth rule.
        let one_h_net = window_snap.window_1h_net_bytes;
        if one_h_net >= 0
            && (one_h_net as u64) >= thresh_1h
            && self.can_emit(
                now_ms,
                volume,
                SurgeWindowKind::OneHour,
                one_h_net,
                cooldown_ms,
            )
        {
            let contributors =
                Self::build_top_contributors(&window_snap.top_1h_dir_deltas, &mut resolve_dir_path);
            alerts.push(self.make_alert(
                now_ms,
                volume,
                SurgeWindowKind::OneHour,
                one_h_net,
                thresh_1h,
                volume_free_bytes,
                contributors,
            ));
        }

        alerts
    }

    fn can_emit(
        &mut self,
        now_ms: i64,
        volume: &str,
        kind: SurgeWindowKind,
        net_bytes: i64,
        cooldown_ms: i64,
    ) -> bool {
        let key = (volume.to_ascii_uppercase(), kind);
        if let Some(&rec) = self.cooldowns.get(&key) {
            let elapsed = now_ms.saturating_sub(rec.last_alert_at_ms);
            if elapsed >= 0 && elapsed < cooldown_ms {
                // Within cooldown: only re-emit on >= +2 GiB escalation above previous watermark.
                if net_bytes
                    < rec
                        .last_alert_net_bytes
                        .saturating_add(SURGE_ESCALATION_STEP_BYTES)
                {
                    return false;
                }
            }
        }
        self.cooldowns.insert(
            key,
            CooldownRecord {
                last_alert_at_ms: now_ms,
                last_alert_net_bytes: net_bytes,
            },
        );
        true
    }

    fn build_top_contributors<F>(
        top_dirs: &[(u64, i64)],
        resolve_dir_path: &mut F,
    ) -> Vec<SurgeContributor>
    where
        F: FnMut(u64) -> Option<String>,
    {
        top_dirs
            .iter()
            .take(3)
            .map(|&(frn, delta_bytes)| {
                let path = resolve_dir_path(frn)
                    .filter(|p| !p.trim().is_empty())
                    .unwrap_or_else(|| format!("<已清理目录 #{frn}>"));
                SurgeContributor {
                    frn,
                    path,
                    delta_bytes,
                }
            })
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn make_alert(
        &mut self,
        now_ms: i64,
        volume: &str,
        window_kind: SurgeWindowKind,
        net_delta_bytes: i64,
        threshold_bytes: u64,
        volume_free_bytes: u64,
        top_contributors: Vec<SurgeContributor>,
    ) -> UsnSurgeAlert {
        self.seq = self.seq.saturating_add(1);
        let kind_tag = match window_kind {
            SurgeWindowKind::TenMinutes => "10m",
            SurgeWindowKind::OneHour => "1h",
        };
        let drive_tag = volume.trim_end_matches(':');
        UsnSurgeAlert {
            alert_id: format!("surge-{drive_tag}-{kind_tag}-{now_ms}-{}", self.seq),
            volume: volume.to_string(),
            window_kind,
            detected_at_ms: now_ms,
            net_delta_bytes,
            threshold_bytes,
            volume_free_bytes,
            top_contributors,
            acknowledged: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: i64 = 1024 * 1024 * 1024;

    #[test]
    fn rolling_window_expires_sleep_wakeup_and_clock_rewind_cleanly() {
        let mut tracker = RollingWindowTracker::new();
        let t0 = 1_700_000_000_000i64;
        tracker.record_delta(t0, 100, 1_500_000_000);
        let snap0 = tracker.snapshot(t0 + 5_000);
        assert_eq!(snap0.window_10m_net_bytes, 1_500_000_000);
        assert_eq!(snap0.window_1h_net_bytes, 1_500_000_000);

        // Advance 11 minutes (past 10m window, still inside 1h window)
        let t_11m = t0 + 11 * 60 * 1000;
        let snap_11m = tracker.snapshot(t_11m);
        assert_eq!(snap_11m.window_10m_net_bytes, 0);
        assert_eq!(snap_11m.window_1h_net_bytes, 1_500_000_000);

        // Sleep wakeup: advance 2 hours -> both windows must reset to 0.
        let t_2h = t0 + 2 * 3600 * 1000;
        let snap_2h = tracker.snapshot(t_2h);
        assert_eq!(snap_2h.window_10m_net_bytes, 0);
        assert_eq!(snap_2h.window_1h_net_bytes, 0);

        // Clock rewind beyond 1 slot must also clear stale slots.
        tracker.record_delta(t_2h, 200, 500_000);
        let snap_rewind = tracker.snapshot(t_2h - 120_000);
        assert_eq!(snap_rewind.window_10m_net_bytes, 0);
        assert_eq!(snap_rewind.window_1h_net_bytes, 0);
    }

    #[test]
    fn window_bucket_caps_dir_entries_at_256_folding_overflow_into_root() {
        let mut tracker = RollingWindowTracker::new();
        let t0 = 1_700_000_000_000i64;
        for i in 1..=300u64 {
            let frn = 1000 + i;
            tracker.record_delta(t0, frn, (i as i64) * 1024);
        }
        let snap = tracker.snapshot(t0);
        let expected_total: i64 = (1..=300i64).map(|i| i * 1024).sum();
        assert_eq!(snap.window_10m_net_bytes, expected_total);
        // Overflow (1..=45) folds into FRN_ROOT_DIR (5), while top non-root entries remain 1300, 1299, 1298.
        assert_eq!(snap.top_10m_dir_deltas[0].0, FRN_ROOT_DIR);
        assert_eq!(snap.top_10m_dir_deltas[1].0, 1300);
        assert_eq!(snap.top_10m_dir_deltas[2].0, 1299);
        assert_eq!(snap.top_10m_dir_deltas[3].0, 1298);
        assert!(tracker
            .ten_min
            .buckets
            .iter()
            .all(|b| b.dir_net_deltas.len() <= MAX_BUCKET_DIRS));
    }

    #[test]
    fn surge_evaluator_enforces_thresholds_cooldown_escalation_and_low_free_space() {
        let mut eval = SurgeAlertEvaluator::new();
        let mut tracker = RollingWindowTracker::new();
        let cfg = SurgeDetectionConfig::default(); // 2 GiB / 10m, 5 GiB / 1h, 900s cooldown
        let t0 = 1_700_000_000_000i64;

        // 1. Delete does not count toward gross written; net must cross 2 GiB to fire 10m alert.
        tracker.record_delta(t0, 100, -GIB);
        tracker.record_delta(t0 + 1_000, 100, 3 * GIB); // net = +2 GiB, gross = +3 GiB
        let snap1 = tracker.snapshot(t0 + 1_000);
        assert_eq!(snap1.window_10m_net_bytes, 2 * GIB);
        assert_eq!(snap1.window_10m_gross_bytes, (3 * GIB) as u64);

        let a1 = eval.evaluate(t0 + 1_000, "C:", 50 * GIB as u64, &snap1, &cfg, |frn| {
            (frn == 100).then(|| r"C:\Users\Alice\Downloads".to_string())
        });
        assert_eq!(a1.len(), 1);
        assert_eq!(a1[0].window_kind, SurgeWindowKind::TenMinutes);
        assert_eq!(a1[0].top_contributors[0].path, r"C:\Users\Alice\Downloads");

        // 2. Within 900s cooldown: +1 GiB more (total 3 GiB < +2 GiB escalation) -> suppressed.
        tracker.record_delta(t0 + 30_000, 101, GIB);
        let snap2 = tracker.snapshot(t0 + 30_000);
        let a2 = eval.evaluate(t0 + 30_000, "C:", 50 * GIB as u64, &snap2, &cfg, |_| None);
        assert!(a2.is_empty());

        // 3. Within cooldown: +1.5 GiB more (total 4.5 GiB >= 2 GiB + 2 GiB) -> escalation fires!
        tracker.record_delta(t0 + 60_000, 102, GIB + GIB / 2);
        let snap3 = tracker.snapshot(t0 + 60_000);
        let a3 = eval.evaluate(t0 + 60_000, "C:", 50 * GIB as u64, &snap3, &cfg, |_| None);
        assert_eq!(a3.len(), 1);
        assert_eq!(a3[0].window_kind, SurgeWindowKind::TenMinutes);
        assert_eq!(a3[0].top_contributors[0].path, "<已清理目录 #100>");
        assert_eq!(a3[0].top_contributors[1].path, "<已清理目录 #102>");
        assert_eq!(a3[0].top_contributors[2].path, "<已清理目录 #101>");

        // 4. Low free space acceleration (< 10 GiB free triggers at >= 1 GiB in 10m).
        let mut tracker_low = RollingWindowTracker::new();
        tracker_low.record_delta(t0, 200, GIB + 1024);
        let snap_low = tracker_low.snapshot(t0);
        let a_low = eval.evaluate(t0, "D:", 5 * GIB as u64, &snap_low, &cfg, |frn| {
            Some(format!(r"D:\Logs\{frn}"))
        });
        assert_eq!(a_low.len(), 1);
        assert_eq!(a_low[0].volume, "D:");
        assert_eq!(a_low[0].threshold_bytes, LOW_FREE_SPACE_10M_THRESHOLD_BYTES);
    }

    #[test]
    fn alert_exempt_paths_ignore_diskpulse_cache_quarantine_recycle_and_user_prefixes() {
        let cache_dir = Path::new(r"C:\ProgramData\DiskPulse\cache");
        assert!(is_alert_exempt_path(
            r"D:\.DiskPulseQuarantine\item_1\foo.bin",
            cache_dir,
            &[],
        ));
        assert!(is_alert_exempt_path(
            r"C:\$Recycle.Bin\S-1-5-21\file.dat",
            cache_dir,
            &[],
        ));
        assert!(is_alert_exempt_path(
            r"C:\System Volume Information\{guid}",
            cache_dir,
            &[],
        ));
        assert!(is_alert_exempt_path(
            r"C:\ProgramData\DiskPulse\cache\C_tree.dpt1.tmp",
            cache_dir,
            &[],
        ));
        assert!(is_alert_exempt_path(
            r"\\?\D:\BuildTemp\artifacts\out.bin",
            cache_dir,
            &[r"D:\BuildTemp".to_string()],
        ));
        assert!(!is_alert_exempt_path(
            r"D:\BuildTemp2\out.bin",
            cache_dir,
            &[r"D:\BuildTemp".to_string()],
        ));
    }
}
