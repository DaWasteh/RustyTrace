//! Time-series history buffers for oscilloscope & sparkline charts:
//! - `RingSeries`: fixed-capacity rolling buffer (kept for legacy callers & compact sparklines)
//! - `LogTimeSeries`: cascading multi-tier **peak-preserving** long-term history powering
//!   TMOG's authentic **logarithmic compressed time axis** (recent seconds stay sharp & wide
//!   on the right while older frames compress logarithmically toward the left across hours/days
//!   without ever dropping transient spikes).
use crate::types::TimeAxisMode;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

// ── Fixed Rolling Buffer ────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RingSeries {
    capacity: usize,
    data: VecDeque<f32>,
}

impl RingSeries {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(8);
        Self {
            capacity: cap,
            data: VecDeque::with_capacity(cap),
        }
    }

    pub fn push(&mut self, value: f32) {
        let clean = if value.is_finite() { value } else { 0.0 };
        if self.data.len() >= self.capacity {
            self.data.pop_front();
        }
        self.data.push_back(clean);
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn latest(&self) -> f32 {
        self.data.back().copied().unwrap_or(0.0)
    }

    pub fn max(&self) -> f32 {
        self.data
            .iter()
            .copied()
            .fold(0.0f32, |acc, v| acc.max(v))
    }

    pub fn avg(&self) -> f32 {
        if self.data.is_empty() {
            return 0.0;
        }
        self.data.iter().sum::<f32>() / self.data.len() as f32
    }

    pub fn as_vec(&self) -> Vec<f32> {
        self.data.iter().copied().collect()
    }

    pub fn iter(&self) -> impl Iterator<Item = f32> + '_ {
        self.data.iter().copied()
    }

    pub fn clear(&mut self) {
        self.data.clear();
    }
}

// ── TMOG Multi-Tier Peak-Preserving Logarithmic History ─────────────────────

const MAX_LOG_TIERS: usize = 15; // 2^15 = 32768x compression -> >24 days @ 1Hz, >19h @ 30Hz

/// One contiguous time bucket retaining exact `min`, weighted `avg`, and exact `max` peak.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct PeakBucket {
    pub start_ms: u64,
    pub end_ms: u64,
    pub min: f32,
    pub avg: f32,
    pub max: f32,
    pub count: u32,
}

impl PeakBucket {
    #[inline]
    pub fn single(ts_ms: u64, value: f32) -> Self {
        let v = if value.is_finite() { value } else { 0.0 };
        Self {
            start_ms: ts_ms,
            end_ms: ts_ms,
            min: v,
            avg: v,
            max: v,
            count: 1,
        }
    }

    #[inline]
    pub fn merge(a: Self, b: Self) -> Self {
        let total = a.count.saturating_add(b.count).max(1);
        let avg = ((a.avg as f64 * a.count as f64 + b.avg as f64 * b.count as f64)
            / total as f64) as f32;
        Self {
            start_ms: a.start_ms.min(b.start_ms),
            end_ms: a.end_ms.max(b.end_ms),
            min: a.min.min(b.min),
            avg: if avg.is_finite() { avg } else { a.avg },
            max: a.max.max(b.max),
            count: total,
        }
    }
}

/// Cascading power-of-2 multi-resolution history with bounded memory and **zero peak loss**.
///
/// Tier 0 keeps raw un-aggregated samples; whenever a tier exceeds `tier_cap`, its two oldest
/// adjacent buckets are merged with `(min, weighted avg, max)` and promoted to tier `t + 1`.
/// Reading tiers in reverse (`oldest -> newest`) yields strictly chronological buckets whose
/// temporal resolution naturally mirrors a logarithmic time axis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogTimeSeries {
    tier_cap: usize,
    tiers: Vec<VecDeque<PeakBucket>>,
    first_ms: u64,
    latest_ms: u64,
    total_samples: u64,
    all_time_peak: f32,
    latest_val: f32,
}

impl LogTimeSeries {
    /// Create a cascading peak-preserving series.
    /// `tier_cap = 96` keeps >=96 full-resolution recent samples (and ~128..192s before tier-1
    /// promotion @ 1Hz) while bounding total memory even after multi-day uptime.
    pub fn new(tier_cap: usize) -> Self {
        let cap = tier_cap.max(16);
        let mut tiers = Vec::with_capacity(4);
        tiers.push(VecDeque::with_capacity(cap.min(128)));
        Self {
            tier_cap: cap,
            tiers,
            first_ms: 0,
            latest_ms: 0,
            total_samples: 0,
            all_time_peak: 0.0,
            latest_val: 0.0,
        }
    }

    /// Standard TMOG tier capacity (128 full-res samples in Tier 0; smooth 120s linear window too).
    pub fn tmog_default() -> Self {
        Self::new(128)
    }

    /// Compact capacity for per-core / per-process / per-app sparklines (48 buckets per tier).
    pub fn compact() -> Self {
        Self::new(48)
    }

    /// High-frequency capacity for 30 FPS System Tricorder tiles (120 raw samples = 4s @ 30Hz).
    pub fn tricorder_30hz() -> Self {
        Self::new(120)
    }

    pub fn push(&mut self, ts_ms: u64, value: f32) {
        let clean = if value.is_finite() { value } else { 0.0 };
        let mono_ts = if self.total_samples == 0 {
            self.first_ms = ts_ms;
            ts_ms
        } else {
            ts_ms.max(self.latest_ms)
        };
        self.latest_ms = mono_ts;
        self.total_samples = self.total_samples.saturating_add(1);
        self.latest_val = clean;
        if clean > self.all_time_peak {
            self.all_time_peak = clean;
        }

        if self.tiers.is_empty() {
            self.tiers.push(VecDeque::with_capacity(self.tier_cap.min(128)));
        }
        self.tiers[0].push_back(PeakBucket::single(mono_ts, clean));

        let cap = self.tier_cap;
        let mut t = 0usize;
        while t < self.tiers.len() {
            // Merge pairs whenever `len >= cap + 2` so even oldest tier stays cleanly paired.
            while self.tiers[t].len() >= cap + 2 {
                let a = self.tiers[t].pop_front().unwrap();
                let b = self.tiers[t].pop_front().unwrap();
                let merged = PeakBucket::merge(a, b);
                if t + 1 < MAX_LOG_TIERS {
                    if self.tiers.len() <= t + 1 {
                        self.tiers.push(VecDeque::with_capacity(cap.min(64)));
                    }
                    self.tiers[t + 1].push_back(merged);
                } else {
                    // Beyond MAX_LOG_TIERS (~24+ days @ 1Hz): fold into oldest retained bucket
                    // so the historical peak still never disappears!
                    if let Some(oldest) = self.tiers[t].front_mut() {
                        *oldest = PeakBucket::merge(merged, *oldest);
                    } else {
                        self.tiers[t].push_front(merged);
                    }
                }
            }
            t += 1;
        }
    }

    pub fn is_empty(&self) -> bool {
        self.total_samples == 0
    }

    pub fn total_samples(&self) -> u64 {
        self.total_samples
    }

    pub fn bucket_count(&self) -> usize {
        self.tiers.iter().map(VecDeque::len).sum()
    }

    pub fn latest(&self) -> f32 {
        self.latest_val
    }

    pub fn all_time_peak(&self) -> f32 {
        self.all_time_peak
    }

    pub fn span_secs(&self) -> f32 {
        if self.total_samples <= 1 {
            return 0.0;
        }
        self.latest_ms.saturating_sub(self.first_ms) as f32 / 1000.0
    }

    pub fn clear(&mut self) {
        self.tiers.clear();
        self.tiers.push(VecDeque::with_capacity(self.tier_cap.min(128)));
        self.first_ms = 0;
        self.latest_ms = 0;
        self.total_samples = 0;
        self.all_time_peak = 0.0;
        self.latest_val = 0.0;
    }

    /// Produce an immutable, strictly chronological (`oldest -> newest`) snapshot for UI rendering.
    pub fn snapshot(&self) -> LogSeriesSnapshot {
        let mut buckets = Vec::with_capacity(self.bucket_count());
        for tier in self.tiers.iter().rev() {
            buckets.extend(tier.iter().copied());
        }
        LogSeriesSnapshot {
            buckets,
            first_ms: self.first_ms,
            latest_ms: self.latest_ms,
            total_samples: self.total_samples,
            all_time_peak: self.all_time_peak,
            latest_val: self.latest_val,
        }
    }
}

/// Immutable chronological snapshot published inside `TelemetrySnapshot` for lock-free drawing.
#[derive(Debug, Clone, Default)]
pub struct LogSeriesSnapshot {
    pub buckets: Vec<PeakBucket>,
    pub first_ms: u64,
    pub latest_ms: u64,
    pub total_samples: u64,
    pub all_time_peak: f32,
    pub latest_val: f32,
}

impl LogSeriesSnapshot {
    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }

    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    pub fn span_secs(&self) -> f32 {
        if self.buckets.len() <= 1 {
            return 0.0;
        }
        self.latest_ms.saturating_sub(self.first_ms) as f32 / 1000.0
    }

    /// Construct a snapshot directly from a uniform-rate linear slice (fallback/helper).
    pub fn from_uniform_slice(values: &[f32], interval_ms: u64, now_ms: u64) -> Self {
        if values.is_empty() {
            return Self::default();
        }
        let step = interval_ms.max(1);
        let n = values.len();
        let mut buckets = Vec::with_capacity(n);
        let mut peak = 0.0_f32;
        for (i, &v) in values.iter().enumerate() {
            let clean = if v.is_finite() { v } else { 0.0 };
            if clean > peak {
                peak = clean;
            }
            let back = (n - 1 - i) as u64;
            let ts = now_ms.saturating_sub(back.saturating_mul(step));
            buckets.push(PeakBucket::single(ts, clean));
        }
        Self {
            first_ms: buckets.first().map_or(now_ms, |b| b.start_ms),
            latest_ms: now_ms,
            total_samples: n as u64,
            all_time_peak: peak,
            latest_val: buckets.last().map_or(0.0, |b| b.avg),
            buckets,
        }
    }

    /// Project buckets onto normalized plot X coordinates `u ∈ [0.0, 1.0]` (`1.0` = now on right),
    /// keeping exact sub-pixel spacing for recent samples while merging older compressed samples
    /// landing in the same display column via peak preservation (`min`, weighted `avg`, `max`).
    pub fn project(
        &self,
        mode: TimeAxisMode,
        linear_span_secs: f32,
        min_log_span_secs: f32,
        knee_secs: f32,
        max_cols: usize,
    ) -> ProjectedSeries {
        let recorded = self.span_secs();
        let display_span = match mode {
            TimeAxisMode::Logarithmic => recorded.max(min_log_span_secs.max(1.0)),
            TimeAxisMode::Linear => linear_span_secs.max(1.0),
        };
        let knee = knee_secs.max(0.5);
        let cols = max_cols.clamp(16, 480);

        let mut points: Vec<PlotPoint> = Vec::with_capacity(self.buckets.len().min(cols + 4));
        let mut visible_peak = 0.0_f32;
        let mut has_compression = false;
        let mut last_col: Option<usize> = None;

        for &b in &self.buckets {
            let age_old = self.latest_ms.saturating_sub(b.start_ms) as f32 / 1000.0;
            let age_new = self.latest_ms.saturating_sub(b.end_ms) as f32 / 1000.0;
            if mode == TimeAxisMode::Linear && age_new > display_span {
                continue;
            }
            let age_mid = (0.5 * (age_old + age_new)).clamp(0.0, display_span);
            let u = match mode {
                TimeAxisMode::Logarithmic => log_age_to_u(age_mid, display_span, knee),
                TimeAxisMode::Linear => (1.0 - age_mid / display_span).clamp(0.0, 1.0),
            };
            let col = ((u * (cols - 1) as f32).round() as usize).min(cols - 1);

            if b.max > visible_peak {
                visible_peak = b.max;
            }
            if b.count > 1 && (b.max - b.avg) > 1e-4 {
                has_compression = true;
            }

            if last_col == Some(col) {
                if let Some(prev) = points.last_mut() {
                    let tot = prev.count.saturating_add(b.count).max(1);
                    prev.avg = ((prev.avg as f64 * prev.count as f64
                        + b.avg as f64 * b.count as f64)
                        / tot as f64) as f32;
                    prev.u = ((prev.u as f64 * prev.count as f64
                        + u as f64 * b.count as f64)
                        / tot as f64) as f32;
                    prev.min = prev.min.min(b.min);
                    prev.max = prev.max.max(b.max);
                    prev.count = tot;
                    prev.age_old_secs = prev.age_old_secs.max(age_old);
                    prev.age_new_secs = prev.age_new_secs.min(age_new);
                    if prev.count > 1 && (prev.max - prev.avg) > 1e-4 {
                        has_compression = true;
                    }
                    continue;
                }
            }

            last_col = Some(col);
            points.push(PlotPoint {
                u,
                min: b.min,
                avg: b.avg,
                max: b.max,
                count: b.count,
                age_old_secs: age_old,
                age_new_secs: age_new,
            });
        }

        // Anchor the newest point flush to the right edge (`u = 1.0`) when live data exists.
        if let Some(last) = points.last_mut() {
            if last.age_new_secs <= 0.01 {
                last.u = 1.0;
            }
        }

        ProjectedSeries {
            points,
            mode,
            display_span_secs: display_span,
            recorded_span_secs: recorded,
            knee_secs: knee,
            visible_peak,
            all_time_peak: self.all_time_peak,
            has_compression,
            total_samples: self.total_samples,
        }
    }

    /// Anti-aliased continuous time-interval overlap projection onto fixed uniform `u` columns.
    ///
    /// Unlike hard point-binned rounding (`col = round(u * (cols - 1))`), each bucket's real
    /// integration interval `[prev.end_ms, b.end_ms]` distributes fractional time-weighted coverage
    /// across every screen column it overlaps. This eliminates 30 Hz column-boundary strobe jumping
    /// on spiky signals (e.g. per-core Windows CPU counters quantized to 15.6 ms ticks) while still
    /// keeping exact `min` / `max` peak preservation with zero spike loss.
    pub fn project_antialiased(
        &self,
        mode: TimeAxisMode,
        linear_span_secs: f32,
        min_log_span_secs: f32,
        knee_secs: f32,
        max_cols: usize,
    ) -> ProjectedSeries {
        let recorded = self.span_secs();
        let display_span = match mode {
            TimeAxisMode::Logarithmic => recorded.max(min_log_span_secs.max(1.0)),
            TimeAxisMode::Linear => linear_span_secs.max(1.0),
        };
        let knee = knee_secs.max(0.5);
        let cols = max_cols.clamp(16, 480);

        if self.buckets.is_empty() {
            return ProjectedSeries {
                points: Vec::new(),
                mode,
                display_span_secs: display_span,
                recorded_span_secs: recorded,
                knee_secs: knee,
                visible_peak: 0.0,
                all_time_peak: self.all_time_peak,
                has_compression: false,
                total_samples: self.total_samples,
            };
        }

        if self.buckets.len() == 1 {
            let b = self.buckets[0];
            return ProjectedSeries {
                points: vec![PlotPoint {
                    u: 1.0,
                    min: b.min,
                    avg: b.avg,
                    max: b.max,
                    count: b.count,
                    age_old_secs: 0.0,
                    age_new_secs: 0.0,
                }],
                mode,
                display_span_secs: display_span,
                recorded_span_secs: recorded,
                knee_secs: knee,
                visible_peak: b.max,
                all_time_peak: self.all_time_peak,
                has_compression: b.count > 1 && (b.max - b.avg) > 1e-4,
                total_samples: self.total_samples,
            };
        }

        #[derive(Clone, Copy)]
        struct BinAcc {
            w_sum: f64,
            avg_sum: f64,
            min: f32,
            max: f32,
            bucket_hits: u32,
            max_bucket_count: u32,
            age_old: f32,
            age_new: f32,
        }
        impl Default for BinAcc {
            fn default() -> Self {
                Self {
                    w_sum: 0.0,
                    avg_sum: 0.0,
                    min: f32::INFINITY,
                    max: 0.0,
                    bucket_hits: 0,
                    max_bucket_count: 0,
                    age_old: 0.0,
                    age_new: f32::INFINITY,
                }
            }
        }

        let map_age = |age: f32| -> f32 {
            match mode {
                TimeAxisMode::Logarithmic => log_age_to_u(age, display_span, knee),
                TimeAxisMode::Linear => (1.0 - age / display_span).clamp(0.0, 1.0),
            }
        };
        let inv_u = |u: f32| -> f32 {
            match mode {
                TimeAxisMode::Logarithmic => u_to_log_age(u, display_span, knee),
                TimeAxisMode::Linear => ((1.0 - u.clamp(0.0, 1.0)) * display_span).clamp(0.0, display_span),
            }
        };

        let mut bins = vec![BinAcc::default(); cols];
        let mut visible_peak = 0.0_f32;
        let inv_cols = 1.0_f32 / cols as f32;
        let latest_f = self.latest_ms as f64;

        for (i, &b) in self.buckets.iter().enumerate() {
            let s_ms = if i == 0 {
                b.start_ms as f64
            } else {
                (self.buckets[i - 1].end_ms as f64).min(b.start_ms as f64)
            };
            let e_ms = b.end_ms as f64;

            let raw_age_old = ((latest_f - s_ms) / 1000.0).max(0.0) as f32;
            let raw_age_new = ((latest_f - e_ms) / 1000.0).max(0.0) as f32;
            if mode == TimeAxisMode::Linear && raw_age_new > display_span {
                continue;
            }
            if b.max > visible_peak {
                visible_peak = b.max;
            }

            let age_old = raw_age_old.min(display_span);
            let age_new = raw_age_new.min(display_span);
            let mut u0 = map_age(age_old);
            let mut u1 = map_age(age_new);
            if u1 < u0 {
                std::mem::swap(&mut u0, &mut u1);
            }

            if (u1 - u0) < 1e-6 {
                let c = ((u0 * cols as f32).floor() as usize).min(cols - 1);
                let acc = &mut bins[c];
                let w = 1e-4_f64;
                acc.w_sum += w;
                acc.avg_sum += b.avg as f64 * w;
                acc.min = acc.min.min(b.min);
                acc.max = acc.max.max(b.max);
                acc.bucket_hits = acc.bucket_hits.saturating_add(1);
                acc.max_bucket_count = acc.max_bucket_count.max(b.count);
                acc.age_old = acc.age_old.max(age_old);
                acc.age_new = acc.age_new.min(age_new);
                continue;
            }

            let c0 = ((u0 * cols as f32).floor() as usize).min(cols - 1);
            let c1 = ((u1 * cols as f32).floor() as usize).min(cols - 1);
            for (c, acc) in bins.iter_mut().enumerate().take(c1 + 1).skip(c0) {
                let blo = c as f32 * inv_cols;
                let bhi = (c + 1) as f32 * inv_cols;
                let ov0 = u0.max(blo);
                let ov1 = u1.min(bhi);
                if ov1 <= ov0 {
                    continue;
                }
                let a_hi = inv_u(ov0);
                let a_lo = inv_u(ov1);
                let dt_ov = ((a_hi - a_lo).max(1e-6)) as f64;
                acc.w_sum += dt_ov;
                acc.avg_sum += b.avg as f64 * dt_ov;
                acc.min = acc.min.min(b.min);
                acc.max = acc.max.max(b.max);
                acc.bucket_hits = acc.bucket_hits.saturating_add(1);
                acc.max_bucket_count = acc.max_bucket_count.max(b.count);
                acc.age_old = acc.age_old.max(a_hi);
                acc.age_new = acc.age_new.min(a_lo);
            }
        }

        let mut points = Vec::with_capacity(cols);
        let mut has_compression = false;
        for (c, acc) in bins.into_iter().enumerate() {
            if acc.w_sum <= 0.0 {
                continue;
            }
            let avg = (acc.avg_sum / acc.w_sum) as f32;
            let avg_clean = if avg.is_finite() {
                avg.clamp(acc.min.min(acc.max), acc.max)
            } else {
                acc.max
            };
            let min_clean = if acc.min.is_finite() {
                acc.min
            } else {
                avg_clean
            };
            let eff_count = acc.max_bucket_count.max(acc.bucket_hits).max(1);
            if eff_count > 1 && (acc.max - avg_clean) > 1e-3 {
                has_compression = true;
            }
            let u = ((c as f32 + 0.5) * inv_cols).clamp(0.0, 1.0);
            points.push(PlotPoint {
                u,
                min: min_clean,
                avg: avg_clean,
                max: acc.max,
                count: eff_count,
                age_old_secs: acc.age_old,
                age_new_secs: if acc.age_new.is_finite() {
                    acc.age_new
                } else {
                    0.0
                },
            });
        }

        // Anchor oldest/newest points cleanly to the plot edges when full/live.
        if let Some(first) = points.first_mut() {
            if recorded >= display_span * 0.99 && first.u <= inv_cols {
                first.u = 0.0;
            }
        }
        if let Some(last) = points.last_mut() {
            if last.age_new_secs <= 0.05 {
                last.u = 1.0;
            }
        }

        ProjectedSeries {
            points,
            mode,
            display_span_secs: display_span,
            recorded_span_secs: recorded,
            knee_secs: knee,
            visible_peak,
            all_time_peak: self.all_time_peak,
            has_compression,
            total_samples: self.total_samples,
        }
    }
}

/// One projected point or compressed display column ready for vector painting & hover lookup.
#[derive(Debug, Clone, Copy)]
pub struct PlotPoint {
    /// Normalized X position (`0.0` = left / oldest, `1.0` = right / now).
    pub u: f32,
    pub min: f32,
    pub avg: f32,
    pub max: f32,
    pub count: u32,
    pub age_old_secs: f32,
    pub age_new_secs: f32,
}

impl PlotPoint {
    pub fn is_compressed(&self) -> bool {
        self.count > 1
    }

    pub fn age_mid_secs(&self) -> f32 {
        0.5 * (self.age_old_secs + self.age_new_secs)
    }
}

/// Projected chart representation shared across all 10 `GraphStyle` painters and hover tooltips.
#[derive(Debug, Clone)]
pub struct ProjectedSeries {
    pub points: Vec<PlotPoint>,
    pub mode: TimeAxisMode,
    pub display_span_secs: f32,
    pub recorded_span_secs: f32,
    pub knee_secs: f32,
    pub visible_peak: f32,
    pub all_time_peak: f32,
    pub has_compression: bool,
    pub total_samples: u64,
}

impl ProjectedSeries {
    /// Find the projected point nearest to normalized cursor position `mouse_u ∈ [0.0, 1.0]`.
    pub fn nearest(&self, mouse_u: f32) -> Option<&PlotPoint> {
        if self.points.is_empty() {
            return None;
        }
        let u = mouse_u.clamp(0.0, 1.0);
        let first_u = self.points[0].u;
        if u + 0.04 < first_u {
            return None;
        }
        let idx = self.points.partition_point(|p| p.u < u);
        if idx == 0 {
            Some(&self.points[0])
        } else if idx >= self.points.len() {
            self.points.last()
        } else {
            let a = &self.points[idx - 1];
            let b = &self.points[idx];
            if (u - a.u) <= (b.u - u) {
                Some(a)
            } else {
                Some(b)
            }
        }
    }
}

// ── Logarithmic Time-Axis Mapping & Human Tick Helpers ──────────────────────

/// Map sample age (`0.0` = now, `span_secs` = oldest) to normalized horizontal position
/// `u ∈ [0.0, 1.0]` (`1.0` = right edge = now, `0.0` = left edge = oldest).
#[inline]
pub fn log_age_to_u(age_secs: f32, span_secs: f32, knee_secs: f32) -> f32 {
    let span = span_secs.max(1.0);
    let knee = knee_secs.max(0.5);
    let a = age_secs.clamp(0.0, span);
    let denom = (1.0 + span / knee).ln();
    if denom <= 1e-6 {
        return 1.0;
    }
    (1.0 - (1.0 + a / knee).ln() / denom).clamp(0.0, 1.0)
}

/// Exact inverse of `log_age_to_u`: maps `u ∈ [0.0, 1.0]` back to `age_secs ∈ [0.0, span_secs]`.
#[inline]
pub fn u_to_log_age(u: f32, span_secs: f32, knee_secs: f32) -> f32 {
    let span = span_secs.max(1.0);
    let knee = knee_secs.max(0.5);
    let uc = u.clamp(0.0, 1.0);
    let denom = (1.0 + span / knee).ln();
    (knee * (((1.0 - uc) * denom).exp() - 1.0)).clamp(0.0, span)
}

/// Compact German/neutral relative age label (`"jetzt"`, `"-10s"`, `"-5m"`, `"-1h"`, `"-2h15m"`).
pub fn format_age_short(age_secs: f32) -> String {
    let a = age_secs.max(0.0);
    if a < 0.05 {
        "jetzt".to_string()
    } else if a < 10.0 {
        if (a - a.round()).abs() < 0.08 {
            format!("-{:.0}s", a.round())
        } else {
            format!("-{a:.1}s")
        }
    } else if a < 60.0 {
        format!("-{:.0}s", a.round())
    } else if a < 3600.0 {
        let total = a.round() as u64;
        let m = total / 60;
        let s = total % 60;
        if s == 0 || m >= 10 {
            format!("-{m}m")
        } else {
            format!("-{m}m{s:02}s")
        }
    } else {
        let total = a.round() as u64;
        let h = total / 3600;
        let m = (total % 3600) / 60;
        if m == 0 || h >= 12 {
            format!("-{h}h")
        } else {
            format!("-{h}h{m:02}m")
        }
    }
}

/// Format total span duration concisely (`"30s"`, `"2m 15s"`, `"1h 12m"`).
pub fn format_span_label(span_secs: f32) -> String {
    let s = span_secs.max(0.0).round() as u64;
    if s < 60 {
        format!("{s}s")
    } else if s < 3600 {
        let m = s / 60;
        let r = s % 60;
        if r == 0 {
            format!("{m}m")
        } else {
            format!("{m}m {r:02}s")
        }
    } else {
        let h = s / 3600;
        let m = (s % 3600) / 60;
        if m == 0 {
            format!("{h}h")
        } else {
            format!("{h}h {m:02}m")
        }
    }
}

/// Choose clean, non-overlapping vertical grid ticks `(u, label)` for `TimeAxisMode`.
pub fn pick_time_ticks(
    mode: TimeAxisMode,
    display_span_secs: f32,
    knee_secs: f32,
    plot_width_px: f32,
    min_gap_px: f32,
) -> Vec<(f32, String)> {
    let span = display_span_secs.max(1.0);
    let w = plot_width_px.max(40.0);
    let gap = min_gap_px.max(28.0);
    let mut ticks = Vec::new();

    match mode {
        TimeAxisMode::Logarithmic => {
            const CANDIDATES: &[f32] = &[
                1.0, 2.0, 5.0, 10.0, 15.0, 30.0, 60.0, 120.0, 300.0, 600.0, 900.0, 1800.0,
                3600.0, 7200.0, 14400.0, 28800.0, 43200.0, 86400.0, 172800.0,
            ];
            ticks.push((1.0, "jetzt".to_string()));
            let mut last_x = w;
            for &age in CANDIDATES {
                if age >= span * 0.96 {
                    break;
                }
                let u = log_age_to_u(age, span, knee_secs);
                let x = u * w;
                if (last_x - x) >= gap && x >= gap * 0.65 {
                    ticks.push((u, format_age_short(age)));
                    last_x = x;
                }
            }
            if last_x >= gap * 0.85 {
                ticks.push((0.0, format_age_short(span)));
            }
        }
        TimeAxisMode::Linear => {
            let divs = ((w / gap).floor() as usize).clamp(2, 6);
            for i in 0..=divs {
                let frac = i as f32 / divs as f32;
                let age = (1.0 - frac) * span;
                let lbl = if i == divs {
                    "jetzt".to_string()
                } else {
                    format_age_short(age)
                };
                ticks.push((frac, lbl));
            }
        }
    }
    ticks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ring_series_eviction_and_stats() {
        let mut r = RingSeries::new(8);
        for i in 0..12 {
            r.push(i as f32);
        }
        assert_eq!(r.len(), 8);
        assert_eq!(r.latest(), 11.0);
        assert_eq!(r.max(), 11.0);
        assert_eq!(r.as_vec().first().copied(), Some(4.0));
    }

    #[test]
    fn test_ring_series_sanitizes_nan() {
        let mut r = RingSeries::new(8);
        r.push(f32::NAN);
        r.push(f32::INFINITY);
        assert_eq!(r.latest(), 0.0);
        assert_eq!(r.max(), 0.0);
    }

    #[test]
    fn test_log_time_series_preserves_spike_across_hours() {
        let mut s = LogTimeSeries::new(32);
        let base_ms = 1_700_000_000_000u64;
        // Inject a single 1-second 99.5% spike at t = 12s, followed by 10,000 idle 2.0% samples (~2.8 hours @ 1Hz)
        for i in 0..10_015u64 {
            let v = if i == 12 { 99.5 } else { 2.0 };
            s.push(base_ms + i * 1000, v);
        }
        assert_eq!(s.total_samples(), 10_015);
        // Bounded memory despite >10k samples!
        assert!(s.bucket_count() < 400, "buckets={}", s.bucket_count());
        assert!((s.all_time_peak() - 99.5).abs() < 1e-4);

        let snap = s.snapshot();
        // Strictly chronological invariant
        for w in snap.buckets.windows(2) {
            assert!(w[0].start_ms <= w[1].start_ms);
            assert!(w[0].end_ms <= w[1].end_ms);
        }
        // The 99.5% spike survived cascading multi-tier compression untouched!
        let max_bucket = snap.buckets.iter().map(|b| b.max).fold(0.0_f32, f32::max);
        assert!((max_bucket - 99.5).abs() < 1e-4);

        // Projected into 240 screen columns: spike is STILL 99.5% and compressed flag is set!
        let proj = snap.project(TimeAxisMode::Logarithmic, 120.0, 30.0, 15.0, 240);
        assert!(proj.has_compression);
        let max_pt = proj.points.iter().map(|p| p.max).fold(0.0_f32, f32::max);
        assert!((max_pt - 99.5).abs() < 1e-4);
        // Spike is compressed near the left edge (u < 0.2), NOT dropped!
        let spike_pt = proj.points.iter().find(|p| p.max > 90.0).unwrap();
        assert!(spike_pt.u < 0.25, "expected old spike on left, got u={}", spike_pt.u);
        assert!(spike_pt.avg < 10.0, "expected avg to stay low, got {}", spike_pt.avg);
    }

    #[test]
    fn test_log_age_mapping_roundtrip_and_monotonicity() {
        let span = 3600.0;
        let knee = 15.0;
        assert!((log_age_to_u(0.0, span, knee) - 1.0).abs() < 1e-5);
        assert!((log_age_to_u(span, span, knee) - 0.0).abs() < 1e-5);
        // Recent 60s MUST occupy a wider horizontal fraction than an equal 60s slice 1h ago
        let w_recent = 1.0 - log_age_to_u(60.0, span, knee);
        let w_old = log_age_to_u(3540.0, span, knee) - log_age_to_u(3600.0, span, knee);
        assert!(w_recent > w_old * 20.0, "w_recent={w_recent} w_old={w_old}");

        for &age in &[0.0, 1.0, 5.0, 15.0, 60.0, 300.0, 1800.0, 3600.0] {
            let u = log_age_to_u(age, span, knee);
            let back = u_to_log_age(u, span, knee);
            assert!((back - age).abs() < 0.02, "age={age} u={u} back={back}");
        }
    }

    #[test]
    fn test_project_antialiased_preserves_spike_and_eliminates_30hz_cpu_strobe() {
        let mut s = LogTimeSeries::tricorder_30hz();
        let base_ms = 1_700_000_000_000u64;
        // Simulate 30s @ 30Hz of Windows 15.6ms quantized single-core bursts ({2%, 100%})
        for f in 0..900u64 {
            let v = if f % 47 == 0 { 100.0 } else { 2.0 };
            s.push(base_ms + f * 33, v);
        }

        let snap0 = s.snapshot();
        let proj0 = snap0.project_antialiased(TimeAxisMode::Logarithmic, 120.0, 15.0, 6.0, 54);
        assert!(proj0.has_compression);
        // Exact 100% peak preserved
        assert!((proj0.visible_peak - 100.0).abs() < 1e-4);
        let max_pt = proj0.points.iter().map(|p| p.max).fold(0.0_f32, f32::max);
        assert!((max_pt - 100.0).abs() < 1e-4);
        // Strictly monotonic horizontal positions
        for w in proj0.points.windows(2) {
            assert!(w[0].u < w[1].u, "non-monotonic u: {} >= {}", w[0].u, w[1].u);
        }
        // True average stays close to ~4.1% (NOT pegged near 100% like max_pts)
        let mean_avg: f32 =
            proj0.points.iter().map(|p| p.avg).sum::<f32>() / proj0.points.len().max(1) as f32;
        assert!(mean_avg < 10.0, "expected calm avg near 4%, got {mean_avg}");

        // Over the next 2 seconds (60 frames), historical compressed columns must glide smoothly
        // without discrete 2% <-> 100% strobe jumps:
        // At u=0.74 (age ~3.5s, col width ~317ms), a 33ms 98%-delta spike sliding across a border
        // changes the true time-weighted average by at most ~98% * 33/317 ≈ 10% (vs 98% on max).
        let mut prev_hist: Vec<(f32, f32)> = proj0
            .points
            .iter()
            .filter(|p| p.u < 0.75)
            .map(|p| (p.u, p.avg))
            .collect();
        let mut max_frame_jump = 0.0_f32;
        let mut max_deep_jump = 0.0_f32;
        let mut jump_sum = 0.0_f64;
        let mut jump_cnt = 0u64;
        for f in 900..960u64 {
            let v = if f % 47 == 0 { 100.0 } else { 2.0 };
            s.push(base_ms + f * 33, v);
            let p = s
                .snapshot()
                .project_antialiased(TimeAxisMode::Logarithmic, 120.0, 15.0, 6.0, 54);
            let cur_hist: Vec<(f32, f32)> = p
                .points
                .iter()
                .filter(|pt| pt.u < 0.75)
                .map(|pt| (pt.u, pt.avg))
                .collect();
            for (&(u, a), &(_, b)) in prev_hist.iter().zip(cur_hist.iter()) {
                let d = (b - a).abs();
                max_frame_jump = max_frame_jump.max(d);
                if u < 0.50 {
                    max_deep_jump = max_deep_jump.max(d);
                }
                jump_sum += d as f64;
                jump_cnt += 1;
            }
            prev_hist = cur_hist;
        }
        let mean_frame_jump = jump_sum / jump_cnt.max(1) as f64;
        assert!(
            max_frame_jump < 10.5,
            "expected smooth compressed avg (<10.5%/frame vs 98% max strobe), got {max_frame_jump}%"
        );
        assert!(
            max_deep_jump < 5.0,
            "expected calm deep history (<5.0%/frame), got {max_deep_jump}%"
        );
        assert!(
            mean_frame_jump < 0.5,
            "expected tiny average frame delta (<0.5%), got {mean_frame_jump:.3}%"
        );
    }

    #[test]
    fn test_project_weighted_u_is_strictly_monotonic() {
        let mut s = LogTimeSeries::tricorder_30hz();
        let base_ms = 1_700_000_000_000u64;
        for f in 0..600u64 {
            s.push(base_ms + f * 33, (f % 100) as f32);
        }
        let proj = s
            .snapshot()
            .project(TimeAxisMode::Logarithmic, 120.0, 10.0, 5.0, 64);
        for w in proj.points.windows(2) {
            assert!(w[0].u <= w[1].u, "non-monotonic u: {} > {}", w[0].u, w[1].u);
        }
    }
}
