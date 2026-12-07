//! Precision-instrumentation vector charts, sparklines, badges, treemaps, and formatters.
use crate::platform::CoreKind;
use crate::telemetry::disk_analyzer::DiskItem;
use crate::telemetry::flight_recorder::{FlightFrame, GpuSpikeReason, SpikeKind};
use crate::telemetry::history::{
    format_age_short, format_span_label, log_age_to_u, pick_time_ticks, u_to_log_age,
    LogSeriesSnapshot, PlotPoint, ProjectedSeries,
};
use crate::types::{FlightGpuDisplayMode, GraphStyle, TimeAxisMode};
use crate::ui::theme::{best_text_on, blend_over, ensure_contrast, mono, prop, with_alpha, ThemePalette};
use eframe::egui::{self, Align2, Color32, Pos2, Rect, Rounding, Sense, Shape, Stroke, Vec2};

// ── Human Formatters ────────────────────────────────────────────────────────

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    const TB: f64 = GB * 1024.0;
    let b = bytes as f64;
    if b >= TB {
        format!("{:.2} TB", b / TB)
    } else if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_rate(bps: f64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let v = bps.max(0.0);
    if v >= GB {
        format!("{:.2} GB/s", v / GB)
    } else if v >= MB {
        format!("{:.2} MB/s", v / MB)
    } else if v >= KB {
        format!("{:.1} KB/s", v / KB)
    } else {
        format!("{:.0} B/s", v)
    }
}

pub fn format_rate_compact(bps: f64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    let v = bps.max(0.0);
    if v >= MB {
        format!("{:.1}M/s", v / MB)
    } else if v >= KB {
        format!("{:.0}K/s", v / KB)
    } else if v >= 1.0 {
        format!("{:.0}B/s", v)
    } else {
        "0".to_string()
    }
}

pub fn format_uptime(secs: u64) -> String {
    let d = secs / 86_400;
    let h = (secs % 86_400) / 3_600;
    let m = (secs % 3_600) / 60;
    let s = secs % 60;
    if d > 0 {
        format!("{d}d {h:02}:{m:02}:{s:02}")
    } else {
        format!("{h:02}:{m:02}:{s:02}")
    }
}

pub fn format_cpu_time(secs: f64) -> String {
    let total = secs.max(0.0) as u64;
    let h = total / 3600;
    let m = (total % 3600) / 60;
    let s = total % 60;
    if h > 0 {
        format!("{h}h {m:02}m {s:02}s")
    } else if m > 0 {
        format!("{m}m {s:02}s")
    } else {
        format!("{secs:.1}s")
    }
}

pub fn format_time_hms(epoch_ms: u64) -> String {
    use chrono::{Local, TimeZone};
    Local
        .timestamp_millis_opt(epoch_ms as i64)
        .single()
        .map(|dt| dt.format("%H:%M:%S").to_string())
        .unwrap_or_else(|| "—".to_string())
}

// ── Pills & Badges ──────────────────────────────────────────────────────────

pub fn badge_pill(ui: &mut egui::Ui, label: &str, color: Color32) -> egui::Response {
    let font = mono(10.0);
    let is_dark = ui.visuals().dark_mode;
    let fill_a = if is_dark { 36 } else { 22 };
    let surface = ui.visuals().widgets.noninteractive.bg_fill;
    let pill_bg = blend_over(with_alpha(color, fill_a), surface);
    let fg = ensure_contrast(color, pill_bg, 4.6);
    let galley = ui.painter().layout_no_wrap(label.to_string(), font, fg);
    let pad = Vec2::new(6.0, 2.5);
    let size = galley.size() + pad * 2.0;
    let (rect, resp) = ui.allocate_exact_size(size, Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, Rounding::same(4.0), pill_bg);
    p.rect_stroke(
        rect,
        Rounding::same(4.0),
        Stroke::new(1.0_f32, blend_over(with_alpha(fg, if is_dark { 105 } else { 130 }), surface)),
    );
    p.galley(rect.min + pad, galley, fg);
    resp
}

pub fn section_heading(ui: &mut egui::Ui, p: &ThemePalette, title: &str, subtitle: Option<&str>) {
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(title)
                .font(prop(14.5))
                .strong()
                .color(p.text),
        );
        if let Some(sub) = subtitle {
            ui.label(
                egui::RichText::new(sub)
                    .font(prop(11.5))
                    .color(p.text_muted),
            );
        }
    });
}

// ── Graph Style Picker Widget & Shared Multi-Style Vector Engine ────────────

/// Compact dropdown allowing the user to switch between all 10 `GraphStyle` modes.
/// Marks `default_style` with `· Standard` and returns `true` when the selection changed.
pub fn graph_style_picker(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash,
    style: &mut GraphStyle,
    default_style: GraphStyle,
    width: f32,
) -> bool {
    let before = *style;
    egui::ComboBox::from_id_salt(id_salt)
        .selected_text(egui::RichText::new(style.short_label()).size(10.5))
        .width(width)
        .show_ui(ui, |ui| {
            ui.set_min_width(210.0);
            for &candidate in GraphStyle::ALL {
                let text = if candidate == default_style {
                    format!("{} (default)", candidate.label())
                } else {
                    candidate.label().to_string()
                };
                ui.selectable_value(style, candidate, text)
                    .on_hover_text(candidate.description());
            }
        })
        .response
        .on_hover_text(format!(
            "Graph style: {}\n{}",
            style.label(),
            style.description()
        ));
    *style != before
}

/// Parameters controlling a single rendered data series inside `paint_series_styled`.
#[derive(Clone, Copy)]
pub struct SeriesOpts {
    pub is_light: bool,
    pub crt_glow: bool,
    pub stroke_width: f32,
    pub fill_alpha: u8,
    pub show_endpoint_dot: bool,
    /// `(series_index, total_series)` — used for side-by-side dual bars and multi-series opacity.
    pub series_slot: (usize, usize),
    /// Plot smoothed/exact `avg` as the crisp primary trace and render `max` peaks as a subtle
    /// translucent upper veil (or peak-hold cap on Bars/LED). Ideal for high-frequency 30 Hz
    /// compressed/logarithmic sparklines so single-tick bursts don't strobe bottom-to-top.
    pub avg_primary: bool,
}

impl Default for SeriesOpts {
    fn default() -> Self {
        Self {
            is_light: false,
            crt_glow: false,
            stroke_width: 1.8,
            fill_alpha: 68,
            show_endpoint_dot: true,
            series_slot: (0, 1),
            avg_primary: false,
        }
    }
}

/// Paint the background grid matching `style` inside `plot`.
pub fn paint_plot_grid(
    painter: &egui::Painter,
    plot: Rect,
    grid_color: Color32,
    style: GraphStyle,
    large: bool,
) {
    if plot.width() < 4.0 || plot.height() < 3.0 {
        return;
    }
    match style {
        GraphStyle::TricorderClassic => {
            // Fixed 25 px horizontal pitch + 25/50/75 % value lines (Tricorder Classic grid)
            let pitch = 25.0_f32;
            let mut x = plot.min.x + pitch;
            while x < plot.max.x {
                painter.line_segment(
                    [Pos2::new(x, plot.min.y), Pos2::new(x, plot.max.y)],
                    Stroke::new(0.8_f32, grid_color),
                );
                x += pitch;
            }
            for q in 1..=3 {
                let y = plot.min.y + plot.height() * (q as f32 / 4.0);
                painter.line_segment(
                    [Pos2::new(plot.min.x, y), Pos2::new(plot.max.x, y)],
                    Stroke::new(0.8_f32, grid_color),
                );
            }
        }
        GraphStyle::HeatmapRibbon => {
            for q in 1..=3 {
                let y = plot.min.y + plot.height() * (q as f32 / 4.0);
                painter.line_segment(
                    [Pos2::new(plot.min.x, y), Pos2::new(plot.max.x, y)],
                    Stroke::new(0.6_f32, with_alpha(grid_color, 110)),
                );
            }
        }
        GraphStyle::LedSegments => {
            for q in 1..=3 {
                let y = plot.min.y + plot.height() * (q as f32 / 4.0);
                painter.line_segment(
                    [Pos2::new(plot.min.x, y), Pos2::new(plot.max.x, y)],
                    Stroke::new(0.6_f32, with_alpha(grid_color, 95)),
                );
            }
        }
        _ => {
            // Precision oscilloscope grid (4 horizontal intervals + 8 vertical intervals)
            let h_range = if large { 0..=4 } else { 1..=3 };
            for i in h_range {
                let y = plot.min.y + plot.height() * (i as f32 / 4.0);
                painter.line_segment(
                    [Pos2::new(plot.min.x, y), Pos2::new(plot.max.x, y)],
                    Stroke::new(if large { 1.0_f32 } else { 0.75_f32 }, grid_color),
                );
            }
            let v_divs = if large { 8 } else if plot.width() > 160.0 { 8 } else { 4 };
            for i in 1..v_divs {
                let x = plot.min.x + plot.width() * (i as f32 / v_divs as f32);
                painter.line_segment(
                    [Pos2::new(x, plot.min.y), Pos2::new(x, plot.max.y)],
                    Stroke::new(0.7_f32, with_alpha(grid_color, 165)),
                );
            }
        }
    }
}

/// Paint a flat uniform-alpha area under `pts` (authentic System Tricorder look).
pub fn paint_flat_area_under_curve(
    painter: &egui::Painter,
    pts: &[Pos2],
    bottom_y: f32,
    fill_color: Color32,
) {
    if pts.len() < 2 {
        return;
    }
    let mut mesh = egui::epaint::Mesh::default();
    mesh.vertices.reserve(pts.len() * 2);
    mesh.indices.reserve((pts.len() - 1) * 6);
    for &pt in pts {
        mesh.vertices.push(egui::epaint::Vertex {
            pos: pt,
            uv: egui::epaint::WHITE_UV,
            color: fill_color,
        });
        mesh.vertices.push(egui::epaint::Vertex {
            pos: Pos2::new(pt.x, bottom_y),
            uv: egui::epaint::WHITE_UV,
            color: fill_color,
        });
    }
    for i in 0..(pts.len() - 1) as u32 {
        let a = i * 2;
        mesh.indices
            .extend_from_slice(&[a, a + 2, a + 1, a + 1, a + 2, a + 3]);
    }
    painter.add(Shape::mesh(mesh));
}

/// Downsample `data` into `bins` buckets preserving peaks (max per bucket) so spikes stay visible.
fn bin_series_max(data: &[f32], bins: usize) -> Vec<f32> {
    if data.is_empty() || bins == 0 {
        return Vec::new();
    }
    if data.len() <= bins {
        return data
            .iter()
            .copied()
            .map(|v| if v.is_finite() { v } else { 0.0 })
            .collect();
    }
    let mut out = Vec::with_capacity(bins);
    let n = data.len();
    for b in 0..bins {
        let lo = b * n / bins;
        let hi = ((b + 1) * n / bins).max(lo + 1).min(n);
        let m = data[lo..hi]
            .iter()
            .copied()
            .filter(|v| v.is_finite())
            .fold(0.0_f32, f32::max);
        out.push(m);
    }
    out
}

/// Subdivide `pts` using Fritsch-Carlson / Brodlie monotone cubic Hermite interpolation:
/// strictly linear in `x` (zero horizontal fold-backs on non-uniform log-spaced points)
/// and shape-preserving in `y` (zero vertical overshoot / ringing between flat baseline & spikes).
fn catmull_rom_subdivide(pts: &[Pos2], min_y: f32, max_y: f32, steps: usize) -> Vec<Pos2> {
    let n = pts.len();
    if n < 3 || steps <= 1 {
        return pts.to_vec();
    }
    let mut dx = Vec::with_capacity(n - 1);
    let mut sec = Vec::with_capacity(n - 1);
    for i in 0..(n - 1) {
        let h = (pts[i + 1].x - pts[i].x).max(0.0);
        dx.push(h);
        if h > 1e-4 {
            sec.push((pts[i + 1].y - pts[i].y) / h);
        } else {
            sec.push(0.0);
        }
    }

    let mut tang = vec![0.0_f32; n];
    tang[0] = sec[0];
    tang[n - 1] = sec[n - 2];
    for k in 1..(n - 1) {
        let d0 = sec[k - 1];
        let d1 = sec[k];
        if d0 * d1 <= 0.0 || dx[k - 1] <= 1e-4 || dx[k] <= 1e-4 {
            tang[k] = 0.0;
        } else {
            // Brodlie weighted harmonic mean preserves monotonicity on non-uniform X grids.
            let w1 = 2.0 * dx[k] + dx[k - 1];
            let w2 = dx[k] + 2.0 * dx[k - 1];
            tang[k] = (w1 + w2) / (w1 / d0 + w2 / d1);
        }
    }

    let mut out = Vec::with_capacity((n - 1) * steps + 1);
    for i in 0..(n - 1) {
        let p1 = pts[i];
        let p2 = pts[i + 1];
        let h = dx[i];
        if h <= 1e-4 {
            out.push(Pos2::new(p1.x, p1.y.clamp(min_y, max_y)));
            continue;
        }
        let m1 = tang[i] * h;
        let m2 = tang[i + 1] * h;
        for s in 0..steps {
            let t = s as f32 / steps as f32;
            let t2 = t * t;
            let t3 = t2 * t;
            let h00 = 2.0 * t3 - 3.0 * t2 + 1.0;
            let h10 = t3 - 2.0 * t2 + t;
            let h01 = -2.0 * t3 + 3.0 * t2;
            let h11 = t3 - t2;
            let x = p1.x + h * t;
            let y = h00 * p1.y + h10 * m1 + h01 * p2.y + h11 * m2;
            out.push(Pos2::new(x, y.clamp(min_y, max_y)));
        }
    }
    let last = pts[n - 1];
    out.push(Pos2::new(last.x, last.y.clamp(min_y, max_y)));
    out
}

/// Apply a gentle 3-tap `[0.25, 0.5, 0.25]` visual smooth to screen-space curve points
/// (preserving first and last endpoints exactly) so 30 Hz quantized CPU core ticks (`0/50/100%`)
/// glide smoothly even in the spacious rightmost live zone.
fn smooth_screen_y(pts: &[Pos2], min_y: f32, max_y: f32) -> Vec<Pos2> {
    let n = pts.len();
    if n < 3 {
        return pts.to_vec();
    }
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let sy = if i == 0 || i == n - 1 {
            pts[i].y
        } else {
            0.25 * pts[i - 1].y + 0.5 * pts[i].y + 0.25 * pts[i + 1].y
        };
        out.push(Pos2::new(pts[i].x, sy.clamp(min_y, max_y)));
    }
    out
}

/// Apply a gentle 3-tap `[0.25, 0.5, 0.25]` smooth to screen-space peak envelope points while
/// guaranteeing the veil stays strictly at or above `avg_pts` (`y <= avg.y` in screen coords).
fn smooth_peak_veil(raw_max: &[Pos2], avg_pts: &[Pos2], min_y: f32) -> Vec<Pos2> {
    let n = raw_max.len().min(avg_pts.len());
    if n < 3 {
        return raw_max.to_vec();
    }
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let sy = if i == 0 || i == n - 1 {
            raw_max[i].y
        } else {
            0.25 * raw_max[i - 1].y + 0.5 * raw_max[i].y + 0.25 * raw_max[i + 1].y
        };
        let clamped_y = sy.min(avg_pts[i].y).max(min_y);
        out.push(Pos2::new(raw_max[i].x, clamped_y));
    }
    out
}

fn build_stepped_pts(pts: &[Pos2]) -> Vec<Pos2> {
    if pts.len() < 2 {
        return pts.to_vec();
    }
    let mut out = Vec::with_capacity(pts.len() * 2);
    out.push(pts[0]);
    for i in 1..pts.len() {
        out.push(Pos2::new(pts[i].x, pts[i - 1].y));
        out.push(pts[i]);
    }
    out
}

fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let r = (a.r() as f32 + (b.r() as f32 - a.r() as f32) * t).round() as u8;
    let g = (a.g() as f32 + (b.g() as f32 - a.g() as f32) * t).round() as u8;
    let bl = (a.b() as f32 + (b.b() as f32 - a.b() as f32) * t).round() as u8;
    Color32::from_rgb(r, g, bl)
}

fn thermal_color(norm: f32, accent: Color32, is_light: bool) -> Color32 {
    let n = norm.clamp(0.0, 1.0);
    let cool = if is_light {
        Color32::from_rgb(16, 108, 152)
    } else {
        Color32::from_rgb(20, 120, 170)
    };
    let amber = if is_light {
        Color32::from_rgb(168, 96, 0)
    } else {
        Color32::from_rgb(255, 190, 56)
    };
    let hot = if is_light {
        Color32::from_rgb(186, 28, 44)
    } else {
        Color32::from_rgb(255, 68, 92)
    };
    if n < 0.35 {
        lerp_color(cool, accent, n / 0.35)
    } else if n < 0.72 {
        lerp_color(accent, amber, (n - 0.35) / 0.37)
    } else {
        lerp_color(amber, hot, (n - 0.72) / 0.28)
    }
}

/// Core 10-style pure-vector series painter shared across all RustyTrace & Tricorder charts.
pub fn paint_series_styled(
    painter: &egui::Painter,
    plot: Rect,
    data: &[f32],
    max_v: f32,
    color: Color32,
    style: GraphStyle,
    opts: SeriesOpts,
) {
    if data.len() < 2 || plot.width() < 4.0 || plot.height() < 3.0 {
        return;
    }
    let max_v = max_v.max(0.0001);
    let (slot_idx, slot_total) = (opts.series_slot.0, opts.series_slot.1.max(1));
    let is_multi = slot_total > 1;
    let cp = painter.with_clip_rect(plot);

    match style {
        GraphStyle::TmogOscilloscope => {
            let pts = map_series_to_rect(data, plot, max_v);
            if opts.fill_alpha > 0 {
                paint_area_under_curve(&cp, &pts, plot.max.y, with_alpha(color, opts.fill_alpha));
            }
            if opts.crt_glow {
                cp.add(Shape::line(
                    pts.clone(),
                    Stroke::new(opts.stroke_width + 2.4, with_alpha(color, 58)),
                ));
            }
            cp.add(Shape::line(pts.clone(), Stroke::new(opts.stroke_width, color)));
            if opts.show_endpoint_dot && plot.height() >= 18.0 {
                if let Some(&last) = pts.last() {
                    cp.circle_filled(last, 2.7, color);
                }
            }
        }
        GraphStyle::TricorderClassic => {
            let pts = map_series_to_rect(data, plot, max_v);
            let alpha = if is_multi {
                (opts.fill_alpha / 2).clamp(18, 36)
            } else if opts.is_light {
                46
            } else {
                36
            };
            paint_flat_area_under_curve(&cp, &pts, plot.max.y, with_alpha(color, alpha));
            if opts.crt_glow {
                cp.add(Shape::line(
                    pts.clone(),
                    Stroke::new(opts.stroke_width + 1.8, with_alpha(color, 52)),
                ));
            }
            cp.add(Shape::line(pts, Stroke::new(opts.stroke_width.max(1.6), color)));
        }
        GraphStyle::SmoothSpline => {
            let raw = map_series_to_rect(data, plot, max_v);
            let steps = if raw.len() > 140 { 2 } else { 4 };
            let pts = catmull_rom_subdivide(&raw, plot.min.y, plot.max.y, steps);
            if opts.fill_alpha > 0 {
                paint_area_under_curve(&cp, &pts, plot.max.y, with_alpha(color, opts.fill_alpha));
            }
            if opts.crt_glow {
                cp.add(Shape::line(
                    pts.clone(),
                    Stroke::new(opts.stroke_width + 2.2, with_alpha(color, 52)),
                ));
            }
            cp.add(Shape::line(pts.clone(), Stroke::new(opts.stroke_width, color)));
            if opts.show_endpoint_dot && plot.height() >= 18.0 {
                if let Some(&last) = pts.last() {
                    cp.circle_filled(last, 2.8, color);
                }
            }
        }
        GraphStyle::Stepped => {
            let raw = map_series_to_rect(data, plot, max_v);
            let pts = build_stepped_pts(&raw);
            if opts.fill_alpha > 0 {
                paint_area_under_curve(
                    &cp,
                    &pts,
                    plot.max.y,
                    with_alpha(color, (opts.fill_alpha as f32 * 0.78) as u8),
                );
            }
            cp.add(Shape::line(pts, Stroke::new(opts.stroke_width, color)));
        }
        GraphStyle::LineOnly => {
            let pts = map_series_to_rect(data, plot, max_v);
            cp.add(Shape::line(pts.clone(), Stroke::new(opts.stroke_width + 0.2, color)));
            if opts.show_endpoint_dot && plot.height() >= 16.0 {
                if let Some(&last) = pts.last() {
                    cp.circle_filled(last, 2.6, color);
                }
            }
        }
        GraphStyle::NeonGlow => {
            let raw = map_series_to_rect(data, plot, max_v);
            let pts = if raw.len() <= 160 {
                catmull_rom_subdivide(&raw, plot.min.y, plot.max.y, 2)
            } else {
                raw
            };
            let glow_alpha = if opts.is_light { 34 } else { 42 };
            paint_area_under_curve(
                &cp,
                &pts,
                plot.max.y,
                with_alpha(color, (opts.fill_alpha as f32 * 0.65) as u8),
            );
            cp.add(Shape::line(
                pts.clone(),
                Stroke::new(opts.stroke_width + 6.5, with_alpha(color, glow_alpha / 2)),
            ));
            cp.add(Shape::line(
                pts.clone(),
                Stroke::new(opts.stroke_width + 3.2, with_alpha(color, glow_alpha + 28)),
            ));
            cp.add(Shape::line(pts.clone(), Stroke::new(opts.stroke_width + 0.3, color)));
            if !opts.is_light && plot.height() >= 14.0 {
                let core = lerp_color(color, Color32::WHITE, 0.55);
                cp.add(Shape::line(pts.clone(), Stroke::new(0.85_f32, core)));
            }
            if opts.show_endpoint_dot && plot.height() >= 14.0 {
                if let Some(&last) = pts.last() {
                    cp.circle_filled(last, 5.5, with_alpha(color, 75));
                    cp.circle_filled(last, 2.5, if opts.is_light { color } else { Color32::WHITE });
                }
            }
        }
        GraphStyle::Bars => {
            let min_pitch = if slot_total == 2 { 7.0 } else { 4.2 };
            let max_bins = (plot.width() / min_pitch).floor().max(4.0) as usize;
            let vals = bin_series_max(data, max_bins);
            let count = vals.len().max(1);
            let cell_w = plot.width() / count as f32;
            let bar_alpha = if is_multi { 155 } else if opts.is_light { 185 } else { 170 };
            let gap = if cell_w >= 6.0 { 1.2 } else { 0.4 };

            for (i, &v) in vals.iter().enumerate() {
                let norm = (v / max_v).clamp(0.0, 1.0);
                let bh = norm * plot.height();
                if bh < 0.6 {
                    continue;
                }
                let (x0, bw) = if slot_total == 2 {
                    let sub_w = ((cell_w - gap) * 0.5).max(1.0);
                    (plot.min.x + i as f32 * cell_w + slot_idx as f32 * sub_w, (sub_w - 0.5).max(1.0))
                } else {
                    (plot.min.x + i as f32 * cell_w, (cell_w - gap).max(1.0))
                };
                let br = Rect::from_min_max(
                    Pos2::new(x0, plot.max.y - bh),
                    Pos2::new(x0 + bw, plot.max.y),
                );
                cp.rect_filled(br, Rounding::ZERO, with_alpha(color, bar_alpha));
                if bh >= 2.0 {
                    cp.line_segment(
                        [Pos2::new(br.min.x, br.min.y), Pos2::new(br.max.x, br.min.y)],
                        Stroke::new(1.2_f32, color),
                    );
                }
            }
        }
        GraphStyle::LedSegments => {
            let min_pitch = if plot.width() > 260.0 { 7.5 } else { 5.5 };
            let max_bins = (plot.width() / min_pitch).floor().max(4.0) as usize;
            let vals = bin_series_max(data, max_bins);
            let count = vals.len().max(1);
            let col_w = plot.width() / count as f32;
            let seg_step = if plot.height() >= 90.0 {
                6.0_f32
            } else if plot.height() >= 36.0 {
                4.5_f32
            } else {
                3.2_f32
            };
            let n_segs = (plot.height() / seg_step).floor().clamp(3.0, 28.0) as usize;
            let seg_h = (plot.height() / n_segs as f32 - 1.1).max(1.2);
            let col_gap = if col_w >= 6.0 { 1.4 } else { 0.7 };
            let lit_alpha = if is_multi { 150 } else { 230 };
            let unlit = with_alpha(color, if opts.is_light { 18 } else { 14 });

            for (i, &v) in vals.iter().enumerate() {
                let norm = (v / max_v).clamp(0.0, 1.0);
                let lit_count = (norm * n_segs as f32).ceil() as usize;
                let (x0, bw) = if slot_total == 2 {
                    let sw = ((col_w - col_gap) * 0.5).max(1.2);
                    (plot.min.x + i as f32 * col_w + slot_idx as f32 * sw, (sw - 0.5).max(1.0))
                } else {
                    (plot.min.x + i as f32 * col_w, (col_w - col_gap).max(1.2))
                };
                for s in 0..n_segs {
                    let y_bot = plot.max.y - s as f32 * (plot.height() / n_segs as f32);
                    let y_top = (y_bot - seg_h).max(plot.min.y);
                    let sr = Rect::from_min_max(Pos2::new(x0, y_top), Pos2::new(x0 + bw, y_bot));
                    if s < lit_count && norm > 0.002 {
                        let seg_frac = (s + 1) as f32 / n_segs as f32;
                        let sc = if is_multi {
                            color
                        } else if seg_frac > 0.84 {
                            if opts.is_light {
                                Color32::from_rgb(186, 28, 44)
                            } else {
                                Color32::from_rgb(255, 78, 92)
                            }
                        } else if seg_frac > 0.64 {
                            if opts.is_light {
                                Color32::from_rgb(168, 96, 0)
                            } else {
                                Color32::from_rgb(255, 192, 64)
                            }
                        } else {
                            color
                        };
                        cp.rect_filled(sr, Rounding::same(0.8), with_alpha(sc, lit_alpha));
                    } else if slot_idx == 0 && plot.height() >= 22.0 && count <= 64 {
                        cp.rect_filled(sr, Rounding::same(0.6), unlit);
                    }
                }
            }
        }
        GraphStyle::HeatmapRibbon => {
            let max_bins = (plot.width() / 2.5).floor().max(6.0) as usize;
            let vals = bin_series_max(data, max_bins);
            let count = vals.len().max(1);
            let cell_w = plot.width() / count as f32;
            for (i, &v) in vals.iter().enumerate() {
                let norm = (v / max_v).clamp(0.0, 1.0);
                let x0 = plot.min.x + i as f32 * cell_w;
                let x1 = (x0 + cell_w + 0.4).min(plot.max.x);
                if is_multi {
                    let bh = norm * plot.height();
                    if bh > 0.5 {
                        let a = (35.0 + norm * 145.0) as u8;
                        cp.rect_filled(
                            Rect::from_min_max(Pos2::new(x0, plot.max.y - bh), Pos2::new(x1, plot.max.y)),
                            Rounding::ZERO,
                            with_alpha(color, a),
                        );
                    }
                } else {
                    let hc = thermal_color(norm, color, opts.is_light);
                    let bg_alpha = (22.0 + norm * 155.0) as u8;
                    cp.rect_filled(
                        Rect::from_min_max(Pos2::new(x0, plot.min.y), Pos2::new(x1, plot.max.y)),
                        Rounding::ZERO,
                        with_alpha(hc, bg_alpha / 3),
                    );
                    let bh = norm * plot.height();
                    if bh > 0.5 {
                        cp.rect_filled(
                            Rect::from_min_max(Pos2::new(x0, plot.max.y - bh), Pos2::new(x1, plot.max.y)),
                            Rounding::ZERO,
                            with_alpha(hc, (90.0 + norm * 145.0) as u8),
                        );
                    }
                }
            }
            let pts = map_series_to_rect(data, plot, max_v);
            let trace_col = if is_multi {
                color
            } else if opts.is_light {
                Color32::from_rgb(30, 38, 52)
            } else {
                with_alpha(Color32::WHITE, 210)
            };
            cp.add(Shape::line(pts, Stroke::new(1.25_f32, trace_col)));
        }
        GraphStyle::DotsStem => {
            let min_pitch = if plot.width() > 260.0 { 6.5 } else { 5.0 };
            let max_bins = (plot.width() / min_pitch).floor().max(4.0) as usize;
            let vals = bin_series_max(data, max_bins);
            let n = vals.len();
            let step_x = plot.width() / (n.saturating_sub(1)).max(1) as f32;
            let dot_r = if plot.height() < 20.0 { 1.6 } else { 2.4 };
            let stem_col = with_alpha(color, if is_multi { 110 } else { 150 });
            for (i, &v) in vals.iter().enumerate() {
                let norm = (v / max_v).clamp(0.0, 1.0);
                let x = plot.min.x + i as f32 * step_x;
                let y = plot.max.y - norm * plot.height();
                if norm > 0.002 {
                    cp.line_segment(
                        [Pos2::new(x, plot.max.y), Pos2::new(x, y)],
                        Stroke::new(1.1_f32, stem_col),
                    );
                }
                cp.circle_filled(Pos2::new(x, y), dot_r, color);
            }
        }
    }
}

/// Reusable vertical hover crosshair + floating pill tooltip inside `plot`.
#[allow(clippy::too_many_arguments)]
pub fn paint_hover_crosshair(
    painter: &egui::Painter,
    plot: Rect,
    hover: Pos2,
    data: &[f32],
    max_v: f32,
    color: Color32,
    label: &str,
    bg: Color32,
    text_col: Color32,
    guide_col: Color32,
) {
    if data.len() < 2 || !plot.contains(hover) {
        return;
    }
    let frac = ((hover.x - plot.min.x) / plot.width().max(1.0)).clamp(0.0, 1.0);
    let idx = ((frac * (data.len() - 1) as f32).round() as usize).min(data.len() - 1);
    let x = plot.min.x + (idx as f32 / (data.len() - 1) as f32) * plot.width();
    let norm = (data[idx] / max_v.max(0.0001)).clamp(0.0, 1.0);
    let y = plot.max.y - norm * plot.height();
    let pt = Pos2::new(x, y);

    painter.line_segment(
        [Pos2::new(x, plot.min.y), Pos2::new(x, plot.max.y)],
        Stroke::new(1.0_f32, with_alpha(guide_col, 165)),
    );
    painter.circle_filled(pt, 3.2, color);
    painter.circle_stroke(pt, 4.6, Stroke::new(1.1_f32, text_col));

    if plot.height() >= 18.0 && plot.width() >= 70.0 {
        let galley = painter.layout_no_wrap(label.to_string(), mono(9.5), text_col);
        let pad = Vec2::new(5.0, 2.0);
        let size = galley.size() + pad * 2.0;
        let mut tx = pt.x + 7.0;
        if tx + size.x > plot.max.x {
            tx = pt.x - size.x - 7.0;
        }
        let ty = (pt.y - size.y * 0.5)
            .clamp(plot.min.y, (plot.max.y - size.y).max(plot.min.y));
        let r = Rect::from_min_size(Pos2::new(tx.max(plot.min.x), ty), size);
        painter.rect_filled(r, Rounding::same(3.5), with_alpha(bg, 238));
        painter.rect_stroke(r, Rounding::same(3.5), Stroke::new(1.0_f32, color));
        painter.galley(r.min + pad, galley, text_col);
    }
}

// ── KPI Hero Card ───────────────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
pub fn kpi_card(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    width: f32,
    height: f32,
    label: &str,
    value: &str,
    sub: &str,
    accent: Color32,
    spark: Option<&[f32]>,
    spark_max: Option<f32>,
) -> egui::Response {
    kpi_card_styled(
        ui,
        p,
        width,
        height,
        label,
        value,
        sub,
        accent,
        spark,
        spark_max,
        GraphStyle::TmogOscilloscope,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn kpi_card_styled(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    width: f32,
    height: f32,
    label: &str,
    value: &str,
    sub: &str,
    accent: Color32,
    spark: Option<&[f32]>,
    spark_max: Option<f32>,
    style: GraphStyle,
) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());
    let painter = ui.painter();
    let bg = if resp.hovered() { p.card_hover } else { p.card };
    painter.rect_filled(rect, Rounding::same(8.0), bg);
    painter.rect_stroke(
        rect,
        Rounding::same(8.0),
        Stroke::new(1.0_f32, if resp.hovered() { with_alpha(accent, 140) } else { p.border }),
    );
    // Crisp left accent bar
    let bar = Rect::from_min_max(
        Pos2::new(rect.min.x + 1.0, rect.min.y + 8.0),
        Pos2::new(rect.min.x + 4.0, rect.max.y - 8.0),
    );
    painter.rect_filled(bar, Rounding::same(2.0), accent);

    let x = rect.min.x + 13.0;
    painter.text(
        Pos2::new(x, rect.min.y + 10.0),
        Align2::LEFT_TOP,
        label.to_uppercase(),
        prop(10.0),
        p.text_muted,
    );
    painter.text(
        Pos2::new(x, rect.min.y + 27.0),
        Align2::LEFT_TOP,
        value,
        mono(17.5),
        p.text,
    );
    painter.text(
        Pos2::new(x, rect.max.y - 11.0),
        Align2::LEFT_BOTTOM,
        sub,
        prop(10.5),
        p.text_muted,
    );

    if let Some(series) = spark {
        if series.len() >= 2 && width >= 170.0 {
            let sr = Rect::from_min_max(
                Pos2::new(rect.max.x - 62.0, rect.min.y + 18.0),
                Pos2::new(rect.max.x - 10.0, rect.max.y - 14.0),
            );
            paint_sparkline_styled(painter, sr, series, accent, spark_max, p.crt_glow, p.is_light, style);
        }
    }
    resp
}

// ── Inline Sparkline ────────────────────────────────────────────────────────

pub fn paint_sparkline(
    painter: &egui::Painter,
    rect: Rect,
    data: &[f32],
    color: Color32,
    fixed_max: Option<f32>,
    glow: bool,
) {
    paint_sparkline_styled(
        painter,
        rect,
        data,
        color,
        fixed_max,
        glow,
        false,
        GraphStyle::TmogOscilloscope,
    );
}

#[allow(clippy::too_many_arguments)]
pub fn paint_sparkline_styled(
    painter: &egui::Painter,
    rect: Rect,
    data: &[f32],
    color: Color32,
    fixed_max: Option<f32>,
    glow: bool,
    is_light: bool,
    style: GraphStyle,
) {
    if data.len() < 2 || rect.width() < 4.0 || rect.height() < 4.0 {
        return;
    }
    let max_v = fixed_max
        .unwrap_or_else(|| data.iter().copied().fold(0.0f32, f32::max).max(1.0))
        .max(0.0001);
    if style == GraphStyle::TricorderClassic && rect.height() >= 18.0 {
        let gcol = with_alpha(if is_light { Color32::from_rgb(160, 172, 188) } else { Color32::from_rgb(64, 68, 86) }, 110);
        paint_plot_grid(painter, rect, gcol, style, false);
    }
    paint_series_styled(
        painter,
        rect,
        data,
        max_v,
        color,
        style,
        SeriesOpts {
            is_light,
            crt_glow: glow,
            stroke_width: 1.5,
            fill_alpha: 44,
            show_endpoint_dot: false,
            series_slot: (0, 1),
            avg_primary: false,
        },
    );
}

pub fn paint_area_under_curve(
    painter: &egui::Painter,
    pts: &[Pos2],
    bottom_y: f32,
    top_color: Color32,
) {
    if pts.len() < 2 {
        return;
    }
    let bottom_color = with_alpha(top_color, 4);
    let mut mesh = egui::epaint::Mesh::default();
    mesh.vertices.reserve(pts.len() * 2);
    mesh.indices.reserve((pts.len() - 1) * 6);
    for &pt in pts {
        mesh.vertices.push(egui::epaint::Vertex {
            pos: pt,
            uv: egui::epaint::WHITE_UV,
            color: top_color,
        });
        mesh.vertices.push(egui::epaint::Vertex {
            pos: Pos2::new(pt.x, bottom_y),
            uv: egui::epaint::WHITE_UV,
            color: bottom_color,
        });
    }
    for i in 0..(pts.len() - 1) as u32 {
        let a = i * 2;
        let b = a + 1;
        let c = a + 2;
        let d = a + 3;
        mesh.indices.extend_from_slice(&[a, c, b, b, c, d]);
    }
    painter.add(Shape::mesh(mesh));
}

// ── Single-Series Oscilloscope ──────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
pub fn oscilloscope_single(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    height: f32,
    data: &[f32],
    color: Color32,
    fixed_max: Option<f32>,
    format_val: impl Fn(f32) -> String,
    label: &str,
) {
    oscilloscope_single_styled(
        ui,
        p,
        height,
        data,
        color,
        fixed_max,
        format_val,
        label,
        GraphStyle::TmogOscilloscope,
    );
}

#[allow(clippy::too_many_arguments)]
pub fn oscilloscope_single_styled(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    height: f32,
    data: &[f32],
    color: Color32,
    fixed_max: Option<f32>,
    format_val: impl Fn(f32) -> String,
    label: &str,
    style: GraphStyle,
) {
    let width = ui.available_width().max(120.0);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter_at(rect);

    painter.rect_filled(rect, Rounding::same(6.0), p.chart_bg);
    painter.rect_stroke(rect, Rounding::same(6.0), Stroke::new(1.0_f32, p.border));

    let pad_l = 8.0;
    let pad_r = 8.0;
    let pad_t = 22.0;
    let pad_b = 10.0;
    let plot = Rect::from_min_max(
        Pos2::new(rect.min.x + pad_l, rect.min.y + pad_t),
        Pos2::new(rect.max.x - pad_r, rect.max.y - pad_b),
    );

    paint_plot_grid(&painter, plot, p.grid, style, true);

    let peak = data.iter().copied().fold(0.0f32, f32::max);
    let max_v = fixed_max
        .unwrap_or_else(|| nice_upper_bound(peak))
        .max(0.001);

    // Header label & top scale
    painter.text(
        Pos2::new(rect.min.x + 10.0, rect.min.y + 5.0),
        Align2::LEFT_TOP,
        label,
        prop(10.5),
        p.text_muted,
    );
    painter.text(
        Pos2::new(rect.max.x - 10.0, rect.min.y + 5.0),
        Align2::RIGHT_TOP,
        format!("max {}  |  peak {}", format_val(max_v), format_val(peak)),
        mono(10.0),
        p.text_dim,
    );

    if data.len() >= 2 {
        paint_series_styled(
            &painter,
            plot,
            data,
            max_v,
            color,
            style,
            SeriesOpts {
                is_light: p.is_light,
                crt_glow: p.crt_glow,
                stroke_width: 1.85,
                fill_alpha: 72,
                show_endpoint_dot: true,
                series_slot: (0, 1),
                avg_primary: false,
            },
        );

        // Hover crosshair readout
        if let Some(hover) = resp.hover_pos() {
            if plot.contains(hover) {
                let frac = ((hover.x - plot.min.x) / plot.width().max(1.0)).clamp(0.0, 1.0);
                let idx = ((frac * (data.len() - 1) as f32).round() as usize).min(data.len() - 1);
                let ago = data.len() - 1 - idx;
                let tip = format!("{}  (-{}s)", format_val(data[idx]), ago);
                paint_hover_crosshair(
                    &painter,
                    plot,
                    hover,
                    data,
                    max_v,
                    color,
                    &tip,
                    p.sidebar,
                    p.text,
                    p.text_muted,
                );
            }
        }
    }
}

// ── Dual-Series Oscilloscope (Rx / Tx or Read / Write) ──────────────────────

#[allow(clippy::too_many_arguments)]
pub fn oscilloscope_dual(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    height: f32,
    a_label: &str,
    a_data: &[f32],
    a_color: Color32,
    b_label: &str,
    b_data: &[f32],
    b_color: Color32,
    format_val: impl Fn(f32) -> String,
) {
    oscilloscope_dual_styled(
        ui,
        p,
        height,
        a_label,
        a_data,
        a_color,
        b_label,
        b_data,
        b_color,
        format_val,
        GraphStyle::TmogOscilloscope,
    );
}

#[allow(clippy::too_many_arguments)]
pub fn oscilloscope_dual_styled(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    height: f32,
    a_label: &str,
    a_data: &[f32],
    a_color: Color32,
    b_label: &str,
    b_data: &[f32],
    b_color: Color32,
    format_val: impl Fn(f32) -> String,
    style: GraphStyle,
) {
    let width = ui.available_width().max(140.0);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter_at(rect);

    painter.rect_filled(rect, Rounding::same(6.0), p.chart_bg);
    painter.rect_stroke(rect, Rounding::same(6.0), Stroke::new(1.0_f32, p.border));

    let plot = Rect::from_min_max(
        Pos2::new(rect.min.x + 8.0, rect.min.y + 24.0),
        Pos2::new(rect.max.x - 8.0, rect.max.y - 10.0),
    );

    paint_plot_grid(&painter, plot, p.grid, style, true);

    let peak_a = a_data.iter().copied().fold(0.0f32, f32::max);
    let peak_b = b_data.iter().copied().fold(0.0f32, f32::max);
    let max_v = nice_upper_bound(peak_a.max(peak_b)).max(1024.0);

    // Legend
    let mut lx = rect.min.x + 10.0;
    let ly = rect.min.y + 11.0;
    painter.circle_filled(Pos2::new(lx + 3.0, ly), 3.5, a_color);
    lx += 11.0;
    let a_txt = format!(
        "{a_label}: {}",
        format_val(a_data.last().copied().unwrap_or(0.0))
    );
    let g_a = painter.layout_no_wrap(a_txt, mono(10.5), p.text);
    let g_aw = g_a.size().x;
    painter.galley(Pos2::new(lx, rect.min.y + 5.0), g_a, p.text);
    lx += g_aw + 16.0;

    painter.circle_filled(Pos2::new(lx + 3.0, ly), 3.5, b_color);
    lx += 11.0;
    let b_txt = format!(
        "{b_label}: {}",
        format_val(b_data.last().copied().unwrap_or(0.0))
    );
    let g_b = painter.layout_no_wrap(b_txt, mono(10.5), p.text);
    painter.galley(Pos2::new(lx, rect.min.y + 5.0), g_b, p.text);

    painter.text(
        Pos2::new(rect.max.x - 10.0, rect.min.y + 5.5),
        Align2::RIGHT_TOP,
        format!("scale {}", format_val(max_v)),
        mono(9.5),
        p.text_dim,
    );

    if a_data.len() >= 2 {
        paint_series_styled(
            &painter,
            plot,
            a_data,
            max_v,
            a_color,
            style,
            SeriesOpts {
                is_light: p.is_light,
                crt_glow: p.crt_glow,
                stroke_width: 1.8,
                fill_alpha: 64,
                show_endpoint_dot: false,
                series_slot: (0, 2),
                avg_primary: false,
            },
        );
    }
    if b_data.len() >= 2 {
        paint_series_styled(
            &painter,
            plot,
            b_data,
            max_v,
            b_color,
            style,
            SeriesOpts {
                is_light: p.is_light,
                crt_glow: p.crt_glow,
                stroke_width: 1.6,
                fill_alpha: 42,
                show_endpoint_dot: false,
                series_slot: (1, 2),
                avg_primary: false,
            },
        );
    }

    let n = a_data.len().max(b_data.len());
    if n >= 2 {
        if let Some(hover) = resp.hover_pos() {
            if plot.contains(hover) {
                let frac = ((hover.x - plot.min.x) / plot.width().max(1.0)).clamp(0.0, 1.0);
                let idx = ((frac * (n - 1) as f32).round() as usize).min(n - 1);
                let x = plot.min.x + frac * plot.width();
                painter.line_segment(
                    [Pos2::new(x, plot.min.y), Pos2::new(x, plot.max.y)],
                    Stroke::new(1.0_f32, with_alpha(p.text_muted, 150)),
                );
                let va = a_data.get(idx).copied().unwrap_or(0.0);
                let vb = b_data.get(idx).copied().unwrap_or(0.0);
                let tip = format!(
                    "{a_label} {}  |  {b_label} {}  (-{}s)",
                    format_val(va),
                    format_val(vb),
                    n - 1 - idx
                );
                paint_inline_tooltip(&painter, plot, Pos2::new(x, plot.min.y + 18.0), &tip, p);
            }
        }
    }
}

// ── Multi-Series Timeline (Top Apps Bandwidth) ──────────────────────────────

pub fn oscilloscope_multi(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    height: f32,
    series: &[(String, Vec<f32>)],
    format_val: impl Fn(f32) -> String,
) {
    oscilloscope_multi_styled(ui, p, height, series, format_val, GraphStyle::TmogOscilloscope);
}

pub fn oscilloscope_multi_styled(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    height: f32,
    series: &[(String, Vec<f32>)],
    format_val: impl Fn(f32) -> String,
    style: GraphStyle,
) {
    let width = ui.available_width().max(140.0);
    let (rect, _resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter_at(rect);

    painter.rect_filled(rect, Rounding::same(6.0), p.chart_bg);
    painter.rect_stroke(rect, Rounding::same(6.0), Stroke::new(1.0_f32, p.border));

    let plot = Rect::from_min_max(
        Pos2::new(rect.min.x + 8.0, rect.min.y + 24.0),
        Pos2::new(rect.max.x - 8.0, rect.max.y - 10.0),
    );
    paint_plot_grid(&painter, plot, p.grid, style, true);

    let peak = series
        .iter()
        .flat_map(|(_, v)| v.iter().copied())
        .fold(0.0f32, f32::max);
    let max_v = nice_upper_bound(peak).max(1024.0);

    let total = series.len().max(1);
    let mut lx = rect.min.x + 10.0;
    for (i, (name, vals)) in series.iter().enumerate() {
        let col = p.series_color(i);
        if lx < rect.max.x - 130.0 {
            painter.circle_filled(Pos2::new(lx + 3.0, rect.min.y + 11.0), 3.5, col);
            lx += 10.0;
            let short: String = name.chars().take(15).collect();
            let g = painter.layout_no_wrap(short, prop(10.5), p.text);
            let gw = g.size().x;
            painter.galley(Pos2::new(lx, rect.min.y + 5.0), g, p.text);
            lx += gw + 12.0;
        }
        if vals.len() >= 2 {
            paint_series_styled(
                &painter,
                plot,
                vals,
                max_v,
                col,
                style,
                SeriesOpts {
                    is_light: p.is_light,
                    crt_glow: p.crt_glow,
                    stroke_width: 1.65,
                    fill_alpha: 26,
                    show_endpoint_dot: false,
                    series_slot: (i, total.max(2)),
                    avg_primary: false,
                },
            );
        }
    }

    painter.text(
        Pos2::new(rect.max.x - 10.0, rect.min.y + 5.5),
        Align2::RIGHT_TOP,
        format!("scale {}", format_val(max_v)),
        mono(9.5),
        p.text_dim,
    );
}

// ── Per-Core CPU Tile (P-Core vs E-Core color coded!) ───────────────────────

#[allow(clippy::too_many_arguments)]
pub fn core_tile(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    width: f32,
    height: f32,
    core_idx: usize,
    kind: CoreKind,
    pct: f32,
    freq_mhz: u64,
    history: &[f32],
) {
    core_tile_styled(
        ui,
        p,
        width,
        height,
        core_idx,
        kind,
        pct,
        freq_mhz,
        history,
        GraphStyle::TmogOscilloscope,
    );
}

#[allow(clippy::too_many_arguments)]
pub fn core_tile_styled(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    width: f32,
    height: f32,
    core_idx: usize,
    kind: CoreKind,
    pct: f32,
    freq_mhz: u64,
    history: &[f32],
    style: GraphStyle,
) {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter_at(rect);

    let color = match kind {
        CoreKind::Performance => p.p_core,
        CoreKind::Efficiency => p.e_core,
        CoreKind::Standard => p.accent,
    };
    let tint = if pct >= 88.0 {
        Some(with_alpha(p.red, if p.is_light { 24 } else { 36 }))
    } else if pct >= 60.0 {
        Some(with_alpha(p.amber, if p.is_light { 18 } else { 24 }))
    } else {
        None
    };

    painter.rect_filled(rect, Rounding::same(5.0), p.chart_bg);
    let tile_bg = if let Some(t) = tint {
        painter.rect_filled(rect, Rounding::same(5.0), t);
        blend_over(t, p.chart_bg)
    } else {
        p.chart_bg
    };
    let label_col = ensure_contrast(color, tile_bg, 4.6);
    painter.rect_stroke(
        rect,
        Rounding::same(5.0),
        Stroke::new(1.0_f32, if resp.hovered() { color } else { p.border }),
    );

    let spark_rect = Rect::from_min_max(
        Pos2::new(rect.min.x + 2.0, rect.min.y + 18.0),
        Pos2::new(rect.max.x - 2.0, rect.max.y - 2.0),
    );
    paint_sparkline_styled(
        &painter,
        spark_rect,
        history,
        color,
        Some(100.0),
        p.crt_glow,
        p.is_light,
        style,
    );

    painter.text(
        Pos2::new(rect.min.x + 6.0, rect.min.y + 4.0),
        Align2::LEFT_TOP,
        format!("{}{core_idx}", kind.short_label()),
        mono(9.5),
        label_col,
    );
    painter.text(
        Pos2::new(rect.max.x - 6.0, rect.min.y + 4.0),
        Align2::RIGHT_TOP,
        format!("{pct:.0}%"),
        mono(10.0),
        p.text,
    );

    resp.on_hover_text(format!(
        "Logical Core #{core_idx} ({:?})\nUsage: {pct:.1}%\nClock: {freq_mhz} MHz",
        kind
    ));
}

// ── Horizontal Ranked Bar & Segmented Bar ───────────────────────────────────

pub fn segmented_bar(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    height: f32,
    fraction: f32,
    fill_color: Color32,
    left_text: &str,
    right_text: &str,
) {
    let w = ui.available_width().max(60.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(w, height), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, Rounding::same(4.0), p.extreme_bg);
    let fw = (rect.width() * fraction.clamp(0.0, 1.0)).max(0.0);
    let filled_bg = blend_over(fill_color, p.extreme_bg);
    let frect = if fw > 0.5 {
        let r = Rect::from_min_size(rect.min, Vec2::new(fw, rect.height()));
        // Paint pre-composited opaque sRGB fill so GPU framebuffer matches WCAG luminance math.
        painter.rect_filled(r, Rounding::same(4.0), filled_bg);
        Some(r)
    } else {
        None
    };
    painter.rect_stroke(rect, Rounding::same(4.0), Stroke::new(1.0_f32, p.border));

    if height >= 12.0 {
        let draw_labels = |pt: &egui::Painter, col: Color32| {
            if !left_text.is_empty() {
                pt.text(
                    Pos2::new(rect.min.x + 7.0, rect.center().y),
                    Align2::LEFT_CENTER,
                    left_text,
                    mono(9.5),
                    col,
                );
            }
            if !right_text.is_empty() {
                pt.text(
                    Pos2::new(rect.max.x - 7.0, rect.center().y),
                    Align2::RIGHT_CENTER,
                    right_text,
                    mono(9.5),
                    col,
                );
            }
        };
        if let Some(fr) = frect {
            // Dual-pass clipped ink so text remains >= 4.5:1 across both empty & filled halves.
            let empty_r = Rect::from_min_max(Pos2::new(fr.max.x, rect.min.y), rect.max);
            if empty_r.width() > 0.5 {
                draw_labels(&painter.with_clip_rect(empty_r), p.text);
            }
            draw_labels(&painter.with_clip_rect(fr), best_text_on(filled_bg));
        } else {
            draw_labels(painter, p.text);
        }
    }
}

pub fn heat_bar_cell(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    width: f32,
    height: f32,
    fraction: f32,
    color: Color32,
    label: &str,
) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter();
    let f = fraction.clamp(0.0, 1.0);
    if f > 0.005 {
        let bar = Rect::from_min_size(rect.min, Vec2::new(rect.width() * f, rect.height()));
        let alpha = if p.is_light { 36 } else { 44 };
        let bar_col = blend_over(with_alpha(color, alpha), p.row_base);
        painter.rect_filled(bar, Rounding::same(3.0), bar_col);
    }
    painter.text(
        Pos2::new(rect.max.x - 4.0, rect.center().y),
        Align2::RIGHT_CENTER,
        label,
        mono(11.0),
        p.text,
    );
}

// ── Storage Disk Treemap ────────────────────────────────────────────────────

pub fn draw_disk_treemap(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    root: &DiskItem,
    height: f32,
) -> Option<std::path::PathBuf> {
    let w = ui.available_width().max(200.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(w, height), Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, Rounding::same(6.0), p.chart_bg);
    painter.rect_stroke(rect, Rounding::same(6.0), Stroke::new(1.0_f32, p.border));

    let positive: Vec<&DiskItem> = root
        .children
        .iter()
        .filter(|c| c.size_bytes > 0)
        .collect();
    if positive.is_empty() {
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            "No visible items to map",
            prop(12.0),
            p.text_muted,
        );
        return None;
    }

    let top_n = 24usize;
    let shown_bytes: u64 = positive.iter().take(top_n).map(|c| c.size_bytes).sum();
    let tail_count = positive.len().saturating_sub(top_n);
    let tail_files: u64 = positive.iter().skip(top_n).map(|c| c.file_count).sum();
    let other_bytes = root.size_bytes.saturating_sub(shown_bytes);
    let other_bucket = (other_bytes > 0).then(|| DiskItem {
        name: if tail_count > 0 {
            format!("Other ({tail_count}+ items)")
        } else {
            "Other (smaller items)".to_string()
        },
        path: root.path.clone(),
        size_bytes: other_bytes,
        file_count: tail_files,
        is_dir: false,
        children: Vec::new(),
    });
    let mut items: Vec<&DiskItem> = positive.into_iter().take(top_n).collect();
    if let Some(ref ob) = other_bucket {
        items.push(ob);
    }

    let mut rects = Vec::with_capacity(items.len());
    layout_slice_dice(rect.shrink(4.0), &items, 0, &mut rects);

    let mut clicked = None;
    for (idx, (item, r)) in rects.into_iter().enumerate() {
        if r.width() < 2.0 || r.height() < 2.0 {
            continue;
        }
        let col = p.series_color(idx);
        let resp = ui.interact(r, ui.id().with(("tm", idx, &item.name)), Sense::click());
        let alpha = if resp.hovered() { 155 } else { 95 };
        let tile_bg = blend_over(with_alpha(col, alpha), p.chart_bg);
        painter.rect_filled(r.shrink(1.0), Rounding::same(3.0), tile_bg);
        painter.rect_stroke(
            r.shrink(1.0),
            Rounding::same(3.0),
            Stroke::new(1.0_f32, if resp.hovered() { p.text } else { with_alpha(col, 190) }),
        );
        if r.width() > 68.0 && r.height() > 30.0 {
            let max_chars = ((r.width() - 10.0) / 6.8) as usize;
            let disp: String = item.name.chars().take(max_chars.max(4)).collect();
            let ink = best_text_on(tile_bg);
            painter.text(
                Pos2::new(r.min.x + 6.0, r.min.y + 5.0),
                Align2::LEFT_TOP,
                disp,
                prop(10.5),
                ink,
            );
            painter.text(
                Pos2::new(r.min.x + 6.0, r.min.y + 18.0),
                Align2::LEFT_TOP,
                format_bytes(item.size_bytes),
                mono(9.5),
                ink,
            );
        }
        if resp.clicked() && item.is_dir {
            clicked = Some(item.path.clone());
        }
        let pct = if root.size_bytes > 0 {
            item.size_bytes as f64 / root.size_bytes as f64 * 100.0
        } else {
            0.0
        };
        resp.on_hover_text(format!(
            "{}\n{} ({:.1}%)\n{} file(s){}",
            item.path.display(),
            format_bytes(item.size_bytes),
            pct,
            item.file_count,
            if item.is_dir { "\nClick to scan subfolder" } else { "" }
        ));
    }
    clicked
}

fn layout_slice_dice<'a>(
    rect: Rect,
    items: &[&'a DiskItem],
    depth: usize,
    out: &mut Vec<(&'a DiskItem, Rect)>,
) {
    if items.is_empty() || rect.width() <= 1.0 || rect.height() <= 1.0 {
        return;
    }
    if items.len() == 1 {
        out.push((items[0], rect));
        return;
    }
    let total: u64 = items.iter().map(|i| i.size_bytes).sum();
    if total == 0 {
        return;
    }
    // Split near half total size for balanced aspect ratios (binary treemap!)
    let half = total / 2;
    let mut acc = 0u64;
    let mut split = 1usize;
    for (i, it) in items.iter().enumerate() {
        acc += it.size_bytes;
        if acc >= half {
            split = (i + 1).min(items.len() - 1);
            break;
        }
    }
    let left_sum: u64 = items[..split].iter().map(|i| i.size_bytes).sum();
    let ratio = (left_sum as f32 / total as f32).clamp(0.05, 0.95);

    let horizontal = rect.width() >= rect.height();
    let (r1, r2) = if horizontal {
        let mid_x = rect.min.x + rect.width() * ratio;
        (
            Rect::from_min_max(rect.min, Pos2::new(mid_x, rect.max.y)),
            Rect::from_min_max(Pos2::new(mid_x, rect.min.y), rect.max),
        )
    } else {
        let mid_y = rect.min.y + rect.height() * ratio;
        (
            Rect::from_min_max(rect.min, Pos2::new(rect.max.x, mid_y)),
            Rect::from_min_max(Pos2::new(rect.min.x, mid_y), rect.max),
        )
    };
    layout_slice_dice(r1, &items[..split], depth + 1, out);
    layout_slice_dice(r2, &items[split..], depth + 1, out);
}

// ── Flight Recorder Interactive Timeline Scrubber ───────────────────────────

pub fn draw_flight_timeline(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    frames: &[FlightFrame],
    selected_idx: &mut usize,
    height: f32,
) -> bool {
    draw_flight_timeline_styled(ui, p, frames, selected_idx, height, GraphStyle::TmogOscilloscope)
}

pub fn draw_flight_timeline_styled(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    frames: &[FlightFrame],
    selected_idx: &mut usize,
    height: f32,
    style: GraphStyle,
) -> bool {
    let w = ui.available_width().max(200.0);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, height), Sense::click_and_drag());
    let painter = ui.painter_at(rect);

    painter.rect_filled(rect, Rounding::same(6.0), p.chart_bg);
    painter.rect_stroke(rect, Rounding::same(6.0), Stroke::new(1.0_f32, p.border));

    if frames.is_empty() {
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            "Waiting for telemetry frames...",
            prop(12.0),
            p.text_muted,
        );
        return false;
    }

    let plot = Rect::from_min_max(
        Pos2::new(rect.min.x + 8.0, rect.min.y + 24.0),
        Pos2::new(rect.max.x - 8.0, rect.max.y - 18.0),
    );
    paint_plot_grid(&painter, plot, p.grid, style, true);

    let cpu_vals: Vec<f32> = frames.iter().map(|f| f.cpu_pct).collect();
    let ram_vals: Vec<f32> = frames.iter().map(|f| f.ram_pct).collect();
    let net_vals: Vec<f32> = frames
        .iter()
        .map(|f| (f.net_rx_bps + f.net_tx_bps) as f32)
        .collect();
    let net_max = net_vals.iter().copied().fold(0.0f32, f32::max).max(1024.0);

    if frames.len() >= 2 {
        paint_series_styled(
            &painter,
            plot,
            &net_vals,
            net_max,
            with_alpha(p.green, 200),
            style,
            SeriesOpts {
                is_light: p.is_light,
                crt_glow: p.crt_glow,
                stroke_width: 1.25,
                fill_alpha: 38,
                show_endpoint_dot: false,
                series_slot: (0, 3),
                avg_primary: false,
            },
        );
        paint_series_styled(
            &painter,
            plot,
            &ram_vals,
            100.0,
            with_alpha(p.purple, 210),
            style,
            SeriesOpts {
                is_light: p.is_light,
                crt_glow: p.crt_glow,
                stroke_width: 1.35,
                fill_alpha: 0,
                show_endpoint_dot: false,
                series_slot: (1, 3),
                avg_primary: false,
            },
        );
        paint_series_styled(
            &painter,
            plot,
            &cpu_vals,
            100.0,
            p.accent,
            style,
            SeriesOpts {
                is_light: p.is_light,
                crt_glow: p.crt_glow,
                stroke_width: 1.85,
                fill_alpha: 60,
                show_endpoint_dot: false,
                series_slot: (2, 3),
                avg_primary: false,
            },
        );
    }

    // Spike markers along top edge
    let denom = (frames.len().saturating_sub(1)).max(1) as f32;
    for (i, f) in frames.iter().enumerate() {
        if f.spikes.is_empty() {
            continue;
        }
        let x = plot.min.x + (i as f32 / denom) * plot.width();
        let scol = if f.spikes.contains(&SpikeKind::CpuSpike) {
            p.red
        } else if f.spikes.contains(&SpikeKind::NetworkBurst) {
            p.amber
        } else {
            p.orange
        };
        painter.line_segment(
            [Pos2::new(x, plot.min.y), Pos2::new(x, plot.max.y)],
            Stroke::new(1.0_f32, with_alpha(scol, 70)),
        );
        painter.circle_filled(Pos2::new(x, plot.min.y - 5.0), 3.0, scol);
    }

    // Interactive scrubbing
    let mut scrubbed = false;
    if resp.clicked() || resp.dragged() {
        if let Some(pos) = resp.interact_pointer_pos() {
            let frac = ((pos.x - plot.min.x) / plot.width().max(1.0)).clamp(0.0, 1.0);
            *selected_idx = ((frac * denom).round() as usize).min(frames.len() - 1);
            scrubbed = true;
        }
    }

    // Playhead indicator
    let clamped = (*selected_idx).min(frames.len() - 1);
    let px = plot.min.x + (clamped as f32 / denom) * plot.width();
    painter.line_segment(
        [Pos2::new(px, rect.min.y + 18.0), Pos2::new(px, plot.max.y)],
        Stroke::new(2.0_f32, p.amber),
    );
    painter.circle_filled(Pos2::new(px, plot.max.y), 4.5, p.amber);

    // Legend & time axis (avoid overlapping playhead label near edges)
    painter.text(
        Pos2::new(rect.min.x + 10.0, rect.min.y + 4.0),
        Align2::LEFT_TOP,
        "● CPU %   ● RAM %   ● Net (auto)   ● Spikes",
        mono(10.0),
        p.text_muted,
    );
    let play_x = px.clamp(plot.min.x + 36.0, plot.max.x - 36.0);
    if (play_x - plot.min.x) > 78.0 {
        painter.text(
            Pos2::new(plot.min.x, rect.max.y - 3.0),
            Align2::LEFT_BOTTOM,
            format_time_hms(frames.first().unwrap().timestamp_ms),
            mono(9.5),
            p.text_dim,
        );
    }
    painter.text(
        Pos2::new(play_x, rect.max.y - 3.0),
        Align2::CENTER_BOTTOM,
        format_time_hms(frames[clamped].timestamp_ms),
        mono(9.5),
        p.amber,
    );
    if (plot.max.x - play_x) > 78.0 {
        painter.text(
            Pos2::new(plot.max.x, rect.max.y - 3.0),
            Align2::RIGHT_BOTTOM,
            format_time_hms(frames.last().unwrap().timestamp_ms),
            mono(9.5),
            p.text_dim,
        );
    }

    scrubbed
}

// ── Internal Geometry Helpers ───────────────────────────────────────────────

fn map_series_to_rect(data: &[f32], plot: Rect, max_v: f32) -> Vec<Pos2> {
    let n = data.len();
    let denom = max_v.max(0.0001);
    let step_x = plot.width() / (n - 1).max(1) as f32;
    let mut pts = Vec::with_capacity(n);
    for (i, &v) in data.iter().enumerate() {
        let norm = if v.is_finite() {
            (v / denom).clamp(0.0, 1.0)
        } else {
            0.0
        };
        pts.push(Pos2::new(
            plot.min.x + i as f32 * step_x,
            plot.max.y - norm * plot.height(),
        ));
    }
    pts
}

// ── TMOG Logarithmic Time-Axis Widget & Peak-Preserving Chart Painters ──────

/// Default knee constant (seconds) for TMOG logarithmic compression:
/// keeps the rightmost 0..60s spacious & detailed while stacking minutes/hours/days on the left.
pub const TMOG_LOG_KNEE_SECS: f32 = 15.0;
/// Default minimum display span (seconds) during initial warm-up before the oldest sample reaches
/// the left edge (`u = 0.0`).
pub const TMOG_MIN_LOG_SPAN_SECS: f32 = 30.0;
/// Default rolling span (seconds) when user switches a TMOG view to `TimeAxisMode::Linear`.
pub const TMOG_LINEAR_SPAN_SECS: f32 = 120.0;

/// Compact segmented `[ Log | Lin ]` toggle for switching horizontal time-axis compression.
/// Returns `true` when the mode changed.
pub fn time_axis_toggle(ui: &mut egui::Ui, mode: &mut TimeAxisMode) -> bool {
    let before = *mode;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        ui.selectable_value(
            mode,
            TimeAxisMode::Logarithmic,
            egui::RichText::new("Log").font(mono(10.0)),
        )
        .on_hover_text(TimeAxisMode::Logarithmic.description());
        ui.selectable_value(
            mode,
            TimeAxisMode::Linear,
            egui::RichText::new("Lin").font(mono(10.0)),
        )
        .on_hover_text(TimeAxisMode::Linear.description());
    });
    *mode != before
}

/// Paint a peak-envelope ribbon mesh between `avg_pts[i]` (bottom) and `max_pts[i]` (top),
/// revealing transient spikes inside compressed historical buckets without obscuring average load.
fn paint_envelope_band(
    painter: &egui::Painter,
    max_pts: &[Pos2],
    avg_pts: &[Pos2],
    band_color: Color32,
) {
    let n = max_pts.len().min(avg_pts.len());
    if n < 2 {
        return;
    }
    let mut mesh = egui::epaint::Mesh::default();
    mesh.vertices.reserve(n * 2);
    mesh.indices.reserve((n - 1) * 6);
    for i in 0..n {
        mesh.vertices.push(egui::epaint::Vertex {
            pos: max_pts[i],
            uv: egui::epaint::WHITE_UV,
            color: band_color,
        });
        mesh.vertices.push(egui::epaint::Vertex {
            pos: avg_pts[i],
            uv: egui::epaint::WHITE_UV,
            color: with_alpha(band_color, band_color.a() / 2),
        });
    }
    for i in 0..(n - 1) as u32 {
        let a = i * 2;
        mesh.indices
            .extend_from_slice(&[a, a + 2, a + 1, a + 1, a + 2, a + 3]);
    }
    painter.add(Shape::mesh(mesh));
}

/// Soft peak veil mesh that gently fades *upward* from `avg_pts` to `veil_pts`,
/// showing burst spikes gracefully without overpowering the primary `avg` curve.
fn paint_peak_veil_band(
    painter: &egui::Painter,
    veil_pts: &[Pos2],
    avg_pts: &[Pos2],
    base_color: Color32,
) {
    let n = veil_pts.len().min(avg_pts.len());
    if n < 2 {
        return;
    }
    let top_col = with_alpha(base_color, (base_color.a() as f32 * 0.45).round() as u8);
    let mut mesh = egui::epaint::Mesh::default();
    mesh.vertices.reserve(n * 2);
    mesh.indices.reserve((n - 1) * 6);
    for i in 0..n {
        mesh.vertices.push(egui::epaint::Vertex {
            pos: veil_pts[i],
            uv: egui::epaint::WHITE_UV,
            color: top_col,
        });
        mesh.vertices.push(egui::epaint::Vertex {
            pos: avg_pts[i],
            uv: egui::epaint::WHITE_UV,
            color: base_color,
        });
    }
    for i in 0..(n - 1) as u32 {
        let a = i * 2;
        mesh.indices
            .extend_from_slice(&[a, a + 2, a + 1, a + 1, a + 2, a + 3]);
    }
    painter.add(Shape::mesh(mesh));
}

#[inline]
fn plot_point_to_pos(plot: Rect, u: f32, val: f32, max_v: f32) -> Pos2 {
    let norm = if val.is_finite() {
        (val / max_v.max(0.0001)).clamp(0.0, 1.0)
    } else {
        0.0
    };
    Pos2::new(
        plot.min.x + u.clamp(0.0, 1.0) * plot.width(),
        plot.max.y - norm * plot.height(),
    )
}

/// Bin sparse `PlotPoint`s into `bins` uniform horizontal buckets preserving exact peak (`max`).
fn bin_projected_max(points: &[PlotPoint], bins: usize) -> Vec<Option<f32>> {
    let mut out = vec![None; bins];
    if points.is_empty() || bins == 0 {
        return out;
    }
    for pt in points {
        let b = ((pt.u.clamp(0.0, 1.0) * (bins - 1) as f32).round() as usize).min(bins - 1);
        out[b] = Some(out[b].map_or(pt.max, |prev: f32| prev.max(pt.max)));
    }
    // Fill interior gaps between widely-spaced live points on the right edge via linear interp
    // so Bars / LED / Heatmap look continuous instead of empty vertical slits!
    let mut prev_idx: Option<usize> = None;
    for i in 0..bins {
        if let Some(cur_v) = out[i] {
            if let Some(pi) = prev_idx {
                if i > pi + 1 {
                    let pv = out[pi].unwrap_or(cur_v);
                    let span = (i - pi) as f32;
                    for k in (pi + 1)..i {
                        let t = (k - pi) as f32 / span;
                        out[k] = Some(pv + (cur_v - pv) * t);
                    }
                }
            }
            prev_idx = Some(i);
        }
    }
    out
}

/// Bin `PlotPoint`s into `bins` uniform horizontal slots preserving BOTH weighted `avg` and exact `max`.
fn bin_projected_avg_max(points: &[PlotPoint], bins: usize) -> Vec<Option<(f32, f32)>> {
    if points.is_empty() || bins == 0 {
        return vec![None; bins];
    }
    let mut sum = vec![0.0_f64; bins];
    let mut cnt = vec![0.0_f64; bins];
    let mut mx = vec![0.0_f32; bins];
    for pt in points {
        let b = ((pt.u.clamp(0.0, 1.0) * (bins - 1) as f32).round() as usize).min(bins - 1);
        let w = pt.count.max(1) as f64;
        sum[b] += pt.avg as f64 * w;
        cnt[b] += w;
        mx[b] = mx[b].max(pt.max);
    }
    let mut out: Vec<Option<(f32, f32)>> = (0..bins)
        .map(|i| {
            if cnt[i] > 0.0 {
                let a = (sum[i] / cnt[i]) as f32;
                Some((a.min(mx[i]), mx[i]))
            } else {
                None
            }
        })
        .collect();
    let mut prev_idx: Option<usize> = None;
    for i in 0..bins {
        if let Some((ca, cm)) = out[i] {
            if let Some(pi) = prev_idx {
                if i > pi + 1 {
                    let (pa, pm) = out[pi].unwrap_or((ca, cm));
                    let span = (i - pi) as f32;
                    for (k, slot) in out.iter_mut().enumerate().take(i).skip(pi + 1) {
                        let t = (k - pi) as f32 / span;
                        *slot = Some((pa + (ca - pa) * t, pm + (cm - pm) * t));
                    }
                }
            }
            prev_idx = Some(i);
        }
    }
    out
}

/// Paint horizontal value lines (+ optional Y-axis tick text) and vertical logarithmic/linear
/// time lines (+ optional X-axis time tick text placed below `plot.max.y`).
#[allow(clippy::too_many_arguments)]
pub fn paint_log_plot_grid(
    painter: &egui::Painter,
    plot: Rect,
    grid_color: Color32,
    label_color: Color32,
    style: GraphStyle,
    mode: TimeAxisMode,
    display_span_secs: f32,
    knee_secs: f32,
    large: bool,
    x_label_y: Option<f32>,
    y_max: Option<f32>,
    format_y: Option<&dyn Fn(f32) -> String>,
) {
    if plot.width() < 4.0 || plot.height() < 3.0 {
        return;
    }
    let h_alpha = match style {
        GraphStyle::HeatmapRibbon => 110,
        GraphStyle::LedSegments => 95,
        _ => grid_color.a(),
    };
    let h_col = Color32::from_rgba_unmultiplied(
        grid_color.r(),
        grid_color.g(),
        grid_color.b(),
        h_alpha,
    );
    let h_range = if large { 0..=4 } else { 1..=3 };
    for i in h_range {
        let frac = i as f32 / 4.0;
        let y = plot.min.y + plot.height() * frac;
        painter.line_segment(
            [Pos2::new(plot.min.x, y), Pos2::new(plot.max.x, y)],
            Stroke::new(if large { 0.9_f32 } else { 0.7_f32 }, h_col),
        );
        if large && i < 4 && plot.height() >= 84.0 {
            if let (Some(ym), Some(fmt)) = (y_max, format_y) {
                if i == 0 || i == 2 || (plot.height() >= 135.0 && (i == 1 || i == 3)) {
                    let val = ym * (1.0 - frac);
                    painter.text(
                        Pos2::new(plot.min.x + 3.0, y + 1.5),
                        Align2::LEFT_TOP,
                        fmt(val),
                        mono(8.2),
                        label_color,
                    );
                }
            }
        }
    }

    if matches!(style, GraphStyle::TricorderClassic) && mode == TimeAxisMode::Linear && !large {
        let pitch = 25.0_f32;
        let mut x = plot.min.x + pitch;
        while x < plot.max.x {
            painter.line_segment(
                [Pos2::new(x, plot.min.y), Pos2::new(x, plot.max.y)],
                Stroke::new(0.8_f32, grid_color),
            );
            x += pitch;
        }
        return;
    }

    let min_gap = if large { 54.0 } else { 36.0 };
    let mut ticks = pick_time_ticks(mode, display_span_secs, knee_secs, plot.width(), min_gap);
    ticks.sort_by(|a, b| a.0.total_cmp(&b.0));
    let mut last_label_right = f32::NEG_INFINITY;
    let right_anchor_left = x_label_y.and_then(|_| {
        ticks.last().filter(|(u, _)| *u >= 0.98).map(|(u, lbl)| {
            let x = plot.min.x + u * plot.width();
            let w = painter
                .layout_no_wrap(lbl.clone(), mono(8.5), label_color)
                .size()
                .x;
            x - w
        })
    });
    const LABEL_PAD_PX: f32 = 6.0;
    for (idx, (u, lbl)) in ticks.iter().enumerate() {
        let x = plot.min.x + u * plot.width();
        if *u > 0.005 && *u < 0.995 && !matches!(style, GraphStyle::HeatmapRibbon | GraphStyle::LedSegments) {
            painter.line_segment(
                [Pos2::new(x, plot.min.y), Pos2::new(x, plot.max.y)],
                Stroke::new(0.7_f32, with_alpha(grid_color, if mode == TimeAxisMode::Logarithmic { 185 } else { 155 })),
            );
        }
        if let Some(ly) = x_label_y {
            let galley = painter.layout_no_wrap(lbl.clone(), mono(8.5), label_color);
            let gw = galley.size().x;
            let gh = galley.size().y;
            let is_right_anchor = idx + 1 == ticks.len() && *u >= 0.98;
            let lx = if *u <= 0.02 {
                x
            } else if *u >= 0.98 {
                x - gw
            } else {
                x - gw * 0.5
            };
            let rx = lx + gw;
            let collides_left = lx < last_label_right + LABEL_PAD_PX;
            let collides_right = !is_right_anchor
                && right_anchor_left.is_some_and(|rl| rx + LABEL_PAD_PX > rl);
            if (is_right_anchor || (!collides_left && !collides_right))
                && (!is_right_anchor || lx >= last_label_right + 2.0)
            {
                painter.galley(Pos2::new(lx, ly - gh), galley, label_color);
                last_label_right = rx;
            }
        }
    }
}

/// Core 10-style pure-vector painter for `ProjectedSeries` (supports BOTH logarithmic compressed
/// time-axis with peak-envelope spike preservation AND linear rolling windows).
pub fn paint_projected_series_styled(
    painter: &egui::Painter,
    plot: Rect,
    proj: &ProjectedSeries,
    max_v: f32,
    color: Color32,
    style: GraphStyle,
    opts: SeriesOpts,
) {
    if proj.points.is_empty() || plot.width() < 4.0 || plot.height() < 3.0 {
        return;
    }
    let max_v = max_v.max(0.0001);
    let (slot_idx, slot_total) = (opts.series_slot.0, opts.series_slot.1.max(1));
    let is_multi = slot_total > 1;
    let cp = painter.with_clip_rect(plot);

    if proj.points.len() == 1 {
        let v = if opts.avg_primary {
            proj.points[0].avg
        } else {
            proj.points[0].max
        };
        let pt = plot_point_to_pos(plot, proj.points[0].u, v, max_v);
        cp.circle_filled(pt, 2.6, color);
        return;
    }

    let max_pts: Vec<Pos2> = proj
        .points
        .iter()
        .map(|p| plot_point_to_pos(plot, p.u, p.max, max_v))
        .collect();
    let show_envelope = if opts.avg_primary {
        proj.has_compression && plot.height() >= 10.0
    } else {
        proj.has_compression && plot.height() >= 22.0
    };
    let avg_pts: Vec<Pos2> = if opts.avg_primary {
        let raw_avg: Vec<Pos2> = proj
            .points
            .iter()
            .map(|p| plot_point_to_pos(plot, p.u, p.avg, max_v))
            .collect();
        smooth_screen_y(&raw_avg, plot.min.y, plot.max.y)
    } else if show_envelope {
        proj.points
            .iter()
            .map(|p| plot_point_to_pos(plot, p.u, p.avg, max_v))
            .collect()
    } else {
        Vec::new()
    };
    let veil_pts: Vec<Pos2> = if opts.avg_primary && show_envelope {
        smooth_peak_veil(&max_pts, &avg_pts, plot.min.y)
    } else {
        Vec::new()
    };
    let show_peak_hairline = opts.avg_primary && show_envelope && plot.height() >= 28.0;
    let peak_hair_col = with_alpha(color, if opts.is_light { 92 } else { 78 });
    let veil_alpha = if is_multi {
        22
    } else if opts.is_light {
        42
    } else {
        36
    };

    match style {
        GraphStyle::TmogOscilloscope => {
            if opts.avg_primary {
                if opts.fill_alpha > 0 {
                    paint_area_under_curve(
                        &cp,
                        &avg_pts,
                        plot.max.y,
                        with_alpha(color, opts.fill_alpha),
                    );
                }
                if show_envelope {
                    paint_peak_veil_band(&cp, &veil_pts, &avg_pts, with_alpha(color, veil_alpha));
                    if show_peak_hairline {
                        cp.add(Shape::line(veil_pts, Stroke::new(0.75_f32, peak_hair_col)));
                    }
                }
                if opts.crt_glow {
                    cp.add(Shape::line(
                        avg_pts.clone(),
                        Stroke::new(opts.stroke_width + 2.4, with_alpha(color, 58)),
                    ));
                }
                cp.add(Shape::line(avg_pts.clone(), Stroke::new(opts.stroke_width, color)));
                if opts.show_endpoint_dot && plot.height() >= 18.0 {
                    if let Some(&last) = avg_pts.last() {
                        cp.circle_filled(last, 4.2, with_alpha(color, 52));
                        cp.circle_filled(last, 2.3, color);
                    }
                }
            } else {
                if show_envelope {
                    if opts.fill_alpha > 0 {
                        paint_area_under_curve(&cp, &avg_pts, plot.max.y, with_alpha(color, opts.fill_alpha));
                    }
                    let env_alpha = if is_multi { 46 } else if opts.is_light { 92 } else { 78 };
                    paint_envelope_band(&cp, &max_pts, &avg_pts, with_alpha(color, env_alpha));
                    cp.add(Shape::line(avg_pts, Stroke::new((opts.stroke_width * 0.6).max(0.9), with_alpha(color, 140))));
                } else if opts.fill_alpha > 0 {
                    paint_area_under_curve(&cp, &max_pts, plot.max.y, with_alpha(color, opts.fill_alpha));
                }
                if opts.crt_glow {
                    cp.add(Shape::line(
                        max_pts.clone(),
                        Stroke::new(opts.stroke_width + 2.4, with_alpha(color, 58)),
                    ));
                }
                cp.add(Shape::line(max_pts.clone(), Stroke::new(opts.stroke_width, color)));
                if opts.show_endpoint_dot && plot.height() >= 18.0 {
                    if let Some(&last) = max_pts.last() {
                        cp.circle_filled(last, 2.7, color);
                    }
                }
            }
        }
        GraphStyle::TricorderClassic => {
            if opts.avg_primary {
                // Polished Tricorder Log look: smooth vertical gradient under true avg,
                // delicate upward-fading peak veil for burst awareness, crisp bright avg stroke.
                let fill_a = if is_multi {
                    (opts.fill_alpha / 2).clamp(20, 38)
                } else if opts.is_light {
                    62
                } else {
                    54
                };
                paint_area_under_curve(&cp, &avg_pts, plot.max.y, with_alpha(color, fill_a));
                if show_envelope {
                    paint_peak_veil_band(&cp, &veil_pts, &avg_pts, with_alpha(color, veil_alpha));
                    if show_peak_hairline {
                        cp.add(Shape::line(veil_pts, Stroke::new(0.75_f32, peak_hair_col)));
                    }
                }
                if opts.crt_glow {
                    cp.add(Shape::line(
                        avg_pts.clone(),
                        Stroke::new(opts.stroke_width + 2.0, with_alpha(color, 54)),
                    ));
                }
                cp.add(Shape::line(
                    avg_pts.clone(),
                    Stroke::new(opts.stroke_width.max(1.55), color),
                ));
                if opts.show_endpoint_dot && plot.height() >= 18.0 {
                    if let Some(&last) = avg_pts.last() {
                        cp.circle_filled(last, 4.0, with_alpha(color, 50));
                        cp.circle_filled(last, 2.2, color);
                    }
                }
            } else {
                let alpha = if is_multi {
                    (opts.fill_alpha / 2).clamp(18, 36)
                } else if opts.is_light {
                    46
                } else {
                    36
                };
                if show_envelope {
                    paint_flat_area_under_curve(&cp, &avg_pts, plot.max.y, with_alpha(color, alpha));
                    paint_envelope_band(&cp, &max_pts, &avg_pts, with_alpha(color, (alpha + 32).min(120)));
                } else {
                    paint_flat_area_under_curve(&cp, &max_pts, plot.max.y, with_alpha(color, alpha));
                }
                if opts.crt_glow {
                    cp.add(Shape::line(
                        max_pts.clone(),
                        Stroke::new(opts.stroke_width + 1.8, with_alpha(color, 52)),
                    ));
                }
                cp.add(Shape::line(max_pts, Stroke::new(opts.stroke_width.max(1.6), color)));
            }
        }
        GraphStyle::SmoothSpline => {
            let steps = if max_pts.len() > 140 { 2 } else { 4 };
            if opts.avg_primary {
                let sm_avg = catmull_rom_subdivide(&avg_pts, plot.min.y, plot.max.y, steps);
                if opts.fill_alpha > 0 {
                    paint_area_under_curve(
                        &cp,
                        &sm_avg,
                        plot.max.y,
                        with_alpha(color, opts.fill_alpha),
                    );
                }
                if show_envelope {
                    let sm_veil = catmull_rom_subdivide(&veil_pts, plot.min.y, plot.max.y, steps);
                    paint_peak_veil_band(&cp, &sm_veil, &sm_avg, with_alpha(color, veil_alpha));
                    if show_peak_hairline {
                        cp.add(Shape::line(sm_veil, Stroke::new(0.75_f32, peak_hair_col)));
                    }
                }
                if opts.crt_glow {
                    cp.add(Shape::line(
                        sm_avg.clone(),
                        Stroke::new(opts.stroke_width + 2.2, with_alpha(color, 52)),
                    ));
                }
                cp.add(Shape::line(sm_avg.clone(), Stroke::new(opts.stroke_width, color)));
                if opts.show_endpoint_dot && plot.height() >= 18.0 {
                    if let Some(&last) = sm_avg.last() {
                        cp.circle_filled(last, 4.2, with_alpha(color, 52));
                        cp.circle_filled(last, 2.3, color);
                    }
                }
            } else {
                let sm_max = catmull_rom_subdivide(&max_pts, plot.min.y, plot.max.y, steps);
                if show_envelope {
                    let sm_avg = catmull_rom_subdivide(&avg_pts, plot.min.y, plot.max.y, steps);
                    if opts.fill_alpha > 0 {
                        paint_area_under_curve(&cp, &sm_avg, plot.max.y, with_alpha(color, opts.fill_alpha));
                    }
                    paint_envelope_band(&cp, &sm_max, &sm_avg, with_alpha(color, if is_multi { 44 } else { 76 }));
                } else if opts.fill_alpha > 0 {
                    paint_area_under_curve(&cp, &sm_max, plot.max.y, with_alpha(color, opts.fill_alpha));
                }
                if opts.crt_glow {
                    cp.add(Shape::line(
                        sm_max.clone(),
                        Stroke::new(opts.stroke_width + 2.2, with_alpha(color, 52)),
                    ));
                }
                cp.add(Shape::line(sm_max.clone(), Stroke::new(opts.stroke_width, color)));
                if opts.show_endpoint_dot && plot.height() >= 18.0 {
                    if let Some(&last) = sm_max.last() {
                        cp.circle_filled(last, 2.8, color);
                    }
                }
            }
        }
        GraphStyle::Stepped => {
            if opts.avg_primary {
                let st_avg = build_stepped_pts(&avg_pts);
                if opts.fill_alpha > 0 {
                    paint_area_under_curve(
                        &cp,
                        &st_avg,
                        plot.max.y,
                        with_alpha(color, (opts.fill_alpha as f32 * 0.85) as u8),
                    );
                }
                if show_envelope {
                    let st_veil = build_stepped_pts(&veil_pts);
                    paint_peak_veil_band(&cp, &st_veil, &st_avg, with_alpha(color, veil_alpha));
                    if show_peak_hairline {
                        cp.add(Shape::line(st_veil, Stroke::new(0.7_f32, peak_hair_col)));
                    }
                }
                cp.add(Shape::line(st_avg, Stroke::new(opts.stroke_width, color)));
            } else {
                let st_max = build_stepped_pts(&max_pts);
                if show_envelope {
                    let st_avg = build_stepped_pts(&avg_pts);
                    if opts.fill_alpha > 0 {
                        paint_area_under_curve(&cp, &st_avg, plot.max.y, with_alpha(color, (opts.fill_alpha as f32 * 0.85) as u8));
                    }
                    paint_envelope_band(&cp, &st_max, &st_avg, with_alpha(color, if is_multi { 42 } else { 72 }));
                } else if opts.fill_alpha > 0 {
                    paint_area_under_curve(&cp, &st_max, plot.max.y, with_alpha(color, (opts.fill_alpha as f32 * 0.85) as u8));
                }
                cp.add(Shape::line(st_max, Stroke::new(opts.stroke_width, color)));
            }
        }
        GraphStyle::LineOnly => {
            if opts.avg_primary {
                if show_envelope {
                    paint_peak_veil_band(
                        &cp,
                        &veil_pts,
                        &avg_pts,
                        with_alpha(color, (veil_alpha as f32 * 0.7) as u8),
                    );
                    if show_peak_hairline {
                        cp.add(Shape::line(veil_pts, Stroke::new(0.7_f32, peak_hair_col)));
                    }
                }
                cp.add(Shape::line(
                    avg_pts.clone(),
                    Stroke::new(opts.stroke_width.max(1.6), color),
                ));
                if opts.show_endpoint_dot && plot.height() >= 18.0 {
                    if let Some(&last) = avg_pts.last() {
                        cp.circle_filled(last, 2.4, color);
                    }
                }
            } else {
                if show_envelope {
                    paint_envelope_band(&cp, &max_pts, &avg_pts, with_alpha(color, 34));
                    cp.add(Shape::line(avg_pts, Stroke::new(1.0_f32, with_alpha(color, 130))));
                }
                cp.add(Shape::line(max_pts.clone(), Stroke::new(opts.stroke_width.max(1.7), color)));
                if opts.show_endpoint_dot && plot.height() >= 18.0 {
                    if let Some(&last) = max_pts.last() {
                        cp.circle_filled(last, 2.6, color);
                    }
                }
            }
        }
        GraphStyle::NeonGlow => {
            let core = if opts.is_light {
                lerp_color(color, Color32::from_rgb(16, 22, 34), 0.25)
            } else {
                lerp_color(color, Color32::WHITE, 0.72)
            };
            let main_pts = if opts.avg_primary { &avg_pts } else { &max_pts };
            if show_envelope {
                paint_area_under_curve(
                    &cp,
                    &avg_pts,
                    plot.max.y,
                    with_alpha(color, (opts.fill_alpha / 2).max(16)),
                );
                if opts.avg_primary {
                    paint_peak_veil_band(&cp, &veil_pts, &avg_pts, with_alpha(color, veil_alpha));
                    if show_peak_hairline {
                        cp.add(Shape::line(veil_pts, Stroke::new(0.75_f32, peak_hair_col)));
                    }
                } else {
                    paint_envelope_band(&cp, &max_pts, &avg_pts, with_alpha(color, 68));
                }
            } else if opts.fill_alpha > 0 {
                paint_area_under_curve(
                    &cp,
                    main_pts,
                    plot.max.y,
                    with_alpha(color, (opts.fill_alpha / 2).max(18)),
                );
            }
            cp.add(Shape::line(main_pts.clone(), Stroke::new(opts.stroke_width + 6.5, with_alpha(color, 22))));
            cp.add(Shape::line(main_pts.clone(), Stroke::new(opts.stroke_width + 3.2, with_alpha(color, 68))));
            cp.add(Shape::line(main_pts.clone(), Stroke::new(opts.stroke_width + 0.5, color)));
            cp.add(Shape::line(main_pts.clone(), Stroke::new((opts.stroke_width * 0.48).max(0.8), core)));
            if opts.show_endpoint_dot && plot.height() >= 18.0 {
                if let Some(&last) = main_pts.last() {
                    cp.circle_filled(last, 5.2, with_alpha(color, 64));
                    cp.circle_filled(last, 2.7, core);
                }
            }
        }
        GraphStyle::Bars => {
            let min_bar = if is_multi && slot_total == 2 { 6.0 } else { 4.2 };
            let bins = (plot.width() / min_bar).floor().clamp(6.0, 180.0) as usize;
            let slot_w = plot.width() / bins as f32;
            let gap = if slot_w >= 6.0 { 1.2 } else { 0.6 };
            let body_a = if is_multi && slot_total > 2 {
                115
            } else if opts.is_light {
                190
            } else {
                165
            };
            if opts.avg_primary {
                let vals = bin_projected_avg_max(&proj.points, bins);
                for (i, opt_v) in vals.into_iter().enumerate() {
                    let Some((va, vm)) = opt_v else { continue };
                    let na = (va / max_v).clamp(0.0, 1.0);
                    let nm = (vm / max_v).clamp(0.0, 1.0);
                    let bha = na * plot.height();
                    let bhm = nm * plot.height();
                    let (x0, x1) = if slot_total == 2 {
                        let sub_w = ((slot_w - gap) * 0.5).max(1.2);
                        let base = plot.min.x + i as f32 * slot_w + slot_idx as f32 * sub_w;
                        (base, (base + sub_w - 0.3).max(base + 0.8))
                    } else {
                        let base = plot.min.x + i as f32 * slot_w;
                        (base, (base + slot_w - gap).max(base + 1.0))
                    };
                    if bhm > bha + 1.8 && proj.has_compression {
                        let ghost = Rect::from_min_max(
                            Pos2::new(x0, plot.max.y - bhm),
                            Pos2::new(x1, plot.max.y - bha),
                        );
                        cp.rect_filled(ghost, Rounding::ZERO, with_alpha(color, 26));
                        cp.rect_filled(
                            Rect::from_min_max(
                                ghost.min,
                                Pos2::new(ghost.max.x, (ghost.min.y + 1.2).min(ghost.max.y)),
                            ),
                            Rounding::ZERO,
                            with_alpha(color, if opts.is_light { 125 } else { 115 }),
                        );
                    }
                    if bha >= 0.6 {
                        let bar_r = Rect::from_min_max(
                            Pos2::new(x0, plot.max.y - bha),
                            Pos2::new(x1, plot.max.y),
                        );
                        cp.rect_filled(bar_r, Rounding::ZERO, with_alpha(color, body_a));
                        let cap_h = 1.6_f32.min(bha);
                        cp.rect_filled(
                            Rect::from_min_max(bar_r.min, Pos2::new(bar_r.max.x, bar_r.min.y + cap_h)),
                            Rounding::ZERO,
                            color,
                        );
                    }
                }
            } else {
                let vals = bin_projected_max(&proj.points, bins);
                for (i, opt_v) in vals.into_iter().enumerate() {
                    let Some(v) = opt_v else { continue };
                    let norm = (v / max_v).clamp(0.0, 1.0);
                    let bh = norm * plot.height();
                    if bh < 0.6 {
                        continue;
                    }
                    let (x0, x1) = if slot_total == 2 {
                        let sub_w = ((slot_w - gap) * 0.5).max(1.2);
                        let base = plot.min.x + i as f32 * slot_w + slot_idx as f32 * sub_w;
                        (base, (base + sub_w - 0.3).max(base + 0.8))
                    } else {
                        let base = plot.min.x + i as f32 * slot_w;
                        (base, (base + slot_w - gap).max(base + 1.0))
                    };
                    let bar_r = Rect::from_min_max(Pos2::new(x0, plot.max.y - bh), Pos2::new(x1, plot.max.y));
                    cp.rect_filled(bar_r, Rounding::ZERO, with_alpha(color, body_a));
                    let cap_h = 1.8_f32.min(bh);
                    cp.rect_filled(
                        Rect::from_min_max(bar_r.min, Pos2::new(bar_r.max.x, bar_r.min.y + cap_h)),
                        Rounding::ZERO,
                        color,
                    );
                }
            }
        }
        GraphStyle::LedSegments => {
            let min_col = if plot.width() > 260.0 { 7.5 } else { 5.2 };
            let bins = (plot.width() / min_col).floor().clamp(4.0, 120.0) as usize;
            let col_w = plot.width() / bins as f32;
            let seg_pitch = if plot.height() >= 90.0 { 6.0 } else if plot.height() >= 36.0 { 4.2 } else { 3.0 };
            let rows = (plot.height() / seg_pitch).floor().clamp(3.0, 32.0) as usize;
            let seg_h = (plot.height() / rows as f32 - 1.2).max(1.2);
            let amber = if opts.is_light { Color32::from_rgb(168, 96, 0) } else { Color32::from_rgb(255, 195, 45) };
            let red = if opts.is_light { Color32::from_rgb(186, 28, 44) } else { Color32::from_rgb(255, 68, 88) };
            let row_color = |r: usize| -> Color32 {
                let rf = (r + 1) as f32 / rows as f32;
                if is_multi {
                    with_alpha(color, if slot_total > 2 { 150 } else { 225 })
                } else if rf >= 0.85 {
                    red
                } else if rf >= 0.65 {
                    amber
                } else {
                    color
                }
            };
            if opts.avg_primary {
                let vals = bin_projected_avg_max(&proj.points, bins);
                for (i, opt_v) in vals.into_iter().enumerate() {
                    let Some((va, vm)) = opt_v else { continue };
                    let lit = ((va / max_v).clamp(0.0, 1.0) * rows as f32).round() as usize;
                    let pk_row = ((vm / max_v).clamp(0.0, 1.0) * rows as f32).round() as usize;
                    let (x0, x1) = if slot_total == 2 {
                        let sub_w = ((col_w - 1.2) * 0.5).max(1.5);
                        let base = plot.min.x + i as f32 * col_w + slot_idx as f32 * sub_w;
                        (base, base + sub_w - 0.5)
                    } else {
                        let base = plot.min.x + i as f32 * col_w;
                        (base, (base + col_w - 1.5).max(base + 1.5))
                    };
                    for r in 0..lit {
                        let y1 = plot.max.y - (r as f32) * (plot.height() / rows as f32);
                        let y0 = (y1 - seg_h).max(plot.min.y);
                        cp.rect_filled(
                            Rect::from_min_max(Pos2::new(x0, y0), Pos2::new(x1, y1)),
                            Rounding::same(0.8),
                            row_color(r),
                        );
                    }
                    // Studio-style faint peak-hold LED segment when transient spike exceeded avg.
                    if proj.has_compression && pk_row > lit && pk_row > 0 {
                        let pr = (pk_row - 1).min(rows - 1);
                        let y1 = plot.max.y - (pr as f32) * (plot.height() / rows as f32);
                        let y0 = (y1 - seg_h).max(plot.min.y);
                        cp.rect_filled(
                            Rect::from_min_max(Pos2::new(x0, y0), Pos2::new(x1, y1)),
                            Rounding::same(0.8),
                            with_alpha(row_color(pr), 95),
                        );
                    }
                }
            } else {
                let vals = bin_projected_max(&proj.points, bins);
                for (i, opt_v) in vals.into_iter().enumerate() {
                    let Some(v) = opt_v else { continue };
                    let norm = (v / max_v).clamp(0.0, 1.0);
                    let lit = (norm * rows as f32).round() as usize;
                    let (x0, x1) = if slot_total == 2 {
                        let sub_w = ((col_w - 1.2) * 0.5).max(1.5);
                        let base = plot.min.x + i as f32 * col_w + slot_idx as f32 * sub_w;
                        (base, base + sub_w - 0.5)
                    } else {
                        let base = plot.min.x + i as f32 * col_w;
                        (base, (base + col_w - 1.5).max(base + 1.5))
                    };
                    for r in 0..lit {
                        let y1 = plot.max.y - (r as f32) * (plot.height() / rows as f32);
                        let y0 = (y1 - seg_h).max(plot.min.y);
                        cp.rect_filled(
                            Rect::from_min_max(Pos2::new(x0, y0), Pos2::new(x1, y1)),
                            Rounding::same(0.8),
                            row_color(r),
                        );
                    }
                }
            }
        }
        GraphStyle::HeatmapRibbon => {
            let bins = (plot.width() / 2.5).floor().clamp(6.0, 260.0) as usize;
            let cell_w = plot.width() / bins as f32;
            let draw_cell = |i: usize, v: f32| {
                let norm = (v / max_v).clamp(0.0, 1.0);
                let x0 = plot.min.x + i as f32 * cell_w;
                let x1 = (x0 + cell_w + 0.4).min(plot.max.x);
                if is_multi {
                    let bh = norm * plot.height();
                    if bh > 0.5 {
                        cp.rect_filled(
                            Rect::from_min_max(Pos2::new(x0, plot.max.y - bh), Pos2::new(x1, plot.max.y)),
                            Rounding::ZERO,
                            with_alpha(color, (35.0 + norm * 145.0) as u8),
                        );
                    }
                } else {
                    let hc = thermal_color(norm, color, opts.is_light);
                    let bg_alpha = (22.0 + norm * 155.0) as u8;
                    cp.rect_filled(
                        Rect::from_min_max(Pos2::new(x0, plot.min.y), Pos2::new(x1, plot.max.y)),
                        Rounding::ZERO,
                        with_alpha(hc, bg_alpha / 3),
                    );
                    let bh = norm * plot.height();
                    if bh > 0.5 {
                        cp.rect_filled(
                            Rect::from_min_max(Pos2::new(x0, plot.max.y - bh), Pos2::new(x1, plot.max.y)),
                            Rounding::ZERO,
                            with_alpha(hc, (90.0 + norm * 145.0) as u8),
                        );
                    }
                }
            };
            if opts.avg_primary {
                for (i, opt_v) in bin_projected_avg_max(&proj.points, bins).into_iter().enumerate() {
                    if let Some((va, _)) = opt_v {
                        draw_cell(i, va);
                    }
                }
                if show_peak_hairline {
                    cp.add(Shape::line(veil_pts, Stroke::new(0.75_f32, peak_hair_col)));
                }
            } else {
                for (i, opt_v) in bin_projected_max(&proj.points, bins).into_iter().enumerate() {
                    if let Some(v) = opt_v {
                        draw_cell(i, v);
                    }
                }
            }
            let trace_col = if is_multi {
                color
            } else if opts.is_light {
                Color32::from_rgb(30, 38, 52)
            } else {
                with_alpha(Color32::WHITE, 210)
            };
            let trace = if opts.avg_primary { avg_pts } else { max_pts };
            cp.add(Shape::line(trace, Stroke::new(1.25_f32, trace_col)));
        }
        GraphStyle::DotsStem => {
            let min_pitch = if plot.width() > 260.0 { 6.5 } else { 5.0 };
            let bins = (plot.width() / min_pitch).floor().clamp(4.0, 140.0) as usize;
            let step_x = plot.width() / (bins.saturating_sub(1)).max(1) as f32;
            let dot_r: f32 = if plot.height() < 20.0 { 1.6 } else { 2.3 };
            let stem_col = with_alpha(color, if is_multi { 110 } else { 150 });
            if opts.avg_primary {
                let vals = bin_projected_avg_max(&proj.points, bins);
                for (i, opt_v) in vals.into_iter().enumerate() {
                    let Some((va, vm)) = opt_v else { continue };
                    let na = (va / max_v).clamp(0.0, 1.0);
                    let nm = (vm / max_v).clamp(0.0, 1.0);
                    let x = plot.min.x + i as f32 * step_x;
                    let ya = plot.max.y - na * plot.height();
                    let ym = plot.max.y - nm * plot.height();
                    if proj.has_compression && (ya - ym) > 2.5 {
                        cp.line_segment(
                            [Pos2::new(x, ya), Pos2::new(x, ym)],
                            Stroke::new(0.8_f32, with_alpha(color, 55)),
                        );
                        cp.circle_filled(Pos2::new(x, ym), (dot_r * 0.55).max(1.0), with_alpha(color, 105));
                    }
                    if na > 0.002 {
                        cp.line_segment(
                            [Pos2::new(x, plot.max.y), Pos2::new(x, ya)],
                            Stroke::new(1.1_f32, stem_col),
                        );
                    }
                    cp.circle_filled(Pos2::new(x, ya), dot_r, color);
                }
            } else {
                let vals = bin_projected_max(&proj.points, bins);
                for (i, opt_v) in vals.into_iter().enumerate() {
                    let Some(v) = opt_v else { continue };
                    let norm = (v / max_v).clamp(0.0, 1.0);
                    let x = plot.min.x + i as f32 * step_x;
                    let y = plot.max.y - norm * plot.height();
                    if norm > 0.002 {
                        cp.line_segment(
                            [Pos2::new(x, plot.max.y), Pos2::new(x, y)],
                            Stroke::new(1.1_f32, stem_col),
                        );
                    }
                    cp.circle_filled(Pos2::new(x, y), dot_r, color);
                }
            }
        }
    }
}

/// Paint a compact inline sparkline backed by `LogSeriesSnapshot` (peak-preserving & right-aligned).
#[allow(clippy::too_many_arguments)]
pub fn paint_sparkline_log(
    painter: &egui::Painter,
    rect: Rect,
    series: &LogSeriesSnapshot,
    color: Color32,
    fixed_max: Option<f32>,
    glow: bool,
    is_light: bool,
    style: GraphStyle,
    mode: TimeAxisMode,
    linear_span_secs: f32,
    min_log_span_secs: f32,
    knee_secs: f32,
) {
    if series.is_empty() || rect.width() < 4.0 || rect.height() < 4.0 {
        return;
    }
    let cols = (rect.width() * 0.75).round().clamp(16.0, 160.0) as usize;
    let proj = series.project(mode, linear_span_secs, min_log_span_secs, knee_secs, cols);
    if proj.points.is_empty() {
        return;
    }
    let max_v = fixed_max
        .unwrap_or_else(|| nice_upper_bound(proj.visible_peak).max(1.0))
        .max(0.0001);
    paint_projected_series_styled(
        painter,
        rect,
        &proj,
        max_v,
        color,
        style,
        SeriesOpts {
            is_light,
            crt_glow: glow,
            stroke_width: 1.5,
            fill_alpha: if is_light { 72 } else { 58 },
            show_endpoint_dot: false,
            series_slot: (0, 1),
            avg_primary: false,
        },
    );
}

/// KPI Hero Card using `LogSeriesSnapshot` (TMOG logarithmic peak-preserving sparkline).
#[allow(clippy::too_many_arguments)]
pub fn kpi_card_log(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    width: f32,
    height: f32,
    label: &str,
    value: &str,
    sub: &str,
    accent: Color32,
    spark: Option<&LogSeriesSnapshot>,
    spark_max: Option<f32>,
    style: GraphStyle,
    mode: TimeAxisMode,
) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());
    let painter = ui.painter();
    let bg = if resp.hovered() { p.card_hover } else { p.card };
    painter.rect_filled(rect, Rounding::same(8.0), bg);
    painter.rect_stroke(
        rect,
        Rounding::same(8.0),
        Stroke::new(
            1.0_f32,
            if resp.hovered() {
                with_alpha(accent, 140)
            } else {
                p.border
            },
        ),
    );
    let bar = Rect::from_min_max(
        Pos2::new(rect.min.x + 1.0, rect.min.y + 8.0),
        Pos2::new(rect.min.x + 4.0, rect.max.y - 8.0),
    );
    painter.rect_filled(bar, Rounding::same(2.0), accent);

    let x = rect.min.x + 13.0;
    painter.text(
        Pos2::new(x, rect.min.y + 10.0),
        Align2::LEFT_TOP,
        label.to_uppercase(),
        prop(10.0),
        p.text_muted,
    );
    painter.text(
        Pos2::new(x, rect.min.y + 27.0),
        Align2::LEFT_TOP,
        value,
        mono(17.5),
        p.text,
    );
    painter.text(
        Pos2::new(x, rect.max.y - 11.0),
        Align2::LEFT_BOTTOM,
        sub,
        prop(10.5),
        p.text_muted,
    );

    if let Some(series) = spark {
        if !series.is_empty() && width >= 170.0 {
            let sr = Rect::from_min_max(
                Pos2::new(rect.max.x - 62.0, rect.min.y + 18.0),
                Pos2::new(rect.max.x - 10.0, rect.max.y - 14.0),
            );
            paint_sparkline_log(
                painter,
                sr,
                series,
                accent,
                spark_max,
                p.crt_glow,
                p.is_light,
                style,
                mode,
                TMOG_LINEAR_SPAN_SECS,
                TMOG_MIN_LOG_SPAN_SECS,
                TMOG_LOG_KNEE_SECS,
            );
        }
    }
    resp
}

/// Format a crisp hover readout for a `PlotPoint`, explicitly showing both Peak & Avg
/// when older frames are logarithmically compressed into that column.
pub fn format_plot_point_tip(pt: &PlotPoint, fmt: &impl Fn(f32) -> String) -> String {
    let time_lbl = if pt.is_compressed() && (pt.age_old_secs - pt.age_new_secs) >= 1.5 {
        format!(
            "{} .. {}",
            format_age_short(pt.age_old_secs),
            format_age_short(pt.age_new_secs)
        )
    } else {
        format_age_short(pt.age_mid_secs())
    };
    if pt.is_compressed() && (pt.max - pt.avg).abs() > 0.15 {
        format!(
            "Peak {} · Avg {}  ({time_lbl}, {}×)",
            fmt(pt.max),
            fmt(pt.avg),
            pt.count
        )
    } else {
        format!("{}  ({time_lbl})", fmt(pt.max))
    }
}

/// Single-series TMOG oscilloscope with logarithmic peak-preserving compression, Y/X tick labels,
/// optional overlay trace (e.g. classic red **Kernel Times**), and accurate Peak+Avg hover crosshair.
/// Returns the `egui::Response` (supports `double_clicked()` for TMOG Summary View).
#[allow(clippy::too_many_arguments)]
pub fn oscilloscope_single_log(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    height: f32,
    series: &LogSeriesSnapshot,
    color: Color32,
    fixed_max: Option<f32>,
    format_val: impl Fn(f32) -> String,
    label: &str,
    style: GraphStyle,
    mode: TimeAxisMode,
    overlay: Option<(&str, &LogSeriesSnapshot, Color32)>,
) -> egui::Response {
    let width = ui.available_width().max(120.0);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());
    let painter = ui.painter_at(rect);

    painter.rect_filled(rect, Rounding::same(6.0), p.chart_bg);
    painter.rect_stroke(rect, Rounding::same(6.0), Stroke::new(1.0_f32, p.border));

    let pad_l = 8.0;
    let pad_r = 8.0;
    let pad_t = 22.0;
    let pad_b = if height >= 95.0 { 17.0 } else { 8.0 };
    let plot = Rect::from_min_max(
        Pos2::new(rect.min.x + pad_l, rect.min.y + pad_t),
        Pos2::new(rect.max.x - pad_r, rect.max.y - pad_b),
    );

    let cols = (plot.width() * 0.55).round().clamp(24.0, 420.0) as usize;
    let proj = series.project(
        mode,
        TMOG_LINEAR_SPAN_SECS,
        TMOG_MIN_LOG_SPAN_SECS,
        TMOG_LOG_KNEE_SECS,
        cols,
    );
    let max_v = fixed_max
        .unwrap_or_else(|| nice_upper_bound(proj.visible_peak))
        .max(0.001);

    let x_lbl_y = (height >= 95.0).then_some(rect.max.y - 2.5);
    paint_log_plot_grid(
        &painter,
        plot,
        p.grid,
        p.text_dim,
        style,
        mode,
        proj.display_span_secs,
        proj.knee_secs,
        height >= 85.0,
        x_lbl_y,
        Some(max_v),
        Some(&format_val),
    );

    // Header label (+ compact overlay legend if present)
    let mut lx = rect.min.x + 10.0;
    let g_lbl = painter.layout_no_wrap(label.to_string(), prop(10.5), p.text_muted);
    let gw = g_lbl.size().x;
    painter.galley(Pos2::new(lx, rect.min.y + 4.5), g_lbl, p.text_muted);
    lx += gw + 10.0;
    if let Some((ov_name, ov_series, ov_col)) = overlay {
        if lx < rect.max.x - 170.0 {
            painter.circle_filled(Pos2::new(lx + 3.0, rect.min.y + 11.0), 3.0, ov_col);
            painter.text(
                Pos2::new(lx + 9.0, rect.min.y + 5.0),
                Align2::LEFT_TOP,
                format!("{ov_name}: {}", format_val(ov_series.latest_val)),
                mono(9.5),
                ov_col,
            );
        }
    }

    let span_badge = match mode {
        TimeAxisMode::Logarithmic => {
            if proj.recorded_span_secs >= 1.0 {
                format!("LOG {}", format_span_label(proj.recorded_span_secs))
            } else {
                "LOG".to_string()
            }
        }
        TimeAxisMode::Linear => format!("LIN {}", format_span_label(TMOG_LINEAR_SPAN_SECS)),
    };
    let peak_disp = if mode == TimeAxisMode::Logarithmic {
        proj.all_time_peak.max(proj.visible_peak)
    } else {
        proj.visible_peak
    };
    painter.text(
        Pos2::new(rect.max.x - 10.0, rect.min.y + 5.0),
        Align2::RIGHT_TOP,
        format!(
            "{span_badge}  |  peak {}  |  max {}",
            format_val(peak_disp),
            format_val(max_v)
        ),
        mono(9.5),
        p.text_dim,
    );

    if !proj.points.is_empty() {
        paint_projected_series_styled(
            &painter,
            plot,
            &proj,
            max_v,
            color,
            style,
            SeriesOpts {
                is_light: p.is_light,
                crt_glow: p.crt_glow,
                stroke_width: 1.85,
                fill_alpha: 72,
                show_endpoint_dot: true,
                series_slot: (0, 1),
                avg_primary: false,
            },
        );
    }

    // Optional Kernel-Times / secondary overlay trace projected on the exact same display span!
    let ov_proj = overlay.map(|(_, ov_s, _)| {
        ov_s.project(
            mode,
            TMOG_LINEAR_SPAN_SECS,
            proj.display_span_secs,
            TMOG_LOG_KNEE_SECS,
            cols,
        )
    });
    if let (Some((_, _, ov_col)), Some(ref op)) = (overlay, &ov_proj) {
        if !op.points.is_empty() {
            paint_projected_series_styled(
                &painter,
                plot,
                op,
                max_v,
                ov_col,
                style,
                SeriesOpts {
                    is_light: p.is_light,
                    crt_glow: false,
                    stroke_width: 1.35,
                    fill_alpha: 46,
                    show_endpoint_dot: false,
                    series_slot: (1, 2),
                    avg_primary: false,
                },
            );
        }
    }

    // Accurate hover crosshair aligned directly with the projected column peak!
    if let Some(hover) = resp.hover_pos() {
        if plot.contains(hover) {
            let mouse_u = ((hover.x - plot.min.x) / plot.width().max(1.0)).clamp(0.0, 1.0);
            if let Some(pt) = proj.nearest(mouse_u) {
                let pos = plot_point_to_pos(plot, pt.u, pt.max, max_v);
                painter.line_segment(
                    [Pos2::new(pos.x, plot.min.y), Pos2::new(pos.x, plot.max.y)],
                    Stroke::new(1.0_f32, with_alpha(p.text_muted, 165)),
                );
                if pt.is_compressed() && (pt.max - pt.avg) > 0.15 {
                    let avg_pos = plot_point_to_pos(plot, pt.u, pt.avg, max_v);
                    painter.circle_filled(avg_pos, 2.5, with_alpha(color, 180));
                }
                painter.circle_filled(pos, 3.3, color);
                painter.circle_stroke(pos, 4.7, Stroke::new(1.1_f32, p.text));
                let mut tip = format_plot_point_tip(pt, &format_val);
                if let (Some((ov_name, _, ov_col)), Some(ref op)) = (overlay, &ov_proj) {
                    if let Some(opt) = op.nearest(mouse_u) {
                        let opos = plot_point_to_pos(plot, opt.u, opt.max, max_v);
                        painter.circle_filled(opos, 2.6, ov_col);
                        tip.push_str(&format!("  |  {ov_name} {}", format_val(opt.max)));
                    }
                }
                paint_inline_tooltip(&painter, plot, pos, &tip, p);
            }
        }
    }

    resp
}

/// Dual-series TMOG oscilloscope with logarithmic peak-preserving time axis & optional `fixed_max`.
#[allow(clippy::too_many_arguments)]
pub fn oscilloscope_dual_log(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    height: f32,
    a_label: &str,
    a_series: &LogSeriesSnapshot,
    a_color: Color32,
    b_label: &str,
    b_series: &LogSeriesSnapshot,
    b_color: Color32,
    fixed_max: Option<f32>,
    format_val: impl Fn(f32) -> String,
    style: GraphStyle,
    mode: TimeAxisMode,
) -> egui::Response {
    let width = ui.available_width().max(140.0);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());
    let painter = ui.painter_at(rect);

    painter.rect_filled(rect, Rounding::same(6.0), p.chart_bg);
    painter.rect_stroke(rect, Rounding::same(6.0), Stroke::new(1.0_f32, p.border));

    let pad_b = if height >= 95.0 { 17.0 } else { 8.0 };
    let plot = Rect::from_min_max(
        Pos2::new(rect.min.x + 8.0, rect.min.y + 24.0),
        Pos2::new(rect.max.x - 8.0, rect.max.y - pad_b),
    );

    let shared_min_span = a_series
        .span_secs()
        .max(b_series.span_secs())
        .max(TMOG_MIN_LOG_SPAN_SECS);
    let cols = (plot.width() * 0.55).round().clamp(24.0, 420.0) as usize;
    let proj_a = a_series.project(mode, TMOG_LINEAR_SPAN_SECS, shared_min_span, TMOG_LOG_KNEE_SECS, cols);
    let proj_b = b_series.project(mode, TMOG_LINEAR_SPAN_SECS, shared_min_span, TMOG_LOG_KNEE_SECS, cols);

    let peak_ab = proj_a.visible_peak.max(proj_b.visible_peak);
    let max_v = fixed_max
        .unwrap_or_else(|| nice_upper_bound(peak_ab).max(1024.0))
        .max(0.001);

    let display_span = proj_a.display_span_secs.max(proj_b.display_span_secs);
    paint_log_plot_grid(
        &painter,
        plot,
        p.grid,
        p.text_dim,
        style,
        mode,
        display_span,
        TMOG_LOG_KNEE_SECS,
        height >= 85.0,
        (height >= 95.0).then_some(rect.max.y - 2.5),
        Some(max_v),
        Some(&format_val),
    );

    // Legend
    let mut lx = rect.min.x + 10.0;
    let ly = rect.min.y + 11.0;
    painter.circle_filled(Pos2::new(lx + 3.0, ly), 3.5, a_color);
    lx += 11.0;
    let a_txt = format!("{a_label}: {}", format_val(a_series.latest_val));
    let g_a = painter.layout_no_wrap(a_txt, mono(10.2), p.text);
    let g_aw = g_a.size().x;
    painter.galley(Pos2::new(lx, rect.min.y + 5.0), g_a, p.text);
    lx += g_aw + 14.0;

    painter.circle_filled(Pos2::new(lx + 3.0, ly), 3.5, b_color);
    lx += 11.0;
    let b_txt = format!("{b_label}: {}", format_val(b_series.latest_val));
    let g_b = painter.layout_no_wrap(b_txt, mono(10.2), p.text);
    painter.galley(Pos2::new(lx, rect.min.y + 5.0), g_b, p.text);

    let rec = a_series.span_secs().max(b_series.span_secs());
    let span_badge = match mode {
        TimeAxisMode::Logarithmic if rec >= 1.0 => format!("LOG {}", format_span_label(rec)),
        TimeAxisMode::Logarithmic => "LOG".to_string(),
        TimeAxisMode::Linear => format!("LIN {}", format_span_label(TMOG_LINEAR_SPAN_SECS)),
    };
    painter.text(
        Pos2::new(rect.max.x - 10.0, rect.min.y + 5.5),
        Align2::RIGHT_TOP,
        format!("{span_badge}  |  scale {}", format_val(max_v)),
        mono(9.3),
        p.text_dim,
    );

    if !proj_a.points.is_empty() {
        paint_projected_series_styled(
            &painter,
            plot,
            &proj_a,
            max_v,
            a_color,
            style,
            SeriesOpts {
                is_light: p.is_light,
                crt_glow: p.crt_glow,
                stroke_width: 1.8,
                fill_alpha: 64,
                show_endpoint_dot: true,
                series_slot: (0, 2),
                avg_primary: false,
            },
        );
    }
    if !proj_b.points.is_empty() {
        paint_projected_series_styled(
            &painter,
            plot,
            &proj_b,
            max_v,
            b_color,
            style,
            SeriesOpts {
                is_light: p.is_light,
                crt_glow: p.crt_glow,
                stroke_width: 1.6,
                fill_alpha: 38,
                show_endpoint_dot: true,
                series_slot: (1, 2),
                avg_primary: false,
            },
        );
    }

    if let Some(hover) = resp.hover_pos() {
        if plot.contains(hover) {
            let mouse_u = ((hover.x - plot.min.x) / plot.width().max(1.0)).clamp(0.0, 1.0);
            let pa = proj_a.nearest(mouse_u);
            let pb = proj_b.nearest(mouse_u);
            if pa.is_some() || pb.is_some() {
                let ref_u = pa.map(|q| q.u).or_else(|| pb.map(|q| q.u)).unwrap_or(mouse_u);
                let x = plot.min.x + ref_u * plot.width();
                painter.line_segment(
                    [Pos2::new(x, plot.min.y), Pos2::new(x, plot.max.y)],
                    Stroke::new(1.0_f32, with_alpha(p.text_muted, 160)),
                );
                if let Some(qa) = pa {
                    let pos = plot_point_to_pos(plot, qa.u, qa.max, max_v);
                    painter.circle_filled(pos, 3.0, a_color);
                    painter.circle_stroke(pos, 4.2, Stroke::new(1.0_f32, p.text));
                }
                if let Some(qb) = pb {
                    let pos = plot_point_to_pos(plot, qb.u, qb.max, max_v);
                    painter.circle_filled(pos, 3.0, b_color);
                    painter.circle_stroke(pos, 4.2, Stroke::new(1.0_f32, p.text));
                }
                let age = pa.or(pb).map_or(0.0, PlotPoint::age_mid_secs);
                let compressed = pa.is_some_and(PlotPoint::is_compressed)
                    || pb.is_some_and(PlotPoint::is_compressed);
                let prefix = if compressed { "Peak " } else { "" };
                let tip = format!(
                    "{prefix}{a_label} {}  |  {b_label} {}  ({})",
                    format_val(pa.map_or(0.0, |q| q.max)),
                    format_val(pb.map_or(0.0, |q| q.max)),
                    format_age_short(age)
                );
                paint_inline_tooltip(&painter, plot, Pos2::new(x, plot.min.y + 18.0), &tip, p);
            }
        }
    }

    resp
}

/// Multi-series TMOG bandwidth timeline with logarithmic compression + full hover crosshair readout.
pub fn oscilloscope_multi_log(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    height: f32,
    series: &[(String, LogSeriesSnapshot)],
    format_val: impl Fn(f32) -> String,
    style: GraphStyle,
    mode: TimeAxisMode,
) -> egui::Response {
    let width = ui.available_width().max(140.0);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter_at(rect);

    painter.rect_filled(rect, Rounding::same(6.0), p.chart_bg);
    painter.rect_stroke(rect, Rounding::same(6.0), Stroke::new(1.0_f32, p.border));

    let plot = Rect::from_min_max(
        Pos2::new(rect.min.x + 8.0, rect.min.y + 24.0),
        Pos2::new(rect.max.x - 8.0, rect.max.y - 17.0),
    );
    let max_span = series
        .iter()
        .map(|(_, s)| s.span_secs())
        .fold(0.0_f32, f32::max);
    let shared_min = max_span.max(TMOG_MIN_LOG_SPAN_SECS);
    let cols = (plot.width() * 0.55).round().clamp(24.0, 360.0) as usize;
    let projected: Vec<(&str, ProjectedSeries)> = series
        .iter()
        .map(|(nm, s)| {
            (
                nm.as_str(),
                s.project(mode, TMOG_LINEAR_SPAN_SECS, shared_min, TMOG_LOG_KNEE_SECS, cols),
            )
        })
        .collect();

    let peak = projected
        .iter()
        .map(|(_, pr)| pr.visible_peak)
        .fold(0.0_f32, f32::max);
    let max_v = nice_upper_bound(peak).max(1024.0);
    let display_span = match mode {
        TimeAxisMode::Logarithmic => shared_min,
        TimeAxisMode::Linear => TMOG_LINEAR_SPAN_SECS,
    };

    paint_log_plot_grid(
        &painter,
        plot,
        p.grid,
        p.text_dim,
        style,
        mode,
        display_span,
        TMOG_LOG_KNEE_SECS,
        true,
        Some(rect.max.y - 2.5),
        Some(max_v),
        Some(&format_val),
    );

    let total = projected.len().max(1);
    let mut lx = rect.min.x + 10.0;
    for (i, (name, proj)) in projected.iter().enumerate() {
        let col = p.series_color(i);
        if lx < rect.max.x - 165.0 {
            painter.circle_filled(Pos2::new(lx + 3.0, rect.min.y + 11.0), 3.5, col);
            lx += 10.0;
            let short: String = name.chars().take(15).collect();
            let g = painter.layout_no_wrap(short, prop(10.5), p.text);
            let gw = g.size().x;
            painter.galley(Pos2::new(lx, rect.min.y + 5.0), g, p.text);
            lx += gw + 12.0;
        }
        if !proj.points.is_empty() {
            paint_projected_series_styled(
                &painter,
                plot,
                proj,
                max_v,
                col,
                style,
                SeriesOpts {
                    is_light: p.is_light,
                    crt_glow: p.crt_glow,
                    stroke_width: 1.65,
                    fill_alpha: 26,
                    show_endpoint_dot: false,
                    series_slot: (i, total.max(2)),
                    avg_primary: false,
                },
            );
        }
    }

    let span_badge = match mode {
        TimeAxisMode::Logarithmic if max_span >= 1.0 => format!("LOG {}", format_span_label(max_span)),
        TimeAxisMode::Logarithmic => "LOG".to_string(),
        TimeAxisMode::Linear => format!("LIN {}", format_span_label(TMOG_LINEAR_SPAN_SECS)),
    };
    painter.text(
        Pos2::new(rect.max.x - 10.0, rect.min.y + 5.5),
        Align2::RIGHT_TOP,
        format!("{span_badge}  |  scale {}", format_val(max_v)),
        mono(9.3),
        p.text_dim,
    );

    // Interactive multi-series hover crosshair + readout!
    if let Some(hover) = resp.hover_pos() {
        if plot.contains(hover) && !projected.is_empty() {
            let mouse_u = ((hover.x - plot.min.x) / plot.width().max(1.0)).clamp(0.0, 1.0);
            let x = plot.min.x + mouse_u * plot.width();
            painter.line_segment(
                [Pos2::new(x, plot.min.y), Pos2::new(x, plot.max.y)],
                Stroke::new(1.0_f32, with_alpha(p.text_muted, 160)),
            );
            let age = match mode {
                TimeAxisMode::Logarithmic => u_to_log_age(mouse_u, display_span, TMOG_LOG_KNEE_SECS),
                TimeAxisMode::Linear => (1.0 - mouse_u) * display_span,
            };
            let mut rows: Vec<(&str, f32, Color32)> = Vec::new();
            for (i, (nm, pr)) in projected.iter().enumerate() {
                if let Some(pt) = pr.nearest(mouse_u) {
                    let col = p.series_color(i);
                    let pos = plot_point_to_pos(plot, pt.u, pt.max, max_v);
                    painter.circle_filled(pos, 2.8, col);
                    rows.push((nm, pt.max, col));
                }
            }
            if !rows.is_empty() {
                rows.sort_by(|a, b| {
                    b.1.partial_cmp(&a.1)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| a.0.cmp(b.0))
                });
                let summary: Vec<String> = rows
                    .iter()
                    .take(4)
                    .map(|(nm, v, _)| {
                        let s: String = nm.chars().take(12).collect();
                        format!("{s}: {}", format_val(*v))
                    })
                    .collect();
                let tip = format!("{}  ({})", summary.join(" · "), format_age_short(age));
                paint_inline_tooltip(&painter, plot, Pos2::new(x, plot.min.y + 18.0), &tip, p);
            }
        }
    }

    resp
}

/// Per-Core CPU tile powered by `LogSeriesSnapshot` (displays compact clock frequency & parked status).
#[allow(clippy::too_many_arguments)]
pub fn core_tile_log(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    width: f32,
    height: f32,
    core_idx: usize,
    kind: CoreKind,
    pct: f32,
    freq_mhz: u64,
    parked: bool,
    series: &LogSeriesSnapshot,
    style: GraphStyle,
    mode: TimeAxisMode,
) {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter_at(rect);

    let base_color = match kind {
        CoreKind::Performance => p.p_core,
        CoreKind::Efficiency => p.e_core,
        CoreKind::Standard => p.accent,
    };
    let color = if parked { p.text_dim } else { base_color };
    let tint = if parked {
        Some(with_alpha(p.text_dim, if p.is_light { 16 } else { 22 }))
    } else if pct >= 88.0 {
        Some(with_alpha(p.red, if p.is_light { 24 } else { 36 }))
    } else if pct >= 60.0 {
        Some(with_alpha(p.amber, if p.is_light { 18 } else { 24 }))
    } else {
        None
    };

    painter.rect_filled(rect, Rounding::same(5.0), p.chart_bg);
    let tile_bg = if let Some(t) = tint {
        painter.rect_filled(rect, Rounding::same(5.0), t);
        blend_over(t, p.chart_bg)
    } else {
        p.chart_bg
    };
    let label_col = ensure_contrast(color, tile_bg, 4.6);
    painter.rect_stroke(
        rect,
        Rounding::same(5.0),
        Stroke::new(1.0_f32, if resp.hovered() { color } else { p.border }),
    );

    let spark_rect = Rect::from_min_max(
        Pos2::new(rect.min.x + 2.0, rect.min.y + 18.0),
        Pos2::new(rect.max.x - 2.0, rect.max.y - 2.0),
    );
    paint_sparkline_log(
        &painter,
        spark_rect,
        series,
        color,
        Some(100.0),
        p.crt_glow,
        p.is_light,
        style,
        mode,
        TMOG_LINEAR_SPAN_SECS,
        TMOG_MIN_LOG_SPAN_SECS,
        TMOG_LOG_KNEE_SECS,
    );

    painter.text(
        Pos2::new(rect.min.x + 6.0, rect.min.y + 4.0),
        Align2::LEFT_TOP,
        format!("{}{core_idx}", kind.short_label()),
        mono(9.5),
        label_col,
    );
    if parked && width >= 92.0 {
        painter.text(
            Pos2::new(rect.center().x, rect.min.y + 4.5),
            Align2::CENTER_TOP,
            "PARKED",
            mono(7.6),
            p.text_dim,
        );
    } else if width >= 112.0 && freq_mhz > 0 {
        painter.text(
            Pos2::new(rect.center().x, rect.min.y + 4.5),
            Align2::CENTER_TOP,
            format!("{:.1}G", freq_mhz as f32 / 1000.0),
            mono(8.2),
            p.text_muted,
        );
    }
    painter.text(
        Pos2::new(rect.max.x - 6.0, rect.min.y + 4.0),
        Align2::RIGHT_TOP,
        format!("{pct:.0}%"),
        mono(10.0),
        if parked { p.text_dim } else { p.text },
    );

    let peak_note = if series.all_time_peak > pct + 1.0 {
        format!("\nSession Peak: {:.1}%", series.all_time_peak)
    } else {
        String::new()
    };
    let state_note = if parked { "\nState: Parked (OS scheduler power save)" } else { "" };
    resp.on_hover_text(format!(
        "Logical Core #{core_idx} ({kind:?})\nUsage: {pct:.1}%\nClock: {freq_mhz} MHz{state_note}{peak_note}"
    ));
}

/// Distinct high-contrast color per GPU index inside Flight Recorder charts (avoiding CPU/RAM/Net hues).
pub fn flight_gpu_color(p: &ThemePalette, gpu_idx: usize) -> Color32 {
    match gpu_idx % 4 {
        0 => p.cyan,
        1 => p.orange,
        2 => if p.is_light {
            Color32::from_rgb(176, 32, 114)
        } else {
            Color32::from_rgb(255, 108, 184)
        },
        _ => p.amber,
    }
}

/// Interactive Flight Recorder rewind scrubber supporting BOTH TMOG `Logarithmic` compressed
/// time-axis (peak-preserving!) and `Linear` mode, optional multi-GPU overlay (`Combined`)
/// or clean CPU/RAM/Net view (`Separate`), per-GPU spike markers, and hover readout.
#[allow(clippy::too_many_arguments)]
pub fn draw_flight_timeline_log(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    frames: &[FlightFrame],
    selected_idx: &mut usize,
    height: f32,
    style: GraphStyle,
    mode: TimeAxisMode,
    gpu_display: FlightGpuDisplayMode,
    gpu_list: &[(usize, String, bool)],
) -> bool {
    let w = ui.available_width().max(200.0);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, height), Sense::click_and_drag());
    let painter = ui.painter_at(rect);

    painter.rect_filled(rect, Rounding::same(6.0), p.chart_bg);
    painter.rect_stroke(rect, Rounding::same(6.0), Stroke::new(1.0_f32, p.border));

    if frames.is_empty() {
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            "Waiting for telemetry frames...",
            prop(12.0),
            p.text_muted,
        );
        return false;
    }

    let plot = Rect::from_min_max(
        Pos2::new(rect.min.x + 8.0, rect.min.y + 24.0),
        Pos2::new(rect.max.x - 8.0, rect.max.y - 18.0),
    );

    let first_ms = frames.first().unwrap().timestamp_ms;
    let last_ms = frames.last().unwrap().timestamp_ms.max(first_ms);
    let span_secs = ((last_ms.saturating_sub(first_ms)) as f32 / 1000.0).max(1.0);
    let knee = TMOG_LOG_KNEE_SECS;

    let frame_u = |ts_ms: u64, idx: usize| -> f32 {
        if frames.len() <= 1 {
            return 1.0;
        }
        match mode {
            TimeAxisMode::Logarithmic => {
                let age = last_ms.saturating_sub(ts_ms) as f32 / 1000.0;
                log_age_to_u(age, span_secs, knee)
            }
            TimeAxisMode::Linear => idx as f32 / (frames.len() - 1) as f32,
        }
    };

    // Build peak-preserving decimated ProjectedSeries so even 7,200 frames stay silky @ 60Hz!
    let cols = (plot.width() * 0.55).round().clamp(32.0, 420.0) as usize;
    let build_proj = |extract: &dyn Fn(&FlightFrame) -> f32| -> ProjectedSeries {
        let mut pts: Vec<PlotPoint> = Vec::with_capacity(frames.len().min(cols + 2));
        let mut last_col: Option<usize> = None;
        let mut vpeak = 0.0_f32;
        let mut has_comp = false;
        for (i, f) in frames.iter().enumerate() {
            let v = extract(f);
            let v = if v.is_finite() { v } else { 0.0 };
            if v > vpeak {
                vpeak = v;
            }
            let age = last_ms.saturating_sub(f.timestamp_ms) as f32 / 1000.0;
            let u = frame_u(f.timestamp_ms, i);
            let col = ((u * (cols - 1) as f32).round() as usize).min(cols - 1);
            if last_col == Some(col) {
                if let Some(prev) = pts.last_mut() {
                    let tot = prev.count + 1;
                    prev.avg = (prev.avg * prev.count as f32 + v) / tot as f32;
                    prev.min = prev.min.min(v);
                    prev.max = prev.max.max(v);
                    prev.count = tot;
                    prev.age_old_secs = prev.age_old_secs.max(age);
                    prev.age_new_secs = prev.age_new_secs.min(age);
                    prev.u = u;
                    if (prev.max - prev.avg) > 0.1 {
                        has_comp = true;
                    }
                    continue;
                }
            }
            last_col = Some(col);
            pts.push(PlotPoint {
                u,
                min: v,
                avg: v,
                max: v,
                count: 1,
                age_old_secs: age,
                age_new_secs: age,
            });
        }
        ProjectedSeries {
            points: pts,
            mode,
            display_span_secs: span_secs,
            recorded_span_secs: span_secs,
            knee_secs: knee,
            visible_peak: vpeak,
            all_time_peak: vpeak,
            has_compression: has_comp,
            total_samples: frames.len() as u64,
        }
    };

    let cpu_proj = build_proj(&|f| f.cpu_pct);
    let ram_proj = build_proj(&|f| f.ram_pct);
    let net_proj = build_proj(&|f| (f.net_rx_bps + f.net_tx_bps) as f32);
    let net_max = nice_upper_bound(net_proj.visible_peak).max(1024.0);

    let overlay_gpus: Vec<(usize, &str, ProjectedSeries)> = if gpu_display == FlightGpuDisplayMode::Combined {
        gpu_list
            .iter()
            .filter(|(_, _, vis)| *vis)
            .map(|(gi, name, _)| {
                let target_idx = *gi;
                let proj = build_proj(&|f: &FlightFrame| {
                    if let Some(g) = f.gpu_by_index(target_idx) {
                        g.utilization_pct.unwrap_or(0.0)
                    } else if target_idx == 0 && f.gpus.is_empty() {
                        f.top_gpu_pct.unwrap_or(0.0)
                    } else {
                        0.0
                    }
                });
                (target_idx, name.as_str(), proj)
            })
            .collect()
    } else {
        Vec::new()
    };

    let pct_fmt = |v: f32| format!("{v:.0}%");
    paint_log_plot_grid(
        &painter,
        plot,
        p.grid,
        p.text_dim,
        style,
        mode,
        span_secs,
        knee,
        true,
        None,
        Some(100.0),
        Some(&pct_fmt),
    );

    let total_series = 3 + overlay_gpus.len();
    if frames.len() >= 2 {
        paint_projected_series_styled(
            &painter,
            plot,
            &net_proj,
            net_max,
            with_alpha(p.green, 200),
            style,
            SeriesOpts {
                is_light: p.is_light,
                crt_glow: p.crt_glow,
                stroke_width: 1.25,
                fill_alpha: 34,
                show_endpoint_dot: false,
                series_slot: (0, total_series),
                avg_primary: false,
            },
        );
        paint_projected_series_styled(
            &painter,
            plot,
            &ram_proj,
            100.0,
            with_alpha(p.purple, 210),
            style,
            SeriesOpts {
                is_light: p.is_light,
                crt_glow: p.crt_glow,
                stroke_width: 1.35,
                fill_alpha: 0,
                show_endpoint_dot: false,
                series_slot: (1, total_series),
                avg_primary: false,
            },
        );
        paint_projected_series_styled(
            &painter,
            plot,
            &cpu_proj,
            100.0,
            p.accent,
            style,
            SeriesOpts {
                is_light: p.is_light,
                crt_glow: p.crt_glow,
                stroke_width: 1.85,
                fill_alpha: 56,
                show_endpoint_dot: false,
                series_slot: (2, total_series),
                avg_primary: false,
            },
        );
        for (slot, (gi, _, gproj)) in overlay_gpus.iter().enumerate() {
            let gcol = flight_gpu_color(p, *gi);
            paint_projected_series_styled(
                &painter,
                plot,
                gproj,
                100.0,
                gcol,
                style,
                SeriesOpts {
                    is_light: p.is_light,
                    crt_glow: p.crt_glow,
                    stroke_width: 1.75,
                    fill_alpha: 24,
                    show_endpoint_dot: false,
                    series_slot: (3 + slot, total_series),
                    avg_primary: false,
                },
            );
        }
    }

    // Spike & manual bookmark markers along top edge (mapped on exact same time axis!)
    for (i, f) in frames.iter().enumerate() {
        let x = plot.min.x + frame_u(f.timestamp_ms, i) * plot.width();
        if f.marker_note.is_some() {
            painter.line_segment(
                [Pos2::new(x, plot.min.y), Pos2::new(x, plot.max.y)],
                Stroke::new(1.0_f32, with_alpha(p.cyan, 150)),
            );
            painter.circle_filled(Pos2::new(x, plot.min.y + 4.0), 3.0, p.cyan);
        }
        let show_gpu_spike_here = gpu_display == FlightGpuDisplayMode::Combined
            && (!f.gpu_spikes.is_empty() || f.spikes.contains(&SpikeKind::GpuSpike));
        let has_non_gpu_spike = f.spikes.iter().any(|s| *s != SpikeKind::GpuSpike);
        if !has_non_gpu_spike && !show_gpu_spike_here {
            continue;
        }
        let scol = if f.spikes.contains(&SpikeKind::CpuSpike) {
            p.red
        } else if show_gpu_spike_here {
            if let Some(first_gs) = f.gpu_spikes.first() {
                flight_gpu_color(p, first_gs.gpu_index)
            } else {
                p.cyan
            }
        } else if f.spikes.contains(&SpikeKind::DiskBurst) {
            p.orange
        } else if f.spikes.contains(&SpikeKind::NetworkBurst) {
            p.amber
        } else {
            p.orange
        };
        painter.line_segment(
            [Pos2::new(x, plot.min.y), Pos2::new(x, plot.max.y)],
            Stroke::new(1.0_f32, with_alpha(scol, 70)),
        );
        painter.circle_filled(Pos2::new(x, plot.min.y - 5.0), 3.0, scol);
    }

    // Interactive scrubbing (logarithmic-aware!)
    let resolve_idx_at_x = |pos_x: f32| -> usize {
        let frac = ((pos_x - plot.min.x) / plot.width().max(1.0)).clamp(0.0, 1.0);
        match mode {
            TimeAxisMode::Linear => {
                ((frac * (frames.len().saturating_sub(1)) as f32).round() as usize)
                    .min(frames.len() - 1)
            }
            TimeAxisMode::Logarithmic => {
                let target_age_ms = (u_to_log_age(frac, span_secs, knee) * 1000.0).round() as u64;
                let target_ts = last_ms.saturating_sub(target_age_ms);
                let p_idx = frames.partition_point(|f| f.timestamp_ms < target_ts);
                if p_idx == 0 {
                    0
                } else if p_idx >= frames.len() {
                    frames.len() - 1
                } else if target_ts.saturating_sub(frames[p_idx - 1].timestamp_ms)
                    <= frames[p_idx].timestamp_ms.saturating_sub(target_ts)
                {
                    p_idx - 1
                } else {
                    p_idx
                }
            }
        }
    };

    let mut scrubbed = false;
    if resp.clicked() || resp.dragged() {
        if let Some(pos) = resp.interact_pointer_pos() {
            *selected_idx = resolve_idx_at_x(pos.x);
            scrubbed = true;
        }
    }

    // Playhead indicator
    let clamped = (*selected_idx).min(frames.len() - 1);
    let px = plot.min.x + frame_u(frames[clamped].timestamp_ms, clamped) * plot.width();
    painter.line_segment(
        [Pos2::new(px, rect.min.y + 18.0), Pos2::new(px, plot.max.y)],
        Stroke::new(2.0_f32, p.amber),
    );
    painter.circle_filled(Pos2::new(px, plot.max.y), 4.5, p.amber);

    // Color-coded Legend (CPU, RAM, Net + overlaid GPUs in Combined mode)
    let right_reserved = 185.0;
    let max_legend_x = (rect.max.x - right_reserved).max(rect.min.x + 120.0);
    let mut lx = rect.min.x + 10.0;
    let ly = rect.min.y + 10.0;
    let mut draw_legend_item = |col: Color32, text: &str| {
        let g = painter.layout_no_wrap(text.to_string(), mono(9.8), p.text_muted);
        let item_w = 10.0 + g.size().x + 10.0;
        if lx + item_w > max_legend_x {
            return;
        }
        painter.circle_filled(Pos2::new(lx + 3.0, ly), 3.0, col);
        painter.galley(Pos2::new(lx + 9.0, rect.min.y + 4.0), g, p.text_muted);
        lx += item_w;
    };
    draw_legend_item(p.accent, "CPU %");
    draw_legend_item(p.purple, "RAM %");
    draw_legend_item(p.green, "Net");
    for (gi, gname, _) in &overlay_gpus {
        let short: String = gname.chars().take(14).collect();
        draw_legend_item(flight_gpu_color(p, *gi), &format!("GPU {gi} {short}"));
    }

    painter.text(
        Pos2::new(rect.max.x - 10.0, rect.min.y + 4.5),
        Align2::RIGHT_TOP,
        format!(
            "{} {}  |  Net max {}",
            if mode == TimeAxisMode::Logarithmic { "LOG" } else { "LIN" },
            format_span_label(span_secs),
            format_rate(net_max as f64)
        ),
        mono(9.3),
        p.text_dim,
    );

    let play_x = px.clamp(plot.min.x + 36.0, plot.max.x - 36.0);
    if (play_x - plot.min.x) > 78.0 {
        painter.text(
            Pos2::new(plot.min.x, rect.max.y - 3.0),
            Align2::LEFT_BOTTOM,
            format_time_hms(first_ms),
            mono(9.3),
            p.text_dim,
        );
    }
    painter.text(
        Pos2::new(play_x, rect.max.y - 3.0),
        Align2::CENTER_BOTTOM,
        format_time_hms(frames[clamped].timestamp_ms),
        mono(9.3),
        p.amber,
    );
    if (plot.max.x - play_x) > 78.0 {
        painter.text(
            Pos2::new(plot.max.x, rect.max.y - 3.0),
            Align2::RIGHT_BOTTOM,
            format_time_hms(last_ms),
            mono(9.3),
            p.text_dim,
        );
    }

    // Hover crosshair + instant multi-metric & multi-GPU readout
    if let Some(hover) = resp.hover_pos() {
        if plot.contains(hover) && !resp.dragged() {
            let h_idx = resolve_idx_at_x(hover.x);
            let hf = &frames[h_idx];
            let hx = plot.min.x + frame_u(hf.timestamp_ms, h_idx) * plot.width();
            painter.line_segment(
                [Pos2::new(hx, plot.min.y), Pos2::new(hx, plot.max.y)],
                Stroke::new(1.0_f32, with_alpha(p.text_muted, 150)),
            );
            let mut parts = vec![
                format_time_hms(hf.timestamp_ms),
                format!("CPU {:.0}%", hf.cpu_pct),
                format!("RAM {:.0}%", hf.ram_pct),
            ];
            if gpu_display == FlightGpuDisplayMode::Combined {
                for g in &hf.gpus {
                    if let Some(u) = g.utilization_pct {
                        parts.push(format!("GPU{} {:.0}%", g.index, u));
                    }
                }
            }
            if !hf.gpu_spikes.is_empty() {
                let s: Vec<String> = hf.gpu_spikes.iter().map(|s| s.badge_label()).collect();
                parts.push(format!("SPIKE: {}", s.join(", ")));
            }
            paint_inline_tooltip(
                &painter,
                plot,
                Pos2::new(hx, plot.min.y + 18.0),
                &parts.join(" · "),
                p,
            );
        }
    }

    scrubbed
}

/// Synchronized dedicated per-GPU Flight Recorder timeline strip (`Separate` mode).
/// Plots Utilization % (primary) + VRAM % (secondary), dashed spike threshold line,
/// per-GPU spike markers (`Load` / `Burst` / `VRAM`), and scrubs the shared `selected_idx`.
#[allow(clippy::too_many_arguments)]
pub fn draw_flight_gpu_strip_log(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    frames: &[FlightFrame],
    gpu_index: usize,
    selected_idx: &mut usize,
    height: f32,
    style: GraphStyle,
    mode: TimeAxisMode,
    gpu_spike_threshold: f32,
) -> bool {
    let w = ui.available_width().max(200.0);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, height), Sense::click_and_drag());
    let painter = ui.painter_at(rect);

    painter.rect_filled(rect, Rounding::same(6.0), p.chart_bg);
    painter.rect_stroke(rect, Rounding::same(6.0), Stroke::new(1.0_f32, p.border));

    if frames.is_empty() {
        return false;
    }

    let plot = Rect::from_min_max(
        Pos2::new(rect.min.x + 8.0, rect.min.y + 18.0),
        Pos2::new(rect.max.x - 8.0, rect.max.y - 14.0),
    );

    let first_ms = frames.first().unwrap().timestamp_ms;
    let last_ms = frames.last().unwrap().timestamp_ms.max(first_ms);
    let span_secs = ((last_ms.saturating_sub(first_ms)) as f32 / 1000.0).max(1.0);
    let knee = TMOG_LOG_KNEE_SECS;
    let gcol = flight_gpu_color(p, gpu_index);

    let frame_u = |ts_ms: u64, idx: usize| -> f32 {
        if frames.len() <= 1 {
            return 1.0;
        }
        match mode {
            TimeAxisMode::Logarithmic => {
                let age = last_ms.saturating_sub(ts_ms) as f32 / 1000.0;
                log_age_to_u(age, span_secs, knee)
            }
            TimeAxisMode::Linear => idx as f32 / (frames.len() - 1) as f32,
        }
    };

    let cols = (plot.width() * 0.55).round().clamp(32.0, 420.0) as usize;
    let build_proj = |extract: &dyn Fn(&FlightFrame) -> f32| -> ProjectedSeries {
        let mut pts: Vec<PlotPoint> = Vec::with_capacity(frames.len().min(cols + 2));
        let mut last_col: Option<usize> = None;
        let mut vpeak = 0.0_f32;
        let mut has_comp = false;
        for (i, f) in frames.iter().enumerate() {
            let v = extract(f);
            let v = if v.is_finite() { v.clamp(0.0, 100.0) } else { 0.0 };
            if v > vpeak {
                vpeak = v;
            }
            let age = last_ms.saturating_sub(f.timestamp_ms) as f32 / 1000.0;
            let u = frame_u(f.timestamp_ms, i);
            let col = ((u * (cols - 1) as f32).round() as usize).min(cols - 1);
            if last_col == Some(col) {
                if let Some(prev) = pts.last_mut() {
                    let tot = prev.count + 1;
                    prev.avg = (prev.avg * prev.count as f32 + v) / tot as f32;
                    prev.min = prev.min.min(v);
                    prev.max = prev.max.max(v);
                    prev.count = tot;
                    prev.age_old_secs = prev.age_old_secs.max(age);
                    prev.age_new_secs = prev.age_new_secs.min(age);
                    prev.u = u;
                    if (prev.max - prev.avg) > 0.1 {
                        has_comp = true;
                    }
                    continue;
                }
            }
            last_col = Some(col);
            pts.push(PlotPoint {
                u,
                min: v,
                avg: v,
                max: v,
                count: 1,
                age_old_secs: age,
                age_new_secs: age,
            });
        }
        ProjectedSeries {
            points: pts,
            mode,
            display_span_secs: span_secs,
            recorded_span_secs: span_secs,
            knee_secs: knee,
            visible_peak: vpeak,
            all_time_peak: vpeak,
            has_compression: has_comp,
            total_samples: frames.len() as u64,
        }
    };

    let util_proj = build_proj(&|f: &FlightFrame| {
        if let Some(g) = f.gpu_by_index(gpu_index) {
            g.utilization_pct.unwrap_or(0.0)
        } else if gpu_index == 0 && f.gpus.is_empty() {
            f.top_gpu_pct.unwrap_or(0.0)
        } else {
            0.0
        }
    });
    let has_vram = frames
        .iter()
        .any(|f| f.gpu_by_index(gpu_index).and_then(|g| g.vram_pct()).is_some());
    let vram_proj = if has_vram {
        Some(build_proj(&|f: &FlightFrame| {
            f.gpu_by_index(gpu_index)
                .and_then(|g| g.vram_pct())
                .unwrap_or(0.0)
        }))
    } else {
        None
    };

    let pct_fmt = |v: f32| format!("{v:.0}%");
    paint_log_plot_grid(
        &painter,
        plot,
        p.grid,
        p.text_dim,
        style,
        mode,
        span_secs,
        knee,
        false,
        None,
        Some(100.0),
        Some(&pct_fmt),
    );

    // Dashed spike threshold guideline
    let thresh = gpu_spike_threshold.clamp(20.0, 99.0);
    let ty = plot.max.y - (thresh / 100.0) * plot.height();
    let dash_col = with_alpha(p.red, if p.is_light { 125 } else { 110 });
    let mut dx = plot.min.x;
    while dx < plot.max.x {
        let x2 = (dx + 5.0).min(plot.max.x);
        painter.line_segment(
            [Pos2::new(dx, ty), Pos2::new(x2, ty)],
            Stroke::new(0.9_f32, dash_col),
        );
        dx += 9.0;
    }

    if frames.len() >= 2 {
        if let Some(ref vp) = vram_proj {
            paint_projected_series_styled(
                &painter,
                plot,
                vp,
                100.0,
                with_alpha(p.purple, 200),
                style,
                SeriesOpts {
                    is_light: p.is_light,
                    crt_glow: false,
                    stroke_width: 1.25,
                    fill_alpha: 0,
                    show_endpoint_dot: false,
                    series_slot: (0, 2),
                    avg_primary: false,
                },
            );
        }
        paint_projected_series_styled(
            &painter,
            plot,
            &util_proj,
            100.0,
            gcol,
            style,
            SeriesOpts {
                is_light: p.is_light,
                crt_glow: p.crt_glow,
                stroke_width: 1.8,
                fill_alpha: 54,
                show_endpoint_dot: false,
                series_slot: (1, 2),
                avg_primary: false,
            },
        );
    }

    // Per-GPU spike markers on this strip
    for (i, f) in frames.iter().enumerate() {
        let mut gpu_ev: Option<GpuSpikeReason> = None;
        for sp in &f.gpu_spikes {
            if sp.gpu_index == gpu_index {
                gpu_ev = Some(match gpu_ev {
                    Some(GpuSpikeReason::LoadHigh) => GpuSpikeReason::LoadHigh,
                    _ => sp.kind,
                });
            }
        }
        if gpu_ev.is_none()
            && gpu_index == 0
            && f.gpus.is_empty()
            && f.spikes.contains(&SpikeKind::GpuSpike)
        {
            gpu_ev = Some(GpuSpikeReason::LoadHigh);
        }
        let Some(reason) = gpu_ev else {
            continue;
        };
        let x = plot.min.x + frame_u(f.timestamp_ms, i) * plot.width();
        let scol = match reason {
            GpuSpikeReason::LoadHigh => p.red,
            GpuSpikeReason::VramHigh => p.purple,
            GpuSpikeReason::LoadBurst => p.amber,
        };
        painter.line_segment(
            [Pos2::new(x, plot.min.y), Pos2::new(x, plot.max.y)],
            Stroke::new(1.0_f32, with_alpha(scol, 90)),
        );
        painter.circle_filled(Pos2::new(x, plot.min.y - 3.5), 2.8, scol);
    }

    let resolve_idx_at_x = |pos_x: f32| -> usize {
        let frac = ((pos_x - plot.min.x) / plot.width().max(1.0)).clamp(0.0, 1.0);
        match mode {
            TimeAxisMode::Linear => {
                ((frac * (frames.len().saturating_sub(1)) as f32).round() as usize)
                    .min(frames.len() - 1)
            }
            TimeAxisMode::Logarithmic => {
                let target_age_ms = (u_to_log_age(frac, span_secs, knee) * 1000.0).round() as u64;
                let target_ts = last_ms.saturating_sub(target_age_ms);
                let p_idx = frames.partition_point(|f| f.timestamp_ms < target_ts);
                if p_idx == 0 {
                    0
                } else if p_idx >= frames.len() {
                    frames.len() - 1
                } else if target_ts.saturating_sub(frames[p_idx - 1].timestamp_ms)
                    <= frames[p_idx].timestamp_ms.saturating_sub(target_ts)
                {
                    p_idx - 1
                } else {
                    p_idx
                }
            }
        }
    };

    let mut scrubbed = false;
    if resp.clicked() || resp.dragged() {
        if let Some(pos) = resp.interact_pointer_pos() {
            *selected_idx = resolve_idx_at_x(pos.x);
            scrubbed = true;
        }
    }

    // Synchronized playhead
    let clamped = (*selected_idx).min(frames.len() - 1);
    let px = plot.min.x + frame_u(frames[clamped].timestamp_ms, clamped) * plot.width();
    painter.line_segment(
        [Pos2::new(px, rect.min.y + 14.0), Pos2::new(px, plot.max.y)],
        Stroke::new(1.8_f32, p.amber),
    );
    painter.circle_filled(Pos2::new(px, plot.max.y), 3.6, p.amber);

    // Mini legend & threshold note
    let mut lx = rect.min.x + 10.0;
    painter.circle_filled(Pos2::new(lx + 3.0, rect.min.y + 9.0), 2.8, gcol);
    let ug = painter.layout_no_wrap("Util %".to_string(), mono(9.0), p.text_muted);
    let uw = ug.size().x;
    painter.galley(Pos2::new(lx + 9.0, rect.min.y + 3.0), ug, p.text_muted);
    lx += uw + 18.0;
    if has_vram {
        painter.circle_filled(Pos2::new(lx + 3.0, rect.min.y + 9.0), 2.8, p.purple);
        painter.text(
            Pos2::new(lx + 9.0, rect.min.y + 3.0),
            Align2::LEFT_TOP,
            "VRAM %",
            mono(9.0),
            p.text_muted,
        );
    }
    painter.text(
        Pos2::new(rect.max.x - 10.0, rect.min.y + 3.5),
        Align2::RIGHT_TOP,
        format!("Spike ≥ {:.0}%  |  VRAM ≥ 92%", thresh),
        mono(8.8),
        p.text_dim,
    );

    if let Some(hover) = resp.hover_pos() {
        if plot.contains(hover) && !resp.dragged() {
            let h_idx = resolve_idx_at_x(hover.x);
            let hf = &frames[h_idx];
            let hx = plot.min.x + frame_u(hf.timestamp_ms, h_idx) * plot.width();
            painter.line_segment(
                [Pos2::new(hx, plot.min.y), Pos2::new(hx, plot.max.y)],
                Stroke::new(1.0_f32, with_alpha(p.text_muted, 150)),
            );
            let mut parts = vec![format_time_hms(hf.timestamp_ms)];
            if let Some(g) = hf.gpu_by_index(gpu_index) {
                if let Some(u) = g.utilization_pct {
                    parts.push(format!("Util {u:.1}%"));
                }
                if let Some(vp) = g.vram_pct() {
                    parts.push(format!(
                        "VRAM {:.0}% ({}/{})",
                        vp,
                        format_bytes(g.vram_used_bytes),
                        format_bytes(g.vram_total_bytes)
                    ));
                }
                if let Some(tc) = g.temperature_c {
                    parts.push(format!("{tc:.0}°C"));
                }
            }
            let g_spikes: Vec<String> = hf
                .gpu_spikes
                .iter()
                .filter(|s| s.gpu_index == gpu_index)
                .map(|s| s.kind.label().to_string())
                .collect();
            if !g_spikes.is_empty() {
                parts.push(format!("SPIKE: {}", g_spikes.join("+")));
            }
            paint_inline_tooltip(
                &painter,
                plot,
                Pos2::new(hx, plot.min.y + 16.0),
                &parts.join(" · "),
                p,
            );
        }
    }

    scrubbed
}

fn nice_upper_bound(val: f32) -> f32 {
    if val <= 0.0 || !val.is_finite() {
        return 100.0;
    }
    let padded = val * 1.18;
    let pow = 10.0f32.powf(padded.log10().floor());
    let norm = padded / pow;
    let mult = if norm <= 1.0 {
        1.0
    } else if norm <= 1.5 {
        1.5
    } else if norm <= 2.0 {
        2.0
    } else if norm <= 3.0 {
        3.0
    } else if norm <= 5.0 {
        5.0
    } else {
        10.0
    };
    mult * pow
}

fn paint_inline_tooltip(
    painter: &egui::Painter,
    bounds: Rect,
    anchor: Pos2,
    text: &str,
    p: &ThemePalette,
) {
    let galley = painter.layout_no_wrap(text.to_string(), mono(10.0), p.text);
    let pad = Vec2::new(6.0, 3.0);
    let size = galley.size() + pad * 2.0;
    let mut x = anchor.x + 8.0;
    if x + size.x > bounds.max.x {
        x = anchor.x - size.x - 8.0;
    }
    let y = (anchor.y - size.y * 0.5).clamp(bounds.min.y, (bounds.max.y - size.y).max(bounds.min.y));
    let r = Rect::from_min_size(Pos2::new(x.max(bounds.min.x), y), size);
    painter.rect_filled(r, Rounding::same(4.0), with_alpha(p.sidebar, 238));
    painter.rect_stroke(r, Rounding::same(4.0), Stroke::new(1.0_f32, p.accent));
    painter.galley(r.min + pad, galley, p.text);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monotone_hermite_subdivide_has_no_x_foldback_or_overshoot() {
        // Non-uniform log-spaced points with a sharp 0 -> 100 -> 0 step
        let pts = vec![
            Pos2::new(0.0, 100.0),
            Pos2::new(2.0, 100.0),
            Pos2::new(2.5, 10.0),
            Pos2::new(18.0, 10.0),
            Pos2::new(60.0, 100.0),
            Pos2::new(100.0, 100.0),
        ];
        let sub = catmull_rom_subdivide(&pts, 0.0, 120.0, 4);
        assert!(sub.len() > pts.len());
        for w in sub.windows(2) {
            assert!(
                w[0].x <= w[1].x + 1e-5,
                "horizontal fold-back detected: {} > {}",
                w[0].x,
                w[1].x
            );
        }
        for p in &sub {
            assert!(
                p.y >= 10.0 - 1e-4 && p.y <= 100.0 + 1e-4,
                "vertical overshoot detected: y={}",
                p.y
            );
        }
    }

    #[test]
    fn smooth_peak_veil_never_dips_below_avg() {
        let avg = vec![
            Pos2::new(0.0, 90.0),
            Pos2::new(10.0, 80.0),
            Pos2::new(20.0, 40.0),
            Pos2::new(30.0, 85.0),
        ];
        let raw_max = vec![
            Pos2::new(0.0, 90.0),
            Pos2::new(10.0, 10.0),
            Pos2::new(20.0, 40.0),
            Pos2::new(30.0, 85.0),
        ];
        let veil = smooth_peak_veil(&raw_max, &avg, 0.0);
        for (v, a) in veil.iter().zip(avg.iter()) {
            assert!(
                v.y <= a.y + 1e-5,
                "peak veil dipped below avg: veil.y={} > avg.y={}",
                v.y,
                a.y
            );
        }
    }
}
