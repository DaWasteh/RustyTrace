//! Precision-instrumentation vector charts, sparklines, badges, treemaps, and formatters.
use crate::platform::CoreKind;
use crate::telemetry::disk_analyzer::DiskItem;
use crate::telemetry::flight_recorder::{FlightFrame, SpikeKind};
use crate::types::GraphStyle;
use crate::ui::theme::{mono, prop, with_alpha, ThemePalette};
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
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), font, color);
    let pad = Vec2::new(6.0, 2.5);
    let size = galley.size() + pad * 2.0;
    let (rect, resp) = ui.allocate_exact_size(size, Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, Rounding::same(4.0), with_alpha(color, 34));
    p.rect_stroke(rect, Rounding::same(4.0), Stroke::new(1.0_f32, with_alpha(color, 110)));
    p.galley(rect.min + pad, galley, color);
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
                    format!("{}  (Std)", candidate.label())
                } else {
                    candidate.label().to_string()
                };
                ui.selectable_value(style, candidate, text)
                    .on_hover_text(candidate.description());
            }
        })
        .response
        .on_hover_text(format!(
            "Graph-Darstellung: {}\n{}",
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
            // Fixed 25 px horizontal pitch + 25/50/75 % value lines (exact Tricorder v2.7.9 look)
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
        return data.to_vec();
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

/// Subdivide `pts` using a clamped Catmull-Rom cubic spline (zero overshoot outside `[min_y, max_y]`).
fn catmull_rom_subdivide(pts: &[Pos2], min_y: f32, max_y: f32, steps: usize) -> Vec<Pos2> {
    let n = pts.len();
    if n < 3 || steps <= 1 {
        return pts.to_vec();
    }
    let mut out = Vec::with_capacity((n - 1) * steps + 1);
    for i in 0..(n - 1) {
        let p0 = pts[i.saturating_sub(1)];
        let p1 = pts[i];
        let p2 = pts[i + 1];
        let p3 = pts[(i + 2).min(n - 1)];
        for s in 0..steps {
            let t = s as f32 / steps as f32;
            let t2 = t * t;
            let t3 = t2 * t;
            let x = 0.5
                * ((2.0 * p1.x)
                    + (-p0.x + p2.x) * t
                    + (2.0 * p0.x - 5.0 * p1.x + 4.0 * p2.x - p3.x) * t2
                    + (-p0.x + 3.0 * p1.x - 3.0 * p2.x + p3.x) * t3);
            let y = 0.5
                * ((2.0 * p1.y)
                    + (-p0.y + p2.y) * t
                    + (2.0 * p0.y - 5.0 * p1.y + 4.0 * p2.y - p3.y) * t2
                    + (-p0.y + 3.0 * p1.y - 3.0 * p2.y + p3.y) * t3);
            out.push(Pos2::new(x, y.clamp(min_y, max_y)));
        }
    }
    out.push(pts[n - 1]);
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
        Color32::from_rgb(42, 130, 178)
    } else {
        Color32::from_rgb(20, 120, 170)
    };
    let amber = if is_light {
        Color32::from_rgb(212, 130, 12)
    } else {
        Color32::from_rgb(255, 190, 56)
    };
    let hot = if is_light {
        Color32::from_rgb(210, 38, 56)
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
                            Color32::from_rgb(255, 78, 92)
                        } else if seg_frac > 0.64 {
                            Color32::from_rgb(255, 192, 64)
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
    let fill_color = if pct >= 88.0 {
        with_alpha(p.red, 36)
    } else if pct >= 60.0 {
        with_alpha(p.amber, 24)
    } else {
        p.chart_bg
    };

    painter.rect_filled(rect, Rounding::same(5.0), fill_color);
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
        color,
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
    if fw > 0.5 {
        let frect = Rect::from_min_size(rect.min, Vec2::new(fw, rect.height()));
        painter.rect_filled(frect, Rounding::same(4.0), fill_color);
    }
    painter.rect_stroke(rect, Rounding::same(4.0), Stroke::new(1.0_f32, p.border));

    if height >= 12.0 {
        if !left_text.is_empty() {
            painter.text(
                Pos2::new(rect.min.x + 7.0, rect.center().y),
                Align2::LEFT_CENTER,
                left_text,
                mono(9.5),
                p.text,
            );
        }
        if !right_text.is_empty() {
            painter.text(
                Pos2::new(rect.max.x - 7.0, rect.center().y),
                Align2::RIGHT_CENTER,
                right_text,
                mono(9.5),
                p.text,
            );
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
        painter.rect_filled(bar, Rounding::same(3.0), with_alpha(color, 52));
    }
    painter.text(
        Pos2::new(rect.max.x - 4.0, rect.center().y),
        Align2::RIGHT_CENTER,
        label,
        mono(11.0),
        if f > 0.65 { color } else { p.text },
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

    let items: Vec<&DiskItem> = root
        .children
        .iter()
        .filter(|c| c.size_bytes > 0)
        .take(24)
        .collect();
    if items.is_empty() {
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            "No visible items to map",
            prop(12.0),
            p.text_muted,
        );
        return None;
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
        painter.rect_filled(r.shrink(1.0), Rounding::same(3.0), with_alpha(col, alpha));
        painter.rect_stroke(
            r.shrink(1.0),
            Rounding::same(3.0),
            Stroke::new(1.0_f32, if resp.hovered() { p.text } else { with_alpha(col, 190) }),
        );
        if r.width() > 68.0 && r.height() > 30.0 {
            let max_chars = ((r.width() - 10.0) / 6.8) as usize;
            let disp: String = item.name.chars().take(max_chars.max(4)).collect();
            painter.text(
                Pos2::new(r.min.x + 6.0, r.min.y + 5.0),
                Align2::LEFT_TOP,
                disp,
                prop(10.5),
                if p.is_light { p.text } else { Color32::WHITE },
            );
            painter.text(
                Pos2::new(r.min.x + 6.0, r.min.y + 18.0),
                Align2::LEFT_TOP,
                format_bytes(item.size_bytes),
                mono(9.5),
                if p.is_light { p.text } else { Color32::from_white_alpha(220) },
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
    let step_x = plot.width() / (n - 1).max(1) as f32;
    let mut pts = Vec::with_capacity(n);
    for (i, &v) in data.iter().enumerate() {
        let norm = (v / max_v).clamp(0.0, 1.0);
        pts.push(Pos2::new(
            plot.min.x + i as f32 * step_x,
            plot.max.y - norm * plot.height(),
        ));
    }
    pts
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
