//! Precision-instrumentation vector charts, sparklines, badges, treemaps, and formatters.
use crate::platform::CoreKind;
use crate::telemetry::disk_analyzer::DiskItem;
use crate::telemetry::flight_recorder::{FlightFrame, SpikeKind};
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
            paint_sparkline(painter, sr, series, accent, spark_max, p.crt_glow);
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
    if data.len() < 2 || rect.width() < 4.0 || rect.height() < 4.0 {
        return;
    }
    let max_v = fixed_max
        .unwrap_or_else(|| data.iter().copied().fold(0.0f32, f32::max).max(1.0))
        .max(0.0001);
    let n = data.len();
    let step_x = rect.width() / (n - 1) as f32;

    let mut pts = Vec::with_capacity(n);
    for (i, &v) in data.iter().enumerate() {
        let norm = (v / max_v).clamp(0.0, 1.0);
        pts.push(Pos2::new(
            rect.min.x + i as f32 * step_x,
            rect.max.y - norm * rect.height(),
        ));
    }

    // Translucent area fill using triangle strip mesh
    paint_area_under_curve(painter, &pts, rect.max.y, with_alpha(color, 44));

    if glow {
        painter.add(Shape::line(pts.clone(), Stroke::new(3.5_f32, with_alpha(color, 55))));
    }
    painter.add(Shape::line(pts, Stroke::new(1.5_f32, color)));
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

    // Precision grid (4 horizontal, 8 vertical)
    for i in 0..=4 {
        let y = plot.min.y + plot.height() * (i as f32 / 4.0);
        painter.line_segment(
            [Pos2::new(plot.min.x, y), Pos2::new(plot.max.x, y)],
            Stroke::new(1.0_f32, p.grid),
        );
    }
    for i in 1..8 {
        let x = plot.min.x + plot.width() * (i as f32 / 8.0);
        painter.line_segment(
            [Pos2::new(x, plot.min.y), Pos2::new(x, plot.max.y)],
            Stroke::new(0.75_f32, with_alpha(p.grid, 170)),
        );
    }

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
        let pts = map_series_to_rect(data, plot, max_v);
        paint_area_under_curve(&painter, &pts, plot.max.y, with_alpha(color, 72));
        if p.crt_glow {
            painter.add(Shape::line(pts.clone(), Stroke::new(4.5_f32, with_alpha(color, 65))));
        }
        painter.add(Shape::line(pts.clone(), Stroke::new(1.85_f32, color)));
        if let Some(&last) = pts.last() {
            painter.circle_filled(last, 3.0, color);
        }

        // Hover crosshair readout
        if let Some(hover) = resp.hover_pos() {
            if plot.contains(hover) {
                let frac = ((hover.x - plot.min.x) / plot.width().max(1.0)).clamp(0.0, 1.0);
                let idx = ((frac * (data.len() - 1) as f32).round() as usize).min(data.len() - 1);
                let pt = pts[idx];
                painter.line_segment(
                    [Pos2::new(pt.x, plot.min.y), Pos2::new(pt.x, plot.max.y)],
                    Stroke::new(1.0_f32, with_alpha(p.text_muted, 150)),
                );
                painter.circle_filled(pt, 4.0, color);
                painter.circle_stroke(pt, 5.5, Stroke::new(1.2_f32, p.text));
                let ago = data.len() - 1 - idx;
                let tip = format!("{}  (-{}s)", format_val(data[idx]), ago);
                paint_inline_tooltip(&painter, plot, pt, &tip, p);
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
    let width = ui.available_width().max(140.0);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter_at(rect);

    painter.rect_filled(rect, Rounding::same(6.0), p.chart_bg);
    painter.rect_stroke(rect, Rounding::same(6.0), Stroke::new(1.0_f32, p.border));

    let plot = Rect::from_min_max(
        Pos2::new(rect.min.x + 8.0, rect.min.y + 24.0),
        Pos2::new(rect.max.x - 8.0, rect.max.y - 10.0),
    );

    for i in 0..=4 {
        let y = plot.min.y + plot.height() * (i as f32 / 4.0);
        painter.line_segment(
            [Pos2::new(plot.min.x, y), Pos2::new(plot.max.x, y)],
            Stroke::new(1.0_f32, p.grid),
        );
    }
    for i in 1..10 {
        let x = plot.min.x + plot.width() * (i as f32 / 10.0);
        painter.line_segment(
            [Pos2::new(x, plot.min.y), Pos2::new(x, plot.max.y)],
            Stroke::new(0.7_f32, with_alpha(p.grid, 160)),
        );
    }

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
        let pts_a = map_series_to_rect(a_data, plot, max_v);
        paint_area_under_curve(&painter, &pts_a, plot.max.y, with_alpha(a_color, 64));
        if p.crt_glow {
            painter.add(Shape::line(pts_a.clone(), Stroke::new(4.0_f32, with_alpha(a_color, 55))));
        }
        painter.add(Shape::line(pts_a, Stroke::new(1.8_f32, a_color)));
    }
    if b_data.len() >= 2 {
        let pts_b = map_series_to_rect(b_data, plot, max_v);
        paint_area_under_curve(&painter, &pts_b, plot.max.y, with_alpha(b_color, 42));
        if p.crt_glow {
            painter.add(Shape::line(pts_b.clone(), Stroke::new(4.0_f32, with_alpha(b_color, 55))));
        }
        painter.add(Shape::line(pts_b, Stroke::new(1.6_f32, b_color)));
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
    let width = ui.available_width().max(140.0);
    let (rect, _resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter_at(rect);

    painter.rect_filled(rect, Rounding::same(6.0), p.chart_bg);
    painter.rect_stroke(rect, Rounding::same(6.0), Stroke::new(1.0_f32, p.border));

    let plot = Rect::from_min_max(
        Pos2::new(rect.min.x + 8.0, rect.min.y + 24.0),
        Pos2::new(rect.max.x - 8.0, rect.max.y - 10.0),
    );
    for i in 0..=4 {
        let y = plot.min.y + plot.height() * (i as f32 / 4.0);
        painter.line_segment(
            [Pos2::new(plot.min.x, y), Pos2::new(plot.max.x, y)],
            Stroke::new(1.0_f32, p.grid),
        );
    }

    let peak = series
        .iter()
        .flat_map(|(_, v)| v.iter().copied())
        .fold(0.0f32, f32::max);
    let max_v = nice_upper_bound(peak).max(1024.0);

    let mut lx = rect.min.x + 10.0;
    for (i, (name, vals)) in series.iter().enumerate() {
        let col = p.series_color(i);
        if lx < rect.max.x - 130.0 {
            painter.circle_filled(Pos2::new(lx + 3.0, rect.min.y + 11.0), 3.5, col);
            lx += 10.0;
            let short = if name.len() > 15 { &name[..15] } else { name.as_str() };
            let g = painter.layout_no_wrap(short.to_string(), prop(10.5), p.text);
            let gw = g.size().x;
            painter.galley(Pos2::new(lx, rect.min.y + 5.0), g, p.text);
            lx += gw + 12.0;
        }
        if vals.len() >= 2 {
            let pts = map_series_to_rect(vals, plot, max_v);
            paint_area_under_curve(&painter, &pts, plot.max.y, with_alpha(col, 24));
            painter.add(Shape::line(pts, Stroke::new(1.65_f32, col)));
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
    paint_sparkline(&painter, spark_rect, history, color, Some(100.0), p.crt_glow);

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
    for i in 0..=4 {
        let y = plot.min.y + plot.height() * (i as f32 / 4.0);
        painter.line_segment(
            [Pos2::new(plot.min.x, y), Pos2::new(plot.max.x, y)],
            Stroke::new(1.0_f32, p.grid),
        );
    }

    let cpu_vals: Vec<f32> = frames.iter().map(|f| f.cpu_pct).collect();
    let ram_vals: Vec<f32> = frames.iter().map(|f| f.ram_pct).collect();
    let net_vals: Vec<f32> = frames
        .iter()
        .map(|f| (f.net_rx_bps + f.net_tx_bps) as f32)
        .collect();
    let net_max = net_vals.iter().copied().fold(0.0f32, f32::max).max(1024.0);

    if frames.len() >= 2 {
        let net_pts = map_series_to_rect(&net_vals, plot, net_max);
        paint_area_under_curve(&painter, &net_pts, plot.max.y, with_alpha(p.green, 38));
        painter.add(Shape::line(net_pts, Stroke::new(1.2_f32, with_alpha(p.green, 190))));

        let ram_pts = map_series_to_rect(&ram_vals, plot, 100.0);
        painter.add(Shape::line(ram_pts, Stroke::new(1.3_f32, with_alpha(p.purple, 200))));

        let cpu_pts = map_series_to_rect(&cpu_vals, plot, 100.0);
        paint_area_under_curve(&painter, &cpu_pts, plot.max.y, with_alpha(p.accent, 60));
        painter.add(Shape::line(cpu_pts, Stroke::new(1.85_f32, p.accent)));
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
