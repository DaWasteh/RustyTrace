//! TMOG-inspired Winamp-style floating always-on-top compact Mini-Mode telemetry strip!
use crate::telemetry::history::LogSeriesSnapshot;
use crate::telemetry::TelemetrySnapshot;
use crate::types::{GraphStyle, RuleAction, TimeAxisMode};
use crate::ui::charts::{
    format_bytes, format_rate_compact, graph_style_picker, paint_sparkline_log,
    TMOG_LINEAR_SPAN_SECS, TMOG_LOG_KNEE_SECS, TMOG_MIN_LOG_SPAN_SECS,
};
use crate::ui::theme::{mono, prop, with_alpha, ThemePalette};
use eframe::egui::{self, Pos2, Rect, Rounding, Sense, Stroke, Vec2};

/// Renders the compact Mini-Mode window. Returns `(exit_mini, graph_style_changed)`.
pub fn render(
    ctx: &egui::Context,
    p: &ThemePalette,
    snap: &TelemetrySnapshot,
    graph_style: &mut GraphStyle,
    time_axis: TimeAxisMode,
) -> (bool, bool) {
    let mut exit_mini = false;
    let mut style_changed = false;
    let blocks = snap
        .rules
        .iter()
        .filter(|r| r.enabled && !r.is_expired() && r.action == RuleAction::Block)
        .count();

    egui::CentralPanel::default()
        .frame(
            egui::Frame::none()
                .fill(p.bg)
                .stroke(Stroke::new(1.5_f32, with_alpha(p.accent, 140)))
                .inner_margin(egui::Margin::same(8.0)),
        )
        .show(ctx, |ui| {
            // Compact title / drag header
            ui.horizontal(|ui| {
                let (logo_r, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                crate::app_icon::paint_logo(ui, logo_r);
                ui.label(
                    egui::RichText::new("RUSTYTRACE")
                        .font(mono(10.5))
                        .strong()
                        .color(p.accent),
                );
                ui.label(
                    egui::RichText::new(if snap.elevated { "ADMIN" } else { "USER" })
                        .font(mono(9.0))
                        .color(if snap.elevated { p.green } else { p.amber }),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .small_button("Expand")
                        .on_hover_text("Return to full window (Ctrl+M)")
                        .clicked()
                    {
                        exit_mini = true;
                    }
                    if graph_style_picker(
                        ui,
                        "mini_graph_style_cb",
                        graph_style,
                        GraphStyle::TmogOscilloscope,
                        76.0,
                    ) {
                        style_changed = true;
                    }
                });
            });

            ui.add_space(4.0);

            let col_w = ((ui.available_width() - 12.0) / 3.0).max(90.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let style = *graph_style;
                let empty = LogSeriesSnapshot::default();
                mini_tile(
                    ui,
                    p,
                    col_w,
                    58.0,
                    "CPU",
                    &format!("{:.0}%", snap.cpu_global_pct),
                    p.heat_color(snap.cpu_global_pct),
                    &snap.cpu_log,
                    Some(100.0),
                    style,
                    time_axis,
                );
                mini_tile(
                    ui,
                    p,
                    col_w,
                    58.0,
                    "RAM",
                    &format!("{:.0}%", snap.ram_pct),
                    p.purple,
                    &snap.ram_log,
                    Some(100.0),
                    style,
                    time_axis,
                );
                let g_pct = snap
                    .gpus
                    .first()
                    .and_then(|g| g.utilization_pct)
                    .unwrap_or(0.0);
                let g_hist = snap.gpu_util_log.first().unwrap_or(&empty);
                mini_tile(
                    ui,
                    p,
                    col_w,
                    58.0,
                    "GPU",
                    &if snap.gpus.first().and_then(|g| g.utilization_pct).is_some() {
                        format!("{g_pct:.0}%")
                    } else {
                        "N/A".to_string()
                    },
                    p.cyan,
                    g_hist,
                    Some(100.0),
                    style,
                    time_axis,
                );
            });

            ui.add_space(5.0);

            // Network & Firewall micro strip
            egui::Frame::none()
                .fill(p.card)
                .stroke(Stroke::new(1.0_f32, p.border))
                .rounding(Rounding::same(5.0))
                .inner_margin(egui::Margin::symmetric(8.0, 5.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(format!(
                                "↓{}",
                                format_rate_compact(snap.net_total_rx_bps)
                            ))
                            .font(mono(10.5))
                            .color(p.green),
                        );
                        ui.label(
                            egui::RichText::new(format!(
                                "↑{}",
                                format_rate_compact(snap.net_total_tx_bps)
                            ))
                            .font(mono(10.5))
                            .color(p.cyan),
                        );
                        ui.separator();
                        ui.label(
                            egui::RichText::new(format!(
                                "{}c",
                                snap.active_tcp_count + snap.active_udp_count
                            ))
                            .font(mono(10.0))
                            .color(p.text_muted),
                        );
                        ui.label(
                            egui::RichText::new(format!("{blocks} blk"))
                                .font(mono(10.0))
                                .color(if blocks > 0 { p.red } else { p.text_dim }),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                egui::RichText::new(format_bytes(snap.self_usage.memory_bytes))
                                    .font(mono(9.0))
                                    .color(p.text_dim),
                            );
                        });
                    });
                });
        });

    (exit_mini, style_changed)
}

#[allow(clippy::too_many_arguments)]
fn mini_tile(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    w: f32,
    h: f32,
    label: &str,
    val: &str,
    color: egui::Color32,
    hist: &LogSeriesSnapshot,
    max_v: Option<f32>,
    style: GraphStyle,
    time_axis: TimeAxisMode,
) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(w, h), Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, Rounding::same(5.0), p.chart_bg);
    painter.rect_stroke(rect, Rounding::same(5.0), Stroke::new(1.0_f32, p.border));

    let sr = Rect::from_min_max(
        Pos2::new(rect.min.x + 2.0, rect.min.y + 22.0),
        Pos2::new(rect.max.x - 2.0, rect.max.y - 2.0),
    );
    paint_sparkline_log(
        &painter,
        sr,
        hist,
        color,
        max_v,
        p.crt_glow,
        p.is_light,
        style,
        time_axis,
        TMOG_LINEAR_SPAN_SECS,
        TMOG_MIN_LOG_SPAN_SECS,
        TMOG_LOG_KNEE_SECS,
    );

    painter.text(
        Pos2::new(rect.min.x + 6.0, rect.min.y + 4.0),
        egui::Align2::LEFT_TOP,
        label,
        prop(9.5),
        p.text_muted,
    );
    painter.text(
        Pos2::new(rect.max.x - 6.0, rect.min.y + 3.0),
        egui::Align2::RIGHT_TOP,
        val,
        mono(12.0),
        color,
    );
}
