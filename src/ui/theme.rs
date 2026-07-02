//! Shared visual theme for RustyTrace.
//!
//! One cohesive GitHub-dark-inspired palette used by the app shell and every
//! table so the whole UI looks consistent instead of "gruselig".

use eframe::egui;

// ── Surfaces ────────────────────────────────────────────────────────────────
pub const BG: egui::Color32 = egui::Color32::from_rgb(15, 17, 22); // window/panel fill
pub const SIDEBAR: egui::Color32 = egui::Color32::from_rgb(20, 24, 31);
pub const CARD: egui::Color32 = egui::Color32::from_rgb(26, 31, 39);
pub const CARD_HOVER: egui::Color32 = egui::Color32::from_rgb(34, 40, 50);
pub const BORDER: egui::Color32 = egui::Color32::from_rgb(40, 46, 58);

// ── Table rows ──────────────────────────────────────────────────────────────
pub const HEADER_BG: egui::Color32 = egui::Color32::from_rgb(31, 36, 46);
pub const HEADER_BG_SORTED: egui::Color32 = egui::Color32::from_rgb(46, 58, 82);
pub const ROW_BASE: egui::Color32 = egui::Color32::from_rgb(20, 24, 31);
pub const ROW_ZEBRA: egui::Color32 = egui::Color32::from_rgb(24, 28, 36);
pub const ROW_HOVER: egui::Color32 = egui::Color32::from_rgb(38, 45, 58);
pub const ROW_SELECTED: egui::Color32 = egui::Color32::from_rgb(36, 66, 114);
pub const GRID_LINE: egui::Color32 = egui::Color32::from_rgb(36, 42, 53);

// ── Text ────────────────────────────────────────────────────────────────────
pub const TEXT: egui::Color32 = egui::Color32::from_rgb(228, 232, 240);
pub const TEXT_MUTED: egui::Color32 = egui::Color32::from_rgb(138, 148, 166);
pub const TEXT_DIM: egui::Color32 = egui::Color32::from_rgb(96, 105, 122);

// ── Accents ─────────────────────────────────────────────────────────────────
pub const ACCENT: egui::Color32 = egui::Color32::from_rgb(76, 154, 255);
pub const GREEN: egui::Color32 = egui::Color32::from_rgb(63, 185, 96);
pub const RED: egui::Color32 = egui::Color32::from_rgb(248, 92, 90);
pub const YELLOW: egui::Color32 = egui::Color32::from_rgb(220, 160, 50);
pub const ORANGE: egui::Color32 = egui::Color32::from_rgb(219, 125, 50);
pub const CYAN: egui::Color32 = egui::Color32::from_rgb(64, 200, 215);
pub const PURPLE: egui::Color32 = egui::Color32::from_rgb(176, 132, 240);

/// Monospace font id at a given point size.
pub fn mono(size: f32) -> egui::FontId {
    egui::FontId::new(size, egui::FontFamily::Monospace)
}

/// Apply the RustyTrace dark visuals + spacing to an egui context.
pub fn apply(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG;
    visuals.faint_bg_color = CARD;
    visuals.extreme_bg_color = egui::Color32::from_rgb(8, 10, 14);
    visuals.window_fill = SIDEBAR;
    visuals.window_stroke = egui::Stroke::new(1.0, BORDER);
    visuals.widgets.noninteractive.bg_fill = CARD;
    visuals.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0, TEXT_MUTED);
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0, BORDER);
    visuals.widgets.inactive.bg_fill = CARD;
    visuals.widgets.inactive.fg_stroke = egui::Stroke::new(1.0, TEXT);
    visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, BORDER);
    visuals.widgets.hovered.bg_fill = CARD_HOVER;
    visuals.widgets.hovered.fg_stroke = egui::Stroke::new(1.0, TEXT);
    visuals.widgets.active.bg_fill = ACCENT;
    visuals.widgets.active.fg_stroke = egui::Stroke::new(1.0, egui::Color32::WHITE);
    visuals.selection.bg_fill = ACCENT;
    visuals.selection.stroke = egui::Stroke::new(1.0, egui::Color32::WHITE);
    visuals.hyperlink_color = egui::Color32::from_rgb(120, 180, 255);
    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.window_margin = egui::Margin::same(10.0);
    style.spacing.tooltip_width = 260.0;
    // Slightly rounder widgets for a modern look.
    style.visuals.window_rounding = egui::Rounding::same(8.0);
    style.visuals.menu_rounding = egui::Rounding::same(8.0);
    ctx.set_style(style);
}

/// Background color for a table row given its state.
pub fn row_bg(selected: bool, hovered: bool, zebra: bool) -> egui::Color32 {
    if selected {
        ROW_SELECTED
    } else if hovered {
        ROW_HOVER
    } else if zebra {
        ROW_ZEBRA
    } else {
        ROW_BASE
    }
}

/// Draw a small rounded "chip" (card) with an accent dot, value & label.
/// Returns the hover response so callers can attach tooltips.
pub fn chip(
    ui: &mut egui::Ui,
    label: &str,
    value: &str,
    accent: egui::Color32,
) -> egui::Response {
    let pad = 10.0;
    let label_font = egui::FontId::proportional(10.5);
    let value_font = egui::FontId::proportional(15.0);

    let galley_label = egui::WidgetText::from(label)
        .color(TEXT_MUTED)
        .into_galley(ui, Some(egui::TextWrapMode::Extend), f32::INFINITY, label_font);
    let galley_value = egui::WidgetText::from(value)
        .color(TEXT)
        .strong()
        .into_galley(ui, Some(egui::TextWrapMode::Extend), f32::INFINITY, value_font);

    let dot = 6.0;
    // Safe vertical gap: at least 4px between value baseline and label top
    let gap = 4.0;
    let inner_w = dot + 8.0 + galley_value.size().x.max(galley_label.size().x);
    let inner_h = galley_value.size().y + gap + galley_label.size().y;
    let desired = egui::vec2(inner_w + pad * 2.0, inner_h + pad);

    let (rect, response) = ui.allocate_exact_size(desired, egui::Sense::hover());
    let rounding = egui::Rounding::same(8.0);
    ui.painter().rect_filled(rect, rounding, CARD);
    ui.painter().rect_stroke(rect.shrink(0.5), rounding, egui::Stroke::new(1.0, BORDER));

    let mut x = rect.min.x + pad;
    let cy = rect.center().y;
    ui.painter()
        .circle_filled(egui::pos2(x + dot / 2.0, cy), dot / 2.0, accent);
    x += dot + 8.0;

    // Draw value first (top), then label below with safe gap
    let value_pos = egui::pos2(x, rect.min.y + pad * 0.5);
    let gv = galley_value.clone();
    ui.painter().galley(value_pos, gv, TEXT);
    let label_pos = egui::pos2(x, value_pos.y + galley_value.size().y + gap);
    ui.painter().galley(label_pos, galley_label, TEXT_MUTED);

    response
}
