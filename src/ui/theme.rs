//! Precision-instrumentation theme system with 5 TMOG-inspired presets.
//! Uses clean sRGB colors calibrated for crisp legibility on OpenGL/glow framebuffers.
use crate::types::ThemeKind;
use eframe::egui::{self, Color32, Rounding, Stroke};

// Legacy color constants kept so existing helper references stay clean.
pub const BG: Color32 = Color32::from_rgb(11, 14, 20);
pub const SIDEBAR: Color32 = Color32::from_rgb(16, 21, 29);
pub const CARD: Color32 = Color32::from_rgb(21, 27, 38);
pub const CARD_HOVER: Color32 = Color32::from_rgb(29, 37, 51);
pub const BORDER: Color32 = Color32::from_rgb(38, 48, 66);
pub const HEADER_BG: Color32 = Color32::from_rgb(25, 32, 44);
pub const HEADER_BG_SORTED: Color32 = Color32::from_rgb(38, 54, 82);
pub const ROW_BASE: Color32 = Color32::from_rgb(16, 21, 29);
pub const ROW_ZEBRA: Color32 = Color32::from_rgb(20, 26, 36);
pub const ROW_HOVER: Color32 = Color32::from_rgb(32, 42, 58);
pub const ROW_SELECTED: Color32 = Color32::from_rgb(31, 61, 107);
pub const GRID_LINE: Color32 = Color32::from_rgb(31, 40, 54);
pub const TEXT: Color32 = Color32::from_rgb(232, 237, 245);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(142, 154, 174);
pub const TEXT_DIM: Color32 = Color32::from_rgb(95, 107, 128);
pub const ACCENT: Color32 = Color32::from_rgb(77, 163, 255);
pub const GREEN: Color32 = Color32::from_rgb(46, 229, 157);
pub const RED: Color32 = Color32::from_rgb(255, 90, 103);
pub const YELLOW: Color32 = Color32::from_rgb(255, 184, 77);
pub const ORANGE: Color32 = Color32::from_rgb(255, 138, 76);
pub const CYAN: Color32 = Color32::from_rgb(69, 217, 232);
pub const PURPLE: Color32 = Color32::from_rgb(169, 139, 255);

/// Active theme palette resolved from `ThemeKind`.
#[derive(Debug, Clone, Copy)]
pub struct ThemePalette {
    pub kind: ThemeKind,
    pub is_light: bool,
    pub bg: Color32,
    pub sidebar: Color32,
    pub card: Color32,
    pub card_alt: Color32,
    pub card_hover: Color32,
    pub extreme_bg: Color32,
    pub border: Color32,
    pub grid: Color32,
    pub row_base: Color32,
    pub row_zebra: Color32,
    pub row_hover: Color32,
    pub row_selected: Color32,
    pub header_bg: Color32,
    pub text: Color32,
    pub text_muted: Color32,
    pub text_dim: Color32,
    pub accent: Color32,
    pub green: Color32,
    pub red: Color32,
    pub amber: Color32,
    pub orange: Color32,
    pub cyan: Color32,
    pub purple: Color32,
    pub p_core: Color32,
    pub e_core: Color32,
    pub chart_bg: Color32,
    pub crt_glow: bool,
}

impl ThemePalette {
    pub fn from_kind(kind: ThemeKind) -> Self {
        match kind {
            ThemeKind::ObsidianDark => Self {
                kind,
                is_light: false,
                bg: Color32::from_rgb(10, 13, 19),
                sidebar: Color32::from_rgb(15, 19, 27),
                card: Color32::from_rgb(20, 26, 36),
                card_alt: Color32::from_rgb(24, 31, 43),
                card_hover: Color32::from_rgb(30, 39, 54),
                extreme_bg: Color32::from_rgb(7, 9, 14),
                border: Color32::from_rgb(38, 48, 66),
                grid: Color32::from_rgb(28, 37, 51),
                row_base: Color32::from_rgb(15, 20, 28),
                row_zebra: Color32::from_rgb(19, 25, 35),
                row_hover: Color32::from_rgb(31, 41, 57),
                row_selected: Color32::from_rgb(31, 61, 107),
                header_bg: Color32::from_rgb(23, 30, 42),
                text: Color32::from_rgb(233, 238, 247),
                text_muted: Color32::from_rgb(144, 157, 178),
                text_dim: Color32::from_rgb(95, 108, 130),
                accent: Color32::from_rgb(77, 163, 255),
                green: Color32::from_rgb(46, 229, 157),
                red: Color32::from_rgb(255, 90, 103),
                amber: Color32::from_rgb(255, 189, 74),
                orange: Color32::from_rgb(255, 138, 76),
                cyan: Color32::from_rgb(66, 217, 235),
                purple: Color32::from_rgb(174, 140, 255),
                p_core: Color32::from_rgb(77, 163, 255),
                e_core: Color32::from_rgb(46, 229, 157),
                chart_bg: Color32::from_rgb(12, 16, 23),
                crt_glow: false,
            },
            ThemeKind::PhosphorGreen => Self {
                kind,
                is_light: false,
                bg: Color32::from_rgb(5, 11, 7),
                sidebar: Color32::from_rgb(8, 17, 11),
                card: Color32::from_rgb(10, 22, 14),
                card_alt: Color32::from_rgb(13, 28, 18),
                card_hover: Color32::from_rgb(18, 38, 24),
                extreme_bg: Color32::from_rgb(3, 7, 4),
                border: Color32::from_rgb(26, 68, 40),
                grid: Color32::from_rgb(16, 44, 26),
                row_base: Color32::from_rgb(7, 15, 10),
                row_zebra: Color32::from_rgb(10, 21, 14),
                row_hover: Color32::from_rgb(18, 42, 26),
                row_selected: Color32::from_rgb(21, 66, 38),
                header_bg: Color32::from_rgb(12, 27, 17),
                text: Color32::from_rgb(194, 255, 212),
                text_muted: Color32::from_rgb(104, 186, 132),
                text_dim: Color32::from_rgb(62, 120, 82),
                accent: Color32::from_rgb(57, 255, 136),
                green: Color32::from_rgb(57, 255, 136),
                red: Color32::from_rgb(255, 96, 96),
                amber: Color32::from_rgb(245, 215, 76),
                orange: Color32::from_rgb(255, 162, 66),
                cyan: Color32::from_rgb(110, 255, 215),
                purple: Color32::from_rgb(162, 255, 112),
                p_core: Color32::from_rgb(57, 255, 136),
                e_core: Color32::from_rgb(110, 255, 215),
                chart_bg: Color32::from_rgb(4, 10, 6),
                crt_glow: true,
            },
            ThemeKind::AmberCrt => Self {
                kind,
                is_light: false,
                bg: Color32::from_rgb(13, 9, 5),
                sidebar: Color32::from_rgb(20, 14, 7),
                card: Color32::from_rgb(26, 18, 9),
                card_alt: Color32::from_rgb(33, 23, 12),
                card_hover: Color32::from_rgb(44, 31, 16),
                extreme_bg: Color32::from_rgb(8, 5, 2),
                border: Color32::from_rgb(76, 53, 24),
                grid: Color32::from_rgb(48, 34, 15),
                row_base: Color32::from_rgb(18, 12, 6),
                row_zebra: Color32::from_rgb(24, 17, 9),
                row_hover: Color32::from_rgb(44, 31, 15),
                row_selected: Color32::from_rgb(78, 51, 18),
                header_bg: Color32::from_rgb(31, 21, 11),
                text: Color32::from_rgb(255, 224, 168),
                text_muted: Color32::from_rgb(196, 152, 88),
                text_dim: Color32::from_rgb(130, 96, 52),
                accent: Color32::from_rgb(255, 179, 64),
                green: Color32::from_rgb(174, 230, 92),
                red: Color32::from_rgb(255, 92, 77),
                amber: Color32::from_rgb(255, 198, 72),
                orange: Color32::from_rgb(255, 134, 52),
                cyan: Color32::from_rgb(255, 222, 130),
                purple: Color32::from_rgb(240, 158, 116),
                p_core: Color32::from_rgb(255, 179, 64),
                e_core: Color32::from_rgb(255, 222, 130),
                chart_bg: Color32::from_rgb(10, 7, 3),
                crt_glow: true,
            },
            ThemeKind::BlueprintBlue => Self {
                kind,
                is_light: false,
                bg: Color32::from_rgb(6, 14, 26),
                sidebar: Color32::from_rgb(9, 20, 38),
                card: Color32::from_rgb(13, 27, 50),
                card_alt: Color32::from_rgb(17, 34, 62),
                card_hover: Color32::from_rgb(22, 44, 78),
                extreme_bg: Color32::from_rgb(4, 9, 18),
                border: Color32::from_rgb(34, 68, 116),
                grid: Color32::from_rgb(22, 46, 82),
                row_base: Color32::from_rgb(10, 21, 39),
                row_zebra: Color32::from_rgb(13, 27, 49),
                row_hover: Color32::from_rgb(22, 45, 79),
                row_selected: Color32::from_rgb(26, 74, 136),
                header_bg: Color32::from_rgb(15, 32, 58),
                text: Color32::from_rgb(218, 238, 255),
                text_muted: Color32::from_rgb(122, 168, 214),
                text_dim: Color32::from_rgb(76, 114, 158),
                accent: Color32::from_rgb(86, 194, 255),
                green: Color32::from_rgb(64, 235, 190),
                red: Color32::from_rgb(255, 102, 122),
                amber: Color32::from_rgb(255, 202, 92),
                orange: Color32::from_rgb(255, 148, 86),
                cyan: Color32::from_rgb(94, 238, 255),
                purple: Color32::from_rgb(168, 156, 255),
                p_core: Color32::from_rgb(86, 194, 255),
                e_core: Color32::from_rgb(64, 235, 190),
                chart_bg: Color32::from_rgb(5, 12, 23),
                crt_glow: true,
            },
            ThemeKind::DaylightLight => Self {
                kind,
                is_light: true,
                bg: Color32::from_rgb(241, 244, 249),
                sidebar: Color32::from_rgb(233, 238, 245),
                card: Color32::from_rgb(255, 255, 255),
                card_alt: Color32::from_rgb(247, 249, 252),
                card_hover: Color32::from_rgb(234, 240, 248),
                extreme_bg: Color32::from_rgb(226, 232, 240),
                border: Color32::from_rgb(206, 215, 228),
                grid: Color32::from_rgb(222, 229, 239),
                row_base: Color32::from_rgb(255, 255, 255),
                row_zebra: Color32::from_rgb(246, 248, 252),
                row_hover: Color32::from_rgb(232, 240, 252),
                row_selected: Color32::from_rgb(206, 226, 255),
                header_bg: Color32::from_rgb(238, 242, 248),
                text: Color32::from_rgb(20, 27, 38),
                text_muted: Color32::from_rgb(86, 99, 120),
                text_dim: Color32::from_rgb(130, 142, 162),
                accent: Color32::from_rgb(25, 108, 218),
                green: Color32::from_rgb(16, 148, 92),
                red: Color32::from_rgb(208, 42, 58),
                amber: Color32::from_rgb(186, 118, 12),
                orange: Color32::from_rgb(204, 88, 24),
                cyan: Color32::from_rgb(14, 134, 158),
                purple: Color32::from_rgb(112, 72, 214),
                p_core: Color32::from_rgb(25, 108, 218),
                e_core: Color32::from_rgb(16, 148, 92),
                chart_bg: Color32::from_rgb(248, 250, 253),
                crt_glow: false,
            },
        }
    }

    pub fn series_color(&self, idx: usize) -> Color32 {
        match idx % 6 {
            0 => self.accent,
            1 => self.green,
            2 => self.cyan,
            3 => self.purple,
            4 => self.amber,
            _ => self.orange,
        }
    }

    pub fn card_frame(&self) -> egui::Frame {
        egui::Frame::none()
            .fill(self.card)
            .stroke(Stroke::new(1.0_f32, self.border))
            .rounding(Rounding::same(8.0))
            .inner_margin(egui::Margin::same(12.0))
    }

    pub fn card_frame_compact(&self) -> egui::Frame {
        egui::Frame::none()
            .fill(self.card)
            .stroke(Stroke::new(1.0_f32, self.border))
            .rounding(Rounding::same(7.0))
            .inner_margin(egui::Margin::symmetric(10.0, 8.0))
    }

    pub fn heat_color(&self, pct: f32) -> Color32 {
        if pct >= 85.0 {
            self.red
        } else if pct >= 60.0 {
            self.amber
        } else if pct >= 30.0 {
            self.accent
        } else {
            self.green
        }
    }

    pub fn row_bg(&self, selected: bool, hovered: bool, zebra: bool) -> Color32 {
        if selected {
            self.row_selected
        } else if hovered {
            self.row_hover
        } else if zebra {
            self.row_zebra
        } else {
            self.row_base
        }
    }
}

pub fn with_alpha(c: Color32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

pub fn mono(size: f32) -> egui::FontId {
    egui::FontId::new(size, egui::FontFamily::Monospace)
}

pub fn prop(size: f32) -> egui::FontId {
    egui::FontId::new(size, egui::FontFamily::Proportional)
}

pub fn apply_palette(ctx: &egui::Context, p: &ThemePalette) {
    let mut visuals = if p.is_light {
        egui::Visuals::light()
    } else {
        egui::Visuals::dark()
    };
    visuals.panel_fill = p.bg;
    visuals.faint_bg_color = p.card_alt;
    visuals.extreme_bg_color = p.extreme_bg;
    visuals.window_fill = p.sidebar;
    visuals.window_stroke = Stroke::new(1.0_f32, p.border);
    visuals.override_text_color = Some(p.text);

    visuals.widgets.noninteractive.bg_fill = p.card;
    visuals.widgets.noninteractive.weak_bg_fill = p.card_alt;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text_muted);
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.noninteractive.rounding = Rounding::same(6.0);

    visuals.widgets.inactive.bg_fill = p.card_alt;
    visuals.widgets.inactive.weak_bg_fill = p.card;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.text);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.inactive.rounding = Rounding::same(6.0);

    visuals.widgets.hovered.bg_fill = p.card_hover;
    visuals.widgets.hovered.weak_bg_fill = p.card_hover;
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, p.text);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.accent);
    visuals.widgets.hovered.rounding = Rounding::same(6.0);

    visuals.widgets.active.bg_fill = with_alpha(p.accent, if p.is_light { 220 } else { 190 });
    visuals.widgets.active.fg_stroke = Stroke::new(
        1.0_f32,
        if p.is_light { Color32::from_rgb(16, 22, 32) } else { p.text },
    );
    visuals.widgets.active.rounding = Rounding::same(6.0);

    visuals.selection.bg_fill = with_alpha(p.accent, if p.is_light { 70 } else { 95 });
    visuals.selection.stroke = Stroke::new(1.0_f32, p.accent);
    visuals.hyperlink_color = p.accent;
    visuals.window_rounding = Rounding::same(10.0);
    visuals.menu_rounding = Rounding::same(7.0);
    visuals.popup_shadow = egui::epaint::Shadow {
        offset: egui::vec2(0.0, 4.0),
        blur: 14.0,
        spread: 0.0,
        color: Color32::from_black_alpha(if p.is_light { 28 } else { 110 }),
    };

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(9.0, 4.5);
    style.spacing.window_margin = egui::Margin::same(12.0);
    style.spacing.scroll.bar_width = 7.0;
    style.spacing.scroll.floating = false;
    style.spacing.tooltip_width = 300.0;
    ctx.set_style(style);
}

pub fn apply(ctx: &egui::Context) {
    apply_palette(ctx, &ThemePalette::from_kind(ThemeKind::ObsidianDark));
}

pub fn row_bg(selected: bool, hovered: bool, zebra: bool) -> Color32 {
    ThemePalette::from_kind(ThemeKind::ObsidianDark).row_bg(selected, hovered, zebra)
}
