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
pub const TEXT: Color32 = Color32::from_rgb(235, 240, 248);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(164, 176, 196);
pub const TEXT_DIM: Color32 = Color32::from_rgb(130, 143, 165);
pub const ACCENT: Color32 = Color32::from_rgb(92, 172, 255);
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
                border: Color32::from_rgb(44, 56, 76),
                grid: Color32::from_rgb(28, 37, 51),
                row_base: Color32::from_rgb(15, 20, 28),
                row_zebra: Color32::from_rgb(19, 25, 35),
                row_hover: Color32::from_rgb(31, 41, 57),
                row_selected: Color32::from_rgb(21, 41, 72),
                header_bg: Color32::from_rgb(23, 30, 42),
                text: Color32::from_rgb(235, 240, 248),
                text_muted: Color32::from_rgb(164, 176, 196),
                text_dim: Color32::from_rgb(130, 143, 165),
                accent: Color32::from_rgb(92, 172, 255),
                green: Color32::from_rgb(46, 229, 157),
                red: Color32::from_rgb(255, 112, 124),
                amber: Color32::from_rgb(255, 189, 74),
                orange: Color32::from_rgb(255, 144, 84),
                cyan: Color32::from_rgb(66, 217, 235),
                purple: Color32::from_rgb(184, 154, 255),
                p_core: Color32::from_rgb(92, 172, 255),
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
                border: Color32::from_rgb(30, 78, 46),
                grid: Color32::from_rgb(16, 44, 26),
                row_base: Color32::from_rgb(7, 15, 10),
                row_zebra: Color32::from_rgb(10, 21, 14),
                row_hover: Color32::from_rgb(18, 42, 26),
                row_selected: Color32::from_rgb(14, 46, 26),
                header_bg: Color32::from_rgb(12, 27, 17),
                text: Color32::from_rgb(198, 255, 216),
                text_muted: Color32::from_rgb(118, 200, 146),
                text_dim: Color32::from_rgb(86, 158, 110),
                accent: Color32::from_rgb(57, 255, 136),
                green: Color32::from_rgb(57, 255, 136),
                red: Color32::from_rgb(255, 112, 112),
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
                border: Color32::from_rgb(86, 60, 28),
                grid: Color32::from_rgb(48, 34, 15),
                row_base: Color32::from_rgb(18, 12, 6),
                row_zebra: Color32::from_rgb(24, 17, 9),
                row_hover: Color32::from_rgb(44, 31, 15),
                row_selected: Color32::from_rgb(56, 36, 12),
                header_bg: Color32::from_rgb(31, 21, 11),
                text: Color32::from_rgb(255, 226, 174),
                text_muted: Color32::from_rgb(210, 168, 104),
                text_dim: Color32::from_rgb(168, 130, 76),
                accent: Color32::from_rgb(255, 179, 64),
                green: Color32::from_rgb(174, 230, 92),
                red: Color32::from_rgb(255, 112, 98),
                amber: Color32::from_rgb(255, 198, 72),
                orange: Color32::from_rgb(255, 140, 60),
                cyan: Color32::from_rgb(255, 222, 130),
                purple: Color32::from_rgb(240, 164, 122),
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
                border: Color32::from_rgb(40, 78, 130),
                grid: Color32::from_rgb(22, 46, 82),
                row_base: Color32::from_rgb(10, 21, 39),
                row_zebra: Color32::from_rgb(13, 27, 49),
                row_hover: Color32::from_rgb(22, 45, 79),
                row_selected: Color32::from_rgb(18, 48, 90),
                header_bg: Color32::from_rgb(15, 32, 58),
                text: Color32::from_rgb(220, 239, 255),
                text_muted: Color32::from_rgb(146, 188, 228),
                text_dim: Color32::from_rgb(112, 154, 198),
                accent: Color32::from_rgb(94, 198, 255),
                green: Color32::from_rgb(64, 235, 190),
                red: Color32::from_rgb(255, 120, 138),
                amber: Color32::from_rgb(255, 202, 92),
                orange: Color32::from_rgb(255, 154, 94),
                cyan: Color32::from_rgb(94, 238, 255),
                purple: Color32::from_rgb(180, 168, 255),
                p_core: Color32::from_rgb(94, 198, 255),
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
                card_hover: Color32::from_rgb(230, 238, 249),
                extreme_bg: Color32::from_rgb(232, 237, 244),
                border: Color32::from_rgb(190, 201, 216),
                grid: Color32::from_rgb(218, 226, 237),
                row_base: Color32::from_rgb(255, 255, 255),
                row_zebra: Color32::from_rgb(246, 248, 252),
                row_hover: Color32::from_rgb(230, 239, 252),
                row_selected: Color32::from_rgb(218, 234, 255),
                header_bg: Color32::from_rgb(236, 241, 248),
                text: Color32::from_rgb(18, 24, 34),
                text_muted: Color32::from_rgb(64, 76, 94),
                text_dim: Color32::from_rgb(84, 96, 116),
                accent: Color32::from_rgb(16, 82, 178),
                green: Color32::from_rgb(8, 108, 64),
                red: Color32::from_rgb(172, 24, 40),
                amber: Color32::from_rgb(134, 80, 0),
                orange: Color32::from_rgb(154, 58, 8),
                cyan: Color32::from_rgb(7, 98, 118),
                purple: Color32::from_rgb(92, 54, 192),
                p_core: Color32::from_rgb(16, 82, 178),
                e_core: Color32::from_rgb(8, 108, 64),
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

/// Exact sRGB WCAG 2.1 relative luminance in `[0.0, 1.0]`.
pub fn relative_luminance(c: Color32) -> f32 {
    fn chan(v: u8) -> f32 {
        let s = v as f32 / 255.0;
        if s <= 0.04045 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    }
    0.2126 * chan(c.r()) + 0.7152 * chan(c.g()) + 0.0722 * chan(c.b())
}

/// Exact sRGB alpha-over compositing of `fg` over opaque `bg`.
pub fn blend_over(fg: Color32, bg: Color32) -> Color32 {
    let a = fg.a() as f32 / 255.0;
    if a >= 0.999 {
        return Color32::from_rgb(fg.r(), fg.g(), fg.b());
    }
    let inv = 1.0 - a;
    let r = (fg.r() as f32 * a + bg.r() as f32 * inv).round().clamp(0.0, 255.0) as u8;
    let g = (fg.g() as f32 * a + bg.g() as f32 * inv).round().clamp(0.0, 255.0) as u8;
    let b = (fg.b() as f32 * a + bg.b() as f32 * inv).round().clamp(0.0, 255.0) as u8;
    Color32::from_rgb(r, g, b)
}

/// WCAG 2.1 contrast ratio in `[1.0, 21.0]`. Translucent `fg` is composited over `bg`.
pub fn contrast_ratio(fg: Color32, bg: Color32) -> f32 {
    let f = blend_over(fg, bg);
    let lf = relative_luminance(f);
    let lb = relative_luminance(bg);
    let (hi, lo) = if lf >= lb { (lf, lb) } else { (lb, lf) };
    (hi + 0.05) / (lo + 0.05)
}

/// Returns crisp white or dark ink — whichever achieves higher WCAG contrast on `bg`.
/// Because `contrast(white, x) * contrast(near_black, x) > 20.3`, the returned ink
/// is mathematically guaranteed to reach `>= 4.5:1` on every opaque RGB background.
pub fn best_text_on(bg: Color32) -> Color32 {
    let dark = Color32::from_rgb(4, 6, 10);
    if contrast_ratio(Color32::WHITE, bg) >= contrast_ratio(dark, bg) {
        Color32::WHITE
    } else {
        dark
    }
}

/// Hue-preserving WCAG contrast guarantee: leaves `fg` untouched if it already reaches
/// `min_ratio` against `bg`; otherwise darkens (on light surfaces) or brightens (on dark
/// surfaces) via binary search until `contrast_ratio >= min_ratio`. Preserves `fg`'s alpha.
pub fn ensure_contrast(fg: Color32, bg: Color32, min_ratio: f32) -> Color32 {
    let alpha = fg.a();
    let opaque = Color32::from_rgb(fg.r(), fg.g(), fg.b());
    if contrast_ratio(opaque, bg) >= min_ratio {
        return fg;
    }

    let bg_light = relative_luminance(bg) > 0.32;
    let max_c = opaque.r().max(opaque.g()).max(opaque.b());
    let min_c = opaque.r().min(opaque.g()).min(opaque.b());
    let is_neutral = max_c.saturating_sub(min_c) < 14;

    let mix = |t: f32| -> Color32 {
        if bg_light {
            // Neutral near-whites shift cleanly to dark slate; saturated colors scale down to preserve vivid hue.
            let (tr, tg, tb) = if is_neutral {
                (22.0_f32, 30.0_f32, 42.0_f32)
            } else {
                (0.0_f32, 0.0_f32, 0.0_f32)
            };
            let r = (opaque.r() as f32 * (1.0 - t) + tr * t).floor().clamp(0.0, 255.0) as u8;
            let g = (opaque.g() as f32 * (1.0 - t) + tg * t).floor().clamp(0.0, 255.0) as u8;
            let b = (opaque.b() as f32 * (1.0 - t) + tb * t).floor().clamp(0.0, 255.0) as u8;
            Color32::from_rgb(r, g, b)
        } else {
            let (tr, tg, tb) = (242.0_f32, 246.0_f32, 252.0_f32);
            let r = (opaque.r() as f32 + (tr - opaque.r() as f32) * t)
                .ceil()
                .clamp(0.0, 255.0) as u8;
            let g = (opaque.g() as f32 + (tg - opaque.g() as f32) * t)
                .ceil()
                .clamp(0.0, 255.0) as u8;
            let b = (opaque.b() as f32 + (tb - opaque.b() as f32) * t)
                .ceil()
                .clamp(0.0, 255.0) as u8;
            Color32::from_rgb(r, g, b)
        }
    };

    let mut lo = 0.0_f32;
    let mut hi = 1.0_f32;
    for _ in 0..14 {
        let mid = 0.5 * (lo + hi);
        if contrast_ratio(mix(mid), bg) >= min_ratio {
            hi = mid;
        } else {
            lo = mid;
        }
    }
    let mut out = mix(hi);
    if contrast_ratio(out, bg) < min_ratio {
        out = best_text_on(bg);
    }
    if alpha == 255 {
        out
    } else {
        with_alpha(out, alpha)
    }
}

pub fn mono(size: f32) -> egui::FontId {
    egui::FontId::new(size, egui::FontFamily::Monospace)
}

pub fn prop(size: f32) -> egui::FontId {
    egui::FontId::new(size, egui::FontFamily::Proportional)
}

/// Construct full `egui::Visuals` with guaranteed WCAG contrast across buttons,
/// active/pressed controls, open ComboBox/menu popups, hover tooltips, selection states,
/// and modal windows.
pub fn build_visuals(p: &ThemePalette) -> egui::Visuals {
    let mut visuals = if p.is_light {
        egui::Visuals::light()
    } else {
        egui::Visuals::dark()
    };
    visuals.panel_fill = p.bg;
    visuals.faint_bg_color = p.card_alt;
    visuals.extreme_bg_color = p.extreme_bg;
    // Crisp opaque popup/dropdown/tooltip/modal surface with strong elevation border
    visuals.window_fill = if p.is_light { p.card } else { p.sidebar };
    visuals.window_stroke = Stroke::new(1.0_f32, p.border);
    visuals.override_text_color = Some(p.text);

    // Noninteractive visuals (`weak_bg_fill` drives egui's `weak_text_color` for hint text
    // and disabled fade-out — in light mode use a slightly deeper cool-gray anchor so
    // TextEdit placeholders remain clearly legible against `extreme_bg`).
    visuals.widgets.noninteractive.bg_fill = p.card;
    visuals.widgets.noninteractive.weak_bg_fill = if p.is_light {
        Color32::from_rgb(138, 150, 168)
    } else {
        p.card_alt
    };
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

    // Note: `Visuals::strong_text_color()` returns `widgets.active.fg_stroke.color`, so keep
    // `fg_stroke` set to `p.text` and use tinted high-contrast `p.row_selected` for `bg_fill`.
    visuals.widgets.active.bg_fill = p.row_selected;
    visuals.widgets.active.weak_bg_fill = p.row_selected;
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, p.text);
    visuals.widgets.active.bg_stroke = Stroke::new(1.5_f32, p.accent);
    visuals.widgets.active.rounding = Rounding::same(6.0);

    // Explicit `open` state for open ComboBoxes, `menu_button`s, and active window headers.
    visuals.widgets.open.bg_fill = p.card_alt;
    visuals.widgets.open.weak_bg_fill = p.card_hover;
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, p.text);
    visuals.widgets.open.bg_stroke = Stroke::new(1.2_f32, p.accent);
    visuals.widgets.open.rounding = Rounding::same(6.0);

    visuals.selection.bg_fill = p.row_selected;
    visuals.selection.stroke = Stroke::new(1.0_f32, p.text);
    visuals.hyperlink_color = p.accent;
    visuals.window_rounding = Rounding::same(10.0);
    visuals.menu_rounding = Rounding::same(7.0);
    visuals.popup_shadow = egui::epaint::Shadow {
        offset: egui::vec2(0.0, 4.0),
        blur: 14.0,
        spread: 0.0,
        color: Color32::from_black_alpha(if p.is_light { 36 } else { 128 }),
    };
    visuals
}

pub fn apply_palette(ctx: &egui::Context, p: &ThemePalette) {
    ctx.set_visuals(build_visuals(p));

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_themes_meet_wcag_aa_on_all_primary_surfaces() {
        let all = [
            ThemeKind::ObsidianDark,
            ThemeKind::PhosphorGreen,
            ThemeKind::AmberCrt,
            ThemeKind::BlueprintBlue,
            ThemeKind::DaylightLight,
        ];
        for kind in all {
            let p = ThemePalette::from_kind(kind);
            let surfaces = [
                ("bg", p.bg),
                ("sidebar", p.sidebar),
                ("card", p.card),
                ("card_alt", p.card_alt),
                ("chart_bg", p.chart_bg),
                ("header_bg", p.header_bg),
            ];
            let tokens = [
                ("text", p.text),
                ("text_muted", p.text_muted),
                ("text_dim", p.text_dim),
                ("accent", p.accent),
                ("green", p.green),
                ("cyan", p.cyan),
                ("amber", p.amber),
                ("orange", p.orange),
                ("red", p.red),
                ("purple", p.purple),
                ("p_core", p.p_core),
                ("e_core", p.e_core),
            ];
            for (sname, bg) in surfaces {
                for (tname, fg) in tokens {
                    let cr = contrast_ratio(fg, bg);
                    assert!(
                        cr >= 4.5,
                        "{kind:?}: token `{tname}` ({fg:?}) on `{sname}` ({bg:?}) has WCAG ratio {cr:.2} < 4.5"
                    );
                }
            }
            // On selected rows, primary & semantic text must stay >= 4.5:1
            for (tname, fg) in [
                ("text", p.text),
                ("text_muted", p.text_muted),
                ("accent", p.accent),
                ("green", p.green),
                ("cyan", p.cyan),
                ("amber", p.amber),
                ("orange", p.orange),
                ("red", p.red),
                ("purple", p.purple),
            ] {
                let cr = contrast_ratio(fg, p.row_selected);
                assert!(
                    cr >= 4.5,
                    "{kind:?}: token `{tname}` ({fg:?}) on `row_selected` ({:?}) has WCAG ratio {cr:.2} < 4.5",
                    p.row_selected
                );
            }
            // Visuals: active, open, hovered, inactive, selection, popup tooltips
            let vis = build_visuals(&p);
            assert!(contrast_ratio(vis.widgets.inactive.fg_stroke.color, vis.widgets.inactive.weak_bg_fill) >= 4.5);
            assert!(contrast_ratio(vis.widgets.hovered.fg_stroke.color, vis.widgets.hovered.bg_fill) >= 4.5);
            assert!(contrast_ratio(vis.widgets.active.fg_stroke.color, vis.widgets.active.bg_fill) >= 4.5);
            assert!(contrast_ratio(vis.widgets.open.fg_stroke.color, vis.widgets.open.weak_bg_fill) >= 4.5);
            assert!(contrast_ratio(vis.selection.stroke.color, vis.selection.bg_fill) >= 4.5);
            assert!(contrast_ratio(p.text, vis.window_fill) >= 12.0);
            // Hint text legibility on extreme_bg (TextEdit)
            let hint = vis.weak_text_color();
            let hcr = contrast_ratio(hint, vis.extreme_bg_color);
            assert!(
                hcr >= 4.5,
                "{kind:?}: hint text ({hint:?}) on extreme_bg ({:?}) has WCAG ratio {hcr:.2} < 4.5",
                vis.extreme_bg_color
            );
        }
    }

    #[test]
    fn ensure_contrast_fixes_invisible_and_bright_colors() {
        let white = Color32::WHITE;
        let dark_card = Color32::from_rgb(18, 18, 24);
        for c in [
            Color32::WHITE,
            Color32::from_rgb(255, 204, 0),
            Color32::from_rgb(255, 170, 0),
            Color32::from_rgb(0, 255, 136),
            Color32::from_rgb(0, 212, 255),
            Color32::from_rgb(255, 0, 127),
        ] {
            let fixed = ensure_contrast(c, white, 4.6);
            assert!(
                contrast_ratio(fixed, white) >= 4.6,
                "light fix for {c:?} -> {fixed:?} ratio {:.2}",
                contrast_ratio(fixed, white)
            );
        }
        for c in [
            Color32::BLACK,
            Color32::from_rgb(32, 32, 40),
            Color32::from_rgb(0, 85, 255),
            Color32::from_rgb(136, 0, 204),
            Color32::from_rgb(170, 51, 0),
        ] {
            let fixed = ensure_contrast(c, dark_card, 4.6);
            assert!(
                contrast_ratio(fixed, dark_card) >= 4.6,
                "dark fix for {c:?} -> {fixed:?} ratio {:.2}",
                contrast_ratio(fixed, dark_card)
            );
        }
        // Already-contrasting color stays verbatim
        let crisp = Color32::from_rgb(16, 82, 178);
        assert_eq!(ensure_contrast(crisp, white, 4.5), crisp);
    }
}
