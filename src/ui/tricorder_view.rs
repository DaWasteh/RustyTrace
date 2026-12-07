//! Integrated System Tricorder interactive dashboard tab.
//!
//! Renders at 30 FPS from `TricorderEngine` with:
//! - Customisable free-form row grid (drag-and-drop left/right insert, `+` row append,
//!   `── new row ──` inter-row drop zones, `↵` row-break toggles, `×` hide, `+ Add Tile`,
//!   `< / >` minimum row height ±30px, factory Reset)
//! - Right-click per-tile custom colour picker in edit mode (HSV spectrum, RGB, HEX, swatches,
//!   standard-colour reset) with Lightmode colour protection for user-chosen colours
//! - All System Tricorder tile types: CPU Gesamt, DDR4/DDR5 RAM, CPU Leistungsaufnahme,
//!   per-GPU Total / 3D+Compute / Copy0+Copy1 / Video Codec / VRAM / Leistungsaufnahme,
//!   hardware-only iGPU, and per-drive Read/Write MB/s (auto-scaling to GB/s)
//! - Collapsible Global System & Graphics + CPU Thread Topology sections (Intel Hybrid P+E,
//!   HT/SMT paired columns, single-thread uniform grid)
//! - Darkmode / Lightmode / App-Theme live switcher, responsive digital clock & date,
//!   Focus (full-Tricorder) toggle, Options modal (System Tray, Autostart, `~/.tricorder_layout.json`
//!   import/export), and non-blocking in-app Update modal.

#[cfg(windows)]
use crate::tricorder::autostart::is_path_in_protected_windows_dir;
use crate::tricorder::autostart::{
    autostart_platform_label, detect_os_autostart_kind, set_os_autostart_full, AutostartKind,
    MAX_AUTOSTART_DELAY_SECS,
};
use crate::tricorder::config::{
    clock_display_mode, fmt_mbps, fmt_ranges, format_hex_color, normalize_color_hex,
    parse_hex_color, short_gpu_name, themed_hex, AutostartMode, ClockDisplayMode, TricorderConfig,
    TricorderThemeMode, DEFAULT_MAX_ROW_H, DEFAULT_MIN_ROW_H, DRIVE_R_COLOR, DRIVE_W_COLOR,
    GPU_PALETTES, MIN_ROW_H_CEIL, MIN_ROW_H_FLOOR,
};
use crate::tricorder::layout::{
    drop_tile_to_row, has_rowbreak_before, hide_tile, merge_layout_tiles, move_tile,
    move_tile_to_new_row, preserve_dormant_layout, reset_to_default, show_tile, tile_rows,
    toggle_rowbreak,
};
use crate::tricorder::telemetry::{
    format_cpu_hint, TricorderEngine, TricorderHardware, TricorderSample,
};
use crate::tricorder::tray::is_system_tray_available;
use crate::telemetry::history::{
    format_age_short, format_span_label, log_age_to_u, LogTimeSeries,
};
use crate::tricorder::ROW_BREAK;
use crate::types::{current_timestamp_ms, GraphStyle, TimeAxisMode, TricorderTimeWindow};
use crate::ui::app::NavView;
use crate::ui::charts::{
    graph_style_picker, paint_hover_crosshair, paint_log_plot_grid, paint_plot_grid,
    paint_projected_series_styled, paint_series_styled, SeriesOpts,
};
use crate::ui::theme::{best_text_on, blend_over, ensure_contrast, mono, prop, with_alpha, ThemePalette};
use chrono::Local;
use eframe::egui::{
    self, Align2, Color32, CursorIcon, Id, LayerId, Order, Pos2, Rect, Rounding, Sense, Shape,
    Stroke, Vec2,
};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

const HISTORY_LEN_3S: usize = 90; // 30 FPS -> 3.0 s
/// Minimum horizontal span (seconds) shown in Tricorder logarithmic mode during warm-up.
const TRICORDER_LOG_MIN_SPAN_SECS: f32 = 15.0;
/// Knee constant (seconds) separating the spacious live 0..6s detail zone from compressed history.
const TRICORDER_LOG_KNEE_SECS: f32 = 6.0;

/// Events returned to `RustyTraceApp` after each frame of the Tricorder tab.
#[derive(Default)]
pub struct TricorderFrameEvents {
    pub tray_config_changed: bool,
    pub toast: Option<(bool, String)>,
    pub titlebar_dark_override: Option<bool>,
    pub navigate_to: Option<NavView>,
}

/// Authentic 3s 30 FPS ring buffer + timestamp-aware multi-tier peak-preserving `LogTimeSeries`.
/// Stores both normalized (`0..100`) display height and exact raw physical value (`%`, `W`, `MB/s`)
/// so off-tab 2Hz idle polling never corrupts time windows and decaying peaks never distort hover values.
struct SparkHistory {
    buf_3s: VecDeque<f32>,
    raw_3s: VecDeque<f32>,
    ts_3s: VecDeque<u64>,
    log_raw: LogTimeSeries,
}

impl SparkHistory {
    fn new(_len: usize) -> Self {
        let mut buf_3s = VecDeque::with_capacity(HISTORY_LEN_3S);
        buf_3s.resize(HISTORY_LEN_3S, 0.0);
        let mut raw_3s = VecDeque::with_capacity(HISTORY_LEN_3S);
        raw_3s.resize(HISTORY_LEN_3S, 0.0);
        let mut ts_3s = VecDeque::with_capacity(HISTORY_LEN_3S);
        ts_3s.resize(HISTORY_LEN_3S, 0);
        Self {
            buf_3s,
            raw_3s,
            ts_3s,
            log_raw: LogTimeSeries::tricorder_30hz(),
        }
    }

    fn push_at(&mut self, value_pct: f32, now_ms: u64) {
        let v = if value_pct.is_finite() {
            value_pct.clamp(0.0, 100.0)
        } else {
            0.0
        };
        self.push_with_raw(v, v, now_ms);
    }

    fn push_with_raw(&mut self, norm_pct: f32, raw_val: f32, now_ms: u64) {
        let np = if norm_pct.is_finite() {
            norm_pct.clamp(0.0, 100.0)
        } else {
            0.0
        };
        let rv = if raw_val.is_finite() && raw_val >= 0.0 {
            raw_val
        } else {
            0.0
        };
        if self.buf_3s.len() >= HISTORY_LEN_3S {
            self.buf_3s.pop_front();
            self.raw_3s.pop_front();
            self.ts_3s.pop_front();
        }
        self.buf_3s.push_back(np);
        self.raw_3s.push_back(rv);
        self.ts_3s.push_back(now_ms);
        self.log_raw.push(now_ms, rv);
    }

    fn latest(&self) -> f32 {
        self.buf_3s.back().copied().unwrap_or(0.0)
    }

    fn slice_3s(&self) -> Vec<f32> {
        self.buf_3s.iter().copied().collect()
    }
}

/// Unit formatting for interactive hover crosshair tooltips on Tricorder sparklines.
#[derive(Clone, Copy)]
enum SparkHoverUnit {
    Percent,
    Watts(f32),
    Gb(f32),
    Mbps(f32),
}

/// Discriminated tile kind storing its own sparkline histories and auto-scaling peaks.
enum TileKind {
    Metric {
        title: String,
        default_hex: String,
        hist: SparkHistory,
        display_text: String,
        detail: String,
        total_gb: Option<f32>,
    },
    Power {
        title: String,
        default_hex: String,
        baseline_watts: f32,
        peak_watts: f32,
        last_watts: Option<f32>,
        hist: SparkHistory,
    },
    Gpu3dCompute {
        gpu_name: String,
        palette: [&'static str; 4],
        hist_3d: SparkHistory,
        hist_cmp: SparkHistory,
        source_note: String,
    },
    GpuCopy {
        gpu_name: String,
        palette: [&'static str; 4],
        hist_c0: SparkHistory,
        hist_c1: SparkHistory,
    },
    GpuCodec {
        gpu_name: String,
        palette: [&'static str; 4],
        hist_codec: SparkHistory,
    },
    Drive {
        label: String,
        peak_mbps: f32,
        last_read: f32,
        last_write: f32,
        hist_r: SparkHistory,
        hist_w: SparkHistory,
    },
}

struct TileEntry {
    display_name: String,
    kind: TileKind,
}

impl TileEntry {
    fn default_color_hex(&self) -> &str {
        match &self.kind {
            TileKind::Metric { default_hex, .. } => default_hex,
            TileKind::Power { default_hex, .. } => default_hex,
            TileKind::Gpu3dCompute { palette, .. } => palette[0],
            TileKind::GpuCopy { palette, .. } => palette[1],
            TileKind::GpuCodec { palette, .. } => palette[3],
            TileKind::Drive { .. } => DRIVE_R_COLOR,
        }
    }
}

/// Active drop action evaluated while dragging a tile in Edit Mode.
#[derive(Clone, Debug, PartialEq, Eq)]
enum DropTarget {
    BeforeTile(String),
    AfterTile(String),
    EndOfRow(usize),
    NewRowAfter(isize), // -1 = before first row
}

/// Active color picker modal state.
struct ColorPickerModal {
    tile_id: String,
    tile_name: String,
    color: Color32,
    hex_input: String,
    r: u8,
    g: u8,
    b: u8,
    hex_error: bool,
}

impl ColorPickerModal {
    fn open(tile_id: String, tile_name: String, initial_hex: &str) -> Self {
        let c = parse_hex_color(initial_hex);
        Self {
            tile_id,
            tile_name,
            color: c,
            hex_input: format_hex_color(c),
            r: c.r(),
            g: c.g(),
            b: c.b(),
            hex_error: false,
        }
    }

    fn sync_from_color(&mut self, c: Color32) {
        self.color = Color32::from_rgb(c.r(), c.g(), c.b());
        self.r = c.r();
        self.g = c.g();
        self.b = c.b();
        self.hex_input = format_hex_color(self.color);
        self.hex_error = false;
    }
}

/// Options dialog draft values (`Optionen`).
struct OptionsModalDraft {
    open: bool,
    minimize_to_tray: bool,
    close_to_tray: bool,
    autostart: bool,
    autostart_elevated: bool,
    autostart_kind: AutostartKind,
    autostart_mode: AutostartMode,
    autostart_open_tricorder: bool,
    autostart_delay_secs: u32,
    graph_style: GraphStyle,
    time_window: TricorderTimeWindow,
    error_text: Option<String>,
}

impl Default for OptionsModalDraft {
    fn default() -> Self {
        Self {
            open: false,
            minimize_to_tray: false,
            close_to_tray: false,
            autostart: false,
            autostart_elevated: false,
            autostart_kind: AutostartKind::None,
            autostart_mode: AutostartMode::Normal,
            autostart_open_tricorder: false,
            autostart_delay_secs: 0,
            graph_style: GraphStyle::TricorderClassic,
            time_window: TricorderTimeWindow::Live3s,
            error_text: None,
        }
    }
}

/// Add-Tiles modal draft state.
#[derive(Default)]
struct AddTilesModal {
    open: bool,
    selected: HashSet<String>,
}

/// Visual tokens resolved for the Tricorder canvas (Dark / Light / Auto-App).
#[derive(Clone, Copy)]
struct TricorderColors {
    is_light: bool,
    bg: Color32,
    card: Color32,
    card_eff: Color32,
    card_ht: Color32,
    border: Color32,
    border_eff: Color32,
    border_ht: Color32,
    border_edit: Color32,
    graph_bg: Color32,
    graph_grid: Color32,
    drop_border: Color32,
    drop_text: Color32,
    edit_accent: Color32,
    title_green: Color32,
    text_primary: Color32,
    text_muted: Color32,
    text_dim: Color32,
    cpu_header: Color32,
    btn_bg: Color32,
    btn_border: Color32,
    crt_glow: bool,
}

impl TricorderColors {
    fn resolve(mode: TricorderThemeMode, app: &ThemePalette) -> Self {
        match mode {
            TricorderThemeMode::Dark => Self {
                is_light: false,
                bg: parse_hex_color("#0a0a0f"),
                card: parse_hex_color("#121218"),
                card_eff: parse_hex_color("#0d0d1c"),
                card_ht: parse_hex_color("#0c0c16"),
                border: parse_hex_color("#222222"),
                border_eff: parse_hex_color("#1a1a28"),
                border_ht: parse_hex_color("#1a1a22"),
                border_edit: parse_hex_color("#3a3a2a"),
                graph_bg: parse_hex_color("#0c0c14"),
                graph_grid: parse_hex_color("#282834"),
                drop_border: parse_hex_color("#2a3a2a"),
                drop_text: parse_hex_color("#5ec282"),
                edit_accent: parse_hex_color("#ffdd55"),
                title_green: parse_hex_color("#00ff88"),
                text_primary: parse_hex_color("#e6edf3"),
                text_muted: parse_hex_color("#a3adb8"),
                text_dim: parse_hex_color("#8590a0"),
                cpu_header: parse_hex_color("#00d4ff"),
                btn_bg: parse_hex_color("#1e1e2e"),
                btn_border: parse_hex_color("#38384c"),
                crt_glow: false,
            },
            TricorderThemeMode::Light => Self {
                is_light: true,
                bg: parse_hex_color("#eef2f6"),
                card: parse_hex_color("#ffffff"),
                card_eff: parse_hex_color("#f8fafc"),
                card_ht: parse_hex_color("#f4f7fa"),
                border: parse_hex_color("#bfc8d4"),
                border_eff: parse_hex_color("#ccd4de"),
                border_ht: parse_hex_color("#ccd4de"),
                border_edit: parse_hex_color("#9c7b00"),
                graph_bg: parse_hex_color("#f7f9fc"),
                graph_grid: parse_hex_color("#d5dde6"),
                drop_border: parse_hex_color("#9eb4a6"),
                drop_text: parse_hex_color("#2f5d42"),
                edit_accent: parse_hex_color("#7a5800"),
                title_green: parse_hex_color("#006e3a"),
                text_primary: parse_hex_color("#18202a"),
                text_muted: parse_hex_color("#3d4854"),
                text_dim: parse_hex_color("#4c5866"),
                cpu_header: parse_hex_color("#00627a"),
                btn_bg: parse_hex_color("#e3e8ee"),
                btn_border: parse_hex_color("#aeb9c6"),
                crt_glow: false,
            },
            TricorderThemeMode::Auto => Self {
                is_light: app.is_light,
                bg: app.bg,
                card: app.card,
                card_eff: app.card_alt,
                card_ht: app.row_base,
                border: app.border,
                border_eff: app.border,
                border_ht: app.border,
                border_edit: with_alpha(app.amber, 185),
                graph_bg: app.chart_bg,
                graph_grid: app.grid,
                drop_border: with_alpha(app.green, 120),
                drop_text: ensure_contrast(app.green, app.bg, 4.6),
                edit_accent: ensure_contrast(app.amber, app.card_alt, 4.6),
                title_green: ensure_contrast(app.green, app.bg, 4.6),
                text_primary: app.text,
                text_muted: app.text_muted,
                text_dim: app.text_dim,
                cpu_header: ensure_contrast(app.cyan, app.bg, 4.6),
                btn_bg: app.card_alt,
                btn_border: app.border,
                crt_glow: app.crt_glow,
            },
        }
    }
}

/// Persistent view state for the System Tricorder tab (owned by `RustyTraceApp`).
pub struct TricorderViewState {
    pub config: TricorderConfig,
    engine: TricorderEngine,
    tiles: HashMap<String, TileEntry>,
    tile_ids_ordered: Vec<String>,
    default_order: Vec<String>,
    tile_order: Vec<String>,
    hidden_tiles: Vec<String>,
    thread_histories: HashMap<usize, SparkHistory>,

    // Runtime diagnostics
    metric_frames: u64,
    adlx_active: bool,
    nvml_active: bool,

    // Interactive edit mode & drag-and-drop state
    pub edit_mode: bool,
    drag_candidate: Option<(String, Pos2)>,
    dragging_tile: Option<String>,
    pending_drop: Option<DropTarget>,

    // Modals
    add_modal: AddTilesModal,
    options_modal: OptionsModalDraft,
    color_modal: Option<ColorPickerModal>,
    context_menu_tile: Option<(String, Pos2)>,
}

impl TricorderViewState {
    pub fn new() -> Self {
        let mut config = TricorderConfig::load_default();
        // Sync autostart toggle truthfully with OS entry state
        let os_kind = detect_os_autostart_kind();
        config.autostart = os_kind.is_enabled();
        if os_kind.is_enabled() {
            config.autostart_elevated = os_kind.is_elevated();
        }

        let engine = TricorderEngine::start();
        let hw = engine.hardware().clone();

        let (tiles, tile_ids_ordered, default_order) = build_tile_registry(&hw);
        let valid_set: HashSet<String> = tile_ids_ordered.iter().cloned().collect();

        let (tile_order, hidden_tiles, needs_save) = match config.tile_order.clone() {
            Some(raw_order) => {
                let filtered_order: Vec<String> = raw_order
                    .iter()
                    .filter(|id| id.as_str() == ROW_BREAK || valid_set.contains(id.as_str()))
                    .cloned()
                    .collect();
                let filtered_hidden: Vec<String> = config
                    .hidden_tiles
                    .iter()
                    .filter(|id| valid_set.contains(id.as_str()))
                    .cloned()
                    .collect();
                let (merged_order, merged_hidden, merged) = merge_layout_tiles(
                    &filtered_order,
                    &filtered_hidden,
                    &tile_ids_ordered,
                    &default_order,
                );
                let version_diff = config.version != crate::tricorder::CONFIG_VERSION;
                (merged_order, merged_hidden, merged || version_diff)
            }
            None => {
                let (ord, hid) = reset_to_default(&tile_ids_ordered, &default_order);
                (ord, hid, true)
            }
        };

        let mut thread_histories = HashMap::new();
        for i in 0..hw.topology.logical_cores {
            thread_histories.insert(i, SparkHistory::new(HISTORY_LEN_3S));
        }
        for grp in &hw.topology.p_logical {
            for &id in grp {
                thread_histories
                    .entry(id)
                    .or_insert_with(|| SparkHistory::new(HISTORY_LEN_3S));
            }
        }
        for &id in &hw.topology.e_logical {
            thread_histories
                .entry(id)
                .or_insert_with(|| SparkHistory::new(HISTORY_LEN_3S));
        }

        let mut state = Self {
            config,
            engine,
            tiles,
            tile_ids_ordered,
            default_order,
            tile_order,
            hidden_tiles,
            thread_histories,
            metric_frames: 0,
            adlx_active: false,
            nvml_active: false,
            edit_mode: false,
            drag_candidate: None,
            dragging_tile: None,
            pending_drop: None,
            add_modal: AddTilesModal::default(),
            options_modal: OptionsModalDraft::default(),
            color_modal: None,
            context_menu_tile: None,
        };

        if needs_save {
            state.persist_layout(true);
        }
        state
    }

    pub fn hardware(&self) -> &TricorderHardware {
        self.engine.hardware()
    }

    pub fn metric_frames(&self) -> u64 {
        self.metric_frames
    }

    pub fn focus_mode(&self) -> bool {
        self.config.focus_mode
    }

    pub fn set_focus_mode(&mut self, focus: bool) {
        self.config.focus_mode = focus;
    }

    pub fn set_active_and_paused(&self, is_active_tab: bool, hidden_in_tray: bool) {
        self.engine.set_paused(hidden_in_tray);
        self.engine.set_fast_mode(is_active_tab && !hidden_in_tray);
    }

    pub fn close_options_modal(&mut self) {
        self.options_modal.open = false;
    }

    pub fn open_options_modal(&mut self) {
        let os_kind = detect_os_autostart_kind();
        self.options_modal = OptionsModalDraft {
            open: true,
            minimize_to_tray: self.config.minimize_to_tray,
            close_to_tray: self.config.close_to_tray,
            autostart: os_kind.is_enabled(),
            autostart_elevated: if os_kind.is_enabled() {
                os_kind.is_elevated()
            } else {
                self.config.autostart_elevated
            },
            autostart_kind: os_kind,
            autostart_mode: self.config.autostart_mode,
            autostart_open_tricorder: self.config.autostart_open_tricorder,
            autostart_delay_secs: self.config.autostart_delay_secs,
            graph_style: self.config.graph_style,
            time_window: self.config.time_window,
            error_text: None,
        };
    }

    /// Preview elevated autostart fields inside the open Options draft without changing OS state
    /// (used only by `--capture-tour`).
    pub fn set_options_draft_autostart_preview(&mut self, enabled: bool, elevated: bool) {
        self.options_modal.autostart = enabled;
        self.options_modal.autostart_elevated = elevated;
    }

    /// Consume the newest sample from `TricorderEngine` (non-blocking) and push to sparklines.
    pub fn poll_engine(&mut self) {
        if let Some(sample) = self.engine.take_latest() {
            self.ingest_sample(&sample);
        }
    }

    fn ingest_sample(&mut self, m: &TricorderSample) {
        self.metric_frames += 1;
        self.adlx_active = m.adlx_active;
        self.nvml_active = m.nvml_active;
        // Single synchronized timestamp per frame so every tile & CPU core stays perfectly aligned.
        let now_ms = current_timestamp_ms();

        if let Some(tile) = self.tiles.get_mut("cpu_total") {
            if let TileKind::Metric {
                hist,
                display_text,
                detail,
                ..
            } = &mut tile.kind
            {
                hist.push_at(m.cpu_total_percent, now_ms);
                *display_text = format!("{}%", hist.latest() as u32);
                *detail = format!("CPU Total: {:.1}%", m.cpu_total_percent);
            }
        }
        if let Some(tile) = self.tiles.get_mut("ram") {
            if let TileKind::Metric {
                hist,
                display_text,
                detail,
                total_gb,
                ..
            } = &mut tile.kind
            {
                hist.push_at(m.ram_percent, now_ms);
                *total_gb = (m.ram_total_gb > 0.0).then_some(m.ram_total_gb);
                *display_text = format!("{:.1}/{:.1} GB", m.ram_used_gb, m.ram_total_gb);
                *detail = format!(
                    "{:.2} / {:.2} GB ({:.1}%)",
                    m.ram_used_gb, m.ram_total_gb, m.ram_percent
                );
            }
        }
        if let Some(tile) = self.tiles.get_mut("cpu_power") {
            update_power_tile(&mut tile.kind, m.cpu_power_watts, now_ms);
        }
        if let Some(tile) = self.tiles.get_mut("igpu") {
            if let TileKind::Metric {
                hist,
                display_text,
                detail,
                ..
            } = &mut tile.kind
            {
                hist.push_at(m.igpu_percent, now_ms);
                *display_text = format!("{}%", hist.latest() as u32);
                *detail = format!("iGPU: {:.1}%", m.igpu_percent);
            }
        }

        for (i, gm) in m.gpus.iter().enumerate() {
            if let Some(tile) = self.tiles.get_mut(&format!("gpu_{i}_total")) {
                if let TileKind::Metric {
                    hist,
                    display_text,
                    detail,
                    ..
                } = &mut tile.kind
                {
                    hist.push_at(gm.gpu_total_percent, now_ms);
                    *display_text = format!("{}%", hist.latest() as u32);
                    *detail = format!(
                        "{} · GPU: {:.1}% ({})",
                        gm.name, gm.gpu_total_percent, gm.source_note
                    );
                }
            }
            if let Some(tile) = self.tiles.get_mut(&format!("gpu_{i}_3d")) {
                if let TileKind::Gpu3dCompute {
                    hist_3d,
                    hist_cmp,
                    source_note,
                    ..
                } = &mut tile.kind
                {
                    hist_3d.push_at(gm.gpu_3d_percent, now_ms);
                    hist_cmp.push_at(gm.gpu_compute_percent, now_ms);
                    *source_note = gm.source_note.clone();
                }
            }
            if let Some(tile) = self.tiles.get_mut(&format!("gpu_{i}_copy")) {
                if let TileKind::GpuCopy {
                    hist_c0, hist_c1, ..
                } = &mut tile.kind
                {
                    hist_c0.push_at(gm.gpu_copy0_percent, now_ms);
                    hist_c1.push_at(gm.gpu_copy1_percent, now_ms);
                }
            }
            if let Some(tile) = self.tiles.get_mut(&format!("gpu_{i}_codec")) {
                if let TileKind::GpuCodec { hist_codec, .. } = &mut tile.kind {
                    hist_codec.push_at(gm.gpu_codec_percent, now_ms);
                }
            }
            if let Some(tile) = self.tiles.get_mut(&format!("gpu_{i}_vram")) {
                if let TileKind::Metric {
                    hist,
                    display_text,
                    detail,
                    total_gb,
                    ..
                } = &mut tile.kind
                {
                    let vp = if gm.gpu_vram_total_gb > 0.0 {
                        (gm.gpu_vram_used_gb / gm.gpu_vram_total_gb * 100.0).clamp(0.0, 100.0)
                    } else {
                        0.0
                    };
                    hist.push_at(vp, now_ms);
                    *total_gb = (gm.gpu_vram_total_gb > 0.0).then_some(gm.gpu_vram_total_gb);
                    *display_text =
                        format!("{:.1}/{:.0} GB", gm.gpu_vram_used_gb, gm.gpu_vram_total_gb);
                    *detail = format!(
                        "{} · VRAM: {:.2} / {:.1} GB ({:.1}%)",
                        gm.name, gm.gpu_vram_used_gb, gm.gpu_vram_total_gb, vp
                    );
                }
            }
            if let Some(tile) = self.tiles.get_mut(&format!("gpu_{i}_power")) {
                update_power_tile(&mut tile.kind, gm.gpu_power_watts, now_ms);
            }
        }

        for dm in &m.drives {
            if let Some(tile) = self.tiles.get_mut(&format!("drive_{}", dm.key)) {
                if let TileKind::Drive {
                    peak_mbps,
                    last_read,
                    last_write,
                    hist_r,
                    hist_w,
                    ..
                } = &mut tile.kind
                {
                    let r = dm.read_mbps.max(0.0);
                    let w = dm.write_mbps.max(0.0);
                    let peak = r.max(w).max(1.0);
                    if peak > *peak_mbps {
                        *peak_mbps = peak * 1.1;
                    } else {
                        *peak_mbps = (*peak_mbps * 0.998).max(peak).max(1.0);
                    }
                    *last_read = r;
                    *last_write = w;
                    hist_r.push_with_raw((r / *peak_mbps * 100.0).clamp(0.0, 100.0), r, now_ms);
                    hist_w.push_with_raw((w / *peak_mbps * 100.0).clamp(0.0, 100.0), w, now_ms);
                }
            }
        }

        for (&cpu_idx, &val) in &m.cpu_cores {
            if let Some(h) = self.thread_histories.get_mut(&cpu_idx) {
                h.push_at(val, now_ms);
            }
        }
    }

    /// Recorded session duration in seconds (used for the compact Log-mode status pill).
    fn log_session_span_secs(&self) -> f32 {
        if let Some(tile) = self.tiles.get("cpu_total") {
            if let TileKind::Metric { hist, .. } = &tile.kind {
                return hist.log_raw.span_secs();
            }
        }
        self.thread_histories
            .values()
            .map(|h| h.log_raw.span_secs())
            .fold(0.0_f32, f32::max)
    }

    /// Save layout atomically while optionally preserving dormant (disconnected GPU/drive) tile IDs.
    fn persist_layout(&mut self, preserve_dormant: bool) {
        let existing = TricorderConfig::load_from(&TricorderConfig::rustytrace_path());
        let active_ids: HashSet<String> = self.tile_ids_ordered.iter().cloned().collect();
        let (persisted_order, persisted_hidden) = if preserve_dormant {
            let stored_order = existing.tile_order.unwrap_or_default();
            preserve_dormant_layout(
                &self.tile_order,
                &self.hidden_tiles,
                &stored_order,
                &existing.hidden_tiles,
                &active_ids,
            )
        } else {
            (self.tile_order.clone(), self.hidden_tiles.clone())
        };

        let mut persisted_colors: BTreeMap<String, String> = if preserve_dormant {
            existing.tile_colors
        } else {
            self.config
                .tile_colors
                .iter()
                .filter_map(|(k, v)| normalize_color_hex(v).map(|norm| (k.clone(), norm)))
                .collect()
        };
        for tid in &self.tile_ids_ordered {
            if let Some(col) = self.config.tile_colors.get(tid) {
                if let Some(norm) = normalize_color_hex(col) {
                    persisted_colors.insert(tid.clone(), norm);
                }
            } else {
                persisted_colors.remove(tid);
            }
        }

        self.config.tile_order = Some(persisted_order);
        self.config.hidden_tiles = persisted_hidden;
        self.config.tile_colors = persisted_colors;
        self.config.max_row_h = DEFAULT_MAX_ROW_H.max(self.config.min_row_h);
        if let Err(e) = self.config.save_default() {
            tracing::warn!("[Tricorder] Config save failed: {e}");
        }
    }

    fn reload_layout_from_config(&mut self, imported: TricorderConfig) {
        let valid_set: HashSet<String> = self.tile_ids_ordered.iter().cloned().collect();
        self.config.min_row_h = imported.min_row_h.clamp(MIN_ROW_H_FLOOR, MIN_ROW_H_CEIL);
        self.config.max_row_h = DEFAULT_MAX_ROW_H.max(self.config.min_row_h);
        self.config.tile_colors = imported.tile_colors;
        self.config.theme = imported.theme;
        self.config.follow_app_theme = false;
        self.config.global_collapsed = imported.global_collapsed;
        self.config.cpu_collapsed = imported.cpu_collapsed;
        if let Some(raw_order) = imported.tile_order {
            let fo: Vec<String> = raw_order
                .into_iter()
                .filter(|id| id == ROW_BREAK || valid_set.contains(id))
                .collect();
            let fh: Vec<String> = imported
                .hidden_tiles
                .into_iter()
                .filter(|id| valid_set.contains(id))
                .collect();
            let (ord, hid, _) =
                merge_layout_tiles(&fo, &fh, &self.tile_ids_ordered, &self.default_order);
            self.tile_order = ord;
            self.hidden_tiles = hid;
        }
        self.persist_layout(false);
    }

    fn effective_tile_accent(&self, tile_id: &str) -> (String, bool) {
        if let Some(custom) = self.config.tile_colors.get(tile_id) {
            if let Some(norm) = normalize_color_hex(custom) {
                return (norm, true);
            }
        }
        let def = self
            .tiles
            .get(tile_id)
            .map(|t| t.default_color_hex().to_string())
            .unwrap_or_else(|| "#00ff88".to_string());
        (def, false)
    }

    /// Render the complete System Tricorder dashboard inside `ui` plus any open modals on `ctx`.
    pub fn render(
        &mut self,
        ctx: &egui::Context,
        ui: &mut egui::Ui,
        app_palette: &ThemePalette,
    ) -> TricorderFrameEvents {
        self.poll_engine();
        let mut events = TricorderFrameEvents::default();
        let tc = TricorderColors::resolve(self.config.theme_mode(), app_palette);
        // Scope matching egui Visuals while rendering Tricorder (including open ComboBox
        // popups, hover tooltips, context menu & modals) so App-Dark + Tricorder-Light
        // and App-Light + Tricorder-Dark remain 100% legible everywhere.
        let scoped_vis = if self.config.theme_mode() != TricorderThemeMode::Auto {
            let prev = ctx.style().visuals.clone();
            let tv = tricorder_visuals(&tc);
            ctx.set_visuals(tv.clone());
            *ui.visuals_mut() = tv;
            Some(prev)
        } else {
            None
        };

        // Escape key cancels active drag / closes context menu
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.dragging_tile = None;
            self.drag_candidate = None;
            self.pending_drop = None;
            self.context_menu_tile = None;
        }

        // Fill entire Tricorder canvas with authentic background color
        let full_rect = ui.max_rect();
        ui.painter().rect_filled(full_rect, Rounding::same(6.0), tc.bg);

        egui::Frame::none()
            .fill(Color32::TRANSPARENT)
            .inner_margin(egui::Margin::symmetric(12.0, 9.0))
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing = Vec2::new(6.0, 4.0);

                // ── 1. Header Bar ───────────────────────────────────────────
                self.render_header(ui, &tc, &mut events);
                ui.add_space(6.0);

                // ── 2. Scale-to-Fit Content (Global Grid + CPU Topology) ────
                let avail_h = ui.available_height().max(120.0);
                let hdr_h = 22.0f32;
                let gap_between_sections = 8.0f32;

                let g_open = !self.config.global_collapsed;
                let c_open = !self.config.cpu_collapsed;

                let (global_body_h, cpu_body_h) = match (g_open, c_open) {
                    (true, true) => {
                        let rem = (avail_h - hdr_h * 2.0 - gap_between_sections - 8.0).max(80.0);
                        // Scale-to-fit ratio: stretch=2 for Global, stretch=1 for CPU Topology.
                        // Respect larger user min_row_h gently by letting Global expand up to 74%
                        // while keeping the CPU topology grid comfortably visible without scrollbars.
                        let n_rows = tile_rows(&self.tile_order).len().max(1) as f32;
                        let base_frac = 2.0_f32 / 3.0_f32;
                        let desired_frac = if self.config.min_row_h != DEFAULT_MIN_ROW_H {
                            ((n_rows * self.config.min_row_h as f32) / rem).clamp(0.45, 0.74)
                        } else {
                            base_frac
                        };
                        let gh = (rem * desired_frac).floor();
                        let ch = (rem - gh).max(40.0);
                        (gh, ch)
                    }
                    (true, false) => ((avail_h - hdr_h * 2.0 - gap_between_sections - 6.0).max(60.0), 0.0),
                    (false, true) => (0.0, (avail_h - hdr_h * 2.0 - gap_between_sections - 6.0).max(60.0)),
                    (false, false) => (0.0, 0.0),
                };

                // Section 1: Global System & Graphics
                if collapsible_header(
                    ui,
                    &tc,
                    self.config.global_collapsed,
                    true,
                    "Global System & Graphics",
                    tc.title_green,
                    self.edit_mode
                        .then_some("Edit Mode: Drag to reorder · Right-click for color"),
                ) {
                    self.config.global_collapsed = !self.config.global_collapsed;
                    let _ = self.config.save_default();
                }

                if !self.config.global_collapsed {
                    ui.add_space(2.0);
                    self.render_tile_grid(ctx, ui, &tc, global_body_h);
                }

                ui.add_space(gap_between_sections);

                // Section 2: CPU Thread Topology
                let topo_hint = format_cpu_hint(&self.engine.hardware().topology);
                if collapsible_header(
                    ui,
                    &tc,
                    self.config.cpu_collapsed,
                    false,
                    "CPU Thread Topology",
                    tc.cpu_header,
                    Some(&topo_hint),
                ) {
                    self.config.cpu_collapsed = !self.config.cpu_collapsed;
                    let _ = self.config.save_default();
                }

                if !self.config.cpu_collapsed {
                    ui.add_space(2.0);
                    self.render_cpu_topology(ctx, ui, &tc, cpu_body_h);
                }
            });

        // ── Drag Ghost Overlay ──────────────────────────────────────────────
        if let Some(ref src_id) = self.dragging_tile.clone() {
            ctx.set_cursor_icon(CursorIcon::Grabbing);
            if let Some(ptr) = ctx.pointer_interact_pos() {
                let label = self
                    .tiles
                    .get(src_id)
                    .map(|t| t.display_name.as_str())
                    .unwrap_or(src_id.as_str());
                let (accent_hex, protected) = self.effective_tile_accent(src_id);
                let accent_col = ensure_contrast(
                    themed_hex(&accent_hex, tc.is_light, protected),
                    tc.card,
                    3.0,
                );
                let lp = ctx.layer_painter(LayerId::new(Order::Tooltip, Id::new("tc_drag_ghost")));
                let galley = lp.layout_no_wrap(label.to_string(), prop(12.0), tc.text_primary);
                let sz = Vec2::new((galley.size().x + 28.0).max(120.0), 34.0);
                let gr = Rect::from_min_size(ptr + Vec2::new(12.0, -16.0), sz);
                lp.rect_filled(gr, Rounding::same(6.0), with_alpha(tc.card, 232));
                lp.rect_stroke(gr, Rounding::same(6.0), Stroke::new(2.0_f32, tc.edit_accent));
                let top_bar = Rect::from_min_max(gr.min, Pos2::new(gr.max.x, gr.min.y + 3.0));
                lp.rect_filled(top_bar, Rounding::same(2.0), accent_col);
                lp.galley(
                    Pos2::new(gr.min.x + 12.0, gr.center().y - galley.size().y * 0.5),
                    galley,
                    tc.text_primary,
                );
            }

            // Drop on pointer release!
            if ctx.input(|i| i.pointer.any_released()) {
                let src = src_id.clone();
                let target = self.pending_drop.take();
                self.dragging_tile = None;
                self.drag_candidate = None;
                if let Some(dt) = target {
                    self.apply_drop(&src, dt);
                }
            }
        } else if self.drag_candidate.is_some() {
            if ctx.input(|i| i.pointer.any_released()) {
                self.drag_candidate = None;
            } else if let (Some((tid, start)), Some(cur)) = (
                self.drag_candidate.clone(),
                ctx.pointer_interact_pos(),
            ) {
                if (cur - start).length() >= 6.0 {
                    self.dragging_tile = Some(tid);
                    self.drag_candidate = None;
                    self.context_menu_tile = None;
                }
            }
        }

        // ── Context Menu (Right-click on tile in Edit Mode) ─────────────────
        self.render_tile_context_menu(ctx, &tc);

        // ── Modals ──────────────────────────────────────────────────────────
        self.render_add_tiles_modal(ctx, &tc);
        self.render_color_picker_modal(ctx, &tc, &mut events);
        self.render_options_modal(ctx, &tc, &mut events);

        if let Some(prev) = scoped_vis {
            ctx.set_visuals(prev);
        }

        events
    }

    /// Also render standalone Tricorder Options modal if triggered from tray while on another tab.
    pub fn render_detached_modals(
        &mut self,
        ctx: &egui::Context,
        app_palette: &ThemePalette,
    ) -> TricorderFrameEvents {
        let mut events = TricorderFrameEvents::default();
        if self.options_modal.open {
            let tc = TricorderColors::resolve(self.config.theme_mode(), app_palette);
            let prev = if self.config.theme_mode() != TricorderThemeMode::Auto {
                let p = ctx.style().visuals.clone();
                ctx.set_visuals(tricorder_visuals(&tc));
                Some(p)
            } else {
                None
            };
            self.render_options_modal(ctx, &tc, &mut events);
            if let Some(p) = prev {
                ctx.set_visuals(p);
            }
        }
        events
    }

    fn apply_drop(&mut self, src: &str, target: DropTarget) {
        let next = match target {
            DropTarget::BeforeTile(ref dst) => move_tile(&self.tile_order, src, dst, true),
            DropTarget::AfterTile(ref dst) => move_tile(&self.tile_order, src, dst, false),
            DropTarget::EndOfRow(row_idx) => drop_tile_to_row(&self.tile_order, src, row_idx),
            DropTarget::NewRowAfter(after) => move_tile_to_new_row(&self.tile_order, src, after),
        };
        if next != self.tile_order {
            self.tile_order = next;
            self.persist_layout(true);
        }
    }

    // ── Header Bar ──────────────────────────────────────────────────────────

    fn render_header(
        &mut self,
        ui: &mut egui::Ui,
        tc: &TricorderColors,
        events: &mut TricorderFrameEvents,
    ) {
        let width = ui.available_width();
        let compact = width < 1080.0;
        let show_cpu_hint = width >= 1580.0;
        let clock_w = if self.edit_mode {
            (width - 180.0).max(400.0)
        } else {
            width
        };
        let clock_mode = clock_display_mode(clock_w);
        let now = Local::now();
        let time_str = now.format("%H:%M:%S").to_string();
        let date_str = now.format("%d.%m.%Y").to_string();

        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 7.0;

            // RustyTrace logo emblem
            let (icon_r, icon_resp) = ui.allocate_exact_size(Vec2::splat(34.0), Sense::hover());
            crate::app_icon::paint_logo(ui, icon_r);
            let base_src = if cfg!(windows) {
                "PDH 30 FPS"
            } else if cfg!(target_os = "linux") {
                "sysfs / proc 30 FPS"
            } else {
                "Native 30 FPS"
            };
            let mut src_info = vec![base_src.to_string()];
            if self.adlx_active {
                src_info.push("AMD ADLX".to_string());
            }
            if self.nvml_active {
                src_info.push("NVIDIA NVML".to_string());
            }
            icon_resp.on_hover_text(format!(
                "System Tricorder\nFrames: {}\nSources: {}",
                self.metric_frames,
                src_info.join(" · ")
            ));

            if !compact {
                ui.label(
                    egui::RichText::new("System Tricorder")
                        .font(prop(22.0))
                        .strong()
                        .color(tc.title_green),
                );
            }

            if show_cpu_hint && !self.edit_mode {
                let hint = format_cpu_hint(&self.engine.hardware().topology);
                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new(hint)
                        .font(mono(10.5))
                        .color(tc.text_dim),
                );
            }

            // Right-aligned Clock + Theme + Toolbar
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 6.0;

                // Clock & Date
                match clock_mode {
                    ClockDisplayMode::Inline => {
                        ui.label(
                            egui::RichText::new(&date_str)
                                .font(mono(15.5))
                                .strong()
                                .color(tc.text_dim),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            egui::RichText::new(&time_str)
                                .font(mono(25.0))
                                .strong()
                                .color(tc.text_muted),
                        );
                    }
                    ClockDisplayMode::Stacked => {
                        let tg = ui.painter().layout_no_wrap(
                            time_str.clone(),
                            mono(19.0),
                            tc.text_muted,
                        );
                        let dg = ui.painter().layout_no_wrap(
                            date_str.clone(),
                            mono(10.5),
                            tc.text_dim,
                        );
                        let w = tg.size().x.max(dg.size().x).ceil();
                        let h = (tg.size().y + dg.size().y - 2.0).max(28.0);
                        let (r, _) = ui.allocate_exact_size(Vec2::new(w, h), Sense::hover());
                        ui.painter().galley(
                            Pos2::new(r.max.x - tg.size().x, r.min.y),
                            tg,
                            tc.text_muted,
                        );
                        ui.painter().galley(
                            Pos2::new(r.max.x - dg.size().x, r.max.y - dg.size().y),
                            dg,
                            tc.text_dim,
                        );
                    }
                    ClockDisplayMode::TimeOnly => {
                        ui.label(
                            egui::RichText::new(&time_str)
                                .font(mono(20.0))
                                .strong()
                                .color(tc.text_muted),
                        );
                    }
                }

                ui.add_space(6.0);

                // Focus Mode button (hide/show RustyTrace chrome)
                let focus_tip = if self.config.focus_mode {
                    "Show sidebar and top bar"
                } else {
                    "Focus mode: show only System Tricorder"
                };
                if tc_toolbar_button(
                    ui,
                    tc,
                    if self.config.focus_mode { "◧" } else { "⛶" },
                    self.config.focus_mode,
                    VecIcon::None,
                )
                .on_hover_text(focus_tip)
                .clicked()
                {
                    self.config.focus_mode = !self.config.focus_mode;
                }

                // Darkmode / Lightmode / App-Theme selector
                let prev_mode = self.config.theme_mode();
                let mut picked = prev_mode;
                egui::ComboBox::from_id_salt("tricorder_theme_combo")
                    .selected_text(
                        egui::RichText::new(picked.label())
                            .font(prop(11.0))
                            .color(tc.text_primary),
                    )
                    .width(82.0)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut picked, TricorderThemeMode::Dark, "Dark");
                        ui.selectable_value(&mut picked, TricorderThemeMode::Light, "Light");
                        ui.selectable_value(&mut picked, TricorderThemeMode::Auto, "App Theme");
                    });
                if picked != prev_mode {
                    self.config.set_theme_mode(picked);
                    let _ = self.config.save_default();
                    events.titlebar_dark_override = match picked {
                        TricorderThemeMode::Dark => Some(true),
                        TricorderThemeMode::Light => Some(false),
                        TricorderThemeMode::Auto => None,
                    };
                }

                // Graph-style, time-window & TMOG quick view switch (kept uncluttered during Edit Mode on narrow windows)
                if !self.edit_mode || width >= 1460.0 {
                    // Time-window switcher (3s / 30s / 120s / 5m — all 4 recorded simultaneously)
                    let prev_win = self.config.time_window;
                    let mut picked_win = prev_win;
                    egui::ComboBox::from_id_salt("tricorder_time_win_cb")
                        .selected_text(
                            egui::RichText::new(picked_win.short_label())
                                .font(mono(10.5))
                                .color(tc.text_primary),
                        )
                        .width(48.0)
                        .show_ui(ui, |ui| {
                            ui.set_min_width(148.0);
                            for &w in TricorderTimeWindow::ALL {
                                let lbl = if w == TricorderTimeWindow::Live3s {
                                    format!("{} (default)", w.label())
                                } else {
                                    w.label().to_string()
                                };
                                ui.selectable_value(&mut picked_win, w, lbl);
                            }
                        })
                        .response
                        .on_hover_text(format!(
                            "Time window: {}\nTimestamp-accurate with peak preservation.",
                            picked_win.label()
                        ));
                    if picked_win != prev_win {
                        self.config.time_window = picked_win;
                        let _ = self.config.save_default();
                    }

                    if self.config.time_window == TricorderTimeWindow::LogAll && !compact && width >= 1120.0 {
                        let span_s = self.log_session_span_secs();
                        let span_lbl = format_span_label(span_s.max(1.0));
                        let pill_bg = blend_over(
                            with_alpha(tc.title_green, if tc.is_light { 24 } else { 26 }),
                            tc.btn_bg,
                        );
                        let pill_fg = ensure_contrast(tc.title_green, pill_bg, 4.7);
                        let pill_stroke = with_alpha(pill_fg, if tc.is_light { 115 } else { 95 });
                        let galley = ui.painter().layout_no_wrap(
                            format!("LOG · {span_lbl}"),
                            mono(9.5),
                            pill_fg,
                        );
                        let pill_w = (galley.size().x + 14.0).max(52.0);
                        let (rect, resp) =
                            ui.allocate_exact_size(Vec2::new(pill_w, 24.0), Sense::hover());
                        let p = ui.painter();
                        p.rect_filled(rect, Rounding::same(5.0), pill_bg);
                        p.rect_stroke(rect, Rounding::same(5.0), Stroke::new(1.0_f32, pill_stroke));
                        let text_pos = Pos2::new(
                            rect.center().x - galley.size().x * 0.5,
                            rect.center().y - galley.size().y * 0.5,
                        );
                        p.galley(text_pos, galley, pill_fg);
                        resp.on_hover_text(format!(
                            "Logarithmic session view ({span_lbl})\n\
                             • Line: time-weighted average\n\
                             • Band: peak values\n\
                             • Dashed marker: 0–{} s live detail vs. compressed history",
                            TRICORDER_LOG_KNEE_SECS as u32
                        ));
                    }

                    // 10-style Graph renderer switcher (default: TricorderClassic)
                    if graph_style_picker(
                        ui,
                        "tricorder_graph_style_cb",
                        &mut self.config.graph_style,
                        GraphStyle::TricorderClassic,
                        if compact { 72.0 } else { 86.0 },
                    ) {
                        let _ = self.config.save_default();
                    }

                    // 1-click view switcher to Performance Oscilloscope
                    if tc_toolbar_button(
                        ui,
                        tc,
                        if compact { "" } else { "Perf" },
                        false,
                        VecIcon::Oscilloscope,
                    )
                    .on_hover_text("Switch to Performance view")
                    .clicked()
                    {
                        events.navigate_to = Some(NavView::Performance);
                    }
                }

                // Edit-mode extra controls (shown in right-to-left order!)
                if self.edit_mode {
                    if tc_toolbar_button(
                        ui,
                        tc,
                        if compact { "↺" } else { "↺ Reset" },
                        false,
                        VecIcon::None,
                    )
                    .on_hover_text("Restore default layout & row height (75 px)")
                    .clicked()
                    {
                        let (ord, hid) =
                            reset_to_default(&self.tile_ids_ordered, &self.default_order);
                        self.tile_order = ord;
                        self.hidden_tiles = hid;
                        self.config.min_row_h = DEFAULT_MIN_ROW_H;
                        self.config.max_row_h = DEFAULT_MAX_ROW_H;
                        self.persist_layout(false);
                        events.toast =
                            Some((true, "Tricorder layout reset to default".to_string()));
                    }

                    // › = shorter rows (-30px)
                    if tc_toolbar_button(ui, tc, "›", false, VecIcon::None)
                        .on_hover_text("Decrease minimum row height (-30 px)")
                        .clicked()
                    {
                        self.config.min_row_h = (self.config.min_row_h - 30)
                            .clamp(MIN_ROW_H_FLOOR, MIN_ROW_H_CEIL);
                        self.persist_layout(true);
                    }

                    let rh_lbl = if compact {
                        format!("{}px", self.config.min_row_h)
                    } else {
                        format!("Row height {}px", self.config.min_row_h)
                    };
                    ui.label(egui::RichText::new(rh_lbl).font(mono(10.0)).color(tc.text_dim));

                    // ‹ = taller rows (+30px)
                    if tc_toolbar_button(ui, tc, "‹", false, VecIcon::None)
                        .on_hover_text("Increase minimum row height (+30 px)")
                        .clicked()
                    {
                        self.config.min_row_h = (self.config.min_row_h + 30)
                            .clamp(MIN_ROW_H_FLOOR, MIN_ROW_H_CEIL);
                        self.persist_layout(true);
                    }

                    let hid_cnt = self.hidden_tiles.len();
                    let add_label = if compact {
                        if hid_cnt > 0 {
                            format!("+{hid_cnt}")
                        } else {
                            "+".to_string()
                        }
                    } else if hid_cnt > 0 {
                        format!("+ Add Tile ({hid_cnt})")
                    } else {
                        "+ Add Tile".to_string()
                    };
                    if tc_toolbar_button(ui, tc, &add_label, false, VecIcon::None)
                        .on_hover_text("Restore hidden tiles")
                        .clicked()
                    {
                        self.add_modal.selected.clear();
                        self.add_modal.open = true;
                    }
                }

                // Edit Layout toggle
                let edit_label = match (compact, self.edit_mode) {
                    (true, true) => "OK",
                    (true, false) => "Edit",
                    (false, true) => "Done",
                    (false, false) => "Edit Layout",
                };
                if tc_toolbar_button(
                    ui,
                    tc,
                    edit_label,
                    self.edit_mode,
                    if self.edit_mode {
                        VecIcon::Check
                    } else {
                        VecIcon::Pencil
                    },
                )
                .on_hover_text("Drag tiles to reorder; right-click a tile for custom RGB/HEX color")
                .clicked()
                {
                    self.edit_mode = !self.edit_mode;
                    if !self.edit_mode {
                        self.dragging_tile = None;
                        self.drag_candidate = None;
                        self.pending_drop = None;
                        self.context_menu_tile = None;
                    }
                }

                if !(compact && self.edit_mode) {
                    // Options button
                    if tc_toolbar_button(
                        ui,
                        tc,
                        if compact { "" } else { "Options" },
                        false,
                        VecIcon::Gear,
                    )
                    .on_hover_text("System tray, autostart, and layout options")
                    .clicked()
                    {
                        self.open_options_modal();
                    }
                }
            });
        });
    }

    // ── Free-Form Tile Grid ─────────────────────────────────────────────────

    fn render_tile_grid(
        &mut self,
        ctx: &egui::Context,
        ui: &mut egui::Ui,
        tc: &TricorderColors,
        allocated_h: f32,
    ) {
        let rows = tile_rows(&self.tile_order);
        let n_rows = rows.len();
        if n_rows == 0 {
            let (rect, _) =
                ui.allocate_exact_size(Vec2::new(ui.available_width(), allocated_h), Sense::hover());
            ui.painter()
                .rect_stroke(rect, Rounding::same(6.0), Stroke::new(1.0_f32, tc.border));
            ui.painter().text(
                rect.center(),
                Align2::CENTER_CENTER,
                "All tiles hidden — click 'Edit Layout' > '+ Add Tile'",
                prop(12.5),
                tc.text_muted,
            );
            return;
        }

        let edit = self.edit_mode;
        let dragging = self.dragging_tile.is_some();
        let drop_zone_h = if edit { 11.0f32 } else { 0.0 };
        let drop_zone_count = if edit { n_rows + 1 } else { 0 };
        let row_gap = if edit { 2.0f32 } else { 5.0f32 };
        let total_gaps = (n_rows + drop_zone_count).saturating_sub(1) as f32 * row_gap;
        let avail_for_rows =
            (allocated_h - drop_zone_count as f32 * drop_zone_h - total_gaps).max(0.0);
        let equal_share = (avail_for_rows / n_rows as f32).floor();

        // Scale-to-fit surface: every active row fits inside
        // the viewport with zero scrollbars. Only fall back to vertical scrolling if a huge
        // row count compresses individual rows below 34 px.
        let min_readable = 34.0_f32;
        let row_h = equal_share.max(min_readable);
        let needs_scroll = (row_h * n_rows as f32
            + drop_zone_count as f32 * drop_zone_h
            + total_gaps)
            > allocated_h + 2.0;

        let ptr_pos = ctx.pointer_interact_pos();
        let mut hovered_drop: Option<DropTarget> = None;
        let mut hide_req: Option<String> = None;
        let mut rowbreak_req: Option<String> = None;

        let mut draw_rows = |ui: &mut egui::Ui| {
            ui.spacing_mut().item_spacing = Vec2::new(6.0, row_gap);
            let full_w = ui.available_width().max(120.0);

            if edit && paint_inter_row_drop_zone(ui, tc, full_w, drop_zone_h, dragging, ptr_pos) {
                hovered_drop = Some(DropTarget::NewRowAfter(-1));
            }

            for (row_idx, row_tiles) in rows.iter().enumerate() {
                let append_w = if edit { 26.0f32 } else { 0.0 };
                let tile_count = row_tiles.len().max(1);
                let col_gap = 6.0f32;
                let gaps_w = (tile_count.saturating_sub(1) as f32) * col_gap
                    + if edit { col_gap } else { 0.0 };
                let tile_w = ((full_w - append_w - gaps_w) / tile_count as f32).max(20.0);

                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = col_gap;

                    for tid in row_tiles {
                        let (rect, resp) =
                            ui.allocate_exact_size(Vec2::new(tile_w, row_h), Sense::click());

                        let (accent_hex, is_custom) = self.effective_tile_accent(tid);
                        let is_src = self.dragging_tile.as_deref() == Some(tid.as_str());
                        let mut drop_bar: Option<bool> = None;
                        if dragging && !is_src {
                            if let Some(p) = ptr_pos {
                                if rect.contains(p) {
                                    let before = p.x < rect.center().x;
                                    drop_bar = Some(before);
                                    hovered_drop = Some(if before {
                                        DropTarget::BeforeTile(tid.clone())
                                    } else {
                                        DropTarget::AfterTile(tid.clone())
                                    });
                                }
                            }
                        }

                        let hover_pos = if !edit && !dragging {
                            ctx.pointer_hover_pos()
                        } else {
                            None
                        };
                        if let Some(entry) = self.tiles.get(tid) {
                            paint_tile(
                                ui.painter_at(rect),
                                rect,
                                entry,
                                tc,
                                &accent_hex,
                                is_custom,
                                edit,
                                is_src,
                                drop_bar,
                                self.config.graph_style,
                                self.config.time_window,
                                hover_pos,
                            );

                            if !edit && !dragging {
                                let tip = tile_tooltip(entry);
                                if !tip.is_empty() {
                                    resp.clone().on_hover_text(tip);
                                }
                            }
                        }

                        if edit {
                            // Top-left ↵ row-break button & top-right × hide button
                            let btn_sz = 17.0f32;
                            let rn_rect = Rect::from_min_size(
                                Pos2::new(rect.min.x + 3.0, rect.min.y + 4.0),
                                Vec2::splat(btn_sz),
                            );
                            let x_rect = Rect::from_min_size(
                                Pos2::new(rect.max.x - btn_sz - 3.0, rect.min.y + 4.0),
                                Vec2::splat(btn_sz),
                            );
                            let has_break = has_rowbreak_before(&self.tile_order, tid);
                            let rn_resp = ui.interact(
                                rn_rect,
                                ui.id().with(("tc_rn", tid)),
                                Sense::click(),
                            );
                            let x_resp = ui.interact(
                                x_rect,
                                ui.id().with(("tc_x", tid)),
                                Sense::click(),
                            );

                            let rn_bg = if has_break {
                                if rn_resp.hovered() {
                                    parse_hex_color("#00ff88")
                                } else {
                                    parse_hex_color("#007a3e")
                                }
                            } else if rn_resp.hovered() {
                                themed_hex("#2a3a2a", tc.is_light, false)
                            } else {
                                themed_hex("#1a2a1a", tc.is_light, false)
                            };
                            let rn_fg = if has_break {
                                if rn_resp.hovered() {
                                    Color32::BLACK
                                } else {
                                    Color32::WHITE
                                }
                            } else if rn_resp.hovered() {
                                ensure_contrast(tc.title_green, rn_bg, 4.6)
                            } else {
                                ensure_contrast(
                                    themed_hex("#336633", tc.is_light, false),
                                    rn_bg,
                                    4.6,
                                )
                            };
                            ui.painter().circle_filled(rn_rect.center(), btn_sz * 0.5, rn_bg);
                            if !has_break {
                                ui.painter().circle_stroke(
                                    rn_rect.center(),
                                    btn_sz * 0.5,
                                    Stroke::new(1.0_f32, tc.drop_border),
                                );
                            }
                            ui.painter().text(
                                rn_rect.center(),
                                Align2::CENTER_CENTER,
                                "↵",
                                mono(10.0),
                                rn_fg,
                            );
                            if rn_resp
                                .on_hover_text("Toggle row break before this tile")
                                .clicked()
                            {
                                rowbreak_req = Some(tid.clone());
                            }

                            let x_bg = if x_resp.hovered() {
                                parse_hex_color("#cc1414")
                            } else {
                                parse_hex_color("#8c0d0d")
                            };
                            ui.painter().circle_filled(x_rect.center(), btn_sz * 0.5, x_bg);
                            ui.painter().text(
                                x_rect.center(),
                                Align2::CENTER_CENTER,
                                "×",
                                mono(11.5),
                                Color32::WHITE,
                            );
                            if x_resp.on_hover_text("Hide tile").clicked() {
                                hide_req = Some(tid.clone());
                            }

                            // Hover cursor & drag start (ignore if clicking ↵ or ×)
                            let over_btn = ptr_pos
                                .is_some_and(|p| rn_rect.contains(p) || x_rect.contains(p));
                            if resp.hovered() && !over_btn && !dragging {
                                ctx.set_cursor_icon(CursorIcon::Grab);
                            }
                            if !over_btn
                                && self.dragging_tile.is_none()
                                && self.drag_candidate.is_none()
                                && ctx.input(|i| i.pointer.primary_pressed())
                            {
                                if let Some(p) = ptr_pos {
                                    if rect.contains(p) {
                                        self.drag_candidate = Some((tid.clone(), p));
                                    }
                                }
                            }
                            if resp.secondary_clicked() {
                                if let Some(p) = ptr_pos {
                                    self.context_menu_tile = Some((tid.clone(), p));
                                }
                            }
                        }
                    }

                    if edit
                        && paint_row_append_zone(ui, tc, append_w, row_h, dragging, ptr_pos)
                    {
                        hovered_drop = Some(DropTarget::EndOfRow(row_idx));
                    }
                });

                if edit
                    && paint_inter_row_drop_zone(ui, tc, full_w, drop_zone_h, dragging, ptr_pos)
                {
                    hovered_drop = Some(DropTarget::NewRowAfter(row_idx as isize));
                }
            }
        };

        if needs_scroll {
            egui::ScrollArea::vertical()
                .id_salt("tc_global_grid_scroll")
                .max_height(allocated_h)
                .auto_shrink([false, false])
                .show(ui, |ui| draw_rows(ui));
        } else {
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), allocated_h),
                egui::Layout::top_down(egui::Align::Min),
                |ui| draw_rows(ui),
            );
        }

        if dragging {
            self.pending_drop = hovered_drop;
        }
        if let Some(tid) = hide_req {
            let (no, nh, changed) = hide_tile(&self.tile_order, &self.hidden_tiles, &tid);
            if changed {
                self.tile_order = no;
                self.hidden_tiles = nh;
                self.persist_layout(true);
            }
        }
        if let Some(tid) = rowbreak_req {
            let next = toggle_rowbreak(&self.tile_order, &tid);
            if next != self.tile_order {
                self.tile_order = next;
                self.persist_layout(true);
            }
        }
    }

    // ── CPU Thread Topology Grid (`ResponsiveCoreGrid` port) ────────────────

    fn render_cpu_topology(
        &self,
        ctx: &egui::Context,
        ui: &mut egui::Ui,
        tc: &TricorderColors,
        allocated_h: f32,
    ) {
        let topo = &self.engine.hardware().topology;
        let full_w = ui.available_width().max(120.0);
        let style = self.config.graph_style;
        let window = self.config.time_window;
        let hover_pos = if !self.edit_mode && self.dragging_tile.is_none() {
            ctx.pointer_hover_pos()
        } else {
            None
        };

        ui.allocate_ui_with_layout(
            Vec2::new(full_w, allocated_h),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ui.spacing_mut().item_spacing = Vec2::new(6.0, 3.0);

                if topo.is_hybrid && !topo.p_logical.is_empty() && !topo.e_logical.is_empty() {
                    let p_color = ensure_contrast(
                        themed_hex("#00d4ff", tc.is_light, false),
                        tc.bg,
                        4.6,
                    );
                    let ht_color = ensure_contrast(
                        themed_hex("#38a8dc", tc.is_light, false),
                        tc.card_ht,
                        4.6,
                    );
                    let e_color = ensure_contrast(
                        themed_hex("#ff2a85", tc.is_light, false),
                        tc.bg,
                        4.6,
                    );

                    let p_flat: Vec<usize> =
                        topo.p_logical.iter().flat_map(|g| g.iter().copied()).collect();
                    let p_has_ht = topo.p_logical.iter().any(|g| g.len() > 1);
                    let p_all_ht = topo.p_logical.iter().all(|g| g.len() > 1);
                    let p_min_col_w = 78.0f32;
                    let e_min_col_w = 78.0f32;
                    let max_e_cols = topo.e_cores.div_ceil(2).max(1);
                    let p_cols = ((full_w / p_min_col_w).floor() as usize)
                        .max(1)
                        .min(topo.p_logical.len());
                    let e_cols = ((full_w / e_min_col_w).floor() as usize)
                        .max(1)
                        .min(topo.e_logical.len())
                        .min(max_e_cols);
                    let p_bands = topo.p_logical.len().div_ceil(p_cols).max(1) as f32;
                    let e_bands = topo.e_logical.len().div_ceil(e_cols).max(1) as f32;
                    // Give P-cores gentle visual hierarchy (slightly taller than solo E-cores,
                    // and extra room when P-cores carry glued HT sibling pairs).
                    let p_weight = p_bands * if p_has_ht { 2.0 } else { 1.25 };
                    let e_weight = e_bands;
                    let p_frac = (p_weight / (p_weight + e_weight).max(0.1)).clamp(0.34, 0.66);

                    let sub_hdr_h = 18.0f32;
                    let rem = (allocated_h - sub_hdr_h * 2.0 - 14.0).max(40.0);
                    let p_h = (rem * p_frac).floor().max(20.0);
                    let e_h = (rem - p_h).max(20.0);

                    let p_mode_note = if p_all_ht {
                        "HT Pairs"
                    } else if p_has_ht {
                        "Mixed HT / Solo"
                    } else {
                        "Solo"
                    };

                    // Performance Cores header
                    ui.horizontal(|ui| {
                        let (ir, _) = ui.allocate_exact_size(Vec2::splat(13.0), Sense::hover());
                        let bolt_col = ensure_contrast(
                            themed_hex("#ffaa00", tc.is_light, false),
                            tc.bg,
                            3.5,
                        );
                        paint_vec_icon(ui.painter(), ir, VecIcon::Bolt, bolt_col);
                        ui.label(
                            egui::RichText::new(format!(
                                "Performance Cores  ·  {}P / {}T ({p_mode_note})  ·  CPUs {}",
                                topo.p_cores,
                                topo.p_threads,
                                fmt_ranges(&p_flat)
                            ))
                            .font(prop(11.8))
                            .strong()
                            .color(p_color),
                        );
                        if p_has_ht && full_w >= 760.0 {
                            ui.label(
                                egui::RichText::new("Paired = 1 physical core (Primary + HT)")
                                    .font(prop(9.5))
                                    .color(tc.text_dim),
                            );
                        }
                    });

                    let p_groups: Vec<Vec<CoreCell>> = topo
                        .p_logical
                        .iter()
                        .enumerate()
                        .map(|(ci, grp)| {
                            grp.iter()
                                .enumerate()
                                .map(|(ti, &logical_idx)| {
                                    if ti == 0 {
                                        CoreCell {
                                            logical_idx,
                                            title: format!("P{ci}"),
                                            role_badge: Some("P"),
                                            tag: None,
                                            role_desc: "Performance Core",
                                            color: p_color,
                                            variant: CoreVariant::Performance,
                                        }
                                    } else {
                                        CoreCell {
                                            logical_idx,
                                            title: format!("P{ci}"),
                                            role_badge: None,
                                            tag: Some("HT"),
                                            role_desc: "Performance Core (HT Sibling)",
                                            color: ht_color,
                                            variant: CoreVariant::Ht,
                                        }
                                    }
                                })
                                .collect()
                        })
                        .collect();
                    paint_responsive_core_grid(
                        ui,
                        tc,
                        &self.thread_histories,
                        &p_groups,
                        p_min_col_w,
                        0,
                        p_h,
                        style,
                        window,
                        hover_pos,
                    );

                    ui.add_space(4.0);

                    // Efficiency Cores header
                    ui.horizontal(|ui| {
                        let (ir, _) = ui.allocate_exact_size(Vec2::splat(13.0), Sense::hover());
                        paint_vec_icon(ui.painter(), ir, VecIcon::Battery, e_color);
                        ui.label(
                            egui::RichText::new(format!(
                                "Efficiency Cores  ·  {}E / {}T (Solo)  ·  CPUs {}",
                                topo.e_cores,
                                topo.e_threads,
                                fmt_ranges(&topo.e_logical)
                            ))
                            .font(prop(11.5))
                            .strong()
                            .color(e_color),
                        );
                    });

                    let e_groups: Vec<Vec<CoreCell>> = topo
                        .e_logical
                        .iter()
                        .enumerate()
                        .map(|(i, &t)| {
                            vec![CoreCell {
                                logical_idx: t,
                                title: format!("E{i}"),
                                role_badge: Some("E"),
                                tag: None,
                                role_desc: "Efficiency Core",
                                color: e_color,
                                variant: CoreVariant::Efficiency,
                            }]
                        })
                        .collect();
                    paint_responsive_core_grid(
                        ui,
                        tc,
                        &self.thread_histories,
                        &e_groups,
                        e_min_col_w,
                        max_e_cols,
                        e_h,
                        style,
                        window,
                        hover_pos,
                    );
                } else if topo.has_ht {
                    let phys_col = ensure_contrast(
                        themed_hex(
                            if topo.is_amd { "#ff6600" } else { "#00d4ff" },
                            tc.is_light,
                            false,
                        ),
                        tc.bg,
                        4.6,
                    );
                    let smt_col = ensure_contrast(
                        themed_hex(
                            if topo.is_amd { "#d4551a" } else { "#38a8dc" },
                            tc.is_light,
                            false,
                        ),
                        tc.card_ht,
                        4.6,
                    );
                    let brand = if topo.is_amd { "AMD Ryzen" } else { "Intel Core" };
                    let smt_lbl = if topo.is_amd { "SMT" } else { "HT" };
                    let sib_desc = if topo.is_amd {
                        "Physical Core (SMT Sibling)"
                    } else {
                        "Physical Core (HT Sibling)"
                    };

                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(format!(
                                "{brand}  ·  {}C / {}T ({smt_lbl} Pairs, CPUs 0-{})",
                                topo.physical_cores,
                                topo.logical_cores,
                                topo.logical_cores.saturating_sub(1)
                            ))
                            .font(prop(11.5))
                            .strong()
                            .color(phys_col),
                        );
                        if full_w >= 680.0 {
                            ui.label(
                                egui::RichText::new(format!(
                                    "Paired = 1 physical core (Primary + {smt_lbl})"
                                ))
                                .font(prop(9.5))
                                .color(tc.text_dim),
                            );
                        }
                    });

                    let groups: Vec<Vec<CoreCell>> = if !topo.p_logical.is_empty() {
                        topo.p_logical
                            .iter()
                            .enumerate()
                            .map(|(ci, grp)| {
                                grp.iter()
                                    .enumerate()
                                    .map(|(ti, &logical_idx)| {
                                        if ti == 0 {
                                            CoreCell {
                                                logical_idx,
                                                title: format!("Core {ci}"),
                                                role_badge: None,
                                                tag: None,
                                                role_desc: "Physical Core",
                                                color: phys_col,
                                                variant: CoreVariant::Standard,
                                            }
                                        } else {
                                            CoreCell {
                                                logical_idx,
                                                title: format!("Core {ci}"),
                                                role_badge: None,
                                                tag: Some(smt_lbl),
                                                role_desc: sib_desc,
                                                color: smt_col,
                                                variant: CoreVariant::Ht,
                                            }
                                        }
                                    })
                                    .collect()
                            })
                            .collect()
                    } else {
                        (0..topo.physical_cores)
                            .map(|ci| {
                                vec![
                                    CoreCell {
                                        logical_idx: ci * 2,
                                        title: format!("Core {ci}"),
                                        role_badge: None,
                                        tag: None,
                                        role_desc: "Physical Core",
                                        color: phys_col,
                                        variant: CoreVariant::Standard,
                                    },
                                    CoreCell {
                                        logical_idx: ci * 2 + 1,
                                        title: format!("Core {ci}"),
                                        role_badge: None,
                                        tag: Some(smt_lbl),
                                        role_desc: sib_desc,
                                        color: smt_col,
                                        variant: CoreVariant::Ht,
                                    },
                                ]
                            })
                            .collect()
                    };
                    let gh = (allocated_h - 22.0).max(36.0);
                    paint_responsive_core_grid(
                        ui,
                        tc,
                        &self.thread_histories,
                        &groups,
                        92.0,
                        0,
                        gh,
                        style,
                        window,
                        hover_pos,
                    );
                } else {
                    let col = ensure_contrast(
                        themed_hex(
                            if topo.is_amd { "#ff6600" } else { "#00d4ff" },
                            tc.is_light,
                            false,
                        ),
                        tc.bg,
                        4.6,
                    );
                    let brand = if topo.is_amd { "AMD Ryzen" } else { "CPU" };
                    let flat_ids: Vec<usize> = if !topo.p_logical.is_empty() {
                        topo.p_logical.iter().flat_map(|g| g.iter().copied()).collect()
                    } else {
                        (0..topo.logical_cores).collect()
                    };
                    ui.label(
                        egui::RichText::new(format!(
                            "{brand}  ·  {}C / {}T (Solo Cores, CPUs {})",
                            topo.physical_cores,
                            topo.logical_cores,
                            fmt_ranges(&flat_ids)
                        ))
                        .font(prop(11.8))
                        .strong()
                        .color(col),
                    );
                    let groups: Vec<Vec<CoreCell>> = flat_ids
                        .iter()
                        .enumerate()
                        .map(|(ci, &logical_idx)| {
                            vec![CoreCell {
                                logical_idx,
                                title: format!("Core {ci}"),
                                role_badge: None,
                                tag: None,
                                role_desc: "Solo Core",
                                color: col,
                                variant: CoreVariant::Standard,
                            }]
                        })
                        .collect();
                    let gh = (allocated_h - 22.0).max(36.0);
                    paint_responsive_core_grid(
                        ui,
                        tc,
                        &self.thread_histories,
                        &groups,
                        96.0,
                        0,
                        gh,
                        style,
                        window,
                        hover_pos,
                    );
                }
            },
        );
    }

    // ── Right-Click Tile Context Menu (Edit Mode) ───────────────────────────

    fn render_tile_context_menu(&mut self, ctx: &egui::Context, tc: &TricorderColors) {
        let Some((tid, pos)) = self.context_menu_tile.clone() else {
            return;
        };
        let has_custom = self.config.tile_colors.contains_key(&tid);
        let tile_name = self
            .tiles
            .get(&tid)
            .map(|t| t.display_name.clone())
            .unwrap_or_else(|| tid.clone());
        let (cur_hex, _) = self.effective_tile_accent(&tid);

        let mut close_menu = false;
        let area_resp = egui::Area::new(Id::new("tc_tile_ctx_menu"))
            .order(Order::Foreground)
            .fixed_pos(pos)
            .show(ctx, |ui| {
                egui::Frame::none()
                    .fill(tc.btn_bg)
                    .stroke(Stroke::new(1.0_f32, tc.btn_border))
                    .rounding(Rounding::same(6.0))
                    .inner_margin(egui::Margin::same(6.0))
                    .show(ui, |ui| {
                        ui.set_min_width(175.0);
                        ui.label(
                            egui::RichText::new(&tile_name)
                                .font(prop(10.5))
                                .strong()
                                .color(tc.text_muted),
                        );
                        ui.separator();
                        if ui
                            .button(
                                egui::RichText::new("Change color… (RGB / HEX)")
                                    .font(prop(11.5))
                                    .color(tc.text_primary),
                            )
                            .clicked()
                        {
                            self.color_modal =
                                Some(ColorPickerModal::open(tid.clone(), tile_name.clone(), &cur_hex));
                            close_menu = true;
                        }
                        if ui
                            .add_enabled(
                                has_custom,
                                egui::Button::new(
                                    egui::RichText::new("↺  Default color")
                                        .font(prop(11.5))
                                        .color(if has_custom {
                                            tc.text_primary
                                        } else {
                                            tc.text_dim
                                        }),
                                ),
                            )
                            .clicked()
                        {
                            self.config.tile_colors.remove(&tid);
                            self.persist_layout(true);
                            close_menu = true;
                        }
                        ui.separator();
                        if ui
                            .button(
                                egui::RichText::new("↵  Toggle row break")
                                    .font(prop(11.0))
                                    .color(tc.text_primary),
                            )
                            .clicked()
                        {
                            self.tile_order = toggle_rowbreak(&self.tile_order, &tid);
                            self.persist_layout(true);
                            close_menu = true;
                        }
                        if ui
                            .button(
                                egui::RichText::new("×  Hide tile")
                                    .font(prop(11.0))
                                    .color(ensure_contrast(
                                        parse_hex_color("#ff6666"),
                                        tc.btn_bg,
                                        4.7,
                                    )),
                            )
                            .clicked()
                        {
                            let (no, nh, changed) =
                                hide_tile(&self.tile_order, &self.hidden_tiles, &tid);
                            if changed {
                                self.tile_order = no;
                                self.hidden_tiles = nh;
                                self.persist_layout(true);
                            }
                            close_menu = true;
                        }
                    });
            });

        if close_menu
            || (ctx.input(|i| i.pointer.any_pressed())
                && !area_resp
                    .response
                    .rect
                    .contains(ctx.pointer_interact_pos().unwrap_or(Pos2::ZERO)))
        {
            self.context_menu_tile = None;
        }
    }

    // ── Add Tiles Modal ─────────────────────────────────────────────────────

    fn render_add_tiles_modal(&mut self, ctx: &egui::Context, tc: &TricorderColors) {
        if !self.add_modal.open {
            return;
        }
        let mut open = true;
        let mut cancel = false;
        let mut apply = false;
        let hidden_list: Vec<(String, String)> = self
            .hidden_tiles
            .iter()
            .filter(|id| id.as_str() != ROW_BREAK)
            .map(|id| {
                let nm = self
                    .tiles
                    .get(id)
                    .map(|t| t.display_name.clone())
                    .unwrap_or_else(|| id.clone());
                (id.clone(), nm)
            })
            .collect();

        egui::Window::new("Add Tiles")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .min_width(320.0)
            .show(ctx, |ui| {
                if hidden_list.is_empty() {
                    ui.label(
                        egui::RichText::new("All tiles are already visible.")
                            .color(tc.text_muted),
                    );
                } else {
                    ui.label(
                        egui::RichText::new("Select tiles to restore:")
                            .font(prop(11.5))
                            .strong()
                            .color(tc.text_muted),
                    );
                    ui.add_space(4.0);
                    egui::ScrollArea::vertical()
                        .max_height(260.0)
                        .show(ui, |ui| {
                            for (tid, name) in &hidden_list {
                                let mut checked = self.add_modal.selected.contains(tid);
                                if ui.checkbox(&mut checked, name).changed() {
                                    if checked {
                                        self.add_modal.selected.insert(tid.clone());
                                    } else {
                                        self.add_modal.selected.remove(tid);
                                    }
                                }
                            }
                        });
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if ui.small_button("Select all").clicked() {
                            for (tid, _) in &hidden_list {
                                self.add_modal.selected.insert(tid.clone());
                            }
                        }
                        if ui.small_button("None").clicked() {
                            self.add_modal.selected.clear();
                        }
                    });
                }

                ui.separator();
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            !self.add_modal.selected.is_empty(),
                            egui::Button::new("OK"),
                        )
                        .clicked()
                    {
                        apply = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                });
            });

        if cancel {
            open = false;
        }
        if apply {
            let valid: HashSet<String> = self.tile_ids_ordered.iter().cloned().collect();
            let chosen: Vec<String> = self.add_modal.selected.drain().collect();
            let mut any_changed = false;
            for tid in chosen {
                let (no, nh, changed) =
                    show_tile(&self.tile_order, &self.hidden_tiles, &valid, &tid);
                if changed {
                    self.tile_order = no;
                    self.hidden_tiles = nh;
                    any_changed = true;
                }
            }
            if any_changed {
                self.persist_layout(true);
            }
            open = false;
        }
        self.add_modal.open = open;
    }

    // ── Per-Tile Colour Picker Modal (Spectrum + RGB + HEX) ─────────────────

    fn render_color_picker_modal(
        &mut self,
        ctx: &egui::Context,
        tc: &TricorderColors,
        events: &mut TricorderFrameEvents,
    ) {
        let Some(mut modal) = self.color_modal.take() else {
            return;
        };
        let mut keep_open = true;
        let mut cancel_color = false;
        let mut apply_hex: Option<String> = None;
        let mut reset_default = false;

        egui::Window::new(format!("Tile Color — {}", modal.tile_name))
            .open(&mut keep_open)
            .collapsible(false)
            .resizable(false)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .min_width(320.0)
            .show(ctx, |ui| {
                // Interactive HSV Spectrum Picker
                let mut c = modal.color;
                if egui::color_picker::color_picker_color32(
                    ui,
                    &mut c,
                    egui::color_picker::Alpha::Opaque,
                ) {
                    modal.sync_from_color(c);
                }

                ui.add_space(6.0);
                // Explicit RGB numeric controls
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("RGB:").font(mono(11.0)).color(tc.text_muted));
                    let mut changed = false;
                    ui.label("R");
                    changed |= ui.add(egui::DragValue::new(&mut modal.r).range(0..=255)).changed();
                    ui.label("G");
                    changed |= ui.add(egui::DragValue::new(&mut modal.g).range(0..=255)).changed();
                    ui.label("B");
                    changed |= ui.add(egui::DragValue::new(&mut modal.b).range(0..=255)).changed();
                    if changed {
                        modal.sync_from_color(Color32::from_rgb(modal.r, modal.g, modal.b));
                    }
                });

                // Explicit HEX input (#rrggbb or #rgb)
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("HEX:").font(mono(11.0)).color(tc.text_muted));
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut modal.hex_input)
                            .desired_width(100.0)
                            .font(mono(12.0)),
                    );
                    if resp.changed() {
                        if let Some(norm) = normalize_color_hex(&modal.hex_input) {
                            let pc = parse_hex_color(&norm);
                            modal.color = pc;
                            modal.r = pc.r();
                            modal.g = pc.g();
                            modal.b = pc.b();
                            modal.hex_error = false;
                        } else {
                            modal.hex_error = true;
                        }
                    }
                    let (sw, _) = ui.allocate_exact_size(Vec2::new(42.0, 20.0), Sense::hover());
                    ui.painter().rect_filled(sw, Rounding::same(4.0), modal.color);
                    ui.painter()
                        .rect_stroke(sw, Rounding::same(4.0), Stroke::new(1.0_f32, tc.border));
                    if modal.hex_error {
                        ui.label(
                            egui::RichText::new("Format #rrggbb")
                                .font(prop(10.0))
                                .color(ensure_contrast(
                                    parse_hex_color("#ff5555"),
                                    tc.card,
                                    4.8,
                                )),
                        );
                    }
                });

                ui.add_space(4.0);
                // Quick Tricorder neon swatch presets
                const SWATCHES: &[&str] = &[
                    "#00d4ff", "#00ff88", "#00ffcc", "#ff007f", "#ff5500", "#ffaa00", "#ffcc00",
                    "#aa00ff", "#8a5cff", "#0088ff", "#ff4466", "#66ff44",
                ];
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::splat(4.0);
                    for &hex in SWATCHES {
                        let sc = parse_hex_color(hex);
                        let (sr, sresp) = ui.allocate_exact_size(Vec2::splat(20.0), Sense::click());
                        ui.painter().rect_filled(sr, Rounding::same(4.0), sc);
                        ui.painter().rect_stroke(
                            sr,
                            Rounding::same(4.0),
                            Stroke::new(
                                if sresp.hovered() { 2.0_f32 } else { 1.0_f32 },
                                if sresp.hovered() {
                                    best_text_on(sc)
                                } else {
                                    tc.border
                                },
                            ),
                        );
                        if sresp.on_hover_text(hex).clicked() {
                            modal.sync_from_color(sc);
                        }
                    }
                });

                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new(
                        "Custom colors are saved as-is; low-contrast text and lines are adjusted at render time.",
                    )
                    .font(prop(9.5))
                    .color(tc.text_dim),
                );

                ui.separator();
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(!modal.hex_error, egui::Button::new("Apply"))
                        .clicked()
                    {
                        apply_hex = Some(format_hex_color(modal.color));
                    }
                    if ui.button("↺ Default color").clicked() {
                        reset_default = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel_color = true;
                    }
                });
            });

        if cancel_color {
            keep_open = false;
        }
        if let Some(hex) = apply_hex {
            self.config.tile_colors.insert(modal.tile_id.clone(), hex.clone());
            self.persist_layout(true);
            events.toast = Some((
                true,
                format!("Set '{}' color to {hex}", modal.tile_name),
            ));
        } else if reset_default {
            self.config.tile_colors.remove(&modal.tile_id);
            self.persist_layout(true);
            events.toast = Some((
                true,
                format!("Restored default color for '{}'", modal.tile_name),
            ));
        } else if keep_open {
            self.color_modal = Some(modal);
        }
    }

    // ── Options Modal (System Tray, Autostart, Legacy Config Import/Export) ─

    fn render_options_modal(
        &mut self,
        ctx: &egui::Context,
        tc: &TricorderColors,
        events: &mut TricorderFrameEvents,
    ) {
        if !self.options_modal.open {
            return;
        }
        let mut open = true;
        let mut cancel_opt = false;
        let mut save_clicked = false;
        let mut import_legacy = false;
        let mut export_legacy = false;
        let mut reset_colors = false;
        let tray_avail = is_system_tray_available();
        let legacy_path = TricorderConfig::legacy_home_path();
        let legacy_exists = legacy_path.as_ref().is_some_and(|p| p.is_file());

        egui::Window::new("Tricorder Options")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .min_width(420.0)
            .show(ctx, |ui| {
                ui.label(
                    egui::RichText::new("System Tray")
                        .font(prop(12.5))
                        .strong()
                        .color(tc.title_green),
                );
                ui.checkbox(
                    &mut self.options_modal.minimize_to_tray,
                    "Hide to system tray when minimized",
                );
                ui.checkbox(
                    &mut self.options_modal.close_to_tray,
                    "Minimize to system tray on close (×)",
                );
                if !tray_avail {
                    ui.label(
                        egui::RichText::new(
                            "Note: No native system tray detected on this platform.",
                        )
                        .font(prop(10.5))
                        .color(ensure_contrast(
                            themed_hex("#ffcc00", tc.is_light, false),
                            tc.card,
                            4.7,
                        )),
                    );
                }

                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new("Autostart")
                            .font(prop(12.5))
                            .strong()
                            .color(tc.cpu_header),
                    );
                    let status_col = match self.options_modal.autostart_kind {
                        AutostartKind::ElevatedTask => {
                            ensure_contrast(parse_hex_color("#2fd47e"), tc.card, 4.6)
                        }
                        AutostartKind::Standard => {
                            ensure_contrast(parse_hex_color("#4da3ff"), tc.card, 4.6)
                        }
                        AutostartKind::None => tc.text_dim,
                    };
                    ui.label(
                        egui::RichText::new(format!(
                            "[{}]",
                            self.options_modal.autostart_kind.badge_label()
                        ))
                        .font(mono(9.5))
                        .strong()
                        .color(status_col),
                    );
                });
                ui.checkbox(
                    &mut self.options_modal.autostart,
                    format!("Start with {}", autostart_platform_label()),
                );

                ui.add_enabled_ui(self.options_modal.autostart, |ui| {
                    ui.indent("tc_autostart_indent", |ui| {
                        ui.horizontal(|ui| {
                            ui.label("Start mode:");
                            egui::ComboBox::from_id_salt("tc_autostart_mode_cb")
                                .selected_text(self.options_modal.autostart_mode.label())
                                .width(205.0)
                                .show_ui(ui, |ui| {
                                    for &m in AutostartMode::ALL {
                                        ui.selectable_value(
                                            &mut self.options_modal.autostart_mode,
                                            m,
                                            m.label(),
                                        );
                                    }
                                });
                        });
                        ui.horizontal(|ui| {
                            ui.label("Start delay:");
                            ui.add(
                                egui::DragValue::new(&mut self.options_modal.autostart_delay_secs)
                                    .range(0..=MAX_AUTOSTART_DELAY_SECS)
                                    .speed(0.5)
                                    .suffix(" s"),
                            )
                            .on_hover_text(
                                "Wait N seconds after login before opening RustyTrace (--delay). Use Startup Apps -> Delayed Sequence to chain other apps in order.",
                            );
                            if self.options_modal.autostart_delay_secs > 0
                                && ui.small_button("Reset").clicked()
                            {
                                self.options_modal.autostart_delay_secs = 0;
                            }
                        });
                        ui.checkbox(
                            &mut self.options_modal.autostart_open_tricorder,
                            "Open directly in System Tricorder (--view tricorder)",
                        );
                        #[cfg(windows)]
                        {
                            ui.checkbox(
                                &mut self.options_modal.autostart_elevated,
                                "Start as Administrator (no UAC prompt at login)",
                            )
                            .on_hover_text(
                                "Registers an official Windows Task Scheduler logon task (\\RustyTrace, RunLevel=HighestAvailable). Requires one-time UAC confirmation when saving.",
                            );
                        }
                    });
                });

                let tray_on =
                    self.options_modal.minimize_to_tray || self.options_modal.close_to_tray;
                let hint = if !self.options_modal.autostart {
                    "RustyTrace does not start automatically at login."
                } else {
                    match self.options_modal.autostart_mode {
                        AutostartMode::Maximized => "Starts automatically as a maximized window.",
                        AutostartMode::Minimized if tray_on => {
                            "Starts hidden directly in the system tray."
                        }
                        AutostartMode::Minimized => {
                            "Starts minimized to the taskbar. Enable a tray option above to start hidden in the tray."
                        }
                        AutostartMode::Normal => {
                            "Starts automatically at the last saved window position."
                        }
                    }
                };
                let delay_suffix = if self.options_modal.autostart
                    && self.options_modal.autostart_delay_secs > 0
                {
                    format!(
                        " Waits {} s after login before opening.",
                        self.options_modal.autostart_delay_secs
                    )
                } else {
                    String::new()
                };
                let elev_suffix = if cfg!(windows)
                    && self.options_modal.autostart
                    && self.options_modal.autostart_elevated
                {
                    if tray_on {
                        " Runs elevated via Task Scheduler (\\RustyTrace); stays elevated in tray."
                    } else {
                        " Runs elevated via Task Scheduler (\\RustyTrace). Enable tray above to reopen without UAC."
                    }
                } else {
                    ""
                };
                ui.label(
                    egui::RichText::new(format!("{hint}{delay_suffix}{elev_suffix}"))
                        .font(prop(10.5))
                        .color(tc.text_muted),
                );
                #[cfg(windows)]
                if self.options_modal.autostart && self.options_modal.autostart_elevated {
                    let in_protected = std::env::current_exe()
                        .map(|p| is_path_in_protected_windows_dir(&p))
                        .unwrap_or(false);
                    if !in_protected {
                        ui.label(
                            egui::RichText::new(
                                "Security note: Executable is outside Program Files. For best protection, place RustyTrace.exe in an admin-only folder (e.g. C:\\Program Files\\RustyTrace).",
                            )
                            .font(prop(9.8))
                            .color(ensure_contrast(
                                parse_hex_color("#e6a23c"),
                                tc.card,
                                4.6,
                            )),
                        );
                    }
                }

                ui.add_space(8.0);
                ui.separator();
                ui.label(
                    egui::RichText::new("Graph Style (default: Tricorder Classic · 3s)")
                        .font(prop(11.5))
                        .strong()
                        .color(tc.title_green),
                );
                ui.horizontal(|ui| {
                    ui.label("Style:");
                    graph_style_picker(
                        ui,
                        "tc_opt_graph_style_cb",
                        &mut self.options_modal.graph_style,
                        GraphStyle::TricorderClassic,
                        140.0,
                    );
                    ui.add_space(6.0);
                    ui.label("Window:");
                    egui::ComboBox::from_id_salt("tc_opt_time_win_cb")
                        .selected_text(self.options_modal.time_window.label())
                        .width(126.0)
                        .show_ui(ui, |ui| {
                            for &w in TricorderTimeWindow::ALL {
                                let lbl = if w == TricorderTimeWindow::Live3s {
                                    format!("{} (default)", w.label())
                                } else {
                                    w.label().to_string()
                                };
                                ui.selectable_value(&mut self.options_modal.time_window, w, lbl);
                            }
                        });
                });
                if (self.options_modal.graph_style != GraphStyle::TricorderClassic
                    || self.options_modal.time_window != TricorderTimeWindow::Live3s)
                    && ui.small_button("↺ Reset graph defaults").clicked()
                {
                    self.options_modal.graph_style = GraphStyle::TricorderClassic;
                    self.options_modal.time_window = TricorderTimeWindow::Live3s;
                }

                ui.add_space(8.0);
                ui.separator();
                ui.label(
                    egui::RichText::new("Layout & Colors (compatible with ~/.tricorder_layout.json)")
                        .font(prop(11.5))
                        .strong()
                        .color(tc.text_primary),
                );
                ui.label(
                    egui::RichText::new(format!(
                        "Layout file: {}",
                        TricorderConfig::rustytrace_path().display()
                    ))
                    .font(mono(9.5))
                    .color(tc.text_dim),
                );
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            legacy_exists,
                            egui::Button::new("Import ~/.tricorder_layout.json"),
                        )
                        .on_hover_text("Read tile order, colors, and row height from ~/.tricorder_layout.json")
                        .clicked()
                    {
                        import_legacy = true;
                    }
                    if ui
                        .button("Export ~/.tricorder_layout.json")
                        .on_hover_text("Write current layout and colors to ~/.tricorder_layout.json")
                        .clicked()
                    {
                        export_legacy = true;
                    }
                });
                if !self.config.tile_colors.is_empty()
                    && ui.small_button("↺ Reset all custom tile colors").clicked()
                {
                    reset_colors = true;
                }

                if let Some(ref err) = self.options_modal.error_text {
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new(err)
                            .font(prop(10.5))
                            .color(ensure_contrast(
                                parse_hex_color("#ff5566"),
                                tc.card,
                                4.8,
                            )),
                    );
                }

                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new(
                        "CLI flags: --start-normal · --start-maximized · --start-minimized · --start-tray · --delay <secs> · --run-startup-queue · --view tricorder",
                    )
                    .font(mono(9.0))
                    .color(tc.text_dim),
                );

                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button("OK").clicked() {
                        save_clicked = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel_opt = true;
                    }
                });
            });

        if cancel_opt {
            open = false;
        }
        if import_legacy {
            if let Some(ref lp) = legacy_path {
                let imported = TricorderConfig::load_from(lp);
                self.reload_layout_from_config(imported);
                events.toast = Some((
                    true,
                    "Imported layout & colors from ~/.tricorder_layout.json".to_string(),
                ));
            }
        }
        if export_legacy {
            if let Some(ref lp) = legacy_path {
                match self.config.export_layout_to_legacy(lp) {
                    Ok(()) => {
                        events.toast = Some((
                            true,
                            "Exported layout to ~/.tricorder_layout.json".to_string(),
                        ));
                    }
                    Err(e) => {
                        self.options_modal.error_text = Some(format!("Export failed: {e}"));
                    }
                }
            }
        }
        if reset_colors {
            self.config.tile_colors.clear();
            self.persist_layout(true);
            events.toast = Some((true, "All custom tile colors reset".to_string()));
        }

        if save_clicked {
            let queue_cfg = crate::core::startup_queue::StartupQueueConfig::load_default();
            let run_queue_flag = queue_cfg.auto_run_on_login && !queue_cfg.items.is_empty();
            let want_elevated = cfg!(windows) && self.options_modal.autostart_elevated;
            let os_mismatch = self.options_modal.autostart != self.options_modal.autostart_kind.is_enabled()
                || (self.options_modal.autostart
                    && want_elevated != self.options_modal.autostart_kind.is_elevated());
            let need_os_sync = os_mismatch
                || self.options_modal.autostart != self.config.autostart
                || (self.options_modal.autostart
                    && (want_elevated != self.config.autostart_elevated
                        || self.options_modal.autostart_mode != self.config.autostart_mode
                        || self.options_modal.autostart_open_tricorder
                            != self.config.autostart_open_tricorder
                        || self.options_modal.autostart_delay_secs
                            != self.config.autostart_delay_secs));
            let sync_res = if need_os_sync {
                set_os_autostart_full(
                    self.options_modal.autostart,
                    want_elevated,
                    self.options_modal.autostart_mode,
                    self.options_modal.autostart_open_tricorder,
                    self.options_modal.autostart_delay_secs,
                    run_queue_flag,
                )
            } else {
                Ok(())
            };
            match sync_res {
                Ok(()) => {
                    self.config.minimize_to_tray = self.options_modal.minimize_to_tray;
                    self.config.close_to_tray = self.options_modal.close_to_tray;
                    self.config.autostart = self.options_modal.autostart;
                    self.config.autostart_elevated =
                        self.options_modal.autostart && want_elevated;
                    self.config.autostart_mode = self.options_modal.autostart_mode;
                    self.config.autostart_open_tricorder =
                        self.options_modal.autostart_open_tricorder;
                    self.config.autostart_delay_secs = self
                        .options_modal
                        .autostart_delay_secs
                        .min(MAX_AUTOSTART_DELAY_SECS);
                    self.config.graph_style = self.options_modal.graph_style;
                    self.config.time_window = self.options_modal.time_window;
                    let _ = self.config.save_default();
                    self.options_modal.autostart_kind = detect_os_autostart_kind();
                    events.tray_config_changed = true;
                    events.toast = Some((true, "Tricorder options saved".to_string()));
                    open = false;
                }
                Err(e) => {
                    self.options_modal.error_text =
                        Some(format!("Could not configure autostart:\n{e}"));
                }
            }
        }
        self.options_modal.open = open;
    }
}

impl Default for TricorderViewState {
    fn default() -> Self {
        Self::new()
    }
}

// ── Tile Registry Builder (exact match to `_build_tile_registry`) ───────────

fn build_tile_registry(
    hw: &TricorderHardware,
) -> (HashMap<String, TileEntry>, Vec<String>, Vec<String>) {
    struct Builder {
        tiles: HashMap<String, TileEntry>,
        ids: Vec<String>,
        default_order: Vec<String>,
    }
    impl Builder {
        fn reg(&mut self, id: String, display_name: String, kind: TileKind) {
            self.ids.push(id.clone());
            self.default_order.push(id.clone());
            self.tiles.insert(
                id,
                TileEntry {
                    display_name,
                    kind,
                },
            );
        }
        fn row(&mut self) {
            if self.default_order.last().is_some_and(|s| s != ROW_BREAK) {
                self.default_order.push(ROW_BREAK.to_string());
            }
        }
    }

    let mut b = Builder {
        tiles: HashMap::new(),
        ids: Vec::new(),
        default_order: Vec::new(),
    };

    // Row 1: CPU + RAM + CPU Power
    b.reg(
        "cpu_total".to_string(),
        "CPU Total".to_string(),
        TileKind::Metric {
            title: "CPU Total".to_string(),
            default_hex: "#00d4ff".to_string(),
            hist: SparkHistory::new(HISTORY_LEN_3S),
            display_text: "0%".to_string(),
            detail: String::new(),
            total_gb: None,
        },
    );
    let ram_label = format!("{} RAM", hw.ram_type);
    b.reg(
        "ram".to_string(),
        ram_label.clone(),
        TileKind::Metric {
            title: ram_label,
            default_hex: "#ff007f".to_string(),
            hist: SparkHistory::new(HISTORY_LEN_3S),
            display_text: "0.0/0.0 GB".to_string(),
            detail: String::new(),
            total_gb: None,
        },
    );
    if hw.supports_cpu_power_tile {
        b.reg(
            "cpu_power".to_string(),
            "CPU · Power".to_string(),
            TileKind::Power {
                title: "CPU · Power".to_string(),
                default_hex: "#ffcc00".to_string(),
                baseline_watts: 250.0,
                peak_watts: 250.0,
                last_watts: None,
                hist: SparkHistory::new(HISTORY_LEN_3S),
            },
        );
    }

    // Row 2+: Discrete GPUs (one row per GPU)
    if !hw.dgpus.is_empty() {
        b.row();
        for (gi, g) in hw.dgpus.iter().enumerate() {
            let pal = GPU_PALETTES[gi % GPU_PALETTES.len()];
            let sn = short_gpu_name(&g.name);
            b.reg(
                format!("gpu_{gi}_total"),
                format!("{sn} · GPU"),
                TileKind::Metric {
                    title: format!("{sn} · GPU"),
                    default_hex: pal[3].to_string(),
                    hist: SparkHistory::new(HISTORY_LEN_3S),
                    display_text: "0%".to_string(),
                    detail: String::new(),
                    total_gb: None,
                },
            );
            b.reg(
                format!("gpu_{gi}_3d"),
                format!("{sn} · 3D / Compute"),
                TileKind::Gpu3dCompute {
                    gpu_name: sn.clone(),
                    palette: pal,
                    hist_3d: SparkHistory::new(HISTORY_LEN_3S),
                    hist_cmp: SparkHistory::new(HISTORY_LEN_3S),
                    source_note: String::new(),
                },
            );
            b.reg(
                format!("gpu_{gi}_copy"),
                format!("{sn} · Copy"),
                TileKind::GpuCopy {
                    gpu_name: sn.clone(),
                    palette: pal,
                    hist_c0: SparkHistory::new(HISTORY_LEN_3S),
                    hist_c1: SparkHistory::new(HISTORY_LEN_3S),
                },
            );
            b.reg(
                format!("gpu_{gi}_codec"),
                format!("{sn} · Video Codec"),
                TileKind::GpuCodec {
                    gpu_name: sn.clone(),
                    palette: pal,
                    hist_codec: SparkHistory::new(HISTORY_LEN_3S),
                },
            );
            b.reg(
                format!("gpu_{gi}_vram"),
                format!("{sn} · VRAM"),
                TileKind::Metric {
                    title: format!("{sn} · VRAM"),
                    default_hex: pal[3].to_string(),
                    hist: SparkHistory::new(HISTORY_LEN_3S),
                    display_text: format!("0.0/{:.0} GB", g.vram_total_gb),
                    detail: String::new(),
                    total_gb: (g.vram_total_gb > 0.0).then_some(g.vram_total_gb as f32),
                },
            );
            b.reg(
                format!("gpu_{gi}_power"),
                format!("{sn} · Power"),
                TileKind::Power {
                    title: format!("{sn} · Power"),
                    default_hex: pal[2].to_string(),
                    baseline_watts: 350.0,
                    peak_watts: 350.0,
                    last_watts: None,
                    hist: SparkHistory::new(HISTORY_LEN_3S),
                },
            );
            if gi + 1 < hw.dgpus.len() {
                b.row();
            }
        }
    }

    // iGPU row (only when actual iGPU hardware exists!)
    if hw.has_igpu {
        b.row();
        b.reg(
            "igpu".to_string(),
            "iGPU".to_string(),
            TileKind::Metric {
                title: "iGPU".to_string(),
                default_hex: "#0055ff".to_string(),
                hist: SparkHistory::new(HISTORY_LEN_3S),
                display_text: "0%".to_string(),
                detail: String::new(),
                total_gb: None,
            },
        );
    }

    // Drives row
    if !hw.drives.is_empty() {
        b.row();
        for d in &hw.drives {
            b.reg(
                format!("drive_{}", d.key),
                format!("Drive {}", d.label),
                TileKind::Drive {
                    label: d.label.clone(),
                    peak_mbps: 100.0,
                    last_read: 0.0,
                    last_write: 0.0,
                    hist_r: SparkHistory::new(HISTORY_LEN_3S),
                    hist_w: SparkHistory::new(HISTORY_LEN_3S),
                },
            );
        }
    }

    (b.tiles, b.ids, b.default_order)
}

fn update_power_tile(kind: &mut TileKind, watts: Option<f32>, now_ms: u64) {
    let TileKind::Power {
        baseline_watts,
        peak_watts,
        last_watts,
        hist,
        ..
    } = kind
    else {
        return;
    };
    let Some(w) = watts.filter(|v| v.is_finite() && *v >= 0.0) else {
        // Absence is NOT 0 W — leave sparkline history untouched and display "k.A.".
        *last_watts = None;
        return;
    };
    let target = (*baseline_watts).max(w * 1.15);
    if target > *peak_watts {
        *peak_watts = (target / 25.0).ceil() * 25.0;
    } else {
        *peak_watts = (*baseline_watts).max(*peak_watts * 0.9995);
    }
    *last_watts = Some(w);
    hist.push_with_raw((w / *peak_watts * 100.0).clamp(0.0, 100.0), w, now_ms);
}

// ── Custom Vector Painters ──────────────────────────────────────────────────

fn format_raw_unit(raw: f32, unit: SparkHoverUnit) -> String {
    match unit {
        SparkHoverUnit::Percent => format!("{:.1}%", raw.clamp(0.0, 100.0)),
        SparkHoverUnit::Watts(_) => {
            if raw >= 100.0 {
                format!("{raw:.0} W")
            } else {
                format!("{raw:.1} W")
            }
        }
        SparkHoverUnit::Gb(total_gb) => {
            let p = raw.clamp(0.0, 100.0);
            let used = p / 100.0 * total_gb;
            format!("{used:.1} GB ({p:.0}%)")
        }
        SparkHoverUnit::Mbps(_) => fmt_mbps(raw.max(0.0)),
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_tricorder_sparkline(
    painter: &egui::Painter,
    rect: Rect,
    hist: &SparkHistory,
    color: Color32,
    tc: &TricorderColors,
    style: GraphStyle,
    window: TricorderTimeWindow,
    hover_pos: Option<Pos2>,
    unit: SparkHoverUnit,
) {
    if rect.width() < 4.0 || rect.height() < 3.0 {
        return;
    }
    let p = painter.with_clip_rect(rect);
    p.rect_filled(rect, Rounding::ZERO, tc.graph_bg);
    // Guarantee sparklines, hover dots & tooltip borders never disappear (e.g. #ffffff on light cards).
    let stroke_col = ensure_contrast(color, tc.graph_bg, 3.2);
    let pill_border = ensure_contrast(color, tc.card, 3.2);

    let mut opts = SeriesOpts {
        is_light: tc.is_light,
        crt_glow: tc.crt_glow,
        stroke_width: if rect.height() < 22.0 { 1.45 } else { 1.85 },
        fill_alpha: if tc.is_light { 74 } else { 64 },
        show_endpoint_dot: rect.height() >= 22.0,
        series_slot: (0, 1),
        avg_primary: false,
    };

    if window == TricorderTimeWindow::Live3s {
        paint_plot_grid(&p, rect, tc.graph_grid, style, false);
        let data = hist.slice_3s();
        if data.len() < 2 {
            return;
        }
        paint_series_styled(&p, rect, &data, 100.0, stroke_col, style, opts);

        if let Some(hp) = hover_pos {
            if rect.contains(hp) {
                let frac = ((hp.x - rect.min.x) / rect.width().max(1.0)).clamp(0.0, 1.0);
                let idx = ((frac * (data.len() - 1) as f32).round() as usize).min(data.len() - 1);
                let latest_ts = hist.ts_3s.back().copied().unwrap_or(0);
                let sample_ts = hist.ts_3s.get(idx).copied().unwrap_or(0);
                let age_secs = if latest_ts > 0 && sample_ts > 0 {
                    latest_ts.saturating_sub(sample_ts) as f32 / 1000.0
                } else {
                    (1.0 - idx as f32 / (data.len() - 1) as f32) * window.total_seconds()
                };
                // Use true stored raw value (never affected by decaying peak_watts / peak_mbps!)
                let raw_v = hist.raw_3s.get(idx).copied().unwrap_or(data[idx]);
                let label = format!(
                    "{} · {}",
                    format_raw_unit(raw_v, unit),
                    format_age_short(age_secs)
                );
                // Render guide line & dot inside plot rect, tooltip on unclipped foreground
                // layer so compact CPU core cells never crop the readout.
                let tip_painter = painter
                    .ctx()
                    .layer_painter(LayerId::new(Order::Tooltip, Id::new("tc_live3s_hover_tip")));
                paint_hover_crosshair(
                    &tip_painter,
                    rect,
                    hp,
                    &data,
                    100.0,
                    pill_border,
                    &label,
                    tc.card,
                    tc.text_primary,
                    tc.text_muted,
                );
            }
        }
        return;
    }

    // Timestamp-accurate, anti-aliased windows (30s / 120s / 5m) & TMOG Logarithmic full-session!
    // Uses continuous time-interval overlap resampling + `avg_primary` with a delicate peak veil
    // so 30 Hz quantized Windows CPU ticks glide smoothly instead of strobing bottom-to-top.
    let is_log = window.is_logarithmic();
    let mode = if is_log {
        TimeAxisMode::Logarithmic
    } else {
        TimeAxisMode::Linear
    };

    // Reserve a crisp micro time-axis footer on larger tiles (CPU Gesamt, RAM, GPU, Power).
    let show_axis_footer = rect.height() >= 44.0 && rect.width() >= 120.0;
    let footer_h = if show_axis_footer { 12.0 } else { 0.0 };
    let plot_rect = Rect::from_min_max(
        rect.min,
        Pos2::new(rect.max.x, (rect.max.y - footer_h).max(rect.min.y + 4.0)),
    );
    let footer_bg = if tc.is_light {
        blend_over(Color32::from_rgba_unmultiplied(15, 28, 52, 10), tc.graph_bg)
    } else {
        blend_over(Color32::from_rgba_unmultiplied(0, 0, 0, 58), tc.graph_bg)
    };
    let axis_label_col = ensure_contrast(tc.text_dim, footer_bg, 4.5);

    let snap = hist.log_raw.snapshot();
    let cols = (plot_rect.width() * 0.65).round().clamp(24.0, 260.0) as usize;
    let proj = snap.project_antialiased(
        mode,
        window.total_seconds(),
        TRICORDER_LOG_MIN_SPAN_SECS,
        TRICORDER_LOG_KNEE_SECS,
        cols,
    );
    let max_v = match unit {
        SparkHoverUnit::Percent | SparkHoverUnit::Gb(_) => 100.0_f32,
        SparkHoverUnit::Watts(pk) => pk.max(proj.visible_peak * 1.05).max(1.0),
        SparkHoverUnit::Mbps(pk) => pk.max(proj.visible_peak * 1.05).max(1.0),
    };

    // Subtle visual distinction between compressed historical zone (left) & live 0..6s zone (right).
    if is_log && proj.recorded_span_secs > TRICORDER_LOG_KNEE_SECS * 0.5 {
        let knee_u = log_age_to_u(
            TRICORDER_LOG_KNEE_SECS,
            proj.display_span_secs,
            proj.knee_secs,
        );
        if knee_u > 0.06 && knee_u < 0.94 {
            let kx = plot_rect.min.x + knee_u * plot_rect.width();
            let hist_shade = if tc.is_light {
                Color32::from_rgba_unmultiplied(15, 32, 64, 11)
            } else {
                Color32::from_rgba_unmultiplied(4, 8, 18, 44)
            };
            p.rect_filled(
                Rect::from_min_max(plot_rect.min, Pos2::new(kx, plot_rect.max.y)),
                Rounding::ZERO,
                hist_shade,
            );
            p.rect_filled(
                Rect::from_min_max(Pos2::new(kx, plot_rect.min.y), plot_rect.max),
                Rounding::ZERO,
                with_alpha(stroke_col, if tc.is_light { 7 } else { 8 }),
            );
            // Delicate vertical dashed knee hairline
            let dash_col = with_alpha(stroke_col, if tc.is_light { 76 } else { 64 });
            let mut dy = plot_rect.min.y + 1.0;
            while dy < plot_rect.max.y {
                let y_end = (dy + 2.5).min(plot_rect.max.y);
                p.line_segment(
                    [Pos2::new(kx, dy), Pos2::new(kx, y_end)],
                    Stroke::new(0.8_f32, dash_col),
                );
                dy += 5.0;
            }
        }
    }

    if show_axis_footer {
        let axis_rect = Rect::from_min_max(Pos2::new(rect.min.x, plot_rect.max.y), rect.max);
        p.rect_filled(axis_rect, Rounding::ZERO, footer_bg);
        p.line_segment(
            [
                Pos2::new(rect.min.x, plot_rect.max.y),
                Pos2::new(rect.max.x, plot_rect.max.y),
            ],
            Stroke::new(0.75_f32, with_alpha(tc.graph_grid, 185)),
        );
    }

    paint_log_plot_grid(
        &p,
        plot_rect,
        tc.graph_grid,
        axis_label_col,
        style,
        mode,
        proj.display_span_secs,
        proj.knee_secs,
        false,
        show_axis_footer.then_some(rect.max.y - 1.0),
        None,
        None,
    );

    opts.avg_primary = true;
    opts.stroke_width = if plot_rect.height() < 20.0 {
        1.4
    } else if plot_rect.height() < 34.0 {
        1.6
    } else {
        1.85
    };
    opts.fill_alpha = if tc.is_light { 68 } else { 58 };
    opts.show_endpoint_dot = plot_rect.height() >= 18.0;
    paint_projected_series_styled(&p, plot_rect, &proj, max_v, stroke_col, style, opts);

    // Subtle top-left Peak badge on spacious tiles so session spike stays visible at a glance.
    if plot_rect.height() >= 34.0 && plot_rect.width() >= 140.0 && proj.visible_peak > 0.5 {
        let pk_txt = format!("Pk {}", format_raw_unit(proj.visible_peak, unit));
        let chip_bg = blend_over(
            with_alpha(tc.card, if tc.is_light { 215 } else { 188 }),
            tc.graph_bg,
        );
        let chip_fg = ensure_contrast(tc.text_muted, chip_bg, 4.6);
        let g = p.layout_no_wrap(pk_txt, mono(8.4), chip_fg);
        let pad = Vec2::new(3.5, 1.0);
        let cr = Rect::from_min_size(
            Pos2::new(plot_rect.min.x + 3.0, plot_rect.min.y + 2.5),
            g.size() + pad * 2.0,
        );
        p.rect_filled(cr, Rounding::same(2.5), chip_bg);
        p.rect_stroke(
            cr,
            Rounding::same(2.5),
            Stroke::new(0.6_f32, with_alpha(stroke_col, 70)),
        );
        p.galley(cr.min + pad, g, chip_fg);
    }

    // Crisp micro frame around the sparkline container
    p.rect_stroke(
        rect,
        Rounding::same(1.5),
        Stroke::new(
            0.75_f32,
            with_alpha(tc.graph_grid, if tc.is_light { 165 } else { 130 }),
        ),
    );

    if let Some(hp) = hover_pos {
        if plot_rect.contains(hp) {
            let mouse_u = ((hp.x - plot_rect.min.x) / plot_rect.width().max(1.0)).clamp(0.0, 1.0);
            if let Some(pt) = proj.nearest(mouse_u) {
                let x = plot_rect.min.x + pt.u * plot_rect.width();
                let norm_avg = (pt.avg / max_v.max(0.0001)).clamp(0.0, 1.0);
                let norm_max = (pt.max / max_v.max(0.0001)).clamp(0.0, 1.0);
                let ya = plot_rect.max.y - norm_avg * plot_rect.height();
                let ym = plot_rect.max.y - norm_max * plot_rect.height();
                let pos_avg = Pos2::new(x, ya);
                let has_peak_gap = pt.is_compressed() && (pt.max - pt.avg) > 0.8;

                p.line_segment(
                    [Pos2::new(x, plot_rect.min.y), Pos2::new(x, plot_rect.max.y)],
                    Stroke::new(1.0_f32, with_alpha(tc.text_muted, 145)),
                );
                if has_peak_gap && (ya - ym) > 2.0 {
                    p.line_segment(
                        [Pos2::new(x, ym), Pos2::new(x, ya)],
                        Stroke::new(1.4_f32, with_alpha(stroke_col, 130)),
                    );
                    p.circle_stroke(
                        Pos2::new(x, ym),
                        2.3,
                        Stroke::new(1.1_f32, with_alpha(stroke_col, 220)),
                    );
                }
                p.circle_filled(pos_avg, 2.9, stroke_col);
                p.circle_stroke(pos_avg, 4.2, Stroke::new(1.0_f32, tc.text_primary));

                // Render tooltip on unclipped foreground tooltip layer so compact CPU core cells
                // never crop or hide the readout!
                let t = format_age_short(pt.age_mid_secs());
                let label = if pt.is_compressed() && (pt.max - pt.avg).abs() > 0.25 {
                    format!(
                        "Avg {} · Peak {} · {t}",
                        format_raw_unit(pt.avg, unit),
                        format_raw_unit(pt.max, unit)
                    )
                } else {
                    format!("{} · {t}", format_raw_unit(pt.avg, unit))
                };
                let tip_painter = painter
                    .ctx()
                    .layer_painter(LayerId::new(Order::Tooltip, Id::new("tc_log_hover_tip")));
                let screen = painter.ctx().screen_rect().shrink(6.0);
                let galley = tip_painter.layout_no_wrap(label, mono(9.5), tc.text_primary);
                let pad = Vec2::new(6.0, 2.5);
                let size = galley.size() + pad * 2.0;
                let mut tx = pos_avg.x + 9.0;
                if tx + size.x > screen.max.x {
                    tx = pos_avg.x - size.x - 9.0;
                }
                let mut ty = pos_avg.y - size.y - 6.0;
                if ty < screen.min.y {
                    ty = pos_avg.y + 8.0;
                }
                let r = Rect::from_min_size(
                    Pos2::new(
                        tx.clamp(screen.min.x, (screen.max.x - size.x).max(screen.min.x)),
                        ty.clamp(screen.min.y, (screen.max.y - size.y).max(screen.min.y)),
                    ),
                    size,
                );
                tip_painter.rect_filled(r, Rounding::same(4.0), with_alpha(tc.card, 246));
                tip_painter.rect_stroke(r, Rounding::same(4.0), Stroke::new(1.0_f32, pill_border));
                tip_painter.galley(r.min + pad, galley, tc.text_primary);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_tile(
    painter: egui::Painter,
    rect: Rect,
    entry: &TileEntry,
    tc: &TricorderColors,
    accent_hex: &str,
    is_custom: bool,
    edit_mode: bool,
    is_drag_src: bool,
    drop_bar: Option<bool>,
    style: GraphStyle,
    window: TricorderTimeWindow,
    hover_pos: Option<Pos2>,
) {
    let accent_raw = themed_hex(accent_hex, tc.is_light, is_custom);
    let accent_col = ensure_contrast(accent_raw, tc.card, 4.6);
    let top_bar_col = if edit_mode {
        tc.edit_accent
    } else {
        ensure_contrast(accent_raw, tc.card, 2.6)
    };
    let border_col = if edit_mode { tc.border_edit } else { tc.border };
    let card_bg = if is_drag_src {
        with_alpha(tc.card, 110)
    } else {
        tc.card
    };

    painter.rect_filled(rect, Rounding::same(6.0), card_bg);
    painter.rect_stroke(rect, Rounding::same(6.0), Stroke::new(1.0_f32, border_col));

    // Signature 3px coloured top accent bar clipped to rounded corners
    let top_bar = Rect::from_min_max(
        Pos2::new(rect.min.x + 1.0, rect.min.y),
        Pos2::new(rect.max.x - 1.0, rect.min.y + 3.0),
    );
    painter.rect_filled(
        top_bar,
        Rounding {
            nw: 5.0,
            ne: 5.0,
            sw: 0.0,
            se: 0.0,
        },
        top_bar_col,
    );

    let compact_h = rect.height() < 56.0;
    let pad_x = 7.0f32;
    let pad_top = if compact_h { 5.0 } else { 7.0 };
    let pad_bot = if compact_h { 3.0 } else { 5.0 };
    // Avoid overlapping the ↵ and × edit overlay buttons in header
    let hdr_left = rect.min.x + if edit_mode { 24.0 } else { pad_x };
    let hdr_right = rect.max.x - if edit_mode { 24.0 } else { pad_x };
    let hdr_h = if compact_h { 14.0 } else { 18.0 };
    let title_fs = if compact_h { 10.5 } else { 12.0 };
    let val_fs = if compact_h { 10.5 } else { 12.5 };

    let content_top = rect.min.y + pad_top + hdr_h + 2.0;
    let content_rect = Rect::from_min_max(
        Pos2::new(rect.min.x + pad_x, content_top),
        Pos2::new(rect.max.x - pad_x, rect.max.y - pad_bot),
    );
    let hdr_cy = rect.min.y + pad_top + hdr_h * 0.5;

    match &entry.kind {
        TileKind::Metric {
            title,
            hist,
            display_text,
            total_gb,
            ..
        } => {
            let val_g = painter.layout_no_wrap(display_text.clone(), mono(val_fs), tc.text_muted);
            let max_title_w = (hdr_right - hdr_left - val_g.size().x - 6.0).max(16.0);
            paint_clipped_text(
                &painter,
                Pos2::new(hdr_left, hdr_cy),
                max_title_w,
                title,
                prop(title_fs),
                accent_col,
                true,
            );
            painter.galley(
                Pos2::new(hdr_right - val_g.size().x, hdr_cy - val_g.size().y * 0.5),
                val_g,
                tc.text_muted,
            );
            let unit = match *total_gb {
                Some(gb) if gb > 0.0 => SparkHoverUnit::Gb(gb),
                _ => SparkHoverUnit::Percent,
            };
            paint_tricorder_sparkline(
                &painter,
                content_rect,
                hist,
                accent_col,
                tc,
                style,
                window,
                hover_pos,
                unit,
            );
        }
        TileKind::Power {
            title,
            peak_watts,
            last_watts,
            hist,
            ..
        } => {
            let val_str = match *last_watts {
                Some(w) if w >= 100.0 => format!("{w:.0} W"),
                Some(w) => format!("{w:.1} W"),
                None => "N/A".to_string(),
            };
            let val_g = painter.layout_no_wrap(val_str, mono(val_fs), accent_col);
            let eff_scale = if window.is_logarithmic() {
                peak_watts.max(hist.log_raw.all_time_peak() * 1.05).max(1.0)
            } else {
                *peak_watts
            };
            let scale_str = format!("Scale {eff_scale:.0} W");
            let scale_g = painter.layout_no_wrap(scale_str, mono(9.5), tc.text_dim);
            let show_scale = (hdr_right - hdr_left) > (val_g.size().x + scale_g.size().x + 95.0);
            let reserved_r = val_g.size().x + if show_scale { scale_g.size().x + 12.0 } else { 6.0 };
            let max_title_w = (hdr_right - hdr_left - reserved_r).max(16.0);

            paint_clipped_text(
                &painter,
                Pos2::new(hdr_left, hdr_cy),
                max_title_w,
                title,
                prop(title_fs),
                accent_col,
                true,
            );
            if show_scale {
                painter.galley(
                    Pos2::new(
                        hdr_right - val_g.size().x - scale_g.size().x - 8.0,
                        hdr_cy - scale_g.size().y * 0.5,
                    ),
                    scale_g,
                    tc.text_dim,
                );
            }
            painter.galley(
                Pos2::new(hdr_right - val_g.size().x, hdr_cy - val_g.size().y * 0.5),
                val_g,
                accent_col,
            );
            paint_tricorder_sparkline(
                &painter,
                content_rect,
                hist,
                accent_col,
                tc,
                style,
                window,
                hover_pos,
                SparkHoverUnit::Watts(*peak_watts),
            );
        }
        TileKind::Gpu3dCompute {
            gpu_name,
            palette,
            hist_3d,
            hist_cmp,
            ..
        } => {
            let c0 = ensure_contrast(
                if is_custom {
                    accent_raw
                } else {
                    themed_hex(palette[0], tc.is_light, false)
                },
                tc.card,
                4.6,
            );
            let c1 = ensure_contrast(
                if is_custom {
                    accent_raw
                } else {
                    themed_hex(palette[1], tc.is_light, false)
                },
                tc.card,
                4.6,
            );
            let icon_r = Rect::from_center_size(Pos2::new(hdr_left + 6.0, hdr_cy), Vec2::splat(12.0));
            paint_vec_icon(&painter, icon_r, VecIcon::Gamepad, c0);
            paint_clipped_text(
                &painter,
                Pos2::new(hdr_left + 16.0, hdr_cy),
                (hdr_right - hdr_left - 18.0).max(16.0),
                &format!("{gpu_name} · 3D / Compute"),
                prop(title_fs),
                c0,
                true,
            );
            paint_dual_mini_rows(
                &painter,
                content_rect,
                tc,
                ("3D", hist_3d, c0, format!("{}%", hist_3d.latest() as u32)),
                ("Cmp", hist_cmp, c1, format!("{}%", hist_cmp.latest() as u32)),
                26.0,
                32.0,
                style,
                window,
                hover_pos,
                SparkHoverUnit::Percent,
            );
        }
        TileKind::GpuCopy {
            gpu_name,
            palette,
            hist_c0,
            hist_c1,
        } => {
            let c0 = ensure_contrast(
                if is_custom {
                    accent_raw
                } else {
                    themed_hex(palette[1], tc.is_light, false)
                },
                tc.card,
                4.6,
            );
            let c1 = ensure_contrast(
                if is_custom {
                    accent_raw
                } else {
                    themed_hex(palette[2], tc.is_light, false)
                },
                tc.card,
                4.6,
            );
            let icon_r = Rect::from_center_size(Pos2::new(hdr_left + 6.0, hdr_cy), Vec2::splat(12.0));
            paint_vec_icon(&painter, icon_r, VecIcon::Copy, c0);
            paint_clipped_text(
                &painter,
                Pos2::new(hdr_left + 16.0, hdr_cy),
                (hdr_right - hdr_left - 18.0).max(16.0),
                &format!("{gpu_name} · Copy"),
                prop(title_fs),
                c0,
                true,
            );
            paint_dual_mini_rows(
                &painter,
                content_rect,
                tc,
                ("Cp0", hist_c0, c0, format!("{}%", hist_c0.latest() as u32)),
                ("Cp1", hist_c1, c1, format!("{}%", hist_c1.latest() as u32)),
                26.0,
                32.0,
                style,
                window,
                hover_pos,
                SparkHoverUnit::Percent,
            );
        }
        TileKind::GpuCodec {
            gpu_name,
            palette,
            hist_codec,
        } => {
            let c = ensure_contrast(
                if is_custom {
                    accent_raw
                } else {
                    themed_hex(palette[3], tc.is_light, false)
                },
                tc.card,
                4.6,
            );
            let icon_r = Rect::from_center_size(Pos2::new(hdr_left + 6.0, hdr_cy), Vec2::splat(12.0));
            paint_vec_icon(&painter, icon_r, VecIcon::Film, c);
            paint_clipped_text(
                &painter,
                Pos2::new(hdr_left + 16.0, hdr_cy),
                (hdr_right - hdr_left - 18.0).max(16.0),
                &format!("{gpu_name} · Video Codec"),
                prop(title_fs),
                c,
                true,
            );
            paint_single_mini_row(
                &painter,
                content_rect,
                tc,
                "Codec",
                hist_codec,
                c,
                &format!("{}%", hist_codec.latest() as u32),
                38.0,
                32.0,
                style,
                window,
                hover_pos,
                SparkHoverUnit::Percent,
            );
        }
        TileKind::Drive {
            label,
            peak_mbps,
            last_read,
            last_write,
            hist_r,
            hist_w,
        } => {
            let r_col = ensure_contrast(
                if is_custom {
                    accent_raw
                } else {
                    themed_hex(DRIVE_R_COLOR, tc.is_light, false)
                },
                tc.card,
                4.6,
            );
            let w_col = ensure_contrast(
                if is_custom {
                    accent_raw
                } else {
                    themed_hex(DRIVE_W_COLOR, tc.is_light, false)
                },
                tc.card,
                4.6,
            );
            let peak_txt = format!("↑{}", fmt_mbps(*peak_mbps));
            let peak_g = painter.layout_no_wrap(peak_txt, mono(9.8), tc.text_dim);
            let icon_r = Rect::from_center_size(Pos2::new(hdr_left + 6.0, hdr_cy), Vec2::splat(12.0));
            paint_vec_icon(&painter, icon_r, VecIcon::Drive, r_col);
            let max_title_w = (hdr_right - hdr_left - 18.0 - peak_g.size().x - 6.0).max(14.0);
            paint_clipped_text(
                &painter,
                Pos2::new(hdr_left + 16.0, hdr_cy),
                max_title_w,
                label,
                prop(title_fs),
                r_col,
                true,
            );
            painter.galley(
                Pos2::new(hdr_right - peak_g.size().x, hdr_cy - peak_g.size().y * 0.5),
                peak_g,
                tc.text_dim,
            );
            paint_dual_mini_rows(
                &painter,
                content_rect,
                tc,
                ("R", hist_r, r_col, fmt_mbps(*last_read)),
                ("W", hist_w, w_col, fmt_mbps(*last_write)),
                14.0,
                62.0,
                style,
                window,
                hover_pos,
                SparkHoverUnit::Mbps(*peak_mbps),
            );
        }
    }

    // Drop insertion vertical indicator bar (left or right edge)
    if let Some(before) = drop_bar {
        let x = if before {
            rect.min.x + 2.0
        } else {
            rect.max.x - 2.0
        };
        painter.line_segment(
            [Pos2::new(x, rect.min.y + 3.0), Pos2::new(x, rect.max.y - 3.0)],
            Stroke::new(3.5_f32, tc.edit_accent),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_single_mini_row(
    painter: &egui::Painter,
    rect: Rect,
    tc: &TricorderColors,
    label: &str,
    hist: &SparkHistory,
    color: Color32,
    val_text: &str,
    lbl_w: f32,
    val_w: f32,
    style: GraphStyle,
    window: TricorderTimeWindow,
    hover_pos: Option<Pos2>,
    unit: SparkHoverUnit,
) {
    if rect.height() < 4.0 || rect.width() < 20.0 {
        return;
    }
    let show_labels = rect.width() > (lbl_w + val_w + 30.0);
    let lw = if show_labels { lbl_w } else { 0.0 };
    let vw = if show_labels { val_w } else { 0.0 };
    let fs = if rect.height() < 15.0 { 9.0 } else { 10.5 };
    let cy = rect.center().y;

    if show_labels {
        painter.text(
            Pos2::new(rect.min.x, cy),
            Align2::LEFT_CENTER,
            label,
            mono(fs),
            color,
        );
        painter.text(
            Pos2::new(rect.max.x, cy),
            Align2::RIGHT_CENTER,
            val_text,
            mono(fs),
            color,
        );
    }
    let spark_rect = Rect::from_min_max(
        Pos2::new(rect.min.x + lw + if show_labels { 4.0 } else { 0.0 }, rect.min.y),
        Pos2::new(rect.max.x - vw - if show_labels { 4.0 } else { 0.0 }, rect.max.y),
    );
    paint_tricorder_sparkline(
        painter, spark_rect, hist, color, tc, style, window, hover_pos, unit,
    );
}

#[allow(clippy::too_many_arguments)]
fn paint_dual_mini_rows(
    painter: &egui::Painter,
    rect: Rect,
    tc: &TricorderColors,
    top: (&str, &SparkHistory, Color32, String),
    bot: (&str, &SparkHistory, Color32, String),
    lbl_w: f32,
    val_w: f32,
    style: GraphStyle,
    window: TricorderTimeWindow,
    hover_pos: Option<Pos2>,
    unit: SparkHoverUnit,
) {
    if rect.height() < 8.0 {
        return;
    }
    let gap = if rect.height() < 26.0 { 1.5 } else { 3.0 };
    let half = ((rect.height() - gap) * 0.5).max(3.0);
    let r_top = Rect::from_min_size(rect.min, Vec2::new(rect.width(), half));
    let r_bot = Rect::from_min_size(
        Pos2::new(rect.min.x, rect.min.y + half + gap),
        Vec2::new(rect.width(), (rect.height() - half - gap).max(3.0)),
    );
    paint_single_mini_row(
        painter, r_top, tc, top.0, top.1, top.2, &top.3, lbl_w, val_w, style, window, hover_pos,
        unit,
    );
    paint_single_mini_row(
        painter, r_bot, tc, bot.0, bot.1, bot.2, &bot.3, lbl_w, val_w, style, window, hover_pos,
        unit,
    );
}

fn paint_clipped_text(
    painter: &egui::Painter,
    pos_left_center: Pos2,
    max_width: f32,
    text: &str,
    font: egui::FontId,
    color: Color32,
    bold_sim: bool,
) {
    let galley = painter.layout_no_wrap(text.to_string(), font.clone(), color);
    let clip = Rect::from_min_size(
        Pos2::new(pos_left_center.x, pos_left_center.y - galley.size().y * 0.65),
        Vec2::new(max_width.max(4.0), galley.size().y * 1.3),
    );
    let cp = painter.with_clip_rect(clip);
    let draw_pos = Pos2::new(pos_left_center.x, pos_left_center.y - galley.size().y * 0.5);
    cp.galley(draw_pos, galley, color);
    if bold_sim {
        let g2 = painter.layout_no_wrap(text.to_string(), font, with_alpha(color, 130));
        cp.galley(draw_pos + Vec2::new(0.45, 0.0), g2, with_alpha(color, 130));
    }
}

fn tile_tooltip(entry: &TileEntry) -> String {
    match &entry.kind {
        TileKind::Metric {
            title,
            display_text,
            detail,
            ..
        } => {
            if detail.is_empty() {
                format!("{title}: {display_text}")
            } else {
                detail.clone()
            }
        }
        TileKind::Power {
            title,
            peak_watts,
            last_watts,
            ..
        } => match *last_watts {
            Some(w) => format!("{title}: {w:.1} W\nScale: {peak_watts:.0} W"),
            None => format!("{title}: N/A (sensor unavailable on this system)"),
        },
        TileKind::Gpu3dCompute {
            gpu_name,
            hist_3d,
            hist_cmp,
            source_note,
            ..
        } => format!(
            "{gpu_name} · 3D / Compute\n3D: {:.1}% · Compute: {:.1}%{}",
            hist_3d.latest(),
            hist_cmp.latest(),
            if source_note.is_empty() {
                String::new()
            } else {
                format!("\nSource: {source_note}")
            }
        ),
        TileKind::GpuCopy {
            gpu_name,
            hist_c0,
            hist_c1,
            ..
        } => format!(
            "{gpu_name} · Copy Engines\nCp0: {:.1}% · Cp1: {:.1}%",
            hist_c0.latest(),
            hist_c1.latest()
        ),
        TileKind::GpuCodec {
            gpu_name,
            hist_codec,
            ..
        } => format!("{gpu_name} · Video Codec: {:.1}%", hist_codec.latest()),
        TileKind::Drive {
            label,
            peak_mbps,
            last_read,
            last_write,
            ..
        } => format!(
            "Drive {label}\nRead:  {}\nWrite: {}\nScale: ↑{}",
            fmt_mbps(*last_read),
            fmt_mbps(*last_write),
            fmt_mbps(*peak_mbps)
        ),
    }
}

// ── Edit-Mode Drop Zones ────────────────────────────────────────────────────

fn paint_row_append_zone(
    ui: &mut egui::Ui,
    tc: &TricorderColors,
    width: f32,
    height: f32,
    dragging: bool,
    ptr_pos: Option<Pos2>,
) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let hovered = dragging && ptr_pos.is_some_and(|p| rect.contains(p));
    let p = ui.painter();
    let inner = rect.shrink(1.5);
    if hovered {
        p.rect_filled(inner, Rounding::same(4.0), with_alpha(tc.edit_accent, 48));
        p.rect_stroke(inner, Rounding::same(4.0), Stroke::new(2.0_f32, tc.edit_accent));
        p.text(inner.center(), Align2::CENTER_CENTER, "+", mono(14.0), tc.edit_accent);
    } else {
        paint_dashed_rect(p, inner, tc.drop_border, 4.0, 3.0);
        p.text(inner.center(), Align2::CENTER_CENTER, "+", mono(13.0), tc.drop_text);
    }
    if !dragging {
        resp.on_hover_text("Drop a tile here to append it to this row");
    }
    hovered
}

fn paint_inter_row_drop_zone(
    ui: &mut egui::Ui,
    tc: &TricorderColors,
    width: f32,
    height: f32,
    dragging: bool,
    ptr_pos: Option<Pos2>,
) -> bool {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let hit = rect.expand2(Vec2::new(0.0, 2.0));
    let hovered = dragging && ptr_pos.is_some_and(|p| hit.contains(p));
    let p = ui.painter();
    let y = rect.center().y;
    if hovered {
        p.line_segment(
            [Pos2::new(rect.min.x, y), Pos2::new(rect.max.x, y)],
            Stroke::new(2.0_f32, tc.edit_accent),
        );
        let pill = Rect::from_center_size(rect.center(), Vec2::new(108.0, height.max(13.0)));
        p.rect_filled(pill, Rounding::same(3.0), tc.bg);
        p.text(
            rect.center(),
            Align2::CENTER_CENTER,
            "── new row ──",
            mono(9.5),
            tc.edit_accent,
        );
    } else {
        paint_dashed_line(
            p,
            Pos2::new(rect.min.x + 4.0, y),
            Pos2::new(rect.max.x - 4.0, y),
            tc.drop_border,
            6.0,
            4.0,
        );
    }
    hovered
}

fn paint_dashed_line(
    p: &egui::Painter,
    a: Pos2,
    b: Pos2,
    color: Color32,
    dash: f32,
    gap: f32,
) {
    let delta = b - a;
    let len = delta.length();
    if len <= 0.1 {
        return;
    }
    let dir = delta / len;
    let mut t = 0.0f32;
    while t < len {
        let end = (t + dash).min(len);
        p.line_segment([a + dir * t, a + dir * end], Stroke::new(1.0_f32, color));
        t += dash + gap;
    }
}

fn paint_dashed_rect(p: &egui::Painter, r: Rect, color: Color32, dash: f32, gap: f32) {
    paint_dashed_line(p, r.left_top(), r.right_top(), color, dash, gap);
    paint_dashed_line(p, r.right_top(), r.right_bottom(), color, dash, gap);
    paint_dashed_line(p, r.right_bottom(), r.left_bottom(), color, dash, gap);
    paint_dashed_line(p, r.left_bottom(), r.left_top(), color, dash, gap);
}

// ── CPU Core Grid Cells (`MasterMetricBox` variants) ────────────────────────

#[derive(Clone, Copy, PartialEq, Eq)]
enum CoreVariant {
    Performance,
    Standard,
    Ht,
    Efficiency,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PairSlot {
    /// Standalone single-thread physical core (no HT/SMT siblings).
    Solo,
    /// Top primary thread of a glued HT/SMT physical core block.
    PairTop,
    /// Middle thread for theoretical >2-way SMT cores.
    PairMiddle,
    /// Bottom sibling thread of a glued HT/SMT physical core block.
    PairBottom,
}

struct CoreCell {
    logical_idx: usize,
    title: String,
    role_badge: Option<&'static str>,
    tag: Option<&'static str>,
    role_desc: &'static str,
    color: Color32,
    variant: CoreVariant,
}

/// Compute `(outer_core_rect, per_thread_rects)` for every physical core group inside `grid_rect`.
///
/// - Adjacent physical cores are separated horizontally (`h_gap`) and vertically between bands
///   (`band_v_gap`).
/// - Hyperthreaded / SMT sibling threads within the same physical core (`size >= 2`) share exact
///   horizontal boundaries (`sub[i].max.y == sub[i + 1].min.y`, 0 px gap) so they render glued
///   together inside one continuous rounded frame.
/// - Solo physical cores (`size == 1`) occupy a single undivided `outer_core_rect`.
pub fn compute_core_group_rects(
    grid_rect: Rect,
    group_sizes: &[usize],
    grid_cols: usize,
) -> Vec<(Rect, Vec<Rect>)> {
    if group_sizes.is_empty() {
        return Vec::new();
    }
    let grid_cols = grid_cols.max(1);
    let band_count = group_sizes.len().div_ceil(grid_cols).max(1);
    let any_paired = group_sizes.iter().any(|&n| n >= 2);
    let full_w = grid_rect.width().max(1.0);
    let full_h = grid_rect.height().max(1.0);

    let desired_h_gap = if any_paired { 6.5f32 } else { 5.0f32 };
    let desired_band_gap = if any_paired { 7.5f32 } else { 4.5f32 };
    let h_gap = if grid_cols > 1 {
        desired_h_gap.min(((full_w - grid_cols as f32) / (grid_cols - 1) as f32).max(0.0))
    } else {
        0.0
    };
    let band_v_gap = if band_count > 1 {
        desired_band_gap.min(((full_h - band_count as f32) / (band_count - 1) as f32).max(0.0))
    } else {
        0.0
    };
    let cell_w =
        ((full_w - h_gap * grid_cols.saturating_sub(1) as f32) / grid_cols as f32).max(8.0);
    let band_h =
        ((full_h - band_v_gap * band_count.saturating_sub(1) as f32) / band_count as f32).max(12.0);

    let mut out = Vec::with_capacity(group_sizes.len());
    for (gi, &sz) in group_sizes.iter().enumerate() {
        let gc = gi % grid_cols;
        let band = gi / grid_cols;
        let x = grid_rect.min.x + gc as f32 * (cell_w + h_gap);
        let y = grid_rect.min.y + band as f32 * (band_h + band_v_gap);
        let outer = Rect::from_min_size(Pos2::new(x, y), Vec2::new(cell_w, band_h));
        let subs = match sz {
            0 => Vec::new(),
            1 => vec![outer],
            n => {
                let y_at = |k: usize| -> f32 {
                    if k == 0 {
                        outer.min.y
                    } else if k == n {
                        outer.max.y
                    } else {
                        (outer.min.y + band_h * (k as f32 / n as f32))
                            .round()
                            .clamp(outer.min.y, outer.max.y)
                    }
                };
                (0..n)
                    .map(|ri| {
                        Rect::from_min_max(
                            Pos2::new(outer.min.x, y_at(ri)),
                            Pos2::new(outer.max.x, y_at(ri + 1)),
                        )
                    })
                    .collect()
            }
        };
        out.push((outer, subs));
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn paint_responsive_core_grid(
    ui: &mut egui::Ui,
    tc: &TricorderColors,
    histories: &HashMap<usize, SparkHistory>,
    groups: &[Vec<CoreCell>],
    min_col_w: f32,
    max_cols: usize,
    allocated_h: f32,
    style: GraphStyle,
    window: TricorderTimeWindow,
    hover_pos: Option<Pos2>,
) {
    if groups.is_empty() {
        return;
    }
    let full_w = ui.available_width().max(60.0);
    let mut grid_cols = ((full_w / min_col_w.max(1.0)).floor() as usize)
        .max(1)
        .min(groups.len());
    if max_cols > 0 {
        grid_cols = grid_cols.min(max_cols);
    }

    let (grid_rect, _) = ui.allocate_exact_size(Vec2::new(full_w, allocated_h), Sense::hover());
    let clip_painter = ui.painter_at(grid_rect);
    let sizes: Vec<usize> = groups.iter().map(Vec::len).collect();
    let layout = compute_core_group_rects(grid_rect, &sizes, grid_cols);

    for (group, (outer_r, sub_rects)) in groups.iter().zip(layout.into_iter()) {
        if outer_r.min.y >= grid_rect.max.y || group.is_empty() {
            continue;
        }
        let is_paired = group.len() >= 2;
        for (ri, (cell, r)) in group.iter().zip(sub_rects.iter().copied()).enumerate() {
            if r.min.y >= grid_rect.max.y {
                continue;
            }
            let slot = if !is_paired {
                PairSlot::Solo
            } else if ri == 0 {
                PairSlot::PairTop
            } else if ri + 1 == group.len() {
                PairSlot::PairBottom
            } else {
                PairSlot::PairMiddle
            };
            let draw_r = r.intersect(grid_rect);
            let resp = ui.interact(
                draw_r,
                ui.id().with(("tc_cpu_cell", cell.logical_idx)),
                Sense::hover(),
            );
            let hist = histories.get(&cell.logical_idx);
            let pct = hist.map_or(0.0, SparkHistory::latest);
            paint_core_cell(
                clip_painter.with_clip_rect(draw_r),
                r,
                cell,
                slot,
                hist,
                pct,
                tc,
                style,
                window,
                hover_pos,
            );
            let tag_suffix = cell.tag.map(|t| format!(" {t}")).unwrap_or_default();
            resp.on_hover_text(format!(
                "{}{tag_suffix} · {}\nLogical CPU #{}\nUtilization: {pct:.1}%",
                cell.title, cell.role_desc, cell.logical_idx
            ));
        }

        // For hyperthreaded / SMT cores, weld the sibling lanes together with one shared outer
        // frame, a continuous top accent bar, a left binding spine, and crisp internal seam lines.
        if is_paired {
            let primary = &group[0];
            let pair_accent = ensure_contrast(primary.color, tc.card, 3.0);
            let outer_draw = outer_r.intersect(grid_rect);
            let op = clip_painter.with_clip_rect(outer_draw);
            let top_bar = Rect::from_min_max(
                Pos2::new(outer_r.min.x + 1.0, outer_r.min.y),
                Pos2::new(outer_r.max.x - 1.0, (outer_r.min.y + 3.0).min(outer_r.max.y)),
            );
            op.rect_filled(
                top_bar,
                Rounding {
                    nw: 4.5,
                    ne: 4.5,
                    sw: 0.0,
                    se: 0.0,
                },
                pair_accent,
            );
            // Subtle vertical binding spine on the left edge linking both threads of 1 core
            let spine = Rect::from_min_max(
                Pos2::new(outer_r.min.x, outer_r.min.y + 1.0),
                Pos2::new(
                    (outer_r.min.x + 2.5).min(outer_r.max.x),
                    outer_r.max.y - 1.0,
                ),
            );
            op.rect_filled(
                spine,
                Rounding {
                    nw: 4.0,
                    ne: 0.0,
                    sw: 4.0,
                    se: 0.0,
                },
                with_alpha(pair_accent, if tc.is_light { 165 } else { 150 }),
            );
            // Internal hairline seam(s) separating glued sibling threads (0 px outer gap)
            let seam_col = with_alpha(pair_accent, if tc.is_light { 125 } else { 115 });
            for sub in sub_rects.iter().take(sub_rects.len().saturating_sub(1)) {
                let sy = sub.max.y;
                op.line_segment(
                    [
                        Pos2::new(outer_r.min.x + 2.5, sy),
                        Pos2::new(outer_r.max.x - 1.0, sy),
                    ],
                    Stroke::new(1.0_f32, seam_col),
                );
            }
            let border_col = blend_over(
                with_alpha(pair_accent, if tc.is_light { 135 } else { 125 }),
                tc.border_ht,
            );
            op.rect_stroke(
                outer_r,
                Rounding::same(5.0),
                Stroke::new(1.2_f32, border_col),
            );
        }
    }
}

/// Draw a tiny high-contrast rounded micro-pill (`P`, `E`, `HT`, `SMT`) and return its width.
fn paint_core_pill(
    painter: &egui::Painter,
    x: f32,
    cy: f32,
    text: &str,
    font_size: f32,
    accent: Color32,
    card_bg: Color32,
    is_light: bool,
) -> f32 {
    let pill_bg = blend_over(with_alpha(accent, if is_light { 34 } else { 44 }), card_bg);
    let pill_fg = ensure_contrast(accent, pill_bg, 4.6);
    let g = painter.layout_no_wrap(text.to_string(), mono(font_size), pill_fg);
    let pad_x = 3.0f32;
    let w = (g.size().x + pad_x * 2.0).ceil();
    let h = (g.size().y + 1.5).max(font_size + 2.0).ceil();
    let r = Rect::from_center_size(Pos2::new(x + w * 0.5, cy), Vec2::new(w, h));
    painter.rect_filled(r, Rounding::same(2.5), pill_bg);
    painter.rect_stroke(
        r,
        Rounding::same(2.5),
        Stroke::new(0.75_f32, with_alpha(accent, if is_light { 125 } else { 135 })),
    );
    painter.galley(
        Pos2::new(r.center().x - g.size().x * 0.5, r.center().y - g.size().y * 0.5),
        g,
        pill_fg,
    );
    w
}

#[allow(clippy::too_many_arguments)]
fn paint_core_cell(
    painter: egui::Painter,
    rect: Rect,
    cell: &CoreCell,
    slot: PairSlot,
    hist: Option<&SparkHistory>,
    pct: f32,
    tc: &TricorderColors,
    style: GraphStyle,
    window: TricorderTimeWindow,
    hover_pos: Option<Pos2>,
) {
    let cell_bg = match cell.variant {
        CoreVariant::Efficiency => tc.card_eff,
        CoreVariant::Ht => tc.card_ht,
        CoreVariant::Performance | CoreVariant::Standard => tc.card,
    };
    let cell_text_col = ensure_contrast(cell.color, cell_bg, 4.6);
    let cell_bar_col = ensure_contrast(cell.color, cell_bg, 3.0);

    match slot {
        PairSlot::Solo => match cell.variant {
            CoreVariant::Efficiency => {
                let bcol = blend_over(
                    with_alpha(cell_bar_col, if tc.is_light { 82 } else { 70 }),
                    tc.border_eff,
                );
                painter.rect_filled(rect, Rounding::same(4.0), tc.card_eff);
                painter.rect_stroke(rect, Rounding::same(4.0), Stroke::new(1.0_f32, bcol));
                let left_bar = Rect::from_min_max(
                    rect.min,
                    Pos2::new((rect.min.x + 3.0).min(rect.max.x), rect.max.y),
                );
                painter.rect_filled(
                    left_bar,
                    Rounding {
                        nw: 4.0,
                        ne: 0.0,
                        sw: 4.0,
                        se: 0.0,
                    },
                    cell_bar_col,
                );
            }
            CoreVariant::Performance => {
                let bcol = blend_over(
                    with_alpha(cell_bar_col, if tc.is_light { 92 } else { 80 }),
                    tc.border,
                );
                painter.rect_filled(rect, Rounding::same(5.0), tc.card);
                painter.rect_stroke(rect, Rounding::same(5.0), Stroke::new(1.0_f32, bcol));
                let top_bar = Rect::from_min_max(
                    Pos2::new(rect.min.x + 1.0, rect.min.y),
                    Pos2::new(rect.max.x - 1.0, (rect.min.y + 3.0).min(rect.max.y)),
                );
                painter.rect_filled(
                    top_bar,
                    Rounding {
                        nw: 4.5,
                        ne: 4.5,
                        sw: 0.0,
                        se: 0.0,
                    },
                    cell_bar_col,
                );
            }
            CoreVariant::Standard | CoreVariant::Ht => {
                painter.rect_filled(rect, Rounding::same(5.0), cell_bg);
                painter.rect_stroke(rect, Rounding::same(5.0), Stroke::new(1.0_f32, tc.border));
                let top_bar = Rect::from_min_max(
                    Pos2::new(rect.min.x + 1.0, rect.min.y),
                    Pos2::new(rect.max.x - 1.0, (rect.min.y + 3.0).min(rect.max.y)),
                );
                painter.rect_filled(
                    top_bar,
                    Rounding {
                        nw: 4.5,
                        ne: 4.5,
                        sw: 0.0,
                        se: 0.0,
                    },
                    cell_bar_col,
                );
            }
        },
        PairSlot::PairTop => {
            painter.rect_filled(
                rect,
                Rounding {
                    nw: 5.0,
                    ne: 5.0,
                    sw: 0.0,
                    se: 0.0,
                },
                cell_bg,
            );
        }
        PairSlot::PairMiddle => {
            painter.rect_filled(rect, Rounding::ZERO, cell_bg);
        }
        PairSlot::PairBottom => {
            painter.rect_filled(
                rect,
                Rounding {
                    nw: 0.0,
                    ne: 0.0,
                    sw: 5.0,
                    se: 5.0,
                },
                cell_bg,
            );
        }
    }

    let left_pad = if matches!(cell.variant, CoreVariant::Efficiency) || slot != PairSlot::Solo {
        6.0
    } else {
        5.0
    };
    let top_pad = if rect.height() < 34.0 {
        2.5
    } else if matches!(slot, PairSlot::PairMiddle | PairSlot::PairBottom) {
        2.5
    } else {
        4.5
    };
    let hdr_h = if rect.height() < 34.0 { 11.5 } else { 14.0 };
    let fs: f32 = if rect.height() < 34.0 || rect.width() < 86.0 {
        8.6
    } else {
        10.0
    };
    let pill_fs: f32 = (fs - 1.6).max(6.8);
    let hdr_cy = rect.min.y + top_pad + hdr_h * 0.5;

    let pct_str = format!("{}%", pct as u32);
    let val_g = painter.layout_no_wrap(pct_str, mono(fs), tc.text_muted);
    let val_x = rect.max.x - 4.5 - val_g.size().x;

    let mut cur_x = rect.min.x + left_pad;
    let right_limit = (val_x - 3.0).max(cur_x);

    if rect.width() >= 48.0 {
        // Optional crisp `P` / `E` role pill badge on hybrid cores when space allows
        if let Some(badge) = cell.role_badge {
            if right_limit - cur_x >= 34.0 && rect.height() >= 26.0 {
                let pw = paint_core_pill(
                    &painter,
                    cur_x,
                    hdr_cy,
                    badge,
                    pill_fs,
                    cell.color,
                    cell_bg,
                    tc.is_light,
                );
                cur_x += pw + 3.5;
            }
        }
        // Title (`P0`, `E0`, `Core 0`)
        let title_g = painter.layout_no_wrap(cell.title.clone(), prop(fs), cell_text_col);
        let avail = (right_limit - cur_x).max(0.0);
        if avail >= 8.0 {
            if title_g.size().x <= avail {
                let tw = title_g.size().x;
                painter.galley(
                    Pos2::new(cur_x, hdr_cy - title_g.size().y * 0.5),
                    title_g,
                    cell_text_col,
                );
                cur_x += tw + 3.0;
            } else {
                paint_clipped_text(
                    &painter,
                    Pos2::new(cur_x, hdr_cy),
                    avail,
                    &cell.title,
                    prop(fs),
                    cell_text_col,
                    true,
                );
                cur_x = right_limit;
            }
        }
        // Glued sibling pill (`HT` / `SMT`) right beside the core label
        if let Some(tag) = cell.tag {
            let est_w = (tag.len() as f32) * pill_fs * 0.65 + 7.0;
            if right_limit - cur_x >= est_w && rect.height() >= 22.0 {
                let pw = paint_core_pill(
                    &painter,
                    cur_x,
                    hdr_cy,
                    tag,
                    pill_fs,
                    cell.color,
                    cell_bg,
                    tc.is_light,
                );
                cur_x += pw + 3.0;
            }
        }
        // Dim logical CPU index (`#10`) when plenty of horizontal space exists
        let cpu_tag = format!("#{}", cell.logical_idx);
        let cpu_g = painter.layout_no_wrap(cpu_tag, mono((fs - 1.1).max(7.2)), tc.text_dim);
        if right_limit - cur_x >= cpu_g.size().x + 1.0 {
            painter.galley(
                Pos2::new(cur_x, hdr_cy - cpu_g.size().y * 0.5),
                cpu_g,
                tc.text_dim,
            );
        }
    }

    painter.galley(
        Pos2::new(val_x, hdr_cy - val_g.size().y * 0.5),
        val_g,
        tc.text_muted,
    );

    if let Some(h) = hist {
        let spark_r = Rect::from_min_max(
            Pos2::new(
                rect.min.x + left_pad - 1.0,
                rect.min.y + top_pad + hdr_h + 1.0,
            ),
            Pos2::new(rect.max.x - 3.0, rect.max.y - 2.0),
        );
        paint_tricorder_sparkline(
            &painter,
            spark_r,
            h,
            cell.color,
            tc,
            style,
            window,
            hover_pos,
            SparkHoverUnit::Percent,
        );
    }
}

// ── Collapsible Section Header ──────────────────────────────────────────────

fn collapsible_header(
    ui: &mut egui::Ui,
    tc: &TricorderColors,
    collapsed: bool,
    accent_arrow: bool,
    title: &str,
    color: Color32,
    right_hint: Option<&str>,
) -> bool {
    let w = ui.available_width().max(100.0);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 22.0), Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        ui.painter().rect_filled(
            rect,
            Rounding::same(4.0),
            with_alpha(color, if tc.is_light { 24 } else { 18 }),
        );
    }
    // Crisp vector collapse chevron (never relies on font glyph coverage)
    let cy = rect.center().y;
    let cx = rect.min.x + 10.0;
    let chev = if collapsed {
        vec![
            Pos2::new(cx - 2.5, cy - 4.0),
            Pos2::new(cx + 3.5, cy),
            Pos2::new(cx - 2.5, cy + 4.0),
        ]
    } else {
        vec![
            Pos2::new(cx - 4.0, cy - 2.5),
            Pos2::new(cx + 4.0, cy - 2.5),
            Pos2::new(cx, cy + 3.5),
        ]
    };
    ui.painter()
        .add(Shape::convex_polygon(chev, tc.text_muted, Stroke::NONE));

    let mut text_x = rect.min.x + 22.0;
    if accent_arrow {
        let tri = vec![
            Pos2::new(text_x, cy - 3.5),
            Pos2::new(text_x + 5.5, cy),
            Pos2::new(text_x, cy + 3.5),
        ];
        ui.painter()
            .add(Shape::convex_polygon(tri, color, Stroke::NONE));
        text_x += 10.0;
    }

    let hint_g = right_hint.map(|h| ui.painter().layout_no_wrap(h.to_string(), mono(9.5), tc.text_dim));
    let hint_reserve = hint_g
        .as_ref()
        .map_or(8.0, |g| g.size().x + 18.0);
    let title_max_w = (rect.max.x - hint_reserve - text_x).max(40.0);
    paint_clipped_text(
        ui.painter(),
        Pos2::new(text_x, cy),
        title_max_w,
        title,
        prop(12.8),
        color,
        true,
    );
    if let Some(g) = hint_g {
        ui.painter().galley(
            Pos2::new(rect.max.x - 6.0 - g.size().x, cy - g.size().y * 0.5),
            g,
            tc.text_dim,
        );
    }
    resp.clicked()
}

// ── Crisp Vector Icons (avoiding missing emoji boxes in egui default fonts) ─

#[derive(Clone, Copy)]
enum VecIcon {
    None,
    Gear,
    Pencil,
    Check,
    Gamepad,
    Copy,
    Film,
    Drive,
    Bolt,
    Battery,
    Oscilloscope,
}

fn tricorder_visuals(tc: &TricorderColors) -> egui::Visuals {
    let mut visuals = if tc.is_light {
        egui::Visuals::light()
    } else {
        egui::Visuals::dark()
    };
    let hover_bg = if tc.is_light {
        parse_hex_color("#d5dde6")
    } else {
        parse_hex_color("#2a2a3e")
    };
    let sel_bg = if tc.is_light {
        parse_hex_color("#d6ebff")
    } else {
        parse_hex_color("#1b3554")
    };
    let extreme = if tc.is_light {
        parse_hex_color("#e4eaf1")
    } else {
        parse_hex_color("#08080e")
    };
    visuals.panel_fill = tc.bg;
    visuals.faint_bg_color = tc.graph_bg;
    visuals.extreme_bg_color = extreme;
    visuals.window_fill = tc.card;
    visuals.window_stroke = Stroke::new(1.0_f32, tc.border);
    visuals.override_text_color = Some(tc.text_primary);

    visuals.widgets.noninteractive.bg_fill = tc.card;
    visuals.widgets.noninteractive.weak_bg_fill = if tc.is_light {
        Color32::from_rgb(138, 150, 168)
    } else {
        tc.btn_bg
    };
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, tc.text_muted);
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, tc.border);
    visuals.widgets.noninteractive.rounding = Rounding::same(5.0);

    visuals.widgets.inactive.bg_fill = tc.btn_bg;
    visuals.widgets.inactive.weak_bg_fill = tc.btn_bg;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, tc.text_primary);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, tc.btn_border);
    visuals.widgets.inactive.rounding = Rounding::same(5.0);

    visuals.widgets.hovered.bg_fill = hover_bg;
    visuals.widgets.hovered.weak_bg_fill = hover_bg;
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, tc.text_primary);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, tc.title_green);
    visuals.widgets.hovered.rounding = Rounding::same(5.0);

    visuals.widgets.active.bg_fill = sel_bg;
    visuals.widgets.active.weak_bg_fill = sel_bg;
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, tc.text_primary);
    visuals.widgets.active.bg_stroke = Stroke::new(1.2_f32, tc.title_green);
    visuals.widgets.active.rounding = Rounding::same(5.0);

    visuals.widgets.open.bg_fill = tc.btn_bg;
    visuals.widgets.open.weak_bg_fill = hover_bg;
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, tc.text_primary);
    visuals.widgets.open.bg_stroke = Stroke::new(1.2_f32, tc.title_green);
    visuals.widgets.open.rounding = Rounding::same(5.0);

    visuals.selection.bg_fill = sel_bg;
    visuals.selection.stroke = Stroke::new(1.0_f32, tc.text_primary);
    visuals.hyperlink_color = tc.cpu_header;
    visuals.window_rounding = Rounding::same(9.0);
    visuals.menu_rounding = Rounding::same(6.0);
    visuals.popup_shadow = egui::epaint::Shadow {
        offset: egui::vec2(0.0, 4.0),
        blur: 14.0,
        spread: 0.0,
        color: Color32::from_black_alpha(if tc.is_light { 36 } else { 135 }),
    };
    visuals
}

fn tc_toolbar_button(
    ui: &mut egui::Ui,
    tc: &TricorderColors,
    label: &str,
    active: bool,
    icon: VecIcon,
) -> egui::Response {
    let has_icon = !matches!(icon, VecIcon::None);
    let bg = if active {
        with_alpha(tc.edit_accent, if tc.is_light { 38 } else { 36 })
    } else {
        tc.btn_bg
    };
    let fg = if active && !tc.is_light {
        ensure_contrast(tc.edit_accent, blend_over(bg, tc.bg), 4.7)
    } else {
        tc.text_primary
    };
    let border = if active { tc.edit_accent } else { tc.btn_border };

    let galley = if !label.is_empty() {
        Some(ui.painter().layout_no_wrap(label.to_string(), prop(11.0), fg))
    } else {
        None
    };
    let text_w = galley.as_ref().map_or(0.0, |g| g.size().x);
    let icon_w = if has_icon { 12.0 } else { 0.0 };
    let gap = if has_icon && !label.is_empty() { 5.0 } else { 0.0 };
    let pad_x = 8.0;
    let total_w = (pad_x * 2.0 + icon_w + gap + text_w).max(24.0);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(total_w, 24.0), Sense::click());
    let p = ui.painter();
    let fill = if resp.hovered() {
        with_alpha(
            if active { tc.edit_accent } else { tc.text_primary },
            if tc.is_light { 38 } else { 30 },
        )
    } else {
        bg
    };
    let actual_bg = blend_over(fill, tc.bg);
    p.rect_filled(rect, Rounding::same(5.0), fill);
    p.rect_stroke(
        rect,
        Rounding::same(5.0),
        Stroke::new(
            1.0_f32,
            if resp.hovered() {
                if active { tc.edit_accent } else { tc.title_green }
            } else {
                border
            },
        ),
    );
    let mut cx = rect.min.x + pad_x;
    if has_icon {
        let ir = Rect::from_center_size(Pos2::new(cx + 6.0, rect.center().y), Vec2::splat(11.0));
        let icon_col = if active {
            ensure_contrast(tc.edit_accent, actual_bg, 4.6)
        } else {
            ensure_contrast(tc.text_muted, actual_bg, 4.5)
        };
        paint_vec_icon(p, ir, icon, icon_col);
        cx += icon_w + gap;
    }
    if let Some(g) = galley {
        p.galley(
            Pos2::new(cx, rect.center().y - g.size().y * 0.5),
            g,
            fg,
        );
    }
    resp
}

fn paint_vec_icon(p: &egui::Painter, r: Rect, icon: VecIcon, col: Color32) {
    let c = r.center();
    let hw = r.width() * 0.44;
    let hh = r.height() * 0.44;
    let st = Stroke::new(1.35_f32, col);
    match icon {
        VecIcon::None => {}
        VecIcon::Gear => {
            p.circle_stroke(c, hw * 0.62, st);
            p.circle_filled(c, hw * 0.22, col);
            for k in 0..6 {
                let a = k as f32 * std::f32::consts::TAU / 6.0;
                let a0 = Pos2::new(c.x + a.cos() * hw * 0.66, c.y + a.sin() * hw * 0.66);
                let a1 = Pos2::new(c.x + a.cos() * hw * 1.0, c.y + a.sin() * hw * 1.0);
                p.line_segment([a0, a1], Stroke::new(1.5_f32, col));
            }
        }
        VecIcon::Pencil => {
            p.line_segment(
                [Pos2::new(c.x - hw * 0.75, c.y + hh * 0.75), Pos2::new(c.x + hw * 0.65, c.y - hh * 0.65)],
                Stroke::new(1.8_f32, col),
            );
            p.circle_filled(Pos2::new(c.x - hw * 0.8, c.y + hh * 0.8), 1.0, col);
        }
        VecIcon::Check => {
            p.line_segment(
                [Pos2::new(c.x - hw * 0.75, c.y + hh * 0.05), Pos2::new(c.x - hw * 0.15, c.y + hh * 0.65)],
                Stroke::new(1.7_f32, col),
            );
            p.line_segment(
                [Pos2::new(c.x - hw * 0.15, c.y + hh * 0.65), Pos2::new(c.x + hw * 0.8, c.y - hh * 0.6)],
                Stroke::new(1.7_f32, col),
            );
        }
        VecIcon::Gamepad => {
            let body = Rect::from_center_size(c, Vec2::new(r.width() * 0.88, r.height() * 0.54));
            p.rect_stroke(body, Rounding::same(2.5), st);
            p.line_segment(
                [Pos2::new(c.x - hw * 0.55, c.y), Pos2::new(c.x - hw * 0.18, c.y)],
                Stroke::new(1.2_f32, col),
            );
            p.line_segment(
                [Pos2::new(c.x - hw * 0.36, c.y - hh * 0.28), Pos2::new(c.x - hw * 0.36, c.y + hh * 0.28)],
                Stroke::new(1.2_f32, col),
            );
            p.circle_filled(Pos2::new(c.x + hw * 0.35, c.y - hh * 0.12), 1.0, col);
            p.circle_filled(Pos2::new(c.x + hw * 0.52, c.y + hh * 0.12), 1.0, col);
        }
        VecIcon::Copy => {
            let b1 = Rect::from_min_max(
                Pos2::new(c.x - hw * 0.75, c.y - hh * 0.8),
                Pos2::new(c.x + hw * 0.35, c.y + hh * 0.45),
            );
            let b2 = Rect::from_min_max(
                Pos2::new(c.x - hw * 0.25, c.y - hh * 0.3),
                Pos2::new(c.x + hw * 0.82, c.y + hh * 0.85),
            );
            p.rect_stroke(b1, Rounding::same(1.5), Stroke::new(1.1_f32, with_alpha(col, 170)));
            p.rect_stroke(b2, Rounding::same(1.5), Stroke::new(1.25_f32, col));
        }
        VecIcon::Film => {
            let body = Rect::from_center_size(c, Vec2::new(r.width() * 0.84, r.height() * 0.66));
            p.rect_stroke(body, Rounding::same(1.5), st);
            p.line_segment(
                [Pos2::new(body.min.x + 2.5, body.min.y), Pos2::new(body.min.x + 2.5, body.max.y)],
                Stroke::new(1.0_f32, col),
            );
            p.line_segment(
                [Pos2::new(body.max.x - 2.5, body.min.y), Pos2::new(body.max.x - 2.5, body.max.y)],
                Stroke::new(1.0_f32, col),
            );
        }
        VecIcon::Drive => {
            let body = Rect::from_center_size(c, Vec2::new(r.width() * 0.82, r.height() * 0.76));
            p.rect_stroke(body, Rounding::same(1.5), st);
            p.line_segment(
                [Pos2::new(body.min.x + 1.0, body.max.y - 3.0), Pos2::new(body.max.x - 1.0, body.max.y - 3.0)],
                Stroke::new(1.0_f32, col),
            );
            p.circle_filled(Pos2::new(body.max.x - 2.5, body.max.y - 1.5), 0.9, col);
        }
        VecIcon::Bolt => {
            let pts = vec![
                Pos2::new(c.x + hw * 0.2, c.y - hh),
                Pos2::new(c.x - hw * 0.55, c.y + hh * 0.08),
                Pos2::new(c.x + hw * 0.05, c.y + hh * 0.08),
                Pos2::new(c.x - hw * 0.25, c.y + hh),
            ];
            p.add(Shape::line(pts, Stroke::new(1.7_f32, col)));
        }
        VecIcon::Battery => {
            let body = Rect::from_center_size(
                Pos2::new(c.x - 1.0, c.y),
                Vec2::new(r.width() * 0.72, r.height() * 0.52),
            );
            p.rect_stroke(body, Rounding::same(1.2), Stroke::new(1.2_f32, col));
            p.rect_filled(body.shrink(1.8), Rounding::ZERO, with_alpha(col, 190));
            p.rect_filled(
                Rect::from_min_size(
                    Pos2::new(body.max.x + 0.5, c.y - 1.8),
                    Vec2::new(1.8, 3.6),
                ),
                Rounding::ZERO,
                col,
            );
        }
        VecIcon::Oscilloscope => {
            let pts = vec![
                Pos2::new(c.x - hw, c.y + hh * 0.25),
                Pos2::new(c.x - hw * 0.45, c.y + hh * 0.25),
                Pos2::new(c.x - hw * 0.15, c.y - hh * 0.65),
                Pos2::new(c.x + hw * 0.2, c.y + hh * 0.55),
                Pos2::new(c.x + hw * 0.55, c.y - hh * 0.2),
                Pos2::new(c.x + hw, c.y - hh * 0.2),
            ];
            p.add(Shape::line(pts, Stroke::new(1.5_f32, col)));
        }
    }
}
