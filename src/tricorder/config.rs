//! Configuration sanitization, colour palette helpers, and atomic JSON persistence
//! for the integrated System Tricorder view.
//!
//! Mirrors the Lean 4 formally verified specification (`Tricorder/Config.lean`)
//! from System Tricorder v2.7.9 while staying schema-compatible with
//! `~/.tricorder_layout.json`.

use crate::config::AppConfig;
use crate::tricorder::CONFIG_VERSION;
use crate::types::{GraphStyle, TricorderTimeWindow};
use eframe::egui::Color32;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const MIN_ROW_H_FLOOR: i32 = 50;
pub const MIN_ROW_H_CEIL: i32 = 400;
pub const DEFAULT_MIN_ROW_H: i32 = 75;
pub const DEFAULT_MAX_ROW_H: i32 = 180;
pub const MAX_TILE_ID_LEN: usize = 256;

/// Drive tile factory accent colours (read teal, write amber).
pub const DRIVE_R_COLOR: &str = "#00ffcc";
pub const DRIVE_W_COLOR: &str = "#ffcc00";

/// Up to 4 discrete GPU palettes matching System Tricorder (`[3D, Copy0/Cmp, Copy1/Power, Codec/VRAM/Total]`).
pub const GPU_PALETTES: [[&str; 4]; 4] = [
    ["#ff5500", "#ff7700", "#ff9900", "#ffaa00"], // GPU 0 — Amber
    ["#00cc66", "#00aa55", "#009944", "#00ff88"], // GPU 1 — Emerald
    ["#aa00ff", "#8800cc", "#cc44ff", "#dd88ff"], // GPU 2 — Violet
    ["#0088ff", "#0066cc", "#0055aa", "#44aaff"], // GPU 3 — Sapphire
];

/// Theme mode for the Tricorder view (`dark`, `light`, or `auto` following RustyTrace's theme).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TricorderThemeMode {
    #[default]
    Dark,
    Light,
    Auto,
}

impl TricorderThemeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            TricorderThemeMode::Dark => "dark",
            TricorderThemeMode::Light => "light",
            TricorderThemeMode::Auto => "auto",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            TricorderThemeMode::Dark => "Dark",
            TricorderThemeMode::Light => "Light",
            TricorderThemeMode::Auto => "App Theme",
        }
    }
}

/// Login autostart window mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AutostartMode {
    #[default]
    Normal,
    Maximized,
    Minimized,
}

impl AutostartMode {
    pub fn as_str(self) -> &'static str {
        match self {
            AutostartMode::Normal => "normal",
            AutostartMode::Maximized => "maximized",
            AutostartMode::Minimized => "minimized",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            AutostartMode::Normal => "Normal (last position)",
            AutostartMode::Maximized => "Maximized",
            AutostartMode::Minimized => "Minimized",
        }
    }

    pub const ALL: &'static [AutostartMode] = &[
        AutostartMode::Normal,
        AutostartMode::Maximized,
        AutostartMode::Minimized,
    ];
}

/// Saved window geometry/placement for restoring normal/maximized launches.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SavedWindowPlacement {
    #[serde(default)]
    pub x: Option<f32>,
    #[serde(default)]
    pub y: Option<f32>,
    #[serde(default = "default_win_w")]
    pub width: f32,
    #[serde(default = "default_win_h")]
    pub height: f32,
    /// `"normal"`, `"maximized"`, or `"fullscreen"`.
    #[serde(default = "default_placement")]
    pub placement: String,
}

fn default_win_w() -> f32 {
    1440.0
}
fn default_win_h() -> f32 {
    900.0
}
fn default_placement() -> String {
    "normal".to_string()
}

impl Default for SavedWindowPlacement {
    fn default() -> Self {
        Self {
            x: None,
            y: None,
            width: default_win_w(),
            height: default_win_h(),
            placement: default_placement(),
        }
    }
}

/// Total, sanitized Tricorder configuration matching `~/.tricorder_layout.json`.
#[derive(Debug, Clone, PartialEq)]
pub struct TricorderConfig {
    pub version: String,
    pub theme: String,
    pub follow_app_theme: bool,
    pub minimize_to_tray: bool,
    pub close_to_tray: bool,
    pub autostart: bool,
    pub autostart_mode: AutostartMode,
    pub autostart_open_tricorder: bool,
    /// Optional login launch delay in seconds (`0..=600`) passed via `--delay <secs>`.
    pub autostart_delay_secs: u32,
    /// Windows only: register an elevated Task Scheduler logon task (`RunLevel=HighestAvailable`)
    /// so RustyTrace starts with Administrator privileges at login without a UAC prompt.
    pub autostart_elevated: bool,
    pub min_row_h: i32,
    pub max_row_h: i32,
    /// `None` means no saved layout yet (first run -> use factory default rows).
    pub tile_order: Option<Vec<String>>,
    pub hidden_tiles: Vec<String>,
    pub tile_colors: BTreeMap<String, String>,
    pub global_collapsed: bool,
    pub cpu_collapsed: bool,
    pub focus_mode: bool,
    /// Visual rendering style for Tricorder graphs (default: `TricorderClassic`).
    pub graph_style: GraphStyle,
    /// History time window for Tricorder sparklines (default: `Live3s` @ 30 FPS).
    pub time_window: TricorderTimeWindow,
    pub window: Option<SavedWindowPlacement>,
    /// Preserved unknown keys (e.g. Qt `window.geometry` base64 when exporting back).
    pub extra: Map<String, Value>,
}

impl Default for TricorderConfig {
    fn default() -> Self {
        Self {
            version: CONFIG_VERSION.to_string(),
            theme: "dark".to_string(),
            follow_app_theme: false,
            minimize_to_tray: false,
            close_to_tray: false,
            autostart: false,
            autostart_mode: AutostartMode::Normal,
            autostart_open_tricorder: false,
            autostart_delay_secs: 0,
            autostart_elevated: false,
            min_row_h: DEFAULT_MIN_ROW_H,
            max_row_h: DEFAULT_MAX_ROW_H,
            tile_order: None,
            hidden_tiles: Vec::new(),
            tile_colors: BTreeMap::new(),
            global_collapsed: false,
            cpu_collapsed: false,
            focus_mode: false,
            graph_style: GraphStyle::TricorderClassic,
            time_window: TricorderTimeWindow::Live3s,
            window: None,
            extra: Map::new(),
        }
    }
}

impl TricorderConfig {
    pub fn theme_mode(&self) -> TricorderThemeMode {
        if self.follow_app_theme {
            TricorderThemeMode::Auto
        } else if self.theme == "light" {
            TricorderThemeMode::Light
        } else {
            TricorderThemeMode::Dark
        }
    }

    pub fn set_theme_mode(&mut self, mode: TricorderThemeMode) {
        match mode {
            TricorderThemeMode::Dark => {
                self.follow_app_theme = false;
                self.theme = "dark".to_string();
            }
            TricorderThemeMode::Light => {
                self.follow_app_theme = false;
                self.theme = "light".to_string();
            }
            TricorderThemeMode::Auto => {
                self.follow_app_theme = true;
            }
        }
    }

    /// RustyTrace's dedicated Tricorder layout config path (`<config_dir>/tricorder_layout.json`).
    pub fn rustytrace_path() -> PathBuf {
        AppConfig::config_dir().join("tricorder_layout.json")
    }

    /// Standalone System Tricorder config path (`~/.tricorder_layout.json`).
    pub fn legacy_home_path() -> Option<PathBuf> {
        dirs::home_dir().map(|h| h.join(".tricorder_layout.json"))
    }

    /// Load from RustyTrace's config file; if absent on first launch, seed layout & colours
    /// (read-only!) from `~/.tricorder_layout.json` when available.
    pub fn load_default() -> Self {
        let rt_path = Self::rustytrace_path();
        if rt_path.is_file() {
            return Self::load_from(&rt_path);
        }
        if let Some(legacy) = Self::legacy_home_path() {
            if legacy.is_file() {
                let mut seeded = Self::load_from(&legacy);
                // Do not auto-enable RustyTrace OS autostart or hijack window close/minimize
                // silently from standalone System Tricorder; keep layout, min_row_h, theme
                // and tile colours! Users can enable tray & autostart explicitly in Optionen.
                seeded.autostart = false;
                seeded.autostart_elevated = false;
                seeded.minimize_to_tray = false;
                seeded.close_to_tray = false;
                seeded.window = None;
                return seeded;
            }
        }
        Self::default()
    }

    /// Load and sanitize JSON from an arbitrary path (total — never panics on corrupt JSON).
    pub fn load_from(path: &Path) -> Self {
        let Ok(text) = fs::read_to_string(path) else {
            return Self::default();
        };
        let Ok(raw) = serde_json::from_str::<Value>(&text) else {
            tracing::warn!("Invalid JSON in Tricorder config {:?}; using defaults", path);
            return Self::default();
        };
        sanitize_config(&raw)
    }

    /// Serialize to a JSON object keeping `~/.tricorder_layout.json` schema compatibility.
    pub fn to_json_value(&self) -> Value {
        let mut obj = self.extra.clone();
        obj.insert("version".to_string(), Value::String(CONFIG_VERSION.to_string()));
        obj.insert("theme".to_string(), Value::String(normalize_theme(&self.theme)));
        obj.insert(
            "follow_app_theme".to_string(),
            Value::Bool(self.follow_app_theme),
        );
        obj.insert(
            "minimize_to_tray".to_string(),
            Value::Bool(self.minimize_to_tray),
        );
        obj.insert("close_to_tray".to_string(), Value::Bool(self.close_to_tray));
        obj.insert("autostart".to_string(), Value::Bool(self.autostart));
        obj.insert(
            "autostart_mode".to_string(),
            Value::String(self.autostart_mode.as_str().to_string()),
        );
        obj.insert(
            "autostart_open_tricorder".to_string(),
            Value::Bool(self.autostart_open_tricorder),
        );
        if self.autostart_delay_secs > 0 {
            obj.insert(
                "autostart_delay_secs".to_string(),
                Value::Number(
                    self.autostart_delay_secs
                        .min(crate::tricorder::autostart::MAX_AUTOSTART_DELAY_SECS)
                        .into(),
                ),
            );
        }
        if self.autostart_elevated {
            obj.insert("autostart_elevated".to_string(), Value::Bool(true));
        }
        obj.insert(
            "min_row_h".to_string(),
            Value::Number(self.min_row_h.clamp(MIN_ROW_H_FLOOR, MIN_ROW_H_CEIL).into()),
        );
        if let Some(ref order) = self.tile_order {
            obj.insert(
                "tile_order".to_string(),
                Value::Array(order.iter().cloned().map(Value::String).collect()),
            );
        }
        obj.insert(
            "hidden_tiles".to_string(),
            Value::Array(self.hidden_tiles.iter().cloned().map(Value::String).collect()),
        );
        let mut colors = Map::new();
        for (k, v) in &self.tile_colors {
            if !k.is_empty() && k.len() <= MAX_TILE_ID_LEN {
                if let Some(norm) = normalize_color_hex(v) {
                    colors.insert(k.clone(), Value::String(norm));
                }
            }
        }
        obj.insert("tile_colors".to_string(), Value::Object(colors));
        obj.insert(
            "global_collapsed".to_string(),
            Value::Bool(self.global_collapsed),
        );
        obj.insert("cpu_collapsed".to_string(), Value::Bool(self.cpu_collapsed));
        obj.insert(
            "graph_style".to_string(),
            Value::String(self.graph_style.as_str().to_string()),
        );
        obj.insert(
            "time_window".to_string(),
            Value::String(self.time_window.as_str().to_string()),
        );
        if let Some(ref win) = self.window {
            if let Ok(wv) = serde_json::to_value(win) {
                obj.insert("rt_window".to_string(), wv);
            }
        }
        Value::Object(obj)
    }

    /// Export strictly the standalone-compatible layout keys onto an existing JSON file
    /// without destroying unrelated keys (such as Qt window geometry).
    pub fn export_layout_to_legacy(&self, path: &Path) -> std::io::Result<()> {
        let mut obj = fs::read_to_string(path)
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        obj.insert("version".to_string(), Value::String(CONFIG_VERSION.to_string()));
        obj.insert("theme".to_string(), Value::String(normalize_theme(&self.theme)));
        let clamped_min_h = self.min_row_h.clamp(MIN_ROW_H_FLOOR, MIN_ROW_H_CEIL);
        obj.insert("min_row_h".to_string(), Value::Number(clamped_min_h.into()));
        obj.insert("global_collapsed".to_string(), Value::Bool(self.global_collapsed));
        obj.insert("cpu_collapsed".to_string(), Value::Bool(self.cpu_collapsed));
        obj.insert(
            "time_window".to_string(),
            Value::String(self.time_window.as_str().to_string()),
        );
        if self.autostart_delay_secs > 0 {
            obj.insert(
                "autostart_delay_secs".to_string(),
                Value::Number(self.autostart_delay_secs.min(600).into()),
            );
        }
        if let Some(ref order) = self.tile_order {
            obj.insert(
                "tile_order".to_string(),
                Value::Array(order.iter().cloned().map(Value::String).collect()),
            );
        }
        obj.insert(
            "hidden_tiles".to_string(),
            Value::Array(self.hidden_tiles.iter().cloned().map(Value::String).collect()),
        );
        let mut colors = Map::new();
        for (k, v) in &self.tile_colors {
            if !k.is_empty() && k.chars().count() <= MAX_TILE_ID_LEN {
                if let Some(norm) = normalize_color_hex(v) {
                    colors.insert(k.clone(), Value::String(norm));
                }
            }
        }
        obj.insert("tile_colors".to_string(), Value::Object(colors));
        atomic_write_json(path, &Value::Object(obj))
    }

    /// Save atomically to RustyTrace's Tricorder config path.
    pub fn save_default(&self) -> std::io::Result<()> {
        self.save_to(&Self::rustytrace_path())
    }

    /// Save atomically to `path` (write `.tmp` beside target, then replace).
    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        atomic_write_json(path, &self.to_json_value())
    }
}

/// Atomic JSON writer (temp file in same directory + rename with Windows fallback).
pub fn atomic_write_json(path: &Path, value: &Value) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    let text = serde_json::to_string_pretty(value)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    fs::write(&tmp, text)?;
    #[cfg(windows)]
    {
        if fs::rename(&tmp, path).is_err() {
            // On Windows, `std::fs::rename` replaces on NTFS in Rust std, but if a virus
            // scanner briefly locks `path`, fall back to removing then renaming or writing.
            if path.exists() {
                let _ = fs::remove_file(path);
            }
            fs::rename(&tmp, path)?;
        }
    }
    #[cfg(not(windows))]
    {
        fs::rename(&tmp, path)?;
    }
    Ok(())
}

// ── Lean 4 Verified Sanitization Primitives ─────────────────────────────────

/// Normalise theme string to `"light"` or `"dark"`.
pub fn normalize_theme(value: &str) -> String {
    if value.trim().eq_ignore_ascii_case("light") {
        "light".to_string()
    } else {
        "dark".to_string()
    }
}

/// Normalise autostart mode string to `normal` | `maximized` | `minimized`.
pub fn normalize_autostart_mode(value: &str) -> AutostartMode {
    match value.trim().to_ascii_lowercase().as_str() {
        "maximized" => AutostartMode::Maximized,
        "minimized" => AutostartMode::Minimized,
        _ => AutostartMode::Normal,
    }
}

/// Return a validated opaque `#rrggbb` lowercase hex string or `None`.
/// Mirrors `_normalise_color_hex` / `Tricorder.Config.normalizeColorHex`.
pub fn normalize_color_hex(value: &str) -> Option<String> {
    let text = value.trim();
    let hex = text.strip_prefix('#')?;
    let bytes = hex.as_bytes();
    if bytes.len() == 6 && bytes.iter().all(|b| b.is_ascii_hexdigit()) {
        return Some(format!("#{}", hex.to_ascii_lowercase()));
    }
    if bytes.len() == 3 && bytes.iter().all(|b| b.is_ascii_hexdigit()) {
        let r = (bytes[0] as char).to_ascii_lowercase();
        let g = (bytes[1] as char).to_ascii_lowercase();
        let b = (bytes[2] as char).to_ascii_lowercase();
        return Some(format!("#{r}{r}{g}{g}{b}{b}"));
    }
    None
}

/// Parse and clamp `min_row_h` from an arbitrary JSON value without panicking.
/// Mirrors `_normalise_min_row_h` / `Tricorder.Config.normalizeMinRowH`.
pub fn normalize_min_row_h(value: Option<&Value>, default: i32, floor: i32, ceil: i32) -> i32 {
    let low = floor.max(1);
    let high = ceil.max(low);
    let fallback = default.clamp(low, high);
    let Some(val) = value else {
        return fallback;
    };
    let parsed: Option<i64> = match val {
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Some(i)
            } else if let Some(u) = n.as_u64() {
                Some(u.min(i64::MAX as u64) as i64)
            } else if let Some(f) = n.as_f64() {
                if f.is_finite() {
                    Some(f.clamp(i64::MIN as f64, i64::MAX as f64) as i64)
                } else {
                    None
                }
            } else {
                None
            }
        }
        Value::String(s) => {
            let t = s.trim();
            if is_signed_ascii_digits(t) {
                t.parse::<i64>().ok().or_else(|| {
                    if t.starts_with('-') {
                        Some(i64::MIN)
                    } else {
                        Some(i64::MAX)
                    }
                })
            } else {
                None
            }
        }
    };
    match parsed {
        Some(v) => v.clamp(low as i64, high as i64) as i32,
        None => fallback,
    }
}

fn is_signed_ascii_digits(s: &str) -> bool {
    let digits = s
        .strip_prefix('+')
        .or_else(|| s.strip_prefix('-'))
        .unwrap_or(s);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Total sanitizer mapping arbitrary JSON into a valid `TricorderConfig`.
/// Mirrors `_sanitise_config` / `Tricorder.Config.sanitizeConfig`.
pub fn sanitize_config(raw: &Value) -> TricorderConfig {
    sanitize_config_with_bounds(
        raw,
        DEFAULT_MIN_ROW_H,
        DEFAULT_MAX_ROW_H,
        MIN_ROW_H_FLOOR,
        MIN_ROW_H_CEIL,
    )
}

pub fn sanitize_config_with_bounds(
    raw: &Value,
    default_min_row_h: i32,
    default_max_row_h: i32,
    min_row_h_floor: i32,
    min_row_h_ceil: i32,
) -> TricorderConfig {
    let Some(obj) = raw.as_object() else {
        let min_h = normalize_min_row_h(None, default_min_row_h, min_row_h_floor, min_row_h_ceil);
        return TricorderConfig {
            min_row_h: min_h,
            max_row_h: default_max_row_h.max(min_h),
            ..Default::default()
        };
    };

    let version = obj
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or(CONFIG_VERSION)
        .to_string();
    let theme = obj
        .get("theme")
        .and_then(Value::as_str)
        .map(normalize_theme)
        .unwrap_or_else(|| "dark".to_string());
    let follow_app_theme = obj.get("follow_app_theme").and_then(Value::as_bool) == Some(true);
    let minimize_to_tray = obj.get("minimize_to_tray").and_then(Value::as_bool) == Some(true);
    let close_to_tray = obj.get("close_to_tray").and_then(Value::as_bool) == Some(true);
    let autostart = obj.get("autostart").and_then(Value::as_bool) == Some(true);
    let autostart_mode = obj
        .get("autostart_mode")
        .and_then(Value::as_str)
        .map(normalize_autostart_mode)
        .unwrap_or(AutostartMode::Normal);
    let autostart_open_tricorder =
        obj.get("autostart_open_tricorder").and_then(Value::as_bool) == Some(true);
    let autostart_delay_secs = obj
        .get("autostart_delay_secs")
        .and_then(|v| v.as_u64().or_else(|| v.as_f64().filter(|f| f.is_finite() && *f >= 0.0).map(|f| f as u64)))
        .map(|v| v.min(crate::tricorder::autostart::MAX_AUTOSTART_DELAY_SECS as u64) as u32)
        .unwrap_or(0);
    let autostart_elevated = obj.get("autostart_elevated").and_then(Value::as_bool) == Some(true);

    let min_row_h = normalize_min_row_h(
        obj.get("min_row_h"),
        default_min_row_h,
        min_row_h_floor,
        min_row_h_ceil,
    );
    let max_row_h = default_max_row_h.max(min_row_h);

    let mut tile_colors = BTreeMap::new();
    if let Some(raw_colors) = obj.get("tile_colors").and_then(Value::as_object) {
        for (raw_id, raw_col) in raw_colors {
            if !raw_id.is_empty() && raw_id.len() <= MAX_TILE_ID_LEN {
                if let Some(s) = raw_col.as_str().and_then(normalize_color_hex) {
                    tile_colors.insert(raw_id.clone(), s);
                }
            }
        }
    }

    let tile_order = obj.get("tile_order").and_then(Value::as_array).map(|arr| {
        arr.iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect::<Vec<_>>()
    });

    let hidden_tiles = obj
        .get("hidden_tiles")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let global_collapsed = obj.get("global_collapsed").and_then(Value::as_bool) == Some(true);
    let cpu_collapsed = obj.get("cpu_collapsed").and_then(Value::as_bool) == Some(true);
    let graph_style = obj
        .get("graph_style")
        .and_then(Value::as_str)
        .map(|s| GraphStyle::from_str_lossy(s, GraphStyle::TricorderClassic))
        .unwrap_or(GraphStyle::TricorderClassic);
    let time_window = obj
        .get("time_window")
        .and_then(Value::as_str)
        .map(TricorderTimeWindow::from_str_lossy)
        .unwrap_or(TricorderTimeWindow::Live3s);
    let window = obj
        .get("rt_window")
        .and_then(|v| serde_json::from_value::<SavedWindowPlacement>(v.clone()).ok())
        .filter(|w| w.width.is_finite() && w.height.is_finite() && w.width >= 320.0 && w.height >= 200.0);

    let known_keys = [
        "version",
        "theme",
        "follow_app_theme",
        "minimize_to_tray",
        "close_to_tray",
        "autostart",
        "autostart_mode",
        "autostart_open_tricorder",
        "autostart_delay_secs",
        "autostart_elevated",
        "min_row_h",
        "tile_order",
        "hidden_tiles",
        "tile_colors",
        "global_collapsed",
        "cpu_collapsed",
        "graph_style",
        "time_window",
        "rt_window",
    ];
    let mut extra = Map::new();
    for (k, v) in obj {
        if !known_keys.contains(&k.as_str()) {
            extra.insert(k.clone(), v.clone());
        }
    }

    TricorderConfig {
        version,
        theme,
        follow_app_theme,
        minimize_to_tray,
        close_to_tray,
        autostart,
        autostart_mode,
        autostart_open_tricorder,
        autostart_delay_secs,
        autostart_elevated,
        min_row_h,
        max_row_h,
        tile_order,
        hidden_tiles,
        tile_colors,
        global_collapsed,
        cpu_collapsed,
        focus_mode: false,
        graph_style,
        time_window,
        window,
        extra,
    }
}

/// Convert `#rrggbb` (or `#rgb`) to `egui::Color32`.
pub fn parse_hex_color(hex: &str) -> Color32 {
    let norm = normalize_color_hex(hex).unwrap_or_else(|| "#00ff88".to_string());
    let b = norm.as_bytes();
    let r = hex_byte(b[1], b[2]);
    let g = hex_byte(b[3], b[4]);
    let bl = hex_byte(b[5], b[6]);
    Color32::from_rgb(r, g, bl)
}

fn hex_byte(hi: u8, lo: u8) -> u8 {
    (hex_nibble(hi) << 4) | hex_nibble(lo)
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

/// Format an opaque `Color32` as lowercase `#rrggbb`.
pub fn format_hex_color(c: Color32) -> String {
    format!("#{:02x}{:02x}{:02x}", c.r(), c.g(), c.b())
}

/// Map canonical System Tricorder dark hex hues to readable Lightmode equivalents.
/// User-selected custom colours (`protected == true`) are never remapped!
pub fn themed_hex(dark_hex: &str, is_light: bool, protected: bool) -> Color32 {
    if !is_light || protected {
        return parse_hex_color(dark_hex);
    }
    let norm = normalize_color_hex(dark_hex).unwrap_or_else(|| "#00ff88".to_string());
    let mapped = match norm.as_str() {
        "#0a0a0f" => "#eef2f6",
        "#0e0e18" => "#f6f8fb",
        "#121218" => "#ffffff",
        "#0d0d1c" => "#f8fafc",
        "#0c0c16" => "#f4f7fa",
        "#1a1a28" | "#1a1a22" => "#d5dce4",
        "#1e1e2e" => "#e3e8ee",
        "#2a2a3a" => "#d8e0e8",
        "#2e2e3e" => "#ced8e2",
        "#2a2a1a" => "#fff2b3",
        "#3a3a2a" => "#b4a24b",
        "#1a2a1a" => "#e8f4ec",
        "#2a3a2a" => "#d8eadf",
        "#2a4a2a" => "#aec8b8",
        "#336633" => "#3b7251",
        "#00ff88" => "#008f4d",
        "#00aa55" => "#007a3e",
        "#00d4ff" => "#007f9f",
        "#00ffcc" => "#007f70",
        "#ffcc00" => "#8a6900",
        "#ffdd55" => "#8a7500",
        "#444444" => "#697582",
        "#ffffff" => "#1f2933",
        "#cccccc" => "#344050",
        "#aaaaaa" | "#888888" => "#52606d",
        "#555555" => "#637080",
        "#333333" => "#6b7785",
        "#222222" => "#cbd3dc",
        other => other,
    };
    parse_hex_color(mapped)
}

/// Clock display mode matching System Tricorder `_clock_display_mode(width)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockDisplayMode {
    TimeOnly,
    Stacked,
    Inline,
}

pub fn clock_display_mode(width: f32) -> ClockDisplayMode {
    if width < 900.0 {
        ClockDisplayMode::TimeOnly
    } else if width < 1300.0 {
        ClockDisplayMode::Stacked
    } else {
        ClockDisplayMode::Inline
    }
}

/// Shortens a GPU name to ~22 chars for compact display (matches `short_gpu_name`).
pub fn short_gpu_name(name: &str) -> String {
    const KEYWORDS: &[&str] = &[
        "RTX", "RX ", "GTX", "RX", "Arc", "Radeon", "NVIDIA", "AMD", "Intel",
    ];
    for kw in KEYWORDS {
        if let Some(idx) = name.find(kw) {
            return name[idx..].chars().take(22).collect::<String>().trim().to_string();
        }
    }
    name.chars().take(22).collect::<String>().trim().to_string()
}

/// Format MB/s with automatic GB/s scaling (`>= 1000 MB/s`). Matches `_fmt_mbps`.
pub fn fmt_mbps(v: f32) -> String {
    let v = if v.is_finite() { v.max(0.0) } else { 0.0 };
    if v >= 1000.0 {
        format!("{:.2} GB/s", v / 1000.0)
    } else if v >= 100.0 {
        format!("{v:.0} MB/s")
    } else {
        format!("{v:.1} MB/s")
    }
}

/// Compress sorted logical CPU indices to compact range string, e.g. `[0,1,10,11,12,13,22,23]` -> `"0-1,10-13,22-23"`.
pub fn fmt_ranges(indices: &[usize]) -> String {
    if indices.is_empty() {
        return String::new();
    }
    let mut sorted = indices.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut out = Vec::new();
    let mut start = sorted[0];
    let mut prev = sorted[0];
    for &n in &sorted[1..] {
        if n == prev + 1 {
            prev = n;
            continue;
        }
        if start != prev {
            out.push(format!("{start}-{prev}"));
        } else {
            out.push(format!("{start}"));
        }
        start = n;
        prev = n;
    }
    if start != prev {
        out.push(format!("{start}-{prev}"));
    } else {
        out.push(format!("{start}"));
    }
    out.join(",")
}
