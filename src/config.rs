/// Configuration management for RustyTrace
///
/// Handles loading, saving, and accessing application configuration.
use crate::types::{FlightGpuDisplayMode, GraphStyle, ThemeKind, TimeAxisMode};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::LazyLock;

/// Application configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    /// Legacy IPC address field (kept for config compatibility)
    #[serde(default = "default_ipc_address")]
    pub ipc_address: String,
    /// Telemetry sampling interval in milliseconds (250..=5000)
    #[serde(default = "default_refresh_ms")]
    pub refresh_interval_ms: u64,
    /// Maximum number of flows to retain in UI history
    #[serde(default = "default_max_flows")]
    pub max_flows_displayed: usize,
    /// Log level (debug, info, warn, error)
    #[serde(default = "default_log_level")]
    pub log_level: String,
    /// Default action for unmatched rules
    #[serde(default = "default_rule_action")]
    pub default_rule_action: String,
    /// Enable OS firewall backend (WFP / nftables / pf)
    #[serde(default = "default_true")]
    pub wfp_enabled: bool,
    /// Auto-start background service
    #[serde(default)]
    pub auto_start_service: bool,
    /// UI zoom factor (1.0 = native). Applied via egui zoom_factor.
    #[serde(default = "default_ui_scale")]
    pub ui_scale: f32,
    /// Active visual theme (Obsidian Dark, Phosphor Green, Amber CRT, Blueprint Blue, Daylight)
    #[serde(default)]
    pub theme: ThemeKind,
    /// Target UI animation cadence in Hz (15..=60). Smooth 60Hz oscilloscope by default.
    #[serde(default = "default_target_fps")]
    pub target_fps: u32,
    /// Flight Recorder ring-buffer retention window in seconds (default 900s = 15 min)
    #[serde(default = "default_flight_recorder_secs")]
    pub flight_recorder_seconds: usize,
    /// Enable background reverse DNS (PTR) lookups for remote IPs
    #[serde(default = "default_true")]
    pub reverse_dns_enabled: bool,
    /// Automatically kill existing TCP connections when adding a Block rule
    #[serde(default = "default_true")]
    pub kill_existing_on_block: bool,
    /// Keep floating Mini-Mode window always on top
    #[serde(default = "default_true")]
    pub mini_mode_always_on_top: bool,
    /// Show listening sockets by default in Connections view
    #[serde(default)]
    pub show_listening_sockets: bool,
    /// Show loopback / localhost connections by default
    #[serde(default)]
    pub show_loopback: bool,
    /// CPU spike threshold (%) for Flight Recorder automatic markers
    #[serde(default = "default_cpu_spike_threshold")]
    pub cpu_spike_threshold: f32,
    /// Per-GPU utilization spike threshold (%) for Flight Recorder automatic markers
    #[serde(default = "default_gpu_spike_threshold")]
    pub gpu_spike_threshold: f32,
    /// How GPUs are rendered in Flight Recorder (`combined` overlay vs `separate` per-GPU strips)
    #[serde(default)]
    pub flight_gpu_display_mode: FlightGpuDisplayMode,
    /// Opt-in local Flight Recorder archive saved in the OS Documents folder (off by default)
    #[serde(default)]
    pub flight_archive_enabled: bool,
    /// Retention window (days) for archived Flight Recorder sessions & spike events
    #[serde(default = "default_flight_archive_max_days")]
    pub flight_archive_max_days: u32,
    /// Maximum disk footprint (MB) for archived Flight Recorder sessions
    #[serde(default = "default_flight_archive_max_mb")]
    pub flight_archive_max_mb: u32,
    /// Per-view graph display style overrides (all default to `TmogOscilloscope`)
    #[serde(default)]
    pub dashboard_graph_style: GraphStyle,
    #[serde(default)]
    pub performance_graph_style: GraphStyle,
    #[serde(default)]
    pub flight_graph_style: GraphStyle,
    #[serde(default)]
    pub traffic_graph_style: GraphStyle,
    #[serde(default)]
    pub processes_graph_style: GraphStyle,
    #[serde(default)]
    pub mini_graph_style: GraphStyle,
    #[serde(default)]
    pub sidebar_graph_style: GraphStyle,
    /// Horizontal time-axis scaling for TMOG views (defaults to `Logarithmic` with peak preservation)
    #[serde(default)]
    pub time_axis_mode: TimeAxisMode,
    /// Overlay CPU kernel-mode utilization trace (classic NT Task Manager / TMOG feature)
    #[serde(default)]
    pub show_kernel_times: bool,
    /// Keep the main RustyTrace window always on top of other windows
    #[serde(default)]
    pub always_on_top: bool,
}

fn default_ipc_address() -> String {
    "tcp://localhost:5555".to_string()
}
fn default_refresh_ms() -> u64 {
    1000
}
fn default_max_flows() -> usize {
    10000
}
fn default_log_level() -> String {
    "info".to_string()
}
fn default_rule_action() -> String {
    "allow".to_string()
}
fn default_true() -> bool {
    true
}
fn default_ui_scale() -> f32 {
    1.0
}
fn default_target_fps() -> u32 {
    60
}
fn default_flight_recorder_secs() -> usize {
    900
}
fn default_cpu_spike_threshold() -> f32 {
    80.0
}
fn default_gpu_spike_threshold() -> f32 {
    90.0
}
fn default_flight_archive_max_days() -> u32 {
    14
}
fn default_flight_archive_max_mb() -> u32 {
    250
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            ipc_address: default_ipc_address(),
            refresh_interval_ms: default_refresh_ms(),
            max_flows_displayed: default_max_flows(),
            log_level: default_log_level(),
            default_rule_action: default_rule_action(),
            wfp_enabled: true,
            auto_start_service: false,
            ui_scale: default_ui_scale(),
            theme: ThemeKind::default(),
            target_fps: default_target_fps(),
            flight_recorder_seconds: default_flight_recorder_secs(),
            reverse_dns_enabled: true,
            kill_existing_on_block: true,
            mini_mode_always_on_top: true,
            show_listening_sockets: false,
            show_loopback: false,
            cpu_spike_threshold: default_cpu_spike_threshold(),
            gpu_spike_threshold: default_gpu_spike_threshold(),
            flight_gpu_display_mode: FlightGpuDisplayMode::Combined,
            flight_archive_enabled: false,
            flight_archive_max_days: default_flight_archive_max_days(),
            flight_archive_max_mb: default_flight_archive_max_mb(),
            dashboard_graph_style: GraphStyle::TmogOscilloscope,
            performance_graph_style: GraphStyle::TmogOscilloscope,
            flight_graph_style: GraphStyle::TmogOscilloscope,
            traffic_graph_style: GraphStyle::TmogOscilloscope,
            processes_graph_style: GraphStyle::TmogOscilloscope,
            mini_graph_style: GraphStyle::TmogOscilloscope,
            sidebar_graph_style: GraphStyle::TmogOscilloscope,
            time_axis_mode: TimeAxisMode::Logarithmic,
            show_kernel_times: false,
            always_on_top: false,
        }
    }
}

impl AppConfig {
    /// Get the config directory path (`~/.config/rustytrace` or `%APPDATA%\rustytrace`)
    pub fn config_dir() -> PathBuf {
        let mut path = dirs::config_dir().unwrap_or_else(|| PathBuf::from("."));
        path.push("rustytrace");
        path
    }

    /// Get the default config file path
    pub fn config_path() -> PathBuf {
        Self::config_dir().join("config.toml")
    }

    /// Load configuration from file
    pub fn load() -> Result<Self, ConfigError> {
        let path = Self::config_path();

        if path.exists() {
            let content = fs::read_to_string(&path)?;
            let mut config: AppConfig = toml::from_str(&content)?;
            config.sanitize();
            tracing::info!("Configuration loaded from {:?}", path);
            Ok(config)
        } else {
            let config = Self::default();
            tracing::info!("Using default configuration");
            Ok(config)
        }
    }

    /// Guard numeric config fields against `NaN` / `Infinity` or extreme out-of-range values
    /// (in Rust, `f32::NAN.clamp(a, b)` returns `NaN`!).
    pub fn sanitize(&mut self) {
        self.ui_scale = if self.ui_scale.is_finite() {
            self.ui_scale.clamp(0.7, 2.2)
        } else {
            1.0
        };
        self.cpu_spike_threshold = if self.cpu_spike_threshold.is_finite() {
            self.cpu_spike_threshold.clamp(10.0, 100.0)
        } else {
            80.0
        };
        self.gpu_spike_threshold = if self.gpu_spike_threshold.is_finite() {
            self.gpu_spike_threshold.clamp(20.0, 99.0)
        } else {
            90.0
        };
        self.flight_archive_max_days = self.flight_archive_max_days.clamp(1, 365);
        self.flight_archive_max_mb = self.flight_archive_max_mb.clamp(20, 4096);
        self.refresh_interval_ms = self.refresh_interval_ms.clamp(100, 10_000);
        self.target_fps = self.target_fps.clamp(5, 240);
        self.flight_recorder_seconds = self.flight_recorder_seconds.clamp(60, 86_400);
        self.max_flows_displayed = self.max_flows_displayed.clamp(50, 50_000);
    }

    /// Save configuration to file
    pub fn save(&self) -> std::io::Result<()> {
        let path = Self::config_path();

        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }

        let content = toml::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
        fs::write(&path, content)?;
        tracing::info!("Configuration saved to {:?}", path);
        Ok(())
    }
}

/// Global configuration instance
pub static APP_CONFIG: LazyLock<AppConfig> =
    LazyLock::new(|| AppConfig::load().unwrap_or_default());

/// Configuration error type
#[derive(thiserror::Error, Debug)]
pub enum ConfigError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TOML parse error: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("TOML serialize error: {0}")]
    Serialize(#[from] toml::ser::Error),
}
