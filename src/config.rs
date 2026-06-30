/// Configuration management for RustyTrace
///
/// Handles loading, saving, and accessing application configuration.
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::LazyLock;

/// Application configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    /// IPC address for ZeroMQ communication
    pub ipc_address: String,
    /// UI refresh interval in milliseconds
    pub refresh_interval_ms: u64,
    /// Maximum number of flows to display
    pub max_flows_displayed: usize,
    /// Log level (debug, info, warn, error)
    pub log_level: String,
    /// Default action for unmatched rules
    pub default_rule_action: String,
    /// Enable WFP backend
    pub wfp_enabled: bool,
    /// Auto-start Windows service
    pub auto_start_service: bool,
    /// UI zoom factor (1.0 = native). Applied via egui zoom_factor.
    #[serde(default = "default_ui_scale")]
    pub ui_scale: f32,
}

fn default_ui_scale() -> f32 {
    1.0
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            ipc_address: "tcp://localhost:5555".to_string(),
            refresh_interval_ms: 1000,
            max_flows_displayed: 10000,
            log_level: "info".to_string(),
            default_rule_action: "allow".to_string(),
            wfp_enabled: true,
            auto_start_service: false,
            ui_scale: default_ui_scale(),
        }
    }
}

impl AppConfig {
    /// Get the default config file path
    pub fn config_path() -> PathBuf {
        let mut path = dirs::config_dir().unwrap_or_else(|| PathBuf::from("."));
        path.push("rustytrace");
        path.push("config.toml");
        path
    }

    /// Load configuration from file
    pub fn load() -> Result<Self, ConfigError> {
        let path = Self::config_path();

        if path.exists() {
            let content = fs::read_to_string(&path)?;
            let config: AppConfig = toml::from_str(&content)?;
            tracing::info!("Configuration loaded from {:?}", path);
            Ok(config)
        } else {
            let config = Self::default();
            tracing::info!("Using default configuration");
            Ok(config)
        }
    }

    /// Save configuration to file
    pub fn save(&self) -> std::io::Result<()> {
        let path = Self::config_path();

        // Create directory if it doesn't exist
        if let Some(parent) = path.parent() {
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
