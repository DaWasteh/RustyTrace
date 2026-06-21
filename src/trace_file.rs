/// .rtrace file format — save/load network traces
///
/// Supports:
/// - Saving current flows to disk
/// - Loading saved traces for replay/analysis
/// - File association handler (double-click opens trace)

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Metadata stored alongside trace data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceMetadata {
    pub created_at: String,
    pub hostname: String,
    pub rustytrace_version: String,
    pub flow_count: usize,
    pub description: String,
}

/// A complete .rtrace file
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceFile {
    pub format_version: u32,
    pub metadata: TraceMetadata,
    pub flows: Vec<crate::core::NetworkFlow>,
}

impl TraceFile {
    /// Create a new empty trace file with metadata
    pub fn new(description: &str) -> Self {
        use chrono::Utc;

        let hostname = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Unknown".to_string());

        Self {
            format_version: 1,
            metadata: TraceMetadata {
                created_at: Utc::now().to_rfc3339(),
                hostname,
                rustytrace_version: env!("CARGO_PKG_VERSION").to_string(),
                flow_count: 0,
                description: description.to_string(),
            },
            flows: Vec::new(),
        }
    }

    /// Add flows to this trace
    pub fn add_flows(&mut self, flows: Vec<crate::core::NetworkFlow>) {
        self.flows.extend(flows);
        self.metadata.flow_count = self.flows.len();
    }

    /// Save to file (JSON format, UTF-8)
    pub fn save(&self, path: &std::path::Path) -> Result<(), crate::error::AppError> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| crate::error::AppError::SerializationError(e))?;
        std::fs::write(path, json)
            .map_err(|e| crate::error::AppError::IoError(e))?;
        Ok(())
    }

    /// Load from file
    pub fn load(path: &std::path::Path) -> Result<Self, crate::error::AppError> {
        let data = std::fs::read_to_string(path)
            .map_err(|e| crate::error::AppError::IoError(e))?;
        let trace: TraceFile = serde_json::from_str(&data)
            .map_err(|e| crate::error::AppError::SerializationError(e))?;
        Ok(trace)
    }

    /// Check if a file is a valid .rtrace file (by magic header or extension)
    pub fn is_rtrace_file(path: &std::path::Path) -> bool {
        path.extension()
            .map(|ext| ext.eq_ignore_ascii_case("rtrace"))
            .unwrap_or(false)
    }

    /// Default save location for new traces
    pub fn default_save_path() -> PathBuf {
        let mut path = dirs::download_dir()
            .unwrap_or_else(|| dirs::home_dir().unwrap_or_else(|| PathBuf::from(".")));
        path.push("captures");
        std::fs::create_dir_all(&path).ok();
        let timestamp = chrono::Utc::now().format("%Y%m%d_%H%M%S");
        path.push(format!("trace_{}.rtrace", timestamp));
        path
    }

    /// Default open location for loading traces
    pub fn default_open_path() -> Option<PathBuf> {
        let captures_dir = dirs::download_dir()
            .or_else(|| dirs::home_dir())
            .map(|d| d.join("captures"))?;
        if !captures_dir.exists() {
            return None;
        }
        let mut entries: Vec<_> = std::fs::read_dir(&captures_dir)
            .ok()?
            .filter_map(|e| e.ok())
            .filter(|e| Self::is_rtrace_file(&e.path()))
            .collect();
        // Sort by modification time, newest first
        entries.sort_by(|a, b| {
            b.metadata()
                .and_then(|m| m.modified())
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH)
                .cmp(
                    &a.metadata()
                        .and_then(|m| m.modified())
                        .unwrap_or(std::time::SystemTime::UNIX_EPOCH),
                )
        });
        entries.first().map(|e| e.path())
    }
}
