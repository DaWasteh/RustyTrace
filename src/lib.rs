/// RustyTrace library root.
///
/// Cross-platform network monitor, per-app/per-IP kernel firewall controller
/// (Windows WFP, Linux nftables + cgroup v2, macOS pf), and system monitor.
pub mod app_icon;
pub mod config;
pub mod core;
pub mod diagnostics;
pub mod dns_cache;
pub mod elevation;
pub mod error;
pub mod ipc;
pub mod platform;
pub mod service;
pub mod suffix_trie;
pub mod telemetry;
pub mod trace_file;
pub mod traceroute;
pub mod tricorder;
pub mod types;
pub mod ui;
pub mod wfp;
pub mod winmanifest;

// Re-export commonly used items
pub use core::{EventBus, FlowMetrics, ProcessInfo, RuleEngine};
pub use error::{AppError, Result};
pub use types::*;
