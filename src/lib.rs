/// RustyTrace - Library Root
///
/// This crate provides network traffic monitoring and process filtering
/// using the Windows Filtering Platform (WFP).
pub mod config;
pub mod core;
pub mod dns_cache;
pub mod elevation;
pub mod error;
pub mod ipc;
pub mod service;
pub mod suffix_trie;
pub mod trace_file;
pub mod types;
pub mod ui;
pub mod wfp;
pub mod winmanifest;

// Re-export commonly used items
pub use core::{EventBus, FlowMetrics, ProcessInfo, RuleEngine};
pub use error::{AppError, Result};
pub use types::*;
