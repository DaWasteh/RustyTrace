/// RustyTrace - Library Root
///
/// This crate provides network traffic monitoring and process filtering
/// using the Windows Filtering Platform (WFP).

pub mod config;
pub mod error;
pub mod types;
pub mod core;
pub mod ipc;
pub mod wfp;
pub mod ui;
pub mod service;

// Re-export commonly used items
pub use error::{Result, AppError};
pub use types::*;
pub use core::{EventBus, RuleEngine, ProcessInfo, FlowMetrics};
