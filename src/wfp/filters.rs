/// Filter Management for WFP Backend
///
/// Manages the lifecycle of WFP filters.

use crate::error::WfpError;
use crate::types::RuleAction;
use crate::wfp::backend::WFPBackend;

/// Filter manager for creating and removing WFP filters
pub struct FilterManager {
    backend: WFPBackend,
}

impl FilterManager {
    /// Create a new FilterManager
    pub fn new(backend: WFPBackend) -> Self {
        Self { backend }
    }

    /// Create an allow filter for a process
    pub fn create_allow_filter(&mut self, process_path: &str) -> Result<u32, WfpError> {
        self.backend.create_filter(process_path, RuleAction::Allow)
    }

    /// Create a block filter for a process
    pub fn create_block_filter(&mut self, process_path: &str) -> Result<u32, WfpError> {
        self.backend.create_filter(process_path, RuleAction::Block)
    }

    /// Remove a filter
    pub fn remove_filter(&mut self, filter_id: u32) -> Result<(), WfpError> {
        self.backend.remove_filter(filter_id)
    }

    /// Get all active filters
    pub fn get_active_filters(&self) -> Vec<crate::wfp::backend::FilterInfo> {
        self.backend.get_active_filters()
    }
}
