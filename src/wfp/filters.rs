/// Filter Management for WFP Backend
///
/// Manages the lifecycle of WFP filters, bridging the RuleEngine
/// with the WFP backend.
use crate::error::WfpError;
use crate::types::RuleAction;
use crate::wfp::backend::{FilterInfo, WFPBackend};

/// Filter manager for creating and removing WFP filters
pub struct FilterManager {
    backend: std::sync::Arc<std::sync::Mutex<WFPBackend>>,
}

impl FilterManager {
    /// Create a new FilterManager
    pub fn new(backend: WFPBackend) -> Self {
        Self {
            backend: std::sync::Arc::new(std::sync::Mutex::new(backend)),
        }
    }

    /// Create an allow filter for a process
    pub fn create_allow_filter(&mut self, process_path: &str) -> Result<u32, WfpError> {
        let mut backend = self.backend.lock().unwrap();
        backend.create_filter(process_path, RuleAction::Allow)
    }

    /// Create a block filter for a process
    pub fn create_block_filter(&mut self, process_path: &str) -> Result<u32, WfpError> {
        let mut backend = self.backend.lock().unwrap();
        backend.create_filter(process_path, RuleAction::Block)
    }

    /// Remove a filter
    pub fn remove_filter(&mut self, filter_id: u32) -> Result<(), WfpError> {
        let mut backend = self.backend.lock().unwrap();
        backend.remove_filter(filter_id)
    }

    /// Get all active filters
    pub fn get_active_filters(&self) -> Vec<FilterInfo> {
        let backend = self.backend.lock().unwrap();
        backend.get_active_filters()
    }

    /// Update rules in the backend for classify callback filtering
    pub fn update_rules(&self, rules: Vec<crate::core::rule_engine::AccessRule>) {
        let backend = self.backend.lock().unwrap();
        backend.update_rules(rules);
    }
}
