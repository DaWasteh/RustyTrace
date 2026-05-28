/// Flow Tracking for WFP Backend
///
/// Tracks active network flows.

use std::collections::HashMap;
use chrono::{DateTime, Utc};

/// Tracked flow metadata
#[derive(Debug, Clone)]
pub struct FlowMetadata {
    pub flow_key: u64,
    pub process_id: u32,
    pub protocol: String,
    pub local_port: u16,
    pub remote_port: u16,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub start_time: DateTime<Utc>,
}

/// Flow tracker for monitoring active connections
pub struct FlowTracker {
    flows: HashMap<u64, FlowMetadata>,
}

impl FlowTracker {
    pub fn new() -> Self {
        Self {
            flows: HashMap::new(),
        }
    }

    /// Add or update a flow
    pub fn add_flow(&mut self, metadata: FlowMetadata) {
        self.flows.insert(metadata.flow_key, metadata);
    }

    /// Remove a flow
    pub fn remove_flow(&mut self, flow_key: u64) {
        self.flows.remove(&flow_key);
    }

    /// Get all active flows
    pub fn get_flows(&self) -> Vec<&FlowMetadata> {
        self.flows.values().collect()
    }

    /// Get flow count
    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }

    /// Clear all flows
    pub fn clear(&mut self) {
        self.flows.clear();
    }
}

impl Default for FlowTracker {
    fn default() -> Self {
        Self::new()
    }
}
