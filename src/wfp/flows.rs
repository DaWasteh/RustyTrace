/// Flow Tracking for WFP Backend
///
/// Tracks active network flows captured from WFP callouts.
use chrono::{DateTime, Utc};

/// Captured flow data from WFP callout callback
#[derive(Debug, Clone)]
pub struct FlowData {
    /// Unique flow identifier (monotonically increasing)
    pub flow_id: u64,
    /// Process ID that initiated/received the connection
    pub process_id: u32,
    /// Process name (resolved from PID)
    pub process_name: String,
    /// Process executable path
    pub process_path: String,
    /// Direction: "INBOUND" or "OUTBOUND"
    pub direction: String,
    /// Protocol: "TCP", "UDP", "ICMP", etc.
    pub protocol: String,
    /// IP version: "IPv4" or "IPv6"
    pub ip_version: String,
    /// Local (source for outbound, dest for inbound) IP address
    pub local_ip: String,
    /// Local port
    pub local_port: u16,
    /// Remote (dest for outbound, source for inbound) IP address
    pub remote_ip: String,
    /// Remote port
    pub remote_port: u16,
    /// Bytes sent by the process
    pub bytes_sent: u64,
    /// Bytes received by the process
    pub bytes_received: u64,
    /// Timestamp when the flow was captured
    pub timestamp: DateTime<Utc>,
    /// Packet payload (first packet only, for web traffic analysis)
    pub payload: Option<Vec<u8>>,
}

impl FlowData {
    /// Get total bytes transferred
    pub fn total_bytes(&self) -> u64 {
        self.bytes_sent + self.bytes_received
    }

    /// Check if flow is TCP
    pub fn is_tcp(&self) -> bool {
        self.protocol == "TCP"
    }

    /// Check if flow is UDP
    pub fn is_udp(&self) -> bool {
        self.protocol == "UDP"
    }

    /// Format local address as string
    pub fn local_addr(&self) -> String {
        format!("{}:{}", self.local_ip, self.local_port)
    }

    /// Format remote address as string
    pub fn remote_addr(&self) -> String {
        format!("{}:{}", self.remote_ip, self.remote_port)
    }

    /// Format remote address as host:port string
    pub fn remote_host(&self) -> String {
        format!("{}:{}", self.remote_ip, self.remote_port)
    }
}

/// Flow tracker for monitoring active connections
pub struct FlowTracker {
    flows: std::collections::HashMap<u64, FlowData>,
}

impl FlowTracker {
    pub fn new() -> Self {
        Self {
            flows: std::collections::HashMap::new(),
        }
    }

    /// Add or update a flow
    pub fn add_flow(&mut self, flow: FlowData) {
        self.flows.insert(flow.flow_id, flow);
    }

    /// Remove a flow
    pub fn remove_flow(&mut self, flow_id: u64) {
        self.flows.remove(&flow_id);
    }

    /// Get all active flows
    pub fn get_flows(&self) -> Vec<&FlowData> {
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
