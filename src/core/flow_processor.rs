use crate::core::encryption_detector::{calculate_shannon_entropy, detect_encryption_type};
use crate::core::flow_metrics::{FlowAggregation, FlowMetrics, FlowStatistics, NetworkFlow};
/// Flow Processor - Network Flow Data Processing Pipeline
///
/// Processes WFP flow data and converts it to NetworkFlow objects.
/// Provides flow aggregation and statistics calculation.
use crate::types::{EncryptionType, ProtocolType};
use chrono::Utc;

/// Raw WFP flow data structure
#[derive(Debug, Clone)]
pub struct WFPFlowData {
    pub flow_id: u64,
    pub direction: String,
    pub process_pid: u32,
    pub process_name: String,
    pub process_path: String,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub protocol: u8,
    pub ip_version: u8,
    pub packet_count: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}

impl WFPFlowData {
    /// Map protocol number to ProtocolType
    pub fn protocol_from_number(num: u8) -> ProtocolType {
        match num {
            6 => ProtocolType::Tcp,
            17 => ProtocolType::Udp,
            1 => ProtocolType::Icmp,
            58 => ProtocolType::IcmpV6,
            132 => ProtocolType::Sctp,
            32 => ProtocolType::Dccp,
            _ => ProtocolType::Unknown,
        }
    }
}

/// Flow processor for converting WFP data to NetworkFlow objects
pub struct FlowProcessor {
    flows: std::collections::HashMap<u64, NetworkFlow>,
    aggregations: std::collections::HashMap<String, FlowAggregation>,
    flow_counter: u64,
    statistics: FlowStatistics,
}

impl FlowProcessor {
    pub fn new() -> Self {
        Self {
            flows: std::collections::HashMap::new(),
            aggregations: std::collections::HashMap::new(),
            flow_counter: 0,
            statistics: FlowStatistics::default(),
        }
    }

    /// Process raw WFP flow data
    pub fn process_wfp_flow(&mut self, wfp_data: &WFPFlowData) -> NetworkFlow {
        let protocol = WFPFlowData::protocol_from_number(wfp_data.protocol);

        let flow = NetworkFlow::new(
            self.flow_counter,
            &wfp_data.process_name,
            protocol,
            &wfp_data.local_ip,
            wfp_data.local_port,
            &wfp_data.remote_ip,
            wfp_data.remote_port,
        );

        let mut flow = flow;
        flow.process_pid = wfp_data.process_pid;
        flow.process_path = wfp_data.process_path.clone();
        flow.direction = wfp_data.direction.clone();
        flow.metrics.bytes_sent = wfp_data.bytes_sent;
        flow.metrics.bytes_received = wfp_data.bytes_received;
        flow.metrics.packet_count = wfp_data.packet_count;
        flow.metrics.protocol = protocol;

        self.flows.insert(self.flow_counter, flow.clone());
        self.statistics.add_flow(&flow);
        self.flow_counter += 1;

        flow
    }

    /// Process flow with payload for encryption detection
    pub fn process_wfp_flow_with_payload(
        &mut self,
        wfp_data: &WFPFlowData,
        payload: &[u8],
    ) -> NetworkFlow {
        let entropy = calculate_shannon_entropy(payload);
        let encryption_type = detect_encryption_type(payload, entropy);

        let mut flow = self.process_wfp_flow(wfp_data);
        flow.encryption_type = encryption_type;
        flow.entropy = entropy;

        flow
    }

    /// Get all flows
    pub fn get_flows(&self) -> Vec<&NetworkFlow> {
        self.flows.values().collect()
    }

    /// Get flow by ID
    pub fn get_flow(&self, flow_id: u64) -> Option<&NetworkFlow> {
        self.flows.get(&flow_id)
    }

    /// Get statistics
    pub fn get_statistics(&self) -> &FlowStatistics {
        &self.statistics
    }

    /// Clear all flows
    pub fn clear(&mut self) {
        self.flows.clear();
        self.aggregations.clear();
        self.statistics = FlowStatistics::default();
    }

    /// Get flow count
    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }
}

impl Default for FlowProcessor {
    fn default() -> Self {
        Self::new()
    }
}

// Singleton Pattern - FIX: Uses LazyLock instead of static mut
static FLOW_PROCESSOR_INSTANCE: std::sync::LazyLock<std::sync::Mutex<FlowProcessor>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(FlowProcessor::new()));

/// Get the singleton FlowProcessor instance
pub fn get_flow_processor() -> std::sync::MutexGuard<'static, FlowProcessor> {
    FLOW_PROCESSOR_INSTANCE.lock().unwrap()
}

/// Clear the singleton FlowProcessor instance (for testing)
pub fn clear_flow_processor() {
    let mut processor = FLOW_PROCESSOR_INSTANCE.lock().unwrap();
    processor.clear();
}
