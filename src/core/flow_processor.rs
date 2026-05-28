use crate::core::encryption_detector::{calculate_shannon_entropy, detect_encryption_type};
use crate::core::flow_metrics::{FlowAggregation, FlowMetrics, FlowStatistics, NetworkFlow};
use crate::types::{EncryptionType, ProtocolType};
use crate::wfp::flows::FlowData;
use chrono::Utc;

/// Flow Processor - Network Flow Data Processing Pipeline
///
/// Processes WFP flow data and converts it to NetworkFlow objects.
/// Provides flow aggregation by PID, IP, and process name.

/// Raw WFP flow data structure (legacy, kept for compatibility)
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

    // ---------------------------------------------------------------------------
    // FlowData (WFP) -> NetworkFlow conversion
    // ---------------------------------------------------------------------------

    /// Convert a WFP `FlowData` into a `NetworkFlow` and store it.
    ///
    /// This is the primary entry point for real-time flow processing.
    pub fn process_flow_data(&mut self, flow: &FlowData) -> NetworkFlow {
        let protocol = match flow.protocol.as_str() {
            "TCP" => ProtocolType::Tcp,
            "UDP" => ProtocolType::Udp,
            "ICMP" => ProtocolType::Icmp,
            _ => ProtocolType::Unknown,
        };

        let network_flow = NetworkFlow::new(
            self.flow_counter,
            &flow.process_name,
            protocol,
            &flow.local_ip,
            flow.local_port,
            &flow.remote_ip,
            flow.remote_port,
        );

        let mut nf = network_flow;
        nf.process_pid = flow.process_id;
        nf.direction = flow.direction.clone();
        nf.timestamp = flow.timestamp;

        self.flows.insert(self.flow_counter, nf.clone());
        self.statistics.add_flow(&nf);
        self.flow_counter += 1;

        nf
    }

    /// Process raw WFP flow data (legacy, uses WFPFlowData)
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

    // ---------------------------------------------------------------------------
    // Aggregation
    // ---------------------------------------------------------------------------

    /// Aggregate flows by process name
    pub fn aggregate_by_process(&mut self) -> Vec<FlowAggregation> {
        self.aggregations.clear();

        for flow in self.flows.values() {
            let key = format!("proc_{}_{}", flow.process_pid, flow.process_name);

            let agg = self.aggregations.entry(key).or_insert_with(|| FlowAggregation {
                process_name: flow.process_name.clone(),
                process_path: flow.process_path.clone(),
                process_pid: flow.process_pid,
                protocol: flow.protocol,
                local_ip: flow.local_ip.clone(),
                local_port: flow.local_port,
                remote_ip: flow.remote_ip.clone(),
                remote_port: flow.remote_port,
                encryption_type: flow.encryption_type,
                is_encrypted: flow.is_encrypted(),
                total_bytes_sent: 0,
                total_bytes_received: 0,
                total_packets: 0,
                flow_count: 0,
                first_seen: None,
                last_seen: None,
            });

            agg.total_bytes_sent += flow.metrics.bytes_sent;
            agg.total_bytes_received += flow.metrics.bytes_received;
            agg.total_packets += flow.metrics.packet_count;
            agg.flow_count += 1;

            if agg.first_seen.is_none() || flow.timestamp < agg.first_seen.unwrap() {
                agg.first_seen = Some(flow.timestamp);
            }
            if agg.last_seen.is_none() || flow.timestamp > agg.last_seen.unwrap() {
                agg.last_seen = Some(flow.timestamp);
            }
        }

        let mut result: Vec<FlowAggregation> = self.aggregations.values().cloned().collect();
        result.sort_by(|a, b| {
            let total_a = a.total_bytes_sent + a.total_bytes_received;
            let total_b = b.total_bytes_sent + b.total_bytes_received;
            total_b.cmp(&total_a)
        });
        result
    }

    /// Aggregate flows by remote IP
    pub fn aggregate_by_remote_ip(&mut self) -> Vec<FlowAggregation> {
        self.aggregations.clear();

        for flow in self.flows.values() {
            let key = format!("ip_{}", flow.remote_ip);

            let agg = self.aggregations.entry(key).or_insert_with(|| FlowAggregation {
                process_name: "Multiple".to_string(),
                process_path: String::new(),
                process_pid: 0,
                protocol: flow.protocol,
                local_ip: flow.local_ip.clone(),
                local_port: flow.local_port,
                remote_ip: flow.remote_ip.clone(),
                remote_port: flow.remote_port,
                encryption_type: flow.encryption_type,
                is_encrypted: flow.is_encrypted(),
                total_bytes_sent: 0,
                total_bytes_received: 0,
                total_packets: 0,
                flow_count: 0,
                first_seen: None,
                last_seen: None,
            });

            agg.total_bytes_sent += flow.metrics.bytes_sent;
            agg.total_bytes_received += flow.metrics.bytes_received;
            agg.total_packets += flow.metrics.packet_count;
            agg.flow_count += 1;

            if agg.first_seen.is_none() || flow.timestamp < agg.first_seen.unwrap() {
                agg.first_seen = Some(flow.timestamp);
            }
            if agg.last_seen.is_none() || flow.timestamp > agg.last_seen.unwrap() {
                agg.last_seen = Some(flow.timestamp);
            }
        }

        let mut result: Vec<FlowAggregation> = self.aggregations.values().cloned().collect();
        result.sort_by(|a, b| {
            let total_a = a.total_bytes_sent + a.total_bytes_received;
            let total_b = b.total_bytes_sent + b.total_bytes_received;
            total_b.cmp(&total_a)
        });
        result
    }

    /// Aggregate flows by PID
    pub fn aggregate_by_pid(&mut self) -> Vec<FlowAggregation> {
        self.aggregations.clear();

        for flow in self.flows.values() {
            let key = format!("pid_{}", flow.process_pid);

            let agg = self.aggregations.entry(key).or_insert_with(|| FlowAggregation {
                process_name: flow.process_name.clone(),
                process_path: flow.process_path.clone(),
                process_pid: flow.process_pid,
                protocol: flow.protocol,
                local_ip: flow.local_ip.clone(),
                local_port: flow.local_port,
                remote_ip: flow.remote_ip.clone(),
                remote_port: flow.remote_port,
                encryption_type: flow.encryption_type,
                is_encrypted: flow.is_encrypted(),
                total_bytes_sent: 0,
                total_bytes_received: 0,
                total_packets: 0,
                flow_count: 0,
                first_seen: None,
                last_seen: None,
            });

            agg.total_bytes_sent += flow.metrics.bytes_sent;
            agg.total_bytes_received += flow.metrics.bytes_received;
            agg.total_packets += flow.metrics.packet_count;
            agg.flow_count += 1;

            if agg.first_seen.is_none() || flow.timestamp < agg.first_seen.unwrap() {
                agg.first_seen = Some(flow.timestamp);
            }
            if agg.last_seen.is_none() || flow.timestamp > agg.last_seen.unwrap() {
                agg.last_seen = Some(flow.timestamp);
            }
        }

        let mut result: Vec<FlowAggregation> = self.aggregations.values().cloned().collect();
        result.sort_by(|a, b| {
            let total_a = a.total_bytes_sent + a.total_bytes_received;
            let total_b = b.total_bytes_sent + b.total_bytes_received;
            total_b.cmp(&total_a)
        });
        result
    }

    // ---------------------------------------------------------------------------
    // Query
    // ---------------------------------------------------------------------------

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

// Singleton Pattern - Uses LazyLock instead of static mut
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
