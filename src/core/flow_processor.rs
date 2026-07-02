use crate::core::encryption_detector::{calculate_shannon_entropy, detect_encryption_type};
use crate::core::flow_metrics::{FlowAggregation, FlowStatistics, NetworkFlow};
use crate::core::web_traffic_parser::{self, WebFlow};
use crate::types::{EncryptionType, ProtocolType, WebProtocolType};
use crate::wfp::flows::FlowData;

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
    web_flows: Vec<WebFlow>,
    web_flow_counter: u64,
    flow_counter: u64,
    statistics: FlowStatistics,
}

impl FlowProcessor {
    pub fn new() -> Self {
        Self {
            flows: std::collections::HashMap::new(),
            aggregations: std::collections::HashMap::new(),
            web_flows: Vec::new(),
            web_flow_counter: 0,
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
        nf.process_path = flow.process_path.clone();
        nf.direction = flow.direction.clone();
        nf.timestamp = flow.timestamp;
        nf.metrics.bytes_sent = flow.bytes_sent;
        nf.metrics.bytes_received = flow.bytes_received;
        nf.metrics.packet_count = 1;
        nf.metrics.protocol = protocol;
        nf.metrics.local_port = flow.local_port;
        nf.metrics.remote_port = flow.remote_port;
        nf.metrics.start_time = Some(flow.timestamp);
        nf.metrics.end_time = Some(flow.timestamp);
        if let Some(ref payload) = flow.payload {
            if !payload.is_empty() {
                nf.entropy = calculate_shannon_entropy(payload);
                nf.encryption_type = detect_encryption_type(payload, nf.entropy);
            }
        }

        // Detect web traffic from payload if available. If no payload is
        // available (e.g. IP Helper polling fallback), infer common web
        // protocols from metadata/ports so the Web Traffic tab is still useful.
        let parsed_from_payload = flow
            .payload
            .as_ref()
            .filter(|payload| !payload.is_empty())
            .map(|payload| {
                self.analyze_web_traffic(&nf, payload, &flow.process_name, &flow.process_path)
            })
            .unwrap_or(false);
        if !parsed_from_payload {
            self.analyze_web_traffic_from_metadata(&nf, &flow.process_name, &flow.process_path);
        }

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
        flow.metrics.local_port = wfp_data.local_port;
        flow.metrics.remote_port = wfp_data.remote_port;
        flow.metrics.start_time = Some(flow.timestamp);
        flow.metrics.end_time = Some(flow.timestamp);

        self.analyze_web_traffic_from_metadata(
            &flow,
            &wfp_data.process_name,
            &wfp_data.process_path,
        );

        self.flows.insert(self.flow_counter, flow.clone());
        self.statistics.add_flow(&flow);
        self.flow_counter += 1;

        flow
    }

    /// Process flow with payload for encryption and web-traffic detection.
    pub fn process_wfp_flow_with_payload(
        &mut self,
        wfp_data: &WFPFlowData,
        payload: &[u8],
    ) -> NetworkFlow {
        let entropy = calculate_shannon_entropy(payload);
        let encryption_type = detect_encryption_type(payload, entropy);

        let web_count_before = self.web_flows.len();
        let web_counter_before = self.web_flow_counter;
        let mut flow = self.process_wfp_flow(wfp_data);
        flow.encryption_type = encryption_type;
        flow.entropy = entropy;

        if let Some(stored) = self.flows.get_mut(&flow.flow_id) {
            stored.encryption_type = encryption_type;
            stored.entropy = entropy;
        }

        if !payload.is_empty() {
            // Replace a metadata-only web entry with the richer payload-derived one.
            self.web_flows.truncate(web_count_before);
            self.web_flow_counter = web_counter_before;
            if !self.analyze_web_traffic(
                &flow,
                payload,
                &wfp_data.process_name,
                &wfp_data.process_path,
            ) {
                self.analyze_web_traffic_from_metadata(
                    &flow,
                    &wfp_data.process_name,
                    &wfp_data.process_path,
                );
            }
        }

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

            let agg = self
                .aggregations
                .entry(key)
                .or_insert_with(|| FlowAggregation {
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

            let agg = self
                .aggregations
                .entry(key)
                .or_insert_with(|| FlowAggregation {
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

            let agg = self
                .aggregations
                .entry(key)
                .or_insert_with(|| FlowAggregation {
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
        self.web_flows.clear();
        self.web_flow_counter = 0;
        self.statistics = FlowStatistics::default();
    }

    /// Get flow count
    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }

    // ---------------------------------------------------------------------------
    // Web Traffic Analysis
    // ---------------------------------------------------------------------------

    /// Analyze a flow's payload for web traffic (TLS SNI, HTTP request).
    /// Returns `true` when the payload was recognized as web traffic.
    fn analyze_web_traffic(
        &mut self,
        flow: &NetworkFlow,
        payload: &[u8],
        process_name: &str,
        process_path: &str,
    ) -> bool {
        let (proto, tls_hello, http_req) =
            web_traffic_parser::get_web_traffic_parser_mut().detect_protocol(payload);

        if proto == WebProtocolType::Unknown {
            return false;
        }

        let entropy = calculate_shannon_entropy(payload);
        let encryption_type = detect_encryption_type(payload, entropy);
        let is_encrypted = encryption_type != EncryptionType::None
            || matches!(
                proto,
                WebProtocolType::TlsHandshake | WebProtocolType::Https
            );

        let display_proto = match proto {
            WebProtocolType::TlsHandshake => WebProtocolType::Https,
            WebProtocolType::Http => WebProtocolType::Http,
            WebProtocolType::WebSocket => WebProtocolType::WebSocket,
            other => other,
        };

        let host = tls_hello
            .as_ref()
            .and_then(|t| (!t.server_name.is_empty()).then(|| t.server_name.clone()))
            .or_else(|| {
                http_req
                    .as_ref()
                    .and_then(|h| (!h.host.is_empty()).then(|| h.host.clone()))
            })
            .unwrap_or_else(|| flow.remote_ip.clone());

        let url = http_req.as_ref().map(|h| h.url.clone()).unwrap_or_default();

        let tls_version = tls_hello
            .as_ref()
            .map(|t| format_tls_version(t.version))
            .unwrap_or_default();

        self.push_web_flow(WebFlow {
            flow_id: self.web_flow_counter,
            process_pid: flow.process_pid,
            process_name: process_name.to_string(),
            process_path: process_path.to_string(),
            local_ip: flow.local_ip.clone(),
            local_port: flow.local_port,
            remote_ip: flow.remote_ip.clone(),
            remote_port: flow.remote_port,
            direction: flow.direction.clone(),
            protocol: display_proto,
            tls_version,
            is_encrypted,
            http_method: http_req
                .as_ref()
                .map(|h| h.method.clone())
                .unwrap_or_default(),
            url,
            host,
            bytes_sent: flow.metrics.bytes_sent,
            bytes_received: flow.metrics.bytes_received,
            packet_count: flow.metrics.packet_count,
            start_time: Some(flow.timestamp),
            end_time: None,
            tls_handshake: tls_hello,
            http_request: http_req,
            entropy,
            encryption_type: encryption_type.to_string(),
        });
        true
    }

    /// Infer web traffic without payload from protocol/port metadata.
    /// This is used by the IP Helper polling fallback where Windows exposes
    /// connection tuples but not packet contents.
    fn analyze_web_traffic_from_metadata(
        &mut self,
        flow: &NetworkFlow,
        process_name: &str,
        process_path: &str,
    ) -> bool {
        let port = flow.remote_port;
        let protocol = match (flow.protocol, port) {
            // HTTP ports
            (ProtocolType::Tcp, 80 | 8080 | 8000 | 8888 | 3000 | 5000 | 9090 | 8008 | 8880) => {
                WebProtocolType::Http
            }
            // HTTPS ports — comprehensive coverage for browsers, CDNs, APIs
            (ProtocolType::Tcp, 443 | 8443 | 4443 | 5443 | 9443) => WebProtocolType::Https,
            // HTTP/3 (QUIC over UDP)
            (ProtocolType::Udp, 443 | 8443) => WebProtocolType::Http3,
            // Browser processes on any high port → treat as web traffic
            // (CDNs, analytics, APIs, WebSocket upgrades, etc.)
            (ProtocolType::Tcp, 1024..) if Self::is_browser_process(process_name) => {
                WebProtocolType::Https
            }
            _ => return false,
        };

        let is_encrypted = !matches!(protocol, WebProtocolType::Http);
        let (tls_version, encryption_type) = if is_encrypted {
            ("TLS/QUIC".to_string(), "TLS".to_string())
        } else {
            (String::new(), EncryptionType::None.to_string())
        };

        self.push_web_flow(WebFlow {
            flow_id: self.web_flow_counter,
            process_pid: flow.process_pid,
            process_name: process_name.to_string(),
            process_path: process_path.to_string(),
            local_ip: flow.local_ip.clone(),
            local_port: flow.local_port,
            remote_ip: flow.remote_ip.clone(),
            remote_port: flow.remote_port,
            direction: flow.direction.clone(),
            protocol,
            tls_version,
            is_encrypted,
            http_method: String::new(),
            url: String::new(),
            host: flow.remote_ip.clone(),
            bytes_sent: flow.metrics.bytes_sent,
            bytes_received: flow.metrics.bytes_received,
            packet_count: flow.metrics.packet_count,
            start_time: Some(flow.timestamp),
            end_time: None,
            tls_handshake: None,
            http_request: None,
            entropy: 0.0,
            encryption_type,
        });
        true
    }

    /// Check if a process name looks like a web browser.
    fn is_browser_process(name: &str) -> bool {
        let n = name.to_lowercase();
        n.contains("chrome")
            || n.contains("chromium")
            || n.contains("firefox")
            || n.contains("edge")
            || n.contains("brave")
            || n.contains("opera")
            || n.contains("vivaldi")
            || n.contains("safari")
            || n.contains("waterfox")
            || n.contains("librewolf")
            || n.contains("thunderbird")
            || n.contains("electron")
    }

    fn push_web_flow(&mut self, web_flow: WebFlow) {
        self.web_flows.push(web_flow);
        self.web_flow_counter += 1;
    }

    /// Get all captured web traffic flows
    pub fn get_web_flows(&self) -> Vec<&WebFlow> {
        self.web_flows.iter().collect()
    }

    /// Get web flow count
    pub fn web_flow_count(&self) -> usize {
        self.web_flows.len()
    }

    /// Aggregate flows by PID → (bytes_sent, bytes_received, flow_count)
    /// Returns a HashMap for direct lookup by process PID.
    pub fn aggregate_flows_by_pid(&self) -> std::collections::HashMap<u32, (u64, u64, u64)> {
        let mut map = std::collections::HashMap::new();
        for flow in self.flows.values() {
            let entry = map.entry(flow.process_pid).or_insert((0u64, 0u64, 0u64));
            entry.0 += flow.metrics.bytes_sent;
            entry.1 += flow.metrics.bytes_received;
            entry.2 += 1;
        }
        map
    }
}

fn format_tls_version(version: u32) -> String {
    match version {
        0x0301 => "TLS 1.0".to_string(),
        0x0302 => "TLS 1.1".to_string(),
        0x0303 => "TLS 1.2/1.3".to_string(),
        other => format!("TLS 0x{:04X}", other),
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
