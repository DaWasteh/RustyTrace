use crate::types::{EncryptionType, ProtocolType};
use chrono::{DateTime, Utc};
/// Flow Metrics - Network Flow Data Model
///
/// Represents network flow metrics for monitoring and analysis.
/// Uses structs with serde for type safety and serialization.
///
/// Based on the original Python NetworkFlow and FlowMetrics dataclasses.
use serde::{Deserialize, Serialize};

/// Network flow metrics
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowMetrics {
    /// Bytes sent
    pub bytes_sent: u64,
    /// Bytes received
    pub bytes_received: u64,
    /// Packet count
    pub packet_count: u64,
    /// Flow start time
    pub start_time: Option<DateTime<Utc>>,
    /// Flow end time
    pub end_time: Option<DateTime<Utc>>,
    /// Protocol
    pub protocol: ProtocolType,
    /// Local port
    pub local_port: u16,
    /// Remote port
    pub remote_port: u16,
}

impl FlowMetrics {
    /// Calculate throughput in bits per second
    pub fn throughput_bps(&self) -> f64 {
        match (self.start_time, self.end_time) {
            (Some(start), Some(end)) => {
                let duration = (end - start).num_seconds() as f64;
                if duration <= 0.0 {
                    return 0.0;
                }
                let total_bytes = (self.bytes_sent + self.bytes_received) as f64;
                (total_bytes * 8.0) / duration
            }
            _ => 0.0,
        }
    }

    /// Get total bytes transferred
    pub fn total_bytes(&self) -> u64 {
        self.bytes_sent + self.bytes_received
    }

    /// Get flow duration in seconds
    pub fn duration_seconds(&self) -> f64 {
        match (self.start_time, self.end_time) {
            (Some(start), Some(end)) => (end - start).num_seconds() as f64,
            _ => 0.0,
        }
    }

    /// Calculate packets per second
    pub fn packets_per_second(&self) -> f64 {
        let duration = self.duration_seconds();
        if duration <= 0.0 {
            return 0.0;
        }
        self.packet_count as f64 / duration
    }

    /// Convert to dictionary
    pub fn to_dict(&self) -> serde_json::Value {
        serde_json::json!({
            "bytes_sent": self.bytes_sent,
            "bytes_received": self.bytes_received,
            "packet_count": self.packet_count,
            "start_time": self.start_time.map(|t| t.to_rfc3339()),
            "end_time": self.end_time.map(|t| t.to_rfc3339()),
            "protocol": self.protocol.to_string(),
            "local_port": self.local_port,
            "remote_port": self.remote_port,
        })
    }
}

impl Default for FlowMetrics {
    fn default() -> Self {
        Self {
            bytes_sent: 0,
            bytes_received: 0,
            packet_count: 0,
            start_time: None,
            end_time: None,
            protocol: ProtocolType::Unknown,
            local_port: 0,
            remote_port: 0,
        }
    }
}

/// Network flow with associated metrics
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkFlow {
    /// Unique flow ID
    pub flow_id: u64,
    /// Associated process name
    pub process_name: String,
    pub process_path: String,
    pub process_pid: u32,
    /// Protocol
    pub protocol: ProtocolType,
    /// Local address
    pub local_ip: String,
    pub local_port: u16,
    /// Remote address
    pub remote_ip: String,
    pub remote_port: u16,
    /// Encryption info
    pub encryption_type: EncryptionType,
    pub entropy: f64,
    /// Metrics
    pub metrics: FlowMetrics,
    /// Additional metadata
    pub direction: String,
    pub timestamp: DateTime<Utc>,
}

impl NetworkFlow {
    /// Create a new NetworkFlow
    pub fn new(
        flow_id: u64,
        process_name: &str,
        protocol: ProtocolType,
        local_ip: &str,
        local_port: u16,
        remote_ip: &str,
        remote_port: u16,
    ) -> Self {
        Self {
            flow_id,
            process_name: process_name.to_string(),
            process_path: String::new(),
            process_pid: 0,
            protocol,
            local_ip: local_ip.to_string(),
            local_port,
            remote_ip: remote_ip.to_string(),
            remote_port,
            encryption_type: EncryptionType::None,
            entropy: 0.0,
            metrics: FlowMetrics::default(),
            direction: "OUTBOUND".to_string(),
            timestamp: Utc::now(),
        }
    }

    /// Check if flow is encrypted
    pub fn is_encrypted(&self) -> bool {
        self.encryption_type != EncryptionType::None
    }

    /// Convert to dictionary
    pub fn to_dict(&self) -> serde_json::Value {
        serde_json::json!({
            "flow_id": self.flow_id,
            "process_name": self.process_name,
            "protocol": self.protocol.to_string(),
            "local_ip": self.local_ip,
            "local_port": self.local_port,
            "remote_ip": self.remote_ip,
            "remote_port": self.remote_port,
            "encryption_type": self.encryption_type.to_string(),
            "entropy": self.entropy,
            "metrics": self.metrics.to_dict(),
            "direction": self.direction,
            "timestamp": self.timestamp.to_rfc3339(),
        })
    }
}

/// Aggregated flow statistics
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowStatistics {
    pub total_flows: u64,
    pub total_bytes_sent: u64,
    pub total_bytes_received: u64,
    pub total_packets: u64,
    pub protocol_counts: std::collections::HashMap<String, u64>,
    pub encryption_counts: std::collections::HashMap<String, u64>,
    pub first_seen: Option<DateTime<Utc>>,
    pub last_seen: Option<DateTime<Utc>>,
}

impl FlowStatistics {
    /// Add a flow to statistics
    pub fn add_flow(&mut self, flow: &NetworkFlow) {
        self.total_flows += 1;
        self.total_bytes_sent += flow.metrics.bytes_sent;
        self.total_bytes_received += flow.metrics.bytes_received;
        self.total_packets += flow.metrics.packet_count;

        *self
            .protocol_counts
            .entry(flow.protocol.to_string())
            .or_insert(0) += 1;
        *self
            .encryption_counts
            .entry(flow.encryption_type.to_string())
            .or_insert(0) += 1;

        if self.first_seen.is_none() || flow.timestamp < self.first_seen.unwrap() {
            self.first_seen = Some(flow.timestamp);
        }
        if self.last_seen.is_none() || flow.timestamp > self.last_seen.unwrap() {
            self.last_seen = Some(flow.timestamp);
        }
    }

    /// Get percentage of encrypted flows
    pub fn get_encryption_percentage(&self) -> f64 {
        if self.total_flows == 0 {
            return 0.0;
        }
        let encrypted: u64 = self
            .encryption_counts
            .iter()
            .filter(|(enc, _)| *enc != "NONE" && *enc != "UNKNOWN")
            .map(|(_, count)| count)
            .sum();
        (encrypted as f64 / self.total_flows as f64) * 100.0
    }
}

impl Default for FlowStatistics {
    fn default() -> Self {
        Self {
            total_flows: 0,
            total_bytes_sent: 0,
            total_bytes_received: 0,
            total_packets: 0,
            protocol_counts: std::collections::HashMap::new(),
            encryption_counts: std::collections::HashMap::new(),
            first_seen: None,
            last_seen: None,
        }
    }
}

/// Aggregated flow data for display
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowAggregation {
    pub process_name: String,
    pub process_path: String,
    pub process_pid: u32,
    pub protocol: ProtocolType,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub encryption_type: EncryptionType,
    pub is_encrypted: bool,
    pub total_bytes_sent: u64,
    pub total_bytes_received: u64,
    pub total_packets: u64,
    pub flow_count: u64,
    pub first_seen: Option<DateTime<Utc>>,
    pub last_seen: Option<DateTime<Utc>>,
}

impl FlowAggregation {
    pub fn to_dict(&self) -> serde_json::Value {
        serde_json::json!({
            "process_name": self.process_name,
            "process_path": self.process_path,
            "process_pid": self.process_pid,
            "protocol": self.protocol.to_string(),
            "local_ip": self.local_ip,
            "local_port": self.local_port,
            "remote_ip": self.remote_ip,
            "remote_port": self.remote_port,
            "encryption_type": self.encryption_type.to_string(),
            "is_encrypted": self.is_encrypted,
            "total_bytes_sent": self.total_bytes_sent,
            "total_bytes_received": self.total_bytes_received,
            "total_packets": self.total_packets,
            "flow_count": self.flow_count,
            "first_seen": self.first_seen.map(|t| t.to_rfc3339()),
            "last_seen": self.last_seen.map(|t| t.to_rfc3339()),
        })
    }
}

/// Tests for flow metrics
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_flow_metrics_default() {
        let metrics = FlowMetrics::default();
        assert_eq!(metrics.bytes_sent, 0);
        assert_eq!(metrics.packet_count, 0);
    }

    #[test]
    fn test_flow_statistics_add_flow() {
        let mut stats = FlowStatistics::default();
        let flow = NetworkFlow::new(
            0,
            "test",
            ProtocolType::Tcp,
            "127.0.0.1",
            80,
            "192.168.1.1",
            443,
        );
        stats.add_flow(&flow);
        assert_eq!(stats.total_flows, 1);
    }
}
