/// Integration tests for the FlowProcessor and related modules
///
/// Tests cover:
/// - Flow creation from WFP data
/// - Protocol mapping
/// - Encryption detection via entropy
/// - Statistics tracking
/// - Flow retrieval
use rustytrace::core::{FlowProcessor, WFPFlowData};
use rustytrace::types::{EncryptionType, ProtocolType, WebProtocolType};

// ── WFPFlowData Protocol Mapping ─────────────────────────────────────

#[test]
fn test_protocol_tcp() {
    assert_eq!(WFPFlowData::protocol_from_number(6), ProtocolType::Tcp);
}

#[test]
fn test_protocol_udp() {
    assert_eq!(WFPFlowData::protocol_from_number(17), ProtocolType::Udp);
}

#[test]
fn test_protocol_icmp() {
    assert_eq!(WFPFlowData::protocol_from_number(1), ProtocolType::Icmp);
}

#[test]
fn test_protocol_icmpv6() {
    assert_eq!(WFPFlowData::protocol_from_number(58), ProtocolType::IcmpV6);
}

#[test]
fn test_protocol_unknown() {
    assert_eq!(WFPFlowData::protocol_from_number(99), ProtocolType::Unknown);
}

// ── Flow Processing ──────────────────────────────────────────────────

#[test]
fn test_process_wfp_flow_creates_network_flow() {
    let mut processor = FlowProcessor::new();

    let wfp_data = WFPFlowData {
        flow_id: 0,
        direction: "OUTBOUND".to_string(),
        process_pid: 1234,
        process_name: "chrome.exe".to_string(),
        process_path: r"C:\Program Files\Chrome\chrome.exe".to_string(),
        local_ip: "192.168.1.100".to_string(),
        local_port: 49152,
        remote_ip: "142.250.80.46".to_string(),
        remote_port: 443,
        protocol: 6, // TCP
        ip_version: 4,
        packet_count: 10,
        bytes_sent: 1024,
        bytes_received: 2048,
    };

    let flow = processor.process_wfp_flow(&wfp_data);

    assert_eq!(flow.process_pid, 1234);
    assert_eq!(flow.protocol, ProtocolType::Tcp);
    assert_eq!(flow.remote_port, 443);
    assert_eq!(flow.direction, "OUTBOUND");
}

#[test]
fn test_flow_count_increments() {
    let mut processor = FlowProcessor::new();

    let wfp_data = WFPFlowData {
        flow_id: 0,
        direction: "OUTBOUND".to_string(),
        process_pid: 1,
        process_name: "test.exe".to_string(),
        process_path: "C:\\test.exe".to_string(),
        local_ip: "127.0.0.1".to_string(),
        local_port: 8080,
        remote_ip: "127.0.0.1".to_string(),
        remote_port: 80,
        protocol: 6,
        ip_version: 4,
        packet_count: 1,
        bytes_sent: 100,
        bytes_received: 200,
    };

    processor.process_wfp_flow(&wfp_data);
    processor.process_wfp_flow(&wfp_data);
    processor.process_wfp_flow(&wfp_data);

    assert_eq!(processor.flow_count(), 3);
}

#[test]
fn test_get_flow_by_id() {
    let mut processor = FlowProcessor::new();

    let wfp_data = WFPFlowData {
        flow_id: 0,
        direction: "OUTBOUND".to_string(),
        process_pid: 1,
        process_name: "test.exe".to_string(),
        process_path: "C:\\test.exe".to_string(),
        local_ip: "127.0.0.1".to_string(),
        local_port: 8080,
        remote_ip: "127.0.0.1".to_string(),
        remote_port: 80,
        protocol: 6,
        ip_version: 4,
        packet_count: 1,
        bytes_sent: 100,
        bytes_received: 200,
    };

    let _ = processor.process_wfp_flow(&wfp_data);

    // First flow exists
    assert!(processor.get_flow(0).is_some());
    // Second flow doesn't exist
    assert!(processor.get_flow(1).is_none());
}

// ── Encryption Detection ─────────────────────────────────────────────

#[test]
fn test_empty_payload_no_encryption() {
    let entropy = rustytrace::core::calculate_shannon_entropy(&[]);
    assert_eq!(entropy, 0.0);

    let encryption = rustytrace::core::detect_encryption_type(&[], 0.0);
    assert_eq!(encryption, EncryptionType::None);
}

#[test]
fn test_low_entropy_not_encrypted() {
    // Repeating pattern has low entropy
    let data: Vec<u8> = vec![0x41; 100]; // 'A' repeated
    let entropy = rustytrace::core::calculate_shannon_entropy(&data);
    assert!(entropy < 1.0, "Repeating data should have low entropy");

    let encryption = rustytrace::core::detect_encryption_type(&data, entropy);
    assert_eq!(encryption, EncryptionType::None);
}

#[test]
fn test_high_entropy_detected_as_encrypted() {
    // Random-looking data has high entropy
    let data: Vec<u8> = (0..=255).cycle().take(1000).collect();
    let entropy = rustytrace::core::calculate_shannon_entropy(&data);
    assert!(entropy > 7.0, "Random data should have high entropy");

    let encryption = rustytrace::core::detect_encryption_type(&data, entropy);
    assert_eq!(encryption, EncryptionType::Encrypted);
}

#[test]
fn test_tls_handshake_detection() {
    // TLS Client Hello: content_type=0x16, version=0x03xx
    let tls_hello: Vec<u8> = vec![
        0x16, // Content type: Handshake
        0x03, 0x03, // Version: TLS 1.2
        0x00, 0xdc, // Length
              // ... rest of ClientHello omitted
    ];

    let entropy = rustytrace::core::calculate_shannon_entropy(&tls_hello);
    let encryption = rustytrace::core::detect_encryption_type(&tls_hello, entropy);
    assert_eq!(encryption, EncryptionType::Tls);
}

#[test]
fn test_ssh_banner_detection() {
    let ssh_banner = b"SSH-2.0-OpenSSH_8.9";

    let entropy = rustytrace::core::calculate_shannon_entropy(ssh_banner);
    let encryption = rustytrace::core::detect_encryption_type(ssh_banner, entropy);
    assert_eq!(encryption, EncryptionType::Ssh);
}

#[test]
fn test_wireguard_magic_detection() {
    let wg_data: Vec<u8> = vec![
        0x17, 0x2b, 0x8c, 0x8e, // WireGuard magic bytes
        0x00, 0x01, 0x02, 0x03, // Rest of packet
    ];

    let entropy = rustytrace::core::calculate_shannon_entropy(&wg_data);
    let encryption = rustytrace::core::detect_encryption_type(&wg_data, entropy);
    assert_eq!(encryption, EncryptionType::Wireguard);
}

// ── Statistics ───────────────────────────────────────────────────────

#[test]
fn test_statistics_track_flows() {
    let mut processor = FlowProcessor::new();

    let wfp_data = WFPFlowData {
        flow_id: 0,
        direction: "OUTBOUND".to_string(),
        process_pid: 1,
        process_name: "test.exe".to_string(),
        process_path: "C:\\test.exe".to_string(),
        local_ip: "127.0.0.1".to_string(),
        local_port: 8080,
        remote_ip: "127.0.0.1".to_string(),
        remote_port: 80,
        protocol: 6,
        ip_version: 4,
        packet_count: 5,
        bytes_sent: 500,
        bytes_received: 1000,
    };

    let _ = processor.process_wfp_flow(&wfp_data);

    let stats = processor.get_statistics();
    assert_eq!(stats.total_flows, 1);
    assert_eq!(stats.total_bytes_sent, 500);
    assert_eq!(stats.total_bytes_received, 1000);
    assert_eq!(stats.total_packets, 5);
}

#[test]
fn test_statistics_empty() {
    let processor = FlowProcessor::new();
    let stats = processor.get_statistics();

    assert_eq!(stats.total_flows, 0);
    assert_eq!(stats.total_bytes_sent, 0);
    assert_eq!(stats.total_bytes_received, 0);
    assert_eq!(stats.total_packets, 0);
}

// ── Clear ────────────────────────────────────────────────────────────

#[test]
fn test_clear_resets_processor() {
    let mut processor = FlowProcessor::new();

    let wfp_data = WFPFlowData {
        flow_id: 0,
        direction: "OUTBOUND".to_string(),
        process_pid: 1,
        process_name: "test.exe".to_string(),
        process_path: "C:\\test.exe".to_string(),
        local_ip: "127.0.0.1".to_string(),
        local_port: 8080,
        remote_ip: "127.0.0.1".to_string(),
        remote_port: 80,
        protocol: 6,
        ip_version: 4,
        packet_count: 1,
        bytes_sent: 100,
        bytes_received: 200,
    };

    processor.process_wfp_flow(&wfp_data);
    assert_eq!(processor.flow_count(), 1);

    processor.clear();
    assert_eq!(processor.flow_count(), 0);

    let stats = processor.get_statistics();
    assert_eq!(stats.total_flows, 0);
}

// ── UDP Flow ─────────────────────────────────────────────────────────

#[test]
fn test_web_traffic_inferred_from_https_port() {
    let mut processor = FlowProcessor::new();

    let wfp_data = WFPFlowData {
        flow_id: 0,
        direction: "OUTBOUND".to_string(),
        process_pid: 4242,
        process_name: "browser.exe".to_string(),
        process_path: r"C:\Browser\browser.exe".to_string(),
        local_ip: "192.168.1.100".to_string(),
        local_port: 50000,
        remote_ip: "93.184.216.34".to_string(),
        remote_port: 443,
        protocol: 6,
        ip_version: 4,
        packet_count: 1,
        bytes_sent: 0,
        bytes_received: 0,
    };

    processor.process_wfp_flow(&wfp_data);
    let web_flows = processor.get_web_flows();
    assert_eq!(web_flows.len(), 1);
    assert_eq!(web_flows[0].process_pid, 4242);
    assert_eq!(web_flows[0].protocol, WebProtocolType::Https);
    assert!(web_flows[0].is_encrypted);
}

#[test]
fn test_process_udp_flow() {
    let mut processor = FlowProcessor::new();

    let wfp_data = WFPFlowData {
        flow_id: 0,
        direction: "OUTBOUND".to_string(),
        process_pid: 5678,
        process_name: "dns_client.exe".to_string(),
        process_path: r"C:\Windows\System32\dns_client.exe".to_string(),
        local_ip: "192.168.1.100".to_string(),
        local_port: 50000,
        remote_ip: "8.8.8.8".to_string(),
        remote_port: 53,
        protocol: 17, // UDP
        ip_version: 4,
        packet_count: 2,
        bytes_sent: 64,
        bytes_received: 128,
    };

    let flow = processor.process_wfp_flow(&wfp_data);
    assert_eq!(flow.protocol, ProtocolType::Udp);
    assert_eq!(flow.remote_port, 53);
}
