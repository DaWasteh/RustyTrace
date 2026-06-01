/// Common type definitions for RustyTrace
///
/// Shared types used across multiple modules.
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

/// Get current timestamp in milliseconds
#[inline]
pub fn current_timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Network direction
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Direction {
    Outbound,
    Inbound,
    Bidirectional,
}

impl std::fmt::Display for Direction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Direction::Outbound => write!(f, "OUTBOUND"),
            Direction::Inbound => write!(f, "INBOUND"),
            Direction::Bidirectional => write!(f, "BIDIRECTIONAL"),
        }
    }
}

/// Network direction for rules
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord)]
pub enum RuleDirection {
    Outbound,
    Inbound,
    Both,
}

impl std::fmt::Display for RuleDirection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuleDirection::Outbound => write!(f, "Outbound"),
            RuleDirection::Inbound => write!(f, "Inbound"),
            RuleDirection::Both => write!(f, "Both"),
        }
    }
}

impl Default for RuleDirection {
    fn default() -> Self {
        RuleDirection::Both
    }
}

/// Action taken by rule engine
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord)]
pub enum RuleAction {
    Allow,
    Block,
}

impl std::fmt::Display for RuleAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuleAction::Allow => write!(f, "ALLOW"),
            RuleAction::Block => write!(f, "BLOCK"),
        }
    }
}

impl Default for RuleAction {
    fn default() -> Self {
        RuleAction::Allow
    }
}

/// Protocol type for network flows
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtocolType {
    Tcp,
    Udp,
    Icmp,
    IcmpV6,
    Sctp,
    Dccp,
    Unknown,
}

impl std::fmt::Display for ProtocolType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProtocolType::Tcp => write!(f, "TCP"),
            ProtocolType::Udp => write!(f, "UDP"),
            ProtocolType::Icmp => write!(f, "ICMP"),
            ProtocolType::IcmpV6 => write!(f, "ICMPv6"),
            ProtocolType::Sctp => write!(f, "SCTP"),
            ProtocolType::Dccp => write!(f, "DCCP"),
            ProtocolType::Unknown => write!(f, "UNKNOWN"),
        }
    }
}

/// Encryption type detected in traffic
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EncryptionType {
    None,
    Tls,
    Tls10,
    Tls11,
    Tls12,
    Tls13,
    Ssh,
    Ipsec,
    Wireguard,
    Openvpn,
    Encrypted,
    Unknown,
}

impl std::fmt::Display for EncryptionType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EncryptionType::None => write!(f, "NONE"),
            EncryptionType::Tls => write!(f, "TLS"),
            EncryptionType::Tls10 => write!(f, "TLS 1.0"),
            EncryptionType::Tls11 => write!(f, "TLS 1.1"),
            EncryptionType::Tls12 => write!(f, "TLS 1.2"),
            EncryptionType::Tls13 => write!(f, "TLS 1.3"),
            EncryptionType::Ssh => write!(f, "SSH"),
            EncryptionType::Ipsec => write!(f, "IPsec"),
            EncryptionType::Wireguard => write!(f, "WireGuard"),
            EncryptionType::Openvpn => write!(f, "OpenVPN"),
            EncryptionType::Encrypted => write!(f, "ENCRYPTED"),
            EncryptionType::Unknown => write!(f, "UNKNOWN"),
        }
    }
}

/// Web protocol type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WebProtocolType {
    Http,
    Https,
    Http2,
    Http3,
    WebSocket,
    TlsHandshake,
    Unknown,
}

impl std::fmt::Display for WebProtocolType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WebProtocolType::Http => write!(f, "HTTP"),
            WebProtocolType::Https => write!(f, "HTTPS"),
            WebProtocolType::Http2 => write!(f, "HTTP/2"),
            WebProtocolType::Http3 => write!(f, "HTTP/3"),
            WebProtocolType::WebSocket => write!(f, "WebSocket"),
            WebProtocolType::TlsHandshake => write!(f, "TLS Handshake"),
            WebProtocolType::Unknown => write!(f, "UNKNOWN"),
        }
    }
}

/// Web content type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WebContentType {
    Html,
    Json,
    Xml,
    Css,
    JavaScript,
    Image,
    Video,
    Audio,
    Other,
}

impl std::fmt::Display for WebContentType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WebContentType::Html => write!(f, "text/html"),
            WebContentType::Json => write!(f, "application/json"),
            WebContentType::Xml => write!(f, "application/xml"),
            WebContentType::Css => write!(f, "text/css"),
            WebContentType::JavaScript => write!(f, "application/javascript"),
            WebContentType::Image => write!(f, "image/*"),
            WebContentType::Video => write!(f, "video/*"),
            WebContentType::Audio => write!(f, "audio/*"),
            WebContentType::Other => write!(f, "application/octet-stream"),
        }
    }
}
