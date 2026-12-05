/// Common type definitions for RustyTrace
///
/// Shared types used across monitoring, firewall rules, TMOG telemetry, and UI.
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

/// Get current timestamp in milliseconds since Unix epoch.
#[inline]
pub fn current_timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Network direction
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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

/// Network direction for firewall rules
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord, Default)]
pub enum RuleDirection {
    Outbound,
    Inbound,
    #[default]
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

/// Action taken by rule engine & firewall backend
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord, Default)]
pub enum RuleAction {
    #[default]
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

/// Protocol filter for firewall rules
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord, Default)]
pub enum RuleProtocol {
    #[default]
    Any,
    Tcp,
    Udp,
    Icmp,
    IcmpV6,
}

impl RuleProtocol {
    /// IANA protocol number (`None` means match all protocols).
    pub fn ip_proto_number(self) -> Option<u8> {
        match self {
            RuleProtocol::Any => None,
            RuleProtocol::Tcp => Some(6),
            RuleProtocol::Udp => Some(17),
            RuleProtocol::Icmp => Some(1),
            RuleProtocol::IcmpV6 => Some(58),
        }
    }

    /// Check if this rule protocol matches a flow `ProtocolType`.
    pub fn matches_protocol(self, proto: ProtocolType) -> bool {
        match self {
            RuleProtocol::Any => true,
            RuleProtocol::Tcp => proto == ProtocolType::Tcp,
            RuleProtocol::Udp => proto == ProtocolType::Udp,
            RuleProtocol::Icmp => proto == ProtocolType::Icmp,
            RuleProtocol::IcmpV6 => proto == ProtocolType::IcmpV6,
        }
    }
}

impl std::fmt::Display for RuleProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuleProtocol::Any => write!(f, "ANY"),
            RuleProtocol::Tcp => write!(f, "TCP"),
            RuleProtocol::Udp => write!(f, "UDP"),
            RuleProtocol::Icmp => write!(f, "ICMP"),
            RuleProtocol::IcmpV6 => write!(f, "ICMPv6"),
        }
    }
}

/// Protocol type for network flows
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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

/// Selectable TMOG-inspired visual theme presets
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum ThemeKind {
    #[default]
    ObsidianDark,
    PhosphorGreen,
    AmberCrt,
    BlueprintBlue,
    DaylightLight,
}

impl ThemeKind {
    pub const ALL: &'static [ThemeKind] = &[
        ThemeKind::ObsidianDark,
        ThemeKind::PhosphorGreen,
        ThemeKind::AmberCrt,
        ThemeKind::BlueprintBlue,
        ThemeKind::DaylightLight,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ThemeKind::ObsidianDark => "Obsidian Dark",
            ThemeKind::PhosphorGreen => "Phosphor Green (CRT)",
            ThemeKind::AmberCrt => "Amber CRT (OG)",
            ThemeKind::BlueprintBlue => "Blueprint Blue",
            ThemeKind::DaylightLight => "Daylight Light",
        }
    }
}
