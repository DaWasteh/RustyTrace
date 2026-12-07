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

/// Security / DNS transparency hint tagged onto live external connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DnsSecurityTag {
    /// DNS-over-HTTPS (port 443 to a known public resolver).
    DoH,
    /// DNS-over-TLS (port 853).
    DoT,
    /// Public IP connection with no forward DNS record from a non-browser process.
    DirectIp,
}

impl DnsSecurityTag {
    pub fn short_label(self) -> &'static str {
        match self {
            DnsSecurityTag::DoH => "DoH",
            DnsSecurityTag::DoT => "DoT",
            DnsSecurityTag::DirectIp => "DIRECT IP",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            DnsSecurityTag::DoH => {
                "Encrypted DNS-over-HTTPS to a known public resolver (bypasses OS DNS cache)"
            }
            DnsSecurityTag::DoT => "Encrypted DNS-over-TLS (port 853)",
            DnsSecurityTag::DirectIp => {
                "Connected directly to a public IP with no cached forward DNS record"
            }
        }
    }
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
            ThemeKind::AmberCrt => "Amber CRT",
            ThemeKind::BlueprintBlue => "Blueprint Blue",
            ThemeKind::DaylightLight => "Daylight Light",
        }
    }
}

/// Selectable visual rendering styles for all live sparklines, oscilloscopes & timelines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum GraphStyle {
    /// Classic TMOG oscilloscope: vertical gradient fill, 4×8 precision grid, live endpoint dot & crosshair.
    #[default]
    TmogOscilloscope,
    /// System Tricorder style: flat uniform fill, fixed 25 px time pitch & 25/50/75 % grid.
    TricorderClassic,
    /// Clamped Catmull-Rom cubic spline curve with soft vertical gradient fill.
    SmoothSpline,
    /// Digital logic-analyzer / sample-and-hold staircase waveform.
    Stepped,
    /// Clean wireframe vector line with no area fill.
    LineOnly,
    /// Multi-pass phosphor / neon bloom with bright inner core.
    NeonGlow,
    /// Vertical histogram bars with crisp top caps (side-by-side in dual charts).
    Bars,
    /// Segmented retro LED-matrix equalizer columns.
    LedSegments,
    /// Intensity-mapped thermal colour ribbon (cool -> accent -> amber -> red) with thin top trace.
    HeatmapRibbon,
    /// Discrete DSP impulse stems with glowing sample dots (lollipop plot).
    DotsStem,
}

impl GraphStyle {
    pub const ALL: &'static [GraphStyle] = &[
        GraphStyle::TmogOscilloscope,
        GraphStyle::TricorderClassic,
        GraphStyle::SmoothSpline,
        GraphStyle::Stepped,
        GraphStyle::LineOnly,
        GraphStyle::NeonGlow,
        GraphStyle::Bars,
        GraphStyle::LedSegments,
        GraphStyle::HeatmapRibbon,
        GraphStyle::DotsStem,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            GraphStyle::TmogOscilloscope => "tmog_oscilloscope",
            GraphStyle::TricorderClassic => "tricorder_classic",
            GraphStyle::SmoothSpline => "smooth_spline",
            GraphStyle::Stepped => "stepped",
            GraphStyle::LineOnly => "line_only",
            GraphStyle::NeonGlow => "neon_glow",
            GraphStyle::Bars => "bars",
            GraphStyle::LedSegments => "led_segments",
            GraphStyle::HeatmapRibbon => "heatmap_ribbon",
            GraphStyle::DotsStem => "dots_stem",
        }
    }

    pub fn from_str_lossy(raw: &str, default: GraphStyle) -> GraphStyle {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tmog" | "oscilloscope" | "tmog_oscilloscope" => GraphStyle::TmogOscilloscope,
            "tricorder" | "classic" | "tricorder_classic" => GraphStyle::TricorderClassic,
            "smooth" | "spline" | "smooth_spline" => GraphStyle::SmoothSpline,
            "stepped" | "step" | "digital" => GraphStyle::Stepped,
            "line" | "line_only" | "wireframe" => GraphStyle::LineOnly,
            "neon" | "glow" | "neon_glow" => GraphStyle::NeonGlow,
            "bars" | "bar" | "histogram" => GraphStyle::Bars,
            "led" | "led_segments" | "segments" => GraphStyle::LedSegments,
            "heatmap" | "heatmap_ribbon" | "thermal" => GraphStyle::HeatmapRibbon,
            "dots" | "stem" | "dots_stem" | "impulse" => GraphStyle::DotsStem,
            _ => default,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            GraphStyle::TmogOscilloscope => "Oscilloscope",
            GraphStyle::TricorderClassic => "Tricorder Classic",
            GraphStyle::SmoothSpline => "Smooth",
            GraphStyle::Stepped => "Stepped",
            GraphStyle::LineOnly => "Line Only",
            GraphStyle::NeonGlow => "Neon Glow",
            GraphStyle::Bars => "Bars",
            GraphStyle::LedSegments => "LED Meter",
            GraphStyle::HeatmapRibbon => "Heatmap",
            GraphStyle::DotsStem => "Impulse / Dots",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            GraphStyle::TmogOscilloscope => "Scope",
            GraphStyle::TricorderClassic => "Tricorder",
            GraphStyle::SmoothSpline => "Smooth",
            GraphStyle::Stepped => "Stepped",
            GraphStyle::LineOnly => "Line",
            GraphStyle::NeonGlow => "Neon Glow",
            GraphStyle::Bars => "Bars",
            GraphStyle::LedSegments => "LED",
            GraphStyle::HeatmapRibbon => "Heatmap",
            GraphStyle::DotsStem => "Impulse",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            GraphStyle::TmogOscilloscope => "Gradient fill, 4×8 grid, live endpoint dot & crosshair",
            GraphStyle::TricorderClassic => "Flat area fill with fixed 25 px time pitch",
            GraphStyle::SmoothSpline => "Clamped Catmull-Rom curve with soft vertical gradient",
            GraphStyle::Stepped => "Sample-and-hold staircase waveform",
            GraphStyle::LineOnly => "Wireframe vector line without area fill",
            GraphStyle::NeonGlow => "Multi-pass phosphor bloom with bright core",
            GraphStyle::Bars => "Vertical histogram bars with top caps",
            GraphStyle::LedSegments => "Segmented LED-matrix equalizer columns",
            GraphStyle::HeatmapRibbon => "Thermal intensity band with thin top trace",
            GraphStyle::DotsStem => "Discrete impulse stems with sample dots",
        }
    }

    pub fn next(self) -> GraphStyle {
        let idx = Self::ALL.iter().position(|&s| s == self).unwrap_or(0);
        Self::ALL[(idx + 1) % Self::ALL.len()]
    }
}

/// Horizontal time-axis scaling mode for performance & telemetry graphs.
///
/// TMOG's signature mode is `Logarithmic`: recent seconds remain wide and high-resolution
/// on the right while older frames compress logarithmically toward the left instead of
/// scrolling off-screen, preserving every transient peak via max-pooling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TimeAxisMode {
    /// Compressed logarithmic timeline with peak-spike preservation.
    #[default]
    Logarithmic,
    /// Fixed-width linear rolling time window (120s).
    Linear,
}

impl TimeAxisMode {
    pub const ALL: &'static [TimeAxisMode] = &[TimeAxisMode::Logarithmic, TimeAxisMode::Linear];

    pub fn as_str(self) -> &'static str {
        match self {
            TimeAxisMode::Logarithmic => "logarithmic",
            TimeAxisMode::Linear => "linear",
        }
    }

    pub fn from_str_lossy(raw: &str, default: Self) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "log" | "logarithmic" | "tmog" | "compressed" => TimeAxisMode::Logarithmic,
            "lin" | "linear" | "scroll" | "rolling" => TimeAxisMode::Linear,
            _ => default,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            TimeAxisMode::Logarithmic => "Logarithmic (peak-preserving)",
            TimeAxisMode::Linear => "Linear (rolling 120s)",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            TimeAxisMode::Logarithmic => "Log",
            TimeAxisMode::Linear => "Lin",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            TimeAxisMode::Logarithmic => {
                "Compresses older samples toward the left while keeping peak spikes visible over hours."
            }
            TimeAxisMode::Linear => "Fixed-width rolling time window with uniform horizontal spacing.",
        }
    }
}

/// Time-window options for the integrated System Tricorder sparklines.
/// Backed by a timestamp-aware multi-tier peak-preserving history so switching windows
/// preserves history instantly and never loses spikes or stretches when off-tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TricorderTimeWindow {
    /// Default 30 FPS Tricorder history: 3 seconds (linear rolling).
    #[default]
    Live3s,
    /// Medium history: 30 seconds (peak-preserving).
    Medium30s,
    /// Long history (matches classic 120s window, peak-preserving).
    Long120s,
    /// Extended history: 5 minutes (peak-preserving).
    Extended5m,
    /// Full-session TMOG logarithmic compressed timeline (never scrolls off, preserves peaks).
    LogAll,
}

impl TricorderTimeWindow {
    pub const ALL: &'static [TricorderTimeWindow] = &[
        TricorderTimeWindow::Live3s,
        TricorderTimeWindow::Medium30s,
        TricorderTimeWindow::Long120s,
        TricorderTimeWindow::Extended5m,
        TricorderTimeWindow::LogAll,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            TricorderTimeWindow::Live3s => "3s",
            TricorderTimeWindow::Medium30s => "30s",
            TricorderTimeWindow::Long120s => "120s",
            TricorderTimeWindow::Extended5m => "5m",
            TricorderTimeWindow::LogAll => "log",
        }
    }

    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "30s" | "medium30s" | "medium" => TricorderTimeWindow::Medium30s,
            "120s" | "2m" | "long120s" | "long" => TricorderTimeWindow::Long120s,
            "5m" | "300s" | "extended5m" | "extended" => TricorderTimeWindow::Extended5m,
            "log" | "log_all" | "tmog" | "all" => TricorderTimeWindow::LogAll,
            _ => TricorderTimeWindow::Live3s,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            TricorderTimeWindow::Live3s => "3s (30 FPS)",
            TricorderTimeWindow::Medium30s => "30s (Peak)",
            TricorderTimeWindow::Long120s => "120s (Peak)",
            TricorderTimeWindow::Extended5m => "5m (Peak)",
            TricorderTimeWindow::LogAll => "Log (Session)",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            TricorderTimeWindow::Live3s => "3s",
            TricorderTimeWindow::Medium30s => "30s",
            TricorderTimeWindow::Long120s => "120s",
            TricorderTimeWindow::Extended5m => "5m",
            TricorderTimeWindow::LogAll => "Log",
        }
    }

    pub fn total_seconds(self) -> f32 {
        match self {
            TricorderTimeWindow::Live3s => 3.0,
            TricorderTimeWindow::Medium30s => 30.0,
            TricorderTimeWindow::Long120s => 120.0,
            TricorderTimeWindow::Extended5m => 300.0,
            TricorderTimeWindow::LogAll => 30.0,
        }
    }

    pub fn is_logarithmic(self) -> bool {
        matches!(self, TricorderTimeWindow::LogAll)
    }
}

/// How GPUs are displayed inside the Flight Recorder timeline view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FlightGpuDisplayMode {
    /// Overlay all visible GPUs directly on the main Flight Recorder timeline.
    #[default]
    Combined,
    /// Render a dedicated synchronized timeline strip for each GPU below the main timeline.
    Separate,
}

impl FlightGpuDisplayMode {
    pub const ALL: &'static [FlightGpuDisplayMode] = &[
        FlightGpuDisplayMode::Combined,
        FlightGpuDisplayMode::Separate,
    ];

    pub fn label(self) -> &'static str {
        match self {
            FlightGpuDisplayMode::Combined => "Combined",
            FlightGpuDisplayMode::Separate => "Separate",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            FlightGpuDisplayMode::Combined => {
                "Overlay all GPUs directly on the main CPU/RAM/Net Flight Recorder timeline."
            }
            FlightGpuDisplayMode::Separate => {
                "Show a dedicated synchronized timeline strip (utilization, VRAM & spikes) for each GPU."
            }
        }
    }
}
