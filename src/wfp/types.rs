/// WFP-specific type definitions

/// WFP direction
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpDirection {
    Inbound,
    Outbound,
}

/// WFP action
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpAction {
    Allow,
    Block,
}

/// WFP layer ID
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WfpLayer {
    ForwardIcmpError,
    ForwardIcmpErrorV6,
    ForwardIpV4,
    ForwardIpV6,
    InboundNull,
    InboundWinsockProxy,
    InboundIpV4,
    InboundIpV6,
    InboundTransportIpV4,
    InboundTransportIpV6,
    OutboundConnectIpV4,
    OutboundConnectIpV6,
    OutboundSendReSendIpV4,
    OutboundSendReSendIpV6,
    OutboundTransportIpV4,
    OutboundTransportIpV6,
    ReceiveAuthEncryptionNegotiation,
    ReceiveAuthReceiving,
    ReceiveFastPathOld,
    ReceiveFastPathQuery,
    ReceiveInboundCookieResponse,
    ReceiveInboundCookieRequest,
    ReceiveOutboundCookieResponse,
    ReceiveOutboundCookieRequest,
    ReceiveProcessPolicy,
    ReceiveQuickConfig,
    ReceiveSecurityContext,
    SendReSend,
    SubLayer,
    Teredo,
    Unknown,
    WeightedRoundRobin,
}
