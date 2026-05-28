/// Core business logic modules

pub mod event_bus;
pub mod rule_engine;
pub mod process_info;
pub mod flow_metrics;
pub mod flow_processor;
pub mod encryption_detector;
pub mod web_traffic_parser;
pub mod event_manager;

// Re-export commonly used items
pub use event_bus::{EventBus, IPCEvent, EventType, get_event_bus, clear_event_bus};
pub use rule_engine::{RuleEngine, AccessRule, RuleSet, get_rule_set, clear_rule_set};
pub use process_info::ProcessInfo;
pub use flow_metrics::{FlowMetrics, NetworkFlow, FlowStatistics, FlowAggregation};
pub use encryption_detector::{calculate_shannon_entropy, detect_encryption_type};
pub use flow_processor::{FlowProcessor, WFPFlowData, get_flow_processor, clear_flow_processor};
pub use web_traffic_parser::{WebTrafficParser, WebFlow, WebProtocolType, TLSClientHello, HTTPRequest, get_web_traffic_parser, clear_web_traffic_parser};
pub use event_manager::{EventManager, EventSource, get_event_manager, clear_event_manager};
