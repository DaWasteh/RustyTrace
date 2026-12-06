/// Core business logic modules
pub mod affinity_rules;
pub mod app_history;
pub mod encryption_detector;
pub mod event_bus;
pub mod event_manager;
pub mod firewall;
pub mod flow_metrics;
pub mod flow_processor;
pub mod process_info;
pub mod rule_engine;
pub mod rule_store;
pub mod startup_queue;
pub mod web_traffic_parser;

// Re-export commonly used items
pub use crate::types::WebProtocolType;
pub use affinity_rules::{AffinityPreset, AffinityRuleStore, SavedAffinityRule};
pub use app_history::{AppHistoryEntry, AppHistoryTracker};
pub use encryption_detector::{calculate_shannon_entropy, detect_encryption_type};
pub use event_bus::{clear_event_bus, get_event_bus, EventBus, EventType, IPCEvent};
pub use event_manager::{clear_event_manager, get_event_manager, EventManager, EventSource};
pub use firewall::{
    EnforcementScope, EventSeverity, FirewallBackendSummary, FirewallEvent, FirewallManager,
    InstalledRuleHandle, RuleEnforcementState,
};
pub use flow_metrics::{FlowAggregation, FlowMetrics, FlowStatistics, NetworkFlow};
pub use flow_processor::{clear_flow_processor, get_flow_processor, FlowProcessor, WFPFlowData};
pub use process_info::{
    enumerate_processes, resolve_matching_exe_paths, resolve_process_name, ProcessInfo,
};
pub use rule_engine::{
    clear_rule_set, format_countdown, get_rule_set, AccessRule, FlowQuery, IpTarget, RuleEngine,
    RuleSet,
};
pub use rule_store::{get_rule_store, rules_path, RuleStore};
pub use startup_queue::{
    DelayMode, StartupItemRunStatus, StartupQueueConfig, StartupQueueItem, StartupQueueRunSnapshot,
    StartupQueueRunner,
};
pub use web_traffic_parser::{
    clear_web_traffic_parser, get_web_traffic_parser, HTTPRequest, TLSClientHello, WebFlow,
    WebTrafficParser,
};
