/// Event Manager - Central Event Management for WFP and UI Integration
///
/// Connects the EventBus with the WFP backend and UI.
/// Provides centralized architecture for asynchronous event broadcasting.
use crate::core::EventBus;
use crate::types::RuleAction;

/// Event sources for categorization
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventSource {
    WfpBackend,
    Ui,
    Service,
    RuleEngine,
    WebTraffic,
}

impl std::fmt::Display for EventSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EventSource::WfpBackend => write!(f, "WFP_BACKEND"),
            EventSource::Ui => write!(f, "UI"),
            EventSource::Service => write!(f, "SERVICE"),
            EventSource::RuleEngine => write!(f, "RULE_ENGINE"),
            EventSource::WebTraffic => write!(f, "WEB_TRAFFIC"),
        }
    }
}

/// Managed event with metadata
#[derive(Debug, Clone)]
pub struct ManagedEvent {
    pub type_: String,
    pub timestamp_ms: u64,
    pub message: String,
    pub source: EventSource,
    pub priority: u32,
}

impl ManagedEvent {
    pub fn new(type_: &str, source: EventSource, message: &str, priority: u32) -> Self {
        Self {
            type_: type_.to_string(),
            timestamp_ms: crate::types::current_timestamp_ms(),
            message: message.to_string(),
            source,
            priority,
        }
    }
}

/// Central event management for the entire system
pub struct EventManager {
    event_bus: EventBus,
    initialized: bool,
    event_counts: std::sync::Mutex<std::collections::HashMap<String, u64>>,
}

impl EventManager {
    pub fn new() -> Self {
        Self {
            event_bus: EventBus::new(),
            initialized: false,
            event_counts: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    pub fn initialize(&mut self) {
        self.initialized = true;
        tracing::info!("EventManager initialized");
    }

    pub fn shutdown(&mut self) {
        self.initialized = false;
    }

    /// Publish an event
    pub fn publish(&self, event: &ManagedEvent) {
        if !self.initialized {
            return;
        }
        {
            let mut counts = self.event_counts.lock().unwrap();
            *counts.entry(event.type_.clone()).or_insert(0) += 1;
        }
        let ipc_event = crate::core::IPCEvent::new(&event.type_, &event.message);
        self.event_bus.publish(&ipc_event);
    }

    /// Handler for process added events
    pub fn on_process_added(&self, process_name: &str) {
        let event = ManagedEvent::new(
            "PROCESS_ADDED",
            EventSource::WfpBackend,
            &format!("Process added: {}", process_name),
            10,
        );
        self.publish(&event);
    }

    /// Handler for process removed events
    pub fn on_process_removed(&self, process_id: u32) {
        let event = ManagedEvent::new(
            "PROCESS_REMOVED",
            EventSource::WfpBackend,
            &format!("Process removed: PID {}", process_id),
            10,
        );
        self.publish(&event);
    }

    /// Handler for flow update events
    pub fn on_flow_update(&self, flow_id: u64) {
        let event = ManagedEvent::new(
            "FLOW_UPDATE",
            EventSource::WfpBackend,
            &format!("Flow update: {}", flow_id),
            5,
        );
        self.publish(&event);
    }

    /// Handler for rule changed events
    pub fn on_rule_changed(&self, rule_id: u32, action: RuleAction) {
        let event = ManagedEvent::new(
            "RULE_CHANGED",
            EventSource::RuleEngine,
            &format!("Rule changed: {} - {}", rule_id, action),
            8,
        );
        self.publish(&event);
    }

    /// Handler for web traffic events
    pub fn on_web_traffic_detected(&self, domain: &str) {
        let event = ManagedEvent::new(
            "FLOW_UPDATE",
            EventSource::WebTraffic,
            &format!("Web traffic detected: {}", domain),
            3,
        );
        self.publish(&event);
    }

    /// Handler for error events
    pub fn on_error(&self, error_type: &str, message: &str) {
        let source = if error_type.contains("UI") {
            EventSource::Ui
        } else {
            EventSource::WfpBackend
        };
        let event = ManagedEvent::new("ERROR_GENERAL", source, message, 20);
        self.publish(&event);
    }

    /// Subscribe to events
    pub fn subscribe(&self, handler: Box<crate::core::event_bus::EventHandler>) {
        self.event_bus.subscribe(handler);
    }

    /// Get event counts
    pub fn get_event_counts(&self) -> std::collections::HashMap<String, u64> {
        self.event_counts.lock().unwrap().clone()
    }
}

impl Default for EventManager {
    fn default() -> Self {
        let mut manager = Self::new();
        manager.initialize();
        manager
    }
}

// Singleton Pattern - FIX: Uses LazyLock instead of static mut
static EVENT_MANAGER_INSTANCE: std::sync::LazyLock<EventManager> = std::sync::LazyLock::new(|| {
    let mut manager = EventManager::new();
    manager.initialize();
    manager
});

/// Get the singleton EventManager instance
pub fn get_event_manager() -> &'static EventManager {
    &EVENT_MANAGER_INSTANCE
}

/// Clear the singleton EventManager instance (for testing)
pub fn clear_event_manager() {
    // Singleton lives for program lifetime; shutdown is a no-op for static
}
