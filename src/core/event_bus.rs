use crate::types::current_timestamp_ms;
use std::sync::LazyLock;
/// EventBus - Thread-safe Event Broadcasting System
///
/// Implements a singleton-based event bus for inter-component communication.
/// Uses RwLock for thread safety and supports multiple event handlers.
/// Uses LazyLock for thread-safe singleton (no unsafe code).
///
/// Based on the original Python EventBus implementation but adapted for Rust.
/// FIX: Uses LazyLock instead of static mut for thread-safe singleton.
use std::sync::{Arc, RwLock};

/// Event types for IPC communication
pub struct EventType;

impl EventType {
    pub const PROCESS_ADDED: &'static str = "PROCESS_ADDED";
    pub const PROCESS_REMOVED: &'static str = "PROCESS_REMOVED";
    pub const FLOW_UPDATE: &'static str = "FLOW_UPDATE";
    pub const RULE_CHANGED: &'static str = "RULE_CHANGED";
    pub const SERVICE_STARTED: &'static str = "SERVICE_STARTED";
    pub const SERVICE_STOPPED: &'static str = "SERVICE_STOPPED";
    pub const ERROR_GENERAL: &'static str = "ERROR_GENERAL";
}

/// IPC Event data structure
#[derive(Debug, Clone)]
pub struct IPCEvent {
    /// Event type
    pub type_: String,
    /// Timestamp in milliseconds
    pub timestamp_ms: u64,
    /// Event message/payload
    pub message: String,
}

impl IPCEvent {
    pub fn new(type_: &str, message: &str) -> Self {
        Self {
            type_: type_.to_string(),
            timestamp_ms: current_timestamp_ms(),
            message: message.to_string(),
        }
    }
}

/// Handler type for event callbacks
pub type EventHandler = dyn Fn(&IPCEvent) + Send + Sync;

/// Thread-safe event bus for broadcasting events to subscribers
///
/// FIX: Uses RwLock to avoid deadlocks.
/// Original Python copies handlers under lock, then calls outside lock.
/// Rust version uses read lock for iteration (non-blocking for readers).
pub struct EventBus {
    handlers: Arc<RwLock<Vec<Box<EventHandler>>>>,
}

impl EventBus {
    /// Create a new EventBus instance
    pub fn new() -> Self {
        Self {
            handlers: Arc::new(RwLock::new(Vec::new())),
        }
    }

    /// Subscribe to events
    pub fn subscribe(&self, handler: Box<EventHandler>) {
        let mut handlers = self.handlers.write().unwrap();
        handlers.push(handler);
        tracing::debug!("Handler subscribed. Total handlers: {}", handlers.len());
    }

    /// Unsubscribe from events by predicate
    pub fn unsubscribe(&self, predicate: impl Fn(&Box<EventHandler>) -> bool) {
        let mut handlers = self.handlers.write().unwrap();
        handlers.retain(|h| !predicate(h));
        tracing::debug!("Handler removed. Total handlers: {}", handlers.len());
    }

    /// Publish event to all subscribers
    ///
    /// FIX: Uses read lock (not write lock) to avoid deadlocks.
    /// Original Python copies handlers under lock, then calls outside lock.
    /// Rust version uses read lock which doesn't block other readers.
    pub fn publish(&self, event: &IPCEvent) {
        let handlers = self.handlers.read().unwrap();

        for handler in handlers.iter() {
            // Catch panics to prevent one bad handler from breaking the system
            if let Err(e) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                handler(event);
            })) {
                tracing::error!("[EventBus] Handler panicked: {:?}", e);
            }
        }
    }

    /// Clear all subscriptions
    pub fn clear(&self) {
        let mut handlers = self.handlers.write().unwrap();
        handlers.clear();
        tracing::debug!("All handlers cleared");
    }

    /// Get the number of subscribed handlers
    pub fn handler_count(&self) -> usize {
        self.handlers.read().unwrap().len()
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

// Singleton Pattern - FIX: Uses LazyLock instead of static mut
// static mut requires unsafe and is not thread-safe by default
// LazyLock is the modern, safe Rust approach
static EVENT_BUS_INSTANCE: LazyLock<EventBus> = LazyLock::new(EventBus::new);

/// Get the singleton EventBus instance
pub fn get_event_bus() -> &'static EventBus {
    &EVENT_BUS_INSTANCE
}

/// Clear the singleton EventBus instance (for testing)
pub fn clear_event_bus() {
    // LazyLock cannot be reset, so we clear the handlers instead
    EVENT_BUS_INSTANCE.clear();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn test_event_bus_subscribe_publish() {
        let bus = EventBus::new();
        let received = Arc::new(AtomicBool::new(false));
        let received_clone = received.clone();

        bus.subscribe(Box::new(move |event: &IPCEvent| {
            received_clone.store(true, Ordering::SeqCst);
            assert_eq!(event.type_, EventType::FLOW_UPDATE);
        }));

        let event = IPCEvent::new(EventType::FLOW_UPDATE, "test");
        bus.publish(&event);

        assert!(received.load(Ordering::SeqCst));
    }

    #[test]
    fn test_event_bus_handler_panic() {
        let bus = EventBus::new();

        bus.subscribe(Box::new(|_event: &IPCEvent| {
            panic!("Test panic");
        }));

        // Should not panic
        let event = IPCEvent::new(EventType::FLOW_UPDATE, "test");
        bus.publish(&event);
    }

    #[test]
    fn test_event_bus_multiple_handlers() {
        let bus = EventBus::new();
        let count = Arc::new(AtomicUsize::new(0));

        for _ in 0..5 {
            let count_clone = count.clone();
            bus.subscribe(Box::new(move |_event: &IPCEvent| {
                count_clone.fetch_add(1, Ordering::SeqCst);
            }));
        }

        let event = IPCEvent::new(EventType::FLOW_UPDATE, "test");
        bus.publish(&event);

        assert_eq!(count.load(Ordering::SeqCst), 5);
    }
}
