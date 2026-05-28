/// Integration tests for the EventBus module
///
/// Tests cover:
/// - Subscribe / publish / unsubscribe
/// - Panic safety (handlers don't crash the bus)
/// - Multiple concurrent handlers
/// - Event type constants
/// - Timestamp generation
use rustytrace::core::{EventBus, EventType, IPCEvent};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

// ── Subscribe / Publish ──────────────────────────────────────────────

#[test]
fn test_subscribe_and_publish() {
    let bus = EventBus::new();
    let received = Arc::new(AtomicBool::new(false));
    let received_clone = received.clone();

    bus.subscribe(Box::new(move |event: &IPCEvent| {
        received_clone.store(true, Ordering::SeqCst);
        assert_eq!(event.type_, EventType::FLOW_UPDATE);
    }));

    let event = IPCEvent::new(EventType::FLOW_UPDATE, "test message");
    bus.publish(&event);

    assert!(
        received.load(Ordering::SeqCst),
        "Handler should have been called"
    );
}

#[test]
fn test_event_contains_timestamp() {
    let bus = EventBus::new();
    let captured_ts = Arc::new(std::sync::Mutex::new(None::<u64>));
    let ts_clone = captured_ts.clone();

    bus.subscribe(Box::new(move |event: &IPCEvent| {
        *ts_clone.lock().unwrap() = Some(event.timestamp_ms);
    }));

    let event = IPCEvent::new(EventType::PROCESS_ADDED, "chrome.exe");
    bus.publish(&event);

    let ts = captured_ts
        .lock()
        .unwrap()
        .expect("Timestamp should be set");
    assert!(ts > 0, "Timestamp should be positive");
}

// ── Unsubscribe ──────────────────────────────────────────────────────

#[test]
fn test_unsubscribe_removes_handler() {
    let bus = EventBus::new();
    let call_count = Arc::new(AtomicUsize::new(0));
    let call_count_clone = call_count.clone();

    bus.subscribe(Box::new(move |_event: &IPCEvent| {
        call_count_clone.fetch_add(1, Ordering::SeqCst);
    }));
    assert_eq!(bus.handler_count(), 1);

    // Remove the handler - predicate returns true to remove it
    bus.unsubscribe(|_| true);
    assert_eq!(bus.handler_count(), 0);

    // Publish should not call any handler
    let event = IPCEvent::new(EventType::FLOW_UPDATE, "test");
    bus.publish(&event);

    assert_eq!(
        call_count.load(Ordering::SeqCst),
        0,
        "Handler should have been removed"
    );
}

// ── Panic Safety ─────────────────────────────────────────────────────

#[test]
fn test_handler_panic_does_not_crash_bus() {
    let bus = EventBus::new();

    // Register a handler that panics
    bus.subscribe(Box::new(|_event: &IPCEvent| {
        panic!("Intentional test panic");
    }));

    // Register a second handler that should still be called
    let second_called = Arc::new(AtomicBool::new(false));
    let second_clone = second_called.clone();
    bus.subscribe(Box::new(move |_event: &IPCEvent| {
        second_clone.store(true, Ordering::SeqCst);
    }));

    // Publishing should not propagate the panic
    let event = IPCEvent::new(EventType::ERROR_GENERAL, "test error");
    bus.publish(&event);

    assert!(
        second_called.load(Ordering::SeqCst),
        "Second handler should still be called after first panics"
    );
}

#[test]
fn test_multiple_panic_handlers() {
    let bus = EventBus::new();

    for _ in 0..3 {
        bus.subscribe(Box::new(|_event: &IPCEvent| {
            panic!("Another test panic");
        }));
    }

    // All three panicking handlers should be handled gracefully
    let event = IPCEvent::new(EventType::ERROR_GENERAL, "multiple panics");
    bus.publish(&event); // Should not panic here
}

// ── Multiple Handlers ────────────────────────────────────────────────

#[test]
fn test_multiple_handlers_all_called() {
    let bus = EventBus::new();
    let counts: Vec<Arc<AtomicUsize>> = (0..5).map(|_| Arc::new(AtomicUsize::new(0))).collect();

    for (i, count) in counts.iter().enumerate() {
        let idx = i;
        let count_clone = count.clone();
        bus.subscribe(Box::new(move |_event: &IPCEvent| {
            count_clone.fetch_add(1, Ordering::SeqCst);
        }));
    }

    let event = IPCEvent::new(EventType::FLOW_UPDATE, "broadcast");
    bus.publish(&event);

    for (i, count) in counts.iter().enumerate() {
        assert_eq!(
            count.load(Ordering::SeqCst),
            1,
            "Handler {} should be called exactly once",
            i
        );
    }
}

#[test]
fn test_clear_removes_all_handlers() {
    let bus = EventBus::new();
    let called = Arc::new(AtomicBool::new(false));
    let called_clone = called.clone();

    bus.subscribe(Box::new(move |_event: &IPCEvent| {
        called_clone.store(true, Ordering::SeqCst);
    }));

    bus.clear();

    let event = IPCEvent::new(EventType::FLOW_UPDATE, "after clear");
    bus.publish(&event);

    assert!(
        !called.load(Ordering::SeqCst),
        "No handlers should be called after clear"
    );
}

// ── Event Type Constants ─────────────────────────────────────────────

#[test]
fn test_event_type_constants() {
    assert_eq!(EventType::PROCESS_ADDED, "PROCESS_ADDED");
    assert_eq!(EventType::PROCESS_REMOVED, "PROCESS_REMOVED");
    assert_eq!(EventType::FLOW_UPDATE, "FLOW_UPDATE");
    assert_eq!(EventType::RULE_CHANGED, "RULE_CHANGED");
    assert_eq!(EventType::SERVICE_STARTED, "SERVICE_STARTED");
    assert_eq!(EventType::SERVICE_STOPPED, "SERVICE_STOPPED");
    assert_eq!(EventType::ERROR_GENERAL, "ERROR_GENERAL");
}

// ── Handler Count ────────────────────────────────────────────────────

#[test]
fn test_handler_count() {
    let bus = EventBus::new();
    assert_eq!(bus.handler_count(), 0);

    bus.subscribe(Box::new(|_event: &IPCEvent| {}));
    assert_eq!(bus.handler_count(), 1);

    bus.subscribe(Box::new(|_event: &IPCEvent| {}));
    assert_eq!(bus.handler_count(), 2);

    bus.clear();
    assert_eq!(bus.handler_count(), 0);
}

// ── IPCEvent ─────────────────────────────────────────────────────────

#[test]
fn test_ipc_event_creation() {
    let event = IPCEvent::new("TEST_EVENT", "test payload");
    assert_eq!(event.type_, "TEST_EVENT");
    assert_eq!(event.message, "test payload");
    assert!(event.timestamp_ms > 0);
}

#[test]
fn test_ipc_event_clone() {
    let event1 = IPCEvent::new("CLONE_TEST", "data");
    let event2 = event1.clone();
    assert_eq!(event1.type_, event2.type_);
    assert_eq!(event1.message, event2.message);
    assert_eq!(event1.timestamp_ms, event2.timestamp_ms);
}
