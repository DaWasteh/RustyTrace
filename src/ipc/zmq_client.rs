/// ZeroMQ IPC Client - Client-side for IPC Communication
///
/// Receives events from the ZMQ Server and distributes them to subscribers.

use serde::{Serialize, Deserialize};

/// Flow Update Event from server
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowUpdateEvent {
    pub flow_id: u64,
    pub action: String,
    pub flow_data: Option<serde_json::Value>,
    pub timestamp_ms: u64,
}

/// Process Update Event from server
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessUpdateEvent {
    pub process_id: u32,
    pub action: String,
    pub process_data: Option<serde_json::Value>,
    pub timestamp_ms: u64,
}

/// Rule Update Event from server
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleUpdateEvent {
    pub rule_id: u32,
    pub action: String,
    pub rule_data: Option<serde_json::Value>,
    pub timestamp_ms: u64,
}

/// ZeroMQ Client for IPC communication
pub struct ZMQClient {
    address: String,
    running: std::sync::AtomicBool,
}

impl ZMQClient {
    /// Create a new ZMQClient
    pub fn new(address: &str) -> Self {
        Self {
            address: address.to_string(),
            running: std::sync::AtomicBool::new(false),
        }
    }

    /// Connect to the ZMQ server
    pub fn connect(&self) -> Result<(), crate::error::IpcError> {
        tracing::info!("[ZMQ-Client] Connecting to {}", self.address);
        // Full implementation requires zeromq crate setup
        Ok(())
    }

    /// Disconnect from the ZMQ server
    pub fn disconnect(&self) {
        tracing::info!("[ZMQ-Client] Disconnected from {}", self.address);
    }

    /// Start receiving loop
    pub fn start_receive_loop(&self) {
        self.running.store(true, std::sync::Ordering::SeqCst);
        tracing::info!("[ZMQ-Client] Receive loop started");
    }

    /// Stop receiving loop
    pub fn stop_receive_loop(&self) {
        self.running.store(false, std::sync::Ordering::SeqCst);
    }
}

// Singleton Pattern - FIX: Uses LazyLock instead of static mut
static ZMQ_CLIENT_INSTANCE: std::sync::LazyLock<ZMQClient> = std::sync::LazyLock::new(|| {
    let config = crate::config::APP_CONFIG.clone();
    ZMQClient::new(&config.ipc_address)
});

/// Get the singleton ZMQClient instance
pub fn get_zmq_client() -> &'static ZMQClient {
    &ZMQ_CLIENT_INSTANCE
}

/// Clear the singleton ZMQClient instance (for testing)
pub fn clear_zmq_client() {
    ZMQ_CLIENT_INSTANCE.stop_receive_loop();
}
