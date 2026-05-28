/// Error handling for RustyTrace
///
/// Provides a unified error type for the application with proper
/// error chaining and context.

use thiserror::Error;

/// Main application error type
#[derive(Error, Debug)]
pub enum AppError {
    #[error("WFP error: {0}")]
    WfpError(String),

    #[error("GUI error: {0}")]
    GuiError(String),

    #[error("IPC error: {0}")]
    IpcError(String),

    #[error("Configuration error: {0}")]
    ConfigError(String),

    #[error("Service error: {0}")]
    ServiceError(String),

    #[error("CLI error: {0}")]
    CliError(String),

    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    SerializationError(#[from] serde_json::Error),
}

/// Result type alias for the application
pub type Result<T> = std::result::Result<T, AppError>;

/// WFP-specific error type
#[derive(Error, Debug)]
pub enum WfpError {
    #[error("Admin rights required")]
    AdminRequired,

    #[error("WFP not available")]
    NotAvailable,

    #[error("Initialization failed: {0}")]
    InitFailed(String),

    #[error("Filter creation failed: {0}")]
    FilterCreateFailed(String),

    #[error("Filter removal failed: {0}")]
    FilterRemoveFailed(String),

    #[error("Engine error: {0}")]
    EngineError(String),

    #[error("Sublayer creation failed: {0}")]
    SublayerCreateFailed(String),

    #[error("Flow data callback registration failed: {0}")]
    FlowCallbackRegisterFailed(String),
}

/// IPC-specific error type
#[derive(Error, Debug)]
pub enum IpcError {
    #[error("Connection failed: {0}")]
    ConnectionFailed(String),

    #[error("Message send failed: {0}")]
    SendFailed(String),

    #[error("Message receive failed: {0}")]
    ReceiveFailed(String),

    #[error("Serialization error: {0}")]
    Serialization(String),
}
