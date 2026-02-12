use thiserror::Error;

/// Error types for firewall operations
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FirewallError {
    #[error("Initialization failed")]
    InitializationFailed,
    #[error("Packet parsing failed")]
    PacketParsingFailed,
    #[error("Rule creation failed")]
    RuleCreationFailed,
    #[error("Rule not found")]
    RuleNotFound,
    #[error("Interface error occurred")]
    InterfaceError,
    #[error("Permission denied")]
    PermissionDenied,
    #[error("Internal error occurred")]
    InternalError,
}
