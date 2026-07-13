use thiserror::Error;

/// Error types for crypto operations
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("Encryption failed")]
    EncryptionFailed,
    #[error("Decryption failed")]
    DecryptionFailed,
    #[error("Invalid key provided")]
    InvalidKey,
    #[error("Invalid nonce provided")]
    InvalidNonce,
    #[error("Key not found in vault")]
    KeyNotFound,
    #[error("Secret not found in vault")]
    SecretNotFound,
    #[error("Vault is locked")]
    VaultLocked,
    #[error("Internal error occurred")]
    InternalError,
    #[error("Unsupported operation")]
    UnsupportedOperation,
    #[error("Signing failed")]
    SigningFailed,
    #[error("Signature verification failed")]
    VerificationFailed,
    #[error("Key type does not match the requested operation")]
    KeyTypeMismatch,
    #[error("Storage error: {0}")]
    StorageError(String),
    #[error("IO error: {0}")]
    IoError(String),
}
