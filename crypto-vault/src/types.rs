use std::time::SystemTime;
use serde::{Deserialize, Serialize};

/// Key types supported by the vault
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyType {
    Aes256Gcm,
    ChaCha20Poly1305,
    Rsa2048,
    Rsa4096,
    Ed25519,
    Secp256k1,
}

/// Key information structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyInfo {
    pub id: String,
    pub key_type: KeyType,
    pub created_at: SystemTime,
    pub expires_at: Option<SystemTime>,
    pub tags: Vec<String>,
}

/// Encrypted data envelope
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedData {
    pub ciphertext: Vec<u8>,
    pub nonce: Vec<u8>,
    pub tag: Option<Vec<u8>>, // Authentication tag for AEAD ciphers
    pub key_id: String,
}
