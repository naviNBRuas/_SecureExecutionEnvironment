use crate::error::CryptoError;
use crate::types::EncryptedData;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use ring::rand::{SecureRandom, SystemRandom};
use secrecy::{ExposeSecret, Secret};

pub struct CryptoEngine;

impl CryptoEngine {
    pub fn encrypt(key: &Secret<Vec<u8>>, plaintext: &[u8]) -> Result<EncryptedData, CryptoError> {
        let key_bytes = key.expose_secret();
        if key_bytes.len() != 32 {
            // For AES256
            return Err(CryptoError::InvalidKey);
        }

        let key = Key::<Aes256Gcm>::from_slice(key_bytes);
        let cipher = Aes256Gcm::new(key);

        let mut nonce_bytes = [0u8; 12];
        let rng = SystemRandom::new();
        rng.fill(&mut nonce_bytes).map_err(|_| CryptoError::InternalError)?;
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher.encrypt(nonce, plaintext)
            .map_err(|_| CryptoError::EncryptionFailed)?;

        Ok(EncryptedData {
            ciphertext,
            nonce: nonce_bytes.to_vec(),
            tag: None, // AES-GCM includes tag in ciphertext usually in Rust implementation
            key_id: String::new(), // To be filled by caller
        })
    }

    pub fn decrypt(key: &Secret<Vec<u8>>, encrypted: &EncryptedData) -> Result<Vec<u8>, CryptoError> {
        let key_bytes = key.expose_secret();
        if key_bytes.len() != 32 {
            return Err(CryptoError::InvalidKey);
        }

        let key = Key::<Aes256Gcm>::from_slice(key_bytes);
        let cipher = Aes256Gcm::new(key);

        let nonce = Nonce::from_slice(&encrypted.nonce);

        cipher.decrypt(nonce, &*encrypted.ciphertext)
            .map_err(|_| CryptoError::DecryptionFailed)
    }

    pub fn sign(_key: &Secret<Vec<u8>>, _data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        // Placeholder for signing - requires proper KeyPair handling which is complex with just raw bytes
        // In a full implementation, we'd parse the key bytes into a KeyPair (e.g. Ed25519KeyPair)
        Err(CryptoError::UnsupportedOperation)
    }

    pub fn verify(_key: &Secret<Vec<u8>>, _data: &[u8], _signature: &[u8]) -> Result<bool, CryptoError> {
        // Placeholder
        Err(CryptoError::UnsupportedOperation)
    }
}
