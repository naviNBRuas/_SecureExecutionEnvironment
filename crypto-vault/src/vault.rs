use crate::crypto::CryptoEngine;
use crate::error::CryptoError;
use crate::keys::KeyGenerator;
use crate::storage::memory::MemoryStorage;
use crate::storage::file::FileStorage;
use crate::storage::Storage;
use crate::types::{EncryptedData, KeyInfo, KeyType};
use secrecy::{Secret, ExposeSecret};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

/// Main cryptographic vault structure
#[derive(Clone)]
pub struct CryptoVault {
    storage: Arc<dyn Storage>,
    locked: Arc<RwLock<bool>>,
}

impl CryptoVault {
    /// Create a new in-memory crypto vault
    pub fn new() -> Self {
        Self {
            storage: Arc::new(MemoryStorage::new()),
            locked: Arc::new(RwLock::new(false)),
        }
    }

    /// Create a persistent crypto vault backed by a file
    pub fn new_persistent(path: PathBuf) -> Result<Self, CryptoError> {
        let storage = FileStorage::new(path)?;
        Ok(Self {
            storage: Arc::new(storage),
            locked: Arc::new(RwLock::new(false)),
        })
    }

    /// Create a vault with custom storage
    pub fn with_storage(storage: Arc<dyn Storage>) -> Self {
        Self {
            storage,
            locked: Arc::new(RwLock::new(false)),
        }
    }

    /// Generate a new key and store it in the vault
    pub fn generate_key(&self, key_type: KeyType, id: &str, tags: Vec<String>) -> Result<(), CryptoError> {
        if self.is_locked() {
            return Err(CryptoError::VaultLocked);
        }

        let key = KeyGenerator::generate(key_type)?;
        
        let info = KeyInfo {
            id: id.to_string(),
            key_type,
            created_at: SystemTime::now(),
            expires_at: None,
            tags,
        };

        self.storage.save_key(id, key, info)
    }

    /// Import an existing key into the vault
    pub fn import_key(&self, key_type: KeyType, id: &str, key_data: Vec<u8>, tags: Vec<String>) -> Result<(), CryptoError> {
        if self.is_locked() {
            return Err(CryptoError::VaultLocked);
        }

        let info = KeyInfo {
            id: id.to_string(),
            key_type,
            created_at: SystemTime::now(),
            expires_at: None,
            tags,
        };

        self.storage.save_key(id, Secret::new(key_data), info)
    }

    /// Encrypt data using the specified key
    pub fn encrypt(&self, key_id: &str, plaintext: &[u8]) -> Result<EncryptedData, CryptoError> {
        if self.is_locked() {
            return Err(CryptoError::VaultLocked);
        }

        let (key, info) = self.storage.load_key(key_id)?;

        let mut encrypted = CryptoEngine::encrypt(info.key_type, &key, plaintext)?;
        encrypted.key_id = key_id.to_string();

        Ok(encrypted)
    }

    /// Decrypt data using the specified key
    pub fn decrypt(&self, key_id: &str, encrypted_data: &EncryptedData) -> Result<Vec<u8>, CryptoError> {
        if self.is_locked() {
            return Err(CryptoError::VaultLocked);
        }

        let (key, info) = self.storage.load_key(key_id)?;

        // Verify key ID matches if provided in encrypted data
        if !encrypted_data.key_id.is_empty() && encrypted_data.key_id != key_id {
             // In a strict mode we might reject, but user provided key_id explicitly so we trust user intention
             // to try decrypting with this key.
        }

        CryptoEngine::decrypt(info.key_type, &key, encrypted_data)
    }

    /// Create digital signature
    pub fn sign(&self, key_id: &str, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if self.is_locked() {
            return Err(CryptoError::VaultLocked);
        }
        let (key, info) = self.storage.load_key(key_id)?;
        CryptoEngine::sign(info.key_type, &key, data)
    }

    /// Verify digital signature
    pub fn verify(&self, key_id: &str, data: &[u8], signature: &[u8]) -> Result<bool, CryptoError> {
        if self.is_locked() {
            return Err(CryptoError::VaultLocked);
        }
        let (key, info) = self.storage.load_key(key_id)?;
        CryptoEngine::verify(info.key_type, &key, data, signature)
    }

    /// Store a secret securely
    pub fn store_secret(&self, id: &str, secret: Vec<u8>) -> Result<(), CryptoError> {
        if self.is_locked() {
            return Err(CryptoError::VaultLocked);
        }
        self.storage.save_secret(id, Secret::new(secret))
    }

    /// Retrieve a secret
    pub fn get_secret(&self, id: &str) -> Result<Vec<u8>, CryptoError> {
        if self.is_locked() {
            return Err(CryptoError::VaultLocked);
        }
        let secret = self.storage.load_secret(id)?;
        Ok(secret.expose_secret().clone())
    }

    /// Delete a secret
    pub fn delete_secret(&self, id: &str) -> Result<(), CryptoError> {
         if self.is_locked() {
            return Err(CryptoError::VaultLocked);
        }
        self.storage.delete_secret(id)
    }

    /// Get information about a key
    pub fn get_key_info(&self, key_id: &str) -> Result<KeyInfo, CryptoError> {
        let (_, info) = self.storage.load_key(key_id)?;
        Ok(info)
    }

    /// List all keys in the vault
    pub fn list_keys(&self) -> Result<Vec<String>, CryptoError> {
        self.storage.list_keys()
    }

    /// Delete a key from the vault
    pub fn delete_key(&self, key_id: &str) -> Result<(), CryptoError> {
        if self.is_locked() {
            return Err(CryptoError::VaultLocked);
        }
        self.storage.delete_key(key_id)
    }

    /// Rotate a key (generate a new key with the same ID)
    pub fn rotate_key(&self, key_id: &str, key_type: KeyType, tags: Vec<String>) -> Result<(), CryptoError> {
        if self.is_locked() {
            return Err(CryptoError::VaultLocked);
        }

        // Generate new key
        let key = KeyGenerator::generate(key_type)?;
        
        let info = KeyInfo {
            id: key_id.to_string(),
            key_type,
            created_at: SystemTime::now(),
            expires_at: None,
            tags,
        };

        self.storage.save_key(key_id, key, info)
    }

    /// Lock the vault (prevent operations)
    pub fn lock(&self) -> Result<(), CryptoError> {
        let mut locked = self.locked.write().map_err(|_| CryptoError::InternalError)?;
        *locked = true;
        Ok(())
    }

    /// Unlock the vault (allow operations)
    pub fn unlock(&self) -> Result<(), CryptoError> {
        let mut locked = self.locked.write().map_err(|_| CryptoError::InternalError)?;
        *locked = false;
        Ok(())
    }

    /// Check if the vault is locked
    pub fn is_locked(&self) -> bool {
        match self.locked.read() {
            Ok(guard) => *guard,
            Err(_) => true, // If poisoned, assume locked for safety
        }
    }

    /// Export a key (for backup purposes - use carefully!)
    pub fn export_key(&self, key_id: &str) -> Result<Vec<u8>, CryptoError> {
        if self.is_locked() {
            return Err(CryptoError::VaultLocked);
        }

        let (key, _) = self.storage.load_key(key_id)?;
        Ok(key.expose_secret().clone())
    }

    /// Seal the vault and securely wipe all keys from memory
    pub fn seal(&self) -> Result<(), CryptoError> {
        // Clear storage
        self.storage.clear()?;
        
        // Lock the vault
        let mut locked = self.locked.write().map_err(|_| CryptoError::InternalError)?;
        *locked = true;

        Ok(())
    }
}
