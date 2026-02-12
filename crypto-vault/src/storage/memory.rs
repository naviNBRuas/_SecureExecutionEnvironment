use super::Storage;
use crate::error::CryptoError;
use crate::types::KeyInfo;
use secrecy::{ExposeSecret, Secret};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

#[derive(Clone)]
pub struct MemoryStorage {
    keys: Arc<RwLock<HashMap<String, Secret<Vec<u8>>>>>,
    key_info: Arc<RwLock<HashMap<String, KeyInfo>>>,
    secrets: Arc<RwLock<HashMap<String, Secret<Vec<u8>>>>>,
}

impl MemoryStorage {
    pub fn new() -> Self {
        Self {
            keys: Arc::new(RwLock::new(HashMap::new())),
            key_info: Arc::new(RwLock::new(HashMap::new())),
            secrets: Arc::new(RwLock::new(HashMap::new())),
        }
    }
}

impl Storage for MemoryStorage {
    fn save_key(&self, id: &str, key: Secret<Vec<u8>>, info: KeyInfo) -> Result<(), CryptoError> {
        let mut keys = self.keys.write().map_err(|_| CryptoError::InternalError)?;
        let mut key_infos = self.key_info.write().map_err(|_| CryptoError::InternalError)?;
        
        keys.insert(id.to_string(), key);
        key_infos.insert(id.to_string(), info);
        Ok(())
    }

    fn load_key(&self, id: &str) -> Result<(Secret<Vec<u8>>, KeyInfo), CryptoError> {
        let keys = self.keys.read().map_err(|_| CryptoError::InternalError)?;
        let key_infos = self.key_info.read().map_err(|_| CryptoError::InternalError)?;
        
        let key = keys.get(id).ok_or(CryptoError::KeyNotFound)?;
        let key_clone = Secret::new(key.expose_secret().clone());
        let info = key_infos.get(id).ok_or(CryptoError::KeyNotFound)?.clone();
        
        Ok((key_clone, info))
    }

    fn delete_key(&self, id: &str) -> Result<(), CryptoError> {
        let mut keys = self.keys.write().map_err(|_| CryptoError::InternalError)?;
        let mut key_infos = self.key_info.write().map_err(|_| CryptoError::InternalError)?;
        
        if keys.remove(id).is_none() {
            return Err(CryptoError::KeyNotFound);
        }
        key_infos.remove(id);
        Ok(())
    }

    fn list_keys(&self) -> Result<Vec<String>, CryptoError> {
        let key_infos = self.key_info.read().map_err(|_| CryptoError::InternalError)?;
        Ok(key_infos.keys().cloned().collect())
    }

    fn save_secret(&self, id: &str, secret: Secret<Vec<u8>>) -> Result<(), CryptoError> {
        let mut secrets = self.secrets.write().map_err(|_| CryptoError::InternalError)?;
        secrets.insert(id.to_string(), secret);
        Ok(())
    }

    fn load_secret(&self, id: &str) -> Result<Secret<Vec<u8>>, CryptoError> {
        let secrets = self.secrets.read().map_err(|_| CryptoError::InternalError)?;
        let secret = secrets.get(id).ok_or(CryptoError::SecretNotFound)?;
        Ok(Secret::new(secret.expose_secret().clone()))
    }

    fn delete_secret(&self, id: &str) -> Result<(), CryptoError> {
        let mut secrets = self.secrets.write().map_err(|_| CryptoError::InternalError)?;
        if secrets.remove(id).is_none() {
            return Err(CryptoError::SecretNotFound);
        }
        Ok(())
    }

    fn clear(&self) -> Result<(), CryptoError> {
        let mut keys = self.keys.write().map_err(|_| CryptoError::InternalError)?;
        let mut key_infos = self.key_info.write().map_err(|_| CryptoError::InternalError)?;
        let mut secrets = self.secrets.write().map_err(|_| CryptoError::InternalError)?;
        
        keys.clear();
        key_infos.clear();
        secrets.clear();
        Ok(())
    }
}