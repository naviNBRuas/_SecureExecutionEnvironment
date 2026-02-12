use super::Storage;
use crate::error::CryptoError;
use crate::types::KeyInfo;
use secrecy::{Secret, ExposeSecret};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use serde::{Deserialize, Serialize};

// Data structure for on-disk storage
#[derive(Serialize, Deserialize)]
struct StorageData {
    keys: HashMap<String, Vec<u8>>,
    key_infos: HashMap<String, KeyInfo>,
    secrets: HashMap<String, Vec<u8>>,
}

pub struct FileStorage {
    path: PathBuf,
    // In-memory cache
    data: Arc<RwLock<StorageData>>,
}

impl FileStorage {
    pub fn new(path: PathBuf) -> Result<Self, CryptoError> {
        let data = if path.exists() {
            let mut file = File::open(&path).map_err(|e| CryptoError::IoError(e.to_string()))?;
            let mut content = String::new();
            file.read_to_string(&mut content).map_err(|e| CryptoError::IoError(e.to_string()))?;
            if content.is_empty() {
                StorageData {
                    keys: HashMap::new(),
                    key_infos: HashMap::new(),
                    secrets: HashMap::new(),
                }
            } else {
                serde_json::from_str(&content).map_err(|e| CryptoError::StorageError(e.to_string()))?
            }
        } else {
             StorageData {
                keys: HashMap::new(),
                key_infos: HashMap::new(),
                secrets: HashMap::new(),
            }
        };

        Ok(Self {
            path,
            data: Arc::new(RwLock::new(data)),
        })
    }

    fn persist(&self) -> Result<(), CryptoError> {
        let data = self.data.read().map_err(|_| CryptoError::InternalError)?;
        let content = serde_json::to_string(&*data).map_err(|e| CryptoError::StorageError(e.to_string()))?;
        
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&self.path)
            .map_err(|e| CryptoError::IoError(e.to_string()))?;
            
        file.write_all(content.as_bytes()).map_err(|e| CryptoError::IoError(e.to_string()))?;
        Ok(())
    }
}

impl Storage for FileStorage {
    fn save_key(&self, id: &str, key: Secret<Vec<u8>>, info: KeyInfo) -> Result<(), CryptoError> {
        let mut data = self.data.write().map_err(|_| CryptoError::InternalError)?;
        data.keys.insert(id.to_string(), key.expose_secret().clone());
        data.key_infos.insert(id.to_string(), info);
        drop(data); // Unlock before persisting
        self.persist()
    }

    fn load_key(&self, id: &str) -> Result<(Secret<Vec<u8>>, KeyInfo), CryptoError> {
        let data = self.data.read().map_err(|_| CryptoError::InternalError)?;
        let key_bytes = data.keys.get(id).ok_or(CryptoError::KeyNotFound)?;
        let info = data.key_infos.get(id).ok_or(CryptoError::KeyNotFound)?;
        
        Ok((Secret::new(key_bytes.clone()), info.clone()))
    }

    fn delete_key(&self, id: &str) -> Result<(), CryptoError> {
        let mut data = self.data.write().map_err(|_| CryptoError::InternalError)?;
        if data.keys.remove(id).is_none() {
            return Err(CryptoError::KeyNotFound);
        }
        data.key_infos.remove(id);
        drop(data);
        self.persist()
    }

    fn list_keys(&self) -> Result<Vec<String>, CryptoError> {
        let data = self.data.read().map_err(|_| CryptoError::InternalError)?;
        Ok(data.key_infos.keys().cloned().collect())
    }

    fn save_secret(&self, id: &str, secret: Secret<Vec<u8>>) -> Result<(), CryptoError> {
        let mut data = self.data.write().map_err(|_| CryptoError::InternalError)?;
        data.secrets.insert(id.to_string(), secret.expose_secret().clone());
        drop(data);
        self.persist()
    }

    fn load_secret(&self, id: &str) -> Result<Secret<Vec<u8>>, CryptoError> {
        let data = self.data.read().map_err(|_| CryptoError::InternalError)?;
        let secret_bytes = data.secrets.get(id).ok_or(CryptoError::SecretNotFound)?;
        Ok(Secret::new(secret_bytes.clone()))
    }

    fn delete_secret(&self, id: &str) -> Result<(), CryptoError> {
        let mut data = self.data.write().map_err(|_| CryptoError::InternalError)?;
        if data.secrets.remove(id).is_none() {
            return Err(CryptoError::SecretNotFound);
        }
        drop(data);
        self.persist()
    }

    fn clear(&self) -> Result<(), CryptoError> {
        let mut data = self.data.write().map_err(|_| CryptoError::InternalError)?;
        data.keys.clear();
        data.key_infos.clear();
        data.secrets.clear();
        drop(data);
        self.persist()
    }
}
