use crate::error::CryptoError;
use crate::types::KeyInfo;
use secrecy::Secret;

pub mod memory;
pub mod file;

pub trait Storage: Send + Sync {
    fn save_key(&self, id: &str, key: Secret<Vec<u8>>, info: KeyInfo) -> Result<(), CryptoError>;
    fn load_key(&self, id: &str) -> Result<(Secret<Vec<u8>>, KeyInfo), CryptoError>;
    fn delete_key(&self, id: &str) -> Result<(), CryptoError>;
    fn list_keys(&self) -> Result<Vec<String>, CryptoError>;
    
    fn save_secret(&self, id: &str, secret: Secret<Vec<u8>>) -> Result<(), CryptoError>;
    fn load_secret(&self, id: &str) -> Result<Secret<Vec<u8>>, CryptoError>;
    fn delete_secret(&self, id: &str) -> Result<(), CryptoError>;
    
    fn clear(&self) -> Result<(), CryptoError>;
}