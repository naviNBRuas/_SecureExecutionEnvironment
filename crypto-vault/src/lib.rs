//! Secure cryptographic vault
//! Provides encryption, decryption, and key management services

mod error;
mod types;
mod keys;
mod storage;
mod crypto;
mod vault;
pub mod prelude;

pub use prelude::*;

/// Convenience function to create a new vault
pub fn create_vault() -> CryptoVault {
    CryptoVault::new()
}

/// Get the version of the crypto vault
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_vault_creation() {
        let vault = CryptoVault::new();
        assert!(!vault.is_locked());
    }

    #[test]
    fn test_key_generation_and_encryption() {
        let vault = CryptoVault::new();
        
        // Generate a key
        let result = vault.generate_key(KeyType::Aes256Gcm, "test_key", vec!["test".to_string()]);
        assert!(result.is_ok());

        // Encrypt some data
        let plaintext = b"Hello, secure world!";
        let encrypted = vault.encrypt("test_key", plaintext);
        assert!(encrypted.is_ok());

        // Decrypt the data
        let encrypted_data = encrypted.unwrap();
        let decrypted = vault.decrypt("test_key", &encrypted_data);
        assert!(decrypted.is_ok());
        assert_eq!(decrypted.unwrap(), plaintext);
    }

    #[test]
    fn test_secrets_management() {
        let vault = CryptoVault::new();
        
        let secret_data = b"SuperSecretPassword";
        vault.store_secret("db_pass", secret_data.to_vec()).expect("Failed to store secret");
        
        let retrieved = vault.get_secret("db_pass").expect("Failed to get secret");
        assert_eq!(retrieved, secret_data);
        
        vault.delete_secret("db_pass").expect("Failed to delete secret");
        assert!(vault.get_secret("db_pass").is_err());
    }

    #[test]
    fn test_persistence() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("vault.json");
        
        {
            let vault = CryptoVault::new_persistent(file_path.clone()).expect("Failed to create persistent vault");
            vault.generate_key(KeyType::Aes256Gcm, "persist_key", vec![]).expect("Failed to gen key");
            vault.store_secret("persist_secret", b"data".to_vec()).expect("Failed to store secret");
        } // vault dropped, should be saved

        // Re-open
        let vault2 = CryptoVault::new_persistent(file_path).expect("Failed to reopen vault");
        let keys = vault2.list_keys().expect("Failed to list keys");
        assert!(keys.contains(&"persist_key".to_string()));
        
        let secret = vault2.get_secret("persist_secret").expect("Failed to get secret");
        assert_eq!(secret, b"data");
    }

    #[test]
    fn test_key_management() {
        let vault = CryptoVault::new();
        
        // Generate a key
        vault.generate_key(KeyType::Aes256Gcm, "management_key", vec!["test".to_string()])
            .expect("Failed to generate key");

        // Get key info
        let info = vault.get_key_info("management_key");
        assert!(info.is_ok());
        assert_eq!(info.unwrap().id, "management_key");

        // List keys
        let keys = vault.list_keys().expect("Failed to list keys");
        assert!(keys.contains(&"management_key".to_string()));

        // Delete key
        let result = vault.delete_key("management_key");
        assert!(result.is_ok());

        // Verify key is gone
        let keys_after_delete = vault.list_keys().expect("Failed to list keys");
        assert!(!keys_after_delete.contains(&"management_key".to_string()));
    }

    #[test]
    fn test_vault_locking() {
        let vault = CryptoVault::new();
        
        // Generate a key
        vault.generate_key(KeyType::Aes256Gcm, "lock_test_key", vec![])
            .expect("Failed to generate key");

        // Lock the vault
        vault.lock().expect("Failed to lock vault");
        assert!(vault.is_locked());

        // Try to operate on locked vault
        let result = vault.generate_key(KeyType::Aes256Gcm, "should_fail", vec![]);
        assert_eq!(result, Err(CryptoError::VaultLocked));

        // Unlock the vault
        vault.unlock().expect("Failed to unlock vault");
        assert!(!vault.is_locked());

        // Operations should work again
        let result = vault.generate_key(KeyType::Aes256Gcm, "should_work", vec![]);
        assert!(result.is_ok());
    }

    #[test]
    fn test_key_rotation() {
        let vault = CryptoVault::new();
        
        // Generate initial key
        vault.generate_key(KeyType::Aes256Gcm, "rotate_key", vec!["test".to_string()])
            .expect("Failed to generate key");

        // Encrypt some data
        let plaintext = b"Data to be rotated!";
        let encrypted = vault.encrypt("rotate_key", plaintext)
            .expect("Failed to encrypt");

        // Rotate the key
        let result = vault.rotate_key("rotate_key", KeyType::Aes256Gcm, vec!["rotated".to_string()]);
        assert!(result.is_ok());

        // We can't decrypt old data with new key if we just rotated the stored key material under same ID without keeping versions.
        // In this simple implementation, rotation replaces the key.
        // So decrypting old data should fail or result in garbage (AEAD will fail auth tag).
        let decrypt_result = vault.decrypt("rotate_key", &encrypted);
        assert!(decrypt_result.is_err());
    }

    #[test]
    fn test_signing_placeholder() {
        let vault = CryptoVault::new();
        vault.generate_key(KeyType::Ed25519, "sign_key", vec![]).expect("Failed to gen key");
        
        let result = vault.sign("sign_key", b"data");
        assert_eq!(result, Err(CryptoError::UnsupportedOperation));
    }

    #[test]
    fn test_error_display() {
        let error = CryptoError::EncryptionFailed;
        assert_eq!(format!("{}", error), "Encryption failed");
    }
}
