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
    fn test_ed25519_sign_and_verify() {
        let vault = CryptoVault::new();
        vault.generate_key(KeyType::Ed25519, "sign_key", vec![]).expect("Failed to gen key");

        let signature = vault.sign("sign_key", b"data").expect("signing should succeed");
        assert!(vault.verify("sign_key", b"data", &signature).expect("verify should succeed"));
        assert!(!vault.verify("sign_key", b"tampered", &signature).expect("verify should succeed"));
    }

    #[test]
    fn test_rsa2048_sign_and_verify() {
        let vault = CryptoVault::new();
        vault.generate_key(KeyType::Rsa2048, "rsa_key", vec![]).expect("Failed to gen key");

        let signature = vault.sign("rsa_key", b"data").expect("signing should succeed");
        assert!(vault.verify("rsa_key", b"data", &signature).expect("verify should succeed"));
        assert!(!vault.verify("rsa_key", b"tampered", &signature).expect("verify should succeed"));
    }

    #[test]
    fn test_secp256k1_sign_and_verify() {
        let vault = CryptoVault::new();
        vault.generate_key(KeyType::Secp256k1, "ecdsa_key", vec![]).expect("Failed to gen key");

        let signature = vault.sign("ecdsa_key", b"data").expect("signing should succeed");
        assert!(vault.verify("ecdsa_key", b"data", &signature).expect("verify should succeed"));
        assert!(!vault.verify("ecdsa_key", b"tampered", &signature).expect("verify should succeed"));
    }

    #[test]
    fn test_sign_rejects_symmetric_key_type() {
        let vault = CryptoVault::new();
        vault.generate_key(KeyType::Aes256Gcm, "aes_key", vec![]).expect("Failed to gen key");

        let result = vault.sign("aes_key", b"data");
        assert_eq!(result, Err(CryptoError::KeyTypeMismatch));
    }

    #[test]
    fn test_encrypt_rejects_asymmetric_key_type() {
        let vault = CryptoVault::new();
        vault.generate_key(KeyType::Ed25519, "sign_only_key", vec![]).expect("Failed to gen key");

        let result = vault.encrypt("sign_only_key", b"data");
        assert!(matches!(result, Err(CryptoError::KeyTypeMismatch)));
    }

    #[test]
    fn test_chacha20poly1305_encrypt_and_decrypt() {
        let vault = CryptoVault::new();
        vault
            .generate_key(KeyType::ChaCha20Poly1305, "chacha_key", vec![])
            .expect("Failed to gen key");

        let encrypted = vault.encrypt("chacha_key", b"secret data").expect("encrypt should succeed");
        let decrypted = vault.decrypt("chacha_key", &encrypted).expect("decrypt should succeed");
        assert_eq!(decrypted, b"secret data");
    }

    #[test]
    fn test_error_display() {
        let error = CryptoError::EncryptionFailed;
        assert_eq!(format!("{}", error), "Encryption failed");
    }
}
