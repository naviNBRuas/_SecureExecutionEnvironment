use crate::error::CryptoError;
use crate::types::{EncryptedData, KeyType};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key as AesKey, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, Key as ChaChaKey, Nonce as ChaChaNonce};
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use k256::ecdsa::signature::{Signer as K256Signer, Verifier as K256Verifier};
use k256::ecdsa::{
    Signature as K256Signature, SigningKey as K256SigningKey, VerifyingKey as K256VerifyingKey,
};
use ring::rand::{SecureRandom, SystemRandom};
use rsa::pkcs1v15::{SigningKey as RsaSigningKey, VerifyingKey as RsaVerifyingKey};
use rsa::pkcs8::DecodePrivateKey;
use rsa::signature::{RandomizedSigner, SignatureEncoding, Verifier as RsaVerifierTrait};
use rsa::RsaPrivateKey;
use secrecy::{ExposeSecret, Secret};
use sha2::Sha256;

pub struct CryptoEngine;

impl CryptoEngine {
    pub fn encrypt(
        key_type: KeyType,
        key: &Secret<Vec<u8>>,
        plaintext: &[u8],
    ) -> Result<EncryptedData, CryptoError> {
        let key_bytes = key.expose_secret();
        if key_bytes.len() != 32 {
            return Err(CryptoError::InvalidKey);
        }

        let mut nonce_bytes = [0u8; 12];
        let rng = SystemRandom::new();
        rng.fill(&mut nonce_bytes).map_err(|_| CryptoError::InternalError)?;

        let ciphertext = match key_type {
            KeyType::Aes256Gcm => {
                let key = AesKey::<Aes256Gcm>::from_slice(key_bytes);
                let cipher = Aes256Gcm::new(key);
                let nonce = AesNonce::from_slice(&nonce_bytes);
                cipher
                    .encrypt(nonce, plaintext)
                    .map_err(|_| CryptoError::EncryptionFailed)?
            }
            KeyType::ChaCha20Poly1305 => {
                let key = ChaChaKey::from_slice(key_bytes);
                let cipher = ChaCha20Poly1305::new(key);
                let nonce = ChaChaNonce::from_slice(&nonce_bytes);
                cipher
                    .encrypt(nonce, plaintext)
                    .map_err(|_| CryptoError::EncryptionFailed)?
            }
            _ => return Err(CryptoError::KeyTypeMismatch),
        };

        Ok(EncryptedData {
            ciphertext,
            nonce: nonce_bytes.to_vec(),
            tag: None, // AEAD tag is appended to the ciphertext by these implementations.
            key_id: String::new(), // To be filled by caller
        })
    }

    pub fn decrypt(
        key_type: KeyType,
        key: &Secret<Vec<u8>>,
        encrypted: &EncryptedData,
    ) -> Result<Vec<u8>, CryptoError> {
        let key_bytes = key.expose_secret();
        if key_bytes.len() != 32 {
            return Err(CryptoError::InvalidKey);
        }
        if encrypted.nonce.len() != 12 {
            return Err(CryptoError::InvalidNonce);
        }

        match key_type {
            KeyType::Aes256Gcm => {
                let key = AesKey::<Aes256Gcm>::from_slice(key_bytes);
                let cipher = Aes256Gcm::new(key);
                let nonce = AesNonce::from_slice(&encrypted.nonce);
                cipher
                    .decrypt(nonce, &*encrypted.ciphertext)
                    .map_err(|_| CryptoError::DecryptionFailed)
            }
            KeyType::ChaCha20Poly1305 => {
                let key = ChaChaKey::from_slice(key_bytes);
                let cipher = ChaCha20Poly1305::new(key);
                let nonce = ChaChaNonce::from_slice(&encrypted.nonce);
                cipher
                    .decrypt(nonce, &*encrypted.ciphertext)
                    .map_err(|_| CryptoError::DecryptionFailed)
            }
            _ => Err(CryptoError::KeyTypeMismatch),
        }
    }

    pub fn sign(
        key_type: KeyType,
        key: &Secret<Vec<u8>>,
        data: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let key_bytes = key.expose_secret();
        match key_type {
            KeyType::Ed25519 => {
                let seed: [u8; 32] = key_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKey)?;
                let signing_key = SigningKey::from_bytes(&seed);
                Ok(signing_key.sign(data).to_bytes().to_vec())
            }
            KeyType::Rsa2048 | KeyType::Rsa4096 => {
                let private_key = RsaPrivateKey::from_pkcs8_der(key_bytes)
                    .map_err(|_| CryptoError::InvalidKey)?;
                let signing_key = RsaSigningKey::<Sha256>::new(private_key);
                let mut rng = rand::rngs::OsRng;
                let signature = signing_key.sign_with_rng(&mut rng, data);
                Ok(signature.to_vec())
            }
            KeyType::Secp256k1 => {
                let signing_key = K256SigningKey::from_slice(key_bytes)
                    .map_err(|_| CryptoError::InvalidKey)?;
                let signature: K256Signature = K256Signer::sign(&signing_key, data);
                Ok(signature.to_der().as_bytes().to_vec())
            }
            _ => Err(CryptoError::KeyTypeMismatch),
        }
    }

    pub fn verify(
        key_type: KeyType,
        key: &Secret<Vec<u8>>,
        data: &[u8],
        signature: &[u8],
    ) -> Result<bool, CryptoError> {
        let key_bytes = key.expose_secret();
        match key_type {
            KeyType::Ed25519 => {
                let seed: [u8; 32] = key_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKey)?;
                let signing_key = SigningKey::from_bytes(&seed);
                let verifying_key: VerifyingKey = signing_key.verifying_key();
                let sig_bytes: [u8; 64] =
                    signature.try_into().map_err(|_| CryptoError::InvalidKey)?;
                let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
                Ok(verifying_key.verify(data, &sig).is_ok())
            }
            KeyType::Rsa2048 | KeyType::Rsa4096 => {
                let private_key = RsaPrivateKey::from_pkcs8_der(key_bytes)
                    .map_err(|_| CryptoError::InvalidKey)?;
                let public_key = private_key.to_public_key();
                let verifying_key = RsaVerifyingKey::<Sha256>::new(public_key);
                let sig = rsa::pkcs1v15::Signature::try_from(signature)
                    .map_err(|_| CryptoError::InvalidKey)?;
                Ok(RsaVerifierTrait::verify(&verifying_key, data, &sig).is_ok())
            }
            KeyType::Secp256k1 => {
                let signing_key = K256SigningKey::from_slice(key_bytes)
                    .map_err(|_| CryptoError::InvalidKey)?;
                let verifying_key = K256VerifyingKey::from(&signing_key);
                let sig =
                    K256Signature::from_der(signature).map_err(|_| CryptoError::InvalidKey)?;
                Ok(K256Verifier::verify(&verifying_key, data, &sig).is_ok())
            }
            _ => Err(CryptoError::KeyTypeMismatch),
        }
    }
}
