use crate::error::CryptoError;
use crate::types::KeyType;
use ed25519_dalek::SigningKey;
use k256::SecretKey as K256SecretKey;
use rand::rngs::OsRng as RandOsRng;
use ring::rand::{SecureRandom, SystemRandom};
use rsa::pkcs8::EncodePrivateKey;
use rsa::RsaPrivateKey;
use secrecy::Secret;

pub struct KeyGenerator;

impl KeyGenerator {
    pub fn generate(key_type: KeyType) -> Result<Secret<Vec<u8>>, CryptoError> {
        let rng = SystemRandom::new();
        match key_type {
            KeyType::Aes256Gcm | KeyType::ChaCha20Poly1305 => {
                let mut key_bytes = vec![0u8; 32];
                rng.fill(&mut key_bytes).map_err(|_| CryptoError::InternalError)?;
                Ok(Secret::new(key_bytes))
            }
            KeyType::Rsa2048 => Self::generate_rsa(2048),
            KeyType::Rsa4096 => Self::generate_rsa(4096),
            KeyType::Ed25519 => {
                // A random 32-byte seed is a fully valid Ed25519 signing key.
                let mut seed = [0u8; 32];
                rng.fill(&mut seed).map_err(|_| CryptoError::InternalError)?;
                let signing_key = SigningKey::from_bytes(&seed);
                Ok(Secret::new(signing_key.to_bytes().to_vec()))
            }
            KeyType::Secp256k1 => {
                // k256's random generator rejects invalid scalars and retries,
                // unlike raw random bytes which may not be < curve order.
                let secret_key = K256SecretKey::random(&mut RandOsRng);
                Ok(Secret::new(secret_key.to_bytes().to_vec()))
            }
        }
    }

    fn generate_rsa(bits: usize) -> Result<Secret<Vec<u8>>, CryptoError> {
        let mut rng = RandOsRng;
        let private_key =
            RsaPrivateKey::new(&mut rng, bits).map_err(|_| CryptoError::InternalError)?;
        let der = private_key
            .to_pkcs8_der()
            .map_err(|_| CryptoError::InternalError)?;
        Ok(Secret::new(der.as_bytes().to_vec()))
    }
}
