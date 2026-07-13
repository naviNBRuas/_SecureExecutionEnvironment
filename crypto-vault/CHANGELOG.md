# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-07-13

### Added
- Initial stable release. Secure cryptographic vault for key management.
- Real RSA-2048/4096 key generation (via the `rsa` crate, PKCS8-encoded) replacing the previous
  implementation that stored random bytes as the "key" — those were never valid RSA keys.
- Real Ed25519 signing/verification and Secp256k1 ECDSA signing/verification (via `ed25519-dalek`
  and `k256`), replacing `CryptoEngine::sign`/`verify`, which previously always returned
  `UnsupportedOperation` for every key type.
- Real ChaCha20-Poly1305 encrypt/decrypt support — previously any 32-byte key, regardless of its
  declared `KeyType`, was silently encrypted with AES-256-GCM.
- `encrypt`/`decrypt`/`sign`/`verify` now validate the stored key's `KeyType` against the requested
  operation and return `KeyTypeMismatch` instead of allowing, e.g., an Ed25519 signing key to slip
  into an AES-256-GCM encrypt call just because it happened to be 32 bytes.
- Test suite covering the crate's core behavior, including real sign/verify round-trips for
  Ed25519, RSA-2048, and Secp256k1, and the new key-type mismatch rejections.
