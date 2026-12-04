// SPDX-License-Identifier: MIT OR Apache-2.0
//! Passphrase-encrypted local vault storage (PBKDF2-HMAC-SHA256 + AES-256-GCM)
//! for protecting serialized `IdentityBundle` and `TofuVault` files at rest.

use crate::cose::CoseError;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64ct::{Base64UrlUnpadded, Encoding};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

pub const VAULT_SCHEMA_V1: &str = "sorane.send.vault.v1";
/// OWASP 2023+ recommendation for PBKDF2-HMAC-SHA256.
pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 600_000;
const MIN_PBKDF2_ITERATIONS: u32 = 100_000;
pub const MAX_PBKDF2_ITERATIONS: u32 = 2_000_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedVaultEnvelope {
    pub schema: String,
    pub kdf: String,
    pub iterations: u32,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

fn pbkdf2_hmac_sha256(passphrase: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    // Single 32-byte block (block index = 1) suffices for SHA-256 -> AES-256 key.
    let base_mac = <HmacSha256 as hmac::KeyInit>::new_from_slice(passphrase)
        .expect("HMAC accepts any key length");
    let mut mac = base_mac.clone();
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u: [u8; 32] = mac.finalize().into_bytes().into();
    let mut out = u;
    for _ in 1..iterations {
        let mut iter_mac = base_mac.clone();
        iter_mac.update(&u);
        u = iter_mac.finalize().into_bytes().into();
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
    }
    u.zeroize();
    out
}

fn vault_aad(schema: &str, kdf: &str, iterations: u32, salt: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(schema.len() + kdf.len() + salt.len() + 16);
    aad.extend_from_slice(schema.as_bytes());
    aad.push(b'|');
    aad.extend_from_slice(kdf.as_bytes());
    aad.push(b'|');
    aad.extend_from_slice(&iterations.to_be_bytes());
    aad.push(b'|');
    aad.extend_from_slice(salt);
    aad
}

/// Encrypts arbitrary plaintext bytes into a self-describing JSON `EncryptedVaultEnvelope`.
pub fn encrypt_vault_bytes(
    plaintext: &[u8],
    passphrase: &str,
) -> Result<EncryptedVaultEnvelope, CoseError> {
    encrypt_vault_bytes_with_iterations(plaintext, passphrase, DEFAULT_PBKDF2_ITERATIONS)
}

/// Encrypts plaintext bytes with an explicit PBKDF2 iteration count (`100_000..=2_000_000`).
pub fn encrypt_vault_bytes_with_iterations(
    plaintext: &[u8],
    passphrase: &str,
    iterations: u32,
) -> Result<EncryptedVaultEnvelope, CoseError> {
    if passphrase.is_empty() {
        return Err(CoseError::Malformed(
            "vault passphrase must not be empty".into(),
        ));
    }
    if !(MIN_PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&iterations) {
        return Err(CoseError::Malformed(format!(
            "PBKDF2 iterations must be within {MIN_PBKDF2_ITERATIONS}..={MAX_PBKDF2_ITERATIONS}"
        )));
    }
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).expect("OS randomness unavailable");
    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut nonce_bytes).expect("OS randomness unavailable");

    let mut key = pbkdf2_hmac_sha256(passphrase.as_bytes(), &salt, iterations);
    let aad = vault_aad(VAULT_SCHEMA_V1, "PBKDF2-HMAC-SHA256", iterations, &salt);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| CoseError::CryptoFailed)?;
    let nonce = Nonce::from(nonce_bytes);
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CoseError::CryptoFailed);
    key.zeroize();
    let ciphertext = ct?;

    Ok(EncryptedVaultEnvelope {
        schema: VAULT_SCHEMA_V1.into(),
        kdf: "PBKDF2-HMAC-SHA256".into(),
        iterations,
        salt: Base64UrlUnpadded::encode_string(&salt),
        nonce: Base64UrlUnpadded::encode_string(&nonce_bytes),
        ciphertext: Base64UrlUnpadded::encode_string(&ciphertext),
    })
}

/// Decrypts an `EncryptedVaultEnvelope` using the supplied passphrase.
pub fn decrypt_vault_bytes(
    env: &EncryptedVaultEnvelope,
    passphrase: &str,
) -> Result<Vec<u8>, CoseError> {
    if env.schema != VAULT_SCHEMA_V1 {
        return Err(CoseError::Malformed(format!(
            "unsupported vault schema: {}",
            env.schema
        )));
    }
    if env.kdf != "PBKDF2-HMAC-SHA256" {
        return Err(CoseError::UnsupportedAlg(format!(
            "unsupported vault kdf: {}",
            env.kdf
        )));
    }
    if !(MIN_PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&env.iterations) {
        return Err(CoseError::Malformed(format!(
            "vault PBKDF2 iterations out of allowed range ({MIN_PBKDF2_ITERATIONS}..={MAX_PBKDF2_ITERATIONS})"
        )));
    }
    let salt = Base64UrlUnpadded::decode_vec(&env.salt)
        .map_err(|_| CoseError::Malformed("invalid vault salt".into()))?;
    if salt.len() < 16 {
        return Err(CoseError::Malformed("vault salt too short".into()));
    }
    let nonce_vec = Base64UrlUnpadded::decode_vec(&env.nonce)
        .map_err(|_| CoseError::Malformed("invalid vault nonce".into()))?;
    let nonce_arr: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| CoseError::Malformed("invalid vault nonce length".into()))?;
    let ciphertext = Base64UrlUnpadded::decode_vec(&env.ciphertext)
        .map_err(|_| CoseError::Malformed("invalid vault ciphertext".into()))?;

    let mut key = pbkdf2_hmac_sha256(passphrase.as_bytes(), &salt, env.iterations);
    let aad = vault_aad(&env.schema, &env.kdf, env.iterations, &salt);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| CoseError::CryptoFailed)?;
    let nonce = Nonce::from(nonce_arr);
    let pt = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CoseError::CryptoFailed);
    key.zeroize();
    pt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_encrypt_decrypt_roundtrip_and_tamper_detection() {
        let secret = br#"{"did":"did:jwk:demo","key":"super-secret"}"#;
        let env =
            encrypt_vault_bytes_with_iterations(secret, "correct-horse-battery", 100_000).unwrap();
        let plain = decrypt_vault_bytes(&env, "correct-horse-battery").unwrap();
        assert_eq!(plain, secret);

        // Wrong passphrase must fail
        assert!(decrypt_vault_bytes(&env, "wrong-passphrase").is_err());

        // Parameter tamper (iterations) must fail AAD check
        let mut tampered = env.clone();
        tampered.iterations += 1;
        assert!(decrypt_vault_bytes(&tampered, "correct-horse-battery").is_err());

        // Excessive iterations rejected immediately on both encrypt & decrypt (CPU DoS protection)
        assert!(
            encrypt_vault_bytes_with_iterations(
                secret,
                "correct-horse-battery",
                MAX_PBKDF2_ITERATIONS + 1
            )
            .is_err()
        );
        let mut dos_env = env;
        dos_env.iterations = MAX_PBKDF2_ITERATIONS + 1;
        assert!(decrypt_vault_bytes(&dos_env, "correct-horse-battery").is_err());
    }
}
