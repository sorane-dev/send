// SPDX-License-Identifier: MIT OR Apache-2.0
//! Passphrase-encrypted local vault storage with KDF & AEAD cryptographic agility
//! (`PBKDF2-HMAC-SHA256` / `PBKDF2-HMAC-SHA512` / `PBKDF2-HMAC-SHA3-256` + `AeadAlg`)
//! and data-at-rest re-encryption (`rekey_vault_bytes`).

use crate::agility::{AeadAlg, AgilityPolicy, CryptoFamily};
use crate::cose::CoseError;
use base64ct::{Base64UrlUnpadded, Encoding};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Sha512};
use sha3::{Digest as Sha3Digest, Sha3_256};
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

pub const VAULT_SCHEMA_V1: &str = "sorane.send.vault.v1";
pub const VAULT_KDF_PBKDF2_SHA256: &str = "PBKDF2-HMAC-SHA256";
pub const VAULT_KDF_PBKDF2_SHA512: &str = "PBKDF2-HMAC-SHA512";
pub const VAULT_KDF_PBKDF2_SHA3_256: &str = "PBKDF2-HMAC-SHA3-256";

/// OWASP 2023+ recommendation for PBKDF2-HMAC-SHA256.
pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 600_000;
const MIN_PBKDF2_ITERATIONS: u32 = 100_000;
pub const MAX_PBKDF2_ITERATIONS: u32 = 2_000_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedVaultEnvelope {
    pub schema: String,
    pub kdf: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aead_alg: Option<String>,
    pub iterations: u32,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

#[derive(Debug, Clone, Copy)]
pub struct VaultCryptoOptions<'a> {
    pub kdf: &'a str,
    pub aead_alg: AeadAlg,
    pub iterations: u32,
    pub agility_policy: Option<&'a AgilityPolicy>,
}

impl Default for VaultCryptoOptions<'static> {
    fn default() -> Self {
        Self {
            kdf: VAULT_KDF_PBKDF2_SHA256,
            aead_alg: AeadAlg::Aes256Gcm,
            iterations: DEFAULT_PBKDF2_ITERATIONS,
            agility_policy: None,
        }
    }
}

fn vault_kdf_families_and_level(kdf: &str) -> Option<(&'static [CryptoFamily], u8)> {
    match kdf {
        VAULT_KDF_PBKDF2_SHA256 => Some((&[CryptoFamily::Sha2], 2)),
        VAULT_KDF_PBKDF2_SHA512 => Some((&[CryptoFamily::Sha2], 5)),
        VAULT_KDF_PBKDF2_SHA3_256 => Some((&[CryptoFamily::Sha3], 2)),
        _ => None,
    }
}

fn pbkdf2_hmac_sha256(passphrase: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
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

fn pbkdf2_hmac_sha512(passphrase: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let base_mac = <HmacSha512 as hmac::KeyInit>::new_from_slice(passphrase)
        .expect("HMAC accepts any key length");
    let mut mac = base_mac.clone();
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u: [u8; 64] = mac.finalize().into_bytes().into();
    let mut out64 = u;
    for _ in 1..iterations {
        let mut iter_mac = base_mac.clone();
        iter_mac.update(&u);
        u = iter_mac.finalize().into_bytes().into();
        for (o, b) in out64.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&out64[..32]);
    u.zeroize();
    out64.zeroize();
    out
}

fn hmac_sha3_256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 136;
    let hashed;
    let k = if key.len() > BLOCK_SIZE {
        hashed = Sha3_256::digest(key);
        hashed.as_slice()
    } else {
        key
    };
    let mut ipad = vec![0x36u8; BLOCK_SIZE + data.len()];
    let mut opad = [0x5cu8; BLOCK_SIZE + 32];
    for (i, &b) in k.iter().enumerate() {
        ipad[i] ^= b;
        opad[i] ^= b;
    }
    ipad[BLOCK_SIZE..].copy_from_slice(data);
    let inner = Sha3_256::digest(&ipad);
    opad[BLOCK_SIZE..].copy_from_slice(&inner);
    let out = Sha3_256::digest(opad);
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn pbkdf2_hmac_sha3_256(passphrase: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut init_msg = Vec::with_capacity(salt.len() + 4);
    init_msg.extend_from_slice(salt);
    init_msg.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha3_256(passphrase, &init_msg);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac_sha3_256(passphrase, &u);
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
    }
    u.zeroize();
    out
}

fn derive_vault_key(
    kdf: &str,
    passphrase: &[u8],
    salt: &[u8],
    iterations: u32,
) -> Result<[u8; 32], CoseError> {
    match kdf {
        VAULT_KDF_PBKDF2_SHA256 => Ok(pbkdf2_hmac_sha256(passphrase, salt, iterations)),
        VAULT_KDF_PBKDF2_SHA512 => Ok(pbkdf2_hmac_sha512(passphrase, salt, iterations)),
        VAULT_KDF_PBKDF2_SHA3_256 => Ok(pbkdf2_hmac_sha3_256(passphrase, salt, iterations)),
        other => Err(CoseError::UnsupportedAlg(format!(
            "unsupported vault kdf: {other}"
        ))),
    }
}

fn vault_aad(
    schema: &str,
    kdf: &str,
    aead_alg: Option<&str>,
    iterations: u32,
    salt: &[u8],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(schema.len() + kdf.len() + salt.len() + 32);
    aad.extend_from_slice(schema.as_bytes());
    aad.push(b'|');
    aad.extend_from_slice(kdf.as_bytes());
    if let Some(aead) = aead_alg {
        aad.push(b'|');
        aad.extend_from_slice(aead.as_bytes());
    }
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
    encrypt_vault_bytes_with_options(
        plaintext,
        passphrase,
        VaultCryptoOptions {
            iterations,
            ..VaultCryptoOptions::default()
        },
    )
}

/// Encrypts plaintext bytes with configurable KDF, AEAD, iterations, and `AgilityPolicy`.
pub fn encrypt_vault_bytes_with_options(
    plaintext: &[u8],
    passphrase: &str,
    opts: VaultCryptoOptions<'_>,
) -> Result<EncryptedVaultEnvelope, CoseError> {
    if passphrase.is_empty() {
        return Err(CoseError::Malformed(
            "vault passphrase must not be empty".into(),
        ));
    }
    if !(MIN_PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&opts.iterations) {
        return Err(CoseError::Malformed(format!(
            "PBKDF2 iterations must be within {MIN_PBKDF2_ITERATIONS}..={MAX_PBKDF2_ITERATIONS}"
        )));
    }
    let Some((kdf_fams, kdf_level)) = vault_kdf_families_and_level(opts.kdf) else {
        return Err(CoseError::UnsupportedAlg(format!(
            "unsupported vault kdf: {}",
            opts.kdf
        )));
    };
    if let Some(policy) = opts.agility_policy {
        if !policy.effective_alg_state(kdf_fams, kdf_level).can_mint() {
            return Err(CoseError::UnsupportedAlg(format!(
                "vault kdf {} is denied for minting by active agility policy",
                opts.kdf
            )));
        }
        if !policy
            .effective_algorithm_state(opts.aead_alg.alg_name())
            .can_mint()
        {
            return Err(CoseError::UnsupportedAlg(format!(
                "vault AEAD {} is denied for minting by active agility policy",
                opts.aead_alg.alg_name()
            )));
        }
    }

    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).expect("OS randomness unavailable");
    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut nonce_bytes).expect("OS randomness unavailable");

    let mut key = derive_vault_key(opts.kdf, passphrase.as_bytes(), &salt, opts.iterations)?;
    let aead_field = if opts.aead_alg == AeadAlg::Aes256Gcm {
        None
    } else {
        Some(opts.aead_alg.alg_name().to_owned())
    };
    let aad = vault_aad(
        VAULT_SCHEMA_V1,
        opts.kdf,
        aead_field.as_deref(),
        opts.iterations,
        &salt,
    );
    let ct = opts
        .aead_alg
        .encrypt(&key, &nonce_bytes, plaintext, &aad)
        .map_err(|_| CoseError::CryptoFailed);
    key.zeroize();
    let ciphertext = ct?;

    Ok(EncryptedVaultEnvelope {
        schema: VAULT_SCHEMA_V1.into(),
        kdf: opts.kdf.into(),
        aead_alg: aead_field,
        iterations: opts.iterations,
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
    decrypt_vault_bytes_with_policy(env, passphrase, None)
}

/// Decrypts an `EncryptedVaultEnvelope` while enforcing an optional `AgilityPolicy`.
pub fn decrypt_vault_bytes_with_policy(
    env: &EncryptedVaultEnvelope,
    passphrase: &str,
    agility_policy: Option<&AgilityPolicy>,
) -> Result<Vec<u8>, CoseError> {
    if env.schema != VAULT_SCHEMA_V1 {
        return Err(CoseError::Malformed(format!(
            "unsupported vault schema: {}",
            env.schema
        )));
    }
    let Some((kdf_fams, kdf_level)) = vault_kdf_families_and_level(&env.kdf) else {
        return Err(CoseError::UnsupportedAlg(format!(
            "unsupported vault kdf: {}",
            env.kdf
        )));
    };
    let aead_name = env.aead_alg.as_deref().unwrap_or("AES-256-GCM");
    let aead_alg = AeadAlg::from_name(aead_name)
        .ok_or_else(|| CoseError::UnsupportedAlg(format!("unsupported vault AEAD: {aead_name}")))?;
    if let Some(policy) = agility_policy {
        if !policy.effective_alg_state(kdf_fams, kdf_level).can_verify() {
            return Err(CoseError::UnsupportedAlg(format!(
                "vault kdf {} is denied by active agility policy",
                env.kdf
            )));
        }
        if !policy
            .effective_algorithm_state(aead_alg.alg_name())
            .can_verify()
        {
            return Err(CoseError::UnsupportedAlg(format!(
                "vault AEAD {} is denied by active agility policy",
                aead_alg.alg_name()
            )));
        }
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

    let mut key = derive_vault_key(&env.kdf, passphrase.as_bytes(), &salt, env.iterations)?;
    let aad = vault_aad(
        &env.schema,
        &env.kdf,
        env.aead_alg.as_deref(),
        env.iterations,
        &salt,
    );
    let pt = aead_alg
        .decrypt(&key, &nonce_arr, &ciphertext, &aad)
        .map_err(|_| CoseError::CryptoFailed);
    key.zeroize();
    pt
}

/// Re-encrypts an existing vault at rest into a new KDF / AEAD / passphrase configuration
/// (NIST CSWP 39 data-at-rest migration).
pub fn rekey_vault_bytes(
    env: &EncryptedVaultEnvelope,
    old_passphrase: &str,
    new_passphrase: &str,
    new_opts: VaultCryptoOptions<'_>,
) -> Result<EncryptedVaultEnvelope, CoseError> {
    let mut plaintext =
        decrypt_vault_bytes_with_policy(env, old_passphrase, new_opts.agility_policy)?;
    let res = encrypt_vault_bytes_with_options(&plaintext, new_passphrase, new_opts);
    plaintext.zeroize();
    res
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

    #[test]
    fn vault_crypto_agility_and_rekey_data_at_rest() {
        let secret = br#"{"did":"did:jwk:agile","seed":"010203"}"#;
        let legacy = encrypt_vault_bytes_with_iterations(secret, "old-pass", 100_000).unwrap();
        assert_eq!(legacy.kdf, VAULT_KDF_PBKDF2_SHA256);
        assert_eq!(legacy.aead_alg, None);

        // Rekey from legacy SHA-256 + AES-256-GCM to SHA3-256 + ChaCha20-Poly1305 under SHA-2 verify-only
        let mut migration_policy =
            AgilityPolicy::sha2_kill_switch_fire_drill(crate::agility::LifecycleState::VerifyOnly);
        migration_policy.aes = crate::agility::LifecycleState::VerifyOnly;
        migration_policy.chacha20 = crate::agility::LifecycleState::Preferred;

        let migrated = rekey_vault_bytes(
            &legacy,
            "old-pass",
            "new-pass",
            VaultCryptoOptions {
                kdf: VAULT_KDF_PBKDF2_SHA3_256,
                aead_alg: AeadAlg::ChaCha20Poly1305,
                iterations: 100_000,
                agility_policy: Some(&migration_policy),
            },
        )
        .unwrap();
        assert_eq!(migrated.kdf, VAULT_KDF_PBKDF2_SHA3_256);
        assert_eq!(migrated.aead_alg.as_deref(), Some("ChaCha20-Poly1305"));

        // After cutoff (sha2=denied, aes=denied), legacy fails while migrated vault opens cleanly
        let mut cutoff =
            AgilityPolicy::sha2_kill_switch_fire_drill(crate::agility::LifecycleState::Denied);
        cutoff.aes = crate::agility::LifecycleState::Denied;
        assert!(decrypt_vault_bytes_with_policy(&legacy, "old-pass", Some(&cutoff)).is_err());
        let plain = decrypt_vault_bytes_with_policy(&migrated, "new-pass", Some(&cutoff)).unwrap();
        assert_eq!(plain, secret);

        // CNSA 2.0 profile allows PBKDF2-HMAC-SHA512 + AES-256-GCM and denies PBKDF2-HMAC-SHA256
        let cnsa2 = AgilityPolicy::cnsa2_strict();
        assert!(
            encrypt_vault_bytes_with_options(
                secret,
                "cnsa2-pass",
                VaultCryptoOptions {
                    kdf: VAULT_KDF_PBKDF2_SHA256,
                    aead_alg: AeadAlg::Aes256Gcm,
                    iterations: 100_000,
                    agility_policy: Some(&cnsa2),
                },
            )
            .is_err()
        );
        let cnsa_vault = encrypt_vault_bytes_with_options(
            secret,
            "cnsa2-pass",
            VaultCryptoOptions {
                kdf: VAULT_KDF_PBKDF2_SHA512,
                aead_alg: AeadAlg::Aes256Gcm,
                iterations: 100_000,
                agility_policy: Some(&cnsa2),
            },
        )
        .unwrap();
        assert_eq!(
            decrypt_vault_bytes_with_policy(&cnsa_vault, "cnsa2-pass", Some(&cnsa2)).unwrap(),
            secret
        );
    }
}
