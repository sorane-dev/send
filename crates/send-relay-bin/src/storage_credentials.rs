// SPDX-License-Identifier: MIT OR Apache-2.0
//! At-rest encryption for tenant-owned S3 credentials.

use aes_gcm::aead::{Aead, KeyInit, Payload, consts::U12};
use aes_gcm::{Aes256Gcm, Nonce};
use base64ct::{Base64UrlUnpadded, Encoding};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

const NONCE_BYTES: usize = 12;
const AAD_DOMAIN: &str = "sorane.custom-storage.v1";

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct StorageCredentialCipher {
    key: [u8; 32],
}

#[derive(Debug, PartialEq, Eq)]
pub struct StorageCredentials {
    pub access_key_id: String,
    pub secret_access_key: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredCredentials {
    access_key_id: String,
    secret_access_key: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageCredentialError {
    InvalidKey,
    Randomness,
    InvalidCiphertext,
}

impl StorageCredentialCipher {
    pub fn from_base64url(encoded: &str) -> Result<Self, StorageCredentialError> {
        let mut decoded = Base64UrlUnpadded::decode_vec(encoded.trim())
            .map_err(|_| StorageCredentialError::InvalidKey)?;
        if decoded.len() != 32 {
            decoded.zeroize();
            return Err(StorageCredentialError::InvalidKey);
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&decoded);
        decoded.zeroize();
        Ok(Self { key })
    }

    #[cfg(test)]
    pub fn for_tests() -> Self {
        Self { key: [0x53; 32] }
    }

    pub fn encrypt(
        &self,
        owner: &str,
        storage_id: &str,
        access_key_id: &str,
        secret_access_key: &str,
    ) -> Result<String, StorageCredentialError> {
        let mut nonce = [0u8; NONCE_BYTES];
        getrandom::fill(&mut nonce).map_err(|_| StorageCredentialError::Randomness)?;
        let mut plaintext = serde_json::to_vec(&StoredCredentials {
            access_key_id: access_key_id.to_owned(),
            secret_access_key: secret_access_key.to_owned(),
        })
        .map_err(|_| StorageCredentialError::InvalidCiphertext)?;
        let cipher =
            Aes256Gcm::new_from_slice(&self.key).map_err(|_| StorageCredentialError::InvalidKey)?;
        let nonce_array = Nonce::<U12>::from(nonce);
        let encrypted = cipher.encrypt(
            &nonce_array,
            Payload {
                msg: &plaintext,
                aad: &binding(owner, storage_id),
            },
        );
        plaintext.zeroize();
        let ciphertext = encrypted.map_err(|_| StorageCredentialError::InvalidCiphertext)?;
        Ok(format!(
            "{}.{}",
            Base64UrlUnpadded::encode_string(&nonce),
            Base64UrlUnpadded::encode_string(&ciphertext)
        ))
    }

    pub fn decrypt(
        &self,
        owner: &str,
        storage_id: &str,
        encoded: &str,
    ) -> Result<StorageCredentials, StorageCredentialError> {
        let (nonce_b64, ciphertext_b64) = encoded
            .split_once('.')
            .ok_or(StorageCredentialError::InvalidCiphertext)?;
        let nonce: [u8; NONCE_BYTES] = Base64UrlUnpadded::decode_vec(nonce_b64)
            .map_err(|_| StorageCredentialError::InvalidCiphertext)?
            .try_into()
            .map_err(|_| StorageCredentialError::InvalidCiphertext)?;
        let ciphertext = Base64UrlUnpadded::decode_vec(ciphertext_b64)
            .map_err(|_| StorageCredentialError::InvalidCiphertext)?;
        let cipher =
            Aes256Gcm::new_from_slice(&self.key).map_err(|_| StorageCredentialError::InvalidKey)?;
        let nonce_array = Nonce::<U12>::from(nonce);
        let mut plaintext = cipher
            .decrypt(
                &nonce_array,
                Payload {
                    msg: &ciphertext,
                    aad: &binding(owner, storage_id),
                },
            )
            .map_err(|_| StorageCredentialError::InvalidCiphertext)?;
        let parsed = serde_json::from_slice::<StoredCredentials>(&plaintext)
            .map_err(|_| StorageCredentialError::InvalidCiphertext);
        plaintext.zeroize();
        let parsed = parsed?;
        Ok(StorageCredentials {
            access_key_id: parsed.access_key_id,
            secret_access_key: parsed.secret_access_key,
        })
    }
}

fn binding(owner: &str, storage_id: &str) -> Vec<u8> {
    serde_json::to_vec(&[AAD_DOMAIN, owner, storage_id]).expect("credential AAD is serializable")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_round_trip_without_plaintext_and_bind_owner_and_id() {
        let cipher = StorageCredentialCipher::for_tests();
        let encrypted = cipher
            .encrypt("owner-a", "bucket-a", "AKIA_TEST", "SECRET_TEST")
            .unwrap();
        assert!(!encrypted.contains("AKIA_TEST"));
        assert!(!encrypted.contains("SECRET_TEST"));
        assert_eq!(
            cipher.decrypt("owner-a", "bucket-a", &encrypted).unwrap(),
            StorageCredentials {
                access_key_id: "AKIA_TEST".into(),
                secret_access_key: "SECRET_TEST".into(),
            }
        );
        assert_eq!(
            cipher.decrypt("owner-b", "bucket-a", &encrypted),
            Err(StorageCredentialError::InvalidCiphertext)
        );
        assert_eq!(
            cipher.decrypt("owner-a", "bucket-b", &encrypted),
            Err(StorageCredentialError::InvalidCiphertext)
        );
    }

    #[test]
    fn rejects_bad_key_and_tampered_ciphertext() {
        assert!(matches!(
            StorageCredentialCipher::from_base64url("short"),
            Err(StorageCredentialError::InvalidKey)
        ));
        let cipher = StorageCredentialCipher::for_tests();
        let mut encrypted = cipher.encrypt("owner", "bucket", "AK", "SK").unwrap();
        encrypted.push('A');
        assert_eq!(
            cipher.decrypt("owner", "bucket", &encrypted),
            Err(StorageCredentialError::InvalidCiphertext)
        );
    }
}
