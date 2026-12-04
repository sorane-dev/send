// SPDX-License-Identifier: MIT OR Apache-2.0
//! Constant-memory streaming chunked AES-256-GCM encryption & decryption with AAD binding.

use crate::cbor::{CborError, encode_cbor};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64ct::{Base64UrlUnpadded, Encoding};
use ciborium::Value;
use send_types::{BlobId, BlobRef, Digest32, PlainSha256};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const MAX_BLOB_CHUNK_SIZE: u64 = 64 * 1024 * 1024;
pub const DEFAULT_BLOB_CHUNK_SIZE: usize = 5 * 1024 * 1024; // 5 MiB

#[derive(Debug, Error)]
pub enum ChunkCryptoError {
    #[error("AEAD encryption/decryption failed")]
    AeadFailed,
    #[error("CBOR error: {0}")]
    Cbor(#[from] CborError),
    #[error("unexpected extra chunk at index {0}")]
    UnexpectedExtraChunk(u64),
    #[error("truncated blob stream: expected {expected} chunks, got {actual}")]
    Truncated { expected: u64, actual: u64 },
    #[error("encrypted blob_id mismatch")]
    BlobIdMismatch,
    #[error("decrypted plain_sha256 mismatch")]
    PlainSha256Mismatch,
    #[error("invalid blob chunk layout")]
    InvalidLayout,
    #[error("invalid key or nonce length")]
    InvalidKeyMaterial,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct BlobSymmetricKey([u8; 32]);

impl BlobSymmetricKey {
    pub fn generate() -> Self {
        let mut k = [0u8; 32];
        getrandom::fill(&mut k).expect("OS randomness unavailable");
        Self(k)
    }

    pub fn from_raw(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_base64url(s: &str) -> Result<Self, ChunkCryptoError> {
        let bytes =
            Base64UrlUnpadded::decode_vec(s).map_err(|_| ChunkCryptoError::InvalidKeyMaterial)?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| ChunkCryptoError::InvalidKeyMaterial)?;
        Ok(Self(arr))
    }

    pub fn to_base64url(&self) -> String {
        Base64UrlUnpadded::encode_string(&self.0)
    }
}

pub fn derive_chunk_iv(nonce_prefix: &[u8; 8], chunk_index: u32) -> [u8; 12] {
    let mut iv = [0u8; 12];
    iv[..8].copy_from_slice(nonce_prefix);
    iv[8..].copy_from_slice(&chunk_index.to_be_bytes());
    iv
}

pub fn build_chunk_aad(
    doc_id: &str,
    chunk_index: u32,
    is_last: bool,
) -> Result<Vec<u8>, CborError> {
    encode_cbor(&Value::Array(vec![
        Value::Text("sorane.blob.chunk.v1".into()),
        Value::Text(doc_id.into()),
        Value::Integer(chunk_index.into()),
        Value::Integer((if is_last { 1 } else { 0 }).into()),
    ]))
}

pub struct ChunkEncryptor {
    cipher: Aes256Gcm,
    key: BlobSymmetricKey,
    nonce_prefix: [u8; 8],
    doc_id: String,
    chunk_size: u64,
    plain_hasher: Sha256,
    cipher_hasher: Sha256,
    total_plain_bytes: u64,
    chunk_index: u32,
}

impl ChunkEncryptor {
    pub fn new(doc_id: impl Into<String>, chunk_size: u64) -> Self {
        let key = BlobSymmetricKey::generate();
        let mut nonce_prefix = [0u8; 8];
        getrandom::fill(&mut nonce_prefix).expect("OS randomness unavailable");
        Self::with_key_and_nonce(doc_id, chunk_size, key, nonce_prefix)
    }

    pub fn with_key_and_nonce(
        doc_id: impl Into<String>,
        chunk_size: u64,
        key: BlobSymmetricKey,
        nonce_prefix: [u8; 8],
    ) -> Self {
        let cipher = Aes256Gcm::new_from_slice(&key.0).expect("32-byte AES-256 key");
        Self {
            cipher,
            key,
            nonce_prefix,
            doc_id: doc_id.into(),
            chunk_size,
            plain_hasher: Sha256::new(),
            cipher_hasher: Sha256::new(),
            total_plain_bytes: 0,
            chunk_index: 0,
        }
    }

    pub fn encrypt_chunk(
        &mut self,
        plain_chunk: &[u8],
        is_last: bool,
    ) -> Result<Vec<u8>, ChunkCryptoError> {
        self.plain_hasher.update(plain_chunk);
        self.total_plain_bytes += plain_chunk.len() as u64;
        let iv = derive_chunk_iv(&self.nonce_prefix, self.chunk_index);
        let aad = build_chunk_aad(&self.doc_id, self.chunk_index, is_last)?;
        let ciphertext = self
            .cipher
            .encrypt(
                &Nonce::from(iv),
                Payload {
                    msg: plain_chunk,
                    aad: &aad,
                },
            )
            .map_err(|_| ChunkCryptoError::AeadFailed)?;
        self.cipher_hasher.update(&ciphertext);
        self.chunk_index += 1;
        Ok(ciphertext)
    }

    pub fn finish(self, filename: String, mime_type: String) -> BlobRef {
        let blob_hash: [u8; 32] = self.cipher_hasher.finalize().into();
        let plain_hash: [u8; 32] = self.plain_hasher.finalize().into();
        BlobRef {
            blob_id: BlobId(Digest32::from_bytes(blob_hash)),
            cipher_sha256: None,
            plain_sha256: PlainSha256(Digest32::from_bytes(plain_hash)),
            blob_key: self.key.to_base64url(),
            blob_iv: Base64UrlUnpadded::encode_string(&self.nonce_prefix),
            filename,
            mime_type,
            size: self.total_plain_bytes,
            chunk_size: Some(self.chunk_size),
            chunk_count: Some(self.chunk_index as u64),
            hosting_mode: None,
            blob_url: None,
        }
    }
}

/// Decrypts a bounded single-shot presigned blob, using the legacy 12-byte IV layout.
pub fn decrypt_single_blob(enc: &[u8], reference: &BlobRef) -> Result<Vec<u8>, ChunkCryptoError> {
    if reference.chunk_size.is_some()
        || reference.chunk_count.is_some()
        || reference.cipher_sha256.is_some()
        || reference.size > MAX_BLOB_CHUNK_SIZE
        || reference.size + 16 != enc.len() as u64
    {
        return Err(ChunkCryptoError::InvalidLayout);
    }
    if <[u8; 32]>::from(Sha256::digest(enc)) != *reference.blob_id.0.as_bytes() {
        return Err(ChunkCryptoError::BlobIdMismatch);
    }
    let key = BlobSymmetricKey::from_base64url(&reference.blob_key)?;
    let iv: [u8; 12] = Base64UrlUnpadded::decode_vec(&reference.blob_iv)
        .ok()
        .and_then(|iv| iv.try_into().ok())
        .ok_or(ChunkCryptoError::InvalidKeyMaterial)?;
    let cipher = Aes256Gcm::new_from_slice(&key.0).expect("32-byte AES-256 key");
    let plain = cipher
        .decrypt(&Nonce::from(iv), enc)
        .map_err(|_| ChunkCryptoError::AeadFailed)?;
    if <[u8; 32]>::from(Sha256::digest(&plain)) != *reference.plain_sha256.0.as_bytes() {
        return Err(ChunkCryptoError::PlainSha256Mismatch);
    }
    Ok(plain)
}

pub struct ChunkDecryptor {
    cipher: Aes256Gcm,
    nonce_prefix: [u8; 8],
    doc_id: String,
    expected_cipher_sha256: Digest32,
    chunk_size: u64,
    last_chunk_size: u64,
    expected_plain_sha256: PlainSha256,
    expected_chunks: u64,
    plain_hasher: Sha256,
    cipher_hasher: Sha256,
    chunk_index: u32,
}

impl ChunkDecryptor {
    pub fn from_ref(
        blob_ref: &BlobRef,
        doc_id: impl Into<String>,
    ) -> Result<Self, ChunkCryptoError> {
        let key = BlobSymmetricKey::from_base64url(&blob_ref.blob_key)?;
        let prefix_vec = Base64UrlUnpadded::decode_vec(&blob_ref.blob_iv)
            .map_err(|_| ChunkCryptoError::InvalidKeyMaterial)?;
        let nonce_prefix: [u8; 8] = prefix_vec
            .try_into()
            .map_err(|_| ChunkCryptoError::InvalidKeyMaterial)?;
        let chunk_size = blob_ref.chunk_size.ok_or(ChunkCryptoError::InvalidLayout)?;
        if !(1..=MAX_BLOB_CHUNK_SIZE).contains(&chunk_size) {
            return Err(ChunkCryptoError::InvalidLayout);
        }
        let expected_chunks = blob_ref.size.div_ceil(chunk_size).max(1);
        if blob_ref.chunk_count != Some(expected_chunks) || expected_chunks > u32::MAX as u64 {
            return Err(ChunkCryptoError::InvalidLayout);
        }
        let last_chunk_size = blob_ref.size - (expected_chunks - 1) * chunk_size;
        let cipher = Aes256Gcm::new_from_slice(&key.0).expect("32-byte AES-256 key");
        Ok(Self {
            cipher,
            nonce_prefix,
            doc_id: doc_id.into(),
            expected_cipher_sha256: blob_ref.cipher_sha256.unwrap_or(blob_ref.blob_id.0),
            chunk_size,
            last_chunk_size,
            expected_plain_sha256: blob_ref.plain_sha256,
            expected_chunks,
            plain_hasher: Sha256::new(),
            cipher_hasher: Sha256::new(),
            chunk_index: 0,
        })
    }

    pub fn decrypt_chunk(&mut self, enc_chunk: &[u8]) -> Result<Vec<u8>, ChunkCryptoError> {
        if (self.chunk_index as u64) >= self.expected_chunks {
            return Err(ChunkCryptoError::UnexpectedExtraChunk(
                self.chunk_index as u64,
            ));
        }
        let is_last = (self.chunk_index as u64) == self.expected_chunks - 1;
        let expected_size = if is_last {
            self.last_chunk_size
        } else {
            self.chunk_size
        };
        if enc_chunk.len() as u64 != expected_size + 16 {
            return Err(ChunkCryptoError::InvalidLayout);
        }
        let iv = derive_chunk_iv(&self.nonce_prefix, self.chunk_index);
        let aad = build_chunk_aad(&self.doc_id, self.chunk_index, is_last)?;
        self.cipher_hasher.update(enc_chunk);
        let plain = self
            .cipher
            .decrypt(
                &Nonce::from(iv),
                Payload {
                    msg: enc_chunk,
                    aad: &aad,
                },
            )
            .map_err(|_| ChunkCryptoError::AeadFailed)?;
        self.plain_hasher.update(&plain);
        self.chunk_index += 1;
        Ok(plain)
    }

    pub fn finish(self) -> Result<(), ChunkCryptoError> {
        if (self.chunk_index as u64) != self.expected_chunks {
            return Err(ChunkCryptoError::Truncated {
                expected: self.expected_chunks,
                actual: self.chunk_index as u64,
            });
        }
        let actual_blob: [u8; 32] = self.cipher_hasher.finalize().into();
        if &actual_blob != self.expected_cipher_sha256.as_bytes() {
            return Err(ChunkCryptoError::BlobIdMismatch);
        }
        let actual_plain: [u8; 32] = self.plain_hasher.finalize().into();
        if &actual_plain != self.expected_plain_sha256.0.as_bytes() {
            return Err(ChunkCryptoError::PlainSha256Mismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunked_roundtrip_and_tamper_detection() {
        let data: Vec<u8> = (0..100_000).map(|i| ((i * 13 + 7) & 0xff) as u8).collect();
        let chunk_size = 32 * 1024;
        let mut enc = ChunkEncryptor::new("doc-rust-001", chunk_size as u64);
        let slices: Vec<&[u8]> = data.chunks(chunk_size).collect();
        let mut enc_chunks = Vec::new();
        for (idx, sl) in slices.iter().enumerate() {
            enc_chunks.push(enc.encrypt_chunk(sl, idx == slices.len() - 1).unwrap());
        }
        let mut blob_ref = enc.finish("test.bin".into(), "application/octet-stream".into());
        blob_ref.cipher_sha256 = Some(blob_ref.blob_id.0);
        blob_ref.blob_id = BlobId(Digest32::from_bytes([9; 32]));
        assert_eq!(blob_ref.chunk_count, Some(4));

        // Happy path
        let mut dec = ChunkDecryptor::from_ref(&blob_ref, "doc-rust-001").unwrap();
        let mut out = Vec::new();
        for c in &enc_chunks {
            out.extend_from_slice(&dec.decrypt_chunk(c).unwrap());
        }
        dec.finish().unwrap();
        assert_eq!(out, data);

        let mut wrong_digest = blob_ref.clone();
        wrong_digest.cipher_sha256 = Some(Digest32::from_bytes([8; 32]));
        let mut dec_wrong = ChunkDecryptor::from_ref(&wrong_digest, "doc-rust-001").unwrap();
        for chunk in &enc_chunks {
            dec_wrong.decrypt_chunk(chunk).unwrap();
        }
        assert!(matches!(
            dec_wrong.finish(),
            Err(ChunkCryptoError::BlobIdMismatch)
        ));

        // Reordering fails
        let mut dec_reorder = ChunkDecryptor::from_ref(&blob_ref, "doc-rust-001").unwrap();
        assert!(dec_reorder.decrypt_chunk(&enc_chunks[1]).is_err());

        // Truncation fails
        let mut dec_trunc = ChunkDecryptor::from_ref(&blob_ref, "doc-rust-001").unwrap();
        for c in &enc_chunks[..3] {
            dec_trunc.decrypt_chunk(c).unwrap();
        }
        assert!(matches!(
            dec_trunc.finish(),
            Err(ChunkCryptoError::Truncated { .. })
        ));
    }
}
