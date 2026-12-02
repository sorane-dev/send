// SPDX-License-Identifier: MIT OR Apache-2.0
//! Constant-memory streaming chunked AES-256-GCM encryption & decryption with AAD binding.

use crate::cbor::{CborError, encode_cbor};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64ct::{Base64UrlUnpadded, Encoding};
use ciborium::Value;
use rand_core::{OsRng, RngCore};
use send_types::{BlobId, BlobRef, Digest32, PlainSha256};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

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
    #[error("invalid key or nonce length")]
    InvalidKeyMaterial,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct BlobSymmetricKey([u8; 32]);

impl BlobSymmetricKey {
    pub fn generate() -> Self {
        let mut k = [0u8; 32];
        OsRng.fill_bytes(&mut k);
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
        OsRng.fill_bytes(&mut nonce_prefix);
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

pub struct ChunkDecryptor {
    cipher: Aes256Gcm,
    nonce_prefix: [u8; 8],
    doc_id: String,
    expected_blob_id: BlobId,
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
        let expected_chunks = blob_ref
            .chunk_count
            .ok_or(ChunkCryptoError::InvalidKeyMaterial)?;
        let cipher = Aes256Gcm::new_from_slice(&key.0).expect("32-byte AES-256 key");
        Ok(Self {
            cipher,
            nonce_prefix,
            doc_id: doc_id.into(),
            expected_blob_id: blob_ref.blob_id,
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
        if &actual_blob != self.expected_blob_id.0.as_bytes() {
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
        let blob_ref = enc.finish("test.bin".into(), "application/octet-stream".into());
        assert_eq!(blob_ref.chunk_count, Some(4));

        // Happy path
        let mut dec = ChunkDecryptor::from_ref(&blob_ref, "doc-rust-001").unwrap();
        let mut out = Vec::new();
        for c in &enc_chunks {
            out.extend_from_slice(&dec.decrypt_chunk(c).unwrap());
        }
        dec.finish().unwrap();
        assert_eq!(out, data);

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
