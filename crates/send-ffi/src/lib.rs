// SPDX-License-Identifier: MIT OR Apache-2.0
//! UniFFI bindings for Sorane Send mobile SDKs (iOS Swift & Android Kotlin).
//!
//! This crate intentionally excludes `tokio`, `reqwest`, and SQLite so mobile
//! apps can use native networking (`URLSession` / `OkHttp`) and native secure
//! storage (`Keychain` / `Keystore`) while sharing 100% wire-compatible
//! X-Wing + ECDH-ES + COSE + CBOR + chunked AES-GCM cryptography.

use std::str::FromStr;
use std::sync::Mutex;

use base64ct::{Base64UrlUnpadded, Encoding};
use ciborium::Value;
use send_crypto::cbor::encode_cbor;
use send_crypto::chunked::{ChunkCryptoError, ChunkDecryptor, ChunkEncryptor};
use send_crypto::cose::{
    COSE_SIGN1_TAG, CoseError, EncryptionPrivateKey, Es256SigningKeyPair,
    key_hash_from_did as crypto_key_hash_from_did,
    open_delivery_envelope as crypto_open_delivery_envelope,
    seal_delivery_envelope as crypto_seal_delivery_envelope,
    sign_cose_sign1 as crypto_sign_cose_sign1, sign_manifest,
    verify_contact_card as crypto_verify_contact_card,
    verify_cose_sign1 as crypto_verify_cose_sign1,
    verify_key_succession as crypto_verify_key_succession,
    verify_matrix_binding as crypto_verify_matrix_binding,
    verify_signed_manifest as crypto_verify_signed_manifest,
    verify_well_known_descriptor as crypto_verify_well_known_descriptor,
};
use send_crypto::receipt::{
    issue_receipt_credential, verify_receipt_credential as crypto_verify_receipt_credential,
};
use send_types::{
    BlobRef, DeliveryPayload, DeliveryReceiptCredential, DidJwk, EndpointManifest,
    KeySuccessionCert, ManifestEncryptionKey, MatrixEndpointBinding, PublicJwk, RelayEndpoint,
    SignedContactCard, WellKnownSendDescriptor,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

uniffi::setup_scaffolding!();

#[derive(Debug, Error, uniffi::Error)]
pub enum SendFfiError {
    #[error("crypto error: {msg}")]
    Crypto { msg: String },
    #[error("chunk crypto error: {msg}")]
    ChunkCrypto { msg: String },
    #[error("type error: {msg}")]
    Type { msg: String },
    #[error("json error: {msg}")]
    Json { msg: String },
    #[error("invalid state or input: {msg}")]
    InvalidInput { msg: String },
}

impl From<CoseError> for SendFfiError {
    fn from(e: CoseError) -> Self {
        Self::Crypto { msg: e.to_string() }
    }
}

impl From<ChunkCryptoError> for SendFfiError {
    fn from(e: ChunkCryptoError) -> Self {
        Self::ChunkCrypto { msg: e.to_string() }
    }
}

impl From<send_types::TypeError> for SendFfiError {
    fn from(e: send_types::TypeError) -> Self {
        Self::Type { msg: e.to_string() }
    }
}

impl From<serde_json::Error> for SendFfiError {
    fn from(e: serde_json::Error) -> Self {
        Self::Json { msg: e.to_string() }
    }
}

#[derive(Serialize, Deserialize)]
struct IdentityBundleJson {
    signing: Es256SigningKeyPair,
    encryption: EncryptionPrivateKey,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiIdentity {
    pub did: String,
    pub key_hash: String,
    pub signing_public_jwk_json: String,
    pub encryption_public_jwk_json: String,
    pub bundle_json: String,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiSealedEnvelope {
    pub envelope_id: String,
    pub cose_bytes: Vec<u8>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiOpenedEnvelope {
    pub envelope_id: String,
    pub sender_did: String,
    pub recipient_did: String,
    pub doc_id: String,
    pub content_type: String,
    pub payload_json: String,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiVerifiedCoseSign1 {
    pub payload: Vec<u8>,
    pub kid: Option<String>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct FfiCoseSign1Tbs {
    pub protected_bytes: Vec<u8>,
    pub sig_structure: Vec<u8>,
}

fn identity_to_ffi(bundle: &IdentityBundleJson) -> Result<FfiIdentity, SendFfiError> {
    let key_hash = crypto_key_hash_from_did(&bundle.signing.did)?;
    let signing_public_jwk_json = serde_json::to_string(&bundle.signing.public_jwk)?;
    let encryption_public_jwk_json = serde_json::to_string(bundle.encryption.public_jwk())?;
    let bundle_json = serde_json::to_string(bundle)?;
    Ok(FfiIdentity {
        did: bundle.signing.did.to_string(),
        key_hash: key_hash.to_string(),
        signing_public_jwk_json,
        encryption_public_jwk_json,
        bundle_json,
    })
}

#[uniffi::export]
pub fn generate_identity() -> Result<FfiIdentity, SendFfiError> {
    let signing = Es256SigningKeyPair::generate()?;
    let encryption = EncryptionPrivateKey::generate_xwing("#enc-1");
    let bundle = IdentityBundleJson {
        signing,
        encryption,
    };
    identity_to_ffi(&bundle)
}

#[uniffi::export]
pub fn identity_from_json(bundle_json: String) -> Result<FfiIdentity, SendFfiError> {
    let bundle: IdentityBundleJson = serde_json::from_str(&bundle_json)?;
    identity_to_ffi(&bundle)
}

#[uniffi::export]
pub fn key_hash_from_did(did: String) -> Result<String, SendFfiError> {
    let parsed = DidJwk::from_str(&did)?;
    Ok(crypto_key_hash_from_did(&parsed)?.to_string())
}

#[uniffi::export]
pub fn sign_challenge(
    bundle_json: String,
    nonce: String,
    bucket: String,
) -> Result<String, SendFfiError> {
    let bundle: IdentityBundleJson = serde_json::from_str(&bundle_json)?;
    let payload = format!("{nonce}:{bucket}");
    let kid = format!("{}#root", bundle.signing.did);
    let sig = crypto_sign_cose_sign1(payload.as_bytes(), &bundle.signing, &kid, &[], vec![])?;
    Ok(Base64UrlUnpadded::encode_string(&sig))
}

#[uniffi::export]
pub fn sign_cose_sign1(
    bundle_json: String,
    payload: Vec<u8>,
    kid: String,
    external_aad: Vec<u8>,
) -> Result<Vec<u8>, SendFfiError> {
    let bundle: IdentityBundleJson = serde_json::from_str(&bundle_json)?;
    Ok(crypto_sign_cose_sign1(
        &payload,
        &bundle.signing,
        &kid,
        &external_aad,
        vec![],
    )?)
}

#[uniffi::export]
pub fn verify_cose_sign1(
    cose_bytes: Vec<u8>,
    public_jwk_json: String,
    external_aad: Vec<u8>,
) -> Result<FfiVerifiedCoseSign1, SendFfiError> {
    let jwk: PublicJwk = serde_json::from_str(&public_jwk_json)?;
    let verified = crypto_verify_cose_sign1(&cose_bytes, &jwk, &external_aad)?;
    Ok(FfiVerifiedCoseSign1 {
        payload: verified.payload,
        kid: verified.kid,
    })
}

/// Builds the COSE protected header and `Sig_structure` so hardware keys
/// (iOS Secure Enclave / Android Keystore) can sign externally.
#[uniffi::export]
pub fn prepare_cose_sign1_tbs(
    alg: i64,
    kid: String,
    external_aad: Vec<u8>,
    payload: Vec<u8>,
) -> Result<FfiCoseSign1Tbs, SendFfiError> {
    let protected_bytes = encode_cbor(&Value::Map(vec![
        (Value::Integer(1.into()), Value::Integer(alg.into())),
        (Value::Integer(4.into()), Value::Text(kid)),
    ]))
    .map_err(CoseError::from)?;
    let sig_structure = encode_cbor(&Value::Array(vec![
        Value::Text("Signature1".into()),
        Value::Bytes(protected_bytes.clone()),
        Value::Bytes(external_aad),
        Value::Bytes(payload),
    ]))
    .map_err(CoseError::from)?;
    Ok(FfiCoseSign1Tbs {
        protected_bytes,
        sig_structure,
    })
}

/// Assembles a `COSE_Sign1` (Tag 18) from `prepare_cose_sign1_tbs` output and a raw signature.
#[uniffi::export]
pub fn assemble_cose_sign1(
    protected_bytes: Vec<u8>,
    payload: Vec<u8>,
    raw_signature: Vec<u8>,
) -> Result<Vec<u8>, SendFfiError> {
    let tagged = Value::Tag(
        COSE_SIGN1_TAG,
        Box::new(Value::Array(vec![
            Value::Bytes(protected_bytes),
            Value::Map(vec![]),
            Value::Bytes(payload),
            Value::Bytes(raw_signature),
        ])),
    );
    Ok(encode_cbor(&tagged).map_err(CoseError::from)?)
}

#[uniffi::export]
pub fn build_and_sign_manifest(
    bundle_json: String,
    seq: u64,
    now_sec: u64,
    ttl_sec: u64,
    relays_json: String,
) -> Result<String, SendFfiError> {
    let bundle: IdentityBundleJson = serde_json::from_str(&bundle_json)?;
    let relays: Vec<RelayEndpoint> = serde_json::from_str(&relays_json)?;
    let manifest = sign_manifest(
        EndpointManifest {
            schema: "sorane.delivery.manifest.v2".into(),
            subject_did: bundle.signing.did.clone(),
            seq,
            updated_at: now_sec,
            expires_at: now_sec.saturating_add(ttl_sec),
            encryption_keys: vec![ManifestEncryptionKey {
                id: bundle.encryption.id().into(),
                alg: bundle.encryption.alg_name().into(),
                status: None,
                decrypt_only_until: None,
                holder_label: None,
                role: None,
                public_key_jwk: bundle.encryption.public_jwk().clone(),
            }],
            signing_keys: vec![],
            relays,
            submission_policy: None,
            proof: None,
        },
        &bundle.signing,
    )?;
    Ok(serde_json::to_string(&manifest)?)
}

#[uniffi::export]
pub fn verify_signed_manifest(manifest_json: String, now_sec: u64) -> Result<(), SendFfiError> {
    let manifest: EndpointManifest = serde_json::from_str(&manifest_json)?;
    Ok(crypto_verify_signed_manifest(&manifest, now_sec)?)
}

#[uniffi::export]
pub fn seal_delivery_envelope(
    sender_bundle_json: String,
    recipient_manifest_json: String,
    doc_id: String,
    content_type: String,
    payload_json: String,
    doc_sha256: Option<String>,
    now_sec: u64,
) -> Result<FfiSealedEnvelope, SendFfiError> {
    let sender: IdentityBundleJson = serde_json::from_str(&sender_bundle_json)?;
    let manifest: EndpointManifest = serde_json::from_str(&recipient_manifest_json)?;
    let payload: DeliveryPayload = serde_json::from_str(&payload_json)?;
    let (envelope_id, cose_bytes) = crypto_seal_delivery_envelope(
        &sender.signing,
        &manifest,
        &doc_id,
        &content_type,
        &payload,
        doc_sha256.as_deref(),
        now_sec,
    )?;
    Ok(FfiSealedEnvelope {
        envelope_id: envelope_id.to_string(),
        cose_bytes,
    })
}

#[uniffi::export]
pub fn open_delivery_envelope(
    cose_bytes: Vec<u8>,
    recipient_bundle_json: String,
    expected_recipient_did: String,
    doc_sha256: Option<String>,
    now_sec: u64,
) -> Result<FfiOpenedEnvelope, SendFfiError> {
    let recipient: IdentityBundleJson = serde_json::from_str(&recipient_bundle_json)?;
    let expected_did = DidJwk::from_str(&expected_recipient_did)?;
    let opened = crypto_open_delivery_envelope(
        &cose_bytes,
        &[&recipient.encryption],
        &expected_did,
        doc_sha256.as_deref(),
        now_sec,
    )?;
    Ok(FfiOpenedEnvelope {
        envelope_id: opened.envelope_id.to_string(),
        sender_did: opened.sender_did.to_string(),
        recipient_did: opened.recipient_did.to_string(),
        doc_id: opened.doc_id,
        content_type: opened.content_type,
        payload_json: serde_json::to_string(&opened.payload)?,
    })
}

#[uniffi::export]
pub fn issue_delivery_receipt(
    bundle_json: String,
    envelope_id: String,
    status: String,
    issued_at_iso: String,
) -> Result<String, SendFfiError> {
    let bundle: IdentityBundleJson = serde_json::from_str(&bundle_json)?;
    let vc = issue_receipt_credential(
        "DeliveryReceiptCredential",
        serde_json::json!({
            "id": bundle.signing.did,
            "envelope_id": envelope_id,
            "status": status,
        }),
        &bundle.signing,
        &issued_at_iso,
        None,
    )?;
    Ok(serde_json::to_string(&vc)?)
}

#[uniffi::export]
pub fn verify_receipt_credential(vc_json: String) -> Result<(), SendFfiError> {
    let vc: DeliveryReceiptCredential = serde_json::from_str(&vc_json)?;
    Ok(crypto_verify_receipt_credential(&vc)?)
}

#[uniffi::export]
pub fn verify_well_known_descriptor(descriptor_json: String) -> Result<(), SendFfiError> {
    let desc: WellKnownSendDescriptor = serde_json::from_str(&descriptor_json)?;
    Ok(crypto_verify_well_known_descriptor(&desc)?)
}

#[uniffi::export]
pub fn verify_matrix_binding(binding_json: String) -> Result<(), SendFfiError> {
    let binding: MatrixEndpointBinding = serde_json::from_str(&binding_json)?;
    Ok(crypto_verify_matrix_binding(&binding)?)
}

#[uniffi::export]
pub fn verify_contact_card(card_json: String) -> Result<(), SendFfiError> {
    let card: SignedContactCard = serde_json::from_str(&card_json)?;
    Ok(crypto_verify_contact_card(&card)?)
}

#[uniffi::export]
pub fn verify_key_succession(cert_json: String) -> Result<(), SendFfiError> {
    let cert: KeySuccessionCert = serde_json::from_str(&cert_json)?;
    Ok(crypto_verify_key_succession(&cert)?)
}

#[derive(uniffi::Object)]
pub struct FfiChunkEncryptor {
    inner: Mutex<Option<ChunkEncryptor>>,
}

#[uniffi::export]
impl FfiChunkEncryptor {
    #[uniffi::constructor]
    pub fn new(doc_id: String, chunk_size: u64) -> Self {
        Self {
            inner: Mutex::new(Some(ChunkEncryptor::new(doc_id, chunk_size))),
        }
    }

    pub fn encrypt_chunk(
        &self,
        plain_chunk: Vec<u8>,
        is_last: bool,
    ) -> Result<Vec<u8>, SendFfiError> {
        let mut guard = self.inner.lock().map_err(|_| SendFfiError::InvalidInput {
            msg: "encryptor mutex poisoned".into(),
        })?;
        let enc = guard.as_mut().ok_or_else(|| SendFfiError::InvalidInput {
            msg: "encryptor already finished".into(),
        })?;
        Ok(enc.encrypt_chunk(&plain_chunk, is_last)?)
    }

    pub fn finish(&self, filename: String, mime_type: String) -> Result<String, SendFfiError> {
        let mut guard = self.inner.lock().map_err(|_| SendFfiError::InvalidInput {
            msg: "encryptor mutex poisoned".into(),
        })?;
        let enc = guard.take().ok_or_else(|| SendFfiError::InvalidInput {
            msg: "encryptor already finished".into(),
        })?;
        let blob_ref = enc.finish(filename, mime_type);
        Ok(serde_json::to_string(&blob_ref)?)
    }
}

#[derive(uniffi::Object)]
pub struct FfiChunkDecryptor {
    inner: Mutex<Option<ChunkDecryptor>>,
}

#[uniffi::export]
impl FfiChunkDecryptor {
    #[uniffi::constructor]
    pub fn from_ref(blob_ref_json: String, doc_id: String) -> Result<Self, SendFfiError> {
        let blob_ref: BlobRef = serde_json::from_str(&blob_ref_json)?;
        let dec = ChunkDecryptor::from_ref(&blob_ref, &doc_id)?;
        Ok(Self {
            inner: Mutex::new(Some(dec)),
        })
    }

    pub fn decrypt_chunk(&self, enc_chunk: Vec<u8>) -> Result<Vec<u8>, SendFfiError> {
        let mut guard = self.inner.lock().map_err(|_| SendFfiError::InvalidInput {
            msg: "decryptor mutex poisoned".into(),
        })?;
        let dec = guard.as_mut().ok_or_else(|| SendFfiError::InvalidInput {
            msg: "decryptor already finished".into(),
        })?;
        Ok(dec.decrypt_chunk(&enc_chunk)?)
    }

    pub fn finish(&self) -> Result<(), SendFfiError> {
        let mut guard = self.inner.lock().map_err(|_| SendFfiError::InvalidInput {
            msg: "decryptor mutex poisoned".into(),
        })?;
        let dec = guard.take().ok_or_else(|| SendFfiError::InvalidInput {
            msg: "decryptor already finished".into(),
        })?;
        Ok(dec.finish()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use send_crypto::cose::COSE_ALG_ES256;

    #[test]
    fn identity_manifest_and_envelope_roundtrip() {
        let alice = generate_identity().unwrap();
        let bob = generate_identity().unwrap();

        let restored = identity_from_json(alice.bundle_json.clone()).unwrap();
        assert_eq!(restored.did, alice.did);
        assert_eq!(restored.key_hash, alice.key_hash);
        assert_eq!(
            key_hash_from_did(alice.did.clone()).unwrap(),
            alice.key_hash
        );

        let now = 1_700_000_000;
        let relays_json = serde_json::to_string(&vec![RelayEndpoint {
            priority: 1,
            url: "https://relay.example.com".into(),
            provider: "test".into(),
        }])
        .unwrap();
        let bob_manifest =
            build_and_sign_manifest(bob.bundle_json.clone(), 1, now, 86_400, relays_json).unwrap();
        verify_signed_manifest(bob_manifest.clone(), now + 10).unwrap();

        let payload_json = serde_json::json!({
            "kind": "text",
            "body": { "type": "text", "text": "hello from mobile FFI" }
        })
        .to_string();

        let sealed = seal_delivery_envelope(
            alice.bundle_json.clone(),
            bob_manifest,
            "doc_ffi_1".into(),
            "text/plain; charset=utf-8".into(),
            payload_json,
            None,
            now,
        )
        .unwrap();

        let opened =
            open_delivery_envelope(sealed.cose_bytes, bob.bundle_json, bob.did, None, now + 5)
                .unwrap();

        assert_eq!(opened.envelope_id, sealed.envelope_id);
        assert_eq!(opened.sender_did, alice.did);
        assert_eq!(opened.doc_id, "doc_ffi_1");
        assert!(opened.payload_json.contains("hello from mobile FFI"));
    }

    #[test]
    fn challenge_receipt_and_tbs_assemble_roundtrip() {
        let alice = generate_identity().unwrap();
        let sig_b64 = sign_challenge(
            alice.bundle_json.clone(),
            "nonce-123".into(),
            alice.key_hash.clone(),
        )
        .unwrap();
        let sig_bytes = Base64UrlUnpadded::decode_vec(&sig_b64).unwrap();
        let verified =
            verify_cose_sign1(sig_bytes, alice.signing_public_jwk_json.clone(), vec![]).unwrap();
        assert_eq!(
            String::from_utf8(verified.payload).unwrap(),
            format!("nonce-123:{}", alice.key_hash)
        );

        let vc_json = issue_delivery_receipt(
            alice.bundle_json.clone(),
            "0".repeat(64),
            "received".into(),
            "2026-01-01T00:00:00Z".into(),
        )
        .unwrap();
        verify_receipt_credential(vc_json).unwrap();

        // Hardware-key TBS + assemble roundtrip
        let bundle: IdentityBundleJson = serde_json::from_str(&alice.bundle_json).unwrap();
        let payload = b"secure-enclave-payload".to_vec();
        let tbs = prepare_cose_sign1_tbs(
            COSE_ALG_ES256,
            format!("{}#root", alice.did),
            b"aad".to_vec(),
            payload.clone(),
        )
        .unwrap();
        let raw_sig = bundle.signing.sign(&tbs.sig_structure).unwrap();
        let cose_bytes =
            assemble_cose_sign1(tbs.protected_bytes, payload.clone(), raw_sig).unwrap();
        let verified_hw =
            verify_cose_sign1(cose_bytes, alice.signing_public_jwk_json, b"aad".to_vec()).unwrap();
        assert_eq!(verified_hw.payload, payload);
    }

    #[test]
    fn chunked_encrypt_and_decrypt_roundtrip() {
        let enc = FfiChunkEncryptor::new("doc_blob_1".into(), 16);
        let c0 = enc.encrypt_chunk(b"hello ".to_vec(), false).unwrap();
        let c1 = enc.encrypt_chunk(b"world!".to_vec(), true).unwrap();
        let blob_ref_json = enc
            .finish("greeting.txt".into(), "text/plain".into())
            .unwrap();

        let dec = FfiChunkDecryptor::from_ref(blob_ref_json, "doc_blob_1".into()).unwrap();
        let p0 = dec.decrypt_chunk(c0).unwrap();
        let p1 = dec.decrypt_chunk(c1).unwrap();
        dec.finish().unwrap();

        let mut plain = Vec::new();
        plain.extend_from_slice(&p0);
        plain.extend_from_slice(&p1);
        assert_eq!(plain, b"hello world!");
    }
}
