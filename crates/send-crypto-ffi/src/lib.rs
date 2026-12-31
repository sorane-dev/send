// SPDX-License-Identifier: MIT OR Apache-2.0
//! UniFFI bindings exposing `send-crypto` primitives (X-Wing, COSE, chunked AES-GCM, VC receipts)
//! for Kotlin/Android and Swift/iOS SDKs.

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use ciborium::Value;
use send_crypto::application_payload::{
    ApplicationPayloadError, build_application_payload_pin_from_spot_form,
    verify_application_payload_pin,
};
use send_crypto::cbor::{
    CborError, decode_deterministic_cbor, encode_cbor, encode_deterministic_cbor,
};
use send_crypto::chunked::{ChunkDecryptor, ChunkEncryptor};
use send_crypto::cose::{
    COSE_SIGN1_TAG, EncryptionPrivateKey, Es256SigningKeyPair, OpenEnvelopeOptions,
    key_hash_from_did, open_delivery_envelope, open_delivery_envelope_with_manifest,
    seal_delivery_envelope, sign_cose_sign1, sign_manifest, verify_contact_card, verify_cose_sign1,
    verify_key_succession, verify_matrix_binding, verify_signed_manifest,
    verify_well_known_descriptor,
};
use send_crypto::delegation::{
    VerifiedActor, compute_delegation_digest, issue_approval_attestation,
    issue_delegation_credential, verify_approval_attestation, verify_delegation_credential,
};
use send_crypto::mdoc::{
    DcqlClaimSpec, EphemeralP256JweKey, Oid4vpVerifierSession, StatutoryBasis, build_dcql_query,
    build_oid4vp_session_transcript, extract_x5chain_from_device_response, jwk_thumbprint_sha256,
    sign_oid4vp_request_jwt, validate_dcql_policy, verify_device_response,
    verify_device_response_strict, verify_oid4vp_request_jwt,
};
use send_crypto::receipt::{issue_receipt_credential, verify_receipt_credential};
use send_crypto::x509::verify_x5chain_and_extract_leaf_p256_jwk;
use send_types::{
    ActorRuntimeMeta, ActorType, AgentDelegationCredential, AgentDelegationSubject,
    ApprovalAttestation, BlobRef, DelegationScope, DeliveryPayload, DeliveryReceiptCredential,
    DidJwk, Digest32, EncryptionKeyRole, EncryptionKeyStatus, EndpointManifest, KeySuccessionCert,
    ManifestEncryptionKey, ManifestSigningKey, MatrixEndpointBinding, PublicJwk, RelayEndpoint,
    SignedContactCard, SubmissionPolicy, WellKnownSendDescriptor,
};
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use thiserror::Error;

uniffi::setup_scaffolding!();

mod passport;

#[derive(Debug, Error, uniffi::Error)]
pub enum CryptoFfiError {
    #[error("crypto error: {msg}")]
    Crypto { msg: String },
    #[error("invalid json or input: {msg}")]
    InvalidInput { msg: String },
    #[error("state error: {msg}")]
    InvalidState { msg: String },
}

impl From<send_crypto::cose::CoseError> for CryptoFfiError {
    fn from(e: send_crypto::cose::CoseError) -> Self {
        Self::Crypto { msg: e.to_string() }
    }
}

impl From<send_crypto::chunked::ChunkCryptoError> for CryptoFfiError {
    fn from(e: send_crypto::chunked::ChunkCryptoError) -> Self {
        Self::Crypto { msg: e.to_string() }
    }
}

impl From<send_types::TypeError> for CryptoFfiError {
    fn from(e: send_types::TypeError) -> Self {
        Self::InvalidInput { msg: e.to_string() }
    }
}

impl From<serde_json::Error> for CryptoFfiError {
    fn from(e: serde_json::Error) -> Self {
        Self::InvalidInput { msg: e.to_string() }
    }
}

impl From<CborError> for CryptoFfiError {
    fn from(e: CborError) -> Self {
        Self::Crypto { msg: e.to_string() }
    }
}

impl From<ApplicationPayloadError> for CryptoFfiError {
    fn from(e: ApplicationPayloadError) -> Self {
        match e {
            ApplicationPayloadError::Json(_)
            | ApplicationPayloadError::Invalid(_)
            | ApplicationPayloadError::FloatDisallowed => Self::InvalidInput { msg: e.to_string() },
            ApplicationPayloadError::Cbor(_) | ApplicationPayloadError::Mismatch(_) => {
                Self::Crypto { msg: e.to_string() }
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
struct IdentityBundleJson {
    signing: Es256SigningKeyPair,
    encryption: EncryptionPrivateKey,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct IdentityInfo {
    pub did: String,
    pub key_hash: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SealedEnvelope {
    pub envelope_id: String,
    pub cose_bytes: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct OpenedEnvelopeInfo {
    pub envelope_id: String,
    pub sender_did: String,
    pub recipient_did: String,
    pub doc_id: String,
    pub content_type: String,
    pub payload_json: String,
    pub verified_actor_json: Option<String>,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum VerifiedActorJson {
    Principal {
        principal_did: DidJwk,
        signing_key_id: String,
    },
    DelegatedAgent {
        principal_did: DidJwk,
        actor_did: DidJwk,
        actor_type: ActorType,
        agent_label: String,
        signing_key_id: String,
        delegation_digest: Digest32,
        effective_scopes: Vec<DelegationScope>,
        human_approved: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        runtime: Option<ActorRuntimeMeta>,
    },
}

impl From<VerifiedActor> for VerifiedActorJson {
    fn from(actor: VerifiedActor) -> Self {
        match actor {
            VerifiedActor::Principal {
                principal_did,
                signing_key_id,
            } => Self::Principal {
                principal_did,
                signing_key_id,
            },
            VerifiedActor::DelegatedAgent {
                principal_did,
                actor_did,
                actor_type,
                agent_label,
                signing_key_id,
                delegation_digest,
                effective_scopes,
                human_approved,
                runtime,
            } => Self::DelegatedAgent {
                principal_did,
                actor_did,
                actor_type,
                agent_label,
                signing_key_id,
                delegation_digest,
                effective_scopes,
                human_approved,
                runtime,
            },
        }
    }
}

#[uniffi::export]
pub fn generate_identity_json() -> Result<String, CryptoFfiError> {
    let signing = Es256SigningKeyPair::generate()?;
    let encryption = EncryptionPrivateKey::generate_xwing("#enc-1");
    let bundle = IdentityBundleJson {
        signing,
        encryption,
    };
    Ok(serde_json::to_string(&bundle)?)
}

#[uniffi::export]
pub fn inspect_identity(identity_json: &str) -> Result<IdentityInfo, CryptoFfiError> {
    let bundle: IdentityBundleJson = serde_json::from_str(identity_json)?;
    let key_hash = key_hash_from_did(&bundle.signing.did)?;
    Ok(IdentityInfo {
        did: bundle.signing.did.as_str().to_string(),
        key_hash: key_hash.to_string(),
    })
}

#[uniffi::export]
pub fn key_hash_from_did_str(did: &str) -> Result<String, CryptoFfiError> {
    let parsed: DidJwk = did.parse()?;
    let hash = key_hash_from_did(&parsed)?;
    Ok(hash.to_string())
}

fn verify_prefixed_cose_json(
    token: &str,
    prefix: &str,
    expected_did: &str,
    err_label: &str,
) -> Result<String, CryptoFfiError> {
    let invalid = || CryptoFfiError::InvalidInput {
        msg: format!("Invalid {err_label}"),
    };
    if token.len() > 64 * 1024 {
        return Err(invalid());
    }
    let encoded = token.strip_prefix(prefix).ok_or_else(invalid)?;
    let bytes = Base64UrlUnpadded::decode_vec(encoded).map_err(|_| invalid())?;
    let did: DidJwk = expected_did.parse()?;
    let signed = verify_cose_sign1(&bytes, &did.decode_public_jwk()?, &[])?;
    if signed.kid.as_deref() != Some(&format!("{expected_did}#root")) {
        return Err(invalid());
    }
    String::from_utf8(signed.payload).map_err(|_| invalid())
}

#[uniffi::export]
pub fn verify_procedure_form(token: &str, receiver_did: &str) -> Result<String, CryptoFfiError> {
    verify_prefixed_cose_json(token, "sorane-spot:", receiver_did, "signed procedure form")
}

#[uniffi::export]
pub fn verify_procedure_portal(token: &str, organizer_did: &str) -> Result<String, CryptoFfiError> {
    verify_prefixed_cose_json(
        token,
        "sorane-portal:",
        organizer_did,
        "signed procedure portal",
    )
}

#[uniffi::export]
pub fn verify_portal_pointer(token: &str, organizer_did: &str) -> Result<String, CryptoFfiError> {
    verify_prefixed_cose_json(
        token,
        "sorane-portal-ptr:",
        organizer_did,
        "signed portal pointer",
    )
}

fn json_to_cbor_no_float(value: &serde_json::Value) -> Result<Value, CryptoFfiError> {
    match value {
        serde_json::Value::Null => Ok(Value::Null),
        serde_json::Value::Bool(b) => Ok(Value::Bool(*b)),
        serde_json::Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Ok(Value::Integer(u.into()))
            } else if let Some(i) = n.as_i64() {
                Ok(Value::Integer(i.into()))
            } else {
                Err(CryptoFfiError::InvalidInput {
                    msg: "floating-point numbers are forbidden in deterministic application CBOR"
                        .into(),
                })
            }
        }
        serde_json::Value::String(s) => Ok(Value::Text(s.clone())),
        serde_json::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(json_to_cbor_no_float(item)?);
            }
            Ok(Value::Array(out))
        }
        serde_json::Value::Object(map) => {
            let mut out = Vec::with_capacity(map.len());
            for (k, v) in map {
                out.push((Value::Text(k.clone()), json_to_cbor_no_float(v)?));
            }
            Ok(Value::Map(out))
        }
    }
}

fn cbor_to_json_strict(value: &Value) -> Result<serde_json::Value, CryptoFfiError> {
    match value {
        Value::Null => Ok(serde_json::Value::Null),
        Value::Bool(b) => Ok(serde_json::Value::Bool(*b)),
        Value::Integer(int_val) => {
            let i = i128::from(*int_val);
            if let Ok(u) = u64::try_from(i) {
                Ok(serde_json::Value::Number(serde_json::Number::from(u)))
            } else if let Ok(s) = i64::try_from(i) {
                Ok(serde_json::Value::Number(serde_json::Number::from(s)))
            } else {
                Err(CryptoFfiError::InvalidInput {
                    msg: "CBOR integer out of JSON safe integer range".into(),
                })
            }
        }
        Value::Text(s) => Ok(serde_json::Value::String(s.clone())),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(cbor_to_json_strict(item)?);
            }
            Ok(serde_json::Value::Array(out))
        }
        Value::Map(entries) => {
            let mut out = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                let Value::Text(key_str) = k else {
                    return Err(CryptoFfiError::InvalidInput {
                        msg: "deterministic CBOR JSON conversion requires text map keys".into(),
                    });
                };
                out.insert(key_str.clone(), cbor_to_json_strict(v)?);
            }
            Ok(serde_json::Value::Object(out))
        }
        Value::Float(_) => Err(CryptoFfiError::InvalidInput {
            msg: "floating-point values are forbidden in deterministic application CBOR".into(),
        }),
        Value::Bytes(_) => Err(CryptoFfiError::InvalidInput {
            msg: "raw CBOR byte strings are not supported in JSON conversion".into(),
        }),
        Value::Tag(_, _) => Err(CryptoFfiError::InvalidInput {
            msg: "CBOR tags are not supported in JSON conversion".into(),
        }),
        _ => Err(CryptoFfiError::InvalidInput {
            msg: "unsupported CBOR value variant".into(),
        }),
    }
}

#[uniffi::export]
pub fn encode_deterministic_cbor_json(json_str: &str) -> Result<Vec<u8>, CryptoFfiError> {
    let parsed: serde_json::Value = serde_json::from_str(json_str)?;
    let cbor_val = json_to_cbor_no_float(&parsed)?;
    Ok(encode_deterministic_cbor(&cbor_val)?)
}

#[uniffi::export]
pub fn decode_deterministic_cbor_json(cbor_bytes: Vec<u8>) -> Result<String, CryptoFfiError> {
    let cbor_val = decode_deterministic_cbor(&cbor_bytes)?;
    let json_val = cbor_to_json_strict(&cbor_val)?;
    Ok(serde_json::to_string(&json_val)?)
}

#[uniffi::export]
pub fn seal_procedure_response(
    recipient_manifest_json: &str,
    form_sha256: &str,
    roster_id: &str,
    entry_id: &str,
    answers_json: &str,
    now_sec: u64,
) -> Result<SealedEnvelope, CryptoFfiError> {
    let manifest: EndpointManifest = serde_json::from_str(recipient_manifest_json)?;
    let answers: serde_json::Map<String, serde_json::Value> = serde_json::from_str(answers_json)?;
    let sender = Es256SigningKeyPair::generate()?;
    let payload = serde_json::json!({
        "form_sha256": form_sha256,
        "roster_id": roster_id,
        "entry_id": entry_id,
        "submitted_at": now_sec,
        "general_values": answers,
        "restricted_envelopes": {},
    });
    let (eid, cose_bytes) = send_crypto::cose::seal_procedure_response(
        &sender, &manifest, entry_id, &payload, now_sec,
    )?;
    Ok(SealedEnvelope {
        envelope_id: eid.to_string(),
        cose_bytes,
    })
}

/// Deterministically compiles a `SpotFormV2` JSON into RFC 8610 CDDL and builds a
/// canonical `sorane.application.payload.v1` dCBOR pin JSON (stripping My Number keys).
#[uniffi::export]
pub fn build_application_payload_pin_json(
    form_json: &str,
    answers_json: &str,
    entry_id: &str,
    now_sec: u64,
) -> Result<String, CryptoFfiError> {
    let (pin, _) =
        build_application_payload_pin_from_spot_form(form_json, answers_json, entry_id, now_sec)?;
    Ok(serde_json::to_string(&pin)?)
}

/// Verifies a `SpotApplicationPayloadPin` JSON against the compiled `SpotFormV2` CDDL digest
/// and canonical RFC 8949 Section 4.2 dCBOR bytes, returning a verified JSON summary.
#[uniffi::export]
pub fn verify_application_payload_pin_json(
    form_json: &str,
    pin_json: &str,
) -> Result<String, CryptoFfiError> {
    let summary = verify_application_payload_pin(form_json, pin_json)?;
    Ok(serde_json::to_string(&summary)?)
}

/// Seals a Spot v2 procedure response with an embedded canonical `application_payload_cbor` pin
/// computed from the verified `SpotFormV2` JSON and normalized answers JSON.
#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn seal_procedure_response_with_form(
    recipient_manifest_json: &str,
    form_json: &str,
    form_sha256: &str,
    roster_id: &str,
    entry_id: &str,
    answers_json: &str,
    now_sec: u64,
) -> Result<SealedEnvelope, CryptoFfiError> {
    let manifest: EndpointManifest = serde_json::from_str(recipient_manifest_json)?;
    let answers: serde_json::Map<String, serde_json::Value> = serde_json::from_str(answers_json)?;
    let (pin, _) =
        build_application_payload_pin_from_spot_form(form_json, answers_json, entry_id, now_sec)?;
    let sender = Es256SigningKeyPair::generate()?;
    let payload = serde_json::json!({
        "form_sha256": form_sha256,
        "roster_id": roster_id,
        "entry_id": entry_id,
        "submitted_at": now_sec,
        "general_values": answers,
        "restricted_envelopes": {},
        "application_payload_cbor": pin,
    });
    let (eid, cose_bytes) = send_crypto::cose::seal_procedure_response(
        &sender, &manifest, entry_id, &payload, now_sec,
    )?;
    Ok(SealedEnvelope {
        envelope_id: eid.to_string(),
        cose_bytes,
    })
}

/// Opens a Spot v2 procedure response envelope (`application/vnd.sorane.spot-v2+json`) and returns
/// its verified JSON payload string (including any embedded `application_payload_cbor` pin).
#[uniffi::export]
pub fn open_procedure_response_json(
    cose_bytes: Vec<u8>,
    recipient_identity_json: &str,
    now_sec: u64,
) -> Result<String, CryptoFfiError> {
    let recipient: IdentityBundleJson = serde_json::from_str(recipient_identity_json)?;
    let (_, payload) = send_crypto::cose::open_procedure_response_json(
        &cose_bytes,
        &[&recipient.encryption],
        &recipient.signing.did,
        now_sec,
    )?;
    Ok(serde_json::to_string(&payload)?)
}

#[uniffi::export]
pub fn sign_challenge(
    identity_json: &str,
    nonce: &str,
    bucket: &str,
) -> Result<String, CryptoFfiError> {
    let bundle: IdentityBundleJson = serde_json::from_str(identity_json)?;
    let payload = format!("{nonce}:{bucket}");
    let sig = sign_cose_sign1(
        payload.as_bytes(),
        &bundle.signing,
        &format!("{}#root", bundle.signing.did),
        &[],
        vec![],
    )?;
    Ok(Base64UrlUnpadded::encode_string(&sig))
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct CoseSign1Tbs {
    pub protected_bytes: Vec<u8>,
    pub sig_structure: Vec<u8>,
}

/// Builds the COSE protected header and `Sig_structure` so hardware keys
/// (iOS Secure Enclave / Android Keystore) can sign externally.
#[uniffi::export]
pub fn prepare_cose_sign1_tbs(
    alg: i64,
    kid: &str,
    external_aad: Vec<u8>,
    payload: Vec<u8>,
) -> Result<CoseSign1Tbs, CryptoFfiError> {
    let protected_bytes = encode_cbor(&Value::Map(vec![
        (Value::Integer(1.into()), Value::Integer(alg.into())),
        (
            Value::Integer(4.into()),
            Value::Bytes(kid.as_bytes().to_vec()),
        ),
    ]))
    .map_err(send_crypto::cose::CoseError::from)?;
    let sig_structure = encode_cbor(&Value::Array(vec![
        Value::Text("Signature1".into()),
        Value::Bytes(protected_bytes.clone()),
        Value::Bytes(external_aad),
        Value::Bytes(payload),
    ]))
    .map_err(send_crypto::cose::CoseError::from)?;
    Ok(CoseSign1Tbs {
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
) -> Result<Vec<u8>, CryptoFfiError> {
    let tagged = Value::Tag(
        COSE_SIGN1_TAG,
        Box::new(Value::Array(vec![
            Value::Bytes(protected_bytes),
            Value::Map(vec![]),
            Value::Bytes(payload),
            Value::Bytes(raw_signature),
        ])),
    );
    Ok(encode_cbor(&tagged).map_err(send_crypto::cose::CoseError::from)?)
}

#[uniffi::export]
pub fn build_and_sign_manifest(
    identity_json: &str,
    seq: u64,
    relays_json: &str,
    now_sec: u64,
    ttl_sec: u64,
) -> Result<String, CryptoFfiError> {
    let bundle: IdentityBundleJson = serde_json::from_str(identity_json)?;
    let relays: Vec<RelayEndpoint> = serde_json::from_str(relays_json)?;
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
            successor: None,
            submission_policy: None,
            crypto_capabilities: None,
            relays,
            proof: None,
        },
        &bundle.signing,
    )?;
    Ok(serde_json::to_string(&manifest)?)
}

#[uniffi::export]
pub fn verify_manifest(manifest_json: &str, now_sec: u64) -> Result<(), CryptoFfiError> {
    let manifest: EndpointManifest = serde_json::from_str(manifest_json)?;
    verify_signed_manifest(&manifest, now_sec)?;
    Ok(())
}

fn parse_delivery_payload_json(payload_json: &str) -> Result<DeliveryPayload, CryptoFfiError> {
    if let Ok(payload) = serde_json::from_str::<DeliveryPayload>(payload_json) {
        return Ok(payload);
    }
    // Support flat JSON Schema DeliveryPayload ({ kind, filename?, text?, body_bytes?, blob_ref?, call_id?, expires_at?, act? })
    // even when send_types::DeliveryPayload expects nested `{ body: { type, ... } }`.
    let mut obj = match serde_json::from_str::<serde_json::Value>(payload_json)? {
        serde_json::Value::Object(map) => map,
        _ => {
            return Err(CryptoFfiError::InvalidInput {
                msg: "DeliveryPayload must be a JSON object".into(),
            });
        }
    };
    if !obj.contains_key("body") {
        let body = if let Some(blob_ref) = obj.remove("blob_ref") {
            serde_json::json!({ "type": "blob", "blob_ref": blob_ref })
        } else if let Some(body_bytes) = obj.remove("body_bytes") {
            serde_json::json!({ "type": "inline", "bytes_b64": body_bytes })
        } else if let Some(text) = obj.remove("text") {
            serde_json::json!({ "type": "text", "text": text })
        } else {
            return Err(CryptoFfiError::InvalidInput {
                msg: "DeliveryPayload missing body, text, body_bytes, or blob_ref".into(),
            });
        };
        // Strip optional flat-schema call_id if send_types has deny_unknown_fields without call_id
        obj.remove("call_id");
        obj.insert("body".into(), body);
    }
    Ok(serde_json::from_value(serde_json::Value::Object(obj))?)
}

#[uniffi::export]
pub fn seal_envelope(
    sender_identity_json: &str,
    recipient_manifest_json: &str,
    doc_id: &str,
    content_type: &str,
    payload_json: &str,
    doc_sha256: Option<String>,
    now_sec: u64,
) -> Result<SealedEnvelope, CryptoFfiError> {
    let sender: IdentityBundleJson = serde_json::from_str(sender_identity_json)?;
    let manifest: EndpointManifest = serde_json::from_str(recipient_manifest_json)?;
    let payload = parse_delivery_payload_json(payload_json)?;
    let (eid, cose_bytes) = seal_delivery_envelope(
        &sender.signing,
        &manifest,
        doc_id,
        content_type,
        &payload,
        doc_sha256.as_deref(),
        now_sec,
    )?;
    Ok(SealedEnvelope {
        envelope_id: eid.to_string(),
        cose_bytes,
    })
}

#[uniffi::export]
pub fn open_envelope(
    cose_bytes: Vec<u8>,
    recipient_identity_json: &str,
    doc_sha256: Option<String>,
    now_sec: u64,
) -> Result<OpenedEnvelopeInfo, CryptoFfiError> {
    let recipient: IdentityBundleJson = serde_json::from_str(recipient_identity_json)?;
    let opened = open_delivery_envelope(
        &cose_bytes,
        &[&recipient.encryption],
        &recipient.signing.did,
        doc_sha256.as_deref(),
        now_sec,
    )?;
    Ok(OpenedEnvelopeInfo {
        envelope_id: opened.envelope_id.to_string(),
        sender_did: opened.sender_did.as_str().to_string(),
        recipient_did: opened.recipient_did.as_str().to_string(),
        doc_id: opened.doc_id,
        content_type: opened.content_type,
        payload_json: serde_json::to_string(&opened.payload)?,
        verified_actor_json: None,
    })
}

/// Opens a delivery envelope with optional sender `EndpointManifest`, recipient aliases,
/// `SubmissionPolicy`, and required action so Profile E delegated agents and HITL approvals
/// are cryptographically verified. Returns `verified_actor_json` describing the verified actor.
#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn open_envelope_with_manifest(
    cose_bytes: Vec<u8>,
    recipient_identity_json: &str,
    sender_manifest_json: Option<String>,
    recipient_aliases: Vec<String>,
    recipient_submission_policy_json: Option<String>,
    required_action: Option<String>,
    doc_sha256: Option<String>,
    now_sec: u64,
) -> Result<OpenedEnvelopeInfo, CryptoFfiError> {
    let recipient: IdentityBundleJson = serde_json::from_str(recipient_identity_json)?;
    let sender_manifest: Option<EndpointManifest> = sender_manifest_json
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?;
    let submission_policy: Option<SubmissionPolicy> = recipient_submission_policy_json
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?;
    let required_scope: Option<DelegationScope> = required_action
        .map(|s| serde_json::from_value(serde_json::Value::String(s)))
        .transpose()?;
    let alias_refs: Vec<&str> = recipient_aliases.iter().map(String::as_str).collect();
    let mut opts = OpenEnvelopeOptions::new(now_sec);
    opts.sender_manifest = sender_manifest.as_ref();
    opts.recipient_aliases = &alias_refs;
    opts.recipient_submission_policy = submission_policy.as_ref();
    opts.required_action = required_scope;
    opts.doc_sha256 = doc_sha256.as_deref();
    opts.now_ms = Some(now_sec.saturating_mul(1000));

    let opened = open_delivery_envelope_with_manifest(
        &cose_bytes,
        &[&recipient.encryption],
        &recipient.signing.did,
        &opts,
    )?;
    let actor_json = serde_json::to_string(&VerifiedActorJson::from(opened.actor))?;
    Ok(OpenedEnvelopeInfo {
        envelope_id: opened.envelope.envelope_id.to_string(),
        sender_did: opened.envelope.sender_did.as_str().to_string(),
        recipient_did: opened.envelope.recipient_did.as_str().to_string(),
        doc_id: opened.envelope.doc_id,
        content_type: opened.envelope.content_type,
        payload_json: serde_json::to_string(&opened.envelope.payload)?,
        verified_actor_json: Some(actor_json),
    })
}

fn decode_pem_certificates(pem: &str) -> Result<Vec<Vec<u8>>, CryptoFfiError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut certs = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        let after_begin = &rest[start + BEGIN.len()..];
        let Some(end) = after_begin.find(END) else {
            return Err(CryptoFfiError::InvalidInput {
                msg: "unterminated PEM certificate block".into(),
            });
        };
        let b64: String = after_begin[..end]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        if b64.is_empty() {
            return Err(CryptoFfiError::InvalidInput {
                msg: "empty PEM certificate block".into(),
            });
        }
        let der = Base64::decode_vec(&b64).map_err(|_| CryptoFfiError::InvalidInput {
            msg: "invalid base64 in PEM certificate".into(),
        })?;
        certs.push(der);
        rest = &after_begin[end + END.len()..];
    }
    if certs.is_empty() {
        return Err(CryptoFfiError::InvalidInput {
            msg: "no PEM CERTIFICATE blocks found".into(),
        });
    }
    Ok(certs)
}

/// Validates an ISO 18013-5 `x5chain` DER certificate chain (leaf DS certificate first)
/// against PEM-encoded trusted IACA root certificates using `send_crypto::x509` PKIX + P-256
/// validation, and returns the verified leaf P-256 `PublicJwk` as JSON.
#[uniffi::export]
pub fn verify_x5chain_p256_jwk(
    x5chain_der: Vec<Vec<u8>>,
    trusted_iaca_pems: Vec<String>,
    now_unix_sec: u64,
) -> Result<String, CryptoFfiError> {
    if trusted_iaca_pems.is_empty() {
        return Err(CryptoFfiError::InvalidInput {
            msg: "trusted_iaca_pems must not be empty".into(),
        });
    }
    let mut trusted_roots_der = Vec::new();
    for pem in &trusted_iaca_pems {
        trusted_roots_der.extend(decode_pem_certificates(pem)?);
    }
    let leaf_jwk = verify_x5chain_and_extract_leaf_p256_jwk(
        &x5chain_der,
        &trusted_roots_der,
        Some(now_unix_sec),
    )?;
    Ok(serde_json::to_string(&leaf_jwk)?)
}

#[uniffi::export]
pub fn issue_delivery_receipt(
    identity_json: &str,
    receipt_type: &str,
    subject_json: &str,
    created_iso: &str,
) -> Result<String, CryptoFfiError> {
    let bundle: IdentityBundleJson = serde_json::from_str(identity_json)?;
    let subject: serde_json::Value = serde_json::from_str(subject_json)?;
    let vc = issue_receipt_credential(receipt_type, subject, &bundle.signing, created_iso, None)?;
    Ok(serde_json::to_string(&vc)?)
}

#[uniffi::export]
pub fn verify_delivery_receipt(vc_json: &str) -> Result<(), CryptoFfiError> {
    let vc: DeliveryReceiptCredential = serde_json::from_str(vc_json)?;
    verify_receipt_credential(&vc)?;
    Ok(())
}

#[uniffi::export]
pub fn verify_well_known_descriptor_json(desc_json: &str) -> Result<(), CryptoFfiError> {
    let desc: WellKnownSendDescriptor = serde_json::from_str(desc_json)?;
    verify_well_known_descriptor(&desc)?;
    Ok(())
}

#[uniffi::export]
pub fn verify_matrix_binding_json(binding_json: &str) -> Result<(), CryptoFfiError> {
    let binding: MatrixEndpointBinding = serde_json::from_str(binding_json)?;
    verify_matrix_binding(&binding)?;
    Ok(())
}

#[uniffi::export]
pub fn verify_contact_card_json(card_json: &str) -> Result<(), CryptoFfiError> {
    let card: SignedContactCard = serde_json::from_str(card_json)?;
    verify_contact_card(&card)?;
    Ok(())
}

#[uniffi::export]
pub fn verify_key_succession_json(cert_json: &str) -> Result<(), CryptoFfiError> {
    let cert: KeySuccessionCert = serde_json::from_str(cert_json)?;
    verify_key_succession(&cert)?;
    Ok(())
}

const MIN_FFI_CHUNK_SIZE: u64 = 1024;
const MAX_FFI_CHUNK_SIZE: u64 = 16 * 1024 * 1024;

struct ChunkEncryptorState {
    encryptor: ChunkEncryptor,
    chunk_count: u64,
    saw_last: bool,
}

#[derive(uniffi::Object)]
pub struct ChunkEncryptorSession {
    inner: Mutex<Option<ChunkEncryptorState>>,
}

#[uniffi::export]
impl ChunkEncryptorSession {
    #[uniffi::constructor]
    pub fn new(doc_id: String, chunk_size: u64) -> Result<Self, CryptoFfiError> {
        if !(MIN_FFI_CHUNK_SIZE..=MAX_FFI_CHUNK_SIZE).contains(&chunk_size) {
            return Err(CryptoFfiError::InvalidInput {
                msg: format!(
                    "chunk_size must be between {MIN_FFI_CHUNK_SIZE} and {MAX_FFI_CHUNK_SIZE}"
                ),
            });
        }
        Ok(Self {
            inner: Mutex::new(Some(ChunkEncryptorState {
                encryptor: ChunkEncryptor::new(doc_id, chunk_size),
                chunk_count: 0,
                saw_last: false,
            })),
        })
    }

    pub fn encrypt_chunk(
        &self,
        plain_chunk: Vec<u8>,
        is_last: bool,
    ) -> Result<Vec<u8>, CryptoFfiError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| CryptoFfiError::InvalidState {
                msg: "encryptor mutex poisoned".into(),
            })?;
        let state = guard.as_mut().ok_or_else(|| CryptoFfiError::InvalidState {
            msg: "encryptor already finished".into(),
        })?;
        if state.saw_last {
            return Err(CryptoFfiError::InvalidState {
                msg: "encryptor already processed final chunk".into(),
            });
        }
        if state.chunk_count >= u64::from(u32::MAX) {
            return Err(CryptoFfiError::InvalidState {
                msg: "chunk index exceeds u32::MAX".into(),
            });
        }
        let ct = state.encryptor.encrypt_chunk(&plain_chunk, is_last)?;
        state.chunk_count += 1;
        if is_last {
            state.saw_last = true;
        }
        Ok(ct)
    }

    pub fn finish(&self, filename: String, mime_type: String) -> Result<String, CryptoFfiError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| CryptoFfiError::InvalidState {
                msg: "encryptor mutex poisoned".into(),
            })?;
        let saw_last = guard
            .as_ref()
            .ok_or_else(|| CryptoFfiError::InvalidState {
                msg: "encryptor already finished".into(),
            })?
            .saw_last;
        if !saw_last {
            return Err(CryptoFfiError::InvalidState {
                msg: "cannot finish encryptor before a final chunk (is_last=true) is encrypted"
                    .into(),
            });
        }
        let state = guard.take().ok_or_else(|| CryptoFfiError::InvalidState {
            msg: "encryptor already finished".into(),
        })?;
        let blob_ref = state.encryptor.finish(filename, mime_type);
        Ok(serde_json::to_string(&blob_ref)?)
    }
}

#[derive(uniffi::Object)]
pub struct ChunkDecryptorSession {
    inner: Mutex<Option<ChunkDecryptor>>,
}

#[uniffi::export]
impl ChunkDecryptorSession {
    #[uniffi::constructor]
    pub fn from_blob_ref_json(blob_ref_json: &str, doc_id: String) -> Result<Self, CryptoFfiError> {
        let blob_ref: BlobRef = serde_json::from_str(blob_ref_json)?;
        let dec = ChunkDecryptor::from_ref(&blob_ref, doc_id)?;
        Ok(Self {
            inner: Mutex::new(Some(dec)),
        })
    }

    pub fn decrypt_chunk(&self, enc_chunk: Vec<u8>) -> Result<Vec<u8>, CryptoFfiError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| CryptoFfiError::InvalidState {
                msg: "decryptor mutex poisoned".into(),
            })?;
        let dec = guard.as_mut().ok_or_else(|| CryptoFfiError::InvalidState {
            msg: "decryptor already finished".into(),
        })?;
        Ok(dec.decrypt_chunk(&enc_chunk)?)
    }

    pub fn finish(&self) -> Result<(), CryptoFfiError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| CryptoFfiError::InvalidState {
                msg: "decryptor mutex poisoned".into(),
            })?;
        let dec = guard.take().ok_or_else(|| CryptoFfiError::InvalidState {
            msg: "decryptor already finished".into(),
        })?;
        Ok(dec.finish()?)
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct EphemeralJweKeyPair {
    pub key_json: String,
    pub public_jwk_json: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct VerifiedMdocInfo {
    pub doc_type: String,
    pub claims_json: String,
    pub issuer_cert_chain_der: Vec<Vec<u8>>,
    pub valid_from: Option<String>,
    pub valid_until: Option<String>,
}

#[uniffi::export]
pub fn generate_ephemeral_jwe_key(kid: &str) -> Result<EphemeralJweKeyPair, CryptoFfiError> {
    let kp = EphemeralP256JweKey::generate(kid)?;
    Ok(EphemeralJweKeyPair {
        public_jwk_json: serde_json::to_string(&kp.public_jwk)?,
        key_json: serde_json::to_string(&kp)?,
    })
}

#[uniffi::export]
pub fn decrypt_oid4vp_jwe(key_json: &str, jwe_compact: &str) -> Result<Vec<u8>, CryptoFfiError> {
    let kp: EphemeralP256JweKey = serde_json::from_str(key_json)?;
    Ok(kp.decrypt_jwe_compact(jwe_compact)?)
}

#[uniffi::export]
pub fn build_oid4vp_mdoc_transcript(
    client_id: &str,
    nonce: &str,
    jwk_thumbprint: Option<String>,
    origin: &str,
) -> Result<Vec<u8>, CryptoFfiError> {
    Ok(build_oid4vp_session_transcript(
        client_id,
        nonce,
        jwk_thumbprint.as_deref(),
        origin,
    )?)
}

#[uniffi::export]
pub fn verify_mdoc_device_response(
    device_response_cbor: Vec<u8>,
    session_transcript_cbor: Vec<u8>,
    issuer_public_jwk_json: &str,
) -> Result<Vec<VerifiedMdocInfo>, CryptoFfiError> {
    let issuer_jwk: PublicJwk = serde_json::from_str(issuer_public_jwk_json)?;
    let docs =
        verify_device_response(&device_response_cbor, &session_transcript_cbor, &issuer_jwk)?;
    docs.into_iter()
        .map(|d| {
            Ok(VerifiedMdocInfo {
                doc_type: d.doc_type,
                claims_json: serde_json::to_string(&d.claims)?,
                issuer_cert_chain_der: d.issuer_cert_chain_der,
                valid_from: d.valid_from,
                valid_until: d.valid_until,
            })
        })
        .collect()
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct StatutoryBasisRecord {
    pub law_name: String,
    pub provision: String,
    pub purpose: String,
    pub authorized_verifier_id: String,
}

impl From<StatutoryBasisRecord> for StatutoryBasis {
    fn from(r: StatutoryBasisRecord) -> Self {
        Self {
            law_name: r.law_name,
            provision: r.provision,
            purpose: r.purpose,
            authorized_verifier_id: r.authorized_verifier_id,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DcqlClaimRecord {
    pub namespace: String,
    pub claim_name: String,
}

impl From<DcqlClaimRecord> for DcqlClaimSpec {
    fn from(r: DcqlClaimRecord) -> Self {
        Self {
            namespace: r.namespace,
            claim_name: r.claim_name,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct VerifiedSessionResult {
    pub updated_session_json: String,
    pub documents: Vec<VerifiedMdocInfo>,
}

#[uniffi::export]
pub fn build_strict_dcql_query(
    query_id: &str,
    doc_type: &str,
    claims: Vec<DcqlClaimRecord>,
    statutory_basis: Option<StatutoryBasisRecord>,
) -> Result<String, CryptoFfiError> {
    let specs: Vec<DcqlClaimSpec> = claims.into_iter().map(Into::into).collect();
    let basis = statutory_basis.map(StatutoryBasis::from);
    Ok(build_dcql_query(
        query_id,
        doc_type,
        &specs,
        basis.as_ref(),
    )?)
}

#[uniffi::export]
pub fn validate_oid4vp_dcql_policy(
    dcql_json: &str,
    is_signed_request: bool,
    statutory_basis: Option<StatutoryBasisRecord>,
) -> Result<Vec<DcqlClaimRecord>, CryptoFfiError> {
    let basis = statutory_basis.map(StatutoryBasis::from);
    let specs = validate_dcql_policy(dcql_json, is_signed_request, basis.as_ref())?;
    Ok(specs
        .into_iter()
        .map(|s| DcqlClaimRecord {
            namespace: s.namespace,
            claim_name: s.claim_name,
        })
        .collect())
}

#[uniffi::export]
pub fn extract_x5chain_der(
    device_response_cbor: Vec<u8>,
) -> Result<Vec<Vec<Vec<u8>>>, CryptoFfiError> {
    Ok(extract_x5chain_from_device_response(&device_response_cbor)?)
}

#[uniffi::export]
pub fn verify_mdoc_device_response_strict(
    device_response_cbor: Vec<u8>,
    session_transcript_cbor: Vec<u8>,
    issuer_public_jwk_json: &str,
    now_rfc3339: Option<String>,
    allowed_claims: Option<Vec<DcqlClaimRecord>>,
) -> Result<Vec<VerifiedMdocInfo>, CryptoFfiError> {
    let issuer_jwk: PublicJwk = serde_json::from_str(issuer_public_jwk_json)?;
    let allowed_vec: Option<Vec<DcqlClaimSpec>> =
        allowed_claims.map(|v| v.into_iter().map(Into::into).collect());
    let docs = verify_device_response_strict(
        &device_response_cbor,
        &session_transcript_cbor,
        &issuer_jwk,
        now_rfc3339.as_deref(),
        allowed_vec.as_deref(),
    )?;
    docs.into_iter()
        .map(|d| {
            Ok(VerifiedMdocInfo {
                doc_type: d.doc_type,
                claims_json: serde_json::to_string(&d.claims)?,
                issuer_cert_chain_der: d.issuer_cert_chain_der,
                valid_from: d.valid_from,
                valid_until: d.valid_until,
            })
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn create_oid4vp_verifier_session_json(
    session_id: &str,
    verifier_did: &str,
    expected_holder_did: &str,
    expected_origin: &str,
    client_id: &str,
    salt_hex: &str,
    allowed_claims: Vec<DcqlClaimRecord>,
    statutory_basis: Option<StatutoryBasisRecord>,
    expires_at: u64,
) -> Result<String, CryptoFfiError> {
    let claims: Vec<DcqlClaimSpec> = allowed_claims.into_iter().map(Into::into).collect();
    let basis = statutory_basis.map(StatutoryBasis::from);
    let session = Oid4vpVerifierSession::create(
        session_id,
        verifier_did,
        expected_holder_did,
        expected_origin,
        client_id,
        salt_hex,
        claims,
        basis,
        expires_at,
    )?;
    Ok(serde_json::to_string(&session)?)
}

#[uniffi::export]
pub fn verify_oid4vp_verifier_session_response(
    session_json: &str,
    actual_sender_did: &str,
    device_response_cbor: Vec<u8>,
    issuer_public_jwk_json: &str,
    now_sec: u64,
    now_rfc3339: Option<String>,
) -> Result<VerifiedSessionResult, CryptoFfiError> {
    let mut session: Oid4vpVerifierSession = serde_json::from_str(session_json)?;
    let issuer_jwk: PublicJwk = serde_json::from_str(issuer_public_jwk_json)?;
    let docs = session.verify_and_consume(
        actual_sender_did,
        &device_response_cbor,
        &issuer_jwk,
        now_sec,
        now_rfc3339.as_deref(),
    )?;
    let mapped = docs
        .into_iter()
        .map(|d| {
            Ok(VerifiedMdocInfo {
                doc_type: d.doc_type,
                claims_json: serde_json::to_string(&d.claims)?,
                issuer_cert_chain_der: d.issuer_cert_chain_der,
                valid_from: d.valid_from,
                valid_until: d.valid_until,
            })
        })
        .collect::<Result<Vec<_>, CryptoFfiError>>()?;
    Ok(VerifiedSessionResult {
        updated_session_json: serde_json::to_string(&session)?,
        documents: mapped,
    })
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DelegationIssueResult {
    pub delegation_vc_json: String,
    pub delegation_digest: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct VerifiedDelegationFfi {
    pub delegation_digest: String,
    pub principal_did: String,
    pub actor_did: String,
    pub signing_key_id: String,
    pub agent_label: String,
    pub scopes: Vec<String>,
    pub depth: u32,
    pub constraints_json: Option<String>,
    /// Delegation expiration timestamp (Unix milliseconds, matching `now_ms`).
    pub valid_until: Option<u64>,
}

/// Builds and signs a v2 `EndpointManifest` including delegated AI agent signing keys
/// and optional `agent_delegate` encryption keys from a mobile Principal wallet.
#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn build_and_sign_manifest_with_agents(
    identity_json: &str,
    seq: u64,
    relays_json: &str,
    agent_signing_keys_json: &str,
    extra_encryption_keys_json: Option<String>,
    now_sec: u64,
    ttl_sec: u64,
) -> Result<String, CryptoFfiError> {
    let bundle: IdentityBundleJson = serde_json::from_str(identity_json)?;
    let relays: Vec<RelayEndpoint> = serde_json::from_str(relays_json)?;
    let signing_keys: Vec<ManifestSigningKey> = serde_json::from_str(agent_signing_keys_json)?;
    let mut encryption_keys = vec![ManifestEncryptionKey {
        id: bundle.encryption.id().into(),
        alg: bundle.encryption.alg_name().into(),
        status: Some(EncryptionKeyStatus::Active),
        decrypt_only_until: None,
        holder_label: None,
        role: Some(EncryptionKeyRole::Primary),
        public_key_jwk: bundle.encryption.public_jwk().clone(),
    }];
    if let Some(extra_json) = extra_encryption_keys_json {
        let extra: Vec<ManifestEncryptionKey> = serde_json::from_str(&extra_json)?;
        encryption_keys.extend(extra);
    }
    let manifest = sign_manifest(
        EndpointManifest {
            schema: "sorane.delivery.manifest.v2".into(),
            subject_did: bundle.signing.did.clone(),
            seq,
            updated_at: now_sec,
            expires_at: now_sec.saturating_add(ttl_sec),
            encryption_keys,
            signing_keys,
            relays,
            submission_policy: None,
            crypto_capabilities: None,
            successor: None,
            proof: None,
        },
        &bundle.signing,
    )?;
    Ok(serde_json::to_string(&manifest)?)
}

/// Issues a Profile E `AgentDelegationCredential` signed by the mobile Principal wallet.
#[uniffi::export]
pub fn issue_agent_delegation_json(
    principal_identity_json: &str,
    subject_json: &str,
    valid_from_ms: u64,
    valid_until_ms: u64,
) -> Result<DelegationIssueResult, CryptoFfiError> {
    let principal: IdentityBundleJson = serde_json::from_str(principal_identity_json)?;
    let subject: AgentDelegationSubject = serde_json::from_str(subject_json)?;
    let vc = issue_delegation_credential(
        &principal.signing,
        subject,
        None,
        valid_from_ms,
        valid_until_ms,
    )?;
    let digest = compute_delegation_digest(&vc)?.to_hex();
    Ok(DelegationIssueResult {
        delegation_vc_json: serde_json::to_string(&vc)?,
        delegation_digest: digest,
    })
}

/// Verifies a Profile E `AgentDelegationCredential` (including re-delegation monotonic attenuation).
#[uniffi::export]
pub fn verify_agent_delegation_json(
    delegation_vc_json: &str,
    now_ms: u64,
    expected_principal_did: Option<String>,
    expected_actor_did: Option<String>,
    expected_signing_key_id: Option<String>,
) -> Result<VerifiedDelegationFfi, CryptoFfiError> {
    let vc: AgentDelegationCredential = serde_json::from_str(delegation_vc_json)?;
    let exp_principal: Option<DidJwk> = expected_principal_did
        .as_deref()
        .map(str::parse)
        .transpose()?;
    let exp_actor: Option<DidJwk> = expected_actor_did.as_deref().map(str::parse).transpose()?;
    let verified = verify_delegation_credential(
        &vc,
        now_ms,
        exp_principal.as_ref(),
        exp_actor.as_ref(),
        expected_signing_key_id.as_deref(),
    )?;
    let scopes: Vec<String> = verified
        .scopes
        .into_iter()
        .map(|s| {
            let value = serde_json::to_value(s)?;
            value
                .as_str()
                .map(String::from)
                .ok_or_else(|| CryptoFfiError::InvalidState {
                    msg: "delegation scope did not serialize to a JSON string".into(),
                })
        })
        .collect::<Result<Vec<_>, CryptoFfiError>>()?;
    let constraints_json = verified
        .constraints
        .as_ref()
        .map(serde_json::to_string)
        .transpose()?;
    Ok(VerifiedDelegationFfi {
        delegation_digest: verified.digest.to_hex(),
        principal_did: verified.principal_did.as_str().to_string(),
        actor_did: verified.actor_did.as_str().to_string(),
        signing_key_id: verified.signing_key_id,
        agent_label: verified.agent_label,
        scopes,
        depth: verified.depth,
        constraints_json,
        valid_until: Some(verified.valid_until_ms),
    })
}

/// Issues a Principal-signed HITL `ApprovalAttestation` from an Android/iOS biometric wallet.
#[uniffi::export]
pub fn issue_approval_attestation_json(
    principal_identity_json: &str,
    recipient_did: &str,
    doc_sha256_hex: &str,
    delegation_digest_hex: &str,
    approved_at_sec: u64,
) -> Result<String, CryptoFfiError> {
    let principal: IdentityBundleJson = serde_json::from_str(principal_identity_json)?;
    let recipient: DidJwk = recipient_did.parse()?;
    let doc_sha256: Digest32 = doc_sha256_hex.parse()?;
    let delegation_digest: Digest32 = delegation_digest_hex.parse()?;
    let approval = issue_approval_attestation(
        &principal.signing,
        recipient,
        doc_sha256,
        delegation_digest,
        approved_at_sec,
    )?;
    Ok(serde_json::to_string(&approval)?)
}

/// Verifies a Principal-signed HITL `ApprovalAttestation`.
#[uniffi::export]
pub fn verify_approval_attestation_json(
    approval_json: &str,
    principal_did: &str,
    recipient_did: &str,
    doc_sha256_hex: Option<String>,
    delegation_digest_hex: &str,
) -> Result<(), CryptoFfiError> {
    let approval: ApprovalAttestation = serde_json::from_str(approval_json)?;
    let exp_principal: DidJwk = principal_did.parse()?;
    let exp_recipient: DidJwk = recipient_did.parse()?;
    let exp_doc: Option<Digest32> = doc_sha256_hex.as_deref().map(str::parse).transpose()?;
    let exp_digest: Digest32 = delegation_digest_hex.parse()?;
    verify_approval_attestation(
        &approval,
        &exp_principal,
        &exp_recipient,
        exp_doc.as_ref(),
        &exp_digest,
    )?;
    Ok(())
}

#[uniffi::export]
pub fn compute_jwk_thumbprint_sha256(public_jwk_json: &str) -> Result<String, CryptoFfiError> {
    let jwk: PublicJwk = serde_json::from_str(public_jwk_json)?;
    Ok(jwk_thumbprint_sha256(&jwk)?)
}

#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn sign_oid4vp_request_jwt_ffi(
    identity_json: &str,
    client_id: &str,
    nonce: &str,
    dcql_query_json: &str,
    ephemeral_public_jwk_json: &str,
    statutory_basis: Option<StatutoryBasisRecord>,
    iat: u64,
    exp: u64,
) -> Result<String, CryptoFfiError> {
    let bundle: IdentityBundleJson = serde_json::from_str(identity_json)?;
    let eph_jwk: PublicJwk = serde_json::from_str(ephemeral_public_jwk_json)?;
    let basis = statutory_basis.map(StatutoryBasis::from);
    Ok(sign_oid4vp_request_jwt(
        &bundle.signing,
        client_id,
        nonce,
        dcql_query_json,
        &eph_jwk,
        basis.as_ref(),
        iat,
        exp,
    )?)
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct VerifiedOid4vpRequestJwtRecord {
    pub iss: String,
    pub client_id: String,
    pub aud: Option<String>,
    pub nonce: String,
    pub iat: Option<u64>,
    pub exp: u64,
    pub dcql_query_json: String,
    pub statutory_basis: Option<StatutoryBasisRecord>,
    pub signer_jwk_json: String,
}

#[uniffi::export]
pub fn verify_oid4vp_request_jwt_ffi(
    jwt: &str,
    expected_signer_jwk_json: Option<String>,
    expected_client_id: Option<String>,
    expected_aud: Option<String>,
    expected_nonce: Option<String>,
    now_sec: Option<u64>,
) -> Result<VerifiedOid4vpRequestJwtRecord, CryptoFfiError> {
    let expected_signer: Option<PublicJwk> = match expected_signer_jwk_json {
        Some(ref s) if !s.trim().is_empty() => Some(serde_json::from_str(s)?),
        _ => None,
    };
    let verified = verify_oid4vp_request_jwt(
        jwt,
        expected_signer.as_ref(),
        expected_client_id.as_deref(),
        expected_aud.as_deref(),
        expected_nonce.as_deref(),
        now_sec,
    )?;
    Ok(VerifiedOid4vpRequestJwtRecord {
        iss: verified.iss,
        client_id: verified.client_id,
        aud: verified.aud,
        nonce: verified.nonce,
        iat: verified.iat,
        exp: verified.exp,
        dcql_query_json: verified.dcql_query_json,
        statutory_basis: verified.statutory_basis.map(|b| StatutoryBasisRecord {
            law_name: b.law_name,
            provision: b.provision,
            purpose: b.purpose,
            authorized_verifier_id: b.authorized_verifier_id,
        }),
        signer_jwk_json: serde_json::to_string(&verified.signer_jwk)?,
    })
}

#[uniffi::export]
pub fn verify_oid4vp_verifier_session_response_with_encryption(
    session_json: &str,
    actual_sender_did: &str,
    device_response_cbor: Vec<u8>,
    issuer_public_jwk_json: &str,
    now_sec: u64,
    now_rfc3339: Option<String>,
    is_jwe_encrypted: bool,
) -> Result<VerifiedSessionResult, CryptoFfiError> {
    let mut session: Oid4vpVerifierSession = serde_json::from_str(session_json)?;
    let issuer_jwk: PublicJwk = serde_json::from_str(issuer_public_jwk_json)?;
    let docs = session.verify_and_consume_with_encryption(
        actual_sender_did,
        &device_response_cbor,
        &issuer_jwk,
        now_sec,
        now_rfc3339.as_deref(),
        is_jwe_encrypted,
    )?;
    let mapped = docs
        .into_iter()
        .map(|d| {
            Ok(VerifiedMdocInfo {
                doc_type: d.doc_type,
                claims_json: serde_json::to_string(&d.claims)?,
                issuer_cert_chain_der: d.issuer_cert_chain_der,
                valid_from: d.valid_from,
                valid_until: d.valid_until,
            })
        })
        .collect::<Result<Vec<_>, CryptoFfiError>>()?;
    Ok(VerifiedSessionResult {
        updated_session_json: serde_json::to_string(&session)?,
        documents: mapped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_identity_manifest_seal_open_roundtrip() {
        let alice = generate_identity_json().unwrap();
        let bob = generate_identity_json().unwrap();
        let bob_info = inspect_identity(&bob).unwrap();
        assert!(bob_info.did.starts_with("did:jwk:"));
        assert_eq!(
            bob_info.key_hash,
            key_hash_from_did_str(&bob_info.did).unwrap()
        );

        let now = 1_760_000_000;
        let relays = r#"[{"priority":1,"url":"https://relay.example.com","provider":"sorane"}]"#;
        let alice_manifest = build_and_sign_manifest(&alice, 1, relays, now, 3600).unwrap();
        let bob_manifest = build_and_sign_manifest(&bob, 1, relays, now, 3600).unwrap();
        verify_manifest(&bob_manifest, now + 10).unwrap();

        let payload = r#"{"kind":"text","body":{"type":"text","text":"hello from kotlin ffi"}}"#;
        let sealed = seal_envelope(
            &alice,
            &bob_manifest,
            "doc_123",
            "text/plain; charset=utf-8",
            payload,
            None,
            now + 10,
        )
        .unwrap();

        let opened = open_envelope(sealed.cose_bytes.clone(), &bob, None, now + 20).unwrap();
        assert_eq!(opened.envelope_id, sealed.envelope_id);
        assert_eq!(opened.doc_id, "doc_123");
        assert!(opened.payload_json.contains("hello from kotlin ffi"));

        let opened_with_manifest = open_envelope_with_manifest(
            sealed.cose_bytes,
            &bob,
            Some(alice_manifest),
            vec![],
            None,
            None,
            None,
            now + 20,
        )
        .unwrap();
        let actor_val: serde_json::Value =
            serde_json::from_str(opened_with_manifest.verified_actor_json.as_deref().unwrap())
                .unwrap();
        assert_eq!(actor_val["kind"], "principal");

        // Verify flat JSON Schema DeliveryPayload also seals and opens cleanly through FFI.
        let flat_payload = r#"{"kind":"chat.message","text":"hello flat schema","call_id":"c-1"}"#;
        let flat_sealed = seal_envelope(
            &alice,
            &bob_manifest,
            "doc_flat",
            "text/plain; charset=utf-8",
            flat_payload,
            None,
            now + 10,
        )
        .unwrap();
        let flat_opened = open_envelope(flat_sealed.cose_bytes, &bob, None, now + 20).unwrap();
        assert!(flat_opened.payload_json.contains("hello flat schema"));
    }

    #[test]
    fn ffi_chunked_roundtrip_and_hardening() {
        assert!(ChunkEncryptorSession::new("doc_small".into(), 512).is_err());
        assert!(ChunkEncryptorSession::new("doc_huge".into(), 16 * 1024 * 1024 + 1).is_err());

        let enc = ChunkEncryptorSession::new("doc_blob_1".into(), 1024).unwrap();
        // Finishing before is_last=true must fail.
        assert!(enc.finish("test.txt".into(), "text/plain".into()).is_err());

        let ct = enc.encrypt_chunk(b"secret payload".to_vec(), true).unwrap();
        // Encrypting after is_last=true must fail.
        assert!(enc.encrypt_chunk(b"extra".to_vec(), true).is_err());

        let blob_ref_json = enc.finish("test.txt".into(), "text/plain".into()).unwrap();

        let dec =
            ChunkDecryptorSession::from_blob_ref_json(&blob_ref_json, "doc_blob_1".into()).unwrap();
        let pt = dec.decrypt_chunk(ct).unwrap();
        dec.finish().unwrap();
        assert_eq!(pt, b"secret payload");
    }

    #[test]
    fn ffi_verify_x5chain_p256_jwk_roundtrip() {
        use send_crypto::x509::issue_test_p256_x509_cert;

        let iaca_kp = Es256SigningKeyPair::generate().unwrap();
        let ds_kp = Es256SigningKeyPair::generate().unwrap();
        let iaca_der = issue_test_p256_x509_cert(
            "Test IACA",
            "Test IACA",
            &iaca_kp,
            &iaca_kp,
            true,
            "250101000000Z",
            "300101000000Z",
        )
        .unwrap();
        let ds_der = issue_test_p256_x509_cert(
            "Test DS",
            "Test IACA",
            &ds_kp,
            &iaca_kp,
            false,
            "250101000000Z",
            "300101000000Z",
        )
        .unwrap();
        let iaca_pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            Base64::encode_string(&iaca_der)
        );
        // 2026-06-01T00:00:00Z
        let now_sec = 1_780_272_000u64;
        let leaf_jwk_json =
            verify_x5chain_p256_jwk(vec![ds_der, iaca_der], vec![iaca_pem], now_sec).unwrap();
        let leaf_jwk: PublicJwk = serde_json::from_str(&leaf_jwk_json).unwrap();
        assert_eq!(leaf_jwk, ds_kp.public_jwk);
    }

    #[test]
    fn ffi_tbs_assemble_roundtrip() {
        use send_crypto::cose::{COSE_ALG_ES256, verify_cose_sign1};

        let alice_json = generate_identity_json().unwrap();
        let bundle: IdentityBundleJson = serde_json::from_str(&alice_json).unwrap();
        let payload = b"hardware-key-payload".to_vec();
        let tbs = prepare_cose_sign1_tbs(
            COSE_ALG_ES256,
            &format!("{}#root", bundle.signing.did),
            b"aad".to_vec(),
            payload.clone(),
        )
        .unwrap();
        let raw_sig = bundle.signing.sign(&tbs.sig_structure).unwrap();
        let cose_bytes =
            assemble_cose_sign1(tbs.protected_bytes, payload.clone(), raw_sig).unwrap();
        let verified = verify_cose_sign1(&cose_bytes, &bundle.signing.public_jwk, b"aad").unwrap();
        assert_eq!(verified.payload, payload);
    }

    #[test]
    fn ffi_profile_e_delegation_and_approval_roundtrip() {
        let principal_json = generate_identity_json().unwrap();
        let agent_json = generate_identity_json().unwrap();
        let recipient_json = generate_identity_json().unwrap();
        let principal_info = inspect_identity(&principal_json).unwrap();
        let agent_info = inspect_identity(&agent_json).unwrap();
        let recipient_info = inspect_identity(&recipient_json).unwrap();
        let agent_bundle: IdentityBundleJson = serde_json::from_str(&agent_json).unwrap();

        let now_sec = 1_760_000_000u64;
        let now_ms = now_sec * 1000;
        let relays = r#"[{"priority":1,"url":"https://relay.example.com","provider":"sorane"}]"#;
        let agent_signing_keys = serde_json::json!([{
            "id": "#agent-mobile-bot",
            "alg": "ES256",
            "actor_type": "ai_agent",
            "actor_did": agent_info.did,
            "agent_label": "Mobile Delegated Bot",
            "scopes": ["oid4vp:request", "oid4vp:verify", "envelope:send"],
            "expires_at": now_sec + 3600,
            "publicKeyJwk": agent_bundle.signing.public_jwk,
        }])
        .to_string();
        let manifest_json = build_and_sign_manifest_with_agents(
            &principal_json,
            2,
            relays,
            &agent_signing_keys,
            None,
            now_sec,
            3600,
        )
        .unwrap();
        verify_manifest(&manifest_json, now_sec + 10).unwrap();

        let subject_json = serde_json::json!({
            "id": agent_info.did,
            "principal_did": principal_info.did,
            "signing_key_id": "#agent-mobile-bot",
            "actor_type": "ai_agent",
            "agent_label": "Mobile Delegated Bot",
            "scopes": ["oid4vp:request", "oid4vp:verify", "envelope:send"],
            "constraints": {
                "allowed_oid4vp_claims": ["org.iso.18013.5.1:age_over_20"],
                "allow_statutory_individual_number": false,
                "require_human_countersign_for": ["envelope:send"]
            },
            "min_manifest_seq": 2
        })
        .to_string();

        let issued = issue_agent_delegation_json(
            &principal_json,
            &subject_json,
            now_ms - 1000,
            now_ms + 3_600_000,
        )
        .unwrap();
        let verified = verify_agent_delegation_json(
            &issued.delegation_vc_json,
            now_ms,
            Some(principal_info.did.clone()),
            Some(agent_info.did.clone()),
            Some("#agent-mobile-bot".into()),
        )
        .unwrap();
        assert_eq!(verified.delegation_digest, issued.delegation_digest);
        assert_eq!(verified.depth, 0);
        assert!(verified.scopes.contains(&"oid4vp:request".to_string()));
        assert_eq!(verified.valid_until, Some(now_ms + 3_600_000));
        let constraints_val: serde_json::Value =
            serde_json::from_str(verified.constraints_json.as_deref().unwrap()).unwrap();
        assert_eq!(constraints_val["allow_statutory_individual_number"], false);

        let doc_sha = "a".repeat(64);
        let approval_json = issue_approval_attestation_json(
            &principal_json,
            &recipient_info.did,
            &doc_sha,
            &issued.delegation_digest,
            now_sec,
        )
        .unwrap();
        verify_approval_attestation_json(
            &approval_json,
            &principal_info.did,
            &recipient_info.did,
            Some(doc_sha.clone()),
            &issued.delegation_digest,
        )
        .unwrap();

        // Negative boundary cases: expired delegation, wrong principal/actor/key, wrong approval doc/digest
        assert!(
            verify_agent_delegation_json(
                &issued.delegation_vc_json,
                now_ms + 7_200_000,
                Some(principal_info.did.clone()),
                Some(agent_info.did.clone()),
                Some("#agent-mobile-bot".into()),
            )
            .is_err()
        );
        assert!(
            verify_agent_delegation_json(
                &issued.delegation_vc_json,
                now_ms,
                Some(recipient_info.did.clone()),
                Some(agent_info.did.clone()),
                None,
            )
            .is_err()
        );
        assert!(
            verify_agent_delegation_json(
                &issued.delegation_vc_json,
                now_ms,
                Some(principal_info.did.clone()),
                Some(recipient_info.did.clone()),
                None,
            )
            .is_err()
        );
        assert!(
            verify_agent_delegation_json(
                &issued.delegation_vc_json,
                now_ms,
                Some(principal_info.did.clone()),
                Some(agent_info.did.clone()),
                Some("#wrong-key".into()),
            )
            .is_err()
        );
        assert!(
            verify_approval_attestation_json(
                &approval_json,
                &principal_info.did,
                &recipient_info.did,
                Some("b".repeat(64)),
                &issued.delegation_digest,
            )
            .is_err()
        );
        assert!(
            verify_approval_attestation_json(
                &approval_json,
                &recipient_info.did,
                &recipient_info.did,
                Some(doc_sha),
                &issued.delegation_digest,
            )
            .is_err()
        );
    }

    #[test]
    fn ffi_receipt_discovery_succession_and_error_boundaries() {
        use send_crypto::cose::{
            sign_contact_card, sign_key_succession, sign_matrix_binding, sign_well_known_descriptor,
        };

        let alice_json = generate_identity_json().unwrap();
        let bob_json = generate_identity_json().unwrap();
        let alice: IdentityBundleJson = serde_json::from_str(&alice_json).unwrap();
        let bob: IdentityBundleJson = serde_json::from_str(&bob_json).unwrap();
        let now = 1_760_000_000u64;

        // sign_challenge + invalid inputs
        let bucket = key_hash_from_did_str(alice.signing.did.as_str()).unwrap();
        let challenge_sig = sign_challenge(&alice_json, "nonce-abc", &bucket).unwrap();
        assert!(!challenge_sig.is_empty());
        assert!(inspect_identity("not-json").is_err());
        assert!(key_hash_from_did_str("not-a-did").is_err());
        assert!(verify_manifest("not-json", now).is_err());
        assert!(open_envelope(vec![0, 1, 2], &alice_json, None, now).is_err());
        assert!(verify_x5chain_p256_jwk(vec![], vec![], now).is_err());

        // Delivery receipt issue + verify + tamper rejection
        let receipt_json = issue_delivery_receipt(
            &alice_json,
            "SubmissionReceiptCredential",
            r#"{"envelope_id":"env-1","status":"accepted"}"#,
            "2026-12-03T00:00:00Z",
        )
        .unwrap();
        verify_delivery_receipt(&receipt_json).unwrap();
        let unsupported = issue_delivery_receipt(
            &alice_json,
            "DeliverySubmissionReceipt",
            r#"{"envelope_id":"env-1"}"#,
            "2026-12-03T00:00:00Z",
        )
        .unwrap();
        assert!(verify_delivery_receipt(&unsupported).is_err());
        let tampered_receipt = receipt_json.replace("env-1", "env-2");
        assert!(verify_delivery_receipt(&tampered_receipt).is_err());

        // Well-known descriptor, Matrix binding, Contact card, Key succession
        let relay_ep = RelayEndpoint {
            priority: 1,
            url: "https://relay.example.jp/api/delivery/v1".into(),
            provider: "sorane".into(),
        };
        let desc = sign_well_known_descriptor(
            WellKnownSendDescriptor {
                departments: vec![],
                schema: "sorane.send.well-known.v1".into(),
                did: alice.signing.did.clone(),
                key_hash: bucket.parse().unwrap(),
                relays: vec![relay_ep.clone()],
                proof: None,
            },
            &alice.signing,
        )
        .unwrap();
        let desc_json = serde_json::to_string(&desc).unwrap();
        verify_well_known_descriptor_json(&desc_json).unwrap();
        assert!(
            verify_well_known_descriptor_json(
                &desc_json.replace("relay.example.jp", "evil.example.jp")
            )
            .is_err()
        );

        let matrix = sign_matrix_binding(
            MatrixEndpointBinding {
                schema: "sorane.send.matrix-binding.v1".into(),
                matrix_id: "@alice:example.jp".into(),
                did: alice.signing.did.clone(),
                key_hash: bucket.parse().unwrap(),
                relays: vec![relay_ep.clone()],
                proof: None,
            },
            &alice.signing,
        )
        .unwrap();
        let matrix_json = serde_json::to_string(&matrix).unwrap();
        verify_matrix_binding_json(&matrix_json).unwrap();
        assert!(
            verify_matrix_binding_json(
                &matrix_json.replace("@alice:example.jp", "@bob:example.jp")
            )
            .is_err()
        );

        let card = sign_contact_card(
            SignedContactCard {
                schema: "sorane.send.contact-card.v1".into(),
                did: alice.signing.did.clone(),
                key_hash: bucket.parse().unwrap(),
                display_name: Some("Alice".into()),
                relays: vec![relay_ep],
                encryption_keys: vec![],
                issued_at: now,
                proof: None,
            },
            &alice.signing,
        )
        .unwrap();
        let card_json = serde_json::to_string(&card).unwrap();
        verify_contact_card_json(&card_json).unwrap();
        assert!(verify_contact_card_json(&card_json.replace("Alice", "Mallory")).is_err());

        let succ = sign_key_succession(&alice.signing, &bob.signing, now).unwrap();
        let succ_json = serde_json::to_string(&succ).unwrap();
        verify_key_succession_json(&succ_json).unwrap();
        let mut tampered_succ = succ;
        tampered_succ.issued_at += 1;
        assert!(
            verify_key_succession_json(&serde_json::to_string(&tampered_succ).unwrap()).is_err()
        );
    }

    #[test]
    fn ffi_oid4vp_jwe_dcql_jar_and_session_boundaries() {
        use send_crypto::mdoc::encrypt_jwe_compact_ecdh_es;

        let verifier_json = generate_identity_json().unwrap();
        let holder_json = generate_identity_json().unwrap();
        let verifier_info = inspect_identity(&verifier_json).unwrap();
        let holder_info = inspect_identity(&holder_json).unwrap();

        // Ephemeral JWE keygen, thumbprint, encrypt/decrypt roundtrip, and tamper error
        let eph = generate_ephemeral_jwe_key("eph-1").unwrap();
        let thumbprint = compute_jwk_thumbprint_sha256(&eph.public_jwk_json).unwrap();
        assert_eq!(thumbprint.len(), 43);
        let eph_pub: PublicJwk = serde_json::from_str(&eph.public_jwk_json).unwrap();
        let jwe = encrypt_jwe_compact_ecdh_es(&eph_pub, b"vp-token-payload").unwrap();
        let decrypted = decrypt_oid4vp_jwe(&eph.key_json, &jwe).unwrap();
        assert_eq!(decrypted, b"vp-token-payload");
        assert!(decrypt_oid4vp_jwe(&eph.key_json, "bad.jwe.token").is_err());

        // Session transcript
        let transcript = build_oid4vp_mdoc_transcript(
            "https://verifier.example.jp",
            "nonce-123",
            Some(thumbprint.clone()),
            "https://verifier.example.jp",
        )
        .unwrap();
        assert!(!transcript.is_empty());

        // DCQL strict builder & policy validation (ordinary vs statutory individual_number)
        let age_claims = vec![DcqlClaimRecord {
            namespace: "org.iso.18013.5.1".into(),
            claim_name: "age_over_20".into(),
        }];
        let dcql_json =
            build_strict_dcql_query("q-age", "org.iso.18013.5.1.mDL", age_claims.clone(), None)
                .unwrap();
        let validated = validate_oid4vp_dcql_policy(&dcql_json, true, None).unwrap();
        assert_eq!(validated.len(), 1);
        assert_eq!(validated[0].claim_name, "age_over_20");

        let mynumber_claims = vec![DcqlClaimRecord {
            namespace: "jp.go.digital.jmn.1".into(),
            claim_name: "individual_number".into(),
        }];
        // Statutory claim without StatutoryBasis MUST fail
        assert!(
            build_strict_dcql_query(
                "q-mn",
                "jp.go.digital.jmn.1.Card",
                mynumber_claims.clone(),
                None
            )
            .is_err()
        );
        let basis = StatutoryBasisRecord {
            law_name: "Number Act".into(),
            provision: "Art. 9".into(),
            purpose: "Tax filing".into(),
            authorized_verifier_id: "gov-tax-01".into(),
        };
        let mn_dcql = build_strict_dcql_query(
            "q-mn",
            "jp.go.digital.jmn.1.Card",
            mynumber_claims,
            Some(basis.clone()),
        )
        .unwrap();
        // Unsigned request with statutory claim MUST fail; signed request with basis succeeds
        assert!(validate_oid4vp_dcql_policy(&mn_dcql, false, Some(basis.clone())).is_err());
        let mn_validated =
            validate_oid4vp_dcql_policy(&mn_dcql, true, Some(basis.clone())).unwrap();
        assert_eq!(mn_validated.len(), 1);

        // JAR request signing
        let now = 1_760_000_000u64;
        let jar = sign_oid4vp_request_jwt_ffi(
            &verifier_json,
            "https://verifier.example.jp",
            "nonce-123",
            &dcql_json,
            &eph.public_jwk_json,
            None,
            now,
            now + 300,
        )
        .unwrap();
        assert_eq!(jar.split('.').count(), 3);
        let verifier_pub_jwk_json = serde_json::to_string(
            &serde_json::from_str::<IdentityBundleJson>(&verifier_json)
                .unwrap()
                .signing
                .public_jwk,
        )
        .unwrap();
        let verified_jar = verify_oid4vp_request_jwt_ffi(
            &jar,
            Some(verifier_pub_jwk_json.clone()),
            Some("https://verifier.example.jp".into()),
            None,
            Some("nonce-123".into()),
            Some(now + 10),
        )
        .unwrap();
        assert_eq!(verified_jar.nonce, "nonce-123");
        assert_eq!(verified_jar.client_id, "https://verifier.example.jp");
        // Unanchored self-signed without expected_signer and wrong nonce must fail
        assert!(
            verify_oid4vp_request_jwt_ffi(
                &jar,
                None,
                Some("https://verifier.example.jp".into()),
                None,
                Some("nonce-123".into()),
                Some(now + 10),
            )
            .is_err()
        );
        assert!(
            verify_oid4vp_request_jwt_ffi(
                &jar,
                Some(verifier_pub_jwk_json),
                Some("https://verifier.example.jp".into()),
                None,
                Some("wrong-nonce".into()),
                Some(now + 10),
            )
            .is_err()
        );

        // Verifier session creation & negative checks on malformed CBOR / bad sender / unencrypted
        let session_json = create_oid4vp_verifier_session_json(
            "sess-1",
            &verifier_info.did,
            &holder_info.did,
            "https://verifier.example.jp",
            "https://verifier.example.jp",
            &"ab".repeat(16),
            age_claims,
            None,
            now + 600,
        )
        .unwrap();
        let issuer_bundle: IdentityBundleJson = serde_json::from_str(&verifier_json).unwrap();
        let issuer_pub_json = serde_json::to_string(&issuer_bundle.signing.public_jwk).unwrap();

        assert!(extract_x5chain_der(vec![0xff, 0x00]).is_err());
        assert!(
            verify_mdoc_device_response(vec![0xff], transcript.clone(), &issuer_pub_json).is_err()
        );
        assert!(
            verify_mdoc_device_response_strict(
                vec![0xff],
                transcript,
                &issuer_pub_json,
                Some("2026-12-03T00:00:00Z".into()),
                None,
            )
            .is_err()
        );
        assert!(
            verify_oid4vp_verifier_session_response(
                &session_json,
                &verifier_info.did,
                vec![0xff],
                &issuer_pub_json,
                now + 10,
                None,
            )
            .is_err()
        );
        assert!(
            verify_oid4vp_verifier_session_response_with_encryption(
                &session_json,
                &holder_info.did,
                vec![0xff],
                &issuer_pub_json,
                now + 10,
                None,
                false,
            )
            .is_err()
        );
    }

    #[test]
    fn ffi_sign_challenge_receipts_discovery_and_key_succession() {
        use send_crypto::cose::{
            sign_contact_card, sign_key_succession, sign_matrix_binding,
            sign_well_known_descriptor, verify_cose_sign1,
        };

        let alice_json = generate_identity_json().unwrap();
        let alice_next_json = generate_identity_json().unwrap();
        let alice: IdentityBundleJson = serde_json::from_str(&alice_json).unwrap();
        let alice_next: IdentityBundleJson = serde_json::from_str(&alice_next_json).unwrap();
        let alice_kh = key_hash_from_did(&alice.signing.did).unwrap();

        // sign_challenge roundtrip
        let sig_b64 = sign_challenge(&alice_json, "nonce-42", &alice_kh.to_string()).unwrap();
        let sig_bytes = Base64UrlUnpadded::decode_vec(&sig_b64).unwrap();
        let verified = verify_cose_sign1(&sig_bytes, &alice.signing.public_jwk, &[]).unwrap();
        assert_eq!(verified.payload, format!("nonce-42:{alice_kh}").as_bytes());

        // issue_delivery_receipt & verify_delivery_receipt
        let subject = serde_json::json!({
            "id": alice.signing.did,
            "envelope_id": "a".repeat(64),
            "status": "received",
            "receipt_level": "principal_confirmed",
        })
        .to_string();
        let vc_json = issue_delivery_receipt(
            &alice_json,
            "RecipientReceiptCredential",
            &subject,
            "2026-06-01T00:00:00Z",
        )
        .unwrap();
        verify_delivery_receipt(&vc_json).unwrap();
        // Tampered receipt fails
        assert!(verify_delivery_receipt(&vc_json.replace("received", "forged")).is_err());

        // verify_well_known_descriptor_json
        let relays = vec![RelayEndpoint {
            priority: 1,
            url: "https://relay.example.com".into(),
            provider: "sorane".into(),
        }];
        let wk = sign_well_known_descriptor(
            WellKnownSendDescriptor {
                departments: vec![],
                schema: "sorane.delivery.wellknown.v1".into(),
                did: alice.signing.did.clone(),
                key_hash: alice_kh,
                relays: relays.clone(),
                proof: None,
            },
            &alice.signing,
        )
        .unwrap();
        let wk_json = serde_json::to_string(&wk).unwrap();
        verify_well_known_descriptor_json(&wk_json).unwrap();
        assert!(verify_well_known_descriptor_json("{invalid").is_err());

        // verify_matrix_binding_json
        let mx = sign_matrix_binding(
            MatrixEndpointBinding {
                schema: "dev.sorane.send.endpoint.v1".into(),
                matrix_id: "@alice:matrix.example".into(),
                did: alice.signing.did.clone(),
                key_hash: alice_kh,
                relays: relays.clone(),
                proof: None,
            },
            &alice.signing,
        )
        .unwrap();
        verify_matrix_binding_json(&serde_json::to_string(&mx).unwrap()).unwrap();

        // verify_contact_card_json
        let card = sign_contact_card(
            SignedContactCard {
                schema: "sorane.delivery.contact.v1".into(),
                did: alice.signing.did.clone(),
                key_hash: alice_kh,
                display_name: Some("Alice".into()),
                relays,
                encryption_keys: vec![],
                issued_at: 1_780_000_000,
                proof: None,
            },
            &alice.signing,
        )
        .unwrap();
        verify_contact_card_json(&serde_json::to_string(&card).unwrap()).unwrap();

        // verify_key_succession_json
        let cert = sign_key_succession(&alice.signing, &alice_next.signing, 1_780_000_000).unwrap();
        let cert_json = serde_json::to_string(&cert).unwrap();
        verify_key_succession_json(&cert_json).unwrap();
        let mut tampered_cert = cert;
        tampered_cert.issued_at += 1;
        assert!(
            verify_key_succession_json(&serde_json::to_string(&tampered_cert).unwrap()).is_err()
        );
    }

    #[test]
    fn ffi_delegated_open_with_manifest_flat_payloads_pem_and_error_conversions() {
        use send_crypto::cose::{DelegatedSigner, seal_delivery_envelope_with_signer};
        use send_types::{ActorClaim, DeliveryBody};

        let principal_json = generate_identity_json().unwrap();
        let agent_json = generate_identity_json().unwrap();
        let recipient_json = generate_identity_json().unwrap();
        let principal: IdentityBundleJson = serde_json::from_str(&principal_json).unwrap();
        let agent: IdentityBundleJson = serde_json::from_str(&agent_json).unwrap();
        let recipient: IdentityBundleJson = serde_json::from_str(&recipient_json).unwrap();

        let now_sec = 1_780_000_000u64;
        let now_ms = now_sec * 1_000;
        let relays = r#"[{"priority":1,"url":"https://relay.example.com","provider":"sorane"}]"#;
        let recipient_manifest_json =
            build_and_sign_manifest(&recipient_json, 1, relays, now_sec, 3600).unwrap();
        let recipient_manifest: EndpointManifest =
            serde_json::from_str(&recipient_manifest_json).unwrap();

        // build_and_sign_manifest_with_agents with extra_encryption_keys_json
        let agent_signing_keys = serde_json::json!([{
            "id": "#agent-1",
            "alg": "ES256",
            "actor_type": "ai_agent",
            "actor_did": agent.signing.did,
            "agent_label": "ffi-bot",
            "scopes": ["envelope:send"],
            "expires_at": now_sec + 3600,
            "publicKeyJwk": agent.signing.public_jwk,
        }])
        .to_string();
        let extra_enc = serde_json::json!([{
            "id": "#enc-extra",
            "alg": agent.encryption.alg_name(),
            "status": "active",
            "role": "agent_delegate",
            "publicKeyJwk": agent.encryption.public_jwk(),
        }])
        .to_string();
        let sender_manifest_json = build_and_sign_manifest_with_agents(
            &principal_json,
            1,
            relays,
            &agent_signing_keys,
            Some(extra_enc),
            now_sec,
            3600,
        )
        .unwrap();
        verify_manifest(&sender_manifest_json, now_sec + 5).unwrap();

        // Seal envelope as delegated agent and open via open_envelope_with_manifest
        let subject_json = serde_json::json!({
            "id": agent.signing.did,
            "principal_did": principal.signing.did,
            "signing_key_id": "#agent-1",
            "actor_type": "ai_agent",
            "agent_label": "ffi-bot",
            "scopes": ["envelope:send"],
        })
        .to_string();
        let issued = issue_agent_delegation_json(
            &principal_json,
            &subject_json,
            now_ms - 1000,
            now_ms + 3_600_000,
        )
        .unwrap();
        let vc: AgentDelegationCredential =
            serde_json::from_str(&issued.delegation_vc_json).unwrap();
        let vc_digest: Digest32 = issued.delegation_digest.parse().unwrap();

        let delegated_payload = DeliveryPayload {
            kind: "text".into(),
            filename: None,
            body: DeliveryBody::Text {
                text: "from delegated ffi".into(),
            },
            call_id: None,
            expires_at: None,
            act: Some(ActorClaim {
                actor_did: agent.signing.did.clone(),
                actor_type: ActorType::AiAgent,
                on_behalf_of: principal.signing.did.clone(),
                signing_key_id: "#agent-1".into(),
                delegation_digest: vc_digest,
                delegation_vc: Some(vc),
                human_approval: None,
                runtime: None,
            }),
        };
        let signer = DelegatedSigner {
            principal_did: &principal.signing.did,
            signing_key_id: "#agent-1",
            signing_key: &agent.signing,
        };
        let (_eid, cose_bytes) = seal_delivery_envelope_with_signer(
            &signer,
            &recipient_manifest,
            "doc_del",
            "text/plain",
            &delegated_payload,
            None,
            now_sec + 5,
        )
        .unwrap();

        let policy_json = serde_json::json!({
            "allow_delegated_agents": true
        })
        .to_string();
        let opened = open_envelope_with_manifest(
            cose_bytes,
            &recipient_json,
            Some(sender_manifest_json),
            vec!["web:recipient.example".into()],
            Some(policy_json),
            Some("envelope:send".into()),
            None,
            now_sec + 10,
        )
        .unwrap();
        let actor_val: serde_json::Value =
            serde_json::from_str(opened.verified_actor_json.as_deref().unwrap()).unwrap();
        assert_eq!(actor_val["kind"], "delegated_agent");
        assert_eq!(actor_val["agent_label"], "ffi-bot");

        // Flat payload parser: body_bytes, blob_ref, non-object, and missing body
        let inline_flat =
            parse_delivery_payload_json(r#"{"kind":"inline","body_bytes":"AQID"}"#).unwrap();
        assert!(matches!(inline_flat.body, DeliveryBody::Inline { .. }));
        let blob_flat_json = serde_json::json!({
            "kind": "document",
            "blob_ref": {
                "blob_id": "a".repeat(64),
                "blob_key": "AAAA",
                "blob_iv": "BBBB",
                "size": 10,
                "plain_sha256": "b".repeat(64),
                "filename": "a.bin",
                "mime_type": "application/octet-stream"
            }
        })
        .to_string();
        let blob_flat = parse_delivery_payload_json(&blob_flat_json).unwrap();
        assert!(matches!(blob_flat.body, DeliveryBody::Blob { .. }));
        assert!(parse_delivery_payload_json("[1,2,3]").is_err());
        assert!(parse_delivery_payload_json(r#"{"kind":"empty"}"#).is_err());

        // PEM & x5chain error paths
        assert!(verify_x5chain_p256_jwk(vec![], vec![], now_sec).is_err());
        assert!(decode_pem_certificates("no pem here").is_err());
        assert!(decode_pem_certificates("-----BEGIN CERTIFICATE-----\nabc").is_err());
        assert!(
            decode_pem_certificates("-----BEGIN CERTIFICATE-----\n\n-----END CERTIFICATE-----")
                .is_err()
        );
        assert!(
            decode_pem_certificates("-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----")
                .is_err()
        );

        // ChunkEncryptorSession & ChunkDecryptorSession finished-state & ChunkCryptoError paths
        let enc = ChunkEncryptorSession::new("doc_err".into(), 1024).unwrap();
        let ct = enc.encrypt_chunk(b"abc".to_vec(), true).unwrap();
        let bref = enc.finish("a.txt".into(), "text/plain".into()).unwrap();
        assert!(enc.encrypt_chunk(b"x".to_vec(), true).is_err());
        assert!(enc.finish("a.txt".into(), "text/plain".into()).is_err());

        let dec = ChunkDecryptorSession::from_blob_ref_json(&bref, "doc_err".into()).unwrap();
        // Tampered ciphertext triggers ChunkCryptoError -> CryptoFfiError::Crypto
        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 0xff;
        assert!(matches!(
            dec.decrypt_chunk(bad_ct),
            Err(CryptoFfiError::Crypto { .. })
        ));
        let dec2 = ChunkDecryptorSession::from_blob_ref_json(&bref, "doc_err".into()).unwrap();
        assert_eq!(dec2.decrypt_chunk(ct).unwrap(), b"abc");
        dec2.finish().unwrap();
        assert!(dec2.decrypt_chunk(vec![1, 2, 3]).is_err());
        assert!(dec2.finish().is_err());

        // TypeError -> CryptoFfiError::InvalidInput
        assert!(matches!(
            key_hash_from_did_str("not-a-did"),
            Err(CryptoFfiError::InvalidInput { .. })
        ));
        assert!(matches!(
            inspect_identity("not-json"),
            Err(CryptoFfiError::InvalidInput { .. })
        ));
        let _ = recipient;
    }

    #[test]
    fn ffi_oid4vp_jwe_jar_dcql_mdoc_and_session_roundtrip() {
        use send_crypto::mdoc::encrypt_jwe_compact_ecdh_es;

        let sha256_bytes = |data: &[u8]| -> Vec<u8> {
            let mut enc = ChunkEncryptor::new("sha", 1024);
            let _ = enc.encrypt_chunk(data, true).unwrap();
            enc.finish("x".into(), "y".into())
                .plain_sha256
                .0
                .as_bytes()
                .to_vec()
        };

        let verifier_json = generate_identity_json().unwrap();
        let holder_json = generate_identity_json().unwrap();
        let verifier_info = inspect_identity(&verifier_json).unwrap();
        let holder_info = inspect_identity(&holder_json).unwrap();
        let issuer = Es256SigningKeyPair::generate().unwrap();
        let device = Es256SigningKeyPair::generate().unwrap();

        // 1. Ephemeral JWE key, thumbprint, and encrypt/decrypt
        let eph = generate_ephemeral_jwe_key("ffi-eph-1").unwrap();
        let eph_pub: PublicJwk = serde_json::from_str(&eph.public_jwk_json).unwrap();
        let thumbprint = compute_jwk_thumbprint_sha256(&eph.public_jwk_json).unwrap();
        assert!(!thumbprint.is_empty());
        let jwe = encrypt_jwe_compact_ecdh_es(&eph_pub, b"ffi-jwe-plain").unwrap();
        assert_eq!(
            decrypt_oid4vp_jwe(&eph.key_json, &jwe).unwrap(),
            b"ffi-jwe-plain"
        );

        // 2. DCQL build & validate (with and without statutory basis)
        let claims = vec![DcqlClaimRecord {
            namespace: "org.iso.18013.5.1".into(),
            claim_name: "family_name".into(),
        }];
        let basis = StatutoryBasisRecord {
            law_name: "番号法".into(),
            provision: "第9条".into(),
            purpose: "本人確認".into(),
            authorized_verifier_id: "jp:gov:test".into(),
        };
        let dcql_json = build_strict_dcql_query(
            "mdl",
            "org.iso.18013.5.1.mDL",
            claims.clone(),
            Some(basis.clone()),
        )
        .unwrap();
        let validated = validate_oid4vp_dcql_policy(&dcql_json, true, Some(basis.clone())).unwrap();
        assert_eq!(validated.len(), 1);
        assert_eq!(validated[0].claim_name, "family_name");

        // 3. sign_oid4vp_request_jwt_ffi
        let jwt = sign_oid4vp_request_jwt_ffi(
            &verifier_json,
            &verifier_info.did,
            "ffi-nonce-1",
            &dcql_json,
            &eph.public_jwk_json,
            Some(basis.clone()),
            1_780_000_000,
            1_780_000_300,
        )
        .unwrap();
        assert_eq!(jwt.split('.').count(), 3);

        // 4. Create session, build mdoc DeviceResponse, verify via raw/strict/session FFI exports
        let session_json = create_oid4vp_verifier_session_json(
            "ffi-sess-1",
            &verifier_info.did,
            &holder_info.did,
            "https://verifier.example",
            &verifier_info.did,
            "aabbcc",
            claims.clone(),
            Some(basis),
            1_800_000_000,
        )
        .unwrap();
        let session_val: serde_json::Value = serde_json::from_str(&session_json).unwrap();
        let bound_nonce = session_val["bound_nonce"].as_str().unwrap().to_string();
        let sess_eph_pub_json =
            serde_json::to_string(&session_val["ephemeral_jwe_key"]["public_jwk"]).unwrap();
        let sess_thumbprint = compute_jwk_thumbprint_sha256(&sess_eph_pub_json).unwrap();

        let make_device_response = |transcript: &[u8]| {
            let PublicJwk::Ec { x, y, .. } = &device.public_jwk else {
                panic!();
            };
            let cose_key = Value::Map(vec![
                (Value::Integer(1.into()), Value::Integer(2.into())),
                (Value::Integer((-1).into()), Value::Integer(1.into())),
                (
                    Value::Integer((-2).into()),
                    Value::Bytes(Base64UrlUnpadded::decode_vec(x).unwrap()),
                ),
                (
                    Value::Integer((-3).into()),
                    Value::Bytes(Base64UrlUnpadded::decode_vec(y).unwrap()),
                ),
            ]);
            let item = Value::Tag(
                24,
                Box::new(Value::Bytes(
                    encode_cbor(&Value::Map(vec![
                        (Value::Text("digestID".into()), Value::Integer(0.into())),
                        (Value::Text("random".into()), Value::Bytes(vec![1, 2, 3])),
                        (
                            Value::Text("elementIdentifier".into()),
                            Value::Text("family_name".into()),
                        ),
                        (
                            Value::Text("elementValue".into()),
                            Value::Text("Sorane".into()),
                        ),
                    ]))
                    .unwrap(),
                )),
            );
            let digest = sha256_bytes(&encode_cbor(&item).unwrap());
            let mso = Value::Map(vec![
                (Value::Text("version".into()), Value::Text("1.0".into())),
                (
                    Value::Text("digestAlgorithm".into()),
                    Value::Text("SHA-256".into()),
                ),
                (
                    Value::Text("docType".into()),
                    Value::Text("org.iso.18013.5.1.mDL".into()),
                ),
                (
                    Value::Text("valueDigests".into()),
                    Value::Map(vec![(
                        Value::Text("org.iso.18013.5.1".into()),
                        Value::Map(vec![(
                            Value::Integer(0.into()),
                            Value::Bytes(digest.to_vec()),
                        )]),
                    )]),
                ),
                (
                    Value::Text("deviceKeyInfo".into()),
                    Value::Map(vec![(Value::Text("deviceKey".into()), cose_key)]),
                ),
                (
                    Value::Text("validityInfo".into()),
                    Value::Map(vec![
                        (
                            Value::Text("validFrom".into()),
                            Value::Text("2025-01-01T00:00:00Z".into()),
                        ),
                        (
                            Value::Text("validUntil".into()),
                            Value::Text("2030-01-01T00:00:00Z".into()),
                        ),
                    ]),
                ),
            ]);
            let mso_wrapped = encode_cbor(&Value::Tag(
                24,
                Box::new(Value::Bytes(encode_cbor(&mso).unwrap())),
            ))
            .unwrap();
            let prot = encode_cbor(&Value::Map(vec![(
                Value::Integer(1.into()),
                Value::Integer((-7).into()),
            )]))
            .unwrap();
            let issuer_sig = issuer
                .sign(
                    &encode_cbor(&Value::Array(vec![
                        Value::Text("Signature1".into()),
                        Value::Bytes(prot.clone()),
                        Value::Bytes(vec![]),
                        Value::Bytes(mso_wrapped.clone()),
                    ]))
                    .unwrap(),
                )
                .unwrap();
            let issuer_auth = Value::Tag(
                18,
                Box::new(Value::Array(vec![
                    Value::Bytes(prot.clone()),
                    Value::Map(vec![(
                        Value::Integer(33.into()),
                        Value::Bytes(vec![0xde, 0xad]),
                    )]),
                    Value::Bytes(mso_wrapped),
                    Value::Bytes(issuer_sig),
                ])),
            );
            let dev_ns = Value::Tag(
                24,
                Box::new(Value::Bytes(encode_cbor(&Value::Map(vec![])).unwrap())),
            );
            let dev_auth_payload = encode_cbor(&Value::Tag(
                24,
                Box::new(Value::Bytes(
                    encode_cbor(&Value::Array(vec![
                        Value::Text("DeviceAuthentication".into()),
                        send_crypto::cbor::decode_cbor_exact(transcript).unwrap(),
                        Value::Text("org.iso.18013.5.1.mDL".into()),
                        dev_ns.clone(),
                    ]))
                    .unwrap(),
                )),
            ))
            .unwrap();
            let dev_sig = device
                .sign(
                    &encode_cbor(&Value::Array(vec![
                        Value::Text("Signature1".into()),
                        Value::Bytes(prot.clone()),
                        Value::Bytes(vec![]),
                        Value::Bytes(dev_auth_payload),
                    ]))
                    .unwrap(),
                )
                .unwrap();
            let device_sig = Value::Tag(
                18,
                Box::new(Value::Array(vec![
                    Value::Bytes(prot),
                    Value::Map(vec![]),
                    Value::Null,
                    Value::Bytes(dev_sig),
                ])),
            );
            encode_cbor(&Value::Map(vec![
                (Value::Text("version".into()), Value::Text("1.0".into())),
                (
                    Value::Text("documents".into()),
                    Value::Array(vec![Value::Map(vec![
                        (
                            Value::Text("docType".into()),
                            Value::Text("org.iso.18013.5.1.mDL".into()),
                        ),
                        (
                            Value::Text("issuerSigned".into()),
                            Value::Map(vec![
                                (
                                    Value::Text("nameSpaces".into()),
                                    Value::Map(vec![(
                                        Value::Text("org.iso.18013.5.1".into()),
                                        Value::Array(vec![item]),
                                    )]),
                                ),
                                (Value::Text("issuerAuth".into()), issuer_auth),
                            ]),
                        ),
                        (
                            Value::Text("deviceSigned".into()),
                            Value::Map(vec![
                                (Value::Text("nameSpaces".into()), dev_ns),
                                (
                                    Value::Text("deviceAuth".into()),
                                    Value::Map(vec![(
                                        Value::Text("deviceSignature".into()),
                                        device_sig,
                                    )]),
                                ),
                            ]),
                        ),
                    ])]),
                ),
            ]))
            .unwrap()
        };

        let issuer_jwk_json = serde_json::to_string(&issuer.public_jwk).unwrap();

        // Unencrypted transcript path
        let transcript_plain = build_oid4vp_mdoc_transcript(
            &verifier_info.did,
            &bound_nonce,
            None,
            "https://verifier.example",
        )
        .unwrap();
        let dr_plain = make_device_response(&transcript_plain);

        let chains = extract_x5chain_der(dr_plain.clone()).unwrap();
        assert_eq!(chains[0][0], vec![0xde, 0xad]);

        let raw_docs = verify_mdoc_device_response(
            dr_plain.clone(),
            transcript_plain.clone(),
            &issuer_jwk_json,
        )
        .unwrap();
        assert_eq!(raw_docs.len(), 1);
        assert!(raw_docs[0].claims_json.contains("Sorane"));

        let strict_docs = verify_mdoc_device_response_strict(
            dr_plain.clone(),
            transcript_plain,
            &issuer_jwk_json,
            Some("2026-06-01T00:00:00Z".into()),
            Some(claims),
        )
        .unwrap();
        assert_eq!(strict_docs.len(), 1);

        let sess_res = verify_oid4vp_verifier_session_response(
            &session_json,
            &holder_info.did,
            dr_plain,
            &issuer_jwk_json,
            1_780_000_010,
            Some("2026-06-01T00:00:00Z".into()),
        )
        .unwrap();
        assert_eq!(sess_res.documents.len(), 1);
        assert!(sess_res.updated_session_json.contains("\"consumed\":true"));

        // Encrypted transcript path (with thumbprint)
        let transcript_enc = build_oid4vp_mdoc_transcript(
            &verifier_info.did,
            &bound_nonce,
            Some(sess_thumbprint),
            "https://verifier.example",
        )
        .unwrap();
        let dr_enc = make_device_response(&transcript_enc);
        let sess_enc_res = verify_oid4vp_verifier_session_response_with_encryption(
            &session_json,
            &holder_info.did,
            dr_enc,
            &issuer_jwk_json,
            1_780_000_010,
            Some("2026-06-01T00:00:00Z".into()),
            true,
        )
        .unwrap();
        assert_eq!(sess_enc_res.documents.len(), 1);
    }

    #[test]
    fn portal_and_pointer_verification_enforces_prefix_kid_and_did() {
        let org = Es256SigningKeyPair::generate().unwrap();
        let other = Es256SigningKeyPair::generate().unwrap();
        let payload = br#"{"schema":"sorane.procedure.portal.v1","portal_id":"p1"}"#;
        let ptr_payload = br#"{"schema":"sorane.procedure.portal.pointer.v1","seq":2}"#;

        let portal_cose =
            sign_cose_sign1(payload, &org, &format!("{}#root", org.did), &[], vec![]).unwrap();
        let portal_token = format!(
            "sorane-portal:{}",
            Base64UrlUnpadded::encode_string(&portal_cose)
        );

        let verified = verify_procedure_portal(&portal_token, org.did.as_str()).unwrap();
        assert_eq!(verified.as_bytes(), payload);

        // Wrong prefix rejected
        let wrong_prefix = format!(
            "sorane-spot:{}",
            Base64UrlUnpadded::encode_string(&portal_cose)
        );
        assert!(verify_procedure_portal(&wrong_prefix, org.did.as_str()).is_err());

        // Wrong DID rejected
        assert!(verify_procedure_portal(&portal_token, other.did.as_str()).is_err());

        // Tampered signature rejected
        let mut tampered_bytes = portal_cose.clone();
        let last = tampered_bytes.len() - 1;
        tampered_bytes[last] ^= 0xff;
        let tampered_token = format!(
            "sorane-portal:{}",
            Base64UrlUnpadded::encode_string(&tampered_bytes)
        );
        assert!(verify_procedure_portal(&tampered_token, org.did.as_str()).is_err());

        // Wrong kid rejected
        let wrong_kid_cose =
            sign_cose_sign1(payload, &org, &format!("{}#subkey-1", org.did), &[], vec![]).unwrap();
        let wrong_kid_token = format!(
            "sorane-portal:{}",
            Base64UrlUnpadded::encode_string(&wrong_kid_cose)
        );
        assert!(verify_procedure_portal(&wrong_kid_token, org.did.as_str()).is_err());

        // Pointer token round-trip & prefix enforcement
        let ptr_cose =
            sign_cose_sign1(ptr_payload, &org, &format!("{}#root", org.did), &[], vec![]).unwrap();
        let ptr_token = format!(
            "sorane-portal-ptr:{}",
            Base64UrlUnpadded::encode_string(&ptr_cose)
        );
        let ptr_verified = verify_portal_pointer(&ptr_token, org.did.as_str()).unwrap();
        assert_eq!(ptr_verified.as_bytes(), ptr_payload);
        assert!(verify_portal_pointer(&portal_token, org.did.as_str()).is_err());
    }

    #[test]
    fn deterministic_cbor_json_sorts_keys_round_trips_and_rejects_floats() {
        let a = encode_deterministic_cbor_json(r#"{"b":1,"a":2}"#).unwrap();
        let b = encode_deterministic_cbor_json(r#"{"a":2,"b":1}"#).unwrap();
        assert_eq!(a, b);
        // RFC 8949 §4.2 canonical map: a2 61 61 02 61 62 01
        assert_eq!(a, vec![0xa2, 0x61, 0x61, 0x02, 0x61, 0x62, 0x01]);

        let decoded = decode_deterministic_cbor_json(a).unwrap();
        let val: serde_json::Value = serde_json::from_str(&decoded).unwrap();
        assert_eq!(val["a"], 2);
        assert_eq!(val["b"], 1);

        // Floats strictly rejected on encode
        assert!(encode_deterministic_cbor_json(r#"{"x":1.5}"#).is_err());

        // Unsorted map bytes strictly rejected on decode (b before a)
        assert!(
            decode_deterministic_cbor_json(vec![0xa2, 0x61, 0x62, 0x01, 0x61, 0x61, 0x02]).is_err()
        );
    }

    #[test]
    fn application_payload_ffi_round_trip_and_seal_with_form() {
        let now_sec: u64 = 1_780_000_000;
        let org = generate_identity_json().unwrap();
        let org_info = inspect_identity(&org).unwrap();
        let relays = r#"[{"priority":1,"url":"https://send.sorane.dev/api/delivery/v1","provider":"cloudflare"}]"#;
        let manifest_json = build_and_sign_manifest(&org, 1, relays, now_sec, 3600).unwrap();
        let form_json = format!(
            r#"{{"id":"spot-ffi-1","rosterId":"roster_ffi_01","receiverDid":"{}","procedure":{{"id":"ffi-sample-v1","version":"1.0.0"}},"fields":[{{"id":"full_name","type":"text","required":true,"sensitivity":"general"}},{{"id":"birth_date","type":"date","required":true,"sensitivity":"general"}},{{"id":"child_count","type":"number","required":true,"sensitivity":"general"}},{{"id":"has_consent","type":"boolean","required":true,"sensitivity":"general"}},{{"id":"bank_kind","type":"select","required":true,"options":["domestic","yucho"],"sensitivity":"general"}},{{"id":"tags","type":"multiselect","required":false,"options":["urgent","mail"],"sensitivity":"general"}},{{"id":"my_number_secret","type":"text","required":false,"sensitivity":"restricted","allowed_roles":["my_number_officer"]}}]}}"#,
            org_info.did
        );
        let answers_json = r#"{"full_name":"Sorane Taro","birth_date":"1990-04-01","child_count":2,"has_consent":true,"bank_kind":"domestic","tags":["mail"],"individual_number":"123456789012"}"#;

        let pin_json =
            build_application_payload_pin_json(&form_json, answers_json, "ent_ffi_1", now_sec)
                .unwrap();
        let verified_json = verify_application_payload_pin_json(&form_json, &pin_json).unwrap();
        let summary: serde_json::Value = serde_json::from_str(&verified_json).unwrap();
        assert_eq!(summary["procedure_id"], "ffi-sample-v1");
        assert_eq!(summary["field_count"], 6);

        let sealed = seal_procedure_response_with_form(
            &manifest_json,
            &form_json,
            &"a".repeat(64),
            "roster_ffi_01",
            "ent_ffi_1",
            answers_json,
            now_sec + 5,
        )
        .unwrap();
        let opened_json =
            open_procedure_response_json(sealed.cose_bytes, &org, now_sec + 10).unwrap();
        let opened_payload: serde_json::Value = serde_json::from_str(&opened_json).unwrap();
        let embedded_pin = opened_payload
            .get("application_payload_cbor")
            .expect("embedded application_payload_cbor pin");
        let embedded_verified = verify_application_payload_pin_json(
            &form_json,
            &serde_json::to_string(embedded_pin).unwrap(),
        )
        .unwrap();
        let embedded_summary: serde_json::Value =
            serde_json::from_str(&embedded_verified).unwrap();
        assert_eq!(embedded_summary["procedure_id"], "ffi-sample-v1");
        assert_eq!(embedded_summary["field_count"], 6);
        assert!(verify_application_payload_pin_json(&form_json, r#"{"schema":"bad"}"#).is_err());
    }
}
