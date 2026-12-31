// SPDX-License-Identifier: MIT OR Apache-2.0
//! eDelivery Verifiable Credentials (W3C VC v2.0 + CoseSign1Proof2024).

use crate::agility::AgilityPolicy;
use crate::cose::{
    COSE_ALG_ES256, COSE_ALG_ML_DSA_65, COSE_ALG_ML_DSA_87, COSE_ALG_SLH_DSA_SHA2_128F,
    COSE_ALG_SLH_DSA_SHA2_256F, COSE_ALG_SLH_DSA_SHAKE_128F, COSE_ALG_SLH_DSA_SHAKE_256F,
    CoseError, CoseSigner, sign_cose_sign1, verify_cose_sign1,
};
use base64ct::{Base64UrlUnpadded, Encoding};
use send_types::{
    COMPLIANCE_RECEIPT_VC_TYPE, ComplianceAttestationStage, ComplianceReceiptSubject,
    DeliveryReceiptCredential, DidJwk, ReceiptLevel, ReceiptProof,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha384};

fn receipt_alg_name(alg: i64) -> Option<&'static str> {
    match alg {
        COSE_ALG_ES256 => Some("ES256"),
        COSE_ALG_ML_DSA_65 => Some("ML-DSA-65"),
        COSE_ALG_ML_DSA_87 => Some("ML-DSA-87"),
        COSE_ALG_SLH_DSA_SHA2_128F => Some("SLH-DSA-SHA2-128f"),
        COSE_ALG_SLH_DSA_SHAKE_128F => Some("SLH-DSA-SHAKE-128f"),
        COSE_ALG_SLH_DSA_SHA2_256F => Some("SLH-DSA-SHA2-256f"),
        COSE_ALG_SLH_DSA_SHAKE_256F => Some("SLH-DSA-SHAKE-256f"),
        _ => None,
    }
}

fn non_empty_str_field(obj: &serde_json::Map<String, Value>, key: &str) -> bool {
    obj.get(key)
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
}

fn opt_non_empty_str_field(obj: &serde_json::Map<String, Value>, key: &str) -> bool {
    match obj.get(key) {
        None => true,
        Some(v) => v.as_str().is_some_and(|s| !s.trim().is_empty()),
    }
}

fn opt_non_neg_number_field(obj: &serde_json::Map<String, Value>, key: &str) -> bool {
    match obj.get(key) {
        None => true,
        Some(v) => v.as_f64().is_some_and(|n| n.is_finite() && n >= 0.0),
    }
}

fn is_hex_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_compliance_subject(
    subject: &serde_json::Map<String, Value>,
) -> Result<ComplianceReceiptSubject, CoseError> {
    let parsed: ComplianceReceiptSubject = serde_json::from_value(Value::Object(subject.clone()))
        .map_err(|e| {
        CoseError::Malformed(format!("invalid compliance receipt subject: {e}"))
    })?;
    if parsed.envelope_id.trim().is_empty()
        || parsed.submission_id.trim().is_empty()
        || parsed.ruleset.regime.trim().is_empty()
        || parsed.ruleset.baseline.trim().is_empty()
        || parsed.ruleset.release.trim().is_empty()
        || parsed.ruleset.version.trim().is_empty()
        || parsed.ruleset.profile.trim().is_empty()
        || parsed.ruleset.schema_url.trim().is_empty()
    {
        return Err(CoseError::Malformed(
            "compliance receipt subject missing required identifier or ruleset field".into(),
        ));
    }
    if !is_hex_sha256(&parsed.evidence_bundle_manifest_sha256)
        || !is_hex_sha256(&parsed.ruleset.profile_sha256)
        || !is_hex_sha256(&parsed.ruleset.schema_sha256)
    {
        return Err(CoseError::Malformed(
            "compliance receipt subject contains invalid SHA-256 hex digest".into(),
        ));
    }
    if let Some(ref rep_sha) = parsed.validation_report_sha256
        && !is_hex_sha256(rep_sha)
    {
        return Err(CoseError::Malformed(
            "compliance receipt validation_report_sha256 must be 64 hex characters".into(),
        ));
    }
    for schema in &parsed.verified_schemas {
        if schema.role.trim().is_empty()
            || schema.url.trim().is_empty()
            || !is_hex_sha256(&schema.sha256)
        {
            return Err(CoseError::Malformed(
                "compliance receipt verified_schemas entry is invalid".into(),
            ));
        }
    }
    match parsed.attested_stage {
        ComplianceAttestationStage::Received => {}
        ComplianceAttestationStage::Verified => {
            if parsed.verified_schemas.is_empty() {
                return Err(CoseError::Malformed(
                    "verified compliance receipt must list at least one verified_schemas entry"
                        .into(),
                ));
            }
        }
        ComplianceAttestationStage::FormallySubmitted => {
            if parsed.verified_schemas.is_empty() {
                return Err(CoseError::Malformed(
                    "formally_submitted compliance receipt must list verified_schemas".into(),
                ));
            }
            if !parsed.validation_passed {
                return Err(CoseError::Malformed(
                    "formally_submitted compliance receipt requires validation_passed = true"
                        .into(),
                ));
            }
        }
    }
    Ok(parsed)
}

fn validate_receipt_subject(
    receipt_type: &str,
    subject: &serde_json::Map<String, Value>,
) -> Result<(), CoseError> {
    if receipt_type == COMPLIANCE_RECEIPT_VC_TYPE {
        validate_compliance_subject(subject)?;
        return Ok(());
    }
    if !non_empty_str_field(subject, "envelope_id") {
        return Err(CoseError::Malformed(
            "receipt subject missing envelope_id".into(),
        ));
    }
    match receipt_type {
        "SubmissionReceiptCredential" => {
            if subject.contains_key("acked_at") || subject.contains_key("verified_at") {
                return Err(CoseError::Malformed(
                    "submission receipt contains incompatible fields".into(),
                ));
            }
            if !opt_non_empty_str_field(subject, "recipient_bucket")
                || !opt_non_empty_str_field(subject, "relay_url")
                || !opt_non_neg_number_field(subject, "submitted_at")
            {
                return Err(CoseError::Malformed(
                    "invalid submission receipt subject fields".into(),
                ));
            }
        }
        "RelayDeliveryReceiptCredential" => {
            if subject.contains_key("submitted_at") || subject.contains_key("verified_at") {
                return Err(CoseError::Malformed(
                    "delivery receipt contains incompatible fields".into(),
                ));
            }
            if !opt_non_empty_str_field(subject, "recipient_bucket")
                || !opt_non_empty_str_field(subject, "relay_url")
                || !opt_non_neg_number_field(subject, "acked_at")
            {
                return Err(CoseError::Malformed(
                    "invalid delivery receipt subject fields".into(),
                ));
            }
        }
        "RecipientReceiptCredential" => {
            if subject.contains_key("submitted_at") || subject.contains_key("acked_at") {
                return Err(CoseError::Malformed(
                    "recipient receipt contains incompatible fields".into(),
                ));
            }
            if !non_empty_str_field(subject, "id")
                && !non_empty_str_field(subject, "recipient_did")
                && !non_empty_str_field(subject, "recipient_bucket")
            {
                return Err(CoseError::Malformed(
                    "recipient receipt missing recipient identifier".into(),
                ));
            }
            if let Some(level_val) = subject.get("receipt_level")
                && serde_json::from_value::<ReceiptLevel>(level_val.clone()).is_err()
            {
                return Err(CoseError::Malformed("invalid receipt_level".into()));
            }
            if !opt_non_empty_str_field(subject, "id")
                || !opt_non_empty_str_field(subject, "recipient_did")
                || !opt_non_empty_str_field(subject, "recipient_bucket")
                || !opt_non_empty_str_field(subject, "sender_did")
                || !opt_non_empty_str_field(subject, "doc_sha256")
                || !opt_non_empty_str_field(subject, "acted_on_behalf_of")
                || !opt_non_empty_str_field(subject, "actor_did")
                || !opt_non_empty_str_field(subject, "delegation_digest")
                || !opt_non_neg_number_field(subject, "verified_at")
            {
                return Err(CoseError::Malformed(
                    "invalid recipient receipt subject fields".into(),
                ));
            }
            if subject.contains_key("acted_on_behalf_of")
                && !non_empty_str_field(subject, "delegation_digest")
            {
                return Err(CoseError::Malformed(
                    "delegated recipient receipt missing delegation_digest".into(),
                ));
            }
        }
        _ => return Err(CoseError::Malformed("invalid VC type".into())),
    }
    Ok(())
}

fn canonicalize_json(val: &Value) -> Value {
    match val {
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = serde_json::Map::new();
            for k in keys {
                if let Some(v) = map.get(k) {
                    out.insert(k.clone(), canonicalize_json(v));
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

pub fn issue_receipt_credential<S: CoseSigner + ?Sized>(
    receipt_type: &str,
    subject: Value,
    issuer: &S,
    created_iso: &str,
    evidence: Option<Value>,
) -> Result<DeliveryReceiptCredential, CoseError> {
    let verification_method = format!("{}#root", issuer.did());
    let unsigned = serde_json::json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential", receipt_type],
        "issuer": issuer.did(),
        "validFrom": created_iso,
        "credentialSubject": subject,
    });
    let mut obj = unsigned.as_object().unwrap().clone();
    if let Some(ev) = &evidence {
        obj.insert("evidence".into(), ev.clone());
    }
    let payload = serde_json::to_vec(&canonicalize_json(&Value::Object(obj)))
        .map_err(|e| CoseError::Malformed(e.to_string()))?;
    let cose = sign_cose_sign1(&payload, issuer, &verification_method, &[], vec![])?;

    Ok(DeliveryReceiptCredential {
        context: vec!["https://www.w3.org/ns/credentials/v2".into()],
        vc_type: vec!["VerifiableCredential".into(), receipt_type.into()],
        issuer: issuer.did().clone(),
        valid_from: created_iso.into(),
        credential_subject: subject,
        evidence,
        proof: ReceiptProof {
            proof_type: "CoseSign1Proof2024".into(),
            verification_method,
            created: created_iso.into(),
            proof_value: Base64UrlUnpadded::encode_string(&cose),
        },
    })
}

pub fn verify_receipt_credential(vc: &DeliveryReceiptCredential) -> Result<(), CoseError> {
    verify_receipt_credential_with_policy(vc, None, None, false)
}

/// Verifies a `DeliveryReceiptCredential` (signature, `@context`, `type`, `verificationMethod`,
/// subject completeness, optional `receipt_level`, and optional `expected_issuer_did`).
pub fn verify_receipt_credential_with_issuer(
    vc: &DeliveryReceiptCredential,
    expected_issuer_did: Option<&DidJwk>,
) -> Result<(), CoseError> {
    verify_receipt_credential_with_policy(vc, expected_issuer_did, None, false)
}

/// Verifies a `DeliveryReceiptCredential` enforcing an optional `AgilityPolicy`.
/// When `require_mint` is true (e.g., fresh `/inbox/ack` acceptance), `verify-only`
/// algorithms such as ES256 under `gov-pqc-2027` are rejected.
pub fn verify_receipt_credential_with_policy(
    vc: &DeliveryReceiptCredential,
    expected_issuer_did: Option<&DidJwk>,
    agility_policy: Option<&AgilityPolicy>,
    require_mint: bool,
) -> Result<(), CoseError> {
    if !vc
        .context
        .iter()
        .any(|c| c == "https://www.w3.org/ns/credentials/v2")
    {
        return Err(CoseError::Malformed("invalid @context".into()));
    }
    if vc.vc_type.len() != 2
        || vc.valid_from.is_empty()
        || vc.proof.created != vc.valid_from
        || vc.evidence.as_ref().is_some_and(|e| !e.is_object())
    {
        return Err(CoseError::Malformed("invalid receipt metadata".into()));
    }
    let Some(receipt_type) = vc.vc_type.get(1).map(String::as_str) else {
        return Err(CoseError::Malformed("invalid VC type".into()));
    };
    if vc.vc_type.first().map(String::as_str) != Some("VerifiableCredential")
        || !matches!(
            receipt_type,
            "SubmissionReceiptCredential"
                | "RelayDeliveryReceiptCredential"
                | "RecipientReceiptCredential"
                | COMPLIANCE_RECEIPT_VC_TYPE
        )
    {
        return Err(CoseError::Malformed("invalid VC type".into()));
    }
    if let Some(expected) = expected_issuer_did
        && &vc.issuer != expected
    {
        return Err(CoseError::InvalidSignature);
    }
    let Some(subject_map) = vc.credential_subject.as_object() else {
        return Err(CoseError::Malformed("invalid credentialSubject".into()));
    };
    validate_receipt_subject(receipt_type, subject_map)?;
    if vc.proof.proof_type != "CoseSign1Proof2024" {
        return Err(CoseError::Malformed("unsupported proof type".into()));
    }
    if vc.proof.verification_method != format!("{}#root", vc.issuer) {
        return Err(CoseError::InvalidSignature);
    }

    let mut obj = serde_json::Map::new();
    obj.insert(
        "@context".into(),
        serde_json::to_value(&vc.context).unwrap(),
    );
    obj.insert("type".into(), serde_json::to_value(&vc.vc_type).unwrap());
    obj.insert("issuer".into(), serde_json::to_value(&vc.issuer).unwrap());
    obj.insert(
        "validFrom".into(),
        serde_json::to_value(&vc.valid_from).unwrap(),
    );
    obj.insert("credentialSubject".into(), vc.credential_subject.clone());
    if let Some(ev) = &vc.evidence {
        obj.insert("evidence".into(), ev.clone());
    }
    let expected_payload = serde_json::to_vec(&canonicalize_json(&Value::Object(obj)))
        .map_err(|e| CoseError::Malformed(e.to_string()))?;

    let cose = Base64UrlUnpadded::decode_vec(&vc.proof.proof_value)
        .map_err(|_| CoseError::InvalidSignature)?;
    let pub_jwk = vc.issuer.decode_public_jwk()?;
    let verified = verify_cose_sign1(&cose, &pub_jwk, &[])?;
    let alg_name = receipt_alg_name(verified.alg)
        .ok_or_else(|| CoseError::UnsupportedAlg(format!("alg {}", verified.alg)))?;
    if let Some(policy) = agility_policy {
        let state = policy.effective_algorithm_state(alg_name);
        let permitted = if require_mint {
            state.can_mint()
        } else {
            state.can_verify()
        };
        if !permitted {
            return Err(CoseError::UnsupportedAlg(format!(
                "receipt algorithm {alg_name} denied by active agility policy"
            )));
        }
    }
    if verified.payload != expected_payload {
        return Err(CoseError::InvalidSignature);
    }
    Ok(())
}

/// Issue a signed `ComplianceReceiptCredential` binding the receipt to an exact
/// ruleset version, schemas, evidence bundle manifest SHA-256, and attestation stage.
pub fn issue_compliance_receipt_credential<S: CoseSigner + ?Sized>(
    subject: &ComplianceReceiptSubject,
    issuer: &S,
    created_iso: &str,
    evidence: Option<Value>,
) -> Result<DeliveryReceiptCredential, CoseError> {
    let subject_val =
        serde_json::to_value(subject).map_err(|e| CoseError::Malformed(e.to_string()))?;
    let subject_map = subject_val.as_object().ok_or_else(|| {
        CoseError::Malformed("compliance receipt subject must be an object".into())
    })?;
    validate_compliance_subject(subject_map)?;
    issue_receipt_credential(
        COMPLIANCE_RECEIPT_VC_TYPE,
        subject_val,
        issuer,
        created_iso,
        evidence,
    )
}

/// Verify a `ComplianceReceiptCredential` and return its strongly typed subject.
pub fn verify_compliance_receipt_credential(
    vc: &DeliveryReceiptCredential,
    expected_issuer_did: Option<&DidJwk>,
    agility_policy: Option<&AgilityPolicy>,
    require_mint: bool,
) -> Result<ComplianceReceiptSubject, CoseError> {
    if vc.vc_type.get(1).map(String::as_str) != Some(COMPLIANCE_RECEIPT_VC_TYPE) {
        return Err(CoseError::Malformed(
            "expected ComplianceReceiptCredential VC type".into(),
        ));
    }
    verify_receipt_credential_with_policy(vc, expected_issuer_did, agility_policy, require_mint)?;
    let subject_map = vc
        .credential_subject
        .as_object()
        .ok_or_else(|| CoseError::Malformed("invalid credentialSubject".into()))?;
    validate_compliance_subject(subject_map)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqcTimestampEvidence {
    pub token: String,
    pub hash_alg: String,
    pub gen_time: String,
    pub tsa_did: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rfc3161_req_b64u: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_oid: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqcTimestampPayload {
    pub schema: String,
    pub hash_alg: String,
    pub message_imprint_hex: String,
    pub gen_time: String,
    pub tsa_did: String,
    pub rfc3161_req_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_oid: Option<String>,
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + content.len());
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(content);
    out
}

/// Encodes an RFC 3161 `TimeStampReq` (`SEQUENCE { version 1, MessageImprint, nonce?, certReq TRUE }`) in DER.
pub fn build_rfc3161_timestamp_req(
    digest: &[u8],
    hash_alg: &str,
    nonce: Option<&[u8]>,
) -> Result<Vec<u8>, CoseError> {
    let (oid, expected_len): (&[u8], usize) = match hash_alg {
        "sha-256" => (
            &[
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
            ],
            32,
        ),
        "sha-384" => (
            &[
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
            ],
            48,
        ),
        other => return Err(CoseError::UnsupportedAlg(other.into())),
    };
    if digest.len() != expected_len {
        return Err(CoseError::Malformed(format!(
            "expected {expected_len}-byte digest for {hash_alg}, got {}",
            digest.len()
        )));
    }
    let mut alg_inner = Vec::with_capacity(oid.len() + 2);
    alg_inner.extend_from_slice(oid);
    alg_inner.extend_from_slice(&[0x05, 0x00]); // NULL
    let alg_id = der_tlv(0x30, &alg_inner);

    let mut imprint_inner = Vec::new();
    imprint_inner.extend_from_slice(&alg_id);
    imprint_inner.extend_from_slice(&der_tlv(0x04, digest));
    let msg_imprint = der_tlv(0x30, &imprint_inner);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x02, 0x01, 0x01]); // version = 1
    body.extend_from_slice(&msg_imprint);
    if let Some(n) = nonce
        && !n.is_empty()
    {
        let n = &n[n.iter().position(|b| *b != 0).unwrap_or(n.len() - 1)..];
        let mut int_bytes = Vec::with_capacity(n.len() + 1);
        if (n[0] & 0x80) != 0 {
            int_bytes.push(0x00);
        }
        int_bytes.extend_from_slice(n);
        body.extend_from_slice(&der_tlv(0x02, &int_bytes));
    }
    body.extend_from_slice(&[0x01, 0x01, 0xff]); // certReq = TRUE
    Ok(der_tlv(0x30, &body))
}

pub fn compute_receipt_canonical_digest(
    context: &[String],
    vc_type: &[String],
    issuer: &DidJwk,
    valid_from: &str,
    subject: &Value,
    hash_alg: &str,
) -> Result<Vec<u8>, CoseError> {
    let target = serde_json::json!({
        "@context": context,
        "type": vc_type,
        "issuer": issuer,
        "validFrom": valid_from,
        "credentialSubject": subject,
    });
    let bytes = serde_json::to_vec(&canonicalize_json(&target))
        .map_err(|e| CoseError::Malformed(e.to_string()))?;
    match hash_alg {
        "sha-256" => Ok(Sha256::digest(&bytes).to_vec()),
        "sha-384" => Ok(Sha384::digest(&bytes).to_vec()),
        other => Err(CoseError::UnsupportedAlg(other.into())),
    }
}

fn check_tsa_time(value: &str) -> Result<u64, CoseError> {
    let invalid = || CoseError::Malformed("invalid TSA time".into());
    if !value.is_ascii() || !matches!(value.len(), 20 | 22..=24) || !value.ends_with('Z') {
        return Err(invalid());
    }
    let ms = crate::delegation::parse_rfc3339_utc_ms(value)?;
    let canonical = crate::delegation::format_rfc3339_utc_ms(ms);
    if canonical[..19] != value[..19] || (value.len() > 20 && value.as_bytes()[19] != b'.') {
        return Err(invalid());
    }
    Ok(ms)
}

pub fn issue_pqc_timestamp_token<S: CoseSigner + ?Sized>(
    message_imprint: &[u8],
    hash_alg: &str,
    tsa: &S,
    gen_time: &str,
    policy_oid: Option<&str>,
) -> Result<PqcTimestampEvidence, CoseError> {
    check_tsa_time(gen_time)?;
    let rfc3161_req = build_rfc3161_timestamp_req(message_imprint, hash_alg, None)?;
    let req_sha256 = hex::encode(Sha256::digest(&rfc3161_req));
    let payload_obj = PqcTimestampPayload {
        schema: "sorane.timestamp.pqc.v1".into(),
        hash_alg: hash_alg.into(),
        message_imprint_hex: hex::encode(message_imprint),
        gen_time: gen_time.into(),
        tsa_did: tsa.did().as_str().to_string(),
        rfc3161_req_sha256: req_sha256,
        policy_oid: policy_oid.map(ToString::to_string),
    };
    let val =
        serde_json::to_value(&payload_obj).map_err(|e| CoseError::Malformed(e.to_string()))?;
    let bytes = serde_json::to_vec(&canonicalize_json(&val))
        .map_err(|e| CoseError::Malformed(e.to_string()))?;
    let kid = format!("{}#tsa", tsa.did());
    let cose = sign_cose_sign1(&bytes, tsa, &kid, &[], vec![])?;
    Ok(PqcTimestampEvidence {
        token: Base64UrlUnpadded::encode_string(&cose),
        hash_alg: hash_alg.into(),
        gen_time: gen_time.into(),
        tsa_did: tsa.did().as_str().to_string(),
        rfc3161_req_b64u: Some(Base64UrlUnpadded::encode_string(&rfc3161_req)),
        policy_oid: policy_oid.map(ToString::to_string),
    })
}

pub fn verify_pqc_timestamp_token(
    evidence: &PqcTimestampEvidence,
    expected_digest: &[u8],
    expected_tsa_did: Option<&DidJwk>,
) -> Result<(), CoseError> {
    verify_pqc_timestamp_token_with_policy(evidence, expected_digest, expected_tsa_did, None)
}

pub fn verify_pqc_timestamp_token_with_policy(
    evidence: &PqcTimestampEvidence,
    expected_digest: &[u8],
    expected_tsa_did: Option<&DidJwk>,
    agility_policy: Option<&AgilityPolicy>,
) -> Result<(), CoseError> {
    let tsa_did: DidJwk = evidence
        .tsa_did
        .parse()
        .map_err(|_| CoseError::InvalidSignature)?;
    check_tsa_time(&evidence.gen_time)?;
    if expected_tsa_did != Some(&tsa_did) {
        return Err(CoseError::InvalidSignature);
    }
    if let Some(policy) = agility_policy {
        let strict_pqc = !policy.effective_algorithm_state("ES256").can_mint()
            || policy.min_quantum_security_level >= 3;
        if strict_pqc && evidence.hash_alg != "sha-384" {
            return Err(CoseError::UnsupportedAlg(format!(
                "timestamp digest {} denied by active agility policy",
                evidence.hash_alg
            )));
        }
    }
    let pub_jwk = tsa_did.decode_public_jwk()?;
    let cose =
        Base64UrlUnpadded::decode_vec(&evidence.token).map_err(|_| CoseError::InvalidSignature)?;
    let verified = verify_cose_sign1(&cose, &pub_jwk, &[])?;
    let alg_name = receipt_alg_name(verified.alg)
        .ok_or_else(|| CoseError::UnsupportedAlg(format!("alg {}", verified.alg)))?;
    if let Some(policy) = agility_policy
        && !policy.effective_algorithm_state(alg_name).can_mint()
    {
        return Err(CoseError::UnsupportedAlg(format!(
            "timestamp signing algorithm {alg_name} denied by active agility policy"
        )));
    }
    let payload: PqcTimestampPayload = serde_json::from_slice(&verified.payload)
        .map_err(|e| CoseError::Malformed(e.to_string()))?;
    let request = build_rfc3161_timestamp_req(expected_digest, &evidence.hash_alg, None)?;
    if evidence.rfc3161_req_b64u.as_deref() != Some(&Base64UrlUnpadded::encode_string(&request))
        || payload.rfc3161_req_sha256 != hex::encode(Sha256::digest(&request))
        || payload.policy_oid != evidence.policy_oid
        || payload.schema != "sorane.timestamp.pqc.v1"
        || payload.tsa_did != evidence.tsa_did
        || payload.gen_time != evidence.gen_time
        || payload.hash_alg != evidence.hash_alg
        || payload.message_imprint_hex != hex::encode(expected_digest)
    {
        return Err(CoseError::InvalidSignature);
    }
    Ok(())
}

pub fn verify_receipt_timestamp_evidence(
    vc: &DeliveryReceiptCredential,
    expected_tsa_did: Option<&DidJwk>,
    expected_issuer_did: Option<&DidJwk>,
    agility_policy: Option<&AgilityPolicy>,
) -> Result<(), CoseError> {
    let ts_val = vc
        .evidence
        .as_ref()
        .and_then(|e| e.get("pqc_timestamp"))
        .ok_or_else(|| CoseError::Malformed("missing pqc_timestamp".into()))?;
    let ts: PqcTimestampEvidence =
        serde_json::from_value(ts_val.clone()).map_err(|e| CoseError::Malformed(e.to_string()))?;
    verify_receipt_credential_with_policy(vc, expected_issuer_did, agility_policy, false)?;
    let tsa_ms = check_tsa_time(&ts.gen_time)?;
    let valid_from_ms = crate::delegation::parse_rfc3339_utc_ms(&vc.valid_from)?;
    if tsa_ms < valid_from_ms {
        return Err(CoseError::Malformed(
            "timestamp gen_time predates receipt validFrom".into(),
        ));
    }
    let digest = compute_receipt_canonical_digest(
        &vc.context,
        &vc.vc_type,
        &vc.issuer,
        &vc.valid_from,
        &vc.credential_subject,
        &ts.hash_alg,
    )?;
    verify_pqc_timestamp_token_with_policy(&ts, &digest, expected_tsa_did, agility_policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cose::{Es256SigningKeyPair, SigningKeyPair};

    #[test]
    fn receipt_vc_issue_verify_and_reject_tampering() {
        let issuer = Es256SigningKeyPair::generate().unwrap();
        let other = Es256SigningKeyPair::generate().unwrap();
        let mut vc = issue_receipt_credential(
            "SubmissionReceiptCredential",
            serde_json::json!({ "envelope_id": "a".repeat(64), "submitted_at": 1000 }),
            &issuer,
            "2026-12-02T00:00:00Z",
            None,
        )
        .unwrap();
        assert!(verify_receipt_credential(&vc).is_ok());
        assert!(verify_receipt_credential_with_issuer(&vc, Some(&issuer.did)).is_ok());
        assert!(verify_receipt_credential_with_issuer(&vc, Some(&other.did)).is_err());

        vc.credential_subject =
            serde_json::json!({ "envelope_id": "a".repeat(64), "submitted_at": 9999 });
        assert!(verify_receipt_credential(&vc).is_err());
    }

    #[test]
    fn shared_wire_contracts() {
        let mut doc: send_types::WellKnownSendDescriptor = serde_json::from_str(include_str!(
            "../../../test/fixtures/organization-well-known.json"
        ))
        .unwrap();
        crate::cose::verify_well_known_descriptor(&doc).unwrap();
        doc.departments[0].display_name = Some("changed".into());
        assert!(crate::cose::verify_well_known_descriptor(&doc).is_err());

        let case: Value =
            serde_json::from_str(include_str!("../../../test/fixtures/receipt-wire.json")).unwrap();
        let vc: DeliveryReceiptCredential =
            serde_json::from_value(case["receipt"].clone()).unwrap();
        verify_receipt_credential(&vc).unwrap();
        for change in case["changes"].as_array().unwrap() {
            let mut raw = case["receipt"].clone();
            let path = change[0].as_str().unwrap();
            let (parent, key) = match path.split_once('.') {
                Some((p, k)) => (&mut raw[p], k),
                None => (&mut raw, path),
            };
            parent[key] = change[1].clone();
            if let Ok(changed) = serde_json::from_value(raw) {
                assert!(
                    verify_receipt_credential_with_issuer(&changed, Some(&vc.issuer)).is_err(),
                    "{path}"
                );
            }
        }
    }

    #[test]
    fn shared_receipt_verification_contract() {
        let vectors: Vec<Value> = serde_json::from_str(include_str!(
            "../../../test/fixtures/receipt-verification.json"
        ))
        .unwrap();
        let issuer = Es256SigningKeyPair::generate().unwrap();
        for case in vectors {
            let vc = issue_receipt_credential(
                case["type"].as_str().unwrap(),
                case["subject"].clone(),
                &issuer,
                "2026-12-02T00:00:00Z",
                None,
            )
            .unwrap();
            assert_eq!(
                verify_receipt_credential_with_issuer(&vc, Some(&issuer.did)).is_ok(),
                case["valid"].as_bool().unwrap(),
                "{case}"
            );
        }
    }

    #[test]
    fn receipt_vc_validates_receipt_level_and_aliases() {
        let issuer = Es256SigningKeyPair::generate().unwrap();
        for level in ["principal_confirmed", "agent_intake", "agent_accepted"] {
            let vc = issue_receipt_credential(
                "RecipientReceiptCredential",
                serde_json::json!({
                    "id": issuer.did,
                    "envelope_id": "b".repeat(64),
                    "receipt_level": level,
                }),
                &issuer,
                "2026-12-02T00:00:00Z",
                None,
            )
            .unwrap();
            assert!(verify_receipt_credential_with_issuer(&vc, Some(&issuer.did)).is_ok());
        }
        let invalid = issue_receipt_credential(
            "RecipientReceiptCredential",
            serde_json::json!({
                "id": issuer.did,
                "envelope_id": "b".repeat(64),
                "receipt_level": "principal_accepted",
            }),
            &issuer,
            "2026-12-02T00:00:00Z",
            None,
        )
        .unwrap();
        assert!(verify_receipt_credential(&invalid).is_err());

        // Under gov-pqc-2027, ES256 receipt passes historical verify (require_mint=false)
        // but fails fresh acceptance (require_mint=true).
        let gov = AgilityPolicy::parse("gov-pqc-2027").unwrap();
        let es_vc = issue_receipt_credential(
            "RecipientReceiptCredential",
            serde_json::json!({
                "id": issuer.did,
                "envelope_id": "b".repeat(64),
                "receipt_level": "principal_confirmed",
            }),
            &issuer,
            "2026-12-02T00:00:00Z",
            None,
        )
        .unwrap();
        assert!(
            verify_receipt_credential_with_policy(&es_vc, Some(&issuer.did), Some(&gov), false)
                .is_ok()
        );
        assert!(
            verify_receipt_credential_with_policy(&es_vc, Some(&issuer.did), Some(&gov), true)
                .is_err()
        );
    }

    #[test]
    fn receipt_vc_issue_and_verify_with_ml_dsa_87() {
        let issuer = SigningKeyPair::generate_ml_dsa_87().unwrap();
        let vc = issue_receipt_credential(
            "SubmissionReceiptCredential",
            serde_json::json!({ "envelope_id": "c".repeat(64) }),
            &issuer,
            "2026-12-07T00:00:00Z",
            None,
        )
        .unwrap();
        assert!(verify_receipt_credential_with_issuer(&vc, Some(issuer.did())).is_ok());
    }

    #[test]
    fn rfc3161_der_and_pqc_timestamp_evidence_roundtrip() {
        let issuer = SigningKeyPair::generate_ml_dsa_65().unwrap();
        let tsa = SigningKeyPair::generate_ml_dsa_87().unwrap();
        let es_tsa = SigningKeyPair::generate_es256().unwrap();
        let gov = AgilityPolicy::parse("gov-pqc-2027").unwrap();
        let subject = serde_json::json!({ "envelope_id": "d".repeat(64), "status": "received" });
        let digest = compute_receipt_canonical_digest(
            &["https://www.w3.org/ns/credentials/v2".to_string()],
            &[
                "VerifiableCredential".to_string(),
                "SubmissionReceiptCredential".to_string(),
            ],
            issuer.did(),
            "2026-12-19T00:00:00Z",
            &subject,
            "sha-384",
        )
        .unwrap();
        assert_eq!(digest.len(), 48);

        let der = build_rfc3161_timestamp_req(&digest, "sha-384", Some(&[0x01, 0x02])).unwrap();
        assert_eq!(der[0], 0x30); // ASN.1 DER SEQUENCE

        let ts = issue_pqc_timestamp_token(
            &digest,
            "sha-384",
            &tsa,
            "2026-12-19T00:00:01Z",
            Some("1.3.6.1.4.1.99999.1"),
        )
        .unwrap();
        assert!(verify_pqc_timestamp_token(&ts, &digest, Some(tsa.did())).is_ok());
        assert!(
            verify_pqc_timestamp_token_with_policy(&ts, &digest, Some(tsa.did()), Some(&gov))
                .is_ok()
        );

        // Policy rejects ES256 and sha-256 downgrades under gov-pqc-2027
        let es_ts =
            issue_pqc_timestamp_token(&digest, "sha-384", &es_tsa, "2026-12-19T00:00:01Z", None)
                .unwrap();
        assert!(
            verify_pqc_timestamp_token_with_policy(&es_ts, &digest, Some(es_tsa.did()), Some(&gov))
                .is_err()
        );
        let d256 = compute_receipt_canonical_digest(
            &["https://www.w3.org/ns/credentials/v2".to_string()],
            &[
                "VerifiableCredential".to_string(),
                "SubmissionReceiptCredential".to_string(),
            ],
            issuer.did(),
            "2026-12-19T00:00:00Z",
            &subject,
            "sha-256",
        )
        .unwrap();
        let sha256_ts =
            issue_pqc_timestamp_token(&d256, "sha-256", &tsa, "2026-12-19T00:00:01Z", None)
                .unwrap();
        assert!(
            verify_pqc_timestamp_token_with_policy(&sha256_ts, &d256, Some(tsa.did()), Some(&gov))
                .is_err()
        );

        assert!(verify_pqc_timestamp_token(&ts, &digest, None).is_err());
        assert!(check_tsa_time("2026-02-30T00:00:00Z").is_err());
        let mut changed = ts.clone();
        changed.rfc3161_req_b64u = None;
        assert!(verify_pqc_timestamp_token(&changed, &digest, Some(tsa.did())).is_err());
        changed = ts.clone();
        changed.policy_oid = None;
        assert!(verify_pqc_timestamp_token(&changed, &digest, Some(tsa.did())).is_err());
        let evidence = serde_json::json!({ "pqc_timestamp": ts });
        let vc = issue_receipt_credential(
            "SubmissionReceiptCredential",
            subject.clone(),
            &issuer,
            "2026-12-19T00:00:00Z",
            Some(evidence),
        )
        .unwrap();
        assert!(verify_receipt_credential_with_issuer(&vc, Some(issuer.did())).is_ok());
        assert!(
            verify_receipt_timestamp_evidence(&vc, Some(tsa.did()), Some(issuer.did()), Some(&gov))
                .is_ok()
        );

        // Timestamp predating receipt validFrom must be rejected
        let early_ts =
            issue_pqc_timestamp_token(&digest, "sha-384", &tsa, "2026-12-18T23:59:59Z", None)
                .unwrap();
        let early_vc = issue_receipt_credential(
            "SubmissionReceiptCredential",
            subject,
            &issuer,
            "2026-12-19T00:00:00Z",
            Some(serde_json::json!({ "pqc_timestamp": early_ts })),
        )
        .unwrap();
        assert!(
            verify_receipt_timestamp_evidence(
                &early_vc,
                Some(tsa.did()),
                Some(issuer.did()),
                Some(&gov)
            )
            .is_err()
        );

        let mut wrong_digest = digest.clone();
        wrong_digest[0] ^= 0xff;
        assert!(verify_pqc_timestamp_token(&ts, &wrong_digest, Some(tsa.did())).is_err());
    }

    #[test]
    fn compliance_receipt_credential_enforces_stage_separation_and_pqc_binding() {
        use crate::cose::SigningKeyPair;
        use send_types::{ComplianceRulesetBinding, ComplianceSchemaBinding};

        let issuer = SigningKeyPair::generate_ml_dsa_87().unwrap();
        let policy = AgilityPolicy::cnsa2_strict();
        let manifest_sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let profile_sha = "e13a0a389274f6616732b6b84d929394b566b5ff6b957f972ad8cdd7627b9f7a";
        let schema_sha = "0278f88e77ad8cecc1b80d7e4b93db86263a46feae474c49ad7e28db3bef20bc";
        let sdr_schema_sha = "0bd2d1699d5f4d263a69123ef04ec1b68e98ae5b3221a681ece2e419d4c8ff70";

        let base_ruleset = ComplianceRulesetBinding {
            regime: "fedramp-cr26".into(),
            baseline: "CR26".into(),
            release: "CR26.v33".into(),
            version: "33".into(),
            profile: "20x-a".into(),
            profile_sha256: profile_sha.into(),
            schema_url:
                "https://www.fedramp.gov/2026/sources/CR26.v33/fedramp-consolidated-rules.schema.json"
                    .into(),
            schema_sha256: schema_sha.into(),
        };

        // 1. Received stage allows empty verified_schemas and validation_passed = false.
        let received_subject = ComplianceReceiptSubject {
            id: Some(issuer.did().as_str().into()),
            envelope_id: "env-cr26-001".into(),
            submission_id: "sub-cr26-001".into(),
            evidence_bundle_manifest_sha256: manifest_sha.into(),
            ruleset: base_ruleset.clone(),
            verified_schemas: vec![],
            validation_passed: false,
            validation_report_sha256: None,
            attested_stage: ComplianceAttestationStage::Received,
            recipient_did: Some(issuer.did().as_str().into()),
            sender_did: None,
            verified_at: Some(1_798_718_400),
        };
        let received_vc = issue_compliance_receipt_credential(
            &received_subject,
            &issuer,
            "2026-12-31T12:00:00Z",
            None,
        )
        .expect("issue received compliance receipt");
        let parsed_r = verify_compliance_receipt_credential(
            &received_vc,
            Some(issuer.did()),
            Some(&policy),
            true,
        )
        .expect("verify received compliance receipt");
        assert_eq!(
            parsed_r.attested_stage,
            ComplianceAttestationStage::Received
        );
        assert!(!parsed_r.validation_passed);

        // 2. Verified stage requires non-empty verified_schemas.
        let mut bad_verified = received_subject.clone();
        bad_verified.attested_stage = ComplianceAttestationStage::Verified;
        assert!(
            issue_compliance_receipt_credential(
                &bad_verified,
                &issuer,
                "2026-12-31T12:00:00Z",
                None
            )
            .is_err()
        );

        // 3. FormallySubmitted requires validation_passed = true.
        let mut bad_formal = bad_verified.clone();
        bad_formal.attested_stage = ComplianceAttestationStage::FormallySubmitted;
        bad_formal.verified_schemas = vec![ComplianceSchemaBinding {
            role: "sdr".into(),
            url: "https://fedramp.gov/schemas/fedramp-security-decision-record-schema-2026-06-24.json"
                .into(),
            sha256: sdr_schema_sha.into(),
        }];
        assert!(
            issue_compliance_receipt_credential(&bad_formal, &issuer, "2026-12-31T12:00:00Z", None)
                .is_err()
        );

        // 4. Valid FormallySubmitted passes issuance, verification, and rejects tampering.
        let mut good_formal = bad_formal;
        good_formal.validation_passed = true;
        let formal_vc = issue_compliance_receipt_credential(
            &good_formal,
            &issuer,
            "2026-12-31T12:01:00Z",
            None,
        )
        .expect("issue formally submitted receipt");
        let parsed_f = verify_compliance_receipt_credential(
            &formal_vc,
            Some(issuer.did()),
            Some(&policy),
            true,
        )
        .expect("verify formally submitted receipt");
        assert_eq!(
            parsed_f.attested_stage,
            ComplianceAttestationStage::FormallySubmitted
        );

        let mut tampered = formal_vc;
        tampered.credential_subject["ruleset"]["version"] = serde_json::json!("32");
        assert!(
            verify_compliance_receipt_credential(
                &tampered,
                Some(issuer.did()),
                Some(&policy),
                true
            )
            .is_err()
        );

        // 5. Invalid SHA-256 hex rejected.
        let mut bad_hex = received_subject;
        bad_hex.evidence_bundle_manifest_sha256 = "not-a-sha256".into();
        assert!(
            issue_compliance_receipt_credential(&bad_hex, &issuer, "2026-12-31T12:00:00Z", None)
                .is_err()
        );
    }
}
