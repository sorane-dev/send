// SPDX-License-Identifier: MIT OR Apache-2.0
//! eDelivery Verifiable Credentials (W3C VC v2.0 + CoseSign1Proof2024).

use crate::cose::{CoseError, CoseSigner, sign_cose_sign1, verify_cose_sign1};
use base64ct::{Base64UrlUnpadded, Encoding};
use send_types::{DeliveryReceiptCredential, DidJwk, ReceiptLevel, ReceiptProof};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha384};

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
    verify_receipt_credential_with_issuer(vc, None)
}

/// Verifies a `DeliveryReceiptCredential` (signature, `@context`, `type`, `verificationMethod`,
/// optional `receipt_level`, and optional `expected_issuer_did`).
pub fn verify_receipt_credential_with_issuer(
    vc: &DeliveryReceiptCredential,
    expected_issuer_did: Option<&DidJwk>,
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
    if vc.vc_type.first().map(String::as_str) != Some("VerifiableCredential")
        || !matches!(
            vc.vc_type.get(1).map(String::as_str),
            Some(
                "SubmissionReceiptCredential"
                    | "RelayDeliveryReceiptCredential"
                    | "RecipientReceiptCredential"
            )
        )
    {
        return Err(CoseError::Malformed("invalid VC type".into()));
    }
    if let Some(expected) = expected_issuer_did
        && &vc.issuer != expected
    {
        return Err(CoseError::InvalidSignature);
    }
    if !vc.credential_subject.is_object() {
        return Err(CoseError::Malformed("invalid credentialSubject".into()));
    }
    if let Some(level_val) = vc.credential_subject.get("receipt_level")
        && serde_json::from_value::<ReceiptLevel>(level_val.clone()).is_err()
    {
        return Err(CoseError::Malformed("invalid receipt_level".into()));
    }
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
    if verified.payload != expected_payload {
        return Err(CoseError::InvalidSignature);
    }
    Ok(())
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
                "envelope_id": "b".repeat(64),
                "receipt_level": "principal_accepted",
            }),
            &issuer,
            "2026-12-02T00:00:00Z",
            None,
        )
        .unwrap();
        assert!(verify_receipt_credential(&invalid).is_err());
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
            subject,
            &issuer,
            "2026-12-19T00:00:00Z",
            Some(evidence),
        )
        .unwrap();
        assert!(verify_receipt_credential_with_issuer(&vc, Some(issuer.did())).is_ok());

        let mut wrong_digest = digest.clone();
        wrong_digest[0] ^= 0xff;
        assert!(verify_pqc_timestamp_token(&ts, &wrong_digest, Some(tsa.did())).is_err());
    }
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

fn check_tsa_time(value: &str) -> Result<(), CoseError> {
    let invalid = || CoseError::Malformed("invalid TSA time".into());
    if !value.is_ascii() || !matches!(value.len(), 20 | 22..=24) || !value.ends_with('Z') {
        return Err(invalid());
    }
    let ms = crate::delegation::parse_rfc3339_utc_ms(value)?;
    let canonical = crate::delegation::format_rfc3339_utc_ms(ms);
    if canonical[..19] != value[..19] || (value.len() > 20 && value.as_bytes()[19] != b'.') {
        return Err(invalid());
    }
    Ok(())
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
    let tsa_did: DidJwk = evidence
        .tsa_did
        .parse()
        .map_err(|_| CoseError::InvalidSignature)?;
    check_tsa_time(&evidence.gen_time)?;
    if expected_tsa_did != Some(&tsa_did) {
        return Err(CoseError::InvalidSignature);
    }
    let pub_jwk = tsa_did.decode_public_jwk()?;
    let cose =
        Base64UrlUnpadded::decode_vec(&evidence.token).map_err(|_| CoseError::InvalidSignature)?;
    let verified = verify_cose_sign1(&cose, &pub_jwk, &[])?;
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
