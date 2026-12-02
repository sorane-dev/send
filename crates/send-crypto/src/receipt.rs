// SPDX-License-Identifier: MIT OR Apache-2.0
//! eDelivery Verifiable Credentials (W3C VC v2.0 + CoseSign1Proof2024).

use crate::cose::{CoseError, Es256SigningKeyPair, sign_cose_sign1, verify_cose_sign1};
use base64ct::{Base64UrlUnpadded, Encoding};
use send_types::{DeliveryReceiptCredential, ReceiptProof};
use serde_json::Value;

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

pub fn issue_receipt_credential(
    receipt_type: &str,
    subject: Value,
    issuer: &Es256SigningKeyPair,
    created_iso: &str,
    evidence: Option<Value>,
) -> Result<DeliveryReceiptCredential, CoseError> {
    let verification_method = format!("{}#root", issuer.did);
    let unsigned = serde_json::json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential", receipt_type],
        "issuer": issuer.did,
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
        issuer: issuer.did.clone(),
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
    if !vc
        .context
        .iter()
        .any(|c| c == "https://www.w3.org/ns/credentials/v2")
    {
        return Err(CoseError::Malformed("invalid @context".into()));
    }
    if vc.vc_type.first().map(String::as_str) != Some("VerifiableCredential")
        || vc.vc_type.len() < 2
    {
        return Err(CoseError::Malformed("invalid VC type".into()));
    }
    if vc.proof.proof_type != "CoseSign1Proof2024" {
        return Err(CoseError::Malformed("unsupported proof type".into()));
    }
    if !vc
        .proof
        .verification_method
        .starts_with(&format!("{}#", vc.issuer))
    {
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

    #[test]
    fn receipt_vc_issue_verify_and_reject_tampering() {
        let issuer = Es256SigningKeyPair::generate().unwrap();
        let mut vc = issue_receipt_credential(
            "SubmissionReceiptCredential",
            serde_json::json!({ "envelope_id": "a".repeat(64), "submitted_at": 1000 }),
            &issuer,
            "2026-12-02T00:00:00Z",
            None,
        )
        .unwrap();
        assert!(verify_receipt_credential(&vc).is_ok());

        vc.credential_subject =
            serde_json::json!({ "envelope_id": "a".repeat(64), "submitted_at": 9999 });
        assert!(verify_receipt_credential(&vc).is_err());
    }
}
