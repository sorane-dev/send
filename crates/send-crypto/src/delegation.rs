// SPDX-License-Identifier: MIT OR Apache-2.0
//! Profile E: AI Agent Delegation (AgentDelegationCredential), Human-in-the-Loop
//! ApprovalAttestation, and Tamper-Evident Audit Log Hash Chain (OrgOpenAuditEntry v2).

#[cfg(test)]
use crate::cose::Es256SigningKeyPair;
use crate::cose::{CoseError, CoseSigner, sign_cose_sign1, verify_cose_sign1};
use crate::mdoc::{
    DcqlClaimSpec, StatutoryBasis, VerifiedMdocDocument, is_individual_number_claim,
    validate_dcql_policy, verify_oid4vp_request_jwt,
};
use base64ct::{Base64UrlUnpadded, Encoding};
use send_types::{
    ActorRuntimeMeta, ActorType, AgentDelegationCredential, AgentDelegationSubject,
    ApprovalAttestation, DelegationConstraints, DelegationScope, DeliveryPayload, DidJwk, Digest32,
    EndpointManifest, EnvelopeId, ManifestSigningKey, OrgOpenAuditAction, OrgOpenAuditEntryV2,
    PublicJwk, ReceiptProof, SubmissionPolicy,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::str::FromStr;

pub const GENESIS_AUDIT_HASH: Digest32 = Digest32::from_bytes([0u8; 32]);
const MAX_REDELEGATION_CHAIN_LENGTH: u32 = 5;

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

pub fn canonical_json_bytes(val: &Value) -> Result<Vec<u8>, CoseError> {
    serde_json::to_vec(&canonicalize_json(val)).map_err(|e| CoseError::Malformed(e.to_string()))
}

fn sha256_digest(bytes: &[u8]) -> Digest32 {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let out = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    Digest32::from_bytes(arr)
}

/// Parse strict UTC RFC3339 timestamp (`YYYY-MM-DDTHH:MM:SS(.sss)?Z`) to epoch milliseconds.
pub fn parse_rfc3339_utc_ms(s: &str) -> Result<u64, CoseError> {
    let s = s
        .strip_suffix('Z')
        .ok_or_else(|| CoseError::Malformed("timestamp must end with Z".into()))?;
    let (date_part, time_full) = s
        .split_once('T')
        .ok_or_else(|| CoseError::Malformed("missing T separator".into()))?;
    let mut date_it = date_part.split('-');
    let year: i64 = date_it
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| CoseError::Malformed("invalid year".into()))?;
    let month: u32 = date_it
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| CoseError::Malformed("invalid month".into()))?;
    let day: u32 = date_it
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| CoseError::Malformed("invalid day".into()))?;
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => return Err(CoseError::Malformed("invalid calendar date".into())),
    };
    if date_it.next().is_some() || day == 0 || day > max_day {
        return Err(CoseError::Malformed("invalid calendar date".into()));
    }

    let (hms, frac_ms) = match time_full.split_once('.') {
        Some((t, frac)) => {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return Err(CoseError::Malformed("invalid fractional seconds".into()));
            }
            let padded = format!("{frac}000");
            let ms: u64 = padded[..3]
                .parse()
                .map_err(|_| CoseError::Malformed("invalid milliseconds".into()))?;
            (t, ms)
        }
        None => (time_full, 0u64),
    };
    let mut time_it = hms.split(':');
    let hour: u64 = time_it
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| CoseError::Malformed("invalid hour".into()))?;
    let min: u64 = time_it
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| CoseError::Malformed("invalid minute".into()))?;
    let sec: u64 = time_it
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| CoseError::Malformed("invalid second".into()))?;
    if time_it.next().is_some() || hour > 23 || min > 59 || sec > 59 {
        return Err(CoseError::Malformed("invalid wall time".into()));
    }

    // Howard Hinnant's civil-from-days inverse algorithm (days since 1970-01-01)
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return Err(CoseError::Malformed("pre-epoch timestamp".into()));
    }
    let total_secs = (days as u64)
        .checked_mul(86_400)
        .and_then(|v| v.checked_add(hour * 3600 + min * 60 + sec))
        .ok_or_else(|| CoseError::Malformed("timestamp overflow".into()))?;
    total_secs
        .checked_mul(1_000)
        .and_then(|v| v.checked_add(frac_ms))
        .ok_or_else(|| CoseError::Malformed("timestamp ms overflow".into()))
}

pub fn format_rfc3339_utc_ms(ms: u64) -> String {
    let sec = ms / 1_000;
    let days = (sec / 86_400) as i64;
    let sod = sec % 86_400;
    let (hh, mm, ss) = (sod / 3600, (sod % 3600) / 60, sod % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

pub fn compute_delegation_digest(vc: &AgentDelegationCredential) -> Result<Digest32, CoseError> {
    let val = serde_json::to_value(vc).map_err(|e| CoseError::Malformed(e.to_string()))?;
    let bytes = canonical_json_bytes(&val)?;
    Ok(sha256_digest(&bytes))
}

pub fn compute_effective_scopes(
    manifest_scopes: Option<&[DelegationScope]>,
    vc_scopes: &[DelegationScope],
) -> Vec<DelegationScope> {
    let mut seen = HashSet::new();
    let allowed: Option<HashSet<DelegationScope>> =
        manifest_scopes.map(|s| s.iter().copied().collect());
    let mut out = Vec::new();
    for &scope in vc_scopes {
        if let Some(ref set) = allowed
            && !set.contains(&scope)
        {
            continue;
        }
        if seen.insert(scope) {
            out.push(scope);
        }
    }
    out
}

pub fn matches_allowed_recipient(
    recipient_did: &str,
    recipient_aliases: &[&str],
    allowed_recipients: &[String],
) -> bool {
    if allowed_recipients.is_empty() {
        return true;
    }
    for pattern in allowed_recipients {
        if let Some(prefix) = pattern.strip_suffix('*') {
            if recipient_did.starts_with(prefix)
                || recipient_aliases.iter().any(|a| a.starts_with(prefix))
            {
                return true;
            }
        } else if recipient_did == pattern || recipient_aliases.iter().any(|a| *a == pattern) {
            return true;
        }
    }
    false
}

pub fn issue_delegation_credential<S: CoseSigner + ?Sized>(
    issuer: &S,
    subject: AgentDelegationSubject,
    id: Option<String>,
    valid_from_ms: u64,
    valid_until_ms: u64,
) -> Result<AgentDelegationCredential, CoseError> {
    if valid_until_ms <= valid_from_ms {
        return Err(CoseError::Malformed(
            "validUntil must be strictly greater than validFrom".into(),
        ));
    }
    if subject.scopes.is_empty() {
        return Err(CoseError::Malformed(
            "AgentDelegationCredential requires at least one scope".into(),
        ));
    }
    let valid_from = format_rfc3339_utc_ms(valid_from_ms);
    let valid_until = format_rfc3339_utc_ms(valid_until_ms);
    let verification_method = format!("{}#root", issuer.did());

    let mut obj = serde_json::Map::new();
    obj.insert(
        "@context".into(),
        serde_json::json!(["https://www.w3.org/ns/credentials/v2"]),
    );
    obj.insert(
        "type".into(),
        serde_json::json!(["VerifiableCredential", "AgentDelegationCredential"]),
    );
    if let Some(ref vc_id) = id {
        obj.insert("id".into(), Value::String(vc_id.clone()));
    }
    obj.insert("issuer".into(), Value::String(issuer.did().as_str().into()));
    obj.insert("validFrom".into(), Value::String(valid_from.clone()));
    obj.insert("validUntil".into(), Value::String(valid_until.clone()));
    obj.insert(
        "credentialSubject".into(),
        serde_json::to_value(&subject).map_err(|e| CoseError::Malformed(e.to_string()))?,
    );

    let payload = canonical_json_bytes(&Value::Object(obj))?;
    let cose = sign_cose_sign1(&payload, issuer, &verification_method, &[], vec![])?;

    Ok(AgentDelegationCredential {
        context: vec!["https://www.w3.org/ns/credentials/v2".into()],
        vc_type: vec![
            "VerifiableCredential".into(),
            "AgentDelegationCredential".into(),
        ],
        id,
        issuer: issuer.did().clone(),
        valid_from: valid_from.clone(),
        valid_until,
        credential_subject: subject,
        proof: ReceiptProof {
            proof_type: "CoseSign1Proof2024".into(),
            verification_method,
            created: valid_from,
            proof_value: Base64UrlUnpadded::encode_string(&cose),
        },
    })
}

#[derive(Clone, Debug)]
pub struct VerifiedDelegation {
    pub principal_did: DidJwk,
    pub actor_did: DidJwk,
    pub signing_key_id: String,
    pub actor_type: ActorType,
    pub agent_label: String,
    pub scopes: Vec<DelegationScope>,
    pub constraints: Option<DelegationConstraints>,
    pub min_manifest_seq: Option<u64>,
    pub digest: Digest32,
    pub valid_from_ms: u64,
    pub valid_until_ms: u64,
    pub depth: u32,
}

pub fn verify_delegation_credential(
    vc: &AgentDelegationCredential,
    now_ms: u64,
    expected_principal_did: Option<&DidJwk>,
    expected_actor_did: Option<&DidJwk>,
    expected_signing_key_id: Option<&str>,
) -> Result<VerifiedDelegation, CoseError> {
    verify_delegation_inner(
        vc,
        now_ms,
        expected_principal_did,
        expected_actor_did,
        expected_signing_key_id,
        0,
    )
}

fn verify_delegation_inner(
    vc: &AgentDelegationCredential,
    now_ms: u64,
    expected_principal_did: Option<&DidJwk>,
    expected_actor_did: Option<&DidJwk>,
    expected_signing_key_id: Option<&str>,
    chain_depth: u32,
) -> Result<VerifiedDelegation, CoseError> {
    if chain_depth > MAX_REDELEGATION_CHAIN_LENGTH {
        return Err(CoseError::Malformed("delegation_chain_too_deep".into()));
    }
    if !vc
        .context
        .iter()
        .any(|c| c == "https://www.w3.org/ns/credentials/v2")
    {
        return Err(CoseError::Malformed("invalid_context".into()));
    }
    if vc.vc_type.len() != 2
        || vc.vc_type[0] != "VerifiableCredential"
        || vc.vc_type[1] != "AgentDelegationCredential"
    {
        return Err(CoseError::Malformed("invalid_type".into()));
    }
    let valid_from_ms = parse_rfc3339_utc_ms(&vc.valid_from)?;
    let valid_until_ms = parse_rfc3339_utc_ms(&vc.valid_until)?;
    if valid_until_ms <= valid_from_ms {
        return Err(CoseError::Malformed("invalid_validity_window".into()));
    }
    if now_ms < valid_from_ms {
        return Err(CoseError::Malformed("delegation_not_yet_valid".into()));
    }
    if now_ms >= valid_until_ms {
        return Err(CoseError::Expired);
    }

    let subj = &vc.credential_subject;
    if subj.signing_key_id.is_empty() || subj.agent_label.is_empty() || subj.agent_label.len() > 128
    {
        return Err(CoseError::Malformed("invalid_subject_metadata".into()));
    }
    if subj.scopes.is_empty() {
        return Err(CoseError::Malformed("invalid_scopes".into()));
    }
    if let Some(exp) = expected_principal_did
        && &subj.principal_did != exp
    {
        return Err(CoseError::Malformed("principal_did_mismatch".into()));
    }
    if let Some(exp) = expected_actor_did
        && &subj.id != exp
    {
        return Err(CoseError::Malformed("actor_did_mismatch".into()));
    }
    if let Some(exp) = expected_signing_key_id
        && subj.signing_key_id != exp
    {
        return Err(CoseError::Malformed("signing_key_id_mismatch".into()));
    }

    if vc.proof.proof_type != "CoseSign1Proof2024" {
        return Err(CoseError::Malformed("unsupported_proof_type".into()));
    }
    if !vc
        .proof
        .verification_method
        .starts_with(&format!("{}#", vc.issuer))
    {
        return Err(CoseError::InvalidSignature);
    }

    // Reconstruct unsigned payload and verify COSE_Sign1 proof against vc.issuer.
    let mut full_val = serde_json::to_value(vc).map_err(|e| CoseError::Malformed(e.to_string()))?;
    if let Some(map) = full_val.as_object_mut() {
        map.remove("proof");
    }
    let expected_payload = canonical_json_bytes(&full_val)?;
    let cose = Base64UrlUnpadded::decode_vec(&vc.proof.proof_value)
        .map_err(|_| CoseError::InvalidSignature)?;
    let issuer_pub = vc.issuer.decode_public_jwk()?;
    let verified = verify_cose_sign1(&cose, &issuer_pub, &[])?;
    if verified.payload != expected_payload {
        return Err(CoseError::InvalidSignature);
    }

    let depth = if let Some(parent) = &subj.parent_delegation {
        let parent_res = verify_delegation_inner(
            parent,
            now_ms,
            Some(&subj.principal_did),
            None,
            None,
            chain_depth + 1,
        )?;
        if vc.issuer != parent_res.actor_did {
            return Err(CoseError::Malformed("redelegation_issuer_mismatch".into()));
        }
        let parent_max = parent
            .credential_subject
            .constraints
            .as_ref()
            .and_then(|c| c.max_delegation_depth)
            .unwrap_or(0);
        let child_max = subj
            .constraints
            .as_ref()
            .and_then(|c| c.max_delegation_depth)
            .unwrap_or(0);
        if parent_max == 0 || child_max >= parent_max {
            return Err(CoseError::Malformed("redelegation_depth_exceeded".into()));
        }
        if valid_from_ms < parent_res.valid_from_ms || valid_until_ms > parent_res.valid_until_ms {
            return Err(CoseError::Malformed(
                "redelegation_validity_exceeds_parent".into(),
            ));
        }
        let parent_scopes: HashSet<DelegationScope> = parent_res.scopes.iter().copied().collect();
        if !subj.scopes.iter().all(|s| parent_scopes.contains(s)) {
            return Err(CoseError::Malformed("redelegation_scope_escalation".into()));
        }
        if let Some(pc) = &parent.credential_subject.constraints {
            if !pc.allowed_recipients.is_empty() {
                let child_recips = subj
                    .constraints
                    .as_ref()
                    .map(|c| c.allowed_recipients.as_slice())
                    .unwrap_or(&[]);
                if child_recips.is_empty()
                    || !child_recips
                        .iter()
                        .all(|r| matches_allowed_recipient(r, &[], &pc.allowed_recipients))
                {
                    return Err(CoseError::Malformed(
                        "redelegation_recipient_escalation".into(),
                    ));
                }
            }
            if !pc.allowed_payload_kinds.is_empty() {
                let child_kinds = subj
                    .constraints
                    .as_ref()
                    .map(|c| c.allowed_payload_kinds.as_slice())
                    .unwrap_or(&[]);
                if child_kinds.is_empty()
                    || !child_kinds
                        .iter()
                        .all(|k| pc.allowed_payload_kinds.contains(k))
                {
                    return Err(CoseError::Malformed(
                        "redelegation_payload_kind_escalation".into(),
                    ));
                }
            }
            let child_hitl: HashSet<DelegationScope> = subj
                .constraints
                .as_ref()
                .map(|c| c.require_human_countersign_for.iter().copied().collect())
                .unwrap_or_default();
            for req in &pc.require_human_countersign_for {
                if subj.scopes.contains(req) && !child_hitl.contains(req) {
                    return Err(CoseError::Malformed(
                        "redelegation_dropped_hitl_requirement".into(),
                    ));
                }
            }
            if !pc.allowed_oid4vp_claims.is_empty() {
                let child_claims = subj
                    .constraints
                    .as_ref()
                    .map(|c| c.allowed_oid4vp_claims.as_slice())
                    .unwrap_or(&[]);
                if child_claims.is_empty()
                    || !child_claims
                        .iter()
                        .all(|cl| pc.allowed_oid4vp_claims.contains(cl))
                {
                    return Err(CoseError::Malformed(
                        "redelegation_oid4vp_claims_escalation".into(),
                    ));
                }
            }
            if !pc.allowed_target_anchors.is_empty() {
                let child_anchors = subj
                    .constraints
                    .as_ref()
                    .map(|c| c.allowed_target_anchors.as_slice())
                    .unwrap_or(&[]);
                if child_anchors.is_empty()
                    || !child_anchors
                        .iter()
                        .all(|a| pc.allowed_target_anchors.contains(a))
                {
                    return Err(CoseError::Malformed(
                        "redelegation_target_anchor_escalation".into(),
                    ));
                }
            }
            if let Some(parent_max_env) = pc.max_envelope_bytes {
                let child_max_env = subj.constraints.as_ref().and_then(|c| c.max_envelope_bytes);
                if child_max_env.is_none_or(|c| c > parent_max_env) {
                    return Err(CoseError::Malformed(
                        "redelegation_max_envelope_bytes_escalation".into(),
                    ));
                }
            }
            if let Some(parent_max_blob) = pc.max_blob_bytes {
                let child_max_blob = subj.constraints.as_ref().and_then(|c| c.max_blob_bytes);
                if child_max_blob.is_none_or(|c| c > parent_max_blob) {
                    return Err(CoseError::Malformed(
                        "redelegation_max_blob_bytes_escalation".into(),
                    ));
                }
            }
        }
        let parent_allow_mynum = parent
            .credential_subject
            .constraints
            .as_ref()
            .and_then(|c| c.allow_statutory_individual_number)
            .unwrap_or(false);
        let child_allow_mynum = subj
            .constraints
            .as_ref()
            .and_then(|c| c.allow_statutory_individual_number)
            .unwrap_or(false);
        if child_allow_mynum && !parent_allow_mynum {
            return Err(CoseError::Malformed(
                "redelegation_statutory_individual_number_escalation".into(),
            ));
        }
        parent_res.depth + 1
    } else {
        if vc.issuer != subj.principal_did {
            return Err(CoseError::Malformed(
                "root_delegation_issuer_must_equal_principal".into(),
            ));
        }
        0
    };

    let digest = compute_delegation_digest(vc)?;
    Ok(VerifiedDelegation {
        principal_did: subj.principal_did.clone(),
        actor_did: subj.id.clone(),
        signing_key_id: subj.signing_key_id.clone(),
        actor_type: subj.actor_type,
        agent_label: subj.agent_label.clone(),
        scopes: compute_effective_scopes(None, &subj.scopes),
        constraints: subj.constraints.clone(),
        min_manifest_seq: subj.min_manifest_seq,
        digest,
        valid_from_ms,
        valid_until_ms,
        depth,
    })
}

pub fn issue_approval_attestation<S: CoseSigner + ?Sized>(
    principal: &S,
    recipient_did: DidJwk,
    doc_sha256: Digest32,
    delegation_digest: Digest32,
    approved_at: u64,
) -> Result<ApprovalAttestation, CoseError> {
    let body = serde_json::json!({
        "schema": "sorane.delivery.approval.v1",
        "approved_by_did": principal.did(),
        "recipient_did": recipient_did,
        "doc_sha256": doc_sha256,
        "delegation_digest": delegation_digest,
        "approved_at": approved_at,
    });
    let payload = canonical_json_bytes(&body)?;
    let kid = format!("{}#root", principal.did());
    let sig = sign_cose_sign1(&payload, principal, &kid, &[], vec![])?;
    Ok(ApprovalAttestation {
        schema: "sorane.delivery.approval.v1".into(),
        approved_by_did: principal.did().clone(),
        recipient_did,
        doc_sha256,
        delegation_digest,
        approved_at,
        proof: Base64UrlUnpadded::encode_string(&sig),
    })
}

pub fn verify_approval_attestation(
    attestation: &ApprovalAttestation,
    expected_principal_did: &DidJwk,
    expected_recipient_did: &DidJwk,
    expected_doc_sha256: Option<&Digest32>,
    expected_delegation_digest: &Digest32,
) -> Result<(), CoseError> {
    if attestation.schema != "sorane.delivery.approval.v1" {
        return Err(CoseError::Malformed("invalid_approval_schema".into()));
    }
    if &attestation.approved_by_did != expected_principal_did {
        return Err(CoseError::InvalidSignature);
    }
    if &attestation.recipient_did != expected_recipient_did {
        return Err(CoseError::Malformed("approval_recipient_mismatch".into()));
    }
    if &attestation.delegation_digest != expected_delegation_digest {
        return Err(CoseError::Malformed("approval_delegation_mismatch".into()));
    }
    let Some(doc_hash) = expected_doc_sha256 else {
        return Err(CoseError::Malformed("missing_expected_doc_sha256".into()));
    };
    if &attestation.doc_sha256 != doc_hash {
        return Err(CoseError::Malformed("approval_doc_sha256_mismatch".into()));
    }
    if attestation.approved_at == 0 {
        return Err(CoseError::Malformed("invalid_approval_timestamp".into()));
    }
    let mut val =
        serde_json::to_value(attestation).map_err(|e| CoseError::Malformed(e.to_string()))?;
    if let Some(map) = val.as_object_mut() {
        map.remove("proof");
    }
    let expected_payload = canonical_json_bytes(&val)?;
    let cose = Base64UrlUnpadded::decode_vec(&attestation.proof)
        .map_err(|_| CoseError::InvalidSignature)?;
    let pub_jwk = attestation.approved_by_did.decode_public_jwk()?;
    let verified = verify_cose_sign1(&cose, &pub_jwk, &[])?;
    if verified.payload != expected_payload {
        return Err(CoseError::InvalidSignature);
    }
    Ok(())
}

pub fn compute_audit_entry_hash(entry: &OrgOpenAuditEntryV2) -> Result<Digest32, CoseError> {
    let val = serde_json::to_value(entry).map_err(|e| CoseError::Malformed(e.to_string()))?;
    Ok(sha256_digest(&canonical_json_bytes(&val)?))
}

#[allow(clippy::too_many_arguments)]
pub fn create_audit_entry_v2<S: CoseSigner + ?Sized>(
    seq: u64,
    prev_entry_hash: Digest32,
    action: OrgOpenAuditAction,
    envelope_id: Option<EnvelopeId>,
    doc_id: Option<String>,
    recipient_did: DidJwk,
    signer: &S,
    opened_by_kid: String,
    on_behalf_of_did: DidJwk,
    actor_type: ActorType,
    delegation_digest: Option<Digest32>,
    task_id: Option<String>,
    detail: Option<String>,
    opened_at: u64,
) -> Result<OrgOpenAuditEntryV2, CoseError> {
    if seq < 1 {
        return Err(CoseError::Malformed("audit seq must be >= 1".into()));
    }
    let draft = OrgOpenAuditEntryV2 {
        schema: "sorane.delivery.audit.v2".into(),
        seq,
        prev_entry_hash,
        action,
        envelope_id,
        doc_id,
        recipient_did,
        opened_by_did: signer.did().clone(),
        opened_by_kid: opened_by_kid.clone(),
        on_behalf_of_did,
        actor_type,
        delegation_digest,
        task_id,
        detail,
        opened_at,
        proof: String::new(),
    };
    let mut val = serde_json::to_value(&draft).map_err(|e| CoseError::Malformed(e.to_string()))?;
    if let Some(map) = val.as_object_mut() {
        map.remove("proof");
    }
    let payload = canonical_json_bytes(&val)?;
    let sig = sign_cose_sign1(&payload, signer, &opened_by_kid, &[], vec![])?;
    Ok(OrgOpenAuditEntryV2 {
        proof: Base64UrlUnpadded::encode_string(&sig),
        ..draft
    })
}

pub fn verify_audit_entry_v2(entry: &OrgOpenAuditEntryV2) -> Result<(), CoseError> {
    if entry.schema != "sorane.delivery.audit.v2" || entry.seq < 1 {
        return Err(CoseError::Malformed("invalid_audit_entry".into()));
    }
    let mut val = serde_json::to_value(entry).map_err(|e| CoseError::Malformed(e.to_string()))?;
    if let Some(map) = val.as_object_mut() {
        map.remove("proof");
    }
    let expected_payload = canonical_json_bytes(&val)?;
    let cose =
        Base64UrlUnpadded::decode_vec(&entry.proof).map_err(|_| CoseError::InvalidSignature)?;
    let pub_jwk = entry.opened_by_did.decode_public_jwk()?;
    let verified = verify_cose_sign1(&cose, &pub_jwk, &[])?;
    if verified.payload != expected_payload {
        return Err(CoseError::InvalidSignature);
    }
    Ok(())
}

pub fn verify_audit_chain_v2(
    entries: &[OrgOpenAuditEntryV2],
    genesis_hash: Digest32,
) -> Result<Digest32, (usize, CoseError)> {
    let mut expected_prev = genesis_hash;
    for (idx, entry) in entries.iter().enumerate() {
        let expected_seq = (idx as u64) + 1;
        if entry.seq != expected_seq {
            return Err((idx, CoseError::Malformed("seq_mismatch".into())));
        }
        if entry.prev_entry_hash != expected_prev {
            return Err((idx, CoseError::Malformed("prev_entry_hash_mismatch".into())));
        }
        verify_audit_entry_v2(entry).map_err(|e| (idx, e))?;
        expected_prev = compute_audit_entry_hash(entry).map_err(|e| (idx, e))?;
    }
    Ok(expected_prev)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifiedActor {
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
        runtime: Option<ActorRuntimeMeta>,
    },
}

/// End-to-end Profile E actor verification matching `protocol/agent-delegation.ts::verifyDelegatedActorForEnvelope`.
#[allow(clippy::too_many_arguments)]
pub fn verify_delegated_actor_for_envelope(
    sender_did: &DidJwk,
    recipient_did: &DidJwk,
    recipient_aliases: &[&str],
    sign1_kid: &str,
    subkey: &ManifestSigningKey,
    payload: &DeliveryPayload,
    doc_sha256: Option<&str>,
    sender_manifest: &EndpointManifest,
    recipient_submission_policy: Option<&SubmissionPolicy>,
    required_action: Option<DelegationScope>,
    now_sec: u64,
    now_ms: Option<u64>,
) -> Result<VerifiedActor, CoseError> {
    let subkey_actor_type = subkey.actor_type.unwrap_or(ActorType::Principal);
    if subkey_actor_type == ActorType::Principal && payload.act.is_none() {
        return Ok(VerifiedActor::Principal {
            principal_did: sender_did.clone(),
            signing_key_id: subkey.id.clone(),
        });
    }

    if let Some(policy) = recipient_submission_policy {
        if policy.allow_delegated_agents == Some(false) {
            return Err(CoseError::Manifest(
                "recipient submission_policy disallows delegated AI agent submissions".into(),
            ));
        }
        if policy
            .blocked_agent_payload_kinds
            .iter()
            .any(|k| k == &payload.kind)
        {
            return Err(CoseError::Manifest(format!(
                "payload kind '{}' is blocked for delegated agents by recipient policy",
                payload.kind
            )));
        }
    }

    let act = payload.act.as_ref().ok_or_else(|| {
        CoseError::Manifest(format!(
            "delegated agent subkey {} requires payload.act ActorClaim",
            subkey.id
        ))
    })?;

    if &act.on_behalf_of != sender_did {
        return Err(CoseError::Manifest(
            "ActorClaim on_behalf_of mismatch".into(),
        ));
    }
    if let Some(ref expected_actor_did) = subkey.actor_did
        && &act.actor_did != expected_actor_did
    {
        return Err(CoseError::Manifest("ActorClaim actor_did mismatch".into()));
    }
    let expected_full_kid = format!("{sender_did}{}", act.signing_key_id);
    if act.signing_key_id != subkey.id && expected_full_kid != sign1_kid {
        return Err(CoseError::Manifest(
            "ActorClaim signing_key_id mismatch".into(),
        ));
    }
    let delegation_vc = act.delegation_vc.as_ref().ok_or_else(|| {
        CoseError::Manifest(
            "ActorClaim must include delegation_vc for end-to-end verification".into(),
        )
    })?;

    let effective_now_ms = now_ms.unwrap_or_else(|| now_sec.saturating_mul(1_000));
    let verified = verify_delegation_credential(
        delegation_vc,
        effective_now_ms,
        Some(sender_did),
        Some(&act.actor_did),
        Some(&subkey.id),
    )?;
    if verified.digest != act.delegation_digest {
        return Err(CoseError::Manifest(
            "ActorClaim delegation_digest mismatch".into(),
        ));
    }
    if let Some(min_seq) = verified.min_manifest_seq
        && sender_manifest.seq < min_seq
    {
        return Err(CoseError::Manifest(
            "sender manifest seq is older than delegation min_manifest_seq".into(),
        ));
    }

    let manifest_scopes = subkey.scopes.as_deref();
    let effective_scopes = compute_effective_scopes(manifest_scopes, &verified.scopes);
    let action_scope = required_action.unwrap_or(DelegationScope::EnvelopeSend);
    if !effective_scopes.contains(&action_scope) {
        return Err(CoseError::Manifest(format!(
            "delegated agent lacks required scope: {action_scope:?}"
        )));
    }

    if let Some(ref constraints) = verified.constraints {
        if !matches_allowed_recipient(
            recipient_did.as_str(),
            recipient_aliases,
            &constraints.allowed_recipients,
        ) {
            return Err(CoseError::Manifest(
                "recipient is not permitted by AgentDelegationCredential constraints".into(),
            ));
        }
        if !constraints.allowed_payload_kinds.is_empty()
            && !constraints
                .allowed_payload_kinds
                .iter()
                .any(|k| k == &payload.kind)
        {
            return Err(CoseError::Manifest(format!(
                "payload kind '{}' is not permitted by AgentDelegationCredential constraints",
                payload.kind
            )));
        }
        if let Some(max_blob) = constraints.max_blob_bytes
            && let send_types::DeliveryBody::Blob { blob_ref } = &payload.body
            && blob_ref.size > max_blob
        {
            return Err(CoseError::Manifest(format!(
                "blob size {} exceeds delegated max_blob_bytes ({max_blob})",
                blob_ref.size
            )));
        }
    }

    let requires_approval = recipient_submission_policy
        .and_then(|p| p.require_human_countersign_for_agents)
        .unwrap_or(false)
        || verified
            .constraints
            .as_ref()
            .is_some_and(|c| c.require_human_countersign_for.contains(&action_scope));

    let mut human_approved = false;
    if let Some(ref approval) = act.human_approval {
        let doc_digest = match doc_sha256 {
            Some(hex_str) if !hex_str.is_empty() => Some(Digest32::from_str(hex_str)?),
            _ => None,
        };
        let approved_at_sec = if approval.approved_at > 10_000_000_000 {
            approval.approved_at / 1000
        } else {
            approval.approved_at
        };
        if approved_at_sec > now_sec.saturating_add(300)
            || now_sec.saturating_sub(approved_at_sec) > 86_400
        {
            return Err(CoseError::Expired);
        }
        verify_approval_attestation(
            approval,
            sender_did,
            recipient_did,
            doc_digest.as_ref(),
            &verified.digest,
        )?;
        human_approved = true;
    }
    if requires_approval && !human_approved {
        return Err(CoseError::Manifest(format!(
            "human ApprovalAttestation countersignature required for {action_scope:?}"
        )));
    }

    Ok(VerifiedActor::DelegatedAgent {
        principal_did: sender_did.clone(),
        actor_did: verified.actor_did,
        actor_type: verified.actor_type,
        agent_label: verified.agent_label,
        signing_key_id: subkey.id.clone(),
        delegation_digest: verified.digest,
        effective_scopes,
        human_approved,
        runtime: act.runtime.clone(),
    })
}

fn matches_allowed_claim_pattern(claim: &DcqlClaimSpec, patterns: &[String]) -> bool {
    let full = format!("{}:{}", claim.namespace, claim.claim_name);
    for raw in patterns {
        let p = raw.trim();
        if p.is_empty() {
            continue;
        }
        if p == full {
            return true;
        }
        if let Some(prefix) = p.strip_suffix('*')
            && p.ends_with(":*")
            && full.starts_with(prefix)
        {
            return true;
        }
    }
    false
}

/// Validates a DCQL query against base OID4VP/My Number policy AND delegated AI agent constraints
/// (Profile E × Profile D, matching `protocol/agent-oid4vp.ts::validateAgentOid4vpDcqlPolicy`).
pub fn validate_agent_oid4vp_dcql_policy(
    dcql_json: &str,
    is_signed_request: bool,
    statutory_basis: Option<&StatutoryBasis>,
    enforce_agent_constraints: Option<&DelegationConstraints>,
) -> Result<Vec<DcqlClaimSpec>, CoseError> {
    let claims = validate_dcql_policy(dcql_json, is_signed_request, statutory_basis)?;
    for spec in &claims {
        if spec.namespace == "*" || spec.claim_name == "*" {
            return Err(CoseError::Malformed(
                "wildcard claims are forbidden in dcql_query".into(),
            ));
        }
        if is_individual_number_claim(&spec.claim_name)
            && let Some(c) = enforce_agent_constraints
            && c.allow_statutory_individual_number != Some(true)
        {
            return Err(CoseError::Malformed(
                "statutory_guard_blocked: agent delegation does not permit individual_number requests"
                    .into(),
            ));
        }
        if let Some(c) = enforce_agent_constraints
            && !c.allowed_oid4vp_claims.is_empty()
            && !matches_allowed_claim_pattern(spec, &c.allowed_oid4vp_claims)
        {
            return Err(CoseError::Malformed(format!(
                "claim_not_permitted_by_delegation: {}:{}",
                spec.namespace, spec.claim_name
            )));
        }
    }
    Ok(claims)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct IsolatedPiiRecord {
    pub vault_ref: String,
    pub namespace: String,
    pub claim_name: String,
    pub doc_type: String,
    pub value: Value,
    pub isolated_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct RedactedMdocDocument {
    pub doc_type: String,
    pub claims: BTreeMap<String, BTreeMap<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    pub redacted_claim_count: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct RedactedMdocResult {
    pub redacted_documents: Vec<RedactedMdocDocument>,
    pub isolated_pii: Vec<IsolatedPiiRecord>,
}

/// Isolates statutory Individual Number (My Number) claims so raw values NEVER enter LLM context
/// (matching `protocol/agent-oid4vp.ts::redactSensitiveMdocClaimsForLlm`).
pub fn redact_sensitive_mdoc_claims_for_llm(
    documents: &[VerifiedMdocDocument],
    now_sec: u64,
) -> RedactedMdocResult {
    let mut isolated_pii = Vec::new();
    let mut redacted_documents = Vec::with_capacity(documents.len());
    for doc in documents {
        let mut safe_claims: BTreeMap<String, BTreeMap<String, Value>> = BTreeMap::new();
        let mut redacted_claim_count = 0usize;
        for (ns, ns_claims) in &doc.claims {
            let mut safe_ns: BTreeMap<String, Value> = BTreeMap::new();
            for (claim_name, val) in ns_claims {
                if is_individual_number_claim(claim_name) {
                    let mut rnd = [0u8; 12];
                    getrandom::fill(&mut rnd).expect("OS randomness unavailable");
                    let vault_ref = format!("pii_{}", hex::encode(rnd));
                    isolated_pii.push(IsolatedPiiRecord {
                        vault_ref: vault_ref.clone(),
                        namespace: ns.clone(),
                        claim_name: claim_name.clone(),
                        doc_type: doc.doc_type.clone(),
                        value: val.clone(),
                        isolated_at: now_sec,
                    });
                    safe_ns.insert(
                        claim_name.clone(),
                        serde_json::json!({
                            "redacted": true,
                            "reason": "statutory_pii_isolated_from_llm",
                            "vault_ref": vault_ref,
                        }),
                    );
                    redacted_claim_count += 1;
                } else {
                    safe_ns.insert(claim_name.clone(), val.clone());
                }
            }
            safe_claims.insert(ns.clone(), safe_ns);
        }
        redacted_documents.push(RedactedMdocDocument {
            doc_type: doc.doc_type.clone(),
            claims: safe_claims,
            valid_from: doc.valid_from.clone(),
            valid_until: doc.valid_until.clone(),
            redacted_claim_count,
        });
    }
    RedactedMdocResult {
        redacted_documents,
        isolated_pii,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Oid4vpHolderTriageResult {
    pub policy_valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejection_reason: Option<String>,
    pub protocol: String,
    pub client_id: String,
    pub is_signed_request: bool,
    pub requested_claims: Vec<DcqlClaimSpec>,
    pub requests_individual_number: bool,
    pub has_statutory_basis: bool,
    pub escalation_required: bool,
    pub action_hint: String,
}

fn dcql_mentions_individual_number(dcql_json: &str) -> bool {
    if let Ok(val) = serde_json::from_str::<Value>(dcql_json)
        && let Some(creds) = val.get("credentials").and_then(|v| v.as_array())
    {
        for cred in creds {
            if let Some(claims) = cred.get("claims").and_then(|v| v.as_array()) {
                for claim in claims {
                    if let Some(path) = claim.get("path").and_then(|v| v.as_array()) {
                        for seg in path.iter().skip(1) {
                            if seg.as_str().is_some_and(is_individual_number_claim) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
    }
    false
}

/// Holder-side incoming `oid4vp.request` triage matching `protocol/agent-oid4vp.ts::triageIncomingOid4vpRequest`.
pub fn triage_incoming_oid4vp_request(payload_json: &str) -> Oid4vpHolderTriageResult {
    let now_sec = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs());
    triage_incoming_oid4vp_request_at(payload_json, now_sec, None)
}

/// Deterministic variant of `triage_incoming_oid4vp_request` that verifies any attached
/// `signed_request_jwt` (OID4VP JAR) against `expected_signer_jwk` / client DID and `now_sec`.
pub fn triage_incoming_oid4vp_request_at(
    payload_json: &str,
    now_sec: Option<u64>,
    expected_signer_jwk: Option<&PublicJwk>,
) -> Oid4vpHolderTriageResult {
    let reject = |reason: String,
                  protocol: String,
                  client_id: String,
                  is_signed_request: bool,
                  requests_individual_number: bool,
                  has_statutory_basis: bool| Oid4vpHolderTriageResult {
        policy_valid: false,
        rejection_reason: Some(reason),
        protocol,
        client_id,
        is_signed_request,
        requested_claims: Vec::new(),
        requests_individual_number,
        has_statutory_basis,
        escalation_required: true,
        action_hint: "reject_policy_violation".into(),
    };

    let parsed: Value = match serde_json::from_str(payload_json) {
        Ok(v) => v,
        Err(e) => {
            return reject(
                format!("invalid_json: {e}"),
                String::new(),
                String::new(),
                false,
                false,
                false,
            );
        }
    };
    let protocol = parsed
        .get("protocol")
        .and_then(|v| v.as_str())
        .unwrap_or("openid4vp-v1-unsigned")
        .to_string();
    let client_id = parsed
        .get("client_id")
        .or_else(|| parsed.get("clientId"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let nonce = parsed
        .get("nonce")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty());
    let signed_jwt = parsed
        .get("signed_request_jwt")
        .or_else(|| parsed.get("signedRequestJwt"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty());
    let dcql_json = match parsed
        .get("dcql_query_json")
        .or_else(|| parsed.get("dcqlQueryJson"))
    {
        Some(Value::String(s)) => s.clone(),
        _ => match parsed.get("dcql_query") {
            Some(v) => v.to_string(),
            None => String::new(),
        },
    };
    let statutory_basis: Option<StatutoryBasis> = parsed
        .get("statutory_basis")
        .or_else(|| parsed.get("statutoryBasis"))
        .and_then(|v| serde_json::from_value(v.clone()).ok());
    let has_statutory_basis = statutory_basis.is_some();
    let requests_my_num_hint = dcql_mentions_individual_number(&dcql_json);

    let mut is_signed_request = false;
    let mut verified_jar_dcql: Option<String> = None;
    let mut effective_statutory_basis = statutory_basis.clone();

    if protocol == "openid4vp-v1-signed" && signed_jwt.is_none() {
        return reject(
            "missing_signed_request_jwt".into(),
            protocol,
            client_id,
            false,
            requests_my_num_hint,
            has_statutory_basis,
        );
    }

    if let Some(jwt) = signed_jwt {
        let expected_cid = (!client_id.trim().is_empty()).then_some(client_id.as_str());
        let verified_jar = match verify_oid4vp_request_jwt(
            jwt,
            expected_signer_jwk,
            expected_cid,
            None,
            nonce,
            now_sec,
        ) {
            Ok(v) => v,
            Err(e) => {
                return reject(
                    format!("invalid_signed_request_jwt: {e}"),
                    protocol,
                    client_id,
                    false,
                    requests_my_num_hint,
                    has_statutory_basis,
                );
            }
        };
        if let Some(ref outer_basis) = statutory_basis
            && verified_jar.statutory_basis.as_ref() != Some(outer_basis)
        {
            return reject(
                "signed_request_jwt statutory_basis mismatch".into(),
                protocol,
                client_id,
                false,
                requests_my_num_hint,
                has_statutory_basis,
            );
        }
        if effective_statutory_basis.is_none() {
            effective_statutory_basis = verified_jar.statutory_basis;
        }
        verified_jar_dcql = Some(verified_jar.dcql_query_json);
        is_signed_request = protocol == "openid4vp-v1-signed";
    }

    let effective_has_basis = effective_statutory_basis.is_some();
    match validate_agent_oid4vp_dcql_policy(
        &dcql_json,
        is_signed_request,
        effective_statutory_basis.as_ref(),
        None,
    ) {
        Ok(claims) => {
            if let Some(ref inner_dcql) = verified_jar_dcql {
                match validate_agent_oid4vp_dcql_policy(
                    inner_dcql,
                    is_signed_request,
                    effective_statutory_basis.as_ref(),
                    None,
                ) {
                    Ok(inner_claims) if inner_claims == claims => {}
                    Ok(_) => {
                        return reject(
                            "signed_request_jwt inner dcql_query does not match outer dcql_query_json"
                                .into(),
                            protocol,
                            client_id,
                            is_signed_request,
                            requests_my_num_hint || dcql_mentions_individual_number(inner_dcql),
                            effective_has_basis,
                        );
                    }
                    Err(e) => {
                        return reject(
                            format!("invalid_signed_request_jwt_dcql: {e}"),
                            protocol,
                            client_id,
                            is_signed_request,
                            requests_my_num_hint || dcql_mentions_individual_number(inner_dcql),
                            effective_has_basis,
                        );
                    }
                }
            }
            let requests_individual_number = claims
                .iter()
                .any(|c| is_individual_number_claim(&c.claim_name));
            Oid4vpHolderTriageResult {
                policy_valid: true,
                rejection_reason: None,
                protocol,
                client_id,
                is_signed_request,
                requested_claims: claims,
                requests_individual_number,
                has_statutory_basis: effective_has_basis,
                escalation_required: true,
                action_hint: "escalate_to_mobile_digital_credentials_api".into(),
            }
        }
        Err(e) => reject(
            e.to_string(),
            protocol,
            client_id,
            is_signed_request,
            requests_my_num_hint,
            effective_has_basis,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use send_types::DelegationConstraints;

    #[test]
    fn delegation_vc_redelegation_attenuation_approval_and_audit_chain_work() {
        let now_ms: u64 = 1_796_200_000_000;
        let principal = Es256SigningKeyPair::generate().unwrap();
        let agent_a = Es256SigningKeyPair::generate().unwrap();
        let agent_b = Es256SigningKeyPair::generate().unwrap();
        let recipient = Es256SigningKeyPair::generate().unwrap();

        let root_vc = issue_delegation_credential(
            &principal,
            AgentDelegationSubject {
                id: agent_a.did.clone(),
                principal_did: principal.did.clone(),
                signing_key_id: "#agent-a".into(),
                encryption_key_id: None,
                actor_type: ActorType::AiAgent,
                agent_label: "orchestrator".into(),
                scopes: vec![DelegationScope::InboxRead, DelegationScope::EnvelopeSend],
                constraints: Some(DelegationConstraints {
                    allowed_recipients: vec![recipient.did.as_str().into()],
                    allowed_payload_kinds: vec!["document".into()],
                    require_human_countersign_for: vec![DelegationScope::EnvelopeSend],
                    max_delegation_depth: Some(2),
                    ..Default::default()
                }),
                min_manifest_seq: Some(1),
                parent_delegation: None,
            },
            None,
            now_ms - 1_000,
            now_ms + 3_600_000,
        )
        .unwrap();

        let verified = verify_delegation_credential(
            &root_vc,
            now_ms,
            Some(&principal.did),
            Some(&agent_a.did),
            Some("#agent-a"),
        )
        .unwrap();
        assert_eq!(verified.depth, 0);

        // Expired check
        assert!(
            verify_delegation_credential(&root_vc, now_ms + 7_200_000, None, None, None).is_err()
        );

        // Valid attenuated child
        let child_vc = issue_delegation_credential(
            &agent_a,
            AgentDelegationSubject {
                id: agent_b.did.clone(),
                principal_did: principal.did.clone(),
                signing_key_id: "#agent-b".into(),
                encryption_key_id: None,
                actor_type: ActorType::AiAgent,
                agent_label: "worker".into(),
                scopes: vec![DelegationScope::EnvelopeSend],
                constraints: Some(DelegationConstraints {
                    allowed_recipients: vec![recipient.did.as_str().into()],
                    allowed_payload_kinds: vec!["document".into()],
                    require_human_countersign_for: vec![DelegationScope::EnvelopeSend],
                    max_delegation_depth: Some(0),
                    ..Default::default()
                }),
                min_manifest_seq: None,
                parent_delegation: Some(Box::new(root_vc.clone())),
            },
            None,
            now_ms,
            now_ms + 1_800_000,
        )
        .unwrap();
        let child_verified =
            verify_delegation_credential(&child_vc, now_ms, Some(&principal.did), None, None)
                .unwrap();
        assert_eq!(child_verified.depth, 1);

        // Scope escalation in child rejected
        let escalated = issue_delegation_credential(
            &agent_a,
            AgentDelegationSubject {
                id: agent_b.did.clone(),
                principal_did: principal.did.clone(),
                signing_key_id: "#agent-b".into(),
                encryption_key_id: None,
                actor_type: ActorType::AiAgent,
                agent_label: "escalated".into(),
                scopes: vec![DelegationScope::InboxAck],
                constraints: Some(DelegationConstraints {
                    allowed_recipients: vec![recipient.did.as_str().into()],
                    allowed_payload_kinds: vec!["document".into()],
                    max_delegation_depth: Some(0),
                    ..Default::default()
                }),
                min_manifest_seq: None,
                parent_delegation: Some(Box::new(root_vc)),
            },
            None,
            now_ms,
            now_ms + 1_800_000,
        )
        .unwrap();
        assert!(verify_delegation_credential(&escalated, now_ms, None, None, None).is_err());

        // ApprovalAttestation roundtrip & tamper detection
        let doc_hash = Digest32::from_bytes([0xab; 32]);
        let approval = issue_approval_attestation(
            &principal,
            recipient.did.clone(),
            doc_hash,
            verified.digest,
            now_ms / 1_000,
        )
        .unwrap();
        assert!(
            verify_approval_attestation(
                &approval,
                &principal.did,
                &recipient.did,
                Some(&doc_hash),
                &verified.digest
            )
            .is_ok()
        );
        let wrong_doc = Digest32::from_bytes([0xcd; 32]);
        assert!(
            verify_approval_attestation(
                &approval,
                &principal.did,
                &recipient.did,
                Some(&wrong_doc),
                &verified.digest
            )
            .is_err()
        );

        // Audit chain v2
        let e1 = create_audit_entry_v2(
            1,
            GENESIS_AUDIT_HASH,
            OrgOpenAuditAction::Open,
            None,
            Some("doc-1".into()),
            principal.did.clone(),
            &agent_a,
            format!("{}#agent-a", principal.did),
            principal.did.clone(),
            ActorType::AiAgent,
            Some(verified.digest),
            Some("task-1".into()),
            None,
            now_ms / 1_000,
        )
        .unwrap();
        let h1 = compute_audit_entry_hash(&e1).unwrap();
        let e2 = create_audit_entry_v2(
            2,
            h1,
            OrgOpenAuditAction::Ack,
            None,
            Some("doc-1".into()),
            principal.did.clone(),
            &agent_a,
            format!("{}#agent-a", principal.did),
            principal.did.clone(),
            ActorType::AiAgent,
            Some(verified.digest),
            Some("task-1".into()),
            None,
            now_ms / 1_000 + 1,
        )
        .unwrap();
        assert!(verify_audit_chain_v2(&[e1.clone(), e2.clone()], GENESIS_AUDIT_HASH).is_ok());

        // Tamper e1 -> breaks signature at index 0
        let mut tampered = e1;
        tampered.detail = Some("forged".into());
        assert_eq!(
            verify_audit_chain_v2(&[tampered, e2], GENESIS_AUDIT_HASH)
                .unwrap_err()
                .0,
            0
        );
    }

    #[test]
    fn parse_rfc3339_validates_real_calendar_dates() {
        // Leap years accept Feb 29
        assert!(parse_rfc3339_utc_ms("2024-02-29T12:00:00Z").is_ok());
        assert!(parse_rfc3339_utc_ms("2000-02-29T00:00:00Z").is_ok());
        // Non-leap years reject Feb 29; century non-leap 2100 rejects Feb 29
        assert!(parse_rfc3339_utc_ms("2025-02-29T12:00:00Z").is_err());
        assert!(parse_rfc3339_utc_ms("2100-02-29T00:00:00Z").is_err());
        // Impossible days in month rejected
        assert!(parse_rfc3339_utc_ms("2026-02-30T00:00:00Z").is_err());
        assert!(parse_rfc3339_utc_ms("2026-04-31T00:00:00Z").is_err());
        assert!(parse_rfc3339_utc_ms("2026-06-31T00:00:00Z").is_err());
        assert!(parse_rfc3339_utc_ms("2026-01-00T00:00:00Z").is_err());
        assert!(parse_rfc3339_utc_ms("2026-04-30T23:59:59Z").is_ok());
    }

    #[test]
    fn triage_incoming_oid4vp_verifies_jar_signature_and_inner_dcql() {
        use crate::mdoc::{EphemeralP256JweKey, build_dcql_query, sign_oid4vp_request_jwt};

        let verifier = Es256SigningKeyPair::generate().unwrap();
        let eph = EphemeralP256JweKey::generate("eph-triage").unwrap();
        let basis = StatutoryBasis {
            law_name: "番号法".into(),
            provision: "第9条".into(),
            purpose: "税務手続".into(),
            authorized_verifier_id: "jp:gov:nta".into(),
        };
        let claims = vec![
            DcqlClaimSpec {
                namespace: "org.iso.18013.5.1.jp".into(),
                claim_name: "family_name".into(),
            },
            DcqlClaimSpec {
                namespace: "org.iso.18013.5.1.jp".into(),
                claim_name: "individual_number".into(),
            },
        ];
        let dcql = build_dcql_query(
            "id1",
            "org.iso.18013.5.1.jp.MyNumberCard",
            &claims,
            Some(&basis),
        )
        .unwrap();
        let jwt = sign_oid4vp_request_jwt(
            &verifier,
            verifier.did.as_str(),
            "nonce-ok",
            &dcql,
            &eph.public_jwk,
            Some(&basis),
            1_800_000_000,
            1_800_000_300,
        )
        .unwrap();

        // Valid signed JAR passes triage
        let valid_payload = serde_json::json!({
            "protocol": "openid4vp-v1-signed",
            "client_id": verifier.did,
            "nonce": "nonce-ok",
            "dcql_query_json": dcql,
            "signed_request_jwt": jwt,
            "statutory_basis": basis,
        })
        .to_string();
        let ok = triage_incoming_oid4vp_request_at(&valid_payload, Some(1_800_000_010), None);
        assert!(ok.policy_valid, "expected valid: {:?}", ok.rejection_reason);
        assert!(ok.is_signed_request);
        assert!(ok.requests_individual_number);

        // Fake/bogus JWT string rejected (previous stub accepted any non-empty string)
        let bogus_payload = serde_json::json!({
            "protocol": "openid4vp-v1-signed",
            "client_id": verifier.did,
            "nonce": "nonce-ok",
            "dcql_query_json": dcql,
            "signed_request_jwt": "not.a.validjwt",
            "statutory_basis": basis,
        })
        .to_string();
        let bad_jwt = triage_incoming_oid4vp_request_at(&bogus_payload, Some(1_800_000_010), None);
        assert!(!bad_jwt.policy_valid);
        assert!(!bad_jwt.is_signed_request);

        // Outer dcql_query_json mismatch with JAR inner dcql_query rejected
        let benign_dcql = build_dcql_query(
            "id1",
            "org.iso.18013.5.1.jp.MyNumberCard",
            &[DcqlClaimSpec {
                namespace: "org.iso.18013.5.1.jp".into(),
                claim_name: "family_name".into(),
            }],
            None,
        )
        .unwrap();
        let mismatch_payload = serde_json::json!({
            "protocol": "openid4vp-v1-signed",
            "client_id": verifier.did,
            "nonce": "nonce-ok",
            "dcql_query_json": benign_dcql,
            "signed_request_jwt": jwt,
            "statutory_basis": basis,
        })
        .to_string();
        let mismatch =
            triage_incoming_oid4vp_request_at(&mismatch_payload, Some(1_800_000_010), None);
        assert!(!mismatch.policy_valid);
    }

    #[test]
    fn redelegation_rejects_every_monotonic_constraint_escalation_and_approval_errors() {
        let now_ms: u64 = 1_796_200_000_000;
        let principal = Es256SigningKeyPair::generate().unwrap();
        let agent_a = Es256SigningKeyPair::generate().unwrap();
        let agent_b = Es256SigningKeyPair::generate().unwrap();
        let stranger = Es256SigningKeyPair::generate().unwrap();
        let recipient = Es256SigningKeyPair::generate().unwrap();

        let parent_constraints = DelegationConstraints {
            allowed_recipients: vec![recipient.did.as_str().into()],
            allowed_payload_kinds: vec!["document".into()],
            allowed_oid4vp_claims: vec!["org.iso.18013.5.1:age_over_20".into()],
            allowed_target_anchors: vec!["corp:jp:8000012010038".into()],
            require_human_countersign_for: vec![DelegationScope::EnvelopeSend],
            max_delegation_depth: Some(1),
            max_envelope_bytes: Some(64 * 1024),
            max_blob_bytes: Some(1024 * 1024),
            allow_statutory_individual_number: Some(false),
        };

        // Root delegation signed by non-principal must fail
        let bad_root = issue_delegation_credential(
            &stranger,
            AgentDelegationSubject {
                id: agent_a.did.clone(),
                principal_did: principal.did.clone(),
                signing_key_id: "#agent-a".into(),
                encryption_key_id: None,
                actor_type: ActorType::AiAgent,
                agent_label: "forged-root".into(),
                scopes: vec![DelegationScope::EnvelopeSend],
                constraints: Some(parent_constraints.clone()),
                min_manifest_seq: Some(1),
                parent_delegation: None,
            },
            None,
            now_ms - 1_000,
            now_ms + 3_600_000,
        )
        .unwrap();
        assert!(verify_delegation_credential(&bad_root, now_ms, None, None, None).is_err());

        let root_vc = issue_delegation_credential(
            &principal,
            AgentDelegationSubject {
                id: agent_a.did.clone(),
                principal_did: principal.did.clone(),
                signing_key_id: "#agent-a".into(),
                encryption_key_id: None,
                actor_type: ActorType::AiAgent,
                agent_label: "orchestrator".into(),
                scopes: vec![DelegationScope::InboxRead, DelegationScope::EnvelopeSend],
                constraints: Some(parent_constraints.clone()),
                min_manifest_seq: Some(1),
                parent_delegation: None,
            },
            None,
            now_ms - 1_000,
            now_ms + 3_600_000,
        )
        .unwrap();

        let mk_child = |signer: &Es256SigningKeyPair,
                        constraints: DelegationConstraints,
                        from_ms: u64,
                        until_ms: u64| {
            issue_delegation_credential(
                signer,
                AgentDelegationSubject {
                    id: agent_b.did.clone(),
                    principal_did: principal.did.clone(),
                    signing_key_id: "#agent-b".into(),
                    encryption_key_id: None,
                    actor_type: ActorType::AiAgent,
                    agent_label: "child".into(),
                    scopes: vec![DelegationScope::EnvelopeSend],
                    constraints: Some(constraints),
                    min_manifest_seq: None,
                    parent_delegation: Some(Box::new(root_vc.clone())),
                },
                None,
                from_ms,
                until_ms,
            )
            .unwrap()
        };

        let valid_child_constraints = DelegationConstraints {
            max_delegation_depth: Some(0),
            ..parent_constraints.clone()
        };

        // 1. Issuer mismatch (signed by stranger instead of agent_a)
        assert!(
            verify_delegation_credential(
                &mk_child(
                    &stranger,
                    valid_child_constraints.clone(),
                    now_ms,
                    now_ms + 1_800_000
                ),
                now_ms,
                None,
                None,
                None,
            )
            .is_err()
        );

        // 2. Depth escalation (child max_delegation_depth >= parent's 1)
        assert!(
            verify_delegation_credential(
                &mk_child(
                    &agent_a,
                    DelegationConstraints {
                        max_delegation_depth: Some(1),
                        ..valid_child_constraints.clone()
                    },
                    now_ms,
                    now_ms + 1_800_000,
                ),
                now_ms,
                None,
                None,
                None,
            )
            .is_err()
        );

        // 3. Validity exceeds parent
        assert!(
            verify_delegation_credential(
                &mk_child(
                    &agent_a,
                    valid_child_constraints.clone(),
                    now_ms,
                    now_ms + 7_200_000,
                ),
                now_ms,
                None,
                None,
                None,
            )
            .is_err()
        );

        // 4. Recipient escalation
        assert!(
            verify_delegation_credential(
                &mk_child(
                    &agent_a,
                    DelegationConstraints {
                        allowed_recipients: vec![stranger.did.as_str().into()],
                        ..valid_child_constraints.clone()
                    },
                    now_ms,
                    now_ms + 1_800_000,
                ),
                now_ms,
                None,
                None,
                None,
            )
            .is_err()
        );

        // 5. Payload kind escalation
        assert!(
            verify_delegation_credential(
                &mk_child(
                    &agent_a,
                    DelegationConstraints {
                        allowed_payload_kinds: vec!["wire.transfer".into()],
                        ..valid_child_constraints.clone()
                    },
                    now_ms,
                    now_ms + 1_800_000,
                ),
                now_ms,
                None,
                None,
                None,
            )
            .is_err()
        );

        // 6. Dropping HITL requirement
        assert!(
            verify_delegation_credential(
                &mk_child(
                    &agent_a,
                    DelegationConstraints {
                        require_human_countersign_for: vec![],
                        ..valid_child_constraints.clone()
                    },
                    now_ms,
                    now_ms + 1_800_000,
                ),
                now_ms,
                None,
                None,
                None,
            )
            .is_err()
        );

        // 7. OID4VP claims escalation
        assert!(
            verify_delegation_credential(
                &mk_child(
                    &agent_a,
                    DelegationConstraints {
                        allowed_oid4vp_claims: vec!["org.iso.18013.5.1:birth_date".into()],
                        ..valid_child_constraints.clone()
                    },
                    now_ms,
                    now_ms + 1_800_000,
                ),
                now_ms,
                None,
                None,
                None,
            )
            .is_err()
        );

        // 8. Target anchor escalation
        assert!(
            verify_delegation_credential(
                &mk_child(
                    &agent_a,
                    DelegationConstraints {
                        allowed_target_anchors: vec!["corp:jp:7000012050002".into()],
                        ..valid_child_constraints.clone()
                    },
                    now_ms,
                    now_ms + 1_800_000,
                ),
                now_ms,
                None,
                None,
                None,
            )
            .is_err()
        );

        // 9. Envelope & blob byte limit escalations
        assert!(
            verify_delegation_credential(
                &mk_child(
                    &agent_a,
                    DelegationConstraints {
                        max_envelope_bytes: Some(128 * 1024),
                        ..valid_child_constraints.clone()
                    },
                    now_ms,
                    now_ms + 1_800_000,
                ),
                now_ms,
                None,
                None,
                None,
            )
            .is_err()
        );
        assert!(
            verify_delegation_credential(
                &mk_child(
                    &agent_a,
                    DelegationConstraints {
                        max_blob_bytes: Some(10 * 1024 * 1024),
                        ..valid_child_constraints.clone()
                    },
                    now_ms,
                    now_ms + 1_800_000,
                ),
                now_ms,
                None,
                None,
                None,
            )
            .is_err()
        );

        // 10. Statutory individual number escalation
        assert!(
            verify_delegation_credential(
                &mk_child(
                    &agent_a,
                    DelegationConstraints {
                        allow_statutory_individual_number: Some(true),
                        ..valid_child_constraints
                    },
                    now_ms,
                    now_ms + 1_800_000,
                ),
                now_ms,
                None,
                None,
                None,
            )
            .is_err()
        );

        // Approval attestation negative boundaries
        let doc_hash = Digest32::from_bytes([0x11; 32]);
        let del_digest = compute_delegation_digest(&root_vc).unwrap();
        let approval = issue_approval_attestation(
            &principal,
            recipient.did.clone(),
            doc_hash,
            del_digest,
            now_ms / 1_000,
        )
        .unwrap();
        assert!(
            verify_approval_attestation(
                &approval,
                &stranger.did,
                &recipient.did,
                Some(&doc_hash),
                &del_digest
            )
            .is_err()
        );
        assert!(
            verify_approval_attestation(
                &approval,
                &principal.did,
                &stranger.did,
                Some(&doc_hash),
                &del_digest
            )
            .is_err()
        );
        assert!(
            verify_approval_attestation(
                &approval,
                &principal.did,
                &recipient.did,
                Some(&doc_hash),
                &Digest32::from_bytes([0x22; 32]),
            )
            .is_err()
        );
        assert!(
            verify_approval_attestation(
                &approval,
                &principal.did,
                &recipient.did,
                None,
                &del_digest
            )
            .is_err()
        );
        let mut bad_schema = approval.clone();
        bad_schema.schema = "wrong".into();
        assert!(
            verify_approval_attestation(
                &bad_schema,
                &principal.did,
                &recipient.did,
                Some(&doc_hash),
                &del_digest
            )
            .is_err()
        );
        let mut zero_ts = approval;
        zero_ts.approved_at = 0;
        assert!(
            verify_approval_attestation(
                &zero_ts,
                &principal.did,
                &recipient.did,
                Some(&doc_hash),
                &del_digest
            )
            .is_err()
        );
    }

    #[test]
    fn rfc3339_parser_edge_cases_and_roundtrip_formatting() {
        // Roundtrip formatting for Jan/Feb (month <= 2) and summer months
        for ts in [
            "1970-01-01T00:00:00Z",
            "2024-02-29T23:59:59Z",
            "2026-01-15T08:09:10Z",
            "2026-07-04T12:34:56Z",
            "2030-12-31T23:59:59Z",
        ] {
            let ms = parse_rfc3339_utc_ms(ts).unwrap();
            assert_eq!(format_rfc3339_utc_ms(ms), ts);
        }

        // Fractional seconds parsing (.5 -> 500ms, .05 -> 50ms, .123456 -> 123ms)
        let base = parse_rfc3339_utc_ms("2026-06-01T00:00:00Z").unwrap();
        assert_eq!(
            parse_rfc3339_utc_ms("2026-06-01T00:00:00.5Z").unwrap(),
            base + 500
        );
        assert_eq!(
            parse_rfc3339_utc_ms("2026-06-01T00:00:00.05Z").unwrap(),
            base + 50
        );
        assert_eq!(
            parse_rfc3339_utc_ms("2026-06-01T00:00:00.123999Z").unwrap(),
            base + 123
        );

        // Malformed timestamps rejected
        for bad in [
            "2026-06-01T00:00:00",      // missing Z
            "2026-06-01 00:00:00Z",     // missing T
            "xxxx-06-01T00:00:00Z",     // invalid year
            "2026-xx-01T00:00:00Z",     // invalid month
            "2026-06-xxT00:00:00Z",     // invalid day
            "2026-13-01T00:00:00Z",     // month > 12
            "2026-00-01T00:00:00Z",     // month == 0
            "2026-06-01-01T00:00:00Z",  // extra date segment
            "2026-06-01T00:00:00.Z",    // empty fraction
            "2026-06-01T00:00:00.12aZ", // non-digit fraction
            "2026-06-01Txx:00:00Z",     // invalid hour
            "2026-06-01T00:xx:00Z",     // invalid minute
            "2026-06-01T00:00:xxZ",     // invalid second
            "2026-06-01T24:00:00Z",     // hour > 23
            "2026-06-01T00:60:00Z",     // min > 59
            "2026-06-01T00:00:60Z",     // sec > 59
            "2026-06-01T00:00:00:00Z",  // extra time segment
            "1969-12-31T23:59:59Z",     // pre-epoch
        ] {
            assert!(parse_rfc3339_utc_ms(bad).is_err(), "should fail: {bad}");
        }
    }

    #[test]
    fn scope_intersection_and_allowed_recipient_matching() {
        let vc_scopes = vec![
            DelegationScope::InboxRead,
            DelegationScope::EnvelopeSend,
            DelegationScope::InboxRead,
        ];
        // None -> preserves deduplicated VC scopes
        assert_eq!(
            compute_effective_scopes(None, &vc_scopes),
            vec![DelegationScope::InboxRead, DelegationScope::EnvelopeSend]
        );
        // Some([]) -> empty intersection (deny all)
        assert!(compute_effective_scopes(Some(&[]), &vc_scopes).is_empty());
        // Partial intersection
        assert_eq!(
            compute_effective_scopes(Some(&[DelegationScope::EnvelopeSend]), &vc_scopes),
            vec![DelegationScope::EnvelopeSend]
        );

        // Recipient matching: empty allows all, exact DID, exact alias, wildcard DID & alias, non-match
        assert!(matches_allowed_recipient("did:jwk:any", &[], &[]));
        let rules = vec![
            "did:jwk:exact".to_string(),
            "web:nta.go.jp".to_string(),
            "did:jwk:prefix-*".to_string(),
            "web:gov-*".to_string(),
        ];
        assert!(matches_allowed_recipient("did:jwk:exact", &[], &rules));
        assert!(matches_allowed_recipient(
            "did:jwk:other",
            &["web:nta.go.jp"],
            &rules
        ));
        assert!(matches_allowed_recipient("did:jwk:prefix-123", &[], &rules));
        assert!(matches_allowed_recipient(
            "did:jwk:other",
            &["web:gov-tokyo"],
            &rules
        ));
        assert!(!matches_allowed_recipient(
            "did:jwk:unlisted",
            &["web:other.example"],
            &rules
        ));
    }

    #[test]
    fn delegation_vc_validation_and_all_redelegation_attenuation_failures() {
        let now_ms: u64 = 1_796_200_000_000;
        let principal = Es256SigningKeyPair::generate().unwrap();
        let agent_a = Es256SigningKeyPair::generate().unwrap();
        let agent_b = Es256SigningKeyPair::generate().unwrap();
        let rogue = Es256SigningKeyPair::generate().unwrap();

        let make_subject = |actor: &Es256SigningKeyPair,
                            constraints: Option<DelegationConstraints>,
                            parent: Option<AgentDelegationCredential>| {
            AgentDelegationSubject {
                id: actor.did.clone(),
                principal_did: principal.did.clone(),
                signing_key_id: "#agent-1".into(),
                encryption_key_id: None,
                actor_type: ActorType::AiAgent,
                agent_label: "agent".into(),
                scopes: vec![DelegationScope::EnvelopeSend, DelegationScope::InboxRead],
                constraints,
                min_manifest_seq: Some(1),
                parent_delegation: parent.map(Box::new),
            }
        };

        // issue_delegation_credential rejects invalid window and empty scopes
        assert!(
            issue_delegation_credential(
                &principal,
                make_subject(&agent_a, None, None),
                None,
                now_ms,
                now_ms
            )
            .is_err()
        );
        let mut no_scopes = make_subject(&agent_a, None, None);
        no_scopes.scopes.clear();
        assert!(
            issue_delegation_credential(&principal, no_scopes, None, now_ms, now_ms + 1000)
                .is_err()
        );

        let parent_constraints = DelegationConstraints {
            allowed_recipients: vec!["did:jwk:allowed-*".into()],
            allowed_payload_kinds: vec!["document".into()],
            allowed_oid4vp_claims: vec!["org.iso.18013.5.1:age_over_20".into()],
            allowed_target_anchors: vec!["jp:gov:nta".into()],
            require_human_countersign_for: vec![DelegationScope::EnvelopeSend],
            max_envelope_bytes: Some(10_000),
            max_blob_bytes: Some(50_000),
            max_delegation_depth: Some(2),
            allow_statutory_individual_number: Some(false),
        };
        let root_vc = issue_delegation_credential(
            &principal,
            make_subject(&agent_a, Some(parent_constraints.clone()), None),
            Some("urn:uuid:root-vc".into()),
            now_ms,
            now_ms + 3_600_000,
        )
        .unwrap();

        // Direct field tamper / validation error paths on root_vc
        let mut bad = root_vc.clone();
        bad.context = vec!["https://wrong.example".into()];
        assert!(verify_delegation_credential(&bad, now_ms + 1, None, None, None).is_err());

        let mut bad = root_vc.clone();
        bad.vc_type = vec!["VerifiableCredential".into()];
        assert!(verify_delegation_credential(&bad, now_ms + 1, None, None, None).is_err());

        let mut bad = root_vc.clone();
        bad.valid_until = bad.valid_from.clone();
        assert!(verify_delegation_credential(&bad, now_ms + 1, None, None, None).is_err());

        // Not yet valid
        assert!(verify_delegation_credential(&root_vc, now_ms - 1, None, None, None).is_err());

        let mut bad = root_vc.clone();
        bad.credential_subject.agent_label = String::new();
        assert!(verify_delegation_credential(&bad, now_ms + 1, None, None, None).is_err());

        let mut bad = root_vc.clone();
        bad.credential_subject.scopes.clear();
        assert!(verify_delegation_credential(&bad, now_ms + 1, None, None, None).is_err());

        // Expected principal/actor/signing_key_id mismatches
        assert!(
            verify_delegation_credential(&root_vc, now_ms + 1, Some(&rogue.did), None, None)
                .is_err()
        );
        assert!(
            verify_delegation_credential(&root_vc, now_ms + 1, None, Some(&rogue.did), None)
                .is_err()
        );
        assert!(
            verify_delegation_credential(&root_vc, now_ms + 1, None, None, Some("#wrong")).is_err()
        );

        let mut bad = root_vc.clone();
        bad.proof.proof_type = "WrongProof".into();
        assert!(verify_delegation_credential(&bad, now_ms + 1, None, None, None).is_err());

        let mut bad = root_vc.clone();
        bad.proof.verification_method = format!("{}#root", rogue.did);
        assert!(verify_delegation_credential(&bad, now_ms + 1, None, None, None).is_err());

        let mut bad = root_vc.clone();
        bad.proof.proof_value = "!!!not-base64!!!".into();
        assert!(verify_delegation_credential(&bad, now_ms + 1, None, None, None).is_err());

        let mut bad = root_vc.clone();
        bad.credential_subject.agent_label = "tampered".into();
        assert!(verify_delegation_credential(&bad, now_ms + 1, None, None, None).is_err());

        // Root VC signed by non-principal rejected
        let rogue_root = issue_delegation_credential(
            &rogue,
            make_subject(&agent_a, None, None),
            None,
            now_ms,
            now_ms + 3_600_000,
        )
        .unwrap();
        assert!(verify_delegation_credential(&rogue_root, now_ms + 1, None, None, None).is_err());

        // Helper for valid attenuated child constraints
        let valid_child_constraints = || DelegationConstraints {
            allowed_recipients: vec!["did:jwk:allowed-1".into()],
            allowed_payload_kinds: vec!["document".into()],
            allowed_oid4vp_claims: vec!["org.iso.18013.5.1:age_over_20".into()],
            allowed_target_anchors: vec!["jp:gov:nta".into()],
            require_human_countersign_for: vec![DelegationScope::EnvelopeSend],
            max_envelope_bytes: Some(5_000),
            max_blob_bytes: Some(25_000),
            max_delegation_depth: Some(1),
            allow_statutory_individual_number: Some(false),
        };

        // 1. Wrong redelegation issuer
        let bad_issuer = issue_delegation_credential(
            &rogue,
            make_subject(
                &agent_b,
                Some(valid_child_constraints()),
                Some(root_vc.clone()),
            ),
            None,
            now_ms,
            now_ms + 1_000_000,
        )
        .unwrap();
        assert!(verify_delegation_credential(&bad_issuer, now_ms + 1, None, None, None).is_err());

        // 2. Depth exceeded (child_max >= parent_max)
        let mut c = valid_child_constraints();
        c.max_delegation_depth = Some(2);
        let bad_depth = issue_delegation_credential(
            &agent_a,
            make_subject(&agent_b, Some(c), Some(root_vc.clone())),
            None,
            now_ms,
            now_ms + 1_000_000,
        )
        .unwrap();
        assert!(verify_delegation_credential(&bad_depth, now_ms + 1, None, None, None).is_err());

        // 3. Validity window exceeds parent
        let bad_window = issue_delegation_credential(
            &agent_a,
            make_subject(
                &agent_b,
                Some(valid_child_constraints()),
                Some(root_vc.clone()),
            ),
            None,
            now_ms,
            now_ms + 7_200_000,
        )
        .unwrap();
        assert!(verify_delegation_credential(&bad_window, now_ms + 1, None, None, None).is_err());

        // 4. Recipient escalation
        let mut c = valid_child_constraints();
        c.allowed_recipients = vec!["did:jwk:unlisted".into()];
        let bad_recip = issue_delegation_credential(
            &agent_a,
            make_subject(&agent_b, Some(c), Some(root_vc.clone())),
            None,
            now_ms,
            now_ms + 1_000_000,
        )
        .unwrap();
        assert!(verify_delegation_credential(&bad_recip, now_ms + 1, None, None, None).is_err());

        // 5. Payload kind escalation
        let mut c = valid_child_constraints();
        c.allowed_payload_kinds = vec!["text".into()];
        let bad_kind = issue_delegation_credential(
            &agent_a,
            make_subject(&agent_b, Some(c), Some(root_vc.clone())),
            None,
            now_ms,
            now_ms + 1_000_000,
        )
        .unwrap();
        assert!(verify_delegation_credential(&bad_kind, now_ms + 1, None, None, None).is_err());

        // 6. Dropped HITL requirement
        let mut c = valid_child_constraints();
        c.require_human_countersign_for.clear();
        let bad_hitl = issue_delegation_credential(
            &agent_a,
            make_subject(&agent_b, Some(c), Some(root_vc.clone())),
            None,
            now_ms,
            now_ms + 1_000_000,
        )
        .unwrap();
        assert!(verify_delegation_credential(&bad_hitl, now_ms + 1, None, None, None).is_err());

        // 7. OID4VP claims escalation
        let mut c = valid_child_constraints();
        c.allowed_oid4vp_claims = vec!["org.iso.18013.5.1:family_name".into()];
        let bad_claims = issue_delegation_credential(
            &agent_a,
            make_subject(&agent_b, Some(c), Some(root_vc.clone())),
            None,
            now_ms,
            now_ms + 1_000_000,
        )
        .unwrap();
        assert!(verify_delegation_credential(&bad_claims, now_ms + 1, None, None, None).is_err());

        // 8. Target anchor escalation
        let mut c = valid_child_constraints();
        c.allowed_target_anchors = vec!["jp:gov:other".into()];
        let bad_anchor = issue_delegation_credential(
            &agent_a,
            make_subject(&agent_b, Some(c), Some(root_vc.clone())),
            None,
            now_ms,
            now_ms + 1_000_000,
        )
        .unwrap();
        assert!(verify_delegation_credential(&bad_anchor, now_ms + 1, None, None, None).is_err());

        // 9. max_envelope_bytes escalation (higher or None)
        let mut c = valid_child_constraints();
        c.max_envelope_bytes = Some(20_000);
        let bad_env_bytes = issue_delegation_credential(
            &agent_a,
            make_subject(&agent_b, Some(c), Some(root_vc.clone())),
            None,
            now_ms,
            now_ms + 1_000_000,
        )
        .unwrap();
        assert!(
            verify_delegation_credential(&bad_env_bytes, now_ms + 1, None, None, None).is_err()
        );

        // 10. max_blob_bytes escalation (None when parent has limit)
        let mut c = valid_child_constraints();
        c.max_blob_bytes = None;
        let bad_blob_bytes = issue_delegation_credential(
            &agent_a,
            make_subject(&agent_b, Some(c), Some(root_vc.clone())),
            None,
            now_ms,
            now_ms + 1_000_000,
        )
        .unwrap();
        assert!(
            verify_delegation_credential(&bad_blob_bytes, now_ms + 1, None, None, None).is_err()
        );

        // 11. allow_statutory_individual_number escalation
        let mut c = valid_child_constraints();
        c.allow_statutory_individual_number = Some(true);
        let bad_mynum = issue_delegation_credential(
            &agent_a,
            make_subject(&agent_b, Some(c), Some(root_vc.clone())),
            None,
            now_ms,
            now_ms + 1_000_000,
        )
        .unwrap();
        assert!(verify_delegation_credential(&bad_mynum, now_ms + 1, None, None, None).is_err());

        // 12. Valid attenuated child passes
        let good_child = issue_delegation_credential(
            &agent_a,
            make_subject(
                &agent_b,
                Some(valid_child_constraints()),
                Some(root_vc.clone()),
            ),
            None,
            now_ms,
            now_ms + 1_000_000,
        )
        .unwrap();
        assert_eq!(
            verify_delegation_credential(&good_child, now_ms + 1, None, None, None)
                .unwrap()
                .depth,
            1
        );

        // 13. Chain depth > MAX_REDELEGATION_CHAIN_LENGTH rejected
        assert!(verify_delegation_inner(&root_vc, now_ms + 1, None, None, None, 6).is_err());
    }

    #[test]
    fn approval_attestation_and_audit_chain_error_paths() {
        let principal = Es256SigningKeyPair::generate().unwrap();
        let other = Es256SigningKeyPair::generate().unwrap();
        let recipient = Es256SigningKeyPair::generate().unwrap();
        let doc_hash = Digest32::from_bytes([0x11; 32]);
        let del_digest = Digest32::from_bytes([0x22; 32]);
        let other_digest = Digest32::from_bytes([0x33; 32]);

        let approval = issue_approval_attestation(
            &principal,
            recipient.did.clone(),
            doc_hash,
            del_digest,
            1_796_200_000,
        )
        .unwrap();

        // Invalid schema
        let mut bad = approval.clone();
        bad.schema = "wrong".into();
        assert!(
            verify_approval_attestation(
                &bad,
                &principal.did,
                &recipient.did,
                Some(&doc_hash),
                &del_digest
            )
            .is_err()
        );
        // Principal mismatch
        assert!(
            verify_approval_attestation(
                &approval,
                &other.did,
                &recipient.did,
                Some(&doc_hash),
                &del_digest
            )
            .is_err()
        );
        // Recipient mismatch
        assert!(
            verify_approval_attestation(
                &approval,
                &principal.did,
                &other.did,
                Some(&doc_hash),
                &del_digest
            )
            .is_err()
        );
        // Delegation digest mismatch
        assert!(
            verify_approval_attestation(
                &approval,
                &principal.did,
                &recipient.did,
                Some(&doc_hash),
                &other_digest
            )
            .is_err()
        );
        // Missing expected doc_sha256
        assert!(
            verify_approval_attestation(
                &approval,
                &principal.did,
                &recipient.did,
                None,
                &del_digest
            )
            .is_err()
        );
        // Zero approved_at timestamp
        let mut bad = approval.clone();
        bad.approved_at = 0;
        assert!(
            verify_approval_attestation(
                &bad,
                &principal.did,
                &recipient.did,
                Some(&doc_hash),
                &del_digest
            )
            .is_err()
        );
        // Invalid proof base64 & tampered timestamp
        let mut bad = approval.clone();
        bad.proof = "!!!".into();
        assert!(
            verify_approval_attestation(
                &bad,
                &principal.did,
                &recipient.did,
                Some(&doc_hash),
                &del_digest
            )
            .is_err()
        );
        let mut bad = approval;
        bad.approved_at += 1;
        assert!(
            verify_approval_attestation(
                &bad,
                &principal.did,
                &recipient.did,
                Some(&doc_hash),
                &del_digest
            )
            .is_err()
        );

        // Audit chain v2: seq == 0 rejected, bad schema rejected, genesis mismatch, seq gap, hash break
        assert!(
            create_audit_entry_v2(
                0,
                GENESIS_AUDIT_HASH,
                OrgOpenAuditAction::Open,
                None,
                None,
                recipient.did.clone(),
                &principal,
                format!("{}#root", principal.did),
                principal.did.clone(),
                ActorType::Principal,
                None,
                None,
                None,
                1_796_200_000,
            )
            .is_err()
        );

        let e1 = create_audit_entry_v2(
            1,
            GENESIS_AUDIT_HASH,
            OrgOpenAuditAction::Open,
            None,
            Some("d1".into()),
            recipient.did.clone(),
            &principal,
            format!("{}#root", principal.did),
            principal.did.clone(),
            ActorType::Principal,
            None,
            None,
            None,
            1_796_200_000,
        )
        .unwrap();
        let h1 = compute_audit_entry_hash(&e1).unwrap();
        let e2_bad_prev = create_audit_entry_v2(
            2,
            GENESIS_AUDIT_HASH, // broken hash link (should be h1)
            OrgOpenAuditAction::Ack,
            None,
            Some("d1".into()),
            recipient.did.clone(),
            &principal,
            format!("{}#root", principal.did),
            principal.did.clone(),
            ActorType::Principal,
            None,
            None,
            None,
            1_796_200_001,
        )
        .unwrap();
        let e3_seq_gap = create_audit_entry_v2(
            3,
            h1,
            OrgOpenAuditAction::Ack,
            None,
            Some("d1".into()),
            recipient.did.clone(),
            &principal,
            format!("{}#root", principal.did),
            principal.did.clone(),
            ActorType::Principal,
            None,
            None,
            None,
            1_796_200_002,
        )
        .unwrap();

        // Wrong genesis hash fails at index 0
        assert_eq!(
            verify_audit_chain_v2(std::slice::from_ref(&e1), other_digest)
                .unwrap_err()
                .0,
            0
        );
        // Broken prev_entry_hash link fails at index 1
        assert_eq!(
            verify_audit_chain_v2(&[e1.clone(), e2_bad_prev], GENESIS_AUDIT_HASH)
                .unwrap_err()
                .0,
            1
        );
        // Sequence gap fails at index 1
        assert_eq!(
            verify_audit_chain_v2(&[e1.clone(), e3_seq_gap], GENESIS_AUDIT_HASH)
                .unwrap_err()
                .0,
            1
        );
        // Invalid schema and invalid base64 proof rejected in verify_audit_entry_v2
        let mut bad_e = e1.clone();
        bad_e.schema = "wrong".into();
        assert!(verify_audit_entry_v2(&bad_e).is_err());
        let mut bad_e = e1;
        bad_e.proof = "!!!".into();
        assert!(verify_audit_entry_v2(&bad_e).is_err());
    }

    #[test]
    fn verify_delegated_actor_for_envelope_constraints_policy_and_hitl() {
        use send_types::{ActorClaim, BlobId, BlobRef, DeliveryBody};

        let now_sec: u64 = 1_796_200_000;
        let now_ms = now_sec * 1_000;
        let principal = Es256SigningKeyPair::generate().unwrap();
        let agent = Es256SigningKeyPair::generate().unwrap();
        let recipient = Es256SigningKeyPair::generate().unwrap();
        let other = Es256SigningKeyPair::generate().unwrap();

        let principal_subkey = ManifestSigningKey {
            id: "#root".into(),
            alg: "ES256".into(),
            public_key_jwk: principal.public_jwk.clone(),
            expires_at: None,
            actor_type: None,
            actor_did: None,
            agent_label: None,
            scopes: None,
        };
        let agent_subkey = ManifestSigningKey {
            id: "#agent-1".into(),
            alg: "ES256".into(),
            public_key_jwk: agent.public_jwk.clone(),
            expires_at: Some(now_sec + 3600),
            actor_type: Some(ActorType::AiAgent),
            actor_did: Some(agent.did.clone()),
            agent_label: Some("worker".into()),
            scopes: Some(vec![DelegationScope::EnvelopeSend]),
        };
        let manifest = EndpointManifest {
            schema: "sorane.delivery.manifest.v2".into(),
            subject_did: principal.did.clone(),
            seq: 2,
            updated_at: now_sec,
            expires_at: now_sec + 3600,
            encryption_keys: vec![],
            signing_keys: vec![agent_subkey.clone()],
            crypto_capabilities: None,
            relays: vec![],
            submission_policy: None,
            successor: None,
            proof: None,
        };

        let plain_payload = DeliveryPayload {
            kind: "document".into(),
            filename: None,
            body: DeliveryBody::Text { text: "hi".into() },
            call_id: None,
            expires_at: None,
            act: None,
        };

        // 1. Principal without ActorClaim -> VerifiedActor::Principal
        let p_actor = verify_delegated_actor_for_envelope(
            &principal.did,
            &recipient.did,
            &[],
            "#root",
            &principal_subkey,
            &plain_payload,
            None,
            &manifest,
            None,
            None,
            now_sec,
            Some(now_ms),
        )
        .unwrap();
        assert!(matches!(p_actor, VerifiedActor::Principal { .. }));

        // 2. Recipient policy disallows delegated agents / blocks payload kind
        let disallow_policy = SubmissionPolicy {
            allow_delegated_agents: Some(false),
            ..Default::default()
        };
        assert!(
            verify_delegated_actor_for_envelope(
                &principal.did,
                &recipient.did,
                &[],
                "#agent-1",
                &agent_subkey,
                &plain_payload,
                None,
                &manifest,
                Some(&disallow_policy),
                None,
                now_sec,
                Some(now_ms),
            )
            .is_err()
        );
        let block_kind_policy = SubmissionPolicy {
            blocked_agent_payload_kinds: vec!["document".into()],
            ..Default::default()
        };
        assert!(
            verify_delegated_actor_for_envelope(
                &principal.did,
                &recipient.did,
                &[],
                "#agent-1",
                &agent_subkey,
                &plain_payload,
                None,
                &manifest,
                Some(&block_kind_policy),
                None,
                now_sec,
                Some(now_ms),
            )
            .is_err()
        );

        // 3. Missing payload.act on delegated subkey rejected
        assert!(
            verify_delegated_actor_for_envelope(
                &principal.did,
                &recipient.did,
                &[],
                "#agent-1",
                &agent_subkey,
                &plain_payload,
                None,
                &manifest,
                None,
                None,
                now_sec,
                Some(now_ms),
            )
            .is_err()
        );

        // Issue valid delegation VC with recipient, payload kind, max_blob_bytes, and HITL constraints
        let vc = issue_delegation_credential(
            &principal,
            AgentDelegationSubject {
                id: agent.did.clone(),
                principal_did: principal.did.clone(),
                signing_key_id: "#agent-1".into(),
                encryption_key_id: None,
                actor_type: ActorType::AiAgent,
                agent_label: "worker".into(),
                scopes: vec![DelegationScope::EnvelopeSend],
                constraints: Some(DelegationConstraints {
                    allowed_recipients: vec![recipient.did.as_str().into()],
                    allowed_payload_kinds: vec!["document".into()],
                    max_blob_bytes: Some(1024),
                    require_human_countersign_for: vec![DelegationScope::EnvelopeSend],
                    ..Default::default()
                }),
                min_manifest_seq: Some(2),
                parent_delegation: None,
            },
            None,
            now_ms - 1000,
            now_ms + 3_600_000,
        )
        .unwrap();
        let vc_digest = compute_delegation_digest(&vc).unwrap();
        let doc_hash = Digest32::from_bytes([0xaa; 32]);
        let doc_hash_hex = doc_hash.to_hex();
        let approval = issue_approval_attestation(
            &principal,
            recipient.did.clone(),
            doc_hash,
            vc_digest,
            now_ms, // test ms-epoch branch (> 10_000_000_000)
        )
        .unwrap();

        let make_payload = |act: ActorClaim| DeliveryPayload {
            kind: "document".into(),
            filename: None,
            body: DeliveryBody::Text { text: "ok".into() },
            call_id: None,
            expires_at: None,
            act: Some(act),
        };
        let valid_act = ActorClaim {
            actor_did: agent.did.clone(),
            actor_type: ActorType::AiAgent,
            on_behalf_of: principal.did.clone(),
            signing_key_id: "#agent-1".into(),
            delegation_digest: vc_digest,
            delegation_vc: Some(vc.clone()),
            human_approval: Some(approval),
            runtime: None,
        };

        // Valid full flow succeeds with human_approved == true
        let ok = verify_delegated_actor_for_envelope(
            &principal.did,
            &recipient.did,
            &[],
            "#agent-1",
            &agent_subkey,
            &make_payload(valid_act.clone()),
            Some(&doc_hash_hex),
            &manifest,
            None,
            Some(DelegationScope::EnvelopeSend),
            now_sec,
            Some(now_ms),
        )
        .unwrap();
        assert!(matches!(
            ok,
            VerifiedActor::DelegatedAgent {
                human_approved: true,
                ..
            }
        ));

        // Mismatched on_behalf_of, actor_did, signing_key_id, missing delegation_vc, digest mismatch
        let mut bad_act = valid_act.clone();
        bad_act.on_behalf_of = other.did.clone();
        assert!(
            verify_delegated_actor_for_envelope(
                &principal.did,
                &recipient.did,
                &[],
                "#agent-1",
                &agent_subkey,
                &make_payload(bad_act),
                Some(&doc_hash_hex),
                &manifest,
                None,
                None,
                now_sec,
                Some(now_ms),
            )
            .is_err()
        );

        let mut bad_act = valid_act.clone();
        bad_act.actor_did = other.did.clone();
        assert!(
            verify_delegated_actor_for_envelope(
                &principal.did,
                &recipient.did,
                &[],
                "#agent-1",
                &agent_subkey,
                &make_payload(bad_act),
                Some(&doc_hash_hex),
                &manifest,
                None,
                None,
                now_sec,
                Some(now_ms),
            )
            .is_err()
        );

        let mut bad_act = valid_act.clone();
        bad_act.signing_key_id = "#wrong".into();
        assert!(
            verify_delegated_actor_for_envelope(
                &principal.did,
                &recipient.did,
                &[],
                "#agent-1",
                &agent_subkey,
                &make_payload(bad_act),
                Some(&doc_hash_hex),
                &manifest,
                None,
                None,
                now_sec,
                Some(now_ms),
            )
            .is_err()
        );

        let mut bad_act = valid_act.clone();
        bad_act.delegation_vc = None;
        assert!(
            verify_delegated_actor_for_envelope(
                &principal.did,
                &recipient.did,
                &[],
                "#agent-1",
                &agent_subkey,
                &make_payload(bad_act),
                Some(&doc_hash_hex),
                &manifest,
                None,
                None,
                now_sec,
                Some(now_ms),
            )
            .is_err()
        );

        let mut bad_act = valid_act.clone();
        bad_act.delegation_digest = Digest32::from_bytes([0xff; 32]);
        assert!(
            verify_delegated_actor_for_envelope(
                &principal.did,
                &recipient.did,
                &[],
                "#agent-1",
                &agent_subkey,
                &make_payload(bad_act),
                Some(&doc_hash_hex),
                &manifest,
                None,
                None,
                now_sec,
                Some(now_ms),
            )
            .is_err()
        );

        // Older manifest seq rejected
        let mut old_manifest = manifest.clone();
        old_manifest.seq = 1;
        assert!(
            verify_delegated_actor_for_envelope(
                &principal.did,
                &recipient.did,
                &[],
                "#agent-1",
                &agent_subkey,
                &make_payload(valid_act.clone()),
                Some(&doc_hash_hex),
                &old_manifest,
                None,
                None,
                now_sec,
                Some(now_ms),
            )
            .is_err()
        );

        // Empty manifest scopes intersection rejects required action
        let mut empty_scope_subkey = agent_subkey.clone();
        empty_scope_subkey.scopes = Some(vec![]);
        assert!(
            verify_delegated_actor_for_envelope(
                &principal.did,
                &recipient.did,
                &[],
                "#agent-1",
                &empty_scope_subkey,
                &make_payload(valid_act.clone()),
                Some(&doc_hash_hex),
                &manifest,
                None,
                None,
                now_sec,
                Some(now_ms),
            )
            .is_err()
        );

        // Disallowed recipient rejected
        assert!(
            verify_delegated_actor_for_envelope(
                &principal.did,
                &other.did,
                &[],
                "#agent-1",
                &agent_subkey,
                &make_payload(valid_act.clone()),
                Some(&doc_hash_hex),
                &manifest,
                None,
                None,
                now_sec,
                Some(now_ms),
            )
            .is_err()
        );

        // Disallowed payload kind rejected
        let mut bad_kind_payload = make_payload(valid_act.clone());
        bad_kind_payload.kind = "text".into();
        assert!(
            verify_delegated_actor_for_envelope(
                &principal.did,
                &recipient.did,
                &[],
                "#agent-1",
                &agent_subkey,
                &bad_kind_payload,
                Some(&doc_hash_hex),
                &manifest,
                None,
                None,
                now_sec,
                Some(now_ms),
            )
            .is_err()
        );

        // max_blob_bytes violation rejected
        let big_blob_payload = DeliveryPayload {
            kind: "document".into(),
            filename: Some("big.bin".into()),
            body: DeliveryBody::Blob {
                blob_ref: Box::new(BlobRef {
                    blob_id: BlobId(Digest32::from_bytes([1u8; 32])),
                    blob_key: "AAAA".into(),
                    blob_iv: "BBBB".into(),
                    size: 2048,
                    chunk_size: None,
                    chunk_count: None,
                    plain_sha256: send_types::PlainSha256(Digest32::from_bytes([2u8; 32])),
                    cipher_sha256: None,
                    filename: "big.bin".into(),
                    mime_type: "application/octet-stream".into(),
                    hosting_mode: None,
                    blob_url: None,
                }),
            },
            call_id: None,
            expires_at: None,
            act: Some(valid_act.clone()),
        };
        assert!(
            verify_delegated_actor_for_envelope(
                &principal.did,
                &recipient.did,
                &[],
                "#agent-1",
                &agent_subkey,
                &big_blob_payload,
                Some(&doc_hash_hex),
                &manifest,
                None,
                None,
                now_sec,
                Some(now_ms),
            )
            .is_err()
        );

        // Missing human_approval when HITL required rejected
        let mut no_hitl_act = valid_act.clone();
        no_hitl_act.human_approval = None;
        assert!(
            verify_delegated_actor_for_envelope(
                &principal.did,
                &recipient.did,
                &[],
                "#agent-1",
                &agent_subkey,
                &make_payload(no_hitl_act),
                Some(&doc_hash_hex),
                &manifest,
                None,
                None,
                now_sec,
                Some(now_ms),
            )
            .is_err()
        );

        // Stale human_approval (> 86400s old) and future human_approval (> 300s ahead) rejected as Expired
        let stale_approval = issue_approval_attestation(
            &principal,
            recipient.did.clone(),
            doc_hash,
            vc_digest,
            now_sec - 90_000,
        )
        .unwrap();
        let mut stale_act = valid_act.clone();
        stale_act.human_approval = Some(stale_approval);
        assert!(matches!(
            verify_delegated_actor_for_envelope(
                &principal.did,
                &recipient.did,
                &[],
                "#agent-1",
                &agent_subkey,
                &make_payload(stale_act),
                Some(&doc_hash_hex),
                &manifest,
                None,
                None,
                now_sec,
                Some(now_ms),
            ),
            Err(CoseError::Expired)
        ));

        let future_approval = issue_approval_attestation(
            &principal,
            recipient.did.clone(),
            doc_hash,
            vc_digest,
            now_sec + 600,
        )
        .unwrap();
        let mut future_act = valid_act;
        future_act.human_approval = Some(future_approval);
        assert!(matches!(
            verify_delegated_actor_for_envelope(
                &principal.did,
                &recipient.did,
                &[],
                "#agent-1",
                &agent_subkey,
                &make_payload(future_act),
                Some(&doc_hash_hex),
                &manifest,
                None,
                None,
                now_sec,
                Some(now_ms),
            ),
            Err(CoseError::Expired)
        ));
    }

    #[test]
    fn agent_oid4vp_dcql_policy_redaction_and_triage_edge_cases() {
        use crate::mdoc::{EphemeralP256JweKey, build_dcql_query, sign_oid4vp_request_jwt};

        // Bare wildcard rejected
        let wildcard_dcql = serde_json::json!({
            "credentials": [{
                "id": "id1",
                "format": "mso_mdoc",
                "claims": [{ "path": ["*", "family_name"] }]
            }]
        })
        .to_string();
        assert!(validate_agent_oid4vp_dcql_policy(&wildcard_dcql, false, None, None).is_err());

        let wildcard_claim = serde_json::json!({
            "credentials": [{
                "id": "id1",
                "format": "mso_mdoc",
                "claims": [{ "path": ["org.iso.18013.5.1", "*"] }]
            }]
        })
        .to_string();
        assert!(validate_agent_oid4vp_dcql_policy(&wildcard_claim, false, None, None).is_err());

        // Agent constraints: individual_number blocked unless allow_statutory_individual_number == Some(true)
        let basis = StatutoryBasis {
            law_name: "番号法".into(),
            provision: "第9条".into(),
            purpose: "税務手続".into(),
            authorized_verifier_id: "jp:gov:nta".into(),
        };
        let mynum_dcql = build_dcql_query(
            "id1",
            "org.iso.18013.5.1.jp.MyNumberCard",
            &[DcqlClaimSpec {
                namespace: "org.iso.18013.5.1.jp".into(),
                claim_name: "individual_number".into(),
            }],
            Some(&basis),
        )
        .unwrap();
        let deny_constraints = DelegationConstraints {
            allow_statutory_individual_number: Some(false),
            ..Default::default()
        };
        assert!(
            validate_agent_oid4vp_dcql_policy(
                &mynum_dcql,
                true,
                Some(&basis),
                Some(&deny_constraints)
            )
            .is_err()
        );

        // Namespace wildcard pattern ("org.iso.18013.5.1.jp:*") and exact match allowed; unlisted rejected
        let allow_constraints = DelegationConstraints {
            allow_statutory_individual_number: Some(true),
            allowed_oid4vp_claims: vec![" ".into(), "org.iso.18013.5.1.jp:*".into()],
            ..Default::default()
        };
        assert!(
            validate_agent_oid4vp_dcql_policy(
                &mynum_dcql,
                true,
                Some(&basis),
                Some(&allow_constraints)
            )
            .is_ok()
        );
        let narrow_constraints = DelegationConstraints {
            allow_statutory_individual_number: Some(true),
            allowed_oid4vp_claims: vec!["org.iso.18013.5.1.jp:family_name".into()],
            ..Default::default()
        };
        assert!(
            validate_agent_oid4vp_dcql_policy(
                &mynum_dcql,
                true,
                Some(&basis),
                Some(&narrow_constraints)
            )
            .is_err()
        );

        // redact_sensitive_mdoc_claims_for_llm isolates individual_number and keeps non-sensitive claims
        let mut ns_claims = BTreeMap::new();
        ns_claims.insert("family_name".into(), serde_json::json!("Sorane"));
        ns_claims.insert(
            "individual_number".into(),
            serde_json::json!("123456789012"),
        );
        let mut claims_map = BTreeMap::new();
        claims_map.insert("org.iso.18013.5.1.jp".into(), ns_claims);
        let doc = VerifiedMdocDocument {
            doc_type: "org.iso.18013.5.1.jp.MyNumberCard".into(),
            claims: claims_map,
            issuer_cert_chain_der: vec![],
            device_key_jwk: None,
            valid_from: Some("2026-01-01T00:00:00Z".into()),
            valid_until: Some("2030-01-01T00:00:00Z".into()),
        };
        let redacted = redact_sensitive_mdoc_claims_for_llm(&[doc], 1_800_000_000);
        assert_eq!(redacted.redacted_documents.len(), 1);
        assert_eq!(redacted.redacted_documents[0].redacted_claim_count, 1);
        assert_eq!(
            redacted.redacted_documents[0].claims["org.iso.18013.5.1.jp"]["family_name"],
            serde_json::json!("Sorane")
        );
        assert_eq!(
            redacted.redacted_documents[0].claims["org.iso.18013.5.1.jp"]["individual_number"]["redacted"],
            serde_json::json!(true)
        );
        assert_eq!(redacted.isolated_pii.len(), 1);
        assert!(redacted.isolated_pii[0].vault_ref.starts_with("pii_"));
        assert_eq!(
            redacted.isolated_pii[0].value,
            serde_json::json!("123456789012")
        );

        // triage_incoming_oid4vp_request edge cases
        let bad_json = triage_incoming_oid4vp_request("{not-json");
        assert!(!bad_json.policy_valid);
        assert_eq!(bad_json.action_hint, "reject_policy_violation");

        let missing_jwt = triage_incoming_oid4vp_request(
            &serde_json::json!({
                "protocol": "openid4vp-v1-signed",
                "client_id": "https://verifier.example",
                "dcql_query": {
                    "credentials": [{
                        "id": "id1",
                        "format": "mso_mdoc",
                        "claims": [{ "path": ["org.iso.18013.5.1.jp", "individual_number"] }]
                    }]
                }
            })
            .to_string(),
        );
        assert!(!missing_jwt.policy_valid);
        assert!(missing_jwt.requests_individual_number);
        assert_eq!(
            missing_jwt.rejection_reason.as_deref(),
            Some("missing_signed_request_jwt")
        );

        // Unsigned benign request with inline dcql_query object passes triage
        let unsigned_ok = triage_incoming_oid4vp_request(
            &serde_json::json!({
                "clientId": "https://verifier.example",
                "dcql_query": {
                    "credentials": [{
                        "id": "id1",
                        "format": "mso_mdoc",
                        "claims": [{ "path": ["org.iso.18013.5.1", "age_over_20"] }]
                    }]
                }
            })
            .to_string(),
        );
        assert!(unsigned_ok.policy_valid);
        assert!(!unsigned_ok.is_signed_request);
        assert_eq!(
            unsigned_ok.action_hint,
            "escalate_to_mobile_digital_credentials_api"
        );

        // Signed request with statutory_basis mismatch vs JAR rejected; inheriting from JAR succeeds
        let verifier = Es256SigningKeyPair::generate().unwrap();
        let eph = EphemeralP256JweKey::generate("eph-t2").unwrap();
        let jwt = sign_oid4vp_request_jwt(
            &verifier,
            verifier.did.as_str(),
            "n-2",
            &mynum_dcql,
            &eph.public_jwk,
            Some(&basis),
            1_800_000_000,
            1_800_000_300,
        )
        .unwrap();
        let other_basis = StatutoryBasis {
            purpose: "別目的".into(),
            ..basis.clone()
        };
        let mismatch_basis = triage_incoming_oid4vp_request_at(
            &serde_json::json!({
                "protocol": "openid4vp-v1-signed",
                "client_id": verifier.did,
                "nonce": "n-2",
                "dcql_query_json": mynum_dcql,
                "signed_request_jwt": jwt,
                "statutory_basis": other_basis,
            })
            .to_string(),
            Some(1_800_000_010),
            None,
        );
        assert!(!mismatch_basis.policy_valid);

        let inherit_basis = triage_incoming_oid4vp_request_at(
            &serde_json::json!({
                "protocol": "openid4vp-v1-signed",
                "client_id": verifier.did,
                "nonce": "n-2",
                "dcql_query_json": mynum_dcql,
                "signed_request_jwt": jwt,
            })
            .to_string(),
            Some(1_800_000_010),
            None,
        );
        assert!(inherit_basis.policy_valid);
        assert!(inherit_basis.has_statutory_basis);
    }
}
