// SPDX-License-Identifier: MIT OR Apache-2.0
//! Profile E: AI Agent Delegation (AgentDelegationCredential), Human-in-the-Loop
//! ApprovalAttestation, and Tamper-Evident Audit Log Hash Chain (OrgOpenAuditEntry v2).

use crate::cose::{CoseError, Es256SigningKeyPair, sign_cose_sign1, verify_cose_sign1};
use base64ct::{Base64UrlUnpadded, Encoding};
use send_types::{
    ActorType, AgentDelegationCredential, AgentDelegationSubject, ApprovalAttestation,
    DelegationScope, DidJwk, Digest32, EnvelopeId, OrgOpenAuditAction, OrgOpenAuditEntryV2,
    ReceiptProof,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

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
    if date_it.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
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

pub fn issue_delegation_credential(
    issuer: &Es256SigningKeyPair,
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
    let verification_method = format!("{}#root", issuer.did);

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
    obj.insert("issuer".into(), Value::String(issuer.did.as_str().into()));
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
        issuer: issuer.did.clone(),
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
        digest,
        valid_from_ms,
        valid_until_ms,
        depth,
    })
}

pub fn issue_approval_attestation(
    principal: &Es256SigningKeyPair,
    recipient_did: DidJwk,
    doc_sha256: Digest32,
    delegation_digest: Digest32,
    approved_at: u64,
) -> Result<ApprovalAttestation, CoseError> {
    let body = serde_json::json!({
        "schema": "sorane.delivery.approval.v1",
        "approved_by_did": principal.did,
        "recipient_did": recipient_did,
        "doc_sha256": doc_sha256,
        "delegation_digest": delegation_digest,
        "approved_at": approved_at,
    });
    let payload = canonical_json_bytes(&body)?;
    let kid = format!("{}#root", principal.did);
    let sig = sign_cose_sign1(&payload, principal, &kid, &[], vec![])?;
    Ok(ApprovalAttestation {
        schema: "sorane.delivery.approval.v1".into(),
        approved_by_did: principal.did.clone(),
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
    if let Some(doc_hash) = expected_doc_sha256
        && &attestation.doc_sha256 != doc_hash
    {
        return Err(CoseError::Malformed("approval_doc_sha256_mismatch".into()));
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
pub fn create_audit_entry_v2(
    seq: u64,
    prev_entry_hash: Digest32,
    action: OrgOpenAuditAction,
    envelope_id: Option<EnvelopeId>,
    doc_id: Option<String>,
    recipient_did: DidJwk,
    signer: &Es256SigningKeyPair,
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
        opened_by_did: signer.did.clone(),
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
}
