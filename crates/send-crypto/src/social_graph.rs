// SPDX-License-Identifier: MIT OR Apache-2.0
//! DID Management Model, Pairwise Anti-Spam, Social Graph (2-primitive x 3-axis),
//! and Delegation integration.
//! Matches:
//!   - `docs/design/did-management-and-social-graph.md`
//!   - `docs/formal/delivery/DeliverySpec/SocialGraph.lean`

use crate::cose::{
    CoseError, EncryptionPrivateKey, Es256SigningKeyPair, key_hash_from_did, sign_cose_sign1,
    sign_manifest, verify_cose_sign1, verify_signed_manifest,
};
use base64ct::{Base64UrlUnpadded, Encoding};
use rand_core::{OsRng, RngCore};
use send_types::{
    DidJwk, EndpointManifest, KeyHash, ManifestEncryptionKey, RelayEndpoint, TrustLevel,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SocialGraphError {
    #[error("invitation expired")]
    Expired,
    #[error("invitation max uses exceeded")]
    MaxUsesExceeded,
    #[error("invalid manifest: {0}")]
    InvalidManifest(String),
    #[error("invalid signature: {0}")]
    InvalidSignature(String),
    #[error("missing anchor attestation")]
    MissingAnchorAttestation,
    #[error("anchor trust level must not be self_asserted")]
    UnverifiedAnchorTrust,
    #[error("endorser channel is not active")]
    InactiveEndorserChannel,
    #[error("submission policy rejected")]
    SubmissionPolicyRejected,
    #[error("sensitive knock rejected for unverified target")]
    SensitiveKnockUnverifiedTarget,
    #[error("knock session id mismatch")]
    KnockIdMismatch,
    #[error("initiator did mismatch")]
    InitiatorDidMismatch,
    #[error("delegation scope missing")]
    DelegationScopeMissing,
    #[error("delegation actor mismatch")]
    DelegationActorMismatch,
    #[error("delegation target anchor mismatch")]
    DelegationTargetAnchorMismatch,
    #[error("delegation outside validity window")]
    DelegationOutsideValidityWindow,
    #[error("delegate cannot perform root-only channel operation")]
    DelegateForbiddenRootOp,
    #[error("pairwise bucket already bound to another active channel")]
    DuplicateActiveBucket,
    #[error("channel not found")]
    NotFound,
    #[error("crypto error: {0}")]
    Crypto(String),
}

impl From<CoseError> for SocialGraphError {
    fn from(err: CoseError) -> Self {
        Self::Crypto(err.to_string())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    Relationship,
    Thread,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstablishmentPrimitive {
    Invite,
    Knock,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyTier {
    Standard,
    High,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelStatus {
    Invited,
    PendingVerification,
    Active,
    Muted,
    Archived,
    Revoked,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum KeyScope {
    Personal,
    OrgDuty,
    RoleRestricted { allowed_roles: Vec<String> },
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ChannelActor {
    Principal {
        did: DidJwk,
    },
    Delegate {
        principal_did: DidJwk,
        actor_did: DidJwk,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ChannelRootOp {
    RevokePrincipalChannel,
    RemovePrincipalKey,
    AddOrRemoveDelegateKey,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ScopedEncryptionKey {
    pub id: String,
    pub alg: String,
    pub role: Option<String>,
    pub retiring: bool,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct AnchorAttestation {
    pub anchor_did: DidJwk,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_alias: Option<String>,
    pub proof: String,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ChannelInvitation {
    pub schema: String,
    pub invite_nonce: String,
    pub inviter_channel_did: DidJwk,
    pub inviter_manifest: EndpointManifest,
    pub kind: ChannelKind,
    pub privacy_tier: PrivacyTier,
    pub expires_at: u64,
    pub max_uses: u32,
    pub requires_verified_anchor: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_attestation: Option<AnchorAttestation>,
    pub requires_endorsement: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endorser_channel_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_oid4vp: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepted_vc_types: Vec<String>,
    pub proof: String,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ChannelDelegationGrant {
    pub schema: String,
    pub principal_did: DidJwk,
    pub actor_did: DidJwk,
    pub allowed_target_anchor: DidJwk,
    pub allow_channel_establish: bool,
    pub valid_from: u64,
    pub valid_until: u64,
    pub proof: String,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ChannelKnockRequest {
    pub schema: String,
    pub knock_id: String,
    pub initiator_did: DidJwk,
    pub initiator_channel_did: DidJwk,
    pub initiator_manifest: EndpointManifest,
    pub target_anchor_did: DidJwk,
    pub is_sensitive: bool,
    pub created_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_grant: Option<ChannelDelegationGrant>,
    pub proof: String,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ChannelKnockUpgradeResponse {
    pub schema: String,
    pub knock_id: String,
    pub responder_did: DidJwk,
    pub responder_channel_did: DidJwk,
    pub responder_manifest: EndpointManifest,
    pub bound_initiator_did: DidJwk,
    pub issued_at: u64,
    pub proof: String,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct InviteTrackingState {
    pub invite_nonce: String,
    pub expires_at: u64,
    pub max_uses: u32,
    pub used_count: u32,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ChannelEntry {
    pub channel_id: String,
    pub contact_id: String,
    pub did: DidJwk,
    pub bucket: KeyHash,
    pub kind: ChannelKind,
    pub establishment: EstablishmentPrimitive,
    pub status: ChannelStatus,
    pub privacy_tier: PrivacyTier,
    pub key_scope: KeyScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_state: Option<InviteTrackingState>,
    pub created_at: u64,
    pub updated_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<u64>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PushBinding {
    pub bucket: KeyHash,
    pub endpoint: String,
}

fn random_hex(len: usize) -> String {
    let mut bytes = vec![0u8; len];
    OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn canonical_invite_bytes(inv: &ChannelInvitation) -> Result<Vec<u8>, SocialGraphError> {
    let payload = serde_json::json!({
        "schema": inv.schema,
        "invite_nonce": inv.invite_nonce,
        "inviter_channel_did": inv.inviter_channel_did.as_str(),
        "inviter_manifest_seq": inv.inviter_manifest.seq,
        "inviter_manifest_proof": inv.inviter_manifest.proof,
        "kind": inv.kind,
        "privacy_tier": inv.privacy_tier,
        "expires_at": inv.expires_at,
        "max_uses": inv.max_uses,
        "requires_verified_anchor": inv.requires_verified_anchor,
        "requires_endorsement": inv.requires_endorsement,
        "endorser_channel_id": inv.endorser_channel_id,
        "require_oid4vp": inv.require_oid4vp.unwrap_or(false),
        "accepted_vc_types": inv.accepted_vc_types,
    });
    serde_json::to_vec(&payload).map_err(|e| SocialGraphError::Crypto(e.to_string()))
}

fn canonical_anchor_binding_bytes(
    inv: &ChannelInvitation,
    anchor_did: &DidJwk,
) -> Result<Vec<u8>, SocialGraphError> {
    let payload = serde_json::json!({
        "schema": "sorane.delivery.channel.invite.anchor.v1",
        "anchor_did": anchor_did.as_str(),
        "invite_nonce": inv.invite_nonce,
        "inviter_channel_did": inv.inviter_channel_did.as_str(),
        "expires_at": inv.expires_at,
        "max_uses": inv.max_uses,
    });
    serde_json::to_vec(&payload).map_err(|e| SocialGraphError::Crypto(e.to_string()))
}

fn canonical_knock_bytes(req: &ChannelKnockRequest) -> Result<Vec<u8>, SocialGraphError> {
    let payload = serde_json::json!({
        "schema": req.schema,
        "knock_id": req.knock_id,
        "initiator_did": req.initiator_did.as_str(),
        "initiator_channel_did": req.initiator_channel_did.as_str(),
        "initiator_manifest_proof": req.initiator_manifest.proof,
        "target_anchor_did": req.target_anchor_did.as_str(),
        "is_sensitive": req.is_sensitive,
        "created_at": req.created_at,
        "delegation_proof": req.delegation_grant.as_ref().map(|g| g.proof.as_str()),
    });
    serde_json::to_vec(&payload).map_err(|e| SocialGraphError::Crypto(e.to_string()))
}

fn canonical_upgrade_bytes(
    resp: &ChannelKnockUpgradeResponse,
) -> Result<Vec<u8>, SocialGraphError> {
    let payload = serde_json::json!({
        "schema": resp.schema,
        "knock_id": resp.knock_id,
        "responder_did": resp.responder_did.as_str(),
        "responder_channel_did": resp.responder_channel_did.as_str(),
        "responder_manifest_proof": resp.responder_manifest.proof,
        "bound_initiator_did": resp.bound_initiator_did.as_str(),
        "issued_at": resp.issued_at,
    });
    serde_json::to_vec(&payload).map_err(|e| SocialGraphError::Crypto(e.to_string()))
}

fn canonical_delegation_bytes(grant: &ChannelDelegationGrant) -> Result<Vec<u8>, SocialGraphError> {
    let payload = serde_json::json!({
        "schema": grant.schema,
        "principal_did": grant.principal_did.as_str(),
        "actor_did": grant.actor_did.as_str(),
        "allowed_target_anchor": grant.allowed_target_anchor.as_str(),
        "allow_channel_establish": grant.allow_channel_establish,
        "valid_from": grant.valid_from,
        "valid_until": grant.valid_until,
    });
    serde_json::to_vec(&payload).map_err(|e| SocialGraphError::Crypto(e.to_string()))
}

pub struct CreatedInvitation {
    pub invitation: ChannelInvitation,
    pub signing_key: Es256SigningKeyPair,
    pub bucket: KeyHash,
}

#[allow(clippy::too_many_arguments)]
pub fn create_channel_invitation(
    relays: Vec<RelayEndpoint>,
    kind: ChannelKind,
    privacy_tier: PrivacyTier,
    ttl_seconds: u64,
    max_uses: u32,
    now_sec: u64,
    anchor_signer: Option<(&Es256SigningKeyPair, Option<String>)>,
    endorser_channel_id: Option<String>,
) -> Result<CreatedInvitation, SocialGraphError> {
    let signing_key = Es256SigningKeyPair::generate()?;
    let enc_key = EncryptionPrivateKey::generate_xwing("#enc-1");
    let bucket = key_hash_from_did(&signing_key.did)?;

    let unsigned_manifest = EndpointManifest {
        schema: "sorane.delivery.manifest.v2".into(),
        subject_did: signing_key.did.clone(),
        seq: 1,
        updated_at: now_sec,
        expires_at: now_sec + ttl_seconds.max(60),
        encryption_keys: vec![ManifestEncryptionKey {
            id: enc_key.id().to_string(),
            alg: enc_key.alg_name().to_string(),
            status: None,
            decrypt_only_until: None,
            holder_label: None,
            role: None,
            public_key_jwk: enc_key.public_jwk().clone(),
        }],
        signing_keys: Vec::new(),
        successor: None,
        submission_policy: None,
        relays,
        proof: None,
    };
    let manifest = sign_manifest(unsigned_manifest, &signing_key)?;

    let mut inv = ChannelInvitation {
        schema: "sorane.delivery.channel.invite.v1".into(),
        invite_nonce: random_hex(16),
        inviter_channel_did: signing_key.did.clone(),
        inviter_manifest: manifest,
        kind,
        privacy_tier,
        expires_at: now_sec + ttl_seconds.max(1),
        max_uses: max_uses.max(1),
        requires_verified_anchor: anchor_signer.is_some(),
        anchor_attestation: None,
        requires_endorsement: endorser_channel_id.is_some(),
        endorser_channel_id,
        require_oid4vp: None,
        accepted_vc_types: Vec::new(),
        proof: String::new(),
    };

    if let Some((anchor_kp, alias)) = anchor_signer {
        let ab = canonical_anchor_binding_bytes(&inv, &anchor_kp.did)?;
        let sig = sign_cose_sign1(
            &ab,
            anchor_kp,
            &format!("{}#root", anchor_kp.did.as_str()),
            &[],
            Vec::new(),
        )?;
        inv.anchor_attestation = Some(AnchorAttestation {
            anchor_did: anchor_kp.did.clone(),
            anchor_alias: alias,
            proof: Base64UrlUnpadded::encode_string(&sig),
        });
    }

    let ib = canonical_invite_bytes(&inv)?;
    let sig = sign_cose_sign1(
        &ib,
        &signing_key,
        &format!("{}#root", signing_key.did.as_str()),
        &[],
        Vec::new(),
    )?;
    inv.proof = Base64UrlUnpadded::encode_string(&sig);

    Ok(CreatedInvitation {
        invitation: inv,
        signing_key,
        bucket,
    })
}

pub fn verify_channel_invitation(
    inv: &ChannelInvitation,
    now_sec: u64,
    used_count: u32,
    anchor_trust: Option<TrustLevel>,
    graph: Option<&ContactGraphStore>,
) -> Result<(), SocialGraphError> {
    if now_sec > inv.expires_at {
        return Err(SocialGraphError::Expired);
    }
    if used_count >= inv.max_uses {
        return Err(SocialGraphError::MaxUsesExceeded);
    }
    if inv.inviter_manifest.subject_did != inv.inviter_channel_did {
        return Err(SocialGraphError::InvalidManifest(
            "subject_did mismatch".into(),
        ));
    }
    verify_signed_manifest(&inv.inviter_manifest, now_sec)
        .map_err(|e| SocialGraphError::InvalidManifest(e.to_string()))?;

    let pub_jwk = inv
        .inviter_channel_did
        .decode_public_jwk()
        .map_err(|e| SocialGraphError::InvalidSignature(e.to_string()))?;
    let sig_bytes = Base64UrlUnpadded::decode_vec(&inv.proof)
        .map_err(|e| SocialGraphError::InvalidSignature(e.to_string()))?;
    let verified = verify_cose_sign1(&sig_bytes, &pub_jwk, &[])
        .map_err(|e| SocialGraphError::InvalidSignature(e.to_string()))?;
    if verified.payload != canonical_invite_bytes(inv)? {
        return Err(SocialGraphError::InvalidSignature(
            "invite payload mismatch".into(),
        ));
    }

    if inv.requires_verified_anchor {
        let att = inv
            .anchor_attestation
            .as_ref()
            .ok_or(SocialGraphError::MissingAnchorAttestation)?;
        if matches!(anchor_trust, None | Some(TrustLevel::SelfAsserted)) {
            return Err(SocialGraphError::UnverifiedAnchorTrust);
        }
        let anchor_pub = att
            .anchor_did
            .decode_public_jwk()
            .map_err(|e| SocialGraphError::InvalidSignature(e.to_string()))?;
        let anchor_sig = Base64UrlUnpadded::decode_vec(&att.proof)
            .map_err(|e| SocialGraphError::InvalidSignature(e.to_string()))?;
        let verified_anchor = verify_cose_sign1(&anchor_sig, &anchor_pub, &[])
            .map_err(|e| SocialGraphError::InvalidSignature(e.to_string()))?;
        if verified_anchor.payload != canonical_anchor_binding_bytes(inv, &att.anchor_did)? {
            return Err(SocialGraphError::InvalidSignature(
                "anchor payload mismatch".into(),
            ));
        }
    }

    if inv.requires_endorsement {
        let ok = inv
            .endorser_channel_id
            .as_deref()
            .zip(graph)
            .is_some_and(|(cid, g)| g.has_active_channel(cid));
        if !ok {
            return Err(SocialGraphError::InactiveEndorserChannel);
        }
    }

    Ok(())
}

pub fn create_channel_delegation_grant(
    principal: &Es256SigningKeyPair,
    actor_did: DidJwk,
    allowed_target_anchor: DidJwk,
    allow_channel_establish: bool,
    valid_from: u64,
    valid_until: u64,
) -> Result<ChannelDelegationGrant, SocialGraphError> {
    let mut grant = ChannelDelegationGrant {
        schema: "sorane.delivery.channel.delegation.v1".into(),
        principal_did: principal.did.clone(),
        actor_did,
        allowed_target_anchor,
        allow_channel_establish,
        valid_from,
        valid_until,
        proof: String::new(),
    };
    let bytes = canonical_delegation_bytes(&grant)?;
    let sig = sign_cose_sign1(
        &bytes,
        principal,
        &format!("{}#root", principal.did.as_str()),
        &[],
        Vec::new(),
    )?;
    grant.proof = Base64UrlUnpadded::encode_string(&sig);
    Ok(grant)
}

pub fn verify_channel_delegation_grant(
    grant: &ChannelDelegationGrant,
    actor_did: &DidJwk,
    target_anchor_did: &DidJwk,
    now_sec: u64,
) -> Result<(), SocialGraphError> {
    if !grant.allow_channel_establish {
        return Err(SocialGraphError::DelegationScopeMissing);
    }
    if &grant.actor_did != actor_did {
        return Err(SocialGraphError::DelegationActorMismatch);
    }
    if &grant.allowed_target_anchor != target_anchor_did {
        return Err(SocialGraphError::DelegationTargetAnchorMismatch);
    }
    if now_sec < grant.valid_from || now_sec >= grant.valid_until {
        return Err(SocialGraphError::DelegationOutsideValidityWindow);
    }
    let pub_jwk = grant
        .principal_did
        .decode_public_jwk()
        .map_err(|e| SocialGraphError::InvalidSignature(e.to_string()))?;
    let sig_bytes = Base64UrlUnpadded::decode_vec(&grant.proof)
        .map_err(|e| SocialGraphError::InvalidSignature(e.to_string()))?;
    let verified = verify_cose_sign1(&sig_bytes, &pub_jwk, &[])
        .map_err(|e| SocialGraphError::InvalidSignature(e.to_string()))?;
    if verified.payload != canonical_delegation_bytes(grant)? {
        return Err(SocialGraphError::InvalidSignature(
            "delegation payload mismatch".into(),
        ));
    }
    Ok(())
}

pub fn create_knock_request(
    initiator: &Es256SigningKeyPair,
    initiator_channel_did: DidJwk,
    initiator_manifest: EndpointManifest,
    target_anchor_did: DidJwk,
    is_sensitive: bool,
    now_sec: u64,
    delegation_grant: Option<ChannelDelegationGrant>,
) -> Result<ChannelKnockRequest, SocialGraphError> {
    let mut req = ChannelKnockRequest {
        schema: "sorane.delivery.channel.knock.v1".into(),
        knock_id: random_hex(16),
        initiator_did: initiator.did.clone(),
        initiator_channel_did,
        initiator_manifest,
        target_anchor_did,
        is_sensitive,
        created_at: now_sec,
        delegation_grant,
        proof: String::new(),
    };
    let bytes = canonical_knock_bytes(&req)?;
    let sig = sign_cose_sign1(
        &bytes,
        initiator,
        &format!("{}#root", initiator.did.as_str()),
        &[],
        Vec::new(),
    )?;
    req.proof = Base64UrlUnpadded::encode_string(&sig);
    Ok(req)
}

pub fn create_knock_upgrade_response(
    knock_id: String,
    responder: &Es256SigningKeyPair,
    responder_channel_did: DidJwk,
    responder_manifest: EndpointManifest,
    bound_initiator_did: DidJwk,
    now_sec: u64,
) -> Result<ChannelKnockUpgradeResponse, SocialGraphError> {
    let mut resp = ChannelKnockUpgradeResponse {
        schema: "sorane.delivery.channel.upgrade.v1".into(),
        knock_id,
        responder_did: responder.did.clone(),
        responder_channel_did,
        responder_manifest,
        bound_initiator_did,
        issued_at: now_sec,
        proof: String::new(),
    };
    let bytes = canonical_upgrade_bytes(&resp)?;
    let sig = sign_cose_sign1(
        &bytes,
        responder,
        &format!("{}#root", responder.did.as_str()),
        &[],
        Vec::new(),
    )?;
    resp.proof = Base64UrlUnpadded::encode_string(&sig);
    Ok(resp)
}

pub fn verify_knock_upgrade(
    req: &ChannelKnockRequest,
    resp: &ChannelKnockUpgradeResponse,
    target_trust: TrustLevel,
    policy_passed: bool,
    now_sec: u64,
) -> Result<(), SocialGraphError> {
    if !policy_passed {
        return Err(SocialGraphError::SubmissionPolicyRejected);
    }
    if req.is_sensitive && target_trust == TrustLevel::SelfAsserted {
        return Err(SocialGraphError::SensitiveKnockUnverifiedTarget);
    }
    if req.knock_id != resp.knock_id {
        return Err(SocialGraphError::KnockIdMismatch);
    }
    if req.initiator_did != resp.bound_initiator_did {
        return Err(SocialGraphError::InitiatorDidMismatch);
    }

    let init_pub = req
        .initiator_did
        .decode_public_jwk()
        .map_err(|e| SocialGraphError::InvalidSignature(e.to_string()))?;
    let init_sig = Base64UrlUnpadded::decode_vec(&req.proof)
        .map_err(|e| SocialGraphError::InvalidSignature(e.to_string()))?;
    let init_v = verify_cose_sign1(&init_sig, &init_pub, &[])
        .map_err(|e| SocialGraphError::InvalidSignature(e.to_string()))?;
    if init_v.payload != canonical_knock_bytes(req)? {
        return Err(SocialGraphError::InvalidSignature(
            "knock payload mismatch".into(),
        ));
    }

    let resp_pub = resp
        .responder_did
        .decode_public_jwk()
        .map_err(|e| SocialGraphError::InvalidSignature(e.to_string()))?;
    let resp_sig = Base64UrlUnpadded::decode_vec(&resp.proof)
        .map_err(|e| SocialGraphError::InvalidSignature(e.to_string()))?;
    let resp_v = verify_cose_sign1(&resp_sig, &resp_pub, &[])
        .map_err(|e| SocialGraphError::InvalidSignature(e.to_string()))?;
    if resp_v.payload != canonical_upgrade_bytes(resp)? {
        return Err(SocialGraphError::InvalidSignature(
            "upgrade payload mismatch".into(),
        ));
    }

    if let Some(grant) = &req.delegation_grant {
        verify_channel_delegation_grant(
            grant,
            &req.initiator_did,
            &req.target_anchor_did,
            now_sec,
        )?;
    }

    Ok(())
}

pub fn trust_from_endorsement_only(_introducer_trust: TrustLevel) -> TrustLevel {
    TrustLevel::SelfAsserted
}

pub fn select_scoped_wrap_keys<'a>(
    scope: &KeyScope,
    keys: &'a [ScopedEncryptionKey],
) -> Vec<&'a ScopedEncryptionKey> {
    keys.iter()
        .filter(|k| {
            if k.retiring {
                return false;
            }
            match scope {
                KeyScope::Personal | KeyScope::OrgDuty => true,
                KeyScope::RoleRestricted { allowed_roles } => k
                    .role
                    .as_ref()
                    .is_some_and(|r| allowed_roles.iter().any(|a| a == r)),
            }
        })
        .collect()
}

pub fn retire_delegate_key(
    keys: &[ScopedEncryptionKey],
    delegate_kid: &str,
) -> Vec<ScopedEncryptionKey> {
    keys.iter()
        .map(|k| {
            let mut next = k.clone();
            if next.id == delegate_kid {
                next.retiring = true;
            }
            next
        })
        .collect()
}

pub fn can_register_push_subscription(
    existing: &[PushBinding],
    channel: &ChannelEntry,
    endpoint: &str,
) -> bool {
    match channel.privacy_tier {
        PrivacyTier::Standard => true,
        PrivacyTier::High => !existing
            .iter()
            .any(|b| b.endpoint == endpoint && b.bucket != channel.bucket),
    }
}

pub fn authorize_channel_root_op(actor: &ChannelActor, _op: ChannelRootOp) -> bool {
    matches!(actor, ChannelActor::Principal { .. })
}

pub fn channel_status_rank(status: ChannelStatus) -> u8 {
    match status {
        ChannelStatus::Invited => 0,
        ChannelStatus::PendingVerification => 1,
        ChannelStatus::Active => 2,
        ChannelStatus::Muted => 3,
        ChannelStatus::Archived => 4,
        ChannelStatus::Revoked => 5,
    }
}

pub fn channel_status_join(a: ChannelStatus, b: ChannelStatus) -> ChannelStatus {
    if channel_status_rank(b) > channel_status_rank(a) {
        b
    } else {
        a
    }
}

pub fn can_accept_delivery(status: ChannelStatus) -> bool {
    matches!(status, ChannelStatus::Active | ChannelStatus::Muted)
}

#[derive(Default, Clone, Debug, Serialize, Deserialize)]
pub struct ContactGraphStore {
    channels: HashMap<String, ChannelEntry>,
}

impl ContactGraphStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_channel(&mut self, channel: ChannelEntry) -> Result<(), SocialGraphError> {
        for existing in self.channels.values() {
            if existing.channel_id != channel.channel_id
                && existing.bucket == channel.bucket
                && can_accept_delivery(existing.status)
                && can_accept_delivery(channel.status)
            {
                return Err(SocialGraphError::DuplicateActiveBucket);
            }
        }
        self.channels.insert(channel.channel_id.clone(), channel);
        Ok(())
    }

    pub fn get_channel(&self, channel_id: &str) -> Option<&ChannelEntry> {
        self.channels.get(channel_id)
    }

    pub fn has_active_channel(&self, channel_id: &str) -> bool {
        self.channels
            .get(channel_id)
            .is_some_and(|c| c.status == ChannelStatus::Active)
    }

    pub fn revoke_channel(
        &mut self,
        channel_id: &str,
        actor: &ChannelActor,
        now_ms: u64,
    ) -> Result<(), SocialGraphError> {
        if !authorize_channel_root_op(actor, ChannelRootOp::RevokePrincipalChannel) {
            return Err(SocialGraphError::DelegateForbiddenRootOp);
        }
        let ch = self
            .channels
            .get_mut(channel_id)
            .ok_or(SocialGraphError::NotFound)?;
        ch.status = ChannelStatus::Revoked;
        ch.revoked_at = Some(now_ms);
        ch.updated_at = now_ms;
        Ok(())
    }

    pub fn merge_from(&mut self, remote: &ContactGraphStore) {
        for (cid, rch) in &remote.channels {
            match self.channels.get_mut(cid) {
                None => {
                    self.channels.insert(cid.clone(), rch.clone());
                }
                Some(local) => {
                    let merged_status = channel_status_join(local.status, rch.status);
                    let merged_updated = local.updated_at.max(rch.updated_at);
                    let merged_revoked = if merged_status == ChannelStatus::Revoked {
                        local.revoked_at.or(rch.revoked_at).or(Some(merged_updated))
                    } else {
                        None
                    };
                    if rch.updated_at > local.updated_at {
                        *local = rch.clone();
                    }
                    local.status = merged_status;
                    local.updated_at = merged_updated;
                    local.revoked_at = merged_revoked;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_relays() -> Vec<RelayEndpoint> {
        vec![RelayEndpoint {
            priority: 1,
            url: "https://send.sorane.dev/api/delivery/v1".into(),
            provider: "cloudflare".into(),
        }]
    }

    #[test]
    fn invite_single_use_expiry_and_anchor_binding() {
        let now = 1_800_000_000;
        let anchor = Es256SigningKeyPair::generate().unwrap();
        let created = create_channel_invitation(
            sample_relays(),
            ChannelKind::Thread,
            PrivacyTier::Standard,
            600,
            1,
            now,
            Some((&anchor, Some("corp:jp:8000012010038".into()))),
            None,
        )
        .unwrap();

        assert_eq!(
            verify_channel_invitation(
                &created.invitation,
                now,
                0,
                Some(TrustLevel::SelfAsserted),
                None
            ),
            Err(SocialGraphError::UnverifiedAnchorTrust)
        );
        assert!(
            verify_channel_invitation(
                &created.invitation,
                now,
                0,
                Some(TrustLevel::VcAttested),
                None
            )
            .is_ok()
        );
        assert_eq!(
            verify_channel_invitation(
                &created.invitation,
                now,
                1,
                Some(TrustLevel::VcAttested),
                None
            ),
            Err(SocialGraphError::MaxUsesExceeded)
        );
        assert_eq!(
            verify_channel_invitation(
                &created.invitation,
                now + 601,
                0,
                Some(TrustLevel::VcAttested),
                None
            ),
            Err(SocialGraphError::Expired)
        );
    }

    #[test]
    fn proxy_knock_delegation_and_role_scoping() {
        let now = 1_800_000_000;
        let principal = Es256SigningKeyPair::generate().unwrap();
        let advisor = Es256SigningKeyPair::generate().unwrap();
        let nta = Es256SigningKeyPair::generate().unwrap();
        let other = Es256SigningKeyPair::generate().unwrap();

        let adv_chan = create_channel_invitation(
            sample_relays(),
            ChannelKind::Thread,
            PrivacyTier::Standard,
            600,
            1,
            now,
            None,
            None,
        )
        .unwrap();
        let nta_chan = create_channel_invitation(
            sample_relays(),
            ChannelKind::Thread,
            PrivacyTier::Standard,
            600,
            1,
            now,
            None,
            None,
        )
        .unwrap();

        let grant = create_channel_delegation_grant(
            &principal,
            advisor.did.clone(),
            nta.did.clone(),
            true,
            now - 10,
            now + 3600,
        )
        .unwrap();

        assert_eq!(
            verify_channel_delegation_grant(&grant, &advisor.did, &other.did, now),
            Err(SocialGraphError::DelegationTargetAnchorMismatch)
        );

        let req = create_knock_request(
            &advisor,
            adv_chan.signing_key.did.clone(),
            adv_chan.invitation.inviter_manifest.clone(),
            nta.did.clone(),
            true,
            now,
            Some(grant),
        )
        .unwrap();
        let resp = create_knock_upgrade_response(
            req.knock_id.clone(),
            &nta,
            nta_chan.signing_key.did.clone(),
            nta_chan.invitation.inviter_manifest.clone(),
            advisor.did.clone(),
            now,
        )
        .unwrap();

        assert_eq!(
            verify_knock_upgrade(&req, &resp, TrustLevel::SelfAsserted, true, now),
            Err(SocialGraphError::SensitiveKnockUnverifiedTarget)
        );
        assert!(verify_knock_upgrade(&req, &resp, TrustLevel::VcAttested, true, now).is_ok());

        let keys = vec![
            ScopedEncryptionKey {
                id: "#principal".into(),
                alg: "X-Wing".into(),
                role: Some("principal".into()),
                retiring: false,
            },
            ScopedEncryptionKey {
                id: "#delegate".into(),
                alg: "X-Wing".into(),
                role: Some("delegate".into()),
                retiring: false,
            },
        ];
        let principal_only = select_scoped_wrap_keys(
            &KeyScope::RoleRestricted {
                allowed_roles: vec!["principal".into()],
            },
            &keys,
        );
        assert_eq!(principal_only.len(), 1);
        assert_eq!(principal_only[0].id, "#principal");

        let retired = retire_delegate_key(&keys, "#delegate");
        let after = select_scoped_wrap_keys(
            &KeyScope::RoleRestricted {
                allowed_roles: vec!["principal".into(), "delegate".into()],
            },
            &retired,
        );
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].id, "#principal");
    }

    #[test]
    fn revocation_isolation_push_tier_and_sync_lattice() {
        let now = 1_800_000_000;
        let a = create_channel_invitation(
            sample_relays(),
            ChannelKind::Relationship,
            PrivacyTier::Standard,
            600,
            1,
            now,
            None,
            None,
        )
        .unwrap();
        let b = create_channel_invitation(
            sample_relays(),
            ChannelKind::Thread,
            PrivacyTier::High,
            600,
            1,
            now,
            None,
            None,
        )
        .unwrap();

        let ch_a = ChannelEntry {
            channel_id: "ch-a".into(),
            contact_id: "c-a".into(),
            did: a.signing_key.did.clone(),
            bucket: a.bucket,
            kind: ChannelKind::Relationship,
            establishment: EstablishmentPrimitive::Invite,
            status: ChannelStatus::Active,
            privacy_tier: PrivacyTier::Standard,
            key_scope: KeyScope::Personal,
            invite_state: None,
            created_at: now,
            updated_at: now,
            revoked_at: None,
        };
        let ch_b = ChannelEntry {
            channel_id: "ch-b".into(),
            contact_id: "c-b".into(),
            did: b.signing_key.did.clone(),
            bucket: b.bucket,
            kind: ChannelKind::Thread,
            establishment: EstablishmentPrimitive::Knock,
            status: ChannelStatus::Active,
            privacy_tier: PrivacyTier::High,
            key_scope: KeyScope::RoleRestricted {
                allowed_roles: vec!["counselor".into()],
            },
            invite_state: None,
            created_at: now,
            updated_at: now,
            revoked_at: None,
        };

        let bindings = vec![PushBinding {
            bucket: a.bucket,
            endpoint: "https://push.example/1".into(),
        }];
        assert!(!can_register_push_subscription(
            &bindings,
            &ch_b,
            "https://push.example/1"
        ));
        assert!(can_register_push_subscription(
            &bindings,
            &ch_b,
            "https://push.example/unique"
        ));

        let mut dev1 = ContactGraphStore::new();
        dev1.add_channel(ch_a.clone()).unwrap();
        dev1.add_channel(ch_b.clone()).unwrap();
        let mut dev2 = dev1.clone();

        // Delegate cannot revoke
        assert_eq!(
            dev1.revoke_channel(
                "ch-a",
                &ChannelActor::Delegate {
                    principal_did: a.signing_key.did.clone(),
                    actor_did: b.signing_key.did.clone(),
                },
                now + 10,
            ),
            Err(SocialGraphError::DelegateForbiddenRootOp)
        );
        // Principal revokes ch-a, ch-b remains active
        dev1.revoke_channel(
            "ch-a",
            &ChannelActor::Principal {
                did: a.signing_key.did.clone(),
            },
            now + 10,
        )
        .unwrap();
        assert!(!can_accept_delivery(
            dev1.get_channel("ch-a").unwrap().status
        ));
        assert!(can_accept_delivery(
            dev1.get_channel("ch-b").unwrap().status
        ));

        // Stale remote active cannot resurrect revoked (Revocation Wins)
        dev2.channels.get_mut("ch-a").unwrap().updated_at = now + 999;
        dev1.merge_from(&dev2);
        assert_eq!(
            dev1.get_channel("ch-a").unwrap().status,
            ChannelStatus::Revoked
        );
        assert_eq!(
            trust_from_endorsement_only(TrustLevel::VcAttested),
            TrustLevel::SelfAsserted
        );
    }
}
