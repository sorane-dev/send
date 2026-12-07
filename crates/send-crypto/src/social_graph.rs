// SPDX-License-Identifier: MIT OR Apache-2.0
//! DID Management Model, Pairwise Anti-Spam, Social Graph (2-primitive x 3-axis),
//! and unified Profile E Delegation integration.
//! Matches:
//!   - `docs/design/did-management-and-social-graph.md`
//!   - `docs/formal/delivery/DeliverySpec/SocialGraph.lean`

use crate::cose::{
    CoseError, EncryptionPrivateKey, Es256SigningKeyPair, key_hash_from_did, sign_cose_sign1,
    sign_manifest, verify_cose_sign1, verify_signed_manifest,
};
use crate::delegation::{canonical_json_bytes, verify_delegation_credential};
use base64ct::{Base64UrlUnpadded, Encoding};
use send_types::{
    AgentDelegationCredential, DelegationScope, DidJwk, EncryptionKeyRole, EncryptionKeyStatus,
    EndpointManifest, KeyHash, ManifestEncryptionKey, RelayEndpoint, TrustLevel,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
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
    #[error("missing endorsement attestation")]
    MissingEndorsementAttestation,
    #[error("endorser channel is not active")]
    InactiveEndorserChannel,
    #[error("endorser did does not match active introducer channel")]
    EndorserDidMismatch,
    #[error("multi-use invite upgrade must allocate a distinct pairwise channel did")]
    MultiUseUpgradeSameChannel,
    #[error("multi-use invite upgrade nonce or inviter mismatch")]
    MultiUseUpgradeMismatch,
    #[error("submission policy rejected")]
    SubmissionPolicyRejected,
    #[error("sensitive knock rejected for unverified target")]
    SensitiveKnockUnverifiedTarget,
    #[error("responder did does not match target anchor did")]
    ResponderTargetAnchorMismatch,
    #[error("knock session id mismatch")]
    KnockIdMismatch,
    #[error("initiator did mismatch")]
    InitiatorDidMismatch,
    #[error("delegation verification failed: {0}")]
    DelegationInvalid(String),
    #[error("delegation scope channel:establish missing")]
    DelegationScopeMissing,
    #[error("delegation target anchor not allowed")]
    DelegationTargetAnchorMismatch,
    #[error("proxy channel manifest must bind an active role=\"principal\" encryption key")]
    MissingPrincipalEncryptionKey,
    #[error("proxy channel role=\"principal\" encryption key is not bound to vc.principal_did")]
    PrincipalEncryptionKeyUnbound,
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

/// Monotonic 5-state channel lifecycle (`MuteState` is tracked orthogonally via LWW).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelStatus {
    Invited,
    PendingVerification,
    Active,
    Archived,
    Revoked,
}

/// Orthogonal Last-Write-Wins mute state decoupled from monotonic `ChannelStatus`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct MuteState {
    pub muted: bool,
    pub updated_at: u64,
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
pub struct EndorsementAttestation {
    pub endorser_did: DidJwk,
    pub endorser_channel_id: String,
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
    #[serde(
        default,
        alias = "endorsement_attestation",
        skip_serializing_if = "Option::is_none"
    )]
    pub endorsement: Option<EndorsementAttestation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_oid4vp: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepted_vc_types: Vec<String>,
    pub proof: String,
}

/// Per-responder Pairwise upgrade returned when accepting a multi-use (`max_uses > 1`) invite.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ChannelInviteUpgradeResponse {
    pub schema: String,
    pub invite_nonce: String,
    pub inviter_channel_did: DidJwk,
    pub upgraded_channel_did: DidJwk,
    pub upgraded_manifest: EndpointManifest,
    #[serde(alias = "responder_channel_did")]
    pub bound_responder_did: DidJwk,
    pub issued_at: u64,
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
    pub delegation_vc: Option<AgentDelegationCredential>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_did: Option<DidJwk>,
    pub kind: ChannelKind,
    pub establishment: EstablishmentPrimitive,
    pub status: ChannelStatus,
    #[serde(default)]
    pub mute: MuteState,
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
    getrandom::fill(&mut bytes).expect("OS randomness unavailable");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn canonical_invite_bytes(inv: &ChannelInvitation) -> Result<Vec<u8>, SocialGraphError> {
    let payload = serde_json::json!({
        "accepted_vc_types": inv.accepted_vc_types,
        "expires_at": inv.expires_at,
        "invite_nonce": inv.invite_nonce,
        "inviter_channel_did": inv.inviter_channel_did.as_str(),
        "inviter_manifest_proof": inv.inviter_manifest.proof,
        "inviter_manifest_seq": inv.inviter_manifest.seq,
        "kind": inv.kind,
        "max_uses": inv.max_uses,
        "privacy_tier": inv.privacy_tier,
        "require_oid4vp": inv.require_oid4vp.unwrap_or(false),
        "requires_endorsement": inv.requires_endorsement,
        "requires_verified_anchor": inv.requires_verified_anchor,
        "schema": inv.schema,
    });
    canonical_json_bytes(&payload).map_err(SocialGraphError::from)
}

fn canonical_anchor_binding_bytes(
    inv: &ChannelInvitation,
    anchor_did: &DidJwk,
) -> Result<Vec<u8>, SocialGraphError> {
    let payload = serde_json::json!({
        "anchor_did": anchor_did.as_str(),
        "expires_at": inv.expires_at,
        "invite_nonce": inv.invite_nonce,
        "inviter_channel_did": inv.inviter_channel_did.as_str(),
        "max_uses": inv.max_uses,
        "schema": "sorane.delivery.channel.invite.anchor.v1",
    });
    canonical_json_bytes(&payload).map_err(SocialGraphError::from)
}

fn canonical_endorsement_binding_bytes(
    inv: &ChannelInvitation,
    endorser_did: &DidJwk,
    endorser_channel_id: &str,
) -> Result<Vec<u8>, SocialGraphError> {
    let payload = serde_json::json!({
        "endorser_channel_id": endorser_channel_id,
        "endorser_did": endorser_did.as_str(),
        "expires_at": inv.expires_at,
        "invite_nonce": inv.invite_nonce,
        "inviter_channel_did": inv.inviter_channel_did.as_str(),
        "schema": "sorane.delivery.channel.invite.endorsement.v1",
    });
    canonical_json_bytes(&payload).map_err(SocialGraphError::from)
}

fn canonical_multi_use_upgrade_bytes(
    upg: &ChannelInviteUpgradeResponse,
) -> Result<Vec<u8>, SocialGraphError> {
    let payload = serde_json::json!({
        "bound_responder_did": upg.bound_responder_did.as_str(),
        "invite_nonce": upg.invite_nonce,
        "inviter_channel_did": upg.inviter_channel_did.as_str(),
        "issued_at": upg.issued_at,
        "schema": upg.schema,
        "upgraded_channel_did": upg.upgraded_channel_did.as_str(),
        "upgraded_manifest_proof": upg.upgraded_manifest.proof,
    });
    canonical_json_bytes(&payload).map_err(SocialGraphError::from)
}

fn canonical_knock_bytes(req: &ChannelKnockRequest) -> Result<Vec<u8>, SocialGraphError> {
    let delegation_proof: serde_json::Value = match &req.delegation_vc {
        Some(vc) => serde_json::Value::String(vc.proof.proof_value.clone()),
        None => serde_json::Value::Null,
    };
    let payload = serde_json::json!({
        "created_at": req.created_at,
        "delegation_proof": delegation_proof,
        "initiator_channel_did": req.initiator_channel_did.as_str(),
        "initiator_did": req.initiator_did.as_str(),
        "initiator_manifest_proof": req.initiator_manifest.proof,
        "is_sensitive": req.is_sensitive,
        "knock_id": req.knock_id,
        "schema": req.schema,
        "target_anchor_did": req.target_anchor_did.as_str(),
    });
    canonical_json_bytes(&payload).map_err(SocialGraphError::from)
}

fn canonical_upgrade_bytes(
    resp: &ChannelKnockUpgradeResponse,
) -> Result<Vec<u8>, SocialGraphError> {
    let payload = serde_json::json!({
        "bound_initiator_did": resp.bound_initiator_did.as_str(),
        "issued_at": resp.issued_at,
        "knock_id": resp.knock_id,
        "responder_channel_did": resp.responder_channel_did.as_str(),
        "responder_did": resp.responder_did.as_str(),
        "responder_manifest_proof": resp.responder_manifest.proof,
        "schema": resp.schema,
    });
    canonical_json_bytes(&payload).map_err(SocialGraphError::from)
}

pub struct CreatedInvitation {
    pub invitation: ChannelInvitation,
    pub signing_key: Es256SigningKeyPair,
    pub encryption_keys: Vec<EncryptionPrivateKey>,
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
    endorser_signer: Option<(&Es256SigningKeyPair, String)>,
    encryption_key_roles: Option<&[(&str, EncryptionKeyRole)]>,
) -> Result<CreatedInvitation, SocialGraphError> {
    let signing_key = Es256SigningKeyPair::generate()?;
    let bucket = key_hash_from_did(&signing_key.did)?;

    let mut private_encryption_keys = Vec::new();
    let encryption_keys: Vec<ManifestEncryptionKey> = match encryption_key_roles {
        Some(specs) if !specs.is_empty() => specs
            .iter()
            .map(|(kid, role)| {
                let enc_key = EncryptionPrivateKey::generate_xwing(*kid);
                let entry = ManifestEncryptionKey {
                    id: enc_key.id().to_string(),
                    alg: enc_key.alg_name().to_string(),
                    status: Some(EncryptionKeyStatus::Active),
                    decrypt_only_until: None,
                    holder_label: None,
                    role: Some(role.clone()),
                    public_key_jwk: enc_key.public_jwk().clone(),
                };
                private_encryption_keys.push(enc_key);
                entry
            })
            .collect(),
        _ => {
            let enc_key = EncryptionPrivateKey::generate_xwing("#enc-1");
            let entry = ManifestEncryptionKey {
                id: enc_key.id().to_string(),
                alg: enc_key.alg_name().to_string(),
                status: Some(EncryptionKeyStatus::Active),
                decrypt_only_until: None,
                holder_label: None,
                role: None,
                public_key_jwk: enc_key.public_jwk().clone(),
            };
            private_encryption_keys.push(enc_key);
            vec![entry]
        }
    };

    let unsigned_manifest = EndpointManifest {
        schema: "sorane.delivery.manifest.v2".into(),
        subject_did: signing_key.did.clone(),
        seq: 1,
        updated_at: now_sec,
        expires_at: now_sec + ttl_seconds.max(60),
        encryption_keys,
        signing_keys: Vec::new(),
        successor: None,
        submission_policy: None,
        crypto_capabilities: None,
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
        requires_endorsement: endorser_signer.is_some(),
        endorsement: None,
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

    if let Some((endorser_kp, cid)) = endorser_signer {
        let eb = canonical_endorsement_binding_bytes(&inv, &endorser_kp.did, &cid)?;
        let sig = sign_cose_sign1(
            &eb,
            endorser_kp,
            &format!("{}#root", endorser_kp.did.as_str()),
            &[],
            Vec::new(),
        )?;
        inv.endorsement = Some(EndorsementAttestation {
            endorser_did: endorser_kp.did.clone(),
            endorser_channel_id: cid,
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
        encryption_keys: private_encryption_keys,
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
        let att = inv
            .endorsement
            .as_ref()
            .ok_or(SocialGraphError::MissingEndorsementAttestation)?;
        if att.endorser_channel_id.is_empty() {
            return Err(SocialGraphError::InactiveEndorserChannel);
        }
        let cid = att.endorser_channel_id.as_str();
        let introducer = graph
            .and_then(|g| g.get_channel(cid))
            .filter(|ch| ch.status == ChannelStatus::Active)
            .ok_or(SocialGraphError::InactiveEndorserChannel)?;
        let bound_peer_did = introducer
            .peer_did
            .as_ref()
            .ok_or(SocialGraphError::EndorserDidMismatch)?;
        if bound_peer_did != &att.endorser_did {
            return Err(SocialGraphError::EndorserDidMismatch);
        }
        let end_pub = att
            .endorser_did
            .decode_public_jwk()
            .map_err(|e| SocialGraphError::InvalidSignature(e.to_string()))?;
        let end_sig = Base64UrlUnpadded::decode_vec(&att.proof)
            .map_err(|e| SocialGraphError::InvalidSignature(e.to_string()))?;
        let verified_end = verify_cose_sign1(&end_sig, &end_pub, &[])
            .map_err(|e| SocialGraphError::InvalidSignature(e.to_string()))?;
        if verified_end.payload != canonical_endorsement_binding_bytes(inv, &att.endorser_did, cid)?
        {
            return Err(SocialGraphError::InvalidSignature(
                "endorsement payload mismatch".into(),
            ));
        }
    }

    Ok(())
}

pub fn create_multi_use_invite_upgrade(
    inv: &ChannelInvitation,
    inviter_rendezvous_key: &Es256SigningKeyPair,
    upgraded_channel_did: DidJwk,
    upgraded_manifest: EndpointManifest,
    bound_responder_did: DidJwk,
    now_sec: u64,
) -> Result<ChannelInviteUpgradeResponse, SocialGraphError> {
    if upgraded_channel_did == inv.inviter_channel_did {
        return Err(SocialGraphError::MultiUseUpgradeSameChannel);
    }
    let mut upg = ChannelInviteUpgradeResponse {
        schema: "sorane.delivery.channel.invite-upgrade.v1".into(),
        invite_nonce: inv.invite_nonce.clone(),
        inviter_channel_did: inv.inviter_channel_did.clone(),
        upgraded_channel_did,
        upgraded_manifest,
        bound_responder_did,
        issued_at: now_sec,
        proof: String::new(),
    };
    let bytes = canonical_multi_use_upgrade_bytes(&upg)?;
    let sig = sign_cose_sign1(
        &bytes,
        inviter_rendezvous_key,
        &format!("{}#root", inviter_rendezvous_key.did.as_str()),
        &[],
        Vec::new(),
    )?;
    upg.proof = Base64UrlUnpadded::encode_string(&sig);
    Ok(upg)
}

pub fn verify_multi_use_invite_upgrade(
    inv: &ChannelInvitation,
    upg: &ChannelInviteUpgradeResponse,
    expected_responder_did: &DidJwk,
    now_sec: u64,
) -> Result<(), SocialGraphError> {
    if upg.invite_nonce != inv.invite_nonce
        || upg.inviter_channel_did != inv.inviter_channel_did
        || &upg.bound_responder_did != expected_responder_did
    {
        return Err(SocialGraphError::MultiUseUpgradeMismatch);
    }
    if upg.upgraded_channel_did == inv.inviter_channel_did {
        return Err(SocialGraphError::MultiUseUpgradeSameChannel);
    }
    if upg.upgraded_manifest.subject_did != upg.upgraded_channel_did {
        return Err(SocialGraphError::InvalidManifest(
            "upgraded manifest subject_did mismatch".into(),
        ));
    }
    verify_signed_manifest(&upg.upgraded_manifest, now_sec)
        .map_err(|e| SocialGraphError::InvalidManifest(e.to_string()))?;

    let inviter_pub = inv
        .inviter_channel_did
        .decode_public_jwk()
        .map_err(|e| SocialGraphError::InvalidSignature(e.to_string()))?;
    let sig_bytes = Base64UrlUnpadded::decode_vec(&upg.proof)
        .map_err(|e| SocialGraphError::InvalidSignature(e.to_string()))?;
    let verified = verify_cose_sign1(&sig_bytes, &inviter_pub, &[])
        .map_err(|e| SocialGraphError::InvalidSignature(e.to_string()))?;
    if verified.payload != canonical_multi_use_upgrade_bytes(upg)? {
        return Err(SocialGraphError::InvalidSignature(
            "multi-use invite upgrade payload mismatch".into(),
        ));
    }
    Ok(())
}

/// Verifies a unified Profile E `AgentDelegationCredential` for proxy channel establishment.
///
/// Requires at least one active `role == "principal"` encryption key in `initiator_manifest`
/// that is bound to `vc.principal_did`:
/// - When `principal_manifest` is supplied, verifies `principal_manifest` is validly signed by
///   `vc.principal_did` and that an active `role == "principal"` key's canonical `publicKeyJwk`
///   matches an active encryption key in `principal_manifest`.
/// - When `principal_manifest` is `None`, requires an active `role == "principal"` key whose
///   `holder_label` explicitly binds `vc.principal_did`.
pub fn verify_proxy_channel_delegation(
    vc: &AgentDelegationCredential,
    actor_did: &DidJwk,
    target_anchor_did: &DidJwk,
    initiator_manifest: &EndpointManifest,
    now_sec: u64,
    principal_manifest: Option<&EndpointManifest>,
) -> Result<(), SocialGraphError> {
    let verified = verify_delegation_credential(
        vc,
        now_sec.saturating_mul(1000),
        None,
        Some(actor_did),
        None,
    )
    .map_err(|e| SocialGraphError::DelegationInvalid(e.to_string()))?;

    if !verified.scopes.contains(&DelegationScope::ChannelEstablish) {
        return Err(SocialGraphError::DelegationScopeMissing);
    }

    let allowed_anchors = vc
        .credential_subject
        .constraints
        .as_ref()
        .map(|c| c.allowed_target_anchors.as_slice())
        .unwrap_or(&[]);
    if !allowed_anchors
        .iter()
        .any(|a| a.as_str() == target_anchor_did.as_str())
    {
        return Err(SocialGraphError::DelegationTargetAnchorMismatch);
    }

    let active_principal_keys: Vec<&ManifestEncryptionKey> = initiator_manifest
        .encryption_keys
        .iter()
        .filter(|k| {
            k.role.as_ref().is_some_and(|r| r.as_str() == "principal")
                && k.status != Some(EncryptionKeyStatus::Retiring)
        })
        .collect();
    if active_principal_keys.is_empty() {
        return Err(SocialGraphError::MissingPrincipalEncryptionKey);
    }

    if let Some(pm) = principal_manifest {
        if pm.subject_did != verified.principal_did {
            return Err(SocialGraphError::InvalidManifest(
                "principal manifest subject_did mismatch".into(),
            ));
        }
        verify_signed_manifest(pm, now_sec)
            .map_err(|e| SocialGraphError::InvalidManifest(e.to_string()))?;
        let mut principal_key_fingerprints: HashSet<Vec<u8>> = HashSet::new();
        for pk in &pm.encryption_keys {
            if pk.status != Some(EncryptionKeyStatus::Retiring) {
                let canon = pk
                    .public_key_jwk
                    .canonical_json_bytes()
                    .map_err(|e| SocialGraphError::InvalidManifest(e.to_string()))?;
                principal_key_fingerprints.insert(canon);
            }
        }
        let mut bound = false;
        for k in &active_principal_keys {
            let canon = k
                .public_key_jwk
                .canonical_json_bytes()
                .map_err(|e| SocialGraphError::InvalidManifest(e.to_string()))?;
            if principal_key_fingerprints.contains(&canon) {
                bound = true;
                break;
            }
        }
        if !bound {
            return Err(SocialGraphError::PrincipalEncryptionKeyUnbound);
        }
    } else {
        let bound_by_holder = active_principal_keys
            .iter()
            .any(|k| k.holder_label.as_deref() == Some(verified.principal_did.as_str()));
        if !bound_by_holder {
            return Err(SocialGraphError::PrincipalEncryptionKeyUnbound);
        }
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
    delegation_vc: Option<AgentDelegationCredential>,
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
        delegation_vc,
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
    verify_knock_upgrade_with_principal_manifest(
        req,
        resp,
        target_trust,
        policy_passed,
        now_sec,
        None,
    )
}

pub fn verify_knock_upgrade_with_principal_manifest(
    req: &ChannelKnockRequest,
    resp: &ChannelKnockUpgradeResponse,
    target_trust: TrustLevel,
    policy_passed: bool,
    now_sec: u64,
    principal_manifest: Option<&EndpointManifest>,
) -> Result<(), SocialGraphError> {
    if !policy_passed {
        return Err(SocialGraphError::SubmissionPolicyRejected);
    }
    if req.is_sensitive && target_trust == TrustLevel::SelfAsserted {
        return Err(SocialGraphError::SensitiveKnockUnverifiedTarget);
    }
    if resp.responder_did != req.target_anchor_did {
        return Err(SocialGraphError::ResponderTargetAnchorMismatch);
    }
    if req.knock_id != resp.knock_id {
        return Err(SocialGraphError::KnockIdMismatch);
    }
    if req.initiator_did != resp.bound_initiator_did {
        return Err(SocialGraphError::InitiatorDidMismatch);
    }
    if req.initiator_manifest.subject_did != req.initiator_channel_did {
        return Err(SocialGraphError::InvalidManifest(
            "initiator manifest subject_did mismatch".into(),
        ));
    }
    verify_signed_manifest(&req.initiator_manifest, now_sec)
        .map_err(|e| SocialGraphError::InvalidManifest(e.to_string()))?;
    if resp.responder_manifest.subject_did != resp.responder_channel_did {
        return Err(SocialGraphError::InvalidManifest(
            "responder manifest subject_did mismatch".into(),
        ));
    }
    verify_signed_manifest(&resp.responder_manifest, now_sec)
        .map_err(|e| SocialGraphError::InvalidManifest(e.to_string()))?;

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

    if let Some(vc) = &req.delegation_vc {
        verify_proxy_channel_delegation(
            vc,
            &req.initiator_did,
            &req.target_anchor_did,
            &req.initiator_manifest,
            now_sec,
            principal_manifest,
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
        ChannelStatus::Archived => 3,
        ChannelStatus::Revoked => 4,
    }
}

pub fn channel_status_join(a: ChannelStatus, b: ChannelStatus) -> ChannelStatus {
    if channel_status_rank(b) > channel_status_rank(a) {
        b
    } else {
        a
    }
}

pub fn mute_join(a: MuteState, b: MuteState) -> MuteState {
    if b.updated_at > a.updated_at { b } else { a }
}

pub fn can_accept_delivery(status: ChannelStatus) -> bool {
    status == ChannelStatus::Active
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

    pub fn set_channel_muted(
        &mut self,
        channel_id: &str,
        muted: bool,
        now_ms: u64,
    ) -> Result<(), SocialGraphError> {
        let ch = self
            .channels
            .get_mut(channel_id)
            .ok_or(SocialGraphError::NotFound)?;
        ch.mute = MuteState {
            muted,
            updated_at: now_ms,
        };
        ch.updated_at = ch.updated_at.max(now_ms);
        Ok(())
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

    pub fn merge_from(&mut self, remote: &ContactGraphStore) -> Result<(), SocialGraphError> {
        let mut next = self.channels.clone();
        for (cid, rch) in &remote.channels {
            match next.get_mut(cid) {
                None => {
                    next.insert(cid.clone(), rch.clone());
                }
                Some(local) => {
                    let merged_status = channel_status_join(local.status, rch.status);
                    let merged_mute = mute_join(local.mute, rch.mute);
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
                    local.mute = merged_mute;
                    local.updated_at = merged_updated;
                    local.revoked_at = merged_revoked;
                }
            }
        }
        let mut active_buckets: HashSet<KeyHash> = HashSet::new();
        for ch in next.values() {
            if can_accept_delivery(ch.status) && !active_buckets.insert(ch.bucket) {
                return Err(SocialGraphError::DuplicateActiveBucket);
            }
        }
        self.channels = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegation::issue_delegation_credential;
    use send_types::{ActorType, AgentDelegationSubject, DelegationConstraints};

    fn sample_relays() -> Vec<RelayEndpoint> {
        vec![RelayEndpoint {
            priority: 1,
            url: "https://send.sorane.dev/api/delivery/v1".into(),
            provider: "cloudflare".into(),
        }]
    }

    #[test]
    fn invite_single_use_multi_use_upgrade_expiry_and_anchor_binding() {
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
            Some(&[("#pii-1", EncryptionKeyRole::PiiOfficer)]),
        )
        .unwrap();

        assert_eq!(
            created.invitation.inviter_manifest.encryption_keys[0].role,
            Some(EncryptionKeyRole::PiiOfficer)
        );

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

        // Multi-use shelter QR invite -> distinct Pairwise upgrade
        let multi = create_channel_invitation(
            sample_relays(),
            ChannelKind::Relationship,
            PrivacyTier::Standard,
            600,
            50,
            now,
            None,
            None,
            None,
        )
        .unwrap();
        let pairwise = create_channel_invitation(
            sample_relays(),
            ChannelKind::Relationship,
            PrivacyTier::Standard,
            600,
            1,
            now,
            None,
            None,
            None,
        )
        .unwrap();
        let responder = Es256SigningKeyPair::generate().unwrap();

        assert_eq!(
            create_multi_use_invite_upgrade(
                &multi.invitation,
                &multi.signing_key,
                multi.signing_key.did.clone(),
                multi.invitation.inviter_manifest.clone(),
                responder.did.clone(),
                now,
            ),
            Err(SocialGraphError::MultiUseUpgradeSameChannel)
        );
        let upgrade = create_multi_use_invite_upgrade(
            &multi.invitation,
            &multi.signing_key,
            pairwise.signing_key.did.clone(),
            pairwise.invitation.inviter_manifest.clone(),
            responder.did.clone(),
            now,
        )
        .unwrap();
        let upgrade_json = serde_json::to_value(&upgrade).unwrap();
        assert_eq!(upgrade_json["bound_responder_did"], responder.did.as_str());
        assert!(
            verify_multi_use_invite_upgrade(&multi.invitation, &upgrade, &responder.did, now)
                .is_ok()
        );
        assert_eq!(
            verify_multi_use_invite_upgrade(&multi.invitation, &upgrade, &anchor.did, now),
            Err(SocialGraphError::MultiUseUpgradeMismatch)
        );

        // Returned X-Wing private key in CreatedInvitation actually decrypts incoming envelopes
        assert_eq!(created.encryption_keys.len(), 1);
        let payload = send_types::DeliveryPayload {
            kind: "chat.message".into(),
            filename: None,
            body: send_types::DeliveryBody::Text {
                text: "hello inviter".into(),
            },
            call_id: None,
            expires_at: None,
            act: None,
        };
        let (_, cose) = crate::cose::seal_delivery_envelope(
            &responder,
            &created.invitation.inviter_manifest,
            "doc-inv-1",
            "application/json",
            &payload,
            None,
            now,
        )
        .unwrap();
        let opened = crate::cose::open_delivery_envelope(
            &cose,
            &[&created.encryption_keys[0]],
            &created.invitation.inviter_channel_did,
            None,
            now,
        )
        .unwrap();
        assert_eq!(opened.payload, payload);
    }

    #[test]
    fn endorsement_requires_active_channel_and_valid_signature() {
        let now = 1_800_000_000;
        let introducer = Es256SigningKeyPair::generate().unwrap();
        let forger = Es256SigningKeyPair::generate().unwrap();
        let my_ch = Es256SigningKeyPair::generate().unwrap();
        let unbound_ch = Es256SigningKeyPair::generate().unwrap();

        let endorsed = create_channel_invitation(
            sample_relays(),
            ChannelKind::Relationship,
            PrivacyTier::Standard,
            600,
            1,
            now,
            None,
            Some((&introducer, "ch-intro".into())),
            None,
        )
        .unwrap();
        let inv_json = serde_json::to_value(&endorsed.invitation).unwrap();
        assert!(inv_json.get("endorsement").is_some());
        assert!(inv_json.get("endorser_channel_id").is_none());

        let forged = create_channel_invitation(
            sample_relays(),
            ChannelKind::Relationship,
            PrivacyTier::Standard,
            600,
            1,
            now,
            None,
            Some((&forger, "ch-intro".into())),
            None,
        )
        .unwrap();
        let forged_unbound = create_channel_invitation(
            sample_relays(),
            ChannelKind::Relationship,
            PrivacyTier::Standard,
            600,
            1,
            now,
            None,
            Some((&forger, "ch-unbound".into())),
            None,
        )
        .unwrap();

        let mut graph = ContactGraphStore::new();
        graph
            .add_channel(ChannelEntry {
                channel_id: "ch-intro".into(),
                contact_id: "c-intro".into(),
                did: my_ch.did.clone(),
                bucket: key_hash_from_did(&my_ch.did).unwrap(),
                peer_did: Some(introducer.did.clone()),
                kind: ChannelKind::Relationship,
                establishment: EstablishmentPrimitive::Invite,
                status: ChannelStatus::Active,
                mute: MuteState::default(),
                privacy_tier: PrivacyTier::Standard,
                key_scope: KeyScope::Personal,
                invite_state: None,
                created_at: now,
                updated_at: now,
                revoked_at: None,
            })
            .unwrap();
        graph
            .add_channel(ChannelEntry {
                channel_id: "ch-unbound".into(),
                contact_id: "c-unbound".into(),
                did: unbound_ch.did.clone(),
                bucket: key_hash_from_did(&unbound_ch.did).unwrap(),
                peer_did: None,
                kind: ChannelKind::Relationship,
                establishment: EstablishmentPrimitive::Invite,
                status: ChannelStatus::Active,
                mute: MuteState::default(),
                privacy_tier: PrivacyTier::Standard,
                key_scope: KeyScope::Personal,
                invite_state: None,
                created_at: now,
                updated_at: now,
                revoked_at: None,
            })
            .unwrap();

        assert!(
            verify_channel_invitation(&endorsed.invitation, now, 0, None, Some(&graph)).is_ok()
        );
        assert_eq!(
            verify_channel_invitation(&forged.invitation, now, 0, None, Some(&graph)),
            Err(SocialGraphError::EndorserDidMismatch)
        );
        // Active channel with peer_did == None must NOT accept arbitrary endorsement keys
        assert_eq!(
            verify_channel_invitation(&forged_unbound.invitation, now, 0, None, Some(&graph)),
            Err(SocialGraphError::EndorserDidMismatch)
        );
    }

    #[test]
    fn proxy_knock_unified_profile_e_delegation_mitm_and_principal_key_binding() {
        let now = 1_800_000_000;
        let principal = Es256SigningKeyPair::generate().unwrap();
        let advisor = Es256SigningKeyPair::generate().unwrap();
        let nta = Es256SigningKeyPair::generate().unwrap();
        let other = Es256SigningKeyPair::generate().unwrap();
        let mitm = Es256SigningKeyPair::generate().unwrap();

        let principal_enc = EncryptionPrivateKey::generate_xwing("#principal-xwing");
        let principal_manifest = sign_manifest(
            EndpointManifest {
                schema: "sorane.delivery.manifest.v2".into(),
                subject_did: principal.did.clone(),
                seq: 1,
                updated_at: now,
                expires_at: now + 3600,
                encryption_keys: vec![ManifestEncryptionKey {
                    id: principal_enc.id().into(),
                    alg: principal_enc.alg_name().into(),
                    status: Some(EncryptionKeyStatus::Active),
                    decrypt_only_until: None,
                    holder_label: Some(principal.did.to_string()),
                    role: Some(EncryptionKeyRole::Principal),
                    public_key_jwk: principal_enc.public_jwk().clone(),
                }],
                signing_keys: Vec::new(),
                successor: None,
                submission_policy: None,
                crypto_capabilities: None,
                relays: sample_relays(),
                proof: None,
            },
            &principal,
        )
        .unwrap();

        let adv_chan_key = Es256SigningKeyPair::generate().unwrap();
        let delegate_enc = EncryptionPrivateKey::generate_xwing("#delegate");
        let adv_manifest_bound = sign_manifest(
            EndpointManifest {
                schema: "sorane.delivery.manifest.v2".into(),
                subject_did: adv_chan_key.did.clone(),
                seq: 1,
                updated_at: now,
                expires_at: now + 3600,
                encryption_keys: vec![
                    ManifestEncryptionKey {
                        id: "#principal".into(),
                        alg: principal_enc.alg_name().into(),
                        status: Some(EncryptionKeyStatus::Active),
                        decrypt_only_until: None,
                        holder_label: Some(principal.did.to_string()),
                        role: Some(EncryptionKeyRole::Principal),
                        public_key_jwk: principal_enc.public_jwk().clone(),
                    },
                    ManifestEncryptionKey {
                        id: delegate_enc.id().into(),
                        alg: delegate_enc.alg_name().into(),
                        status: Some(EncryptionKeyStatus::Active),
                        decrypt_only_until: None,
                        holder_label: Some(advisor.did.to_string()),
                        role: Some(EncryptionKeyRole::Delegate),
                        public_key_jwk: delegate_enc.public_jwk().clone(),
                    },
                ],
                signing_keys: Vec::new(),
                successor: None,
                submission_policy: None,
                crypto_capabilities: None,
                relays: sample_relays(),
                proof: None,
            },
            &adv_chan_key,
        )
        .unwrap();

        // Channel with a role="principal" key NOT belonging to vc.principal_did
        let adv_chan_unbound_principal = create_channel_invitation(
            sample_relays(),
            ChannelKind::Thread,
            PrivacyTier::Standard,
            600,
            1,
            now,
            None,
            None,
            Some(&[
                ("#principal", EncryptionKeyRole::Principal),
                ("#delegate", EncryptionKeyRole::Delegate),
            ]),
        )
        .unwrap();
        let adv_chan_without_principal = create_channel_invitation(
            sample_relays(),
            ChannelKind::Thread,
            PrivacyTier::Standard,
            600,
            1,
            now,
            None,
            None,
            Some(&[("#delegate", EncryptionKeyRole::Delegate)]),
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
            None,
        )
        .unwrap();

        let vc = issue_delegation_credential(
            &principal,
            AgentDelegationSubject {
                id: advisor.did.clone(),
                principal_did: principal.did.clone(),
                signing_key_id: "#advisor-1".into(),
                encryption_key_id: None,
                actor_type: ActorType::AiAgent,
                agent_label: "tax-advisor".into(),
                scopes: vec![DelegationScope::ChannelEstablish],
                constraints: Some(DelegationConstraints {
                    allowed_target_anchors: vec![nta.did.to_string()],
                    ..Default::default()
                }),
                min_manifest_seq: None,
                parent_delegation: None,
            },
            None,
            (now - 10) * 1000,
            (now + 3600) * 1000,
        )
        .unwrap();

        assert_eq!(
            verify_proxy_channel_delegation(
                &vc,
                &advisor.did,
                &other.did,
                &adv_manifest_bound,
                now,
                Some(&principal_manifest),
            ),
            Err(SocialGraphError::DelegationTargetAnchorMismatch)
        );
        assert_eq!(
            verify_proxy_channel_delegation(
                &vc,
                &advisor.did,
                &nta.did,
                &adv_chan_without_principal.invitation.inviter_manifest,
                now,
                Some(&principal_manifest),
            ),
            Err(SocialGraphError::MissingPrincipalEncryptionKey)
        );
        // Unbound role="principal" key must fail both with principal_manifest and without it
        assert_eq!(
            verify_proxy_channel_delegation(
                &vc,
                &advisor.did,
                &nta.did,
                &adv_chan_unbound_principal.invitation.inviter_manifest,
                now,
                Some(&principal_manifest),
            ),
            Err(SocialGraphError::PrincipalEncryptionKeyUnbound)
        );
        assert_eq!(
            verify_proxy_channel_delegation(
                &vc,
                &advisor.did,
                &nta.did,
                &adv_chan_unbound_principal.invitation.inviter_manifest,
                now,
                None,
            ),
            Err(SocialGraphError::PrincipalEncryptionKeyUnbound)
        );

        let req = create_knock_request(
            &advisor,
            adv_chan_key.did.clone(),
            adv_manifest_bound,
            nta.did.clone(),
            true,
            now,
            Some(vc),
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
        let mitm_resp = create_knock_upgrade_response(
            req.knock_id.clone(),
            &mitm,
            nta_chan.signing_key.did.clone(),
            nta_chan.invitation.inviter_manifest.clone(),
            advisor.did.clone(),
            now,
        )
        .unwrap();

        assert_eq!(
            verify_knock_upgrade(&req, &mitm_resp, TrustLevel::VcAttested, true, now),
            Err(SocialGraphError::ResponderTargetAnchorMismatch)
        );
        assert_eq!(
            verify_knock_upgrade(&req, &resp, TrustLevel::SelfAsserted, true, now),
            Err(SocialGraphError::SensitiveKnockUnverifiedTarget)
        );
        assert!(
            verify_knock_upgrade_with_principal_manifest(
                &req,
                &resp,
                TrustLevel::VcAttested,
                true,
                now,
                Some(&principal_manifest),
            )
            .is_ok()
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
    fn revocation_isolation_push_tier_lww_mute_and_sync_lattice() {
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
            None,
        )
        .unwrap();

        let ch_a = ChannelEntry {
            channel_id: "ch-a".into(),
            contact_id: "c-a".into(),
            did: a.signing_key.did.clone(),
            bucket: a.bucket,
            peer_did: None,
            kind: ChannelKind::Relationship,
            establishment: EstablishmentPrimitive::Invite,
            status: ChannelStatus::Active,
            mute: MuteState::default(),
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
            peer_did: None,
            kind: ChannelKind::Thread,
            establishment: EstablishmentPrimitive::Knock,
            status: ChannelStatus::Active,
            mute: MuteState::default(),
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

        // Reversible LWW mute toggle across devices
        dev1.set_channel_muted("ch-b", true, now + 5).unwrap();
        dev2.set_channel_muted("ch-b", false, now + 20).unwrap();
        dev1.merge_from(&dev2).unwrap();
        assert_eq!(
            dev1.get_channel("ch-b").unwrap().status,
            ChannelStatus::Active
        );
        assert!(!dev1.get_channel("ch-b").unwrap().mute.muted);

        // merge_from enforces active-bucket disjointness atomically
        let mut conflicting_remote = ContactGraphStore::new();
        let mut duplicate_bucket_ch = ch_b.clone();
        duplicate_bucket_ch.channel_id = "ch-b-dup".into();
        conflicting_remote.add_channel(duplicate_bucket_ch).unwrap();
        assert_eq!(
            dev1.merge_from(&conflicting_remote),
            Err(SocialGraphError::DuplicateActiveBucket)
        );
        assert!(dev1.get_channel("ch-b-dup").is_none());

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
        dev1.merge_from(&dev2).unwrap();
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
