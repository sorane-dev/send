// SPDX-License-Identifier: MIT OR Apache-2.0
//! Strict, strongly-typed domain primitives and protocol data models for soraneSend.

use base64ct::{Base64UrlUnpadded, Encoding};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TypeError {
    #[error("expected 64-char lowercase hex digest, got invalid string")]
    InvalidDigest32,
    #[error("invalid did:jwk format: {0}")]
    InvalidDidJwk(String),
    #[error("invalid manifest schema: {0}")]
    InvalidSchema(String),
    #[error("invalid {field}: {reason}")]
    InvalidField { field: &'static str, reason: String },
}

/// A 32-byte SHA-256 digest represented internally as `[u8; 32]` and serialized
/// strictly as 64 lowercase hexadecimal characters.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest32([u8; 32]);

impl Digest32 {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl fmt::Debug for Digest32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest32({})", self.to_hex())
    }
}

impl fmt::Display for Digest32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for Digest32 {
    type Err = TypeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(TypeError::InvalidDigest32);
        }
        let mut out = [0u8; 32];
        hex::decode_to_slice(s, &mut out).map_err(|_| TypeError::InvalidDigest32)?;
        Ok(Self(out))
    }
}

impl Serialize for Digest32 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Digest32 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Digest32::from_str(&s).map_err(serde::de::Error::custom)
    }
}

/// Distinct newtypes prevent mixing up key buckets, envelope IDs, blob IDs, and plaintext hashes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Debug)]
#[serde(transparent)]
pub struct KeyHash(pub Digest32);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Debug)]
#[serde(transparent)]
pub struct EnvelopeId(pub Digest32);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Debug)]
#[serde(transparent)]
pub struct BlobId(pub Digest32);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Debug)]
#[serde(transparent)]
pub struct PlainSha256(pub Digest32);

impl fmt::Display for KeyHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Display for EnvelopeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Display for BlobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Display for PlainSha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for KeyHash {
    type Err = TypeError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Digest32::from_str(s).map(Self)
    }
}

impl FromStr for EnvelopeId {
    type Err = TypeError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Digest32::from_str(s).map(Self)
    }
}

impl FromStr for BlobId {
    type Err = TypeError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Digest32::from_str(s).map(Self)
    }
}

impl FromStr for PlainSha256 {
    type Err = TypeError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Digest32::from_str(s).map(Self)
    }
}

/// Self-certifying `did:jwk:<base64url>` identifier.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct DidJwk(String);

impl DidJwk {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn from_public_jwk(jwk: &PublicJwk) -> Result<Self, TypeError> {
        let canonical = jwk.canonical_json_bytes()?;
        let encoded = Base64UrlUnpadded::encode_string(&canonical);
        Ok(Self(format!("did:jwk:{encoded}")))
    }

    pub fn decode_public_jwk(&self) -> Result<PublicJwk, TypeError> {
        let b64 = self
            .0
            .strip_prefix("did:jwk:")
            .ok_or_else(|| TypeError::InvalidDidJwk("missing did:jwk: prefix".into()))?;
        let raw = Base64UrlUnpadded::decode_vec(b64)
            .map_err(|e| TypeError::InvalidDidJwk(e.to_string()))?;
        serde_json::from_slice(&raw).map_err(|e| TypeError::InvalidDidJwk(e.to_string()))
    }
}

impl fmt::Display for DidJwk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for DidJwk {
    type Err = TypeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let b64 = s
            .strip_prefix("did:jwk:")
            .ok_or_else(|| TypeError::InvalidDidJwk("missing did:jwk: prefix".into()))?;
        if b64.is_empty()
            || !b64
                .bytes()
                .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
        {
            return Err(TypeError::InvalidDidJwk(
                "invalid base64url characters".into(),
            ));
        }
        let did = Self(s.to_owned());
        did.decode_public_jwk()?;
        Ok(did)
    }
}

impl Serialize for DidJwk {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for DidJwk {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        DidJwk::from_str(&s).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "kty")]
pub enum PublicJwk {
    #[serde(rename = "EC")]
    Ec {
        crv: String,
        x: String,
        y: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        kid: Option<String>,
    },
    #[serde(rename = "AKP")]
    Akp {
        alg: String,
        #[serde(rename = "pub")]
        pub_key: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        kid: Option<String>,
    },
}

impl PublicJwk {
    /// Serializes the public JWK in RFC 7638 lexicographical key order without optional metadata
    /// such as `kid`, matching `protocol/delivery-verify.ts` byte-for-byte.
    pub fn canonical_json_bytes(&self) -> Result<Vec<u8>, TypeError> {
        match self {
            PublicJwk::Ec { crv, x, y, .. } => {
                #[derive(Serialize)]
                struct CanonicalEc<'a> {
                    crv: &'a str,
                    kty: &'static str,
                    x: &'a str,
                    y: &'a str,
                }
                serde_json::to_vec(&CanonicalEc {
                    crv,
                    kty: "EC",
                    x,
                    y,
                })
                .map_err(|e| TypeError::InvalidDidJwk(e.to_string()))
            }
            PublicJwk::Akp { alg, pub_key, .. } => {
                #[derive(Serialize)]
                struct CanonicalAkp<'a> {
                    alg: &'a str,
                    kty: &'static str,
                    #[serde(rename = "pub")]
                    pub_key: &'a str,
                }
                serde_json::to_vec(&CanonicalAkp {
                    alg,
                    kty: "AKP",
                    pub_key,
                })
                .map_err(|e| TypeError::InvalidDidJwk(e.to_string()))
            }
        }
    }

    /// Returns a zero-copy wrapper that serializes this JWK in RFC 7638 canonical key order
    /// without optional metadata such as `kid`.
    pub fn as_canonical(&self) -> CanonicalPublicJwk<'_> {
        CanonicalPublicJwk(self)
    }
}

pub struct CanonicalPublicJwk<'a>(pub &'a PublicJwk);

impl Serialize for CanonicalPublicJwk<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            PublicJwk::Ec { crv, x, y, .. } => {
                #[derive(Serialize)]
                struct CanonicalEc<'a> {
                    crv: &'a str,
                    kty: &'static str,
                    x: &'a str,
                    y: &'a str,
                }
                CanonicalEc {
                    crv,
                    kty: "EC",
                    x,
                    y,
                }
                .serialize(serializer)
            }
            PublicJwk::Akp { alg, pub_key, .. } => {
                #[derive(Serialize)]
                struct CanonicalAkp<'a> {
                    alg: &'a str,
                    kty: &'static str,
                    #[serde(rename = "pub")]
                    pub_key: &'a str,
                }
                CanonicalAkp {
                    alg,
                    kty: "AKP",
                    pub_key,
                }
                .serialize(serializer)
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionKeyStatus {
    Active,
    Retiring,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorType {
    Principal,
    AiAgent,
    ServiceBot,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub enum DelegationScope {
    #[serde(rename = "inbox:read")]
    InboxRead,
    #[serde(rename = "inbox:ack")]
    InboxAck,
    #[serde(rename = "blob:download")]
    BlobDownload,
    #[serde(rename = "blob:upload")]
    BlobUpload,
    #[serde(rename = "envelope:draft")]
    EnvelopeDraft,
    #[serde(rename = "envelope:send")]
    EnvelopeSend,
    #[serde(rename = "thread:read")]
    ThreadRead,
    #[serde(rename = "thread:post:submission")]
    ThreadPostSubmission,
    #[serde(rename = "thread:post:validation_report")]
    ThreadPostValidationReport,
    #[serde(rename = "thread:post:clarification_request")]
    ThreadPostClarificationRequest,
    #[serde(rename = "thread:post:handoff")]
    ThreadPostHandoff,
    #[serde(rename = "thread:post:acceptance")]
    ThreadPostAcceptance,
    #[serde(rename = "notification:read")]
    NotificationRead,
    #[serde(rename = "oid4vp:request")]
    Oid4vpRequest,
    #[serde(rename = "oid4vp:verify")]
    Oid4vpVerify,
    #[serde(rename = "channel:establish")]
    ChannelEstablish,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum EncryptionKeyRole {
    Primary,
    DutyOfficer,
    Escrow,
    AgentDelegate,
    Principal,
    Delegate,
    PiiOfficer,
    Counselor,
    Other(String),
}

impl EncryptionKeyRole {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Primary => "primary",
            Self::DutyOfficer => "duty_officer",
            Self::Escrow => "escrow",
            Self::AgentDelegate => "agent_delegate",
            Self::Principal => "principal",
            Self::Delegate => "delegate",
            Self::PiiOfficer => "pii_officer",
            Self::Counselor => "counselor",
            Self::Other(s) => s.as_str(),
        }
    }
}

impl FromStr for EncryptionKeyRole {
    type Err = TypeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() {
            return Err(TypeError::InvalidField {
                field: "role",
                reason: "encryption key role must be non-empty".into(),
            });
        }
        Ok(match s {
            "primary" => Self::Primary,
            "duty_officer" => Self::DutyOfficer,
            "escrow" => Self::Escrow,
            "agent_delegate" => Self::AgentDelegate,
            "principal" => Self::Principal,
            "delegate" => Self::Delegate,
            "pii_officer" => Self::PiiOfficer,
            "counselor" => Self::Counselor,
            other => Self::Other(other.to_owned()),
        })
    }
}

impl Serialize for EncryptionKeyRole {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for EncryptionKeyRole {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        EncryptionKeyRole::from_str(&s).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestEncryptionKey {
    pub id: String,
    pub alg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<EncryptionKeyStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decrypt_only_until: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<EncryptionKeyRole>,
    #[serde(rename = "publicKeyJwk")]
    pub public_key_jwk: PublicJwk,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestSigningKey {
    pub id: String,
    pub alg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_type: Option<ActorType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_did: Option<DidJwk>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<DelegationScope>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(rename = "publicKeyJwk")]
    pub public_key_jwk: PublicJwk,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayEndpoint {
    pub priority: u32,
    pub url: String,
    pub provider: String,
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Clone, Default, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmissionPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_trust_level: Option<TrustLevel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pow_difficulty: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_unknown_senders: Option<bool>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub require_oid4vp: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepted_vc_types: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_delegated_agents: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_human_countersign_for_agents: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_agent_payload_kinds: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_pqc_encryption: Option<bool>,
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CryptoCapabilities {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aead: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<Vec<String>>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointManifest {
    pub schema: String,
    pub subject_did: DidJwk,
    pub seq: u64,
    pub updated_at: u64,
    pub expires_at: u64,
    pub encryption_keys: Vec<ManifestEncryptionKey>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signing_keys: Vec<ManifestSigningKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub successor: Option<KeySuccessionCert>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submission_policy: Option<SubmissionPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crypto_capabilities: Option<CryptoCapabilities>,
    pub relays: Vec<RelayEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlobHostingMode {
    #[serde(rename = "recipient_relay", alias = "relay_hosted")]
    RelayHosted,
    SenderHosted,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobRef {
    pub blob_id: BlobId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cipher_sha256: Option<Digest32>,
    pub plain_sha256: PlainSha256,
    pub blob_key: String,
    pub blob_iv: String,
    pub filename: String,
    pub mime_type: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosting_mode: Option<BlobHostingMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_url: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DeliveryBody {
    Text { text: String },
    Inline { bytes_b64: String },
    Blob { blob_ref: Box<BlobRef> },
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DeliveryPayload {
    pub kind: String,
    pub filename: Option<String>,
    pub body: DeliveryBody,
    pub call_id: Option<String>,
    pub expires_at: Option<u64>,
    pub act: Option<ActorClaim>,
}

impl Serialize for DeliveryPayload {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct FlatDeliveryPayload<'a> {
            kind: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            filename: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            text: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            body_bytes: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            blob_ref: Option<&'a BlobRef>,
            #[serde(skip_serializing_if = "Option::is_none")]
            call_id: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            expires_at: Option<u64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            act: Option<&'a ActorClaim>,
        }

        let (text, body_bytes, blob_ref) = match &self.body {
            DeliveryBody::Text { text } => (Some(text.as_str()), None, None),
            DeliveryBody::Inline { bytes_b64 } => (None, Some(bytes_b64.as_str()), None),
            DeliveryBody::Blob { blob_ref } => (None, None, Some(blob_ref.as_ref())),
        };
        FlatDeliveryPayload {
            kind: &self.kind,
            filename: self.filename.as_deref(),
            text,
            body_bytes,
            blob_ref,
            call_id: self.call_id.as_deref(),
            expires_at: self.expires_at,
            act: self.act.as_ref(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DeliveryPayload {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WireDeliveryPayload {
            kind: String,
            #[serde(default)]
            filename: Option<String>,
            #[serde(default)]
            body: Option<DeliveryBody>,
            #[serde(default)]
            text: Option<String>,
            #[serde(default)]
            body_bytes: Option<String>,
            #[serde(default)]
            blob_ref: Option<Box<BlobRef>>,
            #[serde(default)]
            call_id: Option<String>,
            #[serde(default)]
            expires_at: Option<u64>,
            #[serde(default)]
            act: Option<ActorClaim>,
        }

        let wire = WireDeliveryPayload::deserialize(deserializer)?;
        let present = usize::from(wire.body.is_some())
            + usize::from(wire.text.is_some())
            + usize::from(wire.body_bytes.is_some())
            + usize::from(wire.blob_ref.is_some());
        if present > 1 {
            return Err(serde::de::Error::custom(
                "ambiguous delivery payload: specify only one of text, body_bytes, blob_ref, or body",
            ));
        }
        let body = if let Some(b) = wire.body {
            b
        } else if let Some(text) = wire.text {
            DeliveryBody::Text { text }
        } else if let Some(bytes_b64) = wire.body_bytes {
            DeliveryBody::Inline { bytes_b64 }
        } else if let Some(blob_ref) = wire.blob_ref {
            DeliveryBody::Blob { blob_ref }
        } else {
            return Err(serde::de::Error::custom(
                "delivery payload missing one of text, body_bytes, blob_ref, or body",
            ));
        };
        Ok(DeliveryPayload {
            kind: wire.kind,
            filename: wire.filename,
            body,
            call_id: wire.call_id,
            expires_at: wire.expires_at,
            act: wire.act,
        })
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeySuccessionCert {
    pub old_did: DidJwk,
    pub new_did: DidJwk,
    pub issued_at: u64,
    pub old_sig: String,
    pub new_sig: String,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrganizationDepartmentEndpoint {
    pub department: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub key_hash: KeyHash,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub did: Option<DidJwk>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relays: Vec<RelayEndpoint>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WellKnownSendDescriptor {
    pub schema: String,
    pub did: DidJwk,
    pub key_hash: KeyHash,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relays: Vec<RelayEndpoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub departments: Vec<OrganizationDepartmentEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatrixEndpointBinding {
    pub schema: String,
    pub matrix_id: String,
    pub did: DidJwk,
    pub key_hash: KeyHash,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relays: Vec<RelayEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptProof {
    #[serde(rename = "type")]
    pub proof_type: String,
    #[serde(rename = "verificationMethod")]
    pub verification_method: String,
    pub created: String,
    #[serde(rename = "proofValue")]
    pub proof_value: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptLevel {
    PrincipalConfirmed,
    #[serde(rename = "agent_intake", alias = "agent_accepted")]
    AgentIntake,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryReceiptCredential {
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    #[serde(rename = "type")]
    pub vc_type: Vec<String>,
    pub issuer: DidJwk,
    #[serde(rename = "validFrom")]
    pub valid_from: String,
    #[serde(rename = "credentialSubject")]
    pub credential_subject: serde_json::Value,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "receipt_evidence"
    )]
    pub evidence: Option<serde_json::Value>,
    pub proof: ReceiptProof,
}

/// W3C VC Data Model v2.0 receipt type for versioned ruleset compliance attestations.
pub const COMPLIANCE_RECEIPT_VC_TYPE: &str = "ComplianceReceiptCredential";

/// Distinct attestation stages for compliance submissions so receipt, validation,
/// and formal acceptance are never conflated.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComplianceAttestationStage {
    /// Bytes were received only; does not imply validation success or formal acceptance.
    Received,
    /// Schema/policy validation executed against the bound ruleset; does not imply formal acceptance.
    Verified,
    /// Formal submission acknowledged by the receiving authority.
    FormallySubmitted,
}

/// Schema URL and SHA-256 digest verified during compliance receipt issuance.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComplianceSchemaBinding {
    pub role: String,
    pub url: String,
    pub sha256: String,
}

/// Immutable reference to the exact ruleset version and profile validated.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComplianceRulesetBinding {
    pub regime: String,
    pub baseline: String,
    pub release: String,
    pub version: String,
    pub profile: String,
    pub profile_sha256: String,
    pub schema_url: String,
    pub schema_sha256: String,
}

/// `credentialSubject` for a `ComplianceReceiptCredential`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComplianceReceiptSubject {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub envelope_id: String,
    pub submission_id: String,
    pub evidence_bundle_manifest_sha256: String,
    pub ruleset: ComplianceRulesetBinding,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verified_schemas: Vec<ComplianceSchemaBinding>,
    pub validation_passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation_report_sha256: Option<String>,
    pub attested_stage: ComplianceAttestationStage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_did: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_did: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<u64>,
}

// Preserve explicit null so verification rejects it instead of treating it as absent.
fn receipt_evidence<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<serde_json::Value>, D::Error> {
    serde_json::Value::deserialize(deserializer).map(Some)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustLevel {
    SelfAsserted,
    IdpVerified,
    VcAttested,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct AliasAttestation {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_version: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    pub verified_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_digest: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct AliasBindingRecord {
    /// Storage only. Never include the issuer-local identifier in public alias responses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_subject: Option<String>,
    pub alias_key: String,
    pub did: DidJwk,
    pub key_hash: KeyHash,
    pub trust_level: TrustLevel,
    #[serde(default)]
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    pub attestation: AliasAttestation,
    pub updated_at: u64,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedContactCard {
    pub schema: String,
    pub did: DidJwk,
    pub key_hash: KeyHash,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relays: Vec<RelayEndpoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub encryption_keys: Vec<ManifestEncryptionKey>,
    pub issued_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct WebFingerLink {
    pub rel: String,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub href: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct WebFingerResponse {
    pub subject: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<WebFingerLink>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DnsTxtSendRecord {
    pub key_hash: KeyHash,
    pub did: Option<DidJwk>,
    pub relays: Vec<String>,
}

impl DnsTxtSendRecord {
    /// Parses a DNS TXT record formatted as:
    /// `v=sorane-send1; kh=<64-hex-key_hash>; did=<did:jwk:...>; r=https://relay1,https://relay2`
    pub fn parse(txt: &str) -> Result<Self, TypeError> {
        let mut version_ok = false;
        let mut key_hash: Option<KeyHash> = None;
        let mut did: Option<DidJwk> = None;
        let mut relays: Vec<String> = Vec::new();

        for part in txt.split(';') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let Some((k, v)) = part.split_once('=') else {
                continue;
            };
            let k = k.trim();
            let v = v.trim();
            match k {
                "v" if v == "sorane-send1" => version_ok = true,
                "kh" => key_hash = Some(KeyHash::from_str(v)?),
                "did" => did = Some(DidJwk::from_str(v)?),
                "r" => {
                    for r in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        relays.push(r.to_string());
                    }
                }
                _ => {}
            }
        }
        if !version_ok {
            return Err(TypeError::InvalidField {
                field: "v",
                reason: "missing v=sorane-send1".into(),
            });
        }
        let key_hash = key_hash.ok_or(TypeError::InvalidField {
            field: "kh",
            reason: "missing key_hash".into(),
        })?;
        Ok(Self {
            key_hash,
            did,
            relays,
        })
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SendUri {
    pub key_hash: KeyHash,
    pub did: Option<DidJwk>,
    pub relays: Vec<String>,
    pub display_name: Option<String>,
}

fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

fn percent_decode_component(input: &str) -> Result<String, TypeError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(TypeError::InvalidField {
                    field: "send_uri",
                    reason: "truncated percent-encoding".into(),
                });
            }
            let hex_str =
                std::str::from_utf8(&bytes[i + 1..i + 3]).map_err(|_| TypeError::InvalidField {
                    field: "send_uri",
                    reason: "invalid percent-encoding".into(),
                })?;
            let val = u8::from_str_radix(hex_str, 16).map_err(|_| TypeError::InvalidField {
                field: "send_uri",
                reason: "invalid hex in percent-encoding".into(),
            })?;
            out.push(val);
            i += 3;
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| TypeError::InvalidField {
        field: "send_uri",
        reason: "non-utf8 percent-decoded value".into(),
    })
}

impl SendUri {
    pub fn format(&self) -> String {
        let mut params = Vec::new();
        if let Some(did) = &self.did {
            params.push(format!("did={}", percent_encode_component(did.as_str())));
        }
        for r in &self.relays {
            params.push(format!("relay={}", percent_encode_component(r)));
        }
        if let Some(name) = &self.display_name {
            params.push(format!("name={}", percent_encode_component(name)));
        }
        if params.is_empty() {
            format!("send://v1/{}", self.key_hash)
        } else {
            format!("send://v1/{}?{}", self.key_hash, params.join("&"))
        }
    }

    pub fn parse(uri: &str) -> Result<Self, TypeError> {
        let rest = uri
            .trim()
            .strip_prefix("send://v1/")
            .ok_or(TypeError::InvalidField {
                field: "send_uri",
                reason: "expected send://v1/<key_hash>".into(),
            })?;
        let (kh_str, query) = match rest.split_once('?') {
            Some((a, b)) => (a, Some(b)),
            None => (rest, None),
        };
        let key_hash = KeyHash::from_str(kh_str.trim_end_matches('/'))?;
        let mut did = None;
        let mut relays = Vec::new();
        let mut display_name = None;

        if let Some(q) = query {
            for pair in q.split('&').filter(|s| !s.is_empty()) {
                let Some((k, v)) = pair.split_once('=') else {
                    continue;
                };
                let val = percent_decode_component(v)?;
                match k {
                    "did" => did = Some(DidJwk::from_str(&val)?),
                    "relay" if !val.is_empty() => {
                        relays.push(val);
                    }
                    "name" if !val.is_empty() => {
                        display_name = Some(val);
                    }
                    _ => {}
                }
            }
        }
        Ok(Self {
            key_hash,
            did,
            relays,
            display_name,
        })
    }
}

#[derive(Clone, Default, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationConstraints {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_recipients: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_payload_kinds: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_envelope_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_blob_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub require_human_countersign_for: Vec<DelegationScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_delegation_depth: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_statutory_individual_number: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_oid4vp_claims: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_target_anchors: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentDelegationSubject {
    pub id: DidJwk,
    pub principal_did: DidJwk,
    pub signing_key_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption_key_id: Option<String>,
    pub actor_type: ActorType,
    pub agent_label: String,
    pub scopes: Vec<DelegationScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constraints: Option<DelegationConstraints>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_manifest_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_delegation: Option<Box<AgentDelegationCredential>>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentDelegationCredential {
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    #[serde(rename = "type")]
    pub vc_type: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub issuer: DidJwk,
    #[serde(rename = "validFrom")]
    pub valid_from: String,
    #[serde(rename = "validUntil")]
    pub valid_until: String,
    #[serde(rename = "credentialSubject")]
    pub credential_subject: AgentDelegationSubject,
    pub proof: ReceiptProof,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalAttestation {
    pub schema: String,
    pub approved_by_did: DidJwk,
    pub recipient_did: DidJwk,
    pub doc_sha256: Digest32,
    pub delegation_digest: Digest32,
    pub approved_at: u64,
    pub proof: String,
}

#[derive(Clone, Default, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorRuntimeMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skill: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorClaim {
    pub actor_type: ActorType,
    pub actor_did: DidJwk,
    pub on_behalf_of: DidJwk,
    pub signing_key_id: String,
    pub delegation_digest: Digest32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_vc: Option<AgentDelegationCredential>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<ActorRuntimeMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_approval: Option<ApprovalAttestation>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrgOpenAuditAction {
    Open,
    DownloadBlob,
    Draft,
    Send,
    Ack,
    ThreadPost,
    PolicyDenied,
    Oid4vpRequest,
    Oid4vpVerify,
    StatutoryGuardBlocked,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgOpenAuditEntryV2 {
    pub schema: String,
    pub seq: u64,
    pub prev_entry_hash: Digest32,
    pub action: OrgOpenAuditAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope_id: Option<EnvelopeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc_id: Option<String>,
    pub recipient_did: DidJwk,
    pub opened_by_did: DidJwk,
    pub opened_by_kid: String,
    pub on_behalf_of_did: DidJwk,
    pub actor_type: ActorType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_digest: Option<Digest32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub opened_at: u64,
    pub proof: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest32_rejects_uppercase_and_short_strings() {
        let valid = "a".repeat(64);
        assert!(Digest32::from_str(&valid).is_ok());
        assert!(Digest32::from_str(&"A".repeat(64)).is_err());
        assert!(Digest32::from_str(&"a".repeat(63)).is_err());
        assert!(Digest32::from_str(&format!("{}z", "a".repeat(63))).is_err());
    }

    #[test]
    fn did_jwk_roundtrip_validates_embedded_jwk() {
        let jwk = PublicJwk::Ec {
            crv: "P-256".into(),
            x: "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU".into(),
            y: "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0".into(),
            kid: None,
        };
        let did = DidJwk::from_public_jwk(&jwk).unwrap();
        assert!(did.as_str().starts_with("did:jwk:"));
        let parsed = DidJwk::from_str(did.as_str()).unwrap();
        assert_eq!(parsed.decode_public_jwk().unwrap(), jwk);
        assert!(DidJwk::from_str("did:web:example.com").is_err());
        assert!(DidJwk::from_str("did:jwk:not_valid_json").is_err());
    }

    #[test]
    fn send_uri_and_dns_txt_roundtrip() {
        let jwk = PublicJwk::Ec {
            crv: "P-256".into(),
            x: "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU".into(),
            y: "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0".into(),
            kid: None,
        };
        let did = DidJwk::from_public_jwk(&jwk).unwrap();
        let kh = KeyHash::from_str(&"b".repeat(64)).unwrap();
        let uri = SendUri {
            key_hash: kh,
            did: Some(did.clone()),
            relays: vec!["https://send.sorane.dev".into()],
            display_name: Some("Alice Tanaka".into()),
        };
        let encoded = uri.format();
        let decoded = SendUri::parse(&encoded).unwrap();
        assert_eq!(decoded, uri);

        let txt = format!(
            "v=sorane-send1; kh={}; did={}; r=https://send.sorane.dev,https://backup.example",
            kh, did
        );
        let parsed_txt = DnsTxtSendRecord::parse(&txt).unwrap();
        assert_eq!(parsed_txt.key_hash, kh);
        assert_eq!(parsed_txt.did, Some(did));
        assert_eq!(
            parsed_txt.relays,
            vec![
                "https://send.sorane.dev".to_string(),
                "https://backup.example".to_string()
            ]
        );
    }

    #[test]
    fn delivery_payload_emits_flat_schema_and_accepts_flat_and_legacy() {
        let text_payload = DeliveryPayload {
            kind: "webrtc.offer".into(),
            filename: None,
            body: DeliveryBody::Text { text: "v=0".into() },
            call_id: Some("call-1".into()),
            expires_at: Some(1_800_000_100),
            act: None,
        };
        let flat_val = serde_json::to_value(&text_payload).unwrap();
        assert_eq!(flat_val["kind"], "webrtc.offer");
        assert_eq!(flat_val["text"], "v=0");
        assert_eq!(flat_val["call_id"], "call-1");
        assert!(flat_val.get("body").is_none());
        let decoded_flat: DeliveryPayload = serde_json::from_value(flat_val).unwrap();
        assert_eq!(decoded_flat, text_payload);

        let inline_payload = DeliveryPayload {
            kind: "document".into(),
            filename: Some("a.bin".into()),
            body: DeliveryBody::Inline {
                bytes_b64: "AQID".into(),
            },
            call_id: None,
            expires_at: None,
            act: None,
        };
        let inline_val = serde_json::to_value(&inline_payload).unwrap();
        assert_eq!(inline_val["body_bytes"], "AQID");
        assert!(inline_val.get("body").is_none());
        assert_eq!(
            serde_json::from_value::<DeliveryPayload>(inline_val).unwrap(),
            inline_payload
        );

        let legacy = serde_json::json!({
            "kind": "document",
            "body": { "type": "text", "text": "legacy hello" }
        });
        let decoded_legacy: DeliveryPayload = serde_json::from_value(legacy).unwrap();
        assert_eq!(
            decoded_legacy.body,
            DeliveryBody::Text {
                text: "legacy hello".into()
            }
        );

        // Ambiguous payload must be rejected
        let ambiguous = serde_json::json!({
            "kind": "document",
            "text": "a",
            "body_bytes": "AQID"
        });
        assert!(serde_json::from_value::<DeliveryPayload>(ambiguous).is_err());
    }

    #[test]
    fn types_wire_parity_submission_policy_blob_hosting_roles_receipt_and_alias() {
        let policy = SubmissionPolicy::default();
        let policy_json = serde_json::to_value(&policy).unwrap();
        assert!(policy_json.get("require_oid4vp").is_none());
        let policy_true = SubmissionPolicy {
            require_oid4vp: true,
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&policy_true).unwrap()["require_oid4vp"],
            true
        );

        assert_eq!(
            serde_json::to_value(BlobHostingMode::RelayHosted).unwrap(),
            "recipient_relay"
        );
        assert_eq!(
            serde_json::from_str::<BlobHostingMode>("\"recipient_relay\"").unwrap(),
            BlobHostingMode::RelayHosted
        );
        assert_eq!(
            serde_json::from_str::<BlobHostingMode>("\"relay_hosted\"").unwrap(),
            BlobHostingMode::RelayHosted
        );

        let custom_role: EncryptionKeyRole = serde_json::from_str("\"legal_counsel\"").unwrap();
        assert_eq!(
            custom_role,
            EncryptionKeyRole::Other("legal_counsel".into())
        );
        assert_eq!(
            serde_json::to_string(&custom_role).unwrap(),
            "\"legal_counsel\""
        );
        assert!(serde_json::from_str::<EncryptionKeyRole>("\"\"").is_err());

        assert_eq!(
            serde_json::to_value(ReceiptLevel::AgentIntake).unwrap(),
            "agent_intake"
        );
        assert_eq!(
            serde_json::from_str::<ReceiptLevel>("\"agent_accepted\"").unwrap(),
            ReceiptLevel::AgentIntake
        );
        assert_eq!(
            serde_json::from_str::<ReceiptLevel>("\"principal_confirmed\"").unwrap(),
            ReceiptLevel::PrincipalConfirmed
        );

        let att = AliasAttestation {
            kind: "vc".into(),
            verification_version: None,
            provider: Some("digital-agency".into()),
            issuer: Some("did:jwk:example".into()),
            subject: Some("corp:jp:8000012010038".into()),
            format: Some("sd-jwt".into()),
            verified_at: 1_800_000_000,
            credential_digest: Some("a".repeat(64)),
        };
        let att_val = serde_json::to_value(&att).unwrap();
        assert_eq!(att_val["format"], "sd-jwt");
        assert_eq!(att_val["credential_digest"], "a".repeat(64));
        assert_eq!(
            serde_json::from_value::<AliasAttestation>(att_val).unwrap(),
            att
        );
    }
}
