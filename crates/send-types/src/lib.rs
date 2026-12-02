// SPDX-License-Identifier: MIT OR Apache-2.0
//! Strict, strongly-typed domain primitives and protocol data models for Sorane Send.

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
        let canonical =
            serde_json::to_vec(jwk).map_err(|e| TypeError::InvalidDidJwk(e.to_string()))?;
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

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionKeyStatus {
    Active,
    Retiring,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionKeyRole {
    Primary,
    DutyOfficer,
    Escrow,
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

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmissionPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_trust_level: Option<TrustLevel>,
    #[serde(default)]
    pub require_oid4vp: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepted_vc_types: Vec<String>,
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
    pub relays: Vec<RelayEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submission_policy: Option<SubmissionPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlobHostingMode {
    RelayHosted,
    SenderHosted,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobRef {
    pub blob_id: BlobId,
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
pub struct DeliveryPayload {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_bytes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_ref: Option<BlobRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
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

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<serde_json::Value>,
    pub proof: ReceiptProof,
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
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub verified_at: u64,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct AliasBindingRecord {
    pub alias_key: String,
    pub did: DidJwk,
    pub key_hash: KeyHash,
    pub trust_level: TrustLevel,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    pub attestation: AliasAttestation,
    pub updated_at: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryThreadStatus {
    Submitted,
    NeedsClarification,
    Escalated,
    Resubmitted,
    Accepted,
}

impl DeliveryThreadStatus {
    fn rank(self) -> u8 {
        match self {
            Self::Submitted => 0,
            Self::NeedsClarification => 1,
            Self::Resubmitted => 2,
            Self::Escalated => 3,
            Self::Accepted => 4,
        }
    }

    /// Monotone join-semilattice transition (`accepted` is absorbing).
    pub fn join(self, other: Self) -> Self {
        if self.rank() >= other.rank() {
            self
        } else {
            other
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryThreadMessageKind {
    Submission,
    ValidationReport,
    ClarificationRequest,
    Handoff,
    Acceptance,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct DeliveryThreadRecord {
    pub thread_id: String,
    pub procedure: String,
    pub participants: Vec<KeyHash>,
    pub status: DeliveryThreadStatus,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct DeliveryThreadMessage {
    pub message_id: String,
    pub thread_id: String,
    pub sender_bucket: KeyHash,
    pub kind: DeliveryThreadMessageKind,
    pub envelope: String,
    pub created_at: u64,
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
}
