// SPDX-License-Identifier: MIT OR Apache-2.0
//! Strict, compact Rust client library for soraneSend eDelivery.

pub mod file_safety;
mod storage;
pub use storage::{FileUpload, StorageBucket, StorageBucketRegistration, StorageBuckets};

use base64ct::{Base64UrlUnpadded, Encoding};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use send_crypto::agility::AgilityPolicy;
use send_crypto::chunked::{ChunkCryptoError, ChunkDecryptor, ChunkEncryptor};
use send_crypto::cose::{
    CoseError, CoseSigner, DelegatedSigner, EncryptionPrivateKey, Es256SigningKeyPair,
    SigningKeyPair, key_hash_from_did, open_delivery_envelope, seal_delivery_envelope,
    seal_delivery_envelope_with_signer, sign_cose_sign1, sign_manifest, sign_well_known_descriptor,
    verify_contact_card, verify_key_succession, verify_matrix_binding, verify_signed_manifest,
    verify_well_known_descriptor,
};
use send_crypto::delegation::format_rfc3339_utc_ms;
use send_crypto::mdoc::{
    Oid4vpVerifierSession, StatutoryBasis, VerifiedMdocDocument, validate_dcql_policy,
    verify_oid4vp_request_jwt,
};
use send_crypto::receipt::{
    PqcTimestampEvidence, issue_receipt_credential, verify_receipt_credential_with_policy,
    verify_receipt_timestamp_evidence,
};
use send_crypto::vault::{EncryptedVaultEnvelope, decrypt_vault_bytes, encrypt_vault_bytes};
use send_relay_core::ssrf::{is_forbidden_hostname, is_forbidden_ip, validate_notification_url};
use send_types::{
    AgentDelegationCredential, AliasBindingRecord, BlobHostingMode, BlobRef, DelegationScope,
    DeliveryBody, DeliveryPayload, DeliveryReceiptCredential, DidJwk, EndpointManifest, EnvelopeId,
    KeyHash, KeySuccessionCert, ManifestEncryptionKey, MatrixEndpointBinding,
    OrganizationDepartmentEndpoint, PublicJwk, ReceiptLevel, RelayEndpoint, SendUri,
    SignedContactCard, TrustLevel, WebFingerLink, WebFingerResponse, WellKnownSendDescriptor,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub fn write_private_file(path: impl AsRef<Path>, bytes: &[u8]) -> Result<(), std::io::Error> {
    let path = path.as_ref();
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)
    }
}

/// Reqwest DNS resolver that validates every resolved IP before socket connect
/// to prevent DNS rebinding TOCTOU attacks on external discovery and sender-hosted Pull URLs.
#[derive(Debug, Default)]
struct SafeSsrfResolver;

impl Resolve for SafeSsrfResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            if is_forbidden_hostname(&host) {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("blocked internal hostname: {host}"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), 443))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("no DNS records for {host}"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            for addr in &addrs {
                if is_forbidden_ip(addr.ip()) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("blocked non-public IP {} for {host}", addr.ip()),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
            }
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CoseError),
    #[error("chunk crypto error: {0}")]
    ChunkCrypto(#[from] ChunkCryptoError),
    #[error("type error: {0}")]
    Type(#[from] send_types::TypeError),
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("relay returned status {status}: {body}")]
    RelayStatus { status: u16, body: String },
    #[error("malformed relay response: {0}")]
    Malformed(String),
    #[error("blob quarantined: sender trust level below policy")]
    Quarantined,
    #[error("unsafe blob url rejected: {0}")]
    UnsafeUrl(String),
    #[error("TOFU key mismatch for {alias}: pinned {expected}, got {actual}")]
    TofuKeyMismatch {
        alias: String,
        expected: String,
        actual: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Oid4vpRequestPayload {
    pub protocol: String,
    pub nonce: String,
    pub client_id: String,
    pub dcql_query_json: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_request_jwt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral_public_jwk_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statutory_basis: Option<StatutoryBasis>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Oid4vpResponsePayload {
    pub protocol: String,
    pub credential_json: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TofuEntry {
    pub alias: String,
    pub did: DidJwk,
    pub key_hash: KeyHash,
    pub relays: Vec<RelayEndpoint>,
}

/// Local Trust-On-First-Use (TOFU) store pinning discovery aliases to cryptographic `KeyHash`es.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TofuVault {
    entries: HashMap<String, TofuEntry>,
}

impl TofuVault {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, alias: &str) -> Option<&TofuEntry> {
        self.entries.get(alias)
    }

    pub fn pin_or_verify(
        &mut self,
        alias: &str,
        did: DidJwk,
        key_hash: KeyHash,
        relays: Vec<RelayEndpoint>,
    ) -> Result<&TofuEntry, ClientError> {
        if let Some(existing) = self.entries.get(alias)
            && (existing.did != did || existing.key_hash != key_hash)
        {
            return Err(ClientError::TofuKeyMismatch {
                alias: alias.to_string(),
                expected: existing.key_hash.to_string(),
                actual: key_hash.to_string(),
            });
        }
        let entry = self
            .entries
            .entry(alias.to_string())
            .or_insert_with(|| TofuEntry {
                alias: alias.to_string(),
                did: did.clone(),
                key_hash,
                relays: relays.clone(),
            });
        if !relays.is_empty() {
            entry.relays = relays;
        }
        Ok(entry)
    }

    pub fn apply_key_succession(
        &mut self,
        alias: &str,
        cert: &KeySuccessionCert,
    ) -> Result<&TofuEntry, ClientError> {
        verify_key_succession(cert)?;
        let Some(existing) = self.entries.get_mut(alias) else {
            return Err(ClientError::Malformed(format!("no TOFU entry for {alias}")));
        };
        if existing.did != cert.old_did {
            return Err(ClientError::TofuKeyMismatch {
                alias: alias.to_string(),
                expected: existing.did.as_str().to_string(),
                actual: cert.old_did.as_str().to_string(),
            });
        }
        let new_hash = key_hash_from_did(&cert.new_did)?;
        existing.did = cert.new_did.clone();
        existing.key_hash = new_hash;
        Ok(existing)
    }

    pub fn save_to_file(&self, path: impl AsRef<Path>) -> Result<(), ClientError> {
        let json = serde_json::to_string_pretty(self)?;
        write_private_file(path, json.as_bytes())?;
        Ok(())
    }

    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, ClientError> {
        let bytes = std::fs::read(path)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub fn save_encrypted_to_file(
        &self,
        path: impl AsRef<Path>,
        passphrase: &str,
    ) -> Result<(), ClientError> {
        let plain = serde_json::to_vec(self)?;
        let env = encrypt_vault_bytes(&plain, passphrase)?;
        let json = serde_json::to_string_pretty(&env)?;
        write_private_file(path, json.as_bytes())?;
        Ok(())
    }

    pub fn load_encrypted_from_file(
        path: impl AsRef<Path>,
        passphrase: &str,
    ) -> Result<Self, ClientError> {
        let bytes = std::fs::read(path)?;
        let env: EncryptedVaultEnvelope = serde_json::from_slice(&bytes)?;
        let plain = decrypt_vault_bytes(&env, passphrase)?;
        Ok(serde_json::from_slice(&plain)?)
    }
}

#[derive(Clone, Debug)]
pub struct PullPolicy {
    pub quarantine_unknown_senders: bool,
    pub min_trust_level: TrustLevel,
}

fn deserialize_signing_key_pair<'de, D>(deserializer: D) -> Result<SigningKeyPair, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum CompatSigningKey {
        Tagged(SigningKeyPair),
        LegacyEs256(Es256SigningKeyPair),
    }
    match CompatSigningKey::deserialize(deserializer)? {
        CompatSigningKey::Tagged(kp) => Ok(kp),
        CompatSigningKey::LegacyEs256(es) => Ok(SigningKeyPair::Es256(es)),
    }
}

#[derive(Serialize, Deserialize)]
pub struct IdentityBundle {
    #[serde(deserialize_with = "deserialize_signing_key_pair")]
    pub signing: SigningKeyPair,
    pub encryption: EncryptionPrivateKey,
}

impl IdentityBundle {
    /// Generates a post-quantum identity bundle (`ML-DSA-65` signing + `X-Wing` hybrid KEM).
    pub fn generate() -> Result<Self, ClientError> {
        Self::generate_ml_dsa_65()
    }

    pub fn generate_ml_dsa_65() -> Result<Self, ClientError> {
        let signing = SigningKeyPair::generate_ml_dsa_65()?;
        let encryption = EncryptionPrivateKey::generate_xwing("#enc-1");
        Ok(Self {
            signing,
            encryption,
        })
    }

    pub fn generate_ml_dsa_87() -> Result<Self, ClientError> {
        let signing = SigningKeyPair::generate_ml_dsa_87()?;
        let encryption = EncryptionPrivateKey::generate_xwing("#enc-1");
        Ok(Self {
            signing,
            encryption,
        })
    }

    pub fn generate_es256() -> Result<Self, ClientError> {
        let signing = SigningKeyPair::generate_es256()?;
        let encryption = EncryptionPrivateKey::generate_xwing("#enc-1");
        Ok(Self {
            signing,
            encryption,
        })
    }

    pub fn generate_with_alg(alg: &str) -> Result<Self, ClientError> {
        match alg.trim().to_ascii_lowercase().as_str() {
            "ml-dsa-65" | "mldsa65" => Self::generate_ml_dsa_65(),
            "ml-dsa-87" | "mldsa87" => Self::generate_ml_dsa_87(),
            "es256" => Self::generate_es256(),
            other => Err(ClientError::Malformed(format!(
                "unsupported signing algorithm '{other}' (expected ml-dsa-65, ml-dsa-87, or es256)"
            ))),
        }
    }

    pub fn did(&self) -> &DidJwk {
        self.signing.did()
    }

    pub fn public_jwk(&self) -> &PublicJwk {
        self.signing.public_jwk()
    }

    pub fn signing_alg(&self) -> &'static str {
        self.signing.alg_name()
    }

    pub fn key_hash(&self) -> Result<KeyHash, ClientError> {
        Ok(key_hash_from_did(self.did())?)
    }

    pub fn save_to_file(&self, path: impl AsRef<Path>) -> Result<(), ClientError> {
        let json = serde_json::to_string_pretty(self)?;
        write_private_file(path, json.as_bytes())?;
        Ok(())
    }

    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, ClientError> {
        let bytes = std::fs::read(path)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub fn save_encrypted_to_file(
        &self,
        path: impl AsRef<Path>,
        passphrase: &str,
    ) -> Result<(), ClientError> {
        let plain = serde_json::to_vec(self)?;
        let env = encrypt_vault_bytes(&plain, passphrase)?;
        let json = serde_json::to_string_pretty(&env)?;
        write_private_file(path, json.as_bytes())?;
        Ok(())
    }

    pub fn load_encrypted_from_file(
        path: impl AsRef<Path>,
        passphrase: &str,
    ) -> Result<Self, ClientError> {
        let bytes = std::fs::read(path)?;
        let env: EncryptedVaultEnvelope = serde_json::from_slice(&bytes)?;
        let plain = decrypt_vault_bytes(&env, passphrase)?;
        Ok(serde_json::from_slice(&plain)?)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SendResult {
    pub envelope_id: EnvelopeId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submission_receipt: Option<DeliveryReceiptCredential>,
}

/// Self-contained 3-layer eDelivery receipt evidence bundle for offline audit verification.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReceiptEvidenceBundle {
    pub schema: String,
    pub envelope_id: EnvelopeId,
    pub relay_base: String,
    pub relay_issuer_did: DidJwk,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_did: Option<DidJwk>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_did: Option<DidJwk>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    pub collected_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submission_receipt: Option<DeliveryReceiptCredential>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_receipt: Option<DeliveryReceiptCredential>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_receipt: Option<DeliveryReceiptCredential>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReceiptLayerVerification {
    pub layer: String,
    pub present: bool,
    pub verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_level: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc_sha256: Option<String>,
    pub timestamp_present: bool,
    pub timestamp_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_gen_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReceiptVerificationReport {
    pub valid: bool,
    pub all_three_layers_verified: bool,
    pub envelope_id: EnvelopeId,
    pub profile: String,
    pub relay_issuer_did: DidJwk,
    pub submission: ReceiptLayerVerification,
    pub delivery: ReceiptLayerVerification,
    pub recipient: ReceiptLayerVerification,
}

fn did_jwk_alg_label(did: &DidJwk) -> Option<String> {
    match did.decode_public_jwk().ok()? {
        PublicJwk::Ec { crv, .. } if crv == "P-256" => Some("ES256".into()),
        PublicJwk::Akp { alg, .. } => Some(alg),
        _ => None,
    }
}

pub fn resolve_agility_profile(name: Option<&str>) -> Result<(String, AgilityPolicy), ClientError> {
    let label = name.unwrap_or("gov-pqc-2027").trim();
    let policy = AgilityPolicy::parse(label).map_err(|e| ClientError::Malformed(e.to_string()))?;
    Ok((label.into(), policy))
}

#[allow(clippy::too_many_arguments)]
fn verify_one_receipt_layer(
    layer: &str,
    expected_vc_type: &str,
    vc_opt: Option<&DeliveryReceiptCredential>,
    expected_envelope_id: &EnvelopeId,
    expected_issuer: Option<&DidJwk>,
    expected_doc_sha256: Option<&str>,
    policy: &AgilityPolicy,
    expected_tsa_did: Option<&DidJwk>,
    require_timestamp: bool,
) -> ReceiptLayerVerification {
    let Some(vc) = vc_opt else {
        return ReceiptLayerVerification {
            layer: layer.into(),
            present: false,
            verified: false,
            issuer: None,
            alg: None,
            valid_from: None,
            receipt_level: None,
            doc_sha256: None,
            timestamp_present: false,
            timestamp_verified: false,
            timestamp_gen_time: None,
            error: Some("missing_receipt".into()),
        };
    };
    let alg = did_jwk_alg_label(&vc.issuer);
    let receipt_level = vc
        .credential_subject
        .get("receipt_level")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let doc_sha256 = vc
        .credential_subject
        .get("doc_sha256")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let has_ts = vc
        .evidence
        .as_ref()
        .and_then(|e| e.get("pqc_timestamp"))
        .is_some();

    let mut error: Option<String> = None;
    if vc.vc_type.get(1).map(String::as_str) != Some(expected_vc_type) {
        error = Some(format!(
            "unexpected_vc_type: expected {expected_vc_type}, got {:?}",
            vc.vc_type.get(1)
        ));
    } else if vc
        .credential_subject
        .get("envelope_id")
        .and_then(|v| v.as_str())
        != Some(expected_envelope_id.0.to_hex().as_str())
    {
        error = Some("envelope_id_mismatch".into());
    } else if let Err(e) =
        verify_receipt_credential_with_policy(vc, expected_issuer, Some(policy), true)
    {
        error = Some(format!("receipt_verification_failed: {e}"));
    } else if let Some(exp_doc) = expected_doc_sha256
        && doc_sha256.as_deref() != Some(exp_doc)
    {
        error = Some(format!(
            "doc_sha256_mismatch: expected {exp_doc}, got {:?}",
            doc_sha256
        ));
    }

    let mut ts_verified = false;
    let mut ts_gen_time: Option<String> = None;
    if error.is_none() && has_ts {
        match verify_receipt_timestamp_evidence(vc, expected_tsa_did, expected_issuer, Some(policy))
        {
            Ok(()) => {
                ts_verified = true;
                ts_gen_time = vc
                    .evidence
                    .as_ref()
                    .and_then(|e| e.get("pqc_timestamp"))
                    .and_then(|v| serde_json::from_value::<PqcTimestampEvidence>(v.clone()).ok())
                    .map(|ts| ts.gen_time);
            }
            Err(e) => {
                error = Some(format!("timestamp_verification_failed: {e}"));
            }
        }
    } else if error.is_none() && require_timestamp && !has_ts {
        error = Some("missing_pqc_timestamp".into());
    }

    ReceiptLayerVerification {
        layer: layer.into(),
        present: true,
        verified: error.is_none(),
        issuer: Some(vc.issuer.as_str().into()),
        alg,
        valid_from: Some(vc.valid_from.clone()),
        receipt_level,
        doc_sha256,
        timestamp_present: has_ts,
        timestamp_verified: ts_verified,
        timestamp_gen_time: ts_gen_time,
        error,
    }
}

/// Verifies a 3-layer `ReceiptEvidenceBundle` offline against a pinned relay issuer DID,
/// optional recipient DID, optional expected plaintext `doc_sha256`, DS-5x1 agility profile,
/// and optional pinned PQC TSA DID.
#[allow(clippy::too_many_arguments)]
pub fn verify_receipt_evidence_bundle(
    bundle: &ReceiptEvidenceBundle,
    pinned_relay_issuer: Option<&DidJwk>,
    expected_recipient_did: Option<&DidJwk>,
    expected_doc_sha256: Option<&str>,
    profile_name: Option<&str>,
    expected_tsa_did: Option<&DidJwk>,
    require_timestamp: bool,
) -> Result<ReceiptVerificationReport, ClientError> {
    if bundle.schema != "sorane.delivery.receipt_bundle.v1" {
        return Err(ClientError::Malformed(format!(
            "unsupported receipt bundle schema: {}",
            bundle.schema
        )));
    }
    let effective_profile = profile_name.or(bundle.profile.as_deref());
    let (resolved_profile, policy) = resolve_agility_profile(effective_profile)?;
    let relay_issuer = pinned_relay_issuer.unwrap_or(&bundle.relay_issuer_did);
    let recipient_did = expected_recipient_did.or(bundle.recipient_did.as_ref());
    let doc_sha256 = expected_doc_sha256.or(bundle.doc_sha256.as_deref());

    let submission = verify_one_receipt_layer(
        "L1:SubmissionReceiptCredential",
        "SubmissionReceiptCredential",
        bundle.submission_receipt.as_ref(),
        &bundle.envelope_id,
        Some(relay_issuer),
        None,
        &policy,
        expected_tsa_did,
        require_timestamp,
    );
    let delivery = verify_one_receipt_layer(
        "L2:RelayDeliveryReceiptCredential",
        "RelayDeliveryReceiptCredential",
        bundle.delivery_receipt.as_ref(),
        &bundle.envelope_id,
        Some(relay_issuer),
        None,
        &policy,
        expected_tsa_did,
        require_timestamp,
    );
    let recipient = verify_one_receipt_layer(
        "L3:RecipientReceiptCredential",
        "RecipientReceiptCredential",
        bundle.recipient_receipt.as_ref(),
        &bundle.envelope_id,
        recipient_did,
        doc_sha256,
        &policy,
        expected_tsa_did,
        require_timestamp,
    );

    let all_three_layers_verified = submission.verified && delivery.verified && recipient.verified;
    let present_layers_valid = (!submission.present || submission.verified)
        && (!delivery.present || delivery.verified)
        && (!recipient.present || recipient.verified);
    let valid =
        (submission.present || delivery.present || recipient.present) && present_layers_valid;

    Ok(ReceiptVerificationReport {
        valid,
        all_three_layers_verified,
        envelope_id: bundle.envelope_id,
        profile: resolved_profile,
        relay_issuer_did: relay_issuer.clone(),
        submission,
        delivery,
        recipient,
    })
}

pub const RECEIPT_CERTIFICATE_SCHEMA_V1: &str = "sorane.delivery.receipt_certificate.v1";

#[derive(Clone, Debug, Default)]
pub struct ReceiptCertificateOptions<'a> {
    pub title: Option<&'a str>,
    pub organization: Option<&'a str>,
    pub bundle_sha256: Option<&'a str>,
    pub crypto_posture: Option<&'a serde_json::Value>,
    pub generated_at_iso: Option<&'a str>,
}

fn escape_md_cell(value: &str) -> String {
    if value.is_empty() {
        return "—".into();
    }
    value
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace("\r\n", " ")
        .replace('\n', " ")
}

fn shorten_did_md(did: Option<&str>) -> String {
    match did {
        None | Some("") => "—".into(),
        Some(d) if d.len() <= 44 => format!("`{d}`"),
        Some(d) => format!("`{}…{}`", &d[..26], &d[d.len() - 12..]),
    }
}

pub fn compute_receipt_bundle_sha256(
    bundle: &ReceiptEvidenceBundle,
) -> Result<String, ClientError> {
    use sha2::{Digest, Sha256};
    let bytes = serde_json::to_vec(bundle)?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

pub fn render_receipt_evidence_markdown(
    bundle: &ReceiptEvidenceBundle,
    report: &ReceiptVerificationReport,
    opts: &ReceiptCertificateOptions<'_>,
) -> String {
    let title = opts
        .title
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("soraneSend 送達・受領証明書（3層 PQC 証跡）");
    let generated_at = opts
        .generated_at_iso
        .map(str::to_string)
        .unwrap_or_else(|| send_crypto::delegation::format_rfc3339_utc_ms(bundle.collected_at));
    let collected_iso = send_crypto::delegation::format_rfc3339_utc_ms(bundle.collected_at);
    let status_badge = if report.all_three_layers_verified {
        "3層すべて検証済み（PASS）"
    } else if report.valid {
        "一部受領済み（未到達層あり）"
    } else {
        "検証失敗（FAIL）"
    };

    let mut out = String::new();
    out.push_str("---\n");
    out.push_str(&format!(
        "title: {}\n",
        serde_json::to_string(title).unwrap_or_default()
    ));
    out.push_str(&format!(
        "schema: {}\n",
        serde_json::to_string(RECEIPT_CERTIFICATE_SCHEMA_V1).unwrap_or_default()
    ));
    out.push_str(&format!(
        "bundle_schema: {}\n",
        serde_json::to_string(&bundle.schema).unwrap_or_default()
    ));
    out.push_str(&format!("envelope_id: \"{}\"\n", bundle.envelope_id));
    out.push_str(&format!(
        "profile: {}\n",
        serde_json::to_string(&report.profile).unwrap_or_default()
    ));
    out.push_str(&format!("valid: {}\n", report.valid));
    out.push_str(&format!(
        "all_three_layers_verified: {}\n",
        report.all_three_layers_verified
    ));
    if let Some(org) = opts.organization {
        out.push_str(&format!(
            "organization: {}\n",
            serde_json::to_string(org).unwrap_or_default()
        ));
    }
    if let Some(sha) = opts.bundle_sha256 {
        out.push_str(&format!(
            "bundle_sha256: {}\n",
            serde_json::to_string(sha).unwrap_or_default()
        ));
    }
    out.push_str(&format!(
        "generated_at: {}\n",
        serde_json::to_string(&generated_at).unwrap_or_default()
    ));
    out.push_str("---\n\n");

    out.push_str(&format!("# {title}\n\n"));
    if report.all_three_layers_verified {
        out.push_str("> [!NOTE]\n> L1（受付証明）・L2（リレー引渡証明）・L3（受信者受領証明）の3層すべての暗号署名と整合性が検証されました。\n\n");
    } else if report.valid {
        out.push_str("> [!WARNING]\n> 存在している受領証跡は検証済みですが、3層すべてが揃っていません。相手側の受領確認後に再取得してください。\n\n");
    } else {
        out.push_str("> [!CAUTION]\n> 1つ以上の受領証跡またはタイムスタンプの検証に失敗しました。詳細は下表を確認してください。\n\n");
    }

    out.push_str("## 1. 送達サマリー\n\n| 項目 | 値 |\n| --- | --- |\n");
    out.push_str(&format!("| 検証結果 | **{status_badge}** |\n"));
    out.push_str(&format!(
        "| 検証プロファイル | `{}` |\n",
        escape_md_cell(&report.profile)
    ));
    out.push_str(&format!("| Envelope ID | `{}` |\n", bundle.envelope_id));
    out.push_str(&format!(
        "| 文書 SHA-256 | {} |\n",
        bundle
            .doc_sha256
            .as_deref()
            .map(|s| format!("`{}`", escape_md_cell(s)))
            .unwrap_or_else(|| "—".into())
    ));
    out.push_str(&format!(
        "| 送信者 DID | {} |\n",
        shorten_did_md(bundle.sender_did.as_ref().map(|d| d.as_str()))
    ));
    out.push_str(&format!(
        "| 受信者 DID | {} |\n",
        shorten_did_md(bundle.recipient_did.as_ref().map(|d| d.as_str()))
    ));
    out.push_str(&format!(
        "| リレー URL | `{}` |\n",
        escape_md_cell(&bundle.relay_base)
    ));
    out.push_str(&format!(
        "| リレー発行者 DID | {} |\n",
        shorten_did_md(Some(bundle.relay_issuer_did.as_str()))
    ));
    out.push_str(&format!("| 証跡収集時刻 | {collected_iso} |\n"));
    if let Some(org) = opts.organization {
        out.push_str(&format!("| 作成組織 | {} |\n", escape_md_cell(org)));
    }
    if let Some(sha) = opts.bundle_sha256 {
        out.push_str(&format!(
            "| 証跡バンドル SHA-256 | `{}` |\n",
            escape_md_cell(sha)
        ));
    }

    out.push_str("\n## 2. 3層 PQC 受領証跡の検証結果\n\n");
    out.push_str("| 証跡レイヤー | 状態 | アルゴリズム | 発行者 DID | 発行時刻 | PQC タイムスタンプ | 備考 |\n");
    out.push_str("| --- | --- | --- | --- | --- | --- | --- |\n");
    let layers = [
        (
            "L1: 受付証明 (SubmissionReceiptCredential)",
            &report.submission,
        ),
        (
            "L2: リレー引渡証明 (RelayDeliveryReceiptCredential)",
            &report.delivery,
        ),
        (
            "L3: 受信者受領証明 (RecipientReceiptCredential)",
            &report.recipient,
        ),
    ];
    for (label, layer) in layers {
        let state = if layer.verified {
            "PASS"
        } else if layer.present {
            "FAIL"
        } else {
            "未発行"
        };
        let ts = if layer.timestamp_verified {
            format!(
                "TSA検証済 ({})",
                escape_md_cell(layer.timestamp_gen_time.as_deref().unwrap_or("OK"))
            )
        } else {
            "—".into()
        };
        let mut notes = Vec::new();
        if let Some(lvl) = layer.receipt_level.as_deref() {
            notes.push(format!("level={lvl}"));
        }
        if let Some(doc) = layer.doc_sha256.as_deref() {
            let prefix = &doc[..doc.len().min(12)];
            notes.push(format!("doc={prefix}…"));
        }
        if let Some(err) = layer.error.as_deref() {
            notes.push(err.to_string());
        }
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} |\n",
            escape_md_cell(label),
            state,
            escape_md_cell(layer.alg.as_deref().unwrap_or("—")),
            shorten_did_md(layer.issuer.as_deref()),
            escape_md_cell(layer.valid_from.as_deref().unwrap_or("—")),
            ts,
            escape_md_cell(&notes.join(" / ")),
        ));
    }

    let has_posture = opts
        .crypto_posture
        .and_then(|v| v.as_object())
        .is_some_and(|m| !m.is_empty());
    if let Some(map) = opts.crypto_posture.and_then(|v| v.as_object())
        && !map.is_empty()
    {
        out.push_str("\n## 3. 暗号ポスチャ監査スナップショット\n\n");
        let scalar_rows: Vec<String> = map
            .iter()
            .filter(|(_, v)| !v.is_null() && !v.is_object() && !v.is_array())
            .map(|(k, v)| {
                let val_str = match v {
                    serde_json::Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                format!("| `{}` | {} |", escape_md_cell(k), escape_md_cell(&val_str))
            })
            .collect();
        if !scalar_rows.is_empty() {
            out.push_str("| 項目 | 値 |\n| --- | --- |\n");
            for row in scalar_rows {
                out.push_str(&row);
                out.push('\n');
            }
        } else {
            out.push_str("```json\n");
            out.push_str(&serde_json::to_string_pretty(map).unwrap_or_default());
            out.push_str("\n```\n");
        }
    }

    let sec_num = if has_posture { 4 } else { 3 };
    out.push_str(&format!("\n## {sec_num}. オフライン再検証手順\n\n"));
    out.push_str("本証明書は `sorane.delivery.receipt_bundle.v1` JSON バンドルから決定的に生成されています。第三者監査時は JSON バンドルの SHA-256 一致を確認のうえ、以下のコマンドでオフライン再検証できます。\n\n```sh\n");
    out.push_str("send-client receipt-verify receipt-bundle.json \\\n");
    out.push_str(&format!("  --profile {} \\\n", report.profile));
    if let Some(doc) = bundle.doc_sha256.as_deref() {
        out.push_str(&format!("  --doc-sha256 {doc} \\\n"));
    }
    out.push_str("  --require-all-layers\n```\n\n");
    out.push_str("PDF/A-2b 形式での長期保存用出力（`soraneMark` / `sorane-typeset` 連携）:\n\n```sh\nsorane-typeset --auto-fonts --page-size A4 --pdf-standard pdf-a2b -o receipt-certificate.pdf receipt-certificate.md\n```\n");
    out
}

pub fn export_markdown_to_pdf_with_typeset(
    md_path: &Path,
    pdf_path: &Path,
    pdf_standard: Option<&str>,
    typeset_bin: Option<&str>,
) -> Result<(), ClientError> {
    if let Some(std_name) = pdf_standard
        && !matches!(std_name, "pdf-a2b" | "pdf-ua1" | "pdf-a2b-ua1")
    {
        return Err(ClientError::Malformed(format!(
            "unsupported pdf standard: {std_name}"
        )));
    }
    let bin = typeset_bin
        .map(str::to_string)
        .or_else(|| std::env::var("SORANE_TYPESET_BIN").ok())
        .unwrap_or_else(|| "sorane-typeset".into());
    let mut cmd = std::process::Command::new(&bin);
    cmd.args(["--auto-fonts", "--page-size", "A4"]);
    if let Some(std_name) = pdf_standard {
        cmd.args(["--pdf-standard", std_name]);
    }
    cmd.arg("-o").arg(pdf_path).arg(md_path);
    let output = cmd.output().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ClientError::Malformed(format!(
                "sorane-typeset binary not found ({bin}). Install soraneMark / sorane-typeset or set SORANE_TYPESET_BIN."
            ))
        } else {
            ClientError::Io(e)
        }
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(ClientError::Malformed(format!(
            "sorane-typeset failed ({}): {}",
            output.status,
            stderr.trim()
        )));
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct InboxItem {
    pub envelope_id: EnvelopeId,
    pub sender_did: DidJwk,
    pub doc_id: String,
    pub content_type: String,
    pub payload: DeliveryPayload,
    pub received_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DelegatedSessionInfo {
    pub token: String,
    pub did: DidJwk,
    pub recipient_bucket: KeyHash,
    pub delegated: bool,
    pub actor_did: DidJwk,
    pub actor_bucket: KeyHash,
    pub signing_key_id: String,
    pub delegation_digest: String,
    pub scopes: Vec<DelegationScope>,
    pub expires_in_ms: u64,
}

pub struct SendClient {
    http: reqwest::Client,
    ssrf_http: reqwest::Client,
    blob_http: reqwest::Client,
    relay_base: String,
}

fn now_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn random_hex(bytes_len: usize) -> String {
    let mut buf = vec![0u8; bytes_len];
    getrandom::fill(&mut buf).expect("OS randomness unavailable");
    hex::encode(buf)
}

impl SendClient {
    pub fn new(relay_base: impl Into<String>) -> Self {
        let base = relay_base.into().trim_end_matches('/').to_string();
        let ssrf_http = reqwest::Client::builder()
            .dns_resolver(Arc::new(SafeSsrfResolver))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("failed to build SSRF-guarded HTTP client");
        let blob_http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(15))
            .read_timeout(std::time::Duration::from_secs(120))
            .build()
            .expect("failed to build direct storage HTTP client");
        Self {
            http: reqwest::Client::new(),
            ssrf_http,
            blob_http,
            relay_base: base,
        }
    }

    async fn auth_headers<S: CoseSigner + ?Sized>(&self, kp: &S) -> Result<HeaderMap, ClientError> {
        let bucket = key_hash_from_did(kp.did())?;
        let url = format!("{}/challenge?recipient_bucket={bucket}", self.relay_base);
        let resp = self.http.get(&url).send().await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(ClientError::RelayStatus {
                status: status.as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let ch: serde_json::Value = resp.json().await?;
        let nonce = ch["nonce"]
            .as_str()
            .ok_or_else(|| ClientError::Malformed("missing challenge nonce".into()))?;
        let payload = format!("{nonce}:{bucket}");
        let sig = sign_cose_sign1(
            payload.as_bytes(),
            kp,
            &format!("{}#root", kp.did()),
            &[],
            vec![],
        )?;
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("x-delivery-did"),
            HeaderValue::from_str(kp.did().as_str())
                .map_err(|e| ClientError::Malformed(e.to_string()))?,
        );
        headers.insert(
            HeaderName::from_static("x-delivery-nonce"),
            HeaderValue::from_str(nonce).map_err(|e| ClientError::Malformed(e.to_string()))?,
        );
        headers.insert(
            HeaderName::from_static("x-delivery-sig"),
            HeaderValue::from_str(&Base64UrlUnpadded::encode_string(&sig))
                .map_err(|e| ClientError::Malformed(e.to_string()))?,
        );
        Ok(headers)
    }

    pub async fn publish_manifest(
        &self,
        id: &IdentityBundle,
        seq: u64,
    ) -> Result<EndpointManifest, ClientError> {
        let now = now_sec();
        let bucket = id.key_hash()?;
        let manifest = sign_manifest(
            EndpointManifest {
                schema: "sorane.delivery.manifest.v2".into(),
                subject_did: id.did().clone(),
                seq,
                updated_at: now,
                expires_at: now + 86_400 * 30,
                encryption_keys: vec![ManifestEncryptionKey {
                    id: id.encryption.id().into(),
                    alg: id.encryption.alg_name().into(),
                    status: None,
                    decrypt_only_until: None,
                    holder_label: None,
                    role: None,
                    public_key_jwk: id.encryption.public_jwk().clone(),
                }],
                signing_keys: vec![],
                successor: None,
                submission_policy: None,
                crypto_capabilities: None,
                relays: vec![RelayEndpoint {
                    priority: 1,
                    url: self.relay_base.clone(),
                    provider: "custom".into(),
                }],
                proof: None,
            },
            &id.signing,
        )?;
        let url = format!("{}/manifests/{bucket}", self.relay_base);
        let resp = self.http.put(&url).json(&manifest).send().await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(ClientError::RelayStatus {
                status: status.as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        Ok(manifest)
    }

    pub async fn get_manifest(&self, key_hash: &KeyHash) -> Result<EndpointManifest, ClientError> {
        let url = format!("{}/manifests/{key_hash}", self.relay_base);
        let resp = self.http.get(&url).send().await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(ClientError::RelayStatus {
                status: status.as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let manifest: EndpointManifest = resp.json().await?;
        verify_signed_manifest(&manifest, now_sec())?;
        let actual_hash = key_hash_from_did(&manifest.subject_did)?;
        if actual_hash != *key_hash {
            return Err(ClientError::Malformed(
                "manifest subject_did key_hash mismatch".into(),
            ));
        }
        Ok(manifest)
    }

    pub async fn send_text(
        &self,
        sender: &IdentityBundle,
        recipient: &KeyHash,
        text: &str,
    ) -> Result<SendResult, ClientError> {
        let payload = DeliveryPayload {
            kind: "text".into(),
            filename: None,
            body: DeliveryBody::Text {
                text: text.to_string(),
            },
            call_id: None,
            expires_at: None,
            act: None,
        };
        self.send_payload(sender, recipient, &payload, "text/plain; charset=utf-8")
            .await
    }

    pub async fn send_inline(
        &self,
        sender: &IdentityBundle,
        recipient: &KeyHash,
        bytes: &[u8],
        filename: Option<&str>,
        content_type: &str,
    ) -> Result<SendResult, ClientError> {
        let payload = DeliveryPayload {
            kind: "inline".into(),
            filename: filename.map(str::to_string),
            body: DeliveryBody::Inline {
                bytes_b64: Base64UrlUnpadded::encode_string(bytes),
            },
            call_id: None,
            expires_at: None,
            act: None,
        };
        self.send_payload(sender, recipient, &payload, content_type)
            .await
    }

    /// Validates DCQL, JAR signature (if signed), & statutory-basis policy before sending an E2EE `oid4vp.request` envelope.
    pub async fn send_oid4vp_request(
        &self,
        sender: &IdentityBundle,
        recipient: &KeyHash,
        request: &Oid4vpRequestPayload,
    ) -> Result<SendResult, ClientError> {
        let signed_jwt = request
            .signed_request_jwt
            .as_deref()
            .filter(|s| !s.trim().is_empty());
        if let Some(jwt) = signed_jwt {
            let verified = verify_oid4vp_request_jwt(
                jwt,
                None,
                Some(&request.client_id),
                None,
                Some(&request.nonce),
                Some(now_sec()),
            )?;
            let is_signed = request.protocol == "openid4vp-v1-signed";
            let outer = validate_dcql_policy(
                &request.dcql_query_json,
                is_signed,
                request.statutory_basis.as_ref(),
            )?;
            let inner = validate_dcql_policy(
                &verified.dcql_query_json,
                is_signed,
                verified
                    .statutory_basis
                    .as_ref()
                    .or(request.statutory_basis.as_ref()),
            )?;
            if inner != outer {
                return Err(ClientError::Malformed(
                    "signed_request_jwt inner dcql_query does not match outer dcql_query_json"
                        .into(),
                ));
            }
        } else {
            validate_dcql_policy(
                &request.dcql_query_json,
                false,
                request.statutory_basis.as_ref(),
            )?;
        }
        let payload = DeliveryPayload {
            kind: "oid4vp.request".into(),
            filename: None,
            body: DeliveryBody::Text {
                text: serde_json::to_string(request)?,
            },
            call_id: None,
            expires_at: None,
            act: None,
        };
        self.send_payload(
            sender,
            recipient,
            &payload,
            "application/json; charset=utf-8",
        )
        .await
    }

    /// Sends an E2EE `oid4vp.response` envelope carrying the wallet credential JSON.
    pub async fn send_oid4vp_response(
        &self,
        sender: &IdentityBundle,
        recipient: &KeyHash,
        response: &Oid4vpResponsePayload,
    ) -> Result<SendResult, ClientError> {
        let payload = DeliveryPayload {
            kind: "oid4vp.response".into(),
            filename: None,
            body: DeliveryBody::Text {
                text: serde_json::to_string(response)?,
            },
            call_id: None,
            expires_at: None,
            act: None,
        };
        self.send_payload(
            sender,
            recipient,
            &payload,
            "application/json; charset=utf-8",
        )
        .await
    }

    /// Extracts (and decrypts via JWE if encrypted) the mDOC `DeviceResponse` CBOR bytes
    /// from an `Oid4vpResponsePayload` `credential_json`.
    pub fn extract_oid4vp_device_response_cbor(
        credential_json: &str,
        session: &Oid4vpVerifierSession,
        query_id: &str,
    ) -> Result<Vec<u8>, ClientError> {
        let root: serde_json::Value = serde_json::from_str(credential_json)?;
        let data = root
            .get("data")
            .and_then(|v| v.as_object())
            .ok_or_else(|| {
                ClientError::Malformed("DigitalCredential JSON missing 'data' object".into())
            })?;
        if let Some(jwe) = data.get("response").and_then(|v| v.as_str()) {
            let decrypted = session.ephemeral_jwe_key.decrypt_jwe_compact(jwe)?;
            if let Ok(text) = std::str::from_utf8(&decrypted)
                && text.trim_start().starts_with('{')
            {
                let inner: serde_json::Value = serde_json::from_str(text)?;
                let b64 = inner
                    .get("vp_token")
                    .and_then(|v| v.get(query_id))
                    .and_then(|v| v.as_array().and_then(|a| a.first()).or(Some(v)))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        ClientError::Malformed(format!(
                            "decrypted JWE missing vp_token['{query_id}']"
                        ))
                    })?;
                return Base64UrlUnpadded::decode_vec(b64)
                    .map_err(|_| ClientError::Malformed("invalid vp_token base64url".into()));
            }
            return Ok(decrypted);
        }
        let b64 = data
            .get("vp_token")
            .and_then(|v| v.get(query_id))
            .and_then(|v| v.as_array().and_then(|a| a.first()).or(Some(v)))
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                ClientError::Malformed(format!("missing vp_token entry for query '{query_id}'"))
            })?;
        Base64UrlUnpadded::decode_vec(b64)
            .map_err(|_| ClientError::Malformed("invalid vp_token base64url".into()))
    }

    /// Full pure-Rust Verifier-side OID4VP verification:
    /// decrypts JWE (if present), validates `x5chain` against `trusted_iaca_roots_der`,
    /// and consumes the one-time `Oid4vpVerifierSession`.
    pub fn verify_oid4vp_session_response_with_iaca_roots(
        session: &mut Oid4vpVerifierSession,
        actual_sender_did: &str,
        response: &Oid4vpResponsePayload,
        trusted_iaca_roots_der: &[Vec<u8>],
        query_id: &str,
        now_epoch_sec: u64,
        now_rfc3339: Option<&str>,
    ) -> Result<Vec<VerifiedMdocDocument>, ClientError> {
        let is_jwe = serde_json::from_str::<serde_json::Value>(&response.credential_json)
            .ok()
            .and_then(|v| {
                v.get("data")
                    .and_then(|d| d.get("response"))
                    .and_then(|r| r.as_str())
                    .map(|s| !s.trim().is_empty())
            })
            .unwrap_or(false);
        let cbor = Self::extract_oid4vp_device_response_cbor(
            &response.credential_json,
            session,
            query_id,
        )?;
        let thumbprint = if is_jwe {
            Some(send_crypto::mdoc::jwk_thumbprint_sha256(
                &session.ephemeral_jwe_key.public_jwk,
            )?)
        } else {
            None
        };
        Ok(session.verify_and_consume_with_iaca_roots_and_thumbprint(
            actual_sender_did,
            &cbor,
            trusted_iaca_roots_der,
            thumbprint.as_deref(),
            now_epoch_sec,
            now_rfc3339,
        )?)
    }

    pub async fn send_payload(
        &self,
        sender: &IdentityBundle,
        recipient: &KeyHash,
        payload: &DeliveryPayload,
        content_type: &str,
    ) -> Result<SendResult, ClientError> {
        let manifest = self.get_manifest(recipient).await?;
        let now = now_sec();
        let doc_id = format!("doc_{}", random_hex(12));
        let (eid, cose_bytes) = seal_delivery_envelope(
            &sender.signing,
            &manifest,
            &doc_id,
            content_type,
            payload,
            None,
            now,
        )?;

        let mut relay_urls: Vec<(u32, String)> = manifest
            .relays
            .iter()
            .map(|r| (r.priority, r.url.trim_end_matches('/').to_string()))
            .collect();
        relay_urls.sort_by_key(|(prio, _)| *prio);
        if relay_urls.is_empty() {
            relay_urls.push((1, self.relay_base.clone()));
        }

        let mut last_err: Option<ClientError> = None;
        for (_, base) in relay_urls {
            let url = format!("{base}/submit");
            let client = if base == self.relay_base {
                &self.http
            } else {
                if let Err(e) = validate_notification_url(&url) {
                    last_err = Some(ClientError::UnsafeUrl(e.to_string()));
                    continue;
                }
                &self.ssrf_http
            };
            match client
                .post(&url)
                .header(CONTENT_TYPE, "application/cose")
                .header("x-delivery-recipient-bucket", recipient.to_string())
                .body(cose_bytes.clone())
                .send()
                .await
            {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        let json: serde_json::Value = resp.json().await?;
                        let submission_receipt = json
                            .get("submission_receipt")
                            .filter(|v| !v.is_null())
                            .cloned()
                            .map(serde_json::from_value)
                            .transpose()?;
                        return Ok(SendResult {
                            envelope_id: eid,
                            doc_sha256: None,
                            submission_receipt,
                        });
                    }
                    last_err = Some(ClientError::RelayStatus {
                        status: status.as_u16(),
                        body: resp.text().await.unwrap_or_default(),
                    });
                }
                Err(e) => {
                    last_err = Some(ClientError::Http(e));
                }
            }
        }
        Err(last_err.unwrap_or_else(|| ClientError::Malformed("no relay available".into())))
    }

    pub async fn fetch_inbox(
        &self,
        recipient: &IdentityBundle,
    ) -> Result<Vec<InboxItem>, ClientError> {
        let url = format!("{}/inbox", self.relay_base);
        let mut cursor: Option<String> = None;
        let mut seen = std::collections::HashSet::new();
        let now = now_sec();
        let mut out = Vec::new();
        loop {
            let headers = self.auth_headers(&recipient.signing).await?;
            let mut request = self.http.get(&url).headers(headers);
            if let Some(value) = &cursor {
                request = request.query(&[("cursor", value)]);
            }
            let resp = request.send().await?;
            let status = resp.status();
            if !status.is_success() {
                return Err(ClientError::RelayStatus {
                    status: status.as_u16(),
                    body: resp.text().await.unwrap_or_default(),
                });
            }
            let body: serde_json::Value = resp.json().await?;
            let items = body["items"]
                .as_array()
                .ok_or_else(|| ClientError::Malformed("missing inbox items array".into()))?;
            for it in items {
                let eid_str = it["envelope_id"]
                    .as_str()
                    .ok_or_else(|| ClientError::Malformed("missing envelope_id".into()))?;
                let envelope_id: EnvelopeId = eid_str.parse()?;
                let env_str = it["envelope"]
                    .as_str()
                    .ok_or_else(|| ClientError::Malformed("missing envelope".into()))?;
                let b64 = env_str.strip_prefix("sdd1:").ok_or_else(|| {
                    ClientError::Malformed("expected sdd1: envelope prefix".into())
                })?;
                let cose_bytes = Base64UrlUnpadded::decode_vec(b64)
                    .map_err(|_| ClientError::Malformed("invalid envelope base64url".into()))?;
                let opened = open_delivery_envelope(
                    &cose_bytes,
                    &[&recipient.encryption],
                    recipient.did(),
                    None,
                    now,
                )?;
                if opened.envelope_id != envelope_id {
                    return Err(ClientError::Malformed(
                        "inbox envelope_id does not match decrypted envelope hash".into(),
                    ));
                }
                out.push(InboxItem {
                    envelope_id,
                    sender_did: opened.sender_did,
                    doc_id: opened.doc_id,
                    content_type: opened.content_type,
                    payload: opened.payload,
                    received_at: it["received_at"].as_u64().unwrap_or(0),
                });
            }
            let Some(next) = body["next_cursor"].as_str() else {
                break;
            };
            if next.len() > 81 || seen.len() >= 128 || !seen.insert(next.to_owned()) {
                return Err(ClientError::Malformed(
                    "invalid or excessive inbox pagination".into(),
                ));
            }
            cursor = Some(next.to_owned());
        }
        Ok(out)
    }

    pub async fn ack_envelope(
        &self,
        recipient: &IdentityBundle,
        envelope_id: &EnvelopeId,
    ) -> Result<serde_json::Value, ClientError> {
        self.ack_envelope_with_options(recipient, envelope_id, None, None)
            .await
    }

    /// Issues a signed Layer 3 `RecipientReceiptCredential` (optionally binding verified plaintext
    /// `doc_sha256` and `sender_did`) and posts it to `POST /inbox/ack`.
    pub async fn ack_envelope_with_options(
        &self,
        recipient: &IdentityBundle,
        envelope_id: &EnvelopeId,
        doc_sha256: Option<&str>,
        sender_did: Option<&DidJwk>,
    ) -> Result<serde_json::Value, ClientError> {
        let headers = self.auth_headers(&recipient.signing).await?;
        let ack_ms = now_ms();
        let now_rfc3339 = send_crypto::delegation::format_rfc3339_utc_ms(ack_ms);
        let mut subject = serde_json::json!({
            "id": recipient.did(),
            "envelope_id": envelope_id.0.to_hex(),
            "recipient_did": recipient.did(),
            "verified_at": ack_ms,
            "status": "received",
            "receipt_level": ReceiptLevel::PrincipalConfirmed,
        });
        if let Some(obj) = subject.as_object_mut() {
            if let Some(hash) = doc_sha256.filter(|s| !s.trim().is_empty()) {
                obj.insert("doc_sha256".into(), serde_json::json!(hash));
            }
            if let Some(sender) = sender_did {
                obj.insert("sender_did".into(), serde_json::json!(sender));
            }
        }
        let vc = issue_receipt_credential(
            "RecipientReceiptCredential",
            subject,
            &recipient.signing,
            &now_rfc3339,
            None,
        )?;
        let mut recipient_receipts = HashMap::new();
        recipient_receipts.insert(*envelope_id, vc);
        let url = format!("{}/inbox/ack", self.relay_base);
        let resp = self
            .http
            .post(&url)
            .headers(headers)
            .json(&serde_json::json!({
                "envelope_ids": [envelope_id],
                "recipient_receipts": recipient_receipts,
            }))
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(ClientError::RelayStatus {
                status: status.as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        Ok(resp.json().await?)
    }

    pub async fn bind_alias(
        &self,
        id: &IdentityBundle,
        alias: &str,
        display_name: Option<&str>,
    ) -> Result<AliasBindingRecord, ClientError> {
        let headers = self.auth_headers(&id.signing).await?;
        let url = format!("{}/aliases/bind", self.relay_base);
        let resp = self
            .http
            .post(&url)
            .headers(headers)
            .json(&serde_json::json!({
                "alias": alias,
                "display_name": display_name,
            }))
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(ClientError::RelayStatus {
                status: status.as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        Ok(resp.json().await?)
    }

    pub async fn resolve_alias(
        &self,
        alias: &str,
        bearer_token: Option<&str>,
    ) -> Result<AliasBindingRecord, ClientError> {
        let url = format!("{}/aliases/resolve", self.relay_base);
        let mut req = self.http.get(&url).query(&[("alias", alias)]);
        if let Some(tok) = bearer_token {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(ClientError::RelayStatus {
                status: status.as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        Ok(resp.json().await?)
    }

    /// Sender-hosted Pull & Relay-hosted blob download with quarantine non-interference and SSRF guards.
    pub async fn download_blob_from_ref(
        &self,
        recipient: &IdentityBundle,
        blob_ref: &BlobRef,
        doc_id: &str,
        policy: Option<&PullPolicy>,
        sender_trust: TrustLevel,
    ) -> Result<Vec<u8>, ClientError> {
        let mut plain = Vec::new();
        self.download_blob_to_writer(
            recipient,
            blob_ref,
            doc_id,
            policy,
            sender_trust,
            &mut plain,
        )
        .await?;
        Ok(plain)
    }

    /// Writes authenticated chunks as they arrive. Publish the output only after success.
    fn is_loopback_http_url(raw: &str) -> bool {
        let Ok(u) = reqwest::Url::parse(raw) else {
            return false;
        };
        if u.scheme() != "http" && u.scheme() != "https" {
            return false;
        }
        matches!(
            u.host_str().map(|h| h.to_ascii_lowercase()).as_deref(),
            Some("localhost") | Some("127.0.0.1") | Some("[::1]") | Some("::1")
        )
    }

    pub(crate) fn validate_presigned_url(&self, raw_url: &str) -> Result<bool, ClientError> {
        if Self::is_loopback_http_url(&self.relay_base) && Self::is_loopback_http_url(raw_url) {
            return Ok(false);
        }
        validate_notification_url(raw_url).map_err(|e| ClientError::UnsafeUrl(e.to_string()))?;
        Ok(true)
    }

    pub async fn download_blob_to_writer(
        &self,
        recipient: &IdentityBundle,
        blob_ref: &BlobRef,
        doc_id: &str,
        policy: Option<&PullPolicy>,
        sender_trust: TrustLevel,
        mut destination: impl std::io::Write,
    ) -> Result<(), ClientError> {
        // Quarantine non-interference: block before any URL inspection or network call.
        if let Some(p) = policy
            && p.quarantine_unknown_senders
            && sender_trust < p.min_trust_level
        {
            return Err(ClientError::Quarantined);
        }

        let mut resp = match blob_ref
            .hosting_mode
            .unwrap_or(BlobHostingMode::RelayHosted)
        {
            BlobHostingMode::SenderHosted => {
                let raw = blob_ref.blob_url.as_deref().ok_or_else(|| {
                    ClientError::Malformed("sender_hosted ref missing blob_url".into())
                })?;
                validate_notification_url(raw)
                    .map_err(|e| ClientError::UnsafeUrl(e.to_string()))?;
                self.ssrf_http.get(raw).send().await?
            }
            BlobHostingMode::RelayHosted => {
                let headers = self.auth_headers(&recipient.signing).await?;
                let presign_url = format!(
                    "{}/blobs/{}/presign-download",
                    self.relay_base, blob_ref.blob_id
                );
                let presign_resp = self.http.get(&presign_url).headers(headers).send().await?;
                let status = presign_resp.status();
                if status.as_u16() == 404 || status.as_u16() == 501 {
                    let fallback_headers = self.auth_headers(&recipient.signing).await?;
                    let direct_url = format!("{}/blobs/{}", self.relay_base, blob_ref.blob_id);
                    self.http
                        .get(&direct_url)
                        .headers(fallback_headers)
                        .send()
                        .await?
                } else if !status.is_success() {
                    return Err(ClientError::RelayStatus {
                        status: status.as_u16(),
                        body: presign_resp.text().await.unwrap_or_default(),
                    });
                } else {
                    let json: serde_json::Value = presign_resp.json().await?;
                    let download_url = json["download_url"]
                        .as_str()
                        .ok_or_else(|| ClientError::Malformed("missing download_url".into()))?;
                    let use_ssrf = self.validate_presigned_url(download_url)?;
                    let dl_client = if use_ssrf {
                        &self.ssrf_http
                    } else {
                        &self.blob_http
                    };
                    dl_client.get(download_url).send().await?
                }
            }
        };
        let status = resp.status();
        if !status.is_success() {
            return Err(ClientError::RelayStatus {
                status: status.as_u16(),
                body: String::new(),
            });
        }

        if blob_ref.chunk_size.is_none() && blob_ref.chunk_count.is_none() {
            use send_crypto::chunked::{MAX_BLOB_CHUNK_SIZE, decrypt_single_blob};
            if blob_ref.size > MAX_BLOB_CHUNK_SIZE {
                return Err(ChunkCryptoError::InvalidLayout.into());
            }
            let expected = blob_ref.size as usize + 16;
            let mut buffer = Vec::new();
            while let Some(bytes) = resp.chunk().await? {
                if buffer.len() + bytes.len() > expected {
                    return Err(ChunkCryptoError::InvalidLayout.into());
                }
                buffer.extend_from_slice(&bytes);
            }
            destination.write_all(&decrypt_single_blob(&buffer, blob_ref)?)?;
            destination.flush()?;
            return Ok(());
        }
        let mut dec = ChunkDecryptor::from_ref(blob_ref, doc_id)?;
        let chunk_size = blob_ref.chunk_size.expect("validated chunk size");
        let mut remaining = blob_ref.size;
        let mut frame = Vec::with_capacity(chunk_size as usize + 16);
        let mut frames_left = blob_ref.chunk_count.expect("validated chunk count");
        while let Some(bytes) = resp.chunk().await? {
            let mut input = bytes.as_ref();
            while !input.is_empty() {
                if frames_left == 0 {
                    return Err(ChunkCryptoError::InvalidLayout.into());
                }
                let plain_size = remaining.min(chunk_size);
                let needed = plain_size as usize + 16 - frame.len();
                let take = needed.min(input.len());
                frame.extend_from_slice(&input[..take]);
                input = &input[take..];
                if take == needed {
                    destination.write_all(&dec.decrypt_chunk(&frame)?)?;
                    frame.clear();
                    remaining -= plain_size;
                    frames_left -= 1;
                }
            }
        }
        dec.finish()?;
        destination.flush()?;
        Ok(())
    }

    /// Resolves `https://<domain>/.well-known/sorane-send.json` with SSRF guard
    /// and verifies the self-signed `WellKnownSendDescriptor` (`key_hash` + COSE proof).
    pub async fn resolve_well_known(
        &self,
        domain: &str,
    ) -> Result<WellKnownSendDescriptor, ClientError> {
        let trimmed = domain.trim().trim_start_matches("web:");
        if trimmed.is_empty()
            || trimmed
                .chars()
                .any(|c| c.is_whitespace() || matches!(c, '/' | '\\' | '?' | '#' | '@' | ':'))
        {
            return Err(ClientError::UnsafeUrl(
                "invalid domain for .well-known resolution".into(),
            ));
        }
        let url = format!("https://{trimmed}/.well-known/sorane-send.json");
        let parsed =
            validate_notification_url(&url).map_err(|e| ClientError::UnsafeUrl(e.to_string()))?;
        if parsed.path() != "/.well-known/sorane-send.json" || parsed.query().is_some() {
            return Err(ClientError::UnsafeUrl(
                "unexpected .well-known URL path or query".into(),
            ));
        }
        self.fetch_and_verify_well_known_with_client(&self.ssrf_http, &url)
            .await
    }

    pub async fn fetch_and_verify_well_known_url(
        &self,
        url: &str,
    ) -> Result<WellKnownSendDescriptor, ClientError> {
        self.fetch_and_verify_well_known_with_client(&self.http, url)
            .await
    }

    async fn fetch_and_verify_well_known_with_client(
        &self,
        client: &reqwest::Client,
        url: &str,
    ) -> Result<WellKnownSendDescriptor, ClientError> {
        let resp = client.get(url).send().await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(ClientError::RelayStatus {
                status: status.as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let desc: WellKnownSendDescriptor = resp.json().await?;
        verify_well_known_descriptor(&desc)?;
        Ok(desc)
    }

    /// Verifies a bidirectional Matrix `dev.sorane.send.endpoint` binding without trusting the Homeserver.
    pub fn verify_matrix_endpoint(binding: &MatrixEndpointBinding) -> Result<(), ClientError> {
        Ok(verify_matrix_binding(binding)?)
    }

    /// Resolves `@localpart:server` via `https://<server>/.well-known/matrix/client` (SSRF-guarded)
    /// and fetches & verifies `dev.sorane.send.endpoint` from the Matrix Homeserver profile.
    pub async fn resolve_matrix_id(
        &self,
        matrix_id: &str,
    ) -> Result<MatrixEndpointBinding, ClientError> {
        let mxid = matrix_id
            .trim()
            .trim_start_matches("matrix:")
            .to_ascii_lowercase();
        let Some(without_at) = mxid.strip_prefix('@') else {
            return Err(ClientError::Malformed("expected @localpart:server".into()));
        };
        let Some((_local, server)) = without_at.split_once(':') else {
            return Err(ClientError::Malformed("expected @localpart:server".into()));
        };
        let wk_url = format!("https://{server}/.well-known/matrix/client");
        validate_notification_url(&wk_url).map_err(|e| ClientError::UnsafeUrl(e.to_string()))?;
        let resp = self.ssrf_http.get(&wk_url).send().await?;
        if !resp.status().is_success() {
            return Err(ClientError::RelayStatus {
                status: resp.status().as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let wk: serde_json::Value = resp.json().await?;
        let hs_base = wk["m.homeserver"]["base_url"]
            .as_str()
            .ok_or_else(|| ClientError::Malformed("missing m.homeserver.base_url".into()))?;
        validate_notification_url(hs_base).map_err(|e| ClientError::UnsafeUrl(e.to_string()))?;
        self.fetch_and_verify_matrix_profile_with_client(&self.ssrf_http, hs_base, &mxid)
            .await
    }

    pub async fn fetch_and_verify_matrix_profile(
        &self,
        homeserver_base: &str,
        matrix_id: &str,
    ) -> Result<MatrixEndpointBinding, ClientError> {
        self.fetch_and_verify_matrix_profile_with_client(&self.http, homeserver_base, matrix_id)
            .await
    }

    async fn fetch_and_verify_matrix_profile_with_client(
        &self,
        client: &reqwest::Client,
        homeserver_base: &str,
        matrix_id: &str,
    ) -> Result<MatrixEndpointBinding, ClientError> {
        let base = homeserver_base.trim_end_matches('/');
        let mxid = matrix_id
            .trim()
            .trim_start_matches("matrix:")
            .to_ascii_lowercase();
        let url = format!("{base}/_matrix/client/v3/profile/{mxid}/dev.sorane.send.endpoint");
        let resp = client.get(&url).send().await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(ClientError::RelayStatus {
                status: status.as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let binding: MatrixEndpointBinding = resp.json().await?;
        if binding.matrix_id.to_ascii_lowercase() != mxid {
            return Err(ClientError::Malformed(
                "matrix_id mismatch in binding".into(),
            ));
        }
        verify_matrix_binding(&binding)?;
        Ok(binding)
    }

    /// Resolves `acct:user@domain` via RFC 7033 WebFinger (`/.well-known/webfinger`),
    /// validates both the WebFinger URL and target `href` against SSRF, and verifies
    /// the returned `WellKnownSendDescriptor`.
    pub async fn resolve_webfinger(
        &self,
        acct: &str,
    ) -> Result<WellKnownSendDescriptor, ClientError> {
        let normalized = acct.trim().strip_prefix("acct:").unwrap_or(acct.trim());
        let (_user, domain) = normalized
            .split_once('@')
            .filter(|(u, d)| !u.is_empty() && !d.is_empty() && !d.contains('/'))
            .ok_or_else(|| ClientError::Malformed("invalid acct:user@domain".into()))?;
        let wf_url = format!("https://{domain}/.well-known/webfinger?resource=acct:{normalized}");
        validate_notification_url(&wf_url)
            .map_err(|e| ClientError::Malformed(format!("unsafe webfinger url: {e}")))?;
        self.fetch_webfinger_from_url(&wf_url, true).await
    }

    /// Fetches a WebFinger document from `webfinger_url` and resolves the `send-endpoint` link.
    pub async fn fetch_webfinger_from_url(
        &self,
        webfinger_url: &str,
        enforce_ssrf: bool,
    ) -> Result<WellKnownSendDescriptor, ClientError> {
        let client = if enforce_ssrf {
            &self.ssrf_http
        } else {
            &self.http
        };
        let resp = client.get(webfinger_url).send().await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(ClientError::RelayStatus {
                status: status.as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let wf: WebFingerResponse = resp.json().await?;
        let href = wf
            .links
            .into_iter()
            .find(|l| l.rel == "https://sorane.dev/ns/send-endpoint")
            .and_then(|l| l.href)
            .ok_or_else(|| {
                ClientError::Malformed("missing sorane send-endpoint link in webfinger".into())
            })?;
        if enforce_ssrf {
            validate_notification_url(&href).map_err(|e| {
                ClientError::Malformed(format!("unsafe webfinger endpoint href: {e}"))
            })?;
            self.fetch_and_verify_well_known_with_client(&self.ssrf_http, &href)
                .await
        } else {
            self.fetch_and_verify_well_known_url(&href).await
        }
    }

    /// Verifies a `SignedContactCard` (COSE_Sign1 proof + `key_hash == sha256(did)`)
    /// and pins it into the local `TofuVault`.
    pub fn import_contact_card(
        &self,
        vault: &mut TofuVault,
        alias: &str,
        card: &SignedContactCard,
    ) -> Result<TofuEntry, ClientError> {
        verify_contact_card(card)?;
        Ok(vault
            .pin_or_verify(alias, card.did.clone(), card.key_hash, card.relays.clone())?
            .clone())
    }

    /// Parses a `send://v1/<key_hash>?did=...&relay=...` URI, verifies `did` against `key_hash`,
    /// and pins it into the local `TofuVault`.
    pub fn resolve_send_uri(
        &self,
        vault: &mut TofuVault,
        uri_str: &str,
    ) -> Result<TofuEntry, ClientError> {
        let parsed = SendUri::parse(uri_str)?;
        let did = parsed.did.ok_or_else(|| {
            ClientError::Malformed("send:// URI must include did parameter for TOFU pinning".into())
        })?;
        if key_hash_from_did(&did)? != parsed.key_hash {
            return Err(ClientError::Crypto(CoseError::InvalidSignature));
        }
        let relays: Vec<RelayEndpoint> = if parsed.relays.is_empty() {
            vec![RelayEndpoint {
                priority: 1,
                url: "https://send.sorane.dev".to_string(),
                provider: "cloudflare".to_string(),
            }]
        } else {
            parsed
                .relays
                .into_iter()
                .enumerate()
                .map(|(idx, url)| RelayEndpoint {
                    priority: (idx + 1) as u32,
                    url,
                    provider: "custom".to_string(),
                })
                .collect()
        };
        let alias = format!("send:{}", parsed.key_hash);
        Ok(vault
            .pin_or_verify(&alias, did, parsed.key_hash, relays)?
            .clone())
    }

    /// Resolves `web:<domain>`, `acct:<user@domain>`, `matrix:@user:server`, `send://v1/...`,
    /// or relay aliases and enforces local TOFU pinning.
    pub async fn resolve_with_tofu(
        &self,
        vault: &mut TofuVault,
        alias: &str,
    ) -> Result<TofuEntry, ClientError> {
        if alias.starts_with("send://v1/") {
            return self.resolve_send_uri(vault, alias);
        }
        if alias.starts_with("acct:") {
            let desc = self.resolve_webfinger(alias).await?;
            return Ok(vault
                .pin_or_verify(alias, desc.did, desc.key_hash, desc.relays)?
                .clone());
        }
        if let Some(domain) = alias.strip_prefix("web:") {
            let desc = self.resolve_well_known(domain).await?;
            return Ok(vault
                .pin_or_verify(alias, desc.did, desc.key_hash, desc.relays)?
                .clone());
        }
        if let Some(mxid) = alias.strip_prefix("matrix:") {
            let binding = self.resolve_matrix_id(mxid).await?;
            return Ok(vault
                .pin_or_verify(alias, binding.did, binding.key_hash, binding.relays)?
                .clone());
        }
        let rec = self.resolve_alias(alias, None).await?;
        Ok(vault
            .pin_or_verify(alias, rec.did, rec.key_hash, vec![])?
            .clone())
    }

    /// Publishes a caller-constructed, already signed `EndpointManifest` (e.g. containing
    /// delegated AI agent `signing_keys` or `encryption_keys`).
    pub async fn publish_signed_manifest(
        &self,
        manifest: &EndpointManifest,
    ) -> Result<(), ClientError> {
        let bucket = key_hash_from_did(&manifest.subject_did)?;
        let url = format!("{}/manifests/{bucket}", self.relay_base);
        let resp = self.http.put(&url).json(manifest).send().await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(ClientError::RelayStatus {
                status: status.as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        Ok(())
    }

    /// Exchanges an `AgentDelegationCredential` + agent challenge signature for a short-lived
    /// scoped Bearer session on `POST /auth/session` (Profile E).
    pub async fn exchange_delegated_session<S: CoseSigner + ?Sized>(
        &self,
        agent: &S,
        principal_did: &DidJwk,
        delegation_vc: &AgentDelegationCredential,
        requested_scopes: Option<&[DelegationScope]>,
    ) -> Result<DelegatedSessionInfo, ClientError> {
        let bucket = key_hash_from_did(principal_did)?;
        let actor_bucket = key_hash_from_did(agent.did())?;
        let ch_url = format!("{}/challenge?recipient_bucket={bucket}", self.relay_base);
        let ch_resp = self.http.get(&ch_url).send().await?;
        if !ch_resp.status().is_success() {
            return Err(ClientError::RelayStatus {
                status: ch_resp.status().as_u16(),
                body: ch_resp.text().await.unwrap_or_default(),
            });
        }
        let ch_json: serde_json::Value = ch_resp.json().await?;
        let nonce = ch_json["nonce"]
            .as_str()
            .ok_or_else(|| ClientError::Malformed("missing challenge nonce".into()))?;
        let payload = format!("{nonce}:{bucket}:{actor_bucket}");
        let kid = format!(
            "{principal_did}{}",
            delegation_vc.credential_subject.signing_key_id
        );
        let sig = sign_cose_sign1(payload.as_bytes(), agent, &kid, &[], vec![])?;
        let mut req_body = serde_json::json!({
            "did": principal_did,
            "actor_did": agent.did(),
            "signing_key_id": delegation_vc.credential_subject.signing_key_id,
            "nonce": nonce,
            "sig": Base64UrlUnpadded::encode_string(&sig),
            "delegation_vc": delegation_vc,
        });
        if let Some(scopes) = requested_scopes {
            req_body["requested_scopes"] = serde_json::to_value(scopes)?;
        }
        let session_url = format!("{}/auth/session", self.relay_base);
        let resp = self.http.post(&session_url).json(&req_body).send().await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(ClientError::RelayStatus {
                status: status.as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        Ok(resp.json().await?)
    }

    /// Fetches and decrypts Principal's inbox using a scoped delegated Bearer token and
    /// an authorized decryption key (`role: "agent_delegate"` or shared decryption key).
    pub async fn fetch_inbox_with_token(
        &self,
        access_token: &str,
        decryption_key: &EncryptionPrivateKey,
        principal_did: &DidJwk,
    ) -> Result<Vec<InboxItem>, ClientError> {
        let url = format!("{}/inbox", self.relay_base);
        let mut cursor: Option<String> = None;
        let mut seen = std::collections::HashSet::new();
        let now = now_sec();
        let mut out = Vec::new();
        loop {
            let mut request = self.http.get(&url).bearer_auth(access_token);
            if let Some(value) = &cursor {
                request = request.query(&[("cursor", value)]);
            }
            let resp = request.send().await?;
            let status = resp.status();
            if !status.is_success() {
                return Err(ClientError::RelayStatus {
                    status: status.as_u16(),
                    body: resp.text().await.unwrap_or_default(),
                });
            }
            let body: serde_json::Value = resp.json().await?;
            let items = body["items"]
                .as_array()
                .ok_or_else(|| ClientError::Malformed("missing inbox items array".into()))?;
            for it in items {
                let eid_str = it["envelope_id"]
                    .as_str()
                    .ok_or_else(|| ClientError::Malformed("missing envelope_id".into()))?;
                let envelope_id: EnvelopeId = eid_str.parse()?;
                let env_str = it["envelope"]
                    .as_str()
                    .ok_or_else(|| ClientError::Malformed("missing envelope".into()))?;
                let b64 = env_str.strip_prefix("sdd1:").ok_or_else(|| {
                    ClientError::Malformed("expected sdd1: envelope prefix".into())
                })?;
                let cose_bytes = Base64UrlUnpadded::decode_vec(b64)
                    .map_err(|_| ClientError::Malformed("invalid envelope base64url".into()))?;
                let opened = open_delivery_envelope(
                    &cose_bytes,
                    &[decryption_key],
                    principal_did,
                    None,
                    now,
                )?;
                if opened.envelope_id != envelope_id {
                    return Err(ClientError::Malformed(
                        "inbox envelope_id does not match decrypted envelope hash".into(),
                    ));
                }
                out.push(InboxItem {
                    envelope_id,
                    sender_did: opened.sender_did,
                    doc_id: opened.doc_id,
                    content_type: opened.content_type,
                    payload: opened.payload,
                    received_at: it["received_at"].as_u64().unwrap_or(0),
                });
            }
            let Some(next) = body["next_cursor"].as_str() else {
                break;
            };
            if next.len() > 81 || seen.len() >= 128 || !seen.insert(next.to_owned()) {
                return Err(ClientError::Malformed(
                    "invalid or excessive inbox pagination".into(),
                ));
            }
            cursor = Some(next.to_owned());
        }
        Ok(out)
    }

    /// ACKs an envelope on behalf of Principal using a delegated Bearer token and an
    /// agent-signed `RecipientReceiptCredential` (`receipt_level: "agent_intake"`).
    pub async fn ack_envelope_as_agent<S: CoseSigner + ?Sized>(
        &self,
        access_token: &str,
        agent: &S,
        principal_did: &DidJwk,
        delegation_digest: &str,
        envelope_id: &EnvelopeId,
    ) -> Result<serde_json::Value, ClientError> {
        let vc = issue_receipt_credential(
            "RecipientReceiptCredential",
            serde_json::json!({
                "id": principal_did,
                "envelope_id": envelope_id.0.to_hex(),
                "recipient_did": principal_did,
                "acted_on_behalf_of": principal_did,
                "actor_did": agent.did(),
                "actor_type": "ai_agent",
                "delegation_digest": delegation_digest,
                "receipt_level": ReceiptLevel::AgentIntake,
            }),
            agent,
            &format_rfc3339_utc_ms(now_ms()),
            None,
        )?;
        let mut recipient_receipts = HashMap::new();
        recipient_receipts.insert(*envelope_id, vc);
        let url = format!("{}/inbox/ack", self.relay_base);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(access_token)
            .json(&serde_json::json!({
                "envelope_ids": [envelope_id],
                "recipient_receipts": recipient_receipts,
            }))
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(ClientError::RelayStatus {
                status: status.as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        Ok(resp.json().await?)
    }

    /// Fetches the relay's receipt-issuer DID (`GET /receipt-issuer`).
    pub async fn get_receipt_issuer(&self) -> Result<DidJwk, ClientError> {
        let url = format!("{}/receipt-issuer", self.relay_base);
        let resp = self.http.get(&url).send().await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(ClientError::RelayStatus {
                status: status.as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let body: serde_json::Value = resp.json().await?;
        let issuer = body["issuer"]
            .as_str()
            .ok_or_else(|| ClientError::Malformed("missing receipt issuer DID".into()))?;
        Ok(issuer.parse()?)
    }

    /// Retrieves stored eDelivery receipt VCs for an envelope (`GET /receipts/{envelope_id}`).
    pub async fn get_receipts<S: CoseSigner + ?Sized>(
        &self,
        signer: &S,
        envelope_id: &EnvelopeId,
    ) -> Result<serde_json::Value, ClientError> {
        self.get_receipts_for_recipient(signer, envelope_id, None)
            .await
    }

    /// Selects a recipient when the envelope was submitted to multiple buckets.
    pub async fn get_receipts_for_recipient<S: CoseSigner + ?Sized>(
        &self,
        signer: &S,
        envelope_id: &EnvelopeId,
        recipient_bucket: Option<KeyHash>,
    ) -> Result<serde_json::Value, ClientError> {
        let headers = self.auth_headers(signer).await?;
        let url = format!("{}/receipts/{}", self.relay_base, envelope_id.0.to_hex());
        let mut request = self.http.get(&url).headers(headers);
        if let Some(recipient) = recipient_bucket {
            request = request.query(&[("recipient_bucket", recipient.0.to_hex())]);
        }
        let resp = request.send().await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(ClientError::RelayStatus {
                status: status.as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        Ok(resp.json().await?)
    }

    /// Fetches stored 3-layer receipts and relay issuer DID into a portable `ReceiptEvidenceBundle`.
    pub async fn collect_receipt_bundle<S: CoseSigner + ?Sized>(
        &self,
        signer: &S,
        envelope_id: &EnvelopeId,
        recipient_bucket: Option<KeyHash>,
        profile: Option<&str>,
    ) -> Result<ReceiptEvidenceBundle, ClientError> {
        let relay_issuer_did = self.get_receipt_issuer().await?;
        let raw = self
            .get_receipts_for_recipient(signer, envelope_id, recipient_bucket)
            .await?;
        let submission_receipt: Option<DeliveryReceiptCredential> = raw
            .get("submission_receipt")
            .filter(|v| !v.is_null())
            .cloned()
            .map(serde_json::from_value)
            .transpose()?;
        let delivery_receipt: Option<DeliveryReceiptCredential> = raw
            .get("delivery_receipt")
            .filter(|v| !v.is_null())
            .cloned()
            .map(serde_json::from_value)
            .transpose()?;
        let recipient_receipt: Option<DeliveryReceiptCredential> = raw
            .get("recipient_receipt")
            .filter(|v| !v.is_null())
            .cloned()
            .map(serde_json::from_value)
            .transpose()?;
        let sender_did = recipient_receipt
            .as_ref()
            .and_then(|vc| vc.credential_subject.get("sender_did"))
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<DidJwk>().ok());
        let recipient_did = recipient_receipt
            .as_ref()
            .and_then(|vc| {
                vc.credential_subject
                    .get("recipient_did")
                    .or_else(|| vc.credential_subject.get("id"))
            })
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<DidJwk>().ok());
        let doc_sha256 = recipient_receipt
            .as_ref()
            .and_then(|vc| vc.credential_subject.get("doc_sha256"))
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        Ok(ReceiptEvidenceBundle {
            schema: "sorane.delivery.receipt_bundle.v1".into(),
            envelope_id: *envelope_id,
            relay_base: self.relay_base.clone(),
            relay_issuer_did,
            sender_did,
            recipient_did,
            doc_sha256,
            profile: profile.map(str::to_owned),
            collected_at: now_ms(),
            submission_receipt,
            delivery_receipt,
            recipient_receipt,
        })
    }

    /// Submits a dual-signed `KeySuccessionCert` to `POST /manifests/{old_key_hash}/succeed`.
    pub async fn submit_key_succession<S: CoseSigner + ?Sized>(
        &self,
        old_root: &S,
        cert: &KeySuccessionCert,
    ) -> Result<serde_json::Value, ClientError> {
        let old_bucket = key_hash_from_did(old_root.did())?;
        let headers = self.auth_headers(old_root).await?;
        let url = format!("{}/manifests/{old_bucket}/succeed", self.relay_base);
        let resp = self
            .http
            .post(&url)
            .headers(headers)
            .json(cert)
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(ClientError::RelayStatus {
                status: status.as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        Ok(resp.json().await?)
    }

    /// Seals a payload using a delegated agent subkey (`Profile E`) and submits it via
    /// `POST /submit` with the scoped delegated Bearer token.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_delegated_payload(
        &self,
        access_token: &str,
        signer: &DelegatedSigner<'_>,
        recipient: &KeyHash,
        payload: &DeliveryPayload,
        content_type: &str,
    ) -> Result<SendResult, ClientError> {
        let manifest = self.get_manifest(recipient).await?;
        let now = now_sec();
        let doc_id = format!("doc_{}", random_hex(12));
        let (eid, cose_bytes) = seal_delivery_envelope_with_signer(
            signer,
            &manifest,
            &doc_id,
            content_type,
            payload,
            None,
            now,
        )?;
        let url = format!("{}/submit", self.relay_base);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(access_token)
            .header(CONTENT_TYPE, "application/cose")
            .header("x-delivery-recipient-bucket", recipient.to_string())
            .body(cose_bytes)
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(ClientError::RelayStatus {
                status: status.as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        let json: serde_json::Value = resp.json().await?;
        let submission_receipt = json
            .get("submission_receipt")
            .filter(|v| !v.is_null())
            .cloned()
            .map(serde_json::from_value)
            .transpose()?;
        Ok(SendResult {
            envelope_id: eid,
            doc_sha256: None,
            submission_receipt,
        })
    }

    /// Generates a self-signed `/.well-known/sorane-send.json` descriptor for organization publishing.
    pub fn build_signed_well_known_descriptor(
        &self,
        id: &IdentityBundle,
        relays: Vec<RelayEndpoint>,
    ) -> Result<WellKnownSendDescriptor, ClientError> {
        self.build_signed_well_known_descriptor_with_departments(id, relays, Vec::new())
    }

    /// Generates a self-signed `/.well-known/sorane-send.json` descriptor with optional department endpoints.
    pub fn build_signed_well_known_descriptor_with_departments(
        &self,
        id: &IdentityBundle,
        relays: Vec<RelayEndpoint>,
        departments: Vec<OrganizationDepartmentEndpoint>,
    ) -> Result<WellKnownSendDescriptor, ClientError> {
        let effective_relays = if relays.is_empty() {
            vec![RelayEndpoint {
                priority: 1,
                url: self.relay_base.clone(),
                provider: "custom".into(),
            }]
        } else {
            relays
        };
        let desc = WellKnownSendDescriptor {
            departments,
            schema: "sorane.delivery.wellknown.v1".into(),
            did: id.did().clone(),
            key_hash: id.key_hash()?,
            relays: effective_relays,
            proof: None,
        };
        Ok(sign_well_known_descriptor(desc, &id.signing)?)
    }

    /// Builds a static RFC 7033 WebFinger JRD pointing `https://sorane.dev/ns/send-endpoint`
    /// to `https://<domain>/.well-known/sorane-send.json` for static site hosts such as `soraneSites`.
    pub fn build_static_webfinger_document(
        domain: &str,
        acct: Option<&str>,
        did: Option<&DidJwk>,
    ) -> Result<WebFingerResponse, ClientError> {
        let clean = domain
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if clean.is_empty()
            || !clean.contains('.')
            || clean
                .chars()
                .any(|c| c.is_whitespace() || matches!(c, '/' | '\\' | '?' | '#' | '@' | ':'))
        {
            return Err(ClientError::UnsafeUrl(format!(
                "invalid domain for WebFinger: {domain}"
            )));
        }
        let subject = match acct.map(str::trim).filter(|s| !s.is_empty()) {
            Some(a) if a.starts_with("acct:") => a.to_string(),
            Some(a) => format!("acct:{a}"),
            None => format!("acct:send@{clean}"),
        };
        let aliases = did
            .map(|d| vec![d.as_str().to_string()])
            .unwrap_or_default();
        Ok(WebFingerResponse {
            subject,
            aliases,
            links: vec![WebFingerLink {
                rel: "https://sorane.dev/ns/send-endpoint".into(),
                media_type: Some("application/json".into()),
                href: Some(format!("https://{clean}/.well-known/sorane-send.json")),
            }],
        })
    }

    /// Exports public-readable `.well-known/sorane-send.json` (and optional `.well-known/webfinger`)
    /// into `<site_dir>/.well-known/` for static hosting (e.g. `soraneSites` static files directory).
    pub fn export_well_known_site_dir(
        site_dir: &Path,
        desc: &WellKnownSendDescriptor,
        webfinger: Option<&WebFingerResponse>,
    ) -> Result<Vec<String>, ClientError> {
        let wk_dir = site_dir.join(".well-known");
        std::fs::create_dir_all(&wk_dir)?;
        let mut written = Vec::new();
        let desc_path = wk_dir.join("sorane-send.json");
        let mut desc_json = serde_json::to_string_pretty(desc)?;
        desc_json.push('\n');
        std::fs::write(&desc_path, desc_json)?;
        written.push(desc_path.display().to_string());
        if let Some(wf) = webfinger {
            let wf_path = wk_dir.join("webfinger");
            let mut wf_json = serde_json::to_string_pretty(wf)?;
            wf_json.push('\n');
            std::fs::write(&wf_path, wf_json)?;
            written.push(wf_path.display().to_string());
        }
        Ok(written)
    }

    /// Selects the target recipient `(key_hash, primary_relay_url, did)` from a verified `WellKnownSendDescriptor`,
    /// optionally targeting a named department.
    pub fn select_well_known_target(
        desc: &WellKnownSendDescriptor,
        department: Option<&str>,
    ) -> Result<(KeyHash, Option<String>, Option<DidJwk>), ClientError> {
        if let Some(dept_name) = department.map(str::trim).filter(|s| !s.is_empty()) {
            let dept = desc
                .departments
                .iter()
                .find(|d| d.department == dept_name)
                .ok_or_else(|| {
                    ClientError::Malformed(format!("department not found: {dept_name}"))
                })?;
            let relay = dept
                .relays
                .first()
                .or_else(|| desc.relays.first())
                .map(|r| r.url.clone());
            let did = dept.did.clone().or_else(|| Some(desc.did.clone()));
            return Ok((dept.key_hash, relay, did));
        }
        let relay = desc.relays.first().map(|r| r.url.clone());
        Ok((desc.key_hash, relay, Some(desc.did.clone())))
    }

    /// Polls pending inbox items once, decrypts file attachments into `quarantine_dir`, runs optional hook command,
    /// moves approved files into `dest_dir` (if provided), and ACKs processed items with bound `doc_sha256`.
    pub async fn watch_inbox_once_with_quarantine(
        &self,
        recipient: &IdentityBundle,
        quarantine_dir: &Path,
        dest_dir: Option<&Path>,
        on_receive_cmd: Option<&str>,
    ) -> Result<Vec<String>, ClientError> {
        use sha2::{Digest, Sha256};
        std::fs::create_dir_all(quarantine_dir)?;
        if let Some(d) = dest_dir {
            std::fs::create_dir_all(d)?;
        }
        let items = self.fetch_inbox(recipient).await?;
        let mut processed_files = Vec::new();
        let mut ack_items: Vec<(EnvelopeId, Option<String>, DidJwk)> = Vec::new();
        for item in items {
            let mut verified_sha256: Option<String> = None;
            let attachment_opt: Option<(Vec<u8>, String, Option<String>)> = match &item.payload.body
            {
                DeliveryBody::Blob { blob_ref } => {
                    let bytes = self
                        .download_blob_from_ref(
                            recipient,
                            blob_ref,
                            &item.doc_id,
                            None,
                            TrustLevel::IdpVerified,
                        )
                        .await?;
                    let actual = hex::encode(Sha256::digest(&bytes));
                    if actual != blob_ref.plain_sha256.0.to_hex() {
                        return Err(ClientError::Malformed(
                            "decrypted blob sha256 mismatch".into(),
                        ));
                    }
                    Some((
                        bytes,
                        blob_ref.filename.clone(),
                        Some(blob_ref.mime_type.clone()),
                    ))
                }
                DeliveryBody::Inline { bytes_b64 } => {
                    let bytes = Base64UrlUnpadded::decode_vec(bytes_b64)
                        .map_err(|_| ClientError::Malformed("invalid inline base64url".into()))?;
                    let filename = item
                        .payload
                        .filename
                        .clone()
                        .unwrap_or_else(|| "attachment.bin".into());
                    Some((bytes, filename, Some(item.content_type.clone())))
                }
                _ => None,
            };
            if let Some((bytes, filename, mime_type)) = attachment_opt {
                let actual = hex::encode(Sha256::digest(&bytes));
                let assessment = file_safety::assess_attachment_safety(
                    &filename,
                    mime_type.as_deref(),
                    Some(&bytes),
                );
                let q_path = quarantine_dir.join(format!(
                    "{}_{}",
                    &item.envelope_id.0.to_hex()[..8],
                    assessment.sanitized_filename
                ));
                write_private_file(&q_path, &bytes)?;
                let _ = file_safety::apply_os_quarantine_mark(&q_path, &self.relay_base);
                if let Some(cmd) = on_receive_cmd {
                    let status = std::process::Command::new("sh")
                        .arg("-c")
                        .arg(cmd)
                        .env("SORANE_FILE_PATH", &q_path)
                        .env("SORANE_SENDER_DID", item.sender_did.as_str())
                        .status()?;
                    if !status.success() {
                        continue;
                    }
                }
                let final_path = if let Some(d) = dest_dir {
                    let target = d.join(&assessment.sanitized_filename);
                    std::fs::rename(&q_path, &target)?;
                    target
                } else {
                    q_path
                };
                processed_files.push(final_path.display().to_string());
                verified_sha256 = Some(actual);
            }
            ack_items.push((item.envelope_id, verified_sha256, item.sender_did));
        }
        for (eid, doc_sha256, sender_did) in &ack_items {
            self.ack_envelope_with_options(recipient, eid, doc_sha256.as_deref(), Some(sender_did))
                .await?;
        }
        Ok(processed_files)
    }

    /// Diagnoses network path, TLS/HTTP pass-through, PQC ML-DSA auth/session, manifest, and blob round-trip (`CA-DES-06`).
    pub async fn diagnose_relay_path(&self) -> DiagnosticReport {
        use sha2::{Digest, Sha256};
        let root_url = self
            .relay_base
            .strip_suffix("/api/delivery/v1")
            .unwrap_or(&self.relay_base);
        let mut checks = Vec::new();

        // 1. /healthz
        let healthz_url = format!("{root_url}/healthz");
        let h_start = std::time::Instant::now();
        match self.http.get(&healthz_url).send().await {
            Ok(resp) if resp.status().is_success() => checks.push(DiagnosticCheck {
                name: "healthz".into(),
                passed: resp
                    .json::<serde_json::Value>()
                    .await
                    .is_ok_and(|value| value["ok"] == true),
                latency_ms: h_start.elapsed().as_millis() as u64,
                detail: "Expected health response with ok=true".into(),
            }),
            Ok(resp) => checks.push(DiagnosticCheck {
                name: "healthz".into(),
                passed: false,
                latency_ms: h_start.elapsed().as_millis() as u64,
                detail: format!("unexpected status HTTP {}", resp.status().as_u16()),
            }),
            Err(err) => checks.push(DiagnosticCheck {
                name: "healthz".into(),
                passed: false,
                latency_ms: h_start.elapsed().as_millis() as u64,
                detail: err.to_string(),
            }),
        }

        // 2. /api/delivery/v1/receipt-issuer
        let issuer_url = format!("{}/receipt-issuer", self.relay_base);
        let i_start = std::time::Instant::now();
        match self.http.get(&issuer_url).send().await {
            Ok(resp) if resp.status().is_success() => {
                #[derive(Deserialize)]
                struct Issuer {
                    issuer: DidJwk,
                }
                let valid = resp
                    .json::<Issuer>()
                    .await
                    .is_ok_and(|body| body.issuer.decode_public_jwk().is_ok());
                checks.push(DiagnosticCheck {
                    name: "receipt_issuer".into(),
                    passed: valid,
                    latency_ms: i_start.elapsed().as_millis() as u64,
                    detail: format!("valid issuer DID={valid}"),
                });
            }
            Ok(resp) => checks.push(DiagnosticCheck {
                name: "receipt_issuer".into(),
                passed: false,
                latency_ms: i_start.elapsed().as_millis() as u64,
                detail: format!("HTTP {}", resp.status().as_u16()),
            }),
            Err(err) => checks.push(DiagnosticCheck {
                name: "receipt_issuer".into(),
                passed: false,
                latency_ms: i_start.elapsed().as_millis() as u64,
                detail: err.to_string(),
            }),
        }

        // 3. ML-DSA-65 Challenge -> POST /auth/session -> Bearer inbox check + PUT/GET manifest + Blob PUT/GET/DELETE
        let ml_kp = SigningKeyPair::generate_ml_dsa_65();
        if let Ok(ml_signer) = ml_kp {
            let enc = EncryptionPrivateKey::generate_xwing("#enc-diag");
            let bucket = match key_hash_from_did(ml_signer.did()) {
                Ok(b) => b,
                Err(e) => {
                    checks.push(DiagnosticCheck {
                        name: "pqc_ml_dsa_session_auth".into(),
                        passed: false,
                        latency_ms: 0,
                        detail: e.to_string(),
                    });
                    return DiagnosticReport::from_checks(self.relay_base.clone(), checks);
                }
            };
            let s_start = std::time::Instant::now();
            let bearer_res = async {
                let ch_resp = self
                    .http
                    .get(format!(
                        "{}/challenge?recipient_bucket={bucket}",
                        self.relay_base
                    ))
                    .send()
                    .await?;
                if !ch_resp.status().is_success() {
                    return Err::<String, ClientError>(ClientError::RelayStatus {
                        status: ch_resp.status().as_u16(),
                        body: ch_resp.text().await.unwrap_or_default(),
                    });
                }
                let ch_json: serde_json::Value = ch_resp.json().await?;
                let nonce = ch_json["nonce"]
                    .as_str()
                    .ok_or_else(|| ClientError::Malformed("missing nonce".into()))?;
                let sig = sign_cose_sign1(
                    format!("{nonce}:{bucket}").as_bytes(),
                    &ml_signer,
                    &format!("{}#root", ml_signer.did()),
                    &[],
                    vec![],
                )?;
                let sess_resp = self
                    .http
                    .post(format!("{}/auth/session", self.relay_base))
                    .json(&serde_json::json!({
                        "did": ml_signer.did(),
                        "nonce": nonce,
                        "sig": Base64UrlUnpadded::encode_string(&sig),
                    }))
                    .send()
                    .await?;
                if !sess_resp.status().is_success() {
                    return Err(ClientError::RelayStatus {
                        status: sess_resp.status().as_u16(),
                        body: sess_resp.text().await.unwrap_or_default(),
                    });
                }
                let sess_json: serde_json::Value = sess_resp.json().await?;
                sess_json["token"]
                    .as_str()
                    .filter(|token| !token.trim().is_empty())
                    .map(String::from)
                    .ok_or_else(|| ClientError::Malformed("missing session token".into()))
            }
            .await;

            match bearer_res {
                Ok(token) => {
                    checks.push(DiagnosticCheck {
                        name: "pqc_ml_dsa_session_auth".into(),
                        passed: true,
                        latency_ms: s_start.elapsed().as_millis() as u64,
                        detail: "ML-DSA-65 /auth/session Bearer ok".into(),
                    });

                    // 4. PUT /manifests + GET /manifests using ML-DSA-65 + X-Wing
                    let m_start = std::time::Instant::now();
                    let now = now_sec();
                    let man_res = sign_manifest(
                        EndpointManifest {
                            schema: "sorane.delivery.manifest.v2".into(),
                            subject_did: ml_signer.did().clone(),
                            seq: 1,
                            updated_at: now,
                            expires_at: now + 300,
                            encryption_keys: vec![ManifestEncryptionKey {
                                id: enc.id().into(),
                                alg: enc.alg_name().into(),
                                status: None,
                                decrypt_only_until: None,
                                holder_label: None,
                                role: None,
                                public_key_jwk: enc.public_jwk().clone(),
                            }],
                            signing_keys: vec![],
                            successor: None,
                            submission_policy: None,
                            crypto_capabilities: None,
                            relays: vec![RelayEndpoint {
                                priority: 1,
                                url: self.relay_base.clone(),
                                provider: "custom".into(),
                            }],
                            proof: None,
                        },
                        &ml_signer,
                    );
                    match man_res {
                        Ok(signed) => {
                            let url = format!("{}/manifests/{bucket}", self.relay_base);
                            match self.http.put(&url).json(&signed).send().await {
                                Ok(r) if r.status().is_success() => {
                                    let ok_get = self
                                        .get_manifest(&bucket)
                                        .await
                                        .is_ok_and(|got| got == signed);
                                    checks.push(DiagnosticCheck {
                                        name: "pqc_manifest_roundtrip".into(),
                                        passed: ok_get,
                                        latency_ms: m_start.elapsed().as_millis() as u64,
                                        detail: if ok_get {
                                            "ML-DSA-65 + X-Wing manifest PUT/GET ok".into()
                                        } else {
                                            "GET manifest failed".into()
                                        },
                                    });
                                }
                                Ok(r) => checks.push(DiagnosticCheck {
                                    name: "pqc_manifest_roundtrip".into(),
                                    passed: false,
                                    latency_ms: m_start.elapsed().as_millis() as u64,
                                    detail: format!("PUT manifest HTTP {}", r.status().as_u16()),
                                }),
                                Err(e) => checks.push(DiagnosticCheck {
                                    name: "pqc_manifest_roundtrip".into(),
                                    passed: false,
                                    latency_ms: m_start.elapsed().as_millis() as u64,
                                    detail: e.to_string(),
                                }),
                            }
                        }
                        Err(e) => checks.push(DiagnosticCheck {
                            name: "pqc_manifest_roundtrip".into(),
                            passed: false,
                            latency_ms: m_start.elapsed().as_millis() as u64,
                            detail: e.to_string(),
                        }),
                    }

                    // 5. Blob PUT -> GET -> DELETE pass-through
                    let b_start = std::time::Instant::now();
                    let sample = format!("sorane-doctor-{bucket}").into_bytes();
                    let blob_id = hex::encode(Sha256::digest(&sample));
                    let blob_url = format!("{}/blobs/{blob_id}", self.relay_base);
                    let put_ok = self
                        .http
                        .put(&blob_url)
                        .bearer_auth(&token)
                        .header(CONTENT_TYPE, "application/octet-stream")
                        .body(sample.clone())
                        .send()
                        .await
                        .map(|r| r.status().is_success())
                        .unwrap_or(false);
                    let read_probe = || self.http.get(&blob_url).bearer_auth(&token).send();
                    let get_ok = if put_ok {
                        match read_probe().await {
                            Ok(r) if r.status().is_success() => r
                                .bytes()
                                .await
                                .is_ok_and(|data| data.as_ref() == sample.as_slice()),
                            _ => false,
                        }
                    } else {
                        false
                    };
                    let del_ok = if put_ok {
                        self.http
                            .delete(&blob_url)
                            .bearer_auth(&token)
                            .send()
                            .await
                            .map(|r| r.status().is_success())
                            .unwrap_or(false)
                    } else {
                        false
                    };
                    let del_ok =
                        del_ok && read_probe().await.is_ok_and(|r| r.status().as_u16() == 404);
                    checks.push(DiagnosticCheck {
                        name: "blob_put_get_delete".into(),
                        passed: put_ok && get_ok && del_ok,
                        latency_ms: b_start.elapsed().as_millis() as u64,
                        detail: format!("put={put_ok} get={get_ok} delete={del_ok}"),
                    });
                }
                Err(e) => checks.push(DiagnosticCheck {
                    name: "pqc_ml_dsa_session_auth".into(),
                    passed: false,
                    latency_ms: s_start.elapsed().as_millis() as u64,
                    detail: e.to_string(),
                }),
            }
        } else {
            checks.push(DiagnosticCheck {
                name: "pqc_ml_dsa_session_auth".into(),
                passed: false,
                latency_ms: 0,
                detail: "ML-DSA-65 key generation failed".into(),
            });
        }

        DiagnosticReport::from_checks(self.relay_base.clone(), checks)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiagnosticCheck {
    pub name: String,
    pub passed: bool,
    pub latency_ms: u64,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiagnosticReport {
    pub relay_base: String,
    pub passed: bool,
    pub checks: Vec<DiagnosticCheck>,
}

impl DiagnosticReport {
    fn from_checks(relay_base: String, mut checks: Vec<DiagnosticCheck>) -> Self {
        const REQUIRED: [&str; 5] = [
            "healthz",
            "receipt_issuer",
            "pqc_ml_dsa_session_auth",
            "pqc_manifest_roundtrip",
            "blob_put_get_delete",
        ];
        for name in REQUIRED {
            if !checks.iter().any(|check| check.name == name) {
                checks.push(DiagnosticCheck {
                    name: name.into(),
                    passed: false,
                    latency_ms: 0,
                    detail: "not run: prerequisite failed".into(),
                });
            }
        }
        let passed = checks.len() == REQUIRED.len() && checks.iter().all(|c| c.passed);
        Self {
            relay_base,
            passed,
            checks,
        }
    }
}

/// Chunked AES-256-GCM encryption helper producing the deterministic `BlobRef`
/// (`blob_id`, `plain_sha256`, `chunk_count`) and encrypted chunks in a single pass.
pub fn encrypt_blob_2pass(
    chunks: &[&[u8]],
    doc_id: &str,
    filename: &str,
    mime_type: &str,
    chunk_size: u64,
) -> Result<(BlobRef, Vec<Vec<u8>>), ClientError> {
    let mut enc = ChunkEncryptor::new(doc_id, chunk_size);
    let mut out_chunks = Vec::with_capacity(chunks.len());
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx + 1 == chunks.len();
        out_chunks.push(enc.encrypt_chunk(chunk, is_last)?);
    }
    let blob_ref = enc.finish(filename.to_string(), mime_type.to_string());

    Ok((blob_ref, out_chunks))
}

#[cfg(test)]
mod tests {
    use super::*;
    use send_relay_bin::router::{AppState, build_router};
    use send_relay_bin::sqlite_store::SqliteRelayStore;
    use send_relay_core::store::MAX_BLOB_BYTES_PER_KEY;
    use send_relay_core::stream::StreamHub;
    use std::sync::Arc;

    #[tokio::test]
    async fn client_e2e_against_real_relay_on_tcp_loopback() {
        let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap().into());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let relay_base = format!("http://{addr}/api/delivery/v1");

        let state = AppState {
            store,
            stream_hub: StreamHub::new(),
            relay_key,
            s3_presign: None,
            max_blob_bytes_per_key: MAX_BLOB_BYTES_PER_KEY,
            relay_public_url: relay_base.clone(),
            blind_read_token: None,
            notification_hosts: Default::default(),
        };
        let app = build_router(state);
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = SendClient::new(&relay_base);
        let alice = IdentityBundle::generate().unwrap();
        let bob = IdentityBundle::generate().unwrap();

        client.publish_manifest(&alice, 1).await.unwrap();
        client.publish_manifest(&bob, 1).await.unwrap();

        let bob_bucket = bob.key_hash().unwrap();
        let sent = client
            .send_text(&alice, &bob_bucket, "hello strict rust e2e")
            .await
            .unwrap();
        assert!(sent.submission_receipt.is_some());

        let inbox = client.fetch_inbox(&bob).await.unwrap();
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].envelope_id, sent.envelope_id);
        assert_eq!(&inbox[0].sender_did, alice.did());
        assert!(matches!(
            inbox[0].payload.body,
            DeliveryBody::Text { ref text } if text == "hello strict rust e2e"
        ));

        let ack = client.ack_envelope(&bob, &sent.envelope_id).await.unwrap();
        assert_eq!(ack["removed"], 1);

        let inbox_after = client.fetch_inbox(&bob).await.unwrap();
        assert!(inbox_after.is_empty());

        // Profile A via SendClient
        let bound = client
            .bind_alias(&alice, "local:alice-cli", Some("Alice CLI"))
            .await
            .unwrap();
        assert_eq!(bound.alias_key, "local:alice-cli");
        let resolved = client.resolve_alias("local:alice-cli", None).await.unwrap();
        assert_eq!(&resolved.did, alice.did());
    }

    #[tokio::test]
    async fn multi_relay_failover_routes_to_healthy_secondary_relay() {
        let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap().into());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let secondary_base = format!("http://{addr}/api/delivery/v1");

        let state = AppState {
            store,
            stream_hub: StreamHub::new(),
            relay_key,
            s3_presign: None,
            max_blob_bytes_per_key: MAX_BLOB_BYTES_PER_KEY,
            relay_public_url: secondary_base.clone(),
            blind_read_token: None,
            notification_hosts: std::collections::HashSet::new(),
        };
        let app = build_router(state);
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        // Allocate an unused port for dead primary relay
        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);
        let dead_primary_base = format!("http://{dead_addr}/api/delivery/v1");

        let alice = IdentityBundle::generate().unwrap();
        let bob = IdentityBundle::generate().unwrap();
        let bob_bucket = bob.key_hash().unwrap();

        // Bob publishes manifest on secondary with dead primary at priority 1, healthy secondary at priority 2
        let now = now_sec();
        let manifest = sign_manifest(
            EndpointManifest {
                schema: "sorane.delivery.manifest.v2".into(),
                subject_did: bob.signing.did().clone(),
                seq: 1,
                updated_at: now,
                expires_at: now + 3600,
                encryption_keys: vec![ManifestEncryptionKey {
                    id: bob.encryption.id().into(),
                    alg: bob.encryption.alg_name().into(),
                    status: None,
                    decrypt_only_until: None,
                    holder_label: None,
                    role: None,
                    public_key_jwk: bob.encryption.public_jwk().clone(),
                }],
                signing_keys: vec![],
                successor: None,
                submission_policy: None,
                crypto_capabilities: None,
                relays: vec![
                    RelayEndpoint {
                        priority: 1,
                        url: dead_primary_base,
                        provider: "dead-primary".into(),
                    },
                    RelayEndpoint {
                        priority: 2,
                        url: secondary_base.clone(),
                        provider: "healthy-secondary".into(),
                    },
                ],
                proof: None,
            },
            &bob.signing,
        )
        .unwrap();

        let client = SendClient::new(&secondary_base);
        let resp = reqwest::Client::new()
            .put(format!("{secondary_base}/manifests/{bob_bucket}"))
            .json(&manifest)
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success());

        let sent = client
            .send_text(&alice, &bob_bucket, "failover ok")
            .await
            .unwrap();
        let inbox = client.fetch_inbox(&bob).await.unwrap();
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].envelope_id, sent.envelope_id);
        assert!(matches!(
            inbox[0].payload.body,
            DeliveryBody::Text { ref text } if text == "failover ok"
        ));
    }

    #[tokio::test]
    async fn pull_quarantine_ssrf_and_2pass_streaming() {
        let client = SendClient::new("https://relay.example.jp/api/delivery/v1");
        let recipient = IdentityBundle::generate().unwrap();

        let (mut blob_ref, chunks) = encrypt_blob_2pass(
            &[b"chunk-one-", b"chunk-two"],
            "doc-2pass",
            "report.bin",
            "application/octet-stream",
            10,
        )
        .unwrap();
        assert_eq!(chunks.len(), 2);
        assert_eq!(blob_ref.size, 19);

        // Verify decryption of 2-pass chunks
        let mut dec = ChunkDecryptor::from_ref(&blob_ref, "doc-2pass").unwrap();
        let mut restored = Vec::new();
        for c in &chunks {
            restored.extend_from_slice(&dec.decrypt_chunk(c).unwrap());
        }
        dec.finish().unwrap();
        assert_eq!(restored, b"chunk-one-chunk-two");

        // Quarantine non-interference: unverified sender blocked before URL check
        blob_ref.hosting_mode = Some(BlobHostingMode::SenderHosted);
        blob_ref.blob_url = Some("https://169.254.169.254/latest/meta-data/".into());
        let policy = PullPolicy {
            quarantine_unknown_senders: true,
            min_trust_level: TrustLevel::IdpVerified,
        };
        let err_q = client
            .download_blob_from_ref(
                &recipient,
                &blob_ref,
                "doc-2pass",
                Some(&policy),
                TrustLevel::SelfAsserted,
            )
            .await
            .unwrap_err();
        assert!(matches!(err_q, ClientError::Quarantined));

        // Verified sender still blocked by SSRF guard on private/metadata IP
        let err_ssrf = client
            .download_blob_from_ref(
                &recipient,
                &blob_ref,
                "doc-2pass",
                Some(&policy),
                TrustLevel::VcAttested,
            )
            .await
            .unwrap_err();
        assert!(matches!(err_ssrf, ClientError::UnsafeUrl(_)));
    }

    #[tokio::test]
    async fn discovery_well_known_and_matrix_binding_preserve_host_independent_bcp() {
        use axum::{Json, Router, routing::get};
        use send_crypto::cose::{sign_matrix_binding, sign_well_known_descriptor};

        // 1. Independent soraneSend Relay (host A)
        let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap().into());
        let relay_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_listener.local_addr().unwrap();
        let relay_base = format!("http://{relay_addr}/api/delivery/v1");
        let state = AppState {
            store,
            stream_hub: StreamHub::new(),
            relay_key,
            s3_presign: None,
            max_blob_bytes_per_key: MAX_BLOB_BYTES_PER_KEY,
            relay_public_url: relay_base.clone(),
            blind_read_token: None,
            notification_hosts: std::collections::HashSet::new(),
        };
        tokio::spawn(async move {
            axum::serve(relay_listener, build_router(state))
                .await
                .unwrap();
        });

        let alice = IdentityBundle::generate().unwrap();
        let bob = IdentityBundle::generate().unwrap();
        let bob_relay_client = SendClient::new(&relay_base);
        bob_relay_client.publish_manifest(&bob, 1).await.unwrap();

        // 2. Separate Web Domain serving /.well-known/sorane-send.json (host B)
        let wk_signed = sign_well_known_descriptor(
            WellKnownSendDescriptor {
                departments: vec![],
                schema: "sorane.delivery.wellknown.v1".into(),
                did: bob.signing.did().clone(),
                key_hash: bob.key_hash().unwrap(),
                relays: vec![RelayEndpoint {
                    priority: 1,
                    url: relay_base.clone(),
                    provider: "independent-relay".into(),
                }],
                proof: None,
            },
            &bob.signing,
        )
        .unwrap();

        let wk_clone = wk_signed.clone();
        let wk_app = Router::new().route(
            "/.well-known/sorane-send.json",
            get(move || {
                let payload = wk_clone.clone();
                async move { Json(payload) }
            }),
        );
        let wk_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let wk_addr = wk_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(wk_listener, wk_app).await.unwrap();
        });

        // 3. Alice discovers Bob via .well-known, verifies proof, then sends E2EE directly to independent relay
        let discovery_client = SendClient::new("https://unused-default.example");
        assert!(matches!(
            discovery_client.resolve_well_known("127.0.0.1").await,
            Err(ClientError::UnsafeUrl(_))
        ));

        let resolved = discovery_client
            .fetch_and_verify_well_known_url(&format!(
                "http://{wk_addr}/.well-known/sorane-send.json"
            ))
            .await
            .unwrap();
        assert_eq!(resolved.key_hash, bob.key_hash().unwrap());

        let alice_client = SendClient::new(&resolved.relays[0].url);
        let sent = alice_client
            .send_text(&alice, &resolved.key_hash, "bcp via well-known")
            .await
            .unwrap();
        let inbox = bob_relay_client.fetch_inbox(&bob).await.unwrap();
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].envelope_id, sent.envelope_id);

        // 4. Matrix bidirectional binding verification & tamper rejection
        let mx_binding = sign_matrix_binding(
            MatrixEndpointBinding {
                schema: "dev.sorane.send.endpoint.v1".into(),
                matrix_id: "@bob:matrix.example.org".into(),
                did: bob.signing.did().clone(),
                key_hash: bob.key_hash().unwrap(),
                relays: vec![RelayEndpoint {
                    priority: 1,
                    url: relay_base,
                    provider: "independent-relay".into(),
                }],
                proof: None,
            },
            &bob.signing,
        )
        .unwrap();
        SendClient::verify_matrix_endpoint(&mx_binding).unwrap();

        // Rogue Matrix Homeserver swapping key_hash is rejected
        let mut tampered = mx_binding.clone();
        tampered.key_hash = alice.key_hash().unwrap();
        assert!(SendClient::verify_matrix_endpoint(&tampered).is_err());
    }

    #[tokio::test]
    async fn tofu_vault_blocks_hijack_and_matrix_profile_fetch_works() {
        use axum::{Json, Router, routing::get};
        use send_crypto::cose::{sign_key_succession, sign_matrix_binding};

        let alice = IdentityBundle::generate().unwrap();
        let bob = IdentityBundle::generate().unwrap();
        let bob_new = IdentityBundle::generate().unwrap();
        let attacker = IdentityBundle::generate().unwrap();

        let mx_binding = sign_matrix_binding(
            MatrixEndpointBinding {
                schema: "dev.sorane.send.endpoint.v1".into(),
                matrix_id: "@bob:matrix.example.org".into(),
                did: bob.signing.did().clone(),
                key_hash: bob.key_hash().unwrap(),
                relays: vec![RelayEndpoint {
                    priority: 1,
                    url: "https://relay.example.jp/api/delivery/v1".into(),
                    provider: "independent".into(),
                }],
                proof: None,
            },
            &bob.signing,
        )
        .unwrap();

        let payload_clone = mx_binding.clone();
        let hs_app = Router::new().route(
            "/_matrix/client/v3/profile/@bob:matrix.example.org/dev.sorane.send.endpoint",
            get(move || {
                let p = payload_clone.clone();
                async move { Json(p) }
            }),
        );
        let hs_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hs_addr = hs_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(hs_listener, hs_app).await.unwrap();
        });

        let client = SendClient::new("https://unused.example");
        assert!(matches!(
            client.resolve_matrix_id("@bob:127.0.0.1").await,
            Err(ClientError::UnsafeUrl(_))
        ));

        let fetched = client
            .fetch_and_verify_matrix_profile(
                &format!("http://{hs_addr}"),
                "@bob:matrix.example.org",
            )
            .await
            .unwrap();
        assert_eq!(fetched.key_hash, bob.key_hash().unwrap());

        // TOFU pins Bob's KeyHash on first use
        let mut vault = TofuVault::new();
        vault
            .pin_or_verify(
                "matrix:@bob:matrix.example.org",
                fetched.did.clone(),
                fetched.key_hash,
                fetched.relays.clone(),
            )
            .unwrap();

        // Hijack attempt (attacker replaces key_hash on Matrix/domain) is blocked!
        let err = vault
            .pin_or_verify(
                "matrix:@bob:matrix.example.org",
                attacker.signing.did().clone(),
                attacker.key_hash().unwrap(),
                vec![],
            )
            .unwrap_err();
        assert!(matches!(err, ClientError::TofuKeyMismatch { .. }));

        // Authorized rotation via KeySuccessionCert succeeds and updates pinned DID
        let cert = sign_key_succession(&bob.signing, &bob_new.signing, 1_800_000_000).unwrap();
        let updated = vault
            .apply_key_succession("matrix:@bob:matrix.example.org", &cert)
            .unwrap();
        assert_eq!(&updated.did, bob_new.did());
        let _ = alice;
    }

    #[tokio::test]
    async fn webfinger_contact_card_and_send_uri_tofu_work() {
        use axum::{Router, routing::get};
        use send_crypto::cose::{sign_contact_card, sign_well_known_descriptor};
        use send_types::WebFingerLink;

        let bob = IdentityBundle::generate().unwrap();
        let bob_kh = bob.key_hash().unwrap();
        let relays = vec![RelayEndpoint {
            priority: 1,
            url: "https://send.sorane.dev".into(),
            provider: "cloudflare".into(),
        }];

        let desc = sign_well_known_descriptor(
            WellKnownSendDescriptor {
                departments: vec![],
                schema: String::new(),
                did: bob.signing.did().clone(),
                key_hash: bob_kh,
                relays: relays.clone(),
                proof: None,
            },
            &bob.signing,
        )
        .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let wf_resp = WebFingerResponse {
            subject: "acct:bob@example.org".into(),
            aliases: vec![],
            links: vec![WebFingerLink {
                rel: "https://sorane.dev/ns/send-endpoint".into(),
                media_type: Some("application/json".into()),
                href: Some(format!("http://{addr}/well-known/sorane-send.json")),
            }],
        };

        let app = Router::new()
            .route(
                "/.well-known/webfinger",
                get({
                    let wf = wf_resp.clone();
                    move || async move { axum::Json(wf) }
                }),
            )
            .route(
                "/well-known/sorane-send.json",
                get(move || async move { axum::Json(desc) }),
            );
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = SendClient::new("https://send.sorane.dev");
        let mut vault = TofuVault::new();

        // 1. WebFinger resolution (loopback test mode)
        let resolved_desc = client
            .fetch_webfinger_from_url(&format!("http://{addr}/.well-known/webfinger"), false)
            .await
            .unwrap();
        assert_eq!(resolved_desc.key_hash, bob_kh);

        // 2. SignedContactCard import + TOFU pin
        let card = sign_contact_card(
            SignedContactCard {
                schema: String::new(),
                did: bob.signing.did().clone(),
                key_hash: bob_kh,
                display_name: Some("Bob".into()),
                relays: relays.clone(),
                encryption_keys: vec![],
                issued_at: 1_800_000_000,
                proof: None,
            },
            &bob.signing,
        )
        .unwrap();
        let entry = client
            .import_contact_card(&mut vault, "acct:bob@example.org", &card)
            .unwrap();
        assert_eq!(entry.key_hash, bob_kh);

        // 3. send://v1/ URI resolution + TOFU pin
        let uri = SendUri {
            key_hash: bob_kh,
            did: Some(bob.signing.did().clone()),
            relays: vec!["https://send.sorane.dev".into()],
            display_name: Some("Bob".into()),
        }
        .format();
        let uri_entry = client.resolve_with_tofu(&mut vault, &uri).await.unwrap();
        assert_eq!(uri_entry.key_hash, bob_kh);
    }

    #[tokio::test]
    async fn profile_e_delegated_client_session_inbox_ack_and_revocation() {
        use send_crypto::delegation::issue_delegation_credential;
        use send_types::{
            ActorType, DelegationConstraints, EncryptionKeyRole, EncryptionKeyStatus,
            ManifestSigningKey,
        };

        let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap().into());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let relay_base = format!("http://{addr}/api/delivery/v1");

        let state = AppState {
            store,
            stream_hub: StreamHub::new(),
            relay_key,
            s3_presign: None,
            max_blob_bytes_per_key: MAX_BLOB_BYTES_PER_KEY,
            relay_public_url: relay_base.clone(),
            blind_read_token: None,
            notification_hosts: Default::default(),
        };
        tokio::spawn(async move {
            axum::serve(listener, build_router(state)).await.unwrap();
        });

        let client = SendClient::new(&relay_base);
        let principal = IdentityBundle::generate().unwrap();
        let mut agent = IdentityBundle::generate().unwrap();
        agent.encryption = EncryptionPrivateKey::generate_xwing("#enc-agent-1");
        let sender = IdentityBundle::generate().unwrap();

        let now = now_sec();
        let manifest = sign_manifest(
            EndpointManifest {
                schema: "sorane.delivery.manifest.v2".into(),
                subject_did: principal.signing.did().clone(),
                seq: 1,
                updated_at: now,
                expires_at: now + 3600,
                encryption_keys: vec![
                    ManifestEncryptionKey {
                        id: principal.encryption.id().into(),
                        alg: principal.encryption.alg_name().into(),
                        status: None,
                        decrypt_only_until: None,
                        holder_label: Some("principal-root".into()),
                        role: Some(EncryptionKeyRole::Primary),
                        public_key_jwk: principal.encryption.public_jwk().clone(),
                    },
                    ManifestEncryptionKey {
                        id: agent.encryption.id().into(),
                        alg: agent.encryption.alg_name().into(),
                        status: Some(EncryptionKeyStatus::Active),
                        decrypt_only_until: None,
                        holder_label: Some("triage-agent".into()),
                        role: Some(EncryptionKeyRole::AgentDelegate),
                        public_key_jwk: agent.encryption.public_jwk().clone(),
                    },
                ],
                signing_keys: vec![ManifestSigningKey {
                    id: "#agent-triage".into(),
                    alg: agent.signing_alg().into(),
                    public_key_jwk: agent.signing.public_jwk().clone(),
                    expires_at: Some(now + 3600),
                    actor_type: Some(ActorType::AiAgent),
                    actor_did: Some(agent.signing.did().clone()),
                    agent_label: Some("triage-agent".into()),
                    scopes: Some(vec![DelegationScope::InboxRead, DelegationScope::InboxAck]),
                }],
                successor: None,
                submission_policy: None,
                crypto_capabilities: None,
                relays: vec![RelayEndpoint {
                    priority: 1,
                    url: relay_base.clone(),
                    provider: "sorane-rust".into(),
                }],
                proof: None,
            },
            &principal.signing,
        )
        .unwrap();
        client.publish_signed_manifest(&manifest).await.unwrap();
        client.publish_manifest(&sender, 1).await.unwrap();

        let vc = issue_delegation_credential(
            &principal.signing,
            send_types::AgentDelegationSubject {
                id: agent.signing.did().clone(),
                principal_did: principal.signing.did().clone(),
                signing_key_id: "#agent-triage".into(),
                encryption_key_id: Some("#enc-agent-1".into()),
                actor_type: ActorType::AiAgent,
                agent_label: "triage-agent".into(),
                scopes: vec![DelegationScope::InboxRead, DelegationScope::InboxAck],
                constraints: Some(DelegationConstraints::default()),
                min_manifest_seq: Some(1),
                parent_delegation: None,
            },
            None,
            now_ms(),
            now_ms() + 3_600_000,
        )
        .unwrap();

        // Sender delivers to Principal (sealed to Principal + agent_delegate X-Wing keys)
        let sent = client
            .send_text(
                &sender,
                &principal.key_hash().unwrap(),
                "for delegated agent",
            )
            .await
            .unwrap();

        // Agent exchanges delegated session, fetches & decrypts using its own agent_delegate key, and ACKs
        let session = client
            .exchange_delegated_session(&agent.signing, principal.signing.did(), &vc, None)
            .await
            .unwrap();
        assert!(session.delegated);
        assert_eq!(session.scopes.len(), 2);

        let items = client
            .fetch_inbox_with_token(&session.token, &agent.encryption, principal.signing.did())
            .await
            .unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].envelope_id, sent.envelope_id);

        let ack = client
            .ack_envelope_as_agent(
                &session.token,
                &agent.signing,
                principal.signing.did(),
                &session.delegation_digest,
                &sent.envelope_id,
            )
            .await
            .unwrap();
        assert_eq!(ack["removed"], 1);

        // Principal revokes agent via seq=2 -> subsequent fetch fails with 401
        client.publish_manifest(&principal, 2).await.unwrap();
        let revoked_err = client
            .fetch_inbox_with_token(&session.token, &agent.encryption, principal.signing.did())
            .await
            .unwrap_err();
        assert!(matches!(
            revoked_err,
            ClientError::RelayStatus { status: 401, .. }
        ));
    }

    #[tokio::test]
    async fn encrypted_vault_tofu_key_hash_rotation_and_tampered_manifest_rejection() {
        use axum::{Router, routing::get};
        use send_crypto::cose::sign_key_succession;
        use send_crypto::mdoc::{DcqlClaimSpec, build_dcql_query};

        // 1. Encrypted IdentityBundle & TofuVault roundtrip with 0600 permissions
        let dir = std::env::temp_dir().join(format!("sorane_vault_test_{}", random_hex(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let id_path = dir.join("identity.vault.json");
        let tofu_path = dir.join("tofu.vault.json");

        let alice = IdentityBundle::generate().unwrap();
        let alice_next = IdentityBundle::generate().unwrap();
        alice
            .save_encrypted_to_file(&id_path, "strong-passphrase-123")
            .unwrap();
        let restored_id =
            IdentityBundle::load_encrypted_from_file(&id_path, "strong-passphrase-123").unwrap();
        assert_eq!(restored_id.signing.did(), alice.signing.did());
        assert!(IdentityBundle::load_encrypted_from_file(&id_path, "wrong").is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&id_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 2. TofuVault::apply_key_succession updates BOTH did and key_hash
        let mut vault = TofuVault::new();
        vault
            .pin_or_verify(
                "alice@example.org",
                alice.signing.did().clone(),
                alice.key_hash().unwrap(),
                vec![],
            )
            .unwrap();
        let cert = sign_key_succession(&alice.signing, &alice_next.signing, now_sec()).unwrap();
        let updated = vault
            .apply_key_succession("alice@example.org", &cert)
            .unwrap();
        assert_eq!(&updated.did, alice_next.did());
        assert_eq!(updated.key_hash, alice_next.key_hash().unwrap());

        vault
            .save_encrypted_to_file(&tofu_path, "vault-pass-456")
            .unwrap();
        let loaded_vault =
            TofuVault::load_encrypted_from_file(&tofu_path, "vault-pass-456").unwrap();
        assert_eq!(
            loaded_vault.get("alice@example.org").unwrap().key_hash,
            alice_next.key_hash().unwrap()
        );
        let _ = std::fs::remove_dir_all(&dir);

        // 3. get_manifest rejects tampered signatures
        let valid_manifest = sign_manifest(
            EndpointManifest {
                schema: "sorane.delivery.manifest.v2".into(),
                subject_did: alice.signing.did().clone(),
                seq: 1,
                updated_at: now_sec(),
                expires_at: now_sec() + 3600,
                encryption_keys: vec![ManifestEncryptionKey {
                    id: alice.encryption.id().into(),
                    alg: alice.encryption.alg_name().into(),
                    status: None,
                    decrypt_only_until: None,
                    holder_label: None,
                    role: None,
                    public_key_jwk: alice.encryption.public_jwk().clone(),
                }],
                signing_keys: vec![],
                successor: None,
                submission_policy: None,
                crypto_capabilities: None,
                relays: vec![RelayEndpoint {
                    priority: 1,
                    url: "https://relay.example.jp/api/delivery/v1".into(),
                    provider: "custom".into(),
                }],
                proof: None,
            },
            &alice.signing,
        )
        .unwrap();
        let mut tampered = valid_manifest.clone();
        tampered.relays[0].url = "https://attacker.example/api/delivery/v1".into();
        let tampered_json = serde_json::to_string(&tampered).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/api/delivery/v1/manifests/{key_hash}",
            get(move || {
                let body = tampered_json.clone();
                async move { ([(CONTENT_TYPE, "application/json")], body) }
            }),
        );
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = SendClient::new(format!("http://{addr}/api/delivery/v1"));
        assert!(matches!(
            client.get_manifest(&alice.key_hash().unwrap()).await,
            Err(ClientError::Crypto(_))
        ));

        // 4. send_oid4vp_request enforces My Number statutory guard before network I/O
        let basis = StatutoryBasis {
            law_name: "番号法".into(),
            provision: "第9条".into(),
            purpose: "税務手続".into(),
            authorized_verifier_id: "jp:gov:nta".into(),
        };
        let dcql = build_dcql_query(
            "id1",
            "org.iso.18013.5.1.jp.MyNumberCard",
            &[DcqlClaimSpec {
                namespace: "org.iso.18013.5.1.jp".into(),
                claim_name: "individual_number".into(),
            }],
            Some(&basis),
        )
        .unwrap();
        let unsigned_req = Oid4vpRequestPayload {
            protocol: "openid4vp-v1-unsigned".into(),
            nonce: "n1".into(),
            client_id: "https://verifier.example.jp".into(),
            dcql_query_json: dcql,
            signed_request_jwt: None,
            ephemeral_public_jwk_json: None,
            statutory_basis: Some(basis),
        };
        assert!(matches!(
            client
                .send_oid4vp_request(&alice, &alice_next.key_hash().unwrap(), &unsigned_req)
                .await,
            Err(ClientError::Crypto(_))
        ));
    }

    #[tokio::test]
    async fn client_oid4vp_request_response_extract_and_iaca_verification() {
        use send_crypto::mdoc::{
            DcqlClaimSpec, EphemeralP256JweKey, build_dcql_query, build_oid4vp_session_transcript,
            encrypt_jwe_compact_ecdh_es, jwk_thumbprint_sha256, sign_oid4vp_request_jwt,
        };
        use send_crypto::x509::issue_test_p256_x509_cert;
        use sha2::{Digest, Sha256};

        fn cbor_head(major: u8, n: u64) -> Vec<u8> {
            let m = major << 5;
            if n <= 23 {
                vec![m | (n as u8)]
            } else if n <= 0xff {
                vec![m | 24, n as u8]
            } else if n <= 0xffff {
                let b = (n as u16).to_be_bytes();
                vec![m | 25, b[0], b[1]]
            } else {
                let b = (n as u32).to_be_bytes();
                vec![m | 26, b[0], b[1], b[2], b[3]]
            }
        }
        let cbor_uint = |n: u64| cbor_head(0, n);
        let cbor_neg = |n: i64| cbor_head(1, (-1 - n) as u64);
        let cbor_bytes = |b: &[u8]| [cbor_head(2, b.len() as u64), b.to_vec()].concat();
        let cbor_text = |s: &str| [cbor_head(3, s.len() as u64), s.as_bytes().to_vec()].concat();
        let cbor_array = |items: &[Vec<u8>]| {
            let mut out = cbor_head(4, items.len() as u64);
            for it in items {
                out.extend_from_slice(it);
            }
            out
        };
        let cbor_map = |entries: &[(Vec<u8>, Vec<u8>)]| {
            let mut out = cbor_head(5, entries.len() as u64);
            for (k, v) in entries {
                out.extend_from_slice(k);
                out.extend_from_slice(v);
            }
            out
        };
        let cbor_tag = |tag: u64, inner: &[u8]| [cbor_head(6, tag), inner.to_vec()].concat();

        let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap().into());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_base = format!("http://{}/api/delivery/v1", listener.local_addr().unwrap());
        let state = AppState {
            store,
            stream_hub: StreamHub::new(),
            relay_key,
            s3_presign: None,
            max_blob_bytes_per_key: MAX_BLOB_BYTES_PER_KEY,
            relay_public_url: relay_base.clone(),
            blind_read_token: None,
            notification_hosts: Default::default(),
        };
        let srv = tokio::spawn(async move {
            axum::serve(listener, build_router(state)).await.unwrap();
        });

        let client = SendClient::new(&relay_base);
        let verifier = IdentityBundle::generate_es256().unwrap();
        let holder = IdentityBundle::generate().unwrap();
        client.publish_manifest(&verifier, 1).await.unwrap();
        client.publish_manifest(&holder, 1).await.unwrap();

        let claims = vec![DcqlClaimSpec {
            namespace: "org.iso.18013.5.1".into(),
            claim_name: "family_name".into(),
        }];
        let dcql = build_dcql_query("mdl", "org.iso.18013.5.1.mDL", &claims, None).unwrap();
        let eph = EphemeralP256JweKey::generate("eph-client").unwrap();
        let now = now_sec();
        let SigningKeyPair::Es256(ref verifier_es) = verifier.signing else {
            panic!();
        };
        let jwt = sign_oid4vp_request_jwt(
            verifier_es,
            verifier.signing.did().as_str(),
            "nonce-client-1",
            &dcql,
            &eph.public_jwk,
            None,
            now - 10,
            now + 600,
        )
        .unwrap();

        // 1. Valid signed OID4VP request succeeds
        let signed_req = Oid4vpRequestPayload {
            protocol: "openid4vp-v1-signed".into(),
            nonce: "nonce-client-1".into(),
            client_id: verifier.signing.did().as_str().into(),
            dcql_query_json: dcql.clone(),
            signed_request_jwt: Some(jwt.clone()),
            ephemeral_public_jwk_json: Some(serde_json::to_string(&eph.public_jwk).unwrap()),
            statutory_basis: None,
        };
        client
            .send_oid4vp_request(&verifier, &holder.key_hash().unwrap(), &signed_req)
            .await
            .unwrap();

        // 2. Outer vs inner DCQL mismatch rejected before network call
        let other_dcql = build_dcql_query(
            "mdl",
            "org.iso.18013.5.1.mDL",
            &[DcqlClaimSpec {
                namespace: "org.iso.18013.5.1".into(),
                claim_name: "given_name".into(),
            }],
            None,
        )
        .unwrap();
        let mismatch_req = Oid4vpRequestPayload {
            dcql_query_json: other_dcql,
            ..signed_req
        };
        assert!(matches!(
            client
                .send_oid4vp_request(&verifier, &holder.key_hash().unwrap(), &mismatch_req)
                .await,
            Err(ClientError::Malformed(_))
        ));

        // 3. Valid unsigned benign OID4VP request succeeds
        let unsigned_ok = Oid4vpRequestPayload {
            protocol: "openid4vp-v1-unsigned".into(),
            nonce: "nonce-client-2".into(),
            client_id: verifier.signing.did().as_str().into(),
            dcql_query_json: dcql,
            signed_request_jwt: None,
            ephemeral_public_jwk_json: None,
            statutory_basis: None,
        };
        client
            .send_oid4vp_request(&verifier, &holder.key_hash().unwrap(), &unsigned_ok)
            .await
            .unwrap();

        // 4. Build IACA-backed DeviceResponse, send via send_oid4vp_response, verify both JWE and plain
        let iaca = Es256SigningKeyPair::generate().unwrap();
        let ds = Es256SigningKeyPair::generate().unwrap();
        let device = Es256SigningKeyPair::generate().unwrap();
        let iaca_der = issue_test_p256_x509_cert(
            "Client-IACA",
            "Client-IACA",
            &iaca,
            &iaca,
            true,
            "250101000000Z",
            "350101000000Z",
        )
        .unwrap();
        let ds_der = issue_test_p256_x509_cert(
            "Client-DS",
            "Client-IACA",
            &ds,
            &iaca,
            false,
            "250101000000Z",
            "350101000000Z",
        )
        .unwrap();

        let mut session = Oid4vpVerifierSession::create(
            "client-sess-1",
            verifier.signing.did().as_str(),
            holder.signing.did().as_str(),
            "https://verifier.example",
            verifier.signing.did().as_str(),
            "aabb11",
            claims.clone(),
            None,
            now + 600,
        )
        .unwrap();

        let build_dr = |transcript: &[u8]| {
            let send_types::PublicJwk::Ec { x, y, .. } = &device.public_jwk else {
                panic!();
            };
            let cose_key = cbor_map(&[
                (cbor_uint(1), cbor_uint(2)),
                (cbor_neg(-1), cbor_uint(1)),
                (
                    cbor_neg(-2),
                    cbor_bytes(&Base64UrlUnpadded::decode_vec(x).unwrap()),
                ),
                (
                    cbor_neg(-3),
                    cbor_bytes(&Base64UrlUnpadded::decode_vec(y).unwrap()),
                ),
            ]);
            let item_inner = cbor_map(&[
                (cbor_text("digestID"), cbor_uint(0)),
                (cbor_text("random"), cbor_bytes(&[7, 8, 9])),
                (cbor_text("elementIdentifier"), cbor_text("family_name")),
                (cbor_text("elementValue"), cbor_text("Sorane")),
            ]);
            let item = cbor_tag(24, &cbor_bytes(&item_inner));
            let d0: [u8; 32] = Sha256::digest(&item).into();
            let mso = cbor_map(&[
                (cbor_text("version"), cbor_text("1.0")),
                (cbor_text("digestAlgorithm"), cbor_text("SHA-256")),
                (cbor_text("docType"), cbor_text("org.iso.18013.5.1.mDL")),
                (
                    cbor_text("valueDigests"),
                    cbor_map(&[(
                        cbor_text("org.iso.18013.5.1"),
                        cbor_map(&[(cbor_uint(0), cbor_bytes(&d0))]),
                    )]),
                ),
                (
                    cbor_text("deviceKeyInfo"),
                    cbor_map(&[(cbor_text("deviceKey"), cose_key)]),
                ),
                (
                    cbor_text("validityInfo"),
                    cbor_map(&[
                        (cbor_text("validFrom"), cbor_text("2025-01-01T00:00:00Z")),
                        (cbor_text("validUntil"), cbor_text("2035-01-01T00:00:00Z")),
                    ]),
                ),
            ]);
            let mso_wrapped = cbor_tag(24, &cbor_bytes(&mso));
            let prot = cbor_map(&[(cbor_uint(1), cbor_neg(-7))]);
            let issuer_sig = ds
                .sign(&cbor_array(&[
                    cbor_text("Signature1"),
                    cbor_bytes(&prot),
                    cbor_bytes(&[]),
                    cbor_bytes(&mso_wrapped),
                ]))
                .unwrap();
            let issuer_auth = cbor_tag(
                18,
                &cbor_array(&[
                    cbor_bytes(&prot),
                    cbor_map(&[(cbor_uint(33), cbor_bytes(&ds_der))]),
                    cbor_bytes(&mso_wrapped),
                    cbor_bytes(&issuer_sig),
                ]),
            );
            let dev_ns = cbor_tag(24, &cbor_bytes(&cbor_map(&[])));
            let dev_auth_payload = cbor_tag(
                24,
                &cbor_bytes(&cbor_array(&[
                    cbor_text("DeviceAuthentication"),
                    transcript.to_vec(),
                    cbor_text("org.iso.18013.5.1.mDL"),
                    dev_ns.clone(),
                ])),
            );
            let dev_sig = device
                .sign(&cbor_array(&[
                    cbor_text("Signature1"),
                    cbor_bytes(&prot),
                    cbor_bytes(&[]),
                    cbor_bytes(&dev_auth_payload),
                ]))
                .unwrap();
            let device_sig = cbor_tag(
                18,
                &cbor_array(&[
                    cbor_bytes(&prot),
                    cbor_map(&[]),
                    vec![0xf6],
                    cbor_bytes(&dev_sig),
                ]),
            );
            cbor_map(&[
                (cbor_text("version"), cbor_text("1.0")),
                (
                    cbor_text("documents"),
                    cbor_array(&[cbor_map(&[
                        (cbor_text("docType"), cbor_text("org.iso.18013.5.1.mDL")),
                        (
                            cbor_text("issuerSigned"),
                            cbor_map(&[
                                (
                                    cbor_text("nameSpaces"),
                                    cbor_map(&[(
                                        cbor_text("org.iso.18013.5.1"),
                                        cbor_array(&[item]),
                                    )]),
                                ),
                                (cbor_text("issuerAuth"), issuer_auth),
                            ]),
                        ),
                        (
                            cbor_text("deviceSigned"),
                            cbor_map(&[
                                (cbor_text("nameSpaces"), dev_ns),
                                (
                                    cbor_text("deviceAuth"),
                                    cbor_map(&[(cbor_text("deviceSignature"), device_sig)]),
                                ),
                            ]),
                        ),
                    ])]),
                ),
            ])
        };

        let tp = jwk_thumbprint_sha256(&session.ephemeral_jwe_key.public_jwk).unwrap();
        let t_enc = build_oid4vp_session_transcript(
            &session.client_id,
            &session.bound_nonce,
            Some(&tp),
            &session.expected_origin,
        )
        .unwrap();
        let dr_enc = build_dr(&t_enc);
        let jwe_json = encrypt_jwe_compact_ecdh_es(
            &session.ephemeral_jwe_key.public_jwk,
            serde_json::json!({
                "vp_token": { "mdl": [Base64UrlUnpadded::encode_string(&dr_enc)] }
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        let resp_payload = Oid4vpResponsePayload {
            protocol: "openid4vp-v1-signed".into(),
            credential_json: serde_json::json!({ "data": { "response": jwe_json } }).to_string(),
        };
        client
            .send_oid4vp_response(&holder, &verifier.key_hash().unwrap(), &resp_payload)
            .await
            .unwrap();

        let docs = SendClient::verify_oid4vp_session_response_with_iaca_roots(
            &mut session,
            holder.signing.did().as_str(),
            &resp_payload,
            std::slice::from_ref(&iaca_der),
            "mdl",
            1_780_272_000,
            Some("2026-06-01T00:00:00Z"),
        )
        .unwrap();
        assert_eq!(docs.len(), 1);

        // Also test raw CBOR JWE, unencrypted string vp_token, and malformed credential_json
        let mut session2 = Oid4vpVerifierSession::create(
            "client-sess-2",
            verifier.signing.did().as_str(),
            holder.signing.did().as_str(),
            "https://verifier.example",
            verifier.signing.did().as_str(),
            "ccdd22",
            claims,
            None,
            now + 600,
        )
        .unwrap();
        let t_plain = build_oid4vp_session_transcript(
            &session2.client_id,
            &session2.bound_nonce,
            None,
            &session2.expected_origin,
        )
        .unwrap();
        let dr_plain = build_dr(&t_plain);
        let plain_resp = Oid4vpResponsePayload {
            protocol: "openid4vp-v1-unsigned".into(),
            credential_json: serde_json::json!({
                "data": { "vp_token": { "mdl": Base64UrlUnpadded::encode_string(&dr_plain) } }
            })
            .to_string(),
        };
        let docs2 = SendClient::verify_oid4vp_session_response_with_iaca_roots(
            &mut session2,
            holder.signing.did().as_str(),
            &plain_resp,
            &[iaca_der],
            "mdl",
            1_780_272_000,
            Some("2026-06-01T00:00:00Z"),
        )
        .unwrap();
        assert_eq!(docs2.len(), 1);

        let jwe_raw =
            encrypt_jwe_compact_ecdh_es(&session2.ephemeral_jwe_key.public_jwk, b"raw-cbor")
                .unwrap();
        assert_eq!(
            SendClient::extract_oid4vp_device_response_cbor(
                &serde_json::json!({"data":{"response": jwe_raw}}).to_string(),
                &session2,
                "mdl"
            )
            .unwrap(),
            b"raw-cbor"
        );
        assert!(SendClient::extract_oid4vp_device_response_cbor("{}", &session2, "mdl").is_err());
        assert!(
            SendClient::extract_oid4vp_device_response_cbor(r#"{"data":{}}"#, &session2, "mdl")
                .is_err()
        );
        assert!(
            SendClient::extract_oid4vp_device_response_cbor(
                r#"{"data":{"vp_token":{"mdl":"!!!"}}}"#,
                &session2,
                "mdl"
            )
            .is_err()
        );

        srv.abort();
    }

    #[tokio::test]
    async fn client_receipts_key_succession_delegated_send_and_relay_tofu() {
        use send_crypto::cose::sign_key_succession;
        use send_crypto::delegation::{compute_delegation_digest, issue_delegation_credential};
        use send_types::{ActorClaim, ActorType, DelegationConstraints, ManifestSigningKey};

        let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap().into());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_base = format!("http://{}/api/delivery/v1", listener.local_addr().unwrap());
        let state = AppState {
            store,
            stream_hub: StreamHub::new(),
            relay_key,
            s3_presign: None,
            max_blob_bytes_per_key: MAX_BLOB_BYTES_PER_KEY,
            relay_public_url: relay_base.clone(),
            blind_read_token: None,
            notification_hosts: Default::default(),
        };
        let srv = tokio::spawn(async move {
            axum::serve(listener, build_router(state)).await.unwrap();
        });

        let client = SendClient::new(&relay_base);
        let principal = IdentityBundle::generate().unwrap();
        let principal_next = IdentityBundle::generate().unwrap();
        let agent = IdentityBundle::generate().unwrap();
        let recipient = IdentityBundle::generate().unwrap();

        let now = now_sec();
        let manifest = sign_manifest(
            EndpointManifest {
                schema: "sorane.delivery.manifest.v2".into(),
                subject_did: principal.signing.did().clone(),
                seq: 1,
                updated_at: now,
                expires_at: now + 3600,
                encryption_keys: vec![ManifestEncryptionKey {
                    id: principal.encryption.id().into(),
                    alg: principal.encryption.alg_name().into(),
                    status: None,
                    decrypt_only_until: None,
                    holder_label: None,
                    role: None,
                    public_key_jwk: principal.encryption.public_jwk().clone(),
                }],
                signing_keys: vec![ManifestSigningKey {
                    id: "#agent-send".into(),
                    alg: agent.signing_alg().into(),
                    public_key_jwk: agent.signing.public_jwk().clone(),
                    expires_at: Some(now + 3600),
                    actor_type: Some(ActorType::AiAgent),
                    actor_did: Some(agent.signing.did().clone()),
                    agent_label: Some("sender-bot".into()),
                    scopes: Some(vec![DelegationScope::EnvelopeSend]),
                }],
                successor: None,
                submission_policy: None,
                crypto_capabilities: None,
                relays: vec![RelayEndpoint {
                    priority: 1,
                    url: relay_base.clone(),
                    provider: "custom".into(),
                }],
                proof: None,
            },
            &principal.signing,
        )
        .unwrap();
        client.publish_signed_manifest(&manifest).await.unwrap();
        client.publish_manifest(&recipient, 1).await.unwrap();

        let vc = issue_delegation_credential(
            &principal.signing,
            send_types::AgentDelegationSubject {
                id: agent.signing.did().clone(),
                principal_did: principal.signing.did().clone(),
                signing_key_id: "#agent-send".into(),
                encryption_key_id: None,
                actor_type: ActorType::AiAgent,
                agent_label: "sender-bot".into(),
                scopes: vec![DelegationScope::EnvelopeSend],
                constraints: Some(DelegationConstraints::default()),
                min_manifest_seq: Some(1),
                parent_delegation: None,
            },
            None,
            now_ms() - 1000,
            now_ms() + 3_600_000,
        )
        .unwrap();
        let vc_digest = compute_delegation_digest(&vc).unwrap();
        let sess = client
            .exchange_delegated_session(
                &agent.signing,
                principal.signing.did(),
                &vc,
                Some(&[DelegationScope::EnvelopeSend]),
            )
            .await
            .unwrap();

        // send_delegated_payload + get_receipts
        let del_payload = DeliveryPayload {
            kind: "text".into(),
            filename: None,
            body: DeliveryBody::Text {
                text: "delegated hello".into(),
            },
            call_id: None,
            expires_at: None,
            act: Some(ActorClaim {
                actor_did: agent.signing.did().clone(),
                actor_type: ActorType::AiAgent,
                on_behalf_of: principal.signing.did().clone(),
                signing_key_id: "#agent-send".into(),
                delegation_digest: vc_digest,
                delegation_vc: Some(vc),
                human_approval: None,
                runtime: None,
            }),
        };
        let signer = DelegatedSigner {
            principal_did: principal.signing.did(),
            signing_key_id: "#agent-send",
            signing_key: &agent.signing,
        };
        let sent = client
            .send_delegated_payload(
                &sess.token,
                &signer,
                &recipient.key_hash().unwrap(),
                &del_payload,
                "text/plain",
            )
            .await
            .unwrap();
        assert!(sent.submission_receipt.is_some());

        client
            .ack_envelope(&recipient, &sent.envelope_id)
            .await
            .unwrap();
        let receipts = client
            .get_receipts(&recipient.signing, &sent.envelope_id)
            .await
            .unwrap();
        assert!(receipts.is_object());

        // Build KeySuccessionCert for TofuVault error-branch verification
        let cert = sign_key_succession(&principal.signing, &principal_next.signing, now).unwrap();

        // resolve_with_tofu via relay alias + TofuVault unencrypted save/load + error branches
        client
            .bind_alias(&recipient, "local:recip-tofu", Some("Recip"))
            .await
            .unwrap();
        let mut vault = TofuVault::new();
        let entry = client
            .resolve_with_tofu(&mut vault, "local:recip-tofu")
            .await
            .unwrap();
        assert_eq!(&entry.did, recipient.did());

        let dir = std::env::temp_dir().join(format!("sorane_tofu_plain_{}", random_hex(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let vpath = dir.join("tofu.json");
        vault.save_to_file(&vpath).unwrap();
        let loaded = TofuVault::load_from_file(&vpath).unwrap();
        assert_eq!(
            loaded.get("local:recip-tofu").unwrap().did,
            *recipient.did()
        );
        // apply_key_succession error paths: missing alias and mismatched old_did
        assert!(vault.apply_key_succession("unknown", &cert).is_err());
        assert!(matches!(
            vault.apply_key_succession("local:recip-tofu", &cert),
            Err(ClientError::TofuKeyMismatch { .. })
        ));
        let _ = std::fs::remove_dir_all(&dir);

        // send_inline roundtrip
        let inline = client
            .send_inline(
                &principal,
                &recipient.key_hash().unwrap(),
                b"inline-data",
                Some("f.bin"),
                "application/octet-stream",
            )
            .await
            .unwrap();
        let inbox = client.fetch_inbox(&recipient).await.unwrap();
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].envelope_id, inline.envelope_id);

        srv.abort();
    }

    #[tokio::test]
    async fn client_mock_http_fallback_blobs_pagination_and_error_paths() {
        use axum::extract::Query;
        use axum::http::StatusCode;
        use axum::response::IntoResponse;
        use axum::{Json, Router, routing::get, routing::post};
        use sha2::{Digest, Sha256};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let alice = IdentityBundle::generate().unwrap();
        let bob = IdentityBundle::generate().unwrap();
        let bob_kh = bob.key_hash().unwrap();

        // Prepare single-blob (NIST AES-256-GCM vector: key=0^32, iv=0^12, pt=empty) and chunked-blob ciphertexts
        let single_ct = hex::decode("530f8afbc74536b9a963b4f1c4cb738b").unwrap();
        let single_blob_id: [u8; 32] = Sha256::digest(&single_ct).into();
        let empty_plain_sha: [u8; 32] = Sha256::digest(b"").into();
        let single_ref = BlobRef {
            blob_id: send_types::BlobId(send_types::Digest32::from_bytes(single_blob_id)),
            cipher_sha256: None,
            plain_sha256: send_types::PlainSha256(send_types::Digest32::from_bytes(
                empty_plain_sha,
            )),
            blob_key: Base64UrlUnpadded::encode_string(&[0u8; 32]),
            blob_iv: Base64UrlUnpadded::encode_string(&[0u8; 12]),
            filename: "single.txt".into(),
            mime_type: "text/plain".into(),
            size: 0,
            chunk_size: None,
            chunk_count: None,
            hosting_mode: None,
            blob_url: None,
        };
        let (chunked_ref, chunk_list) = encrypt_blob_2pass(
            &[b"part-a-", b"part-b"],
            "doc-chunked",
            "two.bin",
            "application/octet-stream",
            7,
        )
        .unwrap();
        let chunked_ct: Vec<u8> = chunk_list.into_iter().flatten().collect();

        // Prepare two sealed envelopes for multi-page inbox pagination
        let bob_manifest = sign_manifest(
            EndpointManifest {
                schema: "sorane.delivery.manifest.v2".into(),
                subject_did: bob.signing.did().clone(),
                seq: 1,
                updated_at: now_sec(),
                expires_at: now_sec() + 3600,
                encryption_keys: vec![ManifestEncryptionKey {
                    id: bob.encryption.id().into(),
                    alg: bob.encryption.alg_name().into(),
                    status: None,
                    decrypt_only_until: None,
                    holder_label: None,
                    role: None,
                    public_key_jwk: bob.encryption.public_jwk().clone(),
                }],
                signing_keys: vec![],
                successor: None,
                submission_policy: None,
                crypto_capabilities: None,
                relays: vec![],
                proof: None,
            },
            &bob.signing,
        )
        .unwrap();
        let make_env = |msg: &str| {
            let payload = DeliveryPayload {
                kind: "text".into(),
                filename: None,
                body: DeliveryBody::Text { text: msg.into() },
                call_id: None,
                expires_at: None,
                act: None,
            };
            seal_delivery_envelope(
                &alice.signing,
                &bob_manifest,
                "doc-p",
                "text/plain",
                &payload,
                None,
                now_sec(),
            )
            .unwrap()
        };
        let (eid1, env1) = make_env("page-1");
        let (eid2, env2) = make_env("page-2");
        let single_id = single_ref.blob_id.to_string();
        let chunked_id = chunked_ref.blob_id.to_string();
        let loop_calls = Arc::new(AtomicUsize::new(0));

        let app = Router::new()
            .route(
                "/api/delivery/v1/challenge",
                get(|| async { Json(serde_json::json!({"nonce": "mock-n"})) }),
            )
            .route(
                "/api/delivery/v1/blobs/{id}/presign-download",
                get({
                    let single_id = single_id.clone();
                    let chunked_id = chunked_id.clone();
                    move |axum::extract::Path(id): axum::extract::Path<String>| {
                        let single_id = single_id.clone();
                        let chunked_id = chunked_id.clone();
                        async move {
                            if id == single_id {
                                StatusCode::NOT_FOUND.into_response()
                            } else if id == chunked_id {
                                StatusCode::NOT_IMPLEMENTED.into_response()
                            } else {
                                (StatusCode::INTERNAL_SERVER_ERROR, "boom").into_response()
                            }
                        }
                    }
                }),
            )
            .route(
                "/api/delivery/v1/blobs/{id}",
                get({
                    let single_id = single_id.clone();
                    let single_ct = single_ct.clone();
                    let chunked_ct = chunked_ct.clone();
                    move |axum::extract::Path(id): axum::extract::Path<String>| {
                        let single_id = single_id.clone();
                        let single_ct = single_ct.clone();
                        let chunked_ct = chunked_ct.clone();
                        async move {
                            if id == single_id {
                                single_ct.into_response()
                            } else {
                                chunked_ct.into_response()
                            }
                        }
                    }
                }),
            )
            .route(
                "/api/delivery/v1/inbox",
                get({
                    let env1_s = format!("sdd1:{}", Base64UrlUnpadded::encode_string(&env1));
                    let env2_s = format!("sdd1:{}", Base64UrlUnpadded::encode_string(&env2));
                    let eid1_s = eid1.to_string();
                    let eid2_s = eid2.to_string();
                    let loop_calls = loop_calls.clone();
                    move |Query(q): Query<HashMap<String, String>>| {
                        let env1_s = env1_s.clone();
                        let env2_s = env2_s.clone();
                        let eid1_s = eid1_s.clone();
                        let eid2_s = eid2_s.clone();
                        let loop_calls = loop_calls.clone();
                        async move {
                            if let Some(c) = q.get("cursor") {
                                if c == "page2" {
                                    return Json(serde_json::json!({
                                        "items": [{"envelope_id": eid2_s, "envelope": env2_s, "received_at": 2}],
                                        "next_cursor": null
                                    }));
                                }
                                // Repeated cursor triggers loop guard
                                return Json(serde_json::json!({
                                    "items": [],
                                    "next_cursor": "stuck"
                                }));
                            }
                            let n = loop_calls.fetch_add(1, Ordering::SeqCst);
                            if n == 0 || n == 1 {
                                Json(serde_json::json!({
                                    "items": [{"envelope_id": eid1_s, "envelope": env1_s, "received_at": 1}],
                                    "next_cursor": "page2"
                                }))
                            } else {
                                Json(serde_json::json!({
                                    "items": [],
                                    "next_cursor": "stuck"
                                }))
                            }
                        }
                    }
                }),
            )
            .route(
                "/api/delivery/v1/manifests/{kh}",
                get({
                    let m = bob_manifest.clone();
                    move || {
                        let m = m.clone();
                        async move { Json(m) }
                    }
                })
                .put(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "put-err") }),
            )
            .route(
                "/api/delivery/v1/submit",
                post(|| async { (StatusCode::BAD_GATEWAY, "submit-err") }),
            )
            .route(
                "/api/delivery/v1/aliases/resolve",
                get(|| async { (StatusCode::NOT_FOUND, "no-alias") }),
            )
            .route(
                "/api/delivery/v1/aliases/bind",
                post(|| async { (StatusCode::CONFLICT, "taken") }),
            )
            .route(
                "/api/delivery/v1/inbox/ack",
                post(|| async { (StatusCode::FORBIDDEN, "denied") }),
            )
            .route(
                "/api/delivery/v1/receipts/{eid}",
                get(|| async { (StatusCode::NOT_FOUND, "none") }),
            )
            .route(
                "/api/delivery/v1/manifests/{kh}/succeed",
                post({
                    let alice_kh = alice.key_hash().unwrap().to_string();
                    move |axum::extract::Path(kh): axum::extract::Path<String>| {
                        let alice_kh = alice_kh.clone();
                        async move {
                            if kh == alice_kh {
                                Json(serde_json::json!({"ok": true})).into_response()
                            } else {
                                (StatusCode::BAD_REQUEST, "bad-cert").into_response()
                            }
                        }
                    }
                }),
            )
            .route(
                "/bad-wk",
                get(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "wk-err") }),
            )
            .route(
                "/empty-wf",
                get(|| async {
                    Json(WebFingerResponse {
                        subject: "acct:x@y".into(),
                        aliases: vec![],
                        links: vec![],
                    })
                }),
            )
            .route(
                "/_matrix/client/v3/profile/@wrong:ex/dev.sorane.send.endpoint",
                get(|| async { (StatusCode::NOT_FOUND, "missing") }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}/api/delivery/v1");
        let srv = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = SendClient::new(&base);

        // 1. RelayHosted fallback 404 (single blob) & 501 (chunked blob) + 500 error
        let plain_single = client
            .download_blob_from_ref(&bob, &single_ref, "doc", None, TrustLevel::SelfAsserted)
            .await
            .unwrap();
        assert!(plain_single.is_empty());

        let plain_chunked = client
            .download_blob_from_ref(
                &bob,
                &chunked_ref,
                "doc-chunked",
                None,
                TrustLevel::SelfAsserted,
            )
            .await
            .unwrap();
        assert_eq!(plain_chunked, b"part-a-part-b");

        let mut bad_blob = single_ref.clone();
        bad_blob.blob_id = send_types::BlobId(send_types::Digest32::from_bytes([0xff; 32]));
        assert!(matches!(
            client
                .download_blob_from_ref(&bob, &bad_blob, "doc", None, TrustLevel::SelfAsserted)
                .await,
            Err(ClientError::RelayStatus { status: 500, .. })
        ));

        // SenderHosted missing blob_url
        let mut missing_url = single_ref;
        missing_url.hosting_mode = Some(BlobHostingMode::SenderHosted);
        missing_url.blob_url = None;
        assert!(matches!(
            client
                .download_blob_from_ref(&bob, &missing_url, "doc", None, TrustLevel::SelfAsserted)
                .await,
            Err(ClientError::Malformed(_))
        ));

        // 2. Multi-page inbox pagination (both auth & bearer token) + cursor loop guard
        let page_items = client.fetch_inbox(&bob).await.unwrap();
        assert_eq!(page_items.len(), 2);
        let tok_items = client
            .fetch_inbox_with_token("tok", &bob.encryption, bob.signing.did())
            .await
            .unwrap();
        assert_eq!(tok_items.len(), 2);
        // 3rd call hits repeated cursor -> Malformed
        assert!(matches!(
            client.fetch_inbox(&bob).await,
            Err(ClientError::Malformed(_))
        ));

        // 3. get_manifest subject_did key_hash mismatch (asked for alice's key_hash, got bob's)
        assert!(matches!(
            client.get_manifest(&alice.key_hash().unwrap()).await,
            Err(ClientError::Malformed(_))
        ));

        // 4. Empty relays fallback in send_payload + RelayStatus 502 error
        assert!(matches!(
            client.send_text(&alice, &bob_kh, "fail").await,
            Err(ClientError::RelayStatus { status: 502, .. })
        ));

        // 5. Error status coverage across client endpoints
        assert!(matches!(
            client.publish_manifest(&alice, 1).await,
            Err(ClientError::RelayStatus { status: 500, .. })
        ));
        assert!(matches!(
            client.publish_signed_manifest(&bob_manifest).await,
            Err(ClientError::RelayStatus { status: 500, .. })
        ));
        assert!(matches!(
            client.resolve_alias("missing", Some("tok")).await,
            Err(ClientError::RelayStatus { status: 404, .. })
        ));
        assert!(matches!(
            client.bind_alias(&alice, "taken", None).await,
            Err(ClientError::RelayStatus { status: 409, .. })
        ));
        assert!(matches!(
            client.ack_envelope(&bob, &eid1).await,
            Err(ClientError::RelayStatus { status: 403, .. })
        ));
        assert!(matches!(
            client.get_receipts(&bob.signing, &eid1).await,
            Err(ClientError::RelayStatus { status: 404, .. })
        ));
        let cert = send_crypto::cose::sign_key_succession(&alice.signing, &bob.signing, now_sec())
            .unwrap();
        let succ_ok = client
            .submit_key_succession(&alice.signing, &cert)
            .await
            .unwrap();
        assert_eq!(succ_ok["ok"], true);
        assert!(matches!(
            client.submit_key_succession(&bob.signing, &cert).await,
            Err(ClientError::RelayStatus { status: 400, .. })
        ));

        // 6. Discovery & SendUri validation error branches
        assert!(matches!(
            client
                .fetch_and_verify_well_known_url(&format!("http://{addr}/bad-wk"))
                .await,
            Err(ClientError::RelayStatus { status: 500, .. })
        ));
        assert!(matches!(
            client
                .fetch_webfinger_from_url(&format!("http://{addr}/empty-wf"), false)
                .await,
            Err(ClientError::Malformed(_))
        ));
        assert!(matches!(
            client.resolve_webfinger("not-an-acct").await,
            Err(ClientError::Malformed(_))
        ));
        assert!(matches!(
            client.resolve_webfinger("acct:bob@127.0.0.1").await,
            Err(ClientError::Malformed(_))
        ));
        assert!(matches!(
            client.resolve_matrix_id("no-at-sign").await,
            Err(ClientError::Malformed(_))
        ));
        assert!(matches!(
            client.resolve_matrix_id("@no-colon").await,
            Err(ClientError::Malformed(_))
        ));
        assert!(matches!(
            client
                .fetch_and_verify_matrix_profile(&format!("http://{addr}"), "@wrong:ex")
                .await,
            Err(ClientError::RelayStatus { status: 404, .. })
        ));

        let mut vault = TofuVault::new();
        // SendUri without did -> Malformed; wrong did for key_hash -> Crypto; empty relays -> default
        let uri_no_did = SendUri {
            key_hash: bob_kh,
            did: None,
            relays: vec![],
            display_name: None,
        }
        .format();
        assert!(matches!(
            client.resolve_send_uri(&mut vault, &uri_no_did),
            Err(ClientError::Malformed(_))
        ));
        let uri_wrong_did = SendUri {
            key_hash: bob_kh,
            did: Some(alice.signing.did().clone()),
            relays: vec![],
            display_name: None,
        }
        .format();
        assert!(matches!(
            client.resolve_send_uri(&mut vault, &uri_wrong_did),
            Err(ClientError::Crypto(_))
        ));
        let uri_default_relays = SendUri {
            key_hash: bob_kh,
            did: Some(bob.signing.did().clone()),
            relays: vec![],
            display_name: None,
        }
        .format();
        let default_entry = client
            .resolve_send_uri(&mut vault, &uri_default_relays)
            .unwrap();
        assert_eq!(default_entry.relays[0].url, "https://send.sorane.dev");

        srv.abort();
    }

    #[test]
    fn doctor_rejects_partial_success() {
        let report = DiagnosticReport::from_checks(
            "test".into(),
            vec![DiagnosticCheck {
                name: "healthz".into(),
                passed: true,
                latency_ms: 1,
                detail: String::new(),
            }],
        );
        assert!(!report.passed);
        assert_eq!(report.checks.iter().filter(|c| !c.passed).count(), 4);
    }

    #[tokio::test]
    async fn doctor_diagnoses_pqc_relay_path_end_to_end() {
        let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let relay_key = Arc::new(SigningKeyPair::generate_ml_dsa_65().unwrap());
        let app = build_router(AppState {
            store,
            stream_hub: StreamHub::new(),
            relay_key,
            s3_presign: None,
            max_blob_bytes_per_key: MAX_BLOB_BYTES_PER_KEY,
            relay_public_url: "http://127.0.0.1".into(),
            blind_read_token: None,
            notification_hosts: Default::default(),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let client = SendClient::new(format!("http://{addr}/api/delivery/v1"));
        let report = client.diagnose_relay_path().await;
        assert!(report.passed, "diagnostic report failed: {report:?}");
        assert_eq!(report.checks.len(), 5);
        assert!(report.checks.iter().all(|c| c.passed));
        srv.abort();
    }

    #[tokio::test]
    async fn client_blocks_well_known_injection_and_untrusted_relay_ssrf() {
        let client = SendClient::new("https://relay.example.com/api/delivery/v1");
        for bad in [
            "attacker.example/other?",
            "attacker.example#frag",
            "user@attacker.example",
            "attacker.example:8443",
            "",
        ] {
            assert!(
                matches!(
                    client.resolve_well_known(bad).await,
                    Err(ClientError::UnsafeUrl(_))
                ),
                "expected UnsafeUrl for {bad:?}"
            );
        }
    }

    #[test]
    fn legacy_es256_identity_compat_and_pqc_receipt_bundle_verification() {
        // 1. Legacy ES256 keyfile format still deserializes cleanly into SigningKeyPair::Es256
        let legacy_es = Es256SigningKeyPair::generate().unwrap();
        let legacy_enc = EncryptionPrivateKey::generate_xwing("#enc-1");
        let legacy_json = serde_json::json!({
            "signing": legacy_es,
            "encryption": legacy_enc,
        });
        let loaded: IdentityBundle = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(loaded.signing_alg(), "ES256");

        // 2. Default IdentityBundle::generate() is ML-DSA-65 + X-Wing
        let pqc_id = IdentityBundle::generate().unwrap();
        assert_eq!(pqc_id.signing_alg(), "ML-DSA-65");
        assert_eq!(pqc_id.encryption.alg_name(), "X-Wing");

        // 3. 3-layer PQC ReceiptEvidenceBundle verifies under gov-pqc-2027 and rejects tampering / ES256
        let relay = SigningKeyPair::generate_ml_dsa_65().unwrap();
        let recipient = IdentityBundle::generate_ml_dsa_65().unwrap();
        let eid = EnvelopeId(send_types::Digest32::from_bytes([0x42u8; 32]));
        let doc_sha = "a".repeat(64);
        let ts = "2026-12-22T00:00:00Z";

        let l1 = issue_receipt_credential(
            "SubmissionReceiptCredential",
            serde_json::json!({ "envelope_id": eid.0.to_hex(), "submitted_at": 1000 }),
            &relay,
            ts,
            None,
        )
        .unwrap();
        let l2 = issue_receipt_credential(
            "RelayDeliveryReceiptCredential",
            serde_json::json!({ "envelope_id": eid.0.to_hex(), "acked_at": 2000 }),
            &relay,
            ts,
            None,
        )
        .unwrap();
        let l3 = issue_receipt_credential(
            "RecipientReceiptCredential",
            serde_json::json!({
                "id": recipient.did(),
                "envelope_id": eid.0.to_hex(),
                "recipient_did": recipient.did(),
                "doc_sha256": doc_sha,
                "verified_at": 3000,
                "receipt_level": ReceiptLevel::PrincipalConfirmed,
            }),
            &recipient.signing,
            ts,
            None,
        )
        .unwrap();

        let bundle = ReceiptEvidenceBundle {
            schema: "sorane.delivery.receipt_bundle.v1".into(),
            envelope_id: eid,
            relay_base: "https://relay.example.jp/api/delivery/v1".into(),
            relay_issuer_did: relay.did().clone(),
            sender_did: None,
            recipient_did: Some(recipient.did().clone()),
            doc_sha256: Some(doc_sha.clone()),
            profile: Some("gov-pqc-2027".into()),
            collected_at: 4000,
            submission_receipt: Some(l1.clone()),
            delivery_receipt: Some(l2.clone()),
            recipient_receipt: Some(l3),
        };
        let ok = verify_receipt_evidence_bundle(
            &bundle,
            Some(relay.did()),
            Some(recipient.did()),
            Some(&doc_sha),
            Some("gov-pqc-2027"),
            None,
            false,
        )
        .unwrap();
        assert!(ok.valid && ok.all_three_layers_verified);

        // Wrong doc_sha256 must fail L3
        let bad_doc = verify_receipt_evidence_bundle(
            &bundle,
            Some(relay.did()),
            Some(recipient.did()),
            Some(&"b".repeat(64)),
            Some("gov-pqc-2027"),
            None,
            false,
        )
        .unwrap();
        assert!(!bad_doc.valid && !bad_doc.recipient.verified);

        // Classical ES256 L3 receipt must be rejected under gov-pqc-2027 (require_mint=true)
        let es_l3 = issue_receipt_credential(
            "RecipientReceiptCredential",
            serde_json::json!({
                "id": loaded.did(),
                "envelope_id": eid.0.to_hex(),
                "recipient_did": loaded.did(),
                "doc_sha256": doc_sha,
                "verified_at": 3000,
                "receipt_level": ReceiptLevel::PrincipalConfirmed,
            }),
            &loaded.signing,
            ts,
            None,
        )
        .unwrap();
        let es_bundle = ReceiptEvidenceBundle {
            recipient_did: Some(loaded.did().clone()),
            recipient_receipt: Some(es_l3),
            ..bundle
        };
        let es_gov = verify_receipt_evidence_bundle(
            &es_bundle,
            Some(relay.did()),
            Some(loaded.did()),
            Some(&doc_sha),
            Some("gov-pqc-2027"),
            None,
            false,
        )
        .unwrap();
        assert!(!es_gov.valid && !es_gov.recipient.verified);
        let es_compat = verify_receipt_evidence_bundle(
            &es_bundle,
            Some(relay.did()),
            Some(loaded.did()),
            Some(&doc_sha),
            Some("compat-default"),
            None,
            false,
        )
        .unwrap();
        assert!(es_compat.valid && es_compat.all_three_layers_verified);

        // Markdown certificate rendering across PASS / partial / FAIL + posture snapshot
        let bundle_sha = compute_receipt_bundle_sha256(&es_bundle).unwrap();
        assert_eq!(bundle_sha.len(), 64);
        let posture = serde_json::json!({
            "profile": "gov-pqc-2027",
            "pqc_enforced": true,
            "nested": { "ignored_in_scalar_table": true }
        });
        let md_pass = render_receipt_evidence_markdown(
            &es_bundle,
            &es_compat,
            &ReceiptCertificateOptions {
                title: Some("組織間テスト証明書"),
                organization: Some("Org A | テスト課"),
                bundle_sha256: Some(&bundle_sha),
                crypto_posture: Some(&posture),
                generated_at_iso: Some("2026-12-22T10:05:00Z"),
            },
        );
        assert!(md_pass.contains("schema: \"sorane.delivery.receipt_certificate.v1\""));
        assert!(md_pass.contains("3層すべて検証済み（PASS）"));
        assert!(md_pass.contains("Org A \\| テスト課"));
        assert!(md_pass.contains("## 3. 暗号ポスチャ監査スナップショット"));
        assert!(md_pass.contains("sorane-typeset --auto-fonts"));

        let md_fail = render_receipt_evidence_markdown(
            &es_bundle,
            &es_gov,
            &ReceiptCertificateOptions::default(),
        );
        assert!(md_fail.contains("> [!CAUTION]"));

        // Invalid pdf standard & missing binary error paths
        let bad_std = export_markdown_to_pdf_with_typeset(
            Path::new("/tmp/in.md"),
            Path::new("/tmp/out.pdf"),
            Some("pdf-x1a"),
            None,
        );
        assert!(bad_std.is_err());
        let missing_bin = export_markdown_to_pdf_with_typeset(
            Path::new("/tmp/in.md"),
            Path::new("/tmp/out.pdf"),
            Some("pdf-a2b"),
            Some("/nonexistent/sorane-typeset-bin"),
        );
        assert!(missing_bin.is_err());
    }

    #[test]
    fn well_known_departments_webfinger_and_site_dir_export() {
        let org = IdentityBundle::generate_with_alg("ml-dsa-65").unwrap();
        let dept = IdentityBundle::generate_with_alg("ml-dsa-65").unwrap();
        let dept_kh = dept.key_hash().unwrap();
        let client = SendClient::new("https://relay.org-b.example/api/delivery/v1");
        let desc = client
            .build_signed_well_known_descriptor_with_departments(
                &org,
                Vec::new(),
                vec![OrganizationDepartmentEndpoint {
                    department: "intake".into(),
                    display_name: Some("総務受付".into()),
                    key_hash: dept_kh,
                    did: Some(dept.did().clone()),
                    relays: vec![RelayEndpoint {
                        priority: 1,
                        url: "https://intake.org-b.example/api/delivery/v1".into(),
                        provider: "custom".into(),
                    }],
                }],
            )
            .unwrap();
        verify_well_known_descriptor(&desc).unwrap();

        let (root_kh, root_relay, _) = SendClient::select_well_known_target(&desc, None).unwrap();
        assert_eq!(root_kh, org.key_hash().unwrap());
        assert_eq!(
            root_relay.as_deref(),
            Some("https://relay.org-b.example/api/delivery/v1")
        );
        let (sel_kh, sel_relay, sel_did) =
            SendClient::select_well_known_target(&desc, Some("intake")).unwrap();
        assert_eq!(sel_kh, dept_kh);
        assert_eq!(
            sel_relay.as_deref(),
            Some("https://intake.org-b.example/api/delivery/v1")
        );
        assert_eq!(sel_did.as_ref(), Some(dept.did()));
        assert!(SendClient::select_well_known_target(&desc, Some("missing")).is_err());

        let wf = SendClient::build_static_webfinger_document(
            "org-b.example",
            Some("intake@org-b.example"),
            Some(org.did()),
        )
        .unwrap();
        assert_eq!(wf.subject, "acct:intake@org-b.example");
        assert_eq!(
            wf.links[0].href.as_deref(),
            Some("https://org-b.example/.well-known/sorane-send.json")
        );
        assert!(SendClient::build_static_webfinger_document("bad/domain", None, None).is_err());

        let tmp = std::env::temp_dir().join(format!("sorane-wk-export-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let written = SendClient::export_well_known_site_dir(&tmp, &desc, Some(&wf)).unwrap();
        assert_eq!(written.len(), 2);
        assert!(tmp.join(".well-known/sorane-send.json").exists());
        assert!(tmp.join(".well-known/webfinger").exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
