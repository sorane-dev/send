// SPDX-License-Identifier: MIT OR Apache-2.0
//! Strict, compact Rust client library for soraneSend eDelivery.

pub mod file_safety;
pub mod mikaki_intake;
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

mod client;
mod receipt;
mod vault;

pub use self::client::SendClient;
pub(crate) use self::client::{now_sec, random_hex};
pub use self::receipt::{
    RECEIPT_CERTIFICATE_SCHEMA_V1, ReceiptCertificateOptions, ReceiptEvidenceBundle,
    ReceiptLayerVerification, ReceiptVerificationReport, compute_receipt_bundle_sha256,
    export_markdown_to_pdf_with_typeset, render_receipt_evidence_markdown, resolve_agility_profile,
    verify_receipt_evidence_bundle,
};
pub use self::vault::{IdentityBundle, PullPolicy, TofuEntry, TofuVault};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SendResult {
    pub envelope_id: EnvelopeId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submission_receipt: Option<DeliveryReceiptCredential>,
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
mod tests;
