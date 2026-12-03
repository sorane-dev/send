// SPDX-License-Identifier: MIT OR Apache-2.0
//! Confidential Computing (TEE) attestation primitives and zeroized secret wrappers.

use async_trait::async_trait;
use base64ct::{Base64UrlUnpadded, Encoding};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Domain separator for binding a hardware TEE Quote's `report_data` to a relay's
/// `receipt-issuer` DID and a caller-supplied freshness nonce.
pub const ATTESTATION_DOMAIN: &[u8] = b"sorane.relay.attestation.v1";

/// Heap string wiped from memory when dropped (used for decrypted secrets and bearer tokens).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ZeroizedSecret(String);

impl ZeroizedSecret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TeePlatform {
    AmdSevSnp,
    IntelTdx,
    Mock,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TeeAttestationReport {
    pub schema: String,
    pub platform: TeePlatform,
    pub relay_issuer_did: String,
    pub nonce: String,
    /// Lowercase hex SHA-256 of `ATTESTATION_DOMAIN || relay_issuer_did || nonce`.
    pub report_data_hex: String,
    /// Base64url-encoded hardware attestation quote / OIDC attestation token.
    pub quote_b64u: String,
    /// Optional container image digest (`sha256:...`) verified by the TEE runtime.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_digest: Option<String>,
    pub issued_at_ms: u64,
}

/// Computes the deterministic 32-byte `report_data` digest bound into a hardware TEE Quote.
pub fn compute_attestation_report_data(relay_issuer_did: &str, nonce: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ATTESTATION_DOMAIN);
    hasher.update(b":");
    hasher.update(relay_issuer_did.as_bytes());
    hasher.update(b":");
    hasher.update(nonce.as_bytes());
    hasher.finalize().into()
}

#[async_trait]
pub trait TeeAttestationProvider: Send + Sync {
    async fn attest(
        &self,
        relay_issuer_did: &str,
        nonce: &str,
        now_ms: u64,
    ) -> Result<TeeAttestationReport, String>;
}

/// Deterministic mock attestation provider for local integration tests.
pub struct MockTeeAttestationProvider {
    pub platform: TeePlatform,
    pub image_digest: Option<String>,
}

impl MockTeeAttestationProvider {
    pub fn new(image_digest: Option<String>) -> Self {
        Self {
            platform: TeePlatform::Mock,
            image_digest,
        }
    }
}

#[async_trait]
impl TeeAttestationProvider for MockTeeAttestationProvider {
    async fn attest(
        &self,
        relay_issuer_did: &str,
        nonce: &str,
        now_ms: u64,
    ) -> Result<TeeAttestationReport, String> {
        let report_data = compute_attestation_report_data(relay_issuer_did, nonce);
        let report_data_hex = hex::encode(report_data);
        let quote_payload = serde_json::json!({
            "mock_quote": true,
            "report_data": report_data_hex,
            "image_digest": self.image_digest,
        });
        let quote_bytes = serde_json::to_vec(&quote_payload).map_err(|e| e.to_string())?;
        Ok(TeeAttestationReport {
            schema: "sorane.relay.attestation.v1".into(),
            platform: self.platform,
            relay_issuer_did: relay_issuer_did.to_owned(),
            nonce: nonce.to_owned(),
            report_data_hex,
            quote_b64u: Base64UrlUnpadded::encode_string(&quote_bytes),
            image_digest: self.image_digest.clone(),
            issued_at_ms: now_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mock_tee_attestation_binds_issuer_and_nonce() {
        let provider = MockTeeAttestationProvider::new(Some("sha256:abcdef".into()));
        let report = provider
            .attest("did:jwk:test-issuer", "nonce-1234", 1_700_000_000_000)
            .await
            .unwrap();
        let expected = hex::encode(compute_attestation_report_data(
            "did:jwk:test-issuer",
            "nonce-1234",
        ));
        assert_eq!(report.report_data_hex, expected);
        assert_eq!(report.platform, TeePlatform::Mock);
        assert_eq!(report.image_digest.as_deref(), Some("sha256:abcdef"));

        let secret = ZeroizedSecret::new("super-secret-s3-key");
        assert_eq!(secret.expose(), "super-secret-s3-key");
    }
}
