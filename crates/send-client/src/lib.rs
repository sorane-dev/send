// SPDX-License-Identifier: MIT OR Apache-2.0
//! Strict, compact Rust client library for Sorane Send eDelivery.

mod storage;
pub use storage::{FileUpload, StorageBucket, StorageBucketRegistration, StorageBuckets};

use base64ct::{Base64UrlUnpadded, Encoding};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use send_crypto::chunked::{ChunkCryptoError, ChunkDecryptor, ChunkEncryptor};
use send_crypto::cose::{
    CoseError, DelegatedSigner, EncryptionPrivateKey, Es256SigningKeyPair, key_hash_from_did,
    open_delivery_envelope, seal_delivery_envelope, seal_delivery_envelope_with_signer,
    sign_cose_sign1, sign_manifest, verify_contact_card, verify_key_succession,
    verify_matrix_binding, verify_signed_manifest, verify_well_known_descriptor,
};
use send_crypto::delegation::format_rfc3339_utc_ms;
use send_crypto::mdoc::{
    Oid4vpVerifierSession, StatutoryBasis, VerifiedMdocDocument, validate_dcql_policy,
    verify_oid4vp_request_jwt,
};
use send_crypto::receipt::issue_receipt_credential;
use send_crypto::vault::{EncryptedVaultEnvelope, decrypt_vault_bytes, encrypt_vault_bytes};
use send_relay_core::ssrf::{is_forbidden_hostname, is_forbidden_ip, validate_notification_url};
use send_types::{
    AgentDelegationCredential, AliasBindingRecord, BlobHostingMode, BlobRef, DelegationScope,
    DeliveryBody, DeliveryPayload, DeliveryReceiptCredential, DidJwk, EndpointManifest, EnvelopeId,
    KeyHash, KeySuccessionCert, ManifestEncryptionKey, MatrixEndpointBinding, ReceiptLevel,
    RelayEndpoint, SendUri, SignedContactCard, TrustLevel, WebFingerResponse,
    WellKnownSendDescriptor,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

fn write_private_file(path: impl AsRef<Path>, bytes: &[u8]) -> Result<(), std::io::Error> {
    let path = path.as_ref();
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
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

#[derive(Serialize, Deserialize)]
pub struct IdentityBundle {
    pub signing: Es256SigningKeyPair,
    pub encryption: EncryptionPrivateKey,
}

impl IdentityBundle {
    pub fn generate() -> Result<Self, ClientError> {
        let signing = Es256SigningKeyPair::generate()?;
        let encryption = EncryptionPrivateKey::generate_xwing("#enc-1");
        Ok(Self {
            signing,
            encryption,
        })
    }

    pub fn key_hash(&self) -> Result<KeyHash, ClientError> {
        Ok(key_hash_from_did(&self.signing.did)?)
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

#[derive(Clone, Debug, Deserialize)]
pub struct SendResult {
    pub envelope_id: EnvelopeId,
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

    async fn auth_headers(&self, kp: &Es256SigningKeyPair) -> Result<HeaderMap, ClientError> {
        let bucket = key_hash_from_did(&kp.did)?;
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
            &format!("{}#root", kp.did),
            &[],
            vec![],
        )?;
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("x-delivery-did"),
            HeaderValue::from_str(kp.did.as_str())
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
                subject_did: id.signing.did.clone(),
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
            match self
                .http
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
                    &recipient.signing.did,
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
        let headers = self.auth_headers(&recipient.signing).await?;
        let now_rfc3339 = send_crypto::delegation::format_rfc3339_utc_ms(now_ms());
        let vc = issue_receipt_credential(
            "RecipientReceiptCredential",
            serde_json::json!({
                "id": recipient.signing.did,
                "envelope_id": envelope_id.0.to_hex(),
                "status": "received",
                "receipt_level": ReceiptLevel::PrincipalConfirmed,
            }),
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
        let url = format!("{}/aliases/resolve?alias={alias}", self.relay_base);
        let mut req = self.http.get(&url);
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
                    self.blob_http.get(download_url).send().await?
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
        let url = format!("https://{trimmed}/.well-known/sorane-send.json");
        validate_notification_url(&url).map_err(|e| ClientError::UnsafeUrl(e.to_string()))?;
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
    pub async fn exchange_delegated_session(
        &self,
        agent: &Es256SigningKeyPair,
        principal_did: &DidJwk,
        delegation_vc: &AgentDelegationCredential,
        requested_scopes: Option<&[DelegationScope]>,
    ) -> Result<DelegatedSessionInfo, ClientError> {
        let bucket = key_hash_from_did(principal_did)?;
        let actor_bucket = key_hash_from_did(&agent.did)?;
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
            "actor_did": agent.did,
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
    pub async fn ack_envelope_as_agent(
        &self,
        access_token: &str,
        agent: &Es256SigningKeyPair,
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
                "actor_did": agent.did,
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

    /// Retrieves stored eDelivery receipt VCs for an envelope (`GET /receipts/{envelope_id}`).
    pub async fn get_receipts(
        &self,
        signer: &Es256SigningKeyPair,
        envelope_id: &EnvelopeId,
    ) -> Result<serde_json::Value, ClientError> {
        let headers = self.auth_headers(signer).await?;
        let url = format!("{}/receipts/{}", self.relay_base, envelope_id.0.to_hex());
        let resp = self.http.get(&url).headers(headers).send().await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(ClientError::RelayStatus {
                status: status.as_u16(),
                body: resp.text().await.unwrap_or_default(),
            });
        }
        Ok(resp.json().await?)
    }

    /// Submits a dual-signed `KeySuccessionCert` to `POST /manifests/{old_key_hash}/succeed`.
    pub async fn submit_key_succession(
        &self,
        old_root: &Es256SigningKeyPair,
        cert: &KeySuccessionCert,
    ) -> Result<serde_json::Value, ClientError> {
        let old_bucket = key_hash_from_did(&old_root.did)?;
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
            submission_receipt,
        })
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
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap());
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
        assert_eq!(inbox[0].sender_did, alice.signing.did);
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
        assert_eq!(resolved.did, alice.signing.did);
    }

    #[tokio::test]
    async fn multi_relay_failover_routes_to_healthy_secondary_relay() {
        let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap());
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
                subject_did: bob.signing.did.clone(),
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

        // 1. Independent Sorane Send Relay (host A)
        let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap());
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
                schema: "sorane.delivery.wellknown.v1".into(),
                did: bob.signing.did.clone(),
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
                did: bob.signing.did.clone(),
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
                did: bob.signing.did.clone(),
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
                attacker.signing.did.clone(),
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
        assert_eq!(updated.did, bob_new.signing.did);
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
                schema: String::new(),
                did: bob.signing.did.clone(),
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
                did: bob.signing.did.clone(),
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
            did: Some(bob.signing.did.clone()),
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
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap());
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
                subject_did: principal.signing.did.clone(),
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
                    alg: "ES256".into(),
                    public_key_jwk: agent.signing.public_jwk.clone(),
                    expires_at: Some(now + 3600),
                    actor_type: Some(ActorType::AiAgent),
                    actor_did: Some(agent.signing.did.clone()),
                    agent_label: Some("triage-agent".into()),
                    scopes: Some(vec![DelegationScope::InboxRead, DelegationScope::InboxAck]),
                }],
                successor: None,
                submission_policy: None,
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
                id: agent.signing.did.clone(),
                principal_did: principal.signing.did.clone(),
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
            .exchange_delegated_session(&agent.signing, &principal.signing.did, &vc, None)
            .await
            .unwrap();
        assert!(session.delegated);
        assert_eq!(session.scopes.len(), 2);

        let items = client
            .fetch_inbox_with_token(&session.token, &agent.encryption, &principal.signing.did)
            .await
            .unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].envelope_id, sent.envelope_id);

        let ack = client
            .ack_envelope_as_agent(
                &session.token,
                &agent.signing,
                &principal.signing.did,
                &session.delegation_digest,
                &sent.envelope_id,
            )
            .await
            .unwrap();
        assert_eq!(ack["removed"], 1);

        // Principal revokes agent via seq=2 -> subsequent fetch fails with 401
        client.publish_manifest(&principal, 2).await.unwrap();
        let revoked_err = client
            .fetch_inbox_with_token(&session.token, &agent.encryption, &principal.signing.did)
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
        assert_eq!(restored_id.signing.did, alice.signing.did);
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
                alice.signing.did.clone(),
                alice.key_hash().unwrap(),
                vec![],
            )
            .unwrap();
        let cert = sign_key_succession(&alice.signing, &alice_next.signing, now_sec()).unwrap();
        let updated = vault
            .apply_key_succession("alice@example.org", &cert)
            .unwrap();
        assert_eq!(updated.did, alice_next.signing.did);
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
                subject_did: alice.signing.did.clone(),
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
}
