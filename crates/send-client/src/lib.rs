// SPDX-License-Identifier: MIT OR Apache-2.0
//! Strict, compact Rust client library for Sorane Send eDelivery.

use base64ct::{Base64UrlUnpadded, Encoding};
use rand_core::{OsRng, RngCore};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE};
use send_crypto::cose::{
    key_hash_from_did, open_delivery_envelope, seal_delivery_envelope, sign_cose_sign1,
    sign_manifest, CoseError, EncryptionPrivateKey, Es256SigningKeyPair,
};
use send_crypto::receipt::issue_receipt_credential;
use send_types::{
    DeliveryPayload, DeliveryReceiptCredential, DidJwk, EndpointManifest, EnvelopeId, KeyHash,
    ManifestEncryptionKey, RelayEndpoint,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CoseError),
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
        std::fs::write(path, json)?;
        Ok(())
    }

    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, ClientError> {
        let bytes = std::fs::read(path)?;
        Ok(serde_json::from_slice(&bytes)?)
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

pub struct SendClient {
    http: reqwest::Client,
    relay_base: String,
}

fn now_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn random_hex(bytes_len: usize) -> String {
    let mut buf = vec![0u8; bytes_len];
    OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

impl SendClient {
    pub fn new(relay_base: impl Into<String>) -> Self {
        let base = relay_base.into().trim_end_matches('/').to_string();
        Self {
            http: reqwest::Client::new(),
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
                relays: vec![RelayEndpoint {
                    priority: 1,
                    url: self.relay_base.clone(),
                    provider: "sorane-rust".into(),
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
        Ok(resp.json().await?)
    }

    pub async fn send_text(
        &self,
        sender: &IdentityBundle,
        recipient: &KeyHash,
        text: &str,
    ) -> Result<SendResult, ClientError> {
        let manifest = self.get_manifest(recipient).await?;
        let now = now_sec();
        let doc_id = format!("doc_{}", random_hex(12));
        let payload = DeliveryPayload {
            kind: "text".into(),
            filename: None,
            text: Some(text.to_string()),
            body_bytes: None,
            blob_ref: None,
            call_id: None,
            expires_at: None,
        };
        let (eid, cose_bytes) = seal_delivery_envelope(
            &sender.signing,
            &manifest,
            &doc_id,
            "text/plain; charset=utf-8",
            &payload,
            None,
            None,
            now,
        )?;
        let url = format!("{}/submit", self.relay_base);
        let resp = self
            .http
            .post(&url)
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

    pub async fn fetch_inbox(&self, recipient: &IdentityBundle) -> Result<Vec<InboxItem>, ClientError> {
        let bucket = recipient.key_hash()?;
        let headers = self.auth_headers(&recipient.signing).await?;
        let url = format!("{}/inbox?recipient_bucket={bucket}", self.relay_base);
        let resp = self.http.get(&url).headers(headers).send().await?;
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
        let now = now_sec();
        let mut out = Vec::with_capacity(items.len());
        for it in items {
            let eid_str = it["envelope_id"]
                .as_str()
                .ok_or_else(|| ClientError::Malformed("missing envelope_id".into()))?;
            let envelope_id: EnvelopeId = eid_str.parse()?;
            let env_str = it["envelope"]
                .as_str()
                .ok_or_else(|| ClientError::Malformed("missing envelope".into()))?;
            let b64 = env_str
                .strip_prefix("sdd1:")
                .ok_or_else(|| ClientError::Malformed("expected sdd1: envelope prefix".into()))?;
            let cose_bytes = Base64UrlUnpadded::decode_vec(b64)
                .map_err(|_| ClientError::Malformed("invalid envelope base64url".into()))?;
            let opened = open_delivery_envelope(
                &cose_bytes,
                &[&recipient.encryption],
                &recipient.signing.did,
                None,
                None,
                now,
            )?;
            out.push(InboxItem {
                envelope_id,
                sender_did: opened.sender_did,
                doc_id: opened.doc_id,
                content_type: opened.content_type,
                payload: opened.payload,
                received_at: it["received_at"].as_u64().unwrap_or(0),
            });
        }
        Ok(out)
    }

    pub async fn ack_envelope(
        &self,
        recipient: &IdentityBundle,
        envelope_id: &EnvelopeId,
    ) -> Result<serde_json::Value, ClientError> {
        let headers = self.auth_headers(&recipient.signing).await?;
        let vc = issue_receipt_credential(
            "DeliveryReceiptCredential",
            serde_json::json!({
                "id": recipient.signing.did,
                "envelope_id": envelope_id.0.to_hex(),
                "status": "received",
            }),
            &recipient.signing,
            "2026-01-01T00:00:00Z",
            None,
        )?;
        let mut recipient_receipts = HashMap::new();
        recipient_receipts.insert(envelope_id.clone(), vc);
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use send_relay_bin::router::{build_router, AppState};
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
        assert_eq!(inbox[0].payload.text.as_deref(), Some("hello strict rust e2e"));

        let ack = client.ack_envelope(&bob, &sent.envelope_id).await.unwrap();
        assert_eq!(ack["removed"], 1);

        let inbox_after = client.fetch_inbox(&bob).await.unwrap();
        assert!(inbox_after.is_empty());
    }
}
